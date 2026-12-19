// Package wgtest runs WireGuard relays inside a test, so that tests reach
// servers through a real tunnel without leaving the process's machine.
package wgtest

import (
	"bufio"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

const (
	keyBytes       = 32
	mtu            = 1280
	dnsPort        = 53
	maxQueryBytes  = 512
	answerLifetime = 60
	listenPortKey  = "listen_port="
	loopback       = "127.0.0.1"
	// maxDatagramBytes is the largest datagram UDP carries.
	maxDatagramBytes = 65535
)

// NewKey makes a WireGuard key pair.
func NewKey(t testing.TB) (private, public [keyBytes]byte) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating a key: %v", err)
	}
	return [keyBytes]byte(key.Bytes()), [keyBytes]byte(key.PublicKey().Bytes())
}

// Relay is a WireGuard server that stands in for the internet behind it: it
// answers DNS, and holds the addresses its names resolve to, where a test
// serves whatever it likes.
type Relay struct {
	PublicKey [keyBytes]byte
	// Endpoint is where a tunnel reaches the relay, on the loopback.
	Endpoint netip.AddrPort

	net *netstack.Net
}

// Start runs a relay that accepts the one client holding the private half of
// client at clientAddr. It answers DNS at resolver with names, and stops
// when the test ends.
func Start(t testing.TB, client [keyBytes]byte, clientAddr, resolver netip.Addr, names map[string]netip.Addr) *Relay {
	t.Helper()
	local := []netip.Addr{resolver}
	for _, addr := range names {
		local = append(local, addr)
	}
	tun, stack, err := netstack.CreateNetTUN(local, nil, mtu)
	if err != nil {
		t.Fatalf("creating the relay's network: %v", err)
	}
	private, public := NewKey(t)
	dev := device.NewDevice(tun, conn.NewDefaultBind(), &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf})
	settings := "private_key=" + hex.EncodeToString(private[:]) + "\n" +
		"listen_port=0\n" +
		"public_key=" + hex.EncodeToString(client[:]) + "\n" +
		"allowed_ip=" + netip.PrefixFrom(clientAddr, clientAddr.BitLen()).String() + "\n"
	if err := dev.IpcSet(settings); err != nil {
		dev.Close()
		t.Fatalf("configuring the relay: %v", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		t.Fatalf("starting the relay: %v", err)
	}
	queries, err := stack.ListenUDPAddrPort(netip.AddrPortFrom(resolver, dnsPort))
	if err != nil {
		dev.Close()
		t.Fatalf("listening for DNS: %v", err)
	}
	answered := make(chan struct{})
	go func() {
		defer close(answered)
		answer(queries, names)
	}()
	// The relay's network is torn down only once nothing is sending on it.
	t.Cleanup(func() {
		queries.Close()
		<-answered
		dev.Close()
	})
	return &Relay{
		PublicKey: public,
		Endpoint:  netip.AddrPortFrom(netip.MustParseAddr(loopback), listenPort(t, dev)),
		net:       stack,
	}
}

// Listen accepts TCP connections at one of the relay's addresses, for a
// server that ends its own connections before the test does.
func (r *Relay) Listen(t testing.TB, addr netip.AddrPort) net.Listener {
	t.Helper()
	listener, err := r.net.ListenTCPAddrPort(addr)
	if err != nil {
		t.Fatalf("listening at %v: %v", addr, err)
	}
	t.Cleanup(func() { listener.Close() })
	return listener
}

// Serve hands each TCP connection to one of the relay's addresses to handle,
// as Handle does.
func (r *Relay) Serve(t testing.TB, addr netip.AddrPort, handle func(net.Conn)) {
	t.Helper()
	Handle(t, r.Listen(t, addr), handle)
}

// Handle hands each connection the listener accepts to handle, and closes
// the connection when handle returns. When the test ends, the listener and
// the connections still open are closed, and their handlers waited for.
func Handle(t testing.TB, listener net.Listener, handle func(net.Conn)) {
	t.Helper()
	var (
		mu      sync.Mutex
		open    = make(map[net.Conn]struct{})
		ended   bool
		running sync.WaitGroup
	)
	running.Go(func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			if ended {
				mu.Unlock()
				conn.Close()
				continue
			}
			open[conn] = struct{}{}
			mu.Unlock()
			running.Go(func() {
				defer conn.Close()
				handle(conn)
			})
		}
	})
	t.Cleanup(func() {
		listener.Close()
		mu.Lock()
		ended = true
		for conn := range open {
			conn.Close()
		}
		mu.Unlock()
		running.Wait()
	})
}

// Detour is a path to a relay that a test can cut. It carries datagrams
// between a tunnel and the relay until it stops, after which the tunnel
// hears nothing back, as when a relay stops answering.
type Detour struct {
	// Endpoint is where a tunnel reaches the relay by this path.
	Endpoint netip.AddrPort

	near, far *net.UDPConn
	forwarded atomic.Int64
	carrying  sync.WaitGroup
}

// NewDetour opens a path to the relay at the given endpoint. It stops when
// the test ends, if not before.
func NewDetour(t testing.TB, relay netip.AddrPort) *Detour {
	t.Helper()
	near, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(loopback)})
	if err != nil {
		t.Fatalf("opening a detour: %v", err)
	}
	far, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(relay))
	if err != nil {
		near.Close()
		t.Fatalf("reaching the relay from a detour: %v", err)
	}
	local := near.LocalAddr().(*net.UDPAddr).AddrPort()
	d := &Detour{Endpoint: netip.AddrPortFrom(local.Addr().Unmap(), local.Port()), near: near, far: far}
	// tunnel is where the last datagram from the tunnel came from, which is
	// where the relay's answers go.
	var tunnel atomic.Pointer[netip.AddrPort]
	d.carrying.Go(func() {
		datagram := make([]byte, maxDatagramBytes)
		for {
			n, from, err := near.ReadFromUDPAddrPort(datagram)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil {
				continue
			}
			tunnel.Store(&from)
			if _, err := far.Write(datagram[:n]); err == nil {
				d.forwarded.Add(1)
			}
		}
	})
	d.carrying.Go(func() {
		datagram := make([]byte, maxDatagramBytes)
		for {
			n, err := far.Read(datagram)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if to := tunnel.Load(); err == nil && to != nil {
				near.WriteToUDPAddrPort(datagram[:n], *to)
			}
		}
	})
	t.Cleanup(d.Stop)
	return d
}

// Forwarded is how many datagrams the detour has carried to the relay.
func (d *Detour) Forwarded() int64 { return d.forwarded.Load() }

// Stop cuts the path.
func (d *Detour) Stop() {
	d.near.Close()
	d.far.Close()
	d.carrying.Wait()
}

// listenPort is the UDP port the device was given.
func listenPort(t testing.TB, dev *device.Device) uint16 {
	t.Helper()
	settings, err := dev.IpcGet()
	if err != nil {
		t.Fatalf("reading the relay's settings: %v", err)
	}
	scanner := bufio.NewScanner(strings.NewReader(settings))
	for scanner.Scan() {
		if text, found := strings.CutPrefix(scanner.Text(), listenPortKey); found {
			port, err := strconv.ParseUint(text, 10, 16)
			if err != nil {
				t.Fatalf("reading the relay's port: %v", err)
			}
			return uint16(port)
		}
	}
	t.Fatal("the relay has no port")
	return 0
}

// answer serves A records for names, and refuses every other name.
func answer(queries net.PacketConn, names map[string]netip.Addr) {
	query := make([]byte, maxQueryBytes)
	for {
		n, from, err := queries.ReadFrom(query)
		if err != nil {
			return
		}
		var parser dnsmessage.Parser
		header, err := parser.Start(query[:n])
		if err != nil {
			continue
		}
		question, err := parser.Question()
		if err != nil {
			continue
		}
		reply := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: header.ID, Response: true, RecursionAvailable: true},
			Questions: []dnsmessage.Question{question},
		}
		addr, known := names[strings.TrimSuffix(question.Name.String(), ".")]
		switch {
		case !known:
			reply.RCode = dnsmessage.RCodeNameError
		case question.Type == dnsmessage.TypeA && addr.Is4():
			reply.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: answerLifetime},
				Body:   &dnsmessage.AResource{A: addr.As4()},
			}}
		}
		packed, err := reply.Pack()
		if err != nil {
			continue
		}
		queries.WriteTo(packed, from)
	}
}
