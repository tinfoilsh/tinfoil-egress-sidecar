// Package tunnel sends connections out through a WireGuard relay, so the
// machine that hosts the enclave sees the relay and not where they go.
package tunnel

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

const (
	// KeyBytes is the length of a WireGuard key.
	KeyBytes = 32
	// mtu is the smallest IPv6 allows inside the tunnel. With WireGuard's
	// 80 bytes around it, a packet still fits a path well short of the
	// usual 1500.
	mtu = 1280
	// keepaliveSeconds is how often an idle tunnel sends a packet, so that
	// address translation on the way to the relay keeps its state.
	keepaliveSeconds = 25
	// everyIPv4 and everyIPv6 route all of the tunnel's traffic to its relay.
	everyIPv4 = "0.0.0.0/0"
	everyIPv6 = "::/0"
	dnsPort   = 53
	// probeName is what a probe asks a resolver for. Any answer is a round
	// trip through the relay, and this reserved name is refused at once.
	probeName = "probe.invalid."
	// maxProbeBytes is the largest answer a probe reads.
	maxProbeBytes = 512
	// probeEvery, probeWait and probeFailures are how often the relay is
	// probed, how long one probe waits, and how many in a row fail before
	// the next relay takes over.
	probeEvery    = time.Second
	probeWait     = 2 * time.Second
	probeFailures = 2
)

// errRelayChanged refuses a connection that finished opening after the
// tunnel closed the ones that left from the same relay.
var errRelayChanged = errors.New("the relay changed while the connection was opening")

// Key is a WireGuard key, private or public.
type Key [KeyBytes]byte

// ParseKey reads a key as WireGuard writes it, in base64.
func ParseKey(text string) (Key, error) {
	raw, err := base64.StdEncoding.DecodeString(text)
	if err != nil || len(raw) != KeyBytes {
		return Key{}, errors.New("a WireGuard key is 32 bytes in base64")
	}
	return Key(raw), nil
}

// Relay is a WireGuard server run by another party, which connections leave
// from.
type Relay struct {
	PublicKey Key
	Endpoint  netip.AddrPort
}

// Config is one WireGuard identity and the relays that accept it.
type Config struct {
	PrivateKey Key
	// Addresses are the tunnel's own, as the relays' operator assigned them.
	Addresses []netip.Addr
	// Resolvers answer DNS inside the tunnel.
	Resolvers []netip.Addr
	// Relays are tried in order; one carries the traffic at a time.
	Relays []Relay
}

func (c Config) validate() error {
	switch {
	case len(c.Addresses) == 0:
		return errors.New("the tunnel needs an address")
	case len(c.Resolvers) == 0:
		return errors.New("the tunnel needs a resolver")
	case len(c.Relays) == 0:
		return errors.New("the tunnel needs a relay")
	}
	return nil
}

// timing is how the relay is probed.
type timing struct {
	every    time.Duration
	wait     time.Duration
	failures int
}

var relayTiming = timing{every: probeEvery, wait: probeWait, failures: probeFailures}

// Tunnel is a WireGuard tunnel held inside the process: it needs no network
// device, and reaches its relay over an ordinary UDP socket.
type Tunnel struct {
	relays    []Relay
	resolvers []netip.Addr
	device    *device.Device
	net       *netstack.Net
	log       *slog.Logger
	timing    timing
	ready     atomic.Bool
	stop      context.CancelFunc
	done      chan struct{}

	mu      sync.Mutex
	current int
	// closures counts the times the tunnel closed its connections, which
	// tells a connection that was opening meanwhile that it missed one.
	closures int
	conns    map[*tracked]struct{}
}

// Open starts a tunnel to the first relay. It returns before the relay
// answers; Ready reports when it has.
func Open(cfg Config, log *slog.Logger) (*Tunnel, error) {
	return open(cfg, log, relayTiming)
}

func open(cfg Config, log *slog.Logger, timing timing) (*Tunnel, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	tun, stack, err := netstack.CreateNetTUN(cfg.Addresses, cfg.Resolvers, mtu)
	if err != nil {
		return nil, fmt.Errorf("creating the tunnel's network: %w", err)
	}
	dev := device.NewDevice(tun, conn.NewDefaultBind(), &device.Logger{
		Verbosef: device.DiscardLogf,
		Errorf: func(format string, args ...any) {
			log.Error("wireguard", "error", fmt.Sprintf(format, args...))
		},
	})
	settings := "private_key=" + hex.EncodeToString(cfg.PrivateKey[:]) + "\n" + peerSettings(cfg.Relays[0])
	if err := dev.IpcSet(settings); err != nil {
		dev.Close()
		return nil, fmt.Errorf("configuring the tunnel: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("starting the tunnel: %w", err)
	}
	ctx, stop := context.WithCancel(context.Background())
	t := &Tunnel{
		relays:    cfg.Relays,
		resolvers: cfg.Resolvers,
		device:    dev,
		net:       stack,
		log:       log,
		timing:    timing,
		stop:      stop,
		done:      make(chan struct{}),
		conns:     make(map[*tracked]struct{}),
	}
	go t.watch(ctx)
	return t, nil
}

// peerSettings makes one relay the tunnel's only peer, for all traffic.
func peerSettings(relay Relay) string {
	return "replace_peers=true\n" +
		"public_key=" + hex.EncodeToString(relay.PublicKey[:]) + "\n" +
		"endpoint=" + relay.Endpoint.String() + "\n" +
		"allowed_ip=" + everyIPv4 + "\n" +
		"allowed_ip=" + everyIPv6 + "\n" +
		"persistent_keepalive_interval=" + strconv.Itoa(keepaliveSeconds) + "\n"
}

// Ready is whether the current relay answered its last probes.
func (t *Tunnel) Ready() bool { return t.ready.Load() }

// Lookup resolves a name with the tunnel's resolvers, through the relay.
func (t *Tunnel) Lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	found, err := t.net.LookupContextHost(ctx, host)
	if err != nil {
		return nil, err
	}
	addrs := make([]netip.Addr, 0, len(found))
	for _, text := range found {
		if addr, err := netip.ParseAddr(text); err == nil {
			addrs = append(addrs, addr.Unmap())
		}
	}
	return addrs, nil
}

// Dial opens a TCP connection that leaves from the relay. The connection is
// closed if another relay takes over, since its packets would then come from
// an address the far end does not know.
func (t *Tunnel) Dial(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
	t.mu.Lock()
	closures := t.closures
	t.mu.Unlock()
	inner, err := t.net.DialContextTCPAddrPort(ctx, addr)
	if err != nil {
		return nil, err
	}
	c := &tracked{TCPConn: inner, tunnel: t}
	t.mu.Lock()
	if t.closures != closures {
		t.mu.Unlock()
		inner.Close()
		return nil, errRelayChanged
	}
	t.conns[c] = struct{}{}
	t.mu.Unlock()
	return c, nil
}

// Close stops the tunnel and every connection through it. Nothing may still
// be using the tunnel: its network is torn down without waiting for a
// packet on its way out. Close waits for a probe under way, so that the
// tunnel's own traffic has ended first.
func (t *Tunnel) Close() {
	t.stop()
	<-t.done
	t.mu.Lock()
	t.closures++
	open := t.conns
	t.conns = make(map[*tracked]struct{})
	t.mu.Unlock()
	for c := range open {
		c.TCPConn.Close()
	}
	t.device.Close()
}

// tracked is a connection the tunnel can close when its relay changes.
type tracked struct {
	*gonet.TCPConn
	tunnel *Tunnel
}

func (c *tracked) Close() error {
	c.tunnel.mu.Lock()
	delete(c.tunnel.conns, c)
	c.tunnel.mu.Unlock()
	return c.TCPConn.Close()
}

// watch probes the relay for as long as the tunnel is open, and moves to the
// next one when it stops answering.
func (t *Tunnel) watch(ctx context.Context) {
	defer close(t.done)
	t.timing.monitor(ctx, t.probe, func(reachable bool) {
		if !reachable {
			t.ready.Store(false)
			t.rotate()
		} else if !t.ready.Swap(true) {
			t.log.Info("relay reachable", "relay", t.relay())
		}
	})
	t.ready.Store(false)
}

// A new relay gets its first probe immediately. A single missed answer
// leaves existing connections alone.
func (p timing) monitor(ctx context.Context, probe func() error, report func(bool)) {
	failures := 0
	for ctx.Err() == nil {
		err := probe()
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			failures = 0
			report(true)
		} else if failures++; failures >= p.failures {
			failures = 0
			report(false)
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(p.every):
		}
	}
}

// relay is the position of the relay in use among those configured.
func (t *Tunnel) relay() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.current
}

// rotate makes the next relay the tunnel's peer and closes the connections
// that left from the last one.
func (t *Tunnel) rotate() {
	t.mu.Lock()
	t.current = (t.current + 1) % len(t.relays)
	next := t.current
	t.closures++
	stale := t.conns
	t.conns = make(map[*tracked]struct{})
	err := t.device.IpcSet(peerSettings(t.relays[next]))
	t.mu.Unlock()
	for c := range stale {
		c.TCPConn.Close()
	}
	if err != nil {
		t.log.Error("switching relay", "relay", next, "error", err)
		return
	}
	t.log.Warn("relay stopped answering", "next", next)
}

// probe asks each resolver in turn until one answers.
func (t *Tunnel) probe() error {
	var last error
	deadline := time.Now().Add(t.timing.wait)
	for i, resolver := range t.resolvers {
		// Share one timeout across resolvers so a second resolver cannot
		// double the time it takes to switch relays.
		now := time.Now()
		until := now.Add(deadline.Sub(now) / time.Duration(len(t.resolvers)-i))
		if last = t.ask(resolver, until); last == nil {
			return nil
		}
	}
	return last
}

// ask sends one DNS question through the relay and waits for its answer.
func (t *Tunnel) ask(resolver netip.Addr, deadline time.Time) error {
	c, err := t.net.DialUDPAddrPort(netip.AddrPort{}, netip.AddrPortFrom(resolver, dnsPort))
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.SetDeadline(deadline); err != nil {
		return err
	}
	id := uint16(rand.Uint32())
	question := dnsmessage.Message{
		Header: dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name:  dnsmessage.MustNewName(probeName),
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
		}},
	}
	packed, err := question.Pack()
	if err != nil {
		return err
	}
	if _, err := c.Write(packed); err != nil {
		return err
	}
	answer := make([]byte, maxProbeBytes)
	for {
		n, err := c.Read(answer)
		if err != nil {
			return err
		}
		var parser dnsmessage.Parser
		if header, err := parser.Start(answer[:n]); err == nil && header.Response && header.ID == id {
			return nil
		}
	}
}
