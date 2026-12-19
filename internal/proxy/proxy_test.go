package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tinfoilsh/tinfoil-egress-sidecar/internal/tunnel"
	"github.com/tinfoilsh/tinfoil-egress-sidecar/internal/wgtest"
)

const (
	// siteName is a name the test server's certificate covers.
	siteName     = "example.com"
	tickerName   = "ticker.test"
	silentName   = "silent.test"
	internalName = "internal.test"
	httpsPort    = 443
	loopback     = "127.0.0.1:0"
	// patience is how long a test waits for something that should happen,
	// and retry how long between looks.
	patience = 30 * time.Second
	retry    = 20 * time.Millisecond
	// shortIdle stands in for the idle timeout, and ticks is how many
	// times the ticker sends, a quarter of shortIdle apart: twice as long
	// in all as an idle connection lasts.
	shortIdle = 400 * time.Millisecond
	ticks     = 8
)

var (
	// The first three are public addresses as the proxy judges them, the
	// last a private one. No test reaches the real ones.
	site     = netip.MustParseAddr("93.184.216.34")
	ticker   = netip.MustParseAddr("93.184.216.35")
	silent   = netip.MustParseAddr("93.184.216.36")
	internal = netip.MustParseAddr("10.1.2.3")

	names = map[string]netip.Addr{
		siteName:     site,
		tickerName:   ticker,
		silentName:   silent,
		internalName: internal,
	}
)

// local is a way out that stays on the test's machine: it knows names as a
// resolver would, and reaches each address at a server on the loopback that
// stands in for it.
type local struct {
	servers map[netip.Addr]string
}

func (*local) Ready() bool { return true }

func (*local) Lookup(_ context.Context, host string) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{addr}, nil
	}
	if addr, known := names[host]; known {
		return []netip.Addr{addr}, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func (l *local) Dial(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
	server, known := l.servers[addr.Addr()]
	if !known {
		return nil, errors.New("nothing listens there")
	}
	return new(net.Dialer).DialContext(ctx, "tcp", server)
}

// serve stands a server in for addr, which hands each connection to handle.
// A test calls it before the proxy takes requests.
func (l *local) serve(t *testing.T, addr netip.Addr, handle func(net.Conn)) {
	t.Helper()
	listener, err := net.Listen("tcp", loopback)
	if err != nil {
		t.Fatal(err)
	}
	wgtest.Handle(t, listener, handle)
	if l.servers == nil {
		l.servers = make(map[netip.Addr]string)
	}
	l.servers[addr] = listener.Addr().String()
}

// through makes a proxy with the given way out, for HTTPS's port alone.
func through(egress Egress) *Proxy {
	return New(egress, []uint16{httpsPort}, slog.New(slog.DiscardHandler))
}

// listen starts the proxy taking requests, and returns the address it takes
// them at.
func listen(t *testing.T, proxy *Proxy) string {
	t.Helper()
	t.Cleanup(proxy.Close)
	server := httptest.NewServer(proxy)
	t.Cleanup(server.Close)
	return server.Listener.Addr().String()
}

func eventually(t *testing.T, what string, done func() bool) {
	t.Helper()
	deadline := time.Now().Add(patience)
	for !done() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting until %s", what)
		}
		time.Sleep(retry)
	}
}

// tunnelled is a client's connection to the proxy after its CONNECT.
type tunnelled struct {
	net.Conn
	*bufio.Reader
}

func (c tunnelled) Read(p []byte) (int, error) { return c.Reader.Read(p) }

// connect asks the proxy at address for a tunnel to target, and returns the
// proxy's answer with the connection, which carries the tunnel if the
// answer is 200.
func connect(t *testing.T, address, target string) (tunnelled, int) {
	t.Helper()
	conn, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(patience))
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	answer, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("CONNECT %s: %v", target, err)
	}
	return tunnelled{Conn: conn, Reader: reader}, answer.StatusCode
}

func status(t *testing.T, address string) int {
	t.Helper()
	response, err := http.Get(address)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	return response.StatusCode
}

func hostPort(host string, port int) string { return net.JoinHostPort(host, fmt.Sprint(port)) }

func TestHTTPSRequestReachesAServerBehindTheRelay(t *testing.T) {
	clientAddr, resolver := netip.MustParseAddr("10.64.0.2"), netip.MustParseAddr("10.64.0.1")
	private, public := wgtest.NewKey(t)
	relay := wgtest.Start(t, public, clientAddr, resolver, names)
	const body = "served behind the relay"
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, body)
	}))
	if err := server.Listener.Close(); err != nil {
		t.Fatal(err)
	}
	server.Listener = relay.Listen(t, netip.AddrPortFrom(site, httpsPort))
	server.StartTLS()
	t.Cleanup(server.Close)

	way, err := tunnel.Open(tunnel.Config{
		PrivateKey: private,
		Addresses:  []netip.Addr{clientAddr},
		Resolvers:  []netip.Addr{resolver},
		Relays:     []tunnel.Relay{{PublicKey: relay.PublicKey, Endpoint: relay.Endpoint}},
	}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(way.Close)
	address := listen(t, through(way))
	eventually(t, "the proxy reports the relay answers", func() bool {
		return status(t, "http://"+address+HealthPath) == http.StatusOK
	})

	// The client knows the server by name alone: only the relay's resolver
	// can say where it is, and only the relay can reach it.
	client := server.Client()
	transport := client.Transport.(*http.Transport)
	transport.Proxy = http.ProxyURL(&url.URL{Scheme: "http", Host: address})
	t.Cleanup(transport.CloseIdleConnections)

	ctx, cancel := context.WithTimeout(context.Background(), patience)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+siteName+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	got, err := io.ReadAll(response.Body)
	if err != nil || string(got) != body {
		t.Fatalf("the server behind the relay answered %q, %v; want %q", got, err, body)
	}
}

func TestOnlyPublicAddressesOnAllowedPortsAreReached(t *testing.T) {
	way := new(local)
	// A server waits at the private address, so that a refusal is the
	// proxy's doing and not the lack of anything to reach.
	var reached atomic.Int32
	way.serve(t, internal, func(net.Conn) { reached.Add(1) })
	way.serve(t, site, func(conn net.Conn) { io.Copy(io.Discard, conn) })
	address := listen(t, through(way))

	for target, want := range map[string]int{
		hostPort(siteName, httpsPort):          http.StatusOK,
		hostPort(internalName, httpsPort):      http.StatusForbidden,
		hostPort(internal.String(), httpsPort): http.StatusForbidden,
		hostPort(siteName, 80):                 http.StatusForbidden,
		hostPort("missing.test", httpsPort):    http.StatusBadGateway,
		hostPort(silentName, httpsPort):        http.StatusBadGateway,
		siteName:                               http.StatusBadRequest,
	} {
		if _, got := connect(t, address, target); got != want {
			t.Errorf("CONNECT %s = %d, want %d", target, got, want)
		}
	}
	if n := reached.Load(); n != 0 {
		t.Errorf("the server at a private address was reached %d times", n)
	}
	if got := status(t, "http://"+address+"/"); got != http.StatusMethodNotAllowed {
		t.Errorf("GET = %d, want %d: the proxy only opens tunnels", got, http.StatusMethodNotAllowed)
	}
}

// unready is a way out that is not ready, and must not be asked for
// anything while it is not.
type unready struct{ t *testing.T }

func (unready) Ready() bool { return false }

func (u unready) Lookup(context.Context, string) ([]netip.Addr, error) {
	u.t.Error("a name was looked up while the way out was not ready")
	return nil, errors.New("not ready")
}

func (u unready) Dial(context.Context, netip.AddrPort) (net.Conn, error) {
	u.t.Error("a connection was opened while the way out was not ready")
	return nil, errors.New("not ready")
}

func TestNothingIsAttemptedUntilTheWayOutIsReady(t *testing.T) {
	address := listen(t, through(unready{t}))
	if _, got := connect(t, address, hostPort(siteName, httpsPort)); got != http.StatusServiceUnavailable {
		t.Errorf("CONNECT = %d, want %d", got, http.StatusServiceUnavailable)
	}
	if got := status(t, "http://"+address+HealthPath); got != http.StatusServiceUnavailable {
		t.Errorf("health = %d, want %d", got, http.StatusServiceUnavailable)
	}
}

func TestConnectionsBeyondTheLimitAreRefusedUntilOneEnds(t *testing.T) {
	way := new(local)
	way.serve(t, site, func(conn net.Conn) { io.Copy(io.Discard, conn) })
	proxy := through(way)
	proxy.slots = make(chan struct{}, 1)
	address := listen(t, proxy)
	target := hostPort(siteName, httpsPort)

	first, got := connect(t, address, target)
	if got != http.StatusOK {
		t.Fatalf("the first CONNECT = %d", got)
	}
	if _, got := connect(t, address, target); got != http.StatusServiceUnavailable {
		t.Fatalf("a CONNECT beyond the limit = %d, want %d", got, http.StatusServiceUnavailable)
	}
	first.Close()
	eventually(t, "the ended connection's place is free", func() bool {
		_, got := connect(t, address, target)
		return got == http.StatusOK
	})
}

func TestAConnectionEndsOnlyWhenBothDirectionsAreIdle(t *testing.T) {
	way := new(local)
	// The ticker sends for longer than an idle connection lasts while its
	// caller sends nothing; the silent server never sends.
	way.serve(t, ticker, func(conn net.Conn) {
		for range ticks {
			if _, err := conn.Write([]byte{'.'}); err != nil {
				return
			}
			time.Sleep(shortIdle / 4)
		}
	})
	way.serve(t, silent, func(conn net.Conn) { io.Copy(io.Discard, conn) })
	proxy := through(way)
	proxy.idle = shortIdle
	address := listen(t, proxy)

	listening, got := connect(t, address, hostPort(tickerName, httpsPort))
	if got != http.StatusOK {
		t.Fatalf("CONNECT to the ticker = %d", got)
	}
	if received, err := io.ReadAll(listening); err != nil || len(received) != ticks {
		t.Fatalf("read %d of the ticker's %d bytes, %v: a connection in use one way was cut", len(received), ticks, err)
	}

	waiting, got := connect(t, address, hostPort(silentName, httpsPort))
	if got != http.StatusOK {
		t.Fatalf("CONNECT to the silent server = %d", got)
	}
	if _, err := waiting.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("reading an idle connection = %v, want it closed", err)
	}
}

func TestCloseEndsTheConnectionsItRelays(t *testing.T) {
	way := new(local)
	way.serve(t, site, func(conn net.Conn) { io.Copy(io.Discard, conn) })
	proxy := through(way)
	address := listen(t, proxy)
	target := hostPort(siteName, httpsPort)

	open, got := connect(t, address, target)
	if got != http.StatusOK {
		t.Fatalf("CONNECT = %d", got)
	}
	proxy.Close()
	if _, err := open.Read(make([]byte, 1)); err == nil {
		t.Fatal("a connection outlived the proxy that relayed it")
	}
	if _, got := connect(t, address, target); got != http.StatusServiceUnavailable {
		t.Fatalf("CONNECT to a closed proxy = %d, want %d", got, http.StatusServiceUnavailable)
	}
}
