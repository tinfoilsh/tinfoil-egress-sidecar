package tunnel

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/tinfoilsh/tinfoil-egress-sidecar/internal/wgtest"
)

const (
	serviceName = "service.test"
	servicePort = 443
	// patience is how long a test waits for something that should happen,
	// attempt how long for one try at something that may not yet, and
	// retry how long between tries.
	patience = 30 * time.Second
	attempt  = time.Second
	retry    = 20 * time.Millisecond
)

var (
	clientAddr = netip.MustParseAddr("10.64.0.2")
	resolver   = netip.MustParseAddr("10.64.0.1")
	// service exists only inside a test's relay.
	service = netip.MustParseAddr("203.0.113.10")
	// quick notices a relay that stopped answering sooner than a tunnel
	// outside of tests does.
	quick = timing{every: retry, wait: attempt, failures: 2}
)

// echoing starts a relay whose service sends back what it is sent.
func echoing(t *testing.T, client [KeyBytes]byte) *wgtest.Relay {
	t.Helper()
	relay := wgtest.Start(t, client, clientAddr, resolver, map[string]netip.Addr{serviceName: service})
	relay.Serve(t, netip.AddrPortFrom(service, servicePort), func(conn net.Conn) { io.Copy(conn, conn) })
	return relay
}

func dial(t *Tunnel, within time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	return t.Dial(ctx, netip.AddrPortFrom(service, servicePort))
}

// exchange sends the service a byte and waits for it to come back.
func exchange(conn net.Conn, within time.Duration) error {
	if err := conn.SetDeadline(time.Now().Add(within)); err != nil {
		return err
	}
	if _, err := conn.Write([]byte{'x'}); err != nil {
		return err
	}
	_, err := io.ReadFull(conn, make([]byte, 1))
	return err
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

func TestConnectionsLeaveThroughTheRelay(t *testing.T) {
	private, public := wgtest.NewKey(t)
	relay := echoing(t, public)

	tunnel, err := Open(Config{
		PrivateKey: private,
		Addresses:  []netip.Addr{clientAddr},
		Resolvers:  []netip.Addr{resolver},
		Relays:     []Relay{{PublicKey: relay.PublicKey, Endpoint: relay.Endpoint}},
	}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	eventually(t, "the relay answers", tunnel.Ready)

	ctx, cancel := context.WithTimeout(context.Background(), patience)
	defer cancel()
	addrs, err := tunnel.Lookup(ctx, serviceName)
	if err != nil || len(addrs) != 1 || addrs[0] != service {
		t.Fatalf("Lookup(%q) = %v, %v; want the address only the relay's resolver knows", serviceName, addrs, err)
	}
	var missing *net.DNSError
	if _, err := tunnel.Lookup(ctx, "missing.test"); !errors.As(err, &missing) || !missing.IsNotFound {
		t.Fatalf("Lookup of a name the relay's resolver refuses = %v; want not found", err)
	}

	conn, err := dial(tunnel, patience)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := exchange(conn, patience); err != nil {
		t.Fatalf("the service behind the relay did not answer: %v", err)
	}
}

func TestAnotherRelayTakesOverWhenOneStopsAnswering(t *testing.T) {
	private, public := wgtest.NewKey(t)
	relays := []*wgtest.Relay{echoing(t, public), echoing(t, public)}
	// The tunnel reaches each relay by a path the test can cut, which is,
	// to the tunnel, a relay that stopped answering.
	paths := []*wgtest.Detour{wgtest.NewDetour(t, relays[0].Endpoint), wgtest.NewDetour(t, relays[1].Endpoint)}

	tunnel, err := open(Config{
		PrivateKey: private,
		Addresses:  []netip.Addr{clientAddr},
		Resolvers:  []netip.Addr{resolver},
		Relays: []Relay{
			{PublicKey: relays[0].PublicKey, Endpoint: paths[0].Endpoint},
			{PublicKey: relays[1].PublicKey, Endpoint: paths[1].Endpoint},
		},
	}, slog.New(slog.DiscardHandler), quick)
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()

	// The test cuts the path to whichever relay carries a connection it
	// holds, so that it does not matter which one the tunnel has settled on.
	var held net.Conn
	var inUse, spare *wgtest.Detour
	eventually(t, "a connection is open and its path known", func() bool {
		conn, err := dial(tunnel, attempt)
		if err != nil {
			return false
		}
		before := []int64{paths[0].Forwarded(), paths[1].Forwarded()}
		if err := exchange(conn, attempt); err != nil {
			conn.Close()
			return false
		}
		first := paths[0].Forwarded() > before[0]
		second := paths[1].Forwarded() > before[1]
		if first == second {
			conn.Close()
			return false
		}
		held, inUse, spare = conn, paths[0], paths[1]
		if second {
			inUse, spare = paths[1], paths[0]
		}
		return true
	})
	defer held.Close()

	inUse.Stop()

	held.SetReadDeadline(time.Now().Add(patience))
	var timeout net.Error
	if _, err := held.Read(make([]byte, 1)); err == nil || errors.As(err, &timeout) && timeout.Timeout() {
		t.Fatalf("reading a connection whose relay stopped answering = %v; want it closed", err)
	}

	carried := spare.Forwarded()
	eventually(t, "connections leave through the other relay", func() bool {
		conn, err := dial(tunnel, attempt)
		if err != nil {
			return false
		}
		defer conn.Close()
		return exchange(conn, attempt) == nil
	})
	if spare.Forwarded() == carried {
		t.Fatal("a connection was answered, but not through the relay that is left")
	}
	eventually(t, "the tunnel is ready again", tunnel.Ready)
}

func TestOpenNeedsAnAddressAResolverAndARelay(t *testing.T) {
	complete := Config{
		Addresses: []netip.Addr{clientAddr},
		Resolvers: []netip.Addr{resolver},
		Relays:    []Relay{{Endpoint: netip.MustParseAddrPort("127.0.0.1:51820")}},
	}
	for name, strip := range map[string]func(*Config){
		"address":  func(c *Config) { c.Addresses = nil },
		"resolver": func(c *Config) { c.Resolvers = nil },
		"relay":    func(c *Config) { c.Relays = nil },
	} {
		cfg := complete
		strip(&cfg)
		if tunnel, err := Open(cfg, slog.New(slog.DiscardHandler)); err == nil {
			tunnel.Close()
			t.Errorf("Open without a %s succeeded", name)
		}
	}
}
