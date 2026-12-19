package tunnel

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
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
	attempt  = probeWait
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
func echoing(t *testing.T, client [KeyBytes]byte, address netip.Addr) *wgtest.Relay {
	t.Helper()
	relay := wgtest.Start(t, client, clientAddr, resolver, map[string]netip.Addr{serviceName: address})
	relay.Serve(t, netip.AddrPortFrom(address, servicePort), func(conn net.Conn) { io.Copy(conn, conn) })
	return relay
}

func dial(t *testing.T, tunnel *Tunnel, want netip.Addr) net.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), patience)
	defer cancel()
	addrs, err := tunnel.Lookup(ctx, serviceName)
	if err != nil || len(addrs) != 1 || addrs[0] != want {
		t.Fatalf("Lookup(%q) = %v, %v; want %v from the current relay", serviceName, addrs, err, want)
	}
	conn, err := tunnel.Dial(ctx, netip.AddrPortFrom(addrs[0], servicePort))
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

// exchange sends the service a byte and waits for it to come back.
func exchange(conn net.Conn, within time.Duration) error {
	if err := conn.SetDeadline(time.Now().Add(within)); err != nil {
		return err
	}
	if _, err := conn.Write([]byte{'x'}); err != nil {
		return err
	}
	var reply [1]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return err
	}
	if reply[0] != 'x' {
		return errors.New("the service did not echo the request")
	}
	return nil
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

func TestFailoverIgnoresOneMissAndProbesTheBackupImmediately(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		type observation struct {
			at        time.Duration
			reachable bool
		}
		start := time.Now()
		var got []observation
		answers := []bool{true, false, true, false, false, true}
		relayTiming.monitor(ctx, func() error {
			if len(answers) == 0 {
				t.Fatal("unexpected extra probe")
			}
			ok := answers[0]
			answers = answers[1:]
			if !ok {
				// The fake clock advances to the failed probe's deadline.
				<-time.After(relayTiming.wait)
				return context.DeadlineExceeded
			}
			return nil
		}, func(reachable bool) {
			got = append(got, observation{time.Since(start), reachable})
			if len(answers) == 0 {
				cancel()
			}
		})
		want := []observation{
			{0, true}, {4 * time.Second, true},
			{10 * time.Second, false}, {10 * time.Second, true},
		}
		if !slices.Equal(got, want) {
			t.Fatalf("relay observations %v, want %v", got, want)
		}
	})
}

func TestConnectionsLeaveThroughTheRelay(t *testing.T) {
	private, public := wgtest.NewKey(t)
	relay := echoing(t, public, service)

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
	var missing *net.DNSError
	if _, err := tunnel.Lookup(ctx, "missing.test"); !errors.As(err, &missing) || !missing.IsNotFound {
		t.Fatalf("Lookup of a name the relay's resolver refuses = %v; want not found", err)
	}

	conn := dial(t, tunnel, service)
	defer conn.Close()
	if err := exchange(conn, patience); err != nil {
		t.Fatalf("the service behind the relay did not answer: %v", err)
	}
}

func TestAnotherRelayTakesOverWhenOneStopsAnswering(t *testing.T) {
	private, public := wgtest.NewKey(t)
	addresses := []netip.Addr{service, netip.MustParseAddr("203.0.113.11")}
	relays := []*wgtest.Relay{echoing(t, public, addresses[0]), echoing(t, public, addresses[1])}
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
	eventually(t, "the first relay is ready", tunnel.Ready)
	current := tunnel.relay()
	next := (current + 1) % len(paths)
	inUse, spare := paths[current], paths[next]
	held := dial(t, tunnel, addresses[current])
	defer held.Close()
	if err := exchange(held, patience); err != nil {
		t.Fatalf("before failover: %v", err)
	}

	inUse.Stop()

	held.SetReadDeadline(time.Now().Add(patience))
	var timeout net.Error
	if _, err := held.Read(make([]byte, 1)); err == nil || errors.As(err, &timeout) && timeout.Timeout() {
		t.Fatalf("reading a connection whose relay stopped answering = %v; want it closed", err)
	}

	eventually(t, "the other relay is ready", func() bool {
		return tunnel.Ready() && tunnel.relay() == next
	})
	carried := spare.Forwarded()
	conn := dial(t, tunnel, addresses[next])
	defer conn.Close()
	if err := exchange(conn, patience); err != nil {
		t.Fatalf("after failover: %v", err)
	}
	if spare.Forwarded() == carried {
		t.Fatal("a connection was answered, but not through the relay that is left")
	}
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
