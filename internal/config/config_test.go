package config

import (
	"encoding/base64"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/tinfoilsh/tinfoil-egress-sidecar/internal/tunnel"
)

// key is a WireGuard key of one repeated byte, as a configuration writes it.
func key(fill byte) string {
	return base64.StdEncoding.EncodeToString(slices.Repeat([]byte{fill}, tunnel.KeyBytes))
}

// complete is an environment as copied from a WireGuard configuration with
// two peers.
func complete() map[string]string {
	return map[string]string{
		PrivateKeyVariable: key(1),
		AddressesVariable:  "10.68.92.182/32, fc00:bbbb:bbbb:bb01::5:5cb5/128",
		ResolversVariable:  "10.64.0.1",
		RelaysVariable:     key(2) + "@185.213.154.66:51820\n" + key(3) + "@[2a03:1b20:5:f011::a01f]:51820",
	}
}

func TestFromEnvReadsAWireGuardConfiguration(t *testing.T) {
	cfg, err := FromEnv(func(name string) string { return complete()[name] })
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != defaultListen || !slices.Equal(cfg.Ports, []uint16{443}) {
		t.Errorf("listening at %q for ports %v; want %q and HTTPS alone by default", cfg.Listen, cfg.Ports, defaultListen)
	}
	if cfg.Tunnel.PrivateKey != tunnel.Key(slices.Repeat([]byte{1}, tunnel.KeyBytes)) {
		t.Error("the private key was not read")
	}
	wantAddresses := []netip.Addr{netip.MustParseAddr("10.68.92.182"), netip.MustParseAddr("fc00:bbbb:bbbb:bb01::5:5cb5")}
	if !slices.Equal(cfg.Tunnel.Addresses, wantAddresses) {
		t.Errorf("addresses = %v, want %v", cfg.Tunnel.Addresses, wantAddresses)
	}
	if !slices.Equal(cfg.Tunnel.Resolvers, []netip.Addr{netip.MustParseAddr("10.64.0.1")}) {
		t.Errorf("resolvers = %v", cfg.Tunnel.Resolvers)
	}
	wantRelays := []tunnel.Relay{
		{PublicKey: tunnel.Key(slices.Repeat([]byte{2}, tunnel.KeyBytes)), Endpoint: netip.MustParseAddrPort("185.213.154.66:51820")},
		{PublicKey: tunnel.Key(slices.Repeat([]byte{3}, tunnel.KeyBytes)), Endpoint: netip.MustParseAddrPort("[2a03:1b20:5:f011::a01f]:51820")},
	}
	if !slices.Equal(cfg.Tunnel.Relays, wantRelays) {
		t.Errorf("relays = %v, want %v", cfg.Tunnel.Relays, wantRelays)
	}
}

func TestFromEnvReadsTheListenAddressAndPorts(t *testing.T) {
	env := complete()
	env[ListenVariable] = "127.0.0.1:8118"
	env[PortsVariable] = "443, 8443"
	cfg, err := FromEnv(func(name string) string { return env[name] })
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != "127.0.0.1:8118" || !slices.Equal(cfg.Ports, []uint16{443, 8443}) {
		t.Errorf("listening at %q for ports %v", cfg.Listen, cfg.Ports)
	}
}

func TestOverlappingDeploymentsUseSeparateIdentities(t *testing.T) {
	env := complete()
	env[GreenKeyVariable] = key(8)
	env[GreenAddressesVariable] = "10.68.92.183/32, fc00:bbbb:bbbb:bb01::5:5cb6/128"
	read := func(name string) string { return env[name] }
	if _, err := FromEnv(read); err == nil {
		t.Fatal("selected an identity without an explicit slot")
	}
	for _, tc := range []struct {
		slot string
		fill byte
		ipv4 string
		ipv6 string
	}{
		{"blue", 1, "10.68.92.182", "fc00:bbbb:bbbb:bb01::5:5cb5"},
		{"green", 8, "10.68.92.183", "fc00:bbbb:bbbb:bb01::5:5cb6"},
	} {
		env[SlotVariable] = tc.slot
		cfg, err := FromEnv(read)
		if err != nil {
			t.Fatal(err)
		}
		want := []netip.Addr{netip.MustParseAddr(tc.ipv4), netip.MustParseAddr(tc.ipv6)}
		if cfg.Tunnel.PrivateKey != tunnel.Key(slices.Repeat([]byte{tc.fill}, tunnel.KeyBytes)) ||
			!slices.Equal(cfg.Tunnel.Addresses, want) {
			t.Errorf("%s did not use its own key and addresses", tc.slot)
		}
	}
	for _, missing := range []string{GreenKeyVariable, GreenAddressesVariable} {
		incomplete := maps.Clone(env)
		incomplete[SlotVariable] = "green"
		delete(incomplete, missing)
		if _, err := FromEnv(func(name string) string { return incomplete[name] }); err == nil {
			t.Errorf("green silently fell back to blue for %s", missing)
		}
	}
	for name, duplicate := range map[string]map[string]string{
		"key":  {GreenKeyVariable: env[PrivateKeyVariable]},
		"IPv4": {GreenAddressesVariable: "10.68.92.182"},
		"IPv6": {GreenAddressesVariable: "10.68.92.183, fc00:bbbb:bbbb:bb01::5:5cb5"},
	} {
		conflicting := maps.Clone(env)
		maps.Copy(conflicting, duplicate)
		conflicting[SlotVariable] = "blue"
		if _, err := FromEnv(func(name string) string { return conflicting[name] }); err == nil {
			t.Errorf("accepted overlapping %s in two slots", name)
		}
	}
}

func TestFromEnvRefusesWhatATunnelCannotUse(t *testing.T) {
	const secret = "not-a-key-but-still-secret"
	for name, change := range map[string]map[string]string{
		"no private key":            {PrivateKeyVariable: ""},
		"unknown slot":              {SlotVariable: "standby"},
		"a private key of no key":   {PrivateKeyVariable: secret},
		"a short private key":       {PrivateKeyVariable: base64.StdEncoding.EncodeToString([]byte("short"))},
		"no address":                {AddressesVariable: ""},
		"an address of no address":  {AddressesVariable: "tunnel"},
		"an address of no length":   {AddressesVariable: "10.68.92.182/long"},
		"no resolver":               {ResolversVariable: ""},
		"no relay":                  {RelaysVariable: ""},
		"a relay without a key":     {RelaysVariable: "185.213.154.66:51820"},
		"a relay named, not placed": {RelaysVariable: key(2) + "@relay.example:51820"},
		"a relay without a port":    {RelaysVariable: key(2) + "@185.213.154.66"},
		"a relay at port zero":      {RelaysVariable: key(2) + "@185.213.154.66:0"},
		"no port among separators":  {PortsVariable: " , "},
		"a port of no port":         {PortsVariable: "https"},
		"port zero":                 {PortsVariable: "0"},
		"a port too large":          {PortsVariable: "70000"},
	} {
		env := complete()
		maps.Copy(env, change)
		_, err := FromEnv(func(name string) string { return env[name] })
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("%s: the error repeats the private key's value: %v", name, err)
		}
	}
}
