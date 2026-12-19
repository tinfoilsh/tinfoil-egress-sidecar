// Package config reads the sidecar's settings from its environment.
package config

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"unicode"

	"github.com/tinfoilsh/tinfoil-egress-sidecar/internal/tunnel"
)

const (
	// ListenVariable is the address the proxy listens at.
	ListenVariable = "EGRESS_LISTEN"
	// PortsVariable lists the destination ports the proxy reaches.
	PortsVariable = "EGRESS_PORTS"
	// PrivateKeyVariable, AddressesVariable and ResolversVariable are the
	// PrivateKey, Address and DNS of a WireGuard configuration's interface.
	PrivateKeyVariable = "WIREGUARD_PRIVATE_KEY"
	AddressesVariable  = "WIREGUARD_ADDRESSES"
	ResolversVariable  = "WIREGUARD_DNS"
	// SlotVariable picks one key and its assigned addresses for the lifetime
	// of this process. A relay change never changes the selected identity.
	SlotVariable           = "WIREGUARD_SLOT"
	GreenKeyVariable       = "WIREGUARD_PRIVATE_KEY_GREEN"
	GreenAddressesVariable = "WIREGUARD_ADDRESSES_GREEN"
	blueSlot               = "blue"
	greenSlot              = "green"
	// RelaysVariable lists the configuration's peers, each as its public
	// key, an @, and its endpoint.
	RelaysVariable = "WIREGUARD_RELAYS"

	defaultListen = ":3128"
	defaultPorts  = "443"
	relaySplit    = "@"
	portBits      = 16
)

// Config is what the sidecar runs with.
type Config struct {
	Listen string
	Ports  []uint16
	Tunnel tunnel.Config
}

// FromEnv reads the settings through getenv, which is os.Getenv outside of
// tests. Its errors name a variable, never the private key's value.
func FromEnv(getenv func(string) string) (Config, error) {
	cfg := Config{Listen: getenv(ListenVariable)}
	if cfg.Listen == "" {
		cfg.Listen = defaultListen
	}

	ports := getenv(PortsVariable)
	if ports == "" {
		ports = defaultPorts
	}
	for _, text := range list(ports) {
		port, err := strconv.ParseUint(text, 10, portBits)
		if err != nil || port == 0 {
			return Config{}, fmt.Errorf("%s: %q is not a port", PortsVariable, text)
		}
		cfg.Ports = append(cfg.Ports, uint16(port))
	}
	if len(cfg.Ports) == 0 {
		return Config{}, fmt.Errorf("%s: at least one port is needed", PortsVariable)
	}

	keyName, addressName := PrivateKeyVariable, AddressesVariable
	switch getenv(SlotVariable) {
	case "":
		if getenv(GreenKeyVariable) != "" || getenv(GreenAddressesVariable) != "" {
			return Config{}, fmt.Errorf("%s: select blue or green when a second identity is configured", SlotVariable)
		}
	case blueSlot:
	case greenSlot:
		keyName, addressName = GreenKeyVariable, GreenAddressesVariable
	default:
		return Config{}, fmt.Errorf("%s: expected blue or green", SlotVariable)
	}
	key, err := tunnel.ParseKey(strings.TrimSpace(getenv(keyName)))
	if err != nil {
		return Config{}, fmt.Errorf("%s: %w", keyName, err)
	}
	cfg.Tunnel.PrivateKey = key

	if cfg.Tunnel.Addresses, err = addresses(getenv, addressName); err != nil {
		return Config{}, err
	}
	if cfg.Tunnel.Resolvers, err = addresses(getenv, ResolversVariable); err != nil {
		return Config{}, err
	}

	for _, text := range list(getenv(RelaysVariable)) {
		relay, err := parseRelay(text)
		if err != nil {
			return Config{}, fmt.Errorf("%s: %q: %w", RelaysVariable, text, err)
		}
		cfg.Tunnel.Relays = append(cfg.Tunnel.Relays, relay)
	}
	if len(cfg.Tunnel.Relays) == 0 {
		return Config{}, fmt.Errorf("%s: at least one relay is needed", RelaysVariable)
	}
	return cfg, nil
}

// list splits a value at commas and white space.
func list(value string) []string {
	return strings.FieldsFunc(value, func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
}

// addresses reads a list of addresses, each with or without the prefix
// length a WireGuard configuration writes after it.
func addresses(getenv func(string) string, variable string) ([]netip.Addr, error) {
	var addrs []netip.Addr
	for _, text := range list(getenv(variable)) {
		addr, err := netip.ParseAddr(text)
		if err != nil {
			prefix, err := netip.ParsePrefix(text)
			if err != nil {
				return nil, fmt.Errorf("%s: invalid address or prefix", variable)
			}
			addr = prefix.Addr()
		}
		addrs = append(addrs, addr)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("%s: at least one address is needed", variable)
	}
	return addrs, nil
}

// parseRelay reads a relay written as its public key, an @, and the address
// and port it listens at. The endpoint is an address rather than a name, so
// that finding the relay asks nothing of a resolver outside the tunnel.
func parseRelay(text string) (tunnel.Relay, error) {
	keyText, endpointText, found := strings.Cut(text, relaySplit)
	if !found {
		return tunnel.Relay{}, errors.New("a relay is written PUBLICKEY@ADDRESS:PORT")
	}
	key, err := tunnel.ParseKey(keyText)
	if err != nil {
		return tunnel.Relay{}, err
	}
	endpoint, err := netip.ParseAddrPort(endpointText)
	if err != nil || endpoint.Port() == 0 {
		return tunnel.Relay{}, errors.New("a relay's endpoint is an address and a port")
	}
	return tunnel.Relay{PublicKey: key, Endpoint: endpoint}, nil
}
