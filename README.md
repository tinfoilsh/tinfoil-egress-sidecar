# Tinfoil Egress Sidecar

The egress sidecar is a proxy for the containers that share a [Tinfoil enclave](https://docs.tinfoil.sh) with it. It sends their outbound connections through a WireGuard relay run by another party, so the machine that hosts the enclave sees the relay and not where the connections go. The relay sees where they go, but not which of the enclave's users they are for. It carries each connection as it is, so one made with TLS stays encrypted between the container that opened it and its destination.

A container uses the sidecar as an HTTP proxy that opens tunnels (`CONNECT`) and nothing else. The sidecar looks up each destination's name through the relay, reaches only public addresses on the ports it is given, and records no destination. While no relay answers, it refuses connections rather than let them out another way.

The tunnel runs inside the sidecar's process: it needs no network device or privilege, only outbound UDP to its relays.

## Configuration

| Variable | |
|---|---|
| `WIREGUARD_PRIVATE_KEY` | Secret: the `PrivateKey` of the WireGuard configuration the relays' operator issued |
| `WIREGUARD_ADDRESSES` | Its `Address` values. These can be public; storing them as a secret lets you rotate them with the key |
| `WIREGUARD_SLOT` | Select `blue` for the original pair or `green` for the second. Required when a second pair is present |
| `WIREGUARD_PRIVATE_KEY_GREEN` | Secret: a second device's private key for overlapping deployments |
| `WIREGUARD_ADDRESSES_GREEN` | That device's assigned addresses. Both slots need distinct keys and addresses |
| `WIREGUARD_DNS` | Its `DNS` values, resolvers that are reached inside the tunnel |
| `WIREGUARD_RELAYS` | Its peers, each written `PublicKey@Endpoint` with the endpoint as an address and a port. The first carries the traffic, and the next takes over when it stops answering |
| `EGRESS_PORTS` | Destination ports the proxy reaches (default `443`) |
| `EGRESS_LISTEN` | Address the proxy listens at (default `:3128`) |

Lists are separated by commas or white space.

For a blue/green update, set the candidate's `WIREGUARD_SLOT` to the opposite of the serving instance's slot. Alternate on every update, including rollbacks, and wait for the retiring instance to stop before reusing its slot. Relay failover keeps the same identity.

In an enclave's `tinfoil-config.yml`, the sidecar shares a closed network with the container it serves and reaches its relays over a network of its own:

```yaml
networks:
  egress:
    egress: closed
  relay:
    egress: open

containers:
  - name: "egress"
    image: "ghcr.io/tinfoilsh/tinfoil-egress-sidecar@sha256:..."
    restart: always
    networks: [egress, relay]
    env:
      - WIREGUARD_ADDRESSES: "..."
      - WIREGUARD_DNS: "..."
      - WIREGUARD_RELAYS: "..."
    secrets:
      - WIREGUARD_PRIVATE_KEY
```

The other container then uses `http://egress:3128` as its proxy for HTTPS. `GET /healthz` answers 200 while a relay is reachable.

The sidecar waits one second between DNS probes and gives each probe two seconds across all resolvers. After two consecutive misses it closes existing connections and probes the next relay immediately. A silent relay takes about five to six seconds to detect, plus the time for the next relay to respond. The proxy never replays an interrupted request.

## Development

```sh
GOWORK=off go test -race -count=1 -shuffle=on ./...
GOWORK=off go vet ./...
GOWORK=off go build ./...
```

The tests run WireGuard relays inside the test process ([internal/wgtest](internal/wgtest)), so they reach servers through a real tunnel without leaving the machine.
