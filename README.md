# Tinfoil Egress Sidecar

The egress sidecar is a proxy for the containers that share a [Tinfoil enclave](https://docs.tinfoil.sh) with it. It sends their outbound connections through a WireGuard relay run by another party, so the machine that hosts the enclave sees the relay and not where the connections go.
