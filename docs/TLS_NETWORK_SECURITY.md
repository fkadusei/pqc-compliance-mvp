# TLS network security

`pqcscan tls` is the only network-capable MVP command. Repository and certificate scans never initiate network traffic.

## Required authorization

The caller must provide both `--endpoint host:port` and an exact `--allow-host host`. The allowlist is intentionally not a wildcard or suffix matcher. Asset ownership metadata should identify the responsible team, and scan authorization should be retained outside the CLI until authenticated audit storage is implemented.

## Enforced controls

- A port is mandatory; redirects and protocol discovery do not exist because the scanner performs one raw TLS connection.
- DNS is resolved once. Every returned address must pass classification, and the scanner dials the approved IP directly to resist rebinding.
- Loopback, private, link-local, carrier-grade NAT, documentation, benchmark, multicast, unspecified, and reserved IPv4/IPv6 ranges are denied.
- SNI and certificate hostname verification are enabled. System trust roots are used.
- TLS 1.2 is the minimum protocol and the total resolve/connect/handshake timeout is at most 30 seconds.
- The scanner sends no application data and stores only public negotiation and certificate metadata.

## Deployment control

Run the future service worker behind an egress firewall that permits only approved public destinations and ports. The application allowlist is defense in depth, not a replacement for network policy. Private-network scanning requires a separately designed collector and is not enabled by this MVP.
