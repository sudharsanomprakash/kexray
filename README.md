# kexray

**An X-ray for TLS key exchange: proof of which connections are actually post-quantum.**

Scanners tell you what a server *could* negotiate. `kexray` watches what your
workloads *actually* negotiate, on every connection: pod to pod, ingress, egress
to third parties, Kafka, internal APIs. It turns that into a post-quantum
readiness score, a remediation list, Prometheus metrics, and a CycloneDX 1.6
Cryptography Bill of Materials (CBOM) that you can hand to an auditor.

It is passive. Nothing is decrypted, no payload is stored, no app changes, no
sidecars, no active probing.

![kexray readiness report](docs/report.png)

## Why now

* On December 30, 2026, five US agencies (ODNI, ONCD, NSA, CISA, NIST) told
  the private sector which algorithms to migrate first: DSA and deprecated
  Diffie-Hellman groups *immediately*, and elliptic curves other than P-384 and
  P-521 (P-256, X25519) *quickly*. kexray labels every connection with its tier.
* The NSA's December 2026 advisory and US federal policy (EO 14412, OMB M-26-15,
  CNSA 2.0 for new national-security-system purchases from 1 January 2027) all
  start with *inventory your cryptography*.
* Recorded traffic protected by classical key exchange (ECDHE, RSA) can be
  decrypted later by a quantum computer ("harvest now, decrypt later").
  Key exchange is the part to fix first.
* Modern stacks (Go ≥ 1.24, OpenSSL ≥ 3.5, BoringSSL) negotiate hybrid
  `X25519MLKEM768` by default, so much of a fleet is quietly already
  post-quantum. The real work is finding the rest: the Java service, the old
  OpenSSL sidecar, the TLS 1.2 Kafka listener, the partner API. Static scans
  and config reviews miss what's really happening on the wire. `kexray` shows it.

## Quick start

```bash
go install github.com/sudharsanomprakash/kexray/cmd/kexray@latest

# 1. No cluster needed: real TLS handshakes from differently configured stacks
kexray demo                       # open http://127.0.0.1:9090/

# 2. Analyze a capture from anywhere
tcpdump -i any -w traffic.pcap 'tcp'   # (on a host you are allowed to monitor)
kexray analyze --cbom cbom.json --html report.html traffic.pcap

# 3. Live, on a Linux host (needs CAP_NET_RAW)
sudo kexray capture --interface any --listen 127.0.0.1:9090
```

### Kubernetes

```bash
kubectl apply -f deploy/kubernetes/kexray.yaml
kubectl -n kexray port-forward ds/kexray 9090   # report from one node
```

The DaemonSet runs one agent per node with `hostNetwork` and only the
`NET_RAW` capability. It has read-only RBAC on pods, services and nodes, which
it uses to label IPs as `namespace/workload`. Every node serves `/metrics`, so
Prometheus gives you the cluster-wide picture.

> The container image is not published yet. Build it with `make image` and
> push it to your registry, or edit the image in the manifest.

### CI gate

```bash
kexray analyze --fail-below 0.95 integration-test-traffic.pcap

# Fail if anything needs "mitigate immediately" under the Dec 30, 2026 statement
kexray analyze --fail-on mitigate-immediately integration-test-traffic.pcap
```

Both exit with status 3 when the gate fails.

## What it reports

| Verdict | Meaning | Risk |
|---|---|---|
| `quantum-safe` | ML-KEM hybrid (or pure) key exchange negotiated | 0 |
| `deprecated-pq-draft` | Pre-standard Kyber codepoint; clients are removing it | 40 |
| `server-not-pq` | The client offered PQ; the server chose classical. **Fix the server.** | 60 |
| `client-not-pq` | The client never offered PQ. **Fix the client runtime.** | 65 |
| `legacy-tls` | TLS 1.2 or older: no standard PQ key exchange | 80 |
| `rsa-key-transport` | `TLS_RSA_*`: no forward secrecy at all | 100 |

Splitting `server-not-pq` from `client-not-pq` tells you *which team* owns each
fix. Only passive observation of both hellos can make that call.

### US joint statement tiers (Dec 30, 2026)

Every connection also gets a tier from the *USG Follow-Up Joint Statement on
Post Quantum Cryptography* (ODNI, ONCD, NSA, CISA, NIST, December 30, 2026),
from its key exchange and, where visible, its certificate. The worst part wins.

| Tier | What kexray sees | Statement |
|---|---|---|
| `mitigate-immediately` | DSA certificate or `DHE_DSS` suite; finite-field DH under 2048 bits | "DSA, the deprecated Diffie-Hellman groups, and pairing-based cryptography ... should be mitigated immediately" |
| `transition-quickly` | X25519, X448, P-256 key exchange; ECDSA P-256 or Ed25519 certificate | "Prime Field Elliptic Curves other than P-384 or P-521 ... should be quickly transitioned" |
| `not-listed` | RSA, P-384, P-521, DH of 2048 bits or more | Not named, but still breakable by a quantum computer |
| `migrated` | ML-KEM hybrid or pure key exchange | |
| `unknown` | Key exchange not observed | |

Interpretation, documented in [`internal/policy`](internal/policy/usg2026.go):
X25519 and X448 count as prime field curves (Ed25519, named in the statement,
uses the same curve as X25519). "Deprecated DH groups" means primes under 2048
bits, which NIST SP 800-131A disallows. The 2048-bit groups among the statement's
examples (IKE groups 23 and 24) can only be told apart by their exact prime,
which kexray doesn't match yet. The statement also says to put high-value assets
first; kexray can't see asset value, so join its output with your asset
inventory. This is a reading of public guidance, not legal or compliance advice.

Endpoints: `/` (HTML report) · `/cbom.json` (CycloneDX 1.6, validated against the
official schema in CI) · `/api/v1/snapshot` (JSON) · `/metrics` (Prometheus).

Key metrics: `kexray_pq_readiness_ratio`, `kexray_risk_score`,
`kexray_handshakes_by_usg2026_total{urgency}`, and
`kexray_tls_handshakes_total{client_workload,server_workload,kex_group,verdict,...}`.

## How it works

1. A cooked `AF_PACKET` socket with a kernel BPF filter receives TCP on every
   interface: Ethernet, veth, loopback, tunnels.
2. Flows that start with a TLS ClientHello are reassembled in both directions.
   A PQ ClientHello is about 1.5 KB and usually spans two TCP segments. Each
   handshake is de-duplicated across interfaces and NAT legs by its ClientHello
   random.
3. The cleartext hellos are parsed: the groups and key shares the client
   offered, and the group the server selected (including after a
   HelloRetryRequest). For TLS 1.2 it also reads `ServerKeyExchange` (the ECDHE
   curve, or the size of a finite-field DH prime) and the certificate chain.
4. IPs are mapped to Kubernetes workloads, and each handshake is classified and
   aggregated per workload pair.

No third-party Go dependencies: standard library only.

### Limits (by design or for now)

* TLS 1.3 encrypts the server certificate, so certificate and signature
  algorithms are reported only for TLS 1.2 and below. Certificate inventory
  should come from your issuers and secrets. That's on the roadmap.
* QUIC/HTTP3, SSH and IPsec/IKE are not parsed yet.
* Userspace capture copies TCP packets to the agent. An eBPF/TC datapath that
  forwards only handshake bytes is on the roadmap for high-throughput nodes.
* Traffic encrypted by a service mesh is observed between sidecars. That is the
  hop you want to check.

## Roadmap

- [ ] eBPF datapath (TC/XDP) with in-kernel handshake filtering
- [ ] QUIC, SSH and IKEv2 key-exchange parsing
- [ ] Cluster aggregator and multi-cluster fleet view
- [ ] Policy: alert or deny on regressions (e.g. "namespace `payments` must be 100% PQ")
- [ ] Certificate inventory from Secrets/cert-manager, joined to the observed traffic
- [ ] Evidence packs mapped to EO 14412 / OMB M-26-15 / CNSA 2.0 reporting
- [ ] Crypto-agility drills: check that fallback groups (e.g. HQC once standardised) actually negotiate

## Development

```bash
make test        # unit tests, using real handshakes from Go's crypto/tls
make test-live   # live capture on loopback (needs CAP_NET_RAW)
make demo
```

## Related projects

* [PqcTracer](https://github.com/ConnectingApps/PqcTracer): in-process tracing
  for .NET apps (Kestrel and HttpClient). Useful when you can change the app;
  kexray covers any language, proxy or partner API from the network, without
  touching the workloads.

## License

Apache-2.0

kexray is an independent open-source project, built in personal time. It is not
affiliated with or endorsed by any employer.
