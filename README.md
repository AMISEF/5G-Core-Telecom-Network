> [!NOTE]
> For two years, this 5G core and its source code were kept private and confidential at the Mobile Communication Company of Iran (MCI), the Telecommunication Company of Iran (TCI), the Telecommunication Infrastructure Company (TIC), SamanTel, Rightel, and Iran's Ministry of Information and Communications Technology.
>
> After two years, following an update to part of the underlying technology, the confidentiality restrictions on the core were lifted and it was released publicly for use by the telecommunications developer community.

<div align="center">

# 5G Core Telecom Network

**A memory-safe 5G Core Network in Rust, ported from Open5GS.**

[![CI](https://github.com/AMISEF/5G-Core-Telecom-Network/actions/workflows/ci.yml/badge.svg)](https://github.com/AMISEF/5G-Core-Telecom-Network/actions/workflows/ci.yml)
[![License: AGPL-3.0-or-later](https://img.shields.io/badge/license-AGPL--3.0--or--later-blue.svg)](LICENSE)
[![Rust 1.85+](https://img.shields.io/badge/rust-1.85%2B-orange.svg)](https://www.rust-lang.org)
[![unsafe forbidden](https://img.shields.io/badge/unsafe-forbidden-success.svg)](#security)
[![3GPP Release 17](https://img.shields.io/badge/3GPP-Rel--17-informational.svg)](https://www.3gpp.org)

[Overview](#overview) ·
[Status](#porting-status) ·
[Quick start](#quick-start) ·
[Architecture](#architecture) ·
[Roadmap](#roadmap) ·
[Security](#security) ·
[License](#license-and-copyright)

</div>

---

## Overview

5G Core Telecom Network is a rewrite of [Open5GS](https://github.com/open5gs/open5gs)
in Rust. Open5GS is one of the most widely deployed open-source 5G Cores. It is written
in C, follows 3GPP Release 17, and runs in private 5G networks, research labs
and operator test beds around the world.

Open5GS works well, but C makes every parser a possible memory-safety bug, and
a 5G Core parses untrusted input on every interface. This project keeps the
Open5GS design, configuration format and behaviour, and moves the code to Rust
so that whole classes of bugs (buffer overflows, use-after-free, data races)
can no longer happen.

The port is done module by module. Each Rust file names the C file it replaces,
and a copy of the original C code is kept in [`upstream/open5gs`](upstream/open5gs)
so reviewers can compare the two side by side.

### Goals

- **Safety.** No `unsafe` code. Every decoder treats input as hostile and
  returns an error instead of panicking.
- **Compatibility.** Same YAML configuration layout and the same SBI, NGAP,
  NAS, PFCP and GTP-U behaviour as Open5GS, so the two can run side by side
  during a migration.
- **Correctness you can check.** Cryptography is verified against 3GPP test
  vectors, and protocol code is tested with real message bytes.
- **Readable code.** Small crates with one job each, documented public APIs.

> [!WARNING]
> The project is at an early stage. It is not ready for production networks or
> real subscribers. See [Roadmap](#roadmap) and [SECURITY.md](SECURITY.md).

## Porting status

| Component | Open5GS source (C) | Rust crate | Status |
|---|---|---|---|
| Identities: PLMN, AMF-ID, S-NSSAI, SUPI, TBCD, FQDN | `lib/proto/types.c` | [`a5gc-core`](crates/core) | Done |
| Milenage f1–f5\*, AUTN, AUTS, GSM-Milenage | `lib/crypt/milenage.c` | [`a5gc-crypt`](crates/crypt) | Done |
| 5G and EPS key derivation (Kausf, Kseaf, Kamf, RES\*, KgNB, KASME, ...) | `lib/crypt/ogs-kdf.c` | [`a5gc-crypt`](crates/crypt) | Done |
| GTP-U v1 header, extension headers, echo | `lib/gtp/v1` | [`a5gc-gtp`](crates/gtp) | Done |
| PFCP header, IEs, heartbeat and association | `lib/pfcp` | [`a5gc-pfcp`](crates/pfcp) | Node procedures done, session IEs in progress |
| 5GS NAS headers, mobile identity, registration, authentication | `lib/nas/5gs` | [`a5gc-nas`](crates/nas) | Core messages done |
| SBI data models (NFProfile, PatchItem, ProblemDetails, ...) | `lib/sbi/openapi` | [`a5gc-sbi`](crates/sbi) | NRF models done |
| **NRF**: NF register, update, heartbeat, deregister, list, discover | `src/nrf` | [`a5gc-nrf`](nf/nrf) | Done (subscriptions pending) |
| AUSF, UDM, UDR | `src/ausf`, `src/udm`, `src/udr` | | Planned |
| AMF (NGAP, NAS) | `src/amf` | | Planned |
| SMF, UPF | `src/smf`, `src/upf` | | Planned |
| PCF, NSSF, BSF, SCP, SEPP | `src/pcf`, `src/nssf`, ... | | Planned |

## Quick start

### Requirements

- Rust 1.85 or newer (`rustup` is the easiest way to install it)
- Linux is the main target. macOS and Windows work for development.

### Build and test

```bash
git clone https://github.com/AMISEF/5G-Core-Telecom-Network.git
cd 5G-Core-Telecom-Network
cargo build --release
cargo test --workspace
```

### Run the NRF

The NRF listens on `127.0.0.10:7777` by default, the same address Open5GS
uses, and accepts both HTTP/1.1 and HTTP/2 over cleartext (h2c).

```bash
cargo run --release --bin a5gc-nrfd -- --config configs/nrf.yaml
```

On Linux, `127.0.0.10` works without extra setup. On macOS, add the alias
first: `sudo ifconfig lo0 alias 127.0.0.10`.

Register an AMF, find it, and remove it:

```bash
ID=0b6e9c3c-6f3c-41ee-9a52-5b5f3fdc6a01

# NFRegister
curl -s -X PUT http://127.0.0.10:7777/nnrf-nfm/v1/nf-instances/$ID \
  -H 'Content-Type: application/json' \
  -d '{"nfInstanceId":"'$ID'","nfType":"AMF","nfStatus":"REGISTERED",
       "ipv4Addresses":["127.0.0.5"]}'

# NFDiscover
curl -s 'http://127.0.0.10:7777/nnrf-disc/v1/nf-instances?target-nf-type=AMF&requester-nf-type=SMF'

# Heartbeat (NFUpdate)
curl -s -X PATCH http://127.0.0.10:7777/nnrf-nfm/v1/nf-instances/$ID \
  -H 'Content-Type: application/json-patch+json' \
  -d '[{"op":"replace","path":"/nfStatus","value":"REGISTERED"}]'

# NFDeregister
curl -s -X DELETE http://127.0.0.10:7777/nnrf-nfm/v1/nf-instances/$ID
```

The NRF follows the same TS 29.510 API as the Open5GS NRF, so Open5GS network
functions are meant to register with it unchanged. Automated interoperability
tests against Open5GS are on the [roadmap](#roadmap).

### Use the libraries

```rust
use a5gc_core::PlmnId;
use a5gc_crypt::{kdf, milenage};

// k, opc, amf, sqn and rand come from the subscriber record and a random source.
let plmn = PlmnId::new(999, 70, 2)?;
let snn = plmn.serving_network_name(); // "5G:mnc070.mcc999.3gppnetwork.org"

let av = milenage::generate(&opc, &amf, &k, &sqn, &rand);
let xres_star = kdf::xres_star(&av.ck, &av.ik, &snn, &rand, &av.xres)?;
```

## Architecture

```mermaid
flowchart LR
    UE([UE]) -- N1 NAS --> AMF
    gNB([gNB]) -- N2 NGAP --> AMF
    gNB -- N3 GTP-U --> UPF
    AMF -- SBI --> AUSF
    AUSF -- SBI --> UDM
    UDM -- SBI --> UDR
    AMF -- SBI --> SMF
    SMF -- N4 PFCP --> UPF
    UPF -- N6 --> DN([Data network])
    AMF & SMF & AUSF & UDM & UDR & PCF & NSSF -. register / discover .-> NRF

    classDef done fill:#1f883d,stroke:#1a7f37,color:#fff;
    classDef next fill:#9a6700,stroke:#7d4e00,color:#fff;
    class NRF done;
    class AMF,SMF,UPF,AUSF,UDM,UDR,PCF,NSSF next;
```

Green: running in Rust today. Amber: next in line. The protocol crates that
these functions need (NAS, PFCP, GTP-U, crypto, SBI models) are already in
place.

### Repository layout

```text
5G-Core-Telecom-Network/
├── crates/
│   ├── core/     a5gc-core    identities: PLMN, AMF-ID, S-NSSAI, SUPI, TBCD, FQDN
│   ├── crypt/    a5gc-crypt   Milenage and 3GPP key derivation
│   ├── gtp/      a5gc-gtp     GTP-U v1 codec
│   ├── pfcp/     a5gc-pfcp    PFCP codec (N4)
│   ├── nas/      a5gc-nas     5GS NAS codec (N1)
│   └── sbi/      a5gc-sbi     SBI data models (TS 29.510, TS 29.571)
├── nf/
│   └── nrf/      a5gc-nrf     Network Repository Function (binary: a5gc-nrfd)
├── configs/                   YAML configuration, Open5GS layout
├── upstream/open5gs/          original C sources being ported (reference only)
├── COPYRIGHT  LICENSE  NOTICE  SECURITY.md
└── Cargo.toml                 workspace
```

### How a module is ported

1. Read the Open5GS C module and the 3GPP specification it implements.
2. Write the Rust version with the same behaviour, keeping the C function
   names in the doc comments (`Port of ogs_kdf_kamf()`).
3. Fix what C made easy to get wrong: bounds checks before every read,
   constant-time comparisons for secrets, no global state.
4. Test with 3GPP test vectors and with real message bytes.
5. Copy the C files into `upstream/open5gs` for side-by-side review.

## Roadmap

- [x] Workspace, CI, security policy
- [x] Core identities, Milenage and key derivation, GTP-U, PFCP node procedures
- [x] NAS mobile identity, registration and authentication messages
- [x] NRF (management, heartbeat, discovery)
- [ ] NRF: status subscriptions and notifications, OAuth2 tokens, TLS
- [ ] AUSF, UDM, UDR with 5G AKA end to end
- [ ] NGAP (ASN.1 PER) and the AMF
- [ ] PFCP session procedures, SMF and UPF (user plane on Linux)
- [ ] PCF, NSSF, BSF, SCP, SEPP
- [ ] Interoperability tests against Open5GS and UERANSIM

## Security

Security is a design goal of this project, not an afterthought:

- `#![forbid(unsafe_code)]` in every crate.
- Decoders check every length field against the buffer and cap repeated
  structures, so malformed packets cannot cause panics or unbounded allocation.
- MAC verification uses constant-time comparison. Key material never appears in
  `Debug` output or logs.
- The NRF validates each profile before storing it: UUID format, matching IDs,
  heartbeat range, allowed PLMNs, reachable endpoints and request size.

Please report vulnerabilities privately as described in
[SECURITY.md](SECURITY.md).

## Contributing

Contributions are welcome. Before opening a pull request:

```bash
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Port one Open5GS module per pull request. Name the C files you ported, add
tests with real message bytes or 3GPP vectors, and keep `unsafe` out.

## License and copyright

Copyright © 2026 **AMISEF**. Created and maintained by AMISEF.

5G Core Telecom Network is free software, licensed under the
[GNU Affero General Public License v3.0 or later](LICENSE). Because this
project is a port of Open5GS, it uses the same license, and the Open5GS authors
keep the copyright in their original work. See [COPYRIGHT](COPYRIGHT) and
[NOTICE](NOTICE) for details.

The AGPL means that if you run a modified version of this software as a network
service, you must make your source code available to the users of that
service.

## Acknowledgments

- [Open5GS](https://open5gs.org) by Sukchan Lee and contributors, the
  foundation this project is built on.
- Jouni Malinen, author of the Milenage reference code in hostap.
- The [RustCrypto](https://github.com/RustCrypto), [Tokio](https://tokio.rs)
  and [axum](https://github.com/tokio-rs/axum) projects.

<div align="center">
<sub>Built by AMISEF.</sub>
</div>
