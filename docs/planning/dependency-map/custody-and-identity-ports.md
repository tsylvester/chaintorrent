# Dependency Subgroup: Custody, Reader-Pairing Stage, Wallet & Identity Family Ports

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Four `L1-CT` `torrent-core` custody, reader-pairing, signing-only wallet, and publisher/escrow identity family port packages mapped at flat `<package>/<folder>` **source-unit** resolution (`4` `L1-CT` packages, `23` flat node folders) with zero concrete or adapter packages and zero `L1-TC`/`L2`/`L3` edges.
Covers abstract irreversible custody boundary `custody-port` (`+ reconcile`, `+ port_substitute`; OS keystore binding and non-exportable Key Custody Oracle `PC-2` sit downstream in `L2` `host-platform` `adapter-custody-keyring`, and concluded [root-custody-recovery-ux-conclusion.md](../../research/root-custody-recovery-ux-conclusion.md) preserves **zero API churn** `R-PORT-COMPAT` + `E-UX-05` across all `7` `custody-port` folders while keeping all `4` deferred `IW-05` seams outside `custody-port`), separated cohesive non-irreversible in-process `Q17g` `pairing-stage-port` (zero `reconcile`, zero `port_substitute`), signing-only external `wallet-port` (`+ port_substitute`), and in-process `W3C CID v1.0`/`RFC 9964` `AKP` JCS `bytes64` DID anchor `identity-port` (zero `reconcile`, zero `port_substitute`).

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers) (Phase 2a `L0` `ct-boundary-wrappers`)
- **Consumed by:** `L1-CT` `custody-port`, `pairing-stage-port`, `wallet-port`, `identity-port`

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products) (Phase 2a `L0` `ct-core-types` + `ct-chain-boundary` & `L1-CT` `chaintorrent-products`)
- **Consumed by:** `L1-CT` `custody-port`, `pairing-stage-port`, `wallet-port`, `identity-port`

### Import: idempotency-store-port
- **Upstream source:** [process-and-custody-ports.md — Export: idempotency-store-port](./process-and-custody-ports.md#export-idempotency-store-port) (`L1-CT` `torrent-core`)
- **Consumed by:** `L1-CT` `custody-port/{reconcile,port_substitute}`

---

## Components

| Source unit | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `custody-port/declaration` | Family (`L1-CT` `torrent-core`, zero `IW-05` API churn `R-PORT-COMPAT`): `CustodyIdentifier` (`name()`: `keyring`), `DeviceRole` (`root`, `reader`), additive blob-version, `R_Z`-erased issuance-secret & `IW-04` upgrade-verification forms, `compensable`/`resumable` finality declaration, and `fuzz/fuzz_targets/declaration.rs` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IW-02, IW-04, IW-05, CR-07 declared secret custody and upgrade forms |
| `custody-port/error` | Family (`L1-CT` `torrent-core`, `R-PORT-COMPAT`): `CustodyDisposition`, `CustodyRefusalDetail`, and thread-safe `CustodyError` returning unconsumed secret/single-use wrappers | `custody-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IW-02, IW-04, IW-05, CR-07, XA-04 secret-safe custody failure dispositions |
| `custody-port/port` | Family (`L1-CT` `torrent-core`, zero `IW-05` API churn `R-PORT-COMPAT`): `dyn`-compatible `Send`-future `ICustodyPort` for `root`-confined `holder_seed`, single-use issuance-secret custody, held-envelope upgrade check before retiring old blobs (`IW-04`), and fresh-profile `root` recovery (`RecoverRootFromHolderSeed` `7_u8`, `PersistEntitlementEnvelope` `4_u8`, `ReadCustodiedMaterial` `9_u8` `E-UX-05`; backing `L2` `adapter-custody-keyring` / `PC-2` Key Custody Oracle) | `custody-port/declaration`, `custody-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IW-02, IW-04, IW-05, CR-07, E-UX-05 dynamically dispatchable secret custody port |
| `custody-port/acceptance` | Family (`L1-CT` `torrent-core`, `R-PORT-COMPAT`): custody device-role, blob-version, and finality acceptance function | `custody-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, IW-02, IW-04, IW-05, CR-07 pre-run and receipt custody form check |
| `custody-port/call` | Family (`L1-CT` `torrent-core`, `R-PORT-COMPAT`): single `custody-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes plus producer/consumer contract runners behind `test-support` | `custody-port/declaration`, `custody-port/error`, `custody-port/port`, `custody-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IW-02, IW-04, IW-05, CR-07 sole secret custody entrypoint |
| `custody-port/reconcile` | Family (`L1-CT` `torrent-core`, `R-PORT-COMPAT`): lapsed-lease custody upgrade/rotation reconciliation over `idempotency-store-port/call` and `ICustodyPort` | `custody-port/declaration`, `custody-port/error`, `custody-port/port`, `custody-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | XA-03, IW-02, IW-04, IW-05 crash-safe custody upgrade reconciliation |
| `custody-port/port_substitute` | Family (`L1-CT` `torrent-core`, `R-PORT-COMPAT`, `test-support`): stateful in-memory `ICustodyPort` substitute simulating locked keyrings, failed upgrade decryption checks, and fresh-profile recovery plus port-contract runner | `custody-port/declaration`, `custody-port/error`, `custody-port/port`, `custody-port/acceptance`, `custody-port/call`, `custody-port/reconcile`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | IW-02, IW-04, IW-05, CR-07, XA-03 deterministic custody upgrade and recovery verification |
| `pairing-stage-port/declaration` | Family (`L1-CT` `torrent-core`): `PairingStageIdentifier` (`name()`: `q17g`), `Q17g` commit-then-reveal, SAS confirmation, and hedged `ML-KEM` `0x0042`/`0x0051` session form descriptors (zero `reconcile`, zero `port_substitute`) | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IW-05, XA-02, X33 declared in-process `Q17g` reader-pairing forms |
| `pairing-stage-port/error` | Family (`L1-CT` `torrent-core`): `PairingStageDisposition`, `PairingStageRefusalDetail`, and thread-safe `PairingStageError` returning unconsumed single-use pairing inputs | `pairing-stage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IW-05, XA-02, XA-04, X33 pairing failure and SAS mismatch dispositions |
| `pairing-stage-port/port` | Family (`L1-CT` `torrent-core`): `dyn`-compatible `Send`-future `IPairingStagePort` executing `Q17g` `0x0042`/`0x0051` reader pairing with immediate `dk_pair` and coin `m` erasure | `pairing-stage-port/declaration`, `pairing-stage-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IW-05, XA-02, X33 dynamically dispatchable `Q17g` pairing stage port |
| `pairing-stage-port/acceptance` | Family (`L1-CT` `torrent-core`): pairing-stage cipher-suite, local-presence, and single-use form acceptance function | `pairing-stage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, IW-05, XA-02, X33 pre-run and receipt pairing form check |
| `pairing-stage-port/call` | Family (`L1-CT` `torrent-core`): single `pairing-stage-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `pairing-stage-port/declaration`, `pairing-stage-port/error`, `pairing-stage-port/port`, `pairing-stage-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IW-05, XA-02, X33 sole `Q17g` reader-pairing stage entrypoint |
| `wallet-port/declaration` | Family (`L1-CT` `torrent-core`): `WalletIdentifier` (`name()`: `eip1193`, `walletconnect`), Stage-1 `Base` EIP-712 & Stage-2 external `L1-TC` `TorrentChain` (`Chain_PQ`) `CAIP-2` `chainpq:<chain_id>` `ct_signIntent` (`BS32`) signing-only forms, member declaration, and `fuzz/fuzz_targets/declaration.rs` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IW-07, BS32 declared signing-only external wallet forms |
| `wallet-port/error` | Family (`L1-CT` `torrent-core`): `WalletDisposition`, `WalletRefusalDetail`, and thread-safe `WalletError` | `wallet-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IW-07, XA-04, BS32 external wallet refusal fidelity |
| `wallet-port/port` | Family (`L1-CT` `torrent-core`): `dyn`-compatible `Send`-future `IWalletPort` requesting external intent signatures only (never holding envelope or issuance secrets) | `wallet-port/declaration`, `wallet-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IW-07, BS32 dynamically dispatchable signing-only wallet port |
| `wallet-port/acceptance` | Family (`L1-CT` `torrent-core`): wallet chain-namespace, signing-scheme, and intent-form acceptance function | `wallet-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, IW-07, BS32 pre-run and receipt wallet form check |
| `wallet-port/call` | Family (`L1-CT` `torrent-core`): single `wallet-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `wallet-port/declaration`, `wallet-port/error`, `wallet-port/port`, `wallet-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IW-07, BS32 sole external wallet entrypoint |
| `wallet-port/port_substitute` | Family (`L1-CT` `torrent-core`, `test-support`): stateful in-memory `IWalletPort` substitute simulating user rejection, chain mismatch, and signed intents plus port-contract runner | `wallet-port/declaration`, `wallet-port/error`, `wallet-port/port`, `wallet-port/acceptance`, `wallet-port/call`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IW-07, BS32 deterministic wallet signing and refusal verification |
| `identity-port/declaration` | Family (`L1-CT` `torrent-core`): `IdentityIdentifier` (`name()`: `publisher_authority`, `escrow`), `W3C CID v1.0` `RFC 9964` `AKP` (`priv` forbidden) & `ChainTorrentModuleLweEnvelopeKey2026` JCS `bytes64` DID forms, member declaration, and `fuzz/fuzz_targets/declaration.rs` (zero `reconcile`, zero `port_substitute`) | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IW-01, IW-03, PC-01, PC-02, S42 declared identity and DID anchor forms |
| `identity-port/error` | Family (`L1-CT` `torrent-core`): `IdentityDisposition`, `IdentityRefusalDetail`, and thread-safe `IdentityError` | `identity-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IW-01, IW-03, PC-01, PC-02, XA-04, S42 identity and DID refusal fidelity |
| `identity-port/port` | Family (`L1-CT` `torrent-core`): `dyn`-compatible `Send`-future `IIdentityPort` for publisher authority binding, zero-maintainer escrow identity, and `bytes64` DID anchor construction/verification | `identity-port/declaration`, `identity-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IW-01, IW-03, PC-01, PC-02, S42 dynamically dispatchable identity port |
| `identity-port/acceptance` | Family (`L1-CT` `torrent-core`): identity authority-mode, key-commitment (`L0` `ct-crypto-merkle` `CT-KEY-COMMIT-V1`), and DID-anchor form acceptance function | `identity-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, IW-01, IW-03, PC-01, PC-02, S42 pre-run and receipt identity form check |
| `identity-port/call` | Family (`L1-CT` `torrent-core`): single `identity-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `identity-port/declaration`, `identity-port/error`, `identity-port/port`, `identity-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IW-01, IW-03, PC-01, PC-02, S42 sole identity and DID anchor entrypoint |

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_bw["boundary-wrappers (L0 ct-boundary-wrappers)"]
        u_pp["protocol-products (L0 ct-core-types, ct-chain-boundary & L1-CT chaintorrent-products)"]
        u_ids["idempotency-store-port (L1-CT)"]
    end

    subgraph custody_id_ports["Custody, Q17g Pairing Stage, Wallet & Identity Family Ports (source-unit)"]
        direction TB
        cu_d["custody-port/declaration"] --> cu_e["custody-port/error"] --> cu_p["custody-port/port"] --> cu_c["custody-port/call"] --> cu_s["custody-port/port_substitute"]
        cu_d --> cu_a["custody-port/acceptance"] --> cu_c
        cu_p --> cu_r["custody-port/reconcile"] --> cu_s
        cu_a --> cu_r

        pr_d["pairing-stage-port/declaration"] --> pr_e["pairing-stage-port/error"] --> pr_p["pairing-stage-port/port"] --> pr_c["pairing-stage-port/call"]
        pr_d --> pr_a["pairing-stage-port/acceptance"] --> pr_c

        wl_d["wallet-port/declaration"] --> wl_e["wallet-port/error"] --> wl_p["wallet-port/port"] --> wl_c["wallet-port/call"] --> wl_s["wallet-port/port_substitute"]
        wl_d --> wl_a["wallet-port/acceptance"] --> wl_c

        id_d["identity-port/declaration"] --> id_e["identity-port/error"] --> id_p["identity-port/port"] --> id_c["identity-port/call"]
        id_d --> id_a["identity-port/acceptance"] --> id_c
    end

    u_bw --> custody_id_ports
    u_pp --> custody_id_ports
    u_ids --> cu_r

    subgraph downstream["Downstream Peer Consumers"]
        d_cciss["core-custody-identity-and-sponsored-submission-adapters.md"]
        d_oirsc["onboarding-identity-and-resolution-stage-concretes.md"]
        d_hcad["host-custody-and-submission-adapters.md"]
        d_wf["workflows-and-composition.md"]
        d_shells["shells-services-and-release.md"]
    end

    custody_id_ports --> d_cciss
    custody_id_ports --> d_oirsc
    custody_id_ports --> d_hcad
    custody_id_ports --> d_wf
    custody_id_ports --> d_shells
```

---

## Outbound Peer Connections

### Export: custody-and-identity-ports
- **Producers:** `custody-port/{declaration,error,port,acceptance,call,reconcile,port_substitute}`, `pairing-stage-port/{declaration,error,port,acceptance,call}`, `wallet-port/{declaration,error,port,acceptance,call,port_substitute}`, `identity-port/{declaration,error,port,acceptance,call}`
- **Downstream consumers:**
  - [core-custody-identity-and-sponsored-submission-adapters.md — Import: custody-and-identity-ports](./core-custody-identity-and-sponsored-submission-adapters.md#import-custody-and-identity-ports)
  - [onboarding-identity-and-resolution-stage-concretes.md — Import: custody-and-identity-ports](./onboarding-identity-and-resolution-stage-concretes.md#import-custody-and-identity-ports)
  - [host-custody-and-submission-adapters.md — Import: custody-and-identity-ports](./host-custody-and-submission-adapters.md#import-custody-and-identity-ports)
  - [workflows-and-composition.md — Import: custody-and-identity-ports](./workflows-and-composition.md#import-custody-and-identity-ports)
  - [shells-services-and-release.md — Import: custody-and-identity-ports](./shells-services-and-release.md#import-custody-and-identity-ports)

---

## Threshold Splits

- **Folder split threshold:** All units in this subgroup (`23` internal nodes) are mapped at `<package>/<folder>` source-unit resolution; any folder whose responsibility grows beyond one primary function or `< 600` lines per file splits into two flat child node folders ([standalone-signature.md](../../agents/standards/code/composition/standalone-signature.md), [file-length.md](../../agents/process/proof/file-length.md)).
- **Subgroup split threshold & cut seams ([./README.md](./README.md)):** Whenever additions push this file past `~450` lines or `~40` internal Mermaid nodes / `~100` directed edges, split along the independent package seam into `custody-and-pairing-ports.md` (`custody-port`, `pairing-stage-port`) and `wallet-and-identity-ports.md` (`wallet-port`, `identity-port`).
