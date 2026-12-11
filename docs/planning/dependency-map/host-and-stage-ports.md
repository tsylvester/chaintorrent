# Dependency Subgroup: Payload Cipher, Host, Custody, Settlement & Stage Family Ports

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Payload cipher (`cipher-port`) and header-sidecar transform (`sidecar-stage-port`) family port packages mapped at flat `<package>/<folder>` **source-unit** resolution, followed by **family-port package clusters** for local host/IPC/installer ports, CAS/package-host/ingest ports, custody/wallet/identity/payment/submission/claim ports, and application plan-stage transform ports (each awaiting `refine` expansion into flat leaf-to-entry node folders). Contains zero concrete or adapter packages and zero telemetry adapter wrappers.

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers)
- **Consumed by:** All family port packages in this subgroup

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products)
- **Consumed by:** All family port packages in this subgroup

### Import: idempotency-store-port
- **Upstream source:** [process-and-custody-ports.md — Export: idempotency-store-port](./process-and-custody-ports.md#export-idempotency-store-port)
- **Consumed by:** Irreversible family port `reconcile` surfaces (`lifecycle-port`, `redirect-port`, `cas-port`, `custody-port`, `payment-port`, `submission-port`, `identity-stage-port`, `first-finder-stage-port`, `delivery-stage-port`, `resolution-stage-port`, `install-stage-port`, `publish-stage-port`, `claim-stage-port`)

### Import: hashing-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: hashing-port](./cryptographic-delivery-families.md#export-hashing-port)
- **Consumed by:** `sidecar-stage-port/derivation_context`

---

## Components

| Source unit / Family-port cluster | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `cipher-port/declaration` | Family: `CipherIdentifier` (`name()`: `aes_256_ctr`), `64`-bit IV ‖ `64`-bit block-counter layout, `2^68` addressable-byte bounds, and member declaration | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-01 declared payload-cipher counter layout and extent bounds |
| `cipher-port/error` | Family: `CipherDisposition`, `CipherRefusalDetail`, and `CipherError` returning unconsumed single-use piece-group key wrappers on refusal | `cipher-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-01, CR-07 single-use piece-group key recovery on pre-effect refusal |
| `cipher-port/port` | Family: `dyn`-compatible `ICipherPort` encrypting/decrypting aligned piece-group slices | `cipher-port/declaration`, `cipher-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-01 dynamically dispatchable payload cipher port |
| `cipher-port/acceptance` | Family: cipher geometry-alignment and key-form acceptance function | `cipher-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, CR-01 fold and receipt cipher form check |
| `cipher-port/call` | Family: single `cipher-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `cipher-port/declaration`, `cipher-port/error`, `cipher-port/port`, `cipher-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-01 sole payload cipher entrypoint |
| `sidecar-stage-port/derivation_context` | Family: `DerivationContext` over 64-byte root, `bytes64` deployment/suite/parameter-set ids, `GroupIndex`, and `PieceGeometry` enforcing nonce-invariant uniqueness | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [hashing-port](#import-hashing-port) | CR-05, CR-11 domain-separated derivation context preventing `(IV, counter)` reuse |
| `sidecar-stage-port/declaration` | Family: `SidecarStageIdentifier` (`name()`), per-live-set sidecar wrap/unwrap/build/validate product form descriptors, and member declaration | `sidecar-stage-port/derivation_context`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-06, CR-11, EC-01 declared header-sidecar and validation-order forms |
| `sidecar-stage-port/error` | Family: `SidecarStageDisposition`, `SidecarStageRefusalDetail`, and `SidecarStageError` with single-use key recovery | `sidecar-stage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-06, EC-01 pre-decapsulation manifest and sidecar refusal dispositions |
| `sidecar-stage-port/port` | Family: `dyn`-compatible `ISidecarStagePort` (piece-group key wrap/unwrap, per-set sidecar build, pre-decapsulation sidecar/manifest validation) | `sidecar-stage-port/derivation_context`, `sidecar-stage-port/declaration`, `sidecar-stage-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-06, CR-11, EC-01 dynamically dispatchable sidecar stage port |
| `sidecar-stage-port/acceptance` | Family: sidecar commitment-scheme, parameter-set liveness, and KDF form acceptance function | `sidecar-stage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, CR-06 fold and receipt sidecar form check |
| `sidecar-stage-port/call` | Family: single `sidecar-stage-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `sidecar-stage-port/derivation_context`, `sidecar-stage-port/declaration`, `sidecar-stage-port/error`, `sidecar-stage-port/port`, `sidecar-stage-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-06, CR-11 sole sidecar transform entrypoint |
| `platform-paths-port` (family-port cluster) | Family port package: OS store-root directory discovery port, declarations (`linux`, `macos`, `windows`), acceptance, call, and `port_substitute` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-03, SI-05 platform application-directory port contract |
| `ipc-port` (family-port cluster) | Family port package: local control-principal framing, `XA-02` interactive local-presence nonce confirmation port, declarations (`unix_socket`, `named_pipe`), acceptance, call, and `port_substitute` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | XA-01, XA-02, XA-09 least-privileged local IPC and presence-confirmation port |
| `lifecycle-port` (family-port cluster) | Family port package: single-instance lock and `compensable`/`resumable` OS service persistence port (`systemd`, `launchd`, `windows_service`, `scheduled_task`), `reconcile`, and `port_substitute` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | SI-06, IC-03 crash-safe OS service lifecycle and reconciliation port |
| `artifact-verifier-port` (family-port cluster) | Family port package: pre-execution native artifact signature verification port (`sigstore`, `authenticode`, `apple_notarization`), acceptance, call, and `port_substitute` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-04, IC-02, XA-08 signed-artifact verification port |
| `redirect-port` (family-port cluster) | Family port package: `compensable` package-manager registry redirect port (`npm`) declaring idempotent backup compensation and finalizer, `reconcile`, and `port_substitute` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | SI-07, IC-06 reversible package-manager redirect port |
| `cas-port` (family-port cluster) | Family port package: `compensable`/`resumable` `bytes64` `CT-MERKLE-512-4K-V1`-keyed plaintext tarball CAS port (pinning, quota, zero-symlink project extraction), `reconcile`, and `port_substitute` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | PR-04, PR-05, PR-06 verified atomic plaintext CAS port |
| `package-host-port` (family-port cluster) | Family port package: local npm registry protocol, evidence-checked `name@version` → `bytes64` `asset_root` alias resolution (`PR-02`), and packument synthesis port (`PR-09`) + `port_substitute` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | XA-01, PR-01, PR-02, PR-09 local registry serving and fail-closed alias port |
| `ingest-port` (family-port cluster) | Family port package: upstream tarball and `ECDSA P-256` release-attestation fetch port (`npm`, `LC08`, `S30`) + `port_substitute` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | FF-01, LC08 upstream ingest and attestation intake port |
| `custody-port` (family-port cluster) | Family port package: `root`-confined `holder_seed` custody, single-use issuance-secret custody (`R_Z` erased), and `Q17g` reader-pairing session port (`compensable`/`resumable`), `reconcile`, and `port_substitute` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | IW-02, IW-04, IW-05, X33 secret custody and `Q17g` pairing port |
| `wallet-port` (family-port cluster) | Family port package: external signing-only wallet port (`eip1193`, `walletconnect` across `Base` EIP-712, never holding envelope/issuance secrets) + `port_substitute` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IW-07 signing-only external wallet port |
| `identity-port` (family-port cluster) | Family port package: publisher/escrow identity and `W3C CID v1.0` `RFC 9964` `AKP` + `ChainTorrentModuleLweEnvelopeKey2026` JCS `bytes64` DID document anchor port + contract runners | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IW-01, IW-03, PC-01, PC-02, S42 identity and DID anchor port |
| `payment-port` (family-port cluster) | Family port package: `CAIP-19` `bytes64` `payment_asset_id` lock, release, and expiry-refund port (`native`, `contract_asset`; `compensable` lock / `terminal` release), `reconcile`, and `port_substitute` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | LC-05, LC-10, RO-02 payment-asset settlement port |
| `submission-port` (family-port cluster) | See [submission-port ownership](#submission-port-ownership) below | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | LC-13, RO-01, XA-11, X33 explicit-nonce signed-intent submission port |
| `publisher-proof-port` (family-port cluster) | Family port package: strength-ordered publisher-authority proof port (`provenance`, `maintainer_oauth`) + `port_substitute` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PC-01, PC-02, PC-03 publisher authority proof port |
| `claim-verifier-port` (family-port cluster) | Family port package: `CT-CLAIM-VOUCHER-V1` request/verification port (`ML-DSA-87` + `Base` dual-signature, explicit `VoucherNonce` `X33`, revocable `VerifierKeys`) + `port_substitute` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PC-03, PC-04, PC-06, PC-07, XA-11 claim-voucher port |
| `identity-stage-port` (family-port cluster) | Family port package: identity binding, `ML-DSA-87` `pq_key_commitment` rotation, `Q17g` pairing, device admission/revocation, and revoked-device local purge stage port + `reconcile` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | IW-01 to IW-07, EC-04, X33 identity lifecycle stage port |
| `first-finder-stage-port` (family-port cluster) | Family port package: foreground CAS serve + asynchronous KEM setup, `AES-256-CTR` encryption, race-safe escrow registration, seeding, and initial self-grant stage port (`compensable`/`terminal`/`resumable`) + `reconcile` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | FF-01 to FF-09 First Finder bootstrap stage port |
| `delivery-stage-port` (family-port cluster) | Family port package: mint delivery (`CD-01`), resale/grant transfer delivery (`CD-02`, `CD-05`, `CD-08`), archive pickup (`CD-04`), quorum attempt authorization (`XA-06`), decrypt, and `HARD` zeroization (`EC-08`) stage port + `reconcile` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | CD-01 to CD-06, CD-08, EC-01 to EC-08 delivery and attempt stage port |
| `resolution-stage-port` (family-port cluster) | Family port package: `SI-20` zero-chain-footprint cache-only stage vs hedged CAS → held-credential ciphertext → swarm → upstream ingest → bounded grant-wait resolution, durable batched grant-request & background prefetch (`compensable`/`resumable`), and independence-health stage port + `reconcile` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | PR-03, PR-06 to PR-12, SI-13, SI-20, XA-03 resolution and health stage port |
| `install-stage-port` (family-port cluster) | Family port package: `compensable` clean-machine installation, repair, signed update, reversible redirect, and state-preserving uninstall saga stage port + `reconcile` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | SI-01 to SI-20, IC-01 to IC-08 installation coordinator stage port |
| `publish-stage-port` (family-port cluster) | Family port package: explicit publisher `KMAC256` hierarchy, mandatory `LI-01` `ContentTermsProduct` enforcement, `$0.00` public-plaintext `Base` guard (`LC-03`), and swarm-native dependency-closure stage port + `reconcile` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | PC-01 to PC-03, LC-03, LI-01, FF-09 explicit publisher stage port |
| `claim-stage-port` (family-port cluster) | Family port package: First-Finder-independent `CT-CLAIM-VOUCHER-V1` escrow claim, claimant parameter-set registration, sidecar addition without re-encryption, and voluntary migration stage port + `reconcile` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | PC-03 to PC-07, CD-06, LC-09, X33 escrow claim stage port |

#### submission-port ownership

- Declares `SubmissionIdentifier` (`name()`: `self_funded`, `paymaster`, `relayer`), explicit monotonic `IntentNonce` deduplication identity (`X33`, never signature bytes), fencing-token lease custody over single-use signed-intent inputs, data-only settlement outcome records, declared finality modes (`compensable` provisional locks/requests, `terminal` on-chain settlement commit, `resumable` idempotent post-commit receipt confirmation), `reconcile` entrypoint querying chain state after lease lapse, and stateful `port_substitute` behind `test-support`.

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_bw["boundary-wrappers"]
        u_pp["protocol-products"]
        u_ids["idempotency-store-port"]
        u_hash["hashing-port"]
    end

    subgraph cipher_sidecar["cipher-port & sidecar-stage-port (source-unit)"]
        direction TB
        cp_d["cipher-port/declaration"] --> cp_e["cipher-port/error"] --> cp_p["cipher-port/port"] --> cp_c["cipher-port/call"]
        cp_d --> cp_a["cipher-port/acceptance"] --> cp_c

        sc_ctx["sidecar-stage-port/derivation_context"] --> sc_d["sidecar-stage-port/declaration"] --> sc_e["sidecar-stage-port/error"] --> sc_p["sidecar-stage-port/port"] --> sc_c["sidecar-stage-port/call"]
        sc_d --> sc_a["sidecar-stage-port/acceptance"] --> sc_c
    end

    subgraph host_pkg_ports["Host, CAS, Custody & Settlement Family-Port Clusters"]
        direction TB
        hp_paths["platform-paths-port"]
        hp_ipc["ipc-port"]
        hp_life["lifecycle-port"]
        hp_art["artifact-verifier-port"]
        hp_red["redirect-port"]
        hp_cas["cas-port"]
        hp_pkg["package-host-port"]
        hp_ing["ingest-port"]
        hp_cust["custody-port"]
        hp_wal["wallet-port"]
        hp_id["identity-port"]
        hp_pay["payment-port"]
        hp_sub["submission-port"]
        hp_pubp["publisher-proof-port"]
        hp_clm["claim-verifier-port"]
    end

    subgraph stage_ports["Application Plan-Stage Family-Port Clusters"]
        direction TB
        sp_id["identity-stage-port"]
        sp_ff["first-finder-stage-port"]
        sp_del["delivery-stage-port"]
        sp_res["resolution-stage-port"]
        sp_inst["install-stage-port"]
        sp_pub["publish-stage-port"]
        sp_clm["claim-stage-port"]
    end

    u_bw --> cipher_sidecar
    u_pp --> cipher_sidecar
    u_hash --> sc_ctx
    u_bw --> host_pkg_ports
    u_pp --> host_pkg_ports
    u_ids --> host_pkg_ports
    u_bw --> stage_ports
    u_pp --> stage_ports
    u_ids --> stage_ports

    subgraph downstream["Downstream Peer Consumers"]
        d_cconc["cryptographic-and-process-concretes.md"]
        d_hcad["host-custody-and-submission-adapters.md"]
        d_wf["workflows-and-composition.md"]
        d_shells["shells-services-and-release.md"]
    end

    cp_c --> d_cconc
    cp_c --> d_hcad
    sc_c --> d_hcad
    host_pkg_ports --> d_hcad
    stage_ports --> d_hcad
    cp_c --> d_wf
    sc_c --> d_wf
    host_pkg_ports --> d_wf
    stage_ports --> d_wf
    cp_c --> d_shells
    sc_c --> d_shells
    host_pkg_ports --> d_shells
    stage_ports --> d_shells
```

---

## Outbound Peer Connections

### Export: cipher-port
- **Producers:** `cipher-port/declaration`, `cipher-port/error`, `cipher-port/port`, `cipher-port/acceptance`, `cipher-port/call`
- **Downstream consumers:**
  - [cryptographic-and-process-concretes.md — Import: cipher-port](./cryptographic-and-process-concretes.md#import-cipher-port)
  - [host-custody-and-submission-adapters.md — Import: cipher-port](./host-custody-and-submission-adapters.md#import-cipher-port)
  - [workflows-and-composition.md — Import: cipher-port](./workflows-and-composition.md#import-cipher-port)
  - [shells-services-and-release.md — Import: cipher-port](./shells-services-and-release.md#import-cipher-port)

### Export: sidecar-stage-port
- **Producers:** `sidecar-stage-port/derivation_context`, `sidecar-stage-port/declaration`, `sidecar-stage-port/error`, `sidecar-stage-port/port`, `sidecar-stage-port/acceptance`, `sidecar-stage-port/call`
- **Downstream consumers:**
  - [host-custody-and-submission-adapters.md — Import: sidecar-stage-port](./host-custody-and-submission-adapters.md#import-sidecar-stage-port)
  - [workflows-and-composition.md — Import: sidecar-stage-port](./workflows-and-composition.md#import-sidecar-stage-port)
  - [shells-services-and-release.md — Import: sidecar-stage-port](./shells-services-and-release.md#import-sidecar-stage-port)

### Export: host-and-ipc-ports
- **Producers:** `platform-paths-port`, `ipc-port`, `lifecycle-port`, `artifact-verifier-port`, `redirect-port`
- **Downstream consumers:**
  - [host-custody-and-submission-adapters.md — Import: host-and-ipc-ports](./host-custody-and-submission-adapters.md#import-host-and-ipc-ports)
  - [workflows-and-composition.md — Import: host-and-ipc-ports](./workflows-and-composition.md#import-host-and-ipc-ports)
  - [shells-services-and-release.md — Import: host-and-ipc-ports](./shells-services-and-release.md#import-host-and-ipc-ports)

### Export: cas-package-and-ingest-ports
- **Producers:** `cas-port`, `package-host-port`, `ingest-port`
- **Downstream consumers:**
  - [host-custody-and-submission-adapters.md — Import: cas-package-and-ingest-ports](./host-custody-and-submission-adapters.md#import-cas-package-and-ingest-ports)
  - [workflows-and-composition.md — Import: cas-package-and-ingest-ports](./workflows-and-composition.md#import-cas-package-and-ingest-ports)
  - [shells-services-and-release.md — Import: cas-package-and-ingest-ports](./shells-services-and-release.md#import-cas-package-and-ingest-ports)

### Export: custody-identity-and-settlement-ports
- **Producers:** `custody-port`, `wallet-port`, `identity-port`, `payment-port`, `submission-port`, `publisher-proof-port`, `claim-verifier-port`
- **Downstream consumers:**
  - [host-custody-and-submission-adapters.md — Import: custody-identity-and-settlement-ports](./host-custody-and-submission-adapters.md#import-custody-identity-and-settlement-ports)
  - [workflows-and-composition.md — Import: custody-identity-and-settlement-ports](./workflows-and-composition.md#import-custody-identity-and-settlement-ports)
  - [shells-services-and-release.md — Import: custody-identity-and-settlement-ports](./shells-services-and-release.md#import-custody-identity-and-settlement-ports)

### Export: application-stage-ports
- **Producers:** `identity-stage-port`, `first-finder-stage-port`, `delivery-stage-port`, `resolution-stage-port`, `install-stage-port`, `publish-stage-port`, `claim-stage-port`
- **Downstream consumers:**
  - [host-custody-and-submission-adapters.md — Import: application-stage-ports](./host-custody-and-submission-adapters.md#import-application-stage-ports)
  - [workflows-and-composition.md — Import: application-stage-ports](./workflows-and-composition.md#import-application-stage-ports)
  - [shells-services-and-release.md — Import: application-stage-ports](./shells-services-and-release.md#import-application-stage-ports)
