# Dependency Subgroup: Payload Cipher, Host, Custody, Settlement & Stage Family Ports

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Checked-overflow payload cipher (`cipher-port`) and separated cohesive non-irreversible header-sidecar (`sidecar-stage-port`, no `reconcile`) family port packages mapped at flat `<package>/<folder>` **source-unit** resolution.
Followed by **family-port package clusters** covering the remaining six of all thirteen injected OS/process/platform-boundary ports (`platform-paths-port`, `ipc-port`, `lifecycle-port`, `credential-store-port`, `firewall-port`, `artifact-verifier-port`), `redirect-port`, CAS/package-host/ingest ports, separated `custody-port` (`+ reconcile`) vs cohesive non-irreversible `pairing-stage-port` (no `reconcile`), wallet/identity/payment/submission/claim ports, and separated non-irreversible read-path `consumption-stage-port` (no `reconcile`) vs write-path irreversible application plan-stage ports (awaiting `refine`, with zero concrete/adapter packages).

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
- **Consumed by:** Irreversible family port `reconcile` surfaces (`lifecycle-port`, `credential-store-port`, `firewall-port`, `redirect-port`, `cas-port`, `custody-port`, `payment-port`, `submission-port`, `delivery-stage-port`, `identity-stage-port`, `first-finder-stage-port`, `resolution-stage-port`, `install-stage-port`, `publish-stage-port`, `claim-stage-port`; non-irreversible `pairing-stage-port`, `sidecar-stage-port`, and `consumption-stage-port` declare zero `reconcile`)

### Import: hashing-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: hashing-port](./cryptographic-delivery-families.md#export-hashing-port)
- **Consumed by:** `sidecar-stage-port/derivation_context`

---

## Components

| Source unit / Family-port cluster | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `cipher-port/declaration` | Family: `CipherIdentifier` (`name()`: `aes_256_ctr`), `64`-bit IV ‖ `64`-bit checked-overflow block-counter layout, `2^68` addressable-byte bounds, and member declaration | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-01 declared checked-overflow payload-cipher counter layout and extent bounds |
| `cipher-port/error` | Family: `CipherDisposition`, `CipherRefusalDetail`, and `CipherError` returning unconsumed single-use piece-group key wrappers on refusal | `cipher-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-01, CR-07 single-use piece-group key recovery on pre-effect refusal |
| `cipher-port/port` | Family: `dyn`-compatible `ICipherPort` encrypting/decrypting aligned piece-group slices under checked counter overflow | `cipher-port/declaration`, `cipher-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-01 dynamically dispatchable payload cipher port |
| `cipher-port/acceptance` | Family: cipher geometry-alignment and key-form acceptance function | `cipher-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, CR-01 fold and receipt cipher form check |
| `cipher-port/call` | Family: single `cipher-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `cipher-port/declaration`, `cipher-port/error`, `cipher-port/port`, `cipher-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-01 sole payload cipher entrypoint |
| `sidecar-stage-port/derivation_context` | Family: `DerivationContext` over 64-byte root, registry-assigned `bytes64` `deployment_id` (`FF-04`)/suite/parameter-set ids, `GroupIndex`, and `PieceGeometry` enforcing nonce-invariant uniqueness | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [hashing-port](#import-hashing-port) | CR-05, CR-11, FF-04 domain-separated derivation context preventing `(IV, counter)` reuse |
| `sidecar-stage-port/declaration` | Family: `SidecarStageIdentifier` (`name()`), per-live-set sidecar wrap/unwrap/build/validate product form descriptors, and member declaration | `sidecar-stage-port/derivation_context`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-06, CR-11, EC-01 declared header-sidecar and validation-order forms |
| `sidecar-stage-port/error` | Family: `SidecarStageDisposition`, `SidecarStageRefusalDetail`, and `SidecarStageError` with single-use key recovery | `sidecar-stage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-06, EC-01 pre-decapsulation manifest and sidecar refusal dispositions |
| `sidecar-stage-port/port` | Family: `dyn`-compatible `ISidecarStagePort` (piece-group key wrap/unwrap, per-set sidecar build, pre-decapsulation sidecar/manifest validation) | `sidecar-stage-port/derivation_context`, `sidecar-stage-port/declaration`, `sidecar-stage-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-06, CR-11, EC-01 dynamically dispatchable sidecar stage port |
| `sidecar-stage-port/acceptance` | Family: sidecar commitment-scheme, parameter-set liveness, and KDF form acceptance function | `sidecar-stage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, CR-06 fold and receipt sidecar form check |
| `sidecar-stage-port/call` | Family: single `sidecar-stage-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `sidecar-stage-port/derivation_context`, `sidecar-stage-port/declaration`, `sidecar-stage-port/error`, `sidecar-stage-port/port`, `sidecar-stage-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-06, CR-11 sole sidecar transform entrypoint |
| `platform-paths-port` (family-port cluster) | Family port package: OS store-root directory discovery port across all 6 `ST-02` store roots (`linux`, `macos`, `windows`), acceptance, call, and `port_substitute` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-03, SI-05, ST-02 platform application-directory port contract |
| `ipc-port` (family-port cluster) | Family port package: local control-principal framing, `XA-02` interactive local-presence nonce confirmation port, declarations (`unix_socket`, `named_pipe`), acceptance, call, and `port_substitute` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | XA-01, XA-02, XA-09 least-privileged local IPC and presence-confirmation port |
| `lifecycle-port` (family-port cluster) | Family port package: single-instance lock and `compensable`/`resumable` OS service persistence port (`systemd`, `launchd`, `windows_service`, `scheduled_task`), `reconcile`, and `port_substitute` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | SI-06, IC-03 crash-safe OS service lifecycle and reconciliation port |
| `credential-store-port` (family-port cluster) | Family port package: holder-scoped OS native keystore wrapping-key port (`macos_keychain`, `windows_dpapi`, `linux_secret_service`; `compensable`/`resumable`), `reconcile`, and `port_substitute` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | IW-04, CR-07 OS native keystore wrapping-key port contract |
| `firewall-port` (family-port cluster) | Family port package: consented `compensable`/`resumable` host firewall rule port (`windows`, `macos`, `linux`), `reconcile`, and `port_substitute` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | SI-19, ST-06 consented reversible host firewall port contract |
| `artifact-verifier-port` (family-port cluster) | Family port package: pre-execution native artifact signature verification port (`sigstore`, `authenticode`, `apple_notarization`), acceptance, call, and `port_substitute` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-04, IC-02, XA-08, S30 signed-artifact verification port |
| `redirect-port` (family-port cluster) | Family port package: `compensable` package-manager registry redirect port (`npm`) declaring idempotent backup compensation and finalizer, `reconcile`, and `port_substitute` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | SI-07, IC-06 reversible package-manager redirect port |
| `cas-port` (family-port cluster) | Family port package: `compensable`/`resumable` `bytes64` `CT-MERKLE-512-4K-V1`-keyed plaintext tarball CAS port (pinning, quota, zero-symlink project extraction), `reconcile`, and `port_substitute` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | PR-04, PR-05, PR-06 verified atomic plaintext CAS port |
| `package-host-port` (family-port cluster) | Family port package: local npm registry protocol, evidence-checked `name@version` → `bytes64` `asset_root` alias resolution (`PR-02`), and packument synthesis port (`PR-09`) + `port_substitute` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | XA-01, PR-01, PR-02, PR-09 local registry serving and fail-closed alias port |
| `ingest-port` (family-port cluster) | Family port package: upstream tarball and `ECDSA P-256` release-attestation fetch port (`npm`, `LC08`, `S30`) + `port_substitute` | `package-host-port`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | FF-01, PC-02, LC08 upstream ingest and attestation intake port |
| `custody-port` (family-port cluster) | Family port package: `root`-confined `holder_seed` custody, single-use issuance-secret custody (`R_Z` erased), lease-fenced `IW-04` held-envelope upgrade check, and `IW-05` fresh-profile `root` recovery port (`compensable`/`resumable`), `reconcile`, and `port_substitute` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | IW-02, IW-04, IW-05, CR-07 persistent secret custody and upgrade port |
| `pairing-stage-port` (family-port cluster) | Family port package: separated cohesive non-irreversible in-process `Q17g` `0x0042`/`0x0051` reader-pairing session stage port (zero `reconcile`, zero `port_substitute`) + producer/consumer contract runners | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IW-05, XA-02, X33 cohesive in-process `Q17g` reader-pairing stage port |
| `wallet-port` (family-port cluster) | Family port package: external signing-only wallet port (`eip1193`, `walletconnect` across `Base` EIP-712 & `Chain_PQ` `CAIP-2` `chainpq:<chain_id>` `ct_signIntent` `BS32`, never holding envelope/issuance secrets) + `port_substitute` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IW-07, BS32 signing-only external wallet port |
| `identity-port` (family-port cluster) | Family port package: publisher/escrow identity and `W3C CID v1.0` `RFC 9964` `AKP` + `ChainTorrentModuleLweEnvelopeKey2026` JCS `bytes64` DID document anchor port (zero `reconcile`, zero `port_substitute`) + contract runners | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IW-01, IW-03, PC-01, PC-02, S42 identity and DID anchor port |
| `payment-port` (family-port cluster) | Family port package: `CAIP-19` `bytes64` `payment_asset_id` (`BS28`) lock, release, and expiry-refund port (`native`, `contract_asset`; `compensable` lock / `terminal` release), `reconcile`, and `port_substitute` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | LC-05, LC-10, RO-02, BS28 payment-asset settlement port |
| `submission-port` (family-port cluster) | See [submission-port ownership](#submission-port-ownership) below | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | LC-13, LC07, RO-01, RO-02, XA-11, X33 explicit-nonce signed-intent submission port |
| `publisher-proof-port` (family-port cluster) | Family port package: strength-ordered publisher-authority proof port (`provenance`, `maintainer_oauth`) + `port_substitute` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PC-01, PC-02, PC-03 publisher authority proof port |
| `claim-verifier-port` (family-port cluster) | Family port package: `CT-CLAIM-VOUCHER-V1` request/verification port (`ML-DSA-87` + `Base` dual-signature, explicit `VoucherNonce` `X33`, revocable `VerifierKeys`) + `port_substitute` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PC-03, PC-04, PC-06, PC-07, XA-11 claim-voucher port |
| `consumption-stage-port` (family-port cluster) | Family port package: separated cohesive non-irreversible read-path 2-of-3 quorum per-attempt authorization, streaming decrypt, and `HARD`-tier zeroization stage port (zero `reconcile`, zero `port_substitute`) + contract runners | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | EC-03 to EC-08, CR-01, CR-04, CR-07, CR-08, XA-06, XA-10 read-path consumption stage port |
| `delivery-stage-port` (family-port cluster) | Family port package: write-path irreversible mint (`CD-01`), resale/grant transfer (`CD-02`, `CD-05`, `CD-08`), archive `E_n` pickup (`CD-04`), and claim-lineage (`CD-06`) delivery stage port + `reconcile` (zero `port_substitute`) | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | CD-01 to CD-06, CD-08 write-path irreversible delivery stage port |
| `identity-stage-port` (family-port cluster) | Family port package: identity binding, `ML-DSA-87` `pq_key_commitment` rotation, `Q17g` pairing coordination, device admission/revocation, and revoked-device local purge stage port + `reconcile` (zero `port_substitute`) | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | IW-01 to IW-07, EC-04, LC-13, X33 identity lifecycle stage port |
| `first-finder-stage-port` (family-port cluster) | Family port package: foreground CAS serve + asynchronous KEM setup, `FF-04` registry-assigned `deployment_id`, `AES-256-CTR` encryption (`k_j` zeroized), race-safe escrow registration, seeding, and initial self-grant stage port (`compensable`/`terminal`/`resumable`) + `reconcile` (zero `port_substitute`) | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | FF-01 to FF-09, CR-05 First Finder bootstrap stage port |
| `resolution-stage-port` (family-port cluster) | Family port package: `SI-20` zero-traffic `PCN-CACHE-ONLY-MODE` vs strict 5-stage hedged CAS → local ciphertext → swarm → upstream ingest → bounded grant-wait resolution (`PR-03`), durable batched grant-request (`LC-12`, `PR-10`), `SET_MATCH` prefetch (`PR-11`), and independence-health stage port + `reconcile` (zero `port_substitute`) | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | PR-03, PR-06 to PR-12, LC-12, SI-13, SI-20, XA-03 resolution and health stage port |
| `install-stage-port` (family-port cluster) | Family port package: `compensable` clean-machine installation, repair, signed update, reversible redirect, and state-preserving uninstall saga stage port + `reconcile` (zero `port_substitute`) | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | SI-01 to SI-20, IC-01 to IC-08 installation coordinator stage port |
| `publish-stage-port` (family-port cluster) | Family port package: explicit publisher `KMAC256` hierarchy, dynamic post-registration unbounded supply (`R10`), mandatory `LI-01` `ContentTermsProduct`, `$0.00` public-plaintext `Base` guard (`LC-03`) vs `Chain_PQ` catalogs, and dependency-closure stage port + `reconcile` (zero `port_substitute`) | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | PC-01 to PC-03, LC-03, LI-01, FF-09, R10 explicit publisher stage port |
| `claim-stage-port` (family-port cluster) | Family port package: First-Finder-independent `CT-CLAIM-VOUCHER-V1` escrow claim, claimant parameter-set registration, sidecar addition without re-encryption, and voluntary migration stage port + `reconcile` (zero `port_substitute`) | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | PC-03 to PC-07, CD-06, LC-09, X33 escrow claim stage port |

#### submission-port ownership

- Declares `SubmissionIdentifier` (`name()`: `self_funded`, `paymaster`, `relayer`, with zero separate `bundler` family `RO-01` and nonzero paid intents routed directly via `self_funded` `RO-02`), spanning Stage-1 `Base` `ERC-4337` and Stage-2 `Chain_PQ` native `LC07` `Sponsorship Envelope`s & `QuotaAllowance`s.
- Enforces explicit monotonic `IntentNonce` deduplication identity (`X33`, never signature bytes), fencing-token lease custody over single-use signed-intent inputs, additive-versioned data-only settlement outcome records, declared finality modes (`compensable` provisional locks/requests, `terminal` on-chain settlement commit, `resumable` idempotent post-commit receipt confirmation), `reconcile` entrypoint querying chain state after lease lapse, and stateful `port_substitute` behind `test-support`.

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

    subgraph host_pkg_ports["Host, OS Keystore/Firewall, CAS, Custody/Pairing & Settlement Family-Port Clusters"]
        direction TB
        hp_paths["platform-paths-port"]
        hp_ipc["ipc-port"]
        hp_life["lifecycle-port"]
        hp_cred["credential-store-port"]
        hp_fw["firewall-port"]
        hp_art["artifact-verifier-port"]
        hp_red["redirect-port"]
        hp_cas["cas-port"]
        hp_pkg["package-host-port"] --> hp_ing["ingest-port"]
        hp_cust["custody-port"]
        hp_pair["pairing-stage-port"]
        hp_wal["wallet-port"]
        hp_id["identity-port"]
        hp_pay["payment-port"]
        hp_sub["submission-port"]
        hp_pubp["publisher-proof-port"]
        hp_clm["claim-verifier-port"]
    end

    subgraph stage_ports["Consumption & Write-Path Application Plan-Stage Family-Port Clusters"]
        direction TB
        sp_cons["consumption-stage-port"]
        sp_del["delivery-stage-port"]
        sp_id["identity-stage-port"]
        sp_ff["first-finder-stage-port"]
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
- **Producers:** `platform-paths-port`, `ipc-port`, `lifecycle-port`, `credential-store-port`, `firewall-port`, `artifact-verifier-port`, `redirect-port`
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
- **Producers:** `custody-port`, `pairing-stage-port`, `wallet-port`, `identity-port`, `payment-port`, `submission-port`, `publisher-proof-port`, `claim-verifier-port`
- **Downstream consumers:**
  - [host-custody-and-submission-adapters.md — Import: custody-identity-and-settlement-ports](./host-custody-and-submission-adapters.md#import-custody-identity-and-settlement-ports)
  - [workflows-and-composition.md — Import: custody-identity-and-settlement-ports](./workflows-and-composition.md#import-custody-identity-and-settlement-ports)
  - [shells-services-and-release.md — Import: custody-identity-and-settlement-ports](./shells-services-and-release.md#import-custody-identity-and-settlement-ports)

### Export: application-stage-ports
- **Producers:** `consumption-stage-port`, `delivery-stage-port`, `identity-stage-port`, `first-finder-stage-port`, `resolution-stage-port`, `install-stage-port`, `publish-stage-port`, `claim-stage-port`
- **Downstream consumers:**
  - [host-custody-and-submission-adapters.md — Import: application-stage-ports](./host-custody-and-submission-adapters.md#import-application-stage-ports)
  - [workflows-and-composition.md — Import: application-stage-ports](./workflows-and-composition.md#import-application-stage-ports)
  - [shells-services-and-release.md — Import: application-stage-ports](./shells-services-and-release.md#import-application-stage-ports)

---

## Threshold Splits

- **Cluster split threshold:** Under `refine`, each family-port cluster expands in place into flat leaf-to-entry `<package>/<folder>` source-unit rows (`declaration` → `error` → `port` → `acceptance` → `call` → `reconcile` where irreversible → `port_substitute` on OS/outside-service boundaries; one primary function per folder and `< 600` lines per file per [standalone-signature.md](../../agents/standards/code/composition/standalone-signature.md) and [file-length.md](../../agents/process/proof/file-length.md)).
- **Subgroup split threshold & cut seams ([./README.md](./README.md)):** Whenever `refine` pushes this file past `~450` lines or `~40` internal Mermaid nodes / `~100` directed edges, split along atomic package seams into `host-ipc-and-package-ports.md` (`cipher-port`, `platform-paths-port`, `ipc-port`, `lifecycle-port`, `credential-store-port`, `firewall-port`, `artifact-verifier-port`, `redirect-port`, `cas-port`, `package-host-port`, `ingest-port`), `custody-identity-and-settlement-ports.md` (`custody-port`, `pairing-stage-port`, `wallet-port`, `identity-port`, `payment-port`, `submission-port`, `publisher-proof-port`, `claim-verifier-port`), and `application-stage-ports.md` (`sidecar-stage-port`, `consumption-stage-port`, `{delivery,identity,first-finder,resolution,install,publish,claim}-stage-port`).
