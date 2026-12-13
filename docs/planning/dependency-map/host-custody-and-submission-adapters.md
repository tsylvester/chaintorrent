# Dependency Subgroup: Chain, Host, Custody, Settlement & Application-Stage Adapters and Concretes

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Adapter and concrete packages implementing `chain-port` (privately owning the EVM Solidity contract counterpart suite on `Base`), `sidecar-stage-port` (with deterministic `criterion` `bench.rs` microbenchmark), and the host, CAS/package-host/ingest, custody/wallet/identity, payment/submission, publisher-proof/claim-verifier, and application plan-stage family ports of [host-and-stage-ports.md](./host-and-stage-ports.md), with zero telemetry adapter wrappers. `adapter-chain-base` and `concrete-sidecar-stage` are mapped at flat `<package>/<folder>` **source-unit** resolution; remaining host, custody, settlement, and stage implementations are mapped as **concrete/adapter package clusters** awaiting `refine`. Every package depends strictly inward on upstream ports and products and is consumed **only** by composition-root packages.

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers)
- **Consumed by:** All adapter and concrete packages in this subgroup

### Import: canonical-codec
- **Upstream source:** [foundation-and-core-primitives.md — Export: canonical-codec](./foundation-and-core-primitives.md#export-canonical-codec)
- **Consumed by:** `adapter-chain-base`, `adapter-ipc-*`, `adapter-submission-*`, `adapter-claim-verifier-attestor`

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products)
- **Consumed by:** All adapter and concrete packages in this subgroup

### Import: pairing-capability
- **Upstream source:** [foundation-and-core-primitives.md — Export: pairing-capability](./foundation-and-core-primitives.md#export-pairing-capability)
- **Consumed by:** `adapter-chain-base` (EVM pairing precompile encodings only)

### Import: entropy-port
- **Upstream source:** [process-and-custody-ports.md — Export: entropy-port](./process-and-custody-ports.md#export-entropy-port)
- **Consumed by:** `adapter-ipc-*`, `concrete-custody-q17g-pairing`, `concrete-identity-stage`, `concrete-first-finder-stage`, `concrete-delivery-mint-transfer`, `concrete-install-stage`, `concrete-claim-stage`

### Import: clock-port
- **Upstream source:** [process-and-custody-ports.md — Export: clock-port](./process-and-custody-ports.md#export-clock-port)
- **Consumed by:** `adapter-chain-base`, `adapter-submission-*`, `adapter-claim-verifier-attestor`, `concrete-delivery-attempt-decrypt`, `concrete-resolution-stage`

### Import: filesystem-port
- **Upstream source:** [process-and-custody-ports.md — Export: filesystem-port](./process-and-custody-ports.md#export-filesystem-port)
- **Consumed by:** `adapter-cas-filesystem`, `adapter-redirect-npm`, `adapter-lifecycle-*`, `concrete-install-stage`

### Import: idempotency-store-port
- **Upstream source:** [process-and-custody-ports.md — Export: idempotency-store-port](./process-and-custody-ports.md#export-idempotency-store-port)
- **Consumed by:** `adapter-lifecycle-*`, `adapter-redirect-npm`, `adapter-cas-filesystem`, `adapter-custody-keyring`, `adapter-payment-*`, `adapter-submission-*`, and all irreversible application stage concretes

### Import: at-rest-cipher-port
- **Upstream source:** [process-and-custody-ports.md — Export: at-rest-cipher-port](./process-and-custody-ports.md#export-at-rest-cipher-port)
- **Consumed by:** `adapter-custody-keyring`, `concrete-custody-q17g-pairing`, `concrete-identity-stage`, `concrete-first-finder-stage`, `concrete-delivery-mint-transfer`, `concrete-install-stage`, `concrete-publish-stage`, `concrete-claim-stage`

### Import: hashing-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: hashing-port](./cryptographic-delivery-families.md#export-hashing-port)
- **Consumed by:** `adapter-chain-base`, `concrete-sidecar-stage`, `adapter-cas-filesystem`, `adapter-package-host-npm`, `adapter-ingest-npm`, `concrete-identity-*`, `adapter-claim-verifier-attestor`, `concrete-identity-stage`, `concrete-first-finder-stage`, `concrete-delivery-attempt-decrypt`, `concrete-resolution-stage`, `concrete-install-stage`, `concrete-publish-stage`, `concrete-claim-stage`

### Import: kdf-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: kdf-port](./cryptographic-delivery-families.md#export-kdf-port)
- **Consumed by:** `concrete-sidecar-stage`, `adapter-custody-keyring`, `concrete-custody-q17g-pairing`, `concrete-identity-stage`, `concrete-install-stage`, `concrete-publish-stage`, `concrete-claim-stage`

### Import: signature-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: signature-port](./cryptographic-delivery-families.md#export-signature-port)
- **Consumed by:** `adapter-chain-base`, `adapter-custody-keyring`, `adapter-wallet-*`, `concrete-identity-*`, `adapter-submission-*`, `adapter-claim-verifier-attestor`, `concrete-identity-stage`, `concrete-first-finder-stage`, `concrete-delivery-{mint-transfer,attempt-decrypt}`, `concrete-install-stage`, `concrete-publish-stage`, `concrete-claim-stage`

### Import: chain-forms-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: chain-forms-port](./cryptographic-delivery-families.md#export-chain-forms-port)
- **Consumed by:** `adapter-chain-base`, `concrete-identity-*`, `adapter-submission-*`, `concrete-identity-stage`, `concrete-first-finder-stage`, `concrete-delivery-mint-transfer`, `concrete-resolution-stage`, `concrete-install-stage`, `concrete-publish-stage`, `concrete-claim-stage`

### Import: kem-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: kem-port](./cryptographic-delivery-families.md#export-kem-port)
- **Consumed by:** `concrete-sidecar-stage`, `concrete-first-finder-stage`, `concrete-delivery-{mint-transfer,attempt-decrypt}`, `concrete-publish-stage`, `concrete-claim-stage`

### Import: envelope-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: envelope-port](./cryptographic-delivery-families.md#export-envelope-port)
- **Consumed by:** `adapter-chain-base`, `concrete-custody-q17g-pairing`, `concrete-identity-stage`, `concrete-first-finder-stage`, `concrete-delivery-{mint-transfer,attempt-decrypt}`, `concrete-install-stage`, `concrete-publish-stage`, `concrete-claim-stage`

### Import: proof-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: proof-port](./cryptographic-delivery-families.md#export-proof-port)
- **Consumed by:** `adapter-chain-base`, `concrete-first-finder-stage`, `concrete-delivery-mint-transfer`, `concrete-publish-stage`, `concrete-claim-stage`

### Import: chain-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: chain-port](./ledger-and-swarm-ports.md#export-chain-port)
- **Consumed by:** `adapter-chain-base`, `adapter-custody-keyring`, `concrete-identity-*`, `adapter-payment-*`, `adapter-submission-*`, `concrete-identity-stage`, `concrete-first-finder-stage`, `concrete-delivery-{mint-transfer,attempt-decrypt}`, `concrete-resolution-stage`, `concrete-install-stage`, `concrete-publish-stage`, `concrete-claim-stage`

### Import: storage-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: storage-port](./ledger-and-swarm-ports.md#export-storage-port)
- **Consumed by:** `adapter-cas-filesystem`, `adapter-package-host-npm`, `concrete-resolution-stage`, `concrete-install-stage`

### Import: transport-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: transport-port](./ledger-and-swarm-ports.md#export-transport-port)
- **Consumed by:** `concrete-first-finder-stage`, `concrete-delivery-attempt-decrypt`, `concrete-resolution-stage`, `concrete-install-stage`, `concrete-publish-stage`, `concrete-claim-stage`

### Import: discovery-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: discovery-port](./ledger-and-swarm-ports.md#export-discovery-port)
- **Consumed by:** `concrete-first-finder-stage`, `concrete-delivery-attempt-decrypt`, `concrete-resolution-stage`, `concrete-install-stage`

### Import: seed-host-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: seed-host-port](./ledger-and-swarm-ports.md#export-seed-host-port)
- **Consumed by:** `concrete-first-finder-stage`, `concrete-delivery-attempt-decrypt`, `concrete-resolution-stage`, `concrete-install-stage`, `concrete-publish-stage`, `concrete-claim-stage`

### Import: cipher-port
- **Upstream source:** [host-and-stage-ports.md — Export: cipher-port](./host-and-stage-ports.md#export-cipher-port)
- **Consumed by:** `concrete-sidecar-stage`, `concrete-first-finder-stage`, `concrete-delivery-attempt-decrypt`, `concrete-publish-stage`

### Import: sidecar-stage-port
- **Upstream source:** [host-and-stage-ports.md — Export: sidecar-stage-port](./host-and-stage-ports.md#export-sidecar-stage-port)
- **Consumed by:** `concrete-sidecar-stage`, `concrete-first-finder-stage`, `concrete-delivery-attempt-decrypt`, `concrete-publish-stage`, `concrete-claim-stage`

### Import: host-and-ipc-ports
- **Upstream source:** [host-and-stage-ports.md — Export: host-and-ipc-ports](./host-and-stage-ports.md#export-host-and-ipc-ports)
- **Consumed by:** `adapter-platform-paths-*`, `adapter-ipc-*`, `adapter-lifecycle-*`, `adapter-artifact-verifier-*`, `adapter-redirect-npm`, `concrete-install-stage`

### Import: cas-package-and-ingest-ports
- **Upstream source:** [host-and-stage-ports.md — Export: cas-package-and-ingest-ports](./host-and-stage-ports.md#export-cas-package-and-ingest-ports)
- **Consumed by:** `adapter-cas-filesystem`, `adapter-package-host-npm`, `adapter-ingest-npm`, `adapter-publisher-proof-*`, `concrete-first-finder-stage`, `concrete-resolution-stage`, `concrete-publish-stage`

### Import: custody-identity-and-settlement-ports
- **Upstream source:** [host-and-stage-ports.md — Export: custody-identity-and-settlement-ports](./host-and-stage-ports.md#export-custody-identity-and-settlement-ports)
- **Consumed by:** `adapter-custody-keyring`, `concrete-custody-q17g-pairing`, `adapter-wallet-*`, `concrete-identity-*`, `adapter-payment-*`, `adapter-submission-*`, `adapter-publisher-proof-*`, `adapter-claim-verifier-attestor`, and application stage concretes

### Import: application-stage-ports
- **Upstream source:** [host-and-stage-ports.md — Export: application-stage-ports](./host-and-stage-ports.md#export-application-stage-ports)
- **Consumed by:** `concrete-identity-stage`, `concrete-first-finder-stage`, `concrete-delivery-{mint-transfer,attempt-decrypt}`, `concrete-resolution-stage`, `concrete-install-stage`, `concrete-publish-stage`, `concrete-claim-stage`

---

## Components

| Source unit / Package cluster | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `adapter-chain-base/settings` | Adapter: `Base` RPC/archive `XA-11` TLS 1.3 endpoint list, contract addresses, gas-oracle, and backoff settings admission | [protocol-products](#import-protocol-products), [chain-forms-port](#import-chain-forms-port), [chain-port](#import-chain-port) | LC-03, XA-10, XA-11 bounded `Base` settings admission |
| `adapter-chain-base/service_declaration` | Adapter: pre-fold read-only service-declaration reader opening only a chain-id/registry/verifier-form read session and raising `ServiceDeclarationRefusal` on failure | `adapter-chain-base/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [chain-forms-port](#import-chain-forms-port), [chain-port](#import-chain-port) | IC-05 pre-fold `Base` service-declaration read without side effects |
| `adapter-chain-base/error` | Adapter: thread-safe `BaseChainError` confining `alloy` and `rustls` transport handles locally | `adapter-chain-base/settings`, `adapter-chain-base/service_declaration`, [clock-port](#import-clock-port), [hashing-port](#import-hashing-port), [signature-port](#import-signature-port), [envelope-port](#import-envelope-port), [proof-port](#import-proof-port), [chain-port](#import-chain-port) | Owned thread-safe `Base` adapter error |
| `adapter-chain-base/rpc_transport` | Adapter (`pub(crate)`): private `alloy` JSON-RPC client over `XA-11` `rustls` `RFC 10024` `0x11ED`/`0x11EC` TLS 1.3 and `XA-10` bounded exponential backoff via `clock-port/call` | `adapter-chain-base/settings`, `adapter-chain-base/error`, [protocol-products](#import-protocol-products), [clock-port](#import-clock-port) | XA-10, XA-11 PQ/hybrid TLS 1.3 and bounded-backoff `Base` RPC client |
| `adapter-chain-base/abi_bindings` | Adapter (`pub(crate)`): private `alloy` bindings and pairing-precompile codecs over `adapter-chain-base`'s privately owned EVM Solidity counterpart suite | `adapter-chain-base/error`, [canonical-codec](#import-canonical-codec), [protocol-products](#import-protocol-products), [pairing-capability](#import-pairing-capability), [chain-forms-port](#import-chain-forms-port) | CR-09, LC-01, LC-03, CD-03, LI-01 private EVM ABI and counterpart encapsulation |
| `adapter-chain-base/archive_decoder` | Adapter (`pub(crate)`): archive transaction calldata and event envelope recovery (`CD-04`), `ML-DSA-87` `pq_key_commitment` rotation calldata signature check (`X33`), and `B_freeze`-ready state export verification | `adapter-chain-base/error`, `adapter-chain-base/rpc_transport`, `adapter-chain-base/abi_bindings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [signature-port](#import-signature-port), [envelope-port](#import-envelope-port) | LC-01, CD-04, X33 archive envelope recovery and `ML-DSA-87` rotation calldata check |
| `adapter-chain-base/adapter` | See [adapter-chain-base/adapter ownership](#adapter-chain-baseadapter-ownership) below | `adapter-chain-base/settings`, `adapter-chain-base/service_declaration`, `adapter-chain-base/error`, `adapter-chain-base/rpc_transport`, `adapter-chain-base/abi_bindings`, `adapter-chain-base/archive_decoder`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [pairing-capability](#import-pairing-capability), [clock-port](#import-clock-port), [hashing-port](#import-hashing-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), [envelope-port](#import-envelope-port), [proof-port](#import-proof-port), [chain-port](#import-chain-port) | CR-09, LC-01 to LC-13, CD-03, CD-04, PC-02, PC-03, PC-07, LI-01, XA-10, XA-11, BS20, X33 `Base` chain port and private Solidity suite conformance |
| `concrete-sidecar-stage/settings` | Concrete: zero-setting admission refusing extra configuration keys | [sidecar-stage-port](#import-sidecar-stage-port) | Configuration refusal on extra settings |
| `concrete-sidecar-stage/declaration` | Concrete: static `SidecarStageDeclaration` fixing inner `kdf-port`, `kem-port`, `hashing-port`, and `cipher-port` calls | `concrete-sidecar-stage/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [kem-port](#import-kem-port), [cipher-port](#import-cipher-port), [sidecar-stage-port](#import-sidecar-stage-port) | CR-06, CR-11 sidecar stage declaration |
| `concrete-sidecar-stage/error` | Concrete: `SidecarConcreteError` carrying inner `KdfError`, `KemError`, `HashingError`, and `CipherError` unchanged with single-use key recovery | `concrete-sidecar-stage/declaration`, [boundary-wrappers](#import-boundary-wrappers), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [kem-port](#import-kem-port), [cipher-port](#import-cipher-port), [sidecar-stage-port](#import-sidecar-stage-port) | CR-06, EC-01 pre-decapsulation refusal and single-use key recovery |
| `concrete-sidecar-stage/wrap_unwrap` | Concrete (`pub(crate)`): `KMAC256` / classical `BLAKE3` wrapping-key derivation and XOR piece-group key wrap/unwrap; declares `criterion` `bench.rs` | `concrete-sidecar-stage/declaration`, `concrete-sidecar-stage/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [kdf-port](#import-kdf-port), [kem-port](#import-kem-port), [sidecar-stage-port](#import-sidecar-stage-port) | CR-08, CR-11 cross-set piece-group key wrap/unwrap and microbenchmark |
| `concrete-sidecar-stage/stage` | Concrete: `ISidecarStagePort` implementation building per-live-set sidecar objects and validating manifest/sidecar roots before any decapsulation | `concrete-sidecar-stage/settings`, `concrete-sidecar-stage/declaration`, `concrete-sidecar-stage/error`, `concrete-sidecar-stage/wrap_unwrap`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [kem-port](#import-kem-port), [cipher-port](#import-cipher-port), [sidecar-stage-port](#import-sidecar-stage-port) | CR-06, EC-01 per-set header sidecar build and validation ordering |
| `adapter-platform-paths-{linux,macos,windows}` (adapter packages) | Three OS directory adapter packages implementing `platform-paths-port` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [host-and-ipc-ports](#import-host-and-ipc-ports) | SI-03, SI-05 Linux, macOS, and Windows path defaults |
| `adapter-ipc-{unix-socket,named-pipe}` (adapter packages) | Two local IPC adapter packages implementing `ipc-port` with control-principal authentication and `XA-02` interactive local-presence nonce confirmation | [boundary-wrappers](#import-boundary-wrappers), [canonical-codec](#import-canonical-codec), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [host-and-ipc-ports](#import-host-and-ipc-ports) | XA-01, XA-02, XA-09 authenticated local IPC adapters |
| `adapter-lifecycle-{systemd,launchd,windows-service,scheduled-task}` (adapter packages) | Four OS service-lifecycle adapter packages implementing `lifecycle-port` with single-instance lock and lease-fenced `reconcile` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [filesystem-port](#import-filesystem-port), [idempotency-store-port](#import-idempotency-store-port), [host-and-ipc-ports](#import-host-and-ipc-ports) | SI-06, IC-03 persistent OS service adapters |
| `adapter-artifact-verifier-{sigstore,authenticode,apple-notarization}` (adapter packages) | Three signed-artifact verification adapter packages implementing `artifact-verifier-port` (`XA-08`, `S30`) | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [host-and-ipc-ports](#import-host-and-ipc-ports) | SI-04, IC-02, XA-08 pre-execution signature verification adapters |
| `adapter-redirect-npm` (adapter package) | Compensable package-manager configuration redirect adapter package implementing `redirect-port` over `filesystem-port/call` and `idempotency-store-port/call` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [filesystem-port](#import-filesystem-port), [idempotency-store-port](#import-idempotency-store-port), [host-and-ipc-ports](#import-host-and-ipc-ports) | SI-07, IC-06 reversible npm redirect adapter |
| `adapter-cas-filesystem` (adapter package) | Atomic temp-then-rename `bytes64` `CT-MERKLE-512-4K-V1` plaintext CAS adapter package implementing `cas-port` (zero symlinks, quota/pinning, `storage-port` index) | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [filesystem-port](#import-filesystem-port), [idempotency-store-port](#import-idempotency-store-port), [hashing-port](#import-hashing-port), [storage-port](#import-storage-port), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports) | PR-04 to PR-06 atomic plaintext CAS adapter |
| `adapter-package-host-npm` (adapter package) | Loopback npm registry protocol, evidence-checked alias lookup (`PR-02`), and packument assembly (`PR-09`) adapter package implementing `package-host-port` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [hashing-port](#import-hashing-port), [storage-port](#import-storage-port), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports) | XA-01, PR-01, PR-02, PR-09 local npm package-host adapter |
| `adapter-ingest-npm` (adapter package) | Upstream npm tarball and `ECDSA P-256` release-attestation fetch adapter package implementing `ingest-port` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [hashing-port](#import-hashing-port), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports) | FF-01, LC08 upstream npm ingest adapter |
| `adapter-custody-keyring` & `concrete-custody-q17g-pairing` (packages) | OS `keyring` secret-custody adapter (`root`-confined `holder_seed`, `R_Z`-erased issuance secrets) and `Q17g` hedged `ML-KEM-1024` + `at-rest-cipher-port` pairing concrete implementing `custody-port` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [idempotency-store-port](#import-idempotency-store-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [kdf-port](#import-kdf-port), [signature-port](#import-signature-port), [envelope-port](#import-envelope-port), [chain-port](#import-chain-port), [custody-identity-and-settlement-ports](#import-custody-identity-and-settlement-ports) | IW-02, IW-04, IW-05, X33 custody and `Q17g` reader pairing |
| `adapter-wallet-{eip1193,walletconnect}` (adapter packages) | Two external signing-only wallet adapter packages (`eip155` EIP-712 signed intents on `Base`) implementing `wallet-port` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [signature-port](#import-signature-port), [custody-identity-and-settlement-ports](#import-custody-identity-and-settlement-ports) | IW-07 signing-only external wallet adapters |
| `concrete-identity-{publisher-authority,escrow}` (concrete packages) | Two thin identity concrete packages (`W3C CID v1.0` `RFC 9964` `AKP` + `ChainTorrentModuleLweEnvelopeKey2026` JCS `bytes64` DID anchor and escrow authority) implementing `identity-port` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [hashing-port](#import-hashing-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), [chain-port](#import-chain-port), [custody-identity-and-settlement-ports](#import-custody-identity-and-settlement-ports) | IW-01, IW-03, PC-01, PC-02, S42 publisher/escrow identity concretes |
| `adapter-payment-{native,contract-asset}` (adapter packages) | Two payment-asset settlement adapter packages (`native` and publisher-named `CAIP-19` `bytes64` `contract_asset`) implementing `payment-port` with lease-fenced `reconcile` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port), [chain-port](#import-chain-port), [custody-identity-and-settlement-ports](#import-custody-identity-and-settlement-ports) | LC-05, LC-10, RO-02 payment settlement adapters |
| `adapter-submission-{self-funded,paymaster,relayer}` (adapter packages) | Three explicit-`IntentNonce` signed-intent submission adapter packages (`XA-11` `rustls` `RFC 10024` `0x11ED`/`0x11EC` TLS 1.3 + pinned `ML-DSA-87` on `relayer`) implementing `submission-port` | [boundary-wrappers](#import-boundary-wrappers), [canonical-codec](#import-canonical-codec), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [idempotency-store-port](#import-idempotency-store-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), [chain-port](#import-chain-port), [custody-identity-and-settlement-ports](#import-custody-identity-and-settlement-ports) | LC-13, RO-01, XA-11, X33 explicit-nonce intent submission adapters |
| `adapter-publisher-proof-{provenance,maintainer-oauth}` (adapter packages) | Two publisher-authority proof adapter packages (Sigstore + GitHub OAuth and maintainer OAuth) implementing `publisher-proof-port` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports), [custody-identity-and-settlement-ports](#import-custody-identity-and-settlement-ports) | PC-01 to PC-03 publisher proof adapters |
| `adapter-claim-verifier-attestor` (adapter package) | `XA-11` TLS 1.3 `CT-CLAIM-VOUCHER-V1` client and voucher-verification adapter package implementing `claim-verifier-port` | [boundary-wrappers](#import-boundary-wrappers), [canonical-codec](#import-canonical-codec), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [hashing-port](#import-hashing-port), [signature-port](#import-signature-port), [custody-identity-and-settlement-ports](#import-custody-identity-and-settlement-ports) | PC-03 to PC-07, XA-11, X33 claim-voucher adapter |
| `concrete-identity-stage` (concrete package) | Stage concrete package implementing `identity-stage-port` (binding, `ML-DSA-87` `pq_key_commitment` rotation, `Q17g` pairing, device admission/revocation, local purge `EC-04`) | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [idempotency-store-port](#import-idempotency-store-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), [envelope-port](#import-envelope-port), [chain-port](#import-chain-port), [custody-identity-and-settlement-ports](#import-custody-identity-and-settlement-ports), [application-stage-ports](#import-application-stage-ports) | IW-01 to IW-07, EC-04, X33 identity stage concrete |
| `concrete-first-finder-stage` (concrete package) | See [concrete-first-finder-stage ownership](#concrete-first-finder-stage-ownership) below | See [concrete-first-finder-stage ownership](#concrete-first-finder-stage-ownership) below | FF-01 to FF-09, CR-05 First Finder stage concrete |
| `concrete-delivery-{mint-transfer,attempt-decrypt}` (concrete packages) | See [concrete-delivery packages ownership](#concrete-delivery-packages-ownership) below | See [concrete-delivery packages ownership](#concrete-delivery-packages-ownership) below | CD-01 to CD-06, CD-08, EC-01 to EC-08, CR-07, XA-06, XA-10 delivery and attempt concretes |
| `concrete-resolution-stage` (concrete package) | See [concrete-resolution-stage ownership](#concrete-resolution-stage-ownership) below | See [concrete-resolution-stage ownership](#concrete-resolution-stage-ownership) below | PR-03, PR-06 to PR-12, SI-13, SI-20, XA-03 resolution and health stage concrete |
| `concrete-install-stage` (concrete package) | See [concrete-install-stage ownership](#concrete-install-stage-ownership) below | See [concrete-install-stage ownership](#concrete-install-stage-ownership) below | SI-01 to SI-20, IC-01 to IC-08 installation stage concrete |
| `concrete-publish-stage` (concrete package) | See [concrete-publish-stage ownership](#concrete-publish-stage-ownership) below | See [concrete-publish-stage ownership](#concrete-publish-stage-ownership) below | PC-01 to PC-03, CR-05, LC-03, LI-01, FF-09 explicit publisher stage concrete |
| `concrete-claim-stage` (concrete package) | See [concrete-claim-stage ownership](#concrete-claim-stage-ownership) below | See [concrete-claim-stage ownership](#concrete-claim-stage-ownership) below | PC-03 to PC-07, CD-06, LC-09, X33 escrow claim stage concrete |

#### adapter-chain-base/adapter ownership

- Implements `IChainPort` for public-plaintext `Base` over `adapter-chain-base/rpc_transport` (`alloy` + `XA-11` `rustls` TLS 1.3 + `XA-10` backoff: `INCLUDED`/`SOFT`/`HARD`/`SETTLED` tier mapping, `evaluateAuthorization` views, `LI-01` `ContentTermsProduct` & `BS20` `Deployment.locators` reads, archive envelope recovery via `archive_decoder`, mandatory Day-1 `bytes64` `pq_key_commitment` with `ML-DSA-87` rotation calldata check `X33`, and L2+L1 fee estimation).
- Privately owns and verifies the complete EVM Solidity external-runtime counterpart suite (`ParameterSets`, `PairingLib` across `BLS12-381` `EIP-2537` and `BN254` `EIP-196`/`197`, `DeliveryVerifier`, `IdentityAccount` `ERC-1271` + explicit `IntentNonce`, `Binding`, `Registry` enforcing `$0.00` public-plaintext policy `LC-03` and mandatory `LI-01` `contentTerms`, `Erc721Entitlement`, `EnvelopeKeys`, `Locks`, `Escrow` storing zero maintainer commitment `PC-02`, `Claims` dual-signed `CT-CLAIM-VOUCHER-V1` + `VoucherNonce`, `VerifierKeys`, `P256AttestationVerifier`, and `AdapterRegistry`) from `adapter-chain-base`'s test target via `forge build`, `forge fmt --check`, `forge test`, `protocol-products` form builders/malformed generators, deterministic port-contract fixtures, and scheduled `orchestrate` live port verification ([families.md](../../agents/standards/families.md), [mocks.md](../../agents/standards/testing/mocks.md)).

#### concrete-first-finder-stage ownership

- Upstream product & cryptographic/process ports: [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [idempotency-store-port](#import-idempotency-store-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [hashing-port](#import-hashing-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), and [proof-port](#import-proof-port).
- Upstream ledger, swarm, host & stage ports: [chain-port](#import-chain-port), [transport-port](#import-transport-port), [discovery-port](#import-discovery-port), [seed-host-port](#import-seed-host-port), [cipher-port](#import-cipher-port), [sidecar-stage-port](#import-sidecar-stage-port), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports), [custody-identity-and-settlement-ports](#import-custody-identity-and-settlement-ports), and [application-stage-ports](#import-application-stage-ports).
- Stage concrete package implementing `first-finder-stage-port`: immediate foreground `CT-MERKLE-512-4K-V1` CAS commit and serve (`FF-02`), durable background KEM setup (`CR-05`), single-use `R_Z`-erased issuance-secret custody, `AES-256-CTR` piece-group encryption, race-safe escrow registration (destroying secret/ciphertext state on race loss), persistent seeding, and initial self-grant (`FF-01`–`FF-09`).

#### concrete-delivery packages ownership

- Upstream product & cryptographic/process ports: [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [clock-port](#import-clock-port), [idempotency-store-port](#import-idempotency-store-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [hashing-port](#import-hashing-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), and [proof-port](#import-proof-port).
- Upstream ledger, swarm, host & stage ports: [chain-port](#import-chain-port), [transport-port](#import-transport-port), [discovery-port](#import-discovery-port), [seed-host-port](#import-seed-host-port), [cipher-port](#import-cipher-port), [sidecar-stage-port](#import-sidecar-stage-port), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports), [custody-identity-and-settlement-ports](#import-custody-identity-and-settlement-ports), and [application-stage-ports](#import-application-stage-ports).
- Two stage concrete packages implementing `delivery-stage-port`: `concrete-delivery-mint-transfer` (`CD-01` mint delivery, `CD-02` chainable resale delivery, and `CD-05`/`CD-08` asset-scope holder-assisted grant authorship with entitlement-scope refusal) and `concrete-delivery-attempt-decrypt` (`CD-04` archive envelope recovery, `XA-06` `chain-port/quorum_view` per-attempt authorization within `τ_soft`/`τ_wallet`, streaming decryption + atomic `cas-port` commit, and `HARD`-tier decrypt-capable secret zeroization `CR-07`, `EC-08`).

#### concrete-resolution-stage ownership

- Upstream product, process & cryptographic ports: [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [idempotency-store-port](#import-idempotency-store-port), [hashing-port](#import-hashing-port), and [chain-forms-port](#import-chain-forms-port).
- Upstream ledger, swarm, host & stage ports: [chain-port](#import-chain-port), [storage-port](#import-storage-port), [transport-port](#import-transport-port), [discovery-port](#import-discovery-port), [seed-host-port](#import-seed-host-port), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports), [custody-identity-and-settlement-ports](#import-custody-identity-and-settlement-ports), and [application-stage-ports](#import-application-stage-ports).
- Stage concrete package implementing `resolution-stage-port`: `SI-20` zero-chain-footprint cache-only bypass vs hedged CAS → ciphertext → swarm → ingest → grant wait (`PR-03`), durable batched grant requests (`PR-10`), background prefetch (`PR-11`), and independence health (`PR-12`, `SI-13`, `XA-03`).

#### concrete-install-stage ownership

- Upstream product, process & cryptographic ports: [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [filesystem-port](#import-filesystem-port), [idempotency-store-port](#import-idempotency-store-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), and [envelope-port](#import-envelope-port).
- Upstream ledger, swarm, host & stage ports: [chain-port](#import-chain-port), [storage-port](#import-storage-port), [transport-port](#import-transport-port), [discovery-port](#import-discovery-port), [seed-host-port](#import-seed-host-port), [host-and-ipc-ports](#import-host-and-ipc-ports), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports), [custody-identity-and-settlement-ports](#import-custody-identity-and-settlement-ports), and [application-stage-ports](#import-application-stage-ports).
- Stage concrete package implementing `install-stage-port`: compensable clean-machine onboarding, store creation/permissioning, OS service persistence, reversible npm redirect, first-run identity/relayer setup (`SI-11`), active readiness probes (`SI-13`), repair, signed atomic update, and state-preserving uninstall (`SI-01`–`SI-20`, `IC-01`–`IC-08`).

#### concrete-publish-stage ownership

- Upstream product, process & cryptographic ports: [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), and [proof-port](#import-proof-port).
- Upstream ledger, swarm, host & stage ports: [chain-port](#import-chain-port), [transport-port](#import-transport-port), [seed-host-port](#import-seed-host-port), [cipher-port](#import-cipher-port), [sidecar-stage-port](#import-sidecar-stage-port), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports), [custody-identity-and-settlement-ports](#import-custody-identity-and-settlement-ports), and [application-stage-ports](#import-application-stage-ports).
- Stage concrete package implementing `publish-stage-port`: `KMAC256` explicit-publisher key hierarchy (`CR-05`), mandatory `LI-01` `ContentTermsProduct` enforcement (refusing project-package publication without terms), `$0.00` public-plaintext `Base` guard (`LC-03`), Day-1 `bytes64` `pq_key_commitment` registration, and swarm-native dependency-closure bootstrap (`FF-09`, `PC-01`–`PC-03`).

#### concrete-claim-stage ownership

- Upstream product, process & cryptographic ports: [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [idempotency-store-port](#import-idempotency-store-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), and [proof-port](#import-proof-port).
- Upstream ledger, swarm, host & stage ports: [chain-port](#import-chain-port), [transport-port](#import-transport-port), [seed-host-port](#import-seed-host-port), [sidecar-stage-port](#import-sidecar-stage-port), [custody-identity-and-settlement-ports](#import-custody-identity-and-settlement-ports), and [application-stage-ports](#import-application-stage-ports).
- Stage concrete package implementing `claim-stage-port`: First-Finder-independent `CT-CLAIM-VOUCHER-V1` escrow claim (`X33`), claimant parameter-set registration, sidecar addition without re-encryption, optional encrypted issuance-secret handover, and voluntary credential replacement (`PC-03`–`PC-07`, `CD-06`, `LC-09`).

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_found["foundation-and-core-primitives.md (wrappers, codecs, products, pairing-capability)"]
        u_proc["process-and-custody-ports.md (entropy, clock, filesystem, idempotency-store, at-rest-cipher ports)"]
        u_cryp["cryptographic-delivery-families.md (hashing, kdf, signature, chain-forms, kem, envelope, proof ports)"]
        u_ledg["ledger-and-swarm-ports.md (chain, storage, transport, discovery, seed-host ports)"]
        u_hostp["host-and-stage-ports.md (cipher, sidecar-stage, host/IPC, CAS/package/ingest, custody/settlement & stage ports)"]
    end

    subgraph chain_sidecar["Base Chain Adapter (Private Solidity Suite) & Sidecar Concrete"]
        direction TB
        cb_s["adapter-chain-base/settings"] --> cb_sd["adapter-chain-base/service_declaration"] --> cb_e["adapter-chain-base/error"] --> cb_rpc["adapter-chain-base/rpc_transport"] --> cb_arc["adapter-chain-base/archive_decoder"] --> cb_a["adapter-chain-base/adapter (+ private EVM Solidity suite)"]
        cb_e --> cb_abi["adapter-chain-base/abi_bindings"] --> cb_arc
        sc_s["concrete-sidecar-stage/settings"] --> sc_d["concrete-sidecar-stage/declaration"] --> sc_e["concrete-sidecar-stage/error"] --> sc_w["concrete-sidecar-stage/wrap_unwrap"] --> sc_st["concrete-sidecar-stage/stage"]
    end

    subgraph host_cust_pkgs["Host, CAS, Custody & Settlement Adapter/Concrete Clusters"]
        direction TB
        ha_paths["adapter-platform-paths-*"]
        ha_ipc["adapter-ipc-*"]
        ha_life["adapter-lifecycle-*"]
        ha_art["adapter-artifact-verifier-*"]
        ha_red["adapter-redirect-npm"]
        ha_cas["adapter-cas-filesystem"]
        ha_pkg["adapter-package-host-npm"]
        ha_ing["adapter-ingest-npm"]
        ha_cust["adapter-custody-keyring & concrete-custody-q17g-pairing"]
        ha_wal["adapter-wallet-*"]
        ha_id["concrete-identity-*"]
        ha_pay["adapter-payment-*"]
        ha_sub["adapter-submission-*"]
        ha_pubp["adapter-publisher-proof-*"]
        ha_clm["adapter-claim-verifier-attestor"]
    end

    subgraph stage_concs["Application Plan-Stage Concrete Package Clusters"]
        direction TB
        stc_id["concrete-identity-stage"]
        stc_ff["concrete-first-finder-stage"]
        stc_del["concrete-delivery-{mint-transfer,attempt-decrypt}"]
        stc_res["concrete-resolution-stage"]
        stc_inst["concrete-install-stage"]
        stc_pub["concrete-publish-stage"]
        stc_clm["concrete-claim-stage"]
    end

    u_found --> chain_sidecar
    u_proc --> chain_sidecar
    u_cryp --> chain_sidecar
    u_ledg --> chain_sidecar
    u_hostp --> sc_s
    u_found --> host_cust_pkgs
    u_proc --> host_cust_pkgs
    u_cryp --> host_cust_pkgs
    u_ledg --> host_cust_pkgs
    u_hostp --> host_cust_pkgs
    u_found --> stage_concs
    u_proc --> stage_concs
    u_cryp --> stage_concs
    u_ledg --> stage_concs
    u_hostp --> stage_concs

    subgraph downstream["Downstream Peer Consumers (Composition Roots Only)"]
        d_wf["workflows-and-composition.md"]
        d_shells["shells-services-and-release.md"]
    end

    cb_a --> d_wf
    sc_st --> d_wf
    host_cust_pkgs --> d_wf
    stage_concs --> d_wf
    cb_a --> d_shells
    sc_st --> d_shells
    host_cust_pkgs --> d_shells
    stage_concs --> d_shells
```

---

## Outbound Peer Connections

### Export: chain-and-settlement-adapters
- **Producers:** `adapter-chain-base` (with private EVM Solidity contract suite), `adapter-payment-{native,contract-asset}`, `adapter-submission-{self-funded,paymaster,relayer}`, `adapter-publisher-proof-{provenance,maintainer-oauth}`, `adapter-claim-verifier-attestor`
- **Downstream consumers:**
  - [workflows-and-composition.md — Import: chain-and-settlement-adapters](./workflows-and-composition.md#import-chain-and-settlement-adapters)
  - [shells-services-and-release.md — Import: chain-and-settlement-adapters](./shells-services-and-release.md#import-chain-and-settlement-adapters)

### Export: host-cas-and-custody-adapters
- **Producers:** `adapter-platform-paths-{linux,macos,windows}`, `adapter-ipc-{unix-socket,named-pipe}`, `adapter-lifecycle-{systemd,launchd,windows-service,scheduled-task}`, `adapter-artifact-verifier-{sigstore,authenticode,apple-notarization}`, `adapter-redirect-npm`, `adapter-cas-filesystem`, `adapter-package-host-npm`, `adapter-ingest-npm`, `adapter-custody-keyring`, `concrete-custody-q17g-pairing`, `adapter-wallet-{eip1193,walletconnect}`, `concrete-identity-{publisher-authority,escrow}`
- **Downstream consumers:**
  - [workflows-and-composition.md — Import: host-cas-and-custody-adapters](./workflows-and-composition.md#import-host-cas-and-custody-adapters)
  - [shells-services-and-release.md — Import: host-cas-and-custody-adapters](./shells-services-and-release.md#import-host-cas-and-custody-adapters)

### Export: application-stage-concretes
- **Producers:** `concrete-sidecar-stage`, `concrete-identity-stage`, `concrete-first-finder-stage`, `concrete-delivery-{mint-transfer,attempt-decrypt}`, `concrete-resolution-stage`, `concrete-install-stage`, `concrete-publish-stage`, `concrete-claim-stage`
- **Downstream consumers:**
  - [workflows-and-composition.md — Import: application-stage-concretes](./workflows-and-composition.md#import-application-stage-concretes)
  - [shells-services-and-release.md — Import: application-stage-concretes](./shells-services-and-release.md#import-application-stage-concretes)
