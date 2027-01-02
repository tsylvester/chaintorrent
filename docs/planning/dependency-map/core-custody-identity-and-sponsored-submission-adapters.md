# Dependency Subgroup: Core Custody, Publisher-Authority Identity & Sponsored Submission Adapters

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Four Ring 3a Story-1 (`US-DEV-SELF-HOST`) packages across `L2` `host-platform` (`Rank 2`) and `L1-CT` `torrent-core` (`Rank 1`) implementing `custody-port`, `identity-port`, and `submission-port` mapped at flat `<package>/<folder>` **source-unit** resolution (`4` packages, `16` flat child node folders, `7` coverage-guided fuzz targets: `4` `settings` fuzz targets + `3` untrusted blob/wire `adapter` fuzz targets; zero `bench.rs`).
Covers `L2` `host-platform` `adapter-custody-keyring` (`ICustodyPort` backing `L2` `chaintorrentd`'s non-exportable Key Custody Oracle `PC-2` — zero raw private-key export across Surface 3 extension IPC — over `L2` `credential-store-port` and `L1-CT` `filesystem-port`, `idempotency-store-port`, `at-rest-cipher-port`, `entropy-port`, `kdf-port`, `signature-port`, and `chain-port`).
`IW-05` fresh-profile `root` custody recovery UX is resolved by [../../research/root-custody-recovery-ux-conclusion.md](../../research/root-custody-recovery-ux-conclusion.md) with zero `custody-port` or Milestone `#16a` API churn (`R-PORT-COMPAT`), running the `.ctrecovery.json` `v1` + `argon2` + `S0`–`S9` ceremony in `L2` `chaintorrentd` / `apps/daemon` + `L1-CT` `concrete-identity-stage` above committed `ICustodyPort::invoke` while `adapter-custody-keyring/adapter` enforces non-breaking `E-UX-05` `DeviceRole::Root` + `XA-02` local presence on `ReadCustodiedMaterial` `9_u8` for backup export.
Also covers `L1-CT` `torrent-core` `concrete-identity-publisher-authority` (in-process `IIdentityPort` concrete over `L1-CT` `hashing-port`, `signature-port`, `chain-forms-port`, and `chain-port`; zero `tracing` or `L0` `ct-test-support` / `telemetry-capture` dependency) and `L1-CT` sponsored explicit-`IntentNonce` submission adapters `adapter-submission-paymaster` and `adapter-submission-relayer` (`ISubmissionPort` over `L0` `ct-canonical-frame` + Stage-1 `L1-CT` `ct-canonical-codec-evm`, `L1-CT` `clock-port`, `idempotency-store-port`, `signature-port`, `chain-forms-port`, and `chain-port`, with zero separate `bundler` family `RO-01`, nonzero paid refusal `RO-02`, and `0-RTT`-rejecting `XA-11` TLS 1.3).
All four packages carry zero production edges to sibling concretes or adapters and are imported in production code solely by composition roots (`workflows-and-composition.md`, `shells-services-and-release.md`; `[dev-dependencies]` contract-test targets wire declared real inner in-process concretes alongside OS/outside-service `port_substitute`s).

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers) (`L0` `ct-boundary-wrappers`, evolved from `boundary-wrappers`)
- **Consumed by:** All `4` packages in this subgroup

### Import: canonical-codec
- **Upstream source:** [foundation-and-core-primitives.md — Export: canonical-codec](./foundation-and-core-primitives.md#export-canonical-codec) (`L0` `ct-canonical-frame` positional `BS33` zero `alloy-*` + Stage-1 `L1-CT` `ct-canonical-codec-evm`, split from `canonical-codec`)
- **Consumed by:** `L1-CT` `adapter-submission-paymaster/adapter`, `adapter-submission-relayer/adapter`

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products) (`L0` `ct-core-types` & `L1-CT` `chaintorrent-products` with outside-in 20-slot `BS33` `DeploymentHashCardProduct` `b"CTED"`/`b"CTES"` `@v1`, zero `alloy-*`, binding `(card_id_64B, target_member_index)` per Owner Ruling A1 and replacing the `Retired 2027-01-01` 24-slot `EvmAbiCodec`-coupled layout in place; split from `protocol-products`)
- **Consumed by:** All `4` packages in this subgroup

### Import: telemetry-capture
- **Upstream source:** [foundation-and-core-primitives.md — Export: telemetry-capture](./foundation-and-core-primitives.md#export-telemetry-capture) (`L0` `ct-test-support` housing evolved `telemetry-capture/capture` on `tracing` `0.1.45` + `tracing-core >= 0.1.38`, native-host-only `[dev-dependencies]` / optional `test-support`, `--exclude ct-test-support` on `wasm32`)
- **Consumed by (`dev-dependencies` / `test-support` only):** `L2` `adapter-custody-keyring/adapter`, `L1-CT` `adapter-submission-paymaster/adapter`, `L1-CT` `adapter-submission-relayer/adapter` (zero dependency on in-process `L1-CT` `concrete-identity-publisher-authority`)

### Import: entropy-port
- **Upstream source:** [process-and-custody-ports.md — Export: entropy-port](./process-and-custody-ports.md#export-entropy-port)
- **Consumed by:** `adapter-custody-keyring/{error,adapter}`

### Import: clock-port
- **Upstream source:** [process-and-custody-ports.md — Export: clock-port](./process-and-custody-ports.md#export-clock-port)
- **Consumed by:** `adapter-submission-paymaster/{error,adapter}`, `adapter-submission-relayer/{error,adapter}`

### Import: filesystem-port
- **Upstream source:** [process-and-custody-ports.md — Export: filesystem-port](./process-and-custody-ports.md#export-filesystem-port)
- **Consumed by:** `adapter-custody-keyring/{error,adapter}`

### Import: idempotency-store-port
- **Upstream source:** [process-and-custody-ports.md — Export: idempotency-store-port](./process-and-custody-ports.md#export-idempotency-store-port)
- **Consumed by:** `adapter-custody-keyring/{error,adapter}`, `adapter-submission-paymaster/{error,adapter}`, `adapter-submission-relayer/{error,adapter}`

### Import: at-rest-cipher-port
- **Upstream source:** [process-and-custody-ports.md — Export: at-rest-cipher-port](./process-and-custody-ports.md#export-at-rest-cipher-port)
- **Consumed by:** `adapter-custody-keyring/{error,adapter}`

### Import: hashing-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: hashing-port](./cryptographic-delivery-families.md#export-hashing-port)
- **Consumed by:** `concrete-identity-publisher-authority/{error,concrete}`

### Import: kdf-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: kdf-port](./cryptographic-delivery-families.md#export-kdf-port)
- **Consumed by:** `adapter-custody-keyring/{error,adapter}`

### Import: signature-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: signature-port](./cryptographic-delivery-families.md#export-signature-port)
- **Consumed by:** `adapter-custody-keyring/{error,adapter}`, `concrete-identity-publisher-authority/{error,concrete}`, `adapter-submission-paymaster/{error,adapter}`, `adapter-submission-relayer/{error,adapter}`

### Import: chain-forms-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: chain-forms-port](./cryptographic-delivery-families.md#export-chain-forms-port)
- **Consumed by:** `concrete-identity-publisher-authority/{error,concrete}`, `adapter-submission-paymaster/{error,adapter}`, `adapter-submission-relayer/{error,adapter}`

### Import: chain-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: chain-port](./ledger-and-swarm-ports.md#export-chain-port)
- **Consumed by:** `adapter-custody-keyring/{error,adapter}`, `concrete-identity-publisher-authority/{error,concrete}`, `adapter-submission-paymaster/{error,adapter}`, `adapter-submission-relayer/{error,adapter}`

### Import: host-service-and-redirect-ports
- **Upstream source:** [host-service-and-redirect-ports.md — Export: host-service-and-redirect-ports](./host-service-and-redirect-ports.md#export-host-service-and-redirect-ports)
- **Consumed by:** `L2` `adapter-custody-keyring/{error,adapter}` (`L2` `credential-store-port` only; zero `L3` `redirect-port` dependency)

### Import: custody-and-identity-ports
- **Upstream source:** [custody-and-identity-ports.md — Export: custody-and-identity-ports](./custody-and-identity-ports.md#export-custody-and-identity-ports)
- **Consumed by:** `L2` `adapter-custody-keyring` (`L1-CT` `custody-port`), `L1-CT` `concrete-identity-publisher-authority` (`L1-CT` `identity-port`)

### Import: settlement-and-claim-ports
- **Upstream source:** [settlement-and-claim-ports.md — Export: settlement-and-claim-ports](./settlement-and-claim-ports.md#export-settlement-and-claim-ports)
- **Consumed by:** `L1-CT` `adapter-submission-paymaster` (`L1-CT` `submission-port`), `L1-CT` `adapter-submission-relayer` (`L1-CT` `submission-port`; zero `L3` `publisher-proof-port` dependency)

---

## Components

| Source unit | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `adapter-custody-keyring/settings` | Adapter (`L2` `host-platform`): holder-scoped keystore/blob-store bounds, `CustodyBlobVersion`/`KdfProfile`/`WrappingKeyProtection`/`UserPresence` policy, upgrade ceilings, call deadlines, & `fuzz/fuzz_targets/settings.rs` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [custody-and-identity-ports](#import-custody-and-identity-ports) | XA-01, IW-02, IW-04, IW-05, CR-07 bounded keyring custody settings admission |
| `adapter-custody-keyring/declaration` | Adapter (`L2` `host-platform`): static `CustodyMemberDeclaration` (`CustodyIdentifier::Keyring`, `CustodyBlobVersion::V1`, `Root`/`Reader` role confinement, non-exportable Key Custody Oracle `PC-2`, `compensable`/`resumable` finality, `has_fixed_inner_family_selections == false`) | `adapter-custody-keyring/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [custody-and-identity-ports](#import-custody-and-identity-ports) | IW-02, IW-04, IW-05, CR-07 persistent keyring custody declaration |
| `adapter-custody-keyring/error` | Adapter (`L2` `host-platform`): `KeyringCustodyError` preserving inner `CredentialStore`, `Filesystem`, `IdempotencyStore`, `AtRestCipher`, `Entropy`, `Kdf`, `Signature`, & `Chain` errors unchanged and recovering unconsumed wrappers by move | `adapter-custody-keyring/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [filesystem-port](#import-filesystem-port), [idempotency-store-port](#import-idempotency-store-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [kdf-port](#import-kdf-port), [signature-port](#import-signature-port), [chain-port](#import-chain-port), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports), [custody-and-identity-ports](#import-custody-and-identity-ports) | IW-02, IW-04, IW-05, CR-07, XA-04 secret-safe keyring custody error |
| `adapter-custody-keyring/adapter` | See [adapter-custody-keyring/adapter ownership](#adapter-custody-keyringadapter-ownership) below | See [adapter-custody-keyring/adapter ownership](#adapter-custody-keyringadapter-ownership) below | IW-02@v4, IW-04@v4, IW-05@v4, CR-05@v3, CR-07@v4, SI-05@v3, PR-04@v3, XA-03@v3, XA-04, RO-04, RO-05 persistent keyring custody adapter |
| `concrete-identity-publisher-authority/settings` | Concrete (`L1-CT` `torrent-core`): strict zero-setting JSON configuration admission refusing extra keys, enforcing pre-parse byte ceiling, & `fuzz/fuzz_targets/settings.rs` | [protocol-products](#import-protocol-products), [custody-and-identity-ports](#import-custody-and-identity-ports) | XA-01, IW-01, IW-03, PC-01, S42 strict zero-setting publisher-authority identity admission |
| `concrete-identity-publisher-authority/declaration` | Concrete (`L1-CT` `torrent-core`): static `IdentityMemberDeclaration` (`IdentityIdentifier::PublisherAuthority`, `ExplicitPublisher`, `NonIrreversible`, `Evm` & `ChainPq`, `W3C CID v1.0` `RFC 9964` `AKP` & `Multikey`) over `L0` `ct-boundary-wrappers` and `L0` `ct-core-types` + `L1-CT` `chaintorrent-products` | `concrete-identity-publisher-authority/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [custody-and-identity-ports](#import-custody-and-identity-ports) | IW-01, IW-03, PC-01, S42 publisher-authority identity declaration |
| `concrete-identity-publisher-authority/error` | Concrete (`L1-CT` `torrent-core`): uniquely owned thread-safe `PublisherAuthorityIdentityError` preserving inner `HashingError`, `SignatureError`, `ChainFormsError`, & `ChainError` unchanged and recovering unconsumed single-use wrappers by move | `concrete-identity-publisher-authority/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [hashing-port](#import-hashing-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), [chain-port](#import-chain-port), [custody-and-identity-ports](#import-custody-and-identity-ports) | IW-01, IW-03, PC-01, XA-04, S42 publisher-authority identity error |
| `concrete-identity-publisher-authority/concrete` | See [concrete-identity-publisher-authority/concrete ownership](#concrete-identity-publisher-authorityconcrete-ownership) below | See [concrete-identity-publisher-authority/concrete ownership](#concrete-identity-publisher-authorityconcrete-ownership) below | IW-01@v3, IW-03@v3, PC-01@v3, S42@v3, CR-02@v4, CR-03@v4, CR-09@v4, LC-13@v4, XA-04 publisher-authority identity concrete |
| `adapter-submission-paymaster/settings` | Adapter (`L1-CT` `torrent-core`): `0-RTT`-rejecting `XA-11` TLS 1.3 paymaster/bundler endpoint URL, `Base` `ERC-4337` & `TorrentChain` / `Chain_PQ` `LC07` sponsorship bounds, `LC-10` liability ceilings, deadlines, backoff, & `fuzz/fuzz_targets/settings.rs` | [protocol-products](#import-protocol-products), [settlement-and-claim-ports](#import-settlement-and-claim-ports) | XA-01, LC-10, LC-13, LC07, RO-01, RO-02, XA-11, X33 bounded paymaster submission settings admission |
| `adapter-submission-paymaster/declaration` | Adapter (`L1-CT` `torrent-core`): static `SubmissionMemberDeclaration` (`SubmissionIdentifier::Paymaster`, `Sponsored`, zero separate `bundler` family `RO-01`, nonzero paid & `Lock` refused `RO-02`, `IntentCounter` `X33`, `XA-11` TLS 1.3, `Compensable`/`Resumable` finality) | `adapter-submission-paymaster/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [settlement-and-claim-ports](#import-settlement-and-claim-ports) | LC-13, LC07, RO-01, RO-02, XA-11, X33 paymaster submission declaration |
| `adapter-submission-paymaster/error` | Adapter (`L1-CT` `torrent-core`): uniquely owned thread-safe `PaymasterSubmissionError` confining HTTP/`rustls` handles locally, preserving inner `ClockError`, `IdempotencyStoreError`, `SignatureError`, `ChainFormsError`, & `ChainError`, & returning unconsumed `SignedIntentProduct` by move | `adapter-submission-paymaster/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [idempotency-store-port](#import-idempotency-store-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), [chain-port](#import-chain-port), [settlement-and-claim-ports](#import-settlement-and-claim-ports) | LC-13, LC07, RO-01, RO-02, XA-04, XA-11, X33 paymaster submission error |
| `adapter-submission-paymaster/adapter` | See [adapter-submission-paymaster/adapter ownership](#adapter-submission-paymasteradapter-ownership) below | See [adapter-submission-paymaster/adapter ownership](#adapter-submission-paymasteradapter-ownership) below | LC-10, LC-13@v3, LC07@v3, RO-01@v3, RO-02@v2, XA-03@v3, XA-04, XA-11@v2, X33@v3, CR-03@v4, CR-09@v4, RO-04, RO-05 paymaster submission adapter |
| `adapter-submission-relayer/settings` | Adapter (`L1-CT` `torrent-core`): `0-RTT`-rejecting `XA-11` TLS 1.3 relayer endpoint URL, pinned pure `ML-DSA-87` key, `Base` `ERC-4337` & `TorrentChain` / `Chain_PQ` `LC07` `SponsorshipEnvelope`/`QuotaAllowance` bounds, `LC-10` ceilings, deadlines, backoff, & `fuzz/fuzz_targets/settings.rs` | [protocol-products](#import-protocol-products), [settlement-and-claim-ports](#import-settlement-and-claim-ports) | XA-01, LC-10, LC-13, LC07, RO-01, RO-02, XA-11, X33 bounded relayer submission settings admission |
| `adapter-submission-relayer/declaration` | Adapter (`L1-CT` `torrent-core`): static `SubmissionMemberDeclaration` (`SubmissionIdentifier::Relayer`, `Sponsored`, zero separate `bundler` family `RO-01`, nonzero paid & `Lock` refused `RO-02`, `IntentCounter` `X33`, `XA-11` TLS 1.3 + pinned `ML-DSA-87`, `Compensable`/`Resumable` finality) | `adapter-submission-relayer/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [settlement-and-claim-ports](#import-settlement-and-claim-ports) | LC-13, LC07, RO-01, RO-02, XA-11, X33 relayer submission declaration |
| `adapter-submission-relayer/error` | Adapter (`L1-CT` `torrent-core`): uniquely owned thread-safe `RelayerSubmissionError` confining HTTP/`rustls` handles locally, preserving inner `ClockError`, `IdempotencyStoreError`, `SignatureError`, `ChainFormsError`, & `ChainError`, & returning unconsumed `SignedIntentProduct` by move | `adapter-submission-relayer/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [idempotency-store-port](#import-idempotency-store-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), [chain-port](#import-chain-port), [settlement-and-claim-ports](#import-settlement-and-claim-ports) | LC-13, LC07, RO-01, RO-02, XA-04, XA-11, X33 relayer submission error |
| `adapter-submission-relayer/adapter` | See [adapter-submission-relayer/adapter ownership](#adapter-submission-relayeradapter-ownership) below | See [adapter-submission-relayer/adapter ownership](#adapter-submission-relayeradapter-ownership) below | LC-10, LC-13@v3, LC07@v3, RO-01@v3, RO-02@v2, XA-03@v3, XA-04, XA-11@v2, X33@v3, CR-03@v4, CR-09@v4, RO-04, RO-05 relayer submission adapter |

#### adapter-custody-keyring/adapter ownership

- Dependencies (`L2` `host-platform`): `adapter-custody-keyring/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers) (`L0` `ct-boundary-wrappers`), [protocol-products](#import-protocol-products) (`L0` `ct-core-types` + `L1-CT` `chaintorrent-products`), [entropy-port](#import-entropy-port), [filesystem-port](#import-filesystem-port) (neutral `L1-CT`), [idempotency-store-port](#import-idempotency-store-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [kdf-port](#import-kdf-port), [signature-port](#import-signature-port), [chain-port](#import-chain-port), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) (`L2` `credential-store-port` only), [custody-and-identity-ports](#import-custody-and-identity-ports) (`custody-port`), & [telemetry-capture](#import-telemetry-capture) (`L0` `ct-test-support` `[dev-dependencies]`/`test-support`, `--exclude ct-test-support` on `wasm32`).
- Implements `Send`-future `ICustodyPort::invoke` (`Fresh` and `ResumeByKey`) backing `L2` `chaintorrentd`'s non-exportable Key Custody Oracle (`PC-2`, never exporting raw private keys across Surface 3 extension IPC), confining `holder_seed`, root authority keys, publisher seeds, and `R_Z`-erased single-use `IssuanceSecret` strictly to `DeviceRole::Root`, refusing `SecretCustodyClass::MemoryOnly` and `Q17g` pairwise pairing material, verifying re-derived public keys **and** held-envelope credential decryption before retiring old blobs and wrapping keys (`IW-02`, `IW-04`), and implementing `ICustodyPort`'s `RecoverRootFromHolderSeed` over `holder_seed: SecretWrapper` and `CustodyRecoveryMode`.
- Enforces non-breaking `E-UX-05` conformance (`DeviceRole::Root` + `XA-02` local presence on `ReadCustodiedMaterial` `9_u8` for backup export; `IW-05` resolved by [../../research/root-custody-recovery-ux-conclusion.md](../../research/root-custody-recovery-ux-conclusion.md) with zero `custody-port` or Milestone `#16a` API churn `R-PORT-COMPAT`).
- Declares `fuzz/fuzz_targets/adapter.rs` over untrusted on-disk custody blob framing, emits direct secret-free `tracing` spans/events with zero durations/timers, and verifies instrumentation in `#[cfg(test)]` exclusively via `L0` `ct-test-support` (`telemetry-capture/capture`).

#### concrete-identity-publisher-authority/concrete ownership

- Dependencies (`L1-CT` `torrent-core`): `concrete-identity-publisher-authority/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers) (`L0` `ct-boundary-wrappers`), [protocol-products](#import-protocol-products) (`L0` `ct-core-types` + `L1-CT` `chaintorrent-products`), [hashing-port](#import-hashing-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), [chain-port](#import-chain-port), and [custody-and-identity-ports](#import-custody-and-identity-ports) (`L1-CT` `identity-port`). Zero `tracing` or `L0` `ct-test-support` (`telemetry-capture`) dependency.
- Implements `Send`-future `IIdentityPort::invoke` for `ExplicitPublisher` authority binding (`IW-01`, `IW-03`, `PC-01`, `S42`), computing `W3C CID v1.0` `RFC 9964` `AKP` `sha2` `SHA-512` thumbprints (forbidding `priv` and mixed `publicKeyJwk`/`publicKeyMultibase`) and `ChainTorrentModuleLweEnvelopeKey2026` JCS `bytes64` DID anchors over `hashing-port/call`, validating Day-1 `ML-DSA-87` `pq_key_commitment` and recipient-only PoP bindings via `signature-port/call`, `chain-forms-port/call`, and `chain-port/call`, and passing `identity-port/call` producer and consumer contract runners.

#### adapter-submission-paymaster/adapter ownership

- Dependencies (`L1-CT` `torrent-core`): `adapter-submission-paymaster/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers) (`L0` `ct-boundary-wrappers`), [canonical-codec](#import-canonical-codec) (`L0` `ct-canonical-frame` `BS33` + Stage-1 `L1-CT` `ct-canonical-codec-evm`), [protocol-products](#import-protocol-products) (`L0` `ct-core-types` + `L1-CT` `chaintorrent-products`), [clock-port](#import-clock-port), [idempotency-store-port](#import-idempotency-store-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), [chain-port](#import-chain-port), [settlement-and-claim-ports](#import-settlement-and-claim-ports) (`L1-CT` `submission-port` only, zero `L3` `publisher-proof-port` edge), and [telemetry-capture](#import-telemetry-capture) (`L0` `ct-test-support` `[dev-dependencies]` / optional `test-support` only).
- Implements `Send`-future `ISubmissionPort::invoke` (`Fresh` and `ResumeByKey`) for `SubmissionIdentifier::Paymaster` over private `0-RTT`-rejecting `XA-11` `rustls` TLS 1.3 (`Base` `ERC-4337` & `TorrentChain` / `Chain_PQ` `LC07`, zero separate `bundler` family `RO-01`, refusing nonzero paid intents and `IntentActionKind::Lock` `RO-02`, explicit `IntentNonce` deduplication `X33`), declares `fuzz/fuzz_targets/adapter.rs` over untrusted paymaster/bundler wire responses, emits direct secret-free `tracing` spans/events with zero durations/timers, and verifies instrumentation in `#[cfg(test)]` exclusively via `L0` `ct-test-support` (`telemetry-capture/capture`).

#### adapter-submission-relayer/adapter ownership

- Dependencies (`L1-CT` `torrent-core`): `adapter-submission-relayer/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers) (`L0` `ct-boundary-wrappers`), [canonical-codec](#import-canonical-codec) (`L0` `ct-canonical-frame` `BS33` + Stage-1 `L1-CT` `ct-canonical-codec-evm`), [protocol-products](#import-protocol-products) (`L0` `ct-core-types` + `L1-CT` `chaintorrent-products`), [clock-port](#import-clock-port), [idempotency-store-port](#import-idempotency-store-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), [chain-port](#import-chain-port), [settlement-and-claim-ports](#import-settlement-and-claim-ports) (`L1-CT` `submission-port` only, zero `L3` `publisher-proof-port` edge), and [telemetry-capture](#import-telemetry-capture) (`L0` `ct-test-support` `[dev-dependencies]` / optional `test-support` only).
- Implements `Send`-future `ISubmissionPort::invoke` (`Fresh` and `ResumeByKey`) for `SubmissionIdentifier::Relayer` over private `0-RTT`-rejecting `XA-11` `rustls` TLS 1.3 + pinned pure `ML-DSA-87` (`Base` `ERC-4337` & `TorrentChain` / `Chain_PQ` native `LC07` `SponsorshipEnvelope`/`QuotaAllowance`, zero separate `bundler` family `RO-01`, refusing nonzero paid intents and `IntentActionKind::Lock` `RO-02`, explicit `IntentNonce` deduplication `X33`), declares `fuzz/fuzz_targets/adapter.rs` over untrusted relayer HTTP/JSON wire responses, emits direct secret-free `tracing` spans/events with zero durations/timers, and verifies instrumentation in `#[cfg(test)]` exclusively via `L0` `ct-test-support` (`telemetry-capture/capture`).

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_found["foundation-and-core-primitives.md (L0 ct-boundary-wrappers, ct-canonical-frame, ct-core-types, ct-test-support; L1-CT ct-canonical-codec-evm, chaintorrent-products)"]
        u_proc["process-and-custody-ports.md (L1-CT entropy, clock, filesystem, idempotency-store, at-rest-cipher ports)"]
        u_cryp["cryptographic-delivery-families.md (L1-CT hashing, kdf, signature, chain-forms ports)"]
        u_ledg["ledger-and-swarm-ports.md (L1-CT chain-port)"]
        u_hsvc["host-service-and-redirect-ports.md (L2 credential-store-port)"]
        u_custp["custody-and-identity-ports.md (L1-CT custody-port, identity-port)"]
        u_settp["settlement-and-claim-ports.md (L1-CT submission-port)"]
    end

    subgraph custody_pkg["L2 adapter-custody-keyring (Story 1, PC-2 Key Custody Oracle)"]
        direction TB
        ck_s["adapter-custody-keyring/settings"] --> ck_d["adapter-custody-keyring/declaration"] --> ck_e["adapter-custody-keyring/error"] --> ck_a["adapter-custody-keyring/adapter"]
    end

    subgraph id_pkg["L1-CT concrete-identity-publisher-authority (Story 1; 0 ct-test-support)"]
        direction TB
        ip_s["concrete-identity-publisher-authority/settings"] --> ip_d["concrete-identity-publisher-authority/declaration"] --> ip_e["concrete-identity-publisher-authority/error"] --> ip_c["concrete-identity-publisher-authority/concrete"]
    end

    subgraph sub_pkgs["L1-CT adapter-submission-paymaster & adapter-submission-relayer (Story 1)"]
        direction TB
        sp_s["adapter-submission-paymaster/settings"] --> sp_d["adapter-submission-paymaster/declaration"] --> sp_e["adapter-submission-paymaster/error"] --> sp_a["adapter-submission-paymaster/adapter"]
        sr_s["adapter-submission-relayer/settings"] --> sr_d["adapter-submission-relayer/declaration"] --> sr_e["adapter-submission-relayer/error"] --> sr_a["adapter-submission-relayer/adapter"]
    end

    u_found --> custody_pkg
    u_proc --> custody_pkg
    u_cryp --> custody_pkg
    u_ledg --> custody_pkg
    u_hsvc --> custody_pkg
    u_custp --> custody_pkg

    u_found --> id_pkg
    u_cryp --> id_pkg
    u_ledg --> id_pkg
    u_custp --> id_pkg

    u_found --> sub_pkgs
    u_proc --> sub_pkgs
    u_cryp --> sub_pkgs
    u_ledg --> sub_pkgs
    u_settp --> sub_pkgs

    subgraph downstream["Downstream Peer Consumers (Composition Roots Only)"]
        d_wf["workflows-and-composition.md"]
        d_shells["shells-services-and-release.md"]
    end

    ck_a --> d_wf
    ip_c --> d_wf
    sp_a --> d_wf
    sr_a --> d_wf
    ck_a --> d_shells
    ip_c --> d_shells
    sp_a --> d_shells
    sr_a --> d_shells
```

---

## Outbound Peer Connections

### Export: core-custody-identity-and-sponsored-submission-adapters
- **Producers:** `adapter-custody-keyring/{settings,declaration,error,adapter}`, `concrete-identity-publisher-authority/{settings,declaration,error,concrete}`, `adapter-submission-paymaster/{settings,declaration,error,adapter}`, `adapter-submission-relayer/{settings,declaration,error,adapter}`
- **Downstream consumers:**
  - [workflows-and-composition.md — Import: core-custody-identity-and-sponsored-submission-adapters](./workflows-and-composition.md#import-core-custody-identity-and-sponsored-submission-adapters)
  - [shells-services-and-release.md — Import: core-custody-identity-and-sponsored-submission-adapters](./shells-services-and-release.md#import-core-custody-identity-and-sponsored-submission-adapters)

---

## Threshold Splits

- **Folder split threshold:** All units in this subgroup (`16` internal Mermaid nodes, `4` packages) are mapped at `<package>/<folder>` source-unit resolution; any folder whose responsibility grows beyond one primary function or `< 600` lines per file splits into two flat child node folders ([standalone-signature.md](../../agents/standards/code/composition/standalone-signature.md), [file-length.md](../../agents/process/proof/file-length.md)).
- **Subgroup split threshold & cut seams ([./README.md](./README.md)):** This subgroup stays well below the `~450`-line and `~40`-node / `~100`-edge thresholds; if future additions cross either threshold, split along the zero-edge parallel seam into `core-custody-and-publisher-identity.md` (`adapter-custody-keyring`, `concrete-identity-publisher-authority`) and `sponsored-submission-adapters.md` (`adapter-submission-{paymaster,relayer}`).
