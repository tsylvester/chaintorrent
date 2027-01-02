# Dependency Subgroup: Onboarding, Identity & Package-Resolution Stage Concretes

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Three Ring 3a Story-1 (`US-DEV-SELF-HOST`) write-path irreversible application plan-stage concrete packages partitioned across `L2` `host-platform`, `L1-CT` `torrent-core`, and `L3` `chaintorrent-pkg`, implementing `install-stage-port`, `identity-stage-port`, and `resolution-stage-port`, mapped at flat `<package>/<folder>` **source-unit** resolution (`3` concrete packages, `19` flat child node folders, `6` coverage-guided fuzz targets, zero `bench.rs`, and zero `tracing` / `telemetry-capture` dependencies).
Covers neutralized `L2` `host-platform` `concrete-install-stage` (`5` flat node folders, `1` `settings` fuzz target; `InstallStageIdentifier::Coordinator` managing product-neutral base `chaintorrentd` + `L2` `host-settings` **only**, stripping `VsCodeExtension`, `NpmBootstrap`, `DesktopTauri`, `RedirectApplied`, `SupportedPackageManager`, and `PackageManagerRedirect` `Retired 2027-01-01` and shedding all `4` upward `L3` port edges — `redirect-port`, `package-host-port`, `ingest-port`, `publisher-proof-port` — from `32` down to `28` `L1-CT`/`L2` inner families).
Also covers `L1-CT` `torrent-core` `concrete-identity-stage` (`8` flat node folders, `4` fuzz targets including `fuzz_recovery_bundle_parse_and_admit` and `fuzz_recovery_bundle_decrypt_framing`; `IdentityStageIdentifier::AccountLifecycle` on Phase 2a `L0`/`L1-CT` split crates + co-owned concluded `IW-05` `.ctrecovery.json` `v1` + RustCrypto `argon2` + split-factor offline kits + 4-tier progressive gates + 4-phase round-trip verification + fail-closed `S0`–`S9` restore FSM above committed `ICustodyPort::invoke` with zero `custody-port` API churn `R-PORT-COMPAT`), and `L3` `chaintorrent-pkg`-relocated `concrete-resolution-stage` (`6` flat node folders, `1` `settings` fuzz target; `ResolutionStageIdentifier::HedgedResolution` relocated in Phase 2e over ECMA-427 PURL 5-axis `ecosystem-coordinate-port` / `package-host-port`, `L3` `ingest-port`, and neutral `u64` streaming `L1-CT` `cas-port`).
All three packages carry zero production edges to sibling concretes, adapters, or peer stages and are imported in production code solely by per-layer composition roots (`L2` `apps/installer` & `apps/daemon` in `workflows-and-composition.md` for `concrete-install-stage` and `concrete-identity-stage`; `L3` `ext-pkg-host`, `L4` `services/seed-host`, and `L1-CT` `apps/calibration` in `shells-services-and-release.md`; `[dev-dependencies]` contract-test targets wire declared real inner in-process concretes alongside OS/outside-service `port_substitute`s).

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers) (Phase 2a `L0` `ct-boundary-wrappers`)
- **Consumed by:** All `3` packages in this subgroup (`L2` `concrete-install-stage`, `L1-CT` `concrete-identity-stage`, `L3` `concrete-resolution-stage`)

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products) (Phase 2a `L0` `ct-core-types` + `ct-chain-boundary` & `L1-CT` outside-in 20-slot `BS33` `chaintorrent-products`)
- **Consumed by:** All `3` packages in this subgroup (`L2` `concrete-install-stage`, `L1-CT` `concrete-identity-stage`, `L3` `concrete-resolution-stage`)

### Import: entropy-port
- **Upstream source:** [process-and-custody-ports.md — Export: entropy-port](./process-and-custody-ports.md#export-entropy-port)
- **Consumed by:** `concrete-install-stage/{error,concrete}`, `concrete-identity-stage/{error,recovery_bundle,concrete}`

### Import: clock-port
- **Upstream source:** [process-and-custody-ports.md — Export: clock-port](./process-and-custody-ports.md#export-clock-port)
- **Consumed by:** `concrete-identity-stage/{error,restore_fsm,concrete}` (`chain-port/quorum_view` `τ_soft` freshness), `concrete-resolution-stage/{error,hedged_resolver,grant_and_prefetch,concrete}`

### Import: filesystem-port
- **Upstream source:** [process-and-custody-ports.md — Export: filesystem-port](./process-and-custody-ports.md#export-filesystem-port)
- **Consumed by:** `concrete-install-stage/{error,host_provisioning,concrete}`

### Import: idempotency-store-port
- **Upstream source:** [process-and-custody-ports.md — Export: idempotency-store-port](./process-and-custody-ports.md#export-idempotency-store-port)
- **Consumed by:** `concrete-install-stage/{error,concrete}`, `concrete-identity-stage/{error,restore_fsm,concrete}`, `concrete-resolution-stage/{error,grant_and_prefetch,concrete}`

### Import: at-rest-cipher-port
- **Upstream source:** [process-and-custody-ports.md — Export: at-rest-cipher-port](./process-and-custody-ports.md#export-at-rest-cipher-port)
- **Consumed by:** `concrete-install-stage/{error,concrete}`, `concrete-identity-stage/{error,concrete}`

### Import: hashing-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: hashing-port](./cryptographic-delivery-families.md#export-hashing-port)
- **Consumed by:** `concrete-install-stage/{error,concrete}`, `concrete-identity-stage/{error,recovery_bundle,offline_kit,backup_policy,restore_fsm,concrete}`, `concrete-resolution-stage/{error,hedged_resolver,grant_and_prefetch,concrete}`

### Import: kdf-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: kdf-port](./cryptographic-delivery-families.md#export-kdf-port)
- **Consumed by:** `concrete-install-stage/{error,concrete}`, `concrete-identity-stage/{error,recovery_bundle,restore_fsm,concrete}`

### Import: signature-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: signature-port](./cryptographic-delivery-families.md#export-signature-port)
- **Consumed by:** `concrete-install-stage/{error,concrete}`, `concrete-identity-stage/{error,recovery_bundle,backup_policy,restore_fsm,concrete}`

### Import: chain-forms-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: chain-forms-port](./cryptographic-delivery-families.md#export-chain-forms-port)
- **Consumed by:** `concrete-install-stage/{error,concrete}`, `concrete-identity-stage/{error,restore_fsm,concrete}`, `concrete-resolution-stage/{error,grant_and_prefetch,concrete}`

### Import: envelope-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: envelope-port](./cryptographic-delivery-families.md#export-envelope-port)
- **Consumed by:** `concrete-install-stage/{error,concrete}`, `concrete-identity-stage/{error,concrete}`

### Import: chain-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: chain-port](./ledger-and-swarm-ports.md#export-chain-port)
- **Consumed by:** `concrete-install-stage/{error,concrete}`, `concrete-identity-stage/{error,restore_fsm,concrete}`, `concrete-resolution-stage/{error,hedged_resolver,grant_and_prefetch,concrete}`

### Import: storage-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: storage-port](./ledger-and-swarm-ports.md#export-storage-port)
- **Consumed by:** `concrete-install-stage/{error,host_provisioning,concrete}`, `concrete-resolution-stage/{error,hedged_resolver,grant_and_prefetch,concrete}`

### Import: transport-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: transport-port](./ledger-and-swarm-ports.md#export-transport-port)
- **Consumed by:** `concrete-install-stage/{error,concrete}`, `concrete-resolution-stage/{error,hedged_resolver,grant_and_prefetch,concrete}`

### Import: discovery-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: discovery-port](./ledger-and-swarm-ports.md#export-discovery-port)
- **Consumed by:** `concrete-install-stage/{error,concrete}`, `concrete-resolution-stage/{error,hedged_resolver,grant_and_prefetch,concrete}`

### Import: seed-host-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: seed-host-port](./ledger-and-swarm-ports.md#export-seed-host-port)
- **Consumed by:** `concrete-install-stage/{error,concrete}`, `concrete-resolution-stage/{error,grant_and_prefetch,concrete}`

### Import: platform-boundary-ports
- **Upstream source:** [host-and-stage-ports.md — Export: platform-boundary-ports](./host-and-stage-ports.md#export-platform-boundary-ports)
- **Consumed by:** `concrete-install-stage/{error,host_provisioning,concrete}` (`L2` `platform-paths-port`, `ipc-port`, `artifact-verifier-port`)

### Import: host-service-and-redirect-ports
- **Upstream source:** [host-service-and-redirect-ports.md — Export: host-service-and-redirect-ports](./host-service-and-redirect-ports.md#export-host-service-and-redirect-ports)
- **Consumed by:** `concrete-install-stage/{error,host_provisioning,concrete}` (`L2` `lifecycle-port`, `credential-store-port`, `firewall-port` **only**; upward `L3` `redirect-port` edge shed in Phase 2e `Retired 2027-01-01`)

### Import: cas-package-and-ingest-ports
- **Upstream source:** [cas-package-and-ingest-ports.md — Export: cas-package-and-ingest-ports](./cas-package-and-ingest-ports.md#export-cas-package-and-ingest-ports)
- **Consumed by:** `concrete-install-stage/{error,host_provisioning,concrete}` (`L1-CT` neutral `cas-port` **only**; upward `L3` `package-host-port` & `ingest-port` edges shed in Phase 2e `Retired 2027-01-01`), `concrete-resolution-stage/{error,hedged_resolver,grant_and_prefetch,concrete}` (`L1-CT` neutral `u64` streaming `cas-port` + `L3` ECMA-427 PURL `ecosystem-coordinate-port` / `package-host-port` & `ingest-port`)

### Import: custody-and-identity-ports
- **Upstream source:** [custody-and-identity-ports.md — Export: custody-and-identity-ports](./custody-and-identity-ports.md#export-custody-and-identity-ports)
- **Consumed by:** `concrete-install-stage/{error,concrete}` (`custody-port`, `pairing-stage-port`, `wallet-port`, `identity-port`), `concrete-identity-stage/{error,backup_policy,restore_fsm,concrete}` (`custody-port`, `pairing-stage-port`, `wallet-port`, `identity-port`), `concrete-resolution-stage/{error,hedged_resolver,grant_and_prefetch,concrete}` (`custody-port`)

### Import: settlement-and-claim-ports
- **Upstream source:** [settlement-and-claim-ports.md — Export: settlement-and-claim-ports](./settlement-and-claim-ports.md#export-settlement-and-claim-ports)
- **Consumed by:** `concrete-install-stage/{error,concrete}` (`L1-CT` `payment-port`, `submission-port`, `claim-verifier-port` **only**; upward `L3` `publisher-proof-port` edge shed in Phase 2e `Retired 2027-01-01`), `concrete-identity-stage/{error,restore_fsm,concrete}` (`L1-CT` `submission-port`), `concrete-resolution-stage/{error,grant_and_prefetch,concrete}` (`L1-CT` `submission-port`)

### Import: consumption-and-delivery-stage-ports
- **Upstream source:** [consumption-and-delivery-stage-ports.md — Export: consumption-and-delivery-stage-ports](./consumption-and-delivery-stage-ports.md#export-consumption-and-delivery-stage-ports)
- **Consumed by:** `concrete-identity-stage/{settings,declaration,error,restore_fsm,concrete}` (`L1-CT` `identity-stage-port`), `concrete-resolution-stage/{error,hedged_resolver,concrete}` (`L1-CT` `consumption-stage-port`, `ResolutionInnerFamilySlot::ConsumptionStage`)

### Import: resolution-install-and-publish-stage-ports
- **Upstream source:** [resolution-install-and-publish-stage-ports.md — Export: resolution-install-and-publish-stage-ports](./resolution-install-and-publish-stage-ports.md#export-resolution-install-and-publish-stage-ports)
- **Consumed by:** `L2` `concrete-install-stage` (`L2` neutralized `install-stage-port`), `L3` `concrete-resolution-stage` (`L3` relocated `resolution-stage-port`)

---

## Components

| Source unit | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `concrete-install-stage/settings` | Concrete (`L2` `host-platform`): untrusted JSON configuration admission for active `chaintorrentd` probe timeout, checkpoint lease TTL, six-store-root defaults (`L2` `host-settings`), service elevation policy, artifact ceiling, & `CacheOnly`/`FullNetworked` defaults (`+ fuzz/fuzz_targets/settings.rs`) | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [resolution-install-and-publish-stage-ports](#import-resolution-install-and-publish-stage-ports) | XA-01, SI-03 to SI-06, SI-13, SI-15, SI-19, SI-20, IC-02 to IC-04, IC-07, IC-08 bounded `L2` install-stage settings admission |
| `concrete-install-stage/declaration` | Concrete (`L2` `host-platform`): neutralized static `InstallStageMemberDeclaration` (`InstallStageIdentifier::Coordinator`, `chaintorrentd` only; `L3` shell/redirect variants `Retired 2027-01-01`) across `9` input slots, `5` output slots, `8` relations, `28` `L1-CT`/`L2` inner families (shedding `4` `L3` edges), `7` operations, `8` checkpoints, & `Compensable`/`Resumable` finality | `concrete-install-stage/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [resolution-install-and-publish-stage-ports](#import-resolution-install-and-publish-stage-ports) | SI-03 to SI-06, SI-08 to SI-20, IC-01 to IC-05, IC-07, IC-08 (`SI-01`, `SI-02`, `SI-07`, `IC-06` `L3` coupling `Retired 2027-01-01` from `L2`) install-stage declaration |
| `concrete-install-stage/error` | Concrete (`L2` `host-platform`): uniquely owned thread-safe secret-free `InstallCoordinatorError` confining inner errors across all `28` declared `L1-CT`/`L2` inner families (zero `L3` port edges) and projecting into `InstallStageError` with by-move `UnconsumedInstallStageInputs` recovery | `concrete-install-stage/declaration` and all `28` declared `L1-CT`/`L2` inner family ports (see [concrete-install-stage/concrete ownership](#concrete-install-stageconcrete-ownership)) | SI-03 to SI-06, SI-08 to SI-20, IC-01 to IC-05, IC-07, IC-08, XA-04 install-stage coordinator error |
| `concrete-install-stage/host_provisioning` | Concrete (`L2` `host-platform`, `pub(crate)`): platform/artifact verify, six-store-root setup/migration, OS service & firewall rules, & 5-state `chaintorrentd` probe (no `L3` edges; `RedirectApplied` `Retired 2027-01-01`) | `concrete-install-stage/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [filesystem-port](#import-filesystem-port), [storage-port](#import-storage-port), [platform-boundary-ports](#import-platform-boundary-ports), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports), [resolution-install-and-publish-stage-ports](#import-resolution-install-and-publish-stage-ports) | SI-03..SI-06, SI-08, SI-13, SI-14, SI-16..SI-18, IC-02, IC-03, IC-07, IC-08 (`SI-07`, `IC-06` `Retired 2027-01-01`) host provisioning |
| `concrete-install-stage/concrete` | See [concrete-install-stage/concrete ownership](#concrete-install-stageconcrete-ownership) below | See [concrete-install-stage/concrete ownership](#concrete-install-stageconcrete-ownership) below | SI-03@v3 to SI-06@v3, SI-08@v3 to SI-20@v3, IC-01@v3 to IC-05@v3, IC-07@v4, IC-08@v3, XA-03@v4, XA-04 (`SI-01@v3`, `SI-02@v3`, `SI-07@v3`, `IC-06@v3` `L3` shell/redirect `Retired 2027-01-01` from `L2`) neutralized `L2` install-stage concrete |
| `concrete-identity-stage/settings` | Concrete (`L1-CT` `torrent-core`): untrusted JSON admission for `Argon2id` presets & hard bounds (`m in 19_456..=262_144`, `m*t <= 1_048_576`), `τ_soft` quorum freshness, `> 256` overflow chunking, `EC-04` view age ceiling, & `IW-02` upgrade policy (`+ fuzz/fuzz_targets/settings.rs`) | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [consumption-and-delivery-stage-ports](#import-consumption-and-delivery-stage-ports) | XA-01, IW-01 to IW-07, EC-04, LC-13, XA-06, NF-M13, X33 bounded `L1-CT` identity-stage settings admission |
| `concrete-identity-stage/declaration` | Concrete (`L1-CT` `torrent-core`): static `IdentityStageMemberDeclaration` (`IdentityStageIdentifier::AccountLifecycle`) across all `11` operations, `Evm`/`ChainPq` (`L0` `ct-chain-boundary` + `L1-CT` `chaintorrent-products`), recipient & `Q17g` pairwise forms, signing origins, `Root`/`Reader` roles, `11` capabilities, & mandatory `Compensable` upgrade finality | `concrete-identity-stage/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [consumption-and-delivery-stage-ports](#import-consumption-and-delivery-stage-ports) | IC-05, IW-01 to IW-07, EC-04, LC-13, X33 identity-stage declaration |
| `concrete-identity-stage/error` | Concrete (`L1-CT` `torrent-core`): uniquely owned thread-safe secret-free `IdentityLifecycleError` confining inner port errors unchanged (incl. `clock-port` & `chain-port/quorum_view`) plus recovery-bundle, offline-kit, gate, & `S0`–`S9` restore-FSM refusals | `concrete-identity-stage/declaration` and upstream ports in [concrete-identity-stage/concrete ownership](#concrete-identity-stageconcrete-ownership) | IW-01 to IW-07, EC-04, LC-13, CR-07, XA-04, X33 identity-stage error |
| `concrete-identity-stage/recovery_bundle` | See [concrete-identity-stage/recovery_bundle ownership](#concrete-identity-stagerecovery_bundle-ownership) below | `concrete-identity-stage/{settings,error}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [signature-port](#import-signature-port) | IW-05, CR-07, XA-01, NF-M13, X33 `.ctrecovery.json` `v1` + `argon2` + `2` `XA-01` fuzz targets |
| `concrete-identity-stage/offline_kit` | Concrete (`L1-CT` `torrent-core`): split-factor offline kits (zero plaintext `holder_seed` PDFs): default zero-secret `C-KIT-COMPANION-SHEET` (HTML/PDF & UTF-8 CLI/`IC-10`) & optional `C-KIT-ENCRYPTED-PAPER-QR` (QR v12–16 + pure-Rust `<= 65`-char chunked BIP-350 Bech32m; `+ fuzz/fuzz_targets/offline_kit.rs`) | `concrete-identity-stage/{error,recovery_bundle}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [hashing-port](#import-hashing-port) | IW-05, IC-10, CR-07, XA-01 split-factor offline recovery kits |
| `concrete-identity-stage/backup_policy` | Concrete (`L1-CT` `torrent-core`): deterministic 4-state `BackupStatus`, 4-tier progressive gate evaluator (Tier 0 `SI-20` silence through Tier 3 `SI-18` explicit removal), & 4-phase zero-plaintext setup round-trip verification (`BackupVerificationReceipt` `v1` + `RecoveryConfirmation`) | `concrete-identity-stage/{settings,error,recovery_bundle}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [hashing-port](#import-hashing-port), [signature-port](#import-signature-port), [custody-and-identity-ports](#import-custody-and-identity-ports) | IW-05, CR-07, SI-11, SI-14, SI-15, SI-18 to SI-20, ST-04, XA-02, PC-01, PC-03, RO-02, LC-01, LC-05 progressive gates & round-trip verify |
| `concrete-identity-stage/restore_fsm` | See [concrete-identity-stage/restore_fsm ownership](#concrete-identity-stagerestore_fsm-ownership) below | `concrete-identity-stage/{settings,declaration,error,recovery_bundle,backup_policy}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [idempotency-store-port](#import-idempotency-store-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), [chain-port](#import-chain-port), [custody-and-identity-ports](#import-custody-and-identity-ports), [settlement-and-claim-ports](#import-settlement-and-claim-ports), [consumption-and-delivery-stage-ports](#import-consumption-and-delivery-stage-ports) | IW-05, CR-07, LC-01, LC-13, CD-04, SI-14, SI-15, SI-20, XA-02, XA-03, XA-06, E-UX-05, X33 fail-closed `S0`–`S9` fresh-profile restore FSM |
| `concrete-identity-stage/concrete` | See [concrete-identity-stage/concrete ownership](#concrete-identity-stageconcrete-ownership) below | See [concrete-identity-stage/concrete ownership](#concrete-identity-stageconcrete-ownership) below | IW-01@v3 to IW-07@v3, EC-04@v3, LC-13@v3, X33@v3, XA-03@v4, XA-04, E-UX-05 `L1-CT` identity-stage concrete & contract conformance |
| `concrete-resolution-stage/settings` | Concrete (`L3` `chaintorrent-pkg`, relocated Phase 2e): untrusted JSON configuration admission for hedge delay, bounded grant-wait budget, health-probe deadline, grant batch size, prefetch concurrency, outage metadata version ceiling, & `DefaultHedged`/`CacheOnly` policy (`+ fuzz/fuzz_targets/settings.rs`) | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [resolution-install-and-publish-stage-ports](#import-resolution-install-and-publish-stage-ports) | XA-01, PR-03, PR-09 to PR-11, LC-12, SI-13, SI-20 bounded `L3` resolution-stage settings admission |
| `concrete-resolution-stage/declaration` | Concrete (`L3` `chaintorrent-pkg`, relocated Phase 2e): static `ResolutionStageMemberDeclaration` (`ResolutionStageIdentifier::HedgedResolution`) over PURL 5-axis `ecosystem-coordinate-port` / `package-host-port`, `L0` `HashCardProduct` + `L1-CT` 20-slot `BS33` `DeploymentHashCardProduct` (zero `alloy-*`), `5` operations, `10` cross-slot relations, & all `12` inner slots incl. `ConsumptionStage` | `concrete-resolution-stage/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [resolution-install-and-publish-stage-ports](#import-resolution-install-and-publish-stage-ports) | IC-05, PR-03, PR-06 to PR-12, LC-12, SI-13, SI-20 `L3` resolution-stage declaration |
| `concrete-resolution-stage/error` | Concrete (`L3` `chaintorrent-pkg`, relocated Phase 2e): uniquely owned thread-safe secret-free `HedgedResolutionError` confining inner errors across all `12` declared inner families plus `hashing-port`/`chain-forms-port` and projecting into `ResolutionStageError` with by-move single-use recovery | `concrete-resolution-stage/declaration` and upstream ports in [concrete-resolution-stage/concrete ownership](#concrete-resolution-stageconcrete-ownership) | PR-03, PR-06 to PR-12, LC-12, SI-13, SI-20, XA-04 `L3` resolution-stage error |
| `concrete-resolution-stage/hedged_resolver` | Concrete (`L3` `chaintorrent-pkg`, relocated Phase 2e, `pub(crate)`): `ResolvePackage` over PURL 5-axis coordinates & neutral `u64` streaming `cas-port` (`<= 1 MiB` slice / `<= 2 MiB` frame, `ContentByteLimitPolicy`; `"tarball"` & `1 GiB` caps `Retired 2027-01-01`; `SI-20` `CacheOnly` bypass vs. strict 5-stage hedged `PR-03` via `clock-port`, `PR-06` CAS isolation, `PR-07` BEP-52 `p == 0` / `p > 0` `consumption-stage-port` gate, `PR-08` non-blocking serve) + `SynthesizeOutagePackument` (`PR-09`) | `concrete-resolution-stage/{settings,declaration,error}` and upstream ports in [concrete-resolution-stage/concrete ownership](#concrete-resolution-stageconcrete-ownership) | PR-03, PR-06 to PR-09, SI-20 `L3` hedged resolution & outage metadata synthesis |
| `concrete-resolution-stage/grant_and_prefetch` | Concrete (`L3` `chaintorrent-pkg`, relocated Phase 2e, `pub(crate)`): lease-fenced `EnqueueGrantRequestBatch` (`PR-10`/`LC-12` `<= 256`, `$0.00` `Base` guard, zero-authorization open state), lease-fenced `PrefetchSetMatch` (`PR-11` deferral/pin/`SET_MATCH` refetch), & `EvaluateIndependenceHealth` (`PR-12`/`SI-13`) | `concrete-resolution-stage/{settings,declaration,error}` and upstream ports in [concrete-resolution-stage/concrete ownership](#concrete-resolution-stageconcrete-ownership) | PR-10 to PR-12, LC-12, SI-13, SI-20, XA-03 grant batching, `SET_MATCH` prefetch, & health |
| `concrete-resolution-stage/concrete` | See [concrete-resolution-stage/concrete ownership](#concrete-resolution-stageconcrete-ownership) below | See [concrete-resolution-stage/concrete ownership](#concrete-resolution-stageconcrete-ownership) below | PR-03, PR-06 to PR-12, LC-12, SI-13, SI-20, XA-03@v3, XA-04 `L3` resolution-stage concrete & contract conformance |

#### concrete-install-stage/concrete ownership

- Layer & product, process & cryptographic dependencies (`L2` `host-platform`, zero `L3`/`L4` edges): `concrete-install-stage/{settings,declaration,error,host_provisioning}`, [boundary-wrappers](#import-boundary-wrappers) (`L0` `ct-boundary-wrappers`), [protocol-products](#import-protocol-products) (`L0` `ct-core-types` + `L1-CT` `chaintorrent-products`), [entropy-port](#import-entropy-port), [filesystem-port](#import-filesystem-port) (neutralized `L1-CT`), [idempotency-store-port](#import-idempotency-store-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), and [envelope-port](#import-envelope-port).
- Ledger, swarm, `L2` host & `L1-CT`/`L2` stage deps (`28` families; shedding `4` `L3` edges `redirect-port`, `package-host-port`, `ingest-port`, `publisher-proof-port` `Retired 2027-01-01`): [chain-port](#import-chain-port), [storage-port](#import-storage-port), [transport-port](#import-transport-port), [discovery-port](#import-discovery-port), [seed-host-port](#import-seed-host-port), [platform-boundary-ports](#import-platform-boundary-ports), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) (`L2` only), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports) (`cas-port` only), [custody-and-identity-ports](#import-custody-and-identity-ports), [settlement-and-claim-ports](#import-settlement-and-claim-ports) (`L1-CT` only), & [resolution-install-and-publish-stage-ports](#import-resolution-install-and-publish-stage-ports) (`L2` `install-stage-port`). Zero `tracing`/`telemetry-capture`.
- Implements `Send`-future `IInstallStagePort::invoke` (`Fresh` and `ResumeByKey`) for `InstallStageIdentifier::Coordinator` across all `7` operations (`CleanInstall`, `IdempotentReinstall`, `ResumeInterrupted`, `StoreRootMigration`, `Repair`, `SignedAtomicUpdate`, `StatePreservingUninstall`) managing product-neutral base `chaintorrentd` + `L2` `host-settings` **only** (`VsCodeExtension`, `NpmBootstrap`, `DesktopTauri`, `RedirectApplied`, `SupportedPackageManager`, and `PackageManagerRedirect` `Retired 2027-01-01` from `L2` and handled independently by `L3` `chaintorrent-pkg`, `IC-01`).
- Enforces `install-stage-port/acceptance` ahead of decode, lease-fenced 8-checkpoint `idempotency-store-port` + `at-rest-cipher-port` custody (`SI-15`, `IC-07`, `XA-03`), and `SI-20` `CacheOnly` zero-identity/zero-network isolation vs. `FullNetworked` onboarding (`SI-09`–`SI-12`, `SI-19`, `SI-20`), passing `install-stage-port/call` producer & consumer contract runners (wiring declared real inner in-process concretes in `[dev-dependencies]` alongside OS/outside-service `port_substitute`s).

#### concrete-identity-stage/recovery_bundle ownership

- Layer & dependencies (`L1-CT` `torrent-core` on Phase 2a `L0`/`L1-CT` split crates, zero `L2`/`L3` edges): consumes `L0` `ct-boundary-wrappers`, `ct-core-types`, `ct-crypto-merkle` (`CT-KEY-COMMIT-V1`), and `ct-crypto-mldsa` (`ML-DSA-87`), plus `L1-CT` `chaintorrent-products` and `ct-canonical-codec-evm`.
- Implements the pure symmetric + PQ-native `.ctrecovery.json` (`bundle_version: "v1"`, zero ECC/AEC) encoder and `XA-01` bounded untrusted intake parser (`<= 32_768` B pre-parse, JSON depth `<= 4`, strict duplicate-key and unknown-field refusal, `Argon2id` bounds `m in 19_456..=262_144`, `t in 2..=16`, `p in 1..=8`, `m >= 8*p`, `38_912 <= m*t <= 1_048_576`), canonical binary AAD (`b"CT-RECOVERY-BUNDLE-AAD-V1"`), `Argon2id` (`64 MiB`/`19 MiB`/`256 MiB`) via admitted RustCrypto `argon2` (`MIT OR Apache-2.0`, `#![forbid(unsafe_code)]`, `alloc`+`zeroize`, `hash_password_into`; `NF-M13`) and 256-bit `recovery_key_kmac256`.
- Derives `KMAC256` `aead_key` + constant-time `CMT-4` `key_commitment`, seals single-use `AES-256-GCM` with optional pre-KDF `ML-DSA-87` provenance (`ctx = "chaintorrent.recovery-bundle.v1"`), enforces EFF 6/8-word & NIST SP 800-63B-4 passphrase policy, preserves additive V2 seams (`D-V2-{SLIP39-THRESHOLD-SHARES,HSM-WRAPPING-PKCS11-V32,SPLIT-SECRET-2SKD}`), and owns both coverage-guided fuzz targets (`fuzz/fuzz_targets/fuzz_recovery_bundle_parse_and_admit.rs`, `fuzz/fuzz_targets/fuzz_recovery_bundle_decrypt_framing.rs`).

#### concrete-identity-stage/restore_fsm ownership

- Implements the fail-closed `S0`–`S9` fresh-profile `DeviceRole::Root` restore FSM in `L1-CT` `concrete-identity-stage` above committed `ICustodyPort::invoke` (`R-PORT-COMPAT`, zero `custody-port` API churn): `SI-20` isolation, `SI-14` healthy-profile preservation, `reconcile_custody` crash resume (`SI-15`, `XA-03`), 3-layer `DeviceRole::Reader` refusal, explicit two-branch fresh-profile gate (zero error fallback to Create), local `L0` `ct-crypto-merkle` `CT-KEY-COMMIT-V1` + AAD + `B_freeze` `Base -> TorrentChain` (`Chain_PQ`) continuity, and 2-of-3 `XA-06` `chain-port/quorum_view` pre-flight via `clock-port` `τ_soft` (hard-halting with zero custody writes on unreachable/stale/divergent quorum).
- Enforces the quorum-confirmed `S4B` pre-binding gate (`TorrentChain` / `Chain_PQ` native `L0` `ct-chain-boundary::CtJmtStateProofPacket { is_inclusion: false }`; Stage-1 `Base` fail-closed pending `D-CHAIN-PORT-UNBOUND-ACCOUNT-VIEW`), `PreserveBindings` vs. opt-in on-chain-first `ML-DSA-87` `ExplicitRotation`, single-call `RecoverRootFromHolderSeed` (`7_u8`, `<= 256`) + immediate `holder_seed` zeroization + checkpointed `PersistEntitlementEnvelope` (`4_u8`) `> 256` overflow batching (`E-UX-05`) + `CD-04` lazy fallback, and `LC-13` active-signer revocation audit with last-`ControlBranch` guard.

#### concrete-identity-stage/concrete ownership

- Product, process & cryptographic dependencies (`L1-CT` `torrent-core`, `L0` + `L1-CT` only, zero `L2`/`L3` edges): `concrete-identity-stage/{settings,declaration,error,recovery_bundle,offline_kit,backup_policy,restore_fsm}`, [boundary-wrappers](#import-boundary-wrappers) (`L0` `ct-boundary-wrappers`), [protocol-products](#import-protocol-products) (`L0` `ct-core-types` + `ct-chain-boundary` & `L1-CT` `chaintorrent-products`), [entropy-port](#import-entropy-port), [clock-port](#import-clock-port), [idempotency-store-port](#import-idempotency-store-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), and [envelope-port](#import-envelope-port).
- Ledger, custody, settlement & stage dependencies: [chain-port](#import-chain-port), [custody-and-identity-ports](#import-custody-and-identity-ports), [settlement-and-claim-ports](#import-settlement-and-claim-ports) (`L1-CT` `submission-port`), and [consumption-and-delivery-stage-ports](#import-consumption-and-delivery-stage-ports) (`L1-CT` `identity-stage-port`). Zero `tracing` or `telemetry-capture` dependency.
- Implements `Send`-future `IIdentityStagePort::invoke` (`Fresh` and `ResumeByKey`) for `IdentityStageIdentifier::AccountLifecycle` across all `11` operations (`BindIdentity`, `RegisterEnvelopeKeys`, `RotatePqKeyCommitment`, `CoordinateQ17gPairing`, `AdmitDevice`, `RescopeDevice`, `RevokeDevice`, `PurgeRevokedDeviceLocalState`, `UpgradeCustodyInPlace`, `RecoverIdentity`, `RotateAuthority`), enforcing `identity-stage-port/acceptance` ahead of decode, delegating `RecoverIdentity` to `restore_fsm`, coordinating `Q17g` pairing via `pairing-stage-port`, `EC-04` revoked-device local purge, `Compensable` `IW-02`/`IW-04` custody upgrade, `IW-06` authority rotation, `X33` `ML-DSA-87` rotation guard, lease-fenced `idempotency-store-port` + `at-rest-cipher-port` custody, and passing `identity-stage-port/call` producer & consumer contract runners (wiring declared real inner in-process concretes in `[dev-dependencies]` alongside OS/outside-service `port_substitute`s).

#### concrete-resolution-stage/concrete ownership

- Layer & product, process & cryptographic dependencies (`L3` `chaintorrent-pkg`, relocated out of `L1-CT` in Phase 2e): `concrete-resolution-stage/{settings,declaration,error,hedged_resolver,grant_and_prefetch}`, [boundary-wrappers](#import-boundary-wrappers) (`L0` `ct-boundary-wrappers`), [protocol-products](#import-protocol-products) (`L0` `ct-core-types` 15-slot `HashCardProduct` + `9`-slot `MetaRefProduct` & `L1-CT` outside-in 20-slot `BS33` `chaintorrent-products::DeploymentHashCardProduct` zero `alloy-*`, replacing `Retired 2027-01-01` 24-slot `EvmAbiCodec`), [clock-port](#import-clock-port), [idempotency-store-port](#import-idempotency-store-port), [hashing-port](#import-hashing-port), and [chain-forms-port](#import-chain-forms-port).
- Ledger, swarm, neutral CAS, `L3` PURL, custody & stage dependencies: [chain-port](#import-chain-port), [storage-port](#import-storage-port), [transport-port](#import-transport-port), [discovery-port](#import-discovery-port), [seed-host-port](#import-seed-host-port), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports) (`L1-CT` neutral `u64` streaming `cas-port` + `L3` ECMA-427 PURL 5-axis `ecosystem-coordinate-port` / `package-host-port` & `L3` `ingest-port`), [custody-and-identity-ports](#import-custody-and-identity-ports) (`custody-port`), [settlement-and-claim-ports](#import-settlement-and-claim-ports) (`L1-CT` `submission-port`), [consumption-and-delivery-stage-ports](#import-consumption-and-delivery-stage-ports) (`L1-CT` `consumption-stage-port`), and [resolution-install-and-publish-stage-ports](#import-resolution-install-and-publish-stage-ports) (`L3` `resolution-stage-port`). Zero `tracing` or `telemetry-capture` dependency.
- Implements `Send`-future `IResolutionStagePort::invoke` (`Fresh`/`ResumeByKey`) for `HedgedResolution` across all `5` ops (`ResolvePackage`, `SynthesizeOutagePackument`, `EnqueueGrantRequestBatch`, `PrefetchSetMatch`, `EvaluateIndependenceHealth`) via `hedged_resolver` and `grant_and_prefetch` (wired only in `L3` `ext-pkg-host`; shed from `L2` `apps/{installer,daemon}`).
  Enforces `resolution-stage-port/acceptance`, `SI-20` cache-only isolation, neutral `u64` Content Object streaming (`<= 1 MiB` slice / `<= 2 MiB` frame, `ContentByteLimitPolicy`), BEP-52 `p == 0`/`p > 0` isolation, `FencingToken` lease custody via `idempotency-store-port`, lock-free `.await`, and `resolution-stage-port/call` contract runners (real inner concretes in `[dev-dependencies]` + OS/service `port_substitute`s).

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_found["foundation-and-core-primitives.md (L0 ct-boundary-wrappers, ct-core-types, ct-chain-boundary & L1-CT chaintorrent-products)"]
        u_proc["process-and-custody-ports.md (entropy, clock, filesystem, idempotency-store, at-rest-cipher ports)"]
        u_cryp["cryptographic-delivery-families.md (hashing, kdf, signature, chain-forms, envelope ports)"]
        u_ledg["ledger-and-swarm-ports.md (chain, storage, transport, discovery, seed-host ports)"]
        u_hostp["host-and-stage-ports.md + 6 split host/CAS/custody/settlement/stage port peers (zero L3 edges into L2 concrete-install-stage)"]
    end

    subgraph inst_pkg["L2 concrete-install-stage (InstallStageIdentifier::Coordinator — chaintorrentd only, 28 L1-CT/L2 inner families)"]
        direction TB
        in_s["concrete-install-stage/settings (+ fuzz)"] --> in_d["concrete-install-stage/declaration"] --> in_e["concrete-install-stage/error"] --> in_hp["concrete-install-stage/host_provisioning"] --> in_c["concrete-install-stage/concrete"]
    end

    subgraph id_pkg["L1-CT concrete-identity-stage (IdentityStageIdentifier::AccountLifecycle + IW-05)"]
        direction TB
        id_s["concrete-identity-stage/settings (+ fuzz)"] --> id_d["concrete-identity-stage/declaration"] --> id_e["concrete-identity-stage/error"] --> id_rb["concrete-identity-stage/recovery_bundle (+ 2 fuzz)"] --> id_ok["concrete-identity-stage/offline_kit (+ fuzz)"] --> id_c["concrete-identity-stage/concrete"]
        id_rb --> id_bp["concrete-identity-stage/backup_policy"] --> id_rf["concrete-identity-stage/restore_fsm"] --> id_c
    end

    subgraph res_pkg["L3 concrete-resolution-stage (ResolutionStageIdentifier::HedgedResolution — relocated Phase 2e)"]
        direction TB
        rs_s["concrete-resolution-stage/settings (+ fuzz)"] --> rs_d["concrete-resolution-stage/declaration"] --> rs_e["concrete-resolution-stage/error"] --> rs_hr["concrete-resolution-stage/hedged_resolver"] --> rs_c["concrete-resolution-stage/concrete"]
        rs_e --> rs_gp["concrete-resolution-stage/grant_and_prefetch"] --> rs_c
    end

    u_found --> inst_pkg
    u_proc --> inst_pkg
    u_cryp --> inst_pkg
    u_ledg --> inst_pkg
    u_hostp --> inst_pkg
    u_found --> id_pkg
    u_proc --> id_pkg
    u_cryp --> id_pkg
    u_ledg --> id_pkg
    u_hostp --> id_pkg
    u_found --> res_pkg
    u_proc --> res_pkg
    u_cryp --> res_pkg
    u_ledg --> res_pkg
    u_hostp --> res_pkg

    subgraph downstream["Downstream Peer Consumers (Composition Roots Only)"]
        d_wf["workflows-and-composition.md (L2 apps/installer & apps/daemon)"]
        d_shells["shells-services-and-release.md (L3 ext-pkg-host, L4 services/seed-host, L1-CT apps/calibration)"]
    end

    in_c --> d_wf
    id_c --> d_wf
    id_c --> d_shells
    rs_c --> d_shells
```

---

## Outbound Peer Connections

### Export: onboarding-identity-and-resolution-stage-concretes
- **Producers:** `L2` `host-platform` `concrete-install-stage` (`5` folders, `1` fuzz target; `chaintorrentd` only, zero `L3` edges, wired by `L2` `apps/installer`), `L1-CT` `torrent-core` `concrete-identity-stage` (`8` folders, `4` fuzz targets incl. `IW-05` `fuzz_recovery_bundle_parse_and_admit` & `fuzz_recovery_bundle_decrypt_framing`, wired by `L2` `apps/installer` & `apps/daemon`, `L4` `services/seed-host`, and `L1-CT` `apps/calibration`), `L3` `chaintorrent-pkg`-relocated `concrete-resolution-stage` (`6` folders, `1` fuzz target, wired solely by `L3` `ext-pkg-host`)
- **Downstream consumers:**
  - [workflows-and-composition.md — Import: onboarding-identity-and-resolution-stage-concretes](./workflows-and-composition.md#import-onboarding-identity-and-resolution-stage-concretes)
  - [shells-services-and-release.md — Import: onboarding-identity-and-resolution-stage-concretes](./shells-services-and-release.md#import-onboarding-identity-and-resolution-stage-concretes)

---

## Threshold Splits

- **Cluster split threshold:** All `3` packages in this subgroup are refined to flat `<package>/<folder>` source-unit resolution (`19` internal Mermaid nodes, well under the `~450`-line / `~40`-node / `~100`-edge triggers in [./README.md](./README.md)).
- **Further splits:** None anticipated; sibling stage concretes (`concrete-sidecar-stage`, `concrete-consumption-stage`, `concrete-delivery-stage`, `concrete-first-finder-stage`, `concrete-publish-stage`, `concrete-claim-stage`) remain in [host-custody-and-submission-adapters.md](./host-custody-and-submission-adapters.md) until their own milestones refine.
