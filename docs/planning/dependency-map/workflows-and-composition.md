# Dependency Subgroup: Plan Orchestrator, Saga Completer, Settings Catalogue & Core Composition Roots

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Five-phase `#![forbid(unsafe_code)]` generic `L1-CT` `torrent-core` DAG fold and saga engine (`plan-engine`, replacing `Retired 2027-01-01` 46-family `plan-orchestrator` over `C: FamilyCatalog` + `CombinedCatalog<A, B>`, shedding `43` edges: `12` upward [`7` `L2` + `5` `L3`] + `31` non-`plan-engine` `L1-CT` domain-port edges, and keeping only `L0` `ct-boundary-wrappers`, `L1-CT` `{clock,idempotency-store,at-rest-cipher,operator-escalation}-port`, and `serde_json`).
Also covers the decoupled `L2` `host-platform` settings framework (`host-settings`, replacing `Retired 2027-01-01` 70-variant `settings-catalogue` with `~62` universal host/core settings, shedding `4` `L3` edges `{package-host,ingest,redirect,publisher-proof}-port` with zero lower-layer extension-schema registry, paired with closed `L3` product settings in `chaintorrent-pkg`) mapped at build-view-owned flat `<package>/<folder>` **source-unit** resolution.
Followed by unrefined `L2` `host-platform` Surface 2 `host-ipc-sdk`, Surface 3 `#![forbid(unsafe_code)]` `wasm-host` extension host + non-exportable Key Custody Oracle (`PC-2`), and product-neutral `apps/installer` and `apps/daemon` (`chaintorrentd`) **composition-root clusters** (held until Phase 3c `CRQ-COMPOSITION-ROOT-HOLDS`, wiring `HostBaseCatalog` concretes/adapters via `wiring` edges with zero compiled-in `L3` product/npm edges `Retired 2027-01-01`, flushing instrumentation last `NF-R13`, and running named plan tests).

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers)
- **Consumed by:** `plan-engine/{error,plan_intake,declaration_graph,fold,saga_runner,completer}` (`L0` `ct-boundary-wrappers`; replaces `Retired 2027-01-01` `plan-orchestrator/*`), `host-settings/{declaration,error,admission,document_codec,catalogue}` (replaces `Retired 2027-01-01` `settings-catalogue/*`), `host-ipc-sdk`, `wasm-host`, `apps/installer`, `apps/daemon`

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products)
- **Consumed by:** `host-settings/{declaration,admission,document_codec,catalogue}` (`L0` `ct-core-types` + `L1-CT` `chaintorrent-products`; shed from `L1-CT` `plan-engine`), `host-ipc-sdk`, `wasm-host`, `apps/installer`, `apps/daemon`

### Import: entropy-port
- **Upstream source:** [process-and-custody-ports.md — Export: entropy-port](./process-and-custody-ports.md#export-entropy-port)
- **Consumed by:** `apps/installer`, `apps/daemon` (shed from `L1-CT` `plan-engine`)

### Import: clock-port
- **Upstream source:** [process-and-custody-ports.md — Export: clock-port](./process-and-custody-ports.md#export-clock-port)
- **Consumed by:** `plan-engine/{saga_runner,completer}` (replaces `Retired 2027-01-01` `plan-orchestrator/*`), `host-settings/catalogue`, `host-ipc-sdk`, `wasm-host`, `apps/installer`, `apps/daemon`

### Import: filesystem-port
- **Upstream source:** [process-and-custody-ports.md — Export: filesystem-port](./process-and-custody-ports.md#export-filesystem-port)
- **Consumed by:** `apps/installer`, `apps/daemon` (shed from `L1-CT` `plan-engine`)

### Import: idempotency-store-port
- **Upstream source:** [process-and-custody-ports.md — Export: idempotency-store-port](./process-and-custody-ports.md#export-idempotency-store-port)
- **Consumed by:** `plan-engine/{saga_runner,completer}` (replaces `Retired 2027-01-01` `plan-orchestrator/*`), `apps/installer`, `apps/daemon`

### Import: at-rest-cipher-port
- **Upstream source:** [process-and-custody-ports.md — Export: at-rest-cipher-port](./process-and-custody-ports.md#export-at-rest-cipher-port)
- **Consumed by:** `plan-engine/saga_runner` (replaces `Retired 2027-01-01` `plan-orchestrator/*`), `apps/installer`, `apps/daemon`

### Import: operator-escalation-port
- **Upstream source:** [process-and-custody-ports.md — Export: operator-escalation-port](./process-and-custody-ports.md#export-operator-escalation-port)
- **Consumed by:** `plan-engine/completer` (replaces `Retired 2027-01-01` `plan-orchestrator/*`), `apps/installer`, `apps/daemon`

### Import: hashing-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: hashing-port](./cryptographic-delivery-families.md#export-hashing-port)
- **Consumed by:** `apps/installer`, `apps/daemon` (shed from `L1-CT` `plan-engine`)

### Import: kdf-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: kdf-port](./cryptographic-delivery-families.md#export-kdf-port)
- **Consumed by:** `apps/installer`, `apps/daemon` (shed from `L1-CT` `plan-engine`)

### Import: signature-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: signature-port](./cryptographic-delivery-families.md#export-signature-port)
- **Consumed by:** `apps/installer`, `apps/daemon` (shed from `L1-CT` `plan-engine`)

### Import: chain-forms-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: chain-forms-port](./cryptographic-delivery-families.md#export-chain-forms-port)
- **Consumed by:** `apps/installer`, `apps/daemon` (shed from `L1-CT` `plan-engine`)

### Import: kem-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: kem-port](./cryptographic-delivery-families.md#export-kem-port)
- **Consumed by:** `apps/daemon` (shed from `L1-CT` `plan-engine`)

### Import: envelope-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: envelope-port](./cryptographic-delivery-families.md#export-envelope-port)
- **Consumed by:** `apps/installer`, `apps/daemon` (shed from `L1-CT` `plan-engine`)

### Import: proof-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: proof-port](./cryptographic-delivery-families.md#export-proof-port)
- **Consumed by:** `apps/daemon` (shed from `L1-CT` `plan-engine`)

### Import: chain-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: chain-port](./ledger-and-swarm-ports.md#export-chain-port)
- **Consumed by:** `host-settings/{declaration,admission}`, `apps/installer`, `apps/daemon` (shed from `L1-CT` `plan-engine`)

### Import: storage-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: storage-port](./ledger-and-swarm-ports.md#export-storage-port)
- **Consumed by:** `host-settings/{error,catalogue}`, `apps/installer`, `apps/daemon` (shed from `L1-CT` `plan-engine`)

### Import: transport-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: transport-port](./ledger-and-swarm-ports.md#export-transport-port)
- **Consumed by:** `host-settings/{declaration,admission}`, `apps/installer`, `apps/daemon` (shed from `L1-CT` `plan-engine`)

### Import: discovery-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: discovery-port](./ledger-and-swarm-ports.md#export-discovery-port)
- **Consumed by:** `host-settings/{declaration,admission}`, `apps/installer`, `apps/daemon` (shed from `L1-CT` `plan-engine`)

### Import: seed-host-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: seed-host-port](./ledger-and-swarm-ports.md#export-seed-host-port)
- **Consumed by:** `host-settings/{declaration,admission}`, `apps/installer`, `apps/daemon` (shed from `L1-CT` `plan-engine`)

### Import: cipher-port
- **Upstream source:** [host-and-stage-ports.md — Export: cipher-port](./host-and-stage-ports.md#export-cipher-port)
- **Consumed by:** `apps/daemon` (shed from `L1-CT` `plan-engine`)

### Import: sidecar-stage-port
- **Upstream source:** [host-and-stage-ports.md — Export: sidecar-stage-port](./host-and-stage-ports.md#export-sidecar-stage-port)
- **Consumed by:** `apps/daemon` (shed from `L1-CT` `plan-engine`)

### Import: platform-boundary-ports
- **Upstream source:** [host-and-stage-ports.md — Export: platform-boundary-ports](./host-and-stage-ports.md#export-platform-boundary-ports)
- **Consumed by:** `host-settings/{declaration,admission,catalogue}`, `host-ipc-sdk`, `wasm-host`, `apps/installer`, `apps/daemon` (shed from `L1-CT` `plan-engine`)

### Import: host-service-and-redirect-ports
- **Upstream source:** [host-service-and-redirect-ports.md — Export: host-service-and-redirect-ports](./host-service-and-redirect-ports.md#export-host-service-and-redirect-ports)
- **Consumed by:** `host-settings/{declaration,admission,catalogue}` (`L2` `firewall-port` only; `L3` `redirect-port` shed), `apps/installer`, `apps/daemon` (`L2` `lifecycle`, `credential-store`, `firewall` only; `L3` `redirect-port` shed from `L1-CT` `plan-engine` & `L2` roots `Retired 2027-01-01`)

### Import: cas-package-and-ingest-ports
- **Upstream source:** [cas-package-and-ingest-ports.md — Export: cas-package-and-ingest-ports](./cas-package-and-ingest-ports.md#export-cas-package-and-ingest-ports)
- **Consumed by:** `host-settings/{declaration,admission}` (`L1-CT` `cas-port` only; `L3` `package-host-port` & `ingest-port` shed), `apps/installer`, `apps/daemon` (`L1-CT` `cas-port` only; `L3` `package-host-port` & `ingest-port` shed from `L1-CT` `plan-engine` & `L2` roots `Retired 2027-01-01`)

### Import: custody-and-identity-ports
- **Upstream source:** [custody-and-identity-ports.md — Export: custody-and-identity-ports](./custody-and-identity-ports.md#export-custody-and-identity-ports)
- **Consumed by:** `host-settings/{declaration,admission}` (`custody-port`, `pairing-stage-port`, `wallet-port`), `wasm-host` (`PC-2` Key Custody Oracle boundary), `apps/installer`, `apps/daemon` (shed from `L1-CT` `plan-engine`)

### Import: settlement-and-claim-ports
- **Upstream source:** [settlement-and-claim-ports.md — Export: settlement-and-claim-ports](./settlement-and-claim-ports.md#export-settlement-and-claim-ports)
- **Consumed by:** `host-settings/{declaration,admission}` (`L1-CT` `payment-port` & `claim-verifier-port` only; `L3` `publisher-proof-port` shed), `apps/installer`, `apps/daemon` (`L1-CT` `payment`, `submission`, `claim-verifier` only; `L3` `publisher-proof-port` shed to `L3` `services/package-claim-verifier`; shed from `L1-CT` `plan-engine`)

### Import: consumption-and-delivery-stage-ports
- **Upstream source:** [consumption-and-delivery-stage-ports.md — Export: consumption-and-delivery-stage-ports](./consumption-and-delivery-stage-ports.md#export-consumption-and-delivery-stage-ports)
- **Consumed by:** `apps/installer`, `apps/daemon` (shed from `L1-CT` `plan-engine`)

### Import: resolution-install-and-publish-stage-ports
- **Upstream source:** [resolution-install-and-publish-stage-ports.md — Export: resolution-install-and-publish-stage-ports](./resolution-install-and-publish-stage-ports.md#export-resolution-install-and-publish-stage-ports)
- **Consumed by:** `apps/installer`, `apps/daemon` (`L2` `install-stage-port` and `L1-CT` `publish-stage-port`, `claim-stage-port` only; `L3` `resolution-stage-port` shed to `L3` `ext-pkg-host`; shed from `L1-CT` `plan-engine`)

### Import: primary-entropy-adapter
- **Upstream source:** [cryptographic-and-process-concretes.md — Export: primary-entropy-adapter](./cryptographic-and-process-concretes.md#export-primary-entropy-adapter)
- **Consumed by:** `apps/installer` (`wiring`), `apps/daemon` (`wiring`)

### Import: primary-and-symmetric-cryptographic-concretes
- **Upstream source:** [cryptographic-and-process-concretes.md — Export: primary-and-symmetric-cryptographic-concretes](./cryptographic-and-process-concretes.md#export-primary-and-symmetric-cryptographic-concretes)
- **Consumed by:** `apps/installer` (`wiring`), `apps/daemon` (`wiring`)

### Import: process-and-custody-adapters
- **Upstream source:** [process-and-custody-adapters.md — Export: process-and-custody-adapters](./process-and-custody-adapters.md#export-process-and-custody-adapters)
- **Consumed by:** `apps/installer` (`wiring`), `apps/daemon` (`wiring`)

### Import: signature-and-chain-forms-concretes
- **Upstream source:** [signature-and-chain-forms-concretes.md — Export: signature-and-chain-forms-concretes](./signature-and-chain-forms-concretes.md#export-signature-and-chain-forms-concretes)
- **Consumed by:** `apps/installer` (`wiring`), `apps/daemon` (`wiring`)

### Import: kem-concretes
- **Upstream source:** [kem-concretes.md — Export: kem-concretes](./kem-concretes.md#export-kem-concretes)
- **Consumed by:** `apps/daemon` (`wiring`)

### Import: envelope-concretes
- **Upstream source:** [envelope-concretes.md — Export: envelope-concretes](./envelope-concretes.md#export-envelope-concretes)
- **Consumed by:** `apps/installer` (`wiring`), `apps/daemon` (`wiring`)

### Import: delivery-proof-concretes
- **Upstream source:** [delivery-proof-concretes.md — Export: delivery-proof-concretes](./delivery-proof-concretes.md#export-delivery-proof-concretes)
- **Consumed by:** `apps/daemon` (`wiring`)

### Import: swarm-and-storage-adapters
- **Upstream source:** [swarm-and-storage-adapters.md — Export: swarm-and-storage-adapters](./swarm-and-storage-adapters.md#export-swarm-and-storage-adapters)
- **Consumed by:** `apps/installer` (`wiring`), `apps/daemon` (`wiring`)

### Import: platform-boundary-adapters
- **Upstream source:** [platform-boundary-adapters.md — Export: platform-boundary-adapters](./platform-boundary-adapters.md#export-platform-boundary-adapters)
- **Consumed by:** `apps/installer` (`wiring`), `apps/daemon` (`wiring`)

### Import: host-lifecycle-keystore-and-firewall-adapters
- **Upstream source:** [host-lifecycle-keystore-and-firewall-adapters.md — Export: host-lifecycle-keystore-and-firewall-adapters](./host-lifecycle-keystore-and-firewall-adapters.md#export-host-lifecycle-keystore-and-firewall-adapters)
- **Consumed by:** `apps/installer` (`wiring`), `apps/daemon` (`wiring`)

### Import: cas-package-ingest-and-redirect-adapters
- **Upstream source:** [cas-package-ingest-and-redirect-adapters.md — Export: cas-package-ingest-and-redirect-adapters](./cas-package-ingest-and-redirect-adapters.md#export-cas-package-ingest-and-redirect-adapters)
- **Consumed by:** `apps/installer` (`wiring` — `L1-CT` `adapter-cas-filesystem` only), `apps/daemon` (`wiring` — `L1-CT` `adapter-cas-filesystem` only; `L3` `adapter-package-host-*`, `adapter-ingest-*`, `adapter-redirect-*` `Retired 2027-01-01` from `L2` roots and relocated to `L3` `ext-pkg-host`)

### Import: core-custody-identity-and-sponsored-submission-adapters
- **Upstream source:** [core-custody-identity-and-sponsored-submission-adapters.md — Export: core-custody-identity-and-sponsored-submission-adapters](./core-custody-identity-and-sponsored-submission-adapters.md#export-core-custody-identity-and-sponsored-submission-adapters)
- **Consumed by:** `apps/installer` (`wiring`), `apps/daemon` (`wiring`)

### Import: onboarding-identity-and-resolution-stage-concretes
- **Upstream source:** [onboarding-identity-and-resolution-stage-concretes.md — Export: onboarding-identity-and-resolution-stage-concretes](./onboarding-identity-and-resolution-stage-concretes.md#export-onboarding-identity-and-resolution-stage-concretes)
- **Consumed by:** `apps/installer` (`wiring` — `L2` `concrete-install-stage` & `L1-CT` `concrete-identity-stage` only), `apps/daemon` (`wiring` — `L1-CT` `concrete-identity-stage` only; `L3` `concrete-resolution-stage` relocated to `L3` `ext-pkg-host`)

### Import: chain-and-settlement-adapters
- **Upstream source:** [host-custody-and-submission-adapters.md — Export: chain-and-settlement-adapters](./host-custody-and-submission-adapters.md#export-chain-and-settlement-adapters)
- **Consumed by:** `apps/installer` (`wiring`), `apps/daemon` (`wiring` — `L1-CT` `adapter-chain-base`, `L2` `adapter-chain-torrentchain`, `L1-CT` `adapter-payment-*`, `adapter-submission-self-funded`, `adapter-claim-verifier-attestor`; zero `L3` `adapter-publisher-proof-*` edge; `Retired 2027-01-01` `adapter-chain-pq` superseded by `L2` `adapter-chain-torrentchain`)

### Import: host-cas-and-custody-adapters
- **Upstream source:** [host-custody-and-submission-adapters.md — Export: host-cas-and-custody-adapters](./host-custody-and-submission-adapters.md#export-host-cas-and-custody-adapters)
- **Consumed by:** `apps/installer` (`wiring`), `apps/daemon` (`wiring`)

### Import: application-stage-concretes
- **Upstream source:** [host-custody-and-submission-adapters.md — Export: application-stage-concretes](./host-custody-and-submission-adapters.md#export-application-stage-concretes)
- **Consumed by:** `apps/installer` (`wiring`), `apps/daemon` (`wiring`)

---

## Components

| Source unit / Composition-root cluster | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `plan-engine/error` (replaces `Retired 2027-01-01` `plan-orchestrator/error`) | Orchestrator (`L1-CT`, `#![forbid(unsafe_code)]`): `ClosedSetId`, distinct `ConfigurationRefusal`, `ServiceDeclarationRefusal`, `CompositionRefusal`, and opaque `OrchestratorError` (stage attribution, compensation errors, typed reference downcasting without per-family wrappers, & consuming single-use input extractor across failed/unexecuted stages; zero wrappers on `ReplayedFailure`) | [boundary-wrappers](#import-boundary-wrappers) (`L0` `ct-boundary-wrappers`) | IC-05, SI-10, XA-04@v4 distinct pre-run refusals and post-admission single-use input recovery |
| `plan-engine/plan_intake` (replaces `Retired 2027-01-01` `plan-orchestrator/plan_intake`) | Orchestrator (`L1-CT`, `#![forbid(unsafe_code)]`): compile-time `C: FamilyCatalog` + `CombinedCatalog<A, B>` coproduct traits, Phase (1) pre-parse JSON byte ceilings, additive schema-version admission (`serde_json::Value` narrowed on entry), total `C::FamilyId`/`C::MemberSelection` spelling mapping (`ConfigurationRefusal`), & `fuzz/fuzz_targets/plan_intake.rs` | `plan-engine/error`, [boundary-wrappers](#import-boundary-wrappers) (`L0` `ct-boundary-wrappers`), `serde_json` (sheds `43` edges: `12` upward `L2`/`L3` + `31` non-`plan-engine` `L1-CT` domain-port/`protocol-products` edges) | XA-01, IC-05, IC-09, `PC-2` generic `FamilyCatalog` fail-closed configuration intake and spelling admission |
| `plan-engine/declaration_graph` (replaces `Retired 2027-01-01` `plan-orchestrator/declaration_graph`) | Orchestrator (`L1-CT`, `#![forbid(unsafe_code)]`): generic `C::StaticDeclaration` & pre-fold `C::DynamicDeclaration` service-read collection envelope and Phase (1) declaration-graph inner-selection cycle check invoked by composition roots (`CompositionRefusal`) ahead of the fold | `plan-engine/error`, `plan-engine/plan_intake`, [boundary-wrappers](#import-boundary-wrappers) (`L0` `ct-boundary-wrappers`) | IC-05, SI-10 Phase (1) generic `C: FamilyCatalog` declaration-graph cycle refusal |
| `plan-engine/fold` (replaces `Retired 2027-01-01` `plan-orchestrator/fold`) | See [plan-engine/fold ownership](#plan-enginefold-ownership) below | `plan-engine/error`, `plan-engine/plan_intake`, `plan-engine/declaration_graph`, [boundary-wrappers](#import-boundary-wrappers) (`L0` `ct-boundary-wrappers`) | IC-05, IC-09, SI-10 generic `C: FamilyCatalog` pre-construction DAG fold and finality ordering |
| `plan-engine/saga_runner` (replaces `Retired 2027-01-01` `plan-orchestrator/saga_runner`) | Orchestrator (`L1-CT`, `#![forbid(unsafe_code)]`): flat topological DAG execution across admitted `C: FamilyCatalog` stages (`C::StageDeps<'a>`, zero nested callbacks), `IdempotencyScopeKind::SagaRun` checkpoints via `idempotency-store-port/call`, `at-rest-cipher-port/call`, & split `clock-port/call`, reverse-topological compensation, finalizers, single-use recovery, & drain-to-deadline lease abandonment | `plan-engine/error`, `plan-engine/plan_intake`, `plan-engine/fold`, [boundary-wrappers](#import-boundary-wrappers) (`L0` `ct-boundary-wrappers`), [clock-port](#import-clock-port), [idempotency-store-port](#import-idempotency-store-port), [at-rest-cipher-port](#import-at-rest-cipher-port) | XA-03@v2, XA-04@v4, SI-10, XA-10@v3, NF-R13 flat generic DAG execution, saga compensation, finalization, and drain-deadline abandonment |
| `plan-engine/completer` (replaces `Retired 2027-01-01` `plan-orchestrator/completer`) | See [plan-engine/completer ownership](#plan-enginecompleter-ownership) below | `plan-engine/error`, `plan-engine/saga_runner`, [boundary-wrappers](#import-boundary-wrappers) (`L0` `ct-boundary-wrappers`), [clock-port](#import-clock-port), [idempotency-store-port](#import-idempotency-store-port), [operator-escalation-port](#import-operator-escalation-port) | XA-03@v2, XA-04@v4, RO-05@v2, XA-10@v3 generic `C::IrreversibleFamilyId` lapsed-lease reconciliation and incident escalation |
| `host-settings/declaration` (replaces `Retired 2027-01-01` `settings-catalogue/declaration`) | See [host-settings/declaration ownership](#host-settingsdeclaration-ownership) below | See [host-settings/declaration ownership](#host-settingsdeclaration-ownership) below | ST-01, ST-02, ST-07, SI-19, SI-20, IC-04, RO-07, PCN-CACHE-ONLY-MODE `L2` `~62` universal host/core settings identifiers and defaults (zero `L3` edges) |
| `host-settings/error` (replaces `Retired 2027-01-01` `settings-catalogue/error`) | Shared intake (`L2`): uniquely owned, secret-free `HostSettingsError` (`SettingsCatalogueError`) over protocol-fixed override, constraint, coinciding-root, forbidden-setting, `XA-02` presence-required, reserved consent-item, document-parse, and preserved inner `StorageError` refusals | `host-settings/declaration`, [boundary-wrappers](#import-boundary-wrappers) (`L0` `ct-boundary-wrappers`), [storage-port](#import-storage-port) | ST-03@v2, ST-08, XA-04@v4 typed `L2` host-settings refusal fidelity |
| `host-settings/admission` (replaces `Retired 2027-01-01` `settings-catalogue/admission`) | See [host-settings/admission ownership](#host-settingsadmission-ownership) below | See [host-settings/admission ownership](#host-settingsadmission-ownership) below | ST-01, ST-02, ST-03@v2, ST-08, SI-19, SI-20, XA-01, XA-02, LC-03, LC-11, FF-04, S40, X31, X33, XA-11, PCN-CACHE-ONLY-MODE fail-closed `L2` settings admission |
| `host-settings/document_codec` (replaces `Retired 2027-01-01` `settings-catalogue/document_codec`) | Shared intake (`L2`): secret-free additive-versioned JSON host-settings backup, export, & validated import enforcing pre-parse byte ceilings (`XA-01`), narrowing `serde_json::Value` on entry, rendering typed identifiers solely at document boundaries via `name()`, and `fuzz/fuzz_targets/document_codec.rs` | `host-settings/declaration`, `host-settings/error`, `host-settings/admission`, [boundary-wrappers](#import-boundary-wrappers) (`L0` `ct-boundary-wrappers`), [protocol-products](#import-protocol-products) (`L0` `ct-core-types` + `L1-CT` `chaintorrent-products`) | ST-03@v2, ST-04@v2, ST-08, IC-04, XA-01 secret-free additive-versioned `L2` settings export and import |
| `host-settings/catalogue` (replaces `Retired 2027-01-01` `settings-catalogue/catalogue`) | See [host-settings/catalogue ownership](#host-settingscatalogue-ownership) below | `host-settings/{declaration,error,admission,document_codec}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [storage-port](#import-storage-port), [platform-boundary-ports](#import-platform-boundary-ports), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) (`L2` `firewall-port` only) | ST-01, ST-02, ST-03@v2, ST-04 to ST-08, SI-17, SI-19, SI-20, IC-04, RO-05@v2, RO-07, XA-10@v3, PCN-CACHE-ONLY-MODE `L2` universal host-settings registry |
| `host-ipc-sdk` (`L2` `host-platform` cluster; held until Phase 3b/3c) | Surface 2 `Hello`/`Ping` `[min, max]` per-group capability negotiation (`host/v1.x`, `content/v1.x`, `chain/v1.x`, `ext.<id>/v1.x`), lossless canonical compatibility translation across `N-2..N` minors, and RFC 7234 `Warning` + `removed_in` deprecation signaling across `apps/daemon` and all `L3` shells/CLI/desktop | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [platform-boundary-ports](#import-platform-boundary-ports) | IC-03, IC-10, XA-01, XA-02 Surface 2 `[min, max]` IPC negotiation and translation |
| `wasm-host` (`L2` `host-platform` cluster; held until Phase 3b/3c) | Surface 3 `#![forbid(unsafe_code)]` two-tier capability extension host and non-exportable Key Custody Oracle (`PC-2`); see [wasm-host ownership](#wasm-host-ownership) below | `host-ipc-sdk`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [platform-boundary-ports](#import-platform-boundary-ports), [custody-and-identity-ports](#import-custody-and-identity-ports) | IC-01, IC-03, CR-07, XA-01, XA-02, `PC-2` Surface 3 two-tier extension sandbox and Key Custody Oracle |
| `apps/installer` (`L2` composition-root cluster; held until Phase 3c.3 `CRQ-COMPOSITION-ROOT-HOLDS`) | Product-neutral base `chaintorrentd` installer **only** (zero compiled-in `L3` npm/VS Code/Tauri/redirect edges `Retired 2027-01-01`); see [apps/installer ownership](#appsinstaller-ownership) below | `plan-engine/*` (`L1-CT` `HostBaseCatalog`), `host-settings/*` (`L2`), `host-ipc-sdk`, and upstream need + `wiring` imports in [apps/installer ownership](#appsinstaller-ownership) | SI-01 to SI-20, ST-07, IC-01 to IC-08, NF-R13 base `L2` installer composition root and named plan tests |
| `apps/daemon` (`L2` composition-root cluster; held until Phase 3c.3 `CRQ-COMPOSITION-ROOT-HOLDS`) | Universal product-neutral `chaintorrentd` machine daemon (Surface 2 `host-ipc-sdk` + Surface 3 `wasm-host` + non-exportable Key Custody Oracle `PC-2`, zero compiled-in `L3` product/npm edges `Retired 2027-01-01`); see [apps/daemon ownership](#appsdaemon-ownership) below | `plan-engine/*` (`L1-CT` `HostBaseCatalog`), `host-settings/*` (`L2`), `host-ipc-sdk`, `wasm-host`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), `L1-CT` + `L2` family ports, and `wiring` imports in [apps/daemon ownership](#appsdaemon-ownership) | IC-03, IC-05, IC-08, IC-09, FF-01 to FF-09, CD-01 to CD-06, CD-08, EC-01 to EC-08, IW-05, CR-07, PC-01 to PC-07, LI-01, RO-03 to RO-08, XA-02, XA-04, NF-R13, `PC-2` `L2` daemon composition root |

#### host-settings/declaration ownership

- Upstream `L0`, `L1-CT` & `L2` product/port imports (**sheds all `4` `L3` edges** — `package-host-port`, `ingest-port`, `redirect-port`, and `publisher-proof-port` — from `Retired 2027-01-01` 70-variant `settings-catalogue`, with **zero** lower-layer extension-schema, consent-contribution, or namespace-descriptor registry per [directionality.md](../../agents/standards/structure/boundaries/directionality.md)):
  [boundary-wrappers](#import-boundary-wrappers) (`L0` `ct-boundary-wrappers`), [protocol-products](#import-protocol-products) (`L0` `ct-core-types` + `L1-CT` `chaintorrent-products`), [chain-port](#import-chain-port), [transport-port](#import-transport-port), [discovery-port](#import-discovery-port), [seed-host-port](#import-seed-host-port), [platform-boundary-ports](#import-platform-boundary-ports) (`L2`), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) (`L2` `firewall-port` only), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports) (`L1-CT` neutral `u64` `cas-port` only), [custody-and-identity-ports](#import-custody-and-identity-ports) (`custody-port`, `pairing-stage-port`, `wallet-port`), and [settlement-and-claim-ports](#import-settlement-and-claim-ports) (`L1-CT` `payment-port` & `claim-verifier-port` only; `ClaimProofClassIdentifier` `Retired 2027-01-01`).
- Shared `L2` `host-platform` intake (`~62` universal host/core settings; closed `L3` product settings live independently inside `L3` `chaintorrent-pkg` `ext-pkg-host`): typed setting, category, scope (`machine`, `identity`, `project`), apply-mode, exposure, control-surface, all 6 `ST-02` store-root (`platform-paths-port`), and Stage-1 `Base` / Stage-2 `TorrentChain` (`Chain_PQ`) network-profile (projecting onto `chain-port` `ChainIdentifier` and `Caip2ChainNamespace`),
  paired with `ContentByteLimitPolicy`, instrumentation-level, export-target, log-level, active `RO-07` upload/CPU, forbidden-setting, and host consent-item identifiers (`name()`, including `PCN-CACHE-ONLY-MODE`, ~2x disclosure, `RecoveryConfirmation` `shown_at_install() == false` `IW-05`, and reserved unavailable `account-link`; `PackageManagerRedirect` relocated to `L3`), plus `ST-01`/`ST-07` defaults referencing `L1-CT`/`L2` `*-port` identifiers.

#### host-settings/admission ownership

- Local & upstream `L0`/`L1-CT`/`L2` imports (zero `L3` edges): `host-settings/declaration`, `host-settings/error`, [boundary-wrappers](#import-boundary-wrappers) (`L0` `ct-boundary-wrappers`), [protocol-products](#import-protocol-products) (`L0` `ct-core-types` + `L1-CT` `chaintorrent-products`), [chain-port](#import-chain-port), [transport-port](#import-transport-port), [discovery-port](#import-discovery-port), [seed-host-port](#import-seed-host-port), [platform-boundary-ports](#import-platform-boundary-ports), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) (`L2` `firewall-port` only), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports) (`L1-CT` `cas-port` only), [custody-and-identity-ports](#import-custody-and-identity-ports), and [settlement-and-claim-ports](#import-settlement-and-claim-ports) (`L1-CT` `payment-port` & `claim-verifier-port` only).
- Shared `L2` intake: constraint validation across the `~62` universal host/core settings, stricter-only `ST-01` tier checks, coinciding-root refusal across all 6 `ST-02` store roots (`ST-03@v2`), `XA-02` presence/control-principal gating, `PCN-CACHE-ONLY-MODE` & reserved unavailable `account-link` checks, forbidden-setting refusals (`ST-08`, `LC-03`, `LC-11`, `FF-04`, `S40`, `X31`, `X33`, `XA-11`, plus `IW-05` forbidden recovery bypasses), zero telemetry emissions, and `fuzz/fuzz_targets/admission.rs`.

#### host-settings/catalogue ownership

- Shared `L2` intake: transactional registry operations over `storage-port/call` (`StorageTableId::{Settings,ConsentTrace}`, Surface 4 `store_format_version` + `@vN` two-release write rollout), identical universal host-schema exposure across all four user surfaces (`ST-05`, while `L3` `chaintorrent-pkg` owns its closed `L3` product settings in `ExtensionPrivateStore` with zero `L2` extension-schema registry), reinstall override preservation (`ST-07`), secret-free `IW-05` `BackupVerificationReceipt` (`v1`) persistence (`ST-04`), backup-before-apply, and repointable 6-store-root migration plan preparation (`ST-02`).
- Appends durable typed `SI-19`/`SI-20`/`ST-05` `consent_trace` entries stamped with caller-supplied `clock-port`-issued timestamps (direct read with no deadline `XA-10@v3`; including `PCN-CACHE-ONLY-MODE`, ~2x disclosure, `RecoveryConfirmation`, and reserved unavailable `account-link`), emits zero telemetry, and verifies all transactional flows over `storage-port/port_substitute`.

#### plan-engine/fold ownership

- Parameterized over `C: FamilyCatalog` (`FamilyId: ClosedSetId`, `MemberSelection`, `StaticDeclaration`, `DynamicDeclaration`, `StagePlanParams`, `FormDescriptor`, `StageDeps<'a>`, `IrreversibleFamilyId: ClosedSetId`, plus `CombinedCatalog<A, B>` coproduct combinator; `#![forbid(unsafe_code)]`, zero `protocol-products` or domain-port edges on `plan-engine/fold` itself): verifies plan-DAG acyclicity and folds each named plan DAG in topological order over `C::StaticDeclaration`, pre-fold read-only `C::DynamicDeclaration` service-declaration forms, and `C::StagePlanParams` alone before constructing non-service-reading concretes or performing any side effect ([families.md](../../agents/standards/families.md), [composition-root-lifecycle.md](../../agents/standards/code/dependency-injection/composition-root-lifecycle.md)).
- Enforces catalog-projected per-stage family `acceptance`, `InnerServiceExpectation` service-adapter form checks, `CompatibilitySuite` alignment across `C::FormDescriptor`, single-use product single-consumer uniqueness, stage crash-repetition plan admission, and irreversible finality ordering (requiring every other irreversible stage not strictly downstream of a post-admission refusal-capable stage to be `compensable` with both compensation and finalizer wired — and if that stage's refusal can follow its own effect, the stage itself to be `compensable` with both wired — placing `terminal` stages at the no-return commit point and `resumable` stages strictly downstream; [finality.md](../../agents/standards/families/irreversible-effects/finality.md)).

#### plan-engine/completer ownership

- Generic `#![forbid(unsafe_code)]` background lapsed-lease completer inside `L1-CT` `plan-engine` depending **only** on `plan-engine/error`, `plan-engine/saga_runner`, [boundary-wrappers](#import-boundary-wrappers) (`L0` `ct-boundary-wrappers`), [clock-port](#import-clock-port), [idempotency-store-port](#import-idempotency-store-port), and neutralized [operator-escalation-port](#import-operator-escalation-port) (completing the exact `5`-crate + `serde_json` dependency closure of `L1-CT` `plan-engine` after shedding `43` edges from `Retired 2027-01-01` 46-family `plan-orchestrator`).
- Scans bounded `ListLapsedRecords` pages across `StageLeasesAndOutcomes` and `SagaRuns` via `idempotency-store-port/call` with direct-return no-deadline `clock-port` time reads (`XA-10@v3`), converges lapsed provisional sagas via `plan-engine/saga_runner`, dispatches stage-lease `reconcile` generically across `C::IrreversibleFamilyId` (`C: FamilyCatalog`, without `plan-engine` importing domain or `L2`/`L3` ports directly), emits zero telemetry, and raises unresolvable lapsed or compensation-halted records via neutralized `operator-escalation-port/call`.

#### wasm-host ownership

- Upstream & local imports: `host-ipc-sdk`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [platform-boundary-ports](#import-platform-boundary-ports), and [custody-and-identity-ports](#import-custody-and-identity-ports).
- Enforces Surface 3 `#![forbid(unsafe_code)]` two-tier extension hosting (`host_transport_proto | ext_api_proto` supporting `N` and `N-1` majors concurrently, signed bundles, unpacked `h1:` lockfile hashes, pre-execution capability consent, and zero in-process `dylib`/`cdylib`/`libloading`).
- Isolates Tier 1 WASI 0.2+ components via safe `wasmtime::component::Component::from_file` + `StoreLimits` + epoch interruption + `ExtensionPrivateStore` (never `unsafe` `Component::deserialize`) and Tier 2 OS-facing extensions in per-extension OS-sandboxed subprocesses (Linux Landlock + `no_new_privs`; Windows AppContainer + Job Objects; pluggable macOS `.app`/XPC seam `PCN-LATER-MACOS-XPC-SANDBOX`) over `0600`/DACL AutoMTLS, issuing unforgeable per-extension capability tokens gating the non-exportable Key Custody Oracle (`PC-2`).

#### apps/installer ownership

- Required (`need`) framework, product, process & cryptographic port imports: `plan-engine/*` (`L1-CT` `HostBaseCatalog`, replacing `Retired 2027-01-01` `plan-orchestrator/*`), `host-settings/*` (`L2`, replacing `Retired 2027-01-01` `settings-catalogue/*`), `host-ipc-sdk`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [clock-port](#import-clock-port), [filesystem-port](#import-filesystem-port), [idempotency-store-port](#import-idempotency-store-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [operator-escalation-port](#import-operator-escalation-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), and [envelope-port](#import-envelope-port).
- Required (`need`) ledger, swarm, `L2` host & `L1-CT`/`L2` stage port imports: [chain-port](#import-chain-port), [storage-port](#import-storage-port), [transport-port](#import-transport-port), [discovery-port](#import-discovery-port), [seed-host-port](#import-seed-host-port), [platform-boundary-ports](#import-platform-boundary-ports), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) (`L2` ports only; zero `L3` `redirect-port`), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports) (`L1-CT` `cas-port` only), [custody-and-identity-ports](#import-custody-and-identity-ports), [settlement-and-claim-ports](#import-settlement-and-claim-ports) (`L1-CT` ports only), [consumption-and-delivery-stage-ports](#import-consumption-and-delivery-stage-ports), and [resolution-install-and-publish-stage-ports](#import-resolution-install-and-publish-stage-ports) (`L2` `install-stage-port` & `L1-CT` `publish`/`claim` only).
- Selectable (`wiring`) cryptographic, process & swarm concrete/adapter imports (`HostBaseCatalog` only): [primary-entropy-adapter](#import-primary-entropy-adapter) (`wiring`), [primary-and-symmetric-cryptographic-concretes](#import-primary-and-symmetric-cryptographic-concretes) (`wiring`), [process-and-custody-adapters](#import-process-and-custody-adapters) (`wiring`), [signature-and-chain-forms-concretes](#import-signature-and-chain-forms-concretes) (`wiring`), [envelope-concretes](#import-envelope-concretes) (`wiring`), and [swarm-and-storage-adapters](#import-swarm-and-storage-adapters) (`wiring`).
- Selectable (`wiring`) `L2` host boundary & CAS adapter imports (zero `L3` npm/VS Code/Tauri/redirect/ingest/resolution edges `Retired 2027-01-01`): [platform-boundary-adapters](#import-platform-boundary-adapters) (`wiring`), [host-lifecycle-keystore-and-firewall-adapters](#import-host-lifecycle-keystore-and-firewall-adapters) (`wiring`), and [cas-package-ingest-and-redirect-adapters](#import-cas-package-ingest-and-redirect-adapters) (`wiring` — `L1-CT` `adapter-cas-filesystem` only).
- Selectable (`wiring`) `L1-CT` & `L2` custody, chain & stage imports: [core-custody-identity-and-sponsored-submission-adapters](#import-core-custody-identity-and-sponsored-submission-adapters) (`wiring`), [onboarding-identity-and-resolution-stage-concretes](#import-onboarding-identity-and-resolution-stage-concretes) (`wiring` — `L2` `concrete-install-stage` & `L1-CT` `concrete-identity-stage` only), [chain-and-settlement-adapters](#import-chain-and-settlement-adapters) (`wiring` — `L1-CT` `adapter-chain-base`, `L2` `adapter-chain-torrentchain`, `L1-CT` settlement), [host-cas-and-custody-adapters](#import-host-cas-and-custody-adapters) (`wiring`), and [application-stage-concretes](#import-application-stage-concretes) (`wiring`).
- Held until Phase 3c.3 (`CRQ-COMPOSITION-ROOT-HOLDS`) as the product-neutral base `chaintorrentd` installation coordinator (`IC-01`, signed `cargo-dist` packaging verified via `artifact-verifier-port`, composed upstream by `L3` `shells/npm-bootstrap`, `shells/vscode-extension`, and `apps/desktop`).
- Runs 5-phase startup across all 13 `L1-CT`/`L2` OS/process/platform-boundary adapters, all 6 `ST-02` store roots, `ST-07` reinstall override preservation, `SI-19`/`SI-20` consent/`PCN-CACHE-ONLY-MODE`/~2x disclosures + reserved unavailable `account-link`, the 1-click two-branch `Create`/`Restore` fresh-profile gate (`ConsentItemIdentifier::RecoveryConfirmation.shown_at_install() == false`, zero recovery UX in `PCN-CACHE-ONLY-MODE`), active 5-state health probes (`IC-08`), repair, signed atomic update, and state-preserving uninstall plans, flushing the instrumentation collector last (`NF-R13`).

#### apps/daemon ownership

- Required (`need`) framework, Surface 2/3 & `L1-CT`/`L2` port imports: `plan-engine/*` (`L1-CT` `HostBaseCatalog`, replacing `Retired 2027-01-01` `plan-orchestrator/*`), `host-settings/*` (`L2`, replacing `Retired 2027-01-01` `settings-catalogue/*`), `host-ipc-sdk` (Surface 2 `[min, max]` `Hello`/`Ping`), `wasm-host` (Surface 3 `#![forbid(unsafe_code)]` two-tier extension sandbox + non-exportable Key Custody Oracle `PC-2`), [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), and all `L1-CT` + `L2` family ports (zero compiled-in `L3` `package-host-port`, `ingest-port`, `redirect-port`, `publisher-proof-port`, or `resolution-stage-port` edges `Retired 2027-01-01`).
- Selectable (`wiring`) cryptographic, process & swarm concrete/adapter imports (`HostBaseCatalog` only): [primary-entropy-adapter](#import-primary-entropy-adapter) (`wiring`), [primary-and-symmetric-cryptographic-concretes](#import-primary-and-symmetric-cryptographic-concretes) (`wiring`), [process-and-custody-adapters](#import-process-and-custody-adapters) (`wiring`), [signature-and-chain-forms-concretes](#import-signature-and-chain-forms-concretes) (`wiring`), [kem-concretes](#import-kem-concretes) (`wiring`), [envelope-concretes](#import-envelope-concretes) (`wiring`), [delivery-proof-concretes](#import-delivery-proof-concretes) (`wiring`), and [swarm-and-storage-adapters](#import-swarm-and-storage-adapters) (`wiring`).
- Selectable (`wiring`) `L2` host boundary & CAS adapter imports (`L3` package/ingest/redirect/resolution concretes load dynamically as signed `ext-pkg-host` bundles over Surface 3 `wasm-host`): [platform-boundary-adapters](#import-platform-boundary-adapters) (`wiring`), [host-lifecycle-keystore-and-firewall-adapters](#import-host-lifecycle-keystore-and-firewall-adapters) (`wiring`), and [cas-package-ingest-and-redirect-adapters](#import-cas-package-ingest-and-redirect-adapters) (`wiring` — `L1-CT` `adapter-cas-filesystem` only).
- Selectable (`wiring`) `L1-CT` & `L2` custody, chain & stage imports: [core-custody-identity-and-sponsored-submission-adapters](#import-core-custody-identity-and-sponsored-submission-adapters) (`wiring`), [onboarding-identity-and-resolution-stage-concretes](#import-onboarding-identity-and-resolution-stage-concretes) (`wiring` — `L1-CT` `concrete-identity-stage` only), [chain-and-settlement-adapters](#import-chain-and-settlement-adapters) (`wiring` — `L1-CT` `adapter-chain-base`, `L2` `adapter-chain-torrentchain` **Handoff 2** + optional `torrentchaind` `chain/v1.x` `HS256` JWT `iat ±60s` / ACL IPC, `L1-CT` settlement), [host-cas-and-custody-adapters](#import-host-cas-and-custody-adapters) (`wiring`), and [application-stage-concretes](#import-application-stage-concretes) (`wiring`).
- Held until Phase 3c.3 (`CRQ-COMPOSITION-ROOT-HOLDS`) as universal product-neutral `chaintorrentd`: executes Phase (1) `plan_intake` + `declaration_graph` cycle check & member `settings` admissions and Phase (2) static declarations + pre-fold `adapter-chain-base` and `L2` `adapter-chain-torrentchain` `service_declaration` reads.
- Phase (3) runs `fold` across named `HostBaseCatalog` plans: `SI-20` zero-traffic `PCN-CACHE-ONLY-MODE` (`AS-30`), neutral `u64` Content Object `FF-04` First Finder bootstrap, identity binding/`concrete-q17g-pairing-stage`/`IW-04` custody upgrade/revocation, `IW-05` `.ctrecovery.json` `v1` `Root` backup & `S0`–`S9` recovery, `concrete-delivery-stage`, BEP-52 `p == 0` / `p > 0` `concrete-consumption-stage`, 15-slot `HashCard` + outside-in 20-slot `BS33` `chaintorrent-products::DeploymentHashCardProduct` `Base` / `TorrentChain` publishing (`R10`), and 11-slot object-hash-bound `CT-CLAIM-VOUCHER-V1` `ClaimVoucher` `claimant_key_commitment_64B` claims.
- Co-owns the shared Rust `IW-05` recovery workflow ([root-custody-recovery-ux-conclusion.md](../../research/root-custody-recovery-ux-conclusion.md)) with `concrete-identity-stage` above committed `ICustodyPort::invoke` (`R-PORT-COMPAT`, zero `custody-port` or Milestone `#16a` churn, keeping `4` deferred seams outside `custody-port`), enforcing separated OS-mediated `XA-02` presence (`LAContext`, Windows Hello/Secure Desktop CredUI, Linux `Polkit`, login-session headless `pkttyagent`/PAM) with nonce TTL armed immediately before custody read/write (`E-UX-05`) and decoupled from `SC 3.3.8` native/TTY passphrase entry.
- Upholds `CR-07` / `zeroize = "1.9"` pre-sized `SecretWrapper` + `mlock`/`VirtualLock` + `PR_SET_DUMPABLE=0`/`PT_DENY_ATTACH` + opt-in 45 s concealed clipboard + atomic `0600` write hygiene, and atomically persists secret-free `BackupVerificationReceipt` (`v1`) in `Configuration` (`ST-04`) + `ConsentItemIdentifier::RecoveryConfirmation` in `consent_trace`.
- Phases (4)–(5) execute deepest-inner-first least-authority construction ([least-authority.md](../../agents/standards/code/dependency-injection/least-authority.md)) wiring `concrete-envelope-ml-kem-{1024,1024-p384}` behind `envelope-port` into `concrete-q17g-pairing-stage`, `concrete-sidecar-stage` behind `sidecar-stage-port` into `concrete-consumption-stage`, and `adapter-custody-keyring` behind the non-exportable Key Custody Oracle (`PC-2`).
- Drives OS socket activation / Windows named-mutex launcher, Surface 2 `host-ipc-sdk` `XA-02` `adapter-ipc-*` listeners, Surface 3 `wasm-host` extension hosting, active `RO-07` upload/CPU limiters, `RO-05`/`XA-04` intact two-arm errors, named plan tests ([integration.md](../../agents/standards/testing/scopes/integration.md)), and reverse-order drain-to-deadline shutdown teardown flushing the instrumentation collector last (`NF-R13`).

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_ports["Upstream Shared Products & Family Ports (foundation, process/custody, crypto, ledger/swarm, host/CAS/custody/settlement/stage)"]
        u_impls["Upstream Concrete & Adapter Packages (cryptographic/process, swarm/storage, host/custody/settlement/stage)"]
    end

    subgraph plan_eng_pkg["L1-CT plan-engine (#![forbid(unsafe_code)] Generic C: FamilyCatalog; Replaces Retired 2027-01-01 plan-orchestrator)"]
        direction TB
        pe_err["plan-engine/error"] --> pe_in["plan-engine/plan_intake (+ FamilyCatalog & CombinedCatalog)"] --> pe_dg["plan-engine/declaration_graph"] --> pe_fold["plan-engine/fold"] --> pe_run["plan-engine/saga_runner"] --> pe_cmp["plan-engine/completer"]
    end

    subgraph host_set_pkg["L2 host-settings (~62 Universal Settings; Replaces Retired 2027-01-01 settings-catalogue; Zero L3 Edges)"]
        direction TB
        hs_dec["host-settings/declaration"] --> hs_err["host-settings/error"] --> hs_adm["host-settings/admission"] --> hs_doc["host-settings/document_codec"] --> hs_cat["host-settings/catalogue"]
    end

    subgraph core_roots["L2 Surface 2/3 SDKs & Core Base Installer / Universal Daemon Composition Roots"]
        direction TB
        l2_ipc["host-ipc-sdk (L2 Surface 2 Hello/Ping [min, max])"] --> l2_wasm["wasm-host (L2 Surface 3 #![forbid(unsafe_code)] + PC-2 Key Custody Oracle)"]
        l2_ipc --> cr_inst["apps/installer (L2 base chaintorrentd only; zero L3 edges)"]
        l2_wasm --> cr_daem["apps/daemon (L2 universal chaintorrentd; zero compiled-in L3 edges)"]
    end

    u_ports -->|"ct-boundary-wrappers + {clock,idempotency-store,at-rest-cipher,operator-escalation}-port only"| plan_eng_pkg
    u_ports -->|"L0/L1-CT + L2 ports only (sheds 4 L3 edges)"| host_set_pkg
    u_ports --> core_roots
    u_impls -->|"wiring (L1-CT + L2 HostBaseCatalog only)"| core_roots
    pe_cmp --> cr_inst
    pe_cmp --> cr_daem
    hs_cat --> cr_inst
    hs_cat --> cr_daem

    subgraph downstream["Downstream Peer Consumers"]
        d_shells["shells-services-and-release.md"]
    end

    pe_cmp --> d_shells
    hs_cat --> d_shells
    l2_ipc --> d_shells
    l2_wasm --> d_shells
    cr_inst --> d_shells
    cr_daem --> d_shells
```

---

## Outbound Peer Connections

### Export: plan-orchestrator
- **Producers:** `plan-engine/error`, `plan-engine/plan_intake`, `plan-engine/declaration_graph`, `plan-engine/fold`, `plan-engine/saga_runner`, `plan-engine/completer` (`L1-CT` `torrent-core` `#![forbid(unsafe_code)]` generic `C: FamilyCatalog` / `CombinedCatalog<A, B>` engine replacing `Retired 2027-01-01` 46-family `plan-orchestrator/*`; `#export-plan-orchestrator` anchor retained for peer link stability)
- **Downstream consumers:**
  - [shells-services-and-release.md — Import: plan-orchestrator](./shells-services-and-release.md#import-plan-orchestrator)

### Export: settings-catalogue
- **Producers:** `host-settings/declaration`, `host-settings/error`, `host-settings/admission`, `host-settings/document_codec`, `host-settings/catalogue` (`L2` `host-platform` `~62` universal host/core settings shedding `4` `L3` edges and replacing `Retired 2027-01-01` 70-variant `settings-catalogue/*`; `#export-settings-catalogue` anchor retained for peer link stability)
- **Downstream consumers:**
  - [shells-services-and-release.md — Import: settings-catalogue](./shells-services-and-release.md#import-settings-catalogue)

### Export: installer-and-daemon-roots
- **Producers:** `host-ipc-sdk`, `wasm-host`, `apps/installer`, `apps/daemon`
- **Downstream consumers:**
  - [shells-services-and-release.md — Import: installer-and-daemon-roots](./shells-services-and-release.md#import-installer-and-daemon-roots)

---

## Threshold Splits

- **Cluster split threshold:** Under `refine` (after Phase 3b/3c holds lift), `host-ipc-sdk`, `wasm-host`, `apps/installer`, and `apps/daemon` expand in place into flat `<package>/<folder>` source-unit rows (one primary function per node folder and `< 600` lines per file per [standalone-signature.md](../../agents/standards/code/composition/standalone-signature.md) and [file-length.md](../../agents/process/proof/file-length.md)).
- **Subgroup split threshold & cut seams ([./README.md](./README.md)):** Whenever `refine` or `planning-correction` pushes this file past `~450` lines or `~40` internal Mermaid nodes / `~100` directed edges, split along the strictly one-way `L1-CT` → `L2` framework → `L2` composition-root seam into `workflow-orchestrators-and-settings.md` (`L1-CT` `plan-engine` [from `plan-orchestrator`], `L2` `host-settings` [from `settings-catalogue`], `L2` `host-ipc-sdk`, `L2` `wasm-host`) upstream of `installer-and-daemon-composition-roots.md` (`L2` `apps/installer`, `L2` `apps/daemon`).
