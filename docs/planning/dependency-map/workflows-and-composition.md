# Dependency Subgroup: Plan Orchestrator, Saga Completer, Settings Catalogue & Core Composition Roots

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** The application's five-phase DAG fold and saga orchestration package (`plan-orchestrator`) and unified settings-catalogue package (`settings-catalogue`) mapped at flat `<package>/<folder>` **source-unit** resolution (depending strictly on upstream shared-product packages `boundary-wrappers` and `protocol-products` and family ports `*-port` — **excluding** fixed canonical-format `canonical-codec`, plan-selectable algebraic capabilities, concretes, and adapters), followed by the shared `apps/installer` and `apps/daemon` **composition-root clusters** (wiring concretes and adapters with holder-scoped least-authority handles, executing five-phase startup and reverse-order drain-to-deadline shutdown flushing the instrumentation collector last `NF-R13`, and running named plan tests).

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers)
- **Consumed by:** `plan-orchestrator/{error,plan_intake,declaration_graph,fold,saga_runner,completer}`, `settings-catalogue/{declaration,error,admission,document_codec,catalogue}`, `apps/installer`, `apps/daemon`

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products)
- **Consumed by:** `plan-orchestrator/{plan_intake,declaration_graph,fold,saga_runner}`, `settings-catalogue/{declaration,admission,document_codec,catalogue}`, `apps/installer`, `apps/daemon`

### Import: entropy-port
- **Upstream source:** [process-and-custody-ports.md — Export: entropy-port](./process-and-custody-ports.md#export-entropy-port)
- **Consumed by:** `plan-orchestrator/{plan_intake,declaration_graph,fold,saga_runner}`, `apps/installer`, `apps/daemon`

### Import: clock-port
- **Upstream source:** [process-and-custody-ports.md — Export: clock-port](./process-and-custody-ports.md#export-clock-port)
- **Consumed by:** `plan-orchestrator/{plan_intake,declaration_graph,fold,saga_runner,completer}`, `settings-catalogue/catalogue`, `apps/installer`, `apps/daemon`

### Import: filesystem-port
- **Upstream source:** [process-and-custody-ports.md — Export: filesystem-port](./process-and-custody-ports.md#export-filesystem-port)
- **Consumed by:** `plan-orchestrator/{plan_intake,declaration_graph,fold,saga_runner,completer}`, `apps/installer`, `apps/daemon`

### Import: idempotency-store-port
- **Upstream source:** [process-and-custody-ports.md — Export: idempotency-store-port](./process-and-custody-ports.md#export-idempotency-store-port)
- **Consumed by:** `plan-orchestrator/{plan_intake,declaration_graph,fold,saga_runner,completer}`, `apps/installer`, `apps/daemon`

### Import: at-rest-cipher-port
- **Upstream source:** [process-and-custody-ports.md — Export: at-rest-cipher-port](./process-and-custody-ports.md#export-at-rest-cipher-port)
- **Consumed by:** `plan-orchestrator/{plan_intake,declaration_graph,fold,saga_runner}`, `apps/installer`, `apps/daemon`

### Import: operator-escalation-port
- **Upstream source:** [process-and-custody-ports.md — Export: operator-escalation-port](./process-and-custody-ports.md#export-operator-escalation-port)
- **Consumed by:** `plan-orchestrator/{plan_intake,declaration_graph,fold,saga_runner,completer}`, `apps/installer`, `apps/daemon`

### Import: hashing-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: hashing-port](./cryptographic-delivery-families.md#export-hashing-port)
- **Consumed by:** `plan-orchestrator/{plan_intake,declaration_graph,fold,saga_runner}`, `apps/installer`, `apps/daemon`

### Import: kdf-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: kdf-port](./cryptographic-delivery-families.md#export-kdf-port)
- **Consumed by:** `plan-orchestrator/{plan_intake,declaration_graph,fold,saga_runner}`, `apps/installer`, `apps/daemon`

### Import: signature-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: signature-port](./cryptographic-delivery-families.md#export-signature-port)
- **Consumed by:** `plan-orchestrator/{plan_intake,declaration_graph,fold,saga_runner}`, `apps/installer`, `apps/daemon`

### Import: chain-forms-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: chain-forms-port](./cryptographic-delivery-families.md#export-chain-forms-port)
- **Consumed by:** `plan-orchestrator/{plan_intake,declaration_graph,fold,saga_runner}`, `apps/installer`, `apps/daemon`

### Import: kem-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: kem-port](./cryptographic-delivery-families.md#export-kem-port)
- **Consumed by:** `plan-orchestrator/{plan_intake,declaration_graph,fold,saga_runner}`, `apps/daemon`

### Import: envelope-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: envelope-port](./cryptographic-delivery-families.md#export-envelope-port)
- **Consumed by:** `plan-orchestrator/{plan_intake,declaration_graph,fold,saga_runner}`, `apps/installer`, `apps/daemon`

### Import: proof-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: proof-port](./cryptographic-delivery-families.md#export-proof-port)
- **Consumed by:** `plan-orchestrator/{plan_intake,declaration_graph,fold,saga_runner}`, `apps/daemon`

### Import: chain-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: chain-port](./ledger-and-swarm-ports.md#export-chain-port)
- **Consumed by:** `plan-orchestrator/{plan_intake,declaration_graph,fold,saga_runner}`, `settings-catalogue/{declaration,admission}`, `apps/installer`, `apps/daemon`

### Import: storage-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: storage-port](./ledger-and-swarm-ports.md#export-storage-port)
- **Consumed by:** `plan-orchestrator/{plan_intake,declaration_graph,fold,saga_runner}`, `settings-catalogue/{error,catalogue}`, `apps/installer`, `apps/daemon`

### Import: transport-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: transport-port](./ledger-and-swarm-ports.md#export-transport-port)
- **Consumed by:** `plan-orchestrator/{plan_intake,declaration_graph,fold,saga_runner}`, `settings-catalogue/{declaration,admission}`, `apps/installer`, `apps/daemon`

### Import: discovery-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: discovery-port](./ledger-and-swarm-ports.md#export-discovery-port)
- **Consumed by:** `plan-orchestrator/{plan_intake,declaration_graph,fold,saga_runner}`, `settings-catalogue/{declaration,admission}`, `apps/installer`, `apps/daemon`

### Import: seed-host-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: seed-host-port](./ledger-and-swarm-ports.md#export-seed-host-port)
- **Consumed by:** `plan-orchestrator/{plan_intake,declaration_graph,fold,saga_runner,completer}`, `settings-catalogue/{declaration,admission}`, `apps/installer`, `apps/daemon`

### Import: cipher-port
- **Upstream source:** [host-and-stage-ports.md — Export: cipher-port](./host-and-stage-ports.md#export-cipher-port)
- **Consumed by:** `plan-orchestrator/{plan_intake,declaration_graph,fold,saga_runner}`, `apps/daemon`

### Import: sidecar-stage-port
- **Upstream source:** [host-and-stage-ports.md — Export: sidecar-stage-port](./host-and-stage-ports.md#export-sidecar-stage-port)
- **Consumed by:** `plan-orchestrator/{plan_intake,declaration_graph,fold,saga_runner}`, `apps/daemon`

### Import: platform-boundary-ports
- **Upstream source:** [host-and-stage-ports.md — Export: platform-boundary-ports](./host-and-stage-ports.md#export-platform-boundary-ports)
- **Consumed by:** `plan-orchestrator/{plan_intake,declaration_graph,fold,saga_runner}`, `settings-catalogue/{declaration,admission,catalogue}`, `apps/installer`, `apps/daemon`

### Import: host-service-and-redirect-ports
- **Upstream source:** [host-service-and-redirect-ports.md — Export: host-service-and-redirect-ports](./host-service-and-redirect-ports.md#export-host-service-and-redirect-ports)
- **Consumed by:** `plan-orchestrator/{plan_intake,declaration_graph,fold,saga_runner,completer}`, `settings-catalogue/{declaration,admission,catalogue}`, `apps/installer`, `apps/daemon`

### Import: cas-package-and-ingest-ports
- **Upstream source:** [cas-package-and-ingest-ports.md — Export: cas-package-and-ingest-ports](./cas-package-and-ingest-ports.md#export-cas-package-and-ingest-ports)
- **Consumed by:** `plan-orchestrator/{plan_intake,declaration_graph,fold,saga_runner,completer}`, `settings-catalogue/{declaration,admission}`, `apps/installer`, `apps/daemon`

### Import: custody-and-identity-ports
- **Upstream source:** [custody-and-identity-ports.md — Export: custody-and-identity-ports](./custody-and-identity-ports.md#export-custody-and-identity-ports)
- **Consumed by:** `plan-orchestrator/{plan_intake,declaration_graph,fold,saga_runner,completer}`, `settings-catalogue/{declaration,admission}`, `apps/installer`, `apps/daemon`

### Import: settlement-and-claim-ports
- **Upstream source:** [settlement-and-claim-ports.md — Export: settlement-and-claim-ports](./settlement-and-claim-ports.md#export-settlement-and-claim-ports)
- **Consumed by:** `plan-orchestrator/{plan_intake,declaration_graph,fold,saga_runner,completer}`, `settings-catalogue/{declaration,admission}`, `apps/installer`, `apps/daemon`

### Import: consumption-and-delivery-stage-ports
- **Upstream source:** [consumption-and-delivery-stage-ports.md — Export: consumption-and-delivery-stage-ports](./consumption-and-delivery-stage-ports.md#export-consumption-and-delivery-stage-ports)
- **Consumed by:** `plan-orchestrator/{plan_intake,declaration_graph,fold,saga_runner,completer}`, `apps/installer`, `apps/daemon`

### Import: resolution-install-and-publish-stage-ports
- **Upstream source:** [resolution-install-and-publish-stage-ports.md — Export: resolution-install-and-publish-stage-ports](./resolution-install-and-publish-stage-ports.md#export-resolution-install-and-publish-stage-ports)
- **Consumed by:** `plan-orchestrator/{plan_intake,declaration_graph,fold,saga_runner,completer}`, `apps/installer`, `apps/daemon`

### Import: primary-entropy-adapter
- **Upstream source:** [cryptographic-and-process-concretes.md — Export: primary-entropy-adapter](./cryptographic-and-process-concretes.md#export-primary-entropy-adapter)
- **Consumed by:** `apps/installer`, `apps/daemon` (composition roots only)

### Import: primary-and-symmetric-cryptographic-concretes
- **Upstream source:** [cryptographic-and-process-concretes.md — Export: primary-and-symmetric-cryptographic-concretes](./cryptographic-and-process-concretes.md#export-primary-and-symmetric-cryptographic-concretes)
- **Consumed by:** `apps/installer`, `apps/daemon` (composition roots only)

### Import: process-and-custody-adapters
- **Upstream source:** [process-and-custody-adapters.md — Export: process-and-custody-adapters](./process-and-custody-adapters.md#export-process-and-custody-adapters)
- **Consumed by:** `apps/installer`, `apps/daemon` (composition roots only)

### Import: signature-and-chain-forms-concretes
- **Upstream source:** [signature-and-chain-forms-concretes.md — Export: signature-and-chain-forms-concretes](./signature-and-chain-forms-concretes.md#export-signature-and-chain-forms-concretes)
- **Consumed by:** `apps/installer`, `apps/daemon` (composition roots only)

### Import: kem-concretes
- **Upstream source:** [kem-concretes.md — Export: kem-concretes](./kem-concretes.md#export-kem-concretes)
- **Consumed by:** `apps/daemon` (composition roots only)

### Import: envelope-concretes
- **Upstream source:** [envelope-concretes.md — Export: envelope-concretes](./envelope-concretes.md#export-envelope-concretes)
- **Consumed by:** `apps/installer`, `apps/daemon` (composition roots only)

### Import: delivery-proof-concretes
- **Upstream source:** [delivery-proof-concretes.md — Export: delivery-proof-concretes](./delivery-proof-concretes.md#export-delivery-proof-concretes)
- **Consumed by:** `apps/daemon` (composition roots only)

### Import: swarm-and-storage-adapters
- **Upstream source:** [swarm-and-storage-adapters.md — Export: swarm-and-storage-adapters](./swarm-and-storage-adapters.md#export-swarm-and-storage-adapters)
- **Consumed by:** `apps/installer`, `apps/daemon` (composition roots only)

### Import: platform-boundary-adapters
- **Upstream source:** [platform-boundary-adapters.md — Export: platform-boundary-adapters](./platform-boundary-adapters.md#export-platform-boundary-adapters)
- **Consumed by:** `apps/installer`, `apps/daemon` (composition roots only)

### Import: host-lifecycle-keystore-and-firewall-adapters
- **Upstream source:** [host-lifecycle-keystore-and-firewall-adapters.md — Export: host-lifecycle-keystore-and-firewall-adapters](./host-lifecycle-keystore-and-firewall-adapters.md#export-host-lifecycle-keystore-and-firewall-adapters)
- **Consumed by:** `apps/installer`, `apps/daemon` (composition roots only)

### Import: cas-package-ingest-and-redirect-adapters
- **Upstream source:** [cas-package-ingest-and-redirect-adapters.md — Export: cas-package-ingest-and-redirect-adapters](./cas-package-ingest-and-redirect-adapters.md#export-cas-package-ingest-and-redirect-adapters)
- **Consumed by:** `apps/installer`, `apps/daemon` (composition roots only)

### Import: core-custody-identity-and-sponsored-submission-adapters
- **Upstream source:** [core-custody-identity-and-sponsored-submission-adapters.md — Export: core-custody-identity-and-sponsored-submission-adapters](./core-custody-identity-and-sponsored-submission-adapters.md#export-core-custody-identity-and-sponsored-submission-adapters)
- **Consumed by:** `apps/installer`, `apps/daemon` (composition roots only)

### Import: onboarding-identity-and-resolution-stage-concretes
- **Upstream source:** [onboarding-identity-and-resolution-stage-concretes.md — Export: onboarding-identity-and-resolution-stage-concretes](./onboarding-identity-and-resolution-stage-concretes.md#export-onboarding-identity-and-resolution-stage-concretes)
- **Consumed by:** `apps/installer`, `apps/daemon` (composition roots only)

### Import: chain-and-settlement-adapters
- **Upstream source:** [host-custody-and-submission-adapters.md — Export: chain-and-settlement-adapters](./host-custody-and-submission-adapters.md#export-chain-and-settlement-adapters)
- **Consumed by:** `apps/installer`, `apps/daemon` (composition roots only)

### Import: host-cas-and-custody-adapters
- **Upstream source:** [host-custody-and-submission-adapters.md — Export: host-cas-and-custody-adapters](./host-custody-and-submission-adapters.md#export-host-cas-and-custody-adapters)
- **Consumed by:** `apps/installer`, `apps/daemon` (composition roots only)

### Import: application-stage-concretes
- **Upstream source:** [host-custody-and-submission-adapters.md — Export: application-stage-concretes](./host-custody-and-submission-adapters.md#export-application-stage-concretes)
- **Consumed by:** `apps/installer`, `apps/daemon` (composition roots only)

---

## Components

| Source unit / Composition-root cluster | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `plan-orchestrator/error` | Orchestrator: distinct `ConfigurationRefusal`, `ServiceDeclarationRefusal`, `CompositionRefusal`, and opaque `OrchestratorError` (carrying stage identity, compensation errors, typed reference downcasting without per-family wrappers, and consuming single-use input extractor across failed and unexecuted DAG stages; zero wrappers on `ReplayedFailure`) | [boundary-wrappers](#import-boundary-wrappers) | IC-05, SI-10, XA-04 distinct pre-run refusals and post-admission single-use input recovery |
| `plan-orchestrator/plan_intake` | Orchestrator: Phase (1) pre-parse JSON document size ceilings, additive schema-version admission (`serde_json::Value` narrowed on entry), total identifier spelling mapping across all 46 upstream family ports (`ConfigurationRefusal`), and `fuzz/fuzz_targets/plan_intake.rs` | `plan-orchestrator/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), and all upstream family-port imports in this subgroup (zero `canonical-codec`, capability, concrete, or adapter deps) | XA-01, IC-05, IC-09 fail-closed configuration intake, size/version bounds, and total spelling mapping |
| `plan-orchestrator/declaration_graph` | Orchestrator: static and pre-fold `chain-port` service-read declaration collection envelope and Phase (1) declaration-graph inner-selection cycle check invoked by composition roots (`CompositionRefusal`) ahead of the fold | `plan-orchestrator/error`, `plan-orchestrator/plan_intake`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), and all upstream family-port imports in this subgroup | IC-05, SI-10 Phase (1) declaration-graph cycle refusal |
| `plan-orchestrator/fold` | See [plan-orchestrator/fold ownership](#plan-orchestratorfold-ownership) below | `plan-orchestrator/error`, `plan-orchestrator/plan_intake`, `plan-orchestrator/declaration_graph`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), and all upstream family-port imports in this subgroup | IC-05, IC-09, SI-10 pre-construction DAG fold and finality topological ordering |
| `plan-orchestrator/saga_runner` | Orchestrator: flat topological DAG stage execution across admitted stages (zero nested callbacks), run-level `IdempotencyScopeKind::SagaRun` saga progress persistence via `idempotency-store-port/call`, `at-rest-cipher-port/call`, and `clock-port/call` (direct read with no deadline / future wait with deadline), reverse-topological compensation on refusal, finalizer execution, unconsumed `SingleUseWrapper` move recovery across failed and unexecuted stages, and drain-to-deadline lease abandonment without renewal | `plan-orchestrator/error`, `plan-orchestrator/plan_intake`, `plan-orchestrator/fold`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), and all upstream family-port imports in this subgroup | XA-03@v2, XA-04@v4, SI-10, XA-10@v3, NF-R13 flat DAG execution, saga compensation, finalization, and drain-deadline lease abandonment |
| `plan-orchestrator/completer` | See [plan-orchestrator/completer ownership](#plan-orchestratorcompleter-ownership) below | `plan-orchestrator/error`, `plan-orchestrator/saga_runner`, [boundary-wrappers](#import-boundary-wrappers), [clock-port](#import-clock-port), [idempotency-store-port](#import-idempotency-store-port), and all 18 irreversible family ports listed in [plan-orchestrator/completer ownership](#plan-orchestratorcompleter-ownership) | XA-03@v2, XA-04@v4, RO-05@v2, XA-10@v3 lapsed-lease reconciliation across all 18 irreversible ports and unresolvable-incident escalation |
| `settings-catalogue/declaration` | See [settings-catalogue/declaration ownership](#settings-cataloguedeclaration-ownership) below | See [settings-catalogue/declaration ownership](#settings-cataloguedeclaration-ownership) below | ST-01, ST-02, ST-07, SI-19, SI-20, IC-04, RO-07, PCN-CACHE-ONLY-MODE typed settings-catalogue identifiers and defaults |
| `settings-catalogue/error` | Shared intake: uniquely owned, secret-free `SettingsCatalogueError` over protocol-fixed override, constraint, coinciding-root, forbidden-setting, `XA-02` presence-required, reserved consent-item, document-parse, and preserved inner `StorageError` refusals | `settings-catalogue/declaration`, [boundary-wrappers](#import-boundary-wrappers), [storage-port](#import-storage-port) | ST-03, ST-08, XA-04 typed settings refusal fidelity |
| `settings-catalogue/admission` | See [settings-catalogue/admission ownership](#settings-catalogueadmission-ownership) below | See [settings-catalogue/admission ownership](#settings-catalogueadmission-ownership) below | ST-01, ST-02, ST-03@v2, ST-08, SI-19, SI-20, XA-01, XA-02, LC-03, LC-11, FF-04, S40, X31, X33, XA-11, PCN-CACHE-ONLY-MODE fail-closed settings admission |
| `settings-catalogue/document_codec` | Shared intake: secret-free additive-versioned JSON settings backup, export, validated import enforcing pre-parse byte ceilings (`XA-01`), narrowing `serde_json::Value` on entry, rendering typed identifiers solely at document boundaries via `name()`, and `fuzz/fuzz_targets/document_codec.rs` | `settings-catalogue/declaration`, `settings-catalogue/error`, `settings-catalogue/admission`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | ST-03@v2, ST-04@v2, ST-08, IC-04, XA-01 secret-free additive-versioned settings export and import |
| `settings-catalogue/catalogue` | See [settings-catalogue/catalogue ownership](#settings-cataloguecatalogue-ownership) below | `settings-catalogue/declaration`, `settings-catalogue/error`, `settings-catalogue/admission`, `settings-catalogue/document_codec`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [storage-port](#import-storage-port), [platform-boundary-ports](#import-platform-boundary-ports), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) | ST-01, ST-02, ST-03@v2, ST-04 to ST-08, SI-17, SI-19, SI-20, IC-04, RO-05@v2, RO-07, XA-10@v3, PCN-CACHE-ONLY-MODE unified settings catalogue |
| `apps/installer` (composition-root cluster) | See [apps/installer ownership](#appsinstaller-ownership) below | `plan-orchestrator/{error,plan_intake,declaration_graph,fold,saga_runner,completer}`, `settings-catalogue/{declaration,error,admission,document_codec,catalogue}`, and upstream products/ports/adapters listed in [apps/installer ownership](#appsinstaller-ownership) | SI-01 to SI-20, ST-07, IC-01 to IC-08, NF-R13 installer composition root and named plan tests |
| `apps/daemon` (composition-root cluster) | See [apps/daemon ownership](#appsdaemon-ownership) below | `plan-orchestrator/{error,plan_intake,declaration_graph,fold,saga_runner,completer}`, `settings-catalogue/{declaration,error,admission,document_codec,catalogue}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), all upstream family ports, and all upstream concrete/adapter imports in [apps/daemon ownership](#appsdaemon-ownership) | IC-03, IC-05, IC-08, IC-09, PR-01 to PR-12, FF-01 to FF-09, CD-01 to CD-06, CD-08, EC-01 to EC-08, IW-05, CR-07, PC-01 to PC-07, LI-01, RO-03 to RO-08, XA-02, XA-04, NF-R13 daemon composition root and named plan tests |

#### settings-catalogue/declaration ownership

- Upstream product & port imports: [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [chain-port](#import-chain-port), [transport-port](#import-transport-port), [discovery-port](#import-discovery-port), [seed-host-port](#import-seed-host-port), [platform-boundary-ports](#import-platform-boundary-ports), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports), [custody-and-identity-ports](#import-custody-and-identity-ports), and [settlement-and-claim-ports](#import-settlement-and-claim-ports).
- Shared intake: typed setting, category, scope (`machine`, `identity`, `project`), apply-mode, exposure, control-surface, all 6 `ST-02` store-root (`platform-paths-port`), Stage-1 `Base` / Stage-2 `Chain_PQ` network-profile (projecting onto `chain-port` `ChainIdentifier` and `protocol-products` `Caip2ChainNamespace`), instrumentation-level, export-target, log-level, active `RO-07` upload/CPU, forbidden-setting, and consent-item identifiers (`name()`, including `PCN-CACHE-ONLY-MODE`, ~2x disclosure, and reserved unavailable `account-link`), plus `ST-01`/`ST-07` defaults referencing upstream `*-port` identifiers.

#### settings-catalogue/admission ownership

- Local & upstream imports: `settings-catalogue/declaration`, `settings-catalogue/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [chain-port](#import-chain-port), [transport-port](#import-transport-port), [discovery-port](#import-discovery-port), [seed-host-port](#import-seed-host-port), [platform-boundary-ports](#import-platform-boundary-ports), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports), [custody-and-identity-ports](#import-custody-and-identity-ports), and [settlement-and-claim-ports](#import-settlement-and-claim-ports).
- Shared intake: constraint validation, stricter-only `ST-01` tier checks, coinciding-root refusal across all 6 `ST-02` store roots (`ST-03`), `XA-02` presence/control-principal gating, `PCN-CACHE-ONLY-MODE` & reserved unavailable `account-link` checks, forbidden-setting refusals (`ST-08`, `LC-03`, `LC-11`, `FF-04`, `S40`, `X31`, `X33`, `XA-11`), and `fuzz/fuzz_targets/admission.rs`.

#### settings-catalogue/catalogue ownership

- Shared intake: transactional registry operations over `storage-port/call` (`StorageTableId::{Settings,ConsentTrace}`), identical schema exposure across all four user surfaces (`ST-05`), reinstall override preservation (`ST-07`), backup-before-apply, and repointable 6-store-root migration plan preparation (`ST-02`).
- Appends durable typed `SI-19`/`SI-20`/`ST-05` `consent_trace` entries stamped with caller-supplied `clock-port`-issued timestamps (direct read with no deadline; including `PCN-CACHE-ONLY-MODE`, ~2x disclosure, and reserved unavailable `account-link`) and verifies all transactional flows over `storage-port/port_substitute`.

#### plan-orchestrator/fold ownership

- Verifies plan-DAG acyclicity and folds each named plan DAG in topological order over declarations (static member declarations plus pre-fold read-only `service_declaration` forms from `adapter-chain-base` and `adapter-chain-pq` via `chain-port/declaration`) and plan parameters alone before constructing non-service-reading concretes or performing any side effect ([families.md](../../agents/standards/families.md), [composition-root-lifecycle.md](../../agents/standards/code/dependency-injection/composition-root-lifecycle.md)).
- Enforces per-stage family `acceptance`, inner service-adapter form expectations, immutable `protocol-products/compatibility_suite` alignment, single-use product single-consumer uniqueness, stage crash-repetition plan admission, and irreversible finality ordering (requiring every other irreversible stage not strictly downstream of a post-admission refusal-capable stage to be `compensable` with both compensation and finalizer wired — and if that stage's refusal can follow its own effect, the stage itself to be `compensable` with both wired — placing `terminal` stages at the no-return commit point and `resumable` stages strictly downstream; [finality.md](../../agents/standards/families/irreversible-effects/finality.md)).

#### plan-orchestrator/completer ownership

- Background lapsed-lease completer depending on `plan-orchestrator/error`, `plan-orchestrator/saga_runner`, [boundary-wrappers](#import-boundary-wrappers), [clock-port](#import-clock-port), [filesystem-port](#import-filesystem-port), [idempotency-store-port](#import-idempotency-store-port), [operator-escalation-port](#import-operator-escalation-port), and [seed-host-port](#import-seed-host-port).
- Invokes `reconcile` entrypoints across all `18` irreversible family ports: [filesystem-port](#import-filesystem-port), [operator-escalation-port](#import-operator-escalation-port), [seed-host-port](#import-seed-host-port), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) (`lifecycle`, `credential-store`, `firewall`, `redirect`), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports) (`cas`), [custody-and-identity-ports](#import-custody-and-identity-ports) (`custody`), [settlement-and-claim-ports](#import-settlement-and-claim-ports) (`payment`, `submission`), [consumption-and-delivery-stage-ports](#import-consumption-and-delivery-stage-ports) (`{delivery,identity,first-finder}-stage`), and [resolution-install-and-publish-stage-ports](#import-resolution-install-and-publish-stage-ports) (`{resolution,install,publish,claim}-stage`).
- Reconciles lapsed `StageLeasesAndOutcomes` and `SagaRuns` leases without waiting for caller retries and raises unresolvable lapsed or compensation-halted records via `operator-escalation-port/call`.

#### apps/installer ownership

- Upstream product, process & cryptographic port imports: [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [clock-port](#import-clock-port), [filesystem-port](#import-filesystem-port), [idempotency-store-port](#import-idempotency-store-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [operator-escalation-port](#import-operator-escalation-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [signature-port](#import-signature-port), [chain-forms-port](#import-chain-forms-port), and [envelope-port](#import-envelope-port).
- Upstream ledger, swarm, host & stage port imports: [chain-port](#import-chain-port), [storage-port](#import-storage-port), [transport-port](#import-transport-port), [discovery-port](#import-discovery-port), [seed-host-port](#import-seed-host-port), [platform-boundary-ports](#import-platform-boundary-ports), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports), [custody-and-identity-ports](#import-custody-and-identity-ports), [settlement-and-claim-ports](#import-settlement-and-claim-ports), [consumption-and-delivery-stage-ports](#import-consumption-and-delivery-stage-ports), and [resolution-install-and-publish-stage-ports](#import-resolution-install-and-publish-stage-ports).
- Upstream cryptographic, process & swarm concrete/adapter imports: [primary-entropy-adapter](#import-primary-entropy-adapter), [primary-and-symmetric-cryptographic-concretes](#import-primary-and-symmetric-cryptographic-concretes), [process-and-custody-adapters](#import-process-and-custody-adapters), [signature-and-chain-forms-concretes](#import-signature-and-chain-forms-concretes), [envelope-concretes](#import-envelope-concretes), and [swarm-and-storage-adapters](#import-swarm-and-storage-adapters).
- Upstream platform, host, CAS, chain, custody & stage concrete/adapter imports: [platform-boundary-adapters](#import-platform-boundary-adapters), [host-lifecycle-keystore-and-firewall-adapters](#import-host-lifecycle-keystore-and-firewall-adapters), [cas-package-ingest-and-redirect-adapters](#import-cas-package-ingest-and-redirect-adapters), [core-custody-identity-and-sponsored-submission-adapters](#import-core-custody-identity-and-sponsored-submission-adapters), [onboarding-identity-and-resolution-stage-concretes](#import-onboarding-identity-and-resolution-stage-concretes), [chain-and-settlement-adapters](#import-chain-and-settlement-adapters), [host-cas-and-custody-adapters](#import-host-cas-and-custody-adapters), and [application-stage-concretes](#import-application-stage-concretes).
- Shared installation coordinator composition root (`IC-01`, signed `cargo-dist` packaging verified via `artifact-verifier-port`): runs 5-phase startup across all 13 OS/process/platform-boundary adapters (`adapter-credential-store-*` and `adapter-firewall-*` included), all 6 `ST-02` store roots, `ST-07` reinstall override preservation, `SI-19`/`SI-20` consent/`PCN-CACHE-ONLY-MODE`/~2x disclosures + reserved unavailable `account-link` (plus the 1-click two-branch `Create`/`Restore` fresh-profile gate with `ConsentItemIdentifier::RecoveryConfirmation.shown_at_install() == false` and zero recovery UX in `PCN-CACHE-ONLY-MODE`), active 5-state health probes (`IC-08`), repair, signed atomic update, and state-preserving uninstall plans, flushing the instrumentation collector last on reverse-order drain-to-deadline teardown (`NF-R13`).

#### apps/daemon ownership

- Upstream cryptographic, process & swarm concrete/adapter imports: [primary-entropy-adapter](#import-primary-entropy-adapter), [primary-and-symmetric-cryptographic-concretes](#import-primary-and-symmetric-cryptographic-concretes), [process-and-custody-adapters](#import-process-and-custody-adapters), [signature-and-chain-forms-concretes](#import-signature-and-chain-forms-concretes), [kem-concretes](#import-kem-concretes), [envelope-concretes](#import-envelope-concretes), [delivery-proof-concretes](#import-delivery-proof-concretes), and [swarm-and-storage-adapters](#import-swarm-and-storage-adapters).
- Upstream platform, host, CAS, chain, custody & stage concrete/adapter imports: [platform-boundary-adapters](#import-platform-boundary-adapters), [host-lifecycle-keystore-and-firewall-adapters](#import-host-lifecycle-keystore-and-firewall-adapters), [cas-package-ingest-and-redirect-adapters](#import-cas-package-ingest-and-redirect-adapters), [core-custody-identity-and-sponsored-submission-adapters](#import-core-custody-identity-and-sponsored-submission-adapters), [onboarding-identity-and-resolution-stage-concretes](#import-onboarding-identity-and-resolution-stage-concretes), [chain-and-settlement-adapters](#import-chain-and-settlement-adapters), [host-cas-and-custody-adapters](#import-host-cas-and-custody-adapters), and [application-stage-concretes](#import-application-stage-concretes).
- Machine-level daemon composition root: Phase (1) `plan_intake` + composition-root `declaration_graph` cycle check & member `settings` admissions; Phase (2) static declarations + pre-fold `adapter-chain-{base,pq}` `service_declaration` reads; Phase (3) `fold` across all named daemon plans (`SI-20` zero-traffic `PCN-CACHE-ONLY-MODE` `AS-30`, strict 5-stage hedged `PR-03` resolution, `FF-04` First Finder bootstrap, identity binding/`concrete-q17g-pairing-stage`/`IW-04` custody upgrade/revocation, `IW-05` `Root` backup & `S0`–`S9` recovery, `concrete-delivery-stage`, `concrete-consumption-stage`, `$0.00`- & `LI-01`-guarded `Base` / `Chain_PQ` publishing `R10`, and `CT-CLAIM-VOUCHER-V1` claims).
- Shared Rust `IW-05` recovery workflow ([root-custody-recovery-ux-conclusion.md](../../research/root-custody-recovery-ux-conclusion.md)) with `concrete-identity-stage` above committed `ICustodyPort::invoke` (zero `custody-port` or Milestone `#16a` churn): enforces separated OS-mediated `XA-02` presence (`LAContext`, Windows Hello/Secure Desktop CredUI, Linux `Polkit`, login-session headless `pkttyagent`/PAM) with nonce TTL armed immediately before custody read/write (`E-UX-05`) and decoupled from `SC 3.3.8` native/TTY passphrase entry; upholds `CR-07` / `zeroize = "1.9"` pre-sized `SecretWrapper` + `mlock`/`VirtualLock` + `PR_SET_DUMPABLE=0`/`PT_DENY_ATTACH` + opt-in 45 s concealed clipboard + atomic `0600` write hygiene; and atomically persists secret-free `BackupVerificationReceipt` (`v1`) in `Configuration` (`ST-04`) + `ConsentItemIdentifier::RecoveryConfirmation` in `consent_trace`.
- Phases (4)–(5): deepest-inner-first least-authority construction ([least-authority.md](../../agents/standards/code/dependency-injection/least-authority.md)) wiring `concrete-envelope-ml-kem-{1024,1024-p384}` behind `envelope-port` into `concrete-q17g-pairing-stage` and `concrete-sidecar-stage` behind `sidecar-stage-port` into `concrete-consumption-stage`, driving `adapter-package-host-npm` and `XA-02` `adapter-ipc-*` listeners, active `RO-07` upload/CPU limiters, `RO-05`/`XA-04` intact two-arm errors, named plan tests ([integration.md](../../agents/standards/testing/scopes/integration.md)), and reverse-order drain-to-deadline shutdown teardown flushing the instrumentation collector last (`NF-R13`).

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_ports["Upstream Shared Products & Family Ports (foundation, process/custody, crypto, ledger/swarm, host/CAS/custody/settlement/stage)"]
        u_impls["Upstream Concrete & Adapter Packages (cryptographic/process, swarm/storage, host/custody/settlement/stage)"]
    end

    subgraph orch_pkg["plan-orchestrator & settings-catalogue (Port-Only Dependencies)"]
        direction TB
        po_err["plan-orchestrator/error"] --> po_in["plan-orchestrator/plan_intake"] --> po_dg["plan-orchestrator/declaration_graph"] --> po_fold["plan-orchestrator/fold"] --> po_run["plan-orchestrator/saga_runner"] --> po_cmp["plan-orchestrator/completer"]
        sc_dec["settings-catalogue/declaration"] --> sc_err["settings-catalogue/error"] --> sc_adm["settings-catalogue/admission"] --> sc_doc["settings-catalogue/document_codec"] --> sc_cat["settings-catalogue/catalogue"]
    end

    subgraph core_roots["Core Installer & Daemon Composition-Root Clusters"]
        direction TB
        cr_inst["apps/installer (onboarding/repair/update/uninstall plans & plan tests)"]
        cr_daem["apps/daemon (resolution/First-Finder/delivery/publish/claim plans & plan tests)"]
    end

    u_ports --> orch_pkg
    u_ports --> core_roots
    u_impls --> core_roots
    po_cmp --> cr_inst
    po_cmp --> cr_daem
    sc_cat --> cr_inst
    sc_cat --> cr_daem

    subgraph downstream["Downstream Peer Consumers"]
        d_shells["shells-services-and-release.md"]
    end

    po_cmp --> d_shells
    sc_cat --> d_shells
    cr_inst --> d_shells
    cr_daem --> d_shells
```

---

## Outbound Peer Connections

### Export: plan-orchestrator
- **Producers:** `plan-orchestrator/error`, `plan-orchestrator/plan_intake`, `plan-orchestrator/declaration_graph`, `plan-orchestrator/fold`, `plan-orchestrator/saga_runner`, `plan-orchestrator/completer`
- **Downstream consumers:**
  - [shells-services-and-release.md — Import: plan-orchestrator](./shells-services-and-release.md#import-plan-orchestrator)

### Export: settings-catalogue
- **Producers:** `settings-catalogue/declaration`, `settings-catalogue/error`, `settings-catalogue/admission`, `settings-catalogue/document_codec`, `settings-catalogue/catalogue`
- **Downstream consumers:**
  - [shells-services-and-release.md — Import: settings-catalogue](./shells-services-and-release.md#import-settings-catalogue)

### Export: installer-and-daemon-roots
- **Producers:** `apps/installer`, `apps/daemon`
- **Downstream consumers:**
  - [shells-services-and-release.md — Import: installer-and-daemon-roots](./shells-services-and-release.md#import-installer-and-daemon-roots)

---

## Threshold Splits

- **Cluster split threshold:** Under `refine`, `apps/installer` and `apps/daemon` expand in place into flat `<package>/<folder>` source-unit rows (one primary function per node folder and `< 600` lines per file per [standalone-signature.md](../../agents/standards/code/composition/standalone-signature.md) and [file-length.md](../../agents/process/proof/file-length.md)).
- **Subgroup split threshold & cut seams ([./README.md](./README.md)):** Whenever `refine` pushes this file past `~450` lines or `~40` internal Mermaid nodes / `~100` directed edges, split along the strictly one-way Ring 2b → Ring 3b seam into `workflow-orchestrators-and-settings.md` (`plan-orchestrator`, `settings-catalogue`) upstream of `installer-and-daemon-composition-roots.md` (`apps/installer`, `apps/daemon`).
