# Dependency Map Partitioning & Growth Protocol

This directory holds the role-named peer subgroup files of the dependency map. Together with the macro hub document (`../dependency-map.md`), these files form a navigable, bounded, acyclic dependency map that scales cleanly as system breadth and mapping resolution grow over time.

Every authoring pass, resolution refinement, and future file split in this directory is governed by the abstract rules below.

---

## Declared Subgroup Files

| Subgroup file | Held clusters & refined source-unit packages |
| --- | --- |
| [foundation-and-core-primitives.md](./foundation-and-core-primitives.md) | Refined `<package>/<folder>` source-unit rows across `boundary-wrappers`, `canonical-codec`, test-support `telemetry-capture`, `protocol-products`, `lattice-capability`, `pairing-capability`, `hash-to-scalar-capability`, and `pairing-protocol-capability` |
| [process-and-custody-ports.md](./process-and-custody-ports.md) | Refined `<package>/<folder>` source-unit rows across `entropy-port`, `clock-port`, `filesystem-port`, `idempotency-store-port`, `at-rest-cipher-port`, and `operator-escalation-port` |
| [cryptographic-delivery-families.md](./cryptographic-delivery-families.md) | Refined `<package>/<folder>` source-unit rows across `hashing-port`, `kdf-port`, `signature-port`, `chain-forms-port`, `kem-port`, `envelope-port`, and `proof-port` |
| [ledger-and-swarm-ports.md](./ledger-and-swarm-ports.md) | Refined `<package>/<folder>` source-unit rows across `chain-port`, `storage-port`, `transport-port`, `discovery-port`, and `seed-host-port` |
| [host-and-stage-ports.md](./host-and-stage-ports.md) | Refined `<package>/<folder>` source-unit rows across `cipher-port`, `sidecar-stage-port`, `platform-paths-port`, `ipc-port`, and `artifact-verifier-port` |
| [host-service-and-redirect-ports.md](./host-service-and-redirect-ports.md) | Refined `<package>/<folder>` source-unit rows across `lifecycle-port`, `credential-store-port`, `firewall-port`, and `redirect-port` |
| [cas-package-and-ingest-ports.md](./cas-package-and-ingest-ports.md) | Refined `<package>/<folder>` source-unit rows across `cas-port`, `package-host-port`, and `ingest-port` |
| [custody-and-identity-ports.md](./custody-and-identity-ports.md) | Refined `<package>/<folder>` source-unit rows across `custody-port`, `pairing-stage-port`, `wallet-port`, and `identity-port` |
| [settlement-and-claim-ports.md](./settlement-and-claim-ports.md) | Refined `<package>/<folder>` source-unit rows across `payment-port`, `submission-port`, `publisher-proof-port`, and `claim-verifier-port` |
| [consumption-and-delivery-stage-ports.md](./consumption-and-delivery-stage-ports.md) | Refined `<package>/<folder>` source-unit rows across `consumption-stage-port`, `delivery-stage-port`, `identity-stage-port`, and `first-finder-stage-port` |
| [resolution-install-and-publish-stage-ports.md](./resolution-install-and-publish-stage-ports.md) | Refined `<package>/<folder>` source-unit rows across `resolution-stage-port`, `install-stage-port`, `publish-stage-port`, and `claim-stage-port` |
| [cryptographic-and-process-concretes.md](./cryptographic-and-process-concretes.md) | Refined `<package>/<folder>` source-unit rows across `adapter-entropy-os`, `concrete-hashing-ct-merkle`, `concrete-hashing-blake3-bao`, `concrete-kdf-kmac256`, `concrete-kdf-blake3-keyed`, `concrete-cipher-aes-256-ctr`, `concrete-signature-ml-dsa-87`, and `concrete-kem-c12-mp-cat5` |
| [process-and-custody-adapters.md](./process-and-custody-adapters.md) | Refined `<package>/<folder>` source-unit rows across `adapter-clock-os`, `adapter-filesystem-os`, `adapter-idempotency-store-redb`, `adapter-at-rest-cipher-aes-gcm`, and `adapter-operator-escalation-ipc` |
| [signature-and-chain-forms-concretes.md](./signature-and-chain-forms-concretes.md) | Refined `<package>/<folder>` source-unit rows across `concrete-signature-{ml-dsa-65,composite-mldsa87-p384,composite-mldsa65-p384,ed25519,secp256k1,p256,p384}` and `concrete-chain-forms-{evm,pq}` |
| [kem-concretes.md](./kem-concretes.md) | Refined `<package>/<folder>` source-unit rows across `concrete-kem-c12-mp-cat3`, `concrete-kem-dual-c12-bls12-381`, and `concrete-kem-bb1-{bls12-381-arkworks,bls12-381-halo2curves,bn254-arkworks,bn254-halo2curves}` |
| [envelope-concretes.md](./envelope-concretes.md) | Refined `<package>/<folder>` source-unit rows across `concrete-envelope-mlwe-{cat5,cat3}`, `concrete-envelope-ml-kem-{1024,1024-p384}`, `concrete-envelope-dual-mlwe-elgamal-bls12-381`, and `concrete-envelope-elgamal-{bls12-381-arkworks,bls12-381-halo2curves,bn254-arkworks,bn254-halo2curves}` |
| [delivery-proof-concretes.md](./delivery-proof-concretes.md) | Refined `<package>/<folder>` source-unit rows across `concrete-proof-lnp22-ve-{cat5,cat3}`, `concrete-proof-dual-lnp22-schnorr-bls12-381`, and `concrete-proof-schnorr-{bls12-381-arkworks,bls12-381-halo2curves,bn254-arkworks,bn254-halo2curves}` |
| [swarm-and-storage-adapters.md](./swarm-and-storage-adapters.md) | Refined `<package>/<folder>` source-unit rows across `adapter-storage-redb`, `adapter-transport-rqbit`, `adapter-discovery-{local,dht,pex,tracker,seeder-map}`, and `adapter-seed-host-{owned,rqbit}` |
| [platform-boundary-adapters.md](./platform-boundary-adapters.md) | Refined `<package>/<folder>` source-unit rows across `adapter-platform-paths-{linux,macos,windows}`, `adapter-ipc-{unix-socket,named-pipe}`, and `adapter-artifact-verifier-{sigstore,authenticode,apple-notarization}` |
| [host-lifecycle-keystore-and-firewall-adapters.md](./host-lifecycle-keystore-and-firewall-adapters.md) | Refined `<package>/<folder>` source-unit rows across `adapter-lifecycle-{systemd,launchd,windows-service,scheduled-task}`, `adapter-credential-store-{macos-keychain,windows-dpapi,linux-secret-service}`, and `adapter-firewall-{windows,macos,linux}` |
| [cas-package-ingest-and-redirect-adapters.md](./cas-package-ingest-and-redirect-adapters.md) | Refined `<package>/<folder>` source-unit rows across `adapter-redirect-npm`, `adapter-cas-filesystem`, `adapter-package-host-npm`, and `adapter-ingest-npm` |
| [core-custody-identity-and-sponsored-submission-adapters.md](./core-custody-identity-and-sponsored-submission-adapters.md) | Refined `<package>/<folder>` source-unit rows across Story-1 `adapter-custody-keyring` (`IW-05` resolved at zero API churn `R-PORT-COMPAT`; `E-UX-05` `ReadCustodiedMaterial` `9_u8` `DeviceRole::Root` + `XA-02` presence check), `concrete-identity-publisher-authority`, `adapter-submission-paymaster`, and `adapter-submission-relayer` |
| [onboarding-identity-and-resolution-stage-concretes.md](./onboarding-identity-and-resolution-stage-concretes.md) | Refined `<package>/<folder>` source-unit rows across Story-1 write-path irreversible stage concretes `concrete-install-stage` (`5` folders, `1` fuzz), `concrete-identity-stage` (`8` folders, `4` fuzz incl. `IW-05` `.ctrecovery.json` `v1` + `argon2` + `S0`–`S9` FSM), and `concrete-resolution-stage` (`6` folders, `1` fuzz; zero `tracing`/`telemetry-capture`) |
| [host-custody-and-submission-adapters.md](./host-custody-and-submission-adapters.md) | Refined `<package>/<folder>` source-unit rows across `adapter-chain-base`, `adapter-chain-pq`, and `concrete-sidecar-stage`; concrete/adapter clusters `concrete-q17g-pairing-stage`, `adapter-wallet-*`, `concrete-identity-escrow`, `adapter-payment-*`, `adapter-submission-self-funded`, `adapter-publisher-proof-*`, `adapter-claim-verifier-attestor`, `concrete-consumption-stage`, `concrete-delivery-stage`, `concrete-first-finder-stage`, `concrete-publish-stage`, and `concrete-claim-stage` |
| [workflows-and-composition.md](./workflows-and-composition.md) | Refined `<package>/<folder>` source-unit rows across `plan-orchestrator` and `settings-catalogue`; composition-root clusters `apps/installer` and `apps/daemon` |
| [shells-services-and-release.md](./shells-services-and-release.md) | Refined `<package>/<folder>` source-unit rows across Stage-1 `Base` `ERC-4337` `apps/relayer` (`7` folders + thin `src/main.rs`, `2` fuzz targets); composition-root clusters `shells/vscode-extension`, `shells/npm-bootstrap`, `apps/desktop`, `apps/cli`, `apps/claim-verifier`, `apps/seed-host` (`+ site`), `apps/wasm-demo`, and `apps/calibration` |

---

## Core Partitioning Principles

### Package Dependency Boundary & Flat Node-Folder Anatomy

- Every package holds **flat child node folders** directly beneath its library root (`src/lib.rs` in Rust with `mod.rs` carrying `//!`; `src/` in TypeScript with `[folder].ts` carrying `/** @module */` executable spec and implementation and explicit subpath `exports`), with zero nested node folders, zero `provides`/`index` barrel files, and zero package-root re-exports ([workplan-structure.md](../../agents/standards/structure/workplan-structure.md), [element-files.md](../../agents/standards/structure/workplan-structure/element-files.md), [boundaries.md](../../agents/standards/structure/boundaries.md)).
- Packages partition strictly by architectural role ([families.md](../../agents/standards/families.md), [placement.md](../../agents/standards/structure/boundaries/placement.md), [third-party-capabilities.md](../../agents/standards/families/third-party-capabilities.md)):
  - **Fixed canonical-format packages** (`canonical-codec`) privately wrap pure-data vendor codecs (`alloy-primitives` + `alloy-sol-types`) with zero plan-selected implementations and zero leaked vendor types; they are consumed by product-owning packages (`protocol-products` and family ports `*-port`) and concrete/adapter packages, and are **excluded** from workflow orchestrators (`plan-orchestrator`, `settings-catalogue`).
  - **Test-support packages** (`telemetry-capture`) own a shared test mechanism that no family, product, or capability owns and that multiple packages' tests need ([telemetry-capture.md](../../agents/standards/testing/tests/telemetry-capture.md), [placement.md](../../agents/standards/structure/boundaries/placement.md), [required-instrumentation.md](../../agents/standards/code/instrumentation/required-instrumentation.md)). They depend on no other workspace package and export their items strictly behind `feature = "test-support"`. Because adapters alone report spans and events (with collector-assigned timestamps and no emitted durations) and `tracing` is restricted to adapter packages and `telemetry-capture`, `telemetry-capture` is consumed strictly by adapter packages via `[dev-dependencies]` (or as an optional dependency enabled only by the adapter's own `test-support` feature) with zero non-adapter or production consumers.
  - **Shared-product packages** (`boundary-wrappers`, privately consuming `zeroize` + `tiny-keccak` with zero plan-selected implementations and zero leaked vendor types, and `protocol-products`) define closed bounded form descriptors, additive-versioned private canonical encodings, form encoders, receipt-decoder conformance checks, secret wrappers, single-use wrappers, and `test-support` multi-sample seeded form builders plus shrinking malformed-encoding generators for products crossing multiple families.
  - **Plan-selectable algebraic-capability packages** (`lattice-capability`, `pairing-capability`, `hash-to-scalar-capability`, `pairing-protocol-capability`) define generic traits/interfaces and implementations whose surface is operations over algebraic value types rather than bounded product transforms, and are consumed **only** by concrete and adapter packages (forbidden to shared-product, family-port, and workflow-orchestrator packages).
  - **Family port packages** (`*-port`) define a bounded transform's single-family products, declaration and identifier types, family error type (concrete-independent failure disposition + uniquely owned opaque member source + unconsumed single-use input recovery), cohesive dynamically dispatchable `dyn`-compatible port interface, acceptance function, family call entrypoint, reconciliation entrypoint (only where irreversible), reusable producer/consumer contract runners behind `test-support` across all family ports, and a stateful in-memory `port_substitute` plus port-contract runner behind `test-support` on every OS and outside-service process-boundary family port — ordered leaf-to-entry across flat node folders.
  - **Concrete and adapter packages** (one thin package per selectable concrete identifier and one package per process-boundary adapter, carrying zero production edges to sibling concretes or adapters) depend **inward** on their family port package, any declared inner-call family port packages, shared-product packages, fixed canonical-format or algebraic-capability packages, and admitted third-party libraries. Each keeps its concrete input/output types, vendor types, and any external-runtime counterpart (both the EVM Solidity `contracts/evm` suite inside `adapter-chain-base` and the `Hyperion` PQ Solidity `contracts/pq` suite inside `adapter-chain-pq`) private, exporting only its settings admission (including zero-setting admission refusing extra fields), static declaration or pre-fold service-declaration reader, member error type, constructor, and public signature types.
  - **Orchestrator and composition-root packages** fold plans over declarations and plan parameters, execute DAG stages with saga compensation/finalization and background lapsed-lease completion, and wire constructed concretes and adapters into family calls under the five-phase startup and reverse-order drain-to-deadline shutdown lifecycle. Concrete and adapter packages are imported **in production code** solely by composition-root packages (`apps/*`, `shells/*`), and in concrete/adapter `[dev-dependencies]` test targets only when wiring declared inner in-process concretes.
- Every function taking untrusted input — each product or family receipt decoder, plan intake, member settings admission, and TypeScript validating guard — declares a coverage-guided fuzz target (`fuzz/fuzz_targets/<folder>.rs` in Rust; `[folder].fuzz.ts` omitted from `exports` in TypeScript) seeded from its owning package's malformed-encoding generators with shrinking and persisted unit-test regression replay ([fuzz.md](../../agents/standards/testing/scopes/fuzz.md)).
- Where a source unit owns a deterministic in-process CPU or throughput microbenchmark, its row declares `bench.rs` (registered in Rust as an external `harness = false` `[[bench]]` target at `src/<folder>/bench.rs` with zero `mod bench;` in `mod.rs`) or `[folder].bench.ts` (omitted from package `exports` in TypeScript).

### Acyclic Condensation Invariant (Subgroup Files Form a Strict DAG)

- Every partition of the dependency graph into subgroup files must induce a **strict directed acyclic graph (DAG) at the subgroup-file level** (the condensation graph).
- Upstream subgroups hold shared-product, algebraic-capability, and family-port packages; middle implementation subgroups hold concrete and adapter packages (with zero edges back into port subgroups and zero edges into non-composition-root consumers); terminal subgroups hold the DAG fold orchestrator and composition-root packages.
- If a producer subgroup exports a public surface consumed by a downstream subgroup, the downstream subgroup carries **zero** authoring or compile-time dependency edges back into the producer subgroup.
- Runtime execution sequences (such as live devnet deployments, scheduled live port-verification runs, and `apps/calibration` empirical parameter sweeps) are recorded in the macro hub's dedicated runtime-sequence section and never create reverse compile-time edges in the component DAG.

### Hub-and-Peer Topology & Relational Role Naming

- The parent dependency map (`../dependency-map.md`) serves as the **Macro Hub Document**, implementing the top-level dependency map structure at the inter-subgroup condensation level and linking explicitly to each peer subgroup file in this directory.
- Every subgroup file in this directory is named strictly by its **architectural and dependency role** using a descriptive kebab-case filename (`<dependency-role>.md`).
- **Nothing is numbered by ordinal** — neither filenames, section headings, packages, node folders, nor graph node identifiers. Existing upstream requirement and risk identifiers from `docs/research/`, `../system-architecture.md`, and `../master-plan.md` are cited verbatim without inventing new numbered labels.

---

## Bidirectional Peer-to-Peer Linking Convention

Every connection crossing a subgroup boundary is linked in **both directions** through deterministic Markdown heading anchors so readers and agents can traverse upstream to producers, downstream to consumers, or up to the macro hub from any file.

### Anchor Normalization Rule

GitHub-flavored Markdown derives heading anchors by lowercasing the heading text, removing punctuation other than spaces and hyphens (including `/` and `:`), and replacing spaces with `-` (preserving underscores `_`). To keep anchors predictable and collision-free:

- Format every inbound port heading exactly as `### Import: <surface-id>` (producing `#import-<surface-id-without-slashes>`).
- Format every outbound port heading exactly as `### Export: <surface-id>` (producing `#export-<surface-id-without-slashes>`).

### Mandatory Boundary Sections in Every Subgroup File

- **Hub Back-Link at Top of File:**
  Every subgroup file opens with a pointer back to `[../dependency-map.md](../dependency-map.md)` and states its dependency role and mapping granularity (flat `<package>/<folder>` source-unit rows or package-role cluster rows).
- **`## Inbound Peer Connections`:**
  - Lists one `### Import: <surface-id>` subsection for each external public package or port surface consumed by any unit in this subgroup.
  - Links directly back to the upstream peer file's outbound anchor: `[<upstream-subgroup>.md — Export: <surface-id>](./<upstream-subgroup>.md#export-<anchor-slug>)`.
  - Lists the local units within this subgroup that depend on that imported surface.
  - Root subgroups with zero upstream subgroup dependencies state `None (root subgroup).`
- **`## Outbound Peer Connections`:**
  - Lists one `### Export: <surface-id>` subsection for each public package or port surface produced in this subgroup and consumed by at least one downstream subgroup.
  - Identifies the local producing unit(s) and links forward to **every** consuming peer file's inbound anchor: `[<downstream-subgroup>.md — Import: <surface-id>](./<downstream-subgroup>.md#import-<anchor-slug>)`.
  - Terminal sink subgroups with zero downstream subgroup consumers state `None (terminal subgroup).`
- **Inline Links in Component Tables:**
  - Within a subgroup's `Components` table, intra-subgroup dependencies name the local unit directly, while cross-subgroup dependencies link to the local `[<surface-id>](#import-<anchor-slug>)` port.

### Line-Length & Table Readability Discipline

- **Hard ceiling:** Every line in the macro hub document and every subgroup file must remain strictly shorter than **`1,000` characters**, without arbitrary fixed-width hard wrapping ([line-length.md](../../agents/process/turn/line-length.md)).
- **Overflow subsection pattern:** Keep table cells concise (`Source unit / Cluster | Package role & owns | Depends on | Proves`). Whenever a unit's ownership specification exceeds two concise clauses, place a local anchor link in the ownership cell (`See [<unit> ownership](#<unit-anchor>-ownership) below`) and write the full specification as short, focused bullets under `#### <unit> ownership` immediately beneath the table.

---

## Subdividing Mermaid Diagrams

### Macro Hub Condensation Diagram (`../dependency-map.md`)

- Contains **one node per active subgroup file** and directed edges (`producer_subgroup --> consumer_subgroup`) summarizing the public boundary surfaces crossing each cut line.
- Because the acyclic condensation invariant holds across all subgroup files, the hub diagram renders top-to-bottom with zero cycles and enforces concrete/adapter isolation visually (concrete and adapter subgroups feed only composition-root subgroups).

### Subgroup Mermaid Diagrams (`./<dependency-role>.md`)

Each subgroup file carries a self-contained `flowchart TB` diagram organized into clear visual bands:

- **`subgraph upstream["Upstream Peer Imports"]` (omitted only in root subgroups):**
  Holds stub port nodes solely for the external public surfaces declared under `## Inbound Peer Connections`.
- **Owned Internal Subgraphs:**
  Groups the subgroup's owned units by package or architectural cluster, ordering leaf product and declaration folders above error, `port`, `acceptance`, `call`, `reconcile`, and `port_substitute` folders inside family-port packages, and ordering `settings`, `declaration` (or `service_declaration`), and `error` above `concrete` or `adapter` folders inside concrete and adapter packages.
- **`subgraph downstream["Downstream Peer Consumers"]` (omitted only in terminal sink subgroups):**
  Holds stub nodes representing the downstream peer subgroup files declared under `## Outbound Peer Connections`, with edges from this subgroup's exported surfaces to each consuming peer stub.

### Ground-Truth Adjacency vs. Diagram Readability

- The `Components` table is the exhaustive adjacency record and lists **every** direct compile-time / authoring dependency of each unit.
- The Mermaid diagram preserves the exact topological partial order while maintaining visual legibility:
  - Cross-subgroup dependencies enter exclusively through `Upstream Peer Imports` stub nodes and exit exclusively to `Downstream Peer Consumers` stub nodes.
  - Redundant transitive chords within the same subgroup (`X --> Z` where `X --> Y --> Z` is already drawn inside the subgroup) may be elided when needed to prevent edge-crossing clutter.
  - Ubiquitous ambient primitives consumed by nearly every unit in a subgroup may connect once to the enclosing internal package subgraph or entry node rather than repeating identical fan-out lines to every internal node, provided the `Components` table and `## Inbound Peer Connections` list every consuming unit explicitly.

---

## Growth & Subdivision Protocol

Once every folder of a milestone's `Entry` milestones has committed module documentation — and, where the milestone consumes measured runtime evidence, every folder producing that evidence is done ([refine.md](../../agents/process/roles/planning/refine.md)) — `refine` expands package-role clusters in downstream subgroups in place into flat `<package>/<folder>` source-unit rows. Apply the quantitative triggers and split procedure below whenever a subgroup grows.

### Quantitative Split Triggers

Subdivide a subgroup file into role-named peer files whenever an addition or `refine` pass causes the file to exceed **either** threshold:

- **File length threshold:** **~450 lines** of Markdown in a single subgroup file.
- **Graph complexity threshold:** **~40 internal nodes** or **~100 directed edges** in the subgroup's Mermaid diagram.

### Deterministic Split Procedure (Localized Blast Radius)

- **Locate a Legal Cut Seam:**
  Choose an internal cut across the overgrown subgroup that keeps each package atomic within one file, preserves the separation between port/product/capability packages, concrete/adapter packages, and composition-root packages, and induces either a strictly one-way upstream → downstream topological cut with zero back-edges or an independent parallel cut with zero edges between the new files.
- **Assign Relational Role Filenames:**
  Name the resulting files by their narrowed dependency roles with zero ordinal numbers.
- **Partition Units & Materialize Cut-Line Ports:**
  Move each unit, its `#### <unit> ownership` bullets, and its internal Mermaid subgraph into its new file. Convert every dependency edge that crossed the cut seam into a paired `### Export: <surface-id>` entry in the upstream half and `### Import: <surface-id>` entry in the downstream half, updating both files' Mermaid boundary port bands to match.
- **Update Only Adjacent Peer Links:**
  In directly connected upstream and downstream peer files whose `#import-...` or `#export-...` links pointed to the split file, re-point those links to whichever of the new peer files now owns that port. Non-adjacent subgroup files require **zero** edits.
- **Update the Declared Subgroup Registry & Macro Hub Condensation Graph:**
  Replace the split subgroup's single row in `./README.md` (`## Declared Subgroup Files`) and single row and Mermaid node in `../dependency-map.md` with the new role-named subgroup entries and their condensation edges.
- **Verify Structural Invariants Before Closing:**
  Confirm across the hub and all active peer files that:
  - `0` lines reach or exceed `1,000` characters;
  - every `### Export:` link resolves to a matching `### Import:` anchor in the target peer file and vice versa;
  - the hub condensation diagram remains strictly acyclic with concrete/adapter subgroups feeding only composition-root subgroups; and
  - zero packages straddle two subgroup files.
