# Dependency Map Partitioning & Growth Protocol

This directory holds the role-named peer subgroup files of the dependency map. Together with the macro hub document (`../dependency-map.md`), these files form a navigable, bounded, acyclic dependency map that scales cleanly as system breadth and mapping resolution grow over time.

Every authoring pass, resolution refinement, and future file split in this directory is governed by the abstract rules below.

---

## Declared Subgroup Files

| Subgroup file | Held clusters & refined source-unit packages |
| --- | --- |
| [foundation-and-core-primitives.md](./foundation-and-core-primitives.md) | Refined `<package>/<folder>` source-unit rows across `L0` `chain-foundation` `7+1` (`ct-boundary-wrappers`, `ct-canonical-frame` `BS33` zero `alloy-*`, `ct-crypto-merkle`, `ct-crypto-mldsa`, `ct-lattice-verify`, `ct-core-types` 15-slot `HashCardProduct` / 9-slot `MetaRefProduct` / 11-slot `ClaimVoucherProduct` w/ `claimant_key_commitment_64B`, `ct-chain-boundary` **Handoff 1**; `--exclude ct-test-support` on `wasm32` + native `[dev-dependencies]` `ct-test-support`) and `L1-CT` (`ct-canonical-codec-evm`, 20-slot `BS33` `chaintorrent-products` zero `alloy-*` replacing `Retired 2027-01-01` 24-slot `EvmAbiCodec`, `ct-lattice-prover`, `pairing`/`hash-to-scalar`/`pairing-protocol` capabilities) |
| [process-and-custody-ports.md](./process-and-custody-ports.md) | Refined `<package>/<folder>` source-unit rows across `L1-CT` (`6` of `13` boundary ports): `entropy-port`, `clock-port`, neutralized `filesystem-port` (`ExtensionPrivateStore`, `ConsentedExternalPathGrant`/`ProvisionalBackupSwap`; `PackageManagerConfigScope` `Retired 2027-01-01`), `idempotency-store-port`, `at-rest-cipher-port`, and neutral `operator-escalation-port` |
| [cryptographic-delivery-families.md](./cryptographic-delivery-families.md) | Refined `<package>/<folder>` source-unit rows across `L1-CT` `hashing-port`, `kdf-port`, `signature-port`, `chain-forms-port` (`L0` `HashCardProduct` + `1..N` `L1-CT` 20-slot `BS33` `DeploymentHashCardProduct`), `kem-port`, `envelope-port`, and `proof-port` |
| [ledger-and-swarm-ports.md](./ledger-and-swarm-ports.md) | Refined `<package>/<folder>` source-unit rows across `L1-CT` `chain-port` (Stage-1 `Base` & Stage-2 `TorrentChain` / `Chain_PQ` 2-of-3 `quorum_view`), `storage-port` (Surface 4 `store_format_version`/`@vN`), `transport-port` (Surface 5 `/chaintorrent/<subproto>/<M.m.p>`), `discovery-port`, and `seed-host-port` |
| [host-and-stage-ports.md](./host-and-stage-ports.md) | Refined `<package>/<folder>` source-unit rows across `L1-CT` `cipher-port` & `sidecar-stage-port` (BEP-52 `p == 0` / `p > 0` `Entitlement` isolation) and `L2` `host-platform` (`3` of `13` boundary ports): `platform-paths-port`, `ipc-port`, and `artifact-verifier-port` |
| [host-service-and-redirect-ports.md](./host-service-and-redirect-ports.md) | Refined `<package>/<folder>` source-unit rows across `L2` `host-platform` (`3` of `13` boundary ports: `lifecycle-port`, `credential-store-port`, `firewall-port`) and `L3` `chaintorrent-pkg`-relocated `redirect-port` |
| [cas-package-and-ingest-ports.md](./cas-package-and-ingest-ports.md) | Refined `<package>/<folder>` source-unit rows across `L1-CT` neutral `u64` streaming `cas-port` (`<= 1 MiB` slice / `<= 2 MiB` frame, `ContentByteLimitPolicy`; `"tarball"` & `1 GiB` caps `Retired 2027-01-01`) and `L3` `chaintorrent-pkg`-relocated ECMA-427 PURL 5-axis `ecosystem-coordinate-port` / `package-host-port` and `ingest-port` |
| [custody-and-identity-ports.md](./custody-and-identity-ports.md) | Refined `<package>/<folder>` source-unit rows across `L1-CT` `custody-port` (`0` `IW-05` API churn `R-PORT-COMPAT`, `E-UX-05`), `pairing-stage-port`, `wallet-port`, and `identity-port` |
| [settlement-and-claim-ports.md](./settlement-and-claim-ports.md) | Refined `<package>/<folder>` source-unit rows across `L1-CT` `payment-port`, `submission-port`, and 11-slot object-hash-bound `claim-verifier-port` (`L0` `ClaimVoucherProduct`, `1..=64` `subject_hashes_64B`, `claimant_key_commitment_64B`, plain `VerifierKeys`; `ClaimProofClassIdentifier` `Retired 2027-01-01`), plus `L3` `chaintorrent-pkg`-relocated `publisher-proof-port` |
| [consumption-and-delivery-stage-ports.md](./consumption-and-delivery-stage-ports.md) | Refined `<package>/<folder>` source-unit rows across `L1-CT` `consumption-stage-port` (BEP-52 `p == 0` / `p > 0` isolation, `u64` Content Objects), `delivery-stage-port`, `identity-stage-port`, and `first-finder-stage-port` (`u64` streaming Content Objects) |
| [resolution-install-and-publish-stage-ports.md](./resolution-install-and-publish-stage-ports.md) | Refined `<package>/<folder>` source-unit rows across `L3` `chaintorrent-pkg`-relocated `resolution-stage-port`, neutralized `L2` `host-platform` `install-stage-port` (`chaintorrentd` only), and `L1-CT` `publish-stage-port` & `claim-stage-port` |
| [cryptographic-and-process-concretes.md](./cryptographic-and-process-concretes.md) | Refined `<package>/<folder>` source-unit rows across `L1-CT` `adapter-entropy-os`, `concrete-hashing-ct-merkle` (wrapping `L0` `ct-crypto-merkle`), `concrete-hashing-blake3-bao`, `concrete-kdf-kmac256` (wrapping `L0` `ct-crypto-merkle`), `concrete-kdf-blake3-keyed`, `concrete-cipher-aes-256-ctr`, `concrete-signature-ml-dsa-87` (wrapping `L0` `ct-crypto-mldsa`), and `concrete-kem-c12-mp-cat5` (over `L1-CT` `ct-lattice-prover`) |
| [process-and-custody-adapters.md](./process-and-custody-adapters.md) | Refined `<package>/<folder>` source-unit rows across `L1-CT` `adapter-clock-os`, `adapter-filesystem-os`, `adapter-idempotency-store-redb`, and `adapter-at-rest-cipher-aes-gcm`, plus `L2` `host-platform` `adapter-operator-escalation-ipc` |
| [signature-and-chain-forms-concretes.md](./signature-and-chain-forms-concretes.md) | Refined `<package>/<folder>` source-unit rows across `L1-CT` `concrete-signature-{ml-dsa-65,composite-mldsa87-p384,composite-mldsa65-p384,ed25519,secp256k1,p256,p384}` (`ml-dsa-65` wrapping `L0` `ct-crypto-mldsa`) and `concrete-chain-forms-{evm,pq}` (`pq` over `L0` `ct-chain-boundary` & `BS33`, zero `L1-TC` or `alloy-*` edge) |
| [kem-concretes.md](./kem-concretes.md) | Refined `<package>/<folder>` source-unit rows across `L1-CT` `concrete-kem-c12-mp-cat3`, `concrete-kem-dual-c12-bls12-381`, and `concrete-kem-bb1-{bls12-381-arkworks,bls12-381-halo2curves,bn254-arkworks,bn254-halo2curves}` (Phase 3a `chaintorrent-halo2curves`, zero `[patch.crates-io]`) |
| [envelope-concretes.md](./envelope-concretes.md) | Refined `<package>/<folder>` source-unit rows across `L1-CT` `concrete-envelope-mlwe-{cat5,cat3}` (over `L0` `ct-lattice-verify` + `L1-CT` `ct-lattice-prover`), `concrete-envelope-ml-kem-{1024,1024-p384}`, `concrete-envelope-dual-mlwe-elgamal-bls12-381`, and `concrete-envelope-elgamal-{bls12-381-arkworks,bls12-381-halo2curves,bn254-arkworks,bn254-halo2curves}` |
| [delivery-proof-concretes.md](./delivery-proof-concretes.md) | Refined `<package>/<folder>` source-unit rows across `L1-CT` `concrete-proof-lnp22-ve-{cat5,cat3}` (over `L0` `ct-lattice-verify` + `L1-CT` `ct-lattice-prover`), `concrete-proof-dual-lnp22-schnorr-bls12-381`, and `concrete-proof-schnorr-{bls12-381-arkworks,bls12-381-halo2curves,bn254-arkworks,bn254-halo2curves}` |
| [swarm-and-storage-adapters.md](./swarm-and-storage-adapters.md) | Refined `<package>/<folder>` source-unit rows across `L1-CT` `adapter-storage-redb` (Surface 4 `store_format_version`/`@vN`), `adapter-transport-rqbit` (Phase 3a `chaintorrent-librqbit` retiring `[patch.crates-io]`, Surface 5 `/chaintorrent/<subproto>/<M.m.p>`), `adapter-discovery-{local,dht,pex,tracker,seeder-map}`, and `adapter-seed-host-{owned,rqbit}` |
| [platform-boundary-adapters.md](./platform-boundary-adapters.md) | Refined `<package>/<folder>` source-unit rows across `L2` `host-platform` `adapter-platform-paths-{linux,macos,windows}`, `adapter-ipc-{unix-socket,named-pipe}` (Surface 2 `host-ipc-sdk` `Hello`/`Ping` `[min, max]` alignment, `E-UX-05`), and `adapter-artifact-verifier-{sigstore,authenticode,apple-notarization}` |
| [host-lifecycle-keystore-and-firewall-adapters.md](./host-lifecycle-keystore-and-firewall-adapters.md) | Refined `<package>/<folder>` source-unit rows across `L2` `host-platform` `adapter-lifecycle-{systemd,launchd,windows-service,scheduled-task}`, `adapter-credential-store-{macos-keychain,windows-dpapi,linux-secret-service}` (backing `PC-2` Key Custody Oracle), and `adapter-firewall-{windows,macos,linux}` |
| [cas-package-ingest-and-redirect-adapters.md](./cas-package-ingest-and-redirect-adapters.md) | Refined `<package>/<folder>` source-unit rows across `L1-CT` neutral `u64` streaming `adapter-cas-filesystem` (`ContentByteLimitPolicy`) and `L3` `chaintorrent-pkg`-relocated `adapter-redirect-npm` (`adapter-redirect-npm-cli`), `adapter-package-host-npm` (`adapter-wire-npm` w/ local `dist.tarball` rewrite), and `adapter-ingest-npm` (`+ 12` Phase 4 `L3` PURL peers) |
| [core-custody-identity-and-sponsored-submission-adapters.md](./core-custody-identity-and-sponsored-submission-adapters.md) | Refined `<package>/<folder>` source-unit rows across Story-1 `L2` `host-platform` `adapter-custody-keyring` (backing `PC-2` Key Custody Oracle; `IW-05` resolved at zero API churn `R-PORT-COMPAT`, `E-UX-05` `ReadCustodiedMaterial` `9_u8` `DeviceRole::Root` + `XA-02` presence check) and `L1-CT` `concrete-identity-publisher-authority`, `adapter-submission-paymaster`, and `adapter-submission-relayer` |
| [onboarding-identity-and-resolution-stage-concretes.md](./onboarding-identity-and-resolution-stage-concretes.md) | Refined `<package>/<folder>` source-unit rows across Story-1 write-path stage concretes: neutralized `L2` `host-platform` `concrete-install-stage` (`chaintorrentd` only, shedding `4` upward `L3` edges; `5` folders, `1` fuzz), `L1-CT` `concrete-identity-stage` (`8` folders, `4` fuzz incl. `IW-05` `.ctrecovery.json` `v1` + `argon2` + `S0`–`S9` FSM on `L0`/`L1-CT` split crates), and `L3` `chaintorrent-pkg`-relocated `concrete-resolution-stage` (`6` folders, `1` fuzz; zero `tracing`/`telemetry-capture`) |
| [host-custody-and-submission-adapters.md](./host-custody-and-submission-adapters.md) | Refined `<package>/<folder>` source-unit rows across `L1-CT` `adapter-chain-base` (`contracts/evm`, `D-CHAIN-PORT-UNBOUND-ACCOUNT-VIEW`), `adapter-chain-pq` (`Retired 2027-01-01` w/ `contracts/pq` to external `L1-TC` `TorrentChain`, superseded by `L2` `host-platform` `adapter-chain-torrentchain` **Handoff 1/2**), and `L1-CT` `concrete-sidecar-stage` (BEP-52 `p == 0` / `p > 0` isolation, `bench.rs`); `L1-CT` clusters `concrete-q17g-pairing-stage`, `adapter-wallet-*`, `concrete-identity-escrow`, `adapter-payment-*`, `adapter-submission-self-funded`, `adapter-claim-verifier-attestor`, `concrete-{consumption,delivery,first-finder,publish,claim}-stage`, and `L3` `adapter-publisher-proof-*` |
| [workflows-and-composition.md](./workflows-and-composition.md) | Refined `<package>/<folder>` source-unit rows across `#![forbid(unsafe_code)]` generic `L1-CT` `plan-engine` (`FamilyCatalog`, `CombinedCatalog<A, B>`, shedding `43` edges; `plan-orchestrator` `Retired 2027-01-01`) and `L2` `host-platform` `host-settings` (`~62` universal settings, shedding `4` `L3` edges; `settings-catalogue` `Retired 2027-01-01`); `L2` clusters Surface 2 `host-ipc-sdk`, Surface 3 `wasm-host` (`PC-2`), product-neutral base `apps/installer` (`chaintorrentd` only), and universal `apps/daemon` (`chaintorrentd`) |
| [shells-services-and-release.md](./shells-services-and-release.md) | Refined `<package>/<folder>` source-unit rows across Stage-1 `Base` `ERC-4337` `apps/relayer` (`L4` `operated-services` `services/relayer-base`, `publish = false`, `7` folders + thin `src/main.rs`, `2` fuzz targets); clusters across `L3` `chaintorrent-pkg` (`ext-pkg-host`, `shells/{vscode-extension,npm-bootstrap}`, `apps/{desktop,cli}`, `services/package-claim-verifier`), `L4` `operated-services` (`services/relayer-chain-pq`, generic ciphertext-only `services/seed-host`), external `L-WEB` `chaintorrent-site` (static `site` + `apps/wasm-demo`, `Retired 2027-01-01` from monorepo, `PC-5`), and `L1-CT` `apps/calibration` (`publish = false`) |

---

## Core Partitioning Principles

### Package Dependency Boundary & Flat Node-Folder Anatomy

- Every package holds **flat child node folders** directly beneath its library root (`src/lib.rs` in Rust with `mod.rs` carrying `//!`; `src/` in TypeScript with `[folder].ts` carrying `/** @module */` executable spec and implementation and explicit subpath `exports`), with zero nested node folders, zero `provides`/`index` barrel files, and zero package-root re-exports ([workplan-structure.md](../../agents/standards/structure/workplan-structure.md), [element-files.md](../../agents/standards/structure/workplan-structure/element-files.md), [boundaries.md](../../agents/standards/structure/boundaries.md)).
- Packages partition strictly by architectural role ([families.md](../../agents/standards/families.md), [placement.md](../../agents/standards/structure/boundaries/placement.md), [third-party-capabilities.md](../../agents/standards/families/third-party-capabilities.md)):
  - **Fixed canonical-format packages** (`L0` `ct-canonical-frame` positional `BS33` field framing with zero `alloy-*`, and Stage-1 `Base`-only `L1-CT` `ct-canonical-codec-evm` privately wrapping pure-data `alloy-primitives` + `alloy-sol-types`; split from `canonical-codec`) expose zero plan-selected implementations and zero leaked vendor types; `ct-canonical-frame` is consumed by `L0`/`L1-CT` product and wire-framing packages while `ct-canonical-codec-evm` is strictly **excluded** from `L0`, `chaintorrent-products::DeploymentHashCardProduct`, and workflow/settings packages (`L1-CT` `plan-engine`, `L2` `host-settings`).
  - **Test-support packages** (`L0` `ct-test-support`, evolved from `telemetry-capture`, native-host-only `[dev-dependencies]` excluded on `wasm32` via `--exclude ct-test-support`) own shared test mechanisms (`telemetry-capture/capture` on `tracing` `0.1.45` + `tracing-core >= 0.1.38`, `proptest` generators, and `XA-01` fuzz seeds) that no single family owns ([telemetry-capture.md](../../agents/standards/testing/tests/telemetry-capture.md), [placement.md](../../agents/standards/structure/boundaries/placement.md), [required-instrumentation.md](../../agents/standards/code/instrumentation/required-instrumentation.md)).
    Because adapters alone report spans and events (with collector-assigned timestamps and no emitted durations) and `tracing` is restricted to adapter packages and `ct-test-support`, `telemetry-capture/capture` is consumed strictly by adapter packages via `[dev-dependencies]` (or optional `test-support`) with zero non-adapter or production consumers.
  - **Shared-product packages** (`L0` `ct-boundary-wrappers` privately consuming `zeroize` + `tiny-keccak`, `L0` `ct-core-types` & `ct-chain-boundary`, and `L1-CT` `chaintorrent-products` including outside-in 20-slot `BS33` `DeploymentHashCardProduct` zero `alloy-*`; split from `boundary-wrappers` and `protocol-products`) define closed bounded form descriptors, additive-versioned private canonical encodings, form encoders, receipt-decoder conformance checks, secret wrappers, single-use wrappers, and `test-support` multi-sample seeded form builders plus shrinking malformed-encoding generators for products crossing multiple families.
  - **Plan-selectable algebraic-capability packages** (`L0` `ct-lattice-verify` + `L1-CT` `ct-lattice-prover` importing `ct-lattice-verify`, `pairing-capability` on published `chaintorrent-halo2curves`, `hash-to-scalar-capability`, `pairing-protocol-capability`) define generic traits/interfaces and implementations whose surface is operations over algebraic value types rather than bounded product transforms, and are consumed **only** by concrete and adapter packages (forbidden to shared-product, family-port, and workflow-orchestrator packages).
  - **Family port packages** (`*-port` across `L1-CT`, `L2`, and `L3`) define a bounded transform's single-family products, declaration and identifier types, family error type (concrete-independent failure disposition + uniquely owned opaque member source + unconsumed single-use input recovery), cohesive dynamically dispatchable `dyn`-compatible port interface, acceptance function, family call entrypoint, reconciliation entrypoint (only where irreversible), reusable producer/consumer contract runners behind `test-support` across all family ports, and a stateful in-memory `port_substitute` plus port-contract runner behind `test-support` on every OS and outside-service process-boundary family port — ordered leaf-to-entry across flat node folders.
  - **Concrete and adapter packages** (one thin package per selectable concrete identifier and one package per process-boundary adapter across `L1-CT`, `L2`, and `L3`, carrying zero production edges to sibling concretes or adapters) depend **inward** on their family port package, any declared inner-call family port packages, shared-product packages, fixed canonical-format or algebraic-capability packages, and admitted third-party libraries.
    Each keeps its concrete input/output types, vendor types (`chaintorrent-librqbit` inside `L1-CT` `adapter-transport-rqbit`; `torrentchain-client` inside `L2` `adapter-chain-torrentchain`), and any external-runtime counterpart (the EVM Solidity `contracts/evm` suite inside `L1-CT` `adapter-chain-base`; in-repo `adapter-chain-pq` and `contracts/pq` `Retired 2027-01-01` to external `L1-TC` `TorrentChain`) private, exporting only its settings admission (including zero-setting admission refusing extra fields), static declaration or pre-fold service-declaration reader, member error type, constructor, and public signature types.
  - **Orchestrator, SDK, and composition-root packages** fold plans over declarations and plan parameters via `#![forbid(unsafe_code)]` generic `L1-CT` `plan-engine` (`C: FamilyCatalog`, `CombinedCatalog<A, B>`; `plan-orchestrator` `Retired 2027-01-01`), admit universal host settings via `L2` `host-settings` (`settings-catalogue` `Retired 2027-01-01`) and closed `L3` product settings, negotiate IPC/extensions via `L2` `host-ipc-sdk` & `wasm-host` (`PC-2`), execute DAG stages with saga compensation/finalization and background lapsed-lease completion, and wire constructed concretes and adapters (`wiring`) into family calls under the five-phase startup and reverse-order drain-to-deadline shutdown lifecycle.
    Concrete and adapter packages are imported **in production code** solely by per-layer composition-root packages (`L1-CT` `apps/calibration`, `L2` `apps/{installer,daemon}`, `L3` `ext-pkg-host`/`shells/*`/`apps/{desktop,cli}`/`services/package-claim-verifier`, `L4` `services/{relayer-base,relayer-chain-pq,seed-host}`, and external `L-WEB` `chaintorrent-site` `apps/wasm-demo`), and in concrete/adapter `[dev-dependencies]` test targets only when wiring declared inner in-process concretes.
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
