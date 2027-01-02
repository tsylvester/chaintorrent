- **Kind:** decision (architectural decoupling, composition-root holds, and planning realignment)
- **Source:** Owner action brief (rulings integrated inline)
- **Blocks:** `apps/relayer`, `apps/wasm-demo`, `apps/seed-host`, `apps/daemon`, `apps/installer`, `shells/vscode-extension`, `shells/npm-bootstrap`, `apps/desktop`, `apps/cli`, `apps/claim-verifier`, `apps/calibration`
- **Status:** `open`
- **Resolution:** _(open for the 11 composition roots until Phase 2d–4 unblocking phases complete; Checkpoint 1 monorepo planning realignment settled and validated clean 2027-01-02 — build-view findings queued in `docs/owner-queue/checkpoint1-build-view-planning-corrections.md`)_

---

# ChainTorrent Decoupling, Amputation, and Planning Re-Entry Action Brief

This brief defines the target architecture, hard contracts, execution sequence, verification gates, and planning re-entry workflow for **ChainTorrent**. 

**Purpose:** this is a one-off, owner-directed migration playbook (authorized directly under owner precedence in `docs/agents/process/turn/precedence.md`) for splitting a transitional monolith into six single-lifecycle repositories so each lands cleanly inside the standard single-repo `docs/agents/` workflow; its cross-repo steps (Phases 0, 1, 3b–4, and Checkpoint 2 re-baselining) are intentionally out-of-band rather than missing permanent agent roles. 

`ChainTorrent` acts as a **transitional monorepo** that:

1. Decouples cross-layer seams in place while preserving single-workspace Rust compiler feedback.
2. Proves isolated multi-workspace builds (`L0`, `L1-CT`, `L2`, and downstream consumers) inside the monorepo with zero `[patch.crates-io]` overrides.
3. Amputates bottom-up into six independent, single-lifecycle repositories interoperating cleanly with sibling repository `TorrentChain`.

---

## 1. Scope, Ownership, and Non-Ownership

### 1.1 Transitional Monorepo Scope and Six Produced Repositories

`ChainTorrent` currently hosts `118` workspace Cargo crates (`117` under `packages/*` and `1` under `apps/relayer`), `3` `[patch.crates-io]` git forks, and designs for `10` additional composition roots plus a static education `site`. Through in-place decoupling and bottom-up amputation, `ChainTorrent` produces six distinct repositories:

| Target Repository | Layer & Rank | Produced Artifacts & Owned Responsibilities |
| --- | --- | --- |
| `chain-foundation` | `L0` Shared Foundation (Rank 0) | `7` minimal EVM-free, swarm-free, OS-free shared wire/PQ-crypto/verification crates (`ct-boundary-wrappers`, `ct-canonical-frame`, `ct-crypto-merkle`, `ct-crypto-mldsa`, `ct-lattice-verify`, `ct-core-types`, `ct-chain-boundary`) + `ct-test-support`. |
| `torrent-core` | `L1-CT` Content Protocol Core (Rank 1, Peer A) | Content encryption, classical pairing/crypto ports & concretes, `ct-canonical-codec-evm`, `chaintorrent-products`, `ct-lattice-prover`, neutralized runtime ports (`filesystem-port`, `operator-escalation-port`), `chain-port`/`chain-forms-port`, `concrete-chain-forms-{evm,pq}`, `adapter-chain-base`, generic `#![forbid(unsafe_code)]` `plan-engine`, swarm/CAS/stage/identity/payment/submission/seed-host/domain-agnostic-claim crates, internal `apps/calibration` (`publish = false`). |
| `host-platform` | `L2` Host Platform (Rank 2) | `adapter-chain-torrentchain` bridge above `{L1-CT, L1-TC}`, OS paths/IPC/lifecycle/credential-store/firewall/artifact-verifier ports & adapters, `adapter-custody-keyring`, `adapter-operator-escalation-ipc`, neutralized `install-stage-port`/`concrete-install-stage` (`chaintorrentd` only), `host-settings` (host-owned settings only), `host-ipc-sdk`, two-tier capability extension host (`wasm-host` Tier 1 WASI runner + Tier 2 OS-sandboxed subprocess driver), non-exportable Key Custody Oracle, `chaintorrentd` (`apps/daemon`), and base `apps/installer`. |
| `chaintorrent-pkg` | `L3` Developer Product (Rank 3) | PURL-aligned `ecosystem-coordinate-port` / `package-host-port`, `ingest-port`, `redirect-port`, `resolution-stage-port`, `concrete-resolution-stage`, `publisher-proof-port`, multi-ecosystem wire/ingest/redirect adapters (npm/pnpm/Yarn Berry/Bun, Cargo, PyPI, Git), signed `ext-pkg-host` extension bundle, `shells/vscode-extension`, `shells/npm-bootstrap`, `apps/desktop`, `apps/cli`, and operated `services/package-claim-verifier`. |
| `operated-services` | `L4` Operated Network Services (Rank 4) | Protocol-infrastructure server deployables (`publish = false`): `services/relayer-base` (Stage-1 `Base` ERC-4337 paymaster), `services/relayer-chain-pq` (Stage-2 `Chain_PQ` `LC07` sponsor), and generic `services/seed-host` (`bytes64` encrypted ciphertext seeder and Option C1 Merkle custody responder, stripped of static web assets and npm closure logic). |
| `chaintorrent-site` | `L-WEB` External Website (Orthogonal) | Static education and documentation `site` (extracted out of `apps/seed-host`) and browser `apps/wasm-demo` (`publish = false`, `"private": true`), consuming only published registry versions of `chain-foundation` and `torrent-core` with zero workspace `path` dependencies. |

### 1.2 Explicit Non-Ownership and Hard Boundary Prohibitions

The following repositories and artifacts belong outside `ChainTorrent` and **must not** be owned, duplicated, or directly edited inside `ChainTorrent` or any repository amputated from it:

1. **`TorrentChain` / `chain-core` (`L1-TC` Sibling Protocol Core Repository):**
   - **Owned by `TorrentChain`:** Post-quantum block-mesh consensus (`CometBFT`, `IValidatorPowerAdapter`), `QRVM` 512-bit execution and precompiles, `CT-JMT-512` and `MMR` state trees, system contracts (`ContentRegistry`, `Entitlement`, `Locks`, `VoucherChannelEscrow`), `torrentchain-client`, the optional `torrentchaind` node daemon, and its single-owner research documents in `chain-core`'s `docs/research/` (including `blockchain.md` consensus/execution/ledger realization and `private-transactions`), alongside crate module documentation verified by `cargo doc --no-deps --document-private-items`.
   - **Hard prohibition:** Never implement `TorrentChain` node/ledger/consensus logic in `ChainTorrent`, never copy `TorrentChain` research files into `ChainTorrent` (remove the existing monorepo `docs/research/blockchain.md` only after Checkpoint 1 clears active planning citations / at `torrent-core` amputation in Phase 3c.2), and never add any `L1-CT -> L1-TC` dependency edge. `ChainTorrent` interacts with `TorrentChain` strictly through shared `L0` `ct-chain-boundary` types and downstream `L2` (`adapter-chain-torrentchain`) / `L4` (`services/relayer-chain-pq`) consumers of `TorrentChain`'s published `torrentchain-client` crate and `chain/v1.x` RPC.
2. **Future Vertical Product Repositories (`product-storage`, `product-social`, `product-media`, `product-git`) and Sibling `<project>-site` Repositories:**
   - **Owned per vertical/site repo:** Domain-specific `L3` extensions, shells, closed `FamilyCatalog` roots, closed settings namespaces, domain-scoped `claim-verifier-*` services, and per-project static websites (`chain-foundation-site`, `host-platform-site`, `torrentchain-site`).
   - **Hard prohibition:** Never pre-wire future vertical domain variants into `L0`, `L1-CT`, or `L2` crates.
3. **Bespoke Legal IP License Text:**
   - **Owned by Owner and Legal Counsel:** Final redistribution license text (`LICENSE`) or SPDX selection for bespoke source-available crates.
   - **Hard prohibition:** Agents must never draft legal IP license terms, alter counsel-authored license text, or put a fabricated SPDX expression in `Cargo.toml` `license = "..."` for bespoke-licensed crates.

### 1.3 Composition-Root Full Hold Schedule

Hold all `11` planned and in-flight composition roots until each root's coupled seams land in the unblocking phase shown below (no partial pre-unblock builds or early static-site extraction):

| Composition Root | Coupling Tier | Coupled Seams Touched Today | Consequence of Building Early | Earliest Safe Unblocked Phase |
| --- | --- | --- | --- | --- |
| `apps/relayer` (Stage-1 `Base`) | Low-Medium (zero direct npm edges) | 46-family `plan-orchestrator`, `filesystem-port`, `operator-escalation-port`. | Forces chain paymaster service to compile npm/install ports and discard its 46-family wiring root. | **After Phase 2d** (`plan-engine` lands); extract to `operated-services` (`L4`) in Phase 4. |
| `apps/wasm-demo` | Low-Medium (zero direct npm/install/settings edges) | 46-family `plan-orchestrator`, workspace `path` deps, root `publish = false`, `[patch.crates-io]`. | Couples browser demo to internal workspace paths instead of proving external published-crate consumption. | **After Phase 3c** publishes `chain-foundation` and `torrent-core`; build in Phase 4 inside `chaintorrent-site` (`PC-5`). |
| `apps/seed-host` + static `site` | High (Rust service) / Zero (static `site`) | Rust service touches 46-family `plan-orchestrator`, 1 GiB `"tarball"` `cas-port`, npm closure ingest, and bundles static `site`. | Hard-codes 1 GiB tarball caps, npm closure logic, and web marketing assets into a protocol ciphertext seeder. | **Hold both until Phase 3c**; build Rust `services/seed-host` in `operated-services` (`L4`) and extract static `site` to `chaintorrent-site` (`L-WEB`) in Phase 4. |
| `apps/daemon` (`chaintorrentd`) | Critical | Monolithic root wiring npm adapters, 46-family `plan-orchestrator`, 70-variant `settings-catalogue`, and unseparated extension/key-oracle seams. | Hard-wires core-to-npm coupling into the machine daemon, forcing a full rewrite for two-tier extensions. | **Hold monolithic `apps/daemon`**; build product-neutral `chaintorrentd` in `host-platform` (`L2`) in Phase 3c. |
| `apps/installer` | Critical | `install-stage-port` / `concrete-install-stage` (`VsCodeExtension`, `NpmBootstrap`, `DesktopTauri`, `SupportedPackageManager::Npm`, `RedirectApplied`), `filesystem-port`, `operator-escalation-port`. | Embeds developer-product UX into the universal host installer, blocking non-developer installs. | **Hold monolithic `apps/installer`**; build neutral base `chaintorrentd` installer in Phase 3c (`L2`) and product-owned onboarding/redirect in Phase 4 (`L3`). |
| `shells/vscode-extension` | High | Monolithic `settings-catalogue`, unversioned daemon/installer IPC, npm-coupled onboarding enums. | Binds TypeScript IDE extension to pre-split settings keys and unnegotiated IPC contracts. | **Hold until Phase 3c** publishes `host-ipc-sdk` and `host-settings`; build in `chaintorrent-pkg` (`L3`) in Phase 4. |
| `shells/npm-bootstrap` | High | Monolithic `settings-catalogue`, unversioned daemon/installer IPC, pre-split redirect/install stages. | Binds TypeScript onboarding CLI to obsolete installer/IPC surfaces. | **Hold until Phase 3c** publishes `host-ipc-sdk` and base installer; build in `chaintorrent-pkg` (`L3`) in Phase 4. |
| `apps/desktop` | High | 46-family `plan-orchestrator`, 70-variant `settings-catalogue`, `filesystem-port`, unnegotiated `chaintorrentd` IPC. | Requires full rewrite once `[min, max]` IPC group negotiation and decoupled host/product settings land. | **Hold until Phase 3c** stabilizes `host-platform` IPC and `host-settings`; build in `chaintorrent-pkg` (`L3`) in Phase 4. |
| `apps/cli` | High | 46-family `plan-orchestrator`, 70-variant `settings-catalogue`, `filesystem-port`, unnegotiated `chaintorrentd` IPC. | Requires full rewrite once `host-ipc-sdk` group negotiation and decoupled host/product settings land. | **Hold until Phase 3c** stabilizes `host-platform` IPC and `host-settings`; build in `chaintorrent-pkg` (`L3`) in Phase 4. |
| `apps/claim-verifier` | High | `ClaimProofClassIdentifier::{Provenance, MaintainerOauth}`, `upstream_package_identifier` in `claim-verifier-port`, `publisher-proof-port`, 46-family `plan-orchestrator`. | Cements package-maintainer-only voucher schemas across core types. | **Hold until Phase 2e** lands object-hash-bound `ClaimVoucher`; build `services/package-claim-verifier` in `chaintorrent-pkg` (`L3`) in Phase 4. |
| `apps/calibration` | High | Core crypto/swarm split boundaries and 46-family `plan-orchestrator`. | Rewritten when `chain-foundation` splits from `torrent-core` and `plan-engine` replaces `plan-orchestrator`. | **Hold until Phase 2d / Phase 3**; retain as `publish = false` internal verification runner inside `torrent-core`. |

---

## 2. Target Architecture & Hard Contracts

### 2.1 Ranked Runtime Layers, Orthogonal Non-Runtime Layer, and Hard Prohibitions

All runtime packages partition by consumer set across **five strictly ranked layers** (`L0` < `{L1-CT, L1-TC}` < `L2` < `{L3, L4}`), paired with **one orthogonal non-runtime layer** (`L-WEB`):

- **`L0` — Shared Foundation (`chain-foundation`, Rank 0):** Minimal pure-Rust wire framing, PQ commitments/signatures/lattice verifiers, shared data-only core products, and chain-commitment boundary traits required identically by both protocol cores.
- **`L1-CT` — ChainTorrent Protocol Core (`torrent-core`, Rank 1, Peer A):** Content-agnostic encryption, classical pairing/crypto ports, swarm transport/discovery, neutral CAS, content stages, identity/pairing/custody, settlement/submission/seed-host, domain-agnostic claims, Stage-1 `Base` EVM chain adapter, neutralized runtime infrastructure ports, and generic `plan-engine`.
- **`L1-TC` — TorrentChain Protocol Core (`chain-core`, Rank 1, Peer B — External Sibling Repo):** Post-quantum block-mesh consensus, `QRVM` execution, `CT-JMT-512`/`MMR` state, `torrentchain-client`, and optional `torrentchaind`.
- **`L2` — Host Platform (`host-platform`, Rank 2):** Cross-core `adapter-chain-torrentchain` bridge, machine-local OS paths/IPC/lifecycle/keystores/firewalls/artifact-verifiers, neutralized base install and settings frameworks, `host-ipc-sdk`, two-tier capability extension host, non-exportable Key Custody Oracle, `chaintorrentd`, and base `apps/installer`.
- **`L3` — Products & Implementations (`chaintorrent-pkg` and future `product-*`, Rank 3):** Domain-specific ports, multi-ecosystem adapters, closed `FamilyCatalog` roots, closed settings schemas, host extension bundles, UI shells, and domain-scoped `claim-verifier-*` services.
- **`L4` — Operated Network Services (`operated-services`, Rank 4):** Protocol-infrastructure server deployables (`services/relayer-base`, `services/relayer-chain-pq`, generic `services/seed-host`).
- **`L-WEB` (`chaintorrent-site` and `<project>-site`):** External static sites and Wasm demos consuming published registry packages.

**Four Mandatory Dependency Invariants:**
1. **Rank Monotonicity:** Every production dependency edge satisfies `rank(dep) <= rank(pkg)`.
2. **Sibling-Core Isolation:** `L1-CT ↛ L1-TC` and `L1-TC ↛ L1-CT`. Shared types live strictly in `L0`; cross-core runtime bridging lives strictly in `L2` (`adapter-chain-torrentchain`).
3. **Zero Core/Host-to-Product or Service Coupling:** `L0`, `L1-CT`, `L1-TC`, and `L2` carry zero production edges to `L3` or `L4`, and zero upward `[dev-dependencies]` creating publish-time cycles.
4. **Non-Runtime & SSOT Isolation:** Zero workspace `path` dependencies from `L-WEB` into `L0`–`L4`; zero copied cross-repo research trees (each research document lives once in its single owning repo's `docs/research/`, and executable specifications live directly in each crate's module documentation verified by `cargo doc --no-deps --document-private-items`).

```mermaid
flowchart TD
    L0["chain-foundation (L0: 7+1 foundation crates)"]
    L1CT["torrent-core (L1-CT: content core, plan-engine)"]
    L1TC["chain-core (L1-TC: sibling block-mesh core, torrentchaind)"]
    L2["host-platform (L2: chaintorrentd, installer, extension host, adapter-chain-torrentchain)"]
    L3PKG["chaintorrent-pkg (L3: PURL ports, npm/Cargo/PyPI/Git adapters, shells, package-claim-verifier)"]
    L3VERT["product-git / product-storage / product-social (L3: vertical extensions, shells, claim verifiers)"]
    L4["operated-services (L4: relayer-base, relayer-chain-pq, generic seed-host)"]
    LWEB["chaintorrent-site (L-WEB: static site + wasm-demo from published crates)"]

    L1CT --> L0
    L1TC --> L0
    L2 --> L0
    L2 --> L1CT
    L2 --> L1TC
    L3PKG --> L0
    L3PKG --> L1CT
    L3PKG --> L2
    L3VERT --> L0
    L3VERT --> L1CT
    L3VERT --> L2
    L4 --> L0
    L4 --> L1CT
    L4 --> L1TC
    L4 --> L2
    LWEB --> L0
    LWEB --> L1CT
```

*(Within `L4`, `services/relayer-base` and generic `services/seed-host` depend only on `L0` and `L1-CT`; only `services/relayer-chain-pq` consumes `L1-TC` and `L2`'s `adapter-chain-torrentchain`.)*

**Hard Architectural Prohibitions (Never Re-Introduce):**
- No flat family-port dependency pool lacking layer ranks; no bundling `L2` OS lifecycle/keystores/firewalls/installers inside `L1-CT`; no keeping `package-host-port`, `ingest-port`, `redirect-port`, `resolution-stage-port`, or `publisher-proof-port` in `L1-CT`.
- No `L1-CT <-> L1-TC` direct edges; no placing `chain-port` client quorum, `clock-port`, `alloy-*` EVM codecs, swarm types, or lattice provers/trapdoors in `L0`.
- No central closed multi-product `plan-orchestrator`, monolithic union settings/install catalogs, `Box<dyn Any>` registries, `inventory`/`linkme` linker registration, string-map dispatch, `#[non_exhaustive]` on any repo-owned enum, untyped JSON settings, raw unvalidated filesystem paths, or arbitrary installer shell-script hooks.
- No generic HTTP-only registry proxy, no closed multi-ecosystem superset packument schema, no inline 512 KiB control-frame payloads, no hard-coded core logical-object size caps (512 KiB / 64 MiB / 1 GiB), and no legacy `"tarball"` aliasing in `L0`–`L2`.
- No single combined content+chain daemon, no per-product independent CAS daemons, no custom meta-supervisor daemon, no in-process `dylib`/`cdylib`/`libloading` plugins, no ambient-privilege in-host extensions, and no Wasm-only extension model lacking OS-sandboxed native socket/mount support.
- No coupled single-axis release-to-IPC/storage/wire versioning, no unnegotiated implicit-latest IPC, no tight upper library version pins (`<x.y.z`), no Cargo semver-trick re-export shims, no agent-added `[[bans.skip]]` overrides in `deny.toml`, no `*-compat` bridge crates, and no in-place storage format rewrites on first boot.
- No workspace `[patch]` assumptions for downstream consumers, no `git`/`path` deps in published manifests, no renamed fork workaround for transitive `tracing-core`, no `crates.io` crate depending on an alternate registry, no Cargo `exclude`-only denylist packaging, no workspace `path` deps in websites, no copied cross-repo research trees, and no big-bang repo split before in-place seam decoupling.

### 2.2 Complete Ownership Map

#### 2.2.1 All 118 Existing `ChainTorrent` Workspace Crates and 3 Patched Forks (`2 + 77 + 29 + 9 + 1 = 118`)

| Existing Crate(s) & Count | Target Layer | Owning Repo | Target Crate(s) & Required Decoupling Action |
| --- | --- | --- | --- |
| `boundary-wrappers`, `telemetry-capture` (`2`, plus `L0` splits from `canonical-codec`, `protocol-products`, `lattice-capability`, `concrete-hashing-ct-merkle`, `concrete-kdf-kmac256`, `concrete-signature-ml-dsa-{65,87}`) | `L0` (Rank 0) | `chain-foundation` | Forms `7` production crates (`ct-boundary-wrappers`, `ct-canonical-frame`, `ct-crypto-merkle`, `ct-crypto-mldsa`, `ct-lattice-verify`, `ct-core-types`, `ct-chain-boundary`) + `ct-test-support`. |
| `canonical-codec`, `protocol-products`, `lattice-capability`, `hash-to-scalar-capability`, `pairing-capability`, `pairing-protocol-capability` (`6`) | `L1-CT` (Rank 1) | `torrent-core` | Retains `L1-CT` halves: `ct-canonical-codec-evm` (`alloy-*` ABI), `chaintorrent-products` (replaces the non-conforming 24-slot `EvmAbiCodec`-coupled `DeploymentHashCardProduct` in place with the outside-in 20-slot `BS33` `DeploymentHashCardProduct` `b"CTED"`/`b"CTES"` `@v1`, zero `alloy-*`, binding `(card_id_64B, target_member_index)` alongside swarm/capsule/credential forms), `ct-lattice-prover` (imports `L0` `ct-lattice-verify`), and classical pairing capabilities. |
| `cipher-port`, `concrete-cipher-aes-256-ctr`, `hashing-port`, `concrete-hashing-blake3-bao`, `concrete-hashing-ct-merkle`, `kdf-port`, `concrete-kdf-blake3-keyed`, `concrete-kdf-kmac256` (`8`) | `L1-CT` (Rank 1) | `torrent-core` | `dyn`-compatible symmetric, hashing, and KDF family ports and concrete wrappers (`concrete-hashing-ct-merkle` and `concrete-kdf-kmac256` wrap `L0` `ct-crypto-*`). |
| `signature-port`, `concrete-signature-ml-dsa-65`, `concrete-signature-ml-dsa-87`, `concrete-signature-p256`, `concrete-signature-secp256k1` (`5`) | `L1-CT` (Rank 1) | `torrent-core` | `dyn`-compatible signature family port and concretes (`concrete-signature-ml-dsa-{65,87}` wrap `L0` `ct-crypto-mldsa`). |
| `kem-port`, `concrete-kem-bb1-bls12-381-arkworks`, `concrete-kem-c12-mp-cat3`, `concrete-kem-c12-mp-cat5`, `envelope-port`, `concrete-envelope-elgamal-bls12-381-arkworks`, `concrete-envelope-mlwe-cat5`, `proof-port`, `concrete-proof-schnorr-bls12-381-arkworks` (`9`) | `L1-CT` (Rank 1) | `torrent-core` | `dyn`-compatible KEM, envelope, and proof family ports and concretes (`concrete-envelope-mlwe-cat5` wraps `L0` `ct-lattice-verify` and `L1-CT` `ct-lattice-prover`). |
| `clock-port`, `adapter-clock-os`, `entropy-port`, `adapter-entropy-os`, `filesystem-port`, `adapter-filesystem-os` (`6`) | `L1-CT` (Rank 1) | `torrent-core` | Neutral runtime infrastructure; `filesystem-port` deletes `PackageManagerConfigScope`/`ProjectConfigReadWrite` and adds `ExtensionPrivateStore` + `ConsentedExternalPathGrant`. |
| `storage-port`, `adapter-storage-redb`, `idempotency-store-port`, `adapter-idempotency-store-redb`, `at-rest-cipher-port`, `adapter-at-rest-cipher-aes-gcm` (`6`) | `L1-CT` (Rank 1) | `torrent-core` | Neutral persistent key-value storage, idempotency store, and authenticated at-rest encryption ports and adapters. |
| `operator-escalation-port`, `plan-orchestrator` (`2`) | `L1-CT` (Rank 1) | `torrent-core` | `operator-escalation-port` deletes product/package variants and retains only neutral protocol saga, lease, and compensation escalation; `plan-orchestrator` becomes generic `#![forbid(unsafe_code)]` `plan-engine` over `FamilyCatalog` (shedding `43` edges total: `12` cross-layer upward [`7` `L2` + `5` `L3`] + `31` non-`plan-engine` `L1-CT` domain-port edges, keeping only `at-rest-cipher-port`, `clock-port`, `idempotency-store-port`, and `operator-escalation-port`). |
| `chain-forms-port`, `chain-port`, `concrete-chain-forms-pq`, `concrete-chain-forms-evm`, `adapter-chain-base` (`5`) | `L1-CT` (Rank 1) | `torrent-core` | Client-facing 13-op `IChainPort` (2-of-3 quorum) and chain-form ports/concretes separating `HashCardProduct` (`card_id_64B`) from `1..N` `DeploymentHashCardProduct`s (`deployment_id_64B`) and plain-`VerifierKeys` `ClaimVoucherProduct` (`concrete-chain-forms-pq` imports `L0` `ct-chain-boundary` only, zero `L1-TC` edge; Stage-1 `Base` EVM adapter). |
| `transport-port`, `adapter-transport-rqbit`, `discovery-port`, `adapter-discovery-dht`, `adapter-discovery-local`, `adapter-discovery-pex`, `adapter-discovery-seeder-map`, `adapter-discovery-tracker` (`8`) | `L1-CT` (Rank 1) | `torrent-core` | Content swarm P2P transport and peer-discovery ports and adapters (`adapter-transport-rqbit` encapsulates registry `librqbit` / `chaintorrent-librqbit` privately). |
| `cas-port`, `adapter-cas-filesystem`, `sidecar-stage-port`, `delivery-stage-port`, `consumption-stage-port`, `publish-stage-port`, `first-finder-stage-port` (`7`) | `L1-CT` (Rank 1) | `torrent-core` | CAS and content stages; `cas-port`, `publish-stage-port`, and `first-finder-stage-port` delete all `"tarball"` naming and 1 GiB fixed caps in favor of `u64` opaque content objects, streaming verified slices, and `ContentByteLimitPolicy`; `sidecar-stage-port` enforces `HashCard <-> DeploymentHashCardProduct` slot coherence and BEP-52 outer-free (`p == 0`) vs. inner-priced (`p > 0`) `Entitlement` isolation. |
| `identity-port`, `concrete-identity-publisher-authority`, `identity-stage-port`, `concrete-identity-stage`, `pairing-stage-port`, `custody-port` (`6`) | `L1-CT` (Rank 1) | `torrent-core` | Protocol-level publisher/reader identity, authority, pairing stage, and abstract custody port (OS keystore binding lives in `L2`). |
| `payment-port`, `wallet-port`, `submission-port`, `adapter-submission-paymaster`, `adapter-submission-relayer`, `seed-host-port`, `adapter-seed-host-owned`, `claim-stage-port`, `claim-verifier-port` (`9`) | `L1-CT` (Rank 1) | `torrent-core` | Settlement, wallet, sponsored submission, ciphertext `seed-host-port`, and object-hash-bound claim settlement/verification (`ClaimSubjectKind { ContentObjectRoot64, HashCardId64 }` + `1..=64` sorted `subject_hashes_64B` + `claimant_key_commitment_64B` + `voucher_nonce` under plain `VerifierKeys`). |
| `platform-paths-port`, `adapter-platform-paths-linux`, `adapter-platform-paths-macos`, `adapter-platform-paths-windows`, `ipc-port`, `adapter-ipc-named-pipe`, `adapter-ipc-unix-socket` (`7`) | `L2` (Rank 2) | `host-platform` | Cross-platform XDG/OS directory resolution and ACL-gated Unix-socket / Windows-named-pipe local IPC ports and adapters. |
| `lifecycle-port`, `adapter-lifecycle-launchd`, `adapter-lifecycle-scheduled-task`, `adapter-lifecycle-systemd`, `adapter-lifecycle-windows-service` (`5`) | `L2` (Rank 2) | `host-platform` | OS daemon supervision, socket activation, and service registration ports and adapters. |
| `credential-store-port`, `adapter-credential-store-linux-secret-service`, `adapter-credential-store-macos-keychain`, `adapter-credential-store-windows-dpapi`, `adapter-custody-keyring` (`5`) | `L2` (Rank 2) | `host-platform` | OS keychain/DPAPI/Secret-Service backends backing `chaintorrentd`'s non-exportable Key Custody Oracle. |
| `firewall-port`, `adapter-firewall-linux`, `adapter-firewall-macos`, `adapter-firewall-windows`, `artifact-verifier-port`, `adapter-artifact-verifier-apple-notarization`, `adapter-artifact-verifier-authenticode`, `adapter-artifact-verifier-sigstore` (`8`) | `L2` (Rank 2) | `host-platform` | Machine-local OS firewall adapters and pre-execution binary/installer/extension signature verifiers. |
| `adapter-operator-escalation-ipc`, `install-stage-port`, `concrete-install-stage`, `settings-catalogue` (`4`) | `L2` (Rank 2) | `host-platform` | Daemon IPC escalation; `install-stage-port`/`concrete-install-stage` stripped of VS Code/Tauri/npm redirect stages (removing `4` upward edges; base installer manages `chaintorrentd` only); `settings-catalogue` stripped of `L3` product settings to become `host-settings` (removing `4` upward edges; each `L3` product owns its own settings independently). |
| `package-host-port`, `adapter-package-host-npm`, `ingest-port`, `adapter-ingest-npm`, `redirect-port`, `adapter-redirect-npm`, `resolution-stage-port`, `concrete-resolution-stage`, `publisher-proof-port` (`9`) | `L3` (Rank 3) | `chaintorrent-pkg` | Relocated to Developer Product: PURL-aligned `ecosystem-coordinate-port` / `package-host-port`, `adapter-wire-npm`, `ingest-port` + `adapter-ingest-npm`, `redirect-port` + `adapter-redirect-npm-cli`, hedged resolution, and `publisher-proof-port`. |
| `apps/relayer` (`1`) | `L4` (Rank 4) | `operated-services` | Becomes `services/relayer-base` (`publish = false`) defining a minimal closed `RelayerCatalog` over `plan-engine` with zero npm/product dependencies. |
| `[patch.crates-io]` forks: `tracing-core`, `halo2curves` (`gt-accessor`), `librqbit` (`chaintorrent-overlay`) (`3` forks) | External | Upstream / `crates.io` | Delete root `[patch.crates-io]`: upgrade transitive `tracing-core >= 0.1.38`; merge upstream or publish OSI-licensed `chaintorrent-halo2curves` and `chaintorrent-librqbit` consumed via `package = "..."`. |

#### 2.2.2 Planned Composition Roots, Bridge Crates, Services, Documentation (SSOT), and Websites

| Component / Path Class | Layer | Owning Repo | Ownership & Contract Summary |
| --- | --- | --- | --- |
| `Project` record, membership roster, writer delegations, transition DAG; planned `apps/calibration` | `L1-CT` | `torrent-core` | Ecosystem-neutral private-project primitives shared by Git, storage, and social apps; `apps/calibration` is an unshipped (`publish = false`) internal verification/benchmarking root. |
| Planned `adapter-chain-torrentchain`, `host-ipc-sdk`, two-tier extension host (`wasm-host` + native sandbox driver), Key Custody Oracle, `apps/daemon` (`chaintorrentd`), `apps/installer` | `L2` | `host-platform` | `adapter-chain-torrentchain` bridges `L1-CT` `chain-port` to `L1-TC` `torrentchain-client`; `chaintorrentd` and base `apps/installer` ship zero compiled-in product/npm/UI-shell logic. |
| Planned `adapter-redirect-{pnpm,yarn-berry,bun}`, `adapter-{wire,ingest,redirect}-cargo`, `adapter-{wire,ingest}-pypi`, `adapter-redirect-pip`, `adapter-{wire,ingest-git-mirror,redirect}-git` | `L3` | `chaintorrent-pkg` | Multi-ecosystem registry wire heads, upstream ingest/attestation adapters, and per-client redirectors over `ecosystem-coordinate-port` and `ProjectSubjectBinding`. |
| Developer closed `FamilyCatalog` & product-owned settings, `ext-pkg-host` bundle, `shells/vscode-extension`, `shells/npm-bootstrap`, `apps/desktop`, `apps/cli`, `services/package-claim-verifier` (from `apps/claim-verifier`) | `L3` | `chaintorrent-pkg` | Signed extension bundle installed into `chaintorrentd`, TypeScript/Rust shells over `host-ipc-sdk`, product-owned onboarding/redirect and settings, and operated package-claim verifier (`publish = false`). |
| Planned `services/relayer-chain-pq` and generic `services/seed-host` (from `apps/seed-host`, minus static `site` and npm closure ingest) | `L4` | `operated-services` | `relayer-chain-pq` sponsors Stage-2 `Chain_PQ` `LC07` intents; `seed-host` serves `bytes64` encrypted ciphertext and Option C1 Merkle custody proofs (`publish = false`). |
| Shared PQ primitives, `HashCard` (`BS15`/`BS35`), `MetaRefV1`, `BS33` framing, `ClaimVoucher`, and abstract `Chain_PQ` commitment boundary research & crate docs | `L0` | `chain-foundation` | Single-owner research documents—including the concluded `hash-card` specification suite ([hash-card-conclusion.md](../research/hash-card-conclusion.md), [hash-card-deferred-requirements.md](../research/hash-card-deferred-requirements.md), [hash-card-requirements.md](../research/hash-card-requirements.md), [hash-card-critical-path.md](../research/hash-card-critical-path.md), [hash-card-research-notebook.md](../research/hash-card-research-notebook.md), [rederivation/hash-card.md](../research/rederivation/hash-card.md), `scratch/hash-card/`, and `papers/hash-card-*`)—live once in `chain-foundation/docs/research/`; executable specs live directly in crate module docs (`cargo doc --no-deps --document-private-items`). |
| Content encryption, capsule/credential lifecycle, swarm wire, and `chain-port` research & crate docs | `L1-CT` | `torrent-core` | Single-owner content-protocol research documents live once in `torrent-core/docs/research/` (excluding/removing `blockchain.md`, which belongs to `chain-core`, once Checkpoint 1 clears active planning citations / at Phase 3c.2 amputation); executable specifications live directly in each crate's module documentation verified by `cargo doc --no-deps --document-private-items`. |
| Static education `site` (extracted from `apps/seed-host`) + `apps/wasm-demo` | `L-WEB` | `chaintorrent-site` | `publish = false` / `"private": true`; consumes only published registry versions of `chain-foundation` and `torrent-core` with zero workspace `path` edges. |

### 2.3 Exact `7+1` `chain-foundation` (`L0`) Crate Split and Admission Contract

A crate or type is admitted into `chain-foundation` (`L0`) if and only if **both** `ChainTorrent` (`L1-CT`) and `TorrentChain` (`L1-TC`) require bit-for-bit identical canonical wire/commitment framing or deterministic verification, and it carries **zero** product/npm concepts, **zero** swarm/capsule/decryption secrets (`piece_geometry`, `swarm_locators`, `credential_forms`, `c12_mp_kem`, `mp12_trapdoor`), **zero** Stage-1 EVM dependencies (`alloy-*`), and **zero** OS host, clock, or client-quorum dependencies. All `7` production crates must pass `cargo check --target wasm32-unknown-unknown --no-default-features`.

1. **`ct-boundary-wrappers`:** `SecretWrapper`, `SingleUseWrapper`, `KMAC256` keyed digests, and boundary fencing primitives (from `boundary-wrappers`).
2. **`ct-canonical-frame`:** Pure-Rust positional `BS33` canonical `FieldFrame` (`4`-B magic + `1`-B `@v1` + `u16be` `FIELD_COUNT`, `<= 2 MiB` global ceiling, `0 KB` lookup tables, zero IEEE-754 floats, strict ascending duplicate-free sets, zero trailing bytes, lowest-index refusal reporting per [hash-card-conclusion.md](../research/hash-card-conclusion.md) §1) and 512-bit big-endian / little-endian bounds checks (`evm_abi` and `alloy-*` remain in `L1-CT` `ct-canonical-codec-evm`).
3. **`ct-crypto-merkle`:** `CT-MERKLE-512-4K-V1` verified-streaming Merkle commitment (`O(log N)` memory streaming outboard and slice-session verification, including canonical `0`-byte empty-leaf root check) plus `SHAKE256`, `KMAC256`, and `SHA-512`.
4. **`ct-crypto-mldsa`:** Pure-Rust `FIPS 204` `ML-DSA-87` and `ML-DSA-65` context-bound signing and verification with deterministic weak-key rejection.
5. **`ct-lattice-verify`:** Deterministic lattice verifier subset (`ntt_ring`, `abdlop_commitment`, `mlwe_envelope_pop` verify, `lnp22_ve_verifier` for `0x09` / `0x0A`). Prover, KEM, and trapdoor logic stays in `L1-CT` `ct-lattice-prover`, which **must** import `ct-lattice-verify` directly so ring/NTT constants never diverge.
6. **`ct-core-types`:** Shared wire-level data-only products settled in [hash-card-conclusion.md](../research/hash-card-conclusion.md) §§1–3 (private-field `*Product` wrappers with closed non-`#[non_exhaustive]` `*FormDescriptor`s and bijection-enforcing `decode_*_receipt` decoders):
   - **Canonical 15-slot `@v1` `HashCard` / `HashCardProduct` (`BS15`/`BS35`, `b"CTHC"`/`b"CTHS"`, `<= 64 KiB` signed):** Signature-byte-independent `card_id_64B` (`X33`), `0 KB`-table UTF-8 text tiers (`144/576 B`, `288/1,152 B`, `10,000/40,000 B`), `ContentObjectCommitment` + `1`-B-omitted zero-swarm `MediaPreviewHintsV1`, BEP-52 5-role outer-free (`p == 0`) / inner-priced (`p > 0`) `ContainerMemberRefV1`, orthogonal `CardLineageEdgesV1`, author tags/channels, orthogonal `SpoilerWarningV1`, 9-axis `CardSensitivityDeclaration` + `0..=16` `member_overrides`, and float-free `H3CellId`/calendar `XyztAttributionSlotV1` (**zero** extension hooks and **zero** currency/price fields).
   - **Canonical 9-slot `@v1` `MetaRefV1` / `MetaRefProduct` (`CT-METAREF-V1`, `b"CTMR"`/`b"CTMS"`, `<= 80 KiB` signed):** `metaref_id_64B` (`X33`), OCI-`v1.1.0`-style `(SchemaNsid, NonZeroU16)` facets narrowed per consumer crate into closed enums, `Remove-Wins` LWW social/rating/spoiler/calendar slots, and 3-path `VerifiableTipProof`.
   - **Object-hash-bound 11-slot `@v1` `ClaimVoucher` / `ClaimVoucherProduct` (`CT-CLAIM-VOUCHER-V1`, `b"CTCV"`/`b"CTCS"`, `<= 16 KiB` signed):** `voucher_digest_64B` (`X33`), `ClaimSubjectKind { ContentObjectRoot64, HashCardId64 }` + `1..=64` sorted `subject_hashes_64B` + `claimant_key_commitment_64B` + `voucher_nonce`.
   - **Clean `L1-CT` Split:** The non-conforming 24-slot `EvmAbiCodec`-coupled `DeploymentHashCardProduct` layout is replaced in place with the outside-in 20-slot `BS33` `DeploymentHashCardProduct` (`b"CTED"`/`b"CTES"` `@v1`, zero `alloy-*`); swarm locators, piece geometry, capsule, and credential products live in `L1-CT` `chaintorrent-products`.
7. **`ct-chain-boundary`:** Data-only `Chain_PQ` state commitments, `< 4 KiB` `CT-JMT-512` / receipt / `MMR` proof packets (including `ContentRegistry` `5 × 64 B = 320 B` card / `3 × 64 B = 192 B` `MetaRefV1` word-aligned `CT-JMT-512` state tuples paired with Dim 2 `archive_bytes` `tx_envelope_root_64B` / `receipts_root_64B` `CardRegistered` full-frame proofs per [hash-card-conclusion.md](../research/hash-card-conclusion.md) §4), authorization verdicts, and pure synchronous traits `IChainCommitmentVerifier` and `IChainIntentCodec`. Client-facing 13-op async `IChainPort` and 2-of-3 quorum aggregation stay in `L1-CT` `chain-port`; `adapter-chain-torrentchain` sits at `L2` (`host-platform`).
8. **`ct-test-support`:** Workspace-independent `telemetry-capture`, valid + shrinking malformed-encoding `proptest` product form generators, and `XA-01` fuzz seeds/targets (`fuzz_hash_card_and_metaref`, `fuzz_claim_voucher`; `[dev-dependencies]` only).

*Deferred optional seam:* If `Chain_PQ` later activates conjunctive pairing precompiles (`0x10..0x19`) after `halo2curves` is registry-published, introduce an optional separate `ct-pairing-verify` crate in `chain-foundation` while keeping `pairing-capability` in `torrent-core` (`L1-CT`) and keeping the mandatory `7` `L0` crates pure-Rust PQ.

### 2.4 Neutral Content Artifacts, Frame/Slice Bounds, and Streaming Outboard

- **Neutral Vocabulary & Payload Opacity:** Remove every `"tarball"` identifier and package-preset variant (`StandardPackage64MiB`, etc.) from `cas-port`, `first-finder-stage-port`, and core content framing. Core crates operate strictly on:
  - **Content Object:** `CT-MERKLE-512-4K-V1` root digest + `u64` logical byte length (`0`-byte objects valid; committed on wire in `L0` `ct-core-types` via `ContentObjectCommitment` carrying `u64le` `byte_len`, optional `Rfc6838MediaType`/`Bcp47LanguageTag`, `0..=8` open-scheme `RFC 3986` `OutboundUriLocator`s rejecting raw IP/localhost/`x.pe`/executable schemes, and `1`-B-omitted zero-swarm `MediaPreviewHintsV1` per [hash-card-conclusion.md](../research/hash-card-conclusion.md) §2);
  - **Content Descriptor (optional, bounded):** opaque RFC 6838 `media_type` / `artifact_type` string never parsed or branched on by `L0`–`L2`;
  - **Verified Slice:** incrementally verified byte range of a Content Object.
- **Control/Frame Bounds vs. Logical Object Size:** Delete `ingest-port`'s `512 KiB` (`524_288`) inline `Vec<u8>` control-frame payload cap, `cas-port` / `first-finder-stage-port`'s `1 GiB` (`1_073_741_824`) logical-object cap, and `protocol-products::merkle_commitment`'s `~64 MiB` monolithic `MerkleOutboardProduct` ceiling. Core memory-safety ceilings apply **exclusively** to:
  - Per-slice data chunks: `<= 1 MiB`;
  - Per-encoded wire or IPC frames: `<= 2 MiB`;
  - Control-plane metadata and manifest envelopes: `<= 64 KiB` to `4 MiB` (concretely `<= 16 KiB` signed `ClaimVoucher`, `<= 64 KiB` signed `HashCard`, and `<= 80 KiB` signed `MetaRefV1`).
  Logical Content Object size carries **zero** arbitrary core cap beyond `u64` Merkle framing.
- **Streaming Transfer & Adapter Byte-Limit Policy:** `cas-port` exposes session-based streaming verified-slice commit and byte-range read APIs (paired with an optional `<= 1 MiB` single-call fast path) backed by `ct-crypto-merkle` streaming outboard verification. Upstream HTTP streaming ingest enforces fail-closed incremental byte counting whenever `Content-Length` is omitted or exceeded. Total-object byte limits live solely in adapter-configured `ContentByteLimitPolicy` (`Unbounded | Bounded { max_object_bytes: NonZeroU64 }`) validated against `CasQuotaFormDescriptor`.

### 2.5 Open Cross-Repository Composition (`plan-engine` and `FamilyCatalog`)

- **Generic `plan-engine` (`L1-CT`):** Replace the 46-family `packages/plan-orchestrator` monolith with a `#![forbid(unsafe_code)]` `plan-engine` crate carrying **only** neutral infrastructure need edges: `ct-boundary-wrappers`, `clock-port`, `idempotency-store-port`, `at-rest-cipher-port`, neutralized `operator-escalation-port`, and `serde_json`.
- **Compile-Time `FamilyCatalog` Contract:** `plan-engine` is parameterized over `C: FamilyCatalog`, which declares closed associated types:
  - `FamilyId: ClosedSetId`
  - `MemberSelection`
  - `StaticDeclaration`
  - `DynamicDeclaration`
  - `StagePlanParams`
  - `FormDescriptor` (projecting across `CompatibilitySuite` and `InnerServiceExpectation` during `fold/`)
  - `StageDeps<'a>`
  - `IrreversibleFamilyId: ClosedSetId`
  Provide an optional `CombinedCatalog<A, B>` coproduct combinator so downstream applications compose reusable core sub-catalogs with external product catalogs.
- **Exhaustive Closed-Set Wiring & `dyn`-Compatible Ports:** Each application or extension composition root defines its own closed, non-`#[non_exhaustive]` enums over only the families it wires and implements `FamilyCatalog` under `#![deny(clippy::wildcard_enum_match_arm)]`. Unknown family or member spellings fail closed before fold admission as `ConfigurationRefusal`, and post-fold construction mints least-authority scoped handles. All individual family port traits (`IMyFamilyPort`) remain strictly zero-generic, zero-associated-type, and `dyn`-compatible.

### 2.6 PURL-Aligned `L3` Package and Git Ecosystem Seams (`chaintorrent-pkg`)

Relocate `package-host-port`, `ingest-port`, `redirect-port`, `resolution-stage-port`, `concrete-resolution-stage`, and `publisher-proof-port` to `chaintorrent-pkg` (`L3`), factored into four orthogonal seams:

1. **Common Coordinate & Resolution Port (`ecosystem-coordinate-port` / refactored `package-host-port`):**
   - ECMA-427 PURL 5-axis coordinate: `(ecosystem_id, Option<namespace>, canonical_name, Option<version_or_ref>, Option<artifact_qualifier>)`;
   - Algorithm-tagged `ExternalDigest` (`Sha256`, `Sha512`, `Blake2b256`, `Sha1Legacy`);
   - Fail-closed `AliasResolutionRecord`;
   - Optional `ProjectSubjectBinding` (`PublicAliasEscrow` for public registry mirrors vs. `ProjectMembership` binding Git mutable writes and private repository reads to `L1-CT`'s `Project` record, membership roster, writer delegations, and transition DAG).
2. **Ecosystem Wire-Head Adapters (One per Wire Protocol):**
   - `adapter-wire-npm`: serves npm HTTP packuments, `dist-tags`, SRI `sha512`, and rewritten local `dist.tarball` URLs across **all** npm-wire clients (`npm`, `pnpm`, `Yarn Berry`, `Bun`);
   - `adapter-wire-cargo`: serves Cargo sparse HTTP index (`config.json` + sharded NDJSON + `.crate`);
   - `adapter-wire-pypi`: serves PEP 691 JSON / PEP 503 HTML Simple API + multi-wheel `files[]`, treating legacy non-PEP-440 versions as opaque strings keyed by `(normalized_name, version, file_name)`;
   - `adapter-wire-git`: serves Git Smart HTTP (`info/refs`, `git-upload-pack`, and `ProjectWrite`-gated `LoopbackHttpMethod::Post` `git-receive-pack`).
3. **Upstream Ingest & Attestation Adapters (`IIngestPort`):**
   - `adapter-ingest-npm` (ECDSA NIST P256 / `secp256r1` registry signatures), `adapter-ingest-cargo`, `adapter-ingest-pypi` (PEP 740 provenance), `adapter-ingest-git-mirror` (signed refs), or explicit `RecordedAbsence`. On swarm miss, upstream bytes must be buffered/verified against expected digests before serving downstream clients.
4. **Client-Redirection Adapters (`IRedirectPort`, One per Client Tool):**
   - `adapter-redirect-npm-cli` (`.npmrc`), `adapter-redirect-pnpm` (`.npmrc` / `config.yaml`), `adapter-redirect-yarn-berry` (`.yarnrc.yml` `npmRegistryServer`), `adapter-redirect-bun` (`bunfig.toml`), `adapter-redirect-cargo` (`.cargo/config.toml`, separating `[source.crates-io] replace-with` public mirroring from `[registries.<name>]` private crates), `adapter-redirect-pip` (`pip.conf` / `PIP_INDEX_URL`), and `adapter-redirect-git` (`~/.gitconfig` `url.<base>.insteadOf` / `pushInsteadOf`).

### 2.7 Neutral Base Install, Host Settings, Filesystem, and Operator Escalation

Per conceptual directionality (`docs/agents/standards/structure/boundaries/directionality.md`), removing product-specific variants from `L1-CT` and `L2` **deletes** them rather than replacing them with generic extension-hook, consent-contribution, or namespace-descriptor registries in the lower layer:

1. **`install-stage-port` & `concrete-install-stage` (`L2`, `host-platform`):**
   - Retain OS/arch detection, binary signature verification, base XDG directory provisioning, backup/rollback, OS service lifecycle, custody/identity setup, and readiness probes.
   - Delete `VsCodeExtension`, `NpmBootstrap`, `DesktopTauri`, `RedirectApplied`, `SupportedPackageManager`, and `PackageManagerRedirect`. Base `apps/installer` installs and manages `chaintorrentd` only; each `L3` product handles its own installation and client redirection independently. Arbitrary shell/script hooks remain forbidden.
2. **`host-settings` (`L2`, refactored from `settings-catalogue`):**
   - Delete all `L3` product settings from `L2` so `host-settings` owns strictly the `~62` universal host/core settings with zero `L3` edges and zero cross-layer extension-schema registry.
   - Each `L3` product owns its own closed settings independently.
3. **`filesystem-port` (`L1-CT`, `torrent-core`):**
   - Retains the `9` XDG-aligned base host scopes; deletes `PackageManagerConfigScope` and `ProjectConfigReadWrite`.
   - Adds `ExtensionPrivateStore(ExtensionNamespaceId)` (isolated per-extension storage; custody secret envelopes forbidden) and `ConsentedExternalPathGrant` (canonicalized across symlinks, bind mounts, Windows junctions, UNC paths, and case-insensitive volumes to verify strictly outside reserved host/custody/system roots, bound to grouped user consent receipts, and mutated exclusively via `ProvisionalBackupSwap`).
4. **`operator-escalation-port` (`L1-CT`, `torrent-core`):**
   - Deletes `PackageManagerRedirect`, `PackageToolchain`, `RevertPackageRedirectCleanly`, and product stage variants without introducing a namespaced action/dependency registry; retains only neutral protocol saga, lease, and compensation escalation.

### 2.8 Object-Hash-Bound Claim Verification and Operated Service Boundaries

- **Object-Hash-Bound `ClaimVoucher` (`L0` `ct-core-types`) & `claim-verifier-port` (`L1-CT`):** Per [hash-card-conclusion.md](../research/hash-card-conclusion.md) §3, replace package-only `ClaimProofClassIdentifier::{Provenance, MaintainerOauth}` and `upstream_package_identifier` in `CT-CLAIM-VOUCHER-V1` and `claim-verifier-port` with direct binding to `ClaimSubjectKind { ContentObjectRoot64, HashCardId64 }` + `1..=64` sorted `subject_hashes_64B` (`CT-MERKLE-512-4K-V1` / `HashCard` IDs supporting atomic `FF-05` multi-deployment claims) + day-1 `claimant_key_commitment_64B` (`B_freeze` PQ cutover) + `voucher_nonce` (`X33`). `VerifierKeys` remains a plain set of trusted verifier keys with zero `ClaimDomainId` or `authorized_claim_domains` registry.
- **Product-Owned Verifiers (`L3`) vs. Protocol Infrastructure Services (`L4`):**
  - `publisher-proof-port` and operated `services/package-claim-verifier` (`publish = false`) move to `chaintorrent-pkg` (`L3`), where off-chain verifiers validate package evidence and sign object-hash-bound vouchers. Future vertical products (`product-media`, `product-social`, `product-git`) own and operate their own off-chain evidence ports and verifiers with zero core edits.
  - `operated-services` (`L4`, `publish = false`) owns strictly protocol-infrastructure deployables: `services/relayer-base` (Stage-1 `Base` ERC-4337 paymaster sponsoring `SignedIntentProduct`), `services/relayer-chain-pq` (Stage-2 `Chain_PQ` `LC07` sponsor), and generic `services/seed-host` (`bytes64` encrypted ciphertext seeder and Option C1 Merkle custody responder, carrying zero static website files and zero npm closure code).

### 2.9 Dual-Daemon Topology, Two-Tier Extension Host, and Key Custody Oracle

- **Cooperating Dual-Daemon Host Topology:**
  1. **`chaintorrentd` (`L2`, `host-platform`):** One foreground OS-supervised host daemon per user session (or machine) owning the single-owner shared local CAS (`root` persistent / `state` ephemeral directories), content swarm transport, local entitlement & Key Custody Oracle, and ACL-gated IPC endpoint (`0600` Unix domain socket or DACL-hardened Windows Named Pipe). Ships with **zero** compiled-in product logic.
  2. **Optional `torrentchaind` (`L1-TC`, external `TorrentChain` repo):** Separate foreground OS daemon owning its dedicated chain data directory, P2P block-mesh transport, and `Chain_PQ` ledger state. Installed only when a user opts into running a local chain node/verifier; lightweight content users connect `chaintorrentd`'s `chain-port` to a remote RPC/relayer/light verifier, while standalone validators run `torrentchaind` without `chaintorrentd`.
  3. **Inter-Daemon Coordination & OS Activation:** When co-resident, `chaintorrentd` talks to `torrentchaind` via `adapter-chain-torrentchain` (`L2`) over an authenticated `chain/v1.x` endpoint (ACL-gated Unix socket / Windows `npipe`, or loopback HTTP/WS with `HS256` JWT, `iat` within `±60s`, `alg: none` rejected, explicit per-call timeouts, single-writer nonce authority, and `SYNCING` / `VALID` readiness states). Linux (`systemd --user`) and macOS (`launchd`) use OS socket activation; Windows uses a stateless client-side ensure-running launcher synchronized by a per-user named mutex.
- **Two-Tier `#![forbid(unsafe_code)]` Capability Extension Host & Key Custody Oracle:**
  1. **Signed Bundle, Static Manifest & Lockfile:** Extensions ship as signed bundles with a static manifest (`extension_id`, SemVer, required host IPC `[min, max]` group ranges, `ext_api_proto`, `runtime: wasm-component | native-process`, declarative `contributes`, lazy `activationEvents`, requested `capabilities`). Install verifies signatures over digests, pins an unpacked `h1:` content-tree hash in the host lockfile, obtains pre-execution user capability consent, and registers static `contributes` without executing extension code.
  2. **Tier 1 (Default — WASI 0.2+ Component Model):** Portable `.wasm` guests loaded via safe `wasmtime::component::Component::from_file` (**never** `unsafe` `Component::deserialize`) with per-extension `StoreLimits` and epoch interruption inside an unprivileged `wasm-host` child process.
  3. **Tier 2 (Elevated/Native — OS-Sandboxed Subprocess):** OS-facing extensions (loopback HTTP registry wire heads, client config redirectors, virtual mounts) run each in an isolated OS-sandboxed child process — Linux Landlock + `no_new_privs`; Windows AppContainer + Job Objects; pluggable per-OS launcher seam reserving macOS signed `.app`/XPC confinement — over `0600` Unix sockets or DACL-hardened `\\.\pipe\LOCAL\...` Named Pipes with ephemeral per-session AutoMTLS. In-process `dylib`/`cdylib`/`libloading` is forbidden.
  4. **Non-Exportable Key Custody Oracle & Lifecycle:** Raw private keys and master secrets never leave `chaintorrentd`'s Key Custody Service; extensions invoke scoped signing/unsealing oracle operations authenticated by unforgeable per-extension capability tokens. Lazy activation avoids spawning unused extensions; updates stage atomically, re-prompt on capability widening, drain in-flight calls, and roll back on health-check failure; removal drains calls, terminates process trees / drops `Store`s, revokes tokens, and cleans lockfile state.

### 2.10 Five-Surface Version Compatibility, Direct `crates.io` Publication, Release Allowlists, and Single-Owner Documentation (SSOT)

- **Five Independently Versioned Compatibility Surfaces & Baseline Support Windows:**
  1. **Library APIs:** Cargo SemVer 2.0.0 (`0.y.z` breaks on `y`, `>=1.0.0` on `MAJOR`), caret bounds without tight `<x.y.z` upper pins, and `>=1` minor deprecation window before major removal:
     - **Public type evolution:** Opaque private-field structs with stable accessors and predicates for evolving public errors and boundary records; strictly exhaustive closed enums without `#[non_exhaustive]` or wildcard arms for fixed sets, dispositions, and closed catalogs (admitting a wildcard arm only over a vendor `#[non_exhaustive]` enum inside a concrete/adapter with arm-scoped `#[expect(clippy::wildcard_enum_match_arm, reason = "...")]`); and additive versioned `V1`/`V2` types for wire, protocol, and persisted formats.
     - **Public-dependency diamond upgrades:** Only two permitted paths — minimal, vendor-type-free, additive-only `chain-foundation` (`1.x` indefinitely) and coordinated lockstep release trains across owned dependents for unavoidable breaking changes. No Cargo semver-trick re-export shims, no agent-added `[[bans.skip]]` overrides in `deny.toml`, and no `*-compat` bridge crates; halt for explicit owner authorization on any unresolvable cross-repo diamond.
     - **Automated verification:** CI `cargo-semver-checks` (failing unintended breaking changes in minor/patch releases) and `cargo-deny` (transitional monorepo keeps `multiple-versions = "warn"` with `scripts/check-layer-dag.mts` enforcing zero first-party duplicate versions; flips to `multiple-versions = "deny"` per split workspace in Phase 3b/3c, matching §5 `PC-4` with `wrappers = []`; zero agent-added `[[bans.skip]]` overrides), alongside `cargo tree -d`.
  2. **Daemon IPC / RPC:**
     - **Negotiation & deprecation:** Domain API groups (`host/v1.x`, `content/v1.x`, `chain/v1.x`, `ext.<id>/v1.x`) negotiated per session via a single-flight `Hello`/`Ping` handshake advertising `[min, max]` (`negotiated = min(client.max, daemon.max)`). Every request carries `(group, negotiated_version)`; `chaintorrentd` translates through a lossless canonical internal model (refusing lossy cross-version mutations), fails fast with `IncompatibleVersion` on disjoint ranges, and emits RFC 7234 `Warning` headers plus `removed_in` telemetry metrics on deprecated versions.
     - **Baseline support windows:** Recommendations for each extracted repository's regenerated `business-case.md`: GA groups supported for `>=3` minor daemon releases or `12` calendar months after deprecation (never removed within the same major); Beta groups `>=3` minor releases or `9` calendar months; Alpha groups zero stability guarantee; `chaintorrentd` serves `N-2..N` (up to `N-3`) minor IPC versions while first-party clients tolerate `±1..±2` minor skew.
  3. **Host Extensions:** Two-level handshake (`host_transport_proto | ext_api_proto`) verified pre-install and at startup, supporting `>=2` consecutive `ext_api_proto` majors (`N` and `N-1`) concurrently (baseline overlap recommendation: `>=2` minor daemon releases or `12` calendar months).
  4. **Stored On-Disk Data:** Store manifest carrying `store_format_version` + `required_extensions[]` (mandatory hard refusal before mutation on unknown version/extension), per-record `@vN` `encoding_version` tags, and mandatory two-release write rollout (Release `R` ships decoders for `@v(V+1)` while writing `@vV` by default; Release `R+1` writes `@v(V+1)` by default, preserving lossless `R+1 -> R` rollback; offline compaction tooling required post-`1.0` before retiring legacy decoders).
  5. **Network Wire Protocols:** Per-stream `multistream-select` protocol IDs (`/chaintorrent/<subproto>/<M.m.p>`) with optimistic proposal, `na` fallback, and concurrent multi-version stream handlers.
- **Direct `crates.io` Publication, `LICENSE` Gate, & Release Allowlists:**
  - All redistributable crates publish directly to `crates.io` via OIDC Trusted Publishing using throttled topological waves (respecting `crates.io`'s 5-new-crates-per-10-minute bootstrap limit). Cargo ignores `[patch]` in non-root manifests and `crates.io` rejects `git`/`path` dependencies, so all `[patch.crates-io]` forks must be resolved or published to `crates.io` before Phase 3c.
  - **Hard `LICENSE` gate:** Every bespoke-licensed publishable crate uses `license-file.workspace = true` pointing to a root `LICENSE` file included in `[package] include` (never an unapproved SPDX string in `license = "..."`). Final `LICENSE` text (or counsel-approved SPDX expression) will be supplied when available; permanent public `crates.io` publication of any bespoke crate is strictly blocked until it is on disk.
  - Every publishable Rust crate declares `[package] include = ["/src/**", "/README.md", "/LICENSE*"]` (adding `/build.rs` or `/wit/**` only where owned) and `license-file.workspace = true` (paired with a documented `LicenseRef-ChainTorrent` + `[[licenses.clarify]]` snippet for downstream `cargo-deny` users).
  - Every publishable npm/VSIX package declares an explicit `"files"` allowlist.
  - Non-library binaries/sites (`apps/calibration`, `services/*`, `chaintorrent-site`, `apps/wasm-demo`) set `publish = false` / `"private": true`. Packaging executes strictly on clean worktrees via `cargo package --locked` (forbidding `--allow-dirty` and `--no-verify`).
- **Single-Owner Documentation & Executable Specifications (SSOT):**
  - Each research document lives once in its single owning repository's `docs/research/` directory. Non-owning repositories must never copy or duplicate another repository's research files (for example, `torrent-core` excludes/removes `chain-core`'s `blockchain.md` at Phase 3c.2 amputation, after Checkpoint 1 clears active monorepo planning citations).
  - Executable specifications live directly in each crate's Rust module documentation and are verified in CI with `cargo doc --no-deps --document-private-items`.

---

## 3. Ordered Execution Steps

Execute decoupling strictly in the order below so planning and implementation seams land cleanly in place before multi-workspace proof and repository amputation, keeping every repo's planning and implementation docs strictly isolated to its owner. Never split Git repositories before completing Phase 2 in-place seam refactors and Phase 3a/3b fork and multi-workspace verification.

### Phase 0 — CI Fitness Ratchets

1. Add `deny.toml` configuring `[bans]` with `multiple-versions = "warn"` (transitional monorepo per Ruling A1; flips to `"deny"` per split workspace in Phase 3b/3c and enforced in §5 `PC-4`), `wildcards = "deny"`, and explicit `deny` `wrappers` entries freezing the `7` `L2` ports and `5` `L3` ports (verified via `cargo deny --locked check -D unmatched-wrapper -D unused-wrapper bans`). Zero additional crates may import ports above their layer rank.
2. Add `scripts/check-layer-dag.mts` (consuming `cargo metadata --format-version 1`) enforcing `rank(dep) <= rank(pkg)`, `L1-CT ↛ L1-TC`, zero first-party duplicate versions, and ratcheting the exact `20` cross-layer upward edges (`plan-orchestrator`: `12` [`7` `L2` + `5` `L3`], `settings-catalogue`: `4` `L3`, `concrete-install-stage`: `4` `L3`) plus `plan-orchestrator`'s `31` non-`plan-engine` `L1-CT` domain-port edges (`35` `L1-CT` deps minus `4` kept by `plan-engine`: `at-rest-cipher-port`, `clock-port`, `idempotency-store-port`, `operator-escalation-port`) until Phase 2d/2e clears them.

### Phase 1 — Single-Owner Research Cleanup (SSOT)

1. Enforce documentation SSOT across `docs/research/`: partition monorepo research documents by single owning repository (`chain-foundation/docs/research/` for shared PQ/wire/commitment research—including the concluded `hash-card` specification suite `hash-card-*.md`, `rederivation/hash-card.md`, `scratch/hash-card/`, and `papers/hash-card-*`—and `torrent-core/docs/research/` for content-protocol research) without deleting `docs/research/blockchain.md` while active monorepo planning documents still cite it (its removal from `torrent-core/docs/research/` executes after Checkpoint 1 clears citations, at Phase 3c.2 amputation), and confirm that executable specifications live directly in each crate's module documentation verified by `cargo doc --no-deps --document-private-items`.

### Phase 2 — In-Place Seam Refactors (`2a`–`2e`) Inside the Single Cargo Workspace

Refactor coupled seams leaf-to-root inside the single `ChainTorrent` Cargo workspace, deleting the corresponding `deny.toml` `wrappers` entries at the end of each sub-step until `wrappers = []`:

- **Step 2a (`7+1` `L0` Foundation Split & `DeploymentHashCardProduct` Remediation):** Split `ct-boundary-wrappers`, `ct-canonical-frame`, `ct-crypto-merkle`, `ct-crypto-mldsa`, `ct-lattice-verify`, `ct-core-types` (`HashCardProduct`, `MetaRefProduct`, `ClaimVoucherProduct` + `XA-01` fuzz targets per [hash-card-conclusion.md](../research/hash-card-conclusion.md)), `ct-chain-boundary`, and `ct-test-support` cleanly free of `alloy-*`, swarm/capsule forms, and `ct-lattice-prover` (`ct-lattice-prover` imports `ct-lattice-verify` directly). Replace the non-conforming 24-slot `EvmAbiCodec`-coupled `DeploymentHashCardProduct` layout in place with the outside-in 20-slot `BS33` `chaintorrent-products::DeploymentHashCardProduct` (zero `alloy-*`, decoupling `chain-forms-port`, `chain-port`, and `sidecar-stage-port`). Pass `cargo check --target wasm32-unknown-unknown --no-default-features` on all `7` production `L0` crates.
- **Step 2b (Neutral Content Artifacts & Streaming Outboard):** Remove all `"tarball"` identifiers and 512 KiB / ~64 MiB / 1 GiB logical-object ceilings across `cas-port`, `first-finder-stage-port`, `ingest-port`, and `ct-crypto-merkle`. Land `u64` Content Object framing, `<= 1 MiB` slice / `<= 2 MiB` frame ceilings, `O(log N)` streaming outboard verification, session-based streaming slice commit/range-read APIs, fail-closed missing-`Content-Length` byte counting, and adapter `ContentByteLimitPolicy`.
- **Step 2c (Neutral `filesystem-port` & `operator-escalation-port`):** Remove `PackageManagerConfigScope` and `ProjectConfigReadWrite` from `filesystem-port` and add `ExtensionPrivateStore` + canonicalized `ConsentedExternalPathGrant` (`ProvisionalBackupSwap`). Delete package redirect/toolchain variants from `operator-escalation-port` without introducing a namespaced action/dependency registry, retaining only neutral protocol saga, lease, and compensation escalation.
- **Step 2d (Generic `plan-engine` & `FamilyCatalog`):** Replace the 46-family `packages/plan-orchestrator` with `#![forbid(unsafe_code)]` `plan-engine` parameterized over `C: FamilyCatalog` (plus `CombinedCatalog<A, B>`), shedding `43` total edges (`12` of `20` cross-layer upward edges [`7` `L2` + `5` `L3`] + `31` non-`plan-engine` `L1-CT` domain-port edges, retaining only `at-rest-cipher-port`, `clock-port`, `idempotency-store-port`, and `operator-escalation-port`), clearing its `deny.toml` `wrappers` entries and `scripts/check-layer-dag.mts` ratchets, and unblocking `apps/relayer`'s minimal closed `RelayerCatalog`.
- **Step 2e (`L3` PURL Seams, Neutral Base Install / `host-settings` & Object-Hash-Bound Claims):**
  - Refactor `package-host-port` / `ecosystem-coordinate-port`, `ingest-port`, `redirect-port`, `resolution-stage-port`, and `publisher-proof-port` into `L3` PURL-aligned seams (`ProjectSubjectBinding`, `io.chaintorrent.pkg.purlRelease` & `io.chaintorrent.component.lineage` `(interface, impl, test, doc)` / `dependency_hashes[]` `MetaRefV1` facets narrowed into closed `L3` enums, rewritten local packument `dist.tarball` URLs, opaque PyPI version keys, Cargo mirror vs. named registry split).
  - Strip `L3` variants from `install-stage-port`/`concrete-install-stage` (base `chaintorrentd` installer only; `4` `L3` edges) and `settings-catalogue` → `host-settings` (host-owned settings only, zero `L3` schema registry; `4` `L3` edges), eliminating the final `8` of `20` cross-layer upward edges (`wrappers = []`, zero `scripts/check-layer-dag.mts` ratchets remaining).
  - Land object-hash-bound `ClaimVoucher` (`1..=64` `subject_hashes_64B` + plain `VerifierKeys`).

### Phase 3 — Fork Remediation, Transitional Multi-Workspace Proof, and Bottom-Up Amputation

- **Step 3a (`[patch.crates-io]` Remediation & Packaging Metadata):**
  1. Upgrade transitive `tracing-core` to upstream `>= 0.1.38`.
  2. Upstream `halo2curves` (`gt-accessor`) and `librqbit` (`chaintorrent-overlay`) or publish OSI-licensed `chaintorrent-halo2curves` and `chaintorrent-librqbit` (kept private inside `adapter-transport-rqbit`) to `crates.io` consumed via `package = "..."`.
  3. Delete root `[patch.crates-io]`. Replace root `publish = false` with explicit `crates.io` publication eligibility on library crates (retaining `publish = false` on non-library binaries/sites), `[package] include = ["/src/**", "/README.md", "/LICENSE*"]` allowlists, and `license-file.workspace = true`.
- **Step 3b (Transitional Three-Workspace Dry Run Inside the Monorepo):**
  Before extracting external Git repositories or publishing permanently to `crates.io`, split the monorepo into isolated Cargo workspaces proving at least **three separate Cargo workspaces** (`workspaces/chain-foundation` [`L0`], `workspaces/torrent-core` [`L1-CT`], and `workspaces/host-platform` [`L2`], plus isolated downstream `L3`/`L4` workspaces) resolving cross-workspace dependencies via a temporary local or CI staging sparse registry with zero `[patch.crates-io]` and zero cross-workspace `path` shortcuts. Verify `cargo check --workspace --all-targets --locked`, `cargo test --workspace --locked`, `cargo doc --workspace --no-deps --document-private-items --locked`, and `cargo package --workspace --locked` independently per workspace.
- **Step 3c (Bottom-Up Repository Amputation & `crates.io` Publication — Gated on Final `LICENSE`):**
  1. **Amputate & publish `chain-foundation` (`L0`):** Extract `7+1` crates and `chain-foundation/docs/research/`, verify `cargo doc --workspace --no-deps --document-private-items --locked`, and publish `L0` crates to `crates.io` via OIDC Trusted Publishing in throttled topological waves (unblocking `TorrentChain`).
  2. **Amputate & publish `torrent-core` (`L1-CT`):** Extract `L1-CT` crates, `apps/calibration` (`publish = false`), and `torrent-core/docs/research/` (in parallel with `TorrentChain`), excluding/removing `blockchain.md` once Checkpoint 1 clears active monorepo planning citations; consume published `crates.io` `chain-foundation`; verify `cargo doc --workspace --no-deps --document-private-items --locked`; publish `L1-CT` crates to `crates.io`.
  3. **Amputate & publish `host-platform` (`L2`):** Extract `L2` crates consuming published `chain-foundation`, `torrent-core`, and `TorrentChain`'s `torrentchain-client`; implement `adapter-chain-torrentchain`, `host-ipc-sdk`, two-tier capability extension host, Key Custody Oracle, `chaintorrentd`, and base `apps/installer`; publish `L2` library/SDK crates to `crates.io` and signed host binaries.

### Phase 4 — Downstream Product, Operated Services, and Website Amputation

1. **Amputate & build `chaintorrent-pkg` (`L3`):** Extract the `9` relocated `L3` crates, build multi-ecosystem wire/ingest/redirect adapters, signed `ext-pkg-host` extension bundle, `shells/vscode-extension`, `shells/npm-bootstrap`, `apps/desktop`, `apps/cli`, and `services/package-claim-verifier` (`publish = false`).
2. **Amputate & build `operated-services` (`L4`):** Extract `services/relayer-base` (from `apps/relayer`), build `services/relayer-chain-pq` and generic ciphertext-only `services/seed-host` (`publish = false`).
3. **Amputate & build `chaintorrent-site` (`L-WEB`):** Extract static education `site` and build `apps/wasm-demo` (`wasm32-unknown-unknown`, `publish = false`, `"private": true`) consuming strictly published registry versions of `chain-foundation` and `torrent-core`.

### Phase 5 — End-State Conformance Proof Gate and Legacy Cleanup

Execute binary conformance proof checks `PC-1` through `PC-5` across isolated clean checkouts of all amputated repositories. Once all five pass with exit `0`, remove all transitional monorepo workspace shims and archived paths.

---

## 4. Cross-Repo Handoff Points

| Handoff ID & Direction | Blocking / Unblocked Phase | Exact Contract & Deliverable Exchanged |
| --- | --- | --- |
| **Handoff 1 (Outbound):** `ChainTorrent` -> `chain-foundation` (`L0`) -> `TorrentChain` (`L1-TC`) | Crate publication in **Phase 3c.1** | Published `crates.io` releases of `ct-boundary-wrappers`, `ct-canonical-frame`, `ct-crypto-merkle`, `ct-crypto-mldsa`, `ct-lattice-verify`, `ct-core-types`, `ct-chain-boundary`, and `ct-test-support` (`wasm32-unknown-unknown --no-default-features` clean, zero `alloy-*`/swarm deps, and crate module documentation verified via `cargo doc --no-deps --document-private-items`), plus single-owner shared research documents in `chain-foundation/docs/research/` (including the concluded `hash-card` specification suite in [hash-card-conclusion.md](../research/hash-card-conclusion.md) and [hash-card-deferred-requirements.md](../research/hash-card-deferred-requirements.md)). |
| **Handoff 2 (Inbound):** `TorrentChain` (`L1-TC`) -> `host-platform` (`L2`) & `operated-services` (`L4`) | Consumed in **Phase 3c.3** (`L2`) and **Phase 4.2** (`L4`); **does not** block `torrent-core` (`L1-CT`) | Published `torrentchain-client` crate (depending only on `chain-foundation` `L0`, with crate module documentation verified via `cargo doc --no-deps --document-private-items`), signed `torrentchaind` binary/archive (for optional co-resident local-node installation and integration testing), and authenticated `chain/v1.x` RPC contract (`[min, max]` handshake, `HS256` JWT `iat` `±60s` with `alg: none` rejected or ACL-gated Unix socket / Windows `npipe`, single-writer nonce authority, `SYNCING` / `VALID` readiness) consumed by `adapter-chain-torrentchain` (`L2`) and `services/relayer-chain-pq` (`L4`). |
| **Handoff 3 (Outbound):** `chain-foundation` + `torrent-core` + `host-platform` -> `chaintorrent-pkg` (`L3`), future `product-*`, `operated-services` (`L4`), `chaintorrent-site` (`L-WEB`) | Emitted at **Phase 3c.2** (`L0`+`L1-CT`) and **Phase 3c.3** (`L2`); consumed in **Phase 4** | Published `L0` + `L1-CT` crates unblock `chaintorrent-site` (`wasm-demo`) and `operated-services` (`relayer-base`, `seed-host`); published `L2` crates (`host-ipc-sdk`, `host-settings`, `adapter-chain-torrentchain`) and signed extension manifest / WIT contracts unblock `chaintorrent-pkg`, `relayer-chain-pq`, and future vertical product repos. |

---

## 5. Binary Conformance Proof Checks (`PC-1` through `PC-5`)

Every check below must execute non-interactively in CI. Phase 5 closes only when all five checks pass simultaneously.

### `PC-1` — Core Zero-Product Build, Wasm Foundation Check, and Forbidden-Token Scan

- **Isolation Context:** Clean checkouts of `chain-foundation` (`L0`) and `torrent-core` (`L1-CT`) alone, with **zero** `chaintorrent-pkg` or other `L3` checkouts present on disk.
- **Commands:**
  ```sh
  # In chain-foundation:
  cargo check --workspace --all-targets --locked
  cargo test --workspace --locked
  cargo check --workspace --exclude ct-test-support --target wasm32-unknown-unknown --no-default-features --locked
  cargo metadata --format-version 1 > /tmp/l0-meta.json

  # In torrent-core:
  cargo check --workspace --all-targets --locked
  cargo test --workspace --locked
  cargo metadata --format-version 1 > /tmp/l1ct-meta.json

  # Forbidden dependency & source-token scan across L0 and L1-CT:
  ! rg -i '(npm|vscode|tauri|package-host|redirect-port|publisher-proof)' /tmp/l0-meta.json /tmp/l1ct-meta.json
  ! rg -i '(alloy|librqbit)' /tmp/l0-meta.json
  ! rg -i '(tarball|StandardPackage64MiB)' chain-foundation/*/src torrent-core/*/src
  ! rg '\b(524_288|524288|1_073_741_824|1073741824)\b' chain-foundation/*/src torrent-core/*/src
  ```
- **Binary Pass/Fail Criterion:** All Cargo checks/tests exit `0`; `l0-meta.json` and `l1ct-meta.json` resolve zero product/UI crates (`l0-meta.json` additionally resolves zero `alloy*` or `librqbit*` crates); source token scans find zero `"tarball"` identifiers, zero `StandardPackage64MiB` presets, and zero hard-coded `512 KiB` or `1 GiB` object ceilings (`exit 0`; any match exits non-zero).

### `PC-2` — External Family, Non-npm Ecosystem, Mixed-Version IPC, and Key-Oracle Non-Export Proof

- **Isolation Context:** External fixture repository outside all core/host workspaces depending **strictly** on published registry versions of `chain-foundation`, `torrent-core` (`plan-engine`), `host-platform` (`host-ipc-sdk`), and `chaintorrent-pkg` (`ecosystem-coordinate-port`), compiled with `#![forbid(unsafe_code)]` and `#![deny(clippy::wildcard_enum_match_arm)]`.
- **Commands:**
  ```sh
  # In external fixture repository (custom product family + AppCatalog: FamilyCatalog,
  # unknown-spelling ConfigurationRefusal test, PyPI/Cargo adapter, object-hash-bound ClaimVoucher,
  # concurrent /v1.0 + /v1.x IPC client sessions, Key Custody Oracle non-export assertions):
  cargo check --workspace --all-targets --locked
  cargo test --workspace --locked

  # Verify zero edits in core and host repositories:
  test -z "$(git -C chain-foundation status --porcelain)"
  test -z "$(git -C torrent-core status --porcelain)"
  test -z "$(git -C host-platform status --porcelain)"
  ```
- **Binary Pass/Fail Criterion:** Fixture compilation and tests exit `0`; unknown member spellings return `ConfigurationRefusal` before fold admission; `/v1.0` and `/v1.x` IPC clients operate concurrently against one `chaintorrentd` instance; Key Custody Oracle performs scoped signing/unsealing while refusing raw key export; `git status --porcelain` is empty (`0` bytes) across `chain-foundation`, `torrent-core`, and `host-platform`.

### `PC-3` — Clean `cargo package` and Patch-Free External Consumer Proof

- **Isolation Context:** Clean Git checkouts of `chain-foundation`, `torrent-core`, `host-platform`, and `chaintorrent-pkg`, plus an empty temporary external consumer directory `/tmp/ct-patch-free-consumer` whose `Cargo.toml` contains **zero** `[patch]` sections and **zero** `git` or `path` dependencies.
- **Commands:**
  ```sh
  # Package every publishable crate on clean worktrees (no --allow-dirty, no --no-verify):
  for repo in chain-foundation torrent-core host-platform chaintorrent-pkg; do
    (cd "$repo" && cargo package --workspace --locked)
  done

  # Verify external consumer manifest is 100% free of [patch], git, and path dependencies, then build & test:
  ! rg '(\[patch|\bgit\s*=|\bpath\s*=)' /tmp/ct-patch-free-consumer/Cargo.toml
  (cd /tmp/ct-patch-free-consumer && cargo build --locked && cargo test --locked)
  ```
- **Binary Pass/Fail Criterion:** Every publishable crate packages cleanly (`exit 0`) without `--allow-dirty` or `--no-verify`, and `/tmp/ct-patch-free-consumer` builds and passes smoke tests (`exit 0`) purely from versioned Cargo registry dependencies.

### `PC-4` — Acyclic Project DAG, Layer-Rank Monotonicity, and SSOT Documentation / `cargo doc` Check

- **Isolation Context:** Clean checkouts of `chain-foundation`, `torrent-core`, `host-platform`, `chaintorrent-pkg`, `operated-services`, and `chaintorrent-site`.
- **Commands:**
  ```sh
  # Enforce zero duplicate versions, zero wildcards, and zero remaining transitional wrappers:
  for repo in chain-foundation torrent-core host-platform chaintorrent-pkg operated-services; do
    ! rg 'wrappers\s*=\s*\[\s*"' "$repo/deny.toml"
    (cd "$repo" && cargo deny check bans)
  done

  # Run the repository CI layer-rank monotonicity & cross-repo acyclicity checker over cargo metadata JSONs (matching §3 Phase 0.2):
  for repo in chain-foundation torrent-core host-platform chaintorrent-pkg operated-services chaintorrent-site; do
    (cd "$repo" && cargo metadata --format-version 1 > "/tmp/${repo}-meta.json")
  done
  node scripts/check-layer-dag.mts /tmp/chain-foundation-meta.json /tmp/torrent-core-meta.json /tmp/host-platform-meta.json /tmp/chaintorrent-pkg-meta.json /tmp/operated-services-meta.json /tmp/chaintorrent-site-meta.json

  # Verify crate module documentation (executable specs) and single-owner docs/research/ SSOT:
  for repo in chain-foundation torrent-core host-platform chaintorrent-pkg operated-services; do
    (cd "$repo" && RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --document-private-items --locked)
  done
  test ! -e torrent-core/docs/research/blockchain.md
  ```
- **Binary Pass/Fail Criterion:** `cargo deny check bans` exits `0` in every repo with `wrappers = []`; the CI `cargo metadata --format-version 1` layer-rank DAG checker exits `0` verifying `0` cycles, `rank(dep) <= rank(pkg)` on all production edges, `L1-CT ↛ L1-TC`, `L1-TC ↛ L1-CT`, and `L0..L2 ↛ L3/L4`; `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --document-private-items --locked` exits `0` in every Rust repo; and zero duplicated cross-repo research files (such as `chain-core`'s `blockchain.md`) exist in non-owning repositories.

### `PC-5` — Package Allowlist Audit and External `chaintorrent-site` / `wasm-demo` Separation Proof

- **Isolation Context:** All publishable crates/packages across `L0`–`L3`, `operated-services`, and an isolated clean checkout of `chaintorrent-site` in a directory tree where **no** `chain-foundation`, `torrent-core`, `host-platform`, `chaintorrent-pkg`, or `operated-services` source checkouts exist on disk.
- **Commands:**
  ```sh
  # Verify every publishable Rust crate archive contains strictly allowlisted paths:
  for crate_manifest in $(find chain-foundation torrent-core host-platform chaintorrent-pkg -name Cargo.toml); do
    if ! rg -q 'publish\s*=\s*false' "$crate_manifest"; then
      cargo package --manifest-path "$crate_manifest" --list --locked \
        | rg -v '^(Cargo\.toml|Cargo\.toml\.orig|Cargo\.lock|README\.md|LICENSE.*|build\.rs|src/.*|wit/.*)$' \
        | (! rg '.')
    fi
  done

  # Verify npm packages exclude internal docs/agent trees, and seed-host excludes static website assets:
  ! find operated-services/services/seed-host -type f \( -name '*.html' -o -name '*.css' -o -path '*/site/*' \) | rg '.'

  # In isolated chaintorrent-site checkout (zero sibling repos on disk):
  ! rg '(\bpath\s*=|\bgit\s*=|\[patch)' /tmp/isolated-chaintorrent-site/Cargo.toml
  (cd /tmp/isolated-chaintorrent-site && cargo build --manifest-path apps/wasm-demo/Cargo.toml --target wasm32-unknown-unknown --release --locked && npm run build --if-present)
  ```
- **Binary Pass/Fail Criterion:** Every publishable `.crate` and npm archive contains zero `docs/planning/`, `docs/research/`, `docs/owner-queue/`, `docs/agents/`, `.agent/`, `.cursor/`, `fuzz/`, or `site/` files (`exit 0`); `services/seed-host` contains zero static website assets; `chaintorrent-site` and `apps/wasm-demo` build cleanly (`exit 0`) from published registry crates with zero `path`, `git`, or `[patch]` entries.

---

## 6. Planning Realignment & `orchestrate-planning` Re-Entry

Planning realignment runs across **two mandatory checkpoints**: first inside the transitional `ChainTorrent` monorepo to govern Phase 2–3 seam decoupling, and second inside each amputated repository as a clean-slate, single-layer planning chain.

### 6.1 Checkpoint 1 — Transitional `ChainTorrent` Monorepo Realignment (Post-Phase 1)

Execute Checkpoint 1 immediately after Phase 0's CI ratchets and Phase 1's `docs/research/` SSOT cleanup:

1. **`docs/planning/concept.md` Updates (Owner-Confirmed via `interview`):**
   - `concept.md` is authored solely by `interview` from owner-confirmed statements. Present a drafted concept amendment covering:
     - The five ranked runtime layers (`L0` < `{L1-CT, L1-TC}` < `L2` < `{L3, L4}`) and one orthogonal non-runtime layer (`L-WEB`), plus the transitional monorepo's in-place seam refactor -> three-workspace dry run -> bottom-up six-repo amputation trajectory.
     - Full hold on all `11` planned/in-flight composition roots until their unblocking phases, direct `crates.io` publication gated on final counsel-authored `LICENSE` text, baseline IPC/extension/storage compatibility windows, and object-hash-bound `ClaimVoucher` with plain `VerifierKeys`.
     - **Explicit retirement of coupled requirements and stories** (retaining every original identifier and table row marked *retired* with the date; never deleting rows or reusing identifiers):
       - Core or machine-daemon direct coupling to npm, VS Code, or Tauri;
       - Central closed 46-family `plan-orchestrator` and monolithic 70-variant `settings-catalogue` assumptions;
       - Core `"tarball"` vocabulary and fixed `512 KiB` / `64 MiB` / `1 GiB` logical-object size caps;
       - Bundling static education `site` assets or npm package-closure ingestion inside `seed-host`;
       - Non-conforming 24-slot `EvmAbiCodec`-coupled `DeploymentHashCardProduct` layout (replaced in place with the 20-slot `BS33` `DeploymentHashCardProduct` per [hash-card-conclusion.md](../research/hash-card-conclusion.md));
       - Package-maintainer-only `ClaimVoucher` (`Provenance` / `MaintainerOauth` / `upstream_package_identifier`);
       - Combined content+chain single-daemon topology and workspace `[patch.crates-io]` consumer assumptions.
     - **Non-core doors kept open (*later* / preserved constraints):** Record the protected architectural seams—mutable/private Git hosting via `ProjectSubjectBinding`, optional `0x10..0x19` conjunctive pairing verifier `ct-pairing-verify`, macOS Tier 2 `.app`/XPC extension sandbox driver, counsel-authored public `crates.io` `LICENSE` gate, post-`1.0` offline store compaction tooling, and the three concluded `hash-card` deferred seams in [hash-card-deferred-requirements.md](../research/hash-card-deferred-requirements.md) (`D-HC-L3-EXTERNAL-ENTITLEMENT-BRIDGE`, `D-HC-V01PLUS-VERTICAL-METAREF-FACETS`, and `D-HC-CROSS-ZERO-FOREX-AND-SPONSORED-CAMPAIGNS`)—without pulling their downstream feature builds into decoupling scope.
2. **`business-case*.md` Preservation & Per-Layer Regeneration Rule:**
   - Inside the transitional monorepo, preserve `docs/planning/business-case.md`, `docs/planning/business-case-critique.md`, and `docs/planning/business-case-revised.md` (including per-author copies in multi-author mode) **as-is** across all revision passes without amendment or re-validation.
   - Because the monolith's business case did not enforce layered separation, each extracted layer repository regenerates its own fresh `business-case.md` -> `business-case-critique.md` -> `business-case-revised.md` at Checkpoint 2, scoped to that layer and incorporating the direct `crates.io` publication policy and baseline compatibility/deprecation windows.
3. **Chain Amendment Walk & `planning-correction` Routing for Refined Rows (Unblocked on `hash-card` Research Gate):**
   - With the `hash-card` pre-authoring research gate for `technical_approach` now **concluded** ([hash-card-conclusion.md](../research/hash-card-conclusion.md)), run `orchestrate-planning` so stale downstream documents (`feature-spec.md` and `technical-approach.md` through `milestones.md` and regenerated `dependency-map.md`) amend in chain order to adopt both this brief and [hash-card-conclusion.md](../research/hash-card-conclusion.md), validate clean via `validate-document`, and settle the revision loop.
   - Route every already-refined package or node-folder structural change required by Phase 2 (`2a` `7+1` `L0` split & `DeploymentHashCardProduct` (24-slot `EvmAbiCodec`) -> `ct-core-types::HashCardProduct` + `chaintorrent-products::DeploymentHashCardProduct` (20-slot `BS33`) across `chain-forms-port`, `chain-port`, and `sidecar-stage-port`; `2b` neutral `cas-port` / `first-finder-stage-port` / streaming outboard; `2c` `filesystem-port` / `operator-escalation-port`; `2d` `plan-orchestrator` -> `plan-engine`; `2e` relocated `L3` PURL & `component.*` ports, neutral `install-stage-port`, `host-settings`, object-hash-bound `claim-verifier-port`) through **`planning-correction`** so module-documentation `Requirements:` tags, branch contracts, plan-only folders, and linked-out refined rows stay aligned with the regenerated `dependency-map.md`.

### 6.2 Checkpoint 2 — Amputation Governance and Four-Stage Re-Entry Gate

1. **Hard Prohibition on Cloning Monolith `docs/planning/`:**
   - Never copy, clone, or carry over the transitional monorepo's `docs/planning/` or `docs/owner-queue/` trees into any amputated repository. Monolith planning documents reference cross-layer crates, retired coupling history, and monorepo commit hashes that immediately corrupt single-layer planning chains and cause multi-repo drift.
2. **Mandatory Four-Stage Re-Entry Gate per Extracted Repository (`re-baseline` -> `interview` -> `orchestrate-planning` -> `orchestrate`):**
   - Immediately upon creating an amputated repository, execute these four stages in strict sequence before building any new functionality in that repository:
     1. **`re-baseline`:** Preserve `Requirements:` tags on amputated planned crates (never strip them into frozen `adopted` code) and map/re-baseline their existing requirement identifiers into the new repository's layer-scoped planning chain (`survey` applies only where genuinely untagged adopted code, such as pre-existing static `site` assets, is carried over).
     2. **`interview`:** Walk the owner through the repository's **Planning Re-Entry Seed** (§6.3) and re-baselined requirement set to author a clean, layer-scoped `docs/planning/concept.md` (and `docs/planning/features/*.md` where needed).
     3. **`orchestrate-planning`:** Author and `validate-document` the repository's independent planning chain (generating a fresh layer-scoped `business-case.md` through `milestones.md` and settled regenerated `dependency-map.md`).
     4. **`orchestrate`:** After the chain settles and the owner explicitly authorizes crossing from planning to building, refine and implement remaining planned packages/targets in that repository.

### 6.3 Compact Planning Re-Entry Seeds for All Six Extracted Repositories

#### 6.3.1 `chain-foundation` (`L0` Shared Foundation)

- **Concept:** Minimal, pure-Rust, `wasm32-unknown-unknown`-compatible shared wire-framing (`BS33`), streaming Merkle (`CT-MERKLE-512-4K-V1`), post-quantum signature (`ML-DSA-87`/`65`), deterministic lattice-verifier, shared core wire product (`HashCard`, `MetaRefV1`, domain-agnostic `ClaimVoucher`), and `Chain_PQ` commitment-boundary (`ct-chain-boundary`) workspace (`7` production crates + `ct-test-support`), co-hosting single-owner shared research documents in `docs/research/` and crate module documentation verified by `cargo doc --no-deps --document-private-items`.
- **Main Story:** As a `ChainTorrent` or `TorrentChain` protocol core maintainer, I depend on published, SemVer-governed `chain-foundation` crates and crate-documented contracts so both cores share bit-for-bit identical commitments, PQ verification, and chain-proof boundaries without circular or cross-core dependencies.
- **Core Requirements:**
  - Enforce the `7+1` crate admission bar: zero `alloy-*` EVM deps, zero swarm/capsule/KEM/trapdoor provers, zero OS/clock/quorum runtime deps, and zero product/npm concepts.
  - Enforce `#![forbid(unsafe_code)]`, `0 KB` Unicode/`tzdb`/trig lookup tables, zero IEEE-754 floats, and `cargo check --target wasm32-unknown-unknown --no-default-features` across all `7` production crates.
  - Implement positional `BS33` `FieldFrame` (`ct-canonical-frame`), `@v1` `HashCard` (15 slots, `MediaPreviewHintsV1`, BEP-52 5-role `ContainerMemberRefV1`, orthogonal `SpoilerWarningV1`, 9-axis `CardSensitivityDeclaration` + `member_overrides`, float-free `H3CellId`/calendar `XyztAttributionSlotV1`), `MetaRefV1` (9 slots, `(SchemaNsid, NonZeroU16)`), object-hash-bound `ClaimVoucher` (11 slots, `1..=64` `subject_hashes_64B`), `320 B`/`192 B` `ct-chain-boundary` proof layouts, and `XA-01` fuzz targets per [hash-card-conclusion.md](../research/hash-card-conclusion.md) §§1–4.
  - Provide `O(log N)` streaming Merkle outboard and canonical `0`-byte empty-leaf verification in `ct-crypto-merkle`.
  - Enforce `[package] include` allowlists, `license-file.workspace = true`, immutable `@vN` `encoding_version` wire tags, additive-only `1.x` public API evolution (zero third-party/vendor types in public APIs), opaque structs for evolving public errors and boundary records, coordinated lockstep release trains for any unavoidable breaking change, `cargo-semver-checks`, `multiple-versions = "deny"` (zero agent-added `[[bans.skip]]` overrides, no Cargo semver-trick shims, no `*-compat` bridge crates), and clean `cargo doc --no-deps --document-private-items`.
- **Non-Goals:** Async `chain-port` client RPC or 2-of-3 quorum aggregation; lattice provers/trapdoors or classical pairing ports; EVM ABI encoding; swarm transport, CAS, OS host adapters, or product domain logic.
- **Deferred Seams to Preserve:** Optional separate `ct-pairing-verify` crate slot (outside mandatory pure-Rust PQ foundation crates) if `Chain_PQ` activates conjunctive pairing precompiles (`0x10..0x19`) post-`halo2curves` publication; `license-file.workspace = true` gate protecting against premature public `crates.io` permanence prior to counsel-authored `LICENSE` text.
- **Re-Entry Gate:** Amputate `7+1` crates + `chain-foundation/docs/research/` (Phase 3c.1) -> pass `PC-1` (`L0` + Wasm) & `PC-3` -> `re-baseline` -> `interview` -> `orchestrate-planning` -> `orchestrate`.

#### 6.3.2 `torrent-core` (`L1-CT` Content Protocol Core)

- **Concept:** Product-neutral, OS-daemon-free distributed content protocol SDK (`77` decoupled crates + internal `publish = false` `apps/calibration`) delivering content encryption, classical pairing/crypto ports, swarm transport/discovery, `u64` opaque CAS with streaming verified slices, content/identity/pairing/settlement/submission/seed-host/domain-agnostic-claim stages, Stage-1 `Base` EVM chain adapter, neutralized runtime infrastructure ports, generic `plan-engine` over `FamilyCatalog`, single-owner content research in `docs/research/`, and crate module documentation verified by `cargo doc --no-deps --document-private-items`.
- **Main Story:** As a host-daemon, headless-service, Wasm, or vertical-product engineer, I compose published `torrent-core` crates and `plan-engine` with my application's closed `FamilyCatalog` to encrypt, publish, discover, settle, and stream arbitrary `u64` verified content objects with zero OS-daemon, blockchain-node, or package-registry coupling.
- **Core Requirements:**
  - Consume `chain-foundation` (`L0`) strictly from the Cargo registry with zero `L1-TC`, `L2`, `L3`, or `L4` edges, `#![forbid(unsafe_code)]`, and `ct-lattice-prover` importing `L0` `ct-lattice-verify` directly.
  - Enforce zero `"tarball"` identifiers and zero `512 KiB` / `64 MiB` / `1 GiB` logical-object caps (`<= 1 MiB` slice, `<= 2 MiB` frame, streaming slice sessions, and adapter `ContentByteLimitPolicy`).
  - Parameterize `plan-engine` over `C: FamilyCatalog` (`CombinedCatalog<A, B>`) while keeping all individual `*-port` traits zero-generic, zero-associated-type, and `dyn`-compatible.
  - Maintain neutralized `filesystem-port` (`ExtensionPrivateStore`, canonicalized `ConsentedExternalPathGrant` with `ProvisionalBackupSwap`), neutral saga/lease/compensation `operator-escalation-port`, outside-in 20-slot `BS33` `chaintorrent-products::DeploymentHashCardProduct` (zero `alloy-*`, enforcing BEP-52 outer-free `p == 0` vs. inner-priced `p > 0` `Entitlement` isolation and denomination-agnostic `-p -> 0 -> +p` Cross-Zero alignment per [hash-card-conclusion.md](../research/hash-card-conclusion.md)), object-hash-bound `claim-verifier-port` (`1..=64` `subject_hashes_64B` under plain `VerifierKeys`), and `US-DEV-COMPAT-CALIBRATION` native/`wasm32` `BS33` codec benchmarks in `apps/calibration`.
  - Provide ecosystem-neutral `Project` record, membership roster, writer delegations, and transition DAG; `/chaintorrent/<subproto>/<M.m.p>` `multistream-select` wire IDs; two-release `@vN` / `store_format_version` rollout; clean `cargo doc --no-deps --document-private-items`; and single-owner `docs/research/` with zero duplicated `chain-core` research files.
- **Non-Goals:** `TorrentChain` consensus/ledger logic or `adapter-chain-torrentchain`; OS service managers, OS keystores, OS firewalls, or `chaintorrentd`; npm/Cargo/PyPI/Git wire heads, upstream registry ingest, or client config redirectors.
- **Deferred Seams to Preserve:** Ecosystem-neutral `Project` record, membership roster, writer delegations, and transition DAG enabling downstream `L3` mutable/private Git and private-storage products; per-record `@vN` `encoding_version` + `store_format_version` + `required_extensions[]` hard refusal preserving post-`1.0` offline store compaction before legacy decoder retirement; `license-file.workspace = true` gate prior to public `crates.io` publication.
- **Re-Entry Gate:** Amputate `L1-CT` crates + `apps/calibration` + `torrent-core/docs/research/` (Phase 3c.2) -> pass `PC-1` & `PC-3` against published `chain-foundation` -> `re-baseline` -> `interview` -> `orchestrate-planning` -> `orchestrate`.

#### 6.3.3 `host-platform` (`L2` Extensible Machine Host Platform)

- **Concept:** Product-neutral local machine host platform (`29` refactored OS/install/settings crates + `adapter-chain-torrentchain`, `host-ipc-sdk`, two-tier capability extension host, non-exportable Key Custody Oracle, `chaintorrentd`, and base `apps/installer`) managing single-owner shared CAS, swarm transport, optional local `torrentchaind` bridging, and deny-by-default isolated product extensions.
- **Main Story:** As a machine user installing one or more ChainTorrent products on Linux, macOS, or Windows, I run one `chaintorrentd` host daemon that deduplicates local CAS storage across apps, isolates product extensions inside Tier 1 WASI or Tier 2 OS-sandboxed child processes without ever exporting my private keys, and optionally connects to a local `torrentchaind` node.
- **Core Requirements:**
  - Consume published `chain-foundation` (`L0`), `torrent-core` (`L1-CT`), and `TorrentChain`'s `torrentchain-client` (`L1-TC`, inside `adapter-chain-torrentchain` only) with zero `L3` or `L4` dependencies.
  - Enforce `#![forbid(unsafe_code)]` everywhere: zero `dylib`/`cdylib`/`libloading`, loading Tier 1 WASI 0.2+ components exclusively via safe `wasmtime::component::Component::from_file` with `StoreLimits` and epoch interruption inside unprivileged `wasm-host`.
  - Isolate Tier 2 OS-facing extensions in per-extension OS-sandboxed subprocesses (Linux Landlock + `no_new_privs`; Windows AppContainer + Job Objects) over `0600` Unix sockets or DACL Named Pipes with ephemeral AutoMTLS.
  - Enforce signed extension bundles, `h1:` lockfile hashes, pre-execution capability consent, and a non-exportable Key Custody Oracle gated by unforgeable per-extension capability tokens.
  - Serve `Hello`/`Ping` `[min, max]` per-group IPC negotiation (`host/v1.x`, `content/v1.x`, `chain/v1.x`, `ext.<id>/v1.x`) with lossless canonical translation and RFC 7234 `Warning` headers.
  - Coordinate with optional `torrentchaind` over authenticated `chain/v1.x` RPC (`HS256` JWT `iat` `±60s` / ACL IPC, single-writer nonce authority, `SYNCING`/`VALID`, passing native `BS33` `HashCardProduct` / `DeploymentHashCardProduct` / `MetaRefProduct` / `ClaimVoucherProduct` frames directly without EVM ABI re-encoding and sharing the `L0` `BS33` decoder across `/chaintorrent/meshsub/1.1.0` `Merkle-CRDT` local indexer seams per [hash-card-conclusion.md](../research/hash-card-conclusion.md) §4), using OS socket activation (`systemd --user`, `launchd`) and a stateless Windows per-user named-mutex launcher, paired with neutral `install-stage-port` (`chaintorrentd` only) and `host-settings` (host-owned settings only).
- **Non-Goals:** Compiled-in npm, Cargo, PyPI, Git, VS Code, Tauri, storage, or social domain logic; merging `torrentchaind` into `chaintorrentd`; arbitrary installer shell scripts; exporting raw secret keys to extensions or UI clients.
- **Deferred Seams to Preserve:** Pluggable per-OS Tier 2 subprocess launcher driver behind the Capability Broker and `0600` AutoMTLS RPC so macOS signed `.app` bundle / XPC sandboxing (or WASI 0.3 async socket migration to Tier 1) integrates without architectural rework; `store_format_version` + `required_extensions[]` refusal and two-release write rollout for future offline store compaction; `license-file.workspace = true` gate on published `L2` SDK crates.
- **Re-Entry Gate:** Amputate `29` `L2` crates (Phase 3c.3) -> `re-baseline` -> `interview` (covering `adapter-chain-torrentchain`, `host-ipc-sdk`, two-tier extension host, Key Custody Oracle, `chaintorrentd`, and base `apps/installer`) -> `orchestrate-planning` -> `orchestrate`.

#### 6.3.4 `chaintorrent-pkg` (`L3` Multi-Ecosystem Developer Product)

- **Concept:** Multi-ecosystem software package and Git developer product (`9` relocated package/ingest/redirect/resolution/proof crates + Cargo/PyPI/pnpm/Yarn Berry/Bun/Git adapters, signed `ext-pkg-host` extension bundle, `shells/vscode-extension`, `shells/npm-bootstrap`, `apps/desktop`, `apps/cli`, and operated `services/package-claim-verifier`).
- **Main Story:** As a developer or open-source maintainer, I install the ChainTorrent Developer Product extension and CLI/IDE shells onto `chaintorrentd` so `npm`, `pnpm`, `Yarn Berry`, `Bun`, `Cargo`, `pip`, and `Git` fetch, verify, publish, and claim software packages and public repository mirrors over ChainTorrent with end-to-end cryptographic verification.
- **Core Requirements:**
  - Consume published `chain-foundation`, `torrent-core`, and `host-platform` (`host-ipc-sdk`) packages with zero core/host edits, defining a closed developer `FamilyCatalog` (`#![deny(clippy::wildcard_enum_match_arm)]`) and product-owned closed settings.
  - Implement ECMA-427 PURL 5-axis `ecosystem-coordinate-port` with `ExternalDigest`, fail-closed `AliasResolutionRecord`, `ProjectSubjectBinding`, and closed-set `MetaRefV1` intake narrowing `io.chaintorrent.pkg.purlRelease` and `io.chaintorrent.component.lineage` (`(interface, impl, test, doc)` sub-roots + `dependency_hashes[]`) per [hash-card-conclusion.md](../research/hash-card-conclusion.md) §3 (preserving deferred vertical/entitlement-bridge/Cross-Zero seams in [hash-card-deferred-requirements.md](../research/hash-card-deferred-requirements.md)).
  - Provide shared `adapter-wire-npm` (rewriting packument `dist.tarball` URLs locally across npm/pnpm/Yarn Berry/Bun), `adapter-wire-cargo` sparse index, `adapter-wire-pypi` (opaque `(normalized_name, version, file_name)` keys), and `adapter-wire-git` Smart HTTP.
  - Buffer and verify upstream bytes against expected digests before serving downstream clients on swarm miss; apply per-client `IRedirectPort` adapters via `ConsentedExternalPathGrant` + `ProvisionalBackupSwap` (separating Cargo `crates-io` mirror replacement from named registries).
  - Ship product-owned installation/redirect onboarding and operated `services/package-claim-verifier` (`publish = false`) signing object-hash-bound claim vouchers.
- **Non-Goals:** Owning `chaintorrentd`, OS daemon supervision, or raw key custody; modifying `L0`–`L2` crates when adding package ecosystems; bundling non-developer verticals (cloud file backup, video/social apps).
- **Deferred Seams to Preserve:** `ProjectSubjectBinding::ProjectMembership` and `ProjectWrite`-scoped `LoopbackHttpMethod::Post` (`/git-receive-pack`) ready to unlock mutable and private Git repository hosting once `torrent-core` ships the `Project` record, membership roster, and transition DAG; `license-file.workspace = true` and explicit Cargo `include` / npm `"files"` allowlists.
- **Re-Entry Gate:** Amputate `9` `L3` crates (Phase 4.1) -> `re-baseline` -> `interview` -> `orchestrate-planning` -> `orchestrate`.

#### 6.3.5 `operated-services` (`L4` Protocol-Infrastructure Operated Services)

- **Concept:** Remotely operated, domain-neutral protocol-infrastructure server deployables (`publish = false` workspace containing `services/relayer-base`, `services/relayer-chain-pq`, and generic ciphertext-only `services/seed-host`) shipped as signed binaries and OCI container images.
- **Main Story:** As a network infrastructure operator, I run bounded relayer and ciphertext seed-host services that sponsor valid `SignedIntentProduct` transactions on Stage-1 `Base` or Stage-2 `Chain_PQ` and serve `bytes64` encrypted slices + Option C1 Merkle custody responses without holding decryption keys, marketing web assets, or package-ecosystem dependencies.
- **Core Requirements:**
  - Consume published `chain-foundation` and `torrent-core` crates (plus `TorrentChain`'s `torrentchain-client` and `host-platform`'s `adapter-chain-torrentchain` solely inside `services/relayer-chain-pq`), with **zero** `L3` product edges.
  - Define minimal closed per-service `FamilyCatalog` roots (`RelayerBaseCatalog`, `RelayerPqCatalog`, `SeedHostCatalog`) over `plan-engine` with `publish = false` on all service crates.
  - Enforce zero static website files and zero npm package-closure code in `services/seed-host`, plus versioned HTTP/RPC API groups with deprecation `Warning` headers/metrics and two-release `@vN` / `store_format_version` state persistence.
- **Non-Goals:** Serving static documentation or marketing websites (`chaintorrent-site`); operating domain-specific claim verifiers (`package-claim-verifier` belongs to `chaintorrent-pkg`); publishing library crates to Cargo registries.
- **Deferred Seams to Preserve:** Store-level `store_format_version` + per-record `@vN` two-release write rollout supporting zero-downtime service rollbacks and future offline store compaction.
- **Re-Entry Gate:** Amputate `apps/relayer` -> `services/relayer-base` (Phase 4.2) -> `re-baseline` -> `interview` (covering `relayer-base`, `relayer-chain-pq`, and generic `seed-host`) -> `orchestrate-planning` -> `orchestrate`.

#### 6.3.6 `chaintorrent-site` (`L-WEB` External Website and Browser Wasm Showcase)

- **Concept:** External public documentation, interactive protocol education website (`site` extracted from `apps/seed-host`), and browser WebAssembly showcase (`apps/wasm-demo`, `publish = false`, `"private": true`) operating strictly as an outside consumer of published Cargo registry crates and published crate documentation.
- **Main Story:** As a visitor or prospective integrator exploring ChainTorrent in a browser, I read published documentation and run an interactive `wasm-demo` compiled directly from the published `chain-foundation` and `torrent-core` registry crates.
- **Core Requirements:**
  - Enforce zero workspace `path` dependencies, zero `git` dependencies, and zero `[patch]` sections — `apps/wasm-demo` (`wasm32-unknown-unknown`) builds purely from published registry versions of `chain-foundation` and `torrent-core` using a minimal closed `WasmDemoCatalog: FamilyCatalog`.
  - Pull rendered API documentation from published crate builds (`cargo doc --no-deps --document-private-items`) rather than copying repo-internal research trees, and enforce `publish = false` / `"private": true` so site artifacts never publish to Cargo or npm (`PC-5`).
- **Non-Goals:** Bundling inside `services/seed-host` or `chaintorrentd`; importing `L2` OS host crates or unpublished internal workspace paths; maintaining copied cross-repo research documents.
- **Deferred Seams to Preserve:** Explicit deployment release manifest pinning each deployed site build to exact published `chain-foundation` / `torrent-core` SemVer versions.
- **Re-Entry Gate:** Amputate static `site` and add `apps/wasm-demo` once `L0` + `L1-CT` publish (Phase 4.3) -> `survey` (if static `site` code already exists) -> `interview` -> `orchestrate-planning` -> `orchestrate`.








