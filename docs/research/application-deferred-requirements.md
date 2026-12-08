# ChainTorrent Deferred Layer-3 Application & Vertical Requirements (`[App-PRD]` Preservation Backlog)

Last updated: 2026-12-08 (`Stage 3e` persistent preservation shift complete from [background-concept-audit-scratchpad.md](./background-concept-audit-scratchpad.md), synchronized with [network-deferred-requirements.md](./network-deferred-requirements.md), `Log 20` of [blockchain-research-notebook.md](./blockchain-research-notebook.md), and [blockchain.md](./blockchain.md)).

## Purpose, Architectural Boundary, and Deferral Posture

This persistent document preserves the complete consolidated **Layer-3 Client, Developer Package Toolchain, `AppView` Lens, Geo/Social/Service/Dating Vertical, `PublisherPays` Discovery Marketplace, Civic/Estate/Enterprise Vertical, and Usability/Security Gate** requirements (`UA-01`–`UA-08.3`: `51` atomic unique properties across `8` dependency trees, accounting for `106 / 106` raw Stage 1 Application and cross-layer `SEG` inputs across all `23` documents in `docs/background-concept/`) for future `[App-PRD]` specification and implementation once the Layer-1 Chain protocol ([blockchain.md](./blockchain.md)) and Layer-2 Network overlay ([network-deferred-requirements.md](./network-deferred-requirements.md)) advance sufficiently.

Per ChainTorrent's **Three-Layer Architectural Firewall** (`BS09`, `BS11`, `BS15`–`BS21`, `BS33`–`BS39`, `BX03`, `BX06`–`BX15`) and Stage 3 **Differential-Grain Proximity Methodology**:
- **Implementation Deferral:** Layer-3 client UI frameworks, `AppView` ranking/moderation heuristics, vertical product workflows, user-space contract template packaging, and AI concierge UX details are **deferred** until core Chain and Network layers are built.
- **Zero-Loss Requirement Preservation:** `100%` of the Stage 2 consolidated `UA` specifications, dependency edges, sorting rationales, schema/module names, numeric NFR targets (`< 5 min` bootstrap, `< 1 s` search, `< 1 hr` migration, `10+` languages, `≤ 1 MB RAM` IoT profile), `User Decision` markers, and Stage 1 / `SEG` provenance citations are preserved verbatim below.
- **Verified Non-Blocking Layer-2 & Layer-1 Capability Seams:** During Stage 3 (`BQ14`, `Log 20`), all `8` Application capability trees were checked at coarsest capability grain against [network-deferred-requirements.md](./network-deferred-requirements.md) and [blockchain.md](./blockchain.md), confirming **zero upstream architectural blockers**.

## Stage 3 Coarsest Network-to-Application Capability Verification Matrix (`Trees 1–8`)

| Application Capability Tree (`51` Nodes) | Verified Layer-2 (`UN`) & Transitive Layer-1 (`BS`/`UC`) Support | Non-Blocking Status |
| --- | --- | --- |
| **Tree 1 (`8` nodes: `UA-01`–`UA-01.4`)** — Layered Client Architecture, Sponsored Wallet & TCO/ROI UX, KDF/`IKeyCustodyAdapter`/`CAIP-2`, Multi-Persona & Liveness/ZK SDK, Ephemeral Key Zeroization, `τ_soft` Inventory Cache, Cross-Platform Suite, Localization/Accessibility | Enabled by `UN-05` (`2-of-3` quorum state/event streams for `HARD` outbound zeroization & `τ_soft` caching), `UN-01.4`/`UN-05.2`/`UN-05.2a` (QoS & TCO metrics), `UN-03.3b` (vouching graph), and Layer-1 `BS32`, `BS33`, `BS35`–`BS37`. | **Verified Non-Blocking** (`8 / 8` nodes preserved). |
| **Tree 2 (`6` nodes: `UA-02`–`UA-02.5`)** — Creator Ingestion/Samples, Direct-to-Fan Acquisition/Playback, Live Events, Analytics/Pricing/Migration/First-Finder Claim UX, `WebsitePackage`/`WASM` Web Apps/`/my/*` Vault, `Universal Logic Gate` & Storefront/Escrow Templates | Enabled by `UN-01.1` (manifest/sample CAS), `UN-01.3`/`UN-01.3a` (ordered & live streaming), `UN-05.3` (`blockchain://` + `X-Distributed-Available` + sandboxed `WASM` gateway), and Layer-1 `BS27`, `BS35`, `BS36`, `BS38`. | **Verified Non-Blocking** (`6 / 6` nodes preserved). |
| **Tree 3 (`8` nodes: `UA-03`–`UA-03.7`)** — OSS Package Beachhead & Bridges, `component.*` Lineage/Lockfiles/OSS License Audit, Self-Hosting Dogfooding, CLI/LSP/Docs, Off-Chain CI/Quality Multipliers, Optional Fractal SDK, Optional `OCI` Vertical, AI Dev Tooling | Enabled by `UN-01`/`UN-01.1`/`UN-01.5` (`≥ 100 MB` CAS, sub-manifests, headless self-seeding daemon), `UN-02.3a` (edge/IoT profile), `UN-03.3` (`component.*` `AppView` search), and Layer-1 `BS33`, `BS35`, `BS38`. | **Verified Non-Blocking** (`8 / 8` nodes preserved). |
| **Tree 4 (`6` nodes: `UA-04`–`UA-04.4a`)** — `FeedConfiguration` Lenses, Rich Media & Recursive Threading, Opt-In `Labeler`/Child-Safety/Fact-Check/Takedown Lenses, Multi-Category/WoT Reputation Lenses & Anti-Spam `mtx`, Profile Cards & Multi-Modal E2EE Calls + Context-Gated Safety | Enabled by `UN-03`–`UN-03.3a` (`Merkle-CRDT` gossip, portable profiles, `AppView` `Labeler` & escrow-receipt reputation indexing), `UN-02.4` (multi-modal E2EE mesh streams), `UN-05.1` (autonomous gateway policy), and Layer-1 `BS15`, `BS30`, `BS38`. | **Verified Non-Blocking** (`6 / 6` nodes preserved). |
| **Tree 5 (`7` nodes: `UA-05`–`UA-05.6`)** — Proximity-Blended Feeds, Multi-Location/Geofence Watchlists, Neighborhood/Emergency Spaces, Calendar/RSVP Events, Professional Services Marketplace, 4-Stage Introductions & `PSI` Dating, Personal AI Concierge | Enabled by `UN-04.1`/`UN-04.2` (`Planar Laplace` + `H3` + subgroup-indecipherable `MLS` + PQ-ZKP geo-tags), `UN-04.3` (blinded `PSI`), `UN-02.3b` (ISP-outage emergency mesh relay), `UN-03`/`UN-03.3a`, and Layer-1 `BS18`, `BS21`, `BS34`, `BS38`. | **Verified Non-Blocking** (`7 / 7` nodes preserved). |
| **Tree 6 (`7` nodes: `UA-06`–`UA-06.6`)** — Voluntary `PublisherPays` `ads.*` Discovery Marketplace, Personal Value Calculator, Local Cohort/ZK Matcher & Engagement Verification, Advertiser Bidding/Analytics/`ads.*` Components, `BrandPartnershipEngine`, `"Cross-Zero"` Engine, Concept Testing | Enabled by `UN-01.4` (`PublisherPays` `seeder_rewards` voucher streaming), `UN-03.2` (anonymized-cohort topics), `UN-03.3`/`UN-03.3a` (`ads.*` & reputation indexing), and Layer-1 `BS37` (`PoL` campaign nullifiers & ZK cohort predicates) + `BS38` (bi-directional `Pays`/`Paid` `VoucherChannelEscrow` & `RevenueSplit`). | **Verified Non-Blocking** (`7 / 7` nodes preserved). |
| **Tree 7 (`5` nodes: `UA-07`–`UA-07.4`)** — Human-Capped DAO/Corporate Governance, Public-Sector Registry/Permits, Enterprise B2B/Compliance/APIs, Opt-In Soulbound `CitizenShare` & `BC_user` `CNA` Estate Vertical, V2+ `0x0C` Compute/`VR-AR`/Education/Health/Creative-IP Verticals | Enabled by `UN-01`/`UN-04` (encrypted CAS + private-catalog consumption privacy) and Layer-1 `BS27`/`BS35` (`0x0C` `pqStarkVerify`), `BS36` (public-chain private catalogs), `BS37` (`Alive/NCA/opt-in CNA` + `CitizenShare`/`UnivToken` hooks + $R_{org}$ caps). | **Verified Non-Blocking** (`5 / 5` nodes preserved). |
| **Tree 8 (`4` nodes: `UA-08`–`UA-08.3`)** — Phased Client Release Gate, E2E UI/Simulated-Chain & Load Benchmarks, Client/Custody/Updater Security Audits, Bearer-Ownership Usability & Docs | Aligned cleanly with `UN-05.5` (Layer-2 simulation/security gate) and Layer-1 `BS39` (`UC-08`–`UC-08.4` pre-mainnet verification/audit gates). | **Verified Non-Blocking** (`4 / 4` nodes preserved). |

---

## Consolidated Layer-3 Application Dependency Forest (`UA-01`–`UA-08`, `51` Atomic Unique Properties)

Every child node below explicitly declares its intra-layer (`UA`) and cross-layer (`UC` / `UN`) prerequisites (`Depends on`), states how overlapping raw Stage 1 Application (`Dxx-Ayy`), `SEG-C2A`, and `SEG-N2A` items were sorted and deduplicated into that atomic `[App-PRD]` property (or split across layers into `UC` via `SEG-A2C` and `UN` via `SEG-A2N`), and preserves `100%` of the specification detail, source module/type names, formulas, numeric NFR bounds, section citations, and `User Decision` notes across all `97` Stage 1 `Dxx-Ayy` entries, `5` `SEG-C2A-01`..`05` inflows, and `4` `SEG-N2A-01`..`04` inflows (`106 / 106` inputs).

---

### Tree 1 — Layered Client Architecture, Self-Custodial Key/Persona Management, Ephemeral Key Zeroization, & Multi-Platform Delivery (`8` Nodes)

- **Dependency Topology (`Tree 1`):**
  - `UA-01` [Root: Strictly Layered, Framework-Agnostic Client Architecture & Crash-Consistent Embedded State DB With User Data Erasure (`GDPR`)] *(depends on `UC-01.4`, `UN-01`, `UN-05`)*
    - `UA-01.1` [Frictionless Sponsored Self-Custodial Wallet, Payment, & Seeder/Node Resource-Economics (`TCO`/`ROI`) Dashboard UX] *(also depends on `UC-06`, `UN-01.4`, `UN-05.2`, `UN-05.2a`)*
    - `UA-01.2` [Client CSPRNG/Mnemonic Domain-Separated KDF (`(deployment_id, piece_group)`), `Argon2id`/OS/External-Wallet (`CAIP-2`) Custody (`IKeyCustodyAdapter`), & Multi-Device Recovery UX] *(also depends on `UC-01`, `UC-01.3`, `UC-03`)*
      - `UA-01.2a` [Self-Custodial Multi-Persona Identity Manager UX & Enclave-Free Human-Liveness / ZK Selective-Disclosure Proving SDK] *(also depends on `UC-05`, `UC-05.2`, `UC-05.3`, `UN-03.3b`)*
      - `UA-01.2b` [Lazy On-Demand Piece-Group Key Unwrapping, Ephemeral In-Memory Decryption Lifecycle, & Mandatory Outbound-Transfer Zeroization (`secure_zero`)] *(also depends on `UC-04`, `UN-05`)*
      - `UA-01.2c` [Local Owned-Entitlement Inventory Resolution, Freshness-Bounded (`τ_soft`) Authorization Caching, Offline CAS Continuity, & RPC-Recovery UX] *(also depends on `UA-01.2b`, `UC-04.1`, `UN-05`)*
    - `UA-01.3` [Cross-Platform Client Suite (`Desktop`, `Mobile`, `Browser Extension`, `Router/IoT`) With Cryptographically Verified Installers & Auto-Updater] *(depends on `UA-01.1`, `UA-01.2`)*
      - `UA-01.4` [Emerging-Market Low-Bandwidth / Mobile-First UX, `10+` Language Localization, & Universal Accessibility]

- **`UA-01` [Root] — Strictly Layered, Framework-Agnostic Client Architecture & Crash-Consistent Embedded Local State DB With User-Controlled Data Erasure (`GDPR` Alignment):**
  - *Depends on:* `UC-01.4`, `UN-01`, `UN-05`.
  - *Sorting & deduplication rationale:* Combines `D05-A01`'s layered client module isolation with `D03-A02`'s crash-consistent embedded local database and `D23-A03`'s local right-to-erasure client storage control, keeping private-key persistence strictly isolated in `UA-01.2` (`IKeyCustodyAdapter`).
  - *Full un-summarized specification:*
    - Structure client software into loosely coupled, independently testable layers—primitive cryptography (`CSPRNG`, hashing, AEAD, signatures, KDF) -> isolated chain (`UC-01.4`) and P2P swarm transport (`UN-01`) adapters -> content/workflow domain logic -> framework-agnostic UI presentation (avoiding hardcoded UI framework lock-in `D02-X01`).
    - Persist resumable download/upload slice progress, non-secret wallet/account metadata (delegating private keys strictly to `UA-01.2` secure key custody), local social caches, and client settings inside a crash-consistent embedded local database (`redb`/SQLite), including user-controlled local data erasure supporting `GDPR` right-to-erasure alignment alongside zero on-chain PII (`BS09`).
  - *Stage 1 & `SEG` provenance:* `D03-A02` (`[0.4]`, `Phase 1`), `D05-A01` (`Guiding Architectural Principles`, `Core System Modules`), `D23-A03` (`§4 Regulatory and Legal`).

- **`UA-01.1` — Frictionless Sponsored Self-Custodial Wallet, Payment, & Seeder/Node Resource-Economics (`TCO`/`ROI`) Dashboard UX:**
  - *Depends on:* `UA-01`, `UC-06`, `UN-01.4`, `UN-05.2`, `UN-05.2a`.
  - *Sorting & deduplication rationale:* Deduplicates all overlapping wallet/payment UX, node/seeding monitor, `"set-and-forget"` resource-budget settings, and honest TCO/ROI earnings dashboard items across `D02-A04`, `D03-A04`, `D05-A03`, `D09-A02`, `D20-A03`, `D22-A03`, `D23-A01`, and `SEG-N2A-04` (routing `SEG-N2A-04`'s anonymized-cohort offer-matching UI slice to `UA-06.2` and creator pricing analytics to `UA-02.3`).
  - *Full un-summarized specification:*
    - Deliver low-friction sponsored and self-custodial wallet onboarding, balance/history/purchase tracking, transaction-signing prompts, and payment/microtransaction management UX (`LC07`) so non-technical users never manually manage raw keys, gas coins, or voucher mechanics.
    - Expose unified Network/Download/Seeding Status Monitor and `"set-and-forget"` Settings views controlling `UN-05.2` opt-in personal/mobile seeding budgets (`storage %`, `idle vs. active upload/peak-hour bandwidth %`, CPU/compute, battery thresholds, monthly `ISP data cap`, geo/QoS range, personal content-policy filters, `auto-optimize`, and `auto-reinvest` toggles).
    - Present live node health, locally seeded packages, connected swarm peers, `UN-01.4` per-chunk QoS delivery logs, multi-stream personal earnings charts, and honest `UN-05.2a` electricity/bandwidth/hardware-wear Total Cost of Ownership (`TCO`) vs. seeding-revenue `ROI` estimators.
  - *Stage 1 & `SEG` provenance:* `D02-A04` (`Guiding Principles`, `Phase 3`), `D03-A04` (`[0.2]`, `Phase 2`, `Phase 3`; `User Decision`), `D05-A03` (`Frontend`), `D09-A02` (`Steps 4.1, 4.2`, `Success Metrics`), `D20-A03` (`Turns 7, 10`), `D22-A03` (`§8.3`, `§8.7`, `§11.4`), `D23-A01` (`§3`, `§4 Adoption — User Onboarding`), `SEG-N2A-04` (from `D20-N03`, `D22-N02`, `D22-N04`, `D23-N02`).

- **`UA-01.2` — Client CSPRNG/Mnemonic Domain-Separated KDF Hierarchy (`(deployment_id, piece_group)`), `Argon2id` / OS / External-Wallet (`CAIP-2`) Custody (`IKeyCustodyAdapter`), & Multi-Device Recovery UX:**
  - *Depends on:* `UA-01`, `UC-01`, `UC-01.3`, `UC-01.4`, `UC-03`.
  - *Sorting & deduplication rationale:* Unifies all client seed generation, domain-separated KDF hierarchy, local/`Argon2id`/OS/external-wallet custody, and multi-device rotation/revocation/recovery UX items (`D03-A03`, `D05-A02`, `D15-A01`, `D15-A02`, `D17-A04`, `D20-A04`, `SEG-C2A-02`), while folding the `IChainForms` `CAIP-2` external-wallet signing boundary into `UC-01.4` (`SEG-A2C-02`) and the on-chain `(deployment_id, piece_group)` parameter-set commitment into `UC-03` (`SEG-A2C-03`).
  - *Full un-summarized specification:*
    - Generate high-entropy CSPRNG mnemonics/master seeds (never storing raw `BIP-39` mnemonics on disk) and execute deterministic domain-separated master-to-derived KDF hierarchies (`IKdfAdapter` / `KMAC256`) deriving root identity secrets, purpose-scoped blockchain signing keypairs, consumer direct-delivery (`T1`) communication keypairs, and explicit-publisher deployment/content secrets incorporating `(deployment_id, piece_group)` nonce-safety layers ([cryptography.md](./cryptography.md)).
    - Delegate private-key persistence exclusively to OS keystores, `Argon2id`-protected password-encrypted local vaults (enforcing constant-time operations and thread-safe key storage), optional user hardware wallets, or external/browser-extension signers (`IKeyCustodyAdapter` / `CAIP-2` `chainpq:<chain_id>` and Stage-1 `EIP-1193`/`EIP-712`, `BS32`, with zero mandatory TEE enclaves `P09`).
    - Provide user-accessible seed/PKI backup and recovery workflows plus multi-device authorization (`authorized_devices`), key rotation, and compromised-key revocation UX paired with `UC-01.3`.
  - *Stage 1 & `SEG` provenance:* `D03-A03` (`[0.2]`, `Phase 3`; `User Decision`), `D05-A02` (`storage-layer`, `Frontend`, `Interconnections` Steps 4 & 6), `D15-A01` (`§2`), `D15-A02` (`§4.1`, `§6`, `§7`), `D17-A04` (`AccessControlSystem`), `D20-A04` (`Turns 2, 3`), `SEG-C2A-02` (from `D03-C04`, `D03-C05`, `D03-C07`, `D20-C03`).

- **`UA-01.2a` — Self-Custodial Multi-Persona Identity Manager UX & Enclave-Free Human-Liveness / ZK Selective-Disclosure Proving SDK:**
  - *Depends on:* `UA-01.2`, `UC-05`, `UC-05.2`, `UC-05.3`, `UN-03.3b`.
  - *Sorting & deduplication rationale:* Consolidates multi-persona wallet isolation (`D07-A01`, `D18-A01`, `D19-A01`), enclave-free anti-AI human-liveness ceremonies (`D14-A03`, `D17-A04`, `SEG-C2A-04`), and the embeddable cross-ecosystem `PoL` & selective-disclosure SDK (`D14-A01`).
  - *Full un-summarized specification:*
    - Provide a self-custodial persona-management UI isolating distinct, externally unlinkable `work`, `social`, `developer`, and `financial` personas and ephemeral keys under one root seed via `UC-05.2` post-quantum nullifiers (zero `Glass Wallet` unmasking backdoor `D07-X02`/`D18-X02`, `BX15`).
    - Deliver enclave-free (`P09`), biometric-key-free (`BX07`) off-chain cognitive/behavioral and `UN-03.3b` community-vouching human-liveness verification ceremonies resistant to generative AI automation, paired with an embeddable cross-ecosystem `PoL` and post-quantum ZK selective-disclosure (`UC-05.3`) on-device proving/verification SDK and API for ChainTorrent clients, external Web2/Web3 platforms, enterprises (`HR`, `fintech`, `education`), and `NGO`s.
  - *Stage 1 & `SEG` provenance:* `D07-A01` (`§2.1`, `§6.4`), `D14-A01` (`Core Insight`, `Rational Economic Model`, `Complementarity`, `Strategic Design §1`; `User Decision`), `D14-A03` (`Strategic Design §3, §4`), `D17-A04` (`Three Pillars of Proof of Life`), `D18-A01` (`§2.1`; `User Decision`), `D19-A01` (`§2.2`, `§5.1`, `§9`), `SEG-C2A-04` (from `D14-C01`, `D17-C01`, `D18-C02`).

- **`UA-01.2b` — Lazy On-Demand Piece-Group Key Unwrapping, Ephemeral In-Memory Decryption Lifecycle, & Mandatory Outbound-Transfer Zeroization (`secure_zero`):**
  - *Depends on:* `UA-01.2`, `UC-04`, `UN-05`.
  - *Sorting & deduplication rationale:* Merges `D15-A03`, `D16-A01`, `D20-A04` (prompt zeroization slice), and `SEG-C2A-02` (outbound-transfer zeroization slice) into the single client ephemeral decrypted-key lifecycle and `Transfer Exclusivity` zeroization rule.
  - *Full un-summarized specification:*
    - Never persist unwrapped symmetric content/piece-group keys or decrypted credentials to long-term client disk storage (persisting only encrypted `T3` transfer-witness envelopes `E_n`); unwrap and derive piece-group decryption keys lazily on demand in memory only when content access is requested.
    - Promptly zeroize (`secure_zero`) all in-memory decrypted credentials and derived piece-group cipher state upon session/interval end or immediately upon observing a `HARD`-finalized outbound `Entitlement` transfer (`UN-05` / `BS30`), enforcing the client half of the **Transfer Exclusivity Invariant** alongside `UC-04`.
  - *Stage 1 & `SEG` provenance:* `D15-A03` (`§1`, `§4`, `§6`, `§7`), `D16-A01` (`§1.1`, `§3`, `§4.4`, `§6.3`, `§7.2`), `D20-A04` (`Turns 2, 3`), `SEG-C2A-02` (from `D03-C05`, `D06-C03`).

- **`UA-01.2c` — Local Owned-Entitlement Inventory Resolution, Freshness-Bounded (`τ_soft`) Authorization Caching, Offline CAS Continuity, & RPC-Recovery UX:**
  - *Depends on:* `UA-01.2`, `UA-01.2b`, `UC-03`, `UC-04.1`, `UN-05`.
  - *Sorting & deduplication rationale:* Combines local `tokenId` inventory caching (`D05-A02`, `D15-A02`), outbound-transfer cache invalidation (`SEG-C2A-02`), and `τ_soft`-bounded offline/connectivity-recovery UX (`D16-A02`), while folding the on-chain commitment of `τ_soft` inside `parameter_set_digest_64B` into `UC-03` and `UC-04.1` (`SEG-A2C-03`).
  - *Full un-summarized specification:*
    - Locally cache Content Registry metadata and owned `tokenId` inventories to resolve candidate `tokenId`s for a requested `content_id` / `asset_root_64B` rapidly prior to `UC-04.1` `evaluateAuthorizationBatch` `2-of-3` quorum checks (`UN-05`).
    - Bound cached ownership authorization strictly within the deployment's declared freshness bound `τ_soft` (`UC-03`) with immediate cache invalidation upon outbound transfer (permitting new capsule unwrapping within `τ_soft` plus unrestricted offline use of already-decrypted local CAS plaintext), report clear ownership-verification errors, and recover seamlessly from temporary RPC connectivity loss.
  - *Stage 1 & `SEG` provenance:* `D05-A02` (`storage-layer`, `Frontend`, `Interconnections` Steps 4 & 6), `D15-A02` (`§4.1`, `§6`, `§7`), `D16-A02` (`§1.2`, `§6.2`, `§7.2`, `§7.3`; `User Decision`), `SEG-C2A-02` (from `D03-C05`, `D06-C03`).

- **`UA-01.3` — Cross-Platform Client Suite (`Desktop`, `Mobile`, `Browser Extension`, `Router/IoT`) With Cryptographically Verified Installers & Auto-Updater:**
  - *Depends on:* `UA-01`, `UA-01.1`, `UA-01.2`.
  - *Sorting & deduplication rationale:* Combines the cross-platform client shell, core GUI view inventory, and signed installer / auto-updater requirements across `D02-A05`, `D03-A04`, `D05-A03`, and `D20-A05`.
  - *Full un-summarized specification:*
    - Deliver cross-platform client targets across desktop (`Windows`, `macOS`, `Linux`), mobile, browser extensions, and optional home-router/IoT management profiles exposing Content Feed/Browser, Media Player/Viewer, Wallet, Creator Upload/Management, Download/Seeding Status Monitor, Settings, and Social views, packaged exclusively via cryptographically signed, integrity-verified installers and secure auto-updaters.
  - *Stage 1 & `SEG` provenance:* `D02-A05` (`Phases 3, 4`; `User Decision`), `D03-A04` (`[0.2]`, `Phase 2`, `Phase 3`; `User Decision`), `D05-A03` (`Frontend`), `D20-A05` (`Turns 1, 9`).

- **`UA-01.4` — Emerging-Market Low-Bandwidth / Mobile-First UX, `10+` Language Localization, & Universal Accessibility:**
  - *Depends on:* `UA-01.3`.
  - *Sorting & deduplication rationale:* Merges `D08-A07`'s `10+` language internationalization and accessible developer UI requirements with `D22-A04`'s emerging-market low-bandwidth/mobile-first, translation, and universal accessibility requirements (keeping child-safety filter lenses in `UA-04.2`).
  - *Full un-summarized specification:*
    - Optimize consumer and developer interfaces for low-bandwidth networks and mobile-first emerging markets, multi-language localization and translation (`10+` languages), and universal accessibility across ability levels, assistive technologies, and elderly users.
  - *Stage 1 & `SEG` provenance:* `D08-A07` (`Milestones 3.4, 3.5`, `Future Evolution`), `D22-A04` (`§10.3`, `§13.1`, `§13.3`).

---

### Tree 2 — Creator Content Preparation, Direct-to-Fan Acquisition & Streaming Playback, Live Events, Distributed Websites (`WebsitePackage`), & Policy/Escrow Templates (`6` Nodes)

- **Dependency Topology (`Tree 2`):**
  - `UA-02` [Root: Creator Ingestion, Deterministic Encryption (`CT-MERKLE-512-4K-V1`), Pre-Purchase Sample Packaging, & `Hash-Card` Publication Pipeline] *(depends on `UA-01`, `UA-01.2`, `UC-03`, `UN-01`, `UN-01.1`)*
    - `UA-02.1` [End-to-End Consumer Discovery, Direct-to-Fan `T1`–`T3` Acquisition/Resale, Pre-Use Hash Verification, & Progressive Local Decryption/Playback] *(also depends on `UA-01.2b`, `UA-01.2c`, `UC-04`, `UN-01.3`)*
      - `UA-02.2` [Near-Real-Time Live Broadcast Packaging & Time-Boxed Event Playback Workflows] *(also depends on `UC-03.4`, `UC-04.4`, `UN-01.3a`)*
      - `UA-02.3` [Creator Demand/Revenue Analytics, ML-Assisted Pricing Optimizer, & Legacy Web2 Platform Migration / First-Finder Claim Importers] *(also depends on `UC-03.3`, `UC-04.3`, `UC-06.3`)*
      - `UA-02.4` [Distributed Website & Sandboxed `WASM` Web-App Bundler (`WebsitePackage`), Browser Upgrade UX, Paid-Checkout Redirect, & `/my/*` Personal Vault Workflows] *(also depends on `UN-05.3`)*
    - `UA-02.5` [Composable User-Space Authorization Policy-Gate (`Universal Logic Gate`) & Storefront/Milestone Escrow Contract Template Library] *(depends on `UA-01`, `UC-02.3`, `UC-06.3`)*

- **`UA-02` [Root] — Creator Ingestion, Deterministic Encryption (`CT-MERKLE-512-4K-V1`), Pre-Purchase Sample Packaging, & `Hash-Card` Publication Pipeline:**
  - *Depends on:* `UA-01`, `UA-01.2`, `UC-03`, `UN-01`, `UN-01.1`.
  - *Sorting & deduplication rationale:* Unifies all creator ingestion, chunking, slice encryption, Merkle-root construction, pre-purchase sample generation, and on-chain/off-chain metadata split workflows (`D02-A01`, `D03-A01`, `D03-A04`, `D05-A03`, `D16-A03` pipeline slice, `D20-A01` preview slice).
  - *Full un-summarized specification:*
    - Provide an end-to-end creator ingestion and upload pipeline executing deterministic `4 KiB`-leaf chunking, authenticated/nonce-isolated symmetric chunk encryption (`AES-256-CTR` + header-sidecar wrapped piece-group keys), `CT-MERKLE-512-4K-V1` 512-bit Merkle tree construction, and pre-purchase evaluation sample packaging (video snippets, software/game demos, compressed image previews, and text excerpts stored off-chain in `UN-01.1` swarm CAS).
    - Automatically split canonical creator-signed metadata into compact on-chain `UC-03` `Hash-Card` anchors versus off-chain `UN-01.1` slice manifests and publish the signed anchor and initial swarm seed.
  - *Stage 1 & `SEG` provenance:* `D02-A01` (`Phase 1`), `D03-A01` (`[0.2]`, `Phase 1`), `D03-A04` (`[0.2]`, `Phase 3`; `User Decision`), `D05-A03` (`Frontend`), `D16-A03` (`§2`, `§4.1`, `§4.2`), `D20-A01` (`Turns 1, 7`).

- **`UA-02.1` — End-to-End Consumer Discovery, Direct-to-Fan `T1`–`T3` Acquisition/Resale, Pre-Use Hash Verification, & Progressive Local Decryption/Playback:**
  - *Depends on:* `UA-02`, `UA-01.2b`, `UA-01.2c`, `UC-04`, `UN-01.3`.
  - *Sorting & deduplication rationale:* Deduplicates consumer discovery, direct-to-fan zero-30%-cut media/OSS acquisition, secondary bearer resale, pre-use artifact hash verification, and progressive local decrypted playback/reassembly across `D02-A02`, `D03-A04`, `D05-A03`, `D07-A04`, `D11-A01`, and `D18-A03`.
  - *Full un-summarized specification:*
    - Enable consumers and developers to discover recent on-chain `Hash-Card` anchors and indexed catalog items, evaluate pre-purchase samples, and execute disintermediated direct-to-fan primary purchases, `$0.00` grants, sustainable open-source paid version-update upgrades, or secondary bearer `Entitlement` resales (`T1`–`T4` with zero `30%` platform intermediary cut, non-revocable version ownership, optional `UA-07.3` heir estate succession, and rare-package preservation).
    - Stream encrypted pieces from `UN-01.3` P2P seeders, cryptographically verify every chunk/build artifact hash against the on-chain `asset_root_64B` before use, decrypt locally in ephemeral memory (`UA-01.2b`), and play media progressively or reassemble files/packages.
  - *Stage 1 & `SEG` provenance:* `D02-A02` (`Phase 1`), `D03-A04` (`[0.2]`, `Phase 2`, `Phase 3`; `User Decision`), `D05-A03` (`Frontend`), `D07-A04` (`§6.1`), `D11-A01` (`Key Features §1`, `Blueprint §1–§2`), `D18-A03` (`§6.1`, `§6.3`, `§8`).

- **`UA-02.2` — Near-Real-Time Live Broadcast Packaging & Time-Boxed Event Playback Workflows:**
  - *Depends on:* `UA-02.1`, `UC-03.4`, `UC-04.4`, `UN-01.3a`.
  - *Sorting & deduplication rationale:* Isolates `D04-A01` as the Layer-3 live-broadcast and timed-screening workflow consuming `UC-03.4` rolling stream anchors, `UC-04.4` `TimeLimited` entitlements, and `UN-01.3a` million-viewer P2P fanout.
  - *Full un-summarized specification:*
    - Provide creator live-stream broadcast packaging and low-latency consumer live-video and time-boxed event (`TimeLimited`) playback workflows without per-slice authorization stalls.
  - *Stage 1 & `SEG` provenance:* `D04-A01` (`Initial Design & Challenge`, `Conclusion`; `User Decision`).

- **`UA-02.3` — Creator Demand/Revenue Analytics, ML-Assisted Pricing Optimizer, & Legacy Web2 Platform Migration / First-Finder Claim Importers:**
  - *Depends on:* `UA-02`, `UA-02.1`, `UC-03.3`, `UC-04.3`, `UC-06.3`.
  - *Sorting & deduplication rationale:* Combines creator demand/revenue analytics (`D20-A03`), AI/ML creator pricing optimization (`D22-A03`), and automated Web2 creator migration + First-Finder claim onboarding workflows (`D01-A12` migration slice, `D22-A02` migration slice, `D23-A02` creator migration slice).
  - *Full un-summarized specification:*
    - Provide transparent creator sales, demand, and multi-party revenue-breakdown analytics alongside client-side ML-assisted creator pricing recommendations (`MaximizeRevenue`, `MaximizeReach`, `BuildCommunity`, `CompeteWithMarket`, price-elasticity estimation, and real-time adjustment guidance across `UC-04.3`–`UC-04.5` models).
    - Deliver automated creator content, audience, and analytics migration importers from legacy Web2 platforms paired with guided `UC-03.3` First-Finder unclaimed-escrow creator claim workflows to overcome cold-start friction.
  - *Stage 1 & `SEG` provenance:* `D01-A12` (`Phase 6`), `D20-A03` (`Turns 7, 10`), `D22-A02` (`§12.1`, `§12.3`), `D22-A03` (`§6.7`, `§11.4`), `D23-A02` (`§3`, `§4 Adoption`, `§5`).

- **`UA-02.4` — Distributed Website & Sandboxed `WASM` Web-App Bundler (`WebsitePackage`), Browser Upgrade UX, Paid-Checkout Redirect, & `/my/*` Personal Vault Workflows:**
  - *Depends on:* `UA-02`, `UA-02.1`, `UN-05.3`.
  - *Sorting & deduplication rationale:* Unifies `WebsitePackage` / `DistributedWebApp` crawling and bundling, browser progressive-enhancement UI banners/widgets, paid `blockchain://` checkout redirects, and `/my/*` vault application workflows (`D17-A03` browser slice, `D20-A02`, `D21-A02` Web2 bridge slice, `D22-A02`, `D23-A02`, `SEG-N2A-01`), while folding the Layer-2 `X-Distributed-Available` daemon HTTP gateway upgrade-discovery handshake into `UN-05.3` (`SEG-A2N-02`).
  - *Full un-summarized specification:*
    - Provide automated crawler/bundler tooling packaging traditional static websites (`HTML/CSS/JS/media`), dependency graphs, and sandboxed user-space `WASM` dynamic web applications into versioned, censorship-resistant `WebsitePackage` / `DistributedWebApp` artifacts hosted through the `UN-05.3` local daemon gateway.
    - Pair browser access with optional progressive-enhancement extension upgrade banners (`DistributedWebEnhancer` consuming `UN-05.3` `X-Distributed-Available`), embedded P2P/creator-support widgets, low-friction local browser entitlement-checkout redirect UX when an unauthorized paid `blockchain://` asset is requested, and authenticated `/my/*` encrypted personal user-data vault application workflows.
  - *Stage 1 & `SEG` provenance:* `D17-A03` (`Months 4–6`), `D20-A02` (`Turn 9` `WebsitePackage`, `DistributedWebApp`; `User Decision`), `D21-A02` (`§7`, `§8`), `D22-A02` (`§7.3`, `§7.5`, `§12.1`, `§12.3`), `D23-A02` (`§3`, `§4 Adoption`, `§5`), `SEG-N2A-01` (from `D20-N02`, `D22-N03`, `D23-N02`).

- **`UA-02.5` — Composable User-Space Authorization Policy-Gate (`Universal Logic Gate`) & Storefront/Milestone Escrow Contract Template Library:**
  - *Depends on:* `UA-01`, `UC-02.3`, `UC-06.3`.
  - *Sorting & deduplication rationale:* Merges `D07-A02`, `D18-A01` (policy-gate half), and `D19-A01` (`ULG` threshold component half) with `SEG-C2A-01`'s reusable `SmartContractGenerator` storefront (`Auction`, `PayWhatYouWant`, time-decaying pricing) and milestone/bonus escrow templates (linking specialized service-arbitration, brand-sponsorship, and verifiable-compute templates in `UA-05.4`, `UA-06.4`, and `UA-07.4`).
  - *Full un-summarized specification:*
    - Deliver a formally verifiable, reusable user-space `QRVM`/`WASM` authorization and threshold-decision component library (`Universal Logic Gate` `ULG`: `E(Actors, State, Threshold) -> Delta`) unifying multi-party vote, timelock, estate-trigger, and entitlement-predicate gates across user-space applications without holding decryption secrets or admitting any persona-unmasking gate (`D07-X02`, `D18-X02`, `BX15`).
    - Pair `ULG` with client/contract `SmartContractGenerator` storefront templates for creator `Auction`, `PayWhatYouWant` patron, time-decaying early-access, and multi-party milestone/performance-bonus escrows atop `UC-02.3` and `UC-06.3`.
  - *Stage 1 & `SEG` provenance:* `D07-A02` (`§3.1`, `§7 Phase 2`; `User Decision`), `D18-A01` (`§3.1`; `User Decision`), `D19-A01` (`§2.3`, `§5.1`, `§9`), `SEG-C2A-01` (from `D01-C06`, `D10-C01`, `D20-C02`, `D22-C02`).

---

### Tree 3 — Open-Source Software Package Beachhead, Developer CLI/LSP Toolchain, Off-Chain CI/Quality Scoring, & Optional Fractal SDK (`8` Nodes)

- **Dependency Topology (`Tree 3`):**
  - `UA-03` [Root: Open-Source Package-Manager Beachhead, Bidirectional Ecosystem Bridges (`npm`, `Cargo`, `PyPI`, `Maven`, `RubyGems`), & `< 1 Hour` Project Migration] *(depends on `UA-01`, `UA-02`, `UA-02.1`, `UC-03.1`)*
    - `UA-03.1` [`component.*` Sub-Manifest Lineage Tooling, Local SemVer/Diamond Conflict Resolution, Deterministic Lockfiles, & Transitive OSS License Auditing] *(also depends on `UC-03.1a`)*
    - `UA-03.2` [Self-Hosting ("Dogfooding") Monorepo Auto-Discovery, Git Release Packaging, `< 5 Minute` Developer Node Bootstrap, & `< 1 Second` Browser/Installer UI] *(also depends on `UN-01.5`, `UN-03.3`)*
    - `UA-03.3` [Component CLI (`create`/`publish`/`install`), `< 5 Min` Scaffolding, Multi-IDE LSP (`VS Code`, `IntelliJ`, `Vim`), Cross-Language Bindings, & Interactive Docs] *(depends on `UA-03.1`)*
    - `UA-03.4` [Off-Chain Distributed CI, Vulnerability/Benchmark/Doc Quality Scoring, Market Multipliers, & Sponsor/Grant-Funded Developer Campaigns] *(depends on `UA-03.1`, `UC-03.2`, `UN-03.3`)*
    - `UA-03.5` [Optional User-Space Fractal Self-Managing & Observability Component SDK (`Interface -> Adapter -> Concrete`) + `≤ 1 MB RAM` Embedded/IoT Profile] *(depends on `UA-03.1`, `UN-02.3a`)*
    - `UA-03.6` [Optional V2+ Verified `OCI` / Container Image Artifact Distribution & Registry-Protocol Compatibility Vertical] *(depends on `UA-03`)*
    - `UA-03.7` [AI-Assisted Semantic Component Discovery, Interface-Contract Code/Test Generation, & Predictive Maintenance Analytics] *(depends on `UA-03.1`, `UA-03.3`)*

- **`UA-03` [Root] — Open-Source Package-Manager Beachhead, Bidirectional Ecosystem Bridges (`npm`, `Cargo`, `PyPI`, `Maven`, `RubyGems`), & `< 1 Hour` Project Migration Tooling:**
  - *Depends on:* `UA-01`, `UA-02`, `UA-02.1`, `UC-03.1`.
  - *Sorting & deduplication rationale:* Combines `D08-A01`, `D12-A01` (legacy registry import & familiar CLI half), `D21-A02` (OSS package beachhead half), and `D23-A02` (beachhead cold-start rollout slice) as the foundational developer-adoption wedge.
  - *Full un-summarized specification:*
    - Anchor initial network adoption in an open-source software package-manager beachhead (`npm` beachhead expanding across `Cargo`, `PyPI`, `Maven`, and `RubyGems`) with familiar developer CLI ergonomics, bidirectional legacy registry compatibility bridges, and automated `< 1 hour` project migration tooling introducing zero breaking changes to existing build workflows.
  - *Stage 1 & `SEG` provenance:* `D08-A01` (`Milestone 2.4`), `D12-A01` (`Practical Developer Experience`), `D21-A02` (`§5.1`, `§7`, `§8`), `D23-A02` (`§3`, `§4 Adoption`, `§5`).

- **`UA-03.1` — `component.*` Sub-Manifest Lineage Tooling, Local SemVer/Diamond-Dependency Conflict Resolution, Deterministic Lockfiles, & Transitive OSS License-Policy Auditing:**
  - *Depends on:* `UA-03`, `UC-03.1`, `UC-03.1a`, `UN-01.1`.
  - *Sorting & deduplication rationale:* Merges `D08-A02`, `D12-A01` (cryptographic dependency resolution & transitive license auditing half), and `SEG-C2A-03` (`component.*` sub-manifest lineage & CLI/CI OSS license auditing).
  - *Full un-summarized specification:*
    - Construct and verify `component.*` sub-manifests (`interface`, `implementation`, `test_suite`, `documentation`, `coverage` artifact digests and branching `Interface v1 -> Implementation A / B -> Patch B.1` lineages paired with `UC-03.1` and `UN-01.1`).
    - Execute semantic-version compatibility checking, diamond-dependency conflict detection/resolution, version-migration assistance, deterministic hash-pinned reproducible lockfile generation, and automated open-source/commercial license-policy compatibility auditing (e.g., `MIT`/`Apache`/`GPL`/commercial conflict checks) across the entire transitive `dependency_hashes[]` DAG locally in CLI/CI before build or publication.
  - *Stage 1 & `SEG` provenance:* `D08-A02` (`Smart Contract Enforcement`, `Milestone 1.2`; `User Decision`), `D12-A01` (`Cryptographic Dependency Management`), `SEG-C2A-03` (from `D08-C01`, `D11-C01`, `D12-C02`).

- **`UA-03.2` — Self-Hosting ("Dogfooding") Monorepo Auto-Discovery, Git Release Packaging, `< 5 Minute` Developer Node Bootstrap, & `< 1 Second` Component Browser/Installer UI:**
  - *Depends on:* `UA-03`, `UN-01.5`, `UN-03.3`.
  - *Sorting & deduplication rationale:* Combines `D09-A01`, `D09-A02` (`< 1 second` component browser/installer half), `D11-A01` (UI component discovery toolchain slice), and `D17-A02` (self-hosting codebase, git release auto-packaging, developer onboarding, & component marketplace slice).
  - *Full un-summarized specification:*
    - Self-host ("dogfood") ChainTorrent's own codebase and developer tools on the network: provide tooling that scans monorepo package manifests (`Cargo.toml`, `package.json`), integrates with `git` release workflows to automatically package, `Hash-Card`-register, and seed published code versions, and bootstraps a participating developer node in `< 5 minutes`.
    - Expose a developer component marketplace and UI discovery/integration browser delivering `< 1 second` indexed component search (`UN-03.3`) with on-chain hash verification and one-click installation.
  - *Stage 1 & `SEG` provenance:* `D09-A01` (`Overview`, `Steps 2.1, 2.2, 5.1`, `Success Metrics`), `D09-A02` (`Steps 4.1, 4.2`, `Success Metrics`), `D11-A01` (`Key Features §1–§2`, `Blueprint §1–§2`), `D17-A02` (`Core Concepts`, `Self-Bootstrapping Developer Network`, `Months 7–9`).

- **`UA-03.3` — Component CLI (`create`/`publish`/`install`), `< 5 Min` Scaffolding, Multi-IDE LSP Extensions (`VS Code`, `IntelliJ`, `Vim`), Cross-Language Bindings, & Auto-Generated Interactive Docs:**
  - *Depends on:* `UA-03`, `UA-03.1`.
  - *Sorting & deduplication rationale:* Combines `D08-A03`, `D08-A05`, and `D17-A02`'s IDE/code-review/QA integration slice into the developer authoring and multi-language tooling node.
  - *Full un-summarized specification:*
    - Deliver a component CLI (`create`/`publish`/`install`), `< 5 minute` component scaffolding templates, LSP-backed IDE extensions (`VS Code`, `IntelliJ`, `Vim`) with AST refactoring, code-review/QA tooling integration, and live dependency visualization, and cross-language serialization/bindings across major programming languages and platforms.
    - Auto-generate API references, tutorials, and validated interactive usage examples directly from formal component interface specifications and code annotations.
  - *Stage 1 & `SEG` provenance:* `D08-A03` (`Milestones 1.5, 2.1, 4.1`), `D08-A05` (`Development Workflow Integration`, `Milestones 1.5, 2.3`), `D17-A02` (`Months 7–9`).

- **`UA-03.4` — Off-Chain Distributed CI, Vulnerability/Benchmark/Doc Quality Scoring, Quality-Aligned Market Multipliers, & Sponsor/Grant-Funded Developer Campaigns:**
  - *Depends on:* `UA-03.1`, `UC-03.2`, `UN-03.3`.
  - *Sorting & deduplication rationale:* Merges `D08-A04`'s off-chain CI, quality scoring, and market multipliers with `D09-A04`'s sponsor/grant-funded developer referral and quality campaigns (strictly excluding in-validator builds `D08-X02` and protocol-minted quality/referral inflation `D09-X04`).
  - *Full un-summarized specification:*
    - Run automated test execution, coverage measurement, static vulnerability scanning, performance regression benchmarking, documentation-completeness scoring, and community peer review in off-chain CI/`AppView` services (`UN-03.3`, anchoring signed/ZK high-stakes attestations on-chain via `UC-03.2`), feeding transparent quality scores, optional market/subscription reward multipliers, and optional sponsor-, campaign-, or ecosystem-grant-funded developer referral and high-quality contribution incentives.
  - *Stage 1 & `SEG` provenance:* `D08-A04` (`Economic Model`, `Milestones 2.2, 2.3, 2.5, 3.2`; `User Decision`), `D09-A04` (`Step 5.2`; `User Decision`).

- **`UA-03.5` — Optional User-Space Fractal Self-Managing & Observability Component SDK (`Interface -> Adapter -> Concrete`) + `≤ 1 MB RAM` Embedded/IoT Runtime Profile:**
  - *Depends on:* `UA-03.1`, `UN-02.3a`.
  - *Sorting & deduplication rationale:* Deduplicates the three optional Fractal Component SDK items across `D08-A06`, `D11-A01`, and `D12-A02`.
  - *Full un-summarized specification:*
    - Offer an optional user-space Fractal Component SDK (never forced onto arbitrary catalog packages) standardizing `Interface -> Adapter -> Concrete` observable-channel boundaries, lifecycle `init`/`shutdown`, typed pub/sub event-bus routing, structured logging, metrics, distributed tracing, health checks/diagnostics, circuit breakers, exponential-backoff retries, graceful degradation, error boundaries, and safe concurrency/resource pooling, alongside a minimal runtime profile targeting `≤ 1 MB RAM` embedded/IoT devices (`UN-02.3a`).
  - *Stage 1 & `SEG` provenance:* `D08-A06` (`Core Architecture`, `Milestone 4.3`; `User Decision`), `D11-A01` (`Whitepaper §6`, `Blueprint §1–§2`), `D12-A02` (`Identified Missing Elements`).

- **`UA-03.6` — Optional V2+ Verified `OCI` / Container Image Artifact Distribution & Registry-Protocol Compatibility Vertical:**
  - *Depends on:* `UA-03`.
  - *Sorting & deduplication rationale:* Combines `D09-A03` and `D17-A03`'s `OCI`/Docker container-registry compatibility slice without requiring Docker as a daemon dependency (`D09-X02`).
  - *Full un-summarized specification:*
    - Support cryptographically verified `OCI` / container images and optional Docker/`OCI` container-registry protocol compatibility for development tools as an optional V2+ publishable and distributable artifact vertical alongside native `npm`/`Cargo` package archives without requiring Docker as a ChainTorrent daemon runtime dependency.
  - *Stage 1 & `SEG` provenance:* `D09-A03` (`Steps 3.1, 3.2`; `User Decision`), `D17-A03` (`Container-Based Content Distribution`; `User Decision`).

- **`UA-03.7` — AI-Assisted Semantic Component Discovery, Interface-Contract Code/Test Generation, & Predictive Maintenance Analytics:**
  - *Depends on:* `UA-03.1`, `UA-03.3`.
  - *Sorting & deduplication rationale:* Captures `D08-A08` as an optional AI-assisted developer tooling child of `UA-03.1`/`UA-03.3`.
  - *Full un-summarized specification:*
    - Integrate optional AI-assisted semantic component search and recommendation, scaffold and test-suite generation against formal `UC-03.1` interface contracts, and predictive component quality and maintenance analytics.
  - *Stage 1 & `SEG` provenance:* `D08-A08` (`Milestone 4.2`, `Future Evolution`).

---

### Tree 4 — Universal Cross-Format `AppView` Lenses (`FeedConfiguration`), Rich Media & Threading, Opt-In `Labeler` Moderation, Reputation Lenses, & E2EE Communication Safety (`6` Nodes)

- **Dependency Topology (`Tree 4`):**
  - `UA-04` [Root: Open Developer-Extensible `FeedConfiguration` Lenses, Intuitive Presets, Intent-Aware Universal Search, & Unified Cross-Lens Creator Profile/Inbox] *(depends on `UA-01`, `UA-02.1`, `UN-03`, `UN-03.3`)*
    - `UA-04.1` [Rich Multi-Format Social Posts, Custom Reactions, Recursive Nested Conversation Threading, & Private Collection Saves]
    - `UA-04.2` [Opt-In Community/DAO `Labeler` Moderation, Child-Safety, Citizen Fact-Checking, & Jurisdictional Takedown Filter Lenses] *(also depends on `UN-05.1`)*
    - `UA-04.3` [Multi-Category & Web-of-Trust Reputation `AppView` Lenses Plus Reviewer Micro-Rewards & Paid Anti-Spam Interaction Gates] *(also depends on `UC-06.2`, `UN-03.1`, `UN-03.3a`)*
    - `UA-04.4` [Privacy-Controlled Identity Profile Cards & Multi-Modal E2EE Messaging/Call UX With Adaptive Codec & Graceful `Video -> Voice -> Text` Fallback] *(also depends on `UA-01.2a`, `UN-02.4`, `UN-03.1`)*
      - `UA-04.4a` [Context-Gated Communication Transitions (`Professional -> Personal`, `Social -> Dating`), Encrypted Local Privacy Vault, Harassment Defense, & Emergency Escalation]

- **`UA-04` [Root] — Open Developer-Extensible `FeedConfiguration` Lenses, Intuitive Presets/Filter Packs, Intent-Aware Universal Search, & Unified Cross-Lens Creator Profile/Inbox:**
  - *Depends on:* `UA-01`, `UA-02.1`, `UN-03`, `UN-03.3`.
  - *Sorting & deduplication rationale:* Deduplicates all cross-format `AppView` / `FeedConfiguration` lens, preset/sharing, voluntary engagement tally, intent-aware search, and unified creator inbox items across `D02-A03`, `D03-A04`, `D10-A02`, `D20-A01`, `D21-A01`, `D22-A01`, and `D23-A01`.
  - *Full un-summarized specification:*
    - Expose the shared `Hash-Card` + `CT-METAREF-V1` content graph (`BS15`, `BX08`, indexed via `UN-03.3`) as an open, developer-extensible Layer-3 `FeedConfiguration` lens system rendering `TwitterLike` (`≤ 280`-char free text/photo/polls), `InstagramLike` (`Photo`/`Video`), `YouTubeLike`/`Netflix` (free/ad-supported or paid long-form video), `RedditLike` (deep threaded forums), `LinkedInLike` (professional docs/services/events), `Steam`/`GitHub` (games/software), and `LocalCommunity` views with portable identity, social graph, library, and voluntary opt-in/`mtx` engagement tallies (forbidding passive view-count surveillance `D03-X03`).
    - Parameterize `FeedConfiguration` by content type/size/duration, price/subscription filters, ratings, creator/community filters, chronological/trending/serendipity/custom/AI ranking, and format/bandwidth/device/language filters—packaged with intuitive presets and shareable community filter packs, intent-aware universal search (`Learning`, `Entertainment`, `Professional`, `General`), and unified cross-lens creator portfolios + fan messaging/comment inboxes.
  - *Stage 1 & `SEG` provenance:* `D02-A03` (`Phases 2, 3`), `D03-A04` (`[0.2]`, `Phase 2`, `Phase 3`; `User Decision`), `D10-A02` (`UnifiedSocialInterface`), `D20-A01` (`Turns 7, 8`), `D21-A01` (`§2d`, `§3`, `§6`), `D22-A01` (`§5.4`, `§6.1`–`§6.6`, `§9.5`), `D23-A01` (`§3`, `§4 UX — Interface Complexity`).

- **`UA-04.1` — Rich Multi-Format Social Posts, Custom Reactions, Recursive Nested Conversation Threading, & Private Collection Saves:**
  - *Depends on:* `UA-04`, `UN-03`.
  - *Sorting & deduplication rationale:* Combines `D02-A03` and `D03-A04`'s basic `reactions`/`follows` UI primitives with `D10-A03`'s full rich-media post and recursive conversation-thread specifications.
  - *Full un-summarized specification:*
    - Support authoring and rendering of `ContentPost` schemas (`photo+thumbnail`, `video+thumbnail`, `formatted text`, `audio+transcript`, `document+preview`, `poll`, and `check-in`) alongside `SocialInteraction` and `ConversationThread` workflows (`follows`, standard and custom-emoji `reactions`, recursive nested `comment` replies, `quotes`, `remixes`, `shares`, and private local collection saves) over `UN-03` `Merkle-CRDT` sync.
  - *Stage 1 & `SEG` provenance:* `D02-A03` (`Phases 2, 3`), `D03-A04` (`Phase 2`, `Phase 3`; `User Decision`), `D10-A03` (`ContentPost`, `SocialInteraction`, `ConversationThread`).

- **`UA-04.2` — Opt-In Community/DAO `Labeler` Moderation, Child-Safety, Citizen Fact-Checking, & Jurisdictional Takedown Filter Lenses:**
  - *Depends on:* `UA-04`, `UN-03.3`, `UN-05.1`.
  - *Sorting & deduplication rationale:* Unifies all Layer-3 opt-in moderation, child-safety, citizen fact-checking, and jurisdictional takedown lens items (`D03-A05`, `D18-A04` moderation slice, `D21-A03` `Labeler` slice, `D22-A04` child-safety slice, `D22-A05` citizen fact-checking slice, `D23-A03` moderation slice), while folding Layer-2 `Labeler`/fact-check metareference indexing and operator public-gateway delisting into `UN-03.3`, `UN-05.1`, and `UN-05.3` (`SEG-A2N-03`).
  - *Full un-summarized specification:*
    - Handle harmful or illicit content filtering, child-safety and wellbeing lens protections, citizen journalism / community fact-checking overlays, and jurisdictional copyright/takedown (`DMCA`) display policies strictly at Layer 3 via user-selected, opt-in community and DAO `AppView` / `Labeler` curation lenses (paired with voluntary `UN-05.1` operator pinning/gateway delisting), with zero Layer-1 `Hash-Card` state mutation, zero bearer `Entitlement` seizure, and zero centralized control points (`BS26`).
  - *Stage 1 & `SEG` provenance:* `D03-A05` (`[0.2]`; `User Decision`), `D18-A04` (`§2.1.1`; `User Decision`), `D21-A03` (`§5.2`, `§5.4`, `§8`), `D22-A04` (`§13.1`, `§13.3`), `D22-A05` (`§13.1`, `§13.3`), `D23-A03` (`§4 Regulatory and Legal`, `§4 Content Moderation`).

- **`UA-04.3` — Multi-Category & Web-of-Trust Reputation `AppView` Lenses Plus Reviewer/Curator Micro-Rewards & Paid Anti-Spam Interaction Gates:**
  - *Depends on:* `UA-04`, `UC-06.2`, `UN-03.1`, `UN-03.3a`.
  - *Sorting & deduplication rationale:* Combines `D10-A07` (category-scoped & web-of-trust reputation lenses), `D14-A02` (paid anti-spam `mtx` & reputation-gated marketplaces), `D17-A01` (trust-weighted discovery & community reputation lenses slice), and `D21-A01` (optional reviewer/curator micro-rewards slice).
  - *Full un-summarized specification:*
    - Compute category-scoped (`Professional`, `Social`, `Dating`, `Community`, `Content`, `Transaction`) and personal trust-network-weighted discovery and reputation lenses strictly in user-chosen Layer-3 `AppViews` from `UN-03.3a` indexed reviews and verified Layer-1 settlement receipts (zero consensus social-credit score `D10-X02`).
    - Support optional `UC-06.2` microtransaction (`mtx`) anti-spam gates on unsolicited DMs or verified reviews, optional reviewer/curator micro-rewards, reputation-backed access tiers, and verified human contributor marketplaces.
  - *Stage 1 & `SEG` provenance:* `D10-A07` (`ReputationSystem`; `User Decision`), `D14-A02` (`Rational Economic Model`), `D17-A01` (`Identity and Social Layer`), `D21-A01` (`§2d`, `§3`, `§6`).

- **`UA-04.4` — Privacy-Controlled Identity Profile Cards & Multi-Modal E2EE Messaging/Call UX With Adaptive Codec & Graceful `Video -> Voice -> Text` Fallback:**
  - *Depends on:* `UA-04`, `UA-01.2a`, `UN-02.4`, `UN-03.1`.
  - *Sorting & deduplication rationale:* Merges `D17-A01` (privacy-controlled identity profile cards, visibility/contact controls, `follow`/`block` lists, & built-in E2EE collaboration channels) with `SEG-N2A-02` (end-user multi-modal E2EE voice/video/screen-share call UX, adaptive codec selection, and `Video -> Voice -> Text` fallback atop `UN-02.4`).
  - *Full un-summarized specification:*
    - Provide client UX for managing anonymous, pseudonymous, or named `UN-03.1` identity profile cards, selective attribute disclosure, granular visibility and contact controls, and `follow`/`block` lists.
    - Deliver built-in 1:1 and group E2EE text, voice, video, screen-sharing, file-sharing, and collaboration interfaces atop `UN-02.4` mesh transport streams, driving adaptive audio/video codec bitrate selection and seamless user-visible graceful call fallback (`Video -> Voice -> Text`) under mesh bandwidth degradation.
  - *Stage 1 & `SEG` provenance:* `D17-A01` (`Identity and Social Layer`, `Security and Privacy`), `SEG-N2A-02` (from `D10-N03` `MultiModalCommunicationSystem`, `VoiceVideoSystem`).

- **`UA-04.4a` — Context-Gated Communication Transitions (`Professional -> Personal`, `Social -> Dating`), Encrypted Local Privacy Vault, Harassment Defense, & Emergency Escalation:**
  - *Depends on:* `UA-04.4`, `UA-01`.
  - *Sorting & deduplication rationale:* Isolates `D10-A08` (`CommunicationContext`, `ComprehensiveSafetyFramework`, `StorageArchitecture`) as the user-safety and consent-boundary child of `UA-04.4`.
  - *Full un-summarized specification:*
    - Require explicit mutual consent when switching communication contexts (`Professional -> Personal`, `Social -> Dating` `CommunicationContext`), store sensitive personal metadata inside an encrypted local privacy vault (`StorageArchitecture`), detect harassment patterns locally for instant blocking and signed evidence preservation, and support user-authorized emergency-contact and authority alerts (`ComprehensiveSafetyFramework`).
  - *Stage 1 & `SEG` provenance:* `D10-A08` (`CommunicationContext`, `ComprehensiveSafetyFramework`, `StorageArchitecture`).

---

### Tree 5 — Geo-Aware Proximity Feeds, Multi-Location Watchlists, Neighborhood Coordination, Calendar/RSVP Events, Professional Services, & Privacy-First Dating/Introductions (`7` Nodes)

- **Dependency Topology (`Tree 5`):**
  - `UA-05` [Root: Multi-Layered Proximity-Blended Feeds With Mode-Specific Local/Global Weighting Sliders (`BS18`)] *(depends on `UA-04`, `UN-04.1`, `UN-04.2`)*
    - `UA-05.1` [Multi-Location Watchlists & Scheduled/Temporary Polygon, Route, & Companion Geofence Monitors (`BS18`)]
    - `UA-05.2` [Local Community Clustering & Multi-Channel Neighborhood Coordination Spaces (Meetups, Resource/Skill Sharing, News, Citizen Science, Emergency)] *(also depends on `UN-02.3b`)*
    - `UA-05.3` [Integrated Calendar, Invitations, & Capacity-Tracked Physical/Virtual/Hybrid RSVP Events] *(also depends on `UA-04.1`, `UA-04.4`)*
    - `UA-05.4` [Local & Remote Professional Services Marketplace With User-Space Milestone & Dispute-Arbitrated Escrows] *(also depends on `UA-02.5`, `UA-04.3`, `UC-02.3`, `UC-06.3`)*
    - `UA-05.5` [Four-Stage Mutual-Consent Gradual Social Introductions & `PSI`-Gated Privacy-First Personal/Dating Discovery With Safe-Meetup Workflows] *(also depends on `UA-04.4`, `UA-04.4a`, `UN-04.3`)*
    - `UA-05.6` [User-Authorized Local Personal AI Concierge, Multi-Source Natural-Language Search, & Bias-Mitigated Collaborative AI Co-Creation Tools] *(also depends on `UA-01`, `UA-04`)*

- **`UA-05` [Root] — Multi-Layered Proximity-Blended Feeds With Mode-Specific Local/Global Weighting Sliders (`BS18`):**
  - *Depends on:* `UA-04`, `UN-04.1`, `UN-04.2`.
  - *Sorting & deduplication rationale:* Captures `D13-A01` (`GeoAwareContentFeed`, `AIContentInterface`, `RealTimeFeedGenerator`) as the Layer-3 spatial `AppView` root consuming `UN-04.1` Planar Laplace / `H3` and `UN-04.2` subgroup-private `MLS` + PQ-ZKP geo-tags.
  - *Full un-summarized specification:*
    - Interleave hyperlocal, neighborhood, local-community, global-interest, and social-graph feed layers in Layer-3 `AppViews` (`GeoAwareContentFeed`, `AIContentInterface`, `RealTimeFeedGenerator`) with user-controlled proximity sliders and configurable mode-specific local/global blending ratios (e.g., `Twitter` `30/70`, `Reddit` `50/50`, `Instagram` `60/40`, `LinkedIn` `80/20`, `LocalCommunity` `90/10`, `BS18`).
  - *Stage 1 & `SEG` provenance:* `D13-A01` (`GeoAwareContentFeed`, `AIContentInterface`, `RealTimeFeedGenerator`).

- **`UA-05.1` — Multi-Location Watchlists & Scheduled/Temporary Polygon, Route, & Companion Geofence Monitors (`BS18`):**
  - *Depends on:* `UA-05`, `UN-04.1`, `UN-04.2`.
  - *Sorting & deduplication rationale:* Captures `D10-A01` (`Multi-Location Monitoring System`, `EventMonitor`) strictly at Layer 3 over privacy-filtered spatial tags (excluding unconsented user geofence tracking `D10-X03`).
  - *Full un-summarized specification:*
    - Support simultaneous priority-weighted local subscriptions across multiple saved points (`"Home"`, `"Office"`), named areas, travel destinations, mutual-consent moving companions, and temporary `Circle`/`Rectangle`/`Polygon`/`Route` event monitors across `Continuous`, `Scheduled`, `EventBased`, and `Proximity` schedules (`BS18`).
  - *Stage 1 & `SEG` provenance:* `D10-A01` (`Multi-Location Monitoring System`, `EventMonitor`).

- **`UA-05.2` — Local Community Clustering & Multi-Channel Neighborhood Coordination Spaces (Meetups, Resource/Skill Sharing, Local News, Citizen Science, & Emergency Response):**
  - *Depends on:* `UA-05`, `UN-02.3b`.
  - *Sorting & deduplication rationale:* Captures `D13-A02` (`CommunityDetector`, `CommunityInteractionSpace`, `Use Cases`) paired with `UN-02.3b` offline-resilient physical-mesh emergency relay.
  - *Full un-summarized specification:*
    - Provide client/`AppView` local community clustering (`CommunityDetector`) and multi-channel neighborhood spaces (`CommunityInteractionSpace`) supporting optimal-midpoint meetup planning, local tool/vehicle/resource sharing, skill-exchange and tutoring matchmaking, hyperlocal news, citizen-science projects, and ISP-outage-resilient emergency-response coordination (`UN-02.3b`).
  - *Stage 1 & `SEG` provenance:* `D13-A02` (`CommunityDetector`, `CommunityInteractionSpace`, `Use Cases`).

- **`UA-05.3` — Integrated Calendar, Invitations, & Capacity-Tracked Physical/Virtual/Hybrid RSVP Events:**
  - *Depends on:* `UA-05`, `UA-04.1`, `UA-04.4`.
  - *Sorting & deduplication rationale:* Captures `D10-A04` (`EventManagementSystem`) as a Layer-3 `CT-METAREF-V1` `NSID` schema vertical (`BS15`, `BX08`).
  - *Full un-summarized specification:*
    - Support first-class physical, virtual, hybrid, and TBD-area event posts (`EventManagementSystem`) with capacity limits, RSVP deadlines, plus-one rules, attendee requirements, invitations, coordination group chats (`UA-04.4`), and optional event check-ins.
  - *Stage 1 & `SEG` provenance:* `D10-A04` (`EventManagementSystem`).

- **`UA-05.4` — Local & Remote Professional Services Marketplace With User-Space Milestone & Dispute-Arbitrated Escrows:**
  - *Depends on:* `UA-05`, `UA-02.5`, `UA-04.3`, `UC-02.3`, `UC-06.3`.
  - *Sorting & deduplication rationale:* Combines `D10-A05`, `D21-A03`'s user-space commercial dispute arbitration slice, and `SEG-C2A-01`'s professional-service milestone/arbitration escrow contract templates.
  - *Full un-summarized specification:*
    - Provide provider profiles (`ServiceProviderProfile`: service offerings, rates, availability, portfolio, verifiable certifications `UA-01.2a`, travel/remote radius), client service-need posts, quote responses, booking workflows (`ServiceDiscoveryEngine`), and post-service mutual reviews (`UN-03.3a` / `UA-04.3`), settled via unprivileged user-space `QRVM`/`WASM` milestone and third-party/DAO dispute-arbitrated escrow contracts (`TransactionFramework`, `UA-02.5`).
  - *Stage 1 & `SEG` provenance:* `D10-A05` (`ServiceProviderProfile`, `ServiceDiscoveryEngine`, `TransactionFramework`; `User Decision`), `D21-A03` (`§5.2`, `§5.4`, `§8`), `SEG-C2A-01` (from `D10-C01`).

- **`UA-05.5` — Four-Stage Mutual-Consent Gradual Social Introductions & `PSI`-Gated Privacy-First Personal/Dating Discovery With Safe-Meetup Workflows:**
  - *Depends on:* `UA-05`, `UA-04.4`, `UA-04.4a`, `UN-04.3`.
  - *Sorting & deduplication rationale:* Unifies `D10-A06` (`DatingDiscoverySystem`, `RelationshipManagementSystem`), `D13-A03` (`PrivacyAwareSocialDiscovery` 4-stage introductions), and `SEG-N2A-03` (client UX consuming `UN-04.3` blinded `PSI` mutual matching).
  - *Full un-summarized specification:*
    - Guide new peer introductions through four consent-gated stages with abort controls at every step (`PrivacyAwareSocialDiscovery`): (1) anonymized shared-interest overlap -> (2) coarse general-area awareness -> (3) mutual activity suggestions without identity reveal -> (4) mutual-consent profile reveal.
    - Support opt-in friendship, activity-partner, and dating profiles (`DatingDiscoverySystem`, `RelationshipManagementSystem`) with unbiased local compatibility ranking, `UN-04.3` blinded-`PSI` mutual-match-gated chat (keeping unilateral `"right-swipes"` hidden unless both parties match), safe public-venue/time suggestions, trusted-contact location sharing with timed safety check-ins, and optional shared-calendar/milestone tools.
  - *Stage 1 & `SEG` provenance:* `D10-A06` (`DatingDiscoverySystem`, `RelationshipManagementSystem`; `User Decision`), `D13-A03` (`PrivacyAwareSocialDiscovery`), `SEG-N2A-03` (from `D10-N04`).

- **`UA-05.6` — User-Authorized Local Personal AI Concierge, Multi-Source Natural-Language Search, & Bias-Mitigated Collaborative AI Co-Creation Tools:**
  - *Depends on:* `UA-05`, `UA-01`, `UA-04`.
  - *Sorting & deduplication rationale:* Merges `D13-A04` (`PersonalAIAgent`, `AISearchEngine`) with `D22-A05`'s human-assisting AI co-creation and bias-mitigated curation slice (excluding autonomous AI governance `D13-X03`).
  - *Full un-summarized specification:*
    - Offer a user-controlled local AI concierge (`PersonalAIAgent`, `AISearchEngine`) executing natural-language search across ledger anchors, local mesh caches, and peer feeds to recommend local events, suggest opt-in connections, summarize community updates, and pre-stage or schedule user-authorized content, paired with human-assisting AI co-creation and transparent, bias-mitigated curation tools.
  - *Stage 1 & `SEG` provenance:* `D13-A04` (`PersonalAIAgent`, `AISearchEngine`, `Future Evolution`), `D22-A05` (`§13.1`, `§13.3`).

---

### Tree 6 — Voluntary Consumer-Compensated Content Discovery (`PublisherPays`), Local Value/ZK Matching, Campaign Analytics, Brand Partnerships, `"Cross-Zero"` Evolution, & Concept Testing (`7` Nodes)

- **Dependency Topology (`Tree 6`):**
  - `UA-06` [Root: Voluntary Consumer-Compensated Content Discovery Marketplace (`PublisherPays` `ads.*`) & Immutable Multi-Tier `AdvertisingContentPost` Schema] *(depends on `UA-01.1`, `UA-02`, `UA-04`, `UC-06.3a`, `UN-01.4`, `UN-03.3`)*
    - `UA-06.1` [Granular Consumer Payout, Time-Budget, & Consent Preferences With Smart Defaults Plus Local Personal Value Calculator]
    - `UA-06.2` [On-Device Anonymized-Cohort Offer Matcher, Local Post-Quantum ZK Eligibility Prover, Non-Biometric Engagement Verification, & Portable Engagement Resume] *(also depends on `UA-01.2a`, `UC-05.2`, `UC-05.3`, `UN-03.2`)*
    - `UA-06.3` [Advertiser Bidding/Pricing Suite, Opt-In Real-Time Campaign Analytics, Multivariate Testing, & Pluggable `ads.*` Catalog Components] *(also depends on `UA-03`, `UA-06.2`)*
    - `UA-06.4` [Creator Ad-Placement Integration & Automated Multi-Round Brand-Partnership Matchmaking (`BrandPartnershipEngine`)] *(also depends on `UA-02.5`, `UC-06.3`)*
    - `UA-06.5` [Market-Driven Content Quality Evolution & `"Cross-Zero"` (`-p -> $0.00 -> +p`) Pricing Transition Engine] *(also depends on `UA-02.3`, `UC-06.3a`)*
    - `UA-06.6` [Two-Stage Paid Pre-Launch Entertainment Concept Testing & Direct-to-Consumer Launch Funnel] *(also depends on `UA-02.1`, `UA-06.2`, `UA-06.3`)*

- **`UA-06` [Root] — Voluntary Consumer-Compensated Content Discovery Marketplace (`PublisherPays` `ads.*`) & Immutable Multi-Tier `AdvertisingContentPost` Schema:**
  - *Depends on:* `UA-01.1`, `UA-02`, `UA-04`, `UC-06.3a`, `UN-01.4`, `UN-03.3`.
  - *Sorting & deduplication rationale:* Combines `D01-A01` and `D01-A02` as the V2+ `PublisherPays` marketplace root built atop `UC-06.3a` bi-directional `mtx` settlement and `UN-01.4` publisher-sponsored `seeder_rewards` egress vouchers.
  - *Full un-summarized specification:*
    - Deliver a V2+ opt-in promotional discovery marketplace where advertisers/publishers compensate viewers directly (`PublisherPays`, `price < 0`) across `ProductDemo`, `TrailerPreview`, `BrandStory`, `ServiceIntroduction`, and `ConceptTest` formats.
    - Represent campaigns as signed, immutable, versioned `ads.*` extensions of base `ucp.*` content records (`AdvertisingContentPost`) specifying verified advertiser identity, product category, content rating, brand-safety flags, CTA, required interactions (`WatchToCompletion`, `ClickCallToAction`, survey answers, network shares/referrals, written feedback, discussion), base + completion + quality-multiplier rewards, and campaign escrow budget caps.
  - *Stage 1 & `SEG` provenance:* `D01-A01` (`§1.1–1.3`, `§2.1`, `Conclusion`; `User Decision`), `D01-A02` (`§2.1`, `§3.2`, `Tensions #1–#3`).

- **`UA-06.1` — Granular Consumer Payout, Time-Budget, & Consent Preferences With Smart Defaults Plus Local Personal Value Calculator:**
  - *Depends on:* `UA-06`.
  - *Sorting & deduplication rationale:* Merges `D01-A03`'s consumer preference/consent controls and smart defaults with `D01-A04`'s local Personal Value Calculator and post-engagement satisfaction learning loop.
  - *Full un-summarized specification:*
    - Provide low-friction smart defaults and granular client controls for minimum payout per minute (including work-hours/evening/weekend multipliers), payout structure preference, daily/hourly ad time caps and break intervals, category opt-in/opt-out/weights, brand allowlists/blocklists, rating/language filters, self-declared data-sharing consent, and minimum advertiser reputation/quality thresholds.
    - Score candidate offers locally via a Personal Value Calculator weighing time-opportunity cost, entertainment/educational/discovery value, attention-fatigue cost, and privacy cost, refining local rankings from post-engagement satisfaction ratings.
  - *Stage 1 & `SEG` provenance:* `D01-A03` (`§2.2`, `§4.1`, `Critique #2–#3`, `Phases 2–4`), `D01-A04` (`§4.1–4.2`).

- **`UA-06.2` — On-Device Anonymized-Cohort Offer Matcher, Local Post-Quantum ZK Eligibility Prover, Non-Biometric Engagement Verification, & Portable Engagement Resume:**
  - *Depends on:* `UA-06`, `UA-06.1`, `UA-01.2a`, `UC-05.2`, `UC-05.3`, `UN-03.2`.
  - *Sorting & deduplication rationale:* Unifies `D01-A05`, `D01-A06`, `D01-A12` (portable engagement resume slice), `SEG-C2A-04` (cohort ZK proving slice), and `SEG-N2A-04` (local offer-matching UI over `UN-03.2` anonymized cohorts).
  - *Full un-summarized specification:*
    - Match `UN-03.2` anonymized-cohort and declared-interest offers locally against user-held/self-declared attributes without behavioral surveillance (`D01-X02`), and generate on-device post-quantum ZK cohort-eligibility (`UC-05.3`) and campaign-scoped `PoL` human-uniqueness nullifier (`UC-05.2`) proofs when claiming `PublisherPays` payouts.
    - Pair `PoL` uniqueness with non-biometric anti-abuse engagement verification (interaction timing, comprehension prompts, survey/feedback quality scoring, and bilateral advertiser/viewer reputation ratings, zero eye-tracking `D01-X01`) and optional user-held portable proof-of-engagement credentials ("engagement resume").
  - *Stage 1 & `SEG` provenance:* `D01-A05` (`§2.3`, `Phase 4`; `User Decision`), `D01-A06` (`§2.1`, `Critique #4`; `User Decision`), `D01-A12` (`§9.2`; `User Decision`), `SEG-C2A-04` (from `D14-C01`, `D17-C01`), `SEG-N2A-04` (from `D01-N02`).

- **`UA-06.3` — Advertiser Bidding/Pricing Suite, Opt-In Real-Time Campaign Analytics, Multivariate Testing, & Pluggable `ads.*` Catalog Components:**
  - *Depends on:* `UA-06`, `UA-06.2`, `UA-03`.
  - *Sorting & deduplication rationale:* Combines `D01-A07`, `D01-A08`, and `D01-A12`'s reusable `ads.*` software component catalog and parallel-campaign advertiser migration workflows.
  - *Full un-summarized specification:*
    - Provide advertiser campaign targeting, bidding, and dynamic pricing tools (fixed-rate, dynamic-auction, performance-based, market-adaptive, and market-maker mechanisms with demand, competition, price-elasticity, and quality-adjusted bid optimization) plus parallel-campaign Web2 advertiser migration tooling.
    - Report real-time opted-in engagement analytics (completion rates, segment/temporal interaction heatmaps, attention-retention and dropout/replay curves, sentiment/comprehension/purchase-intent signals, cohort insights, and statistically gated A/B or multivariate creative/payout experiments), packaging targeting, pricing, revenue splitting, and view verification (`ads.RelevanceOptimizer`, `ads.PaymentSplitter`, `ads.ViewVerifier`) as reusable `UA-03` ChainTorrent software components.
  - *Stage 1 & `SEG` provenance:* `D01-A07` (`§2.3`, `§3.1`), `D01-A08` (`§5.1–5.3`), `D01-A12` (`Phase 6`, `Integration Model`; `User Decision`).

- **`UA-06.4` — Creator Ad-Placement Integration & Automated Multi-Round Brand-Partnership Matchmaking (`BrandPartnershipEngine`):**
  - *Depends on:* `UA-06`, `UA-02.5`, `UC-06.3`.
  - *Sorting & deduplication rationale:* Merges `D01-A09` with `SEG-C2A-01`'s `BrandPartnershipEngine` sponsorship and collaborative-launch escrow contract templates.
  - *Full un-summarized specification:*
    - Provide creator monetization workflows for native, pre-roll, mid-roll, post-content, and collaborative sponsorship placements, audience ad-tolerance analytics, automated multi-round partnership matchmaking (`SingleCampaignSponsorship`, `OngoingBrandAmbassadorship`, `ProductCollaboration`, `EventPartnership`, `ContentLicensing`), and unprivileged `BrandPartnershipEngine` milestone/performance-bonus escrow templates with transparent creator/audience payout splits (`UC-06.3`).
  - *Stage 1 & `SEG` provenance:* `D01-A09` (`§6.1–6.2`), `SEG-C2A-01` (from `D01-C06` `SmartContractGenerator`, `BrandPartnershipEngine`).

- **`UA-06.5` — Market-Driven Content Quality Evolution & `"Cross-Zero"` (`-p -> $0.00 -> +p`) Pricing Transition Engine:**
  - *Depends on:* `UA-06`, `UA-02.3`, `UC-06.3a`.
  - *Sorting & deduplication rationale:* Isolates `D01-A10` as the Layer-3 pricing-evolution workflow riding `UC-06.3a`'s continuous `PublisherPays -> Cross-Zero $0.00 -> ConsumerPays` settlement symmetry.
  - *Full un-summarized specification:*
    - Provide analytics and pricing-transition workflows guiding promotional content as rising creative quality lowers required viewer compensation continuously across `$0.00` (`Cross-Zero`) into consumer-paid premium entertainment (`ConsumerPays`, `price > 0`) over the identical `UC-06.3a` `mtx` architecture.
  - *Stage 1 & `SEG` provenance:* `D01-A10` (`§1.3`, `§7.1–7.2`, `Phase 7`; `User Decision`).

- **`UA-06.6` — Two-Stage Paid Pre-Launch Entertainment Concept Testing & Direct-to-Consumer Launch Funnel:**
  - *Depends on:* `UA-06`, `UA-02.1`, `UA-06.2`, `UA-06.3`.
  - *Sorting & deduplication rationale:* Captures `D01-A11` as a specialized two-stage entertainment/product discovery and D2C launch workflow atop `UA-06` and `UA-02.1`.
  - *Full un-summarized specification:*
    - Support two-stage paid pre-launch concept testing (broad-appeal screening -> deep engagement + purchase-intent/pricing research across movie trailers, gameplay demos, music previews, TV pilots, and book chapters) feeding segmented opted-in audience nurturing and early-bird, tiered, dynamic, or pay-what-you-want direct-to-consumer release launches.
  - *Stage 1 & `SEG` provenance:* `D01-A11` (`§8.1–8.2`).

---

### Tree 7 — V2+ Civic, Organizational, Estate (`CitizenShare` / `BC_user`), Enterprise, & Specialized Domain Verticals (`5` Nodes)

- **Dependency Topology (`Tree 7`):**
  - `UA-07` [Root: Human-Capped Enforceable-Code DAO & Corporate Governance Vertical] *(depends on `UA-01.2a`, `UA-02.5`, `UC-02.3`, `UC-05.4`)*
    - `UA-07.1` [Privacy-Preserving Public-Sector Registry & Verifiable Permit Entitlement Vertical] *(also depends on `UC-04`, `UC-05.3`)*
    - `UA-07.2` [Enterprise B2B Licensing, Local Billing/SLA/Tax Compliance Exports, & Third-Party Tooling/Ecosystem Analytics APIs] *(also depends on `UC-04.2`, `UC-06.1`)*
    - `UA-07.3` [Opt-In Soulbound `CitizenShare`, Personal Bonding-Curve Reserves (`BC_user`), & `CNA` Three-Scenario Death-Settlement Estate Vertical] *(also depends on `UC-05.1`, `UC-05.1a`, `UC-06.4`)*
    - `UA-07.4` [V2+ Domain Verticals: Verifiable Compute/Storage Task Marketplace (`0x0C`), `VR/AR/3D`, Education/Credentialing, Patient-Controlled Health, & Creative IP] *(also depends on `UA-02.1`, `UC-02.3b`, `UC-06.3`)*

- **`UA-07` [Root] — Human-Capped Enforceable-Code DAO & Corporate Governance Vertical:**
  - *Depends on:* `UA-01.2a`, `UA-02.5`, `UC-02.3`, `UC-05.4`.
  - *Sorting & deduplication rationale:* Deduplicates `D07-A05` and `D18-A04`'s human-capped DAO/corporate incorporation templates atop `UA-02.5` (`ULG`) and `UC-05.4` ($R_{org}$ logarithmic living-member caps).
  - *Full un-summarized specification:*
    - Provide V2+ user-space DAO, organizational, and corporate incorporation/governance application templates enforcing enforceable-code bylaws (`UA-02.5`) and `UC-05.4` logarithmic living-member reputation caps against plutocratic or monopoly capture.
  - *Stage 1 & `SEG` provenance:* `D07-A05` (`§6.2`; `User Decision`), `D18-A04` (`§6.2`; `User Decision`).

- **`UA-07.1` — Privacy-Preserving Public-Sector Registry & Verifiable Permit Entitlement Vertical:**
  - *Depends on:* `UA-07`, `UC-04`, `UC-05.3`.
  - *Sorting & deduplication rationale:* Combines `D07-A06` and `D18-A04`'s public-registry/permit entitlement vertical while enforcing the `User Decision` ban on `Glass Wallet` deanonymization (`D07-X02`, `D18-X02`, `BX15`).
  - *Full un-summarized specification:*
    - Support V2+ public-sector registry and transferable or verifiable permit-issuance application workflows built atop standard `UC-04` entitlements and `UC-05.3` ZK selective-disclosure credentials, strictly excluding any protocol-level persona-unmasking or deanonymization backdoor.
  - *Stage 1 & `SEG` provenance:* `D07-A06` (`§6.3`; `User Decision`), `D18-A04` (`§6.4`; `User Decision`).

- **`UA-07.2` — Enterprise B2B Licensing, Local Billing/SLA/Tax Compliance Exports, & Third-Party Tooling/Ecosystem Analytics APIs:**
  - *Depends on:* `UA-07`, `UA-03`, `UC-04.2`, `UC-06.1`.
  - *Sorting & deduplication rationale:* Merges `D08-A07`'s enterprise billing/SLA integration, third-party tool-builder APIs, and ecosystem health analytics with `D22-A05`'s enterprise B2B licensing and user-controlled local compliance/tax export slice.
  - *Full un-summarized specification:*
    - Provide enterprise B2B catalog licensing workflows (over `UC-04.2` encrypted public-chain private catalogs and `UC-06.1` stablecoin/multi-asset settlement), opt-in local enterprise billing, SLA, accounting, and tax-compliance export tooling (with zero protocol-level national-ID/AML/tax reporting hooks `D22-X04`), open third-party tool-builder APIs, and ecosystem health analytics.
  - *Stage 1 & `SEG` provenance:* `D08-A07` (`Milestones 3.1, 3.3, 3.4, 3.5`), `D22-A05` (`§13.1`, `§13.3`).

- **`UA-07.3` — Opt-In Soulbound `CitizenShare`, Personal Bonding-Curve Reserves (`BC_user`), & `CNA` Three-Scenario Death-Settlement Estate Vertical:**
  - *Depends on:* `UA-07`, `UA-01.2a`, `UA-02.5`, `UC-02.3`, `UC-05.1`, `UC-05.1a`, `UC-06.4`.
  - *Sorting & deduplication rationale:* Deduplicates `D07-A03`, `D18-A02`, and `D19-A02` into one user-space `QRVM` contract and client estate vertical (`BS25`, `BS37`), while folding the required Layer-1 `IPersonhoodCredentialAdapter` `1`-per-human commitment, `UnivToken` UBI routing authorization, and `CNA` attestation query hook into `UC-05.1a` (`SEG-A2C-01`).
  - *Full un-summarized specification:*
    - Support optional, user-opted unprivileged `QRVM` personal and creator bonding-curve estate contracts (`BC_user`, `BS25`, `BS37`) minting `1` soulbound `CitizenShare` (`UC-05.1a`) controlling `UnivToken -> PersonalToken` reserve minting/burning while `Alive`.
    - Upon attested opt-in `Confirmed Not Alive` (`CNA`) settlement (`UC-05.1a`), permanently cap `PersonalToken` minting and unlock infinite book-value floor buybacks (`P_floor = Reserve / Supply`) for heirs and token holders across three market outcomes: **Scenario A** (Standard liquidation at `P_floor`), **Scenario B** (Numismatic fixed-supply Digital Artifacts / `"Einstein Effect"` when market price remains above `P_floor`), and **Scenario C** (Arbitrage Erasure / `"Villain Effect"` burning sub-book-value tokens against the reserve), while conferring zero `CNA` restriction over held bearer `Entitlement`s (`UC-05.1`).
  - *Stage 1 & `SEG` provenance:* `D07-A03` (`§4.1`–`§4.2`, `§6.1`, `§6.4`; `User Decision`), `D18-A02` (`§4.1`, `§4.2`, `§4.4`, `§6.1`, `§6.5`), `D19-A02` (`§2.5`, `§8.1`–`§8.3`).

- **`UA-07.4` — V2+ Domain Verticals: Verifiable Compute/Storage Task Marketplace (`0x0C`), `VR/AR/3D` Spatial Assets, Education/Credentialing, Patient-Controlled Health, & Creative IP Collaboration:**
  - *Depends on:* `UA-07`, `UA-02.1`, `UA-02.5`, `UC-02.3b`, `UC-06.3`.
  - *Sorting & deduplication rationale:* Combines `D17-A03`'s verifiable compute/storage marketplace UX and `SEG-C2A-01`'s `0x0C`-verified compute/storage task escrow templates with `D22-A05`'s specialized V2+ application verticals (`BX08`).
  - *Full un-summarized specification:*
    - Support V2+ Layer-3 domain verticals built strictly atop ChainTorrent's domain-agnostic `Hash-Card`, `Entitlement`, `CT-METAREF-V1`, and `UC-02.3b` `0x0C` `pqStarkVerify` primitives (`BX08`): (1) an optional user-space marketplace UI and `0x0C`-verified escrow contract templates for distributed verifiable compute and storage tasks, (2) immersive `VR/AR/3D` spatial asset distribution, (3) education and verifiable credentialing workflows (`UA-01.2a`), (4) encrypted patient-controlled medical knowledge and personal health records, and (5) multi-creator IP collaboration and licensing (`UC-06.3`).
  - *Stage 1 & `SEG` provenance:* `D17-A03` (`Months 10–11`; `User Decision`), `D22-A05` (`§13.1`, `§13.3`), `SEG-C2A-01` (from `D17-C03`).

---

### Tree 8 — Pre-Release Client E2E Verification, Simulated-Chain & Usability Validation, Client/Custody Security Hardening, & Documentation Gate (`4` Nodes)

- **Dependency Topology (`Tree 8`):**
  - `UA-08` [Root: Phased End-to-End Client Workflow, Security, & Usability Release Gate (`[App-PRD]` NFR Gate)] *(depends on `UA-01`–`UA-07.4`)*
    - `UA-08.1` [Automated E2E UI & Simulated-Chain Workflow Tests Plus Client Encryption/Playback Load Benchmarks]
    - `UA-08.2` [Client, Key-Custody (`IKeyCustodyAdapter`), & Auto-Updater `SAST`/`DAST`, Fuzzing, Dependency Auditing, Penetration Testing, & External Security Audits]
    - `UA-08.3` [Structured Usability Studies (Including Bearer Ownership Comprehension), Beta Feedback Loops, & Comprehensive User/Developer Educational Resources]

- **`UA-08` [Root — `[App-PRD]` NFR & Release-Readiness Gate] — Phased End-to-End Client Workflow, Security, & Usability Release Gate:**
  - *Depends on:* `UA-01`–`UA-07.4`.
  - *Sorting & deduplication rationale:* Establishes the overarching Layer-3 release-readiness gate across `D02-A06`, `D06-A01`, `D06-A02`, `D16-A03`, `D17-A04`, and `SEG-C2A-05` (paralleling `UC-08` on Layer 1 and `UN-05.5` on Layer 2).
  - *Full un-summarized specification:*
    - Gate every phased client, CLI, and application vertical rollout (`Stage 1 Base` package beachhead -> `Stage 2 Chain_PQ Era 1` -> `V2+ Era 2` social/ad/estate/domain verticals) on end-to-end functional workflow verification, client/custody/updater security hardening, and human usability validation across desktop, mobile, CLI, browser-extension, and external-wallet surfaces.
  - *Stage 1 & `SEG` provenance:* `D02-A06` (`Guiding Principles`, `Phases 3, 4`; `User Decision`), `D06-A01` (`§3`, `§7`), `D06-A02` (`§4`, `Phase 4`), `D16-A03` (`§8.1`, `§8.3`), `D17-A04` (`Month 12`), `SEG-C2A-05` (from `D23-C03`).

- **`UA-08.1` — Automated E2E UI & Simulated-Chain Workflow Tests Plus Client Encryption/Playback Load Benchmarks:**
  - *Depends on:* `UA-08`.
  - *Sorting & deduplication rationale:* Combines `D02-A06`'s automated E2E UI tests, `D06-A01`'s E2E functional workflow suite, and `D16-A03`'s simulated-blockchain unit tests and client encryption/decryption performance benchmarks.
  - *Full un-summarized specification:*
    - Validate complete client workflows via simulated-blockchain unit tests, client slice-encryption/decryption load and performance benchmarks, and automated end-to-end UI/CLI test suites covering creator ingestion and sales/earnings monitoring (`UA-02`, `UA-02.3`), consumer entitlement acquisition and local decrypted streaming playback (`UA-02.1`), seeder reward onboarding (`UA-01.1`), mnemonic seed backup/recovery (`UA-01.2`), and secondary bearer entitlement resale (`UC-04`, `UA-01.2b`).
  - *Stage 1 & `SEG` provenance:* `D02-A06` (`Guiding Principles`, `Phases 3, 4`; `User Decision`), `D06-A01` (`§3`, `§7`), `D16-A03` (`§8.1`, `§8.3`).

- **`UA-08.2` — Client, Key-Custody (`IKeyCustodyAdapter`), & Auto-Updater `SAST`/`DAST`, Parser/Crypto Fuzzing, Dependency Auditing, Penetration Testing, & External Security Audits:**
  - *Depends on:* `UA-08`.
  - *Sorting & deduplication rationale:* Deduplicates client/updater/custody security hardening across `D02-A06`, `D06-A02` (client half; daemon half folded into `UN-05.5` via `SEG-A2N-01`), `D16-A03` (crypto audit slice), `D17-A04` (security audit slice), and `SEG-C2A-05`.
  - *Full un-summarized specification:*
    - Threat-model and subject all client/CLI application codebases, `IKeyCustodyAdapter` private-key custody and mnemonic/recovery implementations, wallet intent-signing boundaries, and signed auto-updaters (`UA-01.3`) to automated `SAST`/`DAST`, manifest/envelope parser and cryptographic input fuzzing, third-party dependency vulnerability auditing, penetration testing, and independent external security audits prior to public release.
  - *Stage 1 & `SEG` provenance:* `D02-A06` (`Phases 3, 4`; `User Decision`), `D06-A02` (`§4`, `Phase 4`), `D16-A03` (`§8.3`), `D17-A04` (`Month 12`), `SEG-C2A-05` (from `D23-C03`).

- **`UA-08.3` — Structured Usability Studies (Including Bearer Ownership Comprehension), Beta Feedback Loops, & Comprehensive User/Developer Educational Resources:**
  - *Depends on:* `UA-08`.
  - *Sorting & deduplication rationale:* Combines `D02-A06`'s usability validation, beta feedback loops, and documentation deliverables with `D06-A01`'s bearer-ownership user-comprehension validation and `D17-A04`'s developer/user educational resources.
  - *Full un-summarized specification:*
    - Execute structured usability studies—specifically validating non-technical user comprehension of self-custodial keys and physical-like transferable 1:1 bearer `Entitlement` ownership (including automatic loss of decryption access upon outbound resale)—paired with iterative beta feedback loops and comprehensive user onboarding guides and developer SDK/CLI educational documentation.
  - *Stage 1 & `SEG` provenance:* `D02-A06` (`Guiding Principles`, `Phases 3, 4`; `User Decision`), `D06-A01` (`§7`), `D17-A04` (`Month 12`).

---

## Cross-Layer Segmentation Reference Ledger (`Application <-> Chain` & `Application <-> Network`)

- **Outflows Promoted to Layer-1 Chain ([blockchain.md](./blockchain.md) & [blockchain-research-notebook.md](./blockchain-research-notebook.md) `Log 20`):**
  - `SEG-A2C-01` (`D07-A03`, `D18-A02`, `D19-A02`) → `UC-05.1a` (`BS37` contract-callable `CitizenShare` 1-per-human estate nullifier, user-authorized `UnivToken` UBI reserve routing, and opt-in `CNA` attestation hooks).
  - `SEG-A2C-02` (`D05-A02`) → `UC-01.4` (`BS32` chain-agnostic `CAIP-2` / `CAIP-10` `chainpq:<chain_id>` external/browser-wallet `SignedIntent` signing surface).
  - `SEG-A2C-03` (`D15-A01`, `D16-A02`) → `UC-03` & `UC-04.1` (`BS35`, `BS36` on-chain `(deployment_id, piece_group)` nonce-isolation and declared `τ_soft` freshness suite commitments).
- **Outflows Preserved in Layer-2 Network ([network-deferred-requirements.md](./network-deferred-requirements.md)):**
  - `SEG-A2N-01` (`D06-A02` daemon slice) → `UN-05.5` (Rust daemon codebase `SAST`/`DAST`, parser/crypto fuzzing, dependency auditing, and penetration testing).
  - `SEG-A2N-02` (`D20-A02`, `D22-A02`, `D23-A02`) → `UN-05.3` (local daemon gateway `X-Distributed-Available` origin-to-`asset_root` upgrade discovery handshake).
  - `SEG-A2N-03` (`D03-A05`, `D21-A03`, `D22-A05`, `D23-A03`) → `UN-03.3`, `UN-05.1`, & `UN-05.3` (Layer-2 `Labeler`/takedown/fact-check metareference indexing and voluntary operator public-gateway delisting).

## Complete `97 + 9` Stage-1 Application, `SEG-C2A`, & `SEG-N2A` Provenance Disposition Matrix

| Source | Stage 1 Application (`97`), `SEG-C2A` (`5`), & `SEG-N2A` (`4`) IDs -> Full-Detail `UA` (`51` Nodes) / Promoted `UC` (`SEG-A2C`) / Preserved `UN` (`SEG-A2N`) Targets (`106 / 106` Accounted For) |
| --- | --- |
| `D01` | `D01-A01` -> `UA-06`; `D01-A02` -> `UA-06`; `D01-A03` -> `UA-06.1`; `D01-A04` -> `UA-06.1`; `D01-A05` -> `UA-06.2`; `D01-A06` -> `UA-06.2`; `D01-A07` -> `UA-06.3`; `D01-A08` -> `UA-06.3`; `D01-A09` -> `UA-06.4`; `D01-A10` -> `UA-06.5`; `D01-A11` -> `UA-06.6`; `D01-A12` -> `UA-02.3`, `UA-06.2`, `UA-06.3` |
| `D02` | `D02-A01` -> `UA-02`; `D02-A02` -> `UA-02.1`; `D02-A03` -> `UA-04`, `UA-04.1`; `D02-A04` -> `UA-01.1`; `D02-A05` -> `UA-01.3`; `D02-A06` -> `UA-08`, `UA-08.1`, `UA-08.2`, `UA-08.3` |
| `D03` | `D03-A01` -> `UA-02`; `D03-A02` -> `UA-01`; `D03-A03` -> `UA-01.2`; `D03-A04` -> `UA-01.1`, `UA-01.3`, `UA-02`, `UA-02.1`, `UA-04`, `UA-04.1`; `D03-A05` -> `UA-04.2`, `SEG-A2N-03 [-> UN-03.3, UN-05.1, UN-05.3]` |
| `D04` | `D04-A01` -> `UA-02.2` |
| `D05` | `D05-A01` -> `UA-01`; `D05-A02` -> `UA-01.2`, `UA-01.2c`, `SEG-A2C-02 [-> UC-01.4]`; `D05-A03` -> `UA-01.1`, `UA-01.3`, `UA-02`, `UA-02.1` |
| `D06` | `D06-A01` -> `UA-08`, `UA-08.1`, `UA-08.3`; `D06-A02` -> `UA-08`, `UA-08.2`, `SEG-A2N-01 [-> UN-05.5]` |
| `D07` | `D07-A01` -> `UA-01.2a`; `D07-A02` -> `UA-02.5`; `D07-A03` -> `UA-07.3`, `SEG-A2C-01 [-> UC-05.1a]`; `D07-A04` -> `UA-02.1`; `D07-A05` -> `UA-07`; `D07-A06` -> `UA-07.1` |
| `D08` | `D08-A01` -> `UA-03`; `D08-A02` -> `UA-03.1`; `D08-A03` -> `UA-03.3`; `D08-A04` -> `UA-03.4`; `D08-A05` -> `UA-03.3`; `D08-A06` -> `UA-03.5`; `D08-A07` -> `UA-01.4`, `UA-07.2`; `D08-A08` -> `UA-03.7` |
| `D09` | `D09-A01` -> `UA-03.2`; `D09-A02` -> `UA-01.1`, `UA-03.2`; `D09-A03` -> `UA-03.6`; `D09-A04` -> `UA-03.4` |
| `D10` | `D10-A01` -> `UA-05.1`; `D10-A02` -> `UA-04`; `D10-A03` -> `UA-04.1`; `D10-A04` -> `UA-05.3`; `D10-A05` -> `UA-05.4`; `D10-A06` -> `UA-05.5`; `D10-A07` -> `UA-04.3`; `D10-A08` -> `UA-04.4a` |
| `D11` | `D11-A01` -> `UA-02.1`, `UA-03.2`, `UA-03.5` |
| `D12` | `D12-A01` -> `UA-03`, `UA-03.1`; `D12-A02` -> `UA-03.5` |
| `D13` | `D13-A01` -> `UA-05`; `D13-A02` -> `UA-05.2`; `D13-A03` -> `UA-05.5`; `D13-A04` -> `UA-05.6` |
| `D14` | `D14-A01` -> `UA-01.2a`; `D14-A02` -> `UA-04.3`; `D14-A03` -> `UA-01.2a` |
| `D15` | `D15-A01` -> `UA-01.2`, `SEG-A2C-03 [-> UC-03]`; `D15-A02` -> `UA-01.2`, `UA-01.2c`; `D15-A03` -> `UA-01.2b` |
| `D16` | `D16-A01` -> `UA-01.2b`; `D16-A02` -> `UA-01.2c`, `SEG-A2C-03 [-> UC-03, UC-04.1]`; `D16-A03` -> `UA-02`, `UA-08`, `UA-08.1`, `UA-08.2` |
| `D17` | `D17-A01` -> `UA-04.3`, `UA-04.4`; `D17-A02` -> `UA-03.2`, `UA-03.3`; `D17-A03` -> `UA-02.4`, `UA-03.6`, `UA-07.4`; `D17-A04` -> `UA-01.2`, `UA-01.2a`, `UA-08`, `UA-08.2`, `UA-08.3` |
| `D18` | `D18-A01` -> `UA-01.2a`, `UA-02.5`; `D18-A02` -> `UA-07.3`, `SEG-A2C-01 [-> UC-05.1a]`; `D18-A03` -> `UA-02.1`; `D18-A04` -> `UA-04.2`, `UA-07`, `UA-07.1` |
| `D19` | `D19-A01` -> `UA-01.2a`, `UA-02.5`; `D19-A02` -> `UA-07.3`, `SEG-A2C-01 [-> UC-05.1a]` |
| `D20` | `D20-A01` -> `UA-02`, `UA-04`; `D20-A02` -> `UA-02.4`, `SEG-A2N-02 [-> UN-05.3]`; `D20-A03` -> `UA-01.1`, `UA-02.3`; `D20-A04` -> `UA-01.2`, `UA-01.2b`; `D20-A05` -> `UA-01.3` |
| `D21` | `D21-A01` -> `UA-04`, `UA-04.3`; `D21-A02` -> `UA-02.4`, `UA-03`; `D21-A03` -> `UA-04.2`, `UA-05.4`, `SEG-A2N-03 [-> UN-03.3, UN-05.1, UN-05.3]` |
| `D22` | `D22-A01` -> `UA-04`; `D22-A02` -> `UA-02.3`, `UA-02.4`, `SEG-A2N-02 [-> UN-05.3]`; `D22-A03` -> `UA-01.1`, `UA-02.3`; `D22-A04` -> `UA-01.4`, `UA-04.2`; `D22-A05` -> `UA-04.2`, `UA-05.6`, `UA-07.2`, `UA-07.4`, `SEG-A2N-03 [-> UN-03.3]` |
| `D23` | `D23-A01` -> `UA-01.1`, `UA-04`; `D23-A02` -> `UA-02.3`, `UA-02.4`, `UA-03`, `SEG-A2N-02 [-> UN-05.3]`; `D23-A03` -> `UA-01`, `UA-04.2`, `SEG-A2N-03 [-> UN-03.3, UN-05.1, UN-05.3]` |
| `SEG-C2A` | `SEG-C2A-01` -> `UA-02.5`, `UA-05.4`, `UA-06.4`, `UA-07.4`; `SEG-C2A-02` -> `UA-01.2`, `UA-01.2b`, `UA-01.2c`; `SEG-C2A-03` -> `UA-03.1`; `SEG-C2A-04` -> `UA-01.2a`, `UA-06.2`; `SEG-C2A-05` -> `UA-08`, `UA-08.2` |
| `SEG-N2A` | `SEG-N2A-01` -> `UA-02.4`; `SEG-N2A-02` -> `UA-04.4`; `SEG-N2A-03` -> `UA-05.5`; `SEG-N2A-04` -> `UA-01.1`, `UA-06.2` |
