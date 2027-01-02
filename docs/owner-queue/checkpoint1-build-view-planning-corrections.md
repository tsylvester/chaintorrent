- **Kind:** finding against a build-view entry
- **Source:** Checkpoint 1 `orchestrate-planning` realignment (`HEAD = acd2aa80`, Waves 2–11 and Loop Pass 1 `author-document` / `validate-document` reports)
- **Blocks:** `docs/planning/technical-requirements/*.md` (`10` Move-and-Link entries + `README.md`), `docs/planning/technical-requirements.md` (`# Proposed File Tree` bullet omission), `docs/planning/milestones/*.md` (`10` refined entries + `README.md`), and refined `<package>/<folder>` rows / `README.md` in `docs/planning/dependency-map/*.md` (Phases `2a`–`2e`, `3a`, and `3c.3` `planning-correction`)
- **Status:** `open`
- **Resolution:** _(open until `orchestrate` applies all listed `planning-correction` items in Phase 2 and resolves this ledger item in the final committing `planning-correction` commit)_

---

# Checkpoint 1 Build-View `planning-correction` Queue

Consolidated build-view findings collected during Checkpoint 1 `orchestrate-planning` (`concept.md` updated `2027-01-01` + Owner Ruling A1 + `chaintorrent-action-brief.md` + `hash-card-conclusion.md` + `root-custody-recovery-ux-conclusion.md`). Under Move-and-Link ownership (`docs/agents/standards/planning/planning-documents/authoring.md`), none of these entries or refined `<package>/<folder>` rows were edited during `orchestrate-planning`; `orchestrate` routes them to **`planning-correction`** ahead of Phase `2a`–`2e` builds.

**Standing invariants enforced on every `planning-correction` edit:**
1. **Owner Ruling A1:** Keep `DeploymentHashCardProduct` as outside-in 20-slot `BS33` `chaintorrent-products::DeploymentHashCardProduct` (`b"CTED"`/`b"CTES"` `@v1`, zero `alloy-*`, binding `(card_id_64B, target_member_index)`), replacing the `Retired 2027-01-01` 24-slot `EvmAbiCodec`-coupled layout in place. Zero `EncryptedDeploymentRecord*` tokens.
2. **Owner Rename (`2027-01-01`):** Use `claimant_key_commitment_64B` (never `claimant_pq_key_commitment_64B`).
3. **`L0` `wasm32` check:** Apply `--exclude ct-test-support --target wasm32-unknown-unknown --no-default-features --locked` strictly to the `7` production `L0` crates (`ct-test-support` is native-host-only `[dev-dependencies]`).
4. **Frozen business-case docs:** Never edit `docs/planning/business-case*.md`.
5. **Retired IDs preserved:** Mark `Retired 2027-01-01`; never delete IDs or table rows.
6. **Research SSOT:** Remove active `../../research/blockchain.md` source links from build-view entries (external `L1-TC` `TorrentChain` / `chain-core` owns `blockchain.md`).
7. **Line length:** Every line strictly `< 1,000` characters; escape inner Markdown table pipes (`\|`).

---

## 1. Parent Prose Omission (`docs/planning/technical-requirements.md`)

- **`docs/planning/technical-requirements.md` (`# Proposed File Tree` bullet list, lines ~330–333):** The prose bullet list enumerates `9` of `10` Move-and-Link entries and omits the bullet for the existing `onboarding-identity-and-package-resolution-stage-concretes.md` entry (`concrete-install-stage`, `concrete-identity-stage`, `concrete-resolution-stage`). Add the missing Move-and-Link prose bullet linking to `technical-requirements/onboarding-identity-and-package-resolution-stage-concretes.md` (with `concrete-install-stage` noted as neutralized `L2` `chaintorrentd`-only and `concrete-resolution-stage` relocated to `L3` `chaintorrent-pkg`).

---

## 2. `docs/planning/technical-requirements/` Move-and-Link Entries (`10` Entries + `README.md`)

Remove retired `../../research/blockchain.md` from `**Sources:**` in every entry below and apply the Phase `2a`–`3a` package/layer decoupling alignments:

1. **`docs/planning/technical-requirements/foundation-and-core-primitives.md` (Phase 2a):**
   - Split `boundary-wrappers`, combined `canonical-codec` (`field_frame` + `evm_abi`), and `telemetry-capture` into `L0` `ct-boundary-wrappers`, `L0` `ct-canonical-frame` (`BS33`, zero `alloy-*`), native-host-only `[dev-dependencies]` `L0` `ct-test-support` (`--exclude ct-test-support` on `wasm32`), and Stage-1 `Base`-only `L1-CT` `ct-canonical-codec-evm`.
2. **`docs/planning/technical-requirements/host-cas-custody-settlement-and-application-stage-family-ports.md` (Phases 2b, 2c, 2e):**
   - Neutralize `L1-CT` `cas-port` (`u64` opaque Content Objects, `O(log N)` streaming verified slices, `<= 1 MiB` slice / `<= 2 MiB` frame, `ContentByteLimitPolicy`; retire `"tarball"` and `512 KiB`/`~64 MiB`/`1 GiB` caps).
   - Neutralize `L1-CT` `filesystem-port` (delete `PackageManagerConfigScope`/`ProjectConfigReadWrite`; add `ExtensionPrivateStore` + canonicalized `ConsentedExternalPathGrant`/`ProvisionalBackupSwap`) and `operator-escalation-port` (neutral saga/lease/compensation only).
   - Neutralize `L2` `install-stage-port` (`chaintorrentd` only; delete `VsCodeExtension`, `NpmBootstrap`, `DesktopTauri`, `RedirectApplied`, `SupportedPackageManager`, `PackageManagerRedirect`).
   - Relocate `L3` `package-host-port` / ECMA-427 PURL 5-axis `ecosystem-coordinate-port`, `ingest-port`, `redirect-port`, `resolution-stage-port`, and `publisher-proof-port` to `chaintorrent-pkg`.
   - Re-bind `claim-verifier-port` to 11-slot object-hash-bound `L0` `ct-core-types::ClaimVoucherProduct` (`ClaimSubjectKind { ContentObjectRoot64, HashCardId64 }`, `1..=64` sorted `subject_hashes_64B`, `claimant_key_commitment_64B`, `voucher_nonce`, plain `VerifierKeys`; retire `ClaimProofClassIdentifier`).
3. **`docs/planning/technical-requirements/remaining-os-saga-custody-adapters-and-cryptographic-cipher-delivery-thin-concrete-packages.md` (Phase 2a):**
   - Re-point `protocol-products`, `canonical-codec`, and `lattice-capability` references to `L0` (`ct-core-types`, `ct-canonical-frame`, `ct-crypto-merkle`, `ct-crypto-mldsa`, `ct-lattice-verify`) and `L1-CT` (`chaintorrent-products` with 20-slot `BS33` `DeploymentHashCardProduct` zero `alloy-*`, `ct-lattice-prover` importing `ct-lattice-verify`, and `ct-canonical-codec-evm`).
   - Note `adapter-operator-escalation-ipc` resides in `L2` `host-platform` while the `4` OS/saga adapters reside in `L1-CT` `torrent-core`.
4. **`docs/planning/technical-requirements/swarm-transport-peer-discovery-storage-and-seed-host-adapters.md` (Phases 2a, 3a):**
   - Re-point `protocol-products`/`canonical-codec` references to `L0`/`L1-CT` split crates.
   - Replace `[patch.crates-io]` `librqbit` overlay note with Phase 3a published `chaintorrent-librqbit` (`package = "..."`, private inside `adapter-transport-rqbit`).
   - Record Surface 4 `store_format_version` + `required_extensions[]` + two-release `@vN` write rollout on `adapter-storage-redb` and Surface 5 `/chaintorrent/<subproto>/<M.m.p>` `multistream-select` IDs.
5. **`docs/planning/technical-requirements/host-ipc-cas-package-host-and-upstream-ingest-adapters.md` (Phases 2b, 2e):**
   - Align `adapter-cas-filesystem` to neutral `u64` streaming CAS (`ContentByteLimitPolicy`, zero `"tarball"` / `1 GiB` cap).
   - Align IPC adapters to Surface 2 `host-ipc-sdk` `Hello`/`Ping` `[min, max]` domain groups (`host/v1.x`, `content/v1.x`, `chain/v1.x`, `ext.<id>/v1.x`).
   - Relocate npm adapters to `L3` `chaintorrent-pkg` PURL seams (`adapter-wire-{npm,cargo,pypi,git}` with local `dist.tarball` rewrite on `adapter-wire-npm`, `adapter-ingest-{npm,cargo,pypi,git-mirror}`, `adapter-redirect-{npm-cli,pnpm,yarn-berry,bun,cargo,pip,git}`).
6. **`docs/planning/technical-requirements/core-custody-publisher-authority-identity-and-sponsored-submission-adapters.md` (Phase 2a):**
   - Re-point `protocol-products`/`canonical-codec` references to `L0`/`L1-CT` split crates and note `L2` `adapter-custody-keyring` backs the non-exportable Key Custody Oracle (`PC-2`), preserving `IW-05` zero-churn `R-PORT-COMPAT` + `E-UX-05`.
7. **`docs/planning/technical-requirements/pre-fold-dag-orchestrator-and-unified-settings-catalogue.md` (Phases 2d, 2e):**
   - Replace `Retired 2027-01-01` 46-family `plan-orchestrator` with `#![forbid(unsafe_code)]` generic `L1-CT` `plan-engine` (`C: FamilyCatalog`, `CombinedCatalog<A, B>`, shedding `43` edges: `12` upward [`7` `L2` + `5` `L3`] + `31` non-`plan-engine` `L1-CT` domain-port edges; keeping only `ct-boundary-wrappers`, `{clock,idempotency-store,at-rest-cipher,operator-escalation}-port`, and `serde_json`).
   - Replace `Retired 2027-01-01` 70-variant union `settings-catalogue` with `L2` `host-settings` (`~62` universal host/core settings, shedding `4` `L3` edges, zero lower-layer extension-schema registry) plus closed `L3` product-owned settings.
8. **`docs/planning/technical-requirements/stage-1-base-chain-adapter.md` (Phase 2a):**
   - Re-point `protocol-products`/`canonical-codec` edges to `L0` `ct-boundary-wrappers` + `ct-core-types` (15-slot `HashCardProduct`, 9-slot `MetaRefProduct`, 11-slot `ClaimVoucherProduct` with `claimant_key_commitment_64B` & plain `VerifierKeys`), `L1-CT` `chaintorrent-products` (20-slot `BS33` `DeploymentHashCardProduct`, zero `alloy-*`), and `L1-CT` `ct-canonical-codec-evm`.
   - Track additive deferred seam `D-CHAIN-PORT-UNBOUND-ACCOUNT-VIEW` downstream of Milestone `#16a`.
9. **`docs/planning/technical-requirements/onboarding-identity-and-package-resolution-stage-concretes.md` (Phases 2b, 2e):**
   - Strip `L3` redirect/product variants from `L2` `concrete-install-stage` (shedding `4` upward `L3` edges; `chaintorrentd` + `host-settings` only).
   - Re-point `L1-CT` `concrete-identity-stage` to `L0`/`L1-CT` split crates (preserving `IW-05` `.ctrecovery.json` `v1` + `argon2` + `S0`–`S9` FSM).
   - Relocate `L3` `concrete-resolution-stage` to `chaintorrent-pkg` over PURL 5-axis `ecosystem-coordinate-port` and neutral `u64` streaming `cas-port`.
10. **`docs/planning/technical-requirements/sponsored-relayer-service.md` (Phase 2d, Phase 4.2):**
    - Rewire `apps/relayer/{error,composition,server}` onto generic `L1-CT` `plan-engine` (`RelayerBaseCatalog`, marking plan-selectable concrete/adapter imports `wiring`, `L0`+`L1-CT` only, zero `L2`/`L3` edges) and note relocation to `L4` `operated-services` as `services/relayer-base` (`publish = false`, zero recutting).
    - Replace any deferred mention of `Retired 2027-01-01` `adapter-chain-pq` with separate Phase 4 decoupled root `L4` `services/relayer-chain-pq` (consuming `L2` `adapter-chain-torrentchain` / `L1-TC` **Handoff 2**, zero `L3` edges).
11. **`docs/planning/technical-requirements/README.md`:** Update table summaries to match the 10 entries above (noting `L0`–`L4` layers, `plan-engine`, `host-settings`, `services/relayer-base`, and `IW-05` resolved summary on `core-custody-publisher-authority-identity-and-sponsored-submission-adapters.md`).

---

## 3. `docs/planning/milestones/` Refined Entries (`10` Entries + `README.md`)

### Exact Verbatim `Stories:` / `Unblocks:` Fixes (from `milestones.md` `validate-document` c1)

1. **`docs/planning/milestones/foundation-and-core-primitives.md` (line ~8):**
   - Replace ``- **Stories:** `US-DEV-SELF-HOST`, `US-PUB-ENCRYPTED-SWARM`, `US-PUB-SUPPLY-PRICING`, `US-HOLDER-INDEPENDENT-DECRYPT`, `US-DEV-SWARM-FALLBACK`, `US-HOLDER-RESELL-TRANSFER`, `US-DEV-BROWSER-DEMO`, `US-DEV-PAID-PUBLISH`, `US-DEV-COMPAT-CALIBRATION`.`` with ``- **Stories:** `US-DEV-SELF-HOST`, `US-PUB-ENCRYPTED-SWARM`, `US-PUB-SUPPLY-PRICING`, `US-HOLDER-INDEPENDENT-DECRYPT`, `US-DEV-SWARM-FALLBACK`, `US-HOLDER-RESELL-TRANSFER`, `US-DEV-PAID-PUBLISH`, `US-DEV-COMPAT-CALIBRATION`.``
2. **`docs/planning/milestones/host-cas-custody-settlement-and-application-stage-family-ports.md` (lines ~10–51):**
   - Remove `` `US-DEV-BROWSER-DEMO`, `` from `- **Stories:**` (monorepo-retired to `L-WEB` `chaintorrent-site`).
   - Append `; Multi-ecosystem PURL package and Git peer adapters` to `- **Unblocks:**`.
3. **`docs/planning/milestones/remaining-os-saga-custody-adapters-and-cryptographic-cipher-delivery-thin-concrete-packages.md` (lines ~8–59):**
   - Remove `` `US-DEV-BROWSER-DEMO`, `` from `- **Stories:**`.
   - In `- **Unblocks:**`, remove `Browser WebAssembly read-path demonstration; ` and append `; Downstream empirical calibration composition root; Multi-ecosystem PURL package and Git peer adapters`.
4. **`docs/planning/milestones/stage-1-base-chain-adapter.md` (line ~24):**
   - Append `; Downstream empirical calibration composition root` to `- **Unblocks:**`.
5. **`docs/planning/milestones/core-custody-publisher-authority-identity-and-sponsored-submission-adapters.md` (line ~21):**
   - Append `; Downstream empirical calibration composition root` to `- **Unblocks:**` (and update resolved `IW-05` summary blurb noting zero `custody-port` API churn `R-PORT-COMPAT` + `E-UX-05`).
6. **`docs/planning/milestones/onboarding-identity-and-package-resolution-stage-concretes.md` (line ~34):**
   - Update `- **Unblocks:**` from `Shared installation coordinator and local daemon composition roots; Project seed host and static site.` to `Shared installation coordinator and local daemon composition roots; Onboarding TypeScript shells and desktop/CLI control surfaces; Project seed host and static site; Downstream empirical calibration composition root.`
7. **`docs/planning/milestones/pre-fold-dag-orchestrator-and-unified-settings-catalogue.md` (lines ~8–27):**
   - Remove `` `US-DEV-BROWSER-DEMO`, `` from `- **Stories:**`.
   - In `- **Unblocks:**`, replace `Browser WebAssembly read-path demonstration.` with `Downstream empirical calibration composition root.`

### Structural Phase `2a`–`4` Scope Alignments Across All `10` Entries + `README.md`

- Apply the same Phase `2a`–`3a` layer/package decouplings listed in §2 above to the matching `Scope`, `Entry`, `Exit`, and `Deliverables` lines of all `10` entries in `docs/planning/milestones/` (`foundation-and-core-primitives.md`, `host-cas-custody-settlement-and-application-stage-family-ports.md`, `remaining-os-saga-custody-adapters-and-cryptographic-cipher-delivery-thin-concrete-packages.md`, `swarm-transport-peer-discovery-storage-and-seed-host-adapters.md`, `host-ipc-cas-package-host-and-upstream-ingest-adapters.md`, `core-custody-publisher-authority-identity-and-sponsored-submission-adapters.md`, `pre-fold-dag-orchestrator-and-unified-settings-catalogue.md`, `stage-1-base-chain-adapter.md`, `onboarding-identity-and-package-resolution-stage-concretes.md`, `sponsored-relayer-service.md`) and update `docs/planning/milestones/README.md` to match.

---

## 4. `docs/planning/dependency-map/` Refined Rows & `README.md`

All `23` fully-refined subgroup files plus the refined `<package>/<folder>` rows in the `3` mixed subgroup files (`host-custody-and-submission-adapters.md`, `workflows-and-composition.md`, `shells-services-and-release.md`) were left untouched during Checkpoint 1 `orchestrate-planning`. Update them via `planning-correction` by phase:

### Phase 2a (`L0` `7+1` Foundation Split & Owner Ruling A1 `DeploymentHashCardProduct`)
- **`foundation-and-core-primitives.md`:** Split into `L0` `ct-boundary-wrappers`, `L0` `ct-canonical-frame` (`BS33`, zero `alloy-*`), `L0` `ct-crypto-merkle`, `L0` `ct-crypto-mldsa`, `L0` `ct-lattice-verify`, `L0` `ct-core-types` (15-slot `HashCard`, 9-slot `MetaRefV1`, 11-slot `ClaimVoucher` with `claimant_key_commitment_64B`), `L0` `ct-chain-boundary` (**Handoff 1**), native-host-only `[dev-dependencies]` `L0` `ct-test-support` (`--exclude ct-test-support` on `wasm32`), `L1-CT` `ct-canonical-codec-evm`, `L1-CT` `chaintorrent-products` (20-slot `BS33` `DeploymentHashCardProduct`, zero `alloy-*`), and `L1-CT` `ct-lattice-prover` (importing `ct-lattice-verify`).
- **`cryptographic-delivery-families.md`, `ledger-and-swarm-ports.md`, `host-and-stage-ports.md`:** Update `chain-forms-port`, `chain-port`, and `sidecar-stage-port` to separate `L0` `HashCardProduct` from `1..N` `L1-CT` 20-slot `BS33` `DeploymentHashCardProduct`s (`(card_id_64B, target_member_index)`) and enforce BEP-52 outer-free (`p == 0`) vs. inner-priced (`p > 0`) `Entitlement` isolation.
- **`cryptographic-and-process-concretes.md`, `signature-and-chain-forms-concretes.md`, `kem-concretes.md`, `envelope-concretes.md`, `delivery-proof-concretes.md`, `core-custody-identity-and-sponsored-submission-adapters.md`:** Re-point imports to `L0`/`L1-CT` split crates (`concrete-chain-forms-pq` over `L0` `ct-chain-boundary`, zero `L1-TC` edge; `concrete-hashing-ct-merkle`/`concrete-kdf-kmac256`/`concrete-signature-ml-dsa-{65,87}` wrapping `L0` `ct-crypto-*`).
- **`host-custody-and-submission-adapters.md` (refined rows `adapter-chain-base/*`, `concrete-sidecar-stage/*`):** Re-point `adapter-chain-base/*` to `L0` `ct-core-types` + `L1-CT` `ct-canonical-codec-evm` + 20-slot `BS33` `chaintorrent-products::DeploymentHashCardProduct` (tracking `D-CHAIN-PORT-UNBOUND-ACCOUNT-VIEW`); enforce `(card_id_64B, target_member_index)` coherence and BEP-52 `p == 0`/`p > 0` isolation in `concrete-sidecar-stage/*`.

### Phase 2b (Neutral `u64` Content Objects & Streaming Outboard)
- **`cas-package-and-ingest-ports.md`, `consumption-and-delivery-stage-ports.md`, `resolution-install-and-publish-stage-ports.md`, `cas-package-ingest-and-redirect-adapters.md`:** Delete `"tarball"`, `StandardPackage64MiB`, and `512 KiB`/`~64 MiB`/`1 GiB` object caps across `cas-port`, `first-finder-stage-port`, `publish-stage-port`, `ingest-port`, and `adapter-cas-filesystem`; specify `u64` Content Objects, `<= 1 MiB` slice / `<= 2 MiB` frame, `O(log N)` streaming outboard sessions, fail-closed missing-`Content-Length` byte counting, and adapter `ContentByteLimitPolicy`.

### Phase 2c (Neutral `filesystem-port` & `operator-escalation-port`)
- **`process-and-custody-ports.md`, `process-and-custody-adapters.md`:** Delete `PackageManagerConfigScope` and `ProjectConfigReadWrite` from `filesystem-port`; add `ExtensionPrivateStore` and canonicalized `ConsentedExternalPathGrant` (`ProvisionalBackupSwap`). Delete package redirect/toolchain variants from `operator-escalation-port` (neutral saga/lease/compensation only); note `adapter-operator-escalation-ipc` in `L2` `host-platform`.

### Phase 2d (Generic `plan-engine` & `FamilyCatalog`)
- **`workflows-and-composition.md` (refined rows `plan-orchestrator/*`):** Replace `Retired 2027-01-01` 46-family `plan-orchestrator` with `#![forbid(unsafe_code)]` generic `L1-CT` `plan-engine` (`C: FamilyCatalog`, `CombinedCatalog<A, B>`, shedding `43` edges: `12` upward + `31` non-`plan-engine` `L1-CT` domain-port edges).
- **`shells-services-and-release.md` (refined rows `apps/relayer/*`):** Rewire `apps/relayer/{error,composition,server}` onto `L1-CT` `plan-engine` (`RelayerBaseCatalog`, marking plan-selectable concrete/adapter imports `wiring`, `L0`+`L1-CT` only, zero `L2`/`L3` edges) and relocate `apps/relayer` (`publish = false`) to `L4` `operated-services` as `services/relayer-base`.

### Phase 2e (`L3` PURL Seams, Neutral Base Install / `host-settings`, & Object-Hash-Bound `ClaimVoucher`)
- **`cas-package-and-ingest-ports.md`, `host-service-and-redirect-ports.md`, `settlement-and-claim-ports.md`, `resolution-install-and-publish-stage-ports.md`, `cas-package-ingest-and-redirect-adapters.md`:** Relocate `package-host-port` / ECMA-427 PURL 5-axis `ecosystem-coordinate-port`, `ingest-port`, `redirect-port`, `resolution-stage-port`, and `publisher-proof-port` (plus `adapter-*-npm` → `adapter-wire-npm`, `adapter-ingest-npm`, `adapter-redirect-npm-cli`) to `L3` `chaintorrent-pkg`; update `claim-verifier-port` to 11-slot object-hash-bound `ClaimVoucher` (`1..=64` sorted `subject_hashes_64B`, `claimant_key_commitment_64B`, `voucher_nonce`, plain `VerifierKeys`; retire `ClaimProofClassIdentifier`).
- **`resolution-install-and-publish-stage-ports.md`, `onboarding-identity-and-resolution-stage-concretes.md`:** Strip `L3` variants from `L2` `install-stage-port` and `concrete-install-stage` (`chaintorrentd` only, shedding `4` upward `L3` edges).
- **`workflows-and-composition.md` (refined rows `settings-catalogue/*`):** Replace `Retired 2027-01-01` 70-variant `settings-catalogue` with `L2` `host-settings` (`~62` universal settings, shedding `4` `L3` edges; zero lower-layer extension-schema registry) + closed `L3` product settings.

### Phase 3a & 3c.3 (Fork Retirement, Surface 4/5 Versioning, & `adapter-chain-pq` Retirement)
- **`swarm-and-storage-adapters.md`, `platform-boundary-adapters.md`, `host-lifecycle-keystore-and-firewall-adapters.md`, `custody-and-identity-ports.md`:** Retire `[patch.crates-io]` (`tracing-core >= 0.1.38`, `chaintorrent-halo2curves`, `chaintorrent-librqbit`); record Surface 4 `store_format_version`/`@vN` on `adapter-storage-redb` and Surface 5 `/chaintorrent/<subproto>/<M.m.p>` IDs; preserve `custody-port` zero-churn `R-PORT-COMPAT`.
- **`host-custody-and-submission-adapters.md` (refined rows `adapter-chain-pq/*`):** Retire in-repo `adapter-chain-pq` and private `contracts/pq` (`Retired 2027-01-01` to external `L1-TC` `TorrentChain` / `chain-core`) in favor of `L2` `host-platform` `adapter-chain-torrentchain` consuming `L0` `ct-chain-boundary` (**Handoff 1**) and external `L1-TC` **Handoff 2** (`torrentchain-client`, optional `torrentchaind`, `chain/v1.x` RPC, `b_freeze_importer`).
- **`docs/planning/dependency-map/README.md`:** Update `## Declared Subgroup Files` summaries (`L0` `7+1`, `plan-engine`, `host-settings`, `host-ipc-sdk`/`wasm-host`/`adapter-chain-torrentchain`, `ext-pkg-host`, `services/{relayer-base,relayer-chain-pq,package-claim-verifier,seed-host}`, `L-WEB` `chaintorrent-site`, `L1-CT` `apps/calibration`) to match the updated subgroup files.
