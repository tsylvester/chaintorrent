# Research Scratchpad: `Q-ONBOARDING-AND-PROGRESSIVE-GATES` (Step 6)

- **Research Area:** `root-custody-recovery-ux`
- **Question ID:** `Q-ONBOARDING-AND-PROGRESSIVE-GATES`
- **Step Bridged:** Step 6 — Right-sized onboarding, cache-only isolation, and progressive backup gating
- **Requirements & Interpretations Addressed:** `R-ONBOARDING-CACHE-ONLY`, `R-NO-SILENT-FORK`, `R-PORT-COMPAT`, `R-CROSS-OS-SURFACE-A11Y`, `R-SECRET-HYGIENE-PQ`, `P-HOLDER-LIABILITY`, `P-TREAT-DRAFT-AS-LEAD`, `I-PROGRESSIVE-GATES`, `SI-11`, `SI-14`, `SI-15`, `SI-18`, `SI-19`, `SI-20`, `PC-01`, `PC-03`, `RO-02`, `IW-05`, `FF-01`–`FF-09`, `PR-08`, `PR-10`, `ST-04`, `ST-05`, `ST-07`, `XA-02`, `XA-03`, `AS-01`, `AS-02`, `AS-03`, `AS-04`, `AS-05`, `AS-09`, `AS-10`, `AS-14`–`AS-16`, `AS-22`, `AS-23`, `AS-26`, `AS-28`–`AS-30`.
- **Date:** 2026-12-27

---

## 1. Pre-Work Notebook Check & Epistemic Separation

- **Notebook & Critical Path Checked:** [root-custody-recovery-ux-research-notebook.md](../../root-custody-recovery-ux-research-notebook.md) and [root-custody-recovery-ux-critical-path.md](../../root-custody-recovery-ux-critical-path.md). No prior settled (`S-`) or excluded (`X-`) entries exist in the notebook yet; Step 1 is closed. No settled or excluded entry is reopened.
- **Draft Lead Disposition (`P-TREAT-DRAFT-AS-LEAD`):** [Root Custody Recovery UX.md](../../Root%20Custody%20Recovery%20UX.md) is treated strictly as an unverified lead; every claim is re-tested against committed ChainTorrent contracts (`E-ONB-CHAINTORRENT-CONTRACTS`) and primary external usability/ceremony sources (`E-ONB-INDUSTRY-CEREMONIES`, `E-ONB-USABILITY-AND-NIST`).
- **Epistemic Separation:**
  - **Section 2** states sourced facts strictly from captured primary texts (`docs/research/papers/rcr-onb-*.md`) and explicit evidence gaps.
  - **Section 3** states area deductions and the five concrete flaws/omissions uncovered in the unverified draft.
  - **Sections 4–7** state proposed compositions (`C-`), exclusions (`X-`), settled rules (`S-`), and evidence entries (`E-`) closing Step 6 and `I-PROGRESSIVE-GATES`.

---

## 2. Primary-Source Evidence Captured & Explicit Gaps

| Proposed ID | Exact Source Identity & Version | Passages Examined | Capture File | Evidence Level |
| --- | --- | --- | --- | --- |
| `E-ONB-CHAINTORRENT-CONTRACTS` | Committed ChainTorrent docs (`concept.md`, `MVP Application Requirements.md`, `MVP Execution Trace.md`) and Rust ports (`install-stage-port`, `settings-catalogue`, `resolution-stage-port`, `identity-stage-port`, `publish-stage-port`, `claim-stage-port`) | `PCN-CACHE-ONLY-MODE`, `SI-11`/`14`/`15`/`18`–`20`, `PC-01`/`03`, `RO-02`, `IW-05`, `FF-01`–`09`, `AS-01`–`30`, `InstallOperatingMode`, `InstallConsentItem`, `InstallCheckpointKind`, `UninstallPreservationPolicy`, `CacheOnlyConflictKind` | [rcr-onb-chaintorrent-install-settings-contracts.md](../../../papers/rcr-onb-chaintorrent-install-settings-contracts.md) | **reviewed** |
| `E-ONB-INDUSTRY-CEREMONIES` | Bitcoin Design Guide (`bitcoin.design/guide/daily-spending-wallet/backup-and-recovery/`), MetaMask Support (`support.metamask.io`), GitHub 2FA Docs (`docs.github.com`), Signal PINs Blog (May 19, 2020, `signal.org/blog/signal-pins/`), 1Password (`support.1password.com/emergency-kit/`), Proton (`proton.me/support/set-account-recovery-methods`) | Progressive/deferred backup milestones, "Remind me later" trade-offs, post-download confirmation gates, Signal PIN spaced-repetition intervals & opt-out, dry-run backup verification ceremonies | [rcr-onb-progressive-backup-and-industry-ceremonies.md](../../../papers/rcr-onb-progressive-backup-and-industry-ceremonies.md) | **reviewed** |
| `E-ONB-USABILITY-AND-NIST` | Fröhlich (DIS '21, `n=34`), Mai (SOUPS '20, `N=29`), Voskobojnikov (CHI '21, `6,859` UX reviews), Mangipudi (CCS '23, `N=357`), Gerlitz (SOUPS '23, `78` sites), Höltervennhoff (USENIX '24, `N=281`), Eleshin (CHI '25, `N=643`), NIST SP 800-63B-4 (Aug 2025), NIST SP 800-57 Pt.1 Rev.5 (May 2020) | Seed-phrase abandonment, ~58% reset fallacy, multi-device mental-model gaps, missing setup warnings (`28/78`), password-manager dominance, post-enrollment binding controls, pre-operational backup testing & zeroization | [rcr-onb-usability-and-nist-guidance.md](../../../papers/rcr-onb-usability-and-nist-guidance.md) | **abstract** (studies & SP 800-57) / **reviewed** (SP 800-63B-4) |

### Explicit Evidence Gaps
1. No published peer-reviewed usability study has yet measured ChainTorrent's exact JavaScript-developer `npx chaintorrent` / VS Code onboarding conversion funnel; abandonment and mental-model risks are grounded by transfer from cryptocurrency-wallet and E2EE email cohorts (`E-ONB-USABILITY-AND-NIST`, `abstract`) and should be validated locally via privacy-preserving `RO-03` metrics during dogfooding.
2. Full PDF appendices of the academic papers in `E-ONB-USABILITY-AND-NIST` were not downloaded locally (`abstract` level).
3. Step 6 assumes Step 3's primary encrypted `.ctrecovery.json` bundle (Argon2id + `KMAC256` key commitment + `AES-256-GCM` + AAD metadata) and Step 5's fail-closed restore state machine (`S0`–`S9`) as adjacent chain layers; Step 6 adds zero new cryptographic primitives and zero changes to `custody-port`, `install-stage-port`, or `settings-catalogue` (`R-PORT-COMPAT`).

---

## 3. Critical Audit of Unverified Draft (`P-TREAT-DRAFT-AS-LEAD`) & Area Deductions

Critically re-testing [Root Custody Recovery UX.md](../../Root%20Custody%20Recovery%20UX.md) against `E-ONB-CHAINTORRENT-CONTRACTS`, `E-ONB-INDUSTRY-CEREMONIES`, and `E-ONB-USABILITY-AND-NIST` exposes **five concrete flaws and omissions** in the draft:

1. **Internal Draft Contradiction on Fresh-Profile Onboarding:** Section 4 of the draft claimed *"Default mode creates the identity silently, shows a non-blocking badge"*, whereas Section 5 (Option B) specified *"Explicit first-screen choice: Create new local identity vs. Restore existing identity"*. Silent creation directly violates `R-NO-SILENT-FORK` (`IW-05`) whenever a returning developer installs on a fresh or wiped machine; only an explicit, low-friction two-branch choice (`IdentityOnboardingMode::{CreateNewIdentity, ImportExistingIdentity}`) satisfies both `R-NO-SILENT-FORK` and `SI-19`.
2. **Flawed Setup-Time Verification Ceremony:** Draft Section 5 Option B described setup verification as *"re-opens the saved bundle in memory with the user's passphrase"*. Reusing the creation-time in-memory passphrase buffer only checks disk write integrity — it fails to prove the user actually saved/recorded the passphrase (or stored the file in their chosen password manager / folder). True round-trip verification (`E-ONB-INDUSTRY-CEREMONIES`, `E-ONB-USABILITY-AND-NIST` NIST SP 800-57 Rev. 5) MUST zeroize the creation buffer first, re-read the saved `.ctrecovery.json` from disk, and require **fresh user re-entry** of the passphrase/Recovery Key before decryption and commitment verification.
3. **Omitted Action-Surface Edge Cases (`I-PROGRESSIVE-GATES`):** The draft listed only 4 generic blocking triggers (`PC-01`, `PC-03`, `RO-02`, `IW-05` `Reader` pairing) and omitted:
   - **First Finder escrow bootstrap (`FF-01`–`FF-08`, `AS-10`)** — must be explicitly **non-blocking** (background job, `$0.00`, zero publisher rights, random non-seed-derived escrow secret, First-Finder-independent grants `CD-05` & claims `PC-04`).
   - **Mode switching (`CacheOnly` → `FullNetworked` and `FullNetworked` → `CacheOnly`)** — governed by `XA-02` local presence in `settings-catalogue` and transitioning cleanly into the two-branch identity choice without premature blocking backup.
   - **Paid secondary resale (`LC-05`, `AS-15`)** and **explicit `ML-DSA-87` PQ-anchor rotation (`LC-01`, `RotatePqKeyCommitment`)** — must be blocking gates.
   - **Post-backup staleness invalidation (`StaleNeedsRebackup`)** — e.g., when `PublisherDerivationSeed` is newly provisioned for first explicit publish after an earlier holder-only backup, or after `pq_anchor_commitment` rotation!
4. **Omitted Lifecycle Survival Across `SI-14`, `SI-15`, and `SI-18`:** The draft never defined where backup-verification status lives, how it stays secret-free (`ST-04`), or how it survives `SI-14` idempotent reinstall, `SI-15` interrupted install across `install-stage-port`'s 9 checkpoints, and `SI-18` state-preserving vs. explicit-removal uninstall.
5. **Unchecked Alignment with Committed `install-stage-port` and `settings-catalogue`:** Checking `E-ONB-CHAINTORRENT-CONTRACTS` proves that `ConsentItemIdentifier::RecoveryConfirmation.shown_at_install()` is ALREADY `false`, `InstallConsentItem::admitted_in_cache_only()` ALREADY excludes `CustodyUserPresence` and `RecoveryConfirmation`, and `settings-catalogue/admission` ALREADY refuses every identity/publisher setting in `CacheOnly` — confirming our Step 6 design fits existing committed Rust contracts with **zero port churn** (`R-PORT-COMPAT`).

---

## 4. Detailed Design Across All Four Required Dimensions

### 4.1 `PCN-CACHE-ONLY-MODE` (`SI-20`, `AS-30`) Zero-Identity / Zero-UX Isolation Boundary

Grounded directly in `E-ONB-CHAINTORRENT-CONTRACTS` (`install-stage-port`, `settings-catalogue`, `resolution-stage-port`, `SI-20`, `AS-30`):

| Boundary Dimension | Strict Invariant in `InstallOperatingMode::CacheOnly` | Committed Enforcement Mechanism |
| --- | --- | --- |
| **Identity & Custody** | Zero `holder_seed`, zero `PrincipalId`, zero custody blobs, zero `ICustodyPort` or `IIdentityStagePort` invocations. | `InstallStagePlanParams::try_new` enforces `CacheOnly <=> IdentityOnboardingMode::DisabledCacheOnly`; `onboarding_secret: None`; `InstallReceiptOutput::{identity_anchor_commitment, did_document_anchor}: None`. |
| **Install Consent Surface** | Only `OsPermissionOrFirewall` and `PackageManagerRedirect` admitted; `FirstRunClosureDisclosure::NotApplicableCacheOnly`. | `InstallConsentFormDescriptor::try_new` refuses `AutomaticGrantRequests`, `CiphertextPrefetch`, `CustodyUserPresence`, `RecoveryConfirmation`, and `PaidDogfoodFunding`. |
| **Recovery UX Surface** | **Zero** two-branch *Create vs. Restore* prompt, **zero** *"Identity not backed up"* badge, **zero** progressive backup gates, **zero** recovery CLI/Tauri/VS Code banners. | Daemon reports `BackupStatus::NotApplicableCacheOnly` identically across CLI, Tauri, and VS Code. Explicit `chaintorrent identity backup|restore` commands fail closed with an actionable `XA-04` message: *"ChainTorrent is running in cache-only mode (`SI-20`). Switch to default mode to create or restore an identity."* |
| **Runtime Network & Settings** | Only `[LocalPlaintextCas, IngestSource]` active (`AS-30`); zero chain, relayer, or swarm traffic; zero First Finder bootstrap. | `ResolutionOperatingMode::CacheOnly`; `settings-catalogue/admission` refuses enabling auto-grants, prefetch, First Finder, port mapping, remote telemetry, or ANY identity/publisher setting (`CacheOnlyConflictKind::IdentityOperationDisallowed`). |

#### Mode-Switch Transitions (`CacheOnly` ↔ `FullNetworked`)
- **Switching `CacheOnly` → `FullNetworked` (Default Mode):**
  1. Triggered via CLI, Tauri, or VS Code settings mutation of `SettingIdentifier::CacheOnlyMode = false`.
  2. Requires `IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence` (`XA-02`, `ST-05`) and records the transition in `consent_trace`.
  3. Presents the exact `SI-20` `FullNetworked` consent items (`AutomaticGrantRequests`, `CiphertextPrefetch`, and `FirstRunClosureDoublingDisclosure`).
  4. Checks `S0_PROFILE_GATE` for existing preserved `Root` custody:
     - *If preserved `Root` custody already exists from a prior `FullNetworked` session:* Resumes that exact identity and its persisted `BackupVerificationReceipt` intact without duplicating identity or prompting fresh creation (`SI-14`).
     - *If zero custody blobs exist (typical first switch from `CacheOnly`):* Enters the **two-branch fresh-profile identity gate** (*"Create new local identity"* vs. *"Restore existing identity"*). If creating new, initializes `Root` custody immediately with `BackupStatus::Unbacked` (non-blocking reminder badge) and enforces progressive blocking gates before the first high-stakes action — **never** forcing a blocking backup wall during the mode switch itself.
- **Switching `FullNetworked` → `CacheOnly`:**
  1. Requires `XA-02` local presence (`ST-05`) and records consent in `consent_trace`.
  2. Disables `AutomaticGrantRequests`, `PrefetchCiphertextPendingGrants`, `FirstFinderBootstrapAllowed`, and remote seeding/network activity atomically so `settings-catalogue` admission succeeds.
  3. **Preserves** existing OS-keystore custody blobs and `BackupVerificationReceipt` intact on disk (never silently deleting keys, matching `SI-18` default preservation) while suspending all recovery badges/prompts until `FullNetworked` mode is re-enabled.

---

### 4.2 Default-Mode First-Run Onboarding (`SI-11`, `SI-19`, `AS-01`, `AS-02`, `AS-29`)

#### Onboarding Flow (Convergent Across `VsCodeExtension` `SI-01` and `NpmBootstrap` `SI-02`)
1. **Unavoidable Host & Mode Consents (`SI-19`, `SI-20`):**
   - OS permission/firewall consent (`OsPermissionOrFirewall`), explicit reversible npm redirect consent (`PackageManagerRedirect`, `SI-07`), operating mode choice (`FullNetworked` default vs. `CacheOnly`), and for `FullNetworked` the `SI-20` consent items (`AutomaticGrantRequests`, `CiphertextPrefetch`, and `FirstRunClosureDoublingDisclosure`).
2. **Profile Gate (`S0_PROFILE_GATE`):**
   - If healthy `Root` custody already exists (`SI-14` reinstall or `SI-18` default-uninstall-then-reinstall) → bypasses identity onboarding completely and preserves existing identity and `BackupStatus`.
   - If an unsettled install/recovery checkpoint lease exists (`SI-15`) → resumes via `ResumeByKey` without duplicating identity.
   - If fresh `Root` profile (zero custody blobs) → enters **Step 3 (Two-Branch Fresh-Profile Choice)**.
3. **Low-Friction Two-Branch Identity Choice (`S1_TWO_BRANCH_GATE` — `IdentityOnboardingMode`):**
   - Presents two co-equal, plain-language options:
     - **Option 1 (Default / 1-click / Enter): *"Create new local identity"*** (`IdentityOnboardingMode::CreateNewIdentity`):
       - Generates `holder_seed` into OS-keystore-backed `Root` custody (`ProvisionRootAuthority`), queues one-time relayer-sponsored `IW-03` identity binding + `pq_key_commitment` + PoP envelope-key registration, sets `BackupStatus::Unbacked`, and **immediately finishes onboarding without blocking on a backup ceremony**.
       - Displays a concise, non-blocking status banner/badge across CLI, Tauri, and VS Code: *"Local identity ready (not yet backed up). Back up anytime with `chaintorrent identity backup` — required before publishing, buying, or pairing devices."*
     - **Option 2: *"Restore existing identity"*** (`IdentityOnboardingMode::ImportExistingIdentity`):
       - Launches Step 5's fail-closed fresh-profile restore state machine (`S2_ARTIFACT_INTAKE` → `S7_COMMIT_ROOT_RECOVERY`).
       - **Hard `R-NO-SILENT-FORK` rule:** Cancelling or failing anywhere in Restore returns strictly to the two-branch gate (or exits cleanly) and NEVER silently falls back to Option 1 (*Create new local identity*).
4. **Headless / Scripted `AS-02` Parity (`npx chaintorrent`):**
   - Interactive TTY / Tauri / VS Code always displays the 1-keypress two-branch choice (adds ~2 seconds, zero manual typing, zero abandonment wall).
   - Non-interactive / CI / scripted runs (`--non-interactive` or closed stdin) fail closed on a fresh profile unless an explicit intent flag (`--identity=new` or `--identity=restore <bundle-path>`) is provided (never `--passphrase` on CLI args, `CR-07`), keeping `AS-02` deterministic and preventing accidental silent principal creation in scripts.
5. **Why This Resolves the Abandonment vs. Silent-Fork Dilemma:**
   - **Abandonment prevented (`E-ONB-USABILITY-AND-NIST`, `E-ONB-INDUSTRY-CEREMONIES`):** Fröhlich (DIS '21), Voskobojnikov (CHI '21), and Bitcoin Design Guide show that forcing upfront passphrase/seed transcription before first utility drives severe drop-off and insecure screenshot shortcuts. Deferring backup verification until the first high-stakes action keeps `AS-01`, `AS-02`, and `AS-29` completely unblocked and matches `ConsentItemIdentifier::RecoveryConfirmation.shown_at_install() == false`.
   - **Silent fork prevented (`R-NO-SILENT-FORK`, `IW-05`):** A returning developer on a fresh machine immediately sees *"Restore existing identity"* before any new `holder_seed` is generated.
   - **Reset fallacy countered (`E-ONB-USABILITY-AND-NIST`):** Unlike pure "Remind me later forever" wallets, high-stakes actions cannot proceed without verified backup + explicit non-resettable warning.

---

### 4.3 Exact Partition of ChainTorrent MVP Actions (`I-PROGRESSIVE-GATES`)

Every MVP action is partitioned strictly by **irreversible loss severity under `P-HOLDER-LIABILITY`** and **foreground vs. background execution semantics**:

| Tier | ChainTorrent MVP Action | Req / Scenario Refs | Gate Rule & UX Behavior | Rationale (Grounded in Contracts & Evidence) |
| --- | --- | --- | --- | --- |
| **Tier 0: Zero Recovery UX** | Cache-only install, cache-only `npm install`, CAS hit, cache-only health check | `SI-20`, `PR-06`, `AS-30`, `PCN-CACHE-ONLY-MODE` | Zero identity, zero badges, zero prompts, zero gates. | `InstallOperatingMode::CacheOnly` forbids identity & recovery consent items (`E-ONB-CHAINTORRENT-CONTRACTS`). |
| **Tier 1: Non-Blocking Reminder** | Default-mode first-run identity creation & `IW-03` sponsored initial bind/envelope registration | `SI-11`, `SI-19`, `IW-03`, `AS-01`, `AS-02` | Allowed with `Unbacked`; shows persistent non-blocking status badge/notice. | Avoids upfront onboarding abandonment (`E-ONB-USABILITY-AND-NIST`); `RecoveryConfirmation.shown_at_install() == false`. |
| **Tier 1: Non-Blocking Reminder** | `npm install` via local package host (CAS hit, local/swarm free decrypt, upstream fallback) | `PR-01`–`PR-09`, `AS-06`–`AS-09` | Allowed with `Unbacked`; never delays `npm install` (`PR-08`). | Blocking foreground package installs violates `PR-08` latency parity and `SI-19`. |
| **Tier 1: Non-Blocking Reminder** | Batched `$0.00` free grant requests (`PR-10`), background ciphertext prefetch (`PR-11`), & offline grant pickup | `PR-10`, `PR-11`, `LC-12`, `AS-14`, `AS-29` | Allowed with `Unbacked`; surfaces gentle contextual non-blocking milestone reminder once first closure reaches `Independent` (`PR-12`). | `$0.00` free grants are re-acquirable on loss; Bitcoin Design Guide milestone reminder (`E-ONB-INDUSTRY-CEREMONIES`) nudges users without stalling `AS-29`. |
| **Tier 1: Non-Blocking Reminder** | **First Finder escrow bootstrap** (`FF_BUILD`, escrow registration, self-grant, background seeding) | `FF-01`–`FF-08`, `PC-02`, `PC-04`, `CD-05`, `AS-09`, `AS-10`, `AS-12`, `AS-26` | **Strictly non-blocking.** Runs asynchronously after foreground install; emits non-blocking reminder on escrow win while `Unbacked`. | Background job runs after terminal/editor exits (`FF-03`, `AS-10`); strictly `$0.00` with zero publisher rights (`PC-02`); random escrow issuance secret is not seed-derived (`CR-05`); First Finder absence breaks neither future grants (`CD-05`, `AS-26`) nor maintainer claims (`PC-04`, `AS-16`). |
| **Tier 1: Non-Blocking Reminder** | **Switching `CacheOnly` → `FullNetworked`** (or `FullNetworked` → `CacheOnly`) | `SI-20`, `ST-05` | `XA-02` local-presence toggle + `SI-20` consents + two-branch fresh-profile gate (if no preserved custody); **non-blocking** for backup on new-identity creation. | Switching into default mode starts at the exact same zero-value baseline as fresh default install; preserves prior custody on reverse switch. |
| **Tier 1: Non-Blocking Reminder** | Voluntary seeding (`SW-03`), status/health/diagnostics (`IC-08`, `RO-05`), `$0.00` entitlement gift out, repair (`SI-16`), signed update (`SI-17`), default uninstall (`SI-18`) | `SW-03`, `IC-08`, `SI-16`–`SI-18` | Allowed with `Unbacked`; status/health views uniformly display `BackupStatus` across CLI, Tauri, and VS Code. | Zero irreversible value/authority lock-in; `SI-18` default uninstall preserves custody. |
| **Tier 2: Blocking Backup Gate** | **Explicit package publishing** (`PublishDeployment`, `DerivePublisherKeys`, `SetDynamicPricingAndMint`) | `PC-01`, `CR-05`, `FF-09`, `R10`, `AS-22`, `AS-23` | **BLOCKING.** Requires `BackupStatus::Verified` covering active `(principal_id, pq_anchor_commitment)` **AND** `includes_publisher_derivation_seed == true`. | Creates permanent publisher authority and Option H1 `KMAC256` `PublisherDerivationSeed` hierarchy (`publish-stage-port`). Provisioning `PublisherDerivationSeed` for the first time invalidates any prior holder-only backup (`StaleNeedsRebackup(PublisherSeedAdded)`), forcing a fresh backup containing both seeds before on-chain publish. |
| **Tier 2: Blocking Backup Gate** | **Maintainer escrow claim** (`ClaimEscrow` via `CT-CLAIM-VOUCHER-V1`, `PublishSuccessor`) | `PC-03`, `PC-05`, `PC-06`, `AS-16` | **BLOCKING.** Requires `BackupStatus::Verified` covering active `(principal_id, pq_anchor_commitment)` (and `includes_publisher_derivation_seed == true` whenever publisher seed is provisioned). | Permanently transfers protocol-level maintainer ownership and parameter-set authority to `claimant_identity` / `claimant_pq_commitment` (`claim-stage-port`); device loss permanently orphans claimed packages. |
| **Tier 2: Blocking Backup Gate** | **Paid entitlement acquisition** (primary purchase or secondary buy at `price > 0`) | `RO-02`, `LC-03`, `LC-10`, `PR-10`, `AS-15`, `SI-19` | **BLOCKING.** Requires `BackupStatus::Verified` matching active `(principal_id, pq_anchor_commitment)` before signing/funding payment lock. | Commits real buyer funds (`BuyerSelfFunded`) to an unrevocable asset; already user-initiated (`PR-10`) and aligns with `SI-19` (`RecoveryConfirmation` + `PaidDogfoodFunding`). |
| **Tier 2: Blocking Backup Gate** | **Paid secondary entitlement sale / transfer out** (`price > 0`) | `LC-05`, `CD-02`, `AS-15`, `US-HOLDER-RESELL-TRANSFER` | **BLOCKING.** Requires `BackupStatus::Verified` matching active `(principal_id, pq_anchor_commitment)` before posting delivery/lock settlement. | Destroys seller's entitlement (`EC-08`) and settles paid proceeds to the seller's principal; unbacked device loss forfeits proceeds and remaining holdings. |
| **Tier 2: Blocking Backup Gate** | **Pairing a `DeviceRole::Reader` device** (`CoordinateQ17gPairing` / `AdmitDevice`) | `IW-04`, `IW-05`, `LC-13` | **BLOCKING.** Requires `BackupStatus::Verified` matching active `(principal_id, pq_anchor_commitment)` before `XA-02` `Q17g` pairing starts. | `Reader` strictly never holds `holder_seed` or `ControlBranch` authority (`IW-04`, `IW-05`, `LC-13`). Directly neutralizes the documented multi-device mental-model fallacy (`E-ONB-USABILITY-AND-NIST`: Mangipudi CCS '23) where users assume a second paired device backs up their root identity. |
| **Tier 2: Blocking Backup Gate** | **Authority rotation & explicit `ML-DSA-87` PQ-anchor rotation** (`RotateAuthority`, `RotatePqKeyCommitment`, post-`ExplicitRotation` follow-up) | `IW-06`, `LC-01`, `X33` | **BLOCKING** prior to rotating `pq_key_commitment` or transferring authority, and sets `StaleNeedsRebackup(PqAnchorRotated)` immediately upon rotation completion so subsequent Tier 2 actions require re-exporting an updated bundle. | Rotating `pq_anchor_commitment` supersedes pre-rotation backup metadata; guarantees the user always holds a verified bundle aligned with current on-chain commitments. |
| **Tier 3: Pre-Destruction Confirm** | **Explicit destructive identity removal on uninstall** (`ExplicitRemoveIdentityAndRecovery` / `ExplicitRemoveAllUserState`) or explicit local identity purge | `SI-18`, `AS-05`, `XA-02` | Not a mandatory backup gate (user may intentionally discard an identity), **but** requires high-friction `XA-02` local-presence confirmation displaying `BackupStatus` + entitlement count + 1-click *"Back up before deleting"* escape hatch whenever `Unbacked` or `StaleNeedsRebackup`. | Honors `SI-18` explicit-removal autonomy while preventing accidental permanent lockout under the ~58% reset fallacy (`E-ONB-USABILITY-AND-NIST`: Eleshin CHI '25, Gerlitz SOUPS '23). |

#### Acceptance Scenario Non-Interference Proof (`AS-01`–`AS-30`)
- **`AS-01` (VS Code clean install), `AS-02` (`npx chaintorrent`), `AS-06`–`AS-14` (free resolution, First Finder, free lifecycle), `AS-29` (first-run independence), `AS-30` (cache-only):** **Zero Tier 2 blocking gates fire.**
- **`AS-15` (paid dogfood + resale), `AS-16` (maintainer claim), `AS-22` / `AS-23` (explicit publish), `IW-05` (`Reader` pairing):** **Tier 2 blocking gate fires cleanly in foreground**, seamlessly intercepting the user-initiated action, completing backup + round-trip verification once, and immediately resuming the gated action!

---

### 4.4 Setup-Time Round-Trip Verification Ceremony (Zero Plaintext Retention) & Lifecycle Survival

#### 4.4.1 Four-Phase Setup-Time Round-Trip Verification Protocol
Directly grounded in NIST SP 800-57 Rev. 5 pre-operational recovery testing (`E-ONB-USABILITY-AND-NIST`), 1Password/Proton dry-run verification (`E-ONB-INDUSTRY-CEREMONIES`), and `CR-07`/`ST-04`/`XA-02` (`E-ONB-CHAINTORRENT-CONTRACTS`):

1. **Phase 1 — `XA-02` Presence & Secret Generation / Entry:**
   - Daemon verifies `DeviceRole::Root` and obtains `XA-02` daemon-owned local-presence confirmation.
   - Displays concise non-resettable custody warning countering the ~58% reset fallacy (*"ChainTorrent has no central server and cannot reset your identity. Save both the `.ctrecovery.json` file and your passphrase safely."*).
   - User accepts a locally CSPRNG-generated 6-word EFF passphrase (or 8-word EFF, or 256-bit Recovery Key, or enters a custom `>= 15`-char passphrase via hidden-echo TTY / Tauri / VS Code prompt; never CLI args `CR-07`).
2. **Phase 2 — Atomic Export & Creation-Buffer Zeroization:**
   - Daemon reads `holder_seed` (and `publisher_derivation_seed` if present on `Root`) from `ICustodyPort`, wraps them into `.ctrecovery.json` (Step 3: fresh 32-byte salt, fresh 12-byte nonce, Argon2id + `KMAC256` `key_commitment` + `AES-256-GCM` + canonical AAD + optional `ML-DSA-87` `pq_provenance` seal), writes atomically (`temp file + fsync + atomic rename`) to the user-chosen path, and optionally emits the zero-secret Companion Recovery Sheet (Step 4).
   - **Mandatory zeroization before verification:** Daemon immediately zeroizes (`zeroize`) the creation passphrase buffer, derived `ikm`/`aead_key`, and transient `holder_seed`/`publisher_derivation_seed` copies in memory.
   - `BackupStatus` remains strictly **`Unbacked`** (or its previous value) at this point — **file creation alone NEVER marks a backup verified!**
3. **Phase 3 — Independent Round-Trip Verification Challenge (Storage + Human/Manager Round-Trip):**
   - **Step 3a (Independent File Re-Read):** User confirms the saved file path (or re-selects the `.ctrecovery.json` file after moving it to their password manager / backup drive). Daemon reads the bytes fresh from disk through the exact same `XA-01` bounded untrusted intake parser (`<= 32 KiB`, schema/KDF bounds, optional `ML-DSA-87` pre-KDF signature check).
   - **Step 3b (Fresh Secret Re-Entry):** Daemon prompts the user to **re-enter** the passphrase (or paste the 256-bit Recovery Key from where they saved it) via hidden-echo prompt — never pre-filled or auto-replayed from Phase 1.
   - **Step 3c (In-Memory Decrypt & Constant-Time Equality Match):** Daemon runs `Argon2id` + `KMAC256` constant-time `key_commitment` check + `AES-256-GCM` open into transient `SecretWrapper`, re-derives `(principal_id, handshake_commitment, pq_anchor_commitment)`, verifies exact equality against active `Root` custody AND verifies `subtle::ConstantTimeEq` equality on recovered `holder_seed` (and `publisher_derivation_seed` when present) against `ICustodyPort::ReadCustodiedMaterial` — strictly in volatile memory with zero disk writes and zero log emission.
   - **Step 3d (Immediate Zeroization):** Daemon immediately zeroizes (`zeroize`) the re-entered passphrase, derived wrapping key, and both transient `SecretWrapper` copies regardless of success or failure (`CR-07`). On wrong passphrase or corrupted file, offers retry (up to bounded attempts) or re-export without changing `BackupStatus`.
4. **Phase 4 — Secret-Free Receipt Persistence (`BackupVerificationReceipt`):**
   - Only after Step 3c succeeds, daemon atomically persists a **100% secret-free** `BackupVerificationReceipt` inside the `Configuration` store (`StorageTableId::Settings` / custody metadata) and appends a `ConsentItemIdentifier::RecoveryConfirmation` entry to `consent_trace`:
     - `receipt_version: "v1"` (additive-versioned)
     - `verified_principal_id: PrincipalId` (public)
     - `verified_pq_anchor_commitment: PqKeyCommitment` (`bytes64`, public)
     - `verified_bundle_sha256: [u8; 32]` (public file integrity digest; NOT a secret or passphrase hash)
     - `includes_publisher_derivation_seed: bool`
     - `binding_status_at_verification: BoundAtExport | UnboundAtExport`
     - `verified_at_unix_millis: u64` (from `clock-port`)
     - `verified_surface: SettingsSurfaceIdentifier` (`Cli` / `Desktop` / `VscodeExtension` / `Ipc`)
   - **Zero plaintext retention guarantee:** Zero `holder_seed` bytes, zero `publisher_derivation_seed` bytes, zero passphrase bytes, and zero passphrase hashes/KDF outputs are ever persisted in the receipt, logs, diagnostics (`AS-20`), or `ST-04` settings exports!
   - **On-Demand Dry-Run Re-Verification:** Exposes `chaintorrent identity backup verify <path>` (and Tauri/VS Code button) running Phase 3 anytime without mutating custody blobs or requiring a fresh machine.

#### 4.4.2 Deterministic Runtime `BackupStatus` Evaluation & Staleness Rules
At runtime, `evaluate_backup_status(active_root_custody, stored_receipt)` computes a closed 4-state status deterministically:
1. `NotApplicableCacheOnly` — when `CacheOnlyMode == true` (`SI-20`).
2. `Unbacked` — when `stored_receipt` is absent OR `stored_receipt.verified_principal_id != active.principal_id`.
3. `StaleNeedsRebackup(StaleBackupReason)` — when `stored_receipt.verified_principal_id == active.principal_id` AND either:
   - `stored_receipt.verified_pq_anchor_commitment != active.pq_anchor_commitment` (`Reason::PqAnchorRotated`), OR
   - `active.has_publisher_derivation_seed && !stored_receipt.includes_publisher_derivation_seed` (`Reason::PublisherSeedAdded`).
4. `Verified` — when `principal_id`, `pq_anchor_commitment`, and `publisher_derivation_seed` coverage all match active `Root` custody.
   - *Subtle note on `UnboundAtExport -> Bound`:* When an identity backed up before initial on-chain `IW-03` binding subsequently settles on chain, the verified pre-binding `.ctrecovery.json` still recovers the identical `holder_seed` and commitments, so `BackupStatus` remains `Verified` (no false Tier 2 block), while UI surfaces offer an optional non-blocking *"Refresh backup metadata to record on-chain binding"* hint so the updated bundle's AAD carries `BoundAtExport` (strengthening Step 5's missing-on-chain tamper check).
   - *Subtle note on fresh-profile restore initialization (Step 5 → Step 6 handoff):* Completing Step 5 `S7_COMMIT_ROOT_RECOVERY` from a `.ctrecovery.json` bundle in `PreserveBindings` mode proves the user already possesses a working file and passphrase, so `S8_POST_RECOVERY` initializes `BackupVerificationReceipt` directly to `Verified` (recording the restored bundle's `sha256` and active commitments). Completing restore in `ExplicitRotation` mode rotates `pq_anchor_commitment` on chain, so `S8_POST_RECOVERY` MUST set `StaleNeedsRebackup(PqAnchorRotated)` so the user exports and verifies an updated bundle before the next Tier 2 action.

#### 4.4.3 Survival Matrix Across `SI-14`, `SI-15`, and `SI-18`

| Lifecycle Event | Committed Contract Grounding (`E-ONB-CHAINTORRENT-CONTRACTS`) | Behavior of Custody Blobs & `BackupVerificationReceipt` | Failure / Edge-Case Invariant |
| --- | --- | --- | --- |
| **`SI-14` Idempotent Reinstall** (`AS-03`, `VsCodeExtension` or `NpmBootstrap`) | `InstallOperationKind::IdempotentReinstall`; `InstallStoreRootKind::Configuration.preserves_on_reinstall() == true` (only `Temporary` cleared); `ST-07` override preservation. | Both OS-keystore `Root` custody blobs AND `Configuration`-stored `BackupVerificationReceipt` + `consent_trace` survive untouched. `S0_PROFILE_GATE` detects existing healthy `Root` custody and skips `S1_TWO_BRANCH_GATE`. | Reinstall NEVER creates a duplicate principal, NEVER resets `Verified` to `Unbacked`, and NEVER falsely promotes `Unbacked` to `Verified`. |
| **`SI-15` Interrupted Install — Pre-Identity & Identity Checkpoints** (`AS-04`, checkpoints 1–9) | `InstallOperationKind::ResumeInterrupted`; 9 ordered `InstallCheckpointKind` checkpoints; lease-fenced `ResumeByKey` + `FencingToken` (`XA-03`). | Checkpoints 1–7: zero custody/receipt, resume enters checkpoint 8 (`S1_TWO_BRANCH_GATE`). Mid-checkpoint-8: `reconcile_custody` (`ResumeByKey`, Step 5 `S9`) settles one identity without duplication. Between 8–9: committed custody + `BackupStatus` preserved; resume runs checkpoint 9 `SI-13` active probe. | Zero duplicate identities and zero duplicate `IW-03` bindings. |
| **`SI-15` Interrupted Backup Ceremony** (crash during Phase 2 or Phase 3) | Atomic receipt commit occurs strictly in Phase 4 after round-trip verification passes (`XA-03`, `CR-07`). | Crash mid-export or mid-verification leaves prior `BackupStatus` intact (fail-closed) and cleans/overwrites any scratch file in `Temporary`. | Never falsely promotes an unverified or truncated file to `Verified`. |
| **`SI-18` Uninstall — Default** (`AS-05`, `PreserveUserStateDefault`) | `InstallOperationKind::StatePreservingUninstall`; `Configuration.preserves_on_default_uninstall() == true`, `PlaintextCas == true`; `preserves_identity_and_recovery() == true`. | Restores npm config & removes owned services (`OwnedCiphertext`, `DurableJob`, `LogsAndMetrics`, `Temporary` removed). **Preserves** OS-keystore custody blobs, `Configuration` store, `BackupVerificationReceipt`, and `consent_trace` intact. Subsequent reinstall finds the exact identity & `BackupStatus` seamlessly. User-saved external `.ctrecovery.json` files are never touched. | Reinstall after default uninstall does not fork principal or forget verified backup status. |
| **`SI-18` Uninstall — Explicit Removal** (`ExplicitRemoveIdentityAndRecovery` / `ExplicitRemoveAllUserState`) | `UninstallPreservationPolicy::requires_explicit_removal_confirmation() == true`; `XA-02` local presence. | Displays Tier 3 pre-destruction warning with current `BackupStatus` and *"Back up first"* escape hatch; upon confirmed deletion, purges OS-keystore custody blobs **AND clears `BackupVerificationReceipt`** atomically. External user-saved `.ctrecovery.json` files remain untouched. | Subsequent clean install starts fresh at `S1_TWO_BRANCH_GATE` with zero stale `Verified` receipt from the deleted identity. |
| **`ST-04` Settings Export / Import on Another Machine** (`AS-28`) | `ST-04` exports zero secrets and only custody references. | `BackupVerificationReceipt` is **host/identity-bound local state** and is NOT blindly imported as `Verified` on a different principal (runtime `evaluate_backup_status` checks `verified_principal_id == active.principal_id` and fails closed to `Unbacked` on mismatch). | Importing another machine's `ST-04` settings JSON can NEVER spoof `BackupStatus::Verified` on a new unbacked identity! |

---

## 5. Candidate Bridges Evaluated (Step 6)

### `C-ONB-TWO-BRANCH-PROGRESSIVE-ROUNDTRIP` — Strict Cache-Only Isolation + Two-Branch Fresh-Profile Gate + Tiered Progressive Blocking Gates + True Round-Trip Verification *(Recommended Bridge)*
- **Source & Version:** Proposed composition over committed ChainTorrent contracts (`E-ONB-CHAINTORRENT-CONTRACTS`: `install-stage-port`, `settings-catalogue`, `resolution-stage-port`, `identity-stage-port`, `publish-stage-port`, `claim-stage-port`, `MVP Application Requirements.md`) and primary industry/usability/standards evidence (`E-ONB-INDUSTRY-CEREMONIES`: Bitcoin Design Guide, GitHub, 1Password, Proton; `E-ONB-USABILITY-AND-NIST`: Fröhlich DIS '21, Mai SOUPS '20, Voskobojnikov CHI '21, Mangipudi CCS '23, Gerlitz SOUPS '23, Höltervennhoff USENIX '24, Eleshin CHI '25, NIST SP 800-63B-4, NIST SP 800-57 Rev. 5).
- **Mechanism:**
  1. Enforces zero-identity / zero-UX isolation in `PCN-CACHE-ONLY-MODE` (`SI-20`, `AS-30`) with clean `XA-02`-gated mode switching.
  2. Presents a 1-click two-branch fresh-profile gate (*Create new local identity* vs. *Restore existing identity*) in default mode, completing first-run free installs without blocking backup friction (`SI-11`, `SI-19`, `AS-01`, `AS-02`, `AS-29`).
  3. Partitions MVP actions strictly into Tier 0 (Cache-Only), Tier 1 (Non-Blocking Reminders: free installs, batched free grants, First Finder escrow bootstrap, mode switch), Tier 2 (Blocking Backup Gates: `PC-01` publish, `PC-03` claim, `RO-02` paid acquisition, paid secondary sale `LC-05`, `IW-05` `Reader` pairing, `RotatePqKeyCommitment` / `RotateAuthority`), and Tier 3 (Pre-Destruction Confirmation on `SI-18` explicit identity removal).
  4. Executes a 4-phase setup-time round-trip verification ceremony (zeroize creation buffer → independent disk re-read → fresh user passphrase re-entry → constant-time commitment & seed match → zeroize → persist secret-free `BackupVerificationReceipt` in `Configuration` store) with deterministic staleness invalidation (`PqAnchorRotated`, `PublisherSeedAdded`) and full `SI-14`/`SI-15`/`SI-18` survival.
- **Assumptions:**
  - Step 3's `.ctrecovery.json` bundle codec and Step 5's fail-closed restore state machine are wired in `apps/daemon`.
  - Step 7 exposes identical `XA-02` daemon-owned local-presence prompts and `BackupStatus` badges across `apps/cli`, `apps/desktop` (Tauri), and `shells/vscode-extension` (`IC-10`).
  - Users retain ultimate responsibility for safeguarding their saved `.ctrecovery.json` + passphrase after verification (`P-HOLDER-LIABILITY`).
- **Participants & Lifecycle Events:**
  - *Developer (`DeviceRole::Root` user):*
    - **Cache-Only Install:** Answers only OS/firewall + npm redirect consent; sees zero identity or recovery UI.
    - **Default Install (Fresh Profile):** Answers `SI-19`/`SI-20` consents + 1-click *Create* vs. *Restore*; installs free packages immediately; sees non-blocking backup badge.
    - **High-Stakes Action (Tier 2) or Voluntary Backup:** Completes `XA-02` presence + export + independent file re-read + fresh passphrase re-entry; gated action resumes seamlessly once `Verified`.
    - **Reinstall / Crash / Uninstall:** Preserves identity and `BackupStatus` automatically on `SI-14`/`SI-15`/`SI-18` default; sees loud Tier 3 warning before `SI-18` explicit removal.
  - *Install Coordinator & Daemon (`concrete-install-stage`, `apps/daemon`):*
    - Enforces `InstallOperatingMode::CacheOnly` isolation, 9-checkpoint `SI-15` resume (`ResumeByKey`), `S0`–`S1` profile gate, Tier 2 pre-flight `evaluate_backup_status` guard, 4-phase zero-plaintext round-trip verification, atomic `BackupVerificationReceipt` persistence in `Configuration`, and `consent_trace` logging (`ConsentItemIdentifier::RecoveryConfirmation`).
  - *`ICustodyPort` / `install-stage-port` / `settings-catalogue`:*
    - **Zero port or API churn** (`R-PORT-COMPAT`); all required modes, consent items, checkpoints, store-root preservation rules, and uninstall policies already exist in committed ports.
  - *Public Ledger (`Base` / `Chain_PQ`):*
    - Receives zero backup status, zero verification receipts, and zero ciphertext bundles (`R-SECRET-HYGIENE-PQ`).
- **Costs:** Minimal implementation overhead (one compact secret-free `BackupVerificationReceipt` schema + deterministic `evaluate_backup_status` predicate + pre-action Tier 2 guard hook in `apps/daemon`); zero new third-party crates; ~2 seconds extra on interactive fresh default install for the 1-click two-branch gate; ~30–60 seconds one-time verification ceremony strictly when entering a high-stakes Tier 2 workflow.
- **Cases Examined:** Clean VS Code install (`AS-01`); clean `npx chaintorrent` interactive & scripted (`AS-02`); cache-only install & reuse (`AS-30`); `CacheOnly -> FullNetworked` and `FullNetworked -> CacheOnly` toggles; free closure independence (`AS-29`); asynchronous First Finder escrow bootstrap (`AS-09`, `AS-10`, `AS-26`); holder-only backup followed later by first `PC-01` publish provisioning `PublisherDerivationSeed` (`StaleNeedsRebackup`); `PC-03` maintainer claim (`AS-16`); `RO-02` paid acquisition & paid resale (`AS-15`); `IW-05` `Reader` pairing; `RotatePqKeyCommitment` / `ExplicitRotation` staleness; `SI-14` reinstall (`AS-03`); `SI-15` crash at checkpoints 1–7, mid-checkpoint-8, between 8–9, and mid-backup ceremony (`AS-04`); `SI-18` default vs. explicit-removal uninstall (`AS-05`); cross-machine `ST-04` settings import spoofing check (`AS-28`).

---

## 6. Exclusions (Specific Failed Instances & Reopening Conditions)

1. **`X-ONB-MANDATORY-FIRST-RUN-BACKUP` — Mandatory Blocking Backup & Verification Ceremony During Default First-Run Installation (`SI-01` / `SI-02`)**
   - **Exact Failed Instance:** Blocking completion of `npx chaintorrent` or VS Code first-run installation on a mandatory `.ctrecovery.json` / recovery-phrase backup and verification quiz before allowing the user's first `$0.00` npm package install.
   - **Requirements Failed:** `R-ONBOARDING-CACHE-ONLY` (`SI-19` premature onboarding friction; directly contradicts committed `settings-catalogue` `ConsentItemIdentifier::RecoveryConfirmation.shown_at_install() == false`); empirically linked to severe novice onboarding abandonment and insecure screenshot shortcuts (`E-ONB-USABILITY-AND-NIST`: Fröhlich DIS '21, Voskobojnikov CHI '21; `E-ONB-INDUSTRY-CEREMONIES`: Bitcoin Design Guide).
   - **Reopen Only If:** The owner explicitly revises `SI-19` and `settings-catalogue` to mandate upfront blocking backup during `AS-01`/`AS-02` and accepts higher first-run drop-off.

2. **`X-ONB-SILENT-AUTO-CREATE-NO-BRANCH` — Silent Fresh-Profile Identity Generation Without Two-Branch Create/Restore Choice**
   - **Exact Failed Instance:** Silently generating a new `holder_seed` and binding a new on-chain principal on a fresh default-mode profile without presenting the explicit *"Create new local identity"* vs. *"Restore existing identity"* choice (as appeared inconsistently in §4 of the unverified draft `Root Custody Recovery UX.md`).
   - **Requirements Failed:** `R-NO-SILENT-FORK` (`IW-05` — returning developers on wiped or secondary machines silently create a different principal and orphan existing entitlements/publisher authority).
   - **Reopen Only If:** Never for interactive fresh `Root` profiles; scripted/CI runs may bypass interactive prompting only via an explicit caller-supplied `--identity=new` CLI flag.

3. **`X-ONB-REMINDER-ONLY-NEVER-BLOCK` — Dismissible Non-Blocking Reminders Only With Zero Blocking Gates Before High-Stakes Actions**
   - **Exact Failed Instance:** Relying exclusively on dismissible banners (*"Remind me later"* indefinitely, as in MetaMask's legacy flow `E-ONB-INDUSTRY-CEREMONIES`) and permitting `PC-01` explicit publishing, `PC-03` maintainer claims, `RO-02` paid acquisitions, paid secondary sales, or `IW-05` `Reader` pairing on an unbacked `Root` identity.
   - **Requirements Failed:** `R-ONBOARDING-CACHE-ONLY` ("ensuring backup before high-stakes actions") under `P-HOLDER-LIABILITY`; empirically refuted by the ~58% reset fallacy (`E-ONB-USABILITY-AND-NIST`: Eleshin CHI '25, Mai SOUPS '20), missing-warning lockout risks (`Gerlitz SOUPS '23`), and multi-device backup misconceptions (`Mangipudi CCS '23`).
   - **Reopen Only If:** The owner explicitly relaxes `R-ONBOARDING-CACHE-ONLY` to allow unbacked paid purchases, publishing, claims, and `Reader` pairing.

4. **`X-ONB-IN-MEMORY-PASSPHRASE-SELF-VERIFY` — Setup Verification That Reuses Creation-Time In-Memory Passphrase Without Fresh User Re-Entry**
   - **Exact Failed Instance:** Marking `BackupStatus::Verified` after decrypting the newly written `.ctrecovery.json` using the same in-memory passphrase buffer captured during bundle creation (as sketched in §5 Option B of the unverified draft `Root Custody Recovery UX.md`), or using an honor-system *"I have saved my backup"* checkbox alone (GitHub 2FA style `E-ONB-INDUSTRY-CEREMONIES`).
   - **Requirements Failed:** Fails operational recoverability assurance (`E-ONB-USABILITY-AND-NIST` NIST SP 800-57 Rev. 5; `E-ONB-INDUSTRY-CEREMONIES` 1Password/Proton verification lessons) because it proves neither that the user actually recorded the passphrase nor that they can locate/open the saved bundle from its destination.
   - **Reopen Only If:** A user explicitly opts into a machine-verified hardware-wrapped V2 slot (`C-V2-SEAM-HSM-WRAPPING`) where hardware unwrapping replaces human passphrase entry (and even then the hardware unwrap itself must execute round-trip).

5. **`X-ONB-BLOCKING-FIRST-FINDER-ESCROW` — Treating Background First Finder Escrow Bootstrap (`FF-01`–`FF-08`) as a Blocking Backup Gate**
   - **Exact Failed Instance:** Gating First Finder escrow bootstrap on `BackupStatus::Verified` or requiring interactive user backup confirmation during `FF_BUILD`.
   - **Requirements Failed:** `PR-08`, `FF-02`, `FF-03`, `AS-09`, `AS-10` (First Finder bootstrap MUST run asynchronously after foreground `npm install` and editor/CLI exit without blocking); also unnecessary under `PC-02`, `PC-04`, `CD-05`, `CR-05`, and `AS-26` (`$0.00`, zero publisher rights, random non-seed-derived escrow secret, First-Finder-independent grants and claims).
   - **Reopen Only If:** Protocol rules change so First Finder escrow acquires exclusive publisher authority or deterministic seed-derived escrow secrets.

6. **`X-ONB-MANDATORY-SPACED-PIN-NAGGING` — Mandatory Recurring Spaced-Repetition Passphrase Prompts After `BackupStatus::Verified`**
   - **Exact Failed Instance:** Requiring verified users to repeatedly re-enter their recovery passphrase on a mandatory spaced-repetition schedule (`12h -> 1d -> 3d -> 7d -> 14d`, Signal PIN style `E-ONB-INDUSTRY-CEREMONIES`) even when no key rotation or publisher-seed addition has occurred.
   - **Requirements Failed:** `R-ONBOARDING-CACHE-ONLY` / developer UX ergonomics (`SI-19` minimal interaction discipline). Signal itself had to add a disable toggle after user backlash because recurring memorization prompts optimize for short memorized 4-digit PINs, whereas empirical E2EE data (`E-ONB-USABILITY-AND-NIST`: Höltervennhoff USENIX '24) shows users primarily store recovery credentials in password managers.
   - **Reopen Only If:** Empirical dogfooding shows high forgotten-passphrase rates among users who opt out of both password managers and printed Companion Recovery Sheets (in which case an *opt-in* periodic verification reminder may be offered, never mandatory).

---

## 7. Final Answer & Proposed Notebook Entries (`Q-ONBOARDING-AND-PROGRESSIVE-GATES`)

### Answer Summary
Step 6 closes `I-PROGRESSIVE-GATES` and satisfies `R-ONBOARDING-CACHE-ONLY`, `R-NO-SILENT-FORK`, `R-PORT-COMPAT`, and `R-SECRET-HYGIENE-PQ` via `C-ONB-TWO-BRANCH-PROGRESSIVE-ROUNDTRIP`:
1. **`PCN-CACHE-ONLY-MODE` (`SI-20`, `AS-30`)** enforces complete zero-identity / zero-UX isolation (already structurally enforced by `install-stage-port`, `resolution-stage-port`, and `settings-catalogue`), with `XA-02`-gated `CacheOnly` → `FullNetworked` switching entering the normal two-branch fresh-profile gate (or resuming preserved prior custody) without premature blocking backup friction, and `FullNetworked` → `CacheOnly` preserving existing custody and `BackupVerificationReceipt` intact.
2. **Default-mode first-run onboarding (`SI-11`, `SI-19`, `AS-01`, `AS-02`, `AS-29`)** presents a 1-click two-branch choice (*"Create new local identity"* vs. *"Restore existing identity"*), preventing silent new-principal creation on wiped machines (`R-NO-SILENT-FORK`) while allowing new identities to complete onboarding immediately with `BackupStatus::Unbacked` and a persistent non-blocking status badge — avoiding documented upfront seed-phrase abandonment (`E-ONB-USABILITY-AND-NIST`, `E-ONB-INDUSTRY-CEREMONIES`).
3. **Exact progressive action partition (`I-PROGRESSIVE-GATES`):**
   - *Tier 0 (Zero UX):* Cache-only mode operations (`SI-20`, `AS-30`).
   - *Tier 1 (Non-Blocking Reminders):* Default identity creation (`AS-01`/`AS-02`), free package installs (`PR-01`–`PR-09`), batched `$0.00` grant requests & prefetch (`PR-10`/`PR-11`/`AS-29`), **First Finder escrow bootstrap (`FF-01`–`FF-08`, `AS-09`/`AS-10`)**, mode switches, voluntary seeding, status/diagnostics, repair, updates, and default uninstall.
   - *Tier 2 (Blocking Backup Confirmation Gates):* **`PC-01` explicit publishing** (also requiring `includes_publisher_derivation_seed == true`), **`PC-03` maintainer escrow claim**, **`RO-02` paid acquisition**, **paid secondary resale (`LC-05`, `price > 0`)**, **`IW-05` `DeviceRole::Reader` pairing**, and **authority / explicit `ML-DSA-87` PQ-anchor rotation (`IW-06`, `LC-01`)**.
   - *Tier 3 (Pre-Destruction Confirmation):* `SI-18` explicit identity removal (`ExplicitRemoveIdentityAndRecovery` / `ExplicitRemoveAllUserState`), displaying `BackupStatus` + *"Back up first"* escape hatch.
4. **Setup-time round-trip verification & lifecycle survival:** Zeroizes creation-time buffers before requiring an independent disk re-read of `.ctrecovery.json` + fresh user passphrase re-entry + in-memory constant-time commitment and seed verification + immediate zeroization, persisting ONLY a secret-free `BackupVerificationReceipt` in the `Configuration` store (never retaining plaintext or passphrase hashes, immune to cross-machine `ST-04` spoofing). Survives `SI-14` idempotent reinstall and `SI-18` default uninstall intact, fails closed across `SI-15` interrupted-install checkpoints 1..=9 and mid-ceremony crashes, clears cleanly on `SI-18` explicit identity removal, and auto-invalidates to `StaleNeedsRebackup` on `PqAnchorRotated` or `PublisherSeedAdded`.

### Proposed Notebook Entries for Integration

#### Proposed Evidence Entries (`E-`)
- **`E-ONB-CHAINTORRENT-CONTRACTS`** ([rcr-onb-chaintorrent-install-settings-contracts.md](../../../papers/rcr-onb-chaintorrent-install-settings-contracts.md), `reviewed`): Committed ChainTorrent onboarding, cache-only, settings-catalogue, install-stage, resolution-stage, identity-stage, publish-stage, and claim-stage contracts (`SI-11`, `SI-14`, `SI-15`, `SI-18`–`SI-20`, `PC-01`, `PC-03`, `RO-02`, `IW-05`, `AS-01`–`AS-30`).
- **`E-ONB-INDUSTRY-CEREMONIES`** ([rcr-onb-progressive-backup-and-industry-ceremonies.md](../../../papers/rcr-onb-progressive-backup-and-industry-ceremonies.md), `reviewed`): Bitcoin Design Guide progressive/deferred backup, MetaMask deferred backup, GitHub 2FA recovery-code setup confirmation, Signal PIN spaced-repetition reminders & opt-out, 1Password & Proton dry-run verification ceremonies.
- **`E-ONB-USABILITY-AND-NIST`** ([rcr-onb-usability-and-nist-guidance.md](../../../papers/rcr-onb-usability-and-nist-guidance.md), `abstract` / `reviewed`): Empirical onboarding/recovery studies (Fröhlich DIS '21, Mai SOUPS '20, Voskobojnikov CHI '21, Mangipudi CCS '23, Gerlitz SOUPS '23, Höltervennhoff USENIX '24, Eleshin CHI '25) + NIST SP 800-63B-4 (Aug 2025) & NIST SP 800-57 Part 1 Rev. 5 (May 2020).

#### Proposed Candidate Entry (`C-`)
- **`C-ONB-TWO-BRANCH-PROGRESSIVE-ROUNDTRIP`**: Strict `PCN-CACHE-ONLY-MODE` zero-UX isolation, 1-click two-branch fresh-profile onboarding, 4-tier progressive backup gating (`I-PROGRESSIVE-GATES`), 4-phase zero-plaintext setup-time round-trip verification with secret-free `BackupVerificationReceipt`, deterministic staleness invalidation, and `SI-14`/`SI-15`/`SI-18` survival with zero port churn.

#### Proposed Exclusions (`X-`)
- **`X-ONB-MANDATORY-FIRST-RUN-BACKUP`**: Upfront blocking backup ceremony during default first-run install (`SI-01`/`SI-02`); fails `R-ONBOARDING-CACHE-ONLY` (`SI-19`) and empirically drives abandonment.
- **`X-ONB-SILENT-AUTO-CREATE-NO-BRANCH`**: Silent fresh-profile identity creation without two-branch *Create vs. Restore* gate; fails `R-NO-SILENT-FORK` (`IW-05`).
- **`X-ONB-REMINDER-ONLY-NEVER-BLOCK`**: Dismissible reminders only with zero blocking gates before high-stakes actions; fails `R-ONBOARDING-CACHE-ONLY` under `P-HOLDER-LIABILITY`.
- **`X-ONB-IN-MEMORY-PASSPHRASE-SELF-VERIFY`**: Setup verification reusing creation-time in-memory passphrase buffer or honor-system checkbox; fails recoverability assurance.
- **`X-ONB-BLOCKING-FIRST-FINDER-ESCROW`**: Gating asynchronous First Finder escrow bootstrap (`FF-01`–`FF-08`) on backup verification; fails `PR-08`/`FF-02`/`FF-03`/`AS-09`/`AS-10`.
- **`X-ONB-MANDATORY-SPACED-PIN-NAGGING`**: Mandatory recurring spaced-repetition passphrase prompts after `BackupStatus::Verified`; conflicts with `SI-19` and developer password-manager workflows.

#### Proposed Settled Reasoning (`S-`)
- **`S-ONB-CACHE-ONLY-ZERO-UX`**: `PCN-CACHE-ONLY-MODE` (`SI-20`, `AS-30`) creates zero identity/custody and displays zero recovery UX; switching `CacheOnly` → `FullNetworked` requires `XA-02` presence + `SI-20` consents and enters the standard two-branch fresh-profile gate (or resumes preserved prior custody) without blocking on backup; switching `FullNetworked` → `CacheOnly` suspends recovery UX while preserving existing custody and `BackupVerificationReceipt` intact. *Limit/Reopen:* Reopen only if owner alters `SI-20` or `PCN-CACHE-ONLY-MODE`.
- **`S-ONB-TWO-BRANCH-DEFERRED-FIRST-RUN`**: Default-mode fresh `Root` profiles (`SI-11`, `SI-19`, `AS-01`, `AS-02`, `AS-29`) present an explicit 1-click two-branch gate (*Create new local identity* vs. *Restore existing identity*, with explicit `--identity=new|restore` flags for non-interactive scripts), NEVER falling back silently from Restore to Create (`R-NO-SILENT-FORK`) and NEVER blocking new-identity first-run free installs on a backup ceremony (`SI-19`, `E-ONB-USABILITY-AND-NIST`). *Limit/Reopen:* Reopen only if `SI-19` changes or dogfood telemetry shows unacceptable unbacked loss on free-tier-only users.
- **`S-ONB-PROGRESSIVE-GATE-PARTITION`**: Closes `I-PROGRESSIVE-GATES`: Tier 2 **blocking** backup confirmation gates apply strictly to `PC-01` explicit publishing (including `PublisherDerivationSeed` coverage), `PC-03` maintainer escrow claims, `RO-02` paid acquisitions, `LC-05` paid secondary sales (`price > 0`), `IW-05` `DeviceRole::Reader` pairing, and `IW-06`/`LC-01` authority or explicit `ML-DSA-87` PQ-anchor rotations; Tier 1 **non-blocking** reminders apply to default identity creation, free package installs, batched `$0.00` grants/prefetch, asynchronous First Finder escrow bootstrap (`FF-01`–`FF-08`, `AS-10`), mode switching, and voluntary seeding; Tier 3 **pre-destruction confirmation** applies to `SI-18` explicit identity removal. *Limit/Reopen:* Reopen only if new MVP value-bearing actions are added or First Finder escrow gains publisher authority.
- **`S-ONB-ROUNDTRIP-VERIFY-AND-SURVIVAL`**: Setup-time verification MUST zeroize creation-time secret buffers, re-read `.ctrecovery.json` from disk, require fresh user passphrase/Recovery-Key re-entry, verify decryption and constant-time seed/commitment equality in volatile memory, zeroize transient buffers (`CR-07`), and persist ONLY a secret-free `BackupVerificationReceipt` in `Configuration` (`ST-04`).
  - *Lifecycle & Staleness:* Receipt survives `SI-14` reinstall and `SI-18` default uninstall, fails closed across `SI-15` checkpoints 1..=9 and mid-ceremony crashes, clears on `SI-18` explicit identity removal, invalidates to `StaleNeedsRebackup` on `PqAnchorRotated` or `PublisherSeedAdded`, cannot be spoofed across principals via `ST-04` import, and initializes after Step 5 restore (`Verified` on `PreserveBindings`; `StaleNeedsRebackup` on `ExplicitRotation`). *Limit/Reopen:* Reopen only if V2 hardware-wrapped recovery adds a non-passphrase round-trip profile.
