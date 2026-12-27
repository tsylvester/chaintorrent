# Primary Source Capture: ChainTorrent Onboarding, Cache-Only, Settings, and Lifecycle Contracts

- **Capture ID:** `E-ONB-CHAINTORRENT-CONTRACTS`
- **Question:** `Q-ONBOARDING-AND-PROGRESSIVE-GATES` (`root-custody-recovery-ux`, Step 6)
- **Captured Date:** 2026-12-27 (verified directly against committed local workspace files)
- **Evidence Level:** `reviewed` (committed owner concept record, MVP application requirements, execution trace, and Rust port contracts examined directly)

---

## 1. Exact Local Primary Sources Examined

1. `docs/planning/concept.md` — `PCN-CACHE-ONLY-MODE`, `PCN-KEY-CUSTODY`, `PCN-PROTOCOL-NOT-PLATFORM`, `US-DEV-SELF-HOST`, `US-DEV-SWARM-FALLBACK`, `US-DEV-PAID-PUBLISH`, `US-HOLDER-RESELL-TRANSFER`.
2. `docs/research/MVP Application Requirements.md` — `SI-01`, `SI-02`, `SI-07`, `SI-08`, `SI-11`, `SI-13`–`SI-20`, `ST-01`–`ST-08`, `PR-03`, `PR-06`, `PR-08`, `PR-10`–`PR-12`, `FF-01`–`FF-09`, `LC-01`, `LC-03`, `LC-05`, `LC-10`, `LC-12`, `LC-13`, `IW-01`–`IW-07`, `CR-05`, `CR-07`, `CD-02`, `CD-04`–`CD-06`, `PC-01`–`PC-06`, `RO-01`, `RO-02`, `XA-02`, `XA-03`, `AS-01`–`AS-05`, `AS-09`, `AS-10`, `AS-14`–`AS-16`, `AS-22`, `AS-23`, `AS-26`, `AS-28`–`AS-30`.
3. `docs/research/MVP Execution Trace.md` — `MODE_CHECK`, `FF_BUILD`, `ESCROW_CUSTODY`, `FIRST_GRANT`, `REQUEST_REGISTER`, `GRANT_LANDED`, `CLAIM_VERIFY`.
4. `packages/install-stage-port/src/declaration/mod.rs` and `packages/install-stage-port/src/port/mod.rs` — closed onboarding, consent, checkpoint, store-root, and uninstall preservation contracts.
5. `packages/settings-catalogue/src/declaration/mod.rs`, `packages/settings-catalogue/src/admission/mod.rs`, and `packages/settings-catalogue/src/admission/admit_invariants.rs` — `SettingIdentifier::CacheOnlyMode`, `ConsentItemIdentifier`, `CacheOnlyConflictKind`, and `IpcCallerAuthorityTier`.
6. `packages/resolution-stage-port/src/declaration/mod.rs` — `ResolutionOperatingMode::CacheOnly` vs. `DefaultHedged` and `ResolutionConsentState`.
7. `packages/identity-stage-port/src/declaration/mod.rs`, `packages/publish-stage-port/src/declaration/mod.rs`, and `packages/claim-stage-port/src/declaration/mod.rs` — `IdentityDeviceRole`, `PublishStageOperationKind`, `CatalogPricingTier`, and `ClaimStageOperation`.

---

## 2. Verified Sourced Facts

### 2.1 Cache-Only Mode (`PCN-CACHE-ONLY-MODE`, `SI-20`, `AS-30`)
- `SI-20` requires installation to offer a cache-only mode that **creates no chain identity, registers no request, and prefetches nothing**, while default mode presents automatic grant requests and ciphertext prefetch as consent items and discloses that a first run roughly doubles disk and bandwidth for the closure.
- `AS-30` requires that a cache-only install installs a closure from npm, installs it again into a second project from local plaintext with everything else unreachable (`PR-06`), and produces **no chain identity, no request, no prefetch, and no swarm or relayer traffic**.
- In `packages/install-stage-port/src/declaration/mod.rs`:
  - `InstallStagePlanParams::try_new` enforces `InstallOperatingMode::CacheOnly` **if and only if** `IdentityOnboardingMode::DisabledCacheOnly`.
  - `InstallConsentFormDescriptor::try_new` enforces in `CacheOnly` that `closure_disclosure == FirstRunClosureDisclosure::NotApplicableCacheOnly` and only `InstallConsentItem::admitted_in_cache_only` items appear: `OsPermissionOrFirewall` and `PackageManagerRedirect`. `AutomaticGrantRequests`, `CiphertextPrefetch`, `CustodyUserPresence`, `RecoveryConfirmation`, and `PaidDogfoodFunding` are **refused** in `CacheOnly`.
  - `InstallStageInput::onboarding_secret` is `None` and `InstallReceiptOutput::{identity_anchor_commitment, did_document_anchor}` are `None` in `CacheOnly`.
- In `packages/resolution-stage-port/src/declaration/mod.rs`:
  - `ResolutionOperatingMode::CacheOnly` refuses chain, relayer, and swarm traffic, refuses identity/request creation, and restricts `canonical_source_sequence()` to `[LocalPlaintextCas, IngestSource]`.
- In `packages/settings-catalogue/src/admission/admit_invariants.rs` (lines 435–491):
  - When `effective_cache_only_mode == true`, admission refuses enabling `AutomaticGrantRequests`, `PrefetchCiphertextPendingGrants`, `FirstFinderBootstrapAllowed`, `SeedingPortMappingPolicy::On`, remote trace/metrics export, or **any** `is_identity_or_publisher_setting` mutation (including `IdentityRecoveryMethod`, `IdentityCustodyMember`, `IdentityDeviceRole`, `IdentityDevicePairingAction`, `IdentityExternalWalletProvider`, and `Publisher*` settings) with `CacheOnlyConflictKind::IdentityOperationDisallowed`.
  - `SettingIdentifier::CacheOnlyMode` is a `Machine`-scoped / `presence_required` setting requiring `IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence` (`XA-02`, `ST-05`), recorded in `consent_trace`.

### 2.2 Default-Mode First-Run Onboarding (`SI-01`, `SI-02`, `SI-11`, `SI-19`, `AS-01`, `AS-02`, `AS-29`)
- `SI-01` and `SI-02` require VS Code extension install and single-command `npx chaintorrent` (with zero install-time scripts, `OnboardingEntrySurface::NpmBootstrap.forbids_install_time_scripts() == true`) to converge on one Rust bootstrap coordinator (`InstallStageIdentifier::Coordinator`) and complete a package install.
- `SI-11` requires installation to create or import a protocol identity (`IdentityOnboardingMode::{CreateNewIdentity, ImportExistingIdentity}`), bind required keys, initialize custody and recovery, and configure the free relayer without exposing secret material.
- `SI-19` strictly limits user interaction to: unavoidable OS permission/firewall approval, explicit package-manager redirect consent, request and prefetch consent items, custody user presence, recovery confirmation, and funding required for paid dogfood proof — failing the UX trace for unexplained manual downloads, account creation, endpoint entry, or manual component-install instructions.
- In `packages/settings-catalogue/src/declaration/mod.rs`:
  - `ConsentItemIdentifier::shown_at_install()` is `true` for `AutomaticGrantRequests`, `CiphertextPrefetch`, `CacheOnlyMode`, `FirstRunClosureDoublingDisclosure`, `OsPermissionOrFirewall`, and `PackageManagerRedirect`, and **`false`** for `CustodyUserPresence`, `RecoveryConfirmation`, `PaidDogfoodFunding`, and reserved unavailable `AccountLink`.
- `AS-29` (first-run independence) requires a newly created identity to install a free closure from npm, submit one batched sponsored grant request (`PR-10`), prefetch/pin/seed ciphertext in the background (`PR-11`), go offline while holders fulfill grants, and load credentials on next run.

### 2.3 MVP Action Surface & Consequence Boundaries
- **Free resolution & grants (`PR-03`, `PR-08`, `PR-10`, `AS-14`, `AS-29`):** Foreground `npm install` MUST NOT block on First Finder bootstrap, request registration, prefetch, or grant pickup (`PR-08`). Priced assets MUST NOT trigger transactions without explicit user action (`PR-10`).
- **First Finder escrow bootstrap (`FF-01`–`FF-08`, `PC-02`, `PC-04`, `CR-05`, `CD-05`, `AS-09`, `AS-10`, `AS-26`):** Runs asynchronously after foreground `npm install` completes (`FF-02`, `FF-03`); strictly `$0.00` (`LC-03`); confers zero publisher rights (`PC-02`); uses cryptographic randomness for escrow issuance secrets rather than `holder_seed` or `publisher_derivation_seed` (`CR-05`, `FF-04`); under asset-scope escrow suites (`CD-05`, `AS-26`) and First-Finder-independent claims (`PC-04`, `AS-16`), the First Finder's permanent absence affects neither subsequent grants nor maintainer claims.
- **Explicit publishing (`PC-01`, `CR-05`, `FF-09`, `AS-22`, `AS-23`, `publish-stage-port`):** Proves publisher authority, derives deterministic Option H1 `KMAC256` keys from `PublisherDerivationSeed`, registers authenticated deployment + Day-1 `pq_key_commitment` (on `Base`), and controls dynamic supply/pricing (`R10`).
- **Maintainer claim (`PC-03`–`PC-06`, `AS-16`, `claim-stage-port`):** Spends `CT-CLAIM-VOUCHER-V1` bound to `(claimant_identity, claimant_pq_commitment, claimant_param_set_digest)` and transfers complete protocol-level ownership and publisher authority.
- **Paid dogfood acquisition & secondary transfer (`RO-02`, `LC-03`, `LC-05`, `LC-10`, `CD-02`, `AS-15`):** Requires real buyer funding (`PaymentFundingMode::BuyerSelfFunded`); never covered by free subsidy.
- **Multi-device `Reader` pairing (`IW-04`, `IW-05`, `LC-13`, `identity-stage-port`):** `holder_seed` and `ControlBranch` mutations are strictly confined to `DeviceRole::Root`; `Reader` receives only `Q17g`-wrapped `envelope_secrets` under `XA-02` local presence and cannot recover root authority or revoke devices.

### 2.4 Reinstall, Interrupted Install, and Uninstall Preservation (`SI-14`, `SI-15`, `SI-18`, `ST-04`, `ST-07`)
- **`SI-14` (`AS-03`, `InstallOperationKind::IdempotentReinstall`):** Reinstallation is idempotent and preserves identities, custody state, plaintext CAS, ciphertext obligations, durable jobs, and user settings overrides (`ST-07`). `InstallStoreRootKind::preserves_on_reinstall()` is `true` for `Configuration`, `PlaintextCas`, `OwnedCiphertext`, `DurableJob`, and `LogsAndMetrics`, and `false` solely for scratch `Temporary`.
- **`SI-15` (`AS-04`, `InstallOperationKind::ResumeInterrupted`):** Interrupted installation resumes safely via nine ordered checkpoints (`PlatformDetected`..=`HealthVerified`) under lease-fenced `ExecutionStageIdempotencyKey` + `FencingToken` (`InstallStageInvocationEnvelope::ResumeByKey`, `XA-03`) without duplicating identities, services, or chain bindings.
- **`SI-18` (`AS-05`, `InstallOperationKind::StatePreservingUninstall`):** Restores package-manager configuration and stops/removes owned services while preserving identity/recovery material (`Configuration`) and `PlaintextCas` by default (`UninstallPreservationPolicy::PreserveUserStateDefault`). Removal of identity/recovery material (`ExplicitRemoveIdentityAndRecovery`, `ExplicitRemoveAllUserState`) requires `requires_explicit_removal_confirmation() == true`.
- **`ST-04` / `CR-07`:** Settings exports and configuration registries MUST hold zero raw secrets and only secret-free custody references.
