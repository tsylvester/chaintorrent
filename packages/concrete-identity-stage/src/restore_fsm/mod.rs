//! Fail-closed `S0`–`S9` fresh-profile `DeviceRole::Root` restore FSM above committed `ICustodyPort::invoke` (zero `custody-port` API churn `R-PORT-COMPAT`): `SI-20` cache-only isolation, `SI-14` healthy-profile preservation, `SI-15`/`XA-03` `reconcile_custody` crash resume, three-layer `DeviceRole::Reader` refusal, explicit two-branch fresh-profile gate, and local `CT-KEY-COMMIT-V1` + canonical AAD + `B_freeze` continuity.
//! Enforces 2-of-3 `XA-06` `chain-port/quorum_view` pre-flight via `clock-port` `τ_soft`, `S4B` pre-binding (`Chain_PQ` native `CtJmtStateProofPacket { is_inclusion: false }`; Stage-1 `Base` fail-closed pending `D-CHAIN-PORT-UNBOUND-ACCOUNT-VIEW`), `PreserveBindings` vs. on-chain-first `ML-DSA-87` `ExplicitRotation`, single-call `RecoverRootFromHolderSeed` (`7_u8`, `<= 256`) + immediate `holder_seed` zeroization + checkpointed `PersistEntitlementEnvelope` (`4_u8`) `> 256` overflow backfill (`E-UX-05`) + `CD-04` lazy fallback, and `LC-13` active-signer revocation audit with last-`ControlBranch` guard.
//!
//! Cross-references:
//! - Intra-package: [`crate::settings`], [`crate::declaration`], [`crate::error`], [`crate::recovery_bundle`], [`crate::backup_policy`]
//! - Shared products: [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::intent_and_voucher_forms`], [`protocol_products::compatibility_suite`]
//! - Owning family port: [`identity_stage_port::declaration`], [`identity_stage_port::error`], [`identity_stage_port::acceptance`]
//! - Process & custody inner ports: [`clock_port::declaration`], [`clock_port::error`], [`clock_port::port`], [`clock_port::acceptance`], [`clock_port::call`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`idempotency_store_port::port`], [`idempotency_store_port::acceptance`], [`idempotency_store_port::call`]
//! - Cryptographic inner ports: [`hashing_port::declaration`], [`hashing_port::error`], [`hashing_port::port`], [`hashing_port::acceptance`], [`hashing_port::call`], [`kdf_port::declaration`], [`kdf_port::error`], [`kdf_port::port`], [`kdf_port::acceptance`], [`kdf_port::call`], [`signature_port::declaration`], [`signature_port::error`], [`signature_port::port`], [`signature_port::acceptance`], [`signature_port::call`], [`chain_forms_port::declaration`], [`chain_forms_port::error`], [`chain_forms_port::port`], [`chain_forms_port::acceptance`], [`chain_forms_port::call`]
//! - Ledger inner port: [`chain_port::ledger_views`], [`chain_port::declaration`], [`chain_port::error`], [`chain_port::port`], [`chain_port::acceptance`], [`chain_port::call`], [`chain_port::quorum_view`]
//! - Custody & identity inner ports: [`custody_port::declaration`], [`custody_port::error`], [`custody_port::port`], [`custody_port::acceptance`], [`custody_port::call`], [`custody_port::reconcile`], [`pairing_stage_port::declaration`], [`pairing_stage_port::error`], [`pairing_stage_port::port`], [`pairing_stage_port::acceptance`], [`pairing_stage_port::call`], [`wallet_port::declaration`], [`wallet_port::error`], [`wallet_port::port`], [`wallet_port::acceptance`], [`wallet_port::call`], [`identity_port::declaration`], [`identity_port::error`], [`identity_port::port`], [`identity_port::acceptance`], [`identity_port::call`]
//! - Settlement inner port: [`submission_port::declaration`], [`submission_port::error`], [`submission_port::port`], [`submission_port::acceptance`], [`submission_port::call`], [`submission_port::reconcile`]
//!
//! This in-process restore-FSM folder sits above [`crate::settings`], [`crate::declaration`], [`crate::error`], [`crate::recovery_bundle`], and [`crate::backup_policy`] inside `concrete-identity-stage` with zero sibling-concrete, peer-stage, OS-filesystem, `tracing`, or `telemetry-capture` dependencies, measures and reports zero durations, and exposes zero third-party vendor types (keeping `argon2`, `serde_json`, `subtle`, and `zeroize` strictly private).
//! Rationale: `restore_fsm` executes the entire `S0`–`S9` fresh-profile `DeviceRole::Root` restore workflow strictly above committed `ICustodyPort::invoke` (`RecoverRootFromHolderSeed` `7_u8` and `PersistEntitlementEnvelope` `4_u8`) and `reconcile_custody` with zero `custody-port` API churn (`R-PORT-COMPAT`), while holding zero `Mutex`, `RwLock`, or `RefCell` guard across any `.await` point.
//! Rationale: every collaborator struct (`RestoreFsmDeps`, `RestoreCrashResumeDeps`) carries strictly the port call handles invoked on at least one branch of its owning function; `pairing-stage-port`, `wallet-port`, and `identity-port` remain cross-referenced for `DeviceRole::Reader` confinement, signing-origin alignment, and `DID` anchor compatibility without introducing unused handles into `restore_fsm` `deps`.
//! Every secret seed, passphrase, or recovery key stays confined inside zeroize-on-drop `SecretWrapper` ([`boundary_wrappers::secret_wrapper`]) and is dropped and scrubbed immediately after the single `RecoverRootFromHolderSeed` invocation or on any pre-write refusal (`CR-07`), while `XA-02` local-presence confirmation crosses the boundary exclusively as a move-only `SingleUseWrapper` (`PublicSingleUseMaterialKind::PresenceConfirmationNonce` from [`boundary_wrappers::single_use_wrapper`]) and `ExplicitRotation` on-chain transactions cross exclusively as a move-only `SignedIntentProduct` ([`protocol_products::intent_and_voucher_forms`]).
//! Inner port failures preserve full error fidelity without losing opaque member sources: `HashingError`, `KdfError`, `SignatureError`, `ChainFormsError`, `QuorumViewError`, `CustodyError`, `SubmissionError`, and `IdempotencyStoreError` box unchanged into their matching [`crate::error`] `IdentityLifecycleError` variants (with `IdempotencyStoreError::split_unconsumed_single_use_inputs`, `SignatureError::take_unconsumed_signing_material`, `SubmissionError::into_recovery_split`, and `into_parts` on `HashingError`, `KdfError`, `ChainFormsError`, and `CustodyError` used where single-use recovery is required, whereas `ChainError` and `IdentityError` expose consuming `into_unconsumed_single_use_inputs` alone).
//!
//! Requirements:
//! - `IW-05`
//! - `CR-07`
//! - `LC-01`
//! - `LC-13`
//! - `CD-04`
//! - `SI-14`
//! - `SI-15`
//! - `SI-20`
//! - `XA-02`
//! - `XA-03`
//! - `XA-06`
//! - `E-UX-05`
//! - `X33`
//!
//! Architectural surface — bounds, domain tags, and closed restore-FSM identifiers:
//! - Reused upstream ceilings and domain constants without redeclaration:
//!   - `RECOVER_ROOT_INLINE_ENVELOPE_CAP` (`256_u16`) from [`crate::settings`], `MAX_CUSTODY_RECOVERY_ENVELOPES` (`256_usize`) from [`custody_port::port`], `MIN_QUORUM_ENDPOINT_COUNT` (`3_u8`) and `REQUIRED_QUORUM_AGREEMENT_COUNT` (`2_u8`) from [`chain_port::declaration`], `MAX_ACCOUNT_DEVICE_SIGNERS` (`64_usize`) from [`chain_port::ledger_views`], `BYTES64_IDENTIFIER_BYTES` (`64_usize`) and `EVM_PRINCIPAL_ID_BYTES` (`20_usize`) from [`protocol_products::deployment_identity`], and `KEY_COMMITMENT_DOMAIN_TAG` (`b"CT-KEY-COMMIT-V1"`) from [`protocol_products::key_commitment`].
//!   - Owned chunk-checkpoint domain constant: `RESTORE_OVERFLOW_CHUNK_KEY_LABEL_PREFIX: &str = "restore_overflow_chunk_"` (ASCII child-label prefix passed to `StageIdempotencyKey::derive_child` from [`boundary_wrappers::idempotency_primitives`] to derive deterministic per-chunk `PersistEntitlementEnvelope` checkpoint keys for `E[256..N]` backfill).
//! - Closed boundary-admitted identifier enums (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; zero shared prefix or suffix across variants), each declaring `ALL` in strictly ascending derived `Ord` and nonzero `u8` `wire_code` order (`0_u8` reserved and refused) and total lowercase snake-case `const fn name(self) -> &'static str`:
//!   - `RestoreProfilePresence` (`FreshUnpopulated` at `1_u8` `"fresh_unpopulated"`, `HealthyPopulatedRoot` at `2_u8` `"healthy_populated_root"`, `InterruptedRestoreLease` at `3_u8` `"interrupted_restore_lease"`), distinguishing fresh profiles, `SI-14` healthy populated `Root` profiles, and `SI-15` crashed in-flight restore leases.
//!   - `RestoreQuorumBindingOutcome` (`BoundAccount` at `1_u8` `"bound_account"`, `UnboundConfirmedChainPq` at `2_u8` `"unbound_confirmed_chain_pq"`, `UnboundBaseDeferredFailClosed` at `3_u8` `"unbound_base_deferred_fail_closed"`), distinguishing quorum-confirmed bound accounts, native `Chain_PQ` `CtJmtStateProofPacket { is_inclusion: false }` pre-binding proofs, and Stage-1 `Base` fail-closed pre-binding pending `D-CHAIN-PORT-UNBOUND-ACCOUNT-VIEW`.
//!   - `RestoreOverflowBackfillStatus` (`InlineOnlyComplete` at `1_u8` `"inline_only_complete"`, `OverflowChunksPersisted` at `2_u8` `"overflow_chunks_persisted"`, `DeferredToCd04LazyFallback` at `3_u8` `"deferred_to_cd04_lazy_fallback"`), reporting how `E[0..N]` envelopes were restored across the single `RecoverRootFromHolderSeed` call, checkpointed `PersistEntitlementEnvelope` chunks (`E-UX-05`), and `CD-04` archive recovery fallback.
//!   - `RestoreSignerAuditDisposition` (`CleanActiveControl` at `1_u8` `"clean_active_control"`, `RevocableSignersFlagged` at `2_u8` `"revocable_signers_flagged"`), summarizing `LC-13` active-signer audit results while preserving honest `PCN-KEY-CUSTODY` compromise disclosure.
//! - Closed decision and outcome sums (zero production `Default`, zero vendor types):
//!   - `RestoreEntryDecision` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `ProceedFreshRestore` or `ResumeInFlightCustody`.
//!   - `PreBindingGateDecision` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `AdmitUnboundChainPqRestore`.
//!   - `RestoreQuorumAccountSnapshot` (`Clone`, `Debug`, `PartialEq`, `Eq`): `Bound(Box<ChainAccountStateView>)` (from [`chain_port::ledger_views`]) or `UnboundChainPqProof(Box<CtJmtStateProofPacket>)` (native `Chain_PQ` non-inclusion proof) or `UnboundBasePendingDeferredView` (Stage-1 `Base` pre-binding placeholder that always fails closed in `S4B`).
//!   - `RestoreRotationSubmissionOutcome` (`Clone`, `Debug`, `PartialEq`, `Eq`): `NotApplicablePreserveBindings` or `OnChainRotationSettled(Box<SubmissionReceipt>)` (from [`submission_port::declaration`]).
//!   - `RestoreCrashResumeOutcome` (move-only `!Clone`, `!Copy`, form-descriptor-only `Debug`, `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`): `AlreadySettledReplay(Box<CustodySettledReplayOutcome>)` or `ReconciledCommit(Box<CustodyReconciledCommitOutcome>)` (from [`custody_port::reconcile`]).
//!
//! Architectural surface — parameter, payload, collaborator, and output records, and primary entrypoints:
//! - Synchronous pure FSM gate, transition, continuity, pre-binding, and `LC-13` audit entrypoints (returning direct two-arm `Result<..., IdentityLifecycleError>` or `Result<RestoreFsmState, RestoreFsmRefusal>`):
//!   - `pub fn advance_restore_fsm_state(current: RestoreFsmState, target: RestoreFsmState) -> RestoreFsmTransitionReturn` (`Result<RestoreFsmState, RestoreFsmRefusal>` over `RestoreFsmState` and `RestoreFsmRefusal` from [`crate::error`]).
//!   - `RestoreEntryGateParams { pub profile_mode: BackupProfileMode, pub device_role: DeviceRole, pub profile_presence: RestoreProfilePresence, pub explicit_choice: Option<FreshProfileOnboardingChoice> }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`) -> `pub fn evaluate_restore_entry_gate(params: RestoreEntryGateParams) -> RestoreEntryGateReturn` (`Result<RestoreEntryDecision, IdentityLifecycleError>`).
//!   - `LocalContinuityCheckParams<'a>` (`pub bundle_header: &'a RecoveryBundleAadHeader`, `pub target_chain_forms: SuiteChainFormsIdentifier`, `pub target_caip2_chain_id: &'a Caip2ChainId`, `pub b_freeze_continuity: BFreezeContinuityPosture`, `pub derived_principal_form: PrincipalIdFormDescriptor`, `pub derived_principal_bytes: &'a [u8]`, `pub derived_handshake_commitment: &'a [u8; BYTES64_IDENTIFIER_BYTES]`, `pub derived_pq_anchor_commitment: &'a [u8; BYTES64_IDENTIFIER_BYTES]`).
//!     Evaluated via `pub fn verify_local_bundle_continuity(params: LocalContinuityCheckParams<'_>) -> LocalContinuityCheckReturn` (`Result<LocalContinuitySummary, IdentityLifecycleError>` where `LocalContinuitySummary { pub b_freeze_migrated: bool, pub target_chain_forms: SuiteChainFormsIdentifier, pub principal_id_form: PrincipalIdFormDescriptor, pub pq_anchor_commitment: [u8; BYTES64_IDENTIFIER_BYTES] }`).
//!   - `PreBindingGateParams<'a> { pub target_chain_forms: SuiteChainFormsIdentifier, pub binding_status_at_backup: RecoveryBundleBindingStatus, pub quorum_reference: &'a SettlementReference, pub non_inclusion_proof: Option<&'a CtJmtStateProofPacket>, pub high_friction_confirmed: bool, pub xa02_presence_confirmed: bool }` -> `pub fn evaluate_pre_binding_gate(params: PreBindingGateParams<'_>) -> PreBindingGateReturn` (`Result<PreBindingGateDecision, IdentityLifecycleError>`).
//!   - `ActiveSignerAuditParams<'a> { pub account_state: &'a ChainAccountStateView, pub requested_revocation_commitments: &'a [HandshakeKeyCommitment] }` -> `pub fn audit_active_device_signers(params: ActiveSignerAuditParams<'_>) -> ActiveSignerAuditReturn` (`Result<ActiveSignerAuditReport, IdentityLifecycleError>` where `ActiveSignerAuditReport { pub disposition: RestoreSignerAuditDisposition, pub active_signer_count: usize, pub active_control_branch_count: usize, pub remaining_control_branch_count_after_revocations: usize, pub revocable_signer_commitments: Vec<HandshakeKeyCommitment>, pub compromise_disclosure_required: bool }`, preserving `account_state.device_signers()` encounter order with zero duplicates).
//! - Asynchronous crash-resume entrypoint (`SI-15`, `XA-03`, `IW-05`):
//!   - `RestoreCrashResumeDeps<'a> { pub custody_reconcile: &'a CustodyReconcileDeps }` (single collaborator handle, called directly via `reconcile_custody` from [`custody_port::reconcile`]).
//!   - `RestoreCrashResumeParams { pub profile_mode: BackupProfileMode, pub device_role: DeviceRole, pub reconcile_params: CustodyReconcileParams, pub expected_recovery_mode: CustodyRecoveryMode }` (`Clone`, `Debug`, `PartialEq`, `Eq`).
//!   - `RestoreCrashResumePayload { pub reconcile_payload: CustodyReconcilePayload }` (`Clone`, `Debug`, `PartialEq`, `Eq`).
//!   - `RestoreCrashResumeOutput { pub outcome: RestoreCrashResumeOutcome, pub resulting_backup_status: BackupStatus, pub final_state: RestoreFsmState }` (move-only `!Clone`, `!Copy`, form-descriptor-only `Debug`).
//!   - `RestoreCrashResumeReturn = Result<RestoreCrashResumeOutput, IdentityLifecycleError>` and `RestoreCrashResumeFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = RestoreCrashResumeReturn> + Send + 'a>>`.
//!   - `pub fn resume_interrupted_root_restore<'a>(deps: RestoreCrashResumeDeps<'a>, params: RestoreCrashResumeParams, payload: RestoreCrashResumePayload) -> RestoreCrashResumeFuture<'a>`.
//! - Asynchronous fail-closed `S0`–`S9` fresh-profile restore FSM entrypoint (`IW-05`, `CR-07`, `LC-01`, `LC-13`, `CD-04`, `SI-14`, `SI-15`, `SI-20`, `XA-02`, `XA-03`, `XA-06`, `E-UX-05`, `X33`):
//!   - `RestoreFsmDeps<'a>` (`{ pub hashing: &'a HashingCallDeps, pub kdf: &'a KdfCallDeps, pub signature: &'a SignatureCallDeps, pub chain_forms: &'a ChainFormsCallDeps, pub quorum_view: &'a ReadQuorumViewDeps, pub custody: &'a CustodyCallDeps, pub submission: &'a SubmissionCallDeps<'a>, pub idempotency_store: &'a IdempotencyStoreCallDeps }`): every handle is called directly on at least one branch of `execute_root_restore_fsm` with zero unused handles (`quorum_view` carries `ChainCallDeps` and `CallClockDeps` internally for 2-of-3 `XA-06` reads and `clock-port` `τ_soft` freshness).
//!   - `RestoreFsmParams<'a>` (`Clone`, `Debug`, `PartialEq`, `Eq`): carries `pub settings: &'a IdentityStageSettings`, `pub profile_mode: BackupProfileMode`, `pub device_role: DeviceRole`, `pub profile_presence: RestoreProfilePresence`, `pub explicit_choice: Option<FreshProfileOnboardingChoice>`, `pub recovery_mode: CustodyRecoveryMode`, `pub target_chain_forms: SuiteChainFormsIdentifier`, `pub target_caip2_chain_id: Caip2ChainId`, `pub b_freeze_continuity: BFreezeContinuityPosture`, `pub hashing_identifier: HashingIdentifier`, `pub kdf_identifier: KdfIdentifier`, and `pub chain_forms_identifier: ChainFormsIdentifier`.
//!     Also carries `pub quorum_params: ReadQuorumViewParams`, `pub custody_identifier: CustodyIdentifier`, `pub recover_custody_plan_params: CustodyStagePlanParams`, `pub overflow_persist_plan_params: CustodyStagePlanParams`, `pub target_envelope_algebras: BTreeSet<RecipientEnvelopeAlgebra>`, `pub submission_params: Option<SubmissionCallParams>`, `pub idempotency_store_params: IdempotencyStoreCallParams`, `pub high_friction_pre_binding_confirmed: bool`, `pub defer_overflow_to_cd04_lazy_fallback: bool`, and `pub requested_revocation_commitments: Vec<HandshakeKeyCommitment>`.
//!   - `RestoreFsmPayload` (move-only `!Clone`, `!Copy`, form-descriptor-only `Debug`, zero secret bytes in diagnostics): carries `pub execution_key: ExecutionStageIdempotencyKey`, `pub raw_bundle_json_bytes: Vec<u8>`, `pub unlock_secret: RecoveryUnlockSecret`, `pub presence_confirmation_nonce: SingleUseWrapper`, `pub quorum_payload: ReadQuorumViewPayload`, `pub expected_principal: PrincipalId`, `pub expected_handshake_commitment: HandshakeKeyCommitment`, and `pub expected_pq_anchor_commitment: PqKeyCommitment`.
//!     Also carries `pub derived_principal_input: DerivePrincipalInput`, `pub derived_handshake_public_key_bytes: Vec<u8>`, `pub derived_pq_anchor_public_key_bytes: Vec<u8>`, `pub rotation_submission_payload: Option<SubmissionPortPayload>`, `pub chain_recovered_envelopes: Vec<RecoveredEntitlementEnvelope>`, and `pub cd04_lazy_fallback_lookup_keys: Vec<ArchiveEnvelopeLookupKey>`.
//!   - `RestoreFsmOutput` (`Clone`, `Debug`, `PartialEq`, `Eq`, holding zero secret material): carries `pub final_state: RestoreFsmState`, `pub provenance_status: RecoveryBundleProvenanceStatus`, `pub continuity: LocalContinuitySummary`, `pub quorum_outcome: RestoreQuorumBindingOutcome`, `pub agreed_quorum_reference: SettlementReference`, `pub rotation_outcome: RestoreRotationSubmissionOutcome`, and `pub custody_recovery_response: Box<RecoverRootFromHolderSeedResponse>`.
//!     Also carries `pub overflow_plan: OverflowEnvelopeChunkPlan`, `pub overflow_backfill_status: RestoreOverflowBackfillStatus`, `pub persisted_overflow_envelope_count: usize`, `pub cd04_recovered_envelope_count: usize`, `pub active_signer_audit: Option<ActiveSignerAuditReport>`, `pub resulting_backup_status: BackupStatus`, and `pub presence_commit_receipt: SingleUseCommitReceipt`.
//!   - `RestoreFsmReturn = Result<RestoreFsmOutput, IdentityLifecycleError>` and `RestoreFsmFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = RestoreFsmReturn> + Send + 'a>>`.
//!   - `pub fn execute_root_restore_fsm<'a>(deps: RestoreFsmDeps<'a>, params: RestoreFsmParams<'a>, payload: RestoreFsmPayload) -> RestoreFsmFuture<'a>`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for `RestoreEntryGateParams`, `LocalContinuityCheckParams`, `LocalContinuitySummary`, `PreBindingGateParams`, `ActiveSignerAuditParams`, `ActiveSignerAuditReport`, `RestoreCrashResumeParams`, `RestoreCrashResumePayload`, `RestoreCrashResumeOutput`, `RestoreFsmParams`, `RestoreFsmPayload`, and `RestoreFsmOutput` (with handed collaborator builders for `RestoreCrashResumeDeps` and `RestoreFsmDeps`, omitting enum builders on closed sums and mocking zero imported symbols).
//!
//! Branches (canonical `Ord`, `ALL`, `name`, and `wire_code` across all closed restore-FSM identifiers):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` on `RestoreProfilePresence`, `RestoreQuorumBindingOutcome`, `RestoreOverflowBackfillStatus`, and `RestoreSignerAuditDisposition` is inspected across adjacent pairs and `BTreeSet` insertion, and `name(self)` / `wire_code(self)` are queried across every variant.
//!   Decision: derived `Ord` ranks every parameterless closed set in strictly ascending `ALL` and nonzero `u8` `wire_code` order (`0_u8` reserved), and exhaustive `match` maps each variant to its distinct lowercase snake-case `&'static str` spelling.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically with strictly ascending wire codes and distinct static spellings.
//!
//! Branches (`advance_restore_fsm_state`):
//! - `BRANCH-FSM-TRANSITION-ADMITTED`: Condition: `(current, target)` matches one of the declared monotonic `S0`–`S9` forward edges (`ProfileEntry -> CacheAndHealthGate`, `CacheAndHealthGate -> CrashResumeAndRoleGate`, `CrashResumeAndRoleGate -> FreshProfileBranch`, `CrashResumeAndRoleGate -> ActiveSignerAudit` on completed crash-resume reconciliation, `FreshProfileBranch -> LocalContinuityAndPreBinding`, `LocalContinuityAndPreBinding -> QuorumPreflight`, `QuorumPreflight -> BindingOrRotation`, `BindingOrRotation -> RootSeedRecovery`, `RootSeedRecovery -> OverflowBackfill`, or `OverflowBackfill -> ActiveSignerAudit`).
//!   Decision: exhaustive `match` admits only strictly declared forward transitions across `RestoreFsmState` from [`crate::error`].
//!   Dependency: none.
//!   Outcome: returns `Ok(target)`.
//! - `BRANCH-FSM-TRANSITION-REFUSED`: Condition: `(current, target)` is any self-loop, backward step, or skipped state outside the declared monotonic forward edges.
//!   Decision: fails closed so no restore path can bypass entry, role, local-continuity, quorum, or rotation gates (`IW-05`).
//!   Dependency: none.
//!   Outcome: returns `Err(RestoreFsmRefusal::InvalidStateTransition { from_state: current, to_state: target })`.
//!
//! Branches (`evaluate_restore_entry_gate`):
//! - `BRANCH-ENTRY-CACHE-ONLY-FORBIDDEN`: Condition: `params.profile_mode == BackupProfileMode::CacheOnly`.
//!   Decision: isolates `PCN-CACHE-ONLY-MODE` with zero identity/custody reads or writes (`SI-20`).
//!   Dependency: none.
//!   Outcome: returns `Err(IdentityLifecycleError::RestoreFsm(RestoreFsmRefusal::CacheOnlyModeForbidden))`.
//! - `BRANCH-ENTRY-READER-ROLE-FORBIDDEN`: Condition: `params.profile_mode == BackupProfileMode::FullNetworked` and `params.device_role == DeviceRole::Reader`.
//!   Decision: enforces Layer 1 (`S0` pre-gate) of three-layer `DeviceRole::Reader` confinement ahead of bundle parsing, KDF, quorum, or custody calls (paired with Layer 2 `IdentityStageDeclarationError::RootDeviceRoleRequired` and Layer 3 `CustodyRefusalDetail::RoleConfinementViolation`; `IW-05`).
//!   Dependency: none.
//!   Outcome: returns `Err(IdentityLifecycleError::RestoreFsm(RestoreFsmRefusal::ReaderRoleForbidden))`.
//! - `BRANCH-ENTRY-HEALTHY-PROFILE-PRESERVED`: Condition: `FullNetworked` + `DeviceRole::Root` and `params.profile_presence == RestoreProfilePresence::HealthyPopulatedRoot`.
//!   Decision: preserves healthy populated `Root` profiles without overwriting existing custody (`SI-14`, `IW-05`).
//!   Dependency: none.
//!   Outcome: returns `Err(IdentityLifecycleError::RestoreFsm(RestoreFsmRefusal::HealthyProfilePreserved))`.
//! - `BRANCH-ENTRY-CRASH-RESUME-ROUTED`: Condition: `FullNetworked` + `DeviceRole::Root` and `params.profile_presence == RestoreProfilePresence::InterruptedRestoreLease`.
//!   Decision: routes interrupted `RecoverRootFromHolderSeed` custody leases to `reconcile_custody` (`SI-15`, `XA-03`).
//!   Dependency: none.
//!   Outcome: returns `Ok(RestoreEntryDecision::ResumeInFlightCustody)`.
//! - `BRANCH-ENTRY-FRESH-BRANCH-UNSELECTED`: Condition: `FullNetworked` + `DeviceRole::Root`, `params.profile_presence == RestoreProfilePresence::FreshUnpopulated`, and `params.explicit_choice` is `None` or `Some(FreshProfileOnboardingChoice::CreateNewLocalIdentity)`.
//!   Decision: enforces the explicit two-branch fresh-profile gate (`Create` vs `Restore`) with zero error-path fallback to Create (`IW-05`).
//!   Dependency: none.
//!   Outcome: returns `Err(IdentityLifecycleError::RestoreFsm(RestoreFsmRefusal::FreshProfileBranchUnselected))`.
//! - `BRANCH-ENTRY-FRESH-RESTORE-ADMITTED`: Condition: `FullNetworked` + `DeviceRole::Root`, `params.profile_presence == RestoreProfilePresence::FreshUnpopulated`, and `params.explicit_choice == Some(FreshProfileOnboardingChoice::RestoreExistingIdentity)`.
//!   Decision: admits the fresh-profile `Root` restore path into `S2`.
//!   Dependency: none.
//!   Outcome: returns `Ok(RestoreEntryDecision::ProceedFreshRestore)`.
//!
//! Branches (`verify_local_bundle_continuity`):
//! - `BRANCH-CONTINUITY-COMMITMENT-OR-CHAIN-MISMATCH`: Condition: constant-time comparison (`subtle::ConstantTimeEq`) finds `derived_pq_anchor_commitment != bundle_header.pq_anchor_commitment()` or `derived_handshake_commitment != bundle_header.handshake_commitment()`.
//!   Also triggers under `BFreezeContinuityPosture::PreCutoverBaseLive` when `bundle_header.caip2_chain_id() != target_caip2_chain_id.as_caip2_text()`, `bundle_header.principal_id_form() != derived_principal_form`, or `derived_principal_bytes != bundle_header.principal_id()`, or under `BFreezeContinuityPosture::ImportedHardBFreezeSnapshot` when `target_chain_forms != SuiteChainFormsIdentifier::ChainPq`, `derived_principal_form != PrincipalIdFormDescriptor::ProtocolBytes64`, or `derived_principal_bytes.len() != BYTES64_IDENTIFIER_BYTES`.
//!   Decision: refuses mismatched local `CT-KEY-COMMIT-V1` derivations, mismatched `caip2_chain_id` bindings, or invalid `B_freeze` migration posture fail-closed (`IW-05`, `LC-01`, `X33`).
//!   Dependency: `subtle::ConstantTimeEq`.
//!   Outcome: returns `Err(IdentityLifecycleError::RestoreFsm(RestoreFsmRefusal::LocalContinuityFailed))`.
//! - `BRANCH-CONTINUITY-SAME-CHAIN-OR-B-FREEZE-VERIFIED`: Condition: `derived_handshake_commitment` and `derived_pq_anchor_commitment` match `bundle_header` in constant time, and either `(PreCutoverBaseLive, exact caip2_chain_id + principal_id_form + principal_id match)` or `(ImportedHardBFreezeSnapshot, Base EvmBytes20 bundle -> Chain_PQ ProtocolBytes64 target anchored by matching ML-DSA-87 pq_anchor_commitment with zero secp256k1 migration authority)`.
//!   Decision: emits `LocalContinuitySummary` recording whether `B_freeze` `Base -> Chain_PQ` migration continuity was exercised (`IW-05`, `LC-01`, `X33`).
//!   Dependency: `subtle::ConstantTimeEq`.
//!   Outcome: returns `Ok(LocalContinuitySummary)`.
//!
//! Branches (`evaluate_pre_binding_gate`):
//! - `BRANCH-PRE-BINDING-BASE-FAIL-CLOSED`: Condition: `params.target_chain_forms == SuiteChainFormsIdentifier::Evm`.
//!   Decision: fails Stage-1 `Base` pre-binding restore closed pending additive `D-CHAIN-PORT-UNBOUND-ACCOUNT-VIEW` in `chain-port` + `adapter-chain-base`, never guessing on `InsufficientReachableAgreement` (`IW-05`, `XA-06`).
//!   Dependency: none.
//!   Outcome: returns `Err(IdentityLifecycleError::RestoreFsm(RestoreFsmRefusal::PreBindingGateRefused { chain_forms: SuiteChainFormsIdentifier::Evm }))`.
//! - `BRANCH-PRE-BINDING-BOUND-AT-EXPORT-OR-INVALID-PROOF-REFUSED`: Condition: `params.target_chain_forms == SuiteChainFormsIdentifier::ChainPq`, and either `params.binding_status_at_backup == RecoveryBundleBindingStatus::BoundAtExport`, `params.non_inclusion_proof` is `None`, the proof's `is_inclusion()` is `true`, `proved_leaf_value_64b()` is `Some(_)`, or `proof.settlement_reference() != params.quorum_reference`.
//!   Decision: hard-refuses `bound_at_export` bundles and any missing, inclusion, or reference-mismatched `CtJmtStateProofPacket` on `S4B` (`IW-05`, `XA-06`).
//!   Dependency: `CtJmtStateProofPacket` accessors from [`chain_port::ledger_views`].
//!   Outcome: returns `Err(IdentityLifecycleError::RestoreFsm(RestoreFsmRefusal::PreBindingGateRefused { chain_forms: SuiteChainFormsIdentifier::ChainPq }))`.
//! - `BRANCH-PRE-BINDING-CONFIRMATION-OR-PRESENCE-MISSING`: Condition: `ChainPq` native `CtJmtStateProofPacket { is_inclusion: false, proved_leaf_value_64b: None }` matches `params.quorum_reference`, `binding_status_at_backup == UnboundAtExport`, and either `!params.high_friction_confirmed` or `!params.xa02_presence_confirmed`.
//!   Decision: enforces default-cancel high-friction confirmation paired with `XA-02` local presence ahead of unbound custody write (`IW-05`, `XA-02`).
//!   Dependency: none.
//!   Outcome: returns `Err(IdentityLifecycleError::RestoreFsm(RestoreFsmRefusal::PreBindingGateRefused { chain_forms: SuiteChainFormsIdentifier::ChainPq }))`.
//! - `BRANCH-PRE-BINDING-CHAIN-PQ-ADMITTED`: Condition: `ChainPq`, `UnboundAtExport`, valid `CtJmtStateProofPacket { is_inclusion: false, proved_leaf_value_64b: None }` matching `params.quorum_reference`, `high_friction_confirmed == true`, and `xa02_presence_confirmed == true`.
//!   Decision: admits `S4B` pre-binding restore on native `Chain_PQ` (`IW-05`, `XA-02`, `XA-06`).
//!   Dependency: `CtJmtStateProofPacket` accessors from [`chain_port::ledger_views`].
//!   Outcome: returns `Ok(PreBindingGateDecision::AdmitUnboundChainPqRestore)`.
//!
//! Branches (`audit_active_device_signers`):
//! - `BRANCH-SIGNER-AUDIT-LAST-CONTROL-BRANCH-PROTECTED`: Condition: inspecting `params.account_state.device_signers()` shows `active_control_branch_count == 0`, or applying `params.requested_revocation_commitments` against active `AccountDeviceSignerEntry` records with `has_control_branch_permission() == true` would reduce `remaining_control_branch_count_after_revocations` to `0`.
//!   Decision: refuses self-lockout revocation of the last active `ControlBranch` signer fail-closed (`LC-13`, `IW-05`).
//!   Dependency: `ChainAccountStateView::device_signers` and `AccountDeviceSignerEntry::{is_currently_active, has_control_branch_permission, handshake_key_commitment}` from [`chain_port::ledger_views`].
//!   Outcome: returns `Err(IdentityLifecycleError::RestoreFsm(RestoreFsmRefusal::LastControlBranchProtected))`.
//! - `BRANCH-SIGNER-AUDIT-REPORT-EMITTED`: Condition: at least one active `ControlBranch` signer remains after excluding `params.requested_revocation_commitments`.
//!   Decision: classifies `revocable_signer_commitments` (active signers matched by `requested_revocation_commitments` or non-primary active signers flagged for operator review), sets `disposition` (`CleanActiveControl` vs `RevocableSignersFlagged`), and always sets `compromise_disclosure_required = true` (`PCN-KEY-CUSTODY` honest disclosure; `LC-13`, `IW-05`).
//!   Dependency: `ChainAccountStateView::device_signers` and `AccountDeviceSignerEntry` accessors from [`chain_port::ledger_views`].
//!   Outcome: returns `Ok(ActiveSignerAuditReport)`.
//!
//! Branches (`resume_interrupted_root_restore`):
//! - `BRANCH-CRASH-RESUME-PRECHECK-REFUSED`: Condition: `params.profile_mode == BackupProfileMode::CacheOnly`, `params.device_role != DeviceRole::Root`, or `params.reconcile_params.custody_plan_params.operation_kind() != CustodyOperationKind::RecoverRootFromHolderSeed`.
//!   Decision: refuses non-`FullNetworked`, `DeviceRole::Reader`, or non-`RecoverRootFromHolderSeed` crash-resume attempts ahead of `reconcile_custody` (`SI-20`, `IW-05`).
//!   Dependency: `CustodyStagePlanParams` accessors from [`custody_port::declaration`].
//!   Outcome: resolves to `Err(IdentityLifecycleError::RestoreFsm(CacheOnlyModeForbidden | ReaderRoleForbidden | InvalidStateTransition { .. }))`.
//! - `BRANCH-CRASH-RESUME-RECONCILE-ERROR`: Condition: pre-checks pass and `reconcile_custody(deps.custody_reconcile, params.reconcile_params, payload.reconcile_payload).await` returns `Err(reconcile_err)`.
//!   Decision: preserves inner `CustodyError` unchanged inside `IdentityLifecycleError::Custody` (on `CustodyLiveLeaseConflict`, `DefinitiveNoEffectSettled`, `SettledPostEffectObserved`, or `UnresolvableInFlight` carrying `PortAmbiguous`), preserves `IdempotencyStoreError` inside `IdentityLifecycleError::IdempotencyStore`, and maps custody reconciliation expectation or contract violations to `IdentityLifecycleError::RestoreFsm` (`SI-15`, `XA-03`, `IW-05`).
//!   Dependency: `reconcile_custody` from [`custody_port::reconcile`].
//!   Outcome: resolves to `Err(IdentityLifecycleError)`.
//! - `BRANCH-CRASH-RESUME-SUCCESS`: Condition: `reconcile_custody(...).await` returns `Ok(CustodyReconcileSuccessReturn::AlreadySettledReplay(replay))` or `Ok(CustodyReconcileSuccessReturn::ReconciledCommit(commit))`.
//!   Decision: advances FSM state to `RestoreFsmState::ActiveSignerAudit` via `advance_restore_fsm_state` and computes `resulting_backup_status = transition_backup_status(BackupStatus::Unbacked, BackupLifecycleEvent::RestoreCompleted { recovery_mode: params.expected_recovery_mode })` (`Verified` on `PreserveBindings`; `StaleNeedsRebackup(PqAnchorRotated)` on `ExplicitRotation`; `SI-15`, `XA-03`, `IW-05`).
//!   Dependency: `reconcile_custody` ([`custody_port::reconcile`]), `advance_restore_fsm_state`, and `transition_backup_status` ([`crate::backup_policy`]).
//!   Outcome: resolves to `Ok(RestoreCrashResumeOutput)`.
//!
//! Branches (`execute_root_restore_fsm`):
//! - `BRANCH-FSM-ENTRY-OR-PRESENCE-FORM-REFUSED`: Condition: `evaluate_restore_entry_gate` returns `Err(err)` (covering `SI-20` `CacheOnlyModeForbidden`, Layer-1 `ReaderRoleForbidden`, `SI-14` `HealthyProfilePreserved`, and unselected `FreshProfileBranchUnselected`), returns `Ok(RestoreEntryDecision::ResumeInFlightCustody)` (requiring caller to invoke `resume_interrupted_root_restore`), or `payload.presence_confirmation_nonce.form_descriptor()` is not `SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce, .. }`.
//!   Decision: drops and scrubs `payload.unlock_secret` immediately and fails closed ahead of bundle parsing, KDF, quorum, or custody calls (`SI-14`, `SI-20`, `IW-05`, `CR-07`, `XA-02`).
//!   Dependency: `evaluate_restore_entry_gate`, `advance_restore_fsm_state`, and `SingleUseWrapper::form_descriptor` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: resolves to `Err(IdentityLifecycleError::RestoreFsm(..))`.
//! - `BRANCH-FSM-BUNDLE-PROVENANCE-UNSEAL-OR-CONTINUITY-FAILED`: Condition: `S0`–`S1` pass, and any `S2` step fails: `parse_and_admit_recovery_bundle_json(&payload.raw_bundle_json_bytes)` fails, `verify_bundle_provenance_pre_kdf` fails (`SignatureError`/`HashingError`/`ProvenanceSignatureInvalid`), `unseal_recovery_bundle` fails (`KdfError`/`KeyCommitmentMismatch`/`AeadAuthenticationFailed`/`Argon2idDerivationFailed`), `call_hashing` (`CT-KEY-COMMIT-V1` `cSHAKE256-512` over `SignatureSchemeId::frame_commitment_preimage`) fails, `call_chain_forms` (`DerivePrincipal`) fails, or `verify_local_bundle_continuity` returns `Err(LocalContinuityFailed)`.
//!   Decision: drops and scrubs `unlock_secret` and any decrypted `RecoveryBundleSecretMaterial` immediately (`CR-07`), preserves inner `HashingError`, `KdfError`, `SignatureError`, and `ChainFormsError` unchanged, and halts with zero quorum or custody writes (`IW-05`, `CR-07`, `X33`).
//!   Dependency: `parse_and_admit_recovery_bundle_json`, `verify_bundle_provenance_pre_kdf`, and `unseal_recovery_bundle` from [`crate::recovery_bundle`], `SignatureSchemeId::frame_commitment_preimage` from [`protocol_products::key_commitment`], `call_hashing` ([`hashing_port::call`]), `call_chain_forms` ([`chain_forms_port::call`]), and `verify_local_bundle_continuity`.
//!   Outcome: resolves to `Err(IdentityLifecycleError)`.
//! - `BRANCH-FSM-QUORUM-PREFLIGHT-HALTED`: Condition: `S2` succeeds, and `params.quorum_params.tau_soft_seconds > params.settings.tau_soft_freshness_seconds()` or `read_quorum_view(deps.quorum_view, params.quorum_params, payload.quorum_payload).await` returns `Err(quorum_err)` (covering `< 2` agreeing endpoints, unreachable quorum, `> τ_soft` staleness, `BackwardClockRegression`, same-height fork, `SupersededByReorg`, or invalid `Chain_PQ` `< 4 KiB` header proof) or returns a `QuorumVerifiedOutput` variant other than `AccountAndEnvelopeKeys` / `StateAndEventProofs`.
//!   Decision: drops and scrubs `RecoveryBundleSecretMaterial` immediately and hard-halts with zero custody writes (`XA-06`, `IW-05`; zero offline or staged quarantine bypass), preserving `QuorumViewError` intact inside `IdentityLifecycleError::QuorumView` or mapping invalid quorum output / `τ_soft` policy violations to `RestoreFsmRefusal::QuorumPreflightHalted`.
//!   Dependency: `IdentityStageSettings::tau_soft_freshness_seconds` ([`crate::settings`]) and `read_quorum_view` ([`chain_port::quorum_view`]).
//!   Outcome: resolves to `Err(IdentityLifecycleError::QuorumView(..))` or `Err(IdentityLifecycleError::RestoreFsm(RestoreFsmRefusal::QuorumPreflightHalted))`.
//! - `BRANCH-FSM-PRE-BINDING-OR-ONCHAIN-BINDING-MISMATCH`: Condition: fresh 2-of-3 quorum view resolves, and either (a) the account is unbound and `evaluate_pre_binding_gate` refuses (`Base` fail-closed pending `D-CHAIN-PORT-UNBOUND-ACCOUNT-VIEW`, `BoundAtExport` bundle, missing `CtJmtStateProofPacket { is_inclusion: false }`, or missing high-friction / `XA-02` confirmation), or (b) the account is bound (`ChainAccountStateView`) and on-chain `account_principal`, `primary_handshake_key`, or `pq_key_commitment` disagrees with the verified local bundle commitments (`RestoreFsmRefusal::LocalContinuityFailed`).
//!   Decision: drops and scrubs `RecoveryBundleSecretMaterial` immediately and halts ahead of rotation or custody writes (`IW-05`, `LC-01`, `XA-06`).
//!   Dependency: `evaluate_pre_binding_gate` and `subtle::ConstantTimeEq`.
//!   Outcome: resolves to `Err(IdentityLifecycleError::RestoreFsm(PreBindingGateRefused { .. } | LocalContinuityFailed))`.
//! - `BRANCH-FSM-EXPLICIT-ROTATION-GUARD-OR-SUBMISSION-FAILED`: Condition: `params.recovery_mode == CustodyRecoveryMode::ExplicitRotation`, and either `payload.expected_pq_anchor_commitment.form_descriptor() != PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87`, `PqKeyCommitment::decode_receipt` fails or `explicit_rotation_nonce < 1`, or `previous_commitment` disagrees with the active on-chain `pq_key_commitment` in constant time (stale backup).
//!   Also triggers when `params.submission_params` or `payload.rotation_submission_payload` is `None`, `call_chain_forms` (`ExtractSignedIntentTranscript`) disagrees with `IntentActionKind::RotatePqKeyCommitment`, or `call_submission` (`SubmissionInvocationEnvelope::Fresh`) returns `Err(sub_err)` or a non-`Receipt` output.
//!   Decision: drops and scrubs `RecoveryBundleSecretMaterial` immediately and refuses any local custody write until on-chain `ML-DSA-87` rotation settles (`LC-01`, `IW-05`, `X33`), preserving `SubmissionError` unchanged inside `IdentityLifecycleError::Submission` and mapping stale-backup or missing-rotation-intent preconditions to `RestoreFsmRefusal::ExplicitRotationRequiresOnChainFirst`.
//!   Dependency: `PqKeyCommitment::decode_receipt` ([`protocol_products::key_commitment`]), `call_chain_forms` ([`chain_forms_port::call`]), `call_submission` ([`submission_port::call`]), and `subtle::ConstantTimeEq`.
//!   Outcome: resolves to `Err(IdentityLifecycleError::RestoreFsm(RestoreFsmRefusal::ExplicitRotationRequiresOnChainFirst))`, `Err(IdentityLifecycleError::ChainForms(..))`, or `Err(IdentityLifecycleError::Submission(..))`.
//! - `BRANCH-FSM-OVERFLOW-PLAN-OR-CUSTODY-RECOVERY-FAILED`: Condition: `S5`–`S5B` pass, and either `params.settings.plan_overflow_envelope_chunks(payload.chain_recovered_envelopes.len())` exceeds configured overflow capacity (when `!params.defer_overflow_to_cd04_lazy_fallback`), or the single `call_custody` (`CustodyOperationKind::RecoverRootFromHolderSeed`, `7_u8`, carrying `E[0..min(N, 256)]` and moved `holder_seed` + optional `publisher_derivation_seed`) returns `Err(custody_err)`.
//!   Decision: drops and scrubs any recovered `SecretWrapper` material from `CustodyError::into_parts()` before surfacing `CustodyError` unchanged inside `IdentityLifecycleError::Custody` (zero retry loops over `RecoverRootFromHolderSeed`; `IW-05`, `CR-07`, `R-PORT-COMPAT`), or maps overflow-capacity exhaustion to `RestoreFsmRefusal::OverflowBackfillInterrupted { chunk_index: 0, total_chunks: 0 }`.
//!   Dependency: `IdentityStageSettings::plan_overflow_envelope_chunks` ([`crate::settings`]) and `call_custody` ([`custody_port::call`]).
//!   Outcome: resolves to `Err(IdentityLifecycleError::Custody(..))` or `Err(IdentityLifecycleError::RestoreFsm(..))`.
//! - `BRANCH-FSM-OVERFLOW-BACKFILL-INTERRUPTED`: Condition: single-call `RecoverRootFromHolderSeed` succeeds (and workflow `holder_seed` is already moved/zeroized), `N > 256` with `!params.defer_overflow_to_cd04_lazy_fallback`, and during checkpointed `E[256..N]` chunk persistence via `call_idempotency_store` + `call_custody` (`CustodyOperationKind::PersistEntitlementEnvelope`, `4_u8`, `E-UX-05`) any chunk fails.
//!   Decision: reports `RestoreFsmRefusal::OverflowBackfillInterrupted { chunk_index, total_chunks }` (`AmbiguousInFlightFailure`, recoverable via key-only resume or `CD-04` lazy fallback) without ever re-invoking `RecoverRootFromHolderSeed` (`IW-05`, `SI-15`, `XA-03`, `E-UX-05`, `CD-04`).
//!   Dependency: `StageIdempotencyKey::derive_child` ([`boundary_wrappers::idempotency_primitives`]), `call_idempotency_store` ([`idempotency_store_port::call`]), and `call_custody` ([`custody_port::call`]).
//!   Outcome: resolves to `Err(IdentityLifecycleError::RestoreFsm(RestoreFsmRefusal::OverflowBackfillInterrupted { chunk_index, total_chunks }))`.
//! - `BRANCH-FSM-CD04-FALLBACK-OR-SIGNER-AUDIT-FAILED`: Condition: custody write and overflow backfill complete, and either `CD-04` lazy archive fallback via `read_quorum_view` (`QuorumReadQuery::ArchiveEnvelopeRecovery`) fails (`QuorumViewError`), `audit_active_device_signers` on a bound `ChainAccountStateView` returns `Err(LastControlBranchProtected)` (`LC-13`), or `payload.presence_confirmation_nonce.commit(SingleUseCommitParams { mode: SingleUseCommitMode::OutputEmission })` fails.
//!   Decision: refuses self-lockout signer revocations and surfaces `CD-04` quorum errors or `LastControlBranchProtected` without emitting a false-success `RestoreFsmOutput` (`CD-04`, `LC-13`, `XA-02`).
//!   Dependency: `read_quorum_view` ([`chain_port::quorum_view`]), `audit_active_device_signers`, and `SingleUseWrapper::commit` ([`boundary_wrappers::single_use_wrapper`]).
//!   Outcome: resolves to `Err(IdentityLifecycleError)`.
//! - `BRANCH-FSM-COMPLETE-SUCCESS`: Condition: all `S0`–`S9` gates succeed — entry/role/branch gate, `.ctrecovery.json` `v1` admission + optional `ML-DSA-87` provenance + unseal + local `CT-KEY-COMMIT-V1`/`B_freeze` continuity, fresh 2-of-3 `XA-06` quorum pre-flight (bound account or native `Chain_PQ` `S4B` non-inclusion proof), and `PreserveBindings` or settled on-chain-first `ML-DSA-87` `ExplicitRotation`.
//!   Also requires single-call `RecoverRootFromHolderSeed` (`<= 256`) + immediate `holder_seed` zeroization + `> 256` `PersistEntitlementEnvelope` backfill or `CD-04` lazy fallback, `LC-13` active-signer audit, and `XA-02` presence-nonce commit.
//!   Decision: advances FSM to `RestoreFsmState::ActiveSignerAudit`, computes `resulting_backup_status = transition_backup_status(BackupStatus::Unbacked, BackupLifecycleEvent::RestoreCompleted { recovery_mode: params.recovery_mode })` (`Verified` on `PreserveBindings`; `StaleNeedsRebackup(PqAnchorRotated)` on `ExplicitRotation`), and emits secret-free `RestoreFsmOutput` (`IW-05`, `CR-07`, `LC-01`, `LC-13`, `CD-04`, `SI-14`, `SI-15`, `SI-20`, `XA-02`, `XA-03`, `XA-06`, `E-UX-05`, `X33`).
//!   Dependency: `advance_restore_fsm_state`, `evaluate_restore_entry_gate`, `parse_and_admit_recovery_bundle_json`, `verify_bundle_provenance_pre_kdf`, `unseal_recovery_bundle`, `call_hashing`, `call_chain_forms`, `verify_local_bundle_continuity`, `read_quorum_view`, `evaluate_pre_binding_gate`, `call_submission`, `IdentityStageSettings::plan_overflow_envelope_chunks`, `call_custody`, `call_idempotency_store`, `audit_active_device_signers`, `transition_backup_status`, and `SingleUseWrapper::commit`.
//!   Outcome: resolves to `Ok(RestoreFsmOutput)`.

mod crash_resume;
mod fsm;
mod fsm_helpers;
mod fsm_overflow;
mod gates;
mod identifiers;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_fsm;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_crash_resume;
#[cfg(test)]
mod test_fsm;
#[cfg(test)]
mod test_fsm_stages;
#[cfg(test)]
mod test_fsm_success;
#[cfg(test)]
mod test_gates;

pub use self::crash_resume::resume_interrupted_root_restore;
pub use self::fsm::execute_root_restore_fsm;
pub use self::gates::{
    advance_restore_fsm_state, audit_active_device_signers, evaluate_pre_binding_gate,
    evaluate_restore_entry_gate, verify_local_bundle_continuity,
};
pub use self::identifiers::{
    PreBindingGateDecision, RESTORE_OVERFLOW_CHUNK_KEY_LABEL_PREFIX, RestoreCrashResumeOutcome,
    RestoreEntryDecision, RestoreOverflowBackfillStatus, RestoreProfilePresence,
    RestoreQuorumAccountSnapshot, RestoreQuorumBindingOutcome, RestoreRotationSubmissionOutcome,
    RestoreSignerAuditDisposition,
};
pub use self::interface::{
    ActiveSignerAuditParams, ActiveSignerAuditReport, ActiveSignerAuditReturn,
    LocalContinuityCheckParams, LocalContinuityCheckReturn, LocalContinuitySummary,
    PreBindingGateParams, PreBindingGateReturn, RestoreCrashResumeDeps, RestoreCrashResumeFuture,
    RestoreCrashResumeOutput, RestoreCrashResumeParams, RestoreCrashResumePayload,
    RestoreCrashResumeReturn, RestoreEntryGateParams, RestoreEntryGateReturn, RestoreFsmDeps,
    RestoreFsmFuture, RestoreFsmOutput, RestoreFsmParams, RestoreFsmPayload, RestoreFsmReturn,
    RestoreFsmTransitionReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    ActiveSignerAuditParamsOverrides, ActiveSignerAuditReportOverrides,
    LocalContinuityCheckParamsOverrides, LocalContinuitySummaryOverrides,
    PreBindingGateParamsOverrides, RestoreCrashResumeDepsOverrides,
    RestoreCrashResumeOutputOverrides, RestoreCrashResumeParamsOverrides,
    RestoreCrashResumePayloadOverrides, RestoreEntryGateParamsOverrides, RestoreFsmDepsOverrides,
    RestoreFsmOutputOverrides, RestoreFsmParamsOverrides, RestoreFsmPayloadOverrides,
    build_active_signer_audit_params, build_active_signer_audit_report,
    build_local_continuity_check_params, build_local_continuity_summary,
    build_pre_binding_gate_params, build_restore_crash_resume_deps,
    build_restore_crash_resume_output, build_restore_crash_resume_params,
    build_restore_crash_resume_payload, build_restore_entry_gate_params, build_restore_fsm_deps,
    build_restore_fsm_output, build_restore_fsm_params, build_restore_fsm_payload,
};
