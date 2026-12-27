//! Parameter, payload, collaborator, output records, and direct two-arm return / `Send`-future aliases for [`super`].

use std::collections::BTreeSet;
use std::fmt;
use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use boundary_wrappers::single_use_wrapper::{SingleUseCommitReceipt, SingleUseWrapper};
use chain_forms_port::call::ChainFormsCallDeps;
use chain_forms_port::declaration::ChainFormsIdentifier;
use chain_forms_port::port::DerivePrincipalInput;
use chain_port::ledger_views::{
    ArchiveEnvelopeLookupKey, BFreezeContinuityPosture, ChainAccountStateView,
    CtJmtStateProofPacket, SettlementReference,
};
use chain_port::quorum_view::{ReadQuorumViewDeps, ReadQuorumViewParams, ReadQuorumViewPayload};
use custody_port::call::CustodyCallDeps;
use custody_port::declaration::{
    CustodyIdentifier, CustodyRecoveryMode, CustodyStagePlanParams, DeviceRole,
    RecipientEnvelopeAlgebra,
};
use custody_port::port::{RecoverRootFromHolderSeedResponse, RecoveredEntitlementEnvelope};
use custody_port::reconcile::{
    CustodyReconcileDeps, CustodyReconcileParams, CustodyReconcilePayload,
};
use hashing_port::call::HashingCallDeps;
use hashing_port::declaration::HashingIdentifier;
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreCallParams};
use kdf_port::call::KdfCallDeps;
use kdf_port::declaration::KdfIdentifier;
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalId, PrincipalIdFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::Caip2ChainId;
use protocol_products::key_commitment::{HandshakeKeyCommitment, PqKeyCommitment};
use signature_port::call::SignatureCallDeps;
use submission_port::call::{SubmissionCallDeps, SubmissionCallParams};
use submission_port::port::SubmissionPortPayload;

use crate::backup_policy::{BackupProfileMode, BackupStatus, FreshProfileOnboardingChoice};
use crate::error::{IdentityLifecycleError, RestoreFsmRefusal, RestoreFsmState};
use crate::recovery_bundle::{
    RecoveryBundleAadHeader, RecoveryBundleBindingStatus, RecoveryBundleProvenanceStatus,
    RecoveryUnlockSecret,
};
use crate::settings::{IdentityStageSettings, OverflowEnvelopeChunkPlan};

use super::identifiers::{
    PreBindingGateDecision, RestoreCrashResumeOutcome, RestoreEntryDecision,
    RestoreOverflowBackfillStatus, RestoreProfilePresence, RestoreQuorumBindingOutcome,
    RestoreRotationSubmissionOutcome, RestoreSignerAuditDisposition,
};

/// Direct two-arm return alias for [`super::advance_restore_fsm_state`].
pub type RestoreFsmTransitionReturn = Result<RestoreFsmState, RestoreFsmRefusal>;

/// Parameters for [`super::evaluate_restore_entry_gate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RestoreEntryGateParams {
    /// Active profile mode (`CacheOnly` vs `FullNetworked`).
    pub profile_mode: BackupProfileMode,
    /// Calling device custody role (`Root` vs `Reader`).
    pub device_role: DeviceRole,
    /// Local profile presence classification (`FreshUnpopulated`, `HealthyPopulatedRoot`, or `InterruptedRestoreLease`).
    pub profile_presence: RestoreProfilePresence,
    /// Explicit user onboarding choice (`Create` vs `Restore`), required on fresh profiles.
    pub explicit_choice: Option<FreshProfileOnboardingChoice>,
}

/// Direct two-arm return alias for [`super::evaluate_restore_entry_gate`].
pub type RestoreEntryGateReturn = Result<RestoreEntryDecision, IdentityLifecycleError>;

/// Parameters for [`super::verify_local_bundle_continuity`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalContinuityCheckParams<'a> {
    /// Validated public AAD header from `.ctrecovery.json` `v1`.
    pub bundle_header: &'a RecoveryBundleAadHeader,
    /// Target chain-forms suite (`Evm` vs `ChainPq`).
    pub target_chain_forms: SuiteChainFormsIdentifier,
    /// Target `CAIP-2` chain identifier (`eip155:<id>` vs `chainpq:<id>`).
    pub target_caip2_chain_id: &'a Caip2ChainId,
    /// `B_freeze` continuity posture (`PreCutoverBaseLive` vs `ImportedHardBFreezeSnapshot`).
    pub b_freeze_continuity: BFreezeContinuityPosture,
    /// Principal form derived locally from `holder_seed` via `chain-forms-port`.
    pub derived_principal_form: PrincipalIdFormDescriptor,
    /// Principal bytes derived locally from `holder_seed`.
    pub derived_principal_bytes: &'a [u8],
    /// `64`-byte `CT-KEY-COMMIT-V1` handshake commitment derived locally.
    pub derived_handshake_commitment: &'a [u8; BYTES64_IDENTIFIER_BYTES],
    /// `64`-byte `CT-KEY-COMMIT-V1` `ML-DSA-87` PQ anchor commitment derived locally.
    pub derived_pq_anchor_commitment: &'a [u8; BYTES64_IDENTIFIER_BYTES],
}

/// Verified local continuity summary emitted by [`super::verify_local_bundle_continuity`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LocalContinuitySummary {
    /// Whether `B_freeze` `Base -> Chain_PQ` migration continuity was exercised.
    pub b_freeze_migrated: bool,
    /// Verified target chain-forms suite.
    pub target_chain_forms: SuiteChainFormsIdentifier,
    /// Verified derived principal identifier form.
    pub principal_id_form: PrincipalIdFormDescriptor,
    /// Verified `64`-byte `ML-DSA-87` post-quantum anchor commitment.
    pub pq_anchor_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
}

/// Direct two-arm return alias for [`super::verify_local_bundle_continuity`].
pub type LocalContinuityCheckReturn = Result<LocalContinuitySummary, IdentityLifecycleError>;

/// Parameters for [`super::evaluate_pre_binding_gate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PreBindingGateParams<'a> {
    /// Target chain-forms suite (`Evm` fails closed pending `D-CHAIN-PORT-UNBOUND-ACCOUNT-VIEW`; `ChainPq` evaluates native non-inclusion proof).
    pub target_chain_forms: SuiteChainFormsIdentifier,
    /// Account binding status recorded in `.ctrecovery.json` at export time.
    pub binding_status_at_backup: RecoveryBundleBindingStatus,
    /// Agreed `XA-06` quorum `SettlementReference`.
    pub quorum_reference: &'a SettlementReference,
    /// Optional native `Chain_PQ` `CT-JMT-512` non-inclusion proof packet.
    pub non_inclusion_proof: Option<&'a CtJmtStateProofPacket>,
    /// Whether the caller completed default-cancel high-friction confirmation.
    pub high_friction_confirmed: bool,
    /// Whether `XA-02` interactive local presence was confirmed.
    pub xa02_presence_confirmed: bool,
}

/// Direct two-arm return alias for [`super::evaluate_pre_binding_gate`].
pub type PreBindingGateReturn = Result<PreBindingGateDecision, IdentityLifecycleError>;

/// Parameters for [`super::audit_active_device_signers`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActiveSignerAuditParams<'a> {
    /// Quorum-verified on-chain account state view.
    pub account_state: &'a ChainAccountStateView,
    /// Operator-requested signer commitments targeted for revocation (preserving encounter order).
    pub requested_revocation_commitments: &'a [HandshakeKeyCommitment],
}

/// Secret-free `LC-13` active-signer audit report emitted by [`super::audit_active_device_signers`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveSignerAuditReport {
    /// Closed audit disposition (`CleanActiveControl` vs `RevocableSignersFlagged`).
    pub disposition: RestoreSignerAuditDisposition,
    /// Total currently active device signers on the account.
    pub active_signer_count: usize,
    /// Total currently active `ControlBranch` signers on the account.
    pub active_control_branch_count: usize,
    /// Remaining active `ControlBranch` signers after applying `requested_revocation_commitments` (`>= 1`).
    pub remaining_control_branch_count_after_revocations: usize,
    /// Active signers flagged for operator review or requested revocation, preserving `account_state.device_signers()` encounter order with zero duplicates.
    pub revocable_signer_commitments: Vec<HandshakeKeyCommitment>,
    /// Always `true` to enforce honest `PCN-KEY-CUSTODY` compromise disclosure (`LC-13`).
    pub compromise_disclosure_required: bool,
}

/// Direct two-arm return alias for [`super::audit_active_device_signers`].
pub type ActiveSignerAuditReturn = Result<ActiveSignerAuditReport, IdentityLifecycleError>;

/// Narrow collaborator bundle for [`super::resume_interrupted_root_restore`] holding solely the `custody_reconcile` handle.
#[derive(Clone, Copy)]
pub struct RestoreCrashResumeDeps<'a> {
    /// Injected `custody-port/reconcile` dependency table invoked directly via `reconcile_custody`.
    pub custody_reconcile: &'a CustodyReconcileDeps,
}

/// Fixed parameters for [`super::resume_interrupted_root_restore`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreCrashResumeParams {
    /// Active profile mode (`FullNetworked` required; `CacheOnly` refused).
    pub profile_mode: BackupProfileMode,
    /// Calling device role (`DeviceRole::Root` required; `Reader` refused).
    pub device_role: DeviceRole,
    /// Underlying `custody-port/reconcile` call parameters (`RecoverRootFromHolderSeed` required).
    pub reconcile_params: CustodyReconcileParams,
    /// Expected recovery mode governing resulting `BackupStatus` (`PreserveBindings` -> `Verified`; `ExplicitRotation` -> `StaleNeedsRebackup(PqAnchorRotated)`).
    pub expected_recovery_mode: CustodyRecoveryMode,
}

/// Per-invocation payload for [`super::resume_interrupted_root_restore`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreCrashResumePayload {
    /// Underlying `custody-port/reconcile` payload.
    pub reconcile_payload: CustodyReconcilePayload,
}

/// Move-only (`!Clone`, `!Copy`) output emitted by [`super::resume_interrupted_root_restore`] with form-descriptor-only `Debug`.
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct RestoreCrashResumeOutput {
    /// Reconciled custody outcome (`AlreadySettledReplay` or `ReconciledCommit`).
    pub outcome: RestoreCrashResumeOutcome,
    /// Resulting deterministic `BackupStatus` after recovery completion.
    pub resulting_backup_status: BackupStatus,
    /// Final FSM state (`RestoreFsmState::ActiveSignerAudit`).
    pub final_state: RestoreFsmState,
}

impl fmt::Debug for RestoreCrashResumeOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RestoreCrashResumeOutput")
            .field("outcome", &self.outcome)
            .field("resulting_backup_status", &self.resulting_backup_status)
            .field("final_state", &self.final_state)
            .finish()
    }
}

/// Direct two-arm return alias for [`super::resume_interrupted_root_restore`].
pub type RestoreCrashResumeReturn = Result<RestoreCrashResumeOutput, IdentityLifecycleError>;

/// Sendable future alias returned by [`super::resume_interrupted_root_restore`].
pub type RestoreCrashResumeFuture<'a> =
    Pin<Box<dyn Future<Output = RestoreCrashResumeReturn> + Send + 'a>>;

/// Narrow collaborator bundle for [`super::execute_root_restore_fsm`] holding strictly the eight port call handles invoked across `S0`–`S9`.
#[derive(Clone, Copy)]
pub struct RestoreFsmDeps<'a> {
    /// Injected `hashing-port` call collaborator (`CT-KEY-COMMIT-V1` and provenance digests).
    pub hashing: &'a HashingCallDeps,
    /// Injected `kdf-port` call collaborator (`KMAC256` unseal derivations).
    pub kdf: &'a KdfCallDeps,
    /// Injected `signature-port` call collaborator (optional pre-KDF `ML-DSA-87` provenance).
    pub signature: &'a SignatureCallDeps,
    /// Injected `chain-forms-port` call collaborator (`DerivePrincipal` and `ExtractSignedIntentTranscript`).
    pub chain_forms: &'a ChainFormsCallDeps,
    /// Injected `chain-port/quorum_view` dependency table (carries `ChainCallDeps` and `CallClockDeps` internally).
    pub quorum_view: &'a ReadQuorumViewDeps,
    /// Injected `custody-port` call collaborator (`RecoverRootFromHolderSeed` and `PersistEntitlementEnvelope`).
    pub custody: &'a CustodyCallDeps,
    /// Injected `submission-port` call collaborator (`ExplicitRotation` on-chain-first settlement).
    pub submission: &'a SubmissionCallDeps<'a>,
    /// Injected `idempotency-store-port` call collaborator (`E[256..N]` overflow backfill checkpoints).
    pub idempotency_store: &'a IdempotencyStoreCallDeps,
}

/// Fixed stage parameters for [`super::execute_root_restore_fsm`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreFsmParams<'a> {
    /// Validated `concrete-identity-stage` operational settings (`τ_soft` ceiling, overflow chunk bounds).
    pub settings: &'a IdentityStageSettings,
    /// Active profile mode (`FullNetworked` required).
    pub profile_mode: BackupProfileMode,
    /// Calling device role (`DeviceRole::Root` required).
    pub device_role: DeviceRole,
    /// Local profile presence (`FreshUnpopulated` required for fresh restore).
    pub profile_presence: RestoreProfilePresence,
    /// Explicit user onboarding choice (`Some(RestoreExistingIdentity)` required).
    pub explicit_choice: Option<FreshProfileOnboardingChoice>,
    /// Selected recovery mode (`PreserveBindings` vs `ExplicitRotation`).
    pub recovery_mode: CustodyRecoveryMode,
    /// Target chain-forms suite (`Evm` vs `ChainPq`).
    pub target_chain_forms: SuiteChainFormsIdentifier,
    /// Target `CAIP-2` chain identifier (`eip155:<id>` vs `chainpq:<id>`).
    pub target_caip2_chain_id: Caip2ChainId,
    /// `B_freeze` continuity posture (`PreCutoverBaseLive` vs `ImportedHardBFreezeSnapshot`).
    pub b_freeze_continuity: BFreezeContinuityPosture,
    /// Selected `hashing-port` member identifier.
    pub hashing_identifier: HashingIdentifier,
    /// Selected `kdf-port` member identifier.
    pub kdf_identifier: KdfIdentifier,
    /// Selected `chain-forms-port` member identifier.
    pub chain_forms_identifier: ChainFormsIdentifier,
    /// `XA-06` quorum view parameters.
    pub quorum_params: ReadQuorumViewParams,
    /// Selected `custody-port` member identifier.
    pub custody_identifier: CustodyIdentifier,
    /// Fold-admitted stage plan parameters for single-call `RecoverRootFromHolderSeed` (`7_u8`).
    pub recover_custody_plan_params: CustodyStagePlanParams,
    /// Fold-admitted stage plan parameters for checkpointed `PersistEntitlementEnvelope` (`4_u8`) overflow chunks.
    pub overflow_persist_plan_params: CustodyStagePlanParams,
    /// Non-empty set of recipient envelope algebras restored onto the recovered `Root` profile.
    pub target_envelope_algebras: BTreeSet<RecipientEnvelopeAlgebra>,
    /// Optional `submission-port` call parameters (required on `CustodyRecoveryMode::ExplicitRotation`).
    pub submission_params: Option<SubmissionCallParams>,
    /// Holder-scoped `idempotency-store-port` call parameters for `E[256..N]` overflow backfill checkpoints.
    pub idempotency_store_params: IdempotencyStoreCallParams,
    /// Whether default-cancel high-friction pre-binding confirmation was completed.
    pub high_friction_pre_binding_confirmed: bool,
    /// Whether `> 256` overflow recovery defers to `CD-04` lazy archive fallback instead of eager chunk backfill.
    pub defer_overflow_to_cd04_lazy_fallback: bool,
    /// Operator-requested active signer revocation commitments checked during `LC-13` audit.
    pub requested_revocation_commitments: Vec<HandshakeKeyCommitment>,
}

/// Move-only (`!Clone`, `!Copy`) per-invocation payload for [`super::execute_root_restore_fsm`] with form-descriptor-only `Debug` and zero secret bytes in diagnostics.
pub struct RestoreFsmPayload {
    /// Narrowed execution stage idempotency key governing inner port calls and overflow chunk checkpoints.
    pub execution_key: ExecutionStageIdempotencyKey,
    /// Untrusted `.ctrecovery.json` `v1` UTF-8 JSON bytes admitted via `parse_and_admit_recovery_bundle_json`.
    pub raw_bundle_json_bytes: Vec<u8>,
    /// Secret passphrase or `256`-bit recovery key dropped and scrubbed immediately after unseal or pre-write refusal (`CR-07`).
    pub unlock_secret: RecoveryUnlockSecret,
    /// Move-only `XA-02` `PresenceConfirmationNonce` single-use wrapper committed once on successful completion.
    pub presence_confirmation_nonce: SingleUseWrapper,
    /// `XA-06` quorum view payload.
    pub quorum_payload: ReadQuorumViewPayload,
    /// Expected account [`PrincipalId`] bound to the restored `Root` profile.
    pub expected_principal: PrincipalId,
    /// Expected [`HandshakeKeyCommitment`] bound to the restored `Root` profile.
    pub expected_handshake_commitment: HandshakeKeyCommitment,
    /// Expected Day-1 or rotation-guarded `ML-DSA-87` [`PqKeyCommitment`].
    pub expected_pq_anchor_commitment: PqKeyCommitment,
    /// Input passed to `chain-forms-port` `DerivePrincipal` for local continuity verification.
    pub derived_principal_input: DerivePrincipalInput,
    /// Public key bytes hashed under `CT-KEY-COMMIT-V1` to derive the local handshake commitment.
    pub derived_handshake_public_key_bytes: Vec<u8>,
    /// `ML-DSA-87` public key bytes hashed under `CT-KEY-COMMIT-V1` to derive the local PQ anchor commitment.
    pub derived_pq_anchor_public_key_bytes: Vec<u8>,
    /// Optional move-only on-chain rotation submission payload (required on `CustodyRecoveryMode::ExplicitRotation`).
    pub rotation_submission_payload: Option<SubmissionPortPayload>,
    /// Archived entitlement envelopes restored inline (`E[0..min(N, 256)]`) and via checkpointed overflow backfill (`E[256..N]`).
    pub chain_recovered_envelopes: Vec<RecoveredEntitlementEnvelope>,
    /// Optional `CD-04` archive lookup keys queried when `defer_overflow_to_cd04_lazy_fallback` is enabled.
    pub cd04_lazy_fallback_lookup_keys: Vec<ArchiveEnvelopeLookupKey>,
}

impl fmt::Debug for RestoreFsmPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RestoreFsmPayload")
            .field("execution_key", &self.execution_key)
            .field(
                "raw_bundle_json_byte_len",
                &self.raw_bundle_json_bytes.len(),
            )
            .field("unlock_secret", &self.unlock_secret)
            .field(
                "presence_confirmation_form",
                &self.presence_confirmation_nonce.form_descriptor(),
            )
            .field(
                "expected_principal_form",
                &self.expected_principal.form_descriptor(),
            )
            .field(
                "expected_handshake_form",
                &self.expected_handshake_commitment.form_descriptor(),
            )
            .field(
                "expected_pq_anchor_form",
                &self.expected_pq_anchor_commitment.form_descriptor(),
            )
            .field(
                "has_rotation_submission_payload",
                &self.rotation_submission_payload.is_some(),
            )
            .field(
                "chain_recovered_envelope_count",
                &self.chain_recovered_envelopes.len(),
            )
            .field(
                "cd04_lazy_fallback_lookup_key_count",
                &self.cd04_lazy_fallback_lookup_keys.len(),
            )
            .finish()
    }
}

/// Secret-free output emitted by [`super::execute_root_restore_fsm`] upon completing `S0`–`S9` (`IW-05`, `CR-07`, `LC-01`, `LC-13`, `CD-04`, `E-UX-05`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreFsmOutput {
    /// Terminal FSM state (`RestoreFsmState::ActiveSignerAudit`).
    pub final_state: RestoreFsmState,
    /// Pre-KDF `ML-DSA-87` provenance verification status.
    pub provenance_status: RecoveryBundleProvenanceStatus,
    /// Verified local `CT-KEY-COMMIT-V1` + AAD + `B_freeze` continuity summary.
    pub continuity: LocalContinuitySummary,
    /// `XA-06` quorum binding classification.
    pub quorum_outcome: RestoreQuorumBindingOutcome,
    /// Agreed canonical `SettlementReference` from 2-of-3 quorum pre-flight.
    pub agreed_quorum_reference: SettlementReference,
    /// On-chain `ExplicitRotation` settlement outcome (or `NotApplicablePreserveBindings`).
    pub rotation_outcome: RestoreRotationSubmissionOutcome,
    /// Response emitted by the single `RecoverRootFromHolderSeed` custody invocation.
    pub custody_recovery_response: Box<RecoverRootFromHolderSeedResponse>,
    /// Deterministic inline/overflow chunking plan computed from `IdentityStageSettings`.
    pub overflow_plan: OverflowEnvelopeChunkPlan,
    /// Overflow backfill completion disposition.
    pub overflow_backfill_status: RestoreOverflowBackfillStatus,
    /// Count of `E[256..N]` overflow envelopes persisted via checkpointed `PersistEntitlementEnvelope`.
    pub persisted_overflow_envelope_count: usize,
    /// Count of archive envelopes recovered via `CD-04` lazy fallback.
    pub cd04_recovered_envelope_count: usize,
    /// `LC-13` active-signer audit report (present on bound accounts; `None` on native `Chain_PQ` pre-binding restores).
    pub active_signer_audit: Option<ActiveSignerAuditReport>,
    /// Resulting deterministic `BackupStatus` (`Verified` on `PreserveBindings`; `StaleNeedsRebackup(PqAnchorRotated)` on `ExplicitRotation`).
    pub resulting_backup_status: BackupStatus,
    /// Durable consumption receipt proving the `XA-02` `PresenceConfirmationNonce` was committed once on output emission.
    pub presence_commit_receipt: SingleUseCommitReceipt,
}

/// Direct two-arm return alias for [`super::execute_root_restore_fsm`].
pub type RestoreFsmReturn = Result<RestoreFsmOutput, IdentityLifecycleError>;

/// Sendable future alias returned by [`super::execute_root_restore_fsm`].
pub type RestoreFsmFuture<'a> = Pin<Box<dyn Future<Output = RestoreFsmReturn> + Send + 'a>>;
