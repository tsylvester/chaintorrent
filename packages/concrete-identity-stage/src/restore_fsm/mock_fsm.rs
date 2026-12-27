//! `test-support` builders for `RestoreFsmDeps`, `RestoreFsmParams`, `RestoreFsmPayload`, and `RestoreFsmOutput` in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, build_execution_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitReceipt,
    SingleUseCommitReceiptOverrides, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
    build_single_use_commit_receipt,
};
use chain_forms_port::call::ChainFormsCallDeps;
use chain_forms_port::declaration::ChainFormsIdentifier;
use chain_forms_port::port::{DerivePrincipalInput, EvmPrincipalBindingInput};
use chain_port::ledger_views::{
    ArchiveEnvelopeLookupKey, BFreezeContinuityPosture, SettlementReference,
    build_settlement_reference,
};
use chain_port::quorum_view::{
    ReadQuorumViewDeps, ReadQuorumViewParams, ReadQuorumViewPayload, build_read_quorum_view_params,
    build_read_quorum_view_payload,
};
use custody_port::call::CustodyCallDeps;
use custody_port::declaration::{
    CustodyBlobVersion, CustodyIdentifier, CustodyKdfProfile, CustodyRecoveryMode,
    CustodyStagePlanParams, CustodyStagePlanParamsInfallibleParams, CustodyUserPresenceMode,
    DeviceRole, RecipientEnvelopeAlgebra, RoleAndFinalityScopedOperationPlan,
    RootOnlyCompensableOperation, SharedCompensableOperation, WrappingKeyProtectionKind,
};
use custody_port::port::{
    RecoverRootFromHolderSeedResponse, RecoveredEntitlementEnvelope,
    build_recover_root_from_holder_seed_response,
};
use hashing_port::call::HashingCallDeps;
use hashing_port::declaration::HashingIdentifier;
use idempotency_store_port::call::{
    IdempotencyStoreCallDeps, IdempotencyStoreCallParams, build_idempotency_store_call_params,
};
use kdf_port::call::KdfCallDeps;
use kdf_port::declaration::KdfIdentifier;
use protocol_products::compatibility_suite::{
    SuiteChainFormsIdentifier, build_compatibility_statement_product,
};
use protocol_products::deployment_identity::{PrincipalId, build_principal_id};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, PqKeyCommitment, build_did_document_anchor,
    build_handshake_key_commitment, build_pq_key_commitment,
};
use signature_port::call::SignatureCallDeps;
use submission_port::call::{SubmissionCallDeps, SubmissionCallParams};
use submission_port::port::SubmissionPortPayload;

use crate::backup_policy::{BackupProfileMode, BackupStatus, FreshProfileOnboardingChoice};
use crate::error::RestoreFsmState;
use crate::recovery_bundle::{RecoveryBundleProvenanceStatus, RecoveryUnlockSecret};
use crate::settings::{
    IdentityStageSettings, OverflowEnvelopeChunkPlan, OverflowEnvelopeChunkPlanOverrides,
    build_overflow_envelope_chunk_plan,
};

use super::identifiers::{
    RestoreOverflowBackfillStatus, RestoreProfilePresence, RestoreQuorumBindingOutcome,
    RestoreRotationSubmissionOutcome,
};
use super::interface::{
    ActiveSignerAuditReport, LocalContinuitySummary, RestoreFsmDeps, RestoreFsmOutput,
    RestoreFsmParams, RestoreFsmPayload,
};
use super::mock::{LocalContinuitySummaryOverrides, build_local_continuity_summary};

fn default_recover_custody_plan_params() -> CustodyStagePlanParams {
    CustodyStagePlanParams::new(CustodyStagePlanParamsInfallibleParams {
        operation_plan: RoleAndFinalityScopedOperationPlan::RootCompensable {
            operation: RootOnlyCompensableOperation::RecoverRootFromHolderSeed,
            execution_scope: ExecutionIdempotencyScopeKind::InnerFamilyCall,
        },
        expected_blob_version: CustodyBlobVersion::V1,
        wrapping_key_protection: WrappingKeyProtectionKind::OsNativeKeystore,
        kdf_profile: CustodyKdfProfile::Kmac256Sp800_185,
        user_presence_mode: CustodyUserPresenceMode::InteractiveDaemonConfirmation,
        admits_crash_repetition: false,
    })
}

fn default_persist_overflow_plan_params() -> CustodyStagePlanParams {
    CustodyStagePlanParams::new(CustodyStagePlanParamsInfallibleParams {
        operation_plan: RoleAndFinalityScopedOperationPlan::SharedCompensable {
            device_role: DeviceRole::Root,
            operation: SharedCompensableOperation::PersistEntitlementEnvelope,
            execution_scope: ExecutionIdempotencyScopeKind::InnerFamilyCall,
        },
        expected_blob_version: CustodyBlobVersion::V1,
        wrapping_key_protection: WrappingKeyProtectionKind::OsNativeKeystore,
        kdf_profile: CustodyKdfProfile::Kmac256Sp800_185,
        user_presence_mode: CustodyUserPresenceMode::InteractiveDaemonConfirmation,
        admits_crash_repetition: false,
    })
}

fn default_caip2_chain_id() -> Caip2ChainId {
    Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
        namespace: Caip2ChainNamespace::Eip155,
        chain_id: 8_453_u64,
    })
    .unwrap_or_else(|_| unreachable!("eip155:8453 is valid"))
}

fn default_presence_nonce() -> SingleUseWrapper {
    build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: 32_usize,
        }),
        material: Some(SingleUseMaterial::Public(vec![0x77_u8; 32_usize])),
    })
}

fn default_unlock_secret() -> RecoveryUnlockSecret {
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: 32_usize,
        }),
        secret_bytes: Some(vec![0x55_u8; 32_usize]),
    });
    RecoveryUnlockSecret::RecoveryKey256(secret)
}

/// Fieldless overrides struct for [`build_restore_fsm_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RestoreFsmDepsOverrides;

/// Builds [`RestoreFsmDeps`] from handed collaborator references.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn build_restore_fsm_deps<'a>(
    hashing: &'a HashingCallDeps,
    kdf: &'a KdfCallDeps,
    signature: &'a SignatureCallDeps,
    chain_forms: &'a ChainFormsCallDeps,
    quorum_view: &'a ReadQuorumViewDeps,
    custody: &'a CustodyCallDeps,
    submission: &'a SubmissionCallDeps<'a>,
    idempotency_store: &'a IdempotencyStoreCallDeps,
    _overrides: RestoreFsmDepsOverrides,
) -> RestoreFsmDeps<'a> {
    RestoreFsmDeps {
        hashing,
        kdf,
        signature,
        chain_forms,
        quorum_view,
        custody,
        submission,
        idempotency_store,
    }
}

/// Optional field overrides for [`build_restore_fsm_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RestoreFsmParamsOverrides {
    /// Optional replacement profile mode.
    pub profile_mode: Option<BackupProfileMode>,
    /// Optional replacement device role.
    pub device_role: Option<DeviceRole>,
    /// Optional replacement profile presence.
    pub profile_presence: Option<RestoreProfilePresence>,
    /// Optional replacement explicit onboarding choice.
    pub explicit_choice: Option<Option<FreshProfileOnboardingChoice>>,
    /// Optional replacement recovery mode.
    pub recovery_mode: Option<CustodyRecoveryMode>,
    /// Optional replacement target chain forms.
    pub target_chain_forms: Option<SuiteChainFormsIdentifier>,
    /// Optional replacement target `CAIP-2` chain ID.
    pub target_caip2_chain_id: Option<Caip2ChainId>,
    /// Optional replacement `B_freeze` continuity posture.
    pub b_freeze_continuity: Option<BFreezeContinuityPosture>,
    /// Optional replacement hashing identifier.
    pub hashing_identifier: Option<HashingIdentifier>,
    /// Optional replacement KDF identifier.
    pub kdf_identifier: Option<KdfIdentifier>,
    /// Optional replacement chain-forms identifier.
    pub chain_forms_identifier: Option<ChainFormsIdentifier>,
    /// Optional replacement quorum view params.
    pub quorum_params: Option<ReadQuorumViewParams>,
    /// Optional replacement custody identifier.
    pub custody_identifier: Option<CustodyIdentifier>,
    /// Optional replacement `RecoverRootFromHolderSeed` plan params.
    pub recover_custody_plan_params: Option<CustodyStagePlanParams>,
    /// Optional replacement overflow `PersistEntitlementEnvelope` plan params.
    pub overflow_persist_plan_params: Option<CustodyStagePlanParams>,
    /// Optional replacement target envelope algebras.
    pub target_envelope_algebras: Option<BTreeSet<RecipientEnvelopeAlgebra>>,
    /// Optional replacement submission call params.
    pub submission_params: Option<Option<SubmissionCallParams>>,
    /// Optional replacement idempotency-store call params.
    pub idempotency_store_params: Option<IdempotencyStoreCallParams>,
    /// Optional replacement high-friction pre-binding confirmation flag.
    pub high_friction_pre_binding_confirmed: Option<bool>,
    /// Optional replacement `CD-04` lazy fallback deferral flag.
    pub defer_overflow_to_cd04_lazy_fallback: Option<bool>,
    /// Optional replacement requested revocation commitments.
    pub requested_revocation_commitments: Option<Vec<HandshakeKeyCommitment>>,
}

/// Builds a valid [`RestoreFsmParams`] fixture from a handed [`IdentityStageSettings`] reference.
#[must_use]
pub fn build_restore_fsm_params<'a>(
    settings: &'a IdentityStageSettings,
    overrides: RestoreFsmParamsOverrides,
) -> RestoreFsmParams<'a> {
    RestoreFsmParams {
        settings,
        profile_mode: overrides
            .profile_mode
            .unwrap_or(BackupProfileMode::FullNetworked),
        device_role: overrides.device_role.unwrap_or(DeviceRole::Root),
        profile_presence: overrides
            .profile_presence
            .unwrap_or(RestoreProfilePresence::FreshUnpopulated),
        explicit_choice: overrides
            .explicit_choice
            .unwrap_or(Some(FreshProfileOnboardingChoice::RestoreExistingIdentity)),
        recovery_mode: overrides
            .recovery_mode
            .unwrap_or(CustodyRecoveryMode::PreserveBindings),
        target_chain_forms: overrides
            .target_chain_forms
            .unwrap_or(SuiteChainFormsIdentifier::Evm),
        target_caip2_chain_id: overrides
            .target_caip2_chain_id
            .unwrap_or_else(default_caip2_chain_id),
        b_freeze_continuity: overrides
            .b_freeze_continuity
            .unwrap_or(BFreezeContinuityPosture::PreCutoverBaseLive),
        hashing_identifier: overrides
            .hashing_identifier
            .unwrap_or(HashingIdentifier::CtMerkle),
        kdf_identifier: overrides.kdf_identifier.unwrap_or(KdfIdentifier::Kmac256),
        chain_forms_identifier: overrides
            .chain_forms_identifier
            .unwrap_or(ChainFormsIdentifier::Evm),
        quorum_params: overrides
            .quorum_params
            .unwrap_or_else(|| build_read_quorum_view_params(Default::default())),
        custody_identifier: overrides
            .custody_identifier
            .unwrap_or(CustodyIdentifier::Keyring),
        recover_custody_plan_params: overrides
            .recover_custody_plan_params
            .unwrap_or_else(default_recover_custody_plan_params),
        overflow_persist_plan_params: overrides
            .overflow_persist_plan_params
            .unwrap_or_else(default_persist_overflow_plan_params),
        target_envelope_algebras: overrides
            .target_envelope_algebras
            .unwrap_or_else(|| BTreeSet::from([RecipientEnvelopeAlgebra::ModuleLweCat5])),
        submission_params: overrides.submission_params.unwrap_or(None),
        idempotency_store_params: overrides
            .idempotency_store_params
            .unwrap_or_else(|| build_idempotency_store_call_params(Default::default())),
        high_friction_pre_binding_confirmed: overrides
            .high_friction_pre_binding_confirmed
            .unwrap_or(false),
        defer_overflow_to_cd04_lazy_fallback: overrides
            .defer_overflow_to_cd04_lazy_fallback
            .unwrap_or(false),
        requested_revocation_commitments: overrides
            .requested_revocation_commitments
            .unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_restore_fsm_payload`].
#[derive(Default)]
pub struct RestoreFsmPayloadOverrides {
    /// Optional replacement execution stage idempotency key.
    pub execution_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement raw `.ctrecovery.json` bytes.
    pub raw_bundle_json_bytes: Option<Vec<u8>>,
    /// Optional replacement unlock secret.
    pub unlock_secret: Option<RecoveryUnlockSecret>,
    /// Optional replacement `XA-02` presence confirmation nonce wrapper.
    pub presence_confirmation_nonce: Option<SingleUseWrapper>,
    /// Optional replacement quorum view payload.
    pub quorum_payload: Option<ReadQuorumViewPayload>,
    /// Optional replacement expected principal.
    pub expected_principal: Option<PrincipalId>,
    /// Optional replacement expected handshake commitment.
    pub expected_handshake_commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement expected PQ anchor commitment.
    pub expected_pq_anchor_commitment: Option<PqKeyCommitment>,
    /// Optional replacement `DerivePrincipalInput`.
    pub derived_principal_input: Option<DerivePrincipalInput>,
    /// Optional replacement derived handshake public key bytes.
    pub derived_handshake_public_key_bytes: Option<Vec<u8>>,
    /// Optional replacement derived PQ anchor public key bytes.
    pub derived_pq_anchor_public_key_bytes: Option<Vec<u8>>,
    /// Optional replacement rotation submission payload.
    pub rotation_submission_payload: Option<Option<SubmissionPortPayload>>,
    /// Optional replacement chain recovered envelopes.
    pub chain_recovered_envelopes: Option<Vec<RecoveredEntitlementEnvelope>>,
    /// Optional replacement `CD-04` lazy fallback lookup keys.
    pub cd04_lazy_fallback_lookup_keys: Option<Vec<ArchiveEnvelopeLookupKey>>,
}

/// Builds a valid [`RestoreFsmPayload`] fixture.
#[must_use]
pub fn build_restore_fsm_payload(overrides: RestoreFsmPayloadOverrides) -> RestoreFsmPayload {
    let default_handshake = build_handshake_key_commitment(Default::default());
    let default_pq = build_pq_key_commitment(Default::default());
    let default_derive_input = DerivePrincipalInput::EvmAccount(EvmPrincipalBindingInput {
        compatibility_statement: build_compatibility_statement_product(Default::default()),
        handshake_key_commitment: default_handshake.clone(),
        pq_key_commitment: default_pq.clone(),
        did_document_anchor: build_did_document_anchor(Default::default()),
    });
    RestoreFsmPayload {
        execution_key: overrides.execution_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        raw_bundle_json_bytes: overrides
            .raw_bundle_json_bytes
            .unwrap_or_else(|| b"{}".to_vec()),
        unlock_secret: overrides
            .unlock_secret
            .unwrap_or_else(default_unlock_secret),
        presence_confirmation_nonce: overrides
            .presence_confirmation_nonce
            .unwrap_or_else(default_presence_nonce),
        quorum_payload: overrides
            .quorum_payload
            .unwrap_or_else(|| build_read_quorum_view_payload(Default::default())),
        expected_principal: overrides
            .expected_principal
            .unwrap_or_else(|| build_principal_id(Default::default())),
        expected_handshake_commitment: overrides
            .expected_handshake_commitment
            .unwrap_or(default_handshake),
        expected_pq_anchor_commitment: overrides
            .expected_pq_anchor_commitment
            .unwrap_or(default_pq),
        derived_principal_input: overrides
            .derived_principal_input
            .unwrap_or(default_derive_input),
        derived_handshake_public_key_bytes: overrides
            .derived_handshake_public_key_bytes
            .unwrap_or_else(|| vec![0x02_u8; 33_usize]),
        derived_pq_anchor_public_key_bytes: overrides
            .derived_pq_anchor_public_key_bytes
            .unwrap_or_else(|| vec![0x44_u8; 2_592_usize]),
        rotation_submission_payload: overrides.rotation_submission_payload.unwrap_or(None),
        chain_recovered_envelopes: overrides.chain_recovered_envelopes.unwrap_or_default(),
        cd04_lazy_fallback_lookup_keys: overrides
            .cd04_lazy_fallback_lookup_keys
            .unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_restore_fsm_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RestoreFsmOutputOverrides {
    /// Optional replacement final state.
    pub final_state: Option<RestoreFsmState>,
    /// Optional replacement provenance status.
    pub provenance_status: Option<RecoveryBundleProvenanceStatus>,
    /// Optional replacement continuity summary.
    pub continuity: Option<LocalContinuitySummary>,
    /// Optional replacement quorum outcome.
    pub quorum_outcome: Option<RestoreQuorumBindingOutcome>,
    /// Optional replacement agreed quorum reference.
    pub agreed_quorum_reference: Option<SettlementReference>,
    /// Optional replacement rotation outcome.
    pub rotation_outcome: Option<RestoreRotationSubmissionOutcome>,
    /// Optional replacement custody recovery response.
    pub custody_recovery_response: Option<Box<RecoverRootFromHolderSeedResponse>>,
    /// Optional replacement overflow plan.
    pub overflow_plan: Option<OverflowEnvelopeChunkPlan>,
    /// Optional replacement overflow backfill status.
    pub overflow_backfill_status: Option<RestoreOverflowBackfillStatus>,
    /// Optional replacement persisted overflow envelope count.
    pub persisted_overflow_envelope_count: Option<usize>,
    /// Optional replacement `CD-04` recovered envelope count.
    pub cd04_recovered_envelope_count: Option<usize>,
    /// Optional replacement active signer audit report.
    pub active_signer_audit: Option<Option<ActiveSignerAuditReport>>,
    /// Optional replacement resulting backup status.
    pub resulting_backup_status: Option<BackupStatus>,
    /// Optional replacement presence commit receipt.
    pub presence_commit_receipt: Option<SingleUseCommitReceipt>,
}

/// Builds a valid [`RestoreFsmOutput`] fixture.
#[must_use]
pub fn build_restore_fsm_output(overrides: RestoreFsmOutputOverrides) -> RestoreFsmOutput {
    RestoreFsmOutput {
        final_state: overrides
            .final_state
            .unwrap_or(RestoreFsmState::ActiveSignerAudit),
        provenance_status: overrides
            .provenance_status
            .unwrap_or(RecoveryBundleProvenanceStatus::Absent),
        continuity: overrides.continuity.unwrap_or_else(|| {
            build_local_continuity_summary(LocalContinuitySummaryOverrides::default())
        }),
        quorum_outcome: overrides
            .quorum_outcome
            .unwrap_or(RestoreQuorumBindingOutcome::BoundAccount),
        agreed_quorum_reference: overrides
            .agreed_quorum_reference
            .unwrap_or_else(|| build_settlement_reference(Default::default())),
        rotation_outcome: overrides
            .rotation_outcome
            .unwrap_or(RestoreRotationSubmissionOutcome::NotApplicablePreserveBindings),
        custody_recovery_response: overrides.custody_recovery_response.unwrap_or_else(|| {
            Box::new(build_recover_root_from_holder_seed_response(
                Default::default(),
            ))
        }),
        overflow_plan: overrides.overflow_plan.unwrap_or_else(|| {
            build_overflow_envelope_chunk_plan(OverflowEnvelopeChunkPlanOverrides::default())
        }),
        overflow_backfill_status: overrides
            .overflow_backfill_status
            .unwrap_or(RestoreOverflowBackfillStatus::InlineOnlyComplete),
        persisted_overflow_envelope_count: overrides
            .persisted_overflow_envelope_count
            .unwrap_or(0_usize),
        cd04_recovered_envelope_count: overrides.cd04_recovered_envelope_count.unwrap_or(0_usize),
        active_signer_audit: overrides.active_signer_audit.unwrap_or(None),
        resulting_backup_status: overrides
            .resulting_backup_status
            .unwrap_or(BackupStatus::Verified),
        presence_commit_receipt: overrides.presence_commit_receipt.unwrap_or_else(|| {
            build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                    declared_byte_length: 32_usize,
                }),
                commit_mode: Some(SingleUseCommitMode::OutputEmission),
            })
        }),
    }
}
