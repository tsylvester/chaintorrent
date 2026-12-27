//! `FullNetworked` custody/identity onboarding dispatch and lapsed-lease inner-port reconciliation (`custody`, `payment`, `submission`, `seed_host`) with unchanged error confinement.

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use custody_port::call::{CustodyCallPayload, call_custody};
use custody_port::port::CustodyInvocationEnvelope;
use custody_port::reconcile::{CustodyReconcileError, CustodyUnresolvableCause};
use identity_port::call::call_identity;
use identity_port::declaration::{
    EscrowIdentityCommitmentFormDescriptor, IdentityCallParams, IdentityCallPayload,
    IdentityPortInput, ZeroMaintainerEscrowRequest,
};
use install_stage_port::declaration::{InstallCheckpointKind, InstallOperationKind};
use payment_port::reconcile::PaymentReconcileError;
use protocol_products::compatibility_suite::HashCardUpstreamAttestationView;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
    DeploymentIdFormDescriptor, DeploymentIdView, ParameterSetDigest,
    ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor, ParameterSetDigestView,
};
use seed_host_port::reconcile::SeedHostReconcileError;
use submission_port::reconcile::SubmissionReconcileError;

use crate::error::{
    InstallCoordinatorError, InstallCoordinatorInnerError, InstallCoordinatorInnerErrorParams,
    InstallCoordinatorRefusal, InstallCoordinatorRefusalErrorParams,
};

use super::interface::{InstallCoordinatorDeps, InstallCoordinatorRuntimeConfig};

fn reconcile_conflict(
    operation: InstallOperationKind,
    checkpoint: InstallCheckpointKind,
) -> InstallCoordinatorError {
    InstallCoordinatorError::from_refusal(InstallCoordinatorRefusalErrorParams {
        refusal: InstallCoordinatorRefusal::CheckpointSequenceViolation {
            expected_checkpoint: checkpoint,
            observed_checkpoint: None,
        },
        disposition_override: None,
        operation: Some(operation),
        checkpoint: Some(checkpoint),
    })
}

fn inner_reconcile_err(
    inner: InstallCoordinatorInnerError,
    operation: InstallOperationKind,
    checkpoint: InstallCheckpointKind,
) -> InstallCoordinatorError {
    InstallCoordinatorError::from_inner_error(InstallCoordinatorInnerErrorParams {
        inner,
        disposition_override: None,
        operation: Some(operation),
        checkpoint: Some(checkpoint),
    })
}

pub(super) fn map_custody_reconcile_error(
    err: CustodyReconcileError,
    operation: InstallOperationKind,
) -> InstallCoordinatorError {
    let cp = InstallCheckpointKind::IdentityAndCustodyInitialized;
    match err {
        CustodyReconcileError::CustodyLiveLeaseConflict(c_err) => {
            inner_reconcile_err(InstallCoordinatorInnerError::from(c_err), operation, cp)
        }
        CustodyReconcileError::DefinitiveNoEffectSettled(settled) => inner_reconcile_err(
            InstallCoordinatorInnerError::from(settled.into_parts().custody_error),
            operation,
            cp,
        ),
        CustodyReconcileError::SettledPostEffectObserved(obs) => inner_reconcile_err(
            InstallCoordinatorInnerError::from(obs.custody_error),
            operation,
            cp,
        ),
        CustodyReconcileError::UnresolvableInFlight(unres) => match unres.cause {
            CustodyUnresolvableCause::PortAmbiguous(c_err) => {
                inner_reconcile_err(InstallCoordinatorInnerError::from(c_err), operation, cp)
            }
            CustodyUnresolvableCause::OutputConformance(_) => reconcile_conflict(operation, cp),
        },
        CustodyReconcileError::IdempotencyStore(store_err) => inner_reconcile_err(
            InstallCoordinatorInnerError::from(*store_err),
            operation,
            cp,
        ),
        CustodyReconcileError::SettlementStoreAfterCustodyFailure(fail) => inner_reconcile_err(
            InstallCoordinatorInnerError::from(fail.store_error),
            operation,
            cp,
        ),
        CustodyReconcileError::ZeroStartTimestamp
        | CustodyReconcileError::UnselectedCustodyMember { .. }
        | CustodyReconcileError::ReadOnlyOperationUnsupported { .. }
        | CustodyReconcileError::ExecutionKeyScopeMismatch { .. }
        | CustodyReconcileError::VerificationExpectationOperationMismatch { .. }
        | CustodyReconcileError::CustodyAcceptance(_)
        | CustodyReconcileError::IneligibleCustodiedSlot { .. }
        | CustodyReconcileError::IncompatibleExpectedOutcomeForm { .. }
        | CustodyReconcileError::UnsupportedOutcomeRecordVersion { .. }
        | CustodyReconcileError::UnexpectedStoreOutputVariant { .. }
        | CustodyReconcileError::DeduplicationIdentityMismatch { .. }
        | CustodyReconcileError::IdempotencyPrimitive(_)
        | CustodyReconcileError::IdempotencyDeclaration(_) => reconcile_conflict(operation, cp),
    }
}

pub(super) fn map_payment_reconcile_error(
    err: PaymentReconcileError,
    operation: InstallOperationKind,
) -> InstallCoordinatorError {
    let cp = InstallCheckpointKind::CompositionAdmitted;
    match err {
        PaymentReconcileError::PaymentPort(p_err) => {
            inner_reconcile_err(InstallCoordinatorInnerError::from(*p_err), operation, cp)
        }
        PaymentReconcileError::IdempotencyStore(store_err) => inner_reconcile_err(
            InstallCoordinatorInnerError::from(*store_err),
            operation,
            cp,
        ),
        PaymentReconcileError::CompositionRefusal(_)
        | PaymentReconcileError::Declaration(_)
        | PaymentReconcileError::IdempotencyPrimitive(_)
        | PaymentReconcileError::IdempotencyDeclaration(_)
        | PaymentReconcileError::UnknownEscalationReasonName { .. }
        | PaymentReconcileError::UnknownEscalationReasonWireCode { .. }
        | PaymentReconcileError::UnselectedMember { .. }
        | PaymentReconcileError::InvalidReconcileTimestamp { .. }
        | PaymentReconcileError::InvalidExpectedOutcomeForm { .. }
        | PaymentReconcileError::StoreOutputArmMismatch { .. }
        | PaymentReconcileError::MalformedLockSnapshot { .. }
        | PaymentReconcileError::NonConformantSettlementOutput { .. }
        | PaymentReconcileError::NonConformantReleasedCustody { .. } => {
            reconcile_conflict(operation, cp)
        }
    }
}

pub(super) fn map_submission_reconcile_error(
    err: SubmissionReconcileError,
    operation: InstallOperationKind,
) -> InstallCoordinatorError {
    let cp = InstallCheckpointKind::CompositionAdmitted;
    match err {
        SubmissionReconcileError::Submission(s_err) => {
            inner_reconcile_err(InstallCoordinatorInnerError::from(*s_err), operation, cp)
        }
        SubmissionReconcileError::IdempotencyStore(store_err) => inner_reconcile_err(
            InstallCoordinatorInnerError::from(*store_err),
            operation,
            cp,
        ),
        SubmissionReconcileError::Declaration(_)
        | SubmissionReconcileError::Composition(_)
        | SubmissionReconcileError::IdempotencyPrimitive(_)
        | SubmissionReconcileError::IdempotencyStoreDeclaration(_)
        | SubmissionReconcileError::IntentAndVoucherForms(_)
        | SubmissionReconcileError::UnknownIdentifierName { .. }
        | SubmissionReconcileError::NonIrreversibleOperationDisallowed { .. }
        | SubmissionReconcileError::ZeroCallStartTimestamp
        | SubmissionReconcileError::UnselectedSubmissionMember { .. }
        | SubmissionReconcileError::MemberDeclarationIdentifierMismatch { .. }
        | SubmissionReconcileError::OutcomeRecordVersionNotEmitted { .. }
        | SubmissionReconcileError::StoreHolderAuthorityInsufficient { .. }
        | SubmissionReconcileError::DeduplicationChainMismatch { .. }
        | SubmissionReconcileError::UnexpectedSponsorSlotOnInput { .. }
        | SubmissionReconcileError::MissingRerunSponsorSlot { .. }
        | SubmissionReconcileError::SponsorSlotFormMismatch { .. }
        | SubmissionReconcileError::SponsorSlotDeduplicationMismatch { .. }
        | SubmissionReconcileError::QuotaActionDisallowed { .. }
        | SubmissionReconcileError::StoreOutputOperationMismatch { .. }
        | SubmissionReconcileError::RecordedDeduplicationMismatch
        | SubmissionReconcileError::CustodySlotContractInvalid { .. }
        | SubmissionReconcileError::CustodySignedIntentFormMismatch { .. }
        | SubmissionReconcileError::CustodyDeduplicationMismatch
        | SubmissionReconcileError::UnexpectedReleasedCustody { .. }
        | SubmissionReconcileError::PortResponseIdentityMismatch { .. }
        | SubmissionReconcileError::PortResponseDeduplicationMismatch
        | SubmissionReconcileError::PortReceiptFormDisallowed { .. }
        | SubmissionReconcileError::PortReceiptFundingMismatch { .. }
        | SubmissionReconcileError::PortReceiptTierBelowMinimum { .. }
        | SubmissionReconcileError::PortTimestampPrecedesKeyIssue { .. }
        | SubmissionReconcileError::RerunReturnedAbsent => reconcile_conflict(operation, cp),
    }
}

pub(super) fn map_seed_host_reconcile_error(
    err: SeedHostReconcileError,
    operation: InstallOperationKind,
) -> InstallCoordinatorError {
    let cp = InstallCheckpointKind::CompositionAdmitted;
    match err {
        SeedHostReconcileError::SeedHostPort { source, .. } => {
            inner_reconcile_err(InstallCoordinatorInnerError::from(*source), operation, cp)
        }
        SeedHostReconcileError::IdempotencyStore(store_err) => inner_reconcile_err(
            InstallCoordinatorInnerError::from(*store_err),
            operation,
            cp,
        ),
        SeedHostReconcileError::UnselectedMember { .. }
        | SeedHostReconcileError::Validation(_)
        | SeedHostReconcileError::Acceptance(_)
        | SeedHostReconcileError::StoreRecordIntegrity(_)
        | SeedHostReconcileError::EmittedOutputViolation(_) => reconcile_conflict(operation, cp),
    }
}

pub(super) async fn dispatch_full_networked_custody_and_identity(
    deps: &InstallCoordinatorDeps,
    runtime_config: &InstallCoordinatorRuntimeConfig,
    operation: InstallOperationKind,
    stage_key: StageIdempotencyKey,
    has_identity_anchor: bool,
) -> Result<(), InstallCoordinatorError> {
    let cp = InstallCheckpointKind::IdentityAndCustodyInitialized;
    if let Some(custody_params) = runtime_config.custody
        && !deps.custody.members.is_empty()
    {
        let custody_payload = CustodyCallPayload {
            idempotency_key: stage_key,
            envelope: CustodyInvocationEnvelope::ResumeByKey,
        };
        if let Err(c_err) = call_custody(&deps.custody, custody_params, custody_payload).await {
            return Err(inner_reconcile_err(
                InstallCoordinatorInnerError::from(c_err),
                operation,
                cp,
            ));
        }
    }

    if let Some(identity_params) = runtime_config.identity
        && !deps.identity.members.is_empty()
    {
        let identity_payload =
            build_identity_payload_for_onboarding(stage_key, identity_params, has_identity_anchor)
                .ok_or_else(|| reconcile_conflict(operation, cp))?;
        if let Err(id_err) = call_identity(&deps.identity, identity_params, identity_payload).await
        {
            return Err(inner_reconcile_err(
                InstallCoordinatorInnerError::from(id_err),
                operation,
                cp,
            ));
        }
    }

    Ok(())
}

fn build_identity_payload_for_onboarding(
    stage_key: StageIdempotencyKey,
    identity_params: IdentityCallParams,
    has_identity_anchor: bool,
) -> Option<IdentityCallPayload> {
    let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
        form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
        view: DeploymentIdView {
            bytes: [0x33_u8; BYTES64_IDENTIFIER_BYTES],
        },
    })
    .ok()?;
    let escrow_parameter_set = ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
        form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        view: ParameterSetDigestView {
            bytes: [0x44_u8; BYTES64_IDENTIFIER_BYTES],
        },
    })
    .ok()?;
    let provenance_suffix = if has_identity_anchor {
        "anchored"
    } else {
        "bootstrap"
    };
    Some(IdentityCallPayload {
        idempotency_key: stage_key,
        input: IdentityPortInput::CommitEscrow(ZeroMaintainerEscrowRequest {
            escrow_form: EscrowIdentityCommitmentFormDescriptor::InitialAssetEscrow,
            deployment_id,
            asset_root: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
            escrow_parameter_set,
            source_provenance: format!(
                "install:{}:{provenance_suffix}",
                identity_params.identifier.name()
            ),
            upstream_attestation: HashCardUpstreamAttestationView::RecordedAbsence,
            superseded_dead_root: None,
        }),
    })
}
