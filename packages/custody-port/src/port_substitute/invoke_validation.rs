//! Pre-custody key-scope validation, form acceptance, canonical keys, and error helpers for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, FencingToken, IdempotencyScopeKind, ObservedServiceSettlement,
    ObservedServiceSettlementConstructorParams, ObservedSettlementFactKind,
    ObservedSettlementOutcome, ObservedSettlementOutcomeConstructorParams,
    SettlementOutcomeRecordVersion, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};
use protocol_products::credential_forms::IssuanceSecretView;
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdReceiptParams, EntitlementId, EntitlementIdReceiptParams,
    IntervalIndex, IntervalIndexReceiptParams, ParameterSetDigest,
};
use protocol_products::envelope_and_pop_forms::{EnvelopeSecretKeyFormDescriptor, EnvelopeView};

use crate::acceptance::{
    CustodyAcceptanceDeps, CustodyAcceptanceParams, CustodyAcceptancePayload,
    CustodyCompositionRefusal, accept_custody,
};
use crate::declaration::{
    CustodyIdentifier, CustodyInputSlot, CustodyMemberDeclaration, CustodyOperationKind,
    CustodyStagePlanParams,
};
use crate::error::{
    CustodyError, CustodyErrorInfallibleParams, CustodyErrorSpec, CustodyFailedCapability,
    CustodyRecoveryAction, CustodyRefusalDetailNarrowing, CustodyRefusedSlot,
    CustodyUnconsumedInputs, CustodyUnconsumedInputsInfallibleParams, CustodyUnconsumedSlotSet,
    PostCustodyDisposition, PreCustodyDisposition, PreCustodyRefusalDetail,
    ReplayOrClaimRefusalDetail,
};
use crate::port::{CustodyFamilyInput, CustodyInputFormProjectionParams};

use super::interface::CustodySubstituteMemberError;
use super::invoke_receipts::validate_input_receipts;

pub(super) fn empty_unconsumed() -> CustodyUnconsumedInputs {
    CustodyUnconsumedInputs::new(CustodyUnconsumedInputsInfallibleParams {
        slots: CustodyUnconsumedSlotSet::Empty,
    })
}

pub(super) fn pre_custody_refusal(
    identifier: CustodyIdentifier,
    operation_kind: CustodyOperationKind,
    disposition: PreCustodyDisposition,
    detail: PreCustodyRefusalDetail,
    unconsumed_inputs: CustodyUnconsumedInputs,
) -> CustodyError {
    CustodyError::new(CustodyErrorInfallibleParams {
        member_identifier: Some(identifier),
        operation_kind: Some(operation_kind),
        spec: CustodyErrorSpec::PreCustodyRefusal {
            disposition,
            detail,
            unconsumed_inputs,
        },
    })
}

pub(super) fn replay_refusal(
    identifier: CustodyIdentifier,
    operation_kind: CustodyOperationKind,
    detail: ReplayOrClaimRefusalDetail,
) -> CustodyError {
    CustodyError::new(CustodyErrorInfallibleParams {
        member_identifier: Some(identifier),
        operation_kind: Some(operation_kind),
        spec: CustodyErrorSpec::ReplayOrClaimRefusal {
            disposition: PreCustodyDisposition::ValueRefusal,
            detail,
        },
    })
}

pub(super) fn post_custody_refusal(
    identifier: CustodyIdentifier,
    operation_kind: CustodyOperationKind,
    detail: PreCustodyRefusalDetail,
) -> CustodyError {
    CustodyError::new(CustodyErrorInfallibleParams {
        member_identifier: Some(identifier),
        operation_kind: Some(operation_kind),
        spec: CustodyErrorSpec::PostCustodyRefusal {
            disposition: PostCustodyDisposition::SettledPostEffect,
            detail,
        },
    })
}

pub(super) fn pre_custody_member_error(
    identifier: CustodyIdentifier,
    operation_kind: CustodyOperationKind,
    disposition: PreCustodyDisposition,
    failed_capability: CustodyFailedCapability,
    recovery_action: CustodyRecoveryAction,
    source: CustodySubstituteMemberError,
    unconsumed_inputs: CustodyUnconsumedInputs,
) -> CustodyError {
    CustodyError::new(CustodyErrorInfallibleParams {
        member_identifier: Some(identifier),
        operation_kind: Some(operation_kind),
        spec: CustodyErrorSpec::PreCustodyMemberSource {
            disposition,
            failed_capability,
            recovery_action,
            source: Box::new(source),
            unconsumed_inputs,
        },
    })
}

pub(super) fn ambiguous_member_error(
    identifier: CustodyIdentifier,
    operation_kind: CustodyOperationKind,
    source: CustodySubstituteMemberError,
) -> CustodyError {
    CustodyError::new(CustodyErrorInfallibleParams {
        member_identifier: Some(identifier),
        operation_kind: Some(operation_kind),
        spec: CustodyErrorSpec::PostCustodyMemberSource {
            disposition: PostCustodyDisposition::AmbiguousInFlight,
            failed_capability: CustodyFailedCapability::IdempotencyLeaseAndOutcome,
            recovery_action: CustodyRecoveryAction::AwaitActiveLeaseOrReconcileByKey,
            source: Box::new(source),
        },
    })
}

pub(super) fn is_key_scope_valid(
    plan_params: CustodyStagePlanParams,
    observed_scope: IdempotencyScopeKind,
) -> bool {
    match plan_params.execution_scope() {
        Some(expected_scope) => observed_scope == expected_scope.into_scope_kind(),
        None => match observed_scope {
            IdempotencyScopeKind::SagaRun
            | IdempotencyScopeKind::SagaCompensation
            | IdempotencyScopeKind::SagaFinalizer => false,
            IdempotencyScopeKind::StageExecution | IdempotencyScopeKind::InnerFamilyCall => true,
        },
    }
}

pub(super) const fn leading_input_slot(operation_kind: CustodyOperationKind) -> CustodyInputSlot {
    match operation_kind.accepted_input_slots().first() {
        Some(&slot) => slot,
        None => CustodyInputSlot::BlobHeader,
    }
}

pub(super) fn extract_issuance_digest(view: &IssuanceSecretView) -> ParameterSetDigest {
    match view {
        IssuanceSecretView::C12MpCat5Asset(m) | IssuanceSecretView::C12MpCat3Asset(m) => {
            m.parameter_set_digest.clone()
        }
        IssuanceSecretView::BonehBoyenBls12_381Asset(m)
        | IssuanceSecretView::BonehBoyenBls12_381Entitlement(m)
        | IssuanceSecretView::BonehBoyenBn254Asset(m)
        | IssuanceSecretView::BonehBoyenBn254Entitlement(m) => m.parameter_set_digest.clone(),
        IssuanceSecretView::AlternativeDDualEntitlement(m) => m.parameter_set_digest.clone(),
    }
}

pub(super) fn extract_envelope_digest(view: &EnvelopeView) -> Option<ParameterSetDigest> {
    match view {
        EnvelopeView::C12MpCat5AssetMlwe(m) | EnvelopeView::C12MpCat3AssetMlwe(m) => {
            Some(m.parameter_set_digest.clone())
        }
        EnvelopeView::BonehBoyenBls12_381AssetElGamal(m)
        | EnvelopeView::BonehBoyenBls12_381EntitlementElGamal(m) => {
            Some(m.parameter_set_digest.clone())
        }
        EnvelopeView::BonehBoyenBn254AssetElGamal(m)
        | EnvelopeView::BonehBoyenBn254EntitlementElGamal(m) => {
            Some(m.parameter_set_digest.clone())
        }
        EnvelopeView::AlternativeDDualEntitlement(m) => Some(m.parameter_set_digest.clone()),
        EnvelopeView::MlKem1024PairwiseSecretSync(_)
        | EnvelopeView::MlKem1024P384PairwiseSecretSync(_) => None,
    }
}

pub(super) fn canonical_deployment_key(id: &DeploymentId) -> Vec<u8> {
    id.decode_receipt(DeploymentIdReceiptParams {
        accepted_form: id.form_descriptor(),
    })
    .map(|v| v.bytes.to_vec())
    .unwrap_or_default()
}

pub(super) fn canonical_entitlement_key(id: &EntitlementId) -> Vec<u8> {
    id.decode_receipt(EntitlementIdReceiptParams {
        accepted_form: id.form_descriptor(),
    })
    .map(|v| match v {
        protocol_products::deployment_identity::EntitlementIdView::EvmUint256(e) => {
            let mut out = vec![1_u8];
            out.extend_from_slice(&e.bytes);
            out
        }
        protocol_products::deployment_identity::EntitlementIdView::ProtocolBytes64(p) => {
            let mut out = vec![2_u8];
            out.extend_from_slice(&p.bytes);
            out
        }
    })
    .unwrap_or_default()
}

pub(super) fn canonical_interval_key(interval: &IntervalIndex) -> Vec<u8> {
    interval
        .decode_receipt(IntervalIndexReceiptParams {
            accepted_form: interval.form_descriptor(),
        })
        .map(|v| v.interval.to_be_bytes().to_vec())
        .unwrap_or_default()
}

fn map_acceptance_refusal(
    refusal: CustodyCompositionRefusal,
    key: StageIdempotencyKey,
    operation_kind: CustodyOperationKind,
) -> PreCustodyRefusalDetail {
    match refusal {
        CustodyCompositionRefusal::Declaration(err) => PreCustodyRefusalDetail::Declaration(err),
        CustodyCompositionRefusal::IdempotencyScopeMismatch { .. } => {
            PreCustodyRefusalDetail::InvalidExecutionIdempotencyKey { key }
        }
        CustodyCompositionRefusal::UnexpectedSlotDescriptor { slot, .. } => {
            PreCustodyRefusalDetail::ReceiptFormRefusal {
                refused_slot: CustodyRefusedSlot::Input(slot),
                operation_kind,
            }
        }
        CustodyCompositionRefusal::UnsupportedOperation { .. }
        | CustodyCompositionRefusal::OperationKindMismatch { .. }
        | CustodyCompositionRefusal::UnsupportedDeviceRole { .. }
        | CustodyCompositionRefusal::DeviceRoleMismatch { .. }
        | CustodyCompositionRefusal::UnsupportedWrappingProtection { .. }
        | CustodyCompositionRefusal::WrappingProtectionMismatch { .. }
        | CustodyCompositionRefusal::UnsupportedKdfProfile { .. }
        | CustodyCompositionRefusal::KdfProfileMismatch { .. }
        | CustodyCompositionRefusal::UnsupportedUserPresenceMode { .. }
        | CustodyCompositionRefusal::ReadOnlyForbidsCrashRepetitionAdmission { .. }
        | CustodyCompositionRefusal::UnadmittedCrashRepetition { .. }
        | CustodyCompositionRefusal::SecretByteLengthOutOfBounds { .. }
        | CustodyCompositionRefusal::SingleUseByteLengthOutOfBounds { .. }
        | CustodyCompositionRefusal::UnsupportedPrincipalIdForm { .. }
        | CustodyCompositionRefusal::UnsupportedSigningScheme { .. }
        | CustodyCompositionRefusal::UnsupportedHandshakeCommitmentForm { .. }
        | CustodyCompositionRefusal::UnsupportedPqAnchorForm { .. }
        | CustodyCompositionRefusal::UnsupportedRecipientEnvelopeAlgebra { .. }
        | CustodyCompositionRefusal::UnsupportedRecoveryMode { .. }
        | CustodyCompositionRefusal::PublisherSeedUnsupported { .. }
        | CustodyCompositionRefusal::UnsupportedIssuanceSecretForm { .. }
        | CustodyCompositionRefusal::UnsupportedUpgradeVerificationSuite { .. } => {
            PreCustodyRefusalDetail::ReceiptFormRefusal {
                refused_slot: CustodyRefusedSlot::Input(leading_input_slot(operation_kind)),
                operation_kind,
            }
        }
    }
}

pub(super) fn validate_fresh_input(
    declaration: &CustodyMemberDeclaration,
    plan_params: CustodyStagePlanParams,
    idempotency_key: StageIdempotencyKey,
    input: &CustodyFamilyInput,
) -> Result<(), Box<PreCustodyRefusalDetail>> {
    let op = plan_params.operation_kind();
    let input_form = input
        .project_input_form(CustodyInputFormProjectionParams { plan_params })
        .map_err(|boxed| match (*boxed).into_narrowing() {
            CustodyRefusalDetailNarrowing::PreCustody(detail) => Box::new(detail),
            CustodyRefusalDetailNarrowing::ReplayOrClaim(_) => {
                Box::new(PreCustodyRefusalDetail::ReceiptFormRefusal {
                    refused_slot: CustodyRefusedSlot::Input(leading_input_slot(op)),
                    operation_kind: op,
                })
            }
        })?;

    let mut secret_slot_forms = BTreeSet::<SecretFormDescriptor>::new();
    let mut single_use_issuance_form: Option<SingleUseFormDescriptor> = None;
    let mut envelope_secret_key_forms = BTreeSet::<EnvelopeSecretKeyFormDescriptor>::new();
    match input {
        CustodyFamilyInput::ProvisionRootAuthority(req) => {
            secret_slot_forms.insert(req.holder_seed.form_descriptor());
            for secret in [
                req.identity_signing_secret.as_ref(),
                req.pq_anchor_secret.as_ref(),
                req.publisher_derivation_seed.as_ref(),
            ]
            .into_iter()
            .flatten()
            {
                secret_slot_forms.insert(secret.form_descriptor());
            }
        }
        CustodyFamilyInput::ProvisionDeviceAndEnvelopeSecrets(req) => {
            if let Some(secret) = &req.device_signing_secret {
                secret_slot_forms.insert(secret.form_descriptor());
            }
            envelope_secret_key_forms.insert(req.primary_envelope_secret.form_descriptor());
            for extra in req.additional_envelope_secrets.iter().flatten() {
                envelope_secret_key_forms.insert(extra.form_descriptor());
            }
        }
        CustodyFamilyInput::StoreErasedRzIssuanceSecret(req) => {
            single_use_issuance_form = req
                .accompanying_single_use
                .as_ref()
                .map(SingleUseWrapper::form_descriptor);
        }
        CustodyFamilyInput::RecoverRootFromHolderSeed(req) => {
            secret_slot_forms.insert(req.holder_seed.form_descriptor());
            if let Some(secret) = &req.publisher_derivation_seed {
                secret_slot_forms.insert(secret.form_descriptor());
            }
        }
        CustodyFamilyInput::PersistEntitlementEnvelope(_)
        | CustodyFamilyInput::VerifyAndStageInPlaceUpgrade(_)
        | CustodyFamilyInput::FinalizeVerifiedUpgrade(_)
        | CustodyFamilyInput::PurgeRevokedDeviceCustody(_)
        | CustodyFamilyInput::ReadCustodiedMaterial(_) => {}
    }
    let observed_key_scope = plan_params
        .execution_scope()
        .map(|_: ExecutionIdempotencyScopeKind| idempotency_key.scope_kind());
    let _accepted_out = accept_custody(
        &CustodyAcceptanceDeps,
        CustodyAcceptanceParams {
            declaration: declaration.clone(),
            plan_params,
        },
        CustodyAcceptancePayload {
            input_form,
            observed_key_scope,
            secret_slot_forms,
            single_use_issuance_form,
            envelope_secret_key_forms,
        },
    )
    .map_err(|refusal| Box::new(map_acceptance_refusal(refusal, idempotency_key, op)))?;

    validate_input_receipts(input)
}

pub(super) fn build_reverted_observed_outcome(
    plan_params: CustodyStagePlanParams,
    record_version: SettlementOutcomeRecordVersion,
    fencing_token: FencingToken,
    observed_at_unix_millis: u64,
) -> Option<ObservedSettlementOutcome> {
    let fact_bytes = vec![
        plan_params.operation_kind().wire_code(),
        plan_params.device_role().wire_code(),
    ];
    let observation =
        ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
            fact_kind: ObservedSettlementFactKind::RevertedOnServiceState,
            observed_at_unix_millis,
            observed_fact_bytes: fact_bytes,
        })
        .ok()?;
    ObservedSettlementOutcome::try_new(ObservedSettlementOutcomeConstructorParams {
        record_version,
        fencing_token,
        settled_at_unix_millis: observed_at_unix_millis,
        observation,
    })
    .ok()
}
