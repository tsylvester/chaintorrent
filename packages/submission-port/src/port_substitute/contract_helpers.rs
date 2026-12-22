//! Shared subject preparation, declaration pickers, plan builders, and single-use recovery assertions for [`super::run_submission_port_contract`].

use std::collections::BTreeMap;

use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainNamespace, IntentActionKind, SignedIntentFormDescriptor,
    SignedIntentProduct, SignedIntentReceiptParams,
};
use protocol_products::key_commitment::{
    ReplayKeyingModeIdentifier, TlsProfileDescriptorFormDescriptor,
};

use crate::declaration::{
    QuotaAllowanceFormDescriptor, SponsorshipEnvelopeFormDescriptor, SubmissionFinalityMode,
    SubmissionFundingMode, SubmissionMemberDeclaration, SubmissionOperationKind,
    SubmissionPaymentClassForm, SubmissionPlanParameters,
    SubmissionPlanParametersConstructorParams,
};
use crate::error::{SubmissionDisposition, SubmissionError};

use super::interface::{
    PrepareSubmissionContractSubjectParams, PrepareSubmissionContractSubjectPayload,
    PreparedSubmissionPortContractSubject, SubmissionConfirmationMode, SubmissionPortContractCheck,
    SubmissionPortContractRunnerDeps, SubmissionPortContractViolation,
};

pub(super) const CONTRACT_DEFAULT_EXPIRY_SECS: u64 = 1_900_000_600;
pub(super) const CONTRACT_LEASE_DURATION_MILLIS: u64 = 5_000;
pub(super) const CONTRACT_RETENTION_DURATION_MILLIS: u64 = 60_000;
pub(super) const CONTRACT_LEASE_LAPSE_STEP_MILLIS: u64 = 6_000;

pub(super) fn prepare_subject(
    deps: &SubmissionPortContractRunnerDeps,
    check: SubmissionPortContractCheck,
    initial_unix_millis: u64,
    confirmation_mode: SubmissionConfirmationMode,
    initial_sponsor_budget_units: Option<u64>,
) -> Result<PreparedSubmissionPortContractSubject, SubmissionPortContractViolation> {
    deps.subject_factory
        .prepare_port_contract_subject(
            PrepareSubmissionContractSubjectParams {
                initial_unix_millis,
                confirmation_mode,
                initial_sponsor_budget_units,
            },
            PrepareSubmissionContractSubjectPayload,
        )
        .map_err(
            |source| SubmissionPortContractViolation::SubjectPreparation {
                check,
                source: Box::new(source),
            },
        )
}

pub(super) fn pick_tls_form(
    declaration: &SubmissionMemberDeclaration,
    check: SubmissionPortContractCheck,
) -> Result<TlsProfileDescriptorFormDescriptor, SubmissionPortContractViolation> {
    declaration
        .accepted_tls_profile_forms()
        .first()
        .copied()
        .ok_or(SubmissionPortContractViolation::StateInvariantMismatch {
            check,
            operation_kind: SubmissionOperationKind::SubmitIntent,
        })
}

pub(super) fn pick_primary_namespace_and_chain<'a>(
    declaration: &SubmissionMemberDeclaration,
    target_chain_ids: &'a BTreeMap<Caip2ChainNamespace, Caip2ChainId>,
    check: SubmissionPortContractCheck,
) -> Result<(Caip2ChainNamespace, &'a Caip2ChainId), SubmissionPortContractViolation> {
    let Some(&namespace) = declaration.accepted_chain_namespaces().first() else {
        return Err(SubmissionPortContractViolation::StateInvariantMismatch {
            check,
            operation_kind: SubmissionOperationKind::SubmitIntent,
        });
    };
    let Some(chain_id) = target_chain_ids.get(&namespace) else {
        return Err(SubmissionPortContractViolation::MissingTargetChainId { namespace });
    };
    Ok((namespace, chain_id))
}

pub(super) fn signed_intent_form_for_namespace(
    namespace: Caip2ChainNamespace,
) -> SignedIntentFormDescriptor {
    match namespace {
        Caip2ChainNamespace::Eip155 => SignedIntentFormDescriptor::EvmEip712,
        Caip2ChainNamespace::ChainPq => SignedIntentFormDescriptor::PqNativeMlDsa87,
    }
}

pub(super) fn pick_sponsorship_form(
    declaration: &SubmissionMemberDeclaration,
    namespace: Caip2ChainNamespace,
) -> Option<SponsorshipEnvelopeFormDescriptor> {
    if declaration.funding_mode() != SubmissionFundingMode::Sponsored {
        return None;
    }
    let preferred = match namespace {
        Caip2ChainNamespace::Eip155 => SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
        Caip2ChainNamespace::ChainPq => SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87,
    };
    declaration
        .accepted_sponsorship_envelope_forms()
        .contains(&preferred)
        .then_some(preferred)
}

pub(super) fn pick_quota_form(
    declaration: &SubmissionMemberDeclaration,
) -> Option<QuotaAllowanceFormDescriptor> {
    if declaration.funding_mode() != SubmissionFundingMode::Sponsored {
        return None;
    }
    declaration
        .accepted_quota_allowance_forms()
        .first()
        .copied()
}

pub(super) fn pick_payment_class(
    declaration: &SubmissionMemberDeclaration,
    prefer_nonzero_paid: bool,
    check: SubmissionPortContractCheck,
) -> Result<SubmissionPaymentClassForm, SubmissionPortContractViolation> {
    if prefer_nonzero_paid
        && let Some(&paid) = declaration
            .accepted_payment_classes()
            .iter()
            .find(|c| c.is_nonzero_paid())
    {
        return Ok(paid);
    }
    declaration
        .accepted_payment_classes()
        .first()
        .copied()
        .ok_or(SubmissionPortContractViolation::StateInvariantMismatch {
            check,
            operation_kind: SubmissionOperationKind::SubmitIntent,
        })
}

pub(super) fn pick_confirmation_tier(
    declaration: &SubmissionMemberDeclaration,
    payment_class: SubmissionPaymentClassForm,
    prefer_highest: bool,
    check: SubmissionPortContractCheck,
) -> Result<SettlementTierIdentifier, SubmissionPortContractViolation> {
    let tiers = declaration.supported_confirmation_tiers();
    let candidate = if prefer_highest {
        tiers.last().copied()
    } else if payment_class.is_nonzero_paid() {
        tiers
            .iter()
            .copied()
            .find(|t| t.satisfies_minimum(SettlementTierIdentifier::Soft))
    } else {
        tiers.first().copied()
    };
    candidate.ok_or(SubmissionPortContractViolation::StateInvariantMismatch {
        check,
        operation_kind: SubmissionOperationKind::SubmitIntent,
    })
}

pub(super) fn pick_action_kind(
    declaration: &SubmissionMemberDeclaration,
    check: SubmissionPortContractCheck,
) -> Result<IntentActionKind, SubmissionPortContractViolation> {
    declaration.accepted_actions().first().copied().ok_or(
        SubmissionPortContractViolation::StateInvariantMismatch {
            check,
            operation_kind: SubmissionOperationKind::SubmitIntent,
        },
    )
}

pub(super) fn build_submit_plan_for_declaration(
    declaration: &SubmissionMemberDeclaration,
    chain_id: &Caip2ChainId,
    payment_class: SubmissionPaymentClassForm,
    minimum_confirmation_tier: SettlementTierIdentifier,
    check: SubmissionPortContractCheck,
) -> Result<SubmissionPlanParameters, SubmissionPortContractViolation> {
    let namespace = chain_id.namespace();
    let tls_form = pick_tls_form(declaration, check)?;
    let sponsorship_form = pick_sponsorship_form(declaration, namespace);
    let quota_form = pick_quota_form(declaration);
    SubmissionPlanParameters::try_new(SubmissionPlanParametersConstructorParams {
        funding_mode: declaration.funding_mode(),
        target_chain_id: chain_id.clone(),
        signed_intent_form: signed_intent_form_for_namespace(namespace),
        operation_kind: SubmissionOperationKind::SubmitIntent,
        payment_class,
        sponsorship_envelope_form: sponsorship_form,
        quota_allowance_form: quota_form,
        tls_profile_form: tls_form,
        minimum_confirmation_tier,
        finality_mode: declaration.finality_mode(),
        replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
        max_call_payload_bytes: declaration.max_call_payload_bytes().min(4_096),
        deadline_millis: 5_000,
        max_sponsor_units: declaration.max_sponsor_units(),
    })
    .map_err(
        |source| SubmissionPortContractViolation::DeclarationFailed {
            check,
            source: Box::new(source),
        },
    )
}

pub(super) fn build_query_plan_for_declaration(
    declaration: &SubmissionMemberDeclaration,
    chain_id: &Caip2ChainId,
    payment_class: SubmissionPaymentClassForm,
    minimum_confirmation_tier: SettlementTierIdentifier,
    check: SubmissionPortContractCheck,
) -> Result<SubmissionPlanParameters, SubmissionPortContractViolation> {
    let namespace = chain_id.namespace();
    let tls_form = pick_tls_form(declaration, check)?;
    SubmissionPlanParameters::try_new(SubmissionPlanParametersConstructorParams {
        funding_mode: declaration.funding_mode(),
        target_chain_id: chain_id.clone(),
        signed_intent_form: signed_intent_form_for_namespace(namespace),
        operation_kind: SubmissionOperationKind::QueryReceipt,
        payment_class,
        sponsorship_envelope_form: pick_sponsorship_form(declaration, namespace),
        quota_allowance_form: pick_quota_form(declaration),
        tls_profile_form: tls_form,
        minimum_confirmation_tier,
        finality_mode: SubmissionFinalityMode::Resumable,
        replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
        max_call_payload_bytes: declaration.max_call_payload_bytes().min(4_096),
        deadline_millis: 5_000,
        max_sponsor_units: declaration.max_sponsor_units(),
    })
    .map_err(
        |source| SubmissionPortContractViolation::DeclarationFailed {
            check,
            source: Box::new(source),
        },
    )
}

pub(super) fn build_provisional_plan_for_declaration(
    declaration: &SubmissionMemberDeclaration,
    chain_id: &Caip2ChainId,
    operation_kind: SubmissionOperationKind,
    payment_class: SubmissionPaymentClassForm,
    minimum_confirmation_tier: SettlementTierIdentifier,
    check: SubmissionPortContractCheck,
) -> Result<SubmissionPlanParameters, SubmissionPortContractViolation> {
    let namespace = chain_id.namespace();
    let tls_form = pick_tls_form(declaration, check)?;
    SubmissionPlanParameters::try_new(SubmissionPlanParametersConstructorParams {
        funding_mode: declaration.funding_mode(),
        target_chain_id: chain_id.clone(),
        signed_intent_form: signed_intent_form_for_namespace(namespace),
        operation_kind,
        payment_class,
        sponsorship_envelope_form: pick_sponsorship_form(declaration, namespace),
        quota_allowance_form: pick_quota_form(declaration),
        tls_profile_form: tls_form,
        minimum_confirmation_tier,
        finality_mode: SubmissionFinalityMode::Compensable,
        replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
        max_call_payload_bytes: declaration.max_call_payload_bytes().min(4_096),
        deadline_millis: 5_000,
        max_sponsor_units: declaration.max_sponsor_units(),
    })
    .map_err(
        |source| SubmissionPortContractViolation::DeclarationFailed {
            check,
            source: Box::new(source),
        },
    )
}

pub(super) fn assert_refusal_and_single_use_recovery(
    err: SubmissionError,
    expected_disposition: SubmissionDisposition,
    expected_intent: &SignedIntentProduct,
    check: SubmissionPortContractCheck,
    operation_kind: SubmissionOperationKind,
) -> Result<(), SubmissionPortContractViolation> {
    let actual_disposition = err.disposition();
    if actual_disposition != expected_disposition {
        return Err(
            SubmissionPortContractViolation::RefusalDispositionMismatch {
                check,
                expected_disposition,
                actual_disposition,
            },
        );
    }
    let Some(recovered) = err.into_unconsumed_signed_intent() else {
        return Err(SubmissionPortContractViolation::SingleUseRecoveryMismatch {
            check,
            operation_kind,
        });
    };
    if &recovered != expected_intent {
        return Err(SubmissionPortContractViolation::SingleUseRecoveryMismatch {
            check,
            operation_kind,
        });
    }
    let expected_form = expected_intent.form_descriptor();
    if recovered
        .decode_receipt(SignedIntentReceiptParams {
            accepted_form: expected_form,
        })
        .is_err()
    {
        return Err(SubmissionPortContractViolation::SingleUseRecoveryMismatch {
            check,
            operation_kind,
        });
    }
    Ok(())
}
