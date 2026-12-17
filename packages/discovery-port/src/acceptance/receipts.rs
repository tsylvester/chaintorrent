//! Pre-decode query-receipt and member-batch-receipt form validation helpers for [`super::accept_discovery`].

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;

use crate::declaration::{
    DiscoveryEffectPosture, DiscoveryLocatorQueryForm, MAX_DISCOVERY_LOCATORS_PER_QUERY,
    MIN_DISCOVERY_LOCATORS_PER_QUERY,
};

use super::interface::{
    AcceptDiscoveryReturn, DiscoveryAcceptedForms, DiscoveryCompositionRefusal,
    DiscoveryMemberBatchReceiptDescriptors, DiscoveryQueryReceiptDescriptors,
    DiscoveryReceivedEnvelopeForms,
};

pub(super) fn validate_query_receipt(
    query_receipt: DiscoveryQueryReceiptDescriptors,
    query_form: DiscoveryLocatorQueryForm,
    accepted_forms: DiscoveryAcceptedForms,
) -> AcceptDiscoveryReturn {
    match query_receipt.idempotency_scope {
        IdempotencyScopeKind::StageExecution | IdempotencyScopeKind::InnerFamilyCall => {}
        IdempotencyScopeKind::SagaRun
        | IdempotencyScopeKind::SagaCompensation
        | IdempotencyScopeKind::SagaFinalizer => {
            return Err(
                DiscoveryCompositionRefusal::InvalidReceiptIdempotencyScope {
                    actual_scope: query_receipt.idempotency_scope,
                },
            );
        }
    }
    let (declared_query_form, received_locator_forms) = match query_receipt.envelope_forms {
        DiscoveryReceivedEnvelopeForms::ResumeByKey => {
            return Err(
                DiscoveryCompositionRefusal::UnsupportedResumeByKeyOnReadOnlyFamily {
                    effect_posture: DiscoveryEffectPosture::ReadOnlyNonIrreversible,
                },
            );
        }
        DiscoveryReceivedEnvelopeForms::Fresh {
            declared_query_form,
            received_locator_forms,
        } => (declared_query_form, received_locator_forms),
    };
    if declared_query_form != query_form {
        return Err(DiscoveryCompositionRefusal::ReceiptQueryFormMismatch {
            expected_query_form: query_form,
            received_query_form: declared_query_form,
        });
    }
    let actual_count = received_locator_forms.len();
    if !(MIN_DISCOVERY_LOCATORS_PER_QUERY..=MAX_DISCOVERY_LOCATORS_PER_QUERY)
        .contains(&actual_count)
    {
        return Err(
            DiscoveryCompositionRefusal::ReceiptLocatorCountOutOfBounds {
                actual_count,
                min_count: MIN_DISCOVERY_LOCATORS_PER_QUERY,
                max_count: MAX_DISCOVERY_LOCATORS_PER_QUERY,
            },
        );
    }
    let Some((&actual_locator_form, secondary_forms)) = received_locator_forms.split_first() else {
        return Err(
            DiscoveryCompositionRefusal::ReceiptLocatorCountOutOfBounds {
                actual_count,
                min_count: MIN_DISCOVERY_LOCATORS_PER_QUERY,
                max_count: MAX_DISCOVERY_LOCATORS_PER_QUERY,
            },
        );
    };
    let expected_locator_form = query_form.swarm_locator_form();
    if actual_locator_form != expected_locator_form {
        return Err(
            DiscoveryCompositionRefusal::ReceiptPrimaryLocatorFormMismatch {
                expected_locator_form,
                actual_locator_form,
            },
        );
    }
    let expected_scope = query_form.scope();
    let expected_scheme_id = query_form.scheme_id();
    for &offending_locator_form in secondary_forms {
        if offending_locator_form.scope() != expected_scope
            || offending_locator_form.scheme_id() != expected_scheme_id
        {
            return Err(
                DiscoveryCompositionRefusal::ReceiptSecondaryLocatorScopeOrSchemeMismatch {
                    expected_scope,
                    expected_scheme_id,
                    offending_locator_form,
                },
            );
        }
    }
    Ok(accepted_forms)
}

pub(super) fn validate_member_batch_receipt(
    batch_receipt: DiscoveryMemberBatchReceiptDescriptors,
    accepted_forms: DiscoveryAcceptedForms,
) -> AcceptDiscoveryReturn {
    let Some(&expected_output_form) = accepted_forms
        .member_output_forms
        .get(&batch_receipt.member)
    else {
        return Err(DiscoveryCompositionRefusal::UnexpectedBatchSourceMember {
            received_member: batch_receipt.member,
        });
    };
    let Some(&effective_limit) = accepted_forms
        .effective_member_candidate_limits
        .get(&batch_receipt.member)
    else {
        return Err(DiscoveryCompositionRefusal::UnexpectedBatchSourceMember {
            received_member: batch_receipt.member,
        });
    };
    if batch_receipt.received_output_form != expected_output_form {
        return Err(DiscoveryCompositionRefusal::MemberBatchOutputFormMismatch {
            member: batch_receipt.member,
            expected_output_form,
            received_output_form: batch_receipt.received_output_form,
        });
    }
    let actual_count = batch_receipt.received_candidate_forms.len();
    if actual_count > effective_limit {
        return Err(
            DiscoveryCompositionRefusal::MemberBatchExceedsEffectiveLimit {
                member: batch_receipt.member,
                actual_count,
                effective_limit,
            },
        );
    }
    let expected_candidate_form = expected_output_form.candidate_peer_form();
    for &offending_candidate_form in &batch_receipt.received_candidate_forms {
        if offending_candidate_form != expected_candidate_form {
            return Err(
                DiscoveryCompositionRefusal::MemberBatchCandidateFormMismatch {
                    member: batch_receipt.member,
                    expected_candidate_form,
                    offending_candidate_form,
                },
            );
        }
    }
    Ok(accepted_forms)
}
