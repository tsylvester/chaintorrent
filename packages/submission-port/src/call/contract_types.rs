//! Closed [`SubmissionContractCheckKind`] ordering/spelling/admission, [`SubmissionContractError`] `Display`/`Error::source`, metadata-only contract-deps `Debug`, config validation, and combination enumeration for [`super`].

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainNamespace, IntentActionKind,
};
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;

use crate::acceptance::SubmissionInputFormDescriptors;
use crate::declaration::{
    QuotaAllowanceFormDescriptor, SponsorshipEnvelopeFormDescriptor, SubmissionFinalityMode,
    SubmissionFundingMode, SubmissionMemberDeclaration, SubmissionOperationKind,
    SubmissionPlanParameters, SubmissionPlanParametersConstructorParams,
    signed_intent_single_use_form_descriptor,
};

use super::interface::SubmissionCallDeps;
use super::interface_contract::{
    MAX_CONTRACT_RUNNER_CASES, MIN_CONTRACT_RUNNER_CASES, SubmissionConsumerContractDeps,
    SubmissionContractCheckKind, SubmissionContractCheckKindAdmissionReturn,
    SubmissionContractError, SubmissionProducerContractDeps,
};

const DEFAULT_CONTRACT_DEADLINE_MILLIS: u64 = 5_000;

impl SubmissionContractCheckKind {
    /// Complete closed table of all 14 contract check kinds in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 14] = [
        Self::ValidSubmitFresh,
        Self::ValidSubmitResume,
        Self::ValidQueryReceipt,
        Self::ValidProvisionalHook,
        Self::AcceptedCombination,
        Self::UnacceptedFormVariant,
        Self::BoundaryAtLimit,
        Self::BoundaryOutsideLimit,
        Self::MalformedSignedIntent,
        Self::MalformedTlsProfile,
        Self::MalformedSponsorshipEnvelope,
        Self::MalformedQuotaAllowance,
        Self::NonzeroPaidSponsorshipRefusal,
        Self::ReplayPolicyRefusal,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this check kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValidSubmitFresh => "valid_submit_fresh",
            Self::ValidSubmitResume => "valid_submit_resume",
            Self::ValidQueryReceipt => "valid_query_receipt",
            Self::ValidProvisionalHook => "valid_provisional_hook",
            Self::AcceptedCombination => "accepted_combination",
            Self::UnacceptedFormVariant => "unaccepted_form_variant",
            Self::BoundaryAtLimit => "boundary_at_limit",
            Self::BoundaryOutsideLimit => "boundary_outside_limit",
            Self::MalformedSignedIntent => "malformed_signed_intent",
            Self::MalformedTlsProfile => "malformed_tls_profile",
            Self::MalformedSponsorshipEnvelope => "malformed_sponsorship_envelope",
            Self::MalformedQuotaAllowance => "malformed_quota_allowance",
            Self::NonzeroPaidSponsorshipRefusal => "nonzero_paid_sponsorship_refusal",
            Self::ReplayPolicyRefusal => "replay_policy_refusal",
        }
    }

    /// Admits an exact snake-case spelling into [`SubmissionContractCheckKind`] fail-closed.
    pub fn try_from_name(name: &str) -> SubmissionContractCheckKindAdmissionReturn {
        match name {
            "valid_submit_fresh" => Ok(Self::ValidSubmitFresh),
            "valid_submit_resume" => Ok(Self::ValidSubmitResume),
            "valid_query_receipt" => Ok(Self::ValidQueryReceipt),
            "valid_provisional_hook" => Ok(Self::ValidProvisionalHook),
            "accepted_combination" => Ok(Self::AcceptedCombination),
            "unaccepted_form_variant" => Ok(Self::UnacceptedFormVariant),
            "boundary_at_limit" => Ok(Self::BoundaryAtLimit),
            "boundary_outside_limit" => Ok(Self::BoundaryOutsideLimit),
            "malformed_signed_intent" => Ok(Self::MalformedSignedIntent),
            "malformed_tls_profile" => Ok(Self::MalformedTlsProfile),
            "malformed_sponsorship_envelope" => Ok(Self::MalformedSponsorshipEnvelope),
            "malformed_quota_allowance" => Ok(Self::MalformedQuotaAllowance),
            "nonzero_paid_sponsorship_refusal" => Ok(Self::NonzeroPaidSponsorshipRefusal),
            "replay_policy_refusal" => Ok(Self::ReplayPolicyRefusal),
            _ => Err(SubmissionContractError::UnknownCheckKindName {
                unrecognized_name: name.to_owned(),
            }),
        }
    }
}

impl Display for SubmissionContractCheckKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl TryFrom<&str> for SubmissionContractCheckKind {
    type Error = SubmissionContractError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl Debug for SubmissionProducerContractDeps<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SubmissionProducerContractDeps")
            .field("declaration_identifier", &self.declaration.identifier())
            .field("call_deps", self.call_deps)
            .finish()
    }
}

impl Debug for SubmissionConsumerContractDeps<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SubmissionConsumerContractDeps")
            .field("declaration_identifier", &self.declaration.identifier())
            .field("call_deps", self.call_deps)
            .finish()
    }
}

impl Display for SubmissionContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownCheckKindName { unrecognized_name } => write!(
                f,
                "unknown submission contract check kind name '{unrecognized_name}'"
            ),
            Self::InvalidCaseCount {
                actual_cases,
                min_cases,
                max_cases,
            } => write!(
                f,
                "contract runner proptest_cases {actual_cases} outside allowed bounds {min_cases}..={max_cases}"
            ),
            Self::MissingBoundMember { identifier } => write!(
                f,
                "submission contract runner missing bound adapter for member '{}'",
                identifier.name()
            ),
            Self::MissingTargetChainId { namespace } => write!(
                f,
                "submission contract runner missing target chain id for namespace '{}'",
                namespace.name()
            ),
            Self::TargetChainNamespaceMismatch {
                expected_namespace,
                actual_namespace,
            } => write!(
                f,
                "target chain id namespace '{}' disagreed with expected namespace '{}'",
                actual_namespace.name(),
                expected_namespace.name()
            ),
            Self::NoAdmittedCombinationFound { identifier } => write!(
                f,
                "submission member declaration '{}' yielded zero admitted contract combinations",
                identifier.name()
            ),
            Self::Declaration(err) => {
                write!(f, "submission declaration validation failed: {err}")
            }
            Self::AcceptanceRefusedValidCase { refusal } => {
                write!(
                    f,
                    "admit_submission_composition refused valid case: {refusal}"
                )
            }
            Self::AcceptanceAdmittedInvalidCase { check } => write!(
                f,
                "submission acceptance unexpectedly admitted invalid case for check '{}'",
                check.name()
            ),
            Self::ValidInvocationFailed {
                check,
                disposition,
                recovery_action,
            } => write!(
                f,
                "valid contract invocation failed on check '{}' with disposition '{}' and recovery '{}'",
                check.name(),
                disposition.name(),
                recovery_action.name()
            ),
            Self::ReceiptConformanceFailed {
                expected_form,
                error,
            } => write!(
                f,
                "submission receipt conformance failed for form '{}': {error}",
                expected_form.name()
            ),
            Self::OutputPropertyMismatch { check } => write!(
                f,
                "submission output violated inherited property invariant on check '{}'",
                check.name()
            ),
            Self::UnexpectedNonReceiptOutput { operation_kind } => write!(
                f,
                "non-query operation '{}' emitted non-receipt output",
                operation_kind.name()
            ),
            Self::InvalidInputUnexpectedlyAccepted { check } => write!(
                f,
                "invalid or malformed input was unexpectedly accepted on check '{}'",
                check.name()
            ),
            Self::MalformedInputWrongDisposition {
                check,
                actual_disposition,
            } => write!(
                f,
                "malformed input on check '{}' returned disposition '{}' instead of 'value_refusal'",
                check.name(),
                actual_disposition.name()
            ),
            Self::SingleUseRecoveryMissingOrCorrupted { check } => write!(
                f,
                "malformed input refusal on check '{}' omitted or corrupted move-only SignedIntentProduct recovery",
                check.name()
            ),
        }
    }
}

impl Error for SubmissionContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration(err) => Some(err),
            Self::AcceptanceRefusedValidCase { refusal } => Some(refusal),
            Self::ReceiptConformanceFailed { error, .. } => Some(error),
            Self::UnknownCheckKindName { .. }
            | Self::InvalidCaseCount { .. }
            | Self::MissingBoundMember { .. }
            | Self::MissingTargetChainId { .. }
            | Self::TargetChainNamespaceMismatch { .. }
            | Self::NoAdmittedCombinationFound { .. }
            | Self::AcceptanceAdmittedInvalidCase { .. }
            | Self::ValidInvocationFailed { .. }
            | Self::OutputPropertyMismatch { .. }
            | Self::UnexpectedNonReceiptOutput { .. }
            | Self::InvalidInputUnexpectedlyAccepted { .. }
            | Self::MalformedInputWrongDisposition { .. }
            | Self::SingleUseRecoveryMissingOrCorrupted { .. } => None,
        }
    }
}

pub(super) fn checked_inc(
    counter: &mut usize,
    check: SubmissionContractCheckKind,
) -> Result<(), SubmissionContractError> {
    *counter = counter
        .checked_add(1)
        .ok_or(SubmissionContractError::OutputPropertyMismatch { check })?;
    Ok(())
}

pub(super) fn validate_runner_config(
    declaration: &SubmissionMemberDeclaration,
    call_deps: &SubmissionCallDeps<'_>,
    proptest_cases: u32,
    target_chain_ids: &BTreeMap<Caip2ChainNamespace, Caip2ChainId>,
) -> Result<(), SubmissionContractError> {
    if !(MIN_CONTRACT_RUNNER_CASES..=MAX_CONTRACT_RUNNER_CASES).contains(&proptest_cases) {
        return Err(SubmissionContractError::InvalidCaseCount {
            actual_cases: proptest_cases,
            min_cases: MIN_CONTRACT_RUNNER_CASES,
            max_cases: MAX_CONTRACT_RUNNER_CASES,
        });
    }
    if !call_deps.members.contains_key(&declaration.identifier()) {
        return Err(SubmissionContractError::MissingBoundMember {
            identifier: declaration.identifier(),
        });
    }
    for &namespace in declaration.accepted_chain_namespaces() {
        let Some(chain_id) = target_chain_ids.get(&namespace) else {
            return Err(SubmissionContractError::MissingTargetChainId { namespace });
        };
        if chain_id.namespace() != namespace {
            return Err(SubmissionContractError::TargetChainNamespaceMismatch {
                expected_namespace: namespace,
                actual_namespace: chain_id.namespace(),
            });
        }
    }
    for (&expected_namespace, chain_id) in target_chain_ids {
        if chain_id.namespace() != expected_namespace {
            return Err(SubmissionContractError::TargetChainNamespaceMismatch {
                expected_namespace,
                actual_namespace: chain_id.namespace(),
            });
        }
    }
    Ok(())
}

pub(super) fn input_forms_for_plan(
    plan_params: &SubmissionPlanParameters,
    intent_action: IntentActionKind,
) -> SubmissionInputFormDescriptors {
    match plan_params.operation_kind() {
        SubmissionOperationKind::SubmitIntent => SubmissionInputFormDescriptors {
            signed_intent_form: plan_params.signed_intent_form(),
            signed_intent_single_use_form: Some(signed_intent_single_use_form_descriptor(
                plan_params.signed_intent_form(),
            )),
            intent_action,
            replay_keying_mode: plan_params.replay_keying_mode(),
            tls_profile_form: plan_params.tls_profile_form(),
            tls_zero_rtt_disabled: true,
            sponsorship_envelope_form: plan_params.sponsorship_envelope_form(),
            quota_allowance_form: plan_params.quota_allowance_form(),
        },
        SubmissionOperationKind::QueryReceipt
        | SubmissionOperationKind::CompensateProvisional
        | SubmissionOperationKind::FinalizeProvisional => SubmissionInputFormDescriptors {
            signed_intent_form: plan_params.signed_intent_form(),
            signed_intent_single_use_form: None,
            intent_action,
            replay_keying_mode: plan_params.replay_keying_mode(),
            tls_profile_form: plan_params.tls_profile_form(),
            tls_zero_rtt_disabled: true,
            sponsorship_envelope_form: None,
            quota_allowance_form: None,
        },
    }
}

pub(super) fn finality_for_operation(
    declaration: &SubmissionMemberDeclaration,
    operation_kind: SubmissionOperationKind,
) -> SubmissionFinalityMode {
    match operation_kind {
        SubmissionOperationKind::SubmitIntent => declaration.finality_mode(),
        SubmissionOperationKind::QueryReceipt => SubmissionFinalityMode::Resumable,
        SubmissionOperationKind::CompensateProvisional
        | SubmissionOperationKind::FinalizeProvisional => SubmissionFinalityMode::Compensable,
    }
}

fn sponsorship_quota_pairs(
    declaration: &SubmissionMemberDeclaration,
    namespace: Caip2ChainNamespace,
) -> Vec<(
    Option<SponsorshipEnvelopeFormDescriptor>,
    Option<QuotaAllowanceFormDescriptor>,
)> {
    match declaration.funding_mode() {
        SubmissionFundingMode::SelfFunded => vec![(None, None)],
        SubmissionFundingMode::Sponsored => {
            let sponsor_forms: Vec<SponsorshipEnvelopeFormDescriptor> = declaration
                .accepted_sponsorship_envelope_forms()
                .iter()
                .copied()
                .filter(|sf| sf.caip2_namespace() == namespace)
                .collect();
            let quota_forms: Vec<QuotaAllowanceFormDescriptor> = declaration
                .accepted_quota_allowance_forms()
                .iter()
                .copied()
                .collect();
            let mut pairs = Vec::new();
            for &sf in &sponsor_forms {
                pairs.push((Some(sf), None));
            }
            for &qf in &quota_forms {
                pairs.push((None, Some(qf)));
            }
            for &sf in &sponsor_forms {
                for &qf in &quota_forms {
                    pairs.push((Some(sf), Some(qf)));
                }
            }
            pairs
        }
    }
}

pub(super) fn enumerate_admitted_combinations(
    declaration: &SubmissionMemberDeclaration,
    target_chain_ids: &BTreeMap<Caip2ChainNamespace, Caip2ChainId>,
) -> Result<Vec<SubmissionPlanParameters>, SubmissionContractError> {
    let mut plans = Vec::new();
    for &namespace in declaration.accepted_chain_namespaces() {
        let Some(target_chain_id) = target_chain_ids.get(&namespace) else {
            return Err(SubmissionContractError::MissingTargetChainId { namespace });
        };
        let sponsor_pairs = sponsorship_quota_pairs(declaration, namespace);
        for &signed_intent_form in declaration.accepted_signed_intent_forms() {
            if signed_intent_form.caip2_namespace() != namespace {
                continue;
            }
            for &tls_profile_form in declaration.accepted_tls_profile_forms() {
                for &payment_class in declaration.accepted_payment_classes() {
                    for &operation_kind in declaration.supported_operations() {
                        let finality_mode = finality_for_operation(declaration, operation_kind);
                        if !operation_kind.admits_finality_mode(finality_mode) {
                            continue;
                        }
                        for &(sponsorship_envelope_form, quota_allowance_form) in &sponsor_pairs {
                            for &confirmation_tier in declaration.supported_confirmation_tiers() {
                                if payment_class.is_nonzero_paid()
                                    && !confirmation_tier
                                        .satisfies_minimum(SettlementTierIdentifier::Soft)
                                {
                                    continue;
                                }
                                let plan = SubmissionPlanParameters::try_new(
                                    SubmissionPlanParametersConstructorParams {
                                        funding_mode: declaration.funding_mode(),
                                        target_chain_id: target_chain_id.clone(),
                                        signed_intent_form,
                                        operation_kind,
                                        payment_class,
                                        sponsorship_envelope_form,
                                        quota_allowance_form,
                                        tls_profile_form,
                                        minimum_confirmation_tier: confirmation_tier,
                                        finality_mode,
                                        replay_keying_mode:
                                            ReplayKeyingModeIdentifier::IntentCounter,
                                        max_call_payload_bytes: declaration
                                            .max_call_payload_bytes(),
                                        deadline_millis: DEFAULT_CONTRACT_DEADLINE_MILLIS,
                                        max_sponsor_units: declaration.max_sponsor_units(),
                                    },
                                )
                                .map_err(SubmissionContractError::Declaration)?;
                                plans.push(plan);
                            }
                        }
                    }
                }
            }
        }
    }
    if plans.is_empty() {
        return Err(SubmissionContractError::NoAdmittedCombinationFound {
            identifier: declaration.identifier(),
        });
    }
    Ok(plans)
}
