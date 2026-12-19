//! Reusable `test-support` builders, standalone function mocks, closed contract-runner classifier and error implementations for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{Display, Formatter};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;

use crate::declaration::{
    OperatorEscalationAlertFormDescriptor, OperatorEscalationIdentifier,
    OperatorEscalationMemberDeclaration, OperatorEscalationMemberDeclarationParamsOverrides,
    OperatorEscalationPlanParams, OperatorEscalationPlanParamsOverrides,
    OperatorEscalationReceiptProductConstructorParamsOverrides,
    build_operator_escalation_member_declaration, build_operator_escalation_plan_params,
    build_operator_escalation_receipt_product,
};
use crate::error::OPERATOR_ESCALATION_CAPABILITY_NAME;
use crate::port::{
    EscalateIncidentPayloadOverrides, OperatorEscalationInvocationEnvelope,
    OperatorEscalationOutputOverrides, build_escalate_incident_payload,
    build_operator_escalation_output,
};

use super::interface::{
    ContractCaseKind, DEFAULT_CONTRACT_SAMPLES_PER_FORM, OperatorEscalationCallDeps,
    OperatorEscalationCallFuture, OperatorEscalationCallParams, OperatorEscalationCallPayload,
    OperatorEscalationConsumerContractFuture, OperatorEscalationConsumerContractPayload,
    OperatorEscalationConsumerContractSuccessReturn, OperatorEscalationContractError,
    OperatorEscalationContractRunnerParams, OperatorEscalationMemberMap,
    OperatorEscalationPortHandle, OperatorEscalationProducerContractFuture,
    OperatorEscalationProducerContractPayload, OperatorEscalationProducerContractSuccessReturn,
    ProducerContractEnvelopeCoverage,
};
use super::mock_default_port::DefaultBuiltOperatorEscalationPort;

const DEFAULT_CONTRACT_DETERMINISTIC_SEED: u64 = 0x5EED_CAFE_2026_0001_u64;
const DEFAULT_VERIFIED_INVOCATIONS_COUNT: u32 = 96_u32;

impl ProducerContractEnvelopeCoverage {
    /// All closed [`ProducerContractEnvelopeCoverage`] variants in canonical ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::SingleFreshPass, Self::WithResumeReplay];

    /// Returns the total canonical lowercase snake-case spelling for this envelope-coverage mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SingleFreshPass => "single_fresh_pass",
            Self::WithResumeReplay => "with_resume_replay",
        }
    }
}

impl ContractCaseKind {
    /// All closed [`ContractCaseKind`] variants in canonical ascending `Ord` order.
    pub const ALL: [Self; 10] = [
        Self::UnacceptedMemberForm,
        Self::PlanDisagreeingSlotForm,
        Self::OutOfBoundsSecretLength,
        Self::MemoryOnlySecretCustody,
        Self::OutOfBoundsSingleUseLength,
        Self::MemoryOnlySingleUseCustody,
        Self::OutOfBoundsAttemptCount,
        Self::OutOfBoundsCompensationTrail,
        Self::OversizedAlertEncoding,
        Self::MalformedAlertEncoding,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this contract refusal case.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::UnacceptedMemberForm => "unaccepted_member_form",
            Self::PlanDisagreeingSlotForm => "plan_disagreeing_slot_form",
            Self::OutOfBoundsSecretLength => "out_of_bounds_secret_length",
            Self::MemoryOnlySecretCustody => "memory_only_secret_custody",
            Self::OutOfBoundsSingleUseLength => "out_of_bounds_single_use_length",
            Self::MemoryOnlySingleUseCustody => "memory_only_single_use_custody",
            Self::OutOfBoundsAttemptCount => "out_of_bounds_attempt_count",
            Self::OutOfBoundsCompensationTrail => "out_of_bounds_compensation_trail",
            Self::OversizedAlertEncoding => "oversized_alert_encoding",
            Self::MalformedAlertEncoding => "malformed_alert_encoding",
        }
    }
}

impl Display for OperatorEscalationContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SampleCountOutOfBounds {
                actual_samples,
                min_samples,
                max_samples,
            } => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} contract sample_count_per_form {actual_samples} outside {min_samples}..={max_samples}"
            ),
            Self::MissingMemberHandle { identifier } => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} contract missing member handle for {}",
                identifier.name()
            ),
            Self::Declaration(err) => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} contract declaration error: {err}"
            ),
            Self::Acceptance(err) => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} contract acceptance refusal: {err}"
            ),
            Self::GeneratorExhausted { alert_form } => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} contract sample generator exhausted for {}",
                alert_form.name()
            ),
            Self::UnexpectedCallFailure { alert_form, error } => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} contract call failed on {}: {error}",
                alert_form.name()
            ),
            Self::MismatchedReceiptForm {
                expected_receipt_form,
                actual_receipt_form,
            } => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} contract receipt form mismatch: expected {}, got {}",
                expected_receipt_form.name(),
                actual_receipt_form.name()
            ),
            Self::ReceiptDecode {
                expected_receipt_form,
                source,
            } => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} contract receipt decode failed for {}: {source}",
                expected_receipt_form.name()
            ),
            Self::UnexpectedResumeDisposition {
                expected_disposition,
                actual_disposition,
            } => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} contract record disposition mismatch: expected {}, got {}",
                expected_disposition.name(),
                actual_disposition.name()
            ),
            Self::UnexpectedCallAcceptance {
                alert_form,
                case_kind,
            } => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} contract unexpectedly accepted {} under case {}",
                alert_form.name(),
                case_kind.name()
            ),
            Self::UnexpectedErrorDisposition {
                alert_form,
                expected_disposition,
                actual_disposition,
            } => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} contract error disposition mismatch on {}: expected {}, got {}",
                alert_form.name(),
                expected_disposition.name(),
                actual_disposition.name()
            ),
            Self::UnexpectedRefusalDetail {
                expected_slot,
                expected_received_form,
                actual_error,
            } => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} contract refusal detail mismatch for slot {} and form {}: {actual_error}",
                expected_slot.name(),
                expected_received_form.name()
            ),
        }
    }
}

impl Error for OperatorEscalationContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration(err) => Some(err),
            Self::Acceptance(err) => Some(err),
            Self::UnexpectedCallFailure { error, .. } => Some(error),
            Self::ReceiptDecode { source, .. } => Some(source),
            Self::UnexpectedRefusalDetail { actual_error, .. } => Some(actual_error),
            Self::SampleCountOutOfBounds { .. }
            | Self::MissingMemberHandle { .. }
            | Self::GeneratorExhausted { .. }
            | Self::MismatchedReceiptForm { .. }
            | Self::UnexpectedResumeDisposition { .. }
            | Self::UnexpectedCallAcceptance { .. }
            | Self::UnexpectedErrorDisposition { .. } => None,
        }
    }
}

/// Optional field overrides for [`build_operator_escalation_call_deps`].
#[derive(Clone, Default)]
pub struct OperatorEscalationCallDepsOverrides {
    /// Optional replacement [`OperatorEscalationMemberMap`] (defaults to a stateful `Ipc` port handle binding).
    pub members: Option<OperatorEscalationMemberMap>,
}

/// Builds valid [`OperatorEscalationCallDeps`] defaulting to an [`OperatorEscalationIdentifier::Ipc`] port handle binding.
#[must_use]
pub fn build_operator_escalation_call_deps(
    overrides: OperatorEscalationCallDepsOverrides,
) -> OperatorEscalationCallDeps {
    let members = overrides.members.unwrap_or_else(|| {
        let default_handle: OperatorEscalationPortHandle =
            Arc::new(DefaultBuiltOperatorEscalationPort::new());
        BTreeMap::from([(OperatorEscalationIdentifier::Ipc, default_handle)])
    });
    OperatorEscalationCallDeps { members }
}

/// Optional field overrides for [`build_operator_escalation_call_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperatorEscalationCallParamsOverrides {
    /// Optional replacement [`OperatorEscalationIdentifier`] (`Ipc` by default).
    pub identifier: Option<OperatorEscalationIdentifier>,
    /// Optional replacement [`OperatorEscalationPlanParams`] (`(UnresolvableLease, HostOnly)` by default).
    pub plan_params: Option<OperatorEscalationPlanParams>,
}

/// Builds valid [`OperatorEscalationCallParams`] defaulting to `Ipc` and `(UnresolvableLease, HostOnly)`.
#[must_use]
pub fn build_operator_escalation_call_params(
    overrides: OperatorEscalationCallParamsOverrides,
) -> OperatorEscalationCallParams {
    OperatorEscalationCallParams {
        identifier: overrides
            .identifier
            .unwrap_or(OperatorEscalationIdentifier::Ipc),
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_operator_escalation_plan_params(OperatorEscalationPlanParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_operator_escalation_call_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct OperatorEscalationCallPayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`OperatorEscalationInvocationEnvelope`] (aligned `Fresh` alert by default).
    pub envelope: Option<OperatorEscalationInvocationEnvelope>,
}

/// Builds a valid [`OperatorEscalationCallPayload`] reusing [`build_escalate_incident_payload`]'s key-aligned defaults.
#[must_use]
pub fn build_operator_escalation_call_payload(
    overrides: OperatorEscalationCallPayloadOverrides,
) -> OperatorEscalationCallPayload {
    let built = build_escalate_incident_payload(EscalateIncidentPayloadOverrides {
        idempotency_key: overrides.idempotency_key,
        envelope: overrides.envelope,
    });
    OperatorEscalationCallPayload {
        idempotency_key: built.idempotency_key,
        envelope: built.envelope,
    }
}

/// Production-typed standalone function mock matching [`super::OperatorEscalationCallFn`] with zero configuration wrappers or call-recording state.
pub fn mock_call_operator_escalation<'a>(
    _deps: &'a OperatorEscalationCallDeps,
    params: OperatorEscalationCallParams,
    _payload: OperatorEscalationCallPayload,
) -> OperatorEscalationCallFuture<'a> {
    let expected_receipt_form = params.plan_params.expected_receipt_form();
    Box::pin(async move {
        Ok(build_operator_escalation_output(
            OperatorEscalationOutputOverrides {
                acknowledgement_receipt: Some(build_operator_escalation_receipt_product(
                    OperatorEscalationReceiptProductConstructorParamsOverrides {
                        form_descriptor: Some(expected_receipt_form),
                        view: None,
                    },
                )),
            },
        ))
    })
}

/// Optional field overrides for [`build_operator_escalation_contract_runner_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperatorEscalationContractRunnerParamsOverrides {
    /// Optional replacement [`OperatorEscalationMemberDeclaration`] (canonical `Ipc` declaration by default).
    pub declaration: Option<OperatorEscalationMemberDeclaration>,
    /// Optional replacement `sample_count_per_form` ([`DEFAULT_CONTRACT_SAMPLES_PER_FORM`] by default).
    pub sample_count_per_form: Option<u32>,
    /// Optional replacement `deterministic_seed`.
    pub deterministic_seed: Option<u64>,
}

/// Builds valid [`OperatorEscalationContractRunnerParams`] defaulting to canonical `Ipc` declaration and [`DEFAULT_CONTRACT_SAMPLES_PER_FORM`].
#[must_use]
pub fn build_operator_escalation_contract_runner_params(
    overrides: OperatorEscalationContractRunnerParamsOverrides,
) -> OperatorEscalationContractRunnerParams {
    OperatorEscalationContractRunnerParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_operator_escalation_member_declaration(
                OperatorEscalationMemberDeclarationParamsOverrides::default(),
            )
        }),
        sample_count_per_form: overrides
            .sample_count_per_form
            .unwrap_or(DEFAULT_CONTRACT_SAMPLES_PER_FORM),
        deterministic_seed: overrides
            .deterministic_seed
            .unwrap_or(DEFAULT_CONTRACT_DETERMINISTIC_SEED),
    }
}

/// Optional field overrides for [`build_operator_escalation_producer_contract_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperatorEscalationProducerContractPayloadOverrides {
    /// Optional replacement [`ProducerContractEnvelopeCoverage`] (`WithResumeReplay` by default).
    pub envelope_coverage: Option<ProducerContractEnvelopeCoverage>,
}

/// Builds valid [`OperatorEscalationProducerContractPayload`] defaulting to `WithResumeReplay`.
#[must_use]
pub fn build_operator_escalation_producer_contract_payload(
    overrides: OperatorEscalationProducerContractPayloadOverrides,
) -> OperatorEscalationProducerContractPayload {
    OperatorEscalationProducerContractPayload {
        envelope_coverage: overrides
            .envelope_coverage
            .unwrap_or(ProducerContractEnvelopeCoverage::WithResumeReplay),
    }
}

/// Unit overrides struct for [`build_operator_escalation_consumer_contract_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperatorEscalationConsumerContractPayloadOverrides;

/// Builds a valid [`OperatorEscalationConsumerContractPayload`].
#[must_use]
pub fn build_operator_escalation_consumer_contract_payload(
    _overrides: OperatorEscalationConsumerContractPayloadOverrides,
) -> OperatorEscalationConsumerContractPayload {
    OperatorEscalationConsumerContractPayload
}

/// Optional field overrides for [`build_operator_escalation_producer_contract_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperatorEscalationProducerContractSuccessReturnOverrides {
    /// Optional replacement [`OperatorEscalationIdentifier`] (`Ipc` by default).
    pub identifier: Option<OperatorEscalationIdentifier>,
    /// Optional replacement `verified_alert_forms` (all six alert forms by default).
    pub verified_alert_forms: Option<BTreeSet<OperatorEscalationAlertFormDescriptor>>,
    /// Optional replacement `fresh_invocations_verified` (`96_u32` by default).
    pub fresh_invocations_verified: Option<u32>,
    /// Optional replacement `resume_invocations_verified` (`96_u32` by default).
    pub resume_invocations_verified: Option<u32>,
}

/// Builds valid [`OperatorEscalationProducerContractSuccessReturn`].
#[must_use]
pub fn build_operator_escalation_producer_contract_success_return(
    overrides: OperatorEscalationProducerContractSuccessReturnOverrides,
) -> OperatorEscalationProducerContractSuccessReturn {
    OperatorEscalationProducerContractSuccessReturn {
        identifier: overrides
            .identifier
            .unwrap_or(OperatorEscalationIdentifier::Ipc),
        verified_alert_forms: overrides
            .verified_alert_forms
            .unwrap_or_else(|| BTreeSet::from(OperatorEscalationAlertFormDescriptor::ALL)),
        fresh_invocations_verified: overrides
            .fresh_invocations_verified
            .unwrap_or(DEFAULT_VERIFIED_INVOCATIONS_COUNT),
        resume_invocations_verified: overrides
            .resume_invocations_verified
            .unwrap_or(DEFAULT_VERIFIED_INVOCATIONS_COUNT),
    }
}

/// Optional field overrides for [`build_operator_escalation_consumer_contract_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperatorEscalationConsumerContractSuccessReturnOverrides {
    /// Optional replacement [`OperatorEscalationIdentifier`] (`Ipc` by default).
    pub identifier: Option<OperatorEscalationIdentifier>,
    /// Optional replacement `verified_accepted_forms` (all six alert forms by default).
    pub verified_accepted_forms: Option<BTreeSet<OperatorEscalationAlertFormDescriptor>>,
    /// Optional replacement `verified_refused_forms` (empty set by default).
    pub verified_refused_forms: Option<BTreeSet<OperatorEscalationAlertFormDescriptor>>,
    /// Optional replacement `accepted_samples_verified` (`96_u32` by default).
    pub accepted_samples_verified: Option<u32>,
    /// Optional replacement `boundary_cases_verified` (`96_u32` by default).
    pub boundary_cases_verified: Option<u32>,
    /// Optional replacement `malformed_cases_verified` (`96_u32` by default).
    pub malformed_cases_verified: Option<u32>,
}

/// Builds valid [`OperatorEscalationConsumerContractSuccessReturn`].
#[must_use]
pub fn build_operator_escalation_consumer_contract_success_return(
    overrides: OperatorEscalationConsumerContractSuccessReturnOverrides,
) -> OperatorEscalationConsumerContractSuccessReturn {
    OperatorEscalationConsumerContractSuccessReturn {
        identifier: overrides
            .identifier
            .unwrap_or(OperatorEscalationIdentifier::Ipc),
        verified_accepted_forms: overrides
            .verified_accepted_forms
            .unwrap_or_else(|| BTreeSet::from(OperatorEscalationAlertFormDescriptor::ALL)),
        verified_refused_forms: overrides.verified_refused_forms.unwrap_or_default(),
        accepted_samples_verified: overrides
            .accepted_samples_verified
            .unwrap_or(DEFAULT_VERIFIED_INVOCATIONS_COUNT),
        boundary_cases_verified: overrides
            .boundary_cases_verified
            .unwrap_or(DEFAULT_VERIFIED_INVOCATIONS_COUNT),
        malformed_cases_verified: overrides
            .malformed_cases_verified
            .unwrap_or(DEFAULT_VERIFIED_INVOCATIONS_COUNT),
    }
}

/// Production-typed standalone function mock matching [`super::OperatorEscalationProducerContractFn`].
pub fn mock_run_operator_escalation_producer_contract<'a>(
    _deps: &'a OperatorEscalationCallDeps,
    _params: OperatorEscalationContractRunnerParams,
    _payload: OperatorEscalationProducerContractPayload,
) -> OperatorEscalationProducerContractFuture<'a> {
    Box::pin(async {
        Ok(build_operator_escalation_producer_contract_success_return(
            OperatorEscalationProducerContractSuccessReturnOverrides::default(),
        ))
    })
}

/// Production-typed standalone function mock matching [`super::OperatorEscalationConsumerContractFn`].
pub fn mock_run_operator_escalation_consumer_contract<'a>(
    _deps: &'a OperatorEscalationCallDeps,
    _params: OperatorEscalationContractRunnerParams,
    _payload: OperatorEscalationConsumerContractPayload,
) -> OperatorEscalationConsumerContractFuture<'a> {
    Box::pin(async {
        Ok(build_operator_escalation_consumer_contract_success_return(
            OperatorEscalationConsumerContractSuccessReturnOverrides::default(),
        ))
    })
}
