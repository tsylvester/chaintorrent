//! Reusable `test-support` builders for `SubmissionPlanParameters`, `SubmissionMemberDeclaration`, conformance runner inputs/outputs, standalone function mocks, and persisted fuzz/unit regression fixtures.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, IntentActionKind,
    SignedIntentFormDescriptor, build_caip2_chain_id,
};
use protocol_products::key_commitment::{
    ReplayKeyingModeIdentifier, TlsProfileDescriptorFormDescriptor,
};

use super::interface::{
    QuotaAllowanceFormDescriptor, SUBMISSION_RECEIPT_FIELD_INHERITANCE,
    SponsorshipEnvelopeFormDescriptor, SubmissionCrashRepetitionPolicy,
    SubmissionDeclarationConformanceCheck, SubmissionDeclarationConformanceDeps,
    SubmissionDeclarationConformanceParams, SubmissionDeclarationConformancePayload,
    SubmissionDeclarationConformanceReturn, SubmissionDeclarationConformanceSuccessReturn,
    SubmissionDeclarationFuzzRegressionCase, SubmissionDeclarationRegressionCase,
    SubmissionDeclarationSample, SubmissionFinalityMode, SubmissionFundingMode,
    SubmissionIdentifier, SubmissionMemberDeclaration,
    SubmissionMemberDeclarationConstructorParams, SubmissionOperationKind,
    SubmissionOutputFieldInheritance, SubmissionPaymentClassForm, SubmissionPlanParameters,
    SubmissionPlanParametersConstructorParams,
};
use super::mock::{
    DEFAULT_BASE_CHAIN_ID, SponsorshipEnvelopeConstructorParamsOverrides,
    build_sponsorship_envelope,
};

/// Optional field overrides for [`build_submission_plan_parameters_constructor_params`] and [`build_submission_plan_parameters`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubmissionPlanParametersConstructorParamsOverrides {
    /// Optional replacement funding mode.
    pub funding_mode: Option<SubmissionFundingMode>,
    /// Optional replacement target `CAIP-2` chain ID.
    pub target_chain_id: Option<Caip2ChainId>,
    /// Optional replacement signed-intent form descriptor.
    pub signed_intent_form: Option<SignedIntentFormDescriptor>,
    /// Optional replacement operation kind.
    pub operation_kind: Option<SubmissionOperationKind>,
    /// Optional replacement payment class form.
    pub payment_class: Option<SubmissionPaymentClassForm>,
    /// Optional replacement optional sponsorship envelope form (`Some(None)` clears it).
    pub sponsorship_envelope_form: Option<Option<SponsorshipEnvelopeFormDescriptor>>,
    /// Optional replacement optional quota allowance form (`Some(None)` clears it).
    pub quota_allowance_form: Option<Option<QuotaAllowanceFormDescriptor>>,
    /// Optional replacement TLS profile form descriptor.
    pub tls_profile_form: Option<TlsProfileDescriptorFormDescriptor>,
    /// Optional replacement minimum confirmation tier.
    pub minimum_confirmation_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement finality mode.
    pub finality_mode: Option<SubmissionFinalityMode>,
    /// Optional replacement replay keying mode.
    pub replay_keying_mode: Option<ReplayKeyingModeIdentifier>,
    /// Optional replacement max call payload bytes.
    pub max_call_payload_bytes: Option<usize>,
    /// Optional replacement operational deadline in milliseconds.
    pub deadline_millis: Option<u64>,
    /// Optional replacement max sponsor units.
    pub max_sponsor_units: Option<u64>,
}

/// Builds valid [`SubmissionPlanParametersConstructorParams`] defaulting to `SelfFunded` `Base` `Terminal` `SubmitIntent`.
#[must_use]
pub fn build_submission_plan_parameters_constructor_params(
    overrides: SubmissionPlanParametersConstructorParamsOverrides,
) -> SubmissionPlanParametersConstructorParams {
    let funding_mode = overrides
        .funding_mode
        .unwrap_or(SubmissionFundingMode::SelfFunded);
    let target_chain_id = overrides.target_chain_id.unwrap_or_else(|| {
        build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
            namespace: Some(Caip2ChainNamespace::Eip155),
            chain_id: Some(DEFAULT_BASE_CHAIN_ID),
        })
    });
    let signed_intent_form =
        overrides
            .signed_intent_form
            .unwrap_or(match target_chain_id.namespace() {
                Caip2ChainNamespace::Eip155 => SignedIntentFormDescriptor::EvmEip712,
                Caip2ChainNamespace::ChainPq => SignedIntentFormDescriptor::PqNativeMlDsa87,
            });
    let default_sponsorship = match funding_mode {
        SubmissionFundingMode::SelfFunded => None,
        SubmissionFundingMode::Sponsored => match target_chain_id.namespace() {
            Caip2ChainNamespace::Eip155 => {
                Some(SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster)
            }
            Caip2ChainNamespace::ChainPq => {
                Some(SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87)
            }
        },
    };
    SubmissionPlanParametersConstructorParams {
        funding_mode,
        target_chain_id,
        signed_intent_form,
        operation_kind: overrides
            .operation_kind
            .unwrap_or(SubmissionOperationKind::SubmitIntent),
        payment_class: overrides.payment_class.unwrap_or(match funding_mode {
            SubmissionFundingMode::SelfFunded => SubmissionPaymentClassForm::NonzeroPaidNative,
            SubmissionFundingMode::Sponsored => SubmissionPaymentClassForm::ZeroPricedFreePath,
        }),
        sponsorship_envelope_form: overrides
            .sponsorship_envelope_form
            .unwrap_or(default_sponsorship),
        quota_allowance_form: overrides.quota_allowance_form.unwrap_or(None),
        tls_profile_form: overrides
            .tls_profile_form
            .unwrap_or(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
        minimum_confirmation_tier: overrides
            .minimum_confirmation_tier
            .unwrap_or(SettlementTierIdentifier::Soft),
        finality_mode: overrides
            .finality_mode
            .unwrap_or(SubmissionFinalityMode::Terminal),
        replay_keying_mode: overrides
            .replay_keying_mode
            .unwrap_or(ReplayKeyingModeIdentifier::IntentCounter),
        max_call_payload_bytes: overrides.max_call_payload_bytes.unwrap_or(4_096),
        deadline_millis: overrides.deadline_millis.unwrap_or(5_000),
        max_sponsor_units: overrides.max_sponsor_units.unwrap_or(match funding_mode {
            SubmissionFundingMode::SelfFunded => 0,
            SubmissionFundingMode::Sponsored => 10_000,
        }),
    }
}

/// Builds a valid real [`SubmissionPlanParameters`] via [`SubmissionPlanParameters::try_new`].
#[must_use]
pub fn build_submission_plan_parameters(
    overrides: SubmissionPlanParametersConstructorParamsOverrides,
) -> SubmissionPlanParameters {
    SubmissionPlanParameters::try_new(build_submission_plan_parameters_constructor_params(
        overrides,
    ))
    .expect("built SubmissionPlanParametersConstructorParams satisfy all invariants")
}

/// Optional field overrides for [`build_submission_member_declaration_constructor_params`] and [`build_submission_member_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubmissionMemberDeclarationConstructorParamsOverrides {
    /// Optional replacement submission member identifier.
    pub identifier: Option<SubmissionIdentifier>,
    /// Optional replacement funding mode.
    pub funding_mode: Option<SubmissionFundingMode>,
    /// Optional replacement accepted `CAIP-2` chain namespaces.
    pub accepted_chain_namespaces: Option<BTreeSet<Caip2ChainNamespace>>,
    /// Optional replacement accepted signed-intent form descriptors.
    pub accepted_signed_intent_forms: Option<BTreeSet<SignedIntentFormDescriptor>>,
    /// Optional replacement accepted TLS 1.3 profile form descriptors.
    pub accepted_tls_profile_forms: Option<BTreeSet<TlsProfileDescriptorFormDescriptor>>,
    /// Optional replacement accepted sponsorship envelope form descriptors.
    pub accepted_sponsorship_envelope_forms: Option<BTreeSet<SponsorshipEnvelopeFormDescriptor>>,
    /// Optional replacement accepted quota allowance form descriptors.
    pub accepted_quota_allowance_forms: Option<BTreeSet<QuotaAllowanceFormDescriptor>>,
    /// Optional replacement accepted payment classes.
    pub accepted_payment_classes: Option<BTreeSet<SubmissionPaymentClassForm>>,
    /// Optional replacement accepted action kinds.
    pub accepted_actions: Option<BTreeSet<IntentActionKind>>,
    /// Optional replacement supported operations.
    pub supported_operations: Option<BTreeSet<SubmissionOperationKind>>,
    /// Optional replacement supported confirmation tiers.
    pub supported_confirmation_tiers: Option<BTreeSet<SettlementTierIdentifier>>,
    /// Optional replacement emitted outcome record versions.
    pub emitted_outcome_record_versions: Option<BTreeSet<SettlementOutcomeRecordVersion>>,
    /// Optional replacement output-field inheritance bindings.
    pub output_field_inheritance: Option<BTreeSet<SubmissionOutputFieldInheritance>>,
    /// Optional replacement replay keying mode.
    pub replay_keying_mode: Option<ReplayKeyingModeIdentifier>,
    /// Optional replacement `0-RTT` disabled flag.
    pub requires_zero_rtt_disabled: Option<bool>,
    /// Optional replacement max call payload bytes.
    pub max_call_payload_bytes: Option<usize>,
    /// Optional replacement max sponsor units.
    pub max_sponsor_units: Option<u64>,
    /// Optional replacement inner-family selection flag.
    pub has_fixed_inner_family_selections: Option<bool>,
    /// Optional replacement irreversible-effect flag.
    pub performs_irreversible_effect: Option<bool>,
    /// Optional replacement finality mode.
    pub finality_mode: Option<SubmissionFinalityMode>,
    /// Optional replacement idempotent finalizer flag.
    pub supports_idempotent_finalizer: Option<bool>,
    /// Optional replacement idempotent compensation flag.
    pub supports_idempotent_compensation: Option<bool>,
    /// Optional replacement crash-repetition policy.
    pub crash_repetition_policy: Option<SubmissionCrashRepetitionPolicy>,
    /// Optional replacement post-admission refusal flag.
    pub can_raise_post_admission_refusal: Option<bool>,
    /// Optional replacement post-effect refusal ordering flag.
    pub refusal_can_follow_own_effect: Option<bool>,
}

/// Builds valid [`SubmissionMemberDeclarationConstructorParams`] aligned to `funding_mode` and `finality_mode`.
#[must_use]
pub fn build_submission_member_declaration_constructor_params(
    overrides: SubmissionMemberDeclarationConstructorParamsOverrides,
) -> SubmissionMemberDeclarationConstructorParams {
    let funding_mode = overrides
        .funding_mode
        .unwrap_or(SubmissionFundingMode::SelfFunded);
    let finality_mode = overrides
        .finality_mode
        .unwrap_or(SubmissionFinalityMode::Terminal);
    let (def_irreversible, def_ops, def_hooks, def_crash) = match finality_mode {
        SubmissionFinalityMode::Compensable => (
            true,
            BTreeSet::from([
                SubmissionOperationKind::SubmitIntent,
                SubmissionOperationKind::QueryReceipt,
                SubmissionOperationKind::CompensateProvisional,
                SubmissionOperationKind::FinalizeProvisional,
            ]),
            true,
            SubmissionCrashRepetitionPolicy::KeyedLeaseReconciliation,
        ),
        SubmissionFinalityMode::Terminal => (
            true,
            BTreeSet::from([
                SubmissionOperationKind::SubmitIntent,
                SubmissionOperationKind::QueryReceipt,
            ]),
            false,
            SubmissionCrashRepetitionPolicy::KeyedLeaseReconciliation,
        ),
        SubmissionFinalityMode::Resumable => (
            false,
            BTreeSet::from([SubmissionOperationKind::QueryReceipt]),
            false,
            SubmissionCrashRepetitionPolicy::DirectIdempotentRetry,
        ),
    };
    let (def_sponsorship_forms, def_quota_forms, def_payment_classes, def_actions, def_units) =
        match funding_mode {
            SubmissionFundingMode::SelfFunded => (
                BTreeSet::new(),
                BTreeSet::new(),
                BTreeSet::from(SubmissionPaymentClassForm::ALL),
                BTreeSet::from(IntentActionKind::ALL),
                0_u64,
            ),
            SubmissionFundingMode::Sponsored => (
                BTreeSet::from([
                    SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
                    SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87,
                ]),
                BTreeSet::from(QuotaAllowanceFormDescriptor::ALL),
                BTreeSet::from([SubmissionPaymentClassForm::ZeroPricedFreePath]),
                BTreeSet::from([IntentActionKind::Grant, IntentActionKind::RequestGrants]),
                100_000_u64,
            ),
        };
    SubmissionMemberDeclarationConstructorParams {
        identifier: overrides.identifier.unwrap_or(match funding_mode {
            SubmissionFundingMode::SelfFunded => SubmissionIdentifier::SelfFunded,
            SubmissionFundingMode::Sponsored => SubmissionIdentifier::Paymaster,
        }),
        funding_mode,
        accepted_chain_namespaces: overrides
            .accepted_chain_namespaces
            .unwrap_or_else(|| BTreeSet::from(Caip2ChainNamespace::ALL)),
        accepted_signed_intent_forms: overrides
            .accepted_signed_intent_forms
            .unwrap_or_else(|| BTreeSet::from(SignedIntentFormDescriptor::ALL)),
        accepted_tls_profile_forms: overrides
            .accepted_tls_profile_forms
            .unwrap_or_else(|| BTreeSet::from(TlsProfileDescriptorFormDescriptor::ALL)),
        accepted_sponsorship_envelope_forms: overrides
            .accepted_sponsorship_envelope_forms
            .unwrap_or(def_sponsorship_forms),
        accepted_quota_allowance_forms: overrides
            .accepted_quota_allowance_forms
            .unwrap_or(def_quota_forms),
        accepted_payment_classes: overrides
            .accepted_payment_classes
            .unwrap_or(def_payment_classes),
        accepted_actions: overrides.accepted_actions.unwrap_or(def_actions),
        supported_operations: overrides.supported_operations.unwrap_or(def_ops),
        supported_confirmation_tiers: overrides
            .supported_confirmation_tiers
            .unwrap_or_else(|| BTreeSet::from(SettlementTierIdentifier::ALL)),
        emitted_outcome_record_versions: overrides
            .emitted_outcome_record_versions
            .unwrap_or_else(|| BTreeSet::from(SettlementOutcomeRecordVersion::ALL)),
        output_field_inheritance: overrides
            .output_field_inheritance
            .unwrap_or_else(|| BTreeSet::from(SUBMISSION_RECEIPT_FIELD_INHERITANCE)),
        replay_keying_mode: overrides
            .replay_keying_mode
            .unwrap_or(ReplayKeyingModeIdentifier::IntentCounter),
        requires_zero_rtt_disabled: overrides.requires_zero_rtt_disabled.unwrap_or(true),
        max_call_payload_bytes: overrides.max_call_payload_bytes.unwrap_or(4_096),
        max_sponsor_units: overrides.max_sponsor_units.unwrap_or(def_units),
        has_fixed_inner_family_selections: overrides
            .has_fixed_inner_family_selections
            .unwrap_or(false),
        performs_irreversible_effect: overrides
            .performs_irreversible_effect
            .unwrap_or(def_irreversible),
        finality_mode,
        supports_idempotent_finalizer: overrides.supports_idempotent_finalizer.unwrap_or(def_hooks),
        supports_idempotent_compensation: overrides
            .supports_idempotent_compensation
            .unwrap_or(def_hooks),
        crash_repetition_policy: overrides.crash_repetition_policy.unwrap_or(def_crash),
        can_raise_post_admission_refusal: overrides
            .can_raise_post_admission_refusal
            .unwrap_or(true),
        refusal_can_follow_own_effect: overrides.refusal_can_follow_own_effect.unwrap_or(def_hooks),
    }
}

/// Builds a valid real [`SubmissionMemberDeclaration`] via [`SubmissionMemberDeclaration::try_new`].
#[must_use]
pub fn build_submission_member_declaration(
    overrides: SubmissionMemberDeclarationConstructorParamsOverrides,
) -> SubmissionMemberDeclaration {
    SubmissionMemberDeclaration::try_new(build_submission_member_declaration_constructor_params(
        overrides,
    ))
    .expect("built SubmissionMemberDeclarationConstructorParams satisfy all invariants")
}

/// Optional field overrides for [`build_submission_declaration_conformance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SubmissionDeclarationConformanceDepsOverrides;

/// Builds stateless [`SubmissionDeclarationConformanceDeps`].
#[must_use]
pub fn build_submission_declaration_conformance_deps(
    _overrides: SubmissionDeclarationConformanceDepsOverrides,
) -> SubmissionDeclarationConformanceDeps {
    SubmissionDeclarationConformanceDeps
}

/// Optional field overrides for [`build_submission_declaration_conformance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SubmissionDeclarationConformanceParamsOverrides {
    /// Optional replacement `proptest` case count per strategy.
    pub proptest_cases: Option<u32>,
    /// Optional replacement deterministic `32`-byte ChaCha seed.
    pub seed: Option<[u8; 32]>,
}

/// Builds valid [`SubmissionDeclarationConformanceParams`].
#[must_use]
pub fn build_submission_declaration_conformance_params(
    overrides: SubmissionDeclarationConformanceParamsOverrides,
) -> SubmissionDeclarationConformanceParams {
    SubmissionDeclarationConformanceParams {
        proptest_cases: overrides.proptest_cases.unwrap_or(16),
        seed: overrides.seed.unwrap_or([0x5A_u8; 32]),
    }
}

/// Optional field overrides for [`build_submission_declaration_conformance_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubmissionDeclarationConformancePayloadOverrides {
    /// Optional replacement persisted regression cases.
    pub regression_cases: Option<Vec<SubmissionDeclarationRegressionCase>>,
}

/// Builds valid [`SubmissionDeclarationConformancePayload`].
#[must_use]
pub fn build_submission_declaration_conformance_payload(
    overrides: SubmissionDeclarationConformancePayloadOverrides,
) -> SubmissionDeclarationConformancePayload {
    SubmissionDeclarationConformancePayload {
        regression_cases: overrides.regression_cases.unwrap_or_else(|| {
            vec![build_submission_declaration_regression_case(
                Default::default(),
            )]
        }),
    }
}

/// Optional field overrides for [`build_submission_declaration_conformance_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SubmissionDeclarationConformanceSuccessReturnOverrides {
    /// Optional replacement verified case count.
    pub cases_verified: Option<usize>,
}

/// Builds valid [`SubmissionDeclarationConformanceSuccessReturn`].
#[must_use]
pub fn build_submission_declaration_conformance_success_return(
    overrides: SubmissionDeclarationConformanceSuccessReturnOverrides,
) -> SubmissionDeclarationConformanceSuccessReturn {
    SubmissionDeclarationConformanceSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(1),
    }
}

/// Optional field overrides for [`build_submission_declaration_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubmissionDeclarationRegressionCaseOverrides {
    /// Optional replacement conformance check.
    pub check: Option<SubmissionDeclarationConformanceCheck>,
    /// Optional replacement sample payload.
    pub sample: Option<SubmissionDeclarationSample>,
}

/// Builds a valid [`SubmissionDeclarationRegressionCase`].
#[must_use]
pub fn build_submission_declaration_regression_case(
    overrides: SubmissionDeclarationRegressionCaseOverrides,
) -> SubmissionDeclarationRegressionCase {
    SubmissionDeclarationRegressionCase {
        check: overrides
            .check
            .unwrap_or(SubmissionDeclarationConformanceCheck::SponsorshipValidRoundTrip),
        sample: overrides.sample.unwrap_or_else(|| {
            SubmissionDeclarationSample::SponsorshipEnvelope(build_sponsorship_envelope(
                SponsorshipEnvelopeConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_submission_declaration_fuzz_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SubmissionDeclarationFuzzRegressionCaseOverrides {
    /// Optional replacement label.
    pub label: Option<&'static str>,
    /// Optional replacement reduced raw untrusted bytes.
    pub raw_input: Option<Vec<u8>>,
}

/// Builds a valid [`SubmissionDeclarationFuzzRegressionCase`].
#[must_use]
pub fn build_submission_declaration_fuzz_regression_case(
    overrides: SubmissionDeclarationFuzzRegressionCaseOverrides,
) -> SubmissionDeclarationFuzzRegressionCase {
    SubmissionDeclarationFuzzRegressionCase {
        label: overrides.label.unwrap_or("empty_untrusted_frame"),
        raw_input: overrides.raw_input.unwrap_or_default(),
    }
}

/// Returns persisted minimized fuzz regression cases replayed against every boundary decoder in unit tests.
#[must_use]
pub fn persisted_submission_declaration_fuzz_regressions()
-> Vec<SubmissionDeclarationFuzzRegressionCase> {
    vec![
        build_submission_declaration_fuzz_regression_case(
            SubmissionDeclarationFuzzRegressionCaseOverrides {
                label: Some("empty_frame"),
                raw_input: Some(Vec::new()),
            },
        ),
        build_submission_declaration_fuzz_regression_case(
            SubmissionDeclarationFuzzRegressionCaseOverrides {
                label: Some("zero_version_tag"),
                raw_input: Some(vec![0_u8, 1_u8, 1_u8]),
            },
        ),
        build_submission_declaration_fuzz_regression_case(
            SubmissionDeclarationFuzzRegressionCaseOverrides {
                label: Some("unsupported_version_v2"),
                raw_input: Some(vec![2_u8, 1_u8, 1_u8, 0_u8]),
            },
        ),
        build_submission_declaration_fuzz_regression_case(
            SubmissionDeclarationFuzzRegressionCaseOverrides {
                label: Some("invalid_boolean_wire_byte_in_quota"),
                raw_input: Some(vec![1_u8, 1_u8, 1_u8, 0, 0, 0, 0, 0, 0, 0x21, 0x05]),
            },
        ),
        build_submission_declaration_fuzz_regression_case(
            SubmissionDeclarationFuzzRegressionCaseOverrides {
                label: Some("unknown_outcome_arm_tag"),
                raw_input: Some(vec![1_u8, 9_u8, 1_u8]),
            },
        ),
    ]
}

/// Function mock matching [`super::SignedIntentSingleUseFormDescriptorFn`] delegating to production [`super::signed_intent_single_use_form_descriptor`].
#[must_use]
pub fn mock_signed_intent_single_use_form_descriptor(
    form_descriptor: SignedIntentFormDescriptor,
) -> SingleUseFormDescriptor {
    super::signed_intent_single_use_form_descriptor(form_descriptor)
}

/// Function mock matching [`super::IsActionSponsorableOnFreePathFn`] delegating to production [`super::is_action_sponsorable_on_free_path`].
#[must_use]
pub fn mock_is_action_sponsorable_on_free_path(action_kind: IntentActionKind) -> bool {
    super::is_action_sponsorable_on_free_path(action_kind)
}

/// Function mock matching [`super::SubmissionDeclarationConformanceFn`] returning built defaults.
pub fn mock_run_submission_declaration_form_conformance(
    _deps: &SubmissionDeclarationConformanceDeps,
    _params: SubmissionDeclarationConformanceParams,
    _payload: SubmissionDeclarationConformancePayload,
) -> SubmissionDeclarationConformanceReturn {
    Ok(build_submission_declaration_conformance_success_return(
        SubmissionDeclarationConformanceSuccessReturnOverrides::default(),
    ))
}
