//! Reusable `test-support` owned-object `Overrides`, `build_*` builders, and standalone function mock for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::{
    PaymentAssetIdFormDescriptor, PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, IntentActionKind,
    SignedIntentFormDescriptor, build_caip2_chain_id,
};
use protocol_products::key_commitment::{
    ReplayKeyingModeIdentifier, TlsPeerAuthenticationMode, TlsProfileDescriptorFormDescriptor,
};

use crate::declaration::{
    QuotaAllowanceFormDescriptor, SUBMISSION_RECEIPT_FIELD_INHERITANCE,
    SponsorshipEnvelopeFormDescriptor, SubmissionCrashRepetitionPolicy, SubmissionFinalityMode,
    SubmissionFundingMode, SubmissionIdentifier, SubmissionMemberDeclaration,
    SubmissionOperationKind, SubmissionOutputFieldInheritance, SubmissionPaymentClassForm,
    SubmissionPlanParameters, SubmissionReceiptFormDescriptor,
    signed_intent_single_use_form_descriptor,
};

use super::interface::{
    SubmissionAcceptanceReturn, SubmissionAcceptedOutputForms, SubmissionInputFormDescriptors,
};

const DEFAULT_BASE_CHAIN_ID: u64 = 8_453;

/// Optional field overrides for [`build_submission_input_form_descriptors`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SubmissionInputFormDescriptorsOverrides {
    /// Optional replacement [`SignedIntentFormDescriptor`].
    pub signed_intent_form: Option<SignedIntentFormDescriptor>,
    /// Optional replacement single-use `SignedIntent` slot form (`Some(None)` clears it).
    pub signed_intent_single_use_form: Option<Option<SingleUseFormDescriptor>>,
    /// Optional replacement [`IntentActionKind`].
    pub intent_action: Option<IntentActionKind>,
    /// Optional replacement [`ReplayKeyingModeIdentifier`].
    pub replay_keying_mode: Option<ReplayKeyingModeIdentifier>,
    /// Optional replacement [`TlsProfileDescriptorFormDescriptor`].
    pub tls_profile_form: Option<TlsProfileDescriptorFormDescriptor>,
    /// Optional replacement `0-RTT` disabled flag.
    pub tls_zero_rtt_disabled: Option<bool>,
    /// Optional replacement sponsorship envelope slot form (`Some(None)` clears it).
    pub sponsorship_envelope_form: Option<Option<SponsorshipEnvelopeFormDescriptor>>,
    /// Optional replacement quota allowance slot form (`Some(None)` clears it).
    pub quota_allowance_form: Option<Option<QuotaAllowanceFormDescriptor>>,
}

/// Builds valid [`SubmissionInputFormDescriptors`] aligned with default `Base` `SelfFunded` `SubmitIntent` plan parameters.
#[must_use]
pub fn build_submission_input_form_descriptors(
    overrides: SubmissionInputFormDescriptorsOverrides,
) -> SubmissionInputFormDescriptors {
    let signed_intent_form = overrides
        .signed_intent_form
        .unwrap_or(SignedIntentFormDescriptor::EvmEip712);
    SubmissionInputFormDescriptors {
        signed_intent_form,
        signed_intent_single_use_form: overrides
            .signed_intent_single_use_form
            .unwrap_or_else(|| Some(signed_intent_single_use_form_descriptor(signed_intent_form))),
        intent_action: overrides.intent_action.unwrap_or(IntentActionKind::Grant),
        replay_keying_mode: overrides
            .replay_keying_mode
            .unwrap_or(ReplayKeyingModeIdentifier::IntentCounter),
        tls_profile_form: overrides
            .tls_profile_form
            .unwrap_or(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
        tls_zero_rtt_disabled: overrides.tls_zero_rtt_disabled.unwrap_or(true),
        sponsorship_envelope_form: overrides.sponsorship_envelope_form.unwrap_or(None),
        quota_allowance_form: overrides.quota_allowance_form.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_submission_accepted_output_forms`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubmissionAcceptedOutputFormsOverrides {
    /// Optional replacement submission member identifier.
    pub identifier: Option<SubmissionIdentifier>,
    /// Optional replacement funding mode.
    pub funding_mode: Option<SubmissionFundingMode>,
    /// Optional replacement target `CAIP-2` chain identifier.
    pub target_chain_id: Option<Caip2ChainId>,
    /// Optional replacement signed-intent form descriptor.
    pub signed_intent_form: Option<SignedIntentFormDescriptor>,
    /// Optional replacement principal identifier form descriptor.
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement signed-intent action kind.
    pub intent_action: Option<IntentActionKind>,
    /// Optional replacement submission operation kind.
    pub operation_kind: Option<SubmissionOperationKind>,
    /// Optional replacement payment class form.
    pub payment_class: Option<SubmissionPaymentClassForm>,
    /// Optional replacement payment asset form descriptor (`Some(None)` clears it).
    pub payment_asset_form: Option<Option<PaymentAssetIdFormDescriptor>>,
    /// Optional replacement `XA-11` TLS 1.3 profile form descriptor.
    pub tls_profile_form: Option<TlsProfileDescriptorFormDescriptor>,
    /// Optional replacement TLS peer authentication mode.
    pub tls_peer_auth_mode: Option<TlsPeerAuthenticationMode>,
    /// Optional replacement sponsorship envelope form descriptor (`Some(None)` clears it).
    pub sponsorship_envelope_form: Option<Option<SponsorshipEnvelopeFormDescriptor>>,
    /// Optional replacement quota allowance form descriptor (`Some(None)` clears it).
    pub quota_allowance_form: Option<Option<QuotaAllowanceFormDescriptor>>,
    /// Optional replacement consumed single-use signed-intent form descriptor (`Some(None)` clears it).
    pub consumed_single_use_signed_intent_form: Option<Option<SingleUseFormDescriptor>>,
    /// Optional replacement minimum confirmation tier.
    pub minimum_confirmation_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement receipt form descriptor.
    pub receipt_form: Option<SubmissionReceiptFormDescriptor>,
    /// Optional replacement emitted durable settlement outcome-record versions.
    pub emitted_outcome_record_versions: Option<BTreeSet<SettlementOutcomeRecordVersion>>,
    /// Optional replacement effective finality mode.
    pub effective_finality_mode: Option<SubmissionFinalityMode>,
    /// Optional replacement irreversible-effect flag.
    pub performs_irreversible_effect: Option<bool>,
    /// Optional replacement compensation/finalizer requirement flag.
    pub requires_compensation_and_finalizer: Option<bool>,
    /// Optional replacement crash-repetition policy.
    pub crash_repetition_policy: Option<SubmissionCrashRepetitionPolicy>,
    /// Optional replacement post-admission refusal capability flag.
    pub can_raise_post_admission_refusal: Option<bool>,
    /// Optional replacement post-effect refusal ordering flag.
    pub refusal_can_follow_own_effect: Option<bool>,
    /// Optional replacement effective max call payload bytes.
    pub effective_max_call_payload_bytes: Option<usize>,
    /// Optional replacement effective max sponsorship units.
    pub effective_max_sponsor_units: Option<u64>,
    /// Optional replacement bounded operational deadline in milliseconds.
    pub deadline_millis: Option<u64>,
    /// Optional replacement output-field inheritance bindings.
    pub output_field_inheritance: Option<BTreeSet<SubmissionOutputFieldInheritance>>,
}

/// Builds valid [`SubmissionAcceptedOutputForms`] matching default `Base` `SelfFunded` `Terminal` `SubmitIntent` admission.
#[must_use]
pub fn build_submission_accepted_output_forms(
    overrides: SubmissionAcceptedOutputFormsOverrides,
) -> SubmissionAcceptedOutputForms {
    let signed_intent_form = overrides
        .signed_intent_form
        .unwrap_or(SignedIntentFormDescriptor::EvmEip712);
    let operation_kind = overrides
        .operation_kind
        .unwrap_or(SubmissionOperationKind::SubmitIntent);
    let payment_class = overrides
        .payment_class
        .unwrap_or(SubmissionPaymentClassForm::NonzeroPaidNative);
    let tls_profile_form = overrides
        .tls_profile_form
        .unwrap_or(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel);
    let effective_finality_mode = overrides
        .effective_finality_mode
        .unwrap_or(SubmissionFinalityMode::Terminal);
    let default_receipt_form = match effective_finality_mode {
        SubmissionFinalityMode::Compensable => {
            SubmissionReceiptFormDescriptor::ProvisionalReservation
        }
        SubmissionFinalityMode::Terminal => SubmissionReceiptFormDescriptor::OnChainCommit,
        SubmissionFinalityMode::Resumable => SubmissionReceiptFormDescriptor::ConfirmedSettlement,
    };
    let default_consumed_single_use = match operation_kind {
        SubmissionOperationKind::SubmitIntent => {
            Some(signed_intent_single_use_form_descriptor(signed_intent_form))
        }
        SubmissionOperationKind::QueryReceipt
        | SubmissionOperationKind::CompensateProvisional
        | SubmissionOperationKind::FinalizeProvisional => None,
    };
    SubmissionAcceptedOutputForms {
        identifier: overrides
            .identifier
            .unwrap_or(SubmissionIdentifier::SelfFunded),
        funding_mode: overrides
            .funding_mode
            .unwrap_or(SubmissionFundingMode::SelfFunded),
        target_chain_id: overrides.target_chain_id.unwrap_or_else(|| {
            build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
                namespace: Some(Caip2ChainNamespace::Eip155),
                chain_id: Some(DEFAULT_BASE_CHAIN_ID),
            })
        }),
        signed_intent_form,
        principal_form: overrides
            .principal_form
            .unwrap_or_else(|| signed_intent_form.principal_form()),
        intent_action: overrides.intent_action.unwrap_or(IntentActionKind::Grant),
        operation_kind,
        payment_class,
        payment_asset_form: overrides
            .payment_asset_form
            .unwrap_or_else(|| payment_class.payment_asset_form()),
        tls_profile_form,
        tls_peer_auth_mode: overrides
            .tls_peer_auth_mode
            .unwrap_or_else(|| tls_profile_form.peer_authentication_mode()),
        sponsorship_envelope_form: overrides.sponsorship_envelope_form.unwrap_or(None),
        quota_allowance_form: overrides.quota_allowance_form.unwrap_or(None),
        consumed_single_use_signed_intent_form: overrides
            .consumed_single_use_signed_intent_form
            .unwrap_or(default_consumed_single_use),
        minimum_confirmation_tier: overrides
            .minimum_confirmation_tier
            .unwrap_or(SettlementTierIdentifier::Soft),
        receipt_form: overrides.receipt_form.unwrap_or(default_receipt_form),
        emitted_outcome_record_versions: overrides
            .emitted_outcome_record_versions
            .unwrap_or_else(|| BTreeSet::from(SettlementOutcomeRecordVersion::ALL)),
        effective_finality_mode,
        performs_irreversible_effect: overrides
            .performs_irreversible_effect
            .unwrap_or_else(|| operation_kind.performs_irreversible_effect()),
        requires_compensation_and_finalizer: overrides
            .requires_compensation_and_finalizer
            .unwrap_or_else(|| effective_finality_mode.requires_compensation_and_finalizer()),
        crash_repetition_policy: overrides
            .crash_repetition_policy
            .unwrap_or_else(|| effective_finality_mode.default_crash_repetition_policy()),
        can_raise_post_admission_refusal: overrides
            .can_raise_post_admission_refusal
            .unwrap_or(true),
        refusal_can_follow_own_effect: overrides.refusal_can_follow_own_effect.unwrap_or(false),
        effective_max_call_payload_bytes: overrides
            .effective_max_call_payload_bytes
            .unwrap_or(4_096),
        effective_max_sponsor_units: overrides.effective_max_sponsor_units.unwrap_or(0),
        deadline_millis: overrides.deadline_millis.unwrap_or(5_000),
        output_field_inheritance: overrides
            .output_field_inheritance
            .unwrap_or_else(|| BTreeSet::from(SUBMISSION_RECEIPT_FIELD_INHERITANCE)),
    }
}

/// Standalone function mock matching [`super::SubmissionAcceptanceFn`] returning default built [`SubmissionAcceptedOutputForms`].
pub fn mock_admit_submission_composition(
    _declaration: &SubmissionMemberDeclaration,
    _plan_params: &SubmissionPlanParameters,
    _input_forms: SubmissionInputFormDescriptors,
) -> SubmissionAcceptanceReturn {
    Ok(build_submission_accepted_output_forms(Default::default()))
}
