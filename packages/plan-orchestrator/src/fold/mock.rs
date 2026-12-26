//! Reusable `test-support` value-object builders for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use chain_port::ledger_views::ChainIdentifier;
use protocol_products::compatibility_suite::DeploymentHashCardFormDescriptor;
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, DeploymentIdFormDescriptor, PaymentAssetIdFormDescriptor,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;

use crate::error::{
    SlotName, SlotNameConstructorParamsOverrides, StageFinalityMode, StageId,
    StageIdConstructorParamsOverrides, build_slot_name, build_stage_id,
};

use super::interface::{
    EmptyStageSlotCustodyBindingsParams, ExpectedHashCardChainPolicy,
    IrreversibleStageEffectParams, NonIrreversibleStageEffectParams, SecretSlotFormMap,
    SingleUseConsumerBinding, SingleUseEdgeBinding, SingleUseSlotFormMap, SingleUseSlotOrigin,
    StageCrashRepetitionRequirement, StageEffectProfile, StageEffectProfileParams,
    StageInnerChainExpectation, StageInnerChainExpectationParams, StageRefusalPosture,
    StageSagaHandlerWiring, StageSlotCustodyBindings, StageSlotCustodyBindingsParams,
};

const DEFAULT_SINGLE_USE_FORM: SingleUseFormDescriptor = SingleUseFormDescriptor::PublicUnscoped {
    material_kind: PublicSingleUseMaterialKind::SignedIntent,
    declared_byte_length: 64,
};

/// Optional field overrides for [`build_stage_saga_handler_wiring`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StageSagaHandlerWiringOverrides {
    /// Optional replacement `compensation_wired` flag.
    pub compensation_wired: Option<bool>,
    /// Optional replacement `finalizer_wired` flag.
    pub finalizer_wired: Option<bool>,
}

/// Builds a valid [`StageSagaHandlerWiring`] defaulting to both handlers wired.
#[must_use]
pub fn build_stage_saga_handler_wiring(
    overrides: StageSagaHandlerWiringOverrides,
) -> StageSagaHandlerWiring {
    StageSagaHandlerWiring {
        compensation_wired: overrides.compensation_wired.unwrap_or(true),
        finalizer_wired: overrides.finalizer_wired.unwrap_or(true),
    }
}

/// Optional field overrides for [`build_stage_effect_profile_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StageEffectProfileParamsOverrides {
    /// Optional replacement `performs_irreversible_effect` flag.
    pub performs_irreversible_effect: Option<bool>,
    /// Optional replacement `finality_mode` (`Option<Option<StageFinalityMode>>`).
    pub finality_mode: Option<Option<StageFinalityMode>>,
    /// Optional replacement `can_raise_post_admission_refusal` flag.
    pub can_raise_post_admission_refusal: Option<bool>,
    /// Optional replacement `refusal_can_follow_own_effect` flag.
    pub refusal_can_follow_own_effect: Option<bool>,
    /// Optional replacement `crash_repetition` requirement.
    pub crash_repetition: Option<StageCrashRepetitionRequirement>,
}

/// Builds valid [`StageEffectProfileParams`] defaulting to a non-irreversible refusal-capable stage.
#[must_use]
pub fn build_stage_effect_profile_params(
    overrides: StageEffectProfileParamsOverrides,
) -> StageEffectProfileParams {
    StageEffectProfileParams {
        performs_irreversible_effect: overrides.performs_irreversible_effect.unwrap_or(false),
        finality_mode: overrides.finality_mode.unwrap_or(None),
        can_raise_post_admission_refusal: overrides
            .can_raise_post_admission_refusal
            .unwrap_or(true),
        refusal_can_follow_own_effect: overrides.refusal_can_follow_own_effect.unwrap_or(false),
        crash_repetition: overrides
            .crash_repetition
            .unwrap_or(StageCrashRepetitionRequirement::IdempotentOrDeduplicated),
    }
}

/// Optional field overrides for [`build_non_irreversible_stage_effect_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NonIrreversibleStageEffectParamsOverrides {
    /// Optional replacement `can_raise_post_admission_refusal` flag.
    pub can_raise_post_admission_refusal: Option<bool>,
}

/// Builds valid [`NonIrreversibleStageEffectParams`].
#[must_use]
pub fn build_non_irreversible_stage_effect_params(
    overrides: NonIrreversibleStageEffectParamsOverrides,
) -> NonIrreversibleStageEffectParams {
    NonIrreversibleStageEffectParams {
        can_raise_post_admission_refusal: overrides
            .can_raise_post_admission_refusal
            .unwrap_or(true),
    }
}

/// Optional field overrides for [`build_irreversible_stage_effect_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IrreversibleStageEffectParamsOverrides {
    /// Optional replacement `finality_mode`.
    pub finality_mode: Option<StageFinalityMode>,
    /// Optional replacement `refusal_posture`.
    pub refusal_posture: Option<StageRefusalPosture>,
    /// Optional replacement `crash_repetition`.
    pub crash_repetition: Option<StageCrashRepetitionRequirement>,
}

/// Builds valid [`IrreversibleStageEffectParams`] defaulting to `Compensable`, `PreEffectOnly`, and `IdempotentOrDeduplicated`.
#[must_use]
pub fn build_irreversible_stage_effect_params(
    overrides: IrreversibleStageEffectParamsOverrides,
) -> IrreversibleStageEffectParams {
    IrreversibleStageEffectParams {
        finality_mode: overrides
            .finality_mode
            .unwrap_or(StageFinalityMode::Compensable),
        refusal_posture: overrides
            .refusal_posture
            .unwrap_or(StageRefusalPosture::PreEffectOnly),
        crash_repetition: overrides
            .crash_repetition
            .unwrap_or(StageCrashRepetitionRequirement::IdempotentOrDeduplicated),
    }
}

/// Optional field overrides for [`build_stage_effect_profile`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StageEffectProfileOverrides {
    /// Optional replacement `performs_irreversible_effect` flag.
    pub performs_irreversible_effect: Option<bool>,
    /// Optional replacement `finality_mode`.
    pub finality_mode: Option<Option<StageFinalityMode>>,
    /// Optional replacement `can_raise_post_admission_refusal` flag.
    pub can_raise_post_admission_refusal: Option<bool>,
    /// Optional replacement `refusal_can_follow_own_effect` flag.
    pub refusal_can_follow_own_effect: Option<bool>,
    /// Optional replacement `crash_repetition` requirement.
    pub crash_repetition: Option<StageCrashRepetitionRequirement>,
}

/// Builds a valid [`StageEffectProfile`] via [`StageEffectProfile::try_new`].
#[must_use]
pub fn build_stage_effect_profile(overrides: StageEffectProfileOverrides) -> StageEffectProfile {
    StageEffectProfile::try_new(build_stage_effect_profile_params(
        StageEffectProfileParamsOverrides {
            performs_irreversible_effect: overrides.performs_irreversible_effect,
            finality_mode: overrides.finality_mode,
            can_raise_post_admission_refusal: overrides.can_raise_post_admission_refusal,
            refusal_can_follow_own_effect: overrides.refusal_can_follow_own_effect,
            crash_repetition: overrides.crash_repetition,
        },
    ))
    .expect("built StageEffectProfileParams satisfy finality and refusal invariants")
}

/// Optional field overrides for [`build_expected_hash_card_chain_policy`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExpectedHashCardChainPolicyOverrides {
    /// Optional replacement `hash_card_form`.
    pub hash_card_form: Option<DeploymentHashCardFormDescriptor>,
    /// Optional replacement `is_priced` flag.
    pub is_priced: Option<bool>,
}

/// Builds a valid [`ExpectedHashCardChainPolicy`].
#[must_use]
pub fn build_expected_hash_card_chain_policy(
    overrides: ExpectedHashCardChainPolicyOverrides,
) -> ExpectedHashCardChainPolicy {
    ExpectedHashCardChainPolicy {
        hash_card_form: overrides
            .hash_card_form
            .unwrap_or(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
        is_priced: overrides.is_priced.unwrap_or(false),
    }
}

/// Optional field overrides for [`build_stage_inner_chain_expectation_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StageInnerChainExpectationParamsOverrides {
    /// Optional replacement `target_chain`.
    pub target_chain: Option<ChainIdentifier>,
    /// Optional replacement `expected_verifier_forms`.
    pub expected_verifier_forms: Option<BTreeSet<VerifierForm>>,
    /// Optional replacement `expected_content_terms_forms`.
    pub expected_content_terms_forms: Option<BTreeSet<ContentTermsFormDescriptor>>,
    /// Optional replacement `expected_payment_asset_forms`.
    pub expected_payment_asset_forms: Option<BTreeSet<PaymentAssetIdFormDescriptor>>,
    /// Optional replacement `expected_hash_card_policy`.
    pub expected_hash_card_policy: Option<Option<ExpectedHashCardChainPolicy>>,
    /// Optional replacement `expected_tls_profile_form`.
    pub expected_tls_profile_form: Option<Option<TlsProfileDescriptorFormDescriptor>>,
    /// Optional replacement `minimum_quorum_endpoints`.
    pub minimum_quorum_endpoints: Option<Option<u8>>,
    /// Optional replacement `expected_deployment_id_form`.
    pub expected_deployment_id_form: Option<Option<DeploymentIdFormDescriptor>>,
}

/// Builds valid [`StageInnerChainExpectationParams`] defaulting to `ChainIdentifier::Base` with empty sets.
#[must_use]
pub fn build_stage_inner_chain_expectation_params(
    overrides: StageInnerChainExpectationParamsOverrides,
) -> StageInnerChainExpectationParams {
    StageInnerChainExpectationParams {
        target_chain: overrides.target_chain.unwrap_or(ChainIdentifier::Base),
        expected_verifier_forms: overrides.expected_verifier_forms.unwrap_or_default(),
        expected_content_terms_forms: overrides.expected_content_terms_forms.unwrap_or_default(),
        expected_payment_asset_forms: overrides.expected_payment_asset_forms.unwrap_or_default(),
        expected_hash_card_policy: overrides.expected_hash_card_policy.unwrap_or(None),
        expected_tls_profile_form: overrides.expected_tls_profile_form.unwrap_or(None),
        minimum_quorum_endpoints: overrides.minimum_quorum_endpoints.unwrap_or(None),
        expected_deployment_id_form: overrides.expected_deployment_id_form.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_stage_inner_chain_expectation`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StageInnerChainExpectationOverrides {
    /// Optional replacement `target_chain`.
    pub target_chain: Option<ChainIdentifier>,
    /// Optional replacement `expected_verifier_forms`.
    pub expected_verifier_forms: Option<BTreeSet<VerifierForm>>,
    /// Optional replacement `expected_content_terms_forms`.
    pub expected_content_terms_forms: Option<BTreeSet<ContentTermsFormDescriptor>>,
    /// Optional replacement `expected_payment_asset_forms`.
    pub expected_payment_asset_forms: Option<BTreeSet<PaymentAssetIdFormDescriptor>>,
    /// Optional replacement `expected_hash_card_policy`.
    pub expected_hash_card_policy: Option<Option<ExpectedHashCardChainPolicy>>,
    /// Optional replacement `expected_tls_profile_form`.
    pub expected_tls_profile_form: Option<Option<TlsProfileDescriptorFormDescriptor>>,
    /// Optional replacement `minimum_quorum_endpoints`.
    pub minimum_quorum_endpoints: Option<Option<u8>>,
    /// Optional replacement `expected_deployment_id_form`.
    pub expected_deployment_id_form: Option<Option<DeploymentIdFormDescriptor>>,
}

/// Builds a valid [`StageInnerChainExpectation`] via [`StageInnerChainExpectation::try_new`].
#[must_use]
pub fn build_stage_inner_chain_expectation(
    overrides: StageInnerChainExpectationOverrides,
) -> StageInnerChainExpectation {
    StageInnerChainExpectation::try_new(build_stage_inner_chain_expectation_params(
        StageInnerChainExpectationParamsOverrides {
            target_chain: overrides.target_chain,
            expected_verifier_forms: overrides.expected_verifier_forms,
            expected_content_terms_forms: overrides.expected_content_terms_forms,
            expected_payment_asset_forms: overrides.expected_payment_asset_forms,
            expected_hash_card_policy: overrides.expected_hash_card_policy,
            expected_tls_profile_form: overrides.expected_tls_profile_form,
            minimum_quorum_endpoints: overrides.minimum_quorum_endpoints,
            expected_deployment_id_form: overrides.expected_deployment_id_form,
        },
    ))
    .expect("built StageInnerChainExpectationParams satisfy quorum bounds")
}

/// Optional field overrides for [`build_stage_slot_custody_bindings_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StageSlotCustodyBindingsParamsOverrides {
    /// Optional replacement `produced_single_use_slots`.
    pub produced_single_use_slots: Option<SingleUseSlotFormMap>,
    /// Optional replacement `expected_single_use_input_slots`.
    pub expected_single_use_input_slots: Option<SingleUseSlotFormMap>,
    /// Optional replacement `produced_secret_slots`.
    pub produced_secret_slots: Option<SecretSlotFormMap>,
    /// Optional replacement `expected_secret_input_slots`.
    pub expected_secret_input_slots: Option<SecretSlotFormMap>,
}

/// Builds valid [`StageSlotCustodyBindingsParams`] defaulting to empty slot maps.
#[must_use]
pub fn build_stage_slot_custody_bindings_params(
    overrides: StageSlotCustodyBindingsParamsOverrides,
) -> StageSlotCustodyBindingsParams {
    StageSlotCustodyBindingsParams {
        produced_single_use_slots: overrides.produced_single_use_slots.unwrap_or_default(),
        expected_single_use_input_slots: overrides
            .expected_single_use_input_slots
            .unwrap_or_default(),
        produced_secret_slots: overrides.produced_secret_slots.unwrap_or_default(),
        expected_secret_input_slots: overrides.expected_secret_input_slots.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_empty_stage_slot_custody_bindings_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EmptyStageSlotCustodyBindingsParamsOverrides {}

/// Builds valid [`EmptyStageSlotCustodyBindingsParams`].
#[must_use]
pub fn build_empty_stage_slot_custody_bindings_params(
    _overrides: EmptyStageSlotCustodyBindingsParamsOverrides,
) -> EmptyStageSlotCustodyBindingsParams {
    EmptyStageSlotCustodyBindingsParams {}
}

/// Optional field overrides for [`build_stage_slot_custody_bindings`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StageSlotCustodyBindingsOverrides {
    /// Optional replacement `produced_single_use_slots`.
    pub produced_single_use_slots: Option<SingleUseSlotFormMap>,
    /// Optional replacement `expected_single_use_input_slots`.
    pub expected_single_use_input_slots: Option<SingleUseSlotFormMap>,
    /// Optional replacement `produced_secret_slots`.
    pub produced_secret_slots: Option<SecretSlotFormMap>,
    /// Optional replacement `expected_secret_input_slots`.
    pub expected_secret_input_slots: Option<SecretSlotFormMap>,
}

/// Builds a valid [`StageSlotCustodyBindings`] via [`StageSlotCustodyBindings::try_new`].
#[must_use]
pub fn build_stage_slot_custody_bindings(
    overrides: StageSlotCustodyBindingsOverrides,
) -> StageSlotCustodyBindings {
    StageSlotCustodyBindings::try_new(build_stage_slot_custody_bindings_params(
        StageSlotCustodyBindingsParamsOverrides {
            produced_single_use_slots: overrides.produced_single_use_slots,
            expected_single_use_input_slots: overrides.expected_single_use_input_slots,
            produced_secret_slots: overrides.produced_secret_slots,
            expected_secret_input_slots: overrides.expected_secret_input_slots,
        },
    ))
    .expect("built StageSlotCustodyBindingsParams satisfy slot-count bounds")
}

/// Optional field overrides for [`build_single_use_slot_origin`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SingleUseSlotOriginOverrides {
    /// Optional replacement `producer_stage`.
    pub producer_stage: Option<StageId>,
    /// Optional replacement `output_slot`.
    pub output_slot: Option<SlotName>,
}

/// Builds a valid [`SingleUseSlotOrigin`].
#[must_use]
pub fn build_single_use_slot_origin(
    overrides: SingleUseSlotOriginOverrides,
) -> SingleUseSlotOrigin {
    SingleUseSlotOrigin {
        producer_stage: overrides
            .producer_stage
            .unwrap_or_else(|| build_stage_id(StageIdConstructorParamsOverrides::default())),
        output_slot: overrides
            .output_slot
            .unwrap_or_else(|| build_slot_name(SlotNameConstructorParamsOverrides::default())),
    }
}

/// Optional field overrides for [`build_single_use_consumer_binding`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SingleUseConsumerBindingOverrides {
    /// Optional replacement `consumer_stage`.
    pub consumer_stage: Option<StageId>,
    /// Optional replacement `input_slot`.
    pub input_slot: Option<SlotName>,
    /// Optional replacement `form_descriptor`.
    pub form_descriptor: Option<SingleUseFormDescriptor>,
}

/// Builds a valid [`SingleUseConsumerBinding`].
#[must_use]
pub fn build_single_use_consumer_binding(
    overrides: SingleUseConsumerBindingOverrides,
) -> SingleUseConsumerBinding {
    SingleUseConsumerBinding {
        consumer_stage: overrides.consumer_stage.unwrap_or_else(|| {
            build_stage_id(StageIdConstructorParamsOverrides {
                raw: Some("stage_consumer".to_owned()),
            })
        }),
        input_slot: overrides
            .input_slot
            .unwrap_or_else(|| build_slot_name(SlotNameConstructorParamsOverrides::default())),
        form_descriptor: overrides.form_descriptor.unwrap_or(DEFAULT_SINGLE_USE_FORM),
    }
}

/// Optional field overrides for [`build_single_use_edge_binding`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SingleUseEdgeBindingOverrides {
    /// Optional replacement `producer_stage`.
    pub producer_stage: Option<StageId>,
    /// Optional replacement `output_slot`.
    pub output_slot: Option<SlotName>,
    /// Optional replacement `input_slot`.
    pub input_slot: Option<SlotName>,
    /// Optional replacement `form_descriptor`.
    pub form_descriptor: Option<SingleUseFormDescriptor>,
}

/// Builds a valid [`SingleUseEdgeBinding`].
#[must_use]
pub fn build_single_use_edge_binding(
    overrides: SingleUseEdgeBindingOverrides,
) -> SingleUseEdgeBinding {
    SingleUseEdgeBinding {
        producer_stage: overrides
            .producer_stage
            .unwrap_or_else(|| build_stage_id(StageIdConstructorParamsOverrides::default())),
        output_slot: overrides
            .output_slot
            .unwrap_or_else(|| build_slot_name(SlotNameConstructorParamsOverrides::default())),
        input_slot: overrides
            .input_slot
            .unwrap_or_else(|| build_slot_name(SlotNameConstructorParamsOverrides::default())),
        form_descriptor: overrides.form_descriptor.unwrap_or(DEFAULT_SINGLE_USE_FORM),
    }
}
