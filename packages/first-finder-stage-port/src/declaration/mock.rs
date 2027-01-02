//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for plan parameters and static member declarations in [`super`], re-exporting input slot form builders.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::intent_and_voucher_forms::{IntentActionKind, SignedIntentFormDescriptor};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::piece_geometry::CounterLayout;

use super::interface::{
    ContentByteLimitPolicy, DeploymentBootstrapInputForm, EscrowKemAndDeliveryInputForm,
    FirstFinderBootstrapOrigin, FirstFinderBootstrapPhase, FirstFinderCrossSlotRelation,
    FirstFinderInnerFamilySelection, FirstFinderOutputInheritanceRule,
    FirstFinderStageCrashRepetitionPolicy, FirstFinderStageFinalityMode,
    FirstFinderStageIdentifier, FirstFinderStageMemberDeclaration,
    FirstFinderStageMemberDeclarationConstructorParams, FirstFinderStageOutputForm,
    FirstFinderStagePlanParameters, FirstFinderStagePlanParametersConstructorParams,
    ForegroundIngestInputForm, MAX_FIRST_FINDER_FRAME_BYTES, MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES,
    RegistrationAndSeedingInputForm,
};

pub use super::mock_forms::{
    DeploymentBootstrapInputFormConstructorParamsOverrides, DeploymentBootstrapInputFormOverrides,
    EscrowKemAndDeliveryInputFormConstructorParamsOverrides,
    EscrowKemAndDeliveryInputFormOverrides, ForegroundIngestInputFormConstructorParamsOverrides,
    ForegroundIngestInputFormOverrides, OpaqueContentMediaTypeConstructorParamsOverrides,
    OpaqueContentMediaTypeOverrides, RegistrationAndSeedingInputFormConstructorParamsOverrides,
    RegistrationAndSeedingInputFormOverrides, build_deployment_bootstrap_input_form,
    build_deployment_bootstrap_input_form_constructor_params,
    build_escrow_kem_and_delivery_input_form,
    build_escrow_kem_and_delivery_input_form_constructor_params,
    build_foreground_ingest_input_form, build_foreground_ingest_input_form_constructor_params,
    build_opaque_content_media_type, build_opaque_content_media_type_constructor_params,
    build_registration_and_seeding_input_form,
    build_registration_and_seeding_input_form_constructor_params,
};

/// Optional field overrides for [`build_first_finder_stage_plan_parameters_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirstFinderStagePlanParametersConstructorParamsOverrides {
    /// Optional replacement bootstrap origin.
    pub origin: Option<FirstFinderBootstrapOrigin>,
    /// Optional replacement compatibility statement form descriptor.
    pub compatibility_statement_form: Option<CompatibilityStatementFormDescriptor>,
    /// Optional replacement Merkle commitment scheme identifier.
    pub commitment_scheme_id: Option<CommitmentSchemeId>,
    /// Optional replacement `AES-256-CTR` counter layout.
    pub counter_layout: Option<CounterLayout>,
    /// Optional replacement sidecar wrapping suite identifier.
    pub wrap_suite: Option<SidecarWrapSuiteIdentifier>,
    /// Optional replacement chain-forms profile identifier.
    pub chain_forms: Option<SuiteChainFormsIdentifier>,
    /// Optional replacement signed-intent form descriptor.
    pub signed_intent_form: Option<SignedIntentFormDescriptor>,
    /// Optional replacement minimum settlement finality tier.
    pub min_settlement_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement self-grant completion requirement flag.
    pub require_self_grant_on_completion: Option<bool>,
    /// Optional replacement persistent seeding completion requirement flag.
    pub require_persistent_seeding_on_completion: Option<bool>,
    /// Optional replacement adapter logical `u64` Content Object byte-limit policy.
    pub content_byte_limit_policy: Option<ContentByteLimitPolicy>,
    /// Optional replacement streaming verified-slice byte ceiling (`<= 1 MiB`).
    pub max_verified_slice_bytes: Option<usize>,
    /// Optional replacement wire/IPC frame byte ceiling (`<= 2 MiB`).
    pub max_frame_bytes: Option<usize>,
}

/// Optional field overrides for [`build_first_finder_stage_plan_parameters`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirstFinderStagePlanParametersOverrides {
    /// Optional replacement bootstrap origin.
    pub origin: Option<FirstFinderBootstrapOrigin>,
    /// Optional replacement compatibility statement form descriptor.
    pub compatibility_statement_form: Option<CompatibilityStatementFormDescriptor>,
    /// Optional replacement Merkle commitment scheme identifier.
    pub commitment_scheme_id: Option<CommitmentSchemeId>,
    /// Optional replacement `AES-256-CTR` counter layout.
    pub counter_layout: Option<CounterLayout>,
    /// Optional replacement sidecar wrapping suite identifier.
    pub wrap_suite: Option<SidecarWrapSuiteIdentifier>,
    /// Optional replacement chain-forms profile identifier.
    pub chain_forms: Option<SuiteChainFormsIdentifier>,
    /// Optional replacement signed-intent form descriptor.
    pub signed_intent_form: Option<SignedIntentFormDescriptor>,
    /// Optional replacement minimum settlement finality tier.
    pub min_settlement_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement self-grant completion requirement flag.
    pub require_self_grant_on_completion: Option<bool>,
    /// Optional replacement persistent seeding completion requirement flag.
    pub require_persistent_seeding_on_completion: Option<bool>,
    /// Optional replacement adapter logical `u64` Content Object byte-limit policy.
    pub content_byte_limit_policy: Option<ContentByteLimitPolicy>,
    /// Optional replacement streaming verified-slice byte ceiling (`<= 1 MiB`).
    pub max_verified_slice_bytes: Option<usize>,
    /// Optional replacement wire/IPC frame byte ceiling (`<= 2 MiB`).
    pub max_frame_bytes: Option<usize>,
}

/// Builds valid [`FirstFinderStagePlanParametersConstructorParams`].
#[must_use]
pub fn build_first_finder_stage_plan_parameters_constructor_params(
    overrides: FirstFinderStagePlanParametersConstructorParamsOverrides,
) -> FirstFinderStagePlanParametersConstructorParams {
    FirstFinderStagePlanParametersConstructorParams {
        origin: overrides
            .origin
            .unwrap_or(FirstFinderBootstrapOrigin::DirectOnMiss),
        compatibility_statement_form: overrides
            .compatibility_statement_form
            .unwrap_or(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
        commitment_scheme_id: overrides
            .commitment_scheme_id
            .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1),
        counter_layout: overrides
            .counter_layout
            .unwrap_or(CounterLayout::SixtyFourIvSixtyFour),
        wrap_suite: overrides
            .wrap_suite
            .unwrap_or(SidecarWrapSuiteIdentifier::Kmac256OptionH1),
        chain_forms: overrides
            .chain_forms
            .unwrap_or(SuiteChainFormsIdentifier::ChainPq),
        signed_intent_form: overrides
            .signed_intent_form
            .unwrap_or(SignedIntentFormDescriptor::PqNativeMlDsa87),
        min_settlement_tier: overrides
            .min_settlement_tier
            .unwrap_or(SettlementTierIdentifier::Hard),
        require_self_grant_on_completion: overrides
            .require_self_grant_on_completion
            .unwrap_or(true),
        require_persistent_seeding_on_completion: overrides
            .require_persistent_seeding_on_completion
            .unwrap_or(true),
        content_byte_limit_policy: overrides
            .content_byte_limit_policy
            .unwrap_or(ContentByteLimitPolicy::Unbounded),
        max_verified_slice_bytes: overrides
            .max_verified_slice_bytes
            .unwrap_or(MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES),
        max_frame_bytes: overrides
            .max_frame_bytes
            .unwrap_or(MAX_FIRST_FINDER_FRAME_BYTES),
    }
}

/// Builds a real validated [`FirstFinderStagePlanParameters`] via [`FirstFinderStagePlanParameters::try_new`].
#[must_use]
pub fn build_first_finder_stage_plan_parameters(
    overrides: FirstFinderStagePlanParametersOverrides,
) -> FirstFinderStagePlanParameters {
    FirstFinderStagePlanParameters::try_new(
        build_first_finder_stage_plan_parameters_constructor_params(
            FirstFinderStagePlanParametersConstructorParamsOverrides {
                origin: overrides.origin,
                compatibility_statement_form: overrides.compatibility_statement_form,
                commitment_scheme_id: overrides.commitment_scheme_id,
                counter_layout: overrides.counter_layout,
                wrap_suite: overrides.wrap_suite,
                chain_forms: overrides.chain_forms,
                signed_intent_form: overrides.signed_intent_form,
                min_settlement_tier: overrides.min_settlement_tier,
                require_self_grant_on_completion: overrides.require_self_grant_on_completion,
                require_persistent_seeding_on_completion: overrides
                    .require_persistent_seeding_on_completion,
                content_byte_limit_policy: overrides.content_byte_limit_policy,
                max_verified_slice_bytes: overrides.max_verified_slice_bytes,
                max_frame_bytes: overrides.max_frame_bytes,
            },
        ),
    )
    .expect("built FirstFinderStagePlanParametersConstructorParams satisfy all plan invariants")
}

/// Optional field overrides for [`build_first_finder_stage_member_declaration_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirstFinderStageMemberDeclarationConstructorParamsOverrides {
    /// Optional replacement family member identifier.
    pub member: Option<FirstFinderStageIdentifier>,
    /// Optional replacement accepted foreground ingest slot forms.
    pub accepted_foreground_ingest_forms: Option<BTreeSet<ForegroundIngestInputForm>>,
    /// Optional replacement accepted deployment bootstrap slot forms.
    pub accepted_deployment_bootstrap_forms: Option<BTreeSet<DeploymentBootstrapInputForm>>,
    /// Optional replacement accepted escrow KEM and delivery slot forms.
    pub accepted_escrow_kem_and_delivery_forms: Option<BTreeSet<EscrowKemAndDeliveryInputForm>>,
    /// Optional replacement accepted registration and seeding slot forms.
    pub accepted_registration_and_seeding_forms: Option<BTreeSet<RegistrationAndSeedingInputForm>>,
    /// Optional replacement emitted output slot forms.
    pub emitted_output_forms: Option<BTreeSet<FirstFinderStageOutputForm>>,
    /// Optional replacement adapter logical `u64` Content Object byte-limit policy.
    pub content_byte_limit_policy: Option<ContentByteLimitPolicy>,
    /// Optional replacement streaming verified-slice byte ceiling (`<= 1 MiB`).
    pub max_verified_slice_bytes: Option<usize>,
    /// Optional replacement wire/IPC frame byte ceiling (`<= 2 MiB`).
    pub max_frame_bytes: Option<usize>,
    /// Optional replacement admitted bootstrap origins.
    pub admitted_origins: Option<BTreeSet<FirstFinderBootstrapOrigin>>,
    /// Optional replacement admitted intent actions.
    pub admitted_intent_actions: Option<BTreeSet<IntentActionKind>>,
    /// Optional replacement cross-slot relations.
    pub cross_slot_relations: Option<BTreeSet<FirstFinderCrossSlotRelation>>,
    /// Optional replacement output-inheritance rules.
    pub output_inheritance: Option<BTreeSet<FirstFinderOutputInheritanceRule>>,
    /// Optional replacement fixed inner family selections.
    pub inner_family_selections: Option<BTreeSet<FirstFinderInnerFamilySelection>>,
    /// Optional replacement irreversible side-effect flag.
    pub performs_irreversible_side_effect: Option<bool>,
    /// Optional replacement per-phase finality mode map.
    pub phase_finality_modes:
        Option<BTreeMap<FirstFinderBootstrapPhase, FirstFinderStageFinalityMode>>,
    /// Optional replacement crash-repetition recovery policy.
    pub crash_repetition_policy: Option<FirstFinderStageCrashRepetitionPolicy>,
    /// Optional replacement post-admission refusal flag.
    pub can_raise_post_admission_refusal: Option<bool>,
    /// Optional replacement post-effect refusal flag.
    pub refusal_can_follow_own_effect: Option<bool>,
}

/// Optional field overrides for [`build_first_finder_stage_member_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirstFinderStageMemberDeclarationOverrides {
    /// Optional replacement family member identifier.
    pub member: Option<FirstFinderStageIdentifier>,
    /// Optional replacement accepted foreground ingest slot forms.
    pub accepted_foreground_ingest_forms: Option<BTreeSet<ForegroundIngestInputForm>>,
    /// Optional replacement accepted deployment bootstrap slot forms.
    pub accepted_deployment_bootstrap_forms: Option<BTreeSet<DeploymentBootstrapInputForm>>,
    /// Optional replacement accepted escrow KEM and delivery slot forms.
    pub accepted_escrow_kem_and_delivery_forms: Option<BTreeSet<EscrowKemAndDeliveryInputForm>>,
    /// Optional replacement accepted registration and seeding slot forms.
    pub accepted_registration_and_seeding_forms: Option<BTreeSet<RegistrationAndSeedingInputForm>>,
    /// Optional replacement emitted output slot forms.
    pub emitted_output_forms: Option<BTreeSet<FirstFinderStageOutputForm>>,
    /// Optional replacement adapter logical `u64` Content Object byte-limit policy.
    pub content_byte_limit_policy: Option<ContentByteLimitPolicy>,
    /// Optional replacement streaming verified-slice byte ceiling (`<= 1 MiB`).
    pub max_verified_slice_bytes: Option<usize>,
    /// Optional replacement wire/IPC frame byte ceiling (`<= 2 MiB`).
    pub max_frame_bytes: Option<usize>,
    /// Optional replacement admitted bootstrap origins.
    pub admitted_origins: Option<BTreeSet<FirstFinderBootstrapOrigin>>,
    /// Optional replacement admitted intent actions.
    pub admitted_intent_actions: Option<BTreeSet<IntentActionKind>>,
    /// Optional replacement cross-slot relations.
    pub cross_slot_relations: Option<BTreeSet<FirstFinderCrossSlotRelation>>,
    /// Optional replacement output-inheritance rules.
    pub output_inheritance: Option<BTreeSet<FirstFinderOutputInheritanceRule>>,
    /// Optional replacement fixed inner family selections.
    pub inner_family_selections: Option<BTreeSet<FirstFinderInnerFamilySelection>>,
    /// Optional replacement irreversible side-effect flag.
    pub performs_irreversible_side_effect: Option<bool>,
    /// Optional replacement per-phase finality mode map.
    pub phase_finality_modes:
        Option<BTreeMap<FirstFinderBootstrapPhase, FirstFinderStageFinalityMode>>,
    /// Optional replacement crash-repetition recovery policy.
    pub crash_repetition_policy: Option<FirstFinderStageCrashRepetitionPolicy>,
    /// Optional replacement post-admission refusal flag.
    pub can_raise_post_admission_refusal: Option<bool>,
    /// Optional replacement post-effect refusal flag.
    pub refusal_can_follow_own_effect: Option<bool>,
}

/// Builds valid [`FirstFinderStageMemberDeclarationConstructorParams`] defaulting from [`FirstFinderStageMemberDeclaration::canonical_bootstrap_declaration`].
#[must_use]
pub fn build_first_finder_stage_member_declaration_constructor_params(
    overrides: FirstFinderStageMemberDeclarationConstructorParamsOverrides,
) -> FirstFinderStageMemberDeclarationConstructorParams {
    let canonical = FirstFinderStageMemberDeclaration::canonical_bootstrap_declaration();
    FirstFinderStageMemberDeclarationConstructorParams {
        member: overrides.member.unwrap_or_else(|| canonical.member()),
        accepted_foreground_ingest_forms: overrides
            .accepted_foreground_ingest_forms
            .unwrap_or_else(|| canonical.accepted_foreground_ingest_forms().clone()),
        accepted_deployment_bootstrap_forms: overrides
            .accepted_deployment_bootstrap_forms
            .unwrap_or_else(|| canonical.accepted_deployment_bootstrap_forms().clone()),
        accepted_escrow_kem_and_delivery_forms: overrides
            .accepted_escrow_kem_and_delivery_forms
            .unwrap_or_else(|| canonical.accepted_escrow_kem_and_delivery_forms().clone()),
        accepted_registration_and_seeding_forms: overrides
            .accepted_registration_and_seeding_forms
            .unwrap_or_else(|| canonical.accepted_registration_and_seeding_forms().clone()),
        emitted_output_forms: overrides
            .emitted_output_forms
            .unwrap_or_else(|| canonical.emitted_output_forms().clone()),
        content_byte_limit_policy: overrides
            .content_byte_limit_policy
            .unwrap_or_else(|| canonical.content_byte_limit_policy()),
        max_verified_slice_bytes: overrides
            .max_verified_slice_bytes
            .unwrap_or_else(|| canonical.max_verified_slice_bytes()),
        max_frame_bytes: overrides
            .max_frame_bytes
            .unwrap_or_else(|| canonical.max_frame_bytes()),
        admitted_origins: overrides
            .admitted_origins
            .unwrap_or_else(|| canonical.admitted_origins().clone()),
        admitted_intent_actions: overrides
            .admitted_intent_actions
            .unwrap_or_else(|| canonical.admitted_intent_actions().clone()),
        cross_slot_relations: overrides
            .cross_slot_relations
            .unwrap_or_else(|| canonical.cross_slot_relations().clone()),
        output_inheritance: overrides
            .output_inheritance
            .unwrap_or_else(|| canonical.output_inheritance().clone()),
        inner_family_selections: overrides
            .inner_family_selections
            .unwrap_or_else(|| canonical.inner_family_selections().clone()),
        performs_irreversible_side_effect: overrides
            .performs_irreversible_side_effect
            .unwrap_or_else(|| canonical.performs_irreversible_side_effect()),
        phase_finality_modes: overrides
            .phase_finality_modes
            .unwrap_or_else(|| canonical.phase_finality_modes().clone()),
        crash_repetition_policy: overrides
            .crash_repetition_policy
            .unwrap_or_else(|| canonical.crash_repetition_policy()),
        can_raise_post_admission_refusal: overrides
            .can_raise_post_admission_refusal
            .unwrap_or_else(|| canonical.can_raise_post_admission_refusal()),
        refusal_can_follow_own_effect: overrides
            .refusal_can_follow_own_effect
            .unwrap_or_else(|| canonical.refusal_can_follow_own_effect()),
    }
}

/// Builds a real validated [`FirstFinderStageMemberDeclaration`] via [`FirstFinderStageMemberDeclaration::try_new`].
#[must_use]
pub fn build_first_finder_stage_member_declaration(
    overrides: FirstFinderStageMemberDeclarationOverrides,
) -> FirstFinderStageMemberDeclaration {
    FirstFinderStageMemberDeclaration::try_new(
        build_first_finder_stage_member_declaration_constructor_params(
            FirstFinderStageMemberDeclarationConstructorParamsOverrides {
                member: overrides.member,
                accepted_foreground_ingest_forms: overrides.accepted_foreground_ingest_forms,
                accepted_deployment_bootstrap_forms: overrides.accepted_deployment_bootstrap_forms,
                accepted_escrow_kem_and_delivery_forms: overrides
                    .accepted_escrow_kem_and_delivery_forms,
                accepted_registration_and_seeding_forms: overrides
                    .accepted_registration_and_seeding_forms,
                emitted_output_forms: overrides.emitted_output_forms,
                content_byte_limit_policy: overrides.content_byte_limit_policy,
                max_verified_slice_bytes: overrides.max_verified_slice_bytes,
                max_frame_bytes: overrides.max_frame_bytes,
                admitted_origins: overrides.admitted_origins,
                admitted_intent_actions: overrides.admitted_intent_actions,
                cross_slot_relations: overrides.cross_slot_relations,
                output_inheritance: overrides.output_inheritance,
                inner_family_selections: overrides.inner_family_selections,
                performs_irreversible_side_effect: overrides.performs_irreversible_side_effect,
                phase_finality_modes: overrides.phase_finality_modes,
                crash_repetition_policy: overrides.crash_repetition_policy,
                can_raise_post_admission_refusal: overrides.can_raise_post_admission_refusal,
                refusal_can_follow_own_effect: overrides.refusal_can_follow_own_effect,
            },
        ),
    )
    .expect("built FirstFinderStageMemberDeclarationConstructorParams satisfy member invariants")
}
