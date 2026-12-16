//! Reusable `test-support` builders for [`super`] owned value objects, slot records, plan parameters, and member declarations.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;

use super::interface::{
    BoundedStreamWidth, BoundedStreamWidthConstructorParams, CustomDomainLabel,
    CustomDomainLabelConstructorParams, KDF_OUTPUT_512_BYTES, KdfContextFormDescriptor,
    KdfContextKind, KdfCrashRepetition, KdfCrossSlotRelation, KdfCustomizationPolicy,
    KdfDomainProfile, KdfFinalityDeclaration, KdfIdentifier, KdfInheritedSlotProperty,
    KdfInputSlot, KdfKeyInputFormDescriptor, KdfKeyInputKind, KdfMemberDeclaration,
    KdfMemberDeclarationConstructorParams, KdfOperationMode, KdfOutputFormDescriptor,
    KdfOutputSlotInheritance, KdfOutputWidthDescriptor, KdfPlanParams,
    KdfPlanParamsConstructorParams, KdfSlotForms,
};

const DEFAULT_CUSTOM_DOMAIN_LABEL: &str = "app.custom-derivation.v1";
const DEFAULT_BOUNDED_STREAM_BYTES: usize = 128;

/// Optional field overrides for [`build_custom_domain_label_constructor_params`] and [`build_custom_domain_label`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustomDomainLabelConstructorParamsOverrides {
    /// Optional replacement custom domain customization label string.
    pub label: Option<String>,
}

/// Builds a valid [`CustomDomainLabelConstructorParams`] instance with documented non-reserved printable ASCII defaults.
pub fn build_custom_domain_label_constructor_params(
    overrides: CustomDomainLabelConstructorParamsOverrides,
) -> CustomDomainLabelConstructorParams {
    CustomDomainLabelConstructorParams {
        label: overrides
            .label
            .unwrap_or_else(|| DEFAULT_CUSTOM_DOMAIN_LABEL.to_owned()),
    }
}

/// Builds a valid [`CustomDomainLabel`] instance from [`build_custom_domain_label_constructor_params`].
pub fn build_custom_domain_label(
    overrides: CustomDomainLabelConstructorParamsOverrides,
) -> CustomDomainLabel {
    CustomDomainLabel::try_new(build_custom_domain_label_constructor_params(overrides)).expect(
        "default or caller-supplied valid CustomDomainLabelConstructorParams satisfy label bounds",
    )
}

/// Optional field overrides for [`build_bounded_stream_width_constructor_params`] and [`build_bounded_stream_width`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedStreamWidthConstructorParamsOverrides {
    /// Optional replacement output width in bytes.
    pub byte_length: Option<usize>,
}

/// Builds a valid [`BoundedStreamWidthConstructorParams`] instance defaulting to `128` bytes.
pub fn build_bounded_stream_width_constructor_params(
    overrides: BoundedStreamWidthConstructorParamsOverrides,
) -> BoundedStreamWidthConstructorParams {
    BoundedStreamWidthConstructorParams {
        byte_length: overrides
            .byte_length
            .unwrap_or(DEFAULT_BOUNDED_STREAM_BYTES),
    }
}

/// Builds a valid [`BoundedStreamWidth`] instance from [`build_bounded_stream_width_constructor_params`].
pub fn build_bounded_stream_width(
    overrides: BoundedStreamWidthConstructorParamsOverrides,
) -> BoundedStreamWidth {
    BoundedStreamWidth::try_new(build_bounded_stream_width_constructor_params(overrides)).expect(
        "default or caller-supplied valid BoundedStreamWidthConstructorParams satisfy width bounds",
    )
}

/// Optional field overrides for [`build_kdf_output_slot_inheritance`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KdfOutputSlotInheritanceOverrides {
    /// Optional replacement [`KdfInputSlot`] source slot.
    pub source_slot: Option<KdfInputSlot>,
    /// Optional replacement [`KdfInheritedSlotProperty`] inherited property.
    pub property: Option<KdfInheritedSlotProperty>,
}

/// Builds a valid [`KdfOutputSlotInheritance`] instance with documented defaults.
pub fn build_kdf_output_slot_inheritance(
    overrides: KdfOutputSlotInheritanceOverrides,
) -> KdfOutputSlotInheritance {
    KdfOutputSlotInheritance {
        source_slot: overrides
            .source_slot
            .unwrap_or(KdfInputSlot::DerivationContext),
        property: overrides
            .property
            .unwrap_or(KdfInheritedSlotProperty::PieceGroupCounterLayoutAndIdentity),
    }
}

/// Optional field overrides for [`build_kdf_slot_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KdfSlotFormsOverrides {
    /// Optional replacement primary-key slot form descriptor.
    pub primary_key: Option<KdfKeyInputFormDescriptor>,
    /// Optional replacement nullable secondary-key slot form descriptor.
    pub secondary_key: Option<Option<KdfKeyInputFormDescriptor>>,
    /// Optional replacement derivation-context slot form descriptor.
    pub derivation_context: Option<KdfContextFormDescriptor>,
}

/// Builds a valid [`KdfSlotForms`] instance defaulting to single-key `512`-bit publisher seed derivation over a bounded public transcript.
pub fn build_kdf_slot_forms(overrides: KdfSlotFormsOverrides) -> KdfSlotForms {
    KdfSlotForms {
        primary_key: overrides
            .primary_key
            .unwrap_or(KdfKeyInputFormDescriptor::MultiUseSecret {
                secret_form: SecretFormDescriptor::PublisherDerivationSeed {
                    declared_byte_length: KDF_OUTPUT_512_BYTES,
                },
            }),
        secondary_key: overrides.secondary_key.unwrap_or(None),
        derivation_context: overrides
            .derivation_context
            .unwrap_or(KdfContextFormDescriptor::BoundedPublicTranscript),
    }
}

/// Optional field overrides for [`build_kdf_plan_params_constructor_params`] and [`build_kdf_plan_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KdfPlanParamsConstructorParamsOverrides {
    /// Optional replacement [`KdfOperationMode`].
    pub operation_mode: Option<KdfOperationMode>,
    /// Optional replacement [`KdfDomainProfile`].
    pub domain_profile: Option<KdfDomainProfile>,
    /// Optional replacement [`KdfCustomizationPolicy`].
    pub customization_policy: Option<KdfCustomizationPolicy>,
    /// Optional replacement [`KdfOutputWidthDescriptor`].
    pub output_width: Option<KdfOutputWidthDescriptor>,
    /// Optional replacement [`KdfOutputFormDescriptor`].
    pub target_output_form: Option<KdfOutputFormDescriptor>,
}

/// Builds a valid [`KdfPlanParamsConstructorParams`] instance defaulting to `PublisherRoot` `512`-bit single-key seed derivation.
pub fn build_kdf_plan_params_constructor_params(
    overrides: KdfPlanParamsConstructorParamsOverrides,
) -> KdfPlanParamsConstructorParams {
    KdfPlanParamsConstructorParams {
        operation_mode: overrides
            .operation_mode
            .unwrap_or(KdfOperationMode::DomainSeparatedDerivation),
        domain_profile: overrides
            .domain_profile
            .unwrap_or(KdfDomainProfile::PublisherRoot),
        customization_policy: overrides
            .customization_policy
            .unwrap_or(KdfCustomizationPolicy::ProtocolDefault),
        output_width: overrides
            .output_width
            .unwrap_or(KdfOutputWidthDescriptor::Bits512),
        target_output_form: overrides.target_output_form.unwrap_or(
            KdfOutputFormDescriptor::MultiUseSecret {
                secret_form: SecretFormDescriptor::PublisherDerivationSeed {
                    declared_byte_length: KDF_OUTPUT_512_BYTES,
                },
            },
        ),
    }
}

/// Builds a valid [`KdfPlanParams`] instance from [`build_kdf_plan_params_constructor_params`].
pub fn build_kdf_plan_params(overrides: KdfPlanParamsConstructorParamsOverrides) -> KdfPlanParams {
    KdfPlanParams::try_new(build_kdf_plan_params_constructor_params(overrides))
        .expect("default or caller-supplied valid KdfPlanParamsConstructorParams satisfy plan-parameter alignment")
}

/// Optional field overrides for [`build_kdf_member_declaration_constructor_params`] and [`build_kdf_member_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KdfMemberDeclarationConstructorParamsOverrides {
    /// Optional replacement [`KdfIdentifier`] member (defaults to [`KdfIdentifier::Kmac256`]).
    pub member: Option<KdfIdentifier>,
    /// Optional replacement accepted operation modes set.
    pub accepted_operation_modes: Option<BTreeSet<KdfOperationMode>>,
    /// Optional replacement accepted domain profiles set.
    pub accepted_domain_profiles: Option<BTreeSet<KdfDomainProfile>>,
    /// Optional replacement accepted primary-key kinds set.
    pub accepted_primary_key_kinds: Option<BTreeSet<KdfKeyInputKind>>,
    /// Optional replacement accepted secondary-key kinds set.
    pub accepted_secondary_key_kinds: Option<BTreeSet<KdfKeyInputKind>>,
    /// Optional replacement accepted derivation-context kinds set.
    pub accepted_context_kinds: Option<BTreeSet<KdfContextKind>>,
    /// Optional replacement required cross-slot relations set.
    pub required_cross_slot_relations: Option<BTreeSet<KdfCrossSlotRelation>>,
    /// Optional replacement minimum key byte bound.
    pub min_key_bytes: Option<usize>,
    /// Optional replacement maximum key byte bound.
    pub max_key_bytes: Option<usize>,
    /// Optional replacement minimum customization byte bound.
    pub min_customization_bytes: Option<usize>,
    /// Optional replacement maximum customization byte bound.
    pub max_customization_bytes: Option<usize>,
    /// Optional replacement maximum context byte bound.
    pub max_context_bytes: Option<usize>,
    /// Optional replacement minimum output byte bound.
    pub min_output_bytes: Option<usize>,
    /// Optional replacement maximum output byte bound.
    pub max_output_bytes: Option<usize>,
    /// Optional replacement finality declaration.
    pub finality: Option<KdfFinalityDeclaration>,
    /// Optional replacement crash-repetition behavior.
    pub crash_repetition: Option<KdfCrashRepetition>,
    /// Optional replacement `can_raise_post_admission_refusal` flag.
    pub can_raise_post_admission_refusal: Option<bool>,
    /// Optional replacement `post_effect_refusal_possible` flag.
    pub post_effect_refusal_possible: Option<bool>,
}

/// Builds a valid [`KdfMemberDeclarationConstructorParams`] instance seeded from `member.declaration_params()`.
pub fn build_kdf_member_declaration_constructor_params(
    overrides: KdfMemberDeclarationConstructorParamsOverrides,
) -> KdfMemberDeclarationConstructorParams {
    let member = overrides.member.unwrap_or(KdfIdentifier::Kmac256);
    let base = member.declaration_params();
    KdfMemberDeclarationConstructorParams {
        member,
        accepted_operation_modes: overrides
            .accepted_operation_modes
            .unwrap_or(base.accepted_operation_modes),
        accepted_domain_profiles: overrides
            .accepted_domain_profiles
            .unwrap_or(base.accepted_domain_profiles),
        accepted_primary_key_kinds: overrides
            .accepted_primary_key_kinds
            .unwrap_or(base.accepted_primary_key_kinds),
        accepted_secondary_key_kinds: overrides
            .accepted_secondary_key_kinds
            .unwrap_or(base.accepted_secondary_key_kinds),
        accepted_context_kinds: overrides
            .accepted_context_kinds
            .unwrap_or(base.accepted_context_kinds),
        required_cross_slot_relations: overrides
            .required_cross_slot_relations
            .unwrap_or(base.required_cross_slot_relations),
        min_key_bytes: overrides.min_key_bytes.unwrap_or(base.min_key_bytes),
        max_key_bytes: overrides.max_key_bytes.unwrap_or(base.max_key_bytes),
        min_customization_bytes: overrides
            .min_customization_bytes
            .unwrap_or(base.min_customization_bytes),
        max_customization_bytes: overrides
            .max_customization_bytes
            .unwrap_or(base.max_customization_bytes),
        max_context_bytes: overrides
            .max_context_bytes
            .unwrap_or(base.max_context_bytes),
        min_output_bytes: overrides.min_output_bytes.unwrap_or(base.min_output_bytes),
        max_output_bytes: overrides.max_output_bytes.unwrap_or(base.max_output_bytes),
        finality: overrides.finality.unwrap_or(base.finality),
        crash_repetition: overrides.crash_repetition.unwrap_or(base.crash_repetition),
        can_raise_post_admission_refusal: overrides
            .can_raise_post_admission_refusal
            .unwrap_or(base.can_raise_post_admission_refusal),
        post_effect_refusal_possible: overrides
            .post_effect_refusal_possible
            .unwrap_or(base.post_effect_refusal_possible),
    }
}

/// Builds a valid [`KdfMemberDeclaration`] instance from [`build_kdf_member_declaration_constructor_params`].
pub fn build_kdf_member_declaration(
    overrides: KdfMemberDeclarationConstructorParamsOverrides,
) -> KdfMemberDeclaration {
    KdfMemberDeclaration::try_new(build_kdf_member_declaration_constructor_params(overrides))
        .expect("default or caller-supplied valid KdfMemberDeclarationConstructorParams satisfy declaration invariants")
}
