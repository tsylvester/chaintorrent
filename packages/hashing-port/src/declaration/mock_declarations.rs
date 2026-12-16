//! Reusable `test-support` builders for stage plan parameters, input and output envelopes, slot-inheritance rules,
//! and [`HashingMemberDeclaration`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MAX_VERIFIED_SLICE_BYTES, MerkleCodecKind, MerkleObjectRole,
    MerkleRootForm, PlaintextRootDisclosureMode, build_merkle_root_product,
};

use super::interface::{
    HashingByteInputRole, HashingCrossSlotRelation, HashingCustomizationMode, HashingDigestOutput,
    HashingDigestOutputForm, HashingDigestSourceForm, HashingDigestSourceInput,
    HashingFormInheritanceRule, HashingIdentifier, HashingInheritedProperty, HashingInput,
    HashingInputForm, HashingInputSlot, HashingMemberDeclaration,
    HashingMemberDeclarationConstructorParams, HashingOutput, HashingOutputForm,
    HashingSecurityTier, HashingStagePlanParams, HashingXofOutputEnvelope,
    HashingXofOutputEnvelopeForm, HashingXofOutputTarget, MAX_HASHING_DOMAIN_TAG_BYTES,
    MAX_HASHING_PUBLIC_INPUT_BYTES, MAX_HASHING_SECRET_INPUT_BYTES,
    MAX_HASHING_SECRET_XOF_OUTPUT_BYTES, MAX_HASHING_SINGLE_USE_INPUT_BYTES,
    MAX_HASHING_XOF_OUTPUT_BYTES,
};
use super::mock::{build_hashing_byte_input_form, build_hashing_byte_input_product};
use super::mock_outputs::{
    build_hashing_bytes64_digest_form, build_hashing_bytes64_digest_product,
    build_hashing_xof_output_form, build_hashing_xof_output_product,
};

/// Optional replacement override for [`build_hashing_xof_output_target`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HashingXofOutputTargetOverrides {
    /// Optional replacement [`HashingXofOutputTarget`].
    pub value: Option<HashingXofOutputTarget>,
}

/// Builds a valid [`HashingXofOutputTarget`] defaulting to `PublicBytes { output_byte_length: 64 }`.
pub fn build_hashing_xof_output_target(
    overrides: HashingXofOutputTargetOverrides,
) -> HashingXofOutputTarget {
    overrides
        .value
        .unwrap_or(HashingXofOutputTarget::PublicBytes {
            output_byte_length: 64,
        })
}

/// Optional replacement override for [`build_hashing_stage_plan_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HashingStagePlanParamsOverrides {
    /// Optional replacement [`HashingStagePlanParams`].
    pub value: Option<HashingStagePlanParams>,
}

/// Builds a valid [`HashingStagePlanParams`] defaulting to `CommitMerkle` (`PlaintextPublic`, `emit_outboard: true`).
pub fn build_hashing_stage_plan_params(
    overrides: HashingStagePlanParamsOverrides,
) -> HashingStagePlanParams {
    overrides
        .value
        .unwrap_or(HashingStagePlanParams::CommitMerkle {
            target_root_form: MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            emit_outboard: true,
        })
}

/// Optional replacement override for [`build_hashing_digest_source_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HashingDigestSourceFormOverrides {
    /// Optional replacement [`HashingDigestSourceForm`].
    pub value: Option<HashingDigestSourceForm>,
}

/// Builds a valid [`HashingDigestSourceForm`] defaulting to `PublicBytes`.
pub fn build_hashing_digest_source_form(
    overrides: HashingDigestSourceFormOverrides,
) -> HashingDigestSourceForm {
    overrides.value.unwrap_or_else(|| {
        HashingDigestSourceForm::PublicBytes(build_hashing_byte_input_form(Default::default()))
    })
}

/// Optional replacement override for [`build_hashing_digest_source_input`].
#[derive(Debug, Default)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct HashingDigestSourceInputOverrides {
    /// Optional replacement [`HashingDigestSourceInput`].
    pub value: Option<HashingDigestSourceInput>,
}

/// Builds a valid [`HashingDigestSourceInput`] defaulting to `PublicBytes`.
pub fn build_hashing_digest_source_input(
    overrides: HashingDigestSourceInputOverrides,
) -> HashingDigestSourceInput {
    overrides.value.unwrap_or_else(|| {
        HashingDigestSourceInput::PublicBytes(build_hashing_byte_input_product(Default::default()))
    })
}

/// Optional replacement override for [`build_hashing_input_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HashingInputFormOverrides {
    /// Optional replacement [`HashingInputForm`].
    pub value: Option<HashingInputForm>,
}

/// Builds a valid [`HashingInputForm`] defaulting to `CommitMerkle`.
pub fn build_hashing_input_form(overrides: HashingInputFormOverrides) -> HashingInputForm {
    overrides
        .value
        .unwrap_or_else(|| HashingInputForm::CommitMerkle {
            payload_bytes: build_hashing_byte_input_form(Default::default()),
            verification_secret: None,
        })
}

/// Optional replacement override for [`build_hashing_input`].
#[derive(Debug, Default)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct HashingInputOverrides {
    /// Optional replacement [`HashingInput`].
    pub value: Option<HashingInput>,
}

/// Builds a valid [`HashingInput`] defaulting to `CommitMerkle`.
pub fn build_hashing_input(overrides: HashingInputOverrides) -> HashingInput {
    overrides
        .value
        .unwrap_or_else(|| HashingInput::CommitMerkle {
            payload_bytes: build_hashing_byte_input_product(Default::default()),
            verification_secret: None,
        })
}

/// Optional replacement override for [`build_hashing_digest_output_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HashingDigestOutputFormOverrides {
    /// Optional replacement [`HashingDigestOutputForm`].
    pub value: Option<HashingDigestOutputForm>,
}

/// Builds a valid [`HashingDigestOutputForm`] defaulting to `PublicDigest`.
pub fn build_hashing_digest_output_form(
    overrides: HashingDigestOutputFormOverrides,
) -> HashingDigestOutputForm {
    overrides.value.unwrap_or_else(|| {
        HashingDigestOutputForm::PublicDigest(build_hashing_bytes64_digest_form(Default::default()))
    })
}

/// Optional replacement override for [`build_hashing_digest_output`].
#[derive(Clone, Debug, Default)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct HashingDigestOutputOverrides {
    /// Optional replacement [`HashingDigestOutput`].
    pub value: Option<HashingDigestOutput>,
}

/// Builds a valid [`HashingDigestOutput`] defaulting to `PublicDigest`.
pub fn build_hashing_digest_output(overrides: HashingDigestOutputOverrides) -> HashingDigestOutput {
    overrides.value.unwrap_or_else(|| {
        HashingDigestOutput::PublicDigest(build_hashing_bytes64_digest_product(Default::default()))
    })
}

/// Optional replacement override for [`build_hashing_xof_output_envelope_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HashingXofOutputEnvelopeFormOverrides {
    /// Optional replacement [`HashingXofOutputEnvelopeForm`].
    pub value: Option<HashingXofOutputEnvelopeForm>,
}

/// Builds a valid [`HashingXofOutputEnvelopeForm`] defaulting to `PublicStream`.
pub fn build_hashing_xof_output_envelope_form(
    overrides: HashingXofOutputEnvelopeFormOverrides,
) -> HashingXofOutputEnvelopeForm {
    overrides.value.unwrap_or_else(|| {
        HashingXofOutputEnvelopeForm::PublicStream(
            build_hashing_xof_output_form(Default::default()),
        )
    })
}

/// Optional replacement override for [`build_hashing_xof_output_envelope`].
#[derive(Clone, Debug, Default)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct HashingXofOutputEnvelopeOverrides {
    /// Optional replacement [`HashingXofOutputEnvelope`].
    pub value: Option<HashingXofOutputEnvelope>,
}

/// Builds a valid [`HashingXofOutputEnvelope`] defaulting to `PublicStream`.
pub fn build_hashing_xof_output_envelope(
    overrides: HashingXofOutputEnvelopeOverrides,
) -> HashingXofOutputEnvelope {
    overrides.value.unwrap_or_else(|| {
        HashingXofOutputEnvelope::PublicStream(build_hashing_xof_output_product(Default::default()))
    })
}

/// Optional field overrides for [`build_hashing_form_inheritance_rule`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HashingFormInheritanceRuleOverrides {
    /// Optional replacement [`HashingInheritedProperty`].
    pub property: Option<HashingInheritedProperty>,
    /// Optional replacement [`HashingInputSlot`].
    pub source_slot: Option<HashingInputSlot>,
}

/// Builds a valid [`HashingFormInheritanceRule`] with documented defaults.
pub fn build_hashing_form_inheritance_rule(
    overrides: HashingFormInheritanceRuleOverrides,
) -> HashingFormInheritanceRule {
    HashingFormInheritanceRule {
        property: overrides
            .property
            .unwrap_or(HashingInheritedProperty::CommitmentScheme),
        source_slot: overrides
            .source_slot
            .unwrap_or(HashingInputSlot::ExpectedRoot),
    }
}

/// Optional replacement override for [`build_hashing_output_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HashingOutputFormOverrides {
    /// Optional replacement [`HashingOutputForm`].
    pub value: Option<HashingOutputForm>,
}

/// Builds a valid [`HashingOutputForm`] defaulting to `CommitMerkle` (`PlaintextPublic`, `outboard: None`).
pub fn build_hashing_output_form(overrides: HashingOutputFormOverrides) -> HashingOutputForm {
    overrides.value.unwrap_or(HashingOutputForm::CommitMerkle {
        root: MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        outboard: None,
    })
}

/// Optional replacement override for [`build_hashing_output`].
#[derive(Clone, Debug, Default)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct HashingOutputOverrides {
    /// Optional replacement [`HashingOutput`].
    pub value: Option<HashingOutput>,
}

/// Builds a valid [`HashingOutput`] defaulting to `CommitMerkle`.
pub fn build_hashing_output(overrides: HashingOutputOverrides) -> HashingOutput {
    overrides
        .value
        .unwrap_or_else(|| HashingOutput::CommitMerkle {
            root: build_merkle_root_product(Default::default()),
            outboard: None,
        })
}

/// Optional field overrides for [`build_hashing_member_declaration_constructor_params`] and
/// [`build_hashing_member_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HashingMemberDeclarationConstructorParamsOverrides {
    /// Optional replacement [`HashingIdentifier`].
    pub identifier: Option<HashingIdentifier>,
    /// Optional replacement [`CommitmentSchemeId`].
    pub commitment_scheme_id: Option<CommitmentSchemeId>,
    /// Optional replacement [`HashingSecurityTier`].
    pub security_tier: Option<HashingSecurityTier>,
    /// Optional replacement `accepted_object_roles`.
    pub accepted_object_roles: Option<BTreeSet<MerkleObjectRole>>,
    /// Optional replacement `accepted_disclosure_modes`.
    pub accepted_disclosure_modes: Option<BTreeSet<PlaintextRootDisclosureMode>>,
    /// Optional replacement `accepted_codec_kinds`.
    pub accepted_codec_kinds: Option<BTreeSet<MerkleCodecKind>>,
    /// Optional replacement `accepted_byte_input_roles`.
    pub accepted_byte_input_roles: Option<BTreeSet<HashingByteInputRole>>,
    /// Optional replacement `accepted_customization_modes`.
    pub accepted_customization_modes: Option<BTreeSet<HashingCustomizationMode>>,
    /// Optional replacement `cross_slot_relations`.
    pub cross_slot_relations: Option<BTreeSet<HashingCrossSlotRelation>>,
    /// Optional replacement `max_public_input_bytes`.
    pub max_public_input_bytes: Option<usize>,
    /// Optional replacement `max_secret_input_bytes`.
    pub max_secret_input_bytes: Option<usize>,
    /// Optional replacement `max_single_use_input_bytes`.
    pub max_single_use_input_bytes: Option<usize>,
    /// Optional replacement `max_verified_slice_bytes`.
    pub max_verified_slice_bytes: Option<usize>,
    /// Optional replacement `max_domain_tag_bytes`.
    pub max_domain_tag_bytes: Option<usize>,
    /// Optional replacement `max_xof_output_bytes`.
    pub max_xof_output_bytes: Option<usize>,
    /// Optional replacement `max_secret_xof_output_bytes`.
    pub max_secret_xof_output_bytes: Option<usize>,
}

/// Builds a valid [`HashingMemberDeclarationConstructorParams`] with Option C1 scheme-aware defaults.
pub fn build_hashing_member_declaration_constructor_params(
    overrides: HashingMemberDeclarationConstructorParamsOverrides,
) -> HashingMemberDeclarationConstructorParams {
    let commitment_scheme_id = overrides
        .commitment_scheme_id
        .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1);
    let identifier = overrides.identifier.unwrap_or(match commitment_scheme_id {
        CommitmentSchemeId::CtMerkle512_4kV1 => HashingIdentifier::CtMerkle,
        CommitmentSchemeId::Blake3Bao1k => HashingIdentifier::Blake3Bao,
    });
    let security_tier = overrides
        .security_tier
        .unwrap_or(match commitment_scheme_id {
            CommitmentSchemeId::CtMerkle512_4kV1 => HashingSecurityTier::PostQuantumCategory5,
            CommitmentSchemeId::Blake3Bao1k => HashingSecurityTier::Classical128,
        });
    let accepted_object_roles =
        overrides
            .accepted_object_roles
            .unwrap_or_else(|| match commitment_scheme_id {
                CommitmentSchemeId::CtMerkle512_4kV1 => BTreeSet::from(MerkleObjectRole::ALL),
                CommitmentSchemeId::Blake3Bao1k => BTreeSet::from([
                    MerkleObjectRole::Plaintext,
                    MerkleObjectRole::Ciphertext,
                    MerkleObjectRole::Sidecar,
                ]),
            });
    let accepted_disclosure_modes =
        overrides
            .accepted_disclosure_modes
            .unwrap_or_else(|| match commitment_scheme_id {
                CommitmentSchemeId::CtMerkle512_4kV1 => {
                    BTreeSet::from(PlaintextRootDisclosureMode::ALL)
                }
                CommitmentSchemeId::Blake3Bao1k => BTreeSet::from([
                    PlaintextRootDisclosureMode::Keyed,
                    PlaintextRootDisclosureMode::Absent,
                ]),
            });
    let accepted_codec_kinds = overrides
        .accepted_codec_kinds
        .unwrap_or_else(|| BTreeSet::from(MerkleCodecKind::ALL));
    let accepted_byte_input_roles = overrides
        .accepted_byte_input_roles
        .unwrap_or_else(|| BTreeSet::from(HashingByteInputRole::ALL));
    let accepted_customization_modes = overrides
        .accepted_customization_modes
        .unwrap_or_else(|| BTreeSet::from(HashingCustomizationMode::ALL));
    let cross_slot_relations = overrides
        .cross_slot_relations
        .unwrap_or_else(|| BTreeSet::from(HashingCrossSlotRelation::ALL));

    HashingMemberDeclarationConstructorParams {
        identifier,
        commitment_scheme_id,
        security_tier,
        accepted_object_roles,
        accepted_disclosure_modes,
        accepted_codec_kinds,
        accepted_byte_input_roles,
        accepted_customization_modes,
        cross_slot_relations,
        max_public_input_bytes: overrides
            .max_public_input_bytes
            .unwrap_or(MAX_HASHING_PUBLIC_INPUT_BYTES),
        max_secret_input_bytes: overrides
            .max_secret_input_bytes
            .unwrap_or(MAX_HASHING_SECRET_INPUT_BYTES),
        max_single_use_input_bytes: overrides
            .max_single_use_input_bytes
            .unwrap_or(MAX_HASHING_SINGLE_USE_INPUT_BYTES),
        max_verified_slice_bytes: overrides
            .max_verified_slice_bytes
            .unwrap_or(MAX_VERIFIED_SLICE_BYTES),
        max_domain_tag_bytes: overrides
            .max_domain_tag_bytes
            .unwrap_or(MAX_HASHING_DOMAIN_TAG_BYTES),
        max_xof_output_bytes: overrides
            .max_xof_output_bytes
            .unwrap_or(MAX_HASHING_XOF_OUTPUT_BYTES),
        max_secret_xof_output_bytes: overrides
            .max_secret_xof_output_bytes
            .unwrap_or(MAX_HASHING_SECRET_XOF_OUTPUT_BYTES),
    }
}

/// Builds a valid real [`HashingMemberDeclaration`] via [`HashingMemberDeclaration::try_new`].
pub fn build_hashing_member_declaration(
    overrides: HashingMemberDeclarationConstructorParamsOverrides,
) -> HashingMemberDeclaration {
    HashingMemberDeclaration::try_new(build_hashing_member_declaration_constructor_params(
        overrides,
    ))
    .expect("built HashingMemberDeclarationConstructorParams satisfy Option C1 and set bounds")
}
