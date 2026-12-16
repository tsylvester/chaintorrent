//! Static [`HashingMemberDeclaration`] Option C1, non-empty `BTreeSet`, and capacity-bound admission and read-only
//! accessors for [`super`].

use std::collections::BTreeSet;

use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MAX_VERIFIED_SLICE_BYTES, MerkleCodecKind, MerkleObjectRole,
    PlaintextRootDisclosureMode,
};

use super::interface::{
    HashingBoundedField, HashingByteInputRole, HashingCrashRepetition, HashingCrossSlotRelation,
    HashingCustomizationMode, HashingDeclarationError, HashingDeclarationSetField,
    HashingEffectProfile, HashingIdentifier, HashingInnerSelection, HashingMemberDeclaration,
    HashingMemberDeclarationConstructorParams, HashingMemberDeclarationTryNewReturn,
    HashingPostAdmissionRefusalBehavior, HashingSecurityTier, MAX_HASHING_DOMAIN_TAG_BYTES,
    MAX_HASHING_PUBLIC_INPUT_BYTES, MAX_HASHING_SECRET_INPUT_BYTES,
    MAX_HASHING_SECRET_XOF_OUTPUT_BYTES, MAX_HASHING_SINGLE_USE_INPUT_BYTES,
    MAX_HASHING_XOF_OUTPUT_BYTES,
};

impl HashingMemberDeclaration {
    /// Enforces Option C1 scheme exclusions, non-empty capability `BTreeSet`s, and non-zero capacity ceilings,
    /// constructing a validated static [`HashingMemberDeclaration`].
    pub fn try_new(
        params: HashingMemberDeclarationConstructorParams,
    ) -> HashingMemberDeclarationTryNewReturn {
        if params.commitment_scheme_id != CommitmentSchemeId::CtMerkle512_4kV1
            && (params
                .accepted_disclosure_modes
                .contains(&PlaintextRootDisclosureMode::Public)
                || params
                    .accepted_object_roles
                    .contains(&MerkleObjectRole::ClaimSet))
        {
            return Err(
                HashingDeclarationError::PublicOrClaimSetRequiresCtMerkle512 {
                    actual_scheme_id: params.commitment_scheme_id,
                },
            );
        }

        if params.accepted_object_roles.is_empty() {
            return Err(HashingDeclarationError::EmptyMemberDeclarationSet {
                field: HashingDeclarationSetField::ObjectRoles,
            });
        }
        if params.accepted_disclosure_modes.is_empty() {
            return Err(HashingDeclarationError::EmptyMemberDeclarationSet {
                field: HashingDeclarationSetField::DisclosureModes,
            });
        }
        if params.accepted_codec_kinds.is_empty() {
            return Err(HashingDeclarationError::EmptyMemberDeclarationSet {
                field: HashingDeclarationSetField::CodecKinds,
            });
        }
        if params.accepted_byte_input_roles.is_empty() {
            return Err(HashingDeclarationError::EmptyMemberDeclarationSet {
                field: HashingDeclarationSetField::ByteInputRoles,
            });
        }
        if params.accepted_customization_modes.is_empty() {
            return Err(HashingDeclarationError::EmptyMemberDeclarationSet {
                field: HashingDeclarationSetField::CustomizationModes,
            });
        }
        if params.cross_slot_relations.is_empty() {
            return Err(HashingDeclarationError::EmptyMemberDeclarationSet {
                field: HashingDeclarationSetField::CrossSlotRelations,
            });
        }

        for (field, actual_bytes, max_bytes) in [
            (
                HashingBoundedField::MaxPublicInputBytes,
                params.max_public_input_bytes,
                MAX_HASHING_PUBLIC_INPUT_BYTES,
            ),
            (
                HashingBoundedField::MaxSecretInputBytes,
                params.max_secret_input_bytes,
                MAX_HASHING_SECRET_INPUT_BYTES,
            ),
            (
                HashingBoundedField::MaxSingleUseInputBytes,
                params.max_single_use_input_bytes,
                MAX_HASHING_SINGLE_USE_INPUT_BYTES,
            ),
            (
                HashingBoundedField::MaxVerifiedSliceBytes,
                params.max_verified_slice_bytes,
                MAX_VERIFIED_SLICE_BYTES,
            ),
            (
                HashingBoundedField::MaxDomainTagBytes,
                params.max_domain_tag_bytes,
                MAX_HASHING_DOMAIN_TAG_BYTES,
            ),
            (
                HashingBoundedField::MaxXofOutputBytes,
                params.max_xof_output_bytes,
                MAX_HASHING_XOF_OUTPUT_BYTES,
            ),
            (
                HashingBoundedField::MaxSecretXofOutputBytes,
                params.max_secret_xof_output_bytes,
                MAX_HASHING_SECRET_XOF_OUTPUT_BYTES,
            ),
        ] {
            if actual_bytes == 0 || actual_bytes > max_bytes {
                return Err(HashingDeclarationError::FormBoundOutOfRange {
                    field,
                    min_bytes: 1,
                    max_bytes,
                    actual_bytes,
                });
            }
        }

        Ok(Self {
            identifier: params.identifier,
            commitment_scheme_id: params.commitment_scheme_id,
            security_tier: params.security_tier,
            accepted_object_roles: params.accepted_object_roles,
            accepted_disclosure_modes: params.accepted_disclosure_modes,
            accepted_codec_kinds: params.accepted_codec_kinds,
            accepted_byte_input_roles: params.accepted_byte_input_roles,
            accepted_customization_modes: params.accepted_customization_modes,
            cross_slot_relations: params.cross_slot_relations,
            max_public_input_bytes: params.max_public_input_bytes,
            max_secret_input_bytes: params.max_secret_input_bytes,
            max_single_use_input_bytes: params.max_single_use_input_bytes,
            max_verified_slice_bytes: params.max_verified_slice_bytes,
            max_domain_tag_bytes: params.max_domain_tag_bytes,
            max_xof_output_bytes: params.max_xof_output_bytes,
            max_secret_xof_output_bytes: params.max_secret_xof_output_bytes,
            inner_selections: BTreeSet::new(),
            effect_profile: HashingEffectProfile::PureInProcessDeterministic,
            crash_repetition: HashingCrashRepetition::SafeDeterministicReplay,
            post_admission_refusal_behavior:
                HashingPostAdmissionRefusalBehavior::CanRaisePreEffectValueRefusalOnly,
        })
    }

    /// Returns the declared [`HashingIdentifier`].
    #[must_use]
    pub const fn identifier(&self) -> HashingIdentifier {
        self.identifier
    }

    /// Returns the declared [`CommitmentSchemeId`].
    #[must_use]
    pub const fn commitment_scheme_id(&self) -> CommitmentSchemeId {
        self.commitment_scheme_id
    }

    /// Returns the declared [`HashingSecurityTier`].
    #[must_use]
    pub const fn security_tier(&self) -> HashingSecurityTier {
        self.security_tier
    }

    /// Borrows the non-empty ordered set of accepted [`MerkleObjectRole`] variants.
    #[must_use]
    pub const fn accepted_object_roles(&self) -> &BTreeSet<MerkleObjectRole> {
        &self.accepted_object_roles
    }

    /// Borrows the non-empty ordered set of accepted [`PlaintextRootDisclosureMode`] variants.
    #[must_use]
    pub const fn accepted_disclosure_modes(&self) -> &BTreeSet<PlaintextRootDisclosureMode> {
        &self.accepted_disclosure_modes
    }

    /// Borrows the non-empty ordered set of accepted [`MerkleCodecKind`] variants.
    #[must_use]
    pub const fn accepted_codec_kinds(&self) -> &BTreeSet<MerkleCodecKind> {
        &self.accepted_codec_kinds
    }

    /// Borrows the non-empty ordered set of accepted [`HashingByteInputRole`] variants.
    #[must_use]
    pub const fn accepted_byte_input_roles(&self) -> &BTreeSet<HashingByteInputRole> {
        &self.accepted_byte_input_roles
    }

    /// Borrows the non-empty ordered set of accepted [`HashingCustomizationMode`] variants.
    #[must_use]
    pub const fn accepted_customization_modes(&self) -> &BTreeSet<HashingCustomizationMode> {
        &self.accepted_customization_modes
    }

    /// Borrows the non-empty ordered set of enforced [`HashingCrossSlotRelation`] rules.
    #[must_use]
    pub const fn cross_slot_relations(&self) -> &BTreeSet<HashingCrossSlotRelation> {
        &self.cross_slot_relations
    }

    /// Returns the declared public byte-input ceiling (`1..=MAX_HASHING_PUBLIC_INPUT_BYTES`).
    #[must_use]
    pub const fn max_public_input_bytes(&self) -> usize {
        self.max_public_input_bytes
    }

    /// Returns the declared secret byte-input ceiling (`1..=MAX_HASHING_SECRET_INPUT_BYTES`).
    #[must_use]
    pub const fn max_secret_input_bytes(&self) -> usize {
        self.max_secret_input_bytes
    }

    /// Returns the declared single-use byte-input ceiling (`1..=MAX_HASHING_SINGLE_USE_INPUT_BYTES`).
    #[must_use]
    pub const fn max_single_use_input_bytes(&self) -> usize {
        self.max_single_use_input_bytes
    }

    /// Returns the declared verified-slice byte ceiling (`1..=MAX_VERIFIED_SLICE_BYTES`).
    #[must_use]
    pub const fn max_verified_slice_bytes(&self) -> usize {
        self.max_verified_slice_bytes
    }

    /// Returns the declared domain-separation tag byte ceiling (`1..=MAX_HASHING_DOMAIN_TAG_BYTES`).
    #[must_use]
    pub const fn max_domain_tag_bytes(&self) -> usize {
        self.max_domain_tag_bytes
    }

    /// Returns the declared public XOF output byte ceiling (`1..=MAX_HASHING_XOF_OUTPUT_BYTES`).
    #[must_use]
    pub const fn max_xof_output_bytes(&self) -> usize {
        self.max_xof_output_bytes
    }

    /// Returns the declared secret XOF output byte ceiling (`1..=MAX_HASHING_SECRET_XOF_OUTPUT_BYTES`).
    #[must_use]
    pub const fn max_secret_xof_output_bytes(&self) -> usize {
        self.max_secret_xof_output_bytes
    }

    /// Borrows the empty [`HashingInnerSelection`] set proving zero inner family calls.
    #[must_use]
    pub const fn inner_selections(&self) -> &BTreeSet<HashingInnerSelection> {
        &self.inner_selections
    }

    /// Returns [`HashingEffectProfile::PureInProcessDeterministic`].
    #[must_use]
    pub const fn effect_profile(&self) -> HashingEffectProfile {
        self.effect_profile
    }

    /// Returns [`HashingCrashRepetition::SafeDeterministicReplay`].
    #[must_use]
    pub const fn crash_repetition(&self) -> HashingCrashRepetition {
        self.crash_repetition
    }

    /// Returns [`HashingPostAdmissionRefusalBehavior::CanRaisePreEffectValueRefusalOnly`].
    #[must_use]
    pub const fn post_admission_refusal_behavior(&self) -> HashingPostAdmissionRefusalBehavior {
        self.post_admission_refusal_behavior
    }
}
