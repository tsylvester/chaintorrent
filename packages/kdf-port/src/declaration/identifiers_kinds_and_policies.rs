//! Closed form-kind, finality, crash-repetition, cross-slot-relation, and slot-inheritance identifier implementations for [`super`].

use super::identifiers::{admit_by_name, admit_by_wire_code, impl_closed_identifier_admissions};
use super::interface::{
    KdfContextKind, KdfContextKindAdmissionReturn, KdfCrashRepetition,
    KdfCrashRepetitionAdmissionReturn, KdfCrossSlotRelation, KdfCrossSlotRelationAdmissionReturn,
    KdfDeclarationDomain, KdfDeclarationError, KdfFinalityDeclaration,
    KdfFinalityDeclarationAdmissionReturn, KdfInheritedSlotProperty,
    KdfInheritedSlotPropertyAdmissionReturn, KdfKeyInputKind, KdfKeyInputKindAdmissionReturn,
    KdfOutputKind, KdfOutputKindAdmissionReturn, KdfOutputWidthKind,
    KdfOutputWidthKindAdmissionReturn,
};

impl KdfOutputWidthKind {
    /// Complete ordered array of all four closed [`KdfOutputWidthKind`] variants.
    pub const ALL: [Self; 4] = [
        Self::Bits256,
        Self::Bits384,
        Self::Bits512,
        Self::BoundedStream,
    ];

    /// Total canonical lowercase snake-case spelling for this output-width kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Bits256 => "output_bits_256",
            Self::Bits384 => "output_bits_384",
            Self::Bits512 => "output_bits_512",
            Self::BoundedStream => "output_bounded_stream",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=4_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Bits256 => 1_u8,
            Self::Bits384 => 2_u8,
            Self::Bits512 => 3_u8,
            Self::BoundedStream => 4_u8,
        }
    }
}

impl_closed_identifier_admissions!(
    KdfOutputWidthKind,
    KdfOutputWidthKindAdmissionReturn,
    KdfDeclarationDomain::OutputWidthKind
);

impl KdfKeyInputKind {
    /// Complete ordered array of all four closed [`KdfKeyInputKind`] variants.
    pub const ALL: [Self; 4] = [
        Self::MultiUseSecret,
        Self::SingleUseSecret,
        Self::MultiUseEncapsulatedKey,
        Self::SingleUseEncapsulatedKey,
    ];

    /// Total canonical lowercase snake-case spelling for this key-input kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MultiUseSecret => "multi_use_secret",
            Self::SingleUseSecret => "single_use_secret",
            Self::MultiUseEncapsulatedKey => "multi_use_encapsulated_key",
            Self::SingleUseEncapsulatedKey => "single_use_encapsulated_key",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=4_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::MultiUseSecret => 1_u8,
            Self::SingleUseSecret => 2_u8,
            Self::MultiUseEncapsulatedKey => 3_u8,
            Self::SingleUseEncapsulatedKey => 4_u8,
        }
    }
}

impl_closed_identifier_admissions!(
    KdfKeyInputKind,
    KdfKeyInputKindAdmissionReturn,
    KdfDeclarationDomain::KeyInputKind
);

impl KdfContextKind {
    /// Complete ordered array of all five closed [`KdfContextKind`] variants.
    pub const ALL: [Self; 5] = [
        Self::BoundedPublicTranscript,
        Self::DeploymentPieceGroup,
        Self::SidecarParameterSetGroup,
        Self::DualKemCapsuleTranscript,
        Self::PairwiseSessionTranscript,
    ];

    /// Total canonical lowercase snake-case spelling for this context kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::BoundedPublicTranscript => "bounded_public_transcript",
            Self::DeploymentPieceGroup => "deployment_piece_group",
            Self::SidecarParameterSetGroup => "sidecar_parameter_set_group",
            Self::DualKemCapsuleTranscript => "dual_kem_capsule_transcript",
            Self::PairwiseSessionTranscript => "pairwise_session_transcript",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=5_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::BoundedPublicTranscript => 1_u8,
            Self::DeploymentPieceGroup => 2_u8,
            Self::SidecarParameterSetGroup => 3_u8,
            Self::DualKemCapsuleTranscript => 4_u8,
            Self::PairwiseSessionTranscript => 5_u8,
        }
    }
}

impl_closed_identifier_admissions!(
    KdfContextKind,
    KdfContextKindAdmissionReturn,
    KdfDeclarationDomain::ContextKind
);

impl KdfOutputKind {
    /// Complete ordered array of all six closed [`KdfOutputKind`] variants.
    pub const ALL: [Self; 6] = [
        Self::MultiUseSecret,
        Self::SingleUseSecret,
        Self::MultiUsePieceGroupKey,
        Self::SingleUsePieceGroupKey,
        Self::MultiUseEncapsulatedKey,
        Self::SingleUseEncapsulatedKey,
    ];

    /// Total canonical lowercase snake-case spelling (`"output_*"`) for this output kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MultiUseSecret => "output_multi_use_secret",
            Self::SingleUseSecret => "output_single_use_secret",
            Self::MultiUsePieceGroupKey => "output_multi_use_piece_group_key",
            Self::SingleUsePieceGroupKey => "output_single_use_piece_group_key",
            Self::MultiUseEncapsulatedKey => "output_multi_use_encapsulated_key",
            Self::SingleUseEncapsulatedKey => "output_single_use_encapsulated_key",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=6_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::MultiUseSecret => 1_u8,
            Self::SingleUseSecret => 2_u8,
            Self::MultiUsePieceGroupKey => 3_u8,
            Self::SingleUsePieceGroupKey => 4_u8,
            Self::MultiUseEncapsulatedKey => 5_u8,
            Self::SingleUseEncapsulatedKey => 6_u8,
        }
    }
}

impl_closed_identifier_admissions!(
    KdfOutputKind,
    KdfOutputKindAdmissionReturn,
    KdfDeclarationDomain::OutputKind
);

impl KdfFinalityDeclaration {
    /// Complete ordered array of all four closed [`KdfFinalityDeclaration`] variants.
    pub const ALL: [Self; 4] = [
        Self::NoIrreversibleEffect,
        Self::Compensable,
        Self::Resumable,
        Self::Terminal,
    ];

    /// Total canonical lowercase snake-case spelling for this finality declaration.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NoIrreversibleEffect => "no_irreversible_effect",
            Self::Compensable => "compensable",
            Self::Resumable => "resumable",
            Self::Terminal => "terminal",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=4_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::NoIrreversibleEffect => 1_u8,
            Self::Compensable => 2_u8,
            Self::Resumable => 3_u8,
            Self::Terminal => 4_u8,
        }
    }
}

impl_closed_identifier_admissions!(
    KdfFinalityDeclaration,
    KdfFinalityDeclarationAdmissionReturn,
    KdfDeclarationDomain::Finality
);

impl KdfCrashRepetition {
    /// Complete ordered array of both closed [`KdfCrashRepetition`] variants.
    pub const ALL: [Self; 2] = [Self::StatelessDeterministic, Self::KeyedIdempotentCustody];

    /// Total canonical lowercase snake-case spelling for this crash-repetition behavior.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::StatelessDeterministic => "stateless_deterministic",
            Self::KeyedIdempotentCustody => "keyed_idempotent_custody",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::StatelessDeterministic => 1_u8,
            Self::KeyedIdempotentCustody => 2_u8,
        }
    }
}

impl_closed_identifier_admissions!(
    KdfCrashRepetition,
    KdfCrashRepetitionAdmissionReturn,
    KdfDeclarationDomain::CrashRepetition
);

impl KdfCrossSlotRelation {
    /// Complete ordered array of all six closed [`KdfCrossSlotRelation`] variants.
    pub const ALL: [Self; 6] = [
        Self::DualKemLatticeAndBls12_381Halves,
        Self::Q17gHybridMlKem1024AndP384Halves,
        Self::PieceGroupDeploymentAndLayoutBinding,
        Self::SidecarWrapSuiteAndCredentialAgreement,
        Self::KemEncapsulatedLatticeWidthAndForm,
        Self::ClassicalBlake3ExcludesPostQuantumForms,
    ];

    /// Total canonical lowercase snake-case spelling for this cross-slot relation.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DualKemLatticeAndBls12_381Halves => "dual_kem_lattice_and_bls12_381_halves",
            Self::Q17gHybridMlKem1024AndP384Halves => "q17g_hybrid_ml_kem_1024_and_p384_halves",
            Self::PieceGroupDeploymentAndLayoutBinding => {
                "piece_group_deployment_and_layout_binding"
            }
            Self::SidecarWrapSuiteAndCredentialAgreement => {
                "sidecar_wrap_suite_and_credential_agreement"
            }
            Self::KemEncapsulatedLatticeWidthAndForm => "kem_encapsulated_lattice_width_and_form",
            Self::ClassicalBlake3ExcludesPostQuantumForms => {
                "classical_blake3_excludes_post_quantum_forms"
            }
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=6_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::DualKemLatticeAndBls12_381Halves => 1_u8,
            Self::Q17gHybridMlKem1024AndP384Halves => 2_u8,
            Self::PieceGroupDeploymentAndLayoutBinding => 3_u8,
            Self::SidecarWrapSuiteAndCredentialAgreement => 4_u8,
            Self::KemEncapsulatedLatticeWidthAndForm => 5_u8,
            Self::ClassicalBlake3ExcludesPostQuantumForms => 6_u8,
        }
    }
}

impl_closed_identifier_admissions!(
    KdfCrossSlotRelation,
    KdfCrossSlotRelationAdmissionReturn,
    KdfDeclarationDomain::CrossSlotRelation
);

impl KdfInheritedSlotProperty {
    /// Complete ordered array of all four closed [`KdfInheritedSlotProperty`] variants.
    pub const ALL: [Self; 4] = [
        Self::SingleUseIdentityScope,
        Self::PieceGroupCounterLayoutAndIdentity,
        Self::ParameterSetDigestBinding,
        Self::DualKemEntitlementScopeAndCapability,
    ];

    /// Total canonical lowercase snake-case spelling for this inherited slot property.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SingleUseIdentityScope => "single_use_identity_scope",
            Self::PieceGroupCounterLayoutAndIdentity => "piece_group_counter_layout_and_identity",
            Self::ParameterSetDigestBinding => "parameter_set_digest_binding",
            Self::DualKemEntitlementScopeAndCapability => {
                "dual_kem_entitlement_scope_and_capability"
            }
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=4_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SingleUseIdentityScope => 1_u8,
            Self::PieceGroupCounterLayoutAndIdentity => 2_u8,
            Self::ParameterSetDigestBinding => 3_u8,
            Self::DualKemEntitlementScopeAndCapability => 4_u8,
        }
    }
}

impl_closed_identifier_admissions!(
    KdfInheritedSlotProperty,
    KdfInheritedSlotPropertyAdmissionReturn,
    KdfDeclarationDomain::InheritedProperty
);
