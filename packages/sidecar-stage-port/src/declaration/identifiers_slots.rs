//! Closed inner-family, cross-slot relation, declaration set-field, input-slot, and output-inheritance identifier metadata for [`super`].

use super::interface::{
    SidecarCrossSlotRelation, SidecarDeclarationSetField, SidecarInheritedProperty,
    SidecarInputSlot, SidecarRequiredInnerFamily,
};

impl SidecarRequiredInnerFamily {
    /// Complete ordered array of all four closed [`SidecarRequiredInnerFamily`] variants.
    pub const ALL: [Self; 4] = [Self::Hashing, Self::Kdf, Self::Kem, Self::PayloadCipher];

    /// Canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Hashing => "hashing",
            Self::Kdf => "kdf",
            Self::Kem => "kem",
            Self::PayloadCipher => "payload_cipher",
        }
    }

    /// Distinct nonzero `u8` wire discriminant (`1_u8..=4_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Hashing => 1_u8,
            Self::Kdf => 2_u8,
            Self::Kem => 3_u8,
            Self::PayloadCipher => 4_u8,
        }
    }
}

impl SidecarCrossSlotRelation {
    /// Complete ordered array of all seven closed [`SidecarCrossSlotRelation`] variants.
    pub const ALL: [Self; 7] = [
        Self::OptionH1WrapSuiteCapability,
        Self::OptionC1CommitmentAndDisclosure,
        Self::DeploymentParameterSetAndGroupParity,
        Self::ContiguousGroupAndKeyedSlotCoverage,
        Self::StrictPreDecapsulationPhaseOrder,
        Self::LiveSetMembershipAndSidecarLocators,
        Self::PreEffectSingleUseMoveRecovery,
    ];

    /// Canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::OptionH1WrapSuiteCapability => "option_h1_wrap_suite_capability",
            Self::OptionC1CommitmentAndDisclosure => "option_c1_commitment_and_disclosure",
            Self::DeploymentParameterSetAndGroupParity => {
                "deployment_parameter_set_and_group_parity"
            }
            Self::ContiguousGroupAndKeyedSlotCoverage => "contiguous_group_and_keyed_slot_coverage",
            Self::StrictPreDecapsulationPhaseOrder => "strict_pre_decapsulation_phase_order",
            Self::LiveSetMembershipAndSidecarLocators => "live_set_membership_and_sidecar_locators",
            Self::PreEffectSingleUseMoveRecovery => "pre_effect_single_use_move_recovery",
        }
    }

    /// Distinct nonzero `u8` wire discriminant (`1_u8..=7_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::OptionH1WrapSuiteCapability => 1_u8,
            Self::OptionC1CommitmentAndDisclosure => 2_u8,
            Self::DeploymentParameterSetAndGroupParity => 3_u8,
            Self::ContiguousGroupAndKeyedSlotCoverage => 4_u8,
            Self::StrictPreDecapsulationPhaseOrder => 5_u8,
            Self::LiveSetMembershipAndSidecarLocators => 6_u8,
            Self::PreEffectSingleUseMoveRecovery => 7_u8,
        }
    }
}

impl SidecarDeclarationSetField {
    /// Complete ordered array of all eighteen closed [`SidecarDeclarationSetField`] variants.
    pub const ALL: [Self; 18] = [
        Self::Operations,
        Self::CredentialForms,
        Self::WrapSuites,
        Self::CounterLayouts,
        Self::CommitmentSchemes,
        Self::PlaintextDisclosureModes,
        Self::AuthorityPostures,
        Self::HashCardForms,
        Self::ReleaseSetForms,
        Self::MerkleCodecs,
        Self::GeometryWireEncodings,
        Self::ExtentWireWidths,
        Self::SwarmLocatorKinds,
        Self::RequiredInnerFamilies,
        Self::CrossSlotRelations,
        Self::KemConstructions,
        Self::SuiteKdfs,
        Self::PayloadCiphers,
    ];

    /// Canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Operations => "operations",
            Self::CredentialForms => "credential_forms",
            Self::WrapSuites => "wrap_suites",
            Self::CounterLayouts => "counter_layouts",
            Self::CommitmentSchemes => "commitment_schemes",
            Self::PlaintextDisclosureModes => "plaintext_disclosure_modes",
            Self::AuthorityPostures => "authority_postures",
            Self::HashCardForms => "hash_card_forms",
            Self::ReleaseSetForms => "release_set_forms",
            Self::MerkleCodecs => "merkle_codecs",
            Self::GeometryWireEncodings => "geometry_wire_encodings",
            Self::ExtentWireWidths => "extent_wire_widths",
            Self::SwarmLocatorKinds => "swarm_locator_kinds",
            Self::RequiredInnerFamilies => "required_inner_families",
            Self::CrossSlotRelations => "cross_slot_relations",
            Self::KemConstructions => "kem_constructions",
            Self::SuiteKdfs => "suite_kdfs",
            Self::PayloadCiphers => "payload_ciphers",
        }
    }

    /// Distinct nonzero `u8` wire discriminant (`1_u8..=18_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Operations => 1_u8,
            Self::CredentialForms => 2_u8,
            Self::WrapSuites => 3_u8,
            Self::CounterLayouts => 4_u8,
            Self::CommitmentSchemes => 5_u8,
            Self::PlaintextDisclosureModes => 6_u8,
            Self::AuthorityPostures => 7_u8,
            Self::HashCardForms => 8_u8,
            Self::ReleaseSetForms => 9_u8,
            Self::MerkleCodecs => 10_u8,
            Self::GeometryWireEncodings => 11_u8,
            Self::ExtentWireWidths => 12_u8,
            Self::SwarmLocatorKinds => 13_u8,
            Self::RequiredInnerFamilies => 14_u8,
            Self::CrossSlotRelations => 15_u8,
            Self::KemConstructions => 16_u8,
            Self::SuiteKdfs => 17_u8,
            Self::PayloadCiphers => 18_u8,
        }
    }
}

impl SidecarInputSlot {
    /// Complete ordered array of all twenty closed [`SidecarInputSlot`] variants.
    pub const ALL: [Self; 20] = [
        Self::WrapContext,
        Self::KemEncapsulationContext,
        Self::EncapsulatedKey,
        Self::Capsule,
        Self::PieceGroupKey,
        Self::UnwrapSource,
        Self::CompatibilityStatement,
        Self::DeploymentIdentity,
        Self::ParameterSet,
        Self::PieceGeometry,
        Self::GroupIndex,
        Self::CiphertextRoot,
        Self::PlaintextCommitment,
        Self::KeyedVerificationSecret,
        Self::HashCard,
        Self::ReleaseCompatibilitySet,
        Self::SidecarRoot,
        Self::SidecarLocator,
        Self::VerificationCarrier,
        Self::PlanParameters,
    ];

    /// Canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::WrapContext => "wrap_context",
            Self::KemEncapsulationContext => "kem_encapsulation_context",
            Self::EncapsulatedKey => "encapsulated_key",
            Self::Capsule => "capsule",
            Self::PieceGroupKey => "piece_group_key",
            Self::UnwrapSource => "unwrap_source",
            Self::CompatibilityStatement => "compatibility_statement",
            Self::DeploymentIdentity => "deployment_identity",
            Self::ParameterSet => "parameter_set",
            Self::PieceGeometry => "piece_geometry",
            Self::GroupIndex => "group_index",
            Self::CiphertextRoot => "ciphertext_root",
            Self::PlaintextCommitment => "plaintext_commitment",
            Self::KeyedVerificationSecret => "keyed_verification_secret",
            Self::HashCard => "hash_card",
            Self::ReleaseCompatibilitySet => "release_compatibility_set",
            Self::SidecarRoot => "sidecar_root",
            Self::SidecarLocator => "sidecar_locator",
            Self::VerificationCarrier => "verification_carrier",
            Self::PlanParameters => "plan_parameters",
        }
    }

    /// Distinct nonzero `u8` wire discriminant (`1_u8..=20_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::WrapContext => 1_u8,
            Self::KemEncapsulationContext => 2_u8,
            Self::EncapsulatedKey => 3_u8,
            Self::Capsule => 4_u8,
            Self::PieceGroupKey => 5_u8,
            Self::UnwrapSource => 6_u8,
            Self::CompatibilityStatement => 7_u8,
            Self::DeploymentIdentity => 8_u8,
            Self::ParameterSet => 9_u8,
            Self::PieceGeometry => 10_u8,
            Self::GroupIndex => 11_u8,
            Self::CiphertextRoot => 12_u8,
            Self::PlaintextCommitment => 13_u8,
            Self::KeyedVerificationSecret => 14_u8,
            Self::HashCard => 15_u8,
            Self::ReleaseCompatibilitySet => 16_u8,
            Self::SidecarRoot => 17_u8,
            Self::SidecarLocator => 18_u8,
            Self::VerificationCarrier => 19_u8,
            Self::PlanParameters => 20_u8,
        }
    }
}

impl SidecarInheritedProperty {
    /// Complete ordered array of all fourteen closed [`SidecarInheritedProperty`] variants.
    pub const ALL: [Self; 14] = [
        Self::AuthorityPosture,
        Self::CredentialForm,
        Self::WrapSuite,
        Self::CounterLayout,
        Self::GeometryWireEncoding,
        Self::ExtentWireWidth,
        Self::DeploymentCommitmentScheme,
        Self::MerkleCodec,
        Self::SwarmCodec,
        Self::PlaintextDisclosure,
        Self::LocatorSetKind,
        Self::PieceGroupKeyCustody,
        Self::ValidationScope,
        Self::ReleaseAdmission,
    ];

    /// Canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AuthorityPosture => "authority_posture",
            Self::CredentialForm => "credential_form",
            Self::WrapSuite => "wrap_suite",
            Self::CounterLayout => "counter_layout",
            Self::GeometryWireEncoding => "geometry_wire_encoding",
            Self::ExtentWireWidth => "extent_wire_width",
            Self::DeploymentCommitmentScheme => "deployment_commitment_scheme",
            Self::MerkleCodec => "merkle_codec",
            Self::SwarmCodec => "swarm_codec",
            Self::PlaintextDisclosure => "plaintext_disclosure",
            Self::LocatorSetKind => "locator_set_kind",
            Self::PieceGroupKeyCustody => "piece_group_key_custody",
            Self::ValidationScope => "validation_scope",
            Self::ReleaseAdmission => "release_admission",
        }
    }

    /// Distinct nonzero `u8` wire discriminant (`1_u8..=14_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::AuthorityPosture => 1_u8,
            Self::CredentialForm => 2_u8,
            Self::WrapSuite => 3_u8,
            Self::CounterLayout => 4_u8,
            Self::GeometryWireEncoding => 5_u8,
            Self::ExtentWireWidth => 6_u8,
            Self::DeploymentCommitmentScheme => 7_u8,
            Self::MerkleCodec => 8_u8,
            Self::SwarmCodec => 9_u8,
            Self::PlaintextDisclosure => 10_u8,
            Self::LocatorSetKind => 11_u8,
            Self::PieceGroupKeyCustody => 12_u8,
            Self::ValidationScope => 13_u8,
            Self::ReleaseAdmission => 14_u8,
        }
    }
}
