//! Execution-posture, cross-slot-relation, input-slot, output-slot, and inherited-property closed identifier implementations for [`super`].

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};

use super::identifiers::{admit_by_name, admit_by_wire_code, impl_closed_identifier_admissions};
use super::interface::{
    KemCrashRepetition, KemCrashRepetitionAdmissionReturn, KemCrossSlotRelation,
    KemCrossSlotRelationAdmissionReturn, KemDeclarationDomain, KemDeclarationError,
    KemEffectPosture, KemEffectPostureAdmissionReturn, KemInheritedProperty,
    KemInheritedPropertyAdmissionReturn, KemInputSlot, KemInputSlotAdmissionReturn, KemOutputSlot,
    KemOutputSlotAdmissionReturn, KemRuntimeFailurePosture,
    KemRuntimeFailurePostureAdmissionReturn,
};

impl KemEffectPosture {
    /// Complete ordered array of all closed [`KemEffectPosture`] variants.
    pub const ALL: [Self; 1] = [Self::PureInProcessZeroIrreversibleEffects];

    /// Total canonical lowercase snake-case spelling (`"pure_in_process_zero_irreversible_effects"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PureInProcessZeroIrreversibleEffects => {
                "pure_in_process_zero_irreversible_effects"
            }
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PureInProcessZeroIrreversibleEffects => 1,
        }
    }
}

impl_closed_identifier_admissions!(
    KemEffectPosture,
    KemEffectPostureAdmissionReturn,
    KemDeclarationDomain::EffectPosture
);

impl KemCrashRepetition {
    /// Complete ordered array of all closed [`KemCrashRepetition`] variants.
    pub const ALL: [Self; 1] = [Self::StatelessSafeRerun];

    /// Total canonical lowercase snake-case spelling (`"stateless_safe_rerun"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::StatelessSafeRerun => "stateless_safe_rerun",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::StatelessSafeRerun => 1,
        }
    }
}

impl_closed_identifier_admissions!(
    KemCrashRepetition,
    KemCrashRepetitionAdmissionReturn,
    KemDeclarationDomain::CrashRepetition
);

impl KemRuntimeFailurePosture {
    /// Complete ordered array of all closed [`KemRuntimeFailurePosture`] variants.
    pub const ALL: [Self; 1] = [Self::PreOutputRefusalWithSingleUseMoveRecovery];

    /// Total canonical lowercase snake-case spelling (`"pre_output_refusal_with_single_use_move_recovery"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PreOutputRefusalWithSingleUseMoveRecovery => {
                "pre_output_refusal_with_single_use_move_recovery"
            }
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PreOutputRefusalWithSingleUseMoveRecovery => 1,
        }
    }
}

impl_closed_identifier_admissions!(
    KemRuntimeFailurePosture,
    KemRuntimeFailurePostureAdmissionReturn,
    KemDeclarationDomain::RuntimeFailurePosture
);

impl KemCrossSlotRelation {
    /// Complete ordered array of all three closed [`KemCrossSlotRelation`] variants.
    pub const ALL: [Self; 3] = [
        Self::NoneRequired,
        Self::CredentialFormAndDeploymentBinding,
        Self::MatchingParameterSetDigestAndIdentityScope,
    ];

    /// Total canonical lowercase snake-case spelling for this cross-slot relation.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NoneRequired => "none_required",
            Self::CredentialFormAndDeploymentBinding => "credential_form_and_deployment_binding",
            Self::MatchingParameterSetDigestAndIdentityScope => {
                "matching_parameter_set_digest_and_identity_scope"
            }
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::NoneRequired => 1,
            Self::CredentialFormAndDeploymentBinding => 2,
            Self::MatchingParameterSetDigestAndIdentityScope => 3,
        }
    }
}

impl_closed_identifier_admissions!(
    KemCrossSlotRelation,
    KemCrossSlotRelationAdmissionReturn,
    KemDeclarationDomain::CrossSlotRelation
);

impl KemInputSlot {
    /// Complete ordered array of all seven closed [`KemInputSlot`] variants.
    pub const ALL: [Self; 7] = [
        Self::ParameterSet,
        Self::IssuanceSecret,
        Self::SourceCredential,
        Self::Credential,
        Self::Capsule,
        Self::DeploymentId,
        Self::IdentityBinding,
    ];

    /// Total canonical lowercase snake-case spelling for this input slot.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ParameterSet => "parameter_set",
            Self::IssuanceSecret => "issuance_secret",
            Self::SourceCredential => "source_credential",
            Self::Credential => "credential",
            Self::Capsule => "capsule",
            Self::DeploymentId => "deployment_id",
            Self::IdentityBinding => "identity_binding",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=7_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ParameterSet => 1,
            Self::IssuanceSecret => 2,
            Self::SourceCredential => 3,
            Self::Credential => 4,
            Self::Capsule => 5,
            Self::DeploymentId => 6,
            Self::IdentityBinding => 7,
        }
    }
}

impl_closed_identifier_admissions!(
    KemInputSlot,
    KemInputSlotAdmissionReturn,
    KemDeclarationDomain::InputSlot
);

impl KemOutputSlot {
    /// Complete ordered array of all nine closed [`KemOutputSlot`] variants.
    pub const ALL: [Self; 9] = [
        Self::ParameterSet,
        Self::IssuanceSecret,
        Self::ParameterSetDigest,
        Self::RetainedIssuanceSecret,
        Self::IssuedCredential,
        Self::ReissuedCredential,
        Self::ReissueWitness,
        Self::Capsule,
        Self::EncapsulatedKey,
    ];

    /// Total canonical lowercase snake-case spelling for this output slot.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ParameterSet => "parameter_set",
            Self::IssuanceSecret => "issuance_secret",
            Self::ParameterSetDigest => "parameter_set_digest",
            Self::RetainedIssuanceSecret => "retained_issuance_secret",
            Self::IssuedCredential => "issued_credential",
            Self::ReissuedCredential => "reissued_credential",
            Self::ReissueWitness => "reissue_witness",
            Self::Capsule => "capsule",
            Self::EncapsulatedKey => "encapsulated_key",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=9_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ParameterSet => 1,
            Self::IssuanceSecret => 2,
            Self::ParameterSetDigest => 3,
            Self::RetainedIssuanceSecret => 4,
            Self::IssuedCredential => 5,
            Self::ReissuedCredential => 6,
            Self::ReissueWitness => 7,
            Self::Capsule => 8,
            Self::EncapsulatedKey => 9,
        }
    }

    /// Classifies the [`SecretMaterialKind`] carried by this output slot (`None` for public outputs).
    #[must_use]
    pub const fn secret_material_kind(self) -> Option<SecretMaterialKind> {
        match self {
            Self::ParameterSet | Self::ParameterSetDigest | Self::Capsule => None,
            Self::IssuanceSecret | Self::RetainedIssuanceSecret => {
                Some(SecretMaterialKind::IssuanceSecret)
            }
            Self::IssuedCredential | Self::ReissuedCredential => {
                Some(SecretMaterialKind::DecryptedCredential)
            }
            Self::ReissueWitness => Some(SecretMaterialKind::ProtocolWitness),
            Self::EncapsulatedKey => Some(SecretMaterialKind::DerivedKeyMaterial),
        }
    }

    /// Classifies the [`SecretCustodyClass`] governing persistence of this output slot (`None` for public outputs).
    #[must_use]
    pub const fn secret_custody_class(self) -> Option<SecretCustodyClass> {
        match self.secret_material_kind() {
            Some(kind) => Some(kind.custody_class()),
            None => None,
        }
    }

    /// Reports whether this output slot crosses family boundaries inside a move-only single-use wrapper.
    #[must_use]
    pub const fn carries_single_use_wrapper(self) -> bool {
        match self {
            Self::ParameterSet
            | Self::ParameterSetDigest
            | Self::Capsule
            | Self::IssuedCredential
            | Self::ReissuedCredential => false,
            Self::IssuanceSecret
            | Self::RetainedIssuanceSecret
            | Self::ReissueWitness
            | Self::EncapsulatedKey => true,
        }
    }
}

impl_closed_identifier_admissions!(
    KemOutputSlot,
    KemOutputSlotAdmissionReturn,
    KemDeclarationDomain::OutputSlot
);

impl KemInheritedProperty {
    /// Complete ordered array of all five closed [`KemInheritedProperty`] variants.
    pub const ALL: [Self; 5] = [
        Self::CredentialForm,
        Self::IdentityScope,
        Self::ParameterSetDigest,
        Self::DeploymentBinding,
        Self::EntitlementBinding,
    ];

    /// Total canonical lowercase snake-case spelling for this inherited property.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CredentialForm => "credential_form",
            Self::IdentityScope => "identity_scope",
            Self::ParameterSetDigest => "parameter_set_digest",
            Self::DeploymentBinding => "deployment_binding",
            Self::EntitlementBinding => "entitlement_binding",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=5_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::CredentialForm => 1,
            Self::IdentityScope => 2,
            Self::ParameterSetDigest => 3,
            Self::DeploymentBinding => 4,
            Self::EntitlementBinding => 5,
        }
    }
}

impl_closed_identifier_admissions!(
    KemInheritedProperty,
    KemInheritedPropertyAdmissionReturn,
    KemDeclarationDomain::InheritedProperty
);
