//! Closed declaration domain and member identifier spellings, wire codes, boundary admissions, static member projections, compatibility predicates, credential-form resolution, and canonical member declarations for [`super`].

use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier, SuiteHashToScalarIdentifier,
    SuiteKdfIdentifier, SuiteKemConstructionIdentifier, SuiteTargetGroupEncodingIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};
use protocol_products::delivery_statements::VerifierForm;

use super::interface::{
    InternalAdmissionReturn, KemCapsuleGeometry, KemCollaboratorProfile, KemCollaboratorSet,
    KemCrashRepetition, KemCredentialFormResolveReturn, KemDeclarationDomain,
    KemDeclarationDomainAdmissionReturn, KemDeclarationError, KemEffectPosture, KemIdentifier,
    KemIdentifierAdmissionReturn, KemMemberDeclaration, KemMemberDeclarationConstructorParams,
    KemMemberDeclarationReturn, KemReissueHopBound, KemRuntimeFailurePosture, KemSupportedScopes,
};

pub(super) fn admit_by_name<T: Copy>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    domain: KemDeclarationDomain,
    candidate: &str,
) -> InternalAdmissionReturn<T> {
    for &variant in all {
        if name_of(variant) == candidate {
            return Ok(variant);
        }
    }
    Err(KemDeclarationError::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

pub(super) fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_of: fn(T) -> u8,
    domain: KemDeclarationDomain,
    wire_code: u8,
) -> InternalAdmissionReturn<T> {
    for &variant in all {
        if code_of(variant) == wire_code {
            return Ok(variant);
        }
    }
    Err(KemDeclarationError::UnknownWireCode { domain, wire_code })
}

pub(super) fn resolve_upstream_credential_form(
    capability_choice: AlgebraicCapabilityChoice,
    identity_scope: IdentityScope,
) -> KemCredentialFormResolveReturn {
    CredentialForm::resolve(capability_choice, identity_scope)
        .map_err(KemDeclarationError::CredentialForms)
}

macro_rules! impl_closed_identifier_admissions {
    ($ty:ty, $ret:ty, $domain:expr) => {
        impl $ty {
            /// Admits boundary text into its owning closed variant.
            pub fn try_from_name(name: &str) -> $ret {
                admit_by_name(&Self::ALL, Self::name, $domain, name)
            }

            /// Admits a boundary `u8` wire code into its owning closed variant (`0_u8` refused).
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                admit_by_wire_code(&Self::ALL, Self::wire_code, $domain, wire_code)
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = KemDeclarationError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = KemDeclarationError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

pub(super) use impl_closed_identifier_admissions;

impl KemDeclarationDomain {
    /// Complete ordered array of all fourteen closed [`KemDeclarationDomain`] variants.
    pub const ALL: [Self; 14] = [
        Self::Domain,
        Self::MemberIdentifier,
        Self::Operation,
        Self::CapsuleGeometry,
        Self::ReissueHopBound,
        Self::SupportedScopes,
        Self::CollaboratorSet,
        Self::EffectPosture,
        Self::CrashRepetition,
        Self::RuntimeFailurePosture,
        Self::CrossSlotRelation,
        Self::InputSlot,
        Self::OutputSlot,
        Self::InheritedProperty,
    ];

    /// Total canonical lowercase snake-case spelling for this declaration domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::MemberIdentifier => "kem_identifier",
            Self::Operation => "kem_operation",
            Self::CapsuleGeometry => "kem_capsule_geometry",
            Self::ReissueHopBound => "kem_reissue_hop_bound",
            Self::SupportedScopes => "kem_supported_scopes",
            Self::CollaboratorSet => "kem_collaborator_set",
            Self::EffectPosture => "kem_effect_posture",
            Self::CrashRepetition => "kem_crash_repetition",
            Self::RuntimeFailurePosture => "kem_runtime_failure_posture",
            Self::CrossSlotRelation => "kem_cross_slot_relation",
            Self::InputSlot => "kem_input_slot",
            Self::OutputSlot => "kem_output_slot",
            Self::InheritedProperty => "kem_inherited_property",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=14_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1,
            Self::MemberIdentifier => 2,
            Self::Operation => 3,
            Self::CapsuleGeometry => 4,
            Self::ReissueHopBound => 5,
            Self::SupportedScopes => 6,
            Self::CollaboratorSet => 7,
            Self::EffectPosture => 8,
            Self::CrashRepetition => 9,
            Self::RuntimeFailurePosture => 10,
            Self::CrossSlotRelation => 11,
            Self::InputSlot => 12,
            Self::OutputSlot => 13,
            Self::InheritedProperty => 14,
        }
    }
}

impl_closed_identifier_admissions!(
    KemDeclarationDomain,
    KemDeclarationDomainAdmissionReturn,
    KemDeclarationDomain::Domain
);

impl KemIdentifier {
    /// Complete ordered array of all seven closed [`KemIdentifier`] variants.
    pub const ALL: [Self; 7] = [
        Self::C12MpCat5,
        Self::C12MpCat3,
        Self::DualC12Bls12_381,
        Self::Bb1Bls12_381Arkworks,
        Self::Bb1Bls12_381Halo2curves,
        Self::Bb1Bn254Arkworks,
        Self::Bb1Bn254Halo2curves,
    ];

    /// Total canonical lowercase snake-case spelling for this `kem-port` member identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::C12MpCat5 => "c12_mp_cat5",
            Self::C12MpCat3 => "c12_mp_cat3",
            Self::DualC12Bls12_381 => "dual_c12_bls12_381",
            Self::Bb1Bls12_381Arkworks => "bb1_bls12_381_arkworks",
            Self::Bb1Bls12_381Halo2curves => "bb1_bls12_381_halo2curves",
            Self::Bb1Bn254Arkworks => "bb1_bn254_arkworks",
            Self::Bb1Bn254Halo2curves => "bb1_bn254_halo2curves",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=7_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::C12MpCat5 => 1,
            Self::C12MpCat3 => 2,
            Self::DualC12Bls12_381 => 3,
            Self::Bb1Bls12_381Arkworks => 4,
            Self::Bb1Bls12_381Halo2curves => 5,
            Self::Bb1Bn254Arkworks => 6,
            Self::Bb1Bn254Halo2curves => 7,
        }
    }

    /// Projects the closed [`AlgebraicCapabilityChoice`] realized by this member.
    #[must_use]
    pub const fn capability_choice(self) -> AlgebraicCapabilityChoice {
        match self {
            Self::C12MpCat5 => AlgebraicCapabilityChoice::ModuleLweCat5,
            Self::C12MpCat3 => AlgebraicCapabilityChoice::ModuleLweCat3,
            Self::DualC12Bls12_381 => AlgebraicCapabilityChoice::DualModuleLweBls12_381,
            Self::Bb1Bls12_381Arkworks | Self::Bb1Bls12_381Halo2curves => {
                AlgebraicCapabilityChoice::Bls12_381
            }
            Self::Bb1Bn254Arkworks | Self::Bb1Bn254Halo2curves => AlgebraicCapabilityChoice::Bn254,
        }
    }

    /// Projects the closed [`SuiteKemConstructionIdentifier`] realized by this member.
    #[must_use]
    pub const fn kem_construction(self) -> SuiteKemConstructionIdentifier {
        match self {
            Self::C12MpCat5 | Self::C12MpCat3 => SuiteKemConstructionIdentifier::C12Mp,
            Self::DualC12Bls12_381 => SuiteKemConstructionIdentifier::AlternativeDDualC12MpBb1,
            Self::Bb1Bls12_381Arkworks
            | Self::Bb1Bls12_381Halo2curves
            | Self::Bb1Bn254Arkworks
            | Self::Bb1Bn254Halo2curves => SuiteKemConstructionIdentifier::Bb1DepthOne,
        }
    }

    /// Projects the closed [`CompatibilityStatementFormDescriptor`] required by this member.
    #[must_use]
    pub const fn compatibility_statement_form(self) -> CompatibilityStatementFormDescriptor {
        CompatibilityStatementFormDescriptor::from_capability_choice(self.capability_choice())
    }

    /// Projects the closed [`KemCollaboratorProfile`] required by this member.
    #[must_use]
    pub const fn collaborator_profile(self) -> KemCollaboratorProfile {
        match self {
            Self::C12MpCat5 | Self::C12MpCat3 => KemCollaboratorProfile::LatticeXofOnly,
            Self::DualC12Bls12_381 => KemCollaboratorProfile::DualCombiner {
                hash_to_scalar: SuiteHashToScalarIdentifier::CShake256Wide,
                target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
            },
            Self::Bb1Bls12_381Arkworks | Self::Bb1Bls12_381Halo2curves => {
                KemCollaboratorProfile::ClassicalPairing {
                    hash_to_scalar: SuiteHashToScalarIdentifier::Keccak256,
                    target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
                }
            }
            Self::Bb1Bn254Arkworks | Self::Bb1Bn254Halo2curves => {
                KemCollaboratorProfile::ClassicalPairing {
                    hash_to_scalar: SuiteHashToScalarIdentifier::Keccak256,
                    target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bn254Eip197,
                }
            }
        }
    }

    /// Projects the closed [`KemCollaboratorSet`] required by this member.
    #[must_use]
    pub const fn collaborator_set(self) -> KemCollaboratorSet {
        self.collaborator_profile().collaborator_set()
    }

    /// Projects the closed [`KemSupportedScopes`] supported by this member (`CD-08`, `S32`).
    #[must_use]
    pub const fn supported_scopes(self) -> KemSupportedScopes {
        match self {
            Self::C12MpCat5 | Self::C12MpCat3 => KemSupportedScopes::AssetOnly,
            Self::DualC12Bls12_381 => KemSupportedScopes::EntitlementOnly,
            Self::Bb1Bls12_381Arkworks
            | Self::Bb1Bls12_381Halo2curves
            | Self::Bb1Bn254Arkworks
            | Self::Bb1Bn254Halo2curves => KemSupportedScopes::AssetAndEntitlement,
        }
    }

    /// Returns the ordered static slice of closed [`CredentialForm`] variants admitted by this member.
    #[must_use]
    pub const fn admitted_credential_forms(self) -> &'static [CredentialForm] {
        match self {
            Self::C12MpCat5 => &[CredentialForm::C12MpCat5Asset],
            Self::C12MpCat3 => &[CredentialForm::C12MpCat3Asset],
            Self::DualC12Bls12_381 => &[CredentialForm::AlternativeDDualEntitlement],
            Self::Bb1Bls12_381Arkworks | Self::Bb1Bls12_381Halo2curves => &[
                CredentialForm::BonehBoyenBls12_381Asset,
                CredentialForm::BonehBoyenBls12_381Entitlement,
            ],
            Self::Bb1Bn254Arkworks | Self::Bb1Bn254Halo2curves => &[
                CredentialForm::BonehBoyenBn254Asset,
                CredentialForm::BonehBoyenBn254Entitlement,
            ],
        }
    }

    /// Projects the supply-independent `O(1)` [`KemCapsuleGeometry`] (`R01`).
    #[must_use]
    pub const fn capsule_geometry(self) -> KemCapsuleGeometry {
        match self {
            Self::C12MpCat5
            | Self::C12MpCat3
            | Self::DualC12Bls12_381
            | Self::Bb1Bls12_381Arkworks
            | Self::Bb1Bls12_381Halo2curves
            | Self::Bb1Bn254Arkworks
            | Self::Bb1Bn254Halo2curves => KemCapsuleGeometry::SupplyIndependentConstant,
        }
    }

    /// Projects the unbounded-hop holder [`KemReissueHopBound`] (`R09`).
    #[must_use]
    pub const fn reissue_hop_bound(self) -> KemReissueHopBound {
        match self {
            Self::C12MpCat5
            | Self::C12MpCat3
            | Self::DualC12Bls12_381
            | Self::Bb1Bls12_381Arkworks
            | Self::Bb1Bls12_381Halo2curves
            | Self::Bb1Bn254Arkworks
            | Self::Bb1Bn254Halo2curves => KemReissueHopBound::Unbounded,
        }
    }

    /// Reports whether `identity_scope` is supported by this member (`CD-08`, `S32`).
    #[must_use]
    pub const fn admits_identity_scope(self, identity_scope: IdentityScope) -> bool {
        self.supported_scopes().admits_scope(identity_scope)
    }

    /// Reports whether `credential_form` belongs to this member's closed admitted forms.
    #[must_use]
    pub const fn admits_credential_form(self, credential_form: CredentialForm) -> bool {
        match self {
            Self::C12MpCat5 => match credential_form {
                CredentialForm::C12MpCat5Asset => true,
                CredentialForm::C12MpCat3Asset
                | CredentialForm::BonehBoyenBls12_381Asset
                | CredentialForm::BonehBoyenBls12_381Entitlement
                | CredentialForm::BonehBoyenBn254Asset
                | CredentialForm::BonehBoyenBn254Entitlement
                | CredentialForm::AlternativeDDualEntitlement => false,
            },
            Self::C12MpCat3 => match credential_form {
                CredentialForm::C12MpCat3Asset => true,
                CredentialForm::C12MpCat5Asset
                | CredentialForm::BonehBoyenBls12_381Asset
                | CredentialForm::BonehBoyenBls12_381Entitlement
                | CredentialForm::BonehBoyenBn254Asset
                | CredentialForm::BonehBoyenBn254Entitlement
                | CredentialForm::AlternativeDDualEntitlement => false,
            },
            Self::DualC12Bls12_381 => match credential_form {
                CredentialForm::AlternativeDDualEntitlement => true,
                CredentialForm::C12MpCat5Asset
                | CredentialForm::C12MpCat3Asset
                | CredentialForm::BonehBoyenBls12_381Asset
                | CredentialForm::BonehBoyenBls12_381Entitlement
                | CredentialForm::BonehBoyenBn254Asset
                | CredentialForm::BonehBoyenBn254Entitlement => false,
            },
            Self::Bb1Bls12_381Arkworks | Self::Bb1Bls12_381Halo2curves => match credential_form {
                CredentialForm::BonehBoyenBls12_381Asset
                | CredentialForm::BonehBoyenBls12_381Entitlement => true,
                CredentialForm::C12MpCat5Asset
                | CredentialForm::C12MpCat3Asset
                | CredentialForm::BonehBoyenBn254Asset
                | CredentialForm::BonehBoyenBn254Entitlement
                | CredentialForm::AlternativeDDualEntitlement => false,
            },
            Self::Bb1Bn254Arkworks | Self::Bb1Bn254Halo2curves => match credential_form {
                CredentialForm::BonehBoyenBn254Asset
                | CredentialForm::BonehBoyenBn254Entitlement => true,
                CredentialForm::C12MpCat5Asset
                | CredentialForm::C12MpCat3Asset
                | CredentialForm::BonehBoyenBls12_381Asset
                | CredentialForm::BonehBoyenBls12_381Entitlement
                | CredentialForm::AlternativeDDualEntitlement => false,
            },
        }
    }

    /// Reports whether `suite_kdf` satisfies this member's capability bounds.
    #[must_use]
    pub const fn admits_suite_kdf(self, suite_kdf: SuiteKdfIdentifier) -> bool {
        suite_kdf.admits_capability_choice(self.capability_choice())
    }

    /// Reports whether `(wrap_suite, credential_form)` is admitted by this member.
    #[must_use]
    pub const fn admits_sidecar_wrap_suite(
        self,
        wrap_suite: SidecarWrapSuiteIdentifier,
        credential_form: CredentialForm,
    ) -> bool {
        self.admits_credential_form(credential_form)
            && wrap_suite.admits_credential_form(credential_form)
    }

    /// Reports whether `chain_forms` is compatible with this member's algebraic capability.
    #[must_use]
    pub const fn admits_chain_forms(self, chain_forms: SuiteChainFormsIdentifier) -> bool {
        chain_forms.admits_capability_choice(self.capability_choice())
    }

    /// Reports whether `(verifier_form, credential_form)` is admitted by this member.
    #[must_use]
    pub const fn admits_verifier_form(
        self,
        verifier_form: VerifierForm,
        credential_form: CredentialForm,
    ) -> bool {
        self.admits_credential_form(credential_form)
            && verifier_form.admits_credential_form(credential_form)
    }

    /// Resolves the unique [`CredentialForm`] for `(self, identity_scope)`, refusing unsupported scopes ahead of upstream resolution.
    pub fn resolve_credential_form(
        self,
        identity_scope: IdentityScope,
    ) -> KemCredentialFormResolveReturn {
        if !self.admits_identity_scope(identity_scope) {
            return Err(KemDeclarationError::UnsupportedIdentityScopeForMember {
                identifier: self,
                attempted_scope: identity_scope,
                supported_scopes: self.supported_scopes(),
            });
        }
        resolve_upstream_credential_form(self.capability_choice(), identity_scope)
    }

    /// Constructs the validated canonical [`KemMemberDeclaration`] for this member.
    pub fn canonical_declaration(self) -> KemMemberDeclarationReturn {
        KemMemberDeclaration::try_new(KemMemberDeclarationConstructorParams {
            identifier: self,
            capability_choice: self.capability_choice(),
            kem_construction: self.kem_construction(),
            compatibility_statement_form: self.compatibility_statement_form(),
            collaborator_profile: self.collaborator_profile(),
            supported_scopes: self.supported_scopes(),
            capsule_geometry: self.capsule_geometry(),
            reissue_hop_bound: self.reissue_hop_bound(),
            effect_posture: KemEffectPosture::PureInProcessZeroIrreversibleEffects,
            crash_repetition: KemCrashRepetition::StatelessSafeRerun,
            runtime_failure_posture:
                KemRuntimeFailurePosture::PreOutputRefusalWithSingleUseMoveRecovery,
            admitted_credential_forms: self.admitted_credential_forms().iter().copied().collect(),
        })
    }
}

impl_closed_identifier_admissions!(
    KemIdentifier,
    KemIdentifierAdmissionReturn,
    KemDeclarationDomain::MemberIdentifier
);
