//! `Kmac256StaticDeclaration` constructors, scalar and effect-policy accessors, Option H1 `BTreeSet` capability projections, and cross-slot validation delegation for [`super`].

use std::collections::BTreeSet;

use crate::settings::{KMAC256_DECLARED_SETTING_COUNT, Kmac256Settings};
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{SingleUsePayloadKind, SingleUseScope};
use kdf_port::declaration::{KdfCrashRepetition, KdfFinalityDeclaration, KdfIdentifier};
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor,
    SidecarWrapSuiteIdentifier,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteKdfIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::piece_geometry::{CounterLayout, GroupIndexForm};

use super::interface::{
    KMAC256_DECLARATION_MEMBER, KMAC256_DECLARED_INNER_FAMILY_COUNT, KMAC256_SIDECAR_WRAP_SUITE,
    KMAC256_SUITE_KDF, Kmac256DeclarationError, Kmac256StaticDeclaration,
    Kmac256StaticDeclarationAdmittedParams, Kmac256StaticDeclarationConstructorParams,
    Kmac256StaticDeclarationTryNewReturn, Kmac256ValidateInvocationFormsParams,
    Kmac256ValidateInvocationFormsReturn, Kmac256ValidatedInvocationForms,
};

impl Kmac256StaticDeclaration {
    /// Canonical `kdf-port` member identifier declared by [`Kmac256StaticDeclaration`] ([`KdfIdentifier::Kmac256`]).
    pub const MEMBER: KdfIdentifier = KMAC256_DECLARATION_MEMBER;

    /// Canonical compatibility-suite KDF identifier bound to [`Kmac256StaticDeclaration`] ([`SuiteKdfIdentifier::Kmac256`]).
    pub const SUITE_KDF: SuiteKdfIdentifier = KMAC256_SUITE_KDF;

    /// Canonical Option H1 sidecar wrapping suite identifier bound to [`Kmac256StaticDeclaration`] ([`SidecarWrapSuiteIdentifier::Kmac256OptionH1`]).
    pub const SIDECAR_WRAP_SUITE: SidecarWrapSuiteIdentifier = KMAC256_SIDECAR_WRAP_SUITE;

    /// Number of operational configuration settings declared by [`Kmac256StaticDeclaration`] (`0_usize`).
    pub const DECLARED_SETTING_COUNT: usize = KMAC256_DECLARED_SETTING_COUNT;

    /// Number of inner family selections declared by [`Kmac256StaticDeclaration`] (`0_usize`).
    pub const DECLARED_INNER_FAMILY_COUNT: usize = KMAC256_DECLARED_INNER_FAMILY_COUNT;

    /// Constructs [`Kmac256StaticDeclaration`] infallibly from already-typed optional [`Kmac256Settings`].
    #[must_use]
    pub const fn from_admitted_settings(params: Kmac256StaticDeclarationAdmittedParams) -> Self {
        Self {
            admitted_settings: params.admitted_settings,
        }
    }

    /// Validates caller member, suite, and sidecar-wrap-suite identifiers against Option H1 `KMAC256` ahead of constructing [`Kmac256StaticDeclaration`].
    pub fn try_new(
        params: Kmac256StaticDeclarationConstructorParams,
    ) -> Kmac256StaticDeclarationTryNewReturn {
        match params.member {
            KdfIdentifier::Kmac256 => {}
            KdfIdentifier::Blake3Keyed => {
                return Err(Kmac256DeclarationError::MemberMismatch {
                    expected_member: KdfIdentifier::Kmac256,
                    actual_member: KdfIdentifier::Blake3Keyed,
                });
            }
        }

        match params.suite_kdf {
            SuiteKdfIdentifier::Kmac256 => {}
            SuiteKdfIdentifier::Blake3Keyed => {
                return Err(Kmac256DeclarationError::SuiteIdentifierMismatch {
                    expected_suite_kdf: SuiteKdfIdentifier::Kmac256,
                    actual_suite_kdf: SuiteKdfIdentifier::Blake3Keyed,
                });
            }
        }

        match params.sidecar_wrap_suite {
            SidecarWrapSuiteIdentifier::Kmac256OptionH1 => {}
            SidecarWrapSuiteIdentifier::Blake3KeyedClassical => {
                return Err(Kmac256DeclarationError::WrapSuiteMismatch {
                    expected_wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
                    actual_wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
                });
            }
        }

        Ok(Self::from_admitted_settings(
            Kmac256StaticDeclarationAdmittedParams {
                admitted_settings: params.admitted_settings,
            },
        ))
    }

    /// Returns [`Self::MEMBER`] ([`KdfIdentifier::Kmac256`]).
    #[must_use]
    pub const fn member(self) -> KdfIdentifier {
        let _ = self.admitted_settings;
        Self::MEMBER
    }

    /// Returns [`Self::SUITE_KDF`] ([`SuiteKdfIdentifier::Kmac256`]).
    #[must_use]
    pub const fn suite_kdf(self) -> SuiteKdfIdentifier {
        let _ = self.admitted_settings;
        Self::SUITE_KDF
    }

    /// Returns [`Self::SIDECAR_WRAP_SUITE`] ([`SidecarWrapSuiteIdentifier::Kmac256OptionH1`]).
    #[must_use]
    pub const fn sidecar_wrap_suite(self) -> SidecarWrapSuiteIdentifier {
        let _ = self.admitted_settings;
        Self::SIDECAR_WRAP_SUITE
    }

    /// Returns the optional pre-admitted [`Kmac256Settings`] bound to this static declaration.
    #[must_use]
    pub const fn admitted_settings(self) -> Option<Kmac256Settings> {
        self.admitted_settings
    }

    /// Reports whether pre-admitted [`Kmac256Settings`] have been bound to this static declaration.
    #[must_use]
    pub const fn has_admitted_settings(self) -> bool {
        self.admitted_settings.is_some()
    }

    /// Returns `0_usize` both ahead of settings admission and by delegation to [`Kmac256Settings::declared_setting_count`].
    #[must_use]
    pub const fn declared_setting_count(self) -> usize {
        match self.admitted_settings {
            None => Self::DECLARED_SETTING_COUNT,
            Some(settings) => settings.declared_setting_count(),
        }
    }

    /// Returns [`Self::DECLARED_INNER_FAMILY_COUNT`] (`0_usize`).
    #[must_use]
    pub const fn declared_inner_family_count(self) -> usize {
        let _ = self.admitted_settings;
        Self::DECLARED_INNER_FAMILY_COUNT
    }

    /// Returns [`KdfFinalityDeclaration::NoIrreversibleEffect`].
    #[must_use]
    pub const fn finality(self) -> KdfFinalityDeclaration {
        let _ = self.admitted_settings;
        KdfFinalityDeclaration::NoIrreversibleEffect
    }

    /// Returns [`KdfCrashRepetition::StatelessDeterministic`].
    #[must_use]
    pub const fn crash_repetition(self) -> KdfCrashRepetition {
        let _ = self.admitted_settings;
        KdfCrashRepetition::StatelessDeterministic
    }

    /// Projects all `3` [`CompatibilityStatementFormDescriptor`] variants admitted by Option H1 `KMAC256`.
    #[must_use]
    pub fn admitted_statement_forms(self) -> BTreeSet<CompatibilityStatementFormDescriptor> {
        let _ = self.admitted_settings;
        CompatibilityStatementFormDescriptor::ALL
            .into_iter()
            .collect()
    }

    /// Projects all `5` [`AlgebraicCapabilityChoice`] variants admitted by [`SuiteKdfIdentifier::Kmac256`].
    #[must_use]
    pub fn admitted_capability_choices(self) -> BTreeSet<AlgebraicCapabilityChoice> {
        AlgebraicCapabilityChoice::ALL
            .into_iter()
            .filter(|&choice| self.suite_kdf().admits_capability_choice(choice))
            .collect()
    }

    /// Projects both [`IdentityScope`] variants (`Asset` and `Entitlement`) admitted by `KMAC256`.
    #[must_use]
    pub fn admitted_identity_scopes(self) -> BTreeSet<IdentityScope> {
        let _ = self.admitted_settings;
        IdentityScope::ALL.into_iter().collect()
    }

    /// Projects all `7` [`CredentialForm`] variants admitted by [`SidecarWrapSuiteIdentifier::Kmac256OptionH1`].
    #[must_use]
    pub fn admitted_credential_forms(self) -> BTreeSet<CredentialForm> {
        CredentialForm::ALL
            .into_iter()
            .filter(|&form| self.sidecar_wrap_suite().admits_credential_form(form))
            .collect()
    }

    /// Projects both [`CounterLayout`] variants admitted for piece-group and sidecar derivations.
    #[must_use]
    pub fn admitted_counter_layouts(self) -> BTreeSet<CounterLayout> {
        let _ = self.admitted_settings;
        CounterLayout::ALL.into_iter().collect()
    }

    /// Projects both [`GroupIndexForm`] variants admitted for structured derivation contexts.
    #[must_use]
    pub fn admitted_group_index_forms(self) -> BTreeSet<GroupIndexForm> {
        let _ = self.admitted_settings;
        GroupIndexForm::ALL.into_iter().collect()
    }

    /// Projects the canonical [`DeploymentIdFormDescriptor`] set admitted by `KMAC256`.
    #[must_use]
    pub fn admitted_deployment_id_forms(self) -> BTreeSet<DeploymentIdFormDescriptor> {
        let _ = self.admitted_settings;
        DeploymentIdFormDescriptor::ALL.into_iter().collect()
    }

    /// Projects the canonical [`ParameterSetDigestFormDescriptor`] set admitted by `KMAC256`.
    #[must_use]
    pub fn admitted_parameter_set_digest_forms(self) -> BTreeSet<ParameterSetDigestFormDescriptor> {
        let _ = self.admitted_settings;
        ParameterSetDigestFormDescriptor::ALL.into_iter().collect()
    }

    /// Projects both [`SecretCustodyClass`] variants (`CustodyProtected` and `MemoryOnly`) admitted by `KMAC256`.
    #[must_use]
    pub fn admitted_secret_custody_classes(self) -> BTreeSet<SecretCustodyClass> {
        let _ = self.admitted_settings;
        SecretCustodyClass::ALL.into_iter().collect()
    }

    /// Projects all `16` [`SecretMaterialKind`] variants admitted as `KMAC256` input key material.
    #[must_use]
    pub fn admitted_key_material_kinds(self) -> BTreeSet<SecretMaterialKind> {
        let _ = self.admitted_settings;
        SecretMaterialKind::ALL.into_iter().collect()
    }

    /// Projects the `15` [`SecretMaterialKind`] variants admitted as `KMAC256` derived output material, excluding [`SecretMaterialKind::DecryptedCredential`].
    #[must_use]
    pub fn admitted_output_material_kinds(self) -> BTreeSet<SecretMaterialKind> {
        let _ = self.admitted_settings;
        SecretMaterialKind::ALL
            .into_iter()
            .filter(|&kind| match kind {
                SecretMaterialKind::DecryptedCredential => false,
                SecretMaterialKind::IdentitySigningKey
                | SecretMaterialKind::PostQuantumAnchorKey
                | SecretMaterialKind::RecipientEnvelopeSecret
                | SecretMaterialKind::IssuanceSecret
                | SecretMaterialKind::HolderSeed
                | SecretMaterialKind::PublisherDerivationSeed
                | SecretMaterialKind::WrappingKey
                | SecretMaterialKind::PieceGroupKey
                | SecretMaterialKind::VerificationSecret
                | SecretMaterialKind::CipherState
                | SecretMaterialKind::EphemeralPairingSecret
                | SecretMaterialKind::TrapdoorSetupIntermediate
                | SecretMaterialKind::ProtocolWitness
                | SecretMaterialKind::DerivedKeyMaterial
                | SecretMaterialKind::EntropyDraw => true,
            })
            .collect()
    }

    /// Projects `{SingleUsePayloadKind::Secret}` as the sole confidentiality classification admitted for single-use `KMAC256` keys and outputs.
    #[must_use]
    pub fn admitted_single_use_payload_kinds(self) -> BTreeSet<SingleUsePayloadKind> {
        let _ = self.admitted_settings;
        SingleUsePayloadKind::ALL
            .into_iter()
            .filter(|&kind| match kind {
                SingleUsePayloadKind::Secret => true,
                SingleUsePayloadKind::Public => false,
            })
            .collect()
    }

    /// Projects all `3` [`SingleUseScope`] variants admitted by `KMAC256`.
    #[must_use]
    pub fn admitted_single_use_scopes(self) -> BTreeSet<SingleUseScope> {
        let _ = self.admitted_settings;
        SingleUseScope::ALL.into_iter().collect()
    }

    /// Projects all `7` [`EncapsulatedKeyFormDescriptor`] variants admitted across Option H1 key and output slots.
    #[must_use]
    pub fn admitted_encapsulated_key_forms(self) -> BTreeSet<EncapsulatedKeyFormDescriptor> {
        let _ = self.admitted_settings;
        EncapsulatedKeyFormDescriptor::ALL.into_iter().collect()
    }

    /// Projects both [`PieceGroupKeyFormDescriptor`] variants admitted for symmetric piece-group key emission.
    #[must_use]
    pub fn admitted_piece_group_key_forms(self) -> BTreeSet<PieceGroupKeyFormDescriptor> {
        let _ = self.admitted_settings;
        PieceGroupKeyFormDescriptor::ALL.into_iter().collect()
    }

    /// Projects `{CapsuleFormDescriptor::AlternativeDDualEntitlement}` as the sole capsule form admitted on `DualKemCapsuleTranscript` contexts.
    #[must_use]
    pub fn admitted_dual_kem_capsule_forms(self) -> BTreeSet<CapsuleFormDescriptor> {
        let _ = self.admitted_settings;
        CapsuleFormDescriptor::ALL
            .into_iter()
            .filter(|&form| match form {
                CapsuleFormDescriptor::AlternativeDDualEntitlement => true,
                CapsuleFormDescriptor::C12MpCat5Asset
                | CapsuleFormDescriptor::BonehBoyenBls12_381Asset
                | CapsuleFormDescriptor::BonehBoyenBls12_381Entitlement
                | CapsuleFormDescriptor::BonehBoyenBn254Asset
                | CapsuleFormDescriptor::BonehBoyenBn254Entitlement
                | CapsuleFormDescriptor::C12MpCat3Asset => false,
            })
            .collect()
    }

    /// Delegates Option H1 cross-slot invocation-form validation to [`Kmac256ValidatedInvocationForms::try_new`].
    pub fn validate_declared_invocation_forms(
        self,
        params: Kmac256ValidateInvocationFormsParams,
    ) -> Kmac256ValidateInvocationFormsReturn {
        let _ = self.admitted_settings;
        Kmac256ValidatedInvocationForms::try_new(params)
    }
}
