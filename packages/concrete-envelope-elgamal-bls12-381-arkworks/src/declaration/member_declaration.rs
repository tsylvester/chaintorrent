//! Read-only static projections, four-operation slot lookup, and compatibility predicates for [`ElgamalBls12_381ArkworksDeclaration`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseScope};
use envelope_port::declaration::{
    EnvelopeChannelRole, EnvelopeFinalityMode, EnvelopeIdentifier, EnvelopeMemberDeclaration,
    EnvelopeOperation, EnvelopeOperationSlotDeclaration,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier,
    SuiteEnvelopeConstructionIdentifier, SuiteHashToScalarIdentifier,
    SuiteTargetGroupEncodingIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, ParameterSetDigestFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, PopStatementFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::key_commitment::DidKeyAgreementSuiteIdentifier;

use crate::settings::ElgamalBls12_381ArkworksSettings;

use super::interface::{ElgamalBls12_381ArkworksDeclaration, ElgamalBls12_381InnerSelections};

impl ElgamalBls12_381ArkworksDeclaration {
    /// Returns the admitted zero-setting configuration bound into this static declaration (`CR-04`).
    #[must_use]
    pub const fn settings(&self) -> ElgamalBls12_381ArkworksSettings {
        self.settings
    }

    /// Borrows the validated upstream [`EnvelopeMemberDeclaration`] for [`EnvelopeIdentifier::ElgamalBls12_381Arkworks`] (`CR-04`, `LC-08`).
    #[must_use]
    pub const fn member_declaration(&self) -> &EnvelopeMemberDeclaration {
        &self.member_declaration
    }

    /// Returns the fixed [`EnvelopeIdentifier::ElgamalBls12_381Arkworks`] member identifier.
    #[must_use]
    pub const fn identifier(&self) -> EnvelopeIdentifier {
        self.member_declaration.identifier()
    }

    /// Returns the fixed [`EnvelopeChannelRole::RecipientDelivery`] channel role.
    #[must_use]
    pub const fn channel_role(&self) -> EnvelopeChannelRole {
        self.member_declaration.channel_role()
    }

    /// Returns the fixed [`EnvelopeAlgebraIdentifier::ElGamalBls12_381`] envelope algebra.
    #[must_use]
    pub const fn envelope_algebra(&self) -> EnvelopeAlgebraIdentifier {
        self.member_declaration.envelope_algebra()
    }

    /// Returns the fixed [`EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient`] public-key form.
    #[must_use]
    pub const fn public_key_form(&self) -> EnvelopePublicKeyFormDescriptor {
        self.member_declaration.public_key_form()
    }

    /// Returns the fixed [`EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient`] secret-key form.
    #[must_use]
    pub const fn secret_key_form(&self) -> EnvelopeSecretKeyFormDescriptor {
        self.member_declaration.secret_key_form()
    }

    /// Returns the fixed [`PopStatementFormDescriptor::SchnorrBls12_381Pop`] proof-of-possession form.
    #[must_use]
    pub const fn pop_statement_form(&self) -> PopStatementFormDescriptor {
        self.member_declaration.pop_statement_form()
    }

    /// Returns the fixed [`SecretMaterialKind::RecipientEnvelopeSecret`] secret-key material kind.
    #[must_use]
    pub const fn secret_key_material_kind(&self) -> SecretMaterialKind {
        self.member_declaration.secret_key_material_kind()
    }

    /// Returns the fixed [`SecretCustodyClass::CustodyProtected`] secret-key custody class.
    #[must_use]
    pub const fn secret_key_custody_class(&self) -> SecretCustodyClass {
        self.member_declaration.secret_key_custody_class()
    }

    /// Returns `Some(AlgebraicCapabilityChoice::Bls12_381)`.
    #[must_use]
    pub const fn capability_choice(&self) -> Option<AlgebraicCapabilityChoice> {
        self.member_declaration.capability_choice()
    }

    /// Returns `Some(SuiteEnvelopeConstructionIdentifier::PairingElGamal)`.
    #[must_use]
    pub const fn suite_envelope_construction(&self) -> Option<SuiteEnvelopeConstructionIdentifier> {
        self.member_declaration.suite_envelope_construction()
    }

    /// Returns `Some(CompatibilityStatementFormDescriptor::ClassicalPairingLaunch)`.
    #[must_use]
    pub const fn compatibility_statement_form(
        &self,
    ) -> Option<CompatibilityStatementFormDescriptor> {
        self.member_declaration.compatibility_statement_form()
    }

    /// Returns the `W3C Controlled Identifiers v1.0` `keyAgreement` suite (`None` on classical `ElGamal`).
    #[must_use]
    pub const fn did_key_agreement_suite(&self) -> Option<DidKeyAgreementSuiteIdentifier> {
        self.member_declaration.did_key_agreement_suite()
    }

    /// Returns the fixed [`SuiteHashToScalarIdentifier::Keccak256`] scalar-hashing binding.
    #[must_use]
    pub const fn hash_to_scalar(&self) -> SuiteHashToScalarIdentifier {
        self.hash_to_scalar
    }

    /// Returns the fixed [`SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537`] target-group encoding binding.
    #[must_use]
    pub const fn target_group_encoding(&self) -> SuiteTargetGroupEncodingIdentifier {
        self.target_group_encoding
    }

    /// Returns the fixed [`CompatibilitySuiteIdFormDescriptor::CanonicalBytes64`] suite-identifier form.
    #[must_use]
    pub const fn compatibility_suite_id_form(&self) -> CompatibilitySuiteIdFormDescriptor {
        self.compatibility_suite_id_form
    }

    /// Returns the fixed [`ParameterSetDigestFormDescriptor::CanonicalBytes64`] parameter-set digest form.
    #[must_use]
    pub const fn parameter_set_digest_form(&self) -> ParameterSetDigestFormDescriptor {
        self.parameter_set_digest_form
    }

    /// Returns the fixed [`PrincipalIdFormDescriptor::EvmBytes20`] admitted principal identifier form.
    #[must_use]
    pub const fn admitted_principal_form(&self) -> PrincipalIdFormDescriptor {
        self.admitted_principal_form
    }

    /// Borrows the admitted single-use wrap commit scopes (`{AssetScope, EntitlementScope}`).
    #[must_use]
    pub const fn admitted_wrap_commit_scopes(&self) -> &BTreeSet<SingleUseScope> {
        &self.admitted_wrap_commit_scopes
    }

    /// Borrows the accepted bearer [`CredentialForm`] set (`{BonehBoyenBls12_381Asset, BonehBoyenBls12_381Entitlement}`).
    #[must_use]
    pub const fn accepted_credential_forms(&self) -> &BTreeSet<CredentialForm> {
        self.member_declaration.accepted_credential_forms()
    }

    /// Borrows the accepted wrapped [`EnvelopeProductFormDescriptor`] set.
    #[must_use]
    pub const fn accepted_envelope_forms(&self) -> &BTreeSet<EnvelopeProductFormDescriptor> {
        self.member_declaration.accepted_envelope_forms()
    }

    /// Borrows the accepted single-use [`WrapCoinsFormDescriptor`] set.
    #[must_use]
    pub const fn accepted_wrap_coins_forms(&self) -> &BTreeSet<WrapCoinsFormDescriptor> {
        self.member_declaration.accepted_wrap_coins_forms()
    }

    /// Borrows the accepted [`SingleUseCommitMode`] set (`{OutputEmission, HolderAssistedGrantEmission}`).
    #[must_use]
    pub const fn accepted_wrap_commit_modes(&self) -> &BTreeSet<SingleUseCommitMode> {
        self.member_declaration.accepted_wrap_commit_modes()
    }

    /// Borrows the admitted [`SuiteChainFormsIdentifier`] set (`{Evm}`).
    #[must_use]
    pub const fn admitted_chain_forms(&self) -> &BTreeSet<SuiteChainFormsIdentifier> {
        self.member_declaration.admitted_chain_forms()
    }

    /// Performs an exhaustive four-operation slot lookup over [`EnvelopeOperation`] without allocation.
    #[must_use]
    pub const fn operation_declaration(
        &self,
        operation: EnvelopeOperation,
    ) -> &EnvelopeOperationSlotDeclaration {
        self.member_declaration.operation_declaration(operation)
    }

    /// Borrows the validated inner-family selection bundle (`{Entropy, Hashing}`, zero `kdf-port`).
    #[must_use]
    pub const fn inner_selections(&self) -> &ElgamalBls12_381InnerSelections {
        &self.inner_selections
    }

    /// Reports whether this member performs irreversible effects (`false`).
    #[must_use]
    pub const fn performs_irreversible_effect(&self) -> bool {
        self.member_declaration.performs_irreversible_effect()
    }

    /// Returns the declared irreversible-effect finality mode (`None`).
    #[must_use]
    pub const fn finality_mode(&self) -> Option<EnvelopeFinalityMode> {
        self.member_declaration.finality_mode()
    }

    /// Reports whether a post-admission refusal can follow the member's own irreversible effect (`false`).
    #[must_use]
    pub const fn refusal_can_follow_own_effect(&self) -> bool {
        self.member_declaration.refusal_can_follow_own_effect()
    }

    /// Reports whether runtime post-admission `ValueRefusal` outcomes can occur (`true`).
    #[must_use]
    pub const fn can_raise_post_admission_refusal(&self) -> bool {
        self.member_declaration.can_raise_post_admission_refusal()
    }

    /// Checks whether `identity_scope` is admitted via its corresponding `BLS12-381` Boneh–Boyen credential form (`CR-04`).
    #[must_use]
    pub fn admits_identity_scope(&self, identity_scope: IdentityScope) -> bool {
        let credential_form = match identity_scope {
            IdentityScope::Asset => CredentialForm::BonehBoyenBls12_381Asset,
            IdentityScope::Entitlement => CredentialForm::BonehBoyenBls12_381Entitlement,
        };
        self.member_declaration
            .accepted_credential_forms()
            .contains(&credential_form)
    }

    /// Checks whether `credential_form` is admitted by this `BLS12-381` ElGamal concrete (`CR-04`).
    #[must_use]
    pub fn admits_credential_form(&self, credential_form: CredentialForm) -> bool {
        self.member_declaration
            .accepted_credential_forms()
            .contains(&credential_form)
    }

    /// Checks whether `chain_forms` is admitted by this classical `BLS12-381` ElGamal concrete, refusing `ChainPq` (`LC-08`).
    #[must_use]
    pub fn admits_chain_forms(&self, chain_forms: SuiteChainFormsIdentifier) -> bool {
        self.member_declaration
            .admitted_chain_forms()
            .contains(&chain_forms)
    }
}
