//! Uniquely owned thread-safe secret-free [`DeliveryProofDeclarationError`] for [`super`].

use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};
use protocol_products::delivery_statements::{
    DeliveryPurpose, DeliveryStatementsError, VerifierForm,
};
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;

use super::interface::{
    DeliveryProofDeclarationDomain, DeliveryProofIdentifier, DeliveryProofInputSlot,
    DeliveryProofOperationKind,
};

/// Uniquely owned thread-safe secret-free error surface for [`super`] (`Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes).
///
/// # Examples
///
/// ```
/// // Covers: CR-09, S32, X31, BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE
/// // Contract: Display on DeliveryProofDeclarationError renders canonical identifier spellings and Error::source surfaces DeliveryStatementsError intact.
/// // Arrange: one leaf HolderAssistedGrantRefusedForEntitlementScope error and one wrapped DeliveryStatements error.
/// // Act: render Display text and inspect std::error::Error::source on both errors.
/// // Assert: leaf error returns None from source() and names "alternative_d_dual_entitlement"; wrapped error returns Some(&inner).
/// use std::error::Error;
/// use proof_port::declaration::DeliveryProofDeclarationError;
/// use protocol_products::credential_forms::{CredentialForm, IdentityScope};
/// use protocol_products::delivery_statements::DeliveryStatementsError;
///
/// // Arrange
/// let leaf = DeliveryProofDeclarationError::HolderAssistedGrantRefusedForEntitlementScope {
///     credential_form: CredentialForm::AlternativeDDualEntitlement,
///     identity_scope: IdentityScope::Entitlement,
/// };
/// let inner = DeliveryStatementsError::ZeroChainId;
/// let wrapped = DeliveryProofDeclarationError::DeliveryStatements(inner.clone());
///
/// // Act
/// let leaf_text = leaf.to_string();
/// let wrapped_source = wrapped
///     .source()
///     .and_then(|err| err.downcast_ref::<DeliveryStatementsError>());
///
/// // Assert
/// assert!(leaf_text.contains("alternative_d_dual_entitlement"));
/// assert!(leaf_text.contains("entitlement_scope"));
/// assert!(leaf.source().is_none());
/// assert_eq!(wrapped_source, Some(&inner));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeliveryProofDeclarationError {
    /// Underlying [`protocol_products::delivery_statements`] statement-form or proof-form resolution refusal.
    DeliveryStatements(DeliveryStatementsError),
    /// Boundary text matched no closed variant in `domain`.
    UnknownIdentifierName {
        /// Closed identifier domain rejecting `unrecognized_name`.
        domain: DeliveryProofDeclarationDomain,
        /// Unrecognized boundary spelling.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no closed variant in `domain` (including reserved `0_u8`).
    UnknownWireCode {
        /// Closed identifier domain rejecting `wire_code`.
        domain: DeliveryProofDeclarationDomain,
        /// Unrecognized `u8` wire code.
        wire_code: u8,
    },
    /// `Lnp22QromSoundnessProfile::try_new` rejected a non-unit norm-lifting relaxation `c_bar != 1` (`CD-02`, `CR-09`).
    NonUnitLnp22NormRelaxation {
        /// Attempted non-unit `c_bar` value.
        attempted_c_bar: u8,
    },
    /// `Lnp22QromSoundnessProfile::try_new` rejected a non-unit binary-decomposition slack `alpha != 1` (`CR-09`).
    NonUnitLnp22NormSlack {
        /// Attempted non-unit `alpha_slack` value.
        attempted_alpha_slack: u8,
    },
    /// `Lnp22QromSoundnessProfile::try_new` rejected a Fiat-Shamir round count other than `4` (`CR-09`).
    InvalidLnp22FiatShamirRoundCount {
        /// Required canonical QROM Fiat-Shamir round count (`4`).
        expected_rounds: u8,
        /// Attempted Fiat-Shamir round count.
        actual_rounds: u8,
    },
    /// `Lnp22QromSoundnessProfile::try_new` rejected a challenge digest width other than `512` bits (`CR-09`).
    InvalidLnp22ChallengeDigestBits {
        /// Required canonical challenge digest width in bits (`512`).
        expected_bits: u16,
        /// Attempted challenge digest width in bits.
        actual_bits: u16,
    },
    /// `Lnp22QromSoundnessProfile::try_new` rejected nonzero outer `t`-fold parallel repetition (`X31`).
    OuterParallelRepetitionForbidden {
        /// Attempted nonzero outer repetition count.
        attempted_repetitions: u8,
    },
    /// Lattice or hybrid member declaration omitted its required `Lnp22QromSoundnessProfile` (`CR-09`, `S32`, `X31`).
    MissingLnp22SoundnessProfile {
        /// Lattice or hybrid [`DeliveryProofIdentifier`] missing its soundness profile.
        identifier: DeliveryProofIdentifier,
    },
    /// Classical pairing `Schnorr*` member declaration supplied an unexpected `Lnp22QromSoundnessProfile`.
    UnexpectedLnp22SoundnessProfile {
        /// Classical [`DeliveryProofIdentifier`] carrying an unexpected lattice soundness profile.
        identifier: DeliveryProofIdentifier,
    },
    /// Member declaration supplied a `Q17g` pairwise device-pairing envelope algebra rather than a recipient delivery algebra.
    NonRecipientEnvelopeAlgebra {
        /// Rejected non-recipient [`EnvelopeAlgebraIdentifier`].
        envelope_algebra: EnvelopeAlgebraIdentifier,
    },
    /// Required admitted form set on `DeliveryProofMemberDeclarationParams` was empty.
    EmptyAdmittedFormSet {
        /// [`DeliveryProofIdentifier`] whose declaration carried an empty form set.
        identifier: DeliveryProofIdentifier,
        /// Named [`DeliveryProofInputSlot`] lacking admitted forms.
        slot: DeliveryProofInputSlot,
    },
    /// `DeliveryProofMemberDeclarationParams::capability_choice` disagreed with `identifier.capability_choice()`.
    DeclarationCapabilityMismatch {
        /// Declared [`DeliveryProofIdentifier`].
        identifier: DeliveryProofIdentifier,
        /// Expected [`AlgebraicCapabilityChoice`] projected by `identifier`.
        expected_choice: AlgebraicCapabilityChoice,
        /// Actual [`AlgebraicCapabilityChoice`] supplied in `params`.
        actual_choice: AlgebraicCapabilityChoice,
    },
    /// Member declaration construction, chaining, soundness, or admitted slot forms contradicted `identifier` or upstream suite predicates.
    DeclarationConstructionMismatch {
        /// [`DeliveryProofIdentifier`] whose construction or slot-form invariants failed.
        identifier: DeliveryProofIdentifier,
    },
    /// Member declaration `hash_to_scalar` or `target_group_encoding` collaborator disagreed with `identifier`.
    DeclarationCollaboratorMismatch {
        /// [`DeliveryProofIdentifier`] whose pairing collaborator projections failed.
        identifier: DeliveryProofIdentifier,
    },
    /// `resolve_slot_profile` rejected a [`VerifierForm`] outside the member's `admitted_verifier_forms`.
    UnadmittedVerifierForm {
        /// [`DeliveryProofIdentifier`] refusing `verifier_form`.
        identifier: DeliveryProofIdentifier,
        /// Unadmitted [`VerifierForm`].
        verifier_form: VerifierForm,
    },
    /// `resolve_slot_profile` rejected a [`CredentialForm`] outside the member's `admitted_credential_forms`.
    UnadmittedCredentialForm {
        /// [`DeliveryProofIdentifier`] refusing `credential_form`.
        identifier: DeliveryProofIdentifier,
        /// Unadmitted [`CredentialForm`].
        credential_form: CredentialForm,
    },
    /// `resolve_slot_profile` rejected a `(verifier_form, credential_form)` pair failing `VerifierForm::admits_credential_form`.
    IncompatibleVerifierAndCredentialForm {
        /// Requested [`VerifierForm`].
        verifier_form: VerifierForm,
        /// Incompatible [`CredentialForm`].
        credential_form: CredentialForm,
    },
    /// `resolve_slot_profile` rejected a [`SuiteChainFormsIdentifier`] outside the member's `admitted_chain_forms` (`CR-09`).
    UnadmittedChainForms {
        /// [`DeliveryProofIdentifier`] refusing `chain_forms`.
        identifier: DeliveryProofIdentifier,
        /// Unadmitted [`SuiteChainFormsIdentifier`].
        chain_forms: SuiteChainFormsIdentifier,
    },
    /// `resolve_slot_profile` rejected an operation/purpose combination disallowed by [`DeliveryProofOperationKind::admits_purpose`].
    DisallowedPurposeForOperation {
        /// Requested [`DeliveryProofOperationKind`].
        operation: DeliveryProofOperationKind,
        /// Disallowed [`DeliveryPurpose`].
        purpose: DeliveryPurpose,
    },
    /// `resolve_slot_profile` refused holder-assisted [`DeliveryPurpose::Grant`] under [`IdentityScope::Entitlement`] (`S32`).
    HolderAssistedGrantRefusedForEntitlementScope {
        /// Entitlement-scoped [`CredentialForm`].
        credential_form: CredentialForm,
        /// Rejected [`IdentityScope`] ([`IdentityScope::Entitlement`]).
        identity_scope: IdentityScope,
    },
}
