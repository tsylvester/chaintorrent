//! Uniquely owned secret-free thread-safe [`DeliveryProofCompositionRefusal`] for [`super`].

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier,
    SuiteEnvelopeConstructionIdentifier, SuiteHashToScalarIdentifier,
    SuiteKemConstructionIdentifier, SuiteProofConstructionIdentifier,
    SuiteTargetGroupEncodingIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope, ParameterSetFormDescriptor,
    ReissueWitnessFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor,
    DeliveryStatementVersion, VerifierForm,
};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, WrapCoinsFormDescriptor,
};

use crate::declaration::{
    DeliveryProofDeclarationError, DeliveryProofInputSlot, DeliveryProofIntervalSlotForms,
    DeliveryProofOperationKind,
};

/// Uniquely owned secret-free thread-safe composition refusal for [`super::accept_delivery_proof_forms`] (`Send + Sync + 'static`, holding zero `Arc`/`Rc` handles, zero closed-set text strings, and zero raw secret bytes, distinct from runtime value refusals).
///
/// # Examples
///
/// ```
/// // Covers: CR-09, IC-05, S32, BRANCH-ACCEPT-STAGE-DECLARATION-REFUSED, BRANCH-COMPOSITION-REFUSAL-DISPLAY-AND-SOURCE
/// // Contract: accept_delivery_proof_forms refuses holder-assisted Grant under IdentityScope::Entitlement via StageDeclaration, surfacing DeliveryProofDeclarationError through Error::source and rendering secret-free Display diagnostics.
/// // Arrange: canonical DualLnp22SchnorrBls12_381 declaration with a disallowed ProveTransfer Grant stage plan and a leaf NonRecipientEnvelopeAlgebra refusal.
/// // Act: invoke accept_delivery_proof_forms on the disallowed Grant stage and inspect Display and Error::source on both refusals.
/// // Assert: accept_delivery_proof_forms returns StageDeclaration(HolderAssistedGrantRefusedForEntitlementScope), source() downcasts to &expected_inner, leaf source() is None, and Display renders canonical "alternative_d_dual_entitlement" and "ml_kem_1024_pairwise" spellings.
/// use std::error::Error;
/// use proof_port::acceptance::{
///     DeliveryProofAcceptanceDeps, DeliveryProofAcceptanceParams,
///     DeliveryProofAcceptancePayload, DeliveryProofCompositionRefusal,
///     accept_delivery_proof_forms,
/// };
/// use proof_port::declaration::{
///     DeliveryProofDeclarationError, DeliveryProofIdentifier, DeliveryProofInputFormSet,
///     DeliveryProofInputSlot, DeliveryProofMemberDeclaration, DeliveryProofOperationKind,
///     DeliveryProofStagePlanParams,
/// };
/// use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
/// use protocol_products::credential_forms::{
///     CredentialForm, IdentityScope, ParameterSetFormDescriptor,
/// };
/// use protocol_products::delivery_statements::{
///     DeliveryPurpose, DeliveryStatementFormDescriptor, VerifierForm,
/// };
/// use protocol_products::deployment_identity::{
///     EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
/// };
/// use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
///
/// // Arrange
/// let declaration = DeliveryProofMemberDeclaration::try_new(
///     DeliveryProofIdentifier::DualLnp22SchnorrBls12_381.declaration_params()?,
/// )?;
/// let expected_inner = DeliveryProofDeclarationError::HolderAssistedGrantRefusedForEntitlementScope {
///     credential_form: CredentialForm::AlternativeDDualEntitlement,
///     identity_scope: IdentityScope::Entitlement,
/// };
/// let placeholder_inputs = DeliveryProofInputFormSet {
///     parameter_set_form: ParameterSetFormDescriptor::AlternativeDDualEntitlement,
///     statement_form: DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer,
///     principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
///     entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
///     interval_forms: declaration.interval_forms_for_purpose(DeliveryPurpose::Grant),
///     single_use_witness_form: None,
///     witness_single_use_descriptor: None,
///     single_use_wrap_coins_form: None,
///     wrap_coins_single_use_descriptor: None,
///     author_envelope_secret_key_form: None,
///     author_secret_descriptor: None,
///     delivery_proof_form: None,
/// };
/// let leaf = DeliveryProofCompositionRefusal::NonRecipientEnvelopeAlgebra {
///     slot: DeliveryProofInputSlot::SingleUseWrapCoins,
///     actual_algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
/// };
///
/// // Act
/// let outcome = accept_delivery_proof_forms(
///     &DeliveryProofAcceptanceDeps,
///     DeliveryProofAcceptanceParams {
///         declaration,
///         plan_params: DeliveryProofStagePlanParams {
///             operation: DeliveryProofOperationKind::ProveTransfer,
///             purpose: DeliveryPurpose::Grant,
///             verifier_form: VerifierForm::AlternativeDConjunctiveRegimeB,
///             credential_form: CredentialForm::AlternativeDDualEntitlement,
///             chain_forms: SuiteChainFormsIdentifier::ChainPq,
///         },
///     },
///     DeliveryProofAcceptancePayload {
///         input_forms: placeholder_inputs,
///         companion_forms: None,
///     },
/// );
///
/// // Assert
/// assert_eq!(
///     outcome,
///     Err(DeliveryProofCompositionRefusal::StageDeclaration(expected_inner.clone()))
/// );
/// if let Err(refusal) = outcome {
///     let recovered = refusal
///         .source()
///         .and_then(|err| err.downcast_ref::<DeliveryProofDeclarationError>());
///     assert_eq!(recovered, Some(&expected_inner));
///     assert!(refusal.to_string().contains("alternative_d_dual_entitlement"));
/// }
/// assert!(leaf.source().is_none());
/// assert!(leaf.to_string().contains("ml_kem_1024_pairwise"));
/// # Ok::<(), DeliveryProofDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeliveryProofCompositionRefusal {
    /// Stage plan parameters failed [`crate::declaration::DeliveryProofMemberDeclaration::resolve_slot_profile`] (surfaced intact via [`std::error::Error::source`]).
    StageDeclaration(DeliveryProofDeclarationError),
    /// `ParameterSet` slot descriptor disagreed with the resolved stage parameter-set form.
    ParameterSetFormMismatch {
        /// Expected [`ParameterSetFormDescriptor`] for the resolved stage.
        expected_form: ParameterSetFormDescriptor,
        /// Actual [`ParameterSetFormDescriptor`] supplied on `ParameterSet`.
        actual_form: ParameterSetFormDescriptor,
    },
    /// `DeliveryStatement` slot descriptor disagreed with the resolved stage statement form.
    DeliveryStatementFormMismatch {
        /// Expected [`DeliveryStatementFormDescriptor`] for the resolved stage.
        expected_form: DeliveryStatementFormDescriptor,
        /// Actual [`DeliveryStatementFormDescriptor`] supplied on `DeliveryStatement`.
        actual_form: DeliveryStatementFormDescriptor,
    },
    /// Principal addressing-width descriptor disagreed with `chain_forms`.
    PrincipalFormMismatch {
        /// Requested [`SuiteChainFormsIdentifier`].
        chain_forms: SuiteChainFormsIdentifier,
        /// Expected [`PrincipalIdFormDescriptor`] for `chain_forms`.
        expected_form: PrincipalIdFormDescriptor,
        /// Actual [`PrincipalIdFormDescriptor`] supplied in `input_forms`.
        actual_form: PrincipalIdFormDescriptor,
    },
    /// Entitlement addressing-width descriptor disagreed with `chain_forms`.
    EntitlementFormMismatch {
        /// Requested [`SuiteChainFormsIdentifier`].
        chain_forms: SuiteChainFormsIdentifier,
        /// Expected [`EntitlementIdFormDescriptor`] for `chain_forms`.
        expected_form: EntitlementIdFormDescriptor,
        /// Actual [`EntitlementIdFormDescriptor`] supplied in `input_forms`.
        actual_form: EntitlementIdFormDescriptor,
    },
    /// `(old_interval_form, new_interval_form)` descriptors disagreed with `purpose`.
    IntervalSlotFormsMismatch {
        /// Requested [`DeliveryPurpose`].
        purpose: DeliveryPurpose,
        /// Expected [`DeliveryProofIntervalSlotForms`] for `purpose`.
        expected_forms: DeliveryProofIntervalSlotForms,
        /// Actual [`DeliveryProofIntervalSlotForms`] supplied in `input_forms`.
        actual_forms: DeliveryProofIntervalSlotForms,
    },
    /// Operation-required input slot was `None`.
    MissingRequiredInputSlot {
        /// Requested [`DeliveryProofOperationKind`].
        operation: DeliveryProofOperationKind,
        /// Missing required [`DeliveryProofInputSlot`].
        slot: DeliveryProofInputSlot,
    },
    /// Operation-forbidden input slot carried `Some(...)` on its product form or wrapper descriptor.
    UnexpectedInputSlot {
        /// Requested [`DeliveryProofOperationKind`].
        operation: DeliveryProofOperationKind,
        /// Unexpected populated [`DeliveryProofInputSlot`].
        slot: DeliveryProofInputSlot,
    },
    /// Input or companion slot supplied a `Q17g` pairwise device-pairing envelope algebra rather than a recipient delivery algebra (`IC-05`).
    NonRecipientEnvelopeAlgebra {
        /// [`DeliveryProofInputSlot`] where the non-recipient algebra appeared.
        slot: DeliveryProofInputSlot,
        /// Rejected non-recipient [`EnvelopeAlgebraIdentifier`].
        actual_algebra: EnvelopeAlgebraIdentifier,
    },
    /// `SingleUseWitness` product form disagreed with the stage's expected reissue-witness form.
    WitnessFormMismatch {
        /// Expected [`ReissueWitnessFormDescriptor`].
        expected_form: ReissueWitnessFormDescriptor,
        /// Actual [`ReissueWitnessFormDescriptor`] supplied on `SingleUseWitness`.
        actual_form: ReissueWitnessFormDescriptor,
    },
    /// `SingleUseWrapCoins` product form disagreed with the stage's expected wrap-coins form.
    WrapCoinsFormMismatch {
        /// Expected [`WrapCoinsFormDescriptor`].
        expected_form: WrapCoinsFormDescriptor,
        /// Actual [`WrapCoinsFormDescriptor`] supplied on `SingleUseWrapCoins`.
        actual_form: WrapCoinsFormDescriptor,
    },
    /// `AuthorEnvelopeSecretKey` product form disagreed with the chained transfer stage's expected secret-key form.
    AuthorSecretKeyFormMismatch {
        /// Expected [`EnvelopeSecretKeyFormDescriptor`].
        expected_form: EnvelopeSecretKeyFormDescriptor,
        /// Actual [`EnvelopeSecretKeyFormDescriptor`] supplied on `AuthorEnvelopeSecretKey`.
        actual_form: EnvelopeSecretKeyFormDescriptor,
    },
    /// `DeliveryProof` input form disagreed with `Verify` stage's expected proof form.
    DeliveryProofFormMismatch {
        /// Expected [`DeliveryProofFormDescriptor`].
        expected_form: DeliveryProofFormDescriptor,
        /// Actual [`DeliveryProofFormDescriptor`] supplied on `DeliveryProof`.
        actual_form: DeliveryProofFormDescriptor,
    },
    /// Accompanied single-use or secret wrapper descriptor carried `0` bytes or exceeded the slot's encoded byte ceiling.
    WrapperByteLengthOutOfBounds {
        /// [`DeliveryProofInputSlot`] whose wrapper byte length violated bounds.
        slot: DeliveryProofInputSlot,
        /// Inclusive minimum encoded byte length (`1`).
        min_bytes: usize,
        /// Inclusive maximum encoded byte length for `slot`.
        max_bytes: usize,
        /// Declared byte length on the rejected wrapper descriptor.
        actual_bytes: usize,
    },
    /// Single-use wrapper custody descriptor disagreed on scope, payload kind, material kind, or custody class.
    SingleUseWrapperDescriptorMismatch {
        /// [`DeliveryProofInputSlot`] (`SingleUseWitness` or `SingleUseWrapCoins`) carrying the mismatched wrapper descriptor.
        slot: DeliveryProofInputSlot,
        /// Expected [`SingleUseFormDescriptor`] at `actual_descriptor.declared_byte_length()`.
        expected_descriptor: SingleUseFormDescriptor,
        /// Actual [`SingleUseFormDescriptor`] supplied on `slot`.
        actual_descriptor: SingleUseFormDescriptor,
    },
    /// Chained-transfer author envelope secret wrapper descriptor disagreed on material kind or custody class.
    AuthorSecretDescriptorMismatch {
        /// Expected [`SecretFormDescriptor`] (`RecipientEnvelopeSecret`, `CustodyProtected`) at `actual_descriptor.declared_byte_length()`.
        expected_descriptor: SecretFormDescriptor,
        /// Actual [`SecretFormDescriptor`] supplied on `AuthorEnvelopeSecretKey`.
        actual_descriptor: SecretFormDescriptor,
    },
    /// Cross-family companion KEM construction, credential form, identity scope, or capability choice disagreed with the stage.
    CompanionKemMismatch {
        /// Expected [`SuiteKemConstructionIdentifier`].
        expected_construction: SuiteKemConstructionIdentifier,
        /// Actual companion [`SuiteKemConstructionIdentifier`].
        actual_construction: SuiteKemConstructionIdentifier,
        /// Expected [`CredentialForm`].
        expected_credential_form: CredentialForm,
        /// Actual companion [`CredentialForm`].
        actual_credential_form: CredentialForm,
        /// Expected [`IdentityScope`].
        expected_identity_scope: IdentityScope,
        /// Actual companion [`IdentityScope`].
        actual_identity_scope: IdentityScope,
        /// Expected [`AlgebraicCapabilityChoice`].
        expected_capability_choice: AlgebraicCapabilityChoice,
        /// Actual companion [`AlgebraicCapabilityChoice`].
        actual_capability_choice: AlgebraicCapabilityChoice,
    },
    /// Cross-family companion recipient-envelope construction, algebra, public-key form, or envelope product form disagreed with the stage.
    CompanionEnvelopeMismatch {
        /// Expected [`SuiteEnvelopeConstructionIdentifier`].
        expected_construction: SuiteEnvelopeConstructionIdentifier,
        /// Actual companion [`SuiteEnvelopeConstructionIdentifier`].
        actual_construction: SuiteEnvelopeConstructionIdentifier,
        /// Expected recipient [`EnvelopeAlgebraIdentifier`].
        expected_algebra: EnvelopeAlgebraIdentifier,
        /// Actual companion [`EnvelopeAlgebraIdentifier`].
        actual_algebra: EnvelopeAlgebraIdentifier,
        /// Expected [`EnvelopePublicKeyFormDescriptor`].
        expected_public_key_form: EnvelopePublicKeyFormDescriptor,
        /// Actual companion [`EnvelopePublicKeyFormDescriptor`].
        actual_public_key_form: EnvelopePublicKeyFormDescriptor,
        /// Expected [`EnvelopeProductFormDescriptor`].
        expected_envelope_form: EnvelopeProductFormDescriptor,
        /// Actual companion [`EnvelopeProductFormDescriptor`].
        actual_envelope_form: EnvelopeProductFormDescriptor,
    },
    /// Cross-family companion chain-forms profile, principal/entitlement width, statement version, or ledger verifier form disagreed with the stage.
    CompanionChainOrVerifierMismatch {
        /// Expected [`SuiteChainFormsIdentifier`].
        expected_chain_forms: SuiteChainFormsIdentifier,
        /// Actual companion [`SuiteChainFormsIdentifier`].
        actual_chain_forms: SuiteChainFormsIdentifier,
        /// Expected [`PrincipalIdFormDescriptor`].
        expected_principal_form: PrincipalIdFormDescriptor,
        /// Actual companion [`PrincipalIdFormDescriptor`].
        actual_principal_form: PrincipalIdFormDescriptor,
        /// Expected [`EntitlementIdFormDescriptor`].
        expected_entitlement_form: EntitlementIdFormDescriptor,
        /// Actual companion [`EntitlementIdFormDescriptor`].
        actual_entitlement_form: EntitlementIdFormDescriptor,
        /// Expected [`DeliveryStatementVersion`].
        expected_statement_version: DeliveryStatementVersion,
        /// Actual companion [`DeliveryStatementVersion`].
        actual_statement_version: DeliveryStatementVersion,
        /// Expected [`VerifierForm`].
        expected_verifier_form: VerifierForm,
        /// Actual companion [`VerifierForm`].
        actual_verifier_form: VerifierForm,
    },
    /// Cross-family companion compatibility-statement form, proof construction, or pairing collaborators disagreed with the stage.
    CompanionSuiteCollaboratorMismatch {
        /// Expected [`CompatibilityStatementFormDescriptor`].
        expected_statement_form: CompatibilityStatementFormDescriptor,
        /// Actual companion [`CompatibilityStatementFormDescriptor`].
        actual_statement_form: CompatibilityStatementFormDescriptor,
        /// Expected [`SuiteProofConstructionIdentifier`].
        expected_proof_construction: SuiteProofConstructionIdentifier,
        /// Actual companion [`SuiteProofConstructionIdentifier`].
        actual_proof_construction: SuiteProofConstructionIdentifier,
        /// Expected pairing [`SuiteHashToScalarIdentifier`] collaborator.
        expected_hash_to_scalar: Option<SuiteHashToScalarIdentifier>,
        /// Actual companion [`SuiteHashToScalarIdentifier`] collaborator.
        actual_hash_to_scalar: Option<SuiteHashToScalarIdentifier>,
        /// Expected pairing [`SuiteTargetGroupEncodingIdentifier`] collaborator.
        expected_target_group_encoding: Option<SuiteTargetGroupEncodingIdentifier>,
        /// Actual companion [`SuiteTargetGroupEncodingIdentifier`] collaborator.
        actual_target_group_encoding: Option<SuiteTargetGroupEncodingIdentifier>,
    },
}
