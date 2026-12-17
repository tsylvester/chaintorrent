//! Standalone four-slot acceptance signature, companion and input form bundles, admitted output record, return and function-pointer aliases, and secret-free composition refusal surface for [`super`].

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
#[cfg(any(test, feature = "test-support"))]
use proptest::strategy::BoxedStrategy;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier,
    SuiteEnvelopeConstructionIdentifier, SuiteHashToScalarIdentifier,
    SuiteKemConstructionIdentifier, SuiteProofConstructionIdentifier,
    SuiteTargetGroupEncodingIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};
use protocol_products::delivery_statements::{DeliveryStatementVersion, VerifierForm};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
};

use crate::declaration::{
    DeliveryProofChainingMode, DeliveryProofFinalityPosture, DeliveryProofInputFormSet,
    DeliveryProofMemberDeclaration, DeliveryProofSlotProfile, DeliveryProofSoundnessMode,
    DeliveryProofStagePlanParams, Lnp22QromSoundnessProfile,
};

pub use super::interface_error::DeliveryProofCompositionRefusal;

/// Fieldless collaborator slot for [`super::accept_delivery_proof_forms`] because form acceptance is deterministic over declarations, stage plan parameters, and form descriptors alone (`CR-09`, `IC-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofAcceptanceDeps;

/// Static member declaration and pre-execution stage plan parameters supplied to [`super::accept_delivery_proof_forms`] (`CR-09`, `IC-05`, `S32`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofAcceptanceParams {
    /// Validated static member declaration for the selected [`crate::declaration::DeliveryProofIdentifier`].
    pub declaration: DeliveryProofMemberDeclaration,
    /// Pre-execution stage plan parameters fixed ahead of runtime payload arrival.
    pub plan_params: DeliveryProofStagePlanParams,
}

/// Cross-family companion descriptor bundle checked during pre-run DAG fold admission (`CR-09`, `IC-05`, `S32`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofCompanionForms {
    /// Expected [`CompatibilityStatementFormDescriptor`] for the deployment compatibility suite.
    pub compatibility_statement_form: CompatibilityStatementFormDescriptor,
    /// Companion [`SuiteKemConstructionIdentifier`] from the credential-KEM stage.
    pub kem_construction: SuiteKemConstructionIdentifier,
    /// Companion [`CredentialForm`] from the credential-KEM stage.
    pub kem_credential_form: CredentialForm,
    /// Companion [`IdentityScope`] from the credential-KEM stage.
    pub kem_identity_scope: IdentityScope,
    /// Companion [`AlgebraicCapabilityChoice`] from the credential-KEM stage.
    pub kem_capability_choice: AlgebraicCapabilityChoice,
    /// Companion [`SuiteEnvelopeConstructionIdentifier`] from the recipient-envelope stage.
    pub envelope_construction: SuiteEnvelopeConstructionIdentifier,
    /// Companion [`EnvelopeAlgebraIdentifier`] from the recipient-envelope stage.
    pub envelope_algebra: EnvelopeAlgebraIdentifier,
    /// Companion [`EnvelopePublicKeyFormDescriptor`] for embedded recipient and author envelope keys.
    pub recipient_public_key_form: EnvelopePublicKeyFormDescriptor,
    /// Companion [`EnvelopeProductFormDescriptor`] for embedded wrapped-credential envelopes.
    pub envelope_form: EnvelopeProductFormDescriptor,
    /// Companion [`SuiteProofConstructionIdentifier`] from the compatibility suite.
    pub proof_construction: SuiteProofConstructionIdentifier,
    /// Companion [`SuiteChainFormsIdentifier`] from the chain-forms stage.
    pub chain_forms: SuiteChainFormsIdentifier,
    /// Companion [`PrincipalIdFormDescriptor`] from the chain-forms stage.
    pub chain_principal_form: PrincipalIdFormDescriptor,
    /// Companion [`EntitlementIdFormDescriptor`] from the chain-forms stage.
    pub chain_entitlement_form: EntitlementIdFormDescriptor,
    /// Companion [`DeliveryStatementVersion`] expected by the ledger verifier.
    pub ledger_statement_version: DeliveryStatementVersion,
    /// Companion [`VerifierForm`] expected by the ledger verifier.
    pub ledger_verifier_form: VerifierForm,
    /// Optional pairing [`SuiteHashToScalarIdentifier`] collaborator (`None` on pure-PQ lattice suites).
    pub hash_to_scalar: Option<SuiteHashToScalarIdentifier>,
    /// Optional pairing [`SuiteTargetGroupEncodingIdentifier`] collaborator (`None` on pure-PQ lattice suites).
    pub target_group_encoding: Option<SuiteTargetGroupEncodingIdentifier>,
}

/// Per-slot input form-descriptor bundle and optional cross-family companion forms supplied to [`super::accept_delivery_proof_forms`] (`CR-09`, `IC-05`, `S32`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofAcceptancePayload {
    /// Per-slot product and optional wrapper-custody descriptors for this delivery-proof stage.
    pub input_forms: DeliveryProofInputFormSet,
    /// Cross-family companion descriptors (`Some` during pre-run DAG fold admission, `None` during pre-decode receipt validation).
    pub companion_forms: Option<DeliveryProofCompanionForms>,
}

/// Admitted stage, compatibility-suite, wrapper-custody, execution-posture, and output form record returned by [`super::accept_delivery_proof_forms`] (`CR-09`, `IC-05`, `S32`).
///
/// # Examples
///
/// ```
/// // Covers: CR-09, IC-05, BRANCH-ACCEPT-PROVE-UNCHAINED-LNP22-ADMITTED, BRANCH-ACCEPT-VERIFY-ADMITTED, BRANCH-ACCEPTED-FORMS-PROJECTIONS-AND-EXPECTED-COMPANION
/// // Contract: accept_delivery_proof_forms admits 1-step unchained LNP22 ProveTransfer without an author secret key and stateless Verify without single-use inputs, projecting stage metadata and expected companion forms.
/// // Arrange: canonical Lnp22VeCat5 declaration with a ProveTransfer Resale stage on ChainPq (including companion forms) and a matching Verify stage (companion_forms: None).
/// // Act: invoke accept_delivery_proof_forms on both stages and inspect projections and expected_companion_forms().
/// // Assert: ProveTransfer projects OneStepUnchainedEn, !chains_previous_envelope(), consumes_single_use_inputs(), requires_prover_entropy, operation_produces_proof_product(), FreshSingleUseInputsAfterCrash, and expected_companion_forms() == companion, while Verify projects !consumes_single_use_inputs(), !requires_prover_entropy, !operation_produces_proof_product(), and SafeStatelessReplay.
/// use proof_port::acceptance::{
///     DeliveryProofAcceptanceDeps, DeliveryProofAcceptanceParams,
///     DeliveryProofAcceptancePayload, DeliveryProofCompanionForms,
///     accept_delivery_proof_forms,
/// };
/// use proof_port::declaration::{
///     DeliveryProofChainingMode, DeliveryProofCrashRepetitionPolicy,
///     DeliveryProofIdentifier, DeliveryProofInputFormSet, DeliveryProofMemberDeclaration,
///     DeliveryProofOperationKind, DeliveryProofStagePlanParams,
/// };
/// use protocol_products::compatibility_suite::{
///     CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier,
///     SuiteEnvelopeConstructionIdentifier, SuiteKemConstructionIdentifier,
///     SuiteProofConstructionIdentifier,
/// };
/// use protocol_products::credential_forms::{
///     AlgebraicCapabilityChoice, CredentialForm, IdentityScope, ParameterSetFormDescriptor,
///     ReissueWitnessFormDescriptor,
/// };
/// use protocol_products::delivery_statements::{
///     DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor,
///     DeliveryStatementVersion, VerifierForm,
/// };
/// use protocol_products::deployment_identity::{
///     EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
/// };
/// use protocol_products::envelope_and_pop_forms::{
///     EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor,
///     EnvelopePublicKeyFormDescriptor, WrapCoinsFormDescriptor,
/// };
///
/// // Arrange
/// let declaration = DeliveryProofMemberDeclaration::try_new(
///     DeliveryProofIdentifier::Lnp22VeCat5
///         .declaration_params()
///         .map_err(proof_port::acceptance::DeliveryProofCompositionRefusal::StageDeclaration)?,
/// )
/// .map_err(proof_port::acceptance::DeliveryProofCompositionRefusal::StageDeclaration)?;
/// let transfer_plan = DeliveryProofStagePlanParams {
///     operation: DeliveryProofOperationKind::ProveTransfer,
///     purpose: DeliveryPurpose::Resale,
///     verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
///     credential_form: CredentialForm::C12MpCat5Asset,
///     chain_forms: SuiteChainFormsIdentifier::ChainPq,
/// };
/// let companion = DeliveryProofCompanionForms {
///     compatibility_statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
///     kem_construction: SuiteKemConstructionIdentifier::C12Mp,
///     kem_credential_form: CredentialForm::C12MpCat5Asset,
///     kem_identity_scope: IdentityScope::Asset,
///     kem_capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
///     envelope_construction: SuiteEnvelopeConstructionIdentifier::MlweEnvelope,
///     envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
///     recipient_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
///     envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
///     proof_construction: SuiteProofConstructionIdentifier::Lnp22Ve,
///     chain_forms: SuiteChainFormsIdentifier::ChainPq,
///     chain_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
///     chain_entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
///     ledger_statement_version: DeliveryStatementVersion::UnchainedLnp22,
///     ledger_verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
///     hash_to_scalar: None,
///     target_group_encoding: None,
/// };
/// let transfer_inputs = DeliveryProofInputFormSet {
///     parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
///     statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
///     principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
///     entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
///     interval_forms: declaration.interval_forms_for_purpose(DeliveryPurpose::Resale),
///     single_use_witness_form: Some(ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer),
///     witness_single_use_descriptor: None,
///     single_use_wrap_coins_form: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
///     wrap_coins_single_use_descriptor: None,
///     author_envelope_secret_key_form: None,
///     author_secret_descriptor: None,
///     delivery_proof_form: None,
/// };
/// let verify_payload = DeliveryProofAcceptancePayload {
///     input_forms: DeliveryProofInputFormSet {
///         single_use_witness_form: None,
///         single_use_wrap_coins_form: None,
///         delivery_proof_form: Some(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB),
///         ..transfer_inputs
///     },
///     companion_forms: None,
/// };
///
/// // Act
/// let transfer_accepted = accept_delivery_proof_forms(
///     &DeliveryProofAcceptanceDeps,
///     DeliveryProofAcceptanceParams {
///         declaration: declaration.clone(),
///         plan_params: transfer_plan,
///     },
///     DeliveryProofAcceptancePayload {
///         input_forms: transfer_inputs,
///         companion_forms: Some(companion),
///     },
/// )?;
/// let verify_accepted = accept_delivery_proof_forms(
///     &DeliveryProofAcceptanceDeps,
///     DeliveryProofAcceptanceParams {
///         declaration,
///         plan_params: DeliveryProofStagePlanParams {
///             operation: DeliveryProofOperationKind::Verify,
///             ..transfer_plan
///         },
///     },
///     verify_payload,
/// )?;
///
/// // Assert
/// assert_eq!(transfer_accepted.chaining_mode, DeliveryProofChainingMode::OneStepUnchainedEn);
/// assert!(!transfer_accepted.chains_previous_envelope());
/// assert!(transfer_accepted.consumes_single_use_inputs());
/// assert!(transfer_accepted.requires_prover_entropy);
/// assert!(transfer_accepted.output_form().operation_produces_proof_product());
/// assert_eq!(
///     transfer_accepted.crash_repetition_policy(),
///     DeliveryProofCrashRepetitionPolicy::FreshSingleUseInputsAfterCrash
/// );
/// assert_eq!(transfer_accepted.expected_companion_forms(), companion);
/// assert!(!verify_accepted.consumes_single_use_inputs());
/// assert!(!verify_accepted.requires_prover_entropy);
/// assert!(!verify_accepted.output_form().operation_produces_proof_product());
/// assert_eq!(
///     verify_accepted.crash_repetition_policy(),
///     DeliveryProofCrashRepetitionPolicy::SafeStatelessReplay
/// );
/// # Ok::<(), proof_port::acceptance::DeliveryProofCompositionRefusal>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofAcceptedForms {
    /// Complete resolved slot, relation, collaborator, posture, and output profile for this stage.
    pub slot_profile: DeliveryProofSlotProfile,
    /// Admitted [`CompatibilityStatementFormDescriptor`] for this member's capability choice.
    pub compatibility_statement_form: CompatibilityStatementFormDescriptor,
    /// Admitted [`SuiteKemConstructionIdentifier`] for this stage.
    pub kem_construction: SuiteKemConstructionIdentifier,
    /// Admitted [`SuiteEnvelopeConstructionIdentifier`] for this stage.
    pub envelope_construction: SuiteEnvelopeConstructionIdentifier,
    /// Admitted [`SuiteProofConstructionIdentifier`] for this stage.
    pub proof_construction: SuiteProofConstructionIdentifier,
    /// Admitted [`AlgebraicCapabilityChoice`] for this stage.
    pub capability_choice: AlgebraicCapabilityChoice,
    /// Admitted [`IdentityScope`] (`Asset` or `Entitlement`) for this stage.
    pub identity_scope: IdentityScope,
    /// Admitted recipient [`EnvelopeAlgebraIdentifier`] for this stage.
    pub envelope_algebra: EnvelopeAlgebraIdentifier,
    /// Admitted [`DeliveryStatementVersion`] for this stage.
    pub statement_version: DeliveryStatementVersion,
    /// Admitted [`DeliveryProofChainingMode`] (`OneStepUnchainedEn`, `ConjunctiveHybridSharedT3Context`, or `PreviousEnvelopeEoChainedTransfer`).
    pub chaining_mode: DeliveryProofChainingMode,
    /// Admitted [`DeliveryProofSoundnessMode`] for this stage.
    pub soundness_mode: DeliveryProofSoundnessMode,
    /// Validated [`Lnp22QromSoundnessProfile`] (`Some` on lattice and `Alternative D` hybrid members, `None` on classical `Schnorr*` members).
    pub lnp22_soundness_profile: Option<Lnp22QromSoundnessProfile>,
    /// Pairing [`SuiteHashToScalarIdentifier`] collaborator (`None` on pure-PQ lattice members).
    pub hash_to_scalar: Option<SuiteHashToScalarIdentifier>,
    /// Pairing [`SuiteTargetGroupEncodingIdentifier`] collaborator (`None` on pure-PQ lattice members).
    pub target_group_encoding: Option<SuiteTargetGroupEncodingIdentifier>,
    /// Accepted [`SingleUseFormDescriptor`] on `SingleUseWitness` when supplied.
    pub accepted_witness_single_use_descriptor: Option<SingleUseFormDescriptor>,
    /// Accepted [`SingleUseFormDescriptor`] on `SingleUseWrapCoins` when supplied.
    pub accepted_wrap_coins_single_use_descriptor: Option<SingleUseFormDescriptor>,
    /// Accepted [`SecretFormDescriptor`] on `AuthorEnvelopeSecretKey` when supplied.
    pub accepted_author_secret_descriptor: Option<SecretFormDescriptor>,
    /// Fixed [`DeliveryProofFinalityPosture::NoIrreversibleEffect`] posture.
    pub finality_posture: DeliveryProofFinalityPosture,
    /// Whether this stage requires zero-knowledge prover masking entropy (`true` on `ProveMint` and `ProveTransfer`, `false` on `Verify`).
    pub requires_prover_entropy: bool,
}

/// Direct two-arm return alias for [`super::accept_delivery_proof_forms`].
pub type DeliveryProofAcceptanceReturn =
    Result<DeliveryProofAcceptedForms, DeliveryProofCompositionRefusal>;

/// Standalone four-slot function-pointer signature for [`super::accept_delivery_proof_forms`].
pub type DeliveryProofAcceptanceFn = fn(
    &DeliveryProofAcceptanceDeps,
    DeliveryProofAcceptanceParams,
    DeliveryProofAcceptancePayload,
) -> DeliveryProofAcceptanceReturn;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct AcceptedWrapperDescriptors {
    pub(super) witness: Option<SingleUseFormDescriptor>,
    pub(super) wrap_coins: Option<SingleUseFormDescriptor>,
    pub(super) author_secret: Option<SecretFormDescriptor>,
}

pub(super) type InternalAcceptanceUnitReturn = Result<(), DeliveryProofCompositionRefusal>;
pub(super) type InternalSingleUseDescriptorReturn =
    Result<Option<SingleUseFormDescriptor>, DeliveryProofCompositionRefusal>;
pub(super) type InternalSecretDescriptorReturn =
    Result<Option<SecretFormDescriptor>, DeliveryProofCompositionRefusal>;
pub(super) type InternalAcceptedWrapperDescriptorsReturn =
    Result<AcceptedWrapperDescriptors, DeliveryProofCompositionRefusal>;

/// Grouped stage acceptance input pair (`params`, `payload`) used by `test-support` builders and multi-sample `proptest` strategies.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofAcceptanceCase {
    /// Static member declaration and stage plan parameters.
    pub params: DeliveryProofAcceptanceParams,
    /// Per-slot input form descriptors and optional companion forms.
    pub payload: DeliveryProofAcceptancePayload,
}

/// Seeded `proptest` strategy alias generating admitted [`DeliveryProofAcceptanceCase`] records across all seven members.
#[cfg(any(test, feature = "test-support"))]
pub type DeliveryProofAcceptanceCaseStrategy = BoxedStrategy<DeliveryProofAcceptanceCase>;

#[cfg(any(test, feature = "test-support"))]
pub(super) type OptionalSingleUseDescriptorStrategy =
    BoxedStrategy<Option<SingleUseFormDescriptor>>;

#[cfg(any(test, feature = "test-support"))]
pub(super) type OptionalSecretDescriptorStrategy = BoxedStrategy<Option<SecretFormDescriptor>>;
