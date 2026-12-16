//! Slot expectations, stage plan parameters, input/output form descriptors, static member declarations, return aliases, and secret-free error surface for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseFormDescriptor, SingleUsePayloadKind, SingleUseScope,
};
#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier,
    SuiteEnvelopeConstructionIdentifier, SuiteHashToScalarIdentifier,
    SuiteKemConstructionIdentifier, SuiteProofConstructionIdentifier,
    SuiteTargetGroupEncodingIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, ParameterSetFormDescriptor,
    ReissueWitnessFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor,
    DeliveryStatementVersion, VerifierForm,
};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, WrapCoinsFormDescriptor,
};

use super::interface::{
    DeliveryProofChainingMode, DeliveryProofCollaboratorRole, DeliveryProofCrashRepetitionPolicy,
    DeliveryProofCrossSlotRelation, DeliveryProofIdentifier, DeliveryProofInheritedProperty,
    DeliveryProofInputSlot, DeliveryProofOperationKind, DeliveryProofSoundnessMode,
    Lnp22QromSoundnessProfile,
};
pub use super::interface_error::DeliveryProofDeclarationError;

/// Expected `(old_interval_form, new_interval_form)` descriptors for a [`DeliveryPurpose`] (`CD-01`, `CD-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofIntervalSlotForms {
    /// Expected [`IntervalIndexFormDescriptor`] on `old_interval`.
    pub old_interval_form: IntervalIndexFormDescriptor,
    /// Expected [`IntervalIndexFormDescriptor`] on `new_interval`.
    pub new_interval_form: IntervalIndexFormDescriptor,
}

/// Static single-use custody expectation for the reissue-witness input slot (`CD-01`, `CD-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofWitnessSlotExpectation {
    /// Expected [`ReissueWitnessFormDescriptor`] matching `(credential_form, witness_origin)`.
    pub witness_form: ReissueWitnessFormDescriptor,
    /// Required [`SingleUseScope`] (`AssetScope` or `EntitlementScope`).
    pub single_use_scope: SingleUseScope,
    /// Fixed [`SingleUsePayloadKind::Secret`].
    pub payload_kind: SingleUsePayloadKind,
    /// Fixed [`SecretMaterialKind::ProtocolWitness`].
    pub material_kind: SecretMaterialKind,
    /// Fixed [`SecretCustodyClass::MemoryOnly`].
    pub custody_class: SecretCustodyClass,
    /// Fixed [`SingleUseCommitMode::OutputEmission`].
    pub commit_mode: SingleUseCommitMode,
    /// Maximum `1`-byte-versioned encoded witness byte ceiling.
    pub max_encoded_bytes: usize,
}

/// Static single-use custody expectation for the envelope wrap-coins input slot (`CD-01`, `CD-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofWrapCoinsSlotExpectation {
    /// Expected [`WrapCoinsFormDescriptor`] matching the recipient envelope form.
    pub wrap_coins_form: WrapCoinsFormDescriptor,
    /// Required [`SingleUseScope`] (`AssetScope` or `EntitlementScope`).
    pub single_use_scope: SingleUseScope,
    /// Fixed [`SingleUsePayloadKind::Secret`].
    pub payload_kind: SingleUsePayloadKind,
    /// Fixed [`SecretMaterialKind::ProtocolWitness`].
    pub material_kind: SecretMaterialKind,
    /// Fixed [`SecretCustodyClass::MemoryOnly`].
    pub custody_class: SecretCustodyClass,
    /// Fixed [`SingleUseCommitMode::OutputEmission`].
    pub commit_mode: SingleUseCommitMode,
    /// Maximum `1`-byte-versioned encoded wrap-coins byte ceiling.
    pub max_encoded_bytes: usize,
}

/// Static custody expectation for the author recipient-envelope secret-key slot on chained transfer stages (`CD-02`, `S32`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofAuthorSecretSlotExpectation {
    /// Expected [`EnvelopeSecretKeyFormDescriptor`] matching the member's recipient envelope algebra.
    pub secret_key_form: EnvelopeSecretKeyFormDescriptor,
    /// Fixed [`SecretMaterialKind::RecipientEnvelopeSecret`].
    pub material_kind: SecretMaterialKind,
    /// Fixed [`SecretCustodyClass::CustodyProtected`].
    pub custody_class: SecretCustodyClass,
    /// Maximum `1`-byte-versioned encoded secret-key byte ceiling.
    pub max_encoded_bytes: usize,
}

/// Typed cross-slot consistency constraint pairing a [`DeliveryProofCrossSlotRelation`] with its primary and secondary slots.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofCrossSlotConstraint {
    /// Cross-slot consistency relation enforced across `primary_slot` and `secondary_slot`.
    pub relation: DeliveryProofCrossSlotRelation,
    /// Primary [`DeliveryProofInputSlot`] participating in `relation`.
    pub primary_slot: DeliveryProofInputSlot,
    /// Secondary [`DeliveryProofInputSlot`] participating in `relation`.
    pub secondary_slot: DeliveryProofInputSlot,
}

/// Collaborator expectation declaring whether `role` is required for the resolved operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofCollaboratorExpectation {
    /// Closed [`DeliveryProofCollaboratorRole`] slot.
    pub role: DeliveryProofCollaboratorRole,
    /// Whether this collaborator is required to execute the stage operation.
    pub required_for_operation: bool,
}

/// Pre-execution stage plan parameters fixed ahead of runtime payload arrival (`CD-01`, `CD-02`, `CR-09`, `S32`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofStagePlanParams {
    /// Target port operation (`ProveMint`, `ProveTransfer`, or `Verify`).
    pub operation: DeliveryProofOperationKind,
    /// Settlement [`DeliveryPurpose`] (`Mint`, `Resale`, `Grant`, or `Replacement`).
    pub purpose: DeliveryPurpose,
    /// Requested [`VerifierForm`].
    pub verifier_form: VerifierForm,
    /// Requested [`CredentialForm`].
    pub credential_form: CredentialForm,
    /// Requested [`SuiteChainFormsIdentifier`] (`Evm` or `ChainPq`).
    pub chain_forms: SuiteChainFormsIdentifier,
}

/// Complete per-slot input form-descriptor bundle compared against a resolved [`DeliveryProofSlotProfile`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofInputFormSet {
    /// Form descriptor of the public parameter-set product.
    pub parameter_set_form: ParameterSetFormDescriptor,
    /// Form descriptor of the public delivery-statement product.
    pub statement_form: DeliveryStatementFormDescriptor,
    /// Form descriptor of the statement's contract, author, and recipient principals.
    pub principal_form: PrincipalIdFormDescriptor,
    /// Form descriptor of the statement's source and target entitlement identifiers.
    pub entitlement_form: EntitlementIdFormDescriptor,
    /// Form descriptors of the statement's `(old_interval, new_interval)` slots.
    pub interval_forms: DeliveryProofIntervalSlotForms,
    /// Form descriptor of the reissue-witness product (`Some` on proving operations, `None` on `Verify`).
    pub single_use_witness_form: Option<ReissueWitnessFormDescriptor>,
    /// Single-use wrapper descriptor of the reissue-witness wrapper (`Some` on proving operations, `None` on `Verify`).
    pub witness_single_use_descriptor: Option<SingleUseFormDescriptor>,
    /// Form descriptor of the wrap-coins product (`Some` on proving operations, `None` on `Verify`).
    pub single_use_wrap_coins_form: Option<WrapCoinsFormDescriptor>,
    /// Single-use wrapper descriptor of the wrap-coins wrapper (`Some` on proving operations, `None` on `Verify`).
    pub wrap_coins_single_use_descriptor: Option<SingleUseFormDescriptor>,
    /// Form descriptor of the author envelope secret-key product (`Some` on chained `ProveTransfer`, `None` otherwise).
    pub author_envelope_secret_key_form: Option<EnvelopeSecretKeyFormDescriptor>,
    /// Secret wrapper descriptor of the author envelope secret key (`Some` on chained `ProveTransfer`, `None` otherwise).
    pub author_secret_descriptor: Option<SecretFormDescriptor>,
    /// Form descriptor of the delivery-proof input product (`Some` on `Verify`, `None` on proving operations).
    pub delivery_proof_form: Option<DeliveryProofFormDescriptor>,
}

/// Closed stage output form descriptor distinguishing proof-emitting stages from stateless verification stages (`CR-09`, `S32`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryProofOutputForm {
    /// Output form of `ProveMint` and `ProveTransfer`, emitting a validated [`DeliveryProofFormDescriptor`] product.
    EmittedDeliveryProof {
        /// Emitted [`DeliveryProofFormDescriptor`].
        proof_form: DeliveryProofFormDescriptor,
        /// Bound [`DeliveryStatementFormDescriptor`].
        statement_form: DeliveryStatementFormDescriptor,
        /// Bound [`CredentialForm`].
        credential_form: CredentialForm,
        /// Bound [`SuiteChainFormsIdentifier`].
        chain_forms: SuiteChainFormsIdentifier,
    },
    /// Output form of `Verify`, attesting verified statement-and-proof binding without emitting a new proof product.
    VerifiedDelivery {
        /// Verified [`DeliveryStatementFormDescriptor`].
        statement_form: DeliveryStatementFormDescriptor,
        /// Verified [`DeliveryProofFormDescriptor`].
        proof_form: DeliveryProofFormDescriptor,
        /// Verified [`CredentialForm`].
        credential_form: CredentialForm,
        /// Verified [`SuiteChainFormsIdentifier`].
        chain_forms: SuiteChainFormsIdentifier,
    },
}

/// Output-property provenance record mapping an inherited output property back to its source [`DeliveryProofInputSlot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofOutputInheritance {
    /// Inherited [`DeliveryProofInheritedProperty`].
    pub property: DeliveryProofInheritedProperty,
    /// Source [`DeliveryProofInputSlot`] supplying `property`.
    pub source_slot: DeliveryProofInputSlot,
}

/// Complete deterministic slot, relation, collaborator, posture, and output profile resolved from `(declaration, plan_params)`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofSlotProfile {
    /// Selectable [`DeliveryProofIdentifier`] owning this profile.
    pub member_identifier: DeliveryProofIdentifier,
    /// Admitted [`DeliveryProofStagePlanParams`] governing this stage.
    pub plan_params: DeliveryProofStagePlanParams,
    /// Expected [`ParameterSetFormDescriptor`] on `ParameterSet`.
    pub parameter_set_form: ParameterSetFormDescriptor,
    /// Resolved [`DeliveryStatementFormDescriptor`] on `DeliveryStatement`.
    pub statement_form: DeliveryStatementFormDescriptor,
    /// Expected embedded recipient/author [`EnvelopePublicKeyFormDescriptor`].
    pub recipient_public_key_form: EnvelopePublicKeyFormDescriptor,
    /// Expected embedded wrapped-credential [`EnvelopeProductFormDescriptor`].
    pub envelope_form: EnvelopeProductFormDescriptor,
    /// Expected [`PrincipalIdFormDescriptor`] across contract, author, and recipient principals.
    pub principal_form: PrincipalIdFormDescriptor,
    /// Expected [`EntitlementIdFormDescriptor`] across source and target entitlements.
    pub entitlement_form: EntitlementIdFormDescriptor,
    /// Expected `(old_interval_form, new_interval_form)` descriptors.
    pub interval_forms: DeliveryProofIntervalSlotForms,
    /// Whether `statement_form` chains previous envelope `E_o`.
    pub chains_previous_envelope: bool,
    /// Whether `statement_form` and `proof_form` carry `shared_t3_context_digest`.
    pub carries_shared_t3_context_digest: bool,
    /// Single-use witness slot expectation (`Some` on `ProveMint` and `ProveTransfer`, `None` on `Verify`).
    pub witness_slot: Option<DeliveryProofWitnessSlotExpectation>,
    /// Single-use wrap-coins slot expectation (`Some` on `ProveMint` and `ProveTransfer`, `None` on `Verify`).
    pub wrap_coins_slot: Option<DeliveryProofWrapCoinsSlotExpectation>,
    /// Custody-protected author secret-key slot expectation (`Some` on chained/conjunctive `ProveTransfer`, `None` otherwise).
    pub author_secret_key_slot: Option<DeliveryProofAuthorSecretSlotExpectation>,
    /// Expected input [`DeliveryProofFormDescriptor`] (`Some` on `Verify`, `None` on proving operations).
    pub delivery_proof_input_form: Option<DeliveryProofFormDescriptor>,
    /// Ordered set of cross-slot consistency constraints enforced for this stage.
    pub cross_slot_constraints: BTreeSet<DeliveryProofCrossSlotConstraint>,
    /// Ordered set of collaborator expectations for this stage.
    pub collaborator_expectations: BTreeSet<DeliveryProofCollaboratorExpectation>,
    /// Crash-repetition policy governing this operation.
    pub crash_repetition_policy: DeliveryProofCrashRepetitionPolicy,
    /// Resolved [`DeliveryProofOutputForm`] for this stage.
    pub output_form: DeliveryProofOutputForm,
    /// Ordered set of output inheritance provenance mappings.
    pub output_inheritance: BTreeSet<DeliveryProofOutputInheritance>,
}

/// Constructor parameters for [`DeliveryProofMemberDeclaration::try_new`] (`CD-01`, `CD-02`, `CR-09`, `S32`, `X31`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofMemberDeclarationParams {
    /// Selectable [`DeliveryProofIdentifier`] declared by this record.
    pub identifier: DeliveryProofIdentifier,
    /// Declared [`AlgebraicCapabilityChoice`].
    pub capability_choice: AlgebraicCapabilityChoice,
    /// Declared recipient [`EnvelopeAlgebraIdentifier`].
    pub envelope_algebra: EnvelopeAlgebraIdentifier,
    /// Declared [`DeliveryStatementVersion`].
    pub statement_version: DeliveryStatementVersion,
    /// Declared [`SuiteKemConstructionIdentifier`].
    pub kem_construction: SuiteKemConstructionIdentifier,
    /// Declared [`SuiteEnvelopeConstructionIdentifier`].
    pub envelope_construction: SuiteEnvelopeConstructionIdentifier,
    /// Declared [`SuiteProofConstructionIdentifier`].
    pub proof_construction: SuiteProofConstructionIdentifier,
    /// Declared [`CompatibilityStatementFormDescriptor`].
    pub compatibility_statement_form: CompatibilityStatementFormDescriptor,
    /// Declared [`DeliveryProofChainingMode`].
    pub chaining_mode: DeliveryProofChainingMode,
    /// Declared [`DeliveryProofSoundnessMode`].
    pub soundness_mode: DeliveryProofSoundnessMode,
    /// Required `Some(Lnp22QromSoundnessProfile)` on lattice/hybrid members and `None` on classical `Schnorr*` members.
    pub lnp22_soundness_profile: Option<Lnp22QromSoundnessProfile>,
    /// Pairing scalar-hash collaborator (`None` on pure-PQ lattice members).
    pub hash_to_scalar: Option<SuiteHashToScalarIdentifier>,
    /// Pairing `Fp12` target-group encoding collaborator (`None` on pure-PQ lattice members).
    pub target_group_encoding: Option<SuiteTargetGroupEncodingIdentifier>,
    /// Non-empty ordered set of admitted [`VerifierForm`] variants.
    pub admitted_verifier_forms: BTreeSet<VerifierForm>,
    /// Non-empty ordered set of admitted [`CredentialForm`] variants.
    pub admitted_credential_forms: BTreeSet<CredentialForm>,
    /// Non-empty ordered set of admitted [`DeliveryStatementFormDescriptor`] variants.
    pub admitted_statement_forms: BTreeSet<DeliveryStatementFormDescriptor>,
    /// Non-empty ordered set of admitted [`DeliveryProofFormDescriptor`] variants.
    pub admitted_proof_forms: BTreeSet<DeliveryProofFormDescriptor>,
    /// Non-empty ordered set of admitted `MintIssuance` [`ReissueWitnessFormDescriptor`] variants.
    pub admitted_mint_witness_forms: BTreeSet<ReissueWitnessFormDescriptor>,
    /// Non-empty ordered set of admitted `TransferReissue` [`ReissueWitnessFormDescriptor`] variants.
    pub admitted_transfer_witness_forms: BTreeSet<ReissueWitnessFormDescriptor>,
    /// Non-empty ordered set of admitted [`WrapCoinsFormDescriptor`] variants.
    pub admitted_wrap_coins_forms: BTreeSet<WrapCoinsFormDescriptor>,
    /// Expected [`EnvelopeSecretKeyFormDescriptor`] on `ProveTransfer` (`None` on `1`-step unchained `Lnp22Ve*`).
    pub author_secret_key_form_on_transfer: Option<EnvelopeSecretKeyFormDescriptor>,
    /// Non-empty ordered set of admitted [`SuiteChainFormsIdentifier`] profiles.
    pub admitted_chain_forms: BTreeSet<SuiteChainFormsIdentifier>,
}

/// Validated static member declaration for a selectable [`DeliveryProofIdentifier`] (`CD-01`, `CD-02`, `CR-09`, `S32`, `X31`).
///
/// # Examples
///
/// ```
/// // Covers: CD-01, CD-02, CR-09, S32, X31, BRANCH-DECLARATION-VALID, BRANCH-IDENTIFIER-CANONICAL-DECLARATION, BRANCH-RESOLVE-SLOT-PROFILE-PROVE-UNCHAINED-LNP22, BRANCH-RESOLVE-SLOT-PROFILE-VERIFY-AND-OUTPUT-PROJECTIONS
/// // Contract: DeliveryProofMemberDeclaration::try_new constructs canonical member declarations and resolves unchained LNP22 ProveTransfer and Verify slot profiles without payload inspection.
/// // Arrange: canonical declaration for DeliveryProofIdentifier::Lnp22VeCat5, one ProveTransfer Resale stage plan, and one Verify Resale stage plan on ChainPq.
/// // Act: construct the declaration and resolve both slot profiles.
/// // Assert: ProveTransfer omits author_secret_key_slot and emits Lnp22VeCat5RegimeB while Verify requires delivery_proof_input_form under SafeStatelessReplay.
/// use proof_port::declaration::{
///     DeliveryProofCrashRepetitionPolicy, DeliveryProofDeclarationError,
///     DeliveryProofFinalityPosture, DeliveryProofIdentifier, DeliveryProofMemberDeclaration,
///     DeliveryProofOperationKind, DeliveryProofStagePlanParams,
/// };
/// use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
/// use protocol_products::credential_forms::CredentialForm;
/// use protocol_products::delivery_statements::{
///     DeliveryProofFormDescriptor, DeliveryPurpose, VerifierForm,
/// };
///
/// // Arrange
/// let params = DeliveryProofIdentifier::Lnp22VeCat5.declaration_params()?;
/// let declaration = DeliveryProofMemberDeclaration::try_new(params)?;
/// let transfer_plan = DeliveryProofStagePlanParams {
///     operation: DeliveryProofOperationKind::ProveTransfer,
///     purpose: DeliveryPurpose::Resale,
///     verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
///     credential_form: CredentialForm::C12MpCat5Asset,
///     chain_forms: SuiteChainFormsIdentifier::ChainPq,
/// };
/// let verify_plan = DeliveryProofStagePlanParams {
///     operation: DeliveryProofOperationKind::Verify,
///     ..transfer_plan
/// };
///
/// // Act
/// let transfer_profile = declaration.resolve_slot_profile(transfer_plan)?;
/// let verify_profile = declaration.resolve_slot_profile(verify_plan)?;
///
/// // Assert
/// assert_eq!(declaration.finality_posture(), DeliveryProofFinalityPosture::NoIrreversibleEffect);
/// assert!(!declaration.performs_irreversible_effect());
/// assert!(!transfer_profile.chains_previous_envelope);
/// assert!(transfer_profile.author_secret_key_slot.is_none());
/// assert!(transfer_profile.output_form.operation_produces_proof_product());
/// assert_eq!(
///     verify_profile.delivery_proof_input_form,
///     Some(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB)
/// );
/// assert_eq!(
///     verify_profile.crash_repetition_policy,
///     DeliveryProofCrashRepetitionPolicy::SafeStatelessReplay
/// );
/// # Ok::<(), DeliveryProofDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofMemberDeclaration {
    pub(super) identifier: DeliveryProofIdentifier,
    pub(super) capability_choice: AlgebraicCapabilityChoice,
    pub(super) envelope_algebra: EnvelopeAlgebraIdentifier,
    pub(super) statement_version: DeliveryStatementVersion,
    pub(super) kem_construction: SuiteKemConstructionIdentifier,
    pub(super) envelope_construction: SuiteEnvelopeConstructionIdentifier,
    pub(super) proof_construction: SuiteProofConstructionIdentifier,
    pub(super) compatibility_statement_form: CompatibilityStatementFormDescriptor,
    pub(super) chaining_mode: DeliveryProofChainingMode,
    pub(super) soundness_mode: DeliveryProofSoundnessMode,
    pub(super) lnp22_soundness_profile: Option<Lnp22QromSoundnessProfile>,
    pub(super) hash_to_scalar: Option<SuiteHashToScalarIdentifier>,
    pub(super) target_group_encoding: Option<SuiteTargetGroupEncodingIdentifier>,
    pub(super) admitted_verifier_forms: BTreeSet<VerifierForm>,
    pub(super) admitted_credential_forms: BTreeSet<CredentialForm>,
    pub(super) admitted_parameter_set_forms: BTreeSet<ParameterSetFormDescriptor>,
    pub(super) admitted_statement_forms: BTreeSet<DeliveryStatementFormDescriptor>,
    pub(super) admitted_proof_forms: BTreeSet<DeliveryProofFormDescriptor>,
    pub(super) admitted_mint_witness_forms: BTreeSet<ReissueWitnessFormDescriptor>,
    pub(super) admitted_transfer_witness_forms: BTreeSet<ReissueWitnessFormDescriptor>,
    pub(super) admitted_wrap_coins_forms: BTreeSet<WrapCoinsFormDescriptor>,
    pub(super) author_secret_key_form_on_transfer: Option<EnvelopeSecretKeyFormDescriptor>,
    pub(super) admitted_chain_forms: BTreeSet<SuiteChainFormsIdentifier>,
    pub(super) admitted_principal_forms: BTreeSet<PrincipalIdFormDescriptor>,
    pub(super) admitted_entitlement_forms: BTreeSet<EntitlementIdFormDescriptor>,
}

/// Two-arm return type for [`DeliveryProofIdentifier::declaration_params`].
pub type DeliveryProofMemberDeclarationParamsReturn =
    Result<DeliveryProofMemberDeclarationParams, DeliveryProofDeclarationError>;

/// Two-arm constructor return type for [`DeliveryProofMemberDeclaration::try_new`].
pub type DeliveryProofMemberDeclarationReturn =
    Result<DeliveryProofMemberDeclaration, DeliveryProofDeclarationError>;

/// Two-arm slot-profile resolution return type for [`DeliveryProofMemberDeclaration::resolve_slot_profile`].
pub type DeliveryProofSlotProfileReturn =
    Result<DeliveryProofSlotProfile, DeliveryProofDeclarationError>;

/// Seeded `proptest` strategy alias generating all seven [`DeliveryProofIdentifier`] variants.
#[cfg(any(test, feature = "test-support"))]
pub type DeliveryProofIdentifierStrategy = BoxedStrategy<DeliveryProofIdentifier>;

/// Seeded `proptest` strategy alias generating admitted [`DeliveryProofStagePlanParams`] tuples.
#[cfg(any(test, feature = "test-support"))]
pub type DeliveryProofStagePlanParamsStrategy = BoxedStrategy<DeliveryProofStagePlanParams>;
