//! Public prover masking-entropy bounds, standalone four-slot assembly signature types, fixed inner family selections, validated member declaration, return aliases, and secret-free error surface for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::SingleUseScope;
use chain_forms_port::declaration::{
    ChainDeliveryTranscriptFormDescriptor, ChainFormsIdentifier, ChainWordLayout,
};
use entropy_port::declaration::{EntropyDeclarationError, EntropyHandleScope, EntropyIdentifier};
use envelope_port::declaration::{EnvelopeChannelRole, EnvelopeIdentifier};
use hashing_port::declaration::{HashingIdentifier, HashingSecurityTier};
use kem_port::declaration::{KemIdentifier, KemSupportedScopes};
use proof_port::declaration::{
    DeliveryProofDeclarationError, DeliveryProofMemberDeclaration, DeliveryProofSlotProfile,
};
use protocol_products::credential_forms::PAIRING_SCALAR_BYTES;
use protocol_products::delivery_statements::SCHNORR_TRANSFER_SCALAR_COUNT;
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use crate::settings::SchnorrBls12_381ArkworksSettings;

/// Minimum prover masking-entropy draw byte width (`32`, matching [`PAIRING_SCALAR_BYTES`] and refusing sub-`256`-bit masking draws on `ProveMint` and `ProveTransfer`, `CD-01`, `CD-02`, `CR-09`).
pub const MIN_PROVER_MASKING_ENTROPY_BYTES: usize = PAIRING_SCALAR_BYTES;

/// Maximum prover masking-entropy draw byte width (`384`, equal to `SCHNORR_TRANSFER_SCALAR_COUNT * BYTES64_IDENTIFIER_BYTES`, enclosing single `32`-byte/`64`-byte scalar draws and single-call `5`-scalar mint or `6`-scalar transfer wide masking batches, `CD-01`, `CD-02`, `CR-09`).
pub const MAX_PROVER_MASKING_ENTROPY_BYTES: usize =
    SCHNORR_TRANSFER_SCALAR_COUNT.saturating_mul(BYTES64_IDENTIFIER_BYTES);

/// Fieldless dependency struct for [`super::assemble_schnorr_bls12_381_arkworks_declaration`], preserving the four-slot standalone signature with zero collaborator handles because static declaration assembly performs no I/O or runtime port calls (`CR-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AssembleSchnorrBls12_381ArkworksDeclarationDeps {}

/// Fieldless parameter struct for [`super::assemble_schnorr_bls12_381_arkworks_declaration`], fixing member identity (`DeliveryProofIdentifier::SchnorrBls12_381Arkworks`), classical pairing properties, and all five inner family selections inside this concrete package (`CR-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AssembleSchnorrBls12_381ArkworksDeclarationParams {}

/// Payload struct for [`super::assemble_schnorr_bls12_381_arkworks_declaration`] requiring the admitted zero-setting witness from [`crate::settings`] (`CR-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AssembleSchnorrBls12_381ArkworksDeclarationPayload {
    /// Admitted zero-setting witness proving configuration admission succeeded before declaration assembly.
    pub admitted_settings: SchnorrBls12_381ArkworksSettings,
}

/// Two-arm return type for [`super::assemble_schnorr_bls12_381_arkworks_declaration`].
pub type AssembleSchnorrBls12_381ArkworksDeclarationReturn =
    Result<SchnorrBls12_381ArkworksDeclaration, SchnorrBls12_381ArkworksDeclarationError>;

/// Four-slot standalone function signature for [`super::assemble_schnorr_bls12_381_arkworks_declaration`].
pub type AssembleSchnorrBls12_381ArkworksDeclarationFn =
    fn(
        &AssembleSchnorrBls12_381ArkworksDeclarationDeps,
        AssembleSchnorrBls12_381ArkworksDeclarationParams,
        AssembleSchnorrBls12_381ArkworksDeclarationPayload,
    ) -> AssembleSchnorrBls12_381ArkworksDeclarationReturn;

/// Fixed inner family collaborator selections and least-authority [`EntropyHandleScope`] held by [`SchnorrBls12_381ArkworksDeclaration`] for declaration-graph cycle detection and composition-root wiring (`CD-01`, `CD-02`, `CD-03`, `CD-08`, `CR-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SchnorrBls12_381ArkworksInnerSelections {
    pub(super) entropy_identifier: EntropyIdentifier,
    pub(super) entropy_handle_scope: EntropyHandleScope,
    pub(super) hashing_identifier: HashingIdentifier,
    pub(super) hashing_security_tier: HashingSecurityTier,
    pub(super) chain_forms_identifier: ChainFormsIdentifier,
    pub(super) chain_word_layout: ChainWordLayout,
    pub(super) delivery_transcript_form: ChainDeliveryTranscriptFormDescriptor,
    pub(super) kem_identifier: KemIdentifier,
    pub(super) kem_supported_scopes: KemSupportedScopes,
    pub(super) envelope_identifier: EnvelopeIdentifier,
    pub(super) envelope_channel_role: EnvelopeChannelRole,
}

/// Constructor parameters for [`SchnorrBls12_381ArkworksDeclaration::try_new`] requiring an admitted [`SchnorrBls12_381ArkworksSettings`] witness (`CR-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SchnorrBls12_381ArkworksDeclarationParams {
    /// Admitted zero-setting witness from [`crate::settings`].
    pub admitted_settings: SchnorrBls12_381ArkworksSettings,
}

/// Two-arm return type for [`SchnorrBls12_381ArkworksDeclaration::try_new`] and [`SchnorrBls12_381ArkworksDeclaration::try_narrow_entropy_scope`].
pub type SchnorrBls12_381ArkworksDeclarationReturn =
    Result<SchnorrBls12_381ArkworksDeclaration, SchnorrBls12_381ArkworksDeclarationError>;

/// Two-arm return type for [`SchnorrBls12_381ArkworksDeclaration::resolve_slot_profile`].
pub type SchnorrBls12_381ArkworksSlotProfileReturn =
    Result<DeliveryProofSlotProfile, SchnorrBls12_381ArkworksDeclarationError>;

/// Validated static member declaration for `DeliveryProofIdentifier::SchnorrBls12_381Arkworks`, constructed exclusively via [`SchnorrBls12_381ArkworksDeclaration::try_new`] (`CD-01`, `CD-02`, `CD-03`, `CD-08`, `CR-09`).
///
/// # Examples
///
/// ```
/// // Covers: CD-01, CD-02, CD-03, CD-08, CR-09, BRANCH-DECLARATION-ASSEMBLE-STATIC-VALID, BRANCH-DECLARATION-STATIC-PROJECTIONS, BRANCH-ENTROPY-SCOPE-NARROW-VALID, BRANCH-ENTROPY-SCOPE-NARROW-WIDENING-REFUSED
/// // Contract: SchnorrBls12_381ArkworksDeclaration::try_new constructs the validated BLS12-381 arkworks Schnorr declaration with fixed inner selections and [32, 384] entropy scope, allows narrowing within bounds, and refuses widening.
/// // Arrange: an admitted zero-setting witness, narrower draw bounds [32, 192], and widening draw bounds [16, 384].
/// // Act: construct the declaration via try_new, narrow to [32, 192], and attempt to widen to [16, 384].
/// // Assert: projections match SchnorrBls12_381Arkworks/SchnorrG2Direct/Keccak256/Evm with zero lattice capability, narrowing succeeds to [32, 192], and widening fails closed with EntropyScope(HandleScopeExceedsBounds).
/// use concrete_proof_schnorr_bls12_381_arkworks::declaration::{
///     MAX_PROVER_MASKING_ENTROPY_BYTES, MIN_PROVER_MASKING_ENTROPY_BYTES,
///     SchnorrBls12_381ArkworksDeclaration, SchnorrBls12_381ArkworksDeclarationError,
///     SchnorrBls12_381ArkworksDeclarationParams,
/// };
/// use concrete_proof_schnorr_bls12_381_arkworks::settings::{
///     AdmitSchnorrBls12_381ArkworksSettingsDeps, AdmitSchnorrBls12_381ArkworksSettingsParams,
///     admit_schnorr_bls12_381_arkworks_settings,
/// };
/// use entropy_port::declaration::{
///     EntropyDeclarationError, EntropyDrawBounds, EntropyDrawBoundsConstructorParams,
/// };
/// use proof_port::declaration::{
///     DeliveryProofChainingMode, DeliveryProofFinalityPosture, DeliveryProofIdentifier,
/// };
/// use protocol_products::compatibility_suite::{
///     SuiteChainFormsIdentifier, SuiteHashToScalarIdentifier,
/// };
/// use protocol_products::delivery_statements::VerifierForm;
///
/// // Arrange
/// let admitted_settings = admit_schnorr_bls12_381_arkworks_settings(
///     &AdmitSchnorrBls12_381ArkworksSettingsDeps {},
///     AdmitSchnorrBls12_381ArkworksSettingsParams {},
///     serde_json::Value::Object(serde_json::Map::new()),
/// )
/// .expect("empty JSON object admits zero-setting configuration");
/// let narrower = EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
///     min_draw_byte_length: 32,
///     max_draw_byte_length: 192,
/// })
/// .map_err(SchnorrBls12_381ArkworksDeclarationError::EntropyScope)?;
/// let wider = EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
///     min_draw_byte_length: 16,
///     max_draw_byte_length: 384,
/// })
/// .map_err(SchnorrBls12_381ArkworksDeclarationError::EntropyScope)?;
///
/// // Act
/// let declaration = SchnorrBls12_381ArkworksDeclaration::try_new(
///     SchnorrBls12_381ArkworksDeclarationParams { admitted_settings },
/// )?;
/// let narrowed = declaration.try_narrow_entropy_scope(narrower)?;
/// let widening_err = declaration.try_narrow_entropy_scope(wider);
///
/// // Assert
/// assert_eq!(
///     declaration.identifier(),
///     DeliveryProofIdentifier::SchnorrBls12_381Arkworks
/// );
/// assert_eq!(
///     declaration.chaining_mode(),
///     DeliveryProofChainingMode::PreviousEnvelopeEoChainedTransfer
/// );
/// assert_eq!(declaration.verifier_form(), VerifierForm::SchnorrG2Direct);
/// assert_eq!(
///     declaration.hash_to_scalar(),
///     SuiteHashToScalarIdentifier::Keccak256
/// );
/// assert_eq!(declaration.chain_forms(), SuiteChainFormsIdentifier::Evm);
/// assert_eq!(
///     declaration.finality_posture(),
///     DeliveryProofFinalityPosture::NoIrreversibleEffect
/// );
/// assert!(!declaration.uses_lattice_capability());
/// assert!(declaration.uses_pairing_capability());
/// assert_eq!(
///     declaration
///         .inner_selections()
///         .entropy_handle_scope()
///         .allowed_draw_bounds()
///         .min_draw_byte_length(),
///     MIN_PROVER_MASKING_ENTROPY_BYTES
/// );
/// assert_eq!(
///     declaration
///         .inner_selections()
///         .entropy_handle_scope()
///         .allowed_draw_bounds()
///         .max_draw_byte_length(),
///     MAX_PROVER_MASKING_ENTROPY_BYTES
/// );
/// assert_eq!(
///     narrowed
///         .inner_selections()
///         .entropy_handle_scope()
///         .allowed_draw_bounds(),
///     narrower
/// );
/// assert_eq!(
///     widening_err,
///     Err(SchnorrBls12_381ArkworksDeclarationError::EntropyScope(
///         EntropyDeclarationError::HandleScopeExceedsBounds {
///             allowed_bounds: declaration
///                 .inner_selections()
///                 .entropy_handle_scope()
///                 .allowed_draw_bounds(),
///             requested_bounds: wider,
///         }
///     ))
/// );
/// # Ok::<(), SchnorrBls12_381ArkworksDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SchnorrBls12_381ArkworksDeclaration {
    pub(super) admitted_settings: SchnorrBls12_381ArkworksSettings,
    pub(super) member_declaration: DeliveryProofMemberDeclaration,
    pub(super) inner_selections: SchnorrBls12_381ArkworksInnerSelections,
    pub(super) admitted_single_use_scopes: BTreeSet<SingleUseScope>,
}

/// Uniquely owned, secret-free, thread-safe declaration error preserving upstream [`DeliveryProofDeclarationError`] and [`EntropyDeclarationError`] unchanged via [`std::error::Error::source`] (`Send + Sync + 'static`, `CR-09`).
///
/// # Examples
///
/// ```
/// // Covers: CD-08, CR-09, BRANCH-SLOT-PROFILE-REFUSE-ENTITLEMENT-GRANT, BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE
/// // Contract: SchnorrBls12_381ArkworksDeclarationError formats with the "schnorr_bls12_381_arkworks" prefix and inner error Display text, and surfaces the inner error via std::error::Error::source().
/// // Arrange: an assembled declaration and an entitlement-scoped Grant ProveTransfer stage plan.
/// // Act: invoke resolve_slot_profile, format the error with Display, and inspect Error::source().
/// // Assert: returns ProofDeclaration(HolderAssistedGrantRefusedForEntitlementScope), Display names "schnorr_bls12_381_arkworks", and Error::source() downcasts to the inner DeliveryProofDeclarationError.
/// use std::error::Error;
///
/// use concrete_proof_schnorr_bls12_381_arkworks::declaration::{
///     AssembleSchnorrBls12_381ArkworksDeclarationDeps,
///     AssembleSchnorrBls12_381ArkworksDeclarationParams,
///     AssembleSchnorrBls12_381ArkworksDeclarationPayload, SchnorrBls12_381ArkworksDeclarationError,
///     assemble_schnorr_bls12_381_arkworks_declaration,
/// };
/// use concrete_proof_schnorr_bls12_381_arkworks::settings::{
///     AdmitSchnorrBls12_381ArkworksSettingsDeps, AdmitSchnorrBls12_381ArkworksSettingsParams,
///     admit_schnorr_bls12_381_arkworks_settings,
/// };
/// use proof_port::declaration::{
///     DeliveryProofDeclarationError, DeliveryProofIdentifier, DeliveryProofOperationKind,
///     DeliveryProofStagePlanParams,
/// };
/// use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
/// use protocol_products::credential_forms::{CredentialForm, IdentityScope};
/// use protocol_products::delivery_statements::{DeliveryPurpose, VerifierForm};
///
/// // Arrange
/// let admitted_settings = admit_schnorr_bls12_381_arkworks_settings(
///     &AdmitSchnorrBls12_381ArkworksSettingsDeps {},
///     AdmitSchnorrBls12_381ArkworksSettingsParams {},
///     serde_json::Value::Object(serde_json::Map::new()),
/// )
/// .expect("empty JSON object admits zero-setting configuration");
/// let declaration = assemble_schnorr_bls12_381_arkworks_declaration(
///     &AssembleSchnorrBls12_381ArkworksDeclarationDeps {},
///     AssembleSchnorrBls12_381ArkworksDeclarationParams {},
///     AssembleSchnorrBls12_381ArkworksDeclarationPayload { admitted_settings },
/// )
/// .expect("static declaration assembly succeeds");
/// let entitlement_grant = DeliveryProofStagePlanParams {
///     operation: DeliveryProofOperationKind::ProveTransfer,
///     purpose: DeliveryPurpose::Grant,
///     verifier_form: VerifierForm::SchnorrG2Direct,
///     credential_form: CredentialForm::BonehBoyenBls12_381Entitlement,
///     chain_forms: SuiteChainFormsIdentifier::Evm,
/// };
///
/// // Act
/// let err = declaration
///     .resolve_slot_profile(entitlement_grant)
///     .expect_err("entitlement-scoped holder-assisted grant must fail closed");
/// let rendered = err.to_string();
/// let source = err
///     .source()
///     .and_then(|src| src.downcast_ref::<DeliveryProofDeclarationError>());
///
/// // Assert
/// let expected_inner = DeliveryProofDeclarationError::HolderAssistedGrantRefusedForEntitlementScope {
///     credential_form: CredentialForm::BonehBoyenBls12_381Entitlement,
///     identity_scope: IdentityScope::Entitlement,
/// };
/// assert_eq!(
///     err,
///     SchnorrBls12_381ArkworksDeclarationError::ProofDeclaration(expected_inner.clone())
/// );
/// assert!(rendered.contains(DeliveryProofIdentifier::SchnorrBls12_381Arkworks.name()));
/// assert!(rendered.contains(&expected_inner.to_string()));
/// assert_eq!(source, Some(&expected_inner));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SchnorrBls12_381ArkworksDeclarationError {
    /// Upstream [`proof_port::declaration`] member-declaration or slot-profile refusal preserved unchanged.
    ProofDeclaration(DeliveryProofDeclarationError),
    /// Upstream [`entropy_port::declaration`] draw-bounds or handle-scope narrowing refusal preserved unchanged.
    EntropyScope(EntropyDeclarationError),
}
