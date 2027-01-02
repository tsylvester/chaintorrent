//! Uniquely owned secret-free thread-safe declaration validation error for [`super`].

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentAuthorityPosture,
    DeploymentHashCardFormDescriptor, UpstreamAttestationPresence,
};
use protocol_products::credential_forms::{CredentialForm, IdentityScope, WitnessOrigin};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor,
};
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, IntervalIndexFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{Caip2ChainNamespace, IntentActionKind};
use protocol_products::key_commitment::{PqKeyCommitmentFormDescriptor, SignatureSchemeId};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleObjectRole, MerkleRootForm};
use protocol_products::piece_geometry::{CounterLayout, PieceGeometryWireEncoding};
use protocol_products::swarm_locators::{SwarmLocatorForm, SwarmLocatorScope};

use super::interface_identifiers::{
    FirstFinderBootstrapPhase, FirstFinderCrossSlotRelation, FirstFinderDeclaredSlotKind,
    FirstFinderInnerFamilySelection, FirstFinderOutputInheritanceRule,
    FirstFinderStageDeclarationDomain, FirstFinderStageFinalityMode,
};

/// Uniquely owned secret-free thread-safe validation error returned by closed-set boundary admission and declaration constructors in [`super`].
///
/// # Examples
///
/// ```
/// // Covers: FF-01, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE, BRANCH-ERROR-DISPLAY-SECRET-FREE
/// // Contract: unknown identifier spellings and wire codes fail closed with typed domain diagnostics whose Display formatting renders canonical names without secret bytes.
/// // Arrange: an unrecognized spelling "unknown_member" and reserved wire code 0_u8.
/// // Act: call FirstFinderStageIdentifier::try_from_name and try_from_wire_code and format both errors via Display.
/// // Assert: both fail closed with exact UnknownIdentifierName and UnknownWireCode values and deterministic secret-free Display text.
/// use first_finder_stage_port::declaration::{
///     FirstFinderStageDeclarationDomain, FirstFinderStageDeclarationError,
///     FirstFinderStageIdentifier,
/// };
///
/// // Arrange
/// let bad_name = "unknown_member";
/// let bad_code = 0_u8;
///
/// // Act
/// let name_err = FirstFinderStageIdentifier::try_from_name(bad_name);
/// let code_err = FirstFinderStageIdentifier::try_from_wire_code(bad_code);
///
/// // Assert
/// assert_eq!(
///     name_err,
///     Err(FirstFinderStageDeclarationError::UnknownIdentifierName {
///         domain: FirstFinderStageDeclarationDomain::Member,
///         unrecognized_name: "unknown_member".to_owned(),
///     })
/// );
/// assert_eq!(
///     code_err,
///     Err(FirstFinderStageDeclarationError::UnknownWireCode {
///         domain: FirstFinderStageDeclarationDomain::Member,
///         wire_code: 0_u8,
///     })
/// );
/// if let Err(err) = name_err {
///     assert!(err.to_string().contains("member"));
/// }
/// if let Err(err) = code_err {
///     assert!(err.to_string().contains("member"));
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FirstFinderStageDeclarationError {
    /// Boundary spelling did not match any closed variant in `domain`.
    UnknownIdentifierName {
        /// Closed identifier domain whose spelling lookup failed.
        domain: FirstFinderStageDeclarationDomain,
        /// Unrecognized boundary spelling text.
        unrecognized_name: String,
    },
    /// Boundary wire code did not match any closed nonzero variant in `domain`.
    UnknownWireCode {
        /// Closed identifier domain whose wire-code lookup failed.
        domain: FirstFinderStageDeclarationDomain,
        /// Unrecognized `u8` wire code (including reserved `0_u8`).
        wire_code: u8,
    },
    /// A static member declaration slot or metadata `BTreeSet` was empty.
    EmptyDeclaredSlotSet {
        /// Declared slot or metadata set that was empty.
        slot_kind: FirstFinderDeclaredSlotKind,
    },
    /// A static member declaration slot or metadata `BTreeSet` exceeded `MAX_DECLARED_SLOT_FORMS`.
    DeclaredSlotSetExceedsMaximum {
        /// Declared slot or metadata set that exceeded the ceiling.
        slot_kind: FirstFinderDeclaredSlotKind,
        /// Actual set cardinality presented.
        actual_count: usize,
        /// Permitted maximum cardinality (`MAX_DECLARED_SLOT_FORMS`).
        max_count: usize,
    },
    /// Verified-slice or wire/IPC frame byte ceilings were zero, inverted (`max_verified_slice_bytes > max_frame_bytes`), or exceeded `MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES` (`1 MiB`) / `MAX_FIRST_FINDER_FRAME_BYTES` (`2 MiB`).
    InvalidStreamingFrameBounds {
        /// Presented inclusive maximum verified-slice byte ceiling.
        max_verified_slice_bytes: usize,
        /// Presented inclusive maximum wire/IPC frame byte ceiling.
        max_frame_bytes: usize,
        /// Admitted verified-slice byte ceiling (`MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES`).
        slice_ceiling_bytes: usize,
        /// Admitted wire/IPC frame byte ceiling (`MAX_FIRST_FINDER_FRAME_BYTES`).
        frame_ceiling_bytes: usize,
    },
    /// Optional bounded opaque RFC 6838 `media_type` descriptor was empty, exceeded `MAX_FIRST_FINDER_MEDIA_TYPE_BYTES`, or violated structural `type/subtype` restricted-name syntax (`FF-01`, `FF-02`).
    InvalidOpaqueMediaType {
        /// Presented media-type descriptor byte length.
        byte_length: usize,
        /// Admitted maximum byte length (`MAX_FIRST_FINDER_MEDIA_TYPE_BYTES`).
        max_bytes: usize,
    },
    /// Foreground ingest plaintext root form was not `MerkleRootForm::PlaintextPublic`.
    NonUniversalPlaintextRootForm {
        /// Actual rejected plaintext root form descriptor.
        actual_form: MerkleRootForm,
    },
    /// Upstream attestation presence and signature scheme pairing was invalid (`FF-01`).
    InvalidAttestationSchemePairing {
        /// Declared upstream attestation presence tag.
        presence: UpstreamAttestationPresence,
        /// Declared optional signature scheme identifier.
        scheme_id: Option<SignatureSchemeId>,
    },
    /// Registry `deployment_id` single-use wrapper form disagreed with `DeploymentIdFormDescriptor::single_use_form_descriptor` (`FF-04`).
    DeploymentIdSingleUseFormMismatch {
        /// Expected single-use form descriptor derived from `deployment_id_form`.
        expected_form: SingleUseFormDescriptor,
        /// Actual presented single-use form descriptor.
        actual_form: SingleUseFormDescriptor,
    },
    /// Ciphertext or sidecar Merkle root form did not carry its required `MerkleObjectRole`.
    InvalidCiphertextOrSidecarRootForm {
        /// Required target Merkle object role (`Ciphertext` or `Sidecar`).
        expected_role: MerkleObjectRole,
        /// Actual rejected Merkle root form descriptor.
        actual_form: MerkleRootForm,
    },
    /// Ciphertext and sidecar Merkle roots disagreed on `CommitmentSchemeId`.
    CommitmentSchemeDisagreement {
        /// Commitment scheme carried by the ciphertext root form.
        ciphertext_scheme: CommitmentSchemeId,
        /// Commitment scheme carried by the sidecar root form.
        sidecar_scheme: CommitmentSchemeId,
    },
    /// Piece-geometry and group-index wire encodings disagreed.
    GeometryWireEncodingMismatch {
        /// Wire encoding carried by `piece_geometry_form`.
        geometry_encoding: PieceGeometryWireEncoding,
        /// Wire encoding carried by `group_index_form`.
        group_index_encoding: PieceGeometryWireEncoding,
    },
    /// Piece-group key counter layout disagreed with piece-geometry counter layout (`CR-05`).
    PieceGroupKeyCounterLayoutMismatch {
        /// Counter layout carried by `piece_geometry_form`.
        geometry_layout: CounterLayout,
        /// Counter layout carried by `piece_group_key_form`.
        key_layout: CounterLayout,
    },
    /// Transient bootstrap secret form did not carry its required `MemoryOnly` `SecretMaterialKind` (`CR-05`, `FF-05`).
    NonMemoryOnlyTransientSecret {
        /// Required memory-only secret material kind.
        expected_kind: SecretMaterialKind,
        /// Actual rejected secret form descriptor.
        actual_form: SecretFormDescriptor,
    },
    /// Presence of `trapdoor_intermediate_secret_form` disagreed with `compatibility_statement_form.uses_lattice_algebra()`.
    TrapdoorIntermediatePolicyMismatch {
        /// Whether the compatibility statement uses lattice algebra.
        uses_lattice: bool,
        /// Whether a trapdoor intermediate secret form was supplied.
        has_trapdoor_form: bool,
    },
    /// Escrow parameter-set form did not declare `IdentityScope::Asset` (`FF-06`, `FF-07`).
    NonAssetEscrowIdentityScope {
        /// Actual rejected identity scope.
        actual_scope: IdentityScope,
    },
    /// Escrow issuance-secret custody form was not `AssetScoped` `CustodyProtected` `IssuanceSecret` (`FF-06`).
    NonCustodyProtectedIssuanceSecret {
        /// Actual rejected single-use custody form descriptor.
        actual_form: SingleUseFormDescriptor,
    },
    /// An escrow KEM, sidecar, or self-grant delivery form disagreed with `parameter_set_form.credential_form()`.
    EscrowCredentialFormDisagreement {
        /// Credential form projected by `parameter_set_form`.
        parameter_set_form: CredentialForm,
        /// Conflicting credential form projected by another escrow descriptor.
        mismatched_form: CredentialForm,
    },
    /// Reissue-witness form did not declare `WitnessOrigin::MintIssuance`.
    NonMintWitnessOrigin {
        /// Actual rejected witness origin.
        actual_origin: WitnessOrigin,
    },
    /// Wrapped piece-group key and sidecar entry wrap suites disagreed or were incompatible with `credential_form`.
    IncompatibleSidecarWrapSuite {
        /// Active escrow credential form.
        credential_form: CredentialForm,
        /// Rejected sidecar wrapping suite identifier.
        wrap_suite: SidecarWrapSuiteIdentifier,
    },
    /// Finder envelope public-key form disagreed with the credential form's envelope algebra.
    IncompatibleFinderEnvelopePublicKeyForm {
        /// Expected recipient envelope public-key form descriptor.
        expected_form: EnvelopePublicKeyFormDescriptor,
        /// Actual rejected envelope public-key form descriptor.
        actual_form: EnvelopePublicKeyFormDescriptor,
    },
    /// Self-grant envelope form disagreed with `EnvelopeProductFormDescriptor::from_credential_form`.
    IncompatibleSelfGrantEnvelopeForm {
        /// Expected self-grant envelope form descriptor.
        expected_form: EnvelopeProductFormDescriptor,
        /// Actual rejected self-grant envelope form descriptor.
        actual_form: EnvelopeProductFormDescriptor,
    },
    /// Self-grant wrap-coins form did not match `self_grant_envelope_form`.
    IncompatibleEnvelopeOrWrapCoinsForm {
        /// Declared self-grant envelope form descriptor.
        envelope_form: EnvelopeProductFormDescriptor,
        /// Conflicting wrap-coins form descriptor.
        wrap_coins_form: WrapCoinsFormDescriptor,
    },
    /// Self-grant delivery statement form refused `DeliveryPurpose::Mint`.
    SelfGrantStatementRefusesMint {
        /// Rejected delivery-statement form descriptor.
        statement_form: DeliveryStatementFormDescriptor,
    },
    /// Self-grant delivery proof form disagreed with `self_grant_statement_form.expected_proof_form()`.
    IncompatibleSelfGrantDeliveryForm {
        /// Expected delivery-proof form descriptor.
        expected_proof_form: DeliveryProofFormDescriptor,
        /// Actual rejected delivery-proof form descriptor.
        actual_proof_form: DeliveryProofFormDescriptor,
    },
    /// Self-grant interval form was not `IntervalIndexFormDescriptor::GenesisZero`.
    NonGenesisSelfGrantIntervalForm {
        /// Actual rejected interval form descriptor.
        actual_form: IntervalIndexFormDescriptor,
    },
    /// Registration authority posture was not `DeploymentAuthorityPosture::FirstFinderEscrow` (`FF-05`).
    NonEscrowAuthorityPosture {
        /// Actual rejected authority posture.
        actual_posture: DeploymentAuthorityPosture,
    },
    /// Registration deployment hash-card form was not `DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic` (`FF-05`, `FF-06`).
    NonEscrowHashCardForm {
        /// Actual rejected deployment hash-card form descriptor.
        actual_form: DeploymentHashCardFormDescriptor,
    },
    /// Escrow content-terms form was not `ContentTermsFormDescriptor::RightsHolder`.
    DisallowedEscrowContentTermsForm {
        /// Actual rejected content-terms form descriptor.
        actual_form: ContentTermsFormDescriptor,
    },
    /// Authority post-quantum anchor form was not `PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor`.
    NonInitialPqAnchorForm {
        /// Actual rejected post-quantum key-commitment form descriptor.
        actual_form: PqKeyCommitmentFormDescriptor,
    },
    /// Signed intent principal form disagreed with expected chain principal form.
    SignedIntentPrincipalFormMismatch {
        /// Expected chain principal form descriptor.
        expected_principal_form: PrincipalIdFormDescriptor,
        /// Actual principal form projected by `signed_intent_form`.
        actual_principal_form: PrincipalIdFormDescriptor,
    },
    /// Declared `CAIP-2` chain namespace disagreed with `signed_intent_form.caip2_namespace()`.
    Caip2NamespaceMismatch {
        /// Expected `CAIP-2` namespace projected by `signed_intent_form`.
        expected_namespace: Caip2ChainNamespace,
        /// Actual declared `CAIP-2` namespace.
        actual_namespace: Caip2ChainNamespace,
    },
    /// Ciphertext or sidecar swarm locator did not carry its required `SwarmLocatorScope`.
    InvalidSwarmLocatorScope {
        /// Required swarm locator scope (`DeploymentCiphertext` or `DeploymentSidecar`).
        expected_scope: SwarmLocatorScope,
        /// Actual rejected swarm locator form descriptor.
        actual_form: SwarmLocatorForm,
    },
    /// Ciphertext and sidecar swarm locators disagreed on `CommitmentSchemeId`.
    SwarmLocatorSchemeDisagreement {
        /// Commitment scheme carried by `ciphertext_locator_form`.
        ciphertext_scheme: CommitmentSchemeId,
        /// Commitment scheme carried by `sidecar_locator_form`.
        sidecar_scheme: CommitmentSchemeId,
    },
    /// Registration durable idempotency scope was not `ExecutionIdempotencyScopeKind::StageExecution` (`FF-03`).
    NonStageExecutionIdempotencyScope {
        /// Actual rejected execution idempotency scope kind.
        actual_scope: ExecutionIdempotencyScopeKind,
    },
    /// Plan wrap suite was classical `Blake3KeyedClassical` on a lattice compatibility statement (`FF-04`).
    IncompatiblePlanWrapSuite {
        /// Lattice compatibility-statement form descriptor.
        statement_form: CompatibilityStatementFormDescriptor,
        /// Rejected classical sidecar wrapping suite identifier.
        wrap_suite: SidecarWrapSuiteIdentifier,
    },
    /// Plan attempted to complete First Finder bootstrap without mandatory self-grant mint and persistent seeding (`FF-07`, `FF-08`).
    CompletionRequiresSelfGrantAndSeeding,
    /// Static member declaration failed to declare `performs_irreversible_side_effect == true`.
    IrreversibleStageMustDeclareIrreversibleEffect,
    /// Static member declaration phase finality map omitted a required [`FirstFinderBootstrapPhase`].
    IncompletePhaseFinalityMap {
        /// Omitted bootstrap phase.
        missing_phase: FirstFinderBootstrapPhase,
    },
    /// Static member declaration mapped a bootstrap phase to a disallowed [`FirstFinderStageFinalityMode`].
    DisallowedPhaseFinalityMode {
        /// Bootstrap phase carrying the invalid finality mapping.
        phase: FirstFinderBootstrapPhase,
        /// Required finality mode projected by `phase.finality_mode()`.
        expected_mode: FirstFinderStageFinalityMode,
        /// Actual disallowed finality mode supplied.
        actual_mode: FirstFinderStageFinalityMode,
    },
    /// Static member declaration set `refusal_can_follow_own_effect` without `can_raise_post_admission_refusal`.
    PostEffectRefusalRequiresPostAdmissionRefusal,
    /// Static member declaration omitted a required escrow [`IntentActionKind`].
    MissingRequiredIntentAction {
        /// Omitted required escrow intent action.
        missing_action: IntentActionKind,
    },
    /// Static member declaration omitted a required [`FirstFinderCrossSlotRelation`].
    MissingRequiredCrossSlotRelation {
        /// Omitted required cross-slot relation.
        missing_relation: FirstFinderCrossSlotRelation,
    },
    /// Static member declaration omitted a required [`FirstFinderOutputInheritanceRule`].
    MissingRequiredOutputInheritance {
        /// Omitted required output-inheritance rule.
        missing_rule: FirstFinderOutputInheritanceRule,
    },
    /// Static member declaration omitted a required [`FirstFinderInnerFamilySelection`].
    MissingRequiredInnerFamily {
        /// Omitted required inner family selection.
        missing_family: FirstFinderInnerFamilySelection,
    },
}
