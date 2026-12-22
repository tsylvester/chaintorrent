//! Uniquely owned secret-free thread-safe constructor validation error [`FirstFinderStagePortValidationError`] for [`super`].

use boundary_wrappers::idempotency_primitives::FencingToken;
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseFormDescriptor};
use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor, UpstreamAttestationPresence,
};
use protocol_products::credential_forms::{CredentialForm, IdentityScope, WitnessOrigin};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor,
};
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, IntervalIndexFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use protocol_products::key_commitment::{PqKeyCommitmentFormDescriptor, SignatureSchemeId};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, MerkleOutboardForm, MerkleRootForm,
};
use protocol_products::piece_geometry::{CounterLayout, PieceGeometryWireEncoding};
use protocol_products::swarm_locators::{SwarmLocatorForm, SwarmLocatorScope};

use crate::declaration::{
    FirstFinderBootstrapOrigin, FirstFinderBootstrapPhase, FirstFinderStageDeclarationError,
    FirstFinderStageFinalityMode,
};
use crate::error::FirstFinderStageErrorValidationError;

use super::interface_identifiers::{FirstFinderStageLifecycleAction, FirstFinderStagePortDomain};

/// Uniquely owned secret-free thread-safe constructor and boundary-admission validation error for [`super`].
///
/// # Examples
///
/// ```
/// // Covers: FF-01, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE, BRANCH-PORT-VALIDATION-ERROR-DISPLAY-SECRET-FREE, BRANCH-PORT-VALIDATION-ERROR-SOURCE-NONE
/// // Contract: unknown port identifier spellings and wire codes fail closed with typed domain diagnostics whose Display is secret-free and whose Error::source is None.
/// // Arrange: unrecognized spelling "bogus_action" and reserved wire code 0_u8.
/// // Act: invoke FirstFinderStageLifecycleAction::try_from_name and try_from_wire_code and inspect Display and Error::source.
/// // Assert: both return exact UnknownIdentifierName / UnknownWireCode errors with source() == None and canonical domain text in Display.
/// use std::error::Error;
/// use first_finder_stage_port::port::{
///     FirstFinderStageLifecycleAction, FirstFinderStagePortDomain,
///     FirstFinderStagePortValidationError,
/// };
///
/// // Arrange
/// let bad_name = "bogus_action";
/// let bad_code = 0_u8;
///
/// // Act
/// let name_err = FirstFinderStageLifecycleAction::try_from_name(bad_name);
/// let code_err = FirstFinderStageLifecycleAction::try_from_wire_code(bad_code);
///
/// // Assert
/// assert_eq!(
///     name_err,
///     Err(FirstFinderStagePortValidationError::UnknownIdentifierName {
///         domain: FirstFinderStagePortDomain::LifecycleAction,
///         unrecognized_name: "bogus_action".to_owned(),
///     })
/// );
/// assert_eq!(
///     code_err,
///     Err(FirstFinderStagePortValidationError::UnknownWireCode {
///         domain: FirstFinderStagePortDomain::LifecycleAction,
///         wire_code: 0_u8,
///     })
/// );
/// if let Err(err) = name_err {
///     assert!(err.source().is_none());
///     assert!(err.to_string().contains("lifecycle_action"));
/// }
/// if let Err(err) = code_err {
///     assert!(err.source().is_none());
///     assert!(err.to_string().contains("lifecycle_action"));
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FirstFinderStagePortValidationError {
    /// Boundary spelling matched no variant in `domain`.
    UnknownIdentifierName {
        /// Closed port identifier domain whose spelling lookup failed.
        domain: FirstFinderStagePortDomain,
        /// Unrecognized boundary spelling text.
        unrecognized_name: String,
    },
    /// Boundary wire code matched no nonzero variant in `domain`.
    UnknownWireCode {
        /// Closed port identifier domain whose wire-code lookup failed.
        domain: FirstFinderStagePortDomain,
        /// Unrecognized `u8` wire code (including reserved `0_u8`).
        wire_code: u8,
    },
    /// Requested lifecycle action is disallowed for `phase`'s [`FirstFinderStageFinalityMode`].
    LifecycleActionDisallowedForPhaseFinality {
        /// Target bootstrap phase.
        phase: FirstFinderBootstrapPhase,
        /// Finality mode required by `phase`.
        finality_mode: FirstFinderStageFinalityMode,
        /// Disallowed lifecycle action.
        lifecycle_action: FirstFinderStageLifecycleAction,
    },
    /// Upstream package alias key was empty, whitespace-only, or exceeded `MAX_UPSTREAM_PACKAGE_KEY_BYTES` (`FF-01`).
    InvalidUpstreamPackageKey {
        /// Presented key byte length.
        byte_length: usize,
        /// Permitted maximum key byte length (`MAX_UPSTREAM_PACKAGE_KEY_BYTES`).
        max_bytes: usize,
    },
    /// Plaintext root was not universal `MerkleRootForm::PlaintextPublic` (`FF-01`, `FF-02`).
    NonUniversalPlaintextRoot {
        /// Rejected Merkle root form descriptor.
        actual_form: MerkleRootForm,
    },
    /// Pre-computed plaintext outboard form disagreed with `plaintext_root`'s `MerkleCodecKind`.
    PlaintextOutboardFormDisagreement {
        /// Required `MerkleCodecKind` matching `plaintext_root`.
        expected_codec: MerkleCodecKind,
        /// Rejected outboard form descriptor.
        actual_form: MerkleOutboardForm,
    },
    /// Signed upstream attestation used a signature scheme other than `EcdsaP256` (`FF-01`).
    InvalidUpstreamAttestationScheme {
        /// Upstream attestation presence classification.
        presence: UpstreamAttestationPresence,
        /// Rejected signature scheme identifier.
        actual_scheme: Option<SignatureSchemeId>,
    },
    /// Tarball byte length fell outside `[MIN_FIRST_FINDER_TARBALL_BYTES, MAX_FIRST_FINDER_TARBALL_BYTES]` (`FF-01`, `FF-02`).
    TarballByteLengthOutOfBounds {
        /// Presented tarball byte length.
        actual_bytes: u64,
        /// Inclusive minimum admitted tarball byte length.
        min_bytes: u64,
        /// Inclusive maximum admitted tarball byte length.
        max_bytes: u64,
    },
    /// Foreground CAS serve output reported `served_before_background_bootstrap == false` (`FF-02`).
    ForegroundServeMustPrecedeBackgroundBootstrap,
    /// Release compatibility set form refused `compatibility_statement`'s form descriptor.
    ReleaseSetDisallowsStatementForm {
        /// Release compatibility set form descriptor.
        release_form: ReleaseCompatibilitySetFormDescriptor,
        /// Disallowed compatibility statement form descriptor.
        statement_form: CompatibilityStatementFormDescriptor,
    },
    /// Single-use payload cipher IV did not match `PublicUnscoped { PayloadCipherIv, expected_bytes }` (`FF-04`, `CR-05`).
    InvalidPayloadCipherIvForm {
        /// Expected IV width in bytes (`8` or `12`).
        expected_bytes: usize,
        /// Rejected single-use form descriptor.
        actual_form: SingleUseFormDescriptor,
    },
    /// Group-index list was empty or exceeded `MAX_RECOVERED_PIECE_GROUP_KEYS`.
    GroupIndexListOutOfBounds {
        /// Presented group-index count.
        actual_count: usize,
        /// Permitted maximum count (`MAX_RECOVERED_PIECE_GROUP_KEYS`).
        max_count: usize,
    },
    /// A group-index wire encoding disagreed with `piece_geometry`'s wire encoding.
    PieceGeometryGroupIndexDisagreement {
        /// Wire encoding declared by `piece_geometry`.
        geometry_encoding: PieceGeometryWireEncoding,
        /// Conflicting wire encoding on a group-index entry.
        group_index_encoding: PieceGeometryWireEncoding,
    },
    /// Piece-group key count disagreed with `group_indices.len()` (`FF-04`, `CR-05`).
    PieceGroupKeyCountDisagreement {
        /// Expected count matching `group_indices.len()`.
        expected_count: usize,
        /// Actual piece-group key count.
        actual_count: usize,
    },
    /// A piece-group key counter layout disagreed with `piece_geometry`'s counter layout (`CR-05`).
    PieceGroupKeyCounterLayoutDisagreement {
        /// Counter layout declared by `piece_geometry`.
        expected_layout: CounterLayout,
        /// Conflicting counter layout on a piece-group key.
        actual_layout: CounterLayout,
    },
    /// Ciphertext or sidecar Merkle root lacked its required `MerkleObjectRole` (`FF-04`).
    InvalidBootstrapMerkleRoot {
        /// Required Merkle object role (`Ciphertext` or `Sidecar`).
        expected_role: MerkleObjectRole,
        /// Rejected Merkle root form descriptor.
        actual_form: MerkleRootForm,
    },
    /// Ciphertext and sidecar Merkle roots disagreed on `CommitmentSchemeId` (`FF-04`).
    BootstrapCommitmentSchemeDisagreement {
        /// Commitment scheme on `ciphertext_root`.
        ciphertext_scheme: CommitmentSchemeId,
        /// Conflicting commitment scheme on `sidecar_root`.
        sidecar_scheme: CommitmentSchemeId,
    },
    /// Transient bootstrap secret did not carry its required memory-only `SecretMaterialKind` (`CR-05`).
    InvalidTransientSecret {
        /// Required memory-only secret material kind.
        expected_kind: SecretMaterialKind,
        /// Rejected secret form descriptor.
        actual_form: SecretFormDescriptor,
    },
    /// Presence of `trapdoor_intermediate` disagreed with `compatibility_statement`'s lattice policy (`CR-05`).
    TrapdoorIntermediatePolicyDisagreement {
        /// Whether the compatibility statement uses lattice algebra.
        uses_lattice: bool,
        /// Whether a trapdoor setup intermediate was supplied.
        has_trapdoor_intermediate: bool,
    },
    /// Dependency-closure root count disagreed with `origin` bounds (`FF-09`).
    DependencyClosureRootsDisagreement {
        /// Bootstrap trigger origin.
        origin: FirstFinderBootstrapOrigin,
        /// Actual closure asset-root count.
        actual_count: usize,
        /// Maximum permitted closure asset-root count for `origin`.
        max_count: usize,
    },
    /// A dependency-closure asset root lacked universal `MerkleRootForm::PlaintextPublic` (`FF-09`).
    NonUniversalDependencyClosureRoot {
        /// Rejected dependency-closure Merkle root form descriptor.
        actual_form: MerkleRootForm,
    },
    /// Escrow parameter set lacked `IdentityScope::Asset` (`FF-04`, `FF-06`).
    NonAssetEscrowParameterSet {
        /// Rejected identity scope.
        actual_scope: IdentityScope,
    },
    /// An escrow KEM, sidecar, or self-grant delivery input disagreed with `parameter_set`'s `CredentialForm`.
    EscrowCredentialFormDisagreement {
        /// Expected `CredentialForm` projected by `parameter_set`.
        expected_form: CredentialForm,
        /// Conflicting `CredentialForm`.
        actual_form: CredentialForm,
    },
    /// Reissue witness lacked `WitnessOrigin::MintIssuance` (`FF-07`).
    NonMintReissueWitness {
        /// Rejected witness origin.
        actual_origin: WitnessOrigin,
    },
    /// A sidecar collection (`capsules`, `wrapped_piece_group_keys`, or `sidecar_entries`) was empty or exceeded `MAX_BOOTSTRAP_SIDECAR_ENTRIES`.
    SidecarCollectionOutOfBounds {
        /// Actual collection length.
        actual_count: usize,
        /// Permitted maximum length (`MAX_BOOTSTRAP_SIDECAR_ENTRIES`).
        max_count: usize,
    },
    /// Per-group sidecar collections disagreed in length (`FF-04`, `CR-05`).
    SidecarCollectionArityDisagreement {
        /// Number of capsules.
        capsule_count: usize,
        /// Number of encapsulated keys.
        encapsulated_key_count: usize,
        /// Number of wrapped piece-group keys.
        wrapped_key_count: usize,
        /// Number of sidecar entries.
        sidecar_entry_count: usize,
    },
    /// Wrapped piece-group keys or sidecar entries disagreed on `SidecarWrapSuiteIdentifier`.
    SidecarWrapSuiteDisagreement {
        /// Expected uniform sidecar wrap suite.
        expected_suite: SidecarWrapSuiteIdentifier,
        /// Conflicting sidecar wrap suite.
        actual_suite: SidecarWrapSuiteIdentifier,
    },
    /// Wrapped piece-group keys disagreed on `CounterLayout`.
    WrappedPieceGroupKeyCounterLayoutDisagreement {
        /// Expected uniform counter layout.
        expected_layout: CounterLayout,
        /// Conflicting counter layout.
        actual_layout: CounterLayout,
    },
    /// Uniform sidecar wrap suite refused `credential_form`.
    IncompatibleSidecarWrapSuite {
        /// Active escrow `CredentialForm`.
        credential_form: CredentialForm,
        /// Incompatible sidecar wrap suite.
        wrap_suite: SidecarWrapSuiteIdentifier,
    },
    /// Self-grant recipient envelope public key, envelope, or single-use wrap coins disagreed (`FF-07`).
    IncompatibleSelfGrantEnvelopeOrCoins,
    /// Self-grant delivery statement refused `DeliveryPurpose::Mint` (`FF-07`).
    SelfGrantStatementRefusesMint {
        /// Rejected delivery statement form descriptor.
        statement_form: DeliveryStatementFormDescriptor,
    },
    /// Self-grant delivery proof disagreed with `self_grant_statement.expected_proof_form()` (`FF-07`).
    IncompatibleSelfGrantDelivery {
        /// Expected proof form descriptor.
        expected_proof_form: DeliveryProofFormDescriptor,
        /// Actual rejected proof form descriptor.
        actual_proof_form: DeliveryProofFormDescriptor,
    },
    /// Self-grant interval lacked `IntervalIndexFormDescriptor::GenesisZero` (`FF-07`).
    NonGenesisSelfGrantInterval {
        /// Rejected interval form descriptor.
        actual_form: IntervalIndexFormDescriptor,
    },
    /// Deployment hash card lacked `DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic` (`FF-05`, `FF-07`).
    NonEscrowHashCard {
        /// Rejected hash-card form descriptor.
        actual_form: DeploymentHashCardFormDescriptor,
    },
    /// Escrow content terms lacked `ContentTermsFormDescriptor::RightsHolder` (`FF-05`, `FF-07`).
    DisallowedEscrowContentTerms {
        /// Rejected content-terms form descriptor.
        actual_form: ContentTermsFormDescriptor,
    },
    /// Authority post-quantum anchor lacked `PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor`.
    NonInitialAuthorityPqAnchor {
        /// Rejected post-quantum key commitment form descriptor.
        actual_form: PqKeyCommitmentFormDescriptor,
    },
    /// A signed intent disagreed with `caip2_chain_id`'s namespace or `finder_principal`'s principal form (`FF-05`, `FF-07`).
    SignedIntentChainOrPrincipalDisagreement {
        /// Expected `CAIP-2` namespace from `caip2_chain_id`.
        expected_namespace: Caip2ChainNamespace,
        /// Actual `CAIP-2` namespace from the signed intent.
        actual_namespace: Caip2ChainNamespace,
        /// Expected principal form from `finder_principal`.
        expected_principal_form: PrincipalIdFormDescriptor,
        /// Actual principal form from the signed intent.
        actual_principal_form: PrincipalIdFormDescriptor,
    },
    /// Ciphertext or sidecar swarm locator collection was empty or exceeded `MAX_BOOTSTRAP_SWARM_LOCATORS` (`FF-07`, `FF-08`).
    SwarmLocatorCollectionOutOfBounds {
        /// Target locator scope (`DeploymentCiphertext` or `DeploymentSidecar`).
        expected_scope: SwarmLocatorScope,
        /// Actual locator count.
        actual_count: usize,
        /// Permitted maximum locator count (`MAX_BOOTSTRAP_SWARM_LOCATORS`).
        max_count: usize,
    },
    /// A swarm locator carried the wrong `SwarmLocatorScope` or disagreed on `CommitmentSchemeId` (`FF-07`, `FF-08`).
    SwarmLocatorScopeOrSchemeDisagreement {
        /// Expected locator scope.
        expected_scope: SwarmLocatorScope,
        /// Expected commitment scheme.
        expected_scheme: CommitmentSchemeId,
        /// Rejected locator form descriptor.
        actual_form: SwarmLocatorForm,
    },
    /// A swarm locator list contained mixed `SwarmLocatorForm` entries (`FF-07`, `FF-08`).
    SwarmLocatorFormDisagreement {
        /// Uniform locator form established by the first entry.
        expected_form: SwarmLocatorForm,
        /// Conflicting locator form on a subsequent entry.
        actual_form: SwarmLocatorForm,
    },
    /// Initial candidate peer observations exceeded `MAX_BOOTSTRAP_SWARM_LOCATORS` (`FF-07`, `FF-08`).
    CandidatePeerCollectionOutOfBounds {
        /// Actual candidate peer count.
        actual_count: usize,
        /// Permitted maximum candidate peer count (`MAX_BOOTSTRAP_SWARM_LOCATORS`).
        max_count: usize,
    },
    /// A candidate peer observation disagreed with the ciphertext `CommitmentSchemeId` (`FF-07`, `FF-08`).
    CandidatePeerSchemeDisagreement {
        /// Expected ciphertext commitment scheme.
        expected_scheme: CommitmentSchemeId,
        /// Conflicting candidate peer commitment scheme.
        actual_scheme: CommitmentSchemeId,
    },
    /// Cross-slot group count disagreed between `deployment_bootstrap` and `escrow_kem_and_delivery`.
    CrossSlotGroupCountDisagreement {
        /// Piece-group key count in `deployment_bootstrap`.
        deployment_group_count: usize,
        /// Sidecar entry count in `escrow_kem_and_delivery`.
        sidecar_group_count: usize,
    },
    /// Cross-slot `CounterLayout` disagreed between `deployment_bootstrap` and `escrow_kem_and_delivery`.
    CrossSlotCounterLayoutDisagreement {
        /// Counter layout in `deployment_bootstrap`.
        deployment_layout: CounterLayout,
        /// Counter layout in `escrow_kem_and_delivery`.
        sidecar_layout: CounterLayout,
    },
    /// Cross-slot `CommitmentSchemeId` disagreed between `deployment_bootstrap` and `registration_and_seeding`.
    CrossSlotCommitmentSchemeDisagreement {
        /// Commitment scheme on `deployment_bootstrap.ciphertext_root()`.
        deployment_scheme: CommitmentSchemeId,
        /// Commitment scheme on `registration_and_seeding.ciphertext_locators()`.
        locator_scheme: CommitmentSchemeId,
    },
    /// Deployment ID commit receipt disagreed with `deployment_id`'s single-use form or used `HolderAssistedGrantEmission` (`FF-04`).
    InvalidDeploymentIdCommitReceipt {
        /// Expected single-use form descriptor derived from `deployment_id`.
        expected_form: SingleUseFormDescriptor,
        /// Actual single-use form descriptor on the commit receipt.
        actual_form: SingleUseFormDescriptor,
        /// Commit mode carried by the receipt.
        commit_mode: SingleUseCommitMode,
    },
    /// Race loser attempted to retain escrow issuance-secret custody (`FF-05`, `FF-06`).
    RaceLoserCannotRetainIssuanceSecret,
    /// `loser_material_zeroized` disagreed with `race_disposition.requires_loser_material_zeroization()` (`FF-05`).
    RaceLoserRequiresMaterialZeroization,
    /// `CanonicalWinner` output attempted to complete without active persistent seeding and settled self-grant (`FF-07`, `FF-08`).
    CanonicalWinnerRequiresSeedingAndSelfGrant,
    /// Checkpoint output envelope `FencingToken` disagreed with expected authoritative lease grant (`FF-03`).
    CheckpointFencingTokenDisagreement {
        /// Expected authoritative lease fencing token.
        expected_token: FencingToken,
        /// Conflicting fencing token carried inside `settlement_envelope`.
        envelope_token: FencingToken,
    },
    /// Delegated declaration slot-form validation failure from [`crate::declaration`].
    Declaration(Box<FirstFinderStageDeclarationError>),
    /// Delegated single-use recovery collection validation failure from [`crate::error`].
    ErrorValidation(Box<FirstFinderStageErrorValidationError>),
}
