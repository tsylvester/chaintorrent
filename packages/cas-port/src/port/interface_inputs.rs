//! Boundary operation input structs, move-only `CasInput`, pre-decode receipt-check parameters, and runtime payload-fingerprinting parameters for [`super`].

use boundary_wrappers::idempotency_primitives::InputFingerprint;
use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::deployment_identity::DeploymentId;
use protocol_products::merkle_commitment::{
    MerkleOutboardProduct, MerkleRootProduct, MerkleVerifiedSliceProduct,
};

use crate::declaration::{
    CasInputSlotForms, CasOperationKind, CasPinFormDescriptor, CasProjectPinId, CasStagePlanParams,
};
use crate::error::CasTicketEligibleRefusalDetail;

use super::interface_error::CasPortValidationError;

/// Live-project pin slot pairing [`CasPinFormDescriptor`] with its optional non-zero [`CasProjectPinId`] (`PR-05`).
///
/// # Examples
///
/// ```
/// // Covers: PR-05, BRANCH-PIN-SLOT-RELATION-VALID, BRANCH-PIN-SLOT-RELATION-MISMATCH
/// // Contract: CasProjectPinSlot::satisfies_project_id_relation enforces absent project_pin_id on Unpinned and present project_pin_id on LiveProjectPinned/LiveProjectUnpin.
/// // Arrange: valid Unpinned slot with None and mismatched LiveProjectPinned slot with None.
/// // Act: evaluate satisfies_project_id_relation on both slots.
/// // Assert: valid Unpinned returns true and mismatched LiveProjectPinned returns false.
/// use cas_port::declaration::CasPinFormDescriptor;
/// use cas_port::port::CasProjectPinSlot;
///
/// // Arrange
/// let valid = CasProjectPinSlot {
///     pin_form: CasPinFormDescriptor::Unpinned,
///     project_pin_id: None,
/// };
/// let mismatch = CasProjectPinSlot {
///     pin_form: CasPinFormDescriptor::LiveProjectPinned,
///     project_pin_id: None,
/// };
///
/// // Act
/// let valid_ok = valid.satisfies_project_id_relation();
/// let mismatch_ok = mismatch.satisfies_project_id_relation();
///
/// // Assert
/// assert!(valid_ok);
/// assert!(!mismatch_ok);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasProjectPinSlot {
    /// Live-project retention pin disposition descriptor.
    pub pin_form: CasPinFormDescriptor,
    /// Optional non-zero `64`-byte live-project pin identifier (`None` on `Unpinned`, `Some` on live-project pin/unpin).
    pub project_pin_id: Option<CasProjectPinId>,
}

/// Plaintext tarball commit provenance distinguishing public upstream ingest from authorized ciphertext decryption (`PR-05`, `PR-06`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum CasCommitProvenanceInput {
    /// Plaintext tarball ingested from public upstream sources requiring zero deployment identity or eviction warning.
    PublicUpstreamIngest,
    /// Plaintext tarball decrypted under authorization carrying its [`DeploymentId`] and re-authorization class.
    AuthorizedCiphertextDecryption {
        /// Accepted deployment identity boundary product.
        deployment_id: DeploymentId,
        /// Whether retained ciphertext and credential permit re-decryption after plaintext eviction.
        reauthorizable_after_eviction: bool,
    },
}

/// Per-operation boundary input for [`CasOperationKind::CommitArtifact`] (`PR-04`, `PR-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CasCommitArtifactInput {
    /// Target `CT-MERKLE-512-4K-V1` `PlaintextPublic` root boundary product.
    pub target_root: MerkleRootProduct,
    /// Tarball `PlaintextPublic` pre-order Bao outboard boundary product.
    pub tarball_outboard: MerkleOutboardProduct,
    /// Contiguous `PlaintextPublic` verified streaming slice boundary products (`1..=MAX_CAS_COMMIT_SLICE_COUNT`).
    pub tarball_slices: Vec<MerkleVerifiedSliceProduct>,
    /// Commit provenance classifying public upstream ingest vs authorized ciphertext decryption.
    pub commit_provenance: CasCommitProvenanceInput,
    /// Initial live-project pin slot (`Unpinned` or `LiveProjectPinned`).
    pub pin_slot: CasProjectPinSlot,
}

/// Per-operation boundary input for [`CasOperationKind::FinalizeCommit`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CasFinalizeCommitInput {
    /// Target `CT-MERKLE-512-4K-V1` `PlaintextPublic` root boundary product to finalize.
    pub target_root: MerkleRootProduct,
}

/// Per-operation boundary input for [`CasOperationKind::CompensateCommit`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CasCompensateCommitInput {
    /// Target `CT-MERKLE-512-4K-V1` `PlaintextPublic` root boundary product to roll back.
    pub target_root: MerkleRootProduct,
}

/// Per-operation boundary input for [`CasOperationKind::ServeHit`] (`PR-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CasServeHitInput {
    /// Target `CT-MERKLE-512-4K-V1` `PlaintextPublic` root boundary product to serve locally.
    pub target_root: MerkleRootProduct,
}

/// Per-operation boundary input for [`CasOperationKind::PinProject`] (`PR-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CasPinProjectInput {
    /// Target `CT-MERKLE-512-4K-V1` `PlaintextPublic` root boundary product to pin.
    pub target_root: MerkleRootProduct,
    /// Live-project pin slot carrying `LiveProjectPinned` and a non-zero `CasProjectPinId`.
    pub pin_slot: CasProjectPinSlot,
}

/// Per-operation boundary input for [`CasOperationKind::UnpinProject`] (`PR-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CasUnpinProjectInput {
    /// Target `CT-MERKLE-512-4K-V1` `PlaintextPublic` root boundary product to unpin.
    pub target_root: MerkleRootProduct,
    /// Live-project unpin slot carrying `LiveProjectUnpin` and a non-zero `CasProjectPinId`.
    pub pin_slot: CasProjectPinSlot,
}

/// Per-operation boundary input for [`CasOperationKind::EnforceQuotaEviction`] (`PR-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasEnforceQuotaEvictionInput {
    /// Additional plaintext byte headroom requested by the caller.
    pub required_headroom_bytes: u64,
}

/// Per-operation boundary input for [`CasOperationKind::InspectCachePolicy`] (`PR-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasInspectCachePolicyInput {}

/// Closed eight-arm boundary input union covering every cohesive [`CasOperationKind`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CasOperationInput {
    /// Verified atomic plaintext tarball commit input.
    CommitArtifact(CasCommitArtifactInput),
    /// Post-refusal-window finalizer input.
    FinalizeCommit(CasFinalizeCommitInput),
    /// Reverse-topological compensation input.
    CompensateCommit(CasCompensateCommitInput),
    /// Local plaintext CAS hit serve input.
    ServeHit(CasServeHitInput),
    /// Live-project retention pin input.
    PinProject(CasPinProjectInput),
    /// Live-project retention unpin input.
    UnpinProject(CasUnpinProjectInput),
    /// Unpinned plaintext quota eviction input.
    EnforceQuotaEviction(CasEnforceQuotaEvictionInput),
    /// Side-effect-free cache policy inspection input.
    InspectCachePolicy(CasInspectCachePolicyInput),
}

/// Parameters consumed by [`CasInput::verify_pre_decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasVerifyPreDecodeReceiptParams {
    /// Expected [`CasOperationKind`] required by the receiving stage or port handler.
    pub expected_operation: CasOperationKind,
}

/// Two-arm pre-decode receipt-check outcome returned by [`CasInput::verify_pre_decode_receipt`].
pub type CasPreDecodeReceiptCheckReturn =
    Result<CasInputSlotForms, Box<CasTicketEligibleRefusalDetail>>;

/// Parameters consumed by [`CasInput::input_fingerprint`] to derive a deterministic `64`-byte `KMAC256` [`InputFingerprint`].
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct CasInputFingerprintParams<'a> {
    /// Borrowed stage plan parameters aligned with `self.operation_kind()`.
    pub plan_params: &'a CasStagePlanParams,
    /// Borrowed [`SecretWrapper`] whose private bytes are fingerprinted in place without exposing raw bytes.
    pub secret_key: &'a SecretWrapper,
    /// Keying material for `KMAC256`, bounded to `1..=MAX_DIGEST_KEY_BYTE_LENGTH`.
    pub digest_key: &'a [u8],
    /// Public caller context bytes bounded to `0..=MAX_CAS_PORT_FINGERPRINT_CONTEXT_BYTES`.
    pub caller_context: &'a [u8],
}

/// Two-arm payload-fingerprinting outcome returned by [`CasInput::input_fingerprint`].
pub type CasInputFingerprintReturn = Result<InputFingerprint, CasPortValidationError>;

/// Move-only family boundary input pairing [`CasOperationInput`] with an optional non-secret [`SingleUseWrapper`] (`!Clone`, `!Copy`, `Send + Sync + 'static`).
///
/// # Examples
///
/// ```
/// // Covers: PR-04, PR-06, BRANCH-INPUT-SLOT-FORMS-PROJECTION, BRANCH-PRE-DECODE-VALID, BRANCH-INPUT-FINGERPRINT-SUCCESS
/// // Contract: CasInput validates pre-decode receipt invariants without consuming self and derives a deterministic 64-byte KMAC256 InputFingerprint.
/// // Arrange: ServeHit CasInput carrying a PlaintextPublic FieldFrame MerkleRootProduct, compliant ServeHit CasStagePlanParams, and a HolderSeed SecretWrapper.
/// // Act: run verify_pre_decode_receipt and compute input_fingerprint twice with identical context and once with distinct context.
/// // Assert: pre-decode check returns Ok(CasInputSlotForms) with target_root_form Some(PlaintextPublic), identical contexts produce equal fingerprints, and distinct contexts differ.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use cas_port::declaration::{
///     CasCiphertextIsolationForm, CasEvictionFormDescriptor, CasHitAccessBoundaryForm,
///     CasOperationKind, CasQuotaFormDescriptor, CasStagePlanParams, CasSymlinkPolicyForm,
/// };
/// use cas_port::port::{
///     CasInput, CasInputFingerprintParams, CasOperationInput, CasServeHitInput,
///     CasVerifyPreDecodeReceiptParams,
/// };
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind, MerkleRoot,
///     MerkleRootConstructorParams, MerkleRootForm, MerkleRootProduct,
///     MerkleRootProductConstructorParams, MerkleRootView,
/// };
///
/// // Arrange
/// let root = MerkleRoot::try_new(MerkleRootConstructorParams {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     bytes: [0x5A_u8; MERKLE_ROOT_BYTE_LENGTH],
/// })?;
/// let root_form = MerkleRootForm::PlaintextPublic {
///     codec_kind: MerkleCodecKind::FieldFrame,
/// };
/// let target_root = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
///     form: root_form,
///     view: MerkleRootView::PlaintextPublic { root },
/// })?;
/// let input = CasInput {
///     operation_input: CasOperationInput::ServeHit(CasServeHitInput { target_root }),
///     single_use_ticket: None,
/// };
/// let plan_params = CasStagePlanParams {
///     operation: CasOperationKind::ServeHit,
///     requested_finality: None,
///     finalizer_wired: false,
///     compensation_wired: false,
///     admit_crash_repetition: false,
///     quota_form: CasQuotaFormDescriptor::UnboundedRetention,
///     eviction_form: CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
///     symlink_policy: CasSymlinkPolicyForm::ZeroSymlinks,
///     ciphertext_isolation: CasCiphertextIsolationForm::IndependentFromSeedHostObligations,
///     hit_access_boundary: CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth,
///     declared_tarball_byte_ceiling: None,
/// };
/// let secret_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::HolderSeed {
///         declared_byte_length: 16,
///     },
///     secret_bytes: vec![0x4B_u8; 16],
/// })?;
///
/// // Act
/// let slot_forms = input
///     .verify_pre_decode_receipt(CasVerifyPreDecodeReceiptParams {
///         expected_operation: CasOperationKind::ServeHit,
///     })
///     .map_err(|detail| format!("{detail:?}"))?;
/// let first = input.input_fingerprint(CasInputFingerprintParams {
///     plan_params: &plan_params,
///     secret_key: &secret_key,
///     digest_key: b"cas-port-payload-key",
///     caller_context: b"serve-hit-a",
/// })?;
/// let second = input.input_fingerprint(CasInputFingerprintParams {
///     plan_params: &plan_params,
///     secret_key: &secret_key,
///     digest_key: b"cas-port-payload-key",
///     caller_context: b"serve-hit-a",
/// })?;
/// let other = input.input_fingerprint(CasInputFingerprintParams {
///     plan_params: &plan_params,
///     secret_key: &secret_key,
///     digest_key: b"cas-port-payload-key",
///     caller_context: b"serve-hit-b",
/// })?;
///
/// // Assert
/// assert_eq!(slot_forms.target_root_form, Some(root_form));
/// assert_eq!(first, second);
/// assert_ne!(first, other);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct CasInput {
    /// Per-operation boundary payload carrying unvalidated boundary products for receipt checking.
    pub operation_input: CasOperationInput,
    /// Optional non-secret `PublicUnscoped` single-use ticket recovered intact on pre-effect refusal.
    pub single_use_ticket: Option<SingleUseWrapper>,
}
