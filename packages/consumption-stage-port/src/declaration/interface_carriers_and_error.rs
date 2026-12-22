//! Move-only single-use decrypt carriers, fresh-only family invocation inputs, outputs, and payload types, and secret-free validation error surface for [`super`].

use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};
use protocol_products::capsule_and_key_forms::{
    SidecarEntryProduct, SingleUseEncapsulatedKeyProduct, SingleUsePieceGroupKeyProduct,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementProduct, DeploymentHashCardProduct, ReleaseCompatibilitySetProduct,
};
use protocol_products::credential_forms::ParameterSetProduct;
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdentityError, EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
    SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProduct, EnvelopeSecretKeyProduct,
};
use protocol_products::merkle_commitment::{
    CtMerkle512Root, MerkleOutboardProduct, MerkleRoot, MerkleRootProduct,
    MerkleVerificationSecretProduct, MerkleVerifiedSliceProduct,
};
use protocol_products::piece_geometry::{GroupIndex, GroupIndexProduct, PieceGeometryProduct};
use protocol_products::swarm_locators::SwarmLocatorProduct;

use super::interface::{
    AuthorizationDecisionKind, ConsumptionDeclarationDomain, ConsumptionInnerFamilyKind,
    ConsumptionInputSlot, DeviceAuthorizationStatus, QuorumAgreementOutcome,
};
use super::interface_context_and_plan::{
    AttemptContext, ConsumptionStageExecutionContext, UnverifiedAbsentPlaintextSlice,
};

/// Move-only constructor input parameters for [`MemoryOnlySingleUseDecryptSecret::try_new`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct MemoryOnlySingleUseDecryptSecretParams {
    /// Candidate move-only [`SingleUseWrapper`] expected to hold `MemoryOnly` `PieceGroupKey` or `DerivedKeyMaterial`.
    pub wrapper: SingleUseWrapper,
}

/// Move-only validated single-use decrypt wrapper admitting strictly `MemoryOnly` `PieceGroupKey` or `DerivedKeyMaterial` (`CR-07`, `EC-08`).
///
/// # Examples
///
/// ```
/// // Covers: CR-07, EC-08, BRANCH-MEMORY-ONLY-SINGLE-USE-VALID, BRANCH-MEMORY-ONLY-SINGLE-USE-REFUSED, BRANCH-MEMORY-ONLY-SINGLE-USE-ERROR-INTO-UNCONSUMED, BRANCH-SINGLE-USE-INPUTS-FORM-DESCRIPTOR-ONLY
/// // Contract: MemoryOnlySingleUseDecryptSecret admits MemoryOnly PieceGroupKey wrappers without leaking secret bytes in Debug/Display and returns refused wrappers unconsumed by move.
/// // Arrange: a MemoryOnly PieceGroupKey SingleUseWrapper and a PublicUnscoped SingleUseWrapper.
/// // Act: admit the valid wrapper, inspect Debug/Display, refuse the public wrapper, and recover it via into_unconsumed().
/// // Assert: Debug/Display omit secret text, valid wrapper preserves its form descriptor, and refusal returns the unconsumed public wrapper.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use consumption_stage_port::declaration::{
///     ConsumptionDeclarationError, ConsumptionDecryptSingleUseInputs,
///     MemoryOnlySingleUseDecryptSecret, MemoryOnlySingleUseDecryptSecretParams,
/// };
///
/// // Arrange
/// let raw_key = *b"TOP_SECRET_PIECE_GROUP_KEY_32BYT";
/// let secret_form = SecretFormDescriptor::PieceGroupKey {
///     declared_byte_length: raw_key.len(),
/// };
/// let valid_form = SingleUseFormDescriptor::Unscoped { secret_form };
/// let valid_wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: valid_form,
///     material: SingleUseMaterial::Secret(
///         SecretWrapper::try_new(SecretWrapperConstructorParams {
///             form_descriptor: secret_form,
///             secret_bytes: raw_key.to_vec(),
///         })
///         .expect("32-byte PieceGroupKey constructs valid SecretWrapper"),
///     ),
/// })
/// .expect("aligned SingleUseWrapper constructs");
/// let public_form = SingleUseFormDescriptor::PublicUnscoped {
///     material_kind: PublicSingleUseMaterialKind::SignedIntent,
///     declared_byte_length: 8,
/// };
/// let public_wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: public_form,
///     material: SingleUseMaterial::Public(vec![0xAA_u8; 8]),
/// })
/// .expect("8-byte PublicUnscoped wrapper constructs");
///
/// // Act
/// let admitted = MemoryOnlySingleUseDecryptSecret::try_new(
///     MemoryOnlySingleUseDecryptSecretParams {
///         wrapper: valid_wrapper,
///     },
/// )
/// .expect("MemoryOnly PieceGroupKey is admitted");
/// let carrier = ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(admitted);
/// let debug_text = format!("{carrier:?}");
/// let display_text = format!("{carrier}");
/// let refusal = MemoryOnlySingleUseDecryptSecret::try_new(
///     MemoryOnlySingleUseDecryptSecretParams {
///         wrapper: public_wrapper,
///     },
/// )
/// .expect_err("PublicUnscoped wrapper is refused");
/// let reason = refusal.reason().clone();
/// let recovered = refusal.into_unconsumed();
///
/// // Assert
/// assert_eq!(carrier.form_descriptor(), valid_form);
/// assert!(!debug_text.contains("TOP_SECRET_PIECE_GROUP_KEY"));
/// assert!(!display_text.contains("TOP_SECRET_PIECE_GROUP_KEY"));
/// assert_eq!(
///     reason,
///     ConsumptionDeclarationError::NonMemoryOnlySingleUseFormRefused {
///         actual_form: public_form,
///     }
/// );
/// assert_eq!(recovered.form_descriptor(), public_form);
/// ```
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct MemoryOnlySingleUseDecryptSecret {
    pub(super) wrapper: SingleUseWrapper,
}

/// Move-only refusal pairing a secret-free [`ConsumptionDeclarationError`] with the unconsumed [`SingleUseWrapper`] returned by move (`CR-07`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct MemoryOnlySingleUseDecryptSecretError {
    pub(super) reason: ConsumptionDeclarationError,
    pub(super) unconsumed: SingleUseWrapper,
}

/// Two-arm construction return type for [`MemoryOnlySingleUseDecryptSecret::try_new`].
pub type MemoryOnlySingleUseDecryptSecretReturn =
    Result<MemoryOnlySingleUseDecryptSecret, MemoryOnlySingleUseDecryptSecretError>;

/// Closed move-only single-use decrypt input carrier returned unconsumed by move on pre-effect refusal (`CR-07`, `EC-08`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum ConsumptionDecryptSingleUseInputs {
    /// Single-use memory-only encapsulated key product.
    EncapsulatedKey(SingleUseEncapsulatedKeyProduct),
    /// Single-use memory-only symmetric piece-group key product.
    PieceGroupKey(SingleUsePieceGroupKeyProduct),
    /// Validated raw `MemoryOnly` single-use decrypt wrapper.
    RawMemoryOnlySecret(MemoryOnlySingleUseDecryptSecret),
}

/// Invocation input for [`super::interface::ConsumptionOperationKind::AuthorizeAttempt`] preserving 1-to-1 caller context ordering across single and paginated batch evaluation (`EC-04`, `EC-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizeAttemptInput {
    /// Ordered per-attempt contexts (repeated contexts permitted in caller order).
    pub attempt_contexts: Vec<AttemptContext>,
    /// Zero-based pagination offset.
    pub page_offset: u32,
    /// Maximum contexts evaluated per page (`1..=MAX_ATTEMPT_BATCH_SIZE`).
    pub page_limit: u16,
}

/// Move-only invocation input for [`super::interface::ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup`] carrying pre-decapsulation, acquisition, Option C1 plaintext-outboard, envelope-unwrap, and single-use decrypt inputs (`EC-01`, `EC-02`, `EC-06`, `EC-07`, `CR-01`, `CR-04`, `CR-07`, `CR-08`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct UnwrapAndDecryptGroupInput {
    /// Validated per-attempt authorization context.
    pub attempt_context: AttemptContext,
    /// Deployment hash-card boundary product.
    pub hash_card: DeploymentHashCardProduct,
    /// Compatibility-statement boundary product.
    pub compatibility_statement: CompatibilityStatementProduct,
    /// Release compatibility-set boundary product.
    pub release_compatibility_set: ReleaseCompatibilitySetProduct,
    /// Piece-geometry boundary product.
    pub piece_geometry: PieceGeometryProduct,
    /// Target group-index boundary product.
    pub group_index: GroupIndexProduct,
    /// Verified ciphertext Merkle slice boundary product.
    pub ciphertext_slice: MerkleVerifiedSliceProduct,
    /// Verified sidecar Merkle slice boundary product.
    pub sidecar_slice: MerkleVerifiedSliceProduct,
    /// Option C1 plaintext Merkle root boundary product.
    pub plaintext_root: MerkleRootProduct,
    /// Optional Option C1 plaintext Bao outboard product (`Some` on `Public`/`Keyed`; `None` on `Absent`).
    pub plaintext_outboard: Option<MerkleOutboardProduct>,
    /// Optional keyed-disclosure Merkle verification-secret product (`Some` on `Keyed`; `None` on `Public`/`Absent`).
    pub verification_secret: Option<MerkleVerificationSecretProduct>,
    /// Deployment ciphertext swarm-locator product.
    pub ciphertext_locator: SwarmLocatorProduct,
    /// Deployment sidecar swarm-locator product.
    pub sidecar_locator: SwarmLocatorProduct,
    /// Credential-KEM parameter-set boundary product.
    pub parameter_set: ParameterSetProduct,
    /// Recipient credential-envelope boundary product.
    pub envelope: EnvelopeProduct,
    /// Recipient envelope secret-key custody product.
    pub envelope_secret_key: EnvelopeSecretKeyProduct,
    /// Header-sidecar entry boundary product.
    pub sidecar_entry: SidecarEntryProduct,
    /// Move-only single-use decrypt inputs ordered by requested piece range.
    pub single_use_decrypt_inputs: Vec<ConsumptionDecryptSingleUseInputs>,
    /// Number of seekable piece ranges requested (`1..=MAX_DECRYPT_PIECE_RANGE_COUNT`).
    pub piece_range_count: u32,
}

/// Move-only invocation input for [`super::interface::ConsumptionOperationKind::EvaluateIntervalZeroization`] carrying observed transfer tier, device status, and live single-use decrypt inputs (`EC-04`, `EC-08`, `CR-07`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct EvaluateIntervalZeroizationInput {
    /// Validated per-attempt authorization context.
    pub attempt_context: AttemptContext,
    /// Observed finality tier of an outgoing entitlement transfer, if any.
    pub observed_transfer_out_tier: Option<SettlementTierIdentifier>,
    /// Observed device authorization status in the 2-of-3 quorum view.
    pub device_status: DeviceAuthorizationStatus,
    /// Live move-only single-use decrypt inputs ordered by active decrypt input slot.
    pub live_single_use_inputs: Vec<ConsumptionDecryptSingleUseInputs>,
}

/// Fresh-only move-only consumption-stage operation input sum (zero `ResumeByKey` arm).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum ConsumptionStageInput {
    /// Per-attempt 2-of-3 quorum authorization input.
    AuthorizeAttempt(AuthorizeAttemptInput),
    /// Recipient envelope unwrap and streaming piece-group decryption input (boxed to bound enum variant size disparity).
    UnwrapCredentialAndDecryptGroup(Box<UnwrapAndDecryptGroupInput>),
    /// Interval-end stop and `HARD`-tier / revocation zeroization input (boxed to bound enum variant size disparity).
    EvaluateIntervalZeroization(Box<EvaluateIntervalZeroizationInput>),
}

/// Fresh-only move-only consumption-stage family payload pairing execution context with operation input.
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ConsumptionStagePayload {
    /// Per-run non-`SagaRun` correlation key and input fingerprint.
    pub execution_context: ConsumptionStageExecutionContext,
    /// Fresh-only operation input.
    pub input: ConsumptionStageInput,
}

/// Single per-attempt authorization result returned inside [`AttemptAuthorizationOutput`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttemptAuthorizationResult {
    /// Attempt context corresponding 1-to-1 with the caller input slice.
    pub attempt_context: AttemptContext,
    /// Authorization decision (`Authorized`, `PendingSettlement`, or `Denied`).
    pub decision: AuthorizationDecisionKind,
    /// Evaluated 2-of-3 quorum outcome.
    pub quorum_outcome: QuorumAgreementOutcome,
    /// Evaluated device-key authorization status.
    pub device_status: DeviceAuthorizationStatus,
    /// Observed entitlement settlement tier, if any.
    pub observed_tier: Option<SettlementTierIdentifier>,
}

/// Output emitted by [`super::interface::ConsumptionOperationKind::AuthorizeAttempt`] preserving 1-to-1 per-context ordering across single and paginated batch evaluation (`EC-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttemptAuthorizationOutput {
    /// Per-attempt authorization results in caller order.
    pub results: Vec<AttemptAuthorizationResult>,
    /// Zero-based pagination offset of this result page.
    pub page_offset: u32,
    /// Whether additional pages remain beyond this batch.
    pub has_more: bool,
}

/// Closed Option C1 decrypted-plaintext output sum distinguishing public CAS-committable, keyed Merkle-verified, and unverified `Absent`-mode plaintext (`EC-07`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecryptedPlaintextOutput {
    /// `Public`-mode `CtMerkle512_4kV1`-verified plaintext eligible for atomic CAS commit.
    VerifiedPublic {
        /// Universal `CtMerkle512_4kV1` `asset_root`.
        plaintext_root: CtMerkle512Root,
        /// Verified `PlaintextPublic` Bao slice product.
        plaintext_slice: MerkleVerifiedSliceProduct,
    },
    /// `Keyed`-mode Merkle-verified plaintext under deployment commitment scheme, excluded from unkeyed public CAS commit.
    VerifiedKeyed {
        /// Deployment-scheme keyed plaintext root.
        plaintext_root: MerkleRoot,
        /// Verified `PlaintextKeyed` Bao slice product.
        plaintext_slice: MerkleVerifiedSliceProduct,
    },
    /// `Absent`-mode unverified plaintext carrying zero Merkle root or proof and excluded from CAS commit.
    UnverifiedAbsent {
        /// Validated bounded unverified plaintext slice.
        plaintext_slice: UnverifiedAbsentPlaintextSlice,
    },
}

/// Output emitted by [`super::interface::ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecryptedPieceGroupOutput {
    /// Deployment identifier of the decrypted piece group.
    pub deployment_id: DeploymentId,
    /// Decrypted piece-group index.
    pub group_index: GroupIndex,
    /// Closed Option C1 decrypted plaintext output.
    pub plaintext: DecryptedPlaintextOutput,
    /// Number of decrypted seekable piece ranges emitted.
    pub decrypted_piece_range_count: u32,
}

/// Move-only interval zeroization output making retained decrypt material unrepresentable after `HARD` destruction or revoked-device purge (`EC-04`, `EC-08`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum IntervalZeroizationOutput {
    /// Attempts continue with live decrypt inputs retained.
    Continued {
        /// Retained single-use decrypt inputs returned intact by move.
        retained_single_use_inputs: Vec<ConsumptionDecryptSingleUseInputs>,
    },
    /// New attempts stopped at declared minimum tier while decrypt state is retained until `HARD`.
    StoppedNewAttempts {
        /// Retained single-use decrypt inputs returned intact by move until `HARD`.
        retained_single_use_inputs: Vec<ConsumptionDecryptSingleUseInputs>,
    },
    /// All memory-only decrypt material destroyed at `HARD` while persistent custody is retained.
    DestroyedAtHardTier,
    /// Local envelopes, envelope secrets, and decrypt material purged for a revoked device.
    PurgedForRevokedDevice,
}

/// Move-only consumption-stage family output sum.
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum ConsumptionStageOutput {
    /// Per-attempt authorization output.
    AttemptAuthorization(AttemptAuthorizationOutput),
    /// Decrypted piece-group output.
    DecryptedPieceGroup(DecryptedPieceGroupOutput),
    /// Interval zeroization output.
    IntervalZeroization(IntervalZeroizationOutput),
}

/// Secret-free thread-safe validation error surface for [`super`] (`Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secret bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConsumptionDeclarationError {
    /// Boundary spelling did not match any closed variant in `domain`.
    UnknownIdentifierName {
        /// Closed identifier domain queried.
        domain: ConsumptionDeclarationDomain,
        /// Unrecognized boundary spelling.
        unrecognized_name: String,
    },
    /// Settlement reference ordinal was zero (`< MIN_SETTLEMENT_REFERENCE_ORDINAL`).
    ZeroSettlementReferenceOrdinal,
    /// Settlement reference opaque digest was all zero bytes.
    AllZeroSettlementReferenceDigest,
    /// Holder principal form disagreed with entitlement contract principal form.
    PrincipalFormMismatch {
        /// Expected principal form descriptor.
        expected_form: PrincipalIdFormDescriptor,
        /// Actual principal form descriptor supplied.
        actual_form: PrincipalIdFormDescriptor,
    },
    /// Entitlement identifier form disagreed with chain principal form.
    EntitlementFormMismatch {
        /// Expected entitlement form descriptor.
        expected_form: EntitlementIdFormDescriptor,
        /// Actual entitlement form descriptor supplied.
        actual_form: EntitlementIdFormDescriptor,
    },
    /// Degenerate attempt context set holder identity equal to entitlement contract.
    HolderIdentityEqualsEntitlementContract,
    /// Configured quorum node count fell outside `3..=64`.
    QuorumNodeCountOutOfBounds {
        /// Candidate configured node count.
        actual_nodes: u8,
        /// Inclusive minimum configured node count.
        min_nodes: u8,
        /// Inclusive maximum configured node count.
        max_nodes: u8,
    },
    /// Required quorum agreement count fell outside `2..=configured_nodes`.
    QuorumAgreementCountOutOfBounds {
        /// Candidate required agreement count.
        actual_agreements: u8,
        /// Inclusive minimum required agreements.
        min_agreements: u8,
        /// Configured node count ceiling.
        configured_nodes: u8,
    },
    /// Reported quorum tally sum exceeded configured node count.
    QuorumTallyExceedsConfiguredNodes {
        /// Sum of agreeing, divergent, and stale/unreachable node counts.
        total_reported_nodes: u16,
        /// Configured quorum node count.
        configured_nodes: u8,
    },
    /// Attempt freshness window (`τ_soft` or `τ_wallet`) fell outside `1..=86_400` seconds.
    FreshnessWindowOutOfBounds {
        /// Candidate freshness window in seconds.
        window_seconds: u32,
        /// Inclusive minimum freshness window in seconds.
        min_seconds: u32,
        /// Inclusive maximum freshness window in seconds.
        max_seconds: u32,
    },
    /// `PENDING_SETTLEMENT` retry attempt bound fell outside `1..=64`.
    RetryAttemptBoundOutOfBounds {
        /// Candidate retry attempt bound.
        actual_attempts: u16,
        /// Inclusive minimum retry attempts.
        min_attempts: u16,
        /// Inclusive maximum retry attempts.
        max_attempts: u16,
    },
    /// Backoff initial, ceiling, or total deadline delay bounds were out of range or inverted.
    BackoffDelayBoundsInvalid {
        /// Candidate initial retry delay in milliseconds.
        initial_delay_millis: u64,
        /// Candidate per-retry maximum delay in milliseconds.
        max_delay_millis: u64,
        /// Candidate total retry deadline in milliseconds.
        total_deadline_millis: u64,
    },
    /// Retry jitter basis points fell outside `1..=10_000`.
    JitterBasisPointsOutOfBounds {
        /// Candidate jitter in basis points.
        actual_basis_points: u16,
    },
    /// Requested retry `attempt_index` reached or exceeded `max_attempts`.
    RetryBudgetExhausted {
        /// Zero-based retry attempt index requested.
        attempt_index: u16,
        /// Declared maximum retry attempts.
        max_attempts: u16,
    },
    /// Attempt batch size fell outside `1..=256`.
    BatchSizeOutOfBounds {
        /// Candidate batch size.
        actual_size: u16,
        /// Inclusive maximum batch size.
        max_size: u16,
    },
    /// Decrypt-material destruction tier was not [`SettlementTierIdentifier::Hard`].
    ZeroizationTierMustBeHard {
        /// Non-`Hard` settlement tier supplied.
        actual_tier: SettlementTierIdentifier,
    },
    /// Attempt-stop tier exceeded [`SettlementTierIdentifier::Hard`].
    StopAttemptsTierExceedsHard {
        /// Settlement tier exceeding `Hard`.
        actual_tier: SettlementTierIdentifier,
    },
    /// Policy disabled persistent custody retention on normal interval end.
    PersistentCustodyMustBeRetainedOnIntervalEnd,
    /// Policy disabled immediate local envelope and secret purge on device revocation.
    RevokedDevicePurgeMustBeEnabled,
    /// `MemoryOnly` material set omitted a mandatory decrypt material kind or included a `CustodyProtected` kind.
    MemoryOnlyMaterialSetInvalid,
    /// Single-use decrypt input form was not strictly `MemoryOnly` `PieceGroupKey` or `DerivedKeyMaterial`.
    NonMemoryOnlySingleUseFormRefused {
        /// Rejected single-use form descriptor.
        actual_form: SingleUseFormDescriptor,
    },
    /// `Q17g` pairwise device-pairing envelope algebra was supplied on the read-path recipient delivery surface.
    PairwiseEnvelopeAlgebraRefused {
        /// Rejected pairwise envelope algebra.
        algebra: EnvelopeAlgebraIdentifier,
    },
    /// Pre-decapsulation receipt form descriptors were mutually inconsistent.
    PreDecapsulationFormInconsistent,
    /// Piece acquisition or Option C1 plaintext-root/outboard/secret form descriptors were mutually inconsistent.
    AcquisitionFormInconsistent,
    /// Attempt authorization form descriptors disagreed with `chain_forms` or proof requirements.
    AuthorizationFormInconsistent,
    /// Decrypt and zeroization form descriptors disagreed across credential, envelope, capsule, wrap-suite, or counter-layout forms.
    DecryptFormInconsistent,
    /// Stage plan parameters disagreed across sub-form descriptors or policies.
    PlanParamsFormInconsistent,
    /// Required accepted input-slot set on member declaration was empty.
    EmptyDeclarationSet {
        /// Input slot whose accepted form set was empty.
        slot: ConsumptionInputSlot,
    },
    /// Member declaration omitted accepted operations, cross-slot relations, or fixed inner families.
    EmptyDeclarationMetadata,
    /// Member declaration admitted `AuthorizeAttempt` without a mandatory inner family collaborator.
    MissingRequiredInnerFamily {
        /// Lowest missing required inner family in ascending `Ord` order.
        inner_family: ConsumptionInnerFamilyKind,
    },
    /// Option C1 `Absent`-mode unverified plaintext slice bounds were empty, over-ceiling, or overflowed `total_byte_length`.
    UnverifiedPlaintextSliceOutOfBounds {
        /// Declared total object byte length.
        total_byte_length: u64,
        /// Declared slice starting byte offset.
        slice_start: u64,
        /// Declared slice byte length.
        slice_byte_length: usize,
    },
    /// Checked integer arithmetic overflowed.
    ArithmeticOverflow,
    /// Callee deployment-identity pricing-tier validation failed.
    DeploymentIdentity(DeploymentIdentityError),
}
