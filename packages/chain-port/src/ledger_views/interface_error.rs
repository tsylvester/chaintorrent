//! Secret-free, uniquely owned thread-safe [`ChainLedgerViewError`] surface and `test-support` strategy aliases for [`super`].

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use chain_forms_port::declaration::ChainFormsDeclarationError;
use envelope_port::declaration::{EnvelopeChannelRole, EnvelopeDeclarationError};
#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;
use protocol_products::compatibility_suite::CompatibilitySuiteError;
use protocol_products::credential_forms::{AlgebraicCapabilityChoice, CredentialFormsError};
use protocol_products::delivery_statements::DeliveryStatementsError;
use protocol_products::deployment_identity::{
    DeploymentIdentityError, EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
    SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::EnvelopeFormsError;
use protocol_products::intent_and_voucher_forms::IntentAndVoucherFormsError;
use protocol_products::key_commitment::{KeyCommitmentError, SignatureSchemeId};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCommitmentError, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::PieceGeometryError;
use protocol_products::swarm_locators::SwarmLocatorsError;

use super::interface::{
    ArchiveEnvelopeSourceKind, ChainIdentifier, ChainLedgerViewsDomain, SponsorshipQuotaStatus,
};
#[cfg(any(test, feature = "test-support"))]
use super::interface::{
    AuthorizationDecision, AuthorizationDenialReason, BFreezeContinuityPosture,
    BaseCatalogPricingPolicy, EntitlementTransitionKind, GrantRequestStatus,
    ParameterSetLifecycleState, PaymentLockStatus, PqPairingPrecompileMode, PqStarkVerifierPosture,
    PqUtilityPrecompilePosture,
};
#[cfg(any(test, feature = "test-support"))]
use super::interface_assets::{
    AliasBindingRecordView, AssetLedgerStateView, AssetParameterSetRecordView,
    EntitlementSupplyStateView, EscrowAndClaimStateView,
};
#[cfg(any(test, feature = "test-support"))]
use super::interface_authorization::{
    AuthorizationBatchPageView, AuthorizationEvaluationBatchRequest, AuthorizationItemEvaluation,
};
#[cfg(any(test, feature = "test-support"))]
use super::interface_deployments_and_assets::{
    DeploymentLedgerRecordView, DeploymentLocatorsView, DeploymentSidecarLocatorEntry,
};
#[cfg(any(test, feature = "test-support"))]
use super::interface_entitlements_and_accounts::{
    AccountDeviceSignerEntry, ChainAccountStateView, EntitlementIntervalStateView,
    EntitlementTransitionRecordView, GrantRequestBatchPageView, GrantRequestRecordView,
    PaymentLockStateView, RegisteredEnvelopeKeyRecordView,
};
#[cfg(any(test, feature = "test-support"))]
use super::interface_proofs_and_resources::{
    ArchiveEnvelopeLookupKey, ChainReceiptEventProofPacket, CtJmtStateProofPacket,
    RecoveredArchiveEnvelope, VerifiedChainProofBundle,
};
#[cfg(any(test, feature = "test-support"))]
use super::interface_references_and_auth::{
    AttemptContext, ReferenceTierInspectionView, SettlementHeaderRoots, SettlementReference,
};
#[cfg(any(test, feature = "test-support"))]
use super::interface_resources_and_observation::{
    BaseFeeEstimate, ChainPqVectorResourceEstimate, ChainReadObservationContext,
    ChainResourceEstimate, SponsorshipAllowanceEvaluation,
};

/// Uniquely owned thread-safe error surface for [`super`] views, references, proof packets, and boundary admissions.
///
/// # Examples
///
/// ```
/// // Covers: LC-01, BRANCH-LEDGER-VIEW-ERROR-DISPLAY-AND-SOURCE
/// // Contract: ChainLedgerViewError formats closed identifiers via canonical snake-case name() and returns None from Error::source on domain variants.
/// // Arrange: ChainLedgerViewError::UnknownWireCode for ChainLedgerViewsDomain::ChainMember and wire code 0_u8.
/// // Act: format via std::fmt::Display and query std::error::Error::source.
/// // Assert: rendered message names "chain_member" and "0", and source() is None.
/// use std::error::Error;
/// use chain_port::ledger_views::{ChainLedgerViewError, ChainLedgerViewsDomain};
///
/// // Arrange
/// let err = ChainLedgerViewError::UnknownWireCode {
///     domain: ChainLedgerViewsDomain::ChainMember,
///     wire_code: 0_u8,
/// };
///
/// // Act
/// let rendered = err.to_string();
/// let source = err.source();
///
/// // Assert
/// assert!(rendered.contains("chain_member"));
/// assert!(rendered.contains("0"));
/// assert!(source.is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainLedgerViewError {
    /// Underlying [`SecretWrapperError`] surfaced unchanged.
    SecretWrapper(SecretWrapperError),
    /// Underlying [`SingleUseWrapperError`] surfaced unchanged.
    SingleUseWrapper(SingleUseWrapperError),
    /// Underlying [`IdempotencyPrimitiveError`] surfaced unchanged.
    IdempotencyPrimitive(IdempotencyPrimitiveError),
    /// Underlying [`DeploymentIdentityError`] surfaced unchanged.
    DeploymentIdentity(DeploymentIdentityError),
    /// Underlying [`PieceGeometryError`] surfaced unchanged.
    PieceGeometry(PieceGeometryError),
    /// Underlying [`MerkleCommitmentError`] surfaced unchanged.
    MerkleCommitment(MerkleCommitmentError),
    /// Underlying [`KeyCommitmentError`] surfaced unchanged.
    KeyCommitment(KeyCommitmentError),
    /// Underlying [`SwarmLocatorsError`] surfaced unchanged.
    SwarmLocators(SwarmLocatorsError),
    /// Underlying [`CredentialFormsError`] surfaced unchanged.
    CredentialForms(CredentialFormsError),
    /// Underlying [`EnvelopeFormsError`] surfaced unchanged.
    EnvelopeForms(EnvelopeFormsError),
    /// Underlying [`DeliveryStatementsError`] surfaced unchanged.
    DeliveryStatements(DeliveryStatementsError),
    /// Underlying [`IntentAndVoucherFormsError`] surfaced unchanged.
    IntentAndVoucherForms(IntentAndVoucherFormsError),
    /// Underlying [`CompatibilitySuiteError`] surfaced unchanged.
    CompatibilitySuite(CompatibilitySuiteError),
    /// Underlying [`ChainFormsDeclarationError`] surfaced unchanged.
    ChainFormsDeclaration(ChainFormsDeclarationError),
    /// Underlying [`EnvelopeDeclarationError`] surfaced unchanged.
    EnvelopeDeclaration(EnvelopeDeclarationError),
    /// Boundary text matched no canonical spelling in `domain`.
    UnknownIdentifierName {
        /// Closed identifier domain refusing `unrecognized_name`.
        domain: ChainLedgerViewsDomain,
        /// Unrecognized boundary identifier text.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no closed variant in `domain`.
    UnknownWireCode {
        /// Closed identifier domain refusing `wire_code`.
        domain: ChainLedgerViewsDomain,
        /// Unrecognized or zero `u8` wire code.
        wire_code: u8,
    },
    /// `SettlementReference` carried `chain_id_number == 0`.
    ZeroChainIdNumber,
    /// Block, observation, validity, lock, or admission timestamp was `0`.
    ZeroTimestamp,
    /// `SettlementHeaderRoots` carried an all-zero `32`-byte or `64`-byte header digest.
    AllZeroHeaderDigest,
    /// Chain identifier disagreed across paired reference, header-root, metering, or archive records.
    ChainIdentifierMismatch {
        /// Expected chain identifier.
        expected: ChainIdentifier,
        /// Actual mismatched chain identifier.
        actual: ChainIdentifier,
    },
    /// Embedded record or proof packet carried a `SettlementReference` differing from the enclosing page or bundle.
    SettlementReferenceMismatch,
    /// Observation timestamp preceded the referenced block timestamp.
    ObservationPrecedesReference {
        /// Block Unix timestamp in seconds on `SettlementReference`.
        reference_unix_seconds: u64,
        /// Observed Unix timestamp in seconds earlier than `reference_unix_seconds`.
        observed_unix_seconds: u64,
    },
    /// Declared `tau_soft` or `tau_wallet` freshness window fell outside `1..=MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS`.
    InvalidFreshnessWindowSeconds {
        /// Observed freshness window in seconds.
        actual_seconds: u32,
        /// Inclusive upper bound in seconds.
        max_seconds: u32,
    },
    /// Optional local client tier floor was weaker than `declared_minimum_tier`.
    StricterFloorBelowDeclaredMinimum {
        /// Deployment-declared minimum settlement tier.
        declared_minimum: SettlementTierIdentifier,
        /// Weaker local tier floor rejected by inspection.
        local_floor: SettlementTierIdentifier,
    },
    /// `SettlementReference` finality tier did not satisfy the required minimum settlement tier.
    InsufficientSettlementTier {
        /// Required minimum settlement tier.
        required_minimum: SettlementTierIdentifier,
        /// Actual settlement tier on the reference.
        actual_tier: SettlementTierIdentifier,
    },
    /// Optional `hard_destruction_reference` failed `Hard` finality, chain parity, or monotonic height bounds.
    InvalidHardDestructionReference,
    /// Principal form width disagreed with `chain.principal_form()`.
    PrincipalFormMismatch {
        /// Target chain governing principal byte width.
        chain: ChainIdentifier,
        /// Actual mismatched principal form descriptor.
        actual_form: PrincipalIdFormDescriptor,
    },
    /// Entitlement form width disagreed with `chain.entitlement_form()`.
    EntitlementFormMismatch {
        /// Target chain governing entitlement byte width.
        chain: ChainIdentifier,
        /// Actual mismatched entitlement form descriptor.
        actual_form: EntitlementIdFormDescriptor,
    },
    /// Standalone classical pairing capability was supplied on `ChainIdentifier::ChainPq` (`BS29`).
    StandaloneClassicalCapabilityRefusedOnChainPq {
        /// Refused standalone classical capability choice.
        capability: AlgebraicCapabilityChoice,
    },
    /// Classical-only signature scheme was supplied on `ChainIdentifier::ChainPq` (`BS29`, `LC-13`).
    ClassicalSignerRefusedOnChainPq {
        /// Refused classical-only signature scheme.
        scheme_id: SignatureSchemeId,
    },
    /// `has_pq_rotation_authority` disagreed with `ML-DSA-87` control-branch rotation rules (`X33`).
    InvalidPqRotationAuthorityFlag {
        /// Device signer signature scheme carrying the invalid rotation authority flag.
        scheme_id: SignatureSchemeId,
    },
    /// `Base` catalog pricing policy violated `$0.00` public-plaintext or public project-dogfood rules (`LC-03`, `S23`).
    BaseCatalogPricingPolicyViolation {
        /// Whether the catalog or deployment record is priced.
        is_priced: bool,
        /// Plaintext-root disclosure mode evaluated against `Base` pricing policy.
        disclosure_mode: PlaintextRootDisclosureMode,
    },
    /// `base_pricing_policy` presence disagreed with `chain` (`Some` required on `Base`, `None` required on `ChainPq`).
    BasePricingPolicyPresenceMismatch {
        /// Chain identifier rejecting the `base_pricing_policy` presence state.
        chain: ChainIdentifier,
    },
    /// Collection or byte-vector length fell outside `[min_items, max_items]`.
    CollectionCountOutOfBounds {
        /// Inclusive minimum admitted count.
        min_items: usize,
        /// Inclusive maximum admitted count.
        max_items: usize,
        /// Actual rejected count.
        actual_items: usize,
    },
    /// Collection contained duplicate domain keys (`DeploymentId`, `ParameterSetDigest`, suite, signer, or request key).
    DuplicateCollectionKey,
    /// Append-only sequence numbers were not strictly ascending.
    NonAscendingSequenceOrder,
    /// Paginated batch offsets or `next_page_offset` disagreed with item count and total count.
    InvalidPaginationBounds {
        /// Starting zero-based page offset.
        page_offset: u32,
        /// Number of items carried in the page.
        page_items: usize,
        /// Total matching or requested items across pages.
        total_items: u32,
    },
    /// Checked integer addition, subtraction, multiplication, or width conversion overflowed.
    ArithmeticOverflow,
    /// `AuthorizationItemEvaluation` or batch request/page carried inconsistent interval, expiry, tier, or reference state.
    InconsistentAuthorizationEvaluation,
    /// `GrantRequestRecordView` claimed `confers_decryption_authority == true` (`LC-12`).
    OpenGrantRequestCannotAuthorize,
    /// `GrantRequestRecordView` carried inconsistent status, close timestamp, or fulfilling entitlement fields.
    InvalidGrantRequestState,
    /// `AccountDeviceSignerEntry` or `ChainAccountStateView` violated role, mask, revocation, or active control-signer rules.
    InvalidAccountSignerState,
    /// `RegisteredEnvelopeKeyRecordView` or `ChainAccountStateView` violated algebra, PoP form, suite, or digest rules.
    InvalidRegisteredEnvelopeKeyState,
    /// `SwarmLocatorProduct` target scope, deployment ID, parameter-set digest, or root binding disagreed with its view.
    LocatorBindingMismatch,
    /// Merkle commitment scheme disagreed across root, statement, hash card, or locator records.
    CommitmentSchemeMismatch {
        /// Expected verified-streaming commitment scheme.
        expected: CommitmentSchemeId,
        /// Actual mismatched commitment scheme.
        actual: CommitmentSchemeId,
    },
    /// Option C1 `PlaintextRootCommitment` disagreed with `asset_root` or deployment commitment scheme.
    PlaintextRootDisclosureMismatch,
    /// `AdvisoryBacklinkPresence` disagreed with `advisory_root` or hash-card backlink state.
    AdvisoryPresenceMismatch,
    /// `AliasBindingRecordView` carried an all-zero namespace or inconsistent `UpstreamAttestationPresence` fields.
    InvalidAliasBindingRecord,
    /// Cross-checked fields across decoded product views and enclosing ledger records disagreed.
    RecordFieldMismatch,
    /// Retired parameter set still reported non-zero `live_entitlement_count` (`LC-09`).
    RetiredParameterSetHasLiveEntitlements {
        /// Non-zero live entitlement count reported on a retired parameter set.
        live_entitlement_count: u64,
    },
    /// Asset with registered deployments lacked at least one `Live` parameter set (`LC-09`).
    NoLiveParameterSetForDeployedAsset,
    /// `EntitlementSupplyStateView` reported `has_protocol_supply_cap == true` (`R10`).
    ProtocolSupplyCapForbidden,
    /// `EntitlementSupplyStateView` or `AssetLedgerStateView` carried inconsistent minted/live counts or price/asset-kind state.
    SupplyCountInconsistent,
    /// `EscrowAndClaimStateView`, `DeploymentLedgerRecordView`, or `AssetLedgerStateView` violated escrow `$0.00` or claim anchor rules.
    InvalidEscrowOrClaimState,
    /// `EntitlementIntervalStateView` did not enforce disabled direct transfer and approval (`LC-11`).
    DirectTransferOrApprovalNotDisabled,
    /// Active entitlement interval, transition record, or archive recovery carried an all-zero `recorded_envelope_digest` (`LC-11`).
    MissingIntervalEnvelopeDigest,
    /// `EntitlementTransitionRecordView` did not enforce post-final-state reentrancy protection (`LC-11`).
    ReentrancyGuardNotPostFinalState,
    /// Entitlement interval or delivery transition violated `Mint`/`HolderGrant`/`ResaleLock`/`ReplacementSet` progression (`LC-05`).
    InvalidTransitionIntervalProgression,
    /// `unsigned_txid` byte length disagreed with `chain.block_and_tx_hash_byte_width()` (`X33`).
    InvalidUnsignedTxidWidth {
        /// Target chain governing `32`-byte vs `64`-byte `unsigned_txid` width.
        chain: ChainIdentifier,
        /// Actual rejected byte length.
        actual_bytes: usize,
    },
    /// `unsigned_txid` was all-zero (`X33`).
    AllZeroUnsignedTxid,
    /// `PaymentLockStateView` violated counterparty distinctness, `CAIP-19` form, expiry window, or status timestamp rules.
    InvalidPaymentLockBounds,
    /// `CT-JMT-512` state proof, receipt event proof, or `tx_envelope_root_64b` proof was supplied on non-`ChainPq` state (`LC-06`).
    ProofPacketRequiresChainPq {
        /// Non-`ChainPq` chain identifier rejecting the proof packet.
        actual_chain: ChainIdentifier,
    },
    /// Proof packet byte size reached or exceeded `CT_PROOF_PACKET_EXCLUSIVE_CEILING_BYTES` (`4_096`, `>= 4 KiB`, `LC-06`).
    ProofPacketExceedsFourKibCeiling {
        /// Observed proof byte count (`>= 4_096`).
        actual_bytes: usize,
        /// Exclusive byte ceiling (`4_096`).
        exclusive_ceiling_bytes: usize,
    },
    /// Proof inclusion flag disagreed with `proved_leaf_value_64b` or event primary topic was all-zero.
    InvalidProofInclusionPayload,
    /// On-chain or archive envelope record referenced a non-`RecipientDelivery` `Q17g` pairwise channel (`LC-08`, `LC-11`).
    NonRecipientEnvelopeChannel {
        /// Rejected non-recipient envelope channel role.
        channel_role: EnvelopeChannelRole,
    },
    /// `ArchiveEnvelopeSourceKind` disagreed with `lookup_key.chain_identifier()`.
    ArchiveSourceChainMismatch {
        /// Target lookup chain identifier.
        chain: ChainIdentifier,
        /// Mismatched archive envelope source kind.
        source_kind: ArchiveEnvelopeSourceKind,
    },
    /// Fee, three-dimensional vector, or sponsorship limit inputs failed non-zero or checked-total arithmetic invariants.
    FeeEstimateArithmeticMismatch,
    /// Reported `SponsorshipQuotaStatus` disagreed with checked global-then-liability-then-identity cap evaluation.
    InconsistentSponsorshipQuotaStatus {
        /// Expected status derived from checked cap comparison.
        expected: SponsorshipQuotaStatus,
        /// Actual mismatched status supplied on the record.
        actual: SponsorshipQuotaStatus,
    },
    /// `Chain_PQ` utility/STARK precompile posture fields were present on `Base` or absent on `ChainPq`.
    ChainPqPosturePresenceMismatch {
        /// Chain identifier rejecting the precompile posture presence state.
        chain: ChainIdentifier,
    },
}

/// Boxed `proptest` strategy emitting [`ChainLedgerViewsDomain`] variants.
#[cfg(any(test, feature = "test-support"))]
pub type ChainLedgerViewsDomainStrategy = BoxedStrategy<ChainLedgerViewsDomain>;
/// Boxed `proptest` strategy emitting [`ChainIdentifier`] variants.
#[cfg(any(test, feature = "test-support"))]
pub type ChainIdentifierStrategy = BoxedStrategy<ChainIdentifier>;
/// Boxed `proptest` strategy emitting [`BaseCatalogPricingPolicy`] variants.
#[cfg(any(test, feature = "test-support"))]
pub type BaseCatalogPricingPolicyStrategy = BoxedStrategy<BaseCatalogPricingPolicy>;
/// Boxed `proptest` strategy emitting [`PqPairingPrecompileMode`] variants.
#[cfg(any(test, feature = "test-support"))]
pub type PqPairingPrecompileModeStrategy = BoxedStrategy<PqPairingPrecompileMode>;
/// Boxed `proptest` strategy emitting [`PqUtilityPrecompilePosture`] variants.
#[cfg(any(test, feature = "test-support"))]
pub type PqUtilityPrecompilePostureStrategy = BoxedStrategy<PqUtilityPrecompilePosture>;
/// Boxed `proptest` strategy emitting [`PqStarkVerifierPosture`] variants.
#[cfg(any(test, feature = "test-support"))]
pub type PqStarkVerifierPostureStrategy = BoxedStrategy<PqStarkVerifierPosture>;
/// Boxed `proptest` strategy emitting [`BFreezeContinuityPosture`] variants.
#[cfg(any(test, feature = "test-support"))]
pub type BFreezeContinuityPostureStrategy = BoxedStrategy<BFreezeContinuityPosture>;
/// Boxed `proptest` strategy emitting [`AuthorizationDecision`] variants.
#[cfg(any(test, feature = "test-support"))]
pub type AuthorizationDecisionStrategy = BoxedStrategy<AuthorizationDecision>;
/// Boxed `proptest` strategy emitting [`AuthorizationDenialReason`] variants.
#[cfg(any(test, feature = "test-support"))]
pub type AuthorizationDenialReasonStrategy = BoxedStrategy<AuthorizationDenialReason>;
/// Boxed `proptest` strategy emitting [`ParameterSetLifecycleState`] variants.
#[cfg(any(test, feature = "test-support"))]
pub type ParameterSetLifecycleStateStrategy = BoxedStrategy<ParameterSetLifecycleState>;
/// Boxed `proptest` strategy emitting [`EntitlementTransitionKind`] variants.
#[cfg(any(test, feature = "test-support"))]
pub type EntitlementTransitionKindStrategy = BoxedStrategy<EntitlementTransitionKind>;
/// Boxed `proptest` strategy emitting [`PaymentLockStatus`] variants.
#[cfg(any(test, feature = "test-support"))]
pub type PaymentLockStatusStrategy = BoxedStrategy<PaymentLockStatus>;
/// Boxed `proptest` strategy emitting [`GrantRequestStatus`] variants.
#[cfg(any(test, feature = "test-support"))]
pub type GrantRequestStatusStrategy = BoxedStrategy<GrantRequestStatus>;
/// Boxed `proptest` strategy emitting [`SponsorshipQuotaStatus`] variants.
#[cfg(any(test, feature = "test-support"))]
pub type SponsorshipQuotaStatusStrategy = BoxedStrategy<SponsorshipQuotaStatus>;
/// Boxed `proptest` strategy emitting [`ArchiveEnvelopeSourceKind`] variants.
#[cfg(any(test, feature = "test-support"))]
pub type ArchiveEnvelopeSourceKindStrategy = BoxedStrategy<ArchiveEnvelopeSourceKind>;
/// Boxed `proptest` strategy emitting validated [`SettlementHeaderRoots`].
#[cfg(any(test, feature = "test-support"))]
pub type SettlementHeaderRootsStrategy = BoxedStrategy<SettlementHeaderRoots>;
/// Boxed `proptest` strategy emitting validated [`SettlementReference`] instances.
#[cfg(any(test, feature = "test-support"))]
pub type SettlementReferenceStrategy = BoxedStrategy<SettlementReference>;
/// Boxed `proptest` strategy emitting validated [`ReferenceTierInspectionView`] instances.
#[cfg(any(test, feature = "test-support"))]
pub type ReferenceTierInspectionViewStrategy = BoxedStrategy<ReferenceTierInspectionView>;
/// Boxed `proptest` strategy emitting validated [`AttemptContext`] instances.
#[cfg(any(test, feature = "test-support"))]
pub type AttemptContextStrategy = BoxedStrategy<AttemptContext>;
/// Boxed `proptest` strategy emitting validated [`AuthorizationEvaluationBatchRequest`] instances.
#[cfg(any(test, feature = "test-support"))]
pub type AuthorizationEvaluationBatchRequestStrategy =
    BoxedStrategy<AuthorizationEvaluationBatchRequest>;
/// Boxed `proptest` strategy emitting validated [`AuthorizationItemEvaluation`] instances.
#[cfg(any(test, feature = "test-support"))]
pub type AuthorizationItemEvaluationStrategy = BoxedStrategy<AuthorizationItemEvaluation>;
/// Boxed `proptest` strategy emitting validated [`AuthorizationBatchPageView`] instances.
#[cfg(any(test, feature = "test-support"))]
pub type AuthorizationBatchPageViewStrategy = BoxedStrategy<AuthorizationBatchPageView>;
/// Boxed `proptest` strategy emitting validated [`DeploymentSidecarLocatorEntry`] instances.
#[cfg(any(test, feature = "test-support"))]
pub type DeploymentSidecarLocatorEntryStrategy = BoxedStrategy<DeploymentSidecarLocatorEntry>;
/// Boxed `proptest` strategy emitting validated [`DeploymentLocatorsView`] instances.
#[cfg(any(test, feature = "test-support"))]
pub type DeploymentLocatorsViewStrategy = BoxedStrategy<DeploymentLocatorsView>;
/// Boxed `proptest` strategy emitting validated [`DeploymentLedgerRecordView`] instances.
#[cfg(any(test, feature = "test-support"))]
pub type DeploymentLedgerRecordViewStrategy = BoxedStrategy<DeploymentLedgerRecordView>;
/// Boxed `proptest` strategy emitting validated [`AliasBindingRecordView`] instances.
#[cfg(any(test, feature = "test-support"))]
pub type AliasBindingRecordViewStrategy = BoxedStrategy<AliasBindingRecordView>;
/// Boxed `proptest` strategy emitting validated [`AssetParameterSetRecordView`] instances.
#[cfg(any(test, feature = "test-support"))]
pub type AssetParameterSetRecordViewStrategy = BoxedStrategy<AssetParameterSetRecordView>;
/// Boxed `proptest` strategy emitting validated [`EscrowAndClaimStateView`] instances.
#[cfg(any(test, feature = "test-support"))]
pub type EscrowAndClaimStateViewStrategy = BoxedStrategy<EscrowAndClaimStateView>;
/// Boxed `proptest` strategy emitting validated [`EntitlementSupplyStateView`] instances.
#[cfg(any(test, feature = "test-support"))]
pub type EntitlementSupplyStateViewStrategy = BoxedStrategy<EntitlementSupplyStateView>;
/// Boxed `proptest` strategy emitting validated [`AssetLedgerStateView`] instances.
#[cfg(any(test, feature = "test-support"))]
pub type AssetLedgerStateViewStrategy = BoxedStrategy<AssetLedgerStateView>;
/// Boxed `proptest` strategy emitting validated [`EntitlementIntervalStateView`] instances.
#[cfg(any(test, feature = "test-support"))]
pub type EntitlementIntervalStateViewStrategy = BoxedStrategy<EntitlementIntervalStateView>;
/// Boxed `proptest` strategy emitting validated [`PaymentLockStateView`] instances.
#[cfg(any(test, feature = "test-support"))]
pub type PaymentLockStateViewStrategy = BoxedStrategy<PaymentLockStateView>;
/// Boxed `proptest` strategy emitting validated [`EntitlementTransitionRecordView`] instances.
#[cfg(any(test, feature = "test-support"))]
pub type EntitlementTransitionRecordViewStrategy = BoxedStrategy<EntitlementTransitionRecordView>;
/// Boxed `proptest` strategy emitting validated [`GrantRequestRecordView`] instances.
#[cfg(any(test, feature = "test-support"))]
pub type GrantRequestRecordViewStrategy = BoxedStrategy<GrantRequestRecordView>;
/// Boxed `proptest` strategy emitting validated [`GrantRequestBatchPageView`] instances.
#[cfg(any(test, feature = "test-support"))]
pub type GrantRequestBatchPageViewStrategy = BoxedStrategy<GrantRequestBatchPageView>;
/// Boxed `proptest` strategy emitting validated [`AccountDeviceSignerEntry`] instances.
#[cfg(any(test, feature = "test-support"))]
pub type AccountDeviceSignerEntryStrategy = BoxedStrategy<AccountDeviceSignerEntry>;
/// Boxed `proptest` strategy emitting validated [`RegisteredEnvelopeKeyRecordView`] instances.
#[cfg(any(test, feature = "test-support"))]
pub type RegisteredEnvelopeKeyRecordViewStrategy = BoxedStrategy<RegisteredEnvelopeKeyRecordView>;
/// Boxed `proptest` strategy emitting validated [`ChainAccountStateView`] instances.
#[cfg(any(test, feature = "test-support"))]
pub type ChainAccountStateViewStrategy = BoxedStrategy<ChainAccountStateView>;
/// Boxed `proptest` strategy emitting `< 4 KiB` [`CtJmtStateProofPacket`] instances.
#[cfg(any(test, feature = "test-support"))]
pub type CtJmtStateProofPacketStrategy = BoxedStrategy<CtJmtStateProofPacket>;
/// Boxed `proptest` strategy emitting `< 4 KiB` [`ChainReceiptEventProofPacket`] instances.
#[cfg(any(test, feature = "test-support"))]
pub type ChainReceiptEventProofPacketStrategy = BoxedStrategy<ChainReceiptEventProofPacket>;
/// Boxed `proptest` strategy emitting [`VerifiedChainProofBundle`] instances.
#[cfg(any(test, feature = "test-support"))]
pub type VerifiedChainProofBundleStrategy = BoxedStrategy<VerifiedChainProofBundle>;
/// Boxed `proptest` strategy emitting [`ArchiveEnvelopeLookupKey`] instances.
#[cfg(any(test, feature = "test-support"))]
pub type ArchiveEnvelopeLookupKeyStrategy = BoxedStrategy<ArchiveEnvelopeLookupKey>;
/// Boxed `proptest` strategy emitting [`RecoveredArchiveEnvelope`] instances.
#[cfg(any(test, feature = "test-support"))]
pub type RecoveredArchiveEnvelopeStrategy = BoxedStrategy<RecoveredArchiveEnvelope>;
/// Boxed `proptest` strategy emitting [`BaseFeeEstimate`] instances.
#[cfg(any(test, feature = "test-support"))]
pub type BaseFeeEstimateStrategy = BoxedStrategy<BaseFeeEstimate>;
/// Boxed `proptest` strategy emitting [`ChainPqVectorResourceEstimate`] instances.
#[cfg(any(test, feature = "test-support"))]
pub type ChainPqVectorResourceEstimateStrategy = BoxedStrategy<ChainPqVectorResourceEstimate>;
/// Boxed `proptest` strategy emitting [`SponsorshipAllowanceEvaluation`] instances.
#[cfg(any(test, feature = "test-support"))]
pub type SponsorshipAllowanceEvaluationStrategy = BoxedStrategy<SponsorshipAllowanceEvaluation>;
/// Boxed `proptest` strategy emitting [`ChainResourceEstimate`] instances.
#[cfg(any(test, feature = "test-support"))]
pub type ChainResourceEstimateStrategy = BoxedStrategy<ChainResourceEstimate>;
/// Boxed `proptest` strategy emitting [`ChainReadObservationContext`] instances.
#[cfg(any(test, feature = "test-support"))]
pub type ChainReadObservationContextStrategy = BoxedStrategy<ChainReadObservationContext>;

pub(super) type InternalCheckReturn = Result<(), ChainLedgerViewError>;
pub(super) type InternalAdmissionReturn<T> = Result<T, ChainLedgerViewError>;
pub(super) type InternalOptionalNonZeroU64Return =
    Result<Option<std::num::NonZeroU64>, ChainLedgerViewError>;
pub(super) type InternalNextOffsetReturn = Result<Option<u32>, ChainLedgerViewError>;
pub(super) type InternalU64Return = Result<u64, ChainLedgerViewError>;
pub(super) type InternalU128Return = Result<u128, ChainLedgerViewError>;
pub(super) type InternalQuotaStatusReturn = Result<SponsorshipQuotaStatus, ChainLedgerViewError>;
