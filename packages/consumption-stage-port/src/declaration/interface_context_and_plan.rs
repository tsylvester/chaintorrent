//! Validated domain value objects, quorum/backoff/zeroization policies, stage plan parameters, static member declaration, execution context, and Option C1 `Absent`-mode plaintext slice for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{ExecutionStageIdempotencyKey, InputFingerprint};
use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdFormDescriptor, EntitlementId, EntitlementIdFormDescriptor,
    IntervalIndex, IntervalIndexFormDescriptor, ParameterSetDigest,
    ParameterSetDigestFormDescriptor, PrincipalId, PrincipalIdFormDescriptor,
    SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentFormDescriptor,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleOutboardForm, MerkleRoot, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::{GroupIndex, GroupIndexForm, PieceGeometryForm};
use protocol_products::swarm_locators::SwarmLocatorForm;

use super::interface::{
    ConsumptionCrashRepetition, ConsumptionCrossSlotRelation, ConsumptionEffectClassification,
    ConsumptionInnerFamilyKind, ConsumptionOperationKind, ConsumptionPostAdmissionRefusal,
    ConsumptionStageIdentifier, DeviceAuthorizationStatus, QuorumAgreementOutcome,
    SETTLEMENT_REFERENCE_DIGEST_BYTES,
};
use super::interface_carriers_and_error::ConsumptionDeclarationError;
use super::interface_forms::{
    AttemptAuthorizationFormDescriptor, DecryptAndZeroizationFormDescriptor,
    PieceAcquisitionReceiptFormDescriptor, PreDecapsulationReceiptFormDescriptor,
};

/// Constructor input parameters for [`SettlementReference::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SettlementReferenceConstructorParams {
    /// Monotonic non-zero settlement reference ordinal (`>= MIN_SETTLEMENT_REFERENCE_ORDINAL`).
    pub ordinal: u64,
    /// Non-zero opaque `64`-byte settlement reference digest carrying zero chain-specific vocabulary.
    pub opaque_digest: [u8; SETTLEMENT_REFERENCE_DIGEST_BYTES],
}

/// Two-arm construction return type for [`SettlementReference::try_new`].
pub type SettlementReferenceReturn = Result<SettlementReference, ConsumptionDeclarationError>;

/// Opaque orderable settlement reference carrying zero chain-specific vocabulary (`XA-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SettlementReference {
    pub(super) ordinal: u64,
    pub(super) opaque_digest: [u8; SETTLEMENT_REFERENCE_DIGEST_BYTES],
}

/// Constructor input parameters for [`AttemptContext::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AttemptContextConstructorParams {
    /// Authenticated asset root bound to this consumption attempt.
    pub asset_root: MerkleRoot,
    /// Authenticated deployment identifier.
    pub deployment_id: DeploymentId,
    /// Authenticated active parameter-set digest.
    pub parameter_set_digest: ParameterSetDigest,
    /// Target piece-group index.
    pub group_index: GroupIndex,
    /// Entitlement contract principal identifier.
    pub entitlement_contract: PrincipalId,
    /// Entitlement identifier bound to `entitlement_contract`.
    pub entitlement_id: EntitlementId,
    /// Consuming holder identity principal (must match `entitlement_contract` width and differ from it).
    pub holder_identity: PrincipalId,
    /// Bound handshake-key commitment for the consuming session.
    pub bound_handshake_key: HandshakeKeyCommitment,
    /// Device-key commitment whose `τ_wallet`-fresh assertion authorizes this attempt (`EC-04`).
    pub device_key_commitment: HandshakeKeyCommitment,
    /// Active entitlement interval index.
    pub interval_index: IntervalIndex,
    /// Declared minimum settlement finality tier governing this attempt.
    pub declared_tier: SettlementTierIdentifier,
    /// Opaque common settlement reference evaluated across the 2-of-3 quorum view.
    pub settlement_reference: SettlementReference,
}

/// Two-arm construction return type for [`AttemptContext::try_new`].
pub type AttemptContextReturn = Result<AttemptContext, ConsumptionDeclarationError>;

/// Closed form-descriptor-only projection of an [`AttemptContext`], carrying zero runtime payload bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AttemptContextFormSummary {
    /// Commitment scheme of `asset_root`.
    pub asset_root_scheme: CommitmentSchemeId,
    /// Closed form descriptor of `deployment_id`.
    pub deployment_id_form: DeploymentIdFormDescriptor,
    /// Closed form descriptor of `parameter_set_digest`.
    pub parameter_set_digest_form: ParameterSetDigestFormDescriptor,
    /// Closed form descriptor of `entitlement_contract`.
    pub entitlement_contract_form: PrincipalIdFormDescriptor,
    /// Closed form descriptor of `entitlement_id`.
    pub entitlement_id_form: EntitlementIdFormDescriptor,
    /// Closed form descriptor of `holder_identity`.
    pub holder_identity_form: PrincipalIdFormDescriptor,
    /// Closed form descriptor of `bound_handshake_key`.
    pub bound_handshake_key_form: HandshakeKeyCommitmentFormDescriptor,
    /// Closed form descriptor of `device_key_commitment`.
    pub device_key_commitment_form: HandshakeKeyCommitmentFormDescriptor,
    /// Closed form descriptor of `interval_index`.
    pub interval_index_form: IntervalIndexFormDescriptor,
    /// Declared minimum settlement finality tier.
    pub declared_tier: SettlementTierIdentifier,
}

/// Validated per-attempt authorization context binding asset root, deployment, parameter set, group, entitlement, holder, handshake and device keys, interval, tier, and settlement reference (`EC-03`, `EC-04`, `EC-05`, `XA-06`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AttemptContext {
    pub(super) asset_root: MerkleRoot,
    pub(super) deployment_id: DeploymentId,
    pub(super) parameter_set_digest: ParameterSetDigest,
    pub(super) group_index: GroupIndex,
    pub(super) entitlement_contract: PrincipalId,
    pub(super) entitlement_id: EntitlementId,
    pub(super) holder_identity: PrincipalId,
    pub(super) bound_handshake_key: HandshakeKeyCommitment,
    pub(super) device_key_commitment: HandshakeKeyCommitment,
    pub(super) interval_index: IntervalIndex,
    pub(super) declared_tier: SettlementTierIdentifier,
    pub(super) settlement_reference: SettlementReference,
}

/// Constructor input parameters for [`QuorumViewPolicy::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct QuorumViewPolicyConstructorParams {
    /// Configured quorum node count (`MIN_QUORUM_CONFIGURED_NODES..=MAX_QUORUM_CONFIGURED_NODES`).
    pub configured_node_count: u8,
    /// Required agreeing nodes (`MIN_QUORUM_REQUIRED_AGREEMENTS..=configured_node_count`).
    pub required_agreement_count: u8,
    /// Maximum state-view staleness window `τ_soft` in seconds (`1..=86_400`).
    pub tau_soft_seconds: u32,
    /// Maximum device-key assertion freshness window `τ_wallet` in seconds (`1..=86_400`).
    pub tau_wallet_seconds: u32,
    /// Whether `Chain_PQ` `ct_getProof` state proofs and `receipts_root_64B` event proofs must verify.
    pub require_chain_pq_proofs: bool,
}

/// Two-arm construction return type for [`QuorumViewPolicy::try_new`].
pub type QuorumViewPolicyReturn = Result<QuorumViewPolicy, ConsumptionDeclarationError>;

/// Observed per-attempt node tally inputs evaluated by [`QuorumViewPolicy::evaluate_node_tallies`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct QuorumNodeTallyParams {
    /// Number of fresh reachable nodes agreeing on state at the common settlement reference.
    pub agreeing_nodes: u8,
    /// Number of reachable nodes reporting divergent state at the common settlement reference.
    pub divergent_nodes: u8,
    /// Number of stale or unreachable configured nodes behind the common settlement reference.
    pub stale_or_unreachable_nodes: u8,
    /// Observed state-view age in seconds.
    pub view_age_seconds: u32,
    /// Whether `Chain_PQ` state and receipt proofs verified against quorum headers.
    pub chain_pq_proofs_valid: bool,
}

/// Two-arm evaluation return type for [`QuorumViewPolicy::evaluate_node_tallies`].
pub type QuorumTallyEvaluationReturn = Result<QuorumAgreementOutcome, ConsumptionDeclarationError>;

/// Validated 2-of-3 quorum view policy governing per-attempt freshness and proof checks (`XA-06`, `EC-04`).
///
/// # Examples
///
/// ```
/// // Covers: EC-04, EC-05, XA-06, XA-10, BRANCH-QUORUM-POLICY-VALID, BRANCH-QUORUM-TALLY-AGREED, BRANCH-QUORUM-TALLY-DIVERGENT-FAIL-CLOSED, BRANCH-BACKOFF-VALID, BRANCH-BACKOFF-EXPONENTIAL-UNCAPPED, BRANCH-BACKOFF-EXPONENTIAL-CAPPED
/// // Contract: QuorumViewPolicy admits 2-of-3 agreeing tallies with one stale node while failing closed on divergence, and PendingSettlementBackoffBounds computes checked exponential backoff ceilings.
/// // Arrange: 3-node 2-of-3 QuorumViewPolicy and bounded PendingSettlementBackoffBounds.
/// // Act: evaluate an agreed 2-of-3 tally, a divergent tally, and retry delay ceilings at attempts 0 and 7.
/// // Assert: 2 agreeing + 1 stale yields QuorumAgreed, 1 divergent yields DivergentStateAtCommonReference, and backoff delays are uncapped at 0 and clamped at 7.
/// use consumption_stage_port::declaration::{
///     ConsumptionDeclarationError, PendingSettlementBackoffBounds, PendingSettlementBackoffParams,
///     QuorumAgreementOutcome, QuorumNodeTallyParams, QuorumViewPolicy,
///     QuorumViewPolicyConstructorParams,
/// };
///
/// // Arrange
/// let policy = QuorumViewPolicy::try_new(QuorumViewPolicyConstructorParams {
///     configured_node_count: 3,
///     required_agreement_count: 2,
///     tau_soft_seconds: 120,
///     tau_wallet_seconds: 300,
///     require_chain_pq_proofs: true,
/// })?;
/// let backoff = PendingSettlementBackoffBounds::try_new(PendingSettlementBackoffParams {
///     max_attempts: 8,
///     initial_delay_millis: 500,
///     max_delay_millis: 4_000,
///     total_deadline_millis: 60_000,
///     jitter_basis_points: 2_500,
/// })?;
///
/// // Act
/// let agreed = policy.evaluate_node_tallies(QuorumNodeTallyParams {
///     agreeing_nodes: 2,
///     divergent_nodes: 0,
///     stale_or_unreachable_nodes: 1,
///     view_age_seconds: 30,
///     chain_pq_proofs_valid: true,
/// })?;
/// let divergent = policy.evaluate_node_tallies(QuorumNodeTallyParams {
///     agreeing_nodes: 2,
///     divergent_nodes: 1,
///     stale_or_unreachable_nodes: 0,
///     view_age_seconds: 30,
///     chain_pq_proofs_valid: true,
/// })?;
/// let first_delay = backoff.compute_retry_delay_ceiling_millis(0)?;
/// let capped_delay = backoff.compute_retry_delay_ceiling_millis(7)?;
///
/// // Assert
/// assert_eq!(agreed, QuorumAgreementOutcome::QuorumAgreed);
/// assert_eq!(divergent, QuorumAgreementOutcome::DivergentStateAtCommonReference);
/// assert_eq!(first_delay, 500);
/// assert_eq!(capped_delay, 4_000);
/// # Ok::<(), ConsumptionDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct QuorumViewPolicy {
    pub(super) configured_node_count: u8,
    pub(super) required_agreement_count: u8,
    pub(super) tau_soft_seconds: u32,
    pub(super) tau_wallet_seconds: u32,
    pub(super) require_chain_pq_proofs: bool,
}

/// Constructor input parameters for [`PendingSettlementBackoffBounds::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PendingSettlementBackoffParams {
    /// Maximum bounded retry attempts (`1..=64`).
    pub max_attempts: u16,
    /// Initial retry backoff delay in milliseconds (`1..=60_000`).
    pub initial_delay_millis: u64,
    /// Per-retry backoff delay ceiling in milliseconds (`initial_delay_millis..=300_000`).
    pub max_delay_millis: u64,
    /// Total retry deadline in milliseconds (`max_delay_millis..=900_000`).
    pub total_deadline_millis: u64,
    /// Non-zero jitter in basis points (`1..=10_000`).
    pub jitter_basis_points: u16,
}

/// Two-arm construction return type for [`PendingSettlementBackoffBounds::try_new`].
pub type PendingSettlementBackoffReturn =
    Result<PendingSettlementBackoffBounds, ConsumptionDeclarationError>;

/// Two-arm delay-ceiling return type for [`PendingSettlementBackoffBounds::compute_retry_delay_ceiling_millis`].
pub type RetryDelayCeilingReturn = Result<u64, ConsumptionDeclarationError>;

/// Validated bounded exponential-backoff policy for `PENDING_SETTLEMENT` retries (`EC-05`, `XA-10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PendingSettlementBackoffBounds {
    pub(super) max_attempts: u16,
    pub(super) initial_delay_millis: u64,
    pub(super) max_delay_millis: u64,
    pub(super) total_deadline_millis: u64,
    pub(super) jitter_basis_points: u16,
}

/// Constructor input parameters for [`HardZeroizationPolicy::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct HardZeroizationPolicyConstructorParams {
    /// Settlement tier at which new decrypt attempts stop (`<= Hard`).
    pub stop_attempts_tier: SettlementTierIdentifier,
    /// Settlement tier at which decrypt-capable material is zeroized (must equal `Hard`).
    pub destroy_decrypt_material_tier: SettlementTierIdentifier,
    /// Whether persistent custody is retained on normal interval end (must equal `true`).
    pub retain_persistent_custody_on_interval_end: bool,
    /// Whether local envelopes and envelope secrets are purged on device revocation (must equal `true`).
    pub purge_envelopes_on_device_revocation: bool,
    /// Required strictly `MemoryOnly` decrypt material kinds (`DecryptedCredential`, `PieceGroupKey`, `CipherState`, `DerivedKeyMaterial`).
    pub memory_only_material_kinds: BTreeSet<SecretMaterialKind>,
}

/// Two-arm construction return type for [`HardZeroizationPolicy::try_new`].
pub type HardZeroizationPolicyReturn = Result<HardZeroizationPolicy, ConsumptionDeclarationError>;

/// Observed transfer-out and device-status transition inputs for [`HardZeroizationPolicy::evaluate_transition`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IntervalTransitionParams {
    /// Observed finality tier of an outgoing entitlement transfer, if any.
    pub observed_transfer_out_tier: Option<SettlementTierIdentifier>,
    /// Observed device authorization status in the quorum state view.
    pub device_status: DeviceAuthorizationStatus,
}

/// Validated `HARD`-tier memory-only zeroization policy preserving persistent custody across normal interval end while mandating immediate purge on device revocation (`EC-04`, `EC-08`, `CR-07`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HardZeroizationPolicy {
    pub(super) stop_attempts_tier: SettlementTierIdentifier,
    pub(super) destroy_decrypt_material_tier: SettlementTierIdentifier,
    pub(super) retain_persistent_custody_on_interval_end: bool,
    pub(super) purge_envelopes_on_device_revocation: bool,
    pub(super) memory_only_material_kinds: BTreeSet<SecretMaterialKind>,
}

/// Constructor input parameters for [`ConsumptionStagePlanParams::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ConsumptionStagePlanParamsConstructorParams {
    /// Planned consumption-stage operation kind.
    pub operation: ConsumptionOperationKind,
    /// Validated pre-decapsulation receipt form descriptor.
    pub pre_decapsulation_form: PreDecapsulationReceiptFormDescriptor,
    /// Validated piece acquisition receipt form descriptor.
    pub acquisition_form: PieceAcquisitionReceiptFormDescriptor,
    /// Validated per-attempt authorization form descriptor.
    pub authorization_form: AttemptAuthorizationFormDescriptor,
    /// Validated credential-unwrap, decrypt, and `HARD`-tier zeroization form descriptor.
    pub decrypt_form: DecryptAndZeroizationFormDescriptor,
    /// Validated 2-of-3 quorum view policy.
    pub quorum_policy: QuorumViewPolicy,
    /// Validated `PENDING_SETTLEMENT` exponential-backoff bounds.
    pub pending_settlement_backoff: PendingSettlementBackoffBounds,
    /// Validated `HARD`-tier zeroization policy.
    pub zeroization_policy: HardZeroizationPolicy,
    /// Maximum paginated attempt batch size (`1..=MAX_ATTEMPT_BATCH_SIZE`).
    pub max_batch_size: u16,
}

/// Two-arm construction return type for [`ConsumptionStagePlanParams::try_new`].
pub type ConsumptionStagePlanParamsReturn =
    Result<ConsumptionStagePlanParams, ConsumptionDeclarationError>;

/// Validated consumption-stage plan parameters admitted by the pre-run DAG fold.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConsumptionStagePlanParams {
    pub(super) operation: ConsumptionOperationKind,
    pub(super) pre_decapsulation_form: PreDecapsulationReceiptFormDescriptor,
    pub(super) acquisition_form: PieceAcquisitionReceiptFormDescriptor,
    pub(super) authorization_form: AttemptAuthorizationFormDescriptor,
    pub(super) decrypt_form: DecryptAndZeroizationFormDescriptor,
    pub(super) quorum_policy: QuorumViewPolicy,
    pub(super) pending_settlement_backoff: PendingSettlementBackoffBounds,
    pub(super) zeroization_policy: HardZeroizationPolicy,
    pub(super) max_batch_size: u16,
}

/// Constructor input parameters for [`ConsumptionStageMemberDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsumptionStageMemberDeclarationConstructorParams {
    /// Closed production member identifier (`ConsumptionStageIdentifier::ReadPath`).
    pub identifier: ConsumptionStageIdentifier,
    /// Non-empty set of admitted consumption operations.
    pub accepted_operations: BTreeSet<ConsumptionOperationKind>,
    /// Non-empty set of admitted deployment hash-card forms.
    pub accepted_hash_card_forms: BTreeSet<DeploymentHashCardFormDescriptor>,
    /// Non-empty set of admitted compatibility-statement forms.
    pub accepted_statement_forms: BTreeSet<CompatibilityStatementFormDescriptor>,
    /// Non-empty set of admitted release compatibility-set forms.
    pub accepted_release_set_forms: BTreeSet<ReleaseCompatibilitySetFormDescriptor>,
    /// Non-empty set of admitted piece-geometry forms.
    pub accepted_piece_geometry_forms: BTreeSet<PieceGeometryForm>,
    /// Non-empty set of admitted group-index forms.
    pub accepted_group_index_forms: BTreeSet<GroupIndexForm>,
    /// Non-empty set of admitted Merkle commitment schemes.
    pub accepted_commitment_schemes: BTreeSet<CommitmentSchemeId>,
    /// Non-empty set of admitted Option C1 plaintext disclosure modes.
    pub accepted_disclosure_modes: BTreeSet<PlaintextRootDisclosureMode>,
    /// Admitted Option C1 plaintext Bao outboard forms (non-empty iff `Public` or `Keyed` admitted; empty when only `Absent` admitted).
    pub accepted_plaintext_outboard_forms: BTreeSet<MerkleOutboardForm>,
    /// Non-empty set of admitted swarm-locator forms.
    pub accepted_swarm_locator_forms: BTreeSet<SwarmLocatorForm>,
    /// Non-empty set of admitted credential-KEM forms.
    pub accepted_credential_forms: BTreeSet<CredentialForm>,
    /// Non-empty set of recipient-only envelope algebras (refusing `Q17g` pairwise algebras).
    pub accepted_envelope_algebras: BTreeSet<EnvelopeAlgebraIdentifier>,
    /// Non-empty set of admitted sidecar wrap suites.
    pub accepted_wrap_suites: BTreeSet<SidecarWrapSuiteIdentifier>,
    /// Non-empty set of admitted settlement chain-forms profiles.
    pub accepted_chain_forms: BTreeSet<SuiteChainFormsIdentifier>,
    /// Non-empty set of admitted handshake/device key-commitment forms.
    pub accepted_handshake_key_forms: BTreeSet<HandshakeKeyCommitmentFormDescriptor>,
    /// Non-empty set of strictly `MemoryOnly` single-use decrypt input forms.
    pub accepted_single_use_decrypt_forms: BTreeSet<SingleUseFormDescriptor>,
    /// Non-empty set of mandatory cross-slot security relations.
    pub required_cross_slot_relations: BTreeSet<ConsumptionCrossSlotRelation>,
    /// Non-empty set of fixed inner family collaborators.
    pub fixed_inner_families: BTreeSet<ConsumptionInnerFamilyKind>,
    /// Non-irreversible read-only side-effect classification.
    pub effect_classification: ConsumptionEffectClassification,
    /// Crash-repetition classification.
    pub crash_repetition: ConsumptionCrashRepetition,
    /// Post-admission refusal classification.
    pub post_admission_refusal: ConsumptionPostAdmissionRefusal,
    /// Minimum configured quorum nodes (`3..=64`).
    pub min_quorum_configured_nodes: u8,
    /// Minimum required quorum agreements (`2..=min_quorum_configured_nodes`).
    pub min_quorum_required_agreements: u8,
    /// Maximum admitted attempt freshness window in seconds (`1..=86_400`).
    pub max_freshness_window_seconds: u32,
    /// Maximum admitted `PENDING_SETTLEMENT` retry attempts (`1..=64`).
    pub max_pending_settlement_attempts: u16,
    /// Maximum admitted paginated attempt batch size (`1..=256`).
    pub max_batch_size: u16,
}

/// Two-arm construction return type for [`ConsumptionStageMemberDeclaration::try_new`].
pub type ConsumptionStageMemberDeclarationReturn =
    Result<ConsumptionStageMemberDeclaration, ConsumptionDeclarationError>;

/// Static non-irreversible member declaration for [`ConsumptionStageIdentifier::ReadPath`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsumptionStageMemberDeclaration {
    pub(super) identifier: ConsumptionStageIdentifier,
    pub(super) accepted_operations: BTreeSet<ConsumptionOperationKind>,
    pub(super) accepted_hash_card_forms: BTreeSet<DeploymentHashCardFormDescriptor>,
    pub(super) accepted_statement_forms: BTreeSet<CompatibilityStatementFormDescriptor>,
    pub(super) accepted_release_set_forms: BTreeSet<ReleaseCompatibilitySetFormDescriptor>,
    pub(super) accepted_piece_geometry_forms: BTreeSet<PieceGeometryForm>,
    pub(super) accepted_group_index_forms: BTreeSet<GroupIndexForm>,
    pub(super) accepted_commitment_schemes: BTreeSet<CommitmentSchemeId>,
    pub(super) accepted_disclosure_modes: BTreeSet<PlaintextRootDisclosureMode>,
    pub(super) accepted_plaintext_outboard_forms: BTreeSet<MerkleOutboardForm>,
    pub(super) accepted_swarm_locator_forms: BTreeSet<SwarmLocatorForm>,
    pub(super) accepted_credential_forms: BTreeSet<CredentialForm>,
    pub(super) accepted_envelope_algebras: BTreeSet<EnvelopeAlgebraIdentifier>,
    pub(super) accepted_wrap_suites: BTreeSet<SidecarWrapSuiteIdentifier>,
    pub(super) accepted_chain_forms: BTreeSet<SuiteChainFormsIdentifier>,
    pub(super) accepted_handshake_key_forms: BTreeSet<HandshakeKeyCommitmentFormDescriptor>,
    pub(super) accepted_single_use_decrypt_forms: BTreeSet<SingleUseFormDescriptor>,
    pub(super) required_cross_slot_relations: BTreeSet<ConsumptionCrossSlotRelation>,
    pub(super) fixed_inner_families: BTreeSet<ConsumptionInnerFamilyKind>,
    pub(super) effect_classification: ConsumptionEffectClassification,
    pub(super) crash_repetition: ConsumptionCrashRepetition,
    pub(super) post_admission_refusal: ConsumptionPostAdmissionRefusal,
    pub(super) min_quorum_configured_nodes: u8,
    pub(super) min_quorum_required_agreements: u8,
    pub(super) max_freshness_window_seconds: u32,
    pub(super) max_pending_settlement_attempts: u16,
    pub(super) max_batch_size: u16,
}

/// Constructor input parameters for infallible [`ConsumptionStageExecutionContext::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ConsumptionStageExecutionContextParams {
    /// Validated non-`SagaRun` execution-stage idempotency key.
    pub run_key: ExecutionStageIdempotencyKey,
    /// Validated secret-safe `KMAC256` input fingerprint.
    pub input_fingerprint: InputFingerprint,
}

/// Per-run non-`SagaRun` correlation context over [`boundary_wrappers::idempotency_primitives`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConsumptionStageExecutionContext {
    pub(super) run_key: ExecutionStageIdempotencyKey,
    pub(super) input_fingerprint: InputFingerprint,
}

/// Constructor input parameters for [`UnverifiedAbsentPlaintextSlice::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnverifiedAbsentPlaintextSliceConstructorParams {
    /// Total byte length of the underlying decrypted object (`0` denotes the empty root-leaf object).
    pub total_byte_length: u64,
    /// Zero-based starting byte offset of `plaintext_bytes`.
    pub slice_start: u64,
    /// Decrypted `Absent`-mode plaintext bytes (empty iff `total_byte_length == 0`, else `1..=MAX_VERIFIED_SLICE_BYTES`).
    pub plaintext_bytes: Vec<u8>,
}

/// Two-arm construction return type for [`UnverifiedAbsentPlaintextSlice::try_new`].
pub type UnverifiedAbsentPlaintextSliceReturn =
    Result<UnverifiedAbsentPlaintextSlice, ConsumptionDeclarationError>;

/// Validated Option C1 `Absent`-mode decrypted plaintext slice carrying zero Merkle root and excluded from CAS commit (`EC-07`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnverifiedAbsentPlaintextSlice {
    pub(super) total_byte_length: u64,
    pub(super) slice_start: u64,
    pub(super) plaintext_bytes: Vec<u8>,
}
