//! Bounded constants, closed-set identifiers, domain refusal error, raw archive inputs, and validated recovery/rotation/export value objects for [`super`].

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::delivery_statements::{DeliveryPurpose, DeliveryStatementProduct};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, DeploymentId, EVM_PRINCIPAL_ID_BYTES,
    EntitlementId, IntervalIndex, ParameterSetDigest, PrincipalId, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{EnvelopeProduct, EnvelopeProductFormDescriptor};
use protocol_products::key_commitment::PqKeyCommitment;
use signature_port::declaration::SignatureVerificationProduct;

use crate::abi_bindings::{MAX_ABI_CALLDATA_BYTES, MAX_ABI_RETURN_BYTES};

/// Canonical lowercase hex prefix required on EVM JSON-RPC transaction calldata, log data, topic, block hash, and transaction hash strings (`XA-01@v2`).
pub const ARCHIVE_HEX_PREFIX: &str = "0x";
/// Exact `32`-byte EVM event log topic width (`XA-01@v2`).
pub const EVM_LOG_TOPIC_BYTES: usize = 32;
/// Maximum EVM event log topic count (`LOG0`–`LOG4`, `XA-01@v2`).
pub const MAX_ARCHIVE_EVENT_TOPICS: usize = 4;
/// Maximum untrusted archive transaction calldata byte length (`1_573_508`, matching [`MAX_ABI_CALLDATA_BYTES`], `XA-01@v2`).
pub const MAX_ARCHIVE_CALLDATA_BYTES: usize = MAX_ABI_CALLDATA_BYTES;
/// Maximum untrusted archive event-log `data` payload byte length (`524_288`, matching [`MAX_ABI_RETURN_BYTES`], `XA-01@v2`).
pub const MAX_ARCHIVE_EVENT_DATA_BYTES: usize = MAX_ABI_RETURN_BYTES;
/// Maximum archive event log cardinality admitted per recovery query (`256`, `XA-01@v2`).
pub const MAX_ARCHIVE_LOGS_PER_RECOVERY: usize = 256;
/// Non-empty `26`-byte `FIPS 204` `ML-DSA-87` domain context isolating `Base` `Binding` rotation calldata self-signatures (`CR-03@v4`, `X33@v2`).
pub const PQ_ROTATION_DOMAIN_CONTEXT: &[u8] = b"CT-BASE-PQ-KEY-ROTATION-V1";
/// Maximum total records admitted in a single `HARD`-finalized `B_freeze` state export verification batch (`4_096`, `XA-01@v2`).
pub const MAX_B_FREEZE_EXPORT_RECORDS: usize = 4_096;
/// Coverage-guided fuzz input byte ceiling (`MAX_ARCHIVE_EVENT_DATA_BYTES + 64`, `524_352`, `XA-01@v2`).
pub const MAX_ARCHIVE_FUZZ_INPUT_BYTES: usize = 524_352;

/// Closed identifier naming every closed-set domain in [`super`] for typed boundary refusals (`1_u8..=4_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BaseArchiveDecoderDomain {
    /// Domain of [`BaseArchiveDecoderDomain`] itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// Domain of [`BaseArchiveEnvelopeSourceKind`] (`"record_source"`, wire code `2_u8`).
    RecordSource,
    /// Domain of [`BaseArchiveEventKind`] (`"event_kind"`, wire code `3_u8`).
    EventKind,
    /// Domain of [`BaseFreezeExportRecordKind`] (`"freeze_record_kind"`, wire code `4_u8`).
    FreezeRecordKind,
}

/// Two-arm boundary admission return type for [`BaseArchiveDecoderDomain`].
pub type BaseArchiveDecoderDomainAdmissionReturn =
    Result<BaseArchiveDecoderDomain, BaseArchiveDecoderDomainError>;

/// Closed identifier classifying whether an `E_n` credential envelope was recovered from historical transaction calldata or an emitted event log (`CD-04`, `1_u8..=2_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BaseArchiveEnvelopeSourceKind {
    /// Historical `Base` archive transaction calldata (`"transaction_calldata"`, wire code `1_u8`).
    TransactionCalldata,
    /// Historical `Base` archive emitted event log (`"event_log"`, wire code `2_u8`).
    EventLog,
}

/// Two-arm boundary admission return type for [`BaseArchiveEnvelopeSourceKind`].
pub type BaseArchiveEnvelopeSourceKindAdmissionReturn =
    Result<BaseArchiveEnvelopeSourceKind, BaseArchiveDecoderDomainError>;

/// Closed identifier enumerating Stage-1 `Base` archive event-log signatures (`1_u8..=5_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BaseArchiveEventKind {
    /// `DeliveryVerifier` recipient delivery envelope event (`"delivery_envelope_recorded"`, wire code `1_u8`).
    DeliveryEnvelopeRecorded,
    /// `Binding` initial Day-1 `ML-DSA-87` commitment event (`"identity_pq_key_bound"`, wire code `2_u8`).
    IdentityPqKeyBound,
    /// `IdentityAccount` `ML-DSA-87` rotation event (`"pq_key_commitment_rotated"`, wire code `3_u8`).
    PqKeyCommitmentRotated,
    /// `Registry` deployment registration event (`"deployment_registered"`, wire code `4_u8`).
    DeploymentRegistered,
    /// `Erc721Entitlement` state-lock event (`"entitlement_state_locked"`, wire code `5_u8`).
    EntitlementStateLocked,
}

/// Two-arm boundary admission return type for [`BaseArchiveEventKind`].
pub type BaseArchiveEventKindAdmissionReturn =
    Result<BaseArchiveEventKind, BaseArchiveDecoderDomainError>;

/// Closed identifier classifying `HARD`-finalized `B_freeze` state export entries (`1_u8..=4_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BaseFreezeExportRecordKind {
    /// Account `ML-DSA-87` `pq_key_commitment` binding entry (`"account_pq_commitment"`, wire code `1_u8`).
    AccountPqCommitment,
    /// Registered deployment entry (`"deployment_record"`, wire code `2_u8`).
    DeploymentRecord,
    /// Entitlement `E_n` credential envelope entry (`"entitlement_envelope_record"`, wire code `3_u8`).
    EntitlementEnvelopeRecord,
    /// Active First Finder escrow lock entry (`"active_escrow_lock"`, wire code `4_u8`).
    ActiveEscrowLock,
}

/// Two-arm boundary admission return type for [`BaseFreezeExportRecordKind`].
pub type BaseFreezeExportRecordKindAdmissionReturn =
    Result<BaseFreezeExportRecordKind, BaseArchiveDecoderDomainError>;

/// Secret-free uniquely owned domain refusal error for [`super`] (`XA-01@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BaseArchiveDecoderDomainError {
    /// Candidate text spelling matched no canonical name in `domain`.
    UnknownName {
        /// Closed domain that refused the candidate spelling.
        domain: BaseArchiveDecoderDomain,
    },
    /// Candidate wire code was reserved `0_u8` or outside `domain`'s declared nonzero range.
    UnrecognizedWireCode {
        /// Closed domain that refused `wire_code`.
        domain: BaseArchiveDecoderDomain,
        /// Reserved `0_u8` or out-of-range wire code.
        wire_code: u8,
    },
    /// Caller-supplied byte ceiling lay outside the permitted range.
    InvalidByteCeiling {
        /// Rejected byte ceiling value.
        actual_bytes: usize,
        /// Inclusive upper bound permitted for that ceiling.
        max_allowed_bytes: usize,
    },
    /// Untrusted JSON-RPC hex string lacked `0x` prefix, had odd length, or contained non-hex bytes.
    InvalidHexEncoding {
        /// Observed byte length of the rejected hex string.
        actual_bytes: usize,
    },
    /// Archive or `B_freeze` export record set was empty.
    EmptyRecordSet,
    /// Archive or `B_freeze` export record cardinality exceeded `max_records`.
    RecordSetExceedsMaximum {
        /// Observed record count.
        actual_records: usize,
        /// Maximum permitted record count.
        max_records: usize,
    },
    /// `B_freeze` state export was attempted at a finality tier below `SettlementTierIdentifier::Hard`.
    FreezeExportRequiresHardTier {
        /// Sub-`HARD` settlement finality tier observed on the snapshot.
        observed_tier: SettlementTierIdentifier,
    },
}

/// Untrusted historical `Base` archive transaction frame submitted to pure calldata decoders (`XA-01@v2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseArchiveRawTransactionFrame {
    /// `32`-byte Ethereum transaction hash.
    pub tx_hash: [u8; 32],
    /// Historical block number containing the transaction.
    pub block_number: u64,
    /// `32`-byte historical block hash.
    pub block_hash: [u8; 32],
    /// `20`-byte EVM destination contract address.
    pub to_address: [u8; EVM_PRINCIPAL_ID_BYTES],
    /// Untrusted raw transaction calldata bytes.
    pub calldata_bytes: Vec<u8>,
}

/// Untrusted historical `Base` archive emitted event log submitted to [`super::decode_archive_envelope_from_log`] (`XA-01@v2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseArchiveRawEventLog {
    /// `32`-byte Ethereum transaction hash.
    pub tx_hash: [u8; 32],
    /// Historical block number containing the log.
    pub block_number: u64,
    /// `32`-byte historical block hash.
    pub block_hash: [u8; 32],
    /// Zero-based log index within the block.
    pub log_index: u64,
    /// `20`-byte EVM emitting contract address.
    pub emitter_address: [u8; EVM_PRINCIPAL_ID_BYTES],
    /// Indexed `32`-byte EVM event topics (`0..=4`).
    pub topics: Vec<[u8; EVM_LOG_TOPIC_BYTES]>,
    /// Untrusted raw ABI-encoded event `data` bytes.
    pub data_bytes: Vec<u8>,
}

/// Validated `E_n` credential envelope recovered from historical `Base` archive calldata or event logs (`CD-04`, `CR-04@v3`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RecoveredArchiveEnvelope {
    pub(super) source_kind: BaseArchiveEnvelopeSourceKind,
    pub(super) tx_hash: [u8; 32],
    pub(super) block_number: u64,
    pub(super) settlement_tier: SettlementTierIdentifier,
    pub(super) deployment_id: DeploymentId,
    pub(super) entitlement_id: EntitlementId,
    pub(super) interval_index: IntervalIndex,
    pub(super) recipient_principal: PrincipalId,
    pub(super) delivery_purpose: DeliveryPurpose,
    pub(super) envelope_form: EnvelopeProductFormDescriptor,
    pub(super) envelope: EnvelopeProduct,
    pub(super) statement: Option<DeliveryStatementProduct>,
}

/// Validated decoded `ML-DSA-87` `pq_key_commitment` rotation calldata prior to `signature-port` verification (`LC-01`, `X33@v2`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DecodedPqRotationCalldata {
    pub(super) account_principal: PrincipalId,
    pub(super) previous_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) new_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) explicit_rotation_nonce: u64,
    pub(super) authorizing_mldsa87_public_key: Vec<u8>,
    pub(super) mldsa87_self_signature: Vec<u8>,
    pub(super) pq_key_commitment: PqKeyCommitment,
    pub(super) canonical_rotation_transcript: Vec<u8>,
}

/// Verified `ML-DSA-87` `pq_key_commitment` rotation record carrying a signature-byte-free [`SignatureVerificationProduct`] (`CR-03@v4`, `X33@v2`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct VerifiedPqRotationRecord {
    pub(super) account_principal: PrincipalId,
    pub(super) previous_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) new_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) explicit_rotation_nonce: u64,
    pub(super) pq_key_commitment: PqKeyCommitment,
    pub(super) verification_receipt: SignatureVerificationProduct,
}

/// Account `ML-DSA-87` `pq_key_commitment` binding entry inside a `B_freeze` state export snapshot (`LC-01`, `X33@v2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseFreezeAccountBindingEntry {
    /// `EvmBytes20` account principal.
    pub account_principal: PrincipalId,
    /// Validated `ML-DSA-87` `PqKeyCommitment` product.
    pub pq_key_commitment: PqKeyCommitment,
}

/// Registered deployment entry inside a `B_freeze` state export snapshot (`XA-01@v2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseFreezeDeploymentEntry {
    /// Canonical `DeploymentId` product.
    pub deployment_id: DeploymentId,
    /// Single-use form descriptor governing public deployment allocation custody (`Unscoped` + `Public`).
    pub allocation_single_use_form: SingleUseFormDescriptor,
    /// Canonical `ParameterSetDigest` product.
    pub parameter_set_digest: ParameterSetDigest,
    /// Canonical `CompatibilitySuiteId` product.
    pub compatibility_suite_id: CompatibilitySuiteId,
}

/// Entitlement `E_n` credential envelope entry inside a `B_freeze` state export snapshot (`CD-04`, `CR-04@v3`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseFreezeEntitlementEnvelopeEntry {
    /// Owning `DeploymentId` referencing an entry in `deployments`.
    pub deployment_id: DeploymentId,
    /// `EvmUint256` `EntitlementId`.
    pub entitlement_id: EntitlementId,
    /// Delivery interval index.
    pub interval_index: IntervalIndex,
    /// `EvmBytes20` recipient principal.
    pub recipient_principal: PrincipalId,
    /// Stage-1 `Base` pairing-algebra `EnvelopeProduct`.
    pub envelope: EnvelopeProduct,
}

/// Active First Finder escrow lock entry inside a `B_freeze` state export snapshot (`XA-01@v2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseFreezeEscrowLockEntry {
    /// Non-zero `32`-byte lock identifier.
    pub lock_id: [u8; 32],
    /// Owning `DeploymentId` referencing an entry in `deployments`.
    pub deployment_id: DeploymentId,
    /// `EvmBytes20` buyer principal.
    pub buyer_principal: PrincipalId,
    /// Whether the active escrow lock is eligible for automatic refund on freeze.
    pub auto_refund_eligible: bool,
}

/// Untrusted `HARD`-finalized `B_freeze` state export snapshot submitted to [`super::verify_hard_b_freeze_export`] (`LC-01`, `CD-04`, `XA-01@v2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseFreezeExportSnapshotInput {
    /// Non-zero `B_freeze` block number.
    pub freeze_block_number: u64,
    /// Non-zero `32`-byte `B_freeze` block hash.
    pub freeze_block_hash: [u8; 32],
    /// Settlement finality tier (must satisfy `SettlementTierIdentifier::Hard`).
    pub settlement_tier: SettlementTierIdentifier,
    /// Non-zero `32`-byte exported state root.
    pub state_root: [u8; 32],
    /// Exported account `ML-DSA-87` `pq_key_commitment` bindings.
    pub account_bindings: Vec<BaseFreezeAccountBindingEntry>,
    /// Exported registered deployments.
    pub deployments: Vec<BaseFreezeDeploymentEntry>,
    /// Exported entitlement `E_n` credential envelopes.
    pub entitlement_envelopes: Vec<BaseFreezeEntitlementEnvelopeEntry>,
    /// Exported active First Finder escrow locks.
    pub active_escrow_locks: Vec<BaseFreezeEscrowLockEntry>,
    /// Declared secret form descriptors carried alongside export (must never include `MemoryOnly`).
    pub exported_secret_forms: Vec<SecretFormDescriptor>,
}

/// Validated `HARD`-finalized `B_freeze` state export summary (`LC-01`, `CD-04`, `CR-04@v3`, `X33@v2`, `XA-01@v2`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct VerifiedBaseFreezeExport {
    pub(super) freeze_block_number: u64,
    pub(super) freeze_block_hash: [u8; 32],
    pub(super) settlement_tier: SettlementTierIdentifier,
    pub(super) state_root: [u8; 32],
    pub(super) account_binding_count: usize,
    pub(super) deployment_count: usize,
    pub(super) entitlement_envelope_count: usize,
    pub(super) active_escrow_lock_count: usize,
    pub(super) verified_export_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}
