//! Secret-free, uniquely owned, thread-safe [`IdempotencyStoreDeclarationError`] surface for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyPrimitiveError, IdempotencyScopeKind,
};
use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use protocol_products::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};

use super::interface_identifiers::{
    IdempotencyRecordTableKind, IdempotencyStoreDomain, IdempotencyStoreOperationKind,
};
use super::interface_slots_and_dedup::SingleUseCustodySlotForm;

/// Uniquely owned, thread-safe, secret-free typed error returned by [`super`] constructors and boundary admissions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdempotencyStoreDeclarationError {
    /// Upstream [`IdempotencyPrimitiveError`] surfaced unchanged.
    IdempotencyPrimitive(IdempotencyPrimitiveError),
    /// Boundary text matched no closed identifier spelling in `domain`.
    UnknownIdentifierName {
        /// Closed identifier domain rejecting `unrecognized_name`.
        domain: IdempotencyStoreDomain,
        /// Unrecognized boundary spelling.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no closed identifier variant in `domain`.
    UnknownWireCode {
        /// Closed identifier domain rejecting `wire_code`.
        domain: IdempotencyStoreDomain,
        /// Rejected wire code (`0_u8` or out-of-range).
        wire_code: u8,
    },
    /// Candidate namespace byte length lay outside `MIN_NAMESPACE_BYTE_LENGTH..=MAX_NAMESPACE_BYTE_LENGTH`.
    NamespaceLengthOutOfBounds {
        /// Minimum allowed namespace byte length.
        min_bytes: usize,
        /// Maximum allowed namespace byte length.
        max_bytes: usize,
        /// Actual byte length of the rejected namespace string.
        actual_bytes: usize,
    },
    /// Candidate namespace violated canonical `[a-z0-9_.-]` characters, `[a-z0-9]` edges, or `".."` exclusion.
    InvalidNamespaceSyntax,
    /// Candidate `LeaseDurationBounds` violated `MIN_LEASE_DURATION_MILLIS <= min_millis <= max_millis <= MAX_LEASE_DURATION_MILLIS`.
    LeaseBoundsInvalid {
        /// Candidate minimum lease duration in milliseconds.
        min_millis: u64,
        /// Candidate maximum lease duration in milliseconds.
        max_millis: u64,
    },
    /// Candidate `RetentionBounds` violated `MIN_RETENTION_DURATION_MILLIS <= min_millis <= max_millis <= MAX_RETENTION_DURATION_MILLIS`.
    RetentionBoundsInvalid {
        /// Candidate minimum retention duration in milliseconds.
        min_millis: u64,
        /// Candidate maximum retention duration in milliseconds.
        max_millis: u64,
    },
    /// Requested lease duration lay outside `[min_millis, max_millis]`.
    LeaseDurationOutOfBounds {
        /// Inclusive minimum allowed lease duration in milliseconds.
        min_millis: u64,
        /// Inclusive maximum allowed lease duration in milliseconds.
        max_millis: u64,
        /// Rejected lease duration in milliseconds.
        actual_millis: u64,
    },
    /// Requested retention duration lay outside `[min_millis, max_millis]`.
    RetentionDurationOutOfBounds {
        /// Inclusive minimum allowed retention duration in milliseconds.
        min_millis: u64,
        /// Inclusive maximum allowed retention duration in milliseconds.
        max_millis: u64,
        /// Rejected retention duration in milliseconds.
        actual_millis: u64,
    },
    /// Retention duration was strictly shorter than lease duration.
    RetentionShorterThanLease {
        /// Active lease duration in milliseconds.
        lease_duration_millis: u64,
        /// Shorter rejected retention duration in milliseconds.
        retention_duration_millis: u64,
    },
    /// Base lease-grant or outcome-settlement timestamp was below `MIN_ISSUED_AT_UNIX_MILLIS`.
    ZeroGrantOrSettlementTimestamp,
    /// Checked `u64` timestamp deadline addition overflowed `u64::MAX`.
    TimestampDeadlineOverflow {
        /// Base grant or settlement timestamp in milliseconds.
        base_unix_millis: u64,
        /// Added lease or retention duration in milliseconds.
        duration_millis: u64,
    },
    /// Lease expiry timestamp was not strictly after the key's `issued_at_unix_millis`.
    LeaseExpiryNotAfterKeyIssue {
        /// Key issue timestamp in Unix milliseconds.
        issued_at_unix_millis: u64,
        /// Non-after rejected lease expiry timestamp in Unix milliseconds.
        lease_expires_at_unix_millis: u64,
    },
    /// Lapsed-lease witness observation timestamp preceded `lease_expires_at_unix_millis`.
    LeaseStillLiveAtObservation {
        /// Active lease expiry timestamp in Unix milliseconds.
        lease_expires_at_unix_millis: u64,
        /// Earlier observation timestamp in Unix milliseconds.
        observed_at_unix_millis: u64,
    },
    /// Non-current fencing witness candidate carried a token equal to `active_grant`.
    FencingTokenMatchesActiveGrant {
        /// Authoritative active grant fencing token matched by the candidate.
        active_grant: FencingToken,
    },
    /// Public fingerprint slot byte ceiling was `0` or exceeded `MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH`.
    PublicFingerprintByteCeilingOutOfBounds {
        /// Rejected public product byte ceiling.
        actual_bytes: usize,
        /// Maximum permitted public fingerprint byte ceiling.
        max_bytes: usize,
    },
    /// Per-slot fingerprint or custody `KeyedDigest` was all zeros.
    ZeroSlotKeyedDigest,
    /// `InputFingerprintRecord` carried zero input fingerprint slots.
    EmptyFingerprintSlotList,
    /// Fingerprint slot count was zero (on declaration) or exceeded `MAX_INPUT_FINGERPRINT_SLOTS`.
    FingerprintSlotCountExceedsMaximum {
        /// Rejected fingerprint slot count.
        actual_count: usize,
        /// Maximum permitted fingerprint slot count.
        max_count: usize,
    },
    /// Adjacent slot or topological stage indices were duplicate or non-ascending.
    NonAscendingSlotIndex {
        /// Preceding slot or stage index.
        previous_slot_index: u16,
        /// Duplicate or lesser following index.
        offending_slot_index: u16,
    },
    /// Stage-payload mismatch witness candidate carried identical input fingerprints and deduplication identities.
    IdenticalKeyPayloadNotMismatched,
    /// Durable custody was requested for `SecretCustodyClass::MemoryOnly` secret material.
    MemoryOnlyCustodyForbidden {
        /// Closed secret material kind forbidden from persistent store custody.
        material_kind: SecretMaterialKind,
    },
    /// Secret or single-use byte length lay outside `[min_bytes, max_bytes]`.
    SingleUseByteLengthOutOfBounds {
        /// Minimum permitted byte length.
        min_bytes: usize,
        /// Maximum permitted byte length.
        max_bytes: usize,
        /// Actual rejected byte length.
        actual_bytes: usize,
    },
    /// Supplied `SingleUseCustodyValue::slot_form` disagreed with declared `slot_form`.
    CustodySlotFormMismatch {
        /// Expected custody slot form descriptor.
        expected_form: SingleUseCustodySlotForm,
        /// Actual custody slot form descriptor carried by the value.
        actual_form: SingleUseCustodySlotForm,
    },
    /// Secret-bearing custody slot was paired with plain `CanonicalPublicBytes`.
    SecretCustodyRequiresAtRestCiphertext,
    /// Non-secret public custody slot was paired with `AtRestEncryptedCiphertext`.
    PublicCustodyRejectsCiphertextEnvelope,
    /// Authenticated at-rest custody ciphertext length lay outside `[min_bytes, max_bytes]`.
    EncryptedCiphertextLengthOutOfBounds {
        /// Minimum permitted ciphertext byte length (`MIN_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES`).
        min_bytes: usize,
        /// Maximum permitted ciphertext byte length (`MAX_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES`).
        max_bytes: usize,
        /// Actual rejected ciphertext byte length.
        actual_bytes: usize,
    },
    /// `CAIP-2` chain namespace disagreed with `PrincipalIdFormDescriptor` width.
    Caip2PrincipalFormMismatch {
        /// Chain namespace (`Eip155` or `ChainPq`).
        namespace: Caip2ChainNamespace,
        /// Disallowed principal width for `namespace`.
        principal_form: PrincipalIdFormDescriptor,
    },
    /// Claim-voucher `verifier_key_id` was all zeros.
    ZeroVerifierKeyIdentifier,
    /// Key-rotation deduplication used a signature scheme lacking `ML-DSA-87` rotation authority.
    NonAuthoritativeRotationScheme {
        /// Rejected non-authoritative signature scheme.
        signer_scheme: SignatureSchemeId,
    },
    /// Key-rotation deduplication carried a replay-keying mode other than `RotationCounter`.
    InvalidReplayKeyingMode {
        /// Expected replay-keying mode (`RotationCounter`).
        expected_mode: ReplayKeyingModeIdentifier,
        /// Actual rejected replay-keying mode.
        actual_mode: ReplayKeyingModeIdentifier,
    },
    /// Key-rotation sequence counter was `0`.
    ZeroRotationCounter,
    /// Host resource deduplication label was empty, oversized, whitespace-padded, or contained control/NUL bytes.
    InvalidHostDeduplicationLabel,
    /// Single-use output slot declaration omitted `single_use_custody_form`.
    SingleUseOutputRequiresCustodyForm,
    /// Multi-use output slot declaration unexpectedly carried `single_use_custody_form`.
    MultiUseOutputRejectsSingleUseCustodyForm,
    /// Single-use output slot `OutputSlotCustodyMode::is_encrypted_at_rest` disagreed with `SingleUseCustodySlotForm::requires_at_rest_encryption`.
    OutputEncryptionModeMismatch,
    /// `IdempotencyOutcomeArmForm::OutputProducts` declared zero output slots.
    EmptyOutcomeOutputSlots,
    /// Output or custody slot count exceeded `max_count` (or was `0` on declaration).
    OutcomeOutputSlotCountExceedsMaximum {
        /// Rejected slot count.
        actual_count: usize,
        /// Maximum permitted slot count.
        max_count: usize,
    },
    /// `StageIdempotencyKey::scope_kind` is not admitted in `table_kind`.
    ScopeNotAdmittedByTable {
        /// Target durable table kind.
        table_kind: IdempotencyRecordTableKind,
        /// Rejected key execution scope kind.
        scope_kind: IdempotencyScopeKind,
    },
    /// Settlement or checkpoint timestamp causally preceded `issued_at_unix_millis`.
    SettlementPrecedesKeyIssue {
        /// Key issue timestamp in Unix milliseconds.
        issued_at_unix_millis: u64,
        /// Earlier rejected settlement or checkpoint timestamp in Unix milliseconds.
        settled_at_unix_millis: u64,
    },
    /// `IdempotencyOutcomeRecord` `output_slot_declarations` diverged from `SettlementOutcomePayload`.
    OutcomeSlotDeclarationMismatch,
    /// Compensable saga stage count was `0` (on declaration) or exceeded `MAX_SAGA_STAGE_PROGRESS_ENTRIES`.
    SagaStageCountExceedsMaximum {
        /// Rejected compensable stage count.
        actual_count: usize,
        /// Maximum permitted compensable stage count.
        max_count: usize,
    },
    /// Saga stage or derived child key `correlation_id` differed from the enclosing run or stage key.
    SagaCorrelationMismatch,
    /// Compensation or finalizer saga stage progress state lacked its derived child `StageIdempotencyKey`.
    MissingSagaTransitionChildKey,
    /// Unresolvable saga run or stage carried `SagaEscalationState::Clear`.
    UnresolvableSagaRequiresEscalation,
    /// Holder plan parameters or member declaration supplied an empty `BTreeSet` capability set.
    EmptyAdmittedSet,
    /// Admitted or supported `operation_kind` required a fixed table absent from the table set.
    OperationTableNotAdmitted {
        /// Operation whose fixed table is missing.
        operation_kind: IdempotencyStoreOperationKind,
        /// Required durable table absent from the table set.
        required_table: IdempotencyRecordTableKind,
    },
    /// Member declaration `max_scan_batch_records` was `0` or exceeded `MAX_SCAN_BATCH_RECORDS`.
    ScanBatchExceedsMaximum {
        /// Rejected scan batch record ceiling.
        actual_records: u16,
        /// Maximum permitted scan batch record ceiling.
        max_records: u16,
    },
    /// Member declaration disabled mandatory at-rest encryption for secret-bearing custody slots.
    AtRestSecretEncryptionMandatory,
}
