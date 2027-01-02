//! Reusable `test-support` builders for [`super`] owned types and parameter structs.

#![allow(clippy::expect_used)]

use crate::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigest, SecretWrapper, build_keyed_digest,
};

use super::interface::{
    CORRELATION_ID_BYTE_LENGTH, ChildIdempotencyKeyParams, CompositeInputFingerprintParams,
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParams, FencingToken, FencingTokenConstructorParams,
    INITIAL_FENCING_TOKEN_VALUE, IdempotencyScopeKind, InputFingerprint,
    InputFingerprintConstructorParams, ObservedServiceSettlement,
    ObservedServiceSettlementConstructorParams, ObservedSettlementFactKind,
    ObservedSettlementOutcome, ObservedSettlementOutcomeConstructorParams, OutputSlotCustodyMode,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, SecretInputFingerprintParams, SettledOutputSlot,
    SettledOutputSlotConstructorParams, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion, StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};

const DEFAULT_CORRELATION_ID_FILL_BYTE: u8 = 0x11;
const DEFAULT_STAGE_DIGEST_FILL_BYTE: u8 = 0x22;
const DEFAULT_ISSUED_AT_UNIX_MILLIS: u64 = 1_700_000_000_000;
const DEFAULT_CHILD_ISSUED_AT_UNIX_MILLIS: u64 = 1_700_000_000_500;
const DEFAULT_OBSERVED_AT_UNIX_MILLIS: u64 = 1_700_000_001_000;
const DEFAULT_SETTLED_AT_UNIX_MILLIS: u64 = 1_700_000_002_000;
const DEFAULT_CHILD_IDENTITY_LABEL: &[u8] = b"inner-family-call-slot-0";
const DEFAULT_FINGERPRINT_DIGEST_KEY: &[u8] = b"chaintorrent-test-fingerprint-key-01";
const DEFAULT_SECRET_FINGERPRINT_CUSTOMIZATION: &[u8] =
    b"chaintorrent.idempotency.secret_fingerprint.v1";
const DEFAULT_SECRET_FINGERPRINT_CONTEXT: &[u8] = b"default-stage-public-context";
const DEFAULT_COMPOSITE_CUSTOMIZATION: &[u8] = b"chaintorrent.idempotency.composite.v1";
const DEFAULT_COMPOSITE_PUBLIC_INPUT: &[u8] = b"default-composite-public-input";
const DEFAULT_COMPOSITE_SECRET_DIGESTS: &[KeyedDigest] = &[KeyedDigest {
    bytes: [0xA5_u8; KEYED_DIGEST_BYTE_LENGTH],
}];
const DEFAULT_OUTPUT_SLOT_BYTES: &[u8] = b"default-canonical-output-product";
const DEFAULT_OBSERVED_FACT_BYTES: &[u8] = b"default-observed-service-fact";

/// Optional field overrides for [`build_stage_idempotency_key_constructor_params`] and [`build_stage_idempotency_key`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct StageIdempotencyKeyConstructorParamsOverrides {
    /// Optional replacement [`IdempotencyScopeKind`].
    pub scope_kind: Option<IdempotencyScopeKind>,
    /// Optional replacement `32`-byte correlation identifier.
    pub correlation_id: Option<[u8; CORRELATION_ID_BYTE_LENGTH]>,
    /// Optional replacement `64`-byte stage or call identity digest.
    pub stage_identity_digest: Option<[u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]>,
    /// Optional replacement clock-issued Unix timestamp in milliseconds.
    pub issued_at_unix_millis: Option<u64>,
}

/// Builds a valid [`StageIdempotencyKeyConstructorParams`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_stage_idempotency_key_constructor_params(
    overrides: StageIdempotencyKeyConstructorParamsOverrides,
) -> StageIdempotencyKeyConstructorParams {
    StageIdempotencyKeyConstructorParams {
        scope_kind: overrides
            .scope_kind
            .unwrap_or(IdempotencyScopeKind::StageExecution),
        correlation_id: overrides
            .correlation_id
            .unwrap_or([DEFAULT_CORRELATION_ID_FILL_BYTE; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: overrides
            .stage_identity_digest
            .unwrap_or([DEFAULT_STAGE_DIGEST_FILL_BYTE; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        issued_at_unix_millis: overrides
            .issued_at_unix_millis
            .unwrap_or(DEFAULT_ISSUED_AT_UNIX_MILLIS),
    }
}

/// Builds a valid real [`StageIdempotencyKey`] instance from [`build_stage_idempotency_key_constructor_params`].
#[must_use]
pub fn build_stage_idempotency_key(
    overrides: StageIdempotencyKeyConstructorParamsOverrides,
) -> StageIdempotencyKey {
    StageIdempotencyKey::try_new(build_stage_idempotency_key_constructor_params(overrides)).expect(
        "built StageIdempotencyKeyConstructorParams satisfy non-zero identity and timestamp invariants",
    )
}

/// Optional field overrides for [`build_execution_stage_idempotency_key_constructor_params`] and [`build_execution_stage_idempotency_key`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExecutionStageIdempotencyKeyConstructorParamsOverrides {
    /// Optional replacement [`ExecutionIdempotencyScopeKind`].
    pub scope_kind: Option<ExecutionIdempotencyScopeKind>,
    /// Optional replacement `32`-byte correlation identifier.
    pub correlation_id: Option<[u8; CORRELATION_ID_BYTE_LENGTH]>,
    /// Optional replacement `64`-byte stage or call identity digest.
    pub stage_identity_digest: Option<[u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]>,
    /// Optional replacement clock-issued Unix timestamp in milliseconds.
    pub issued_at_unix_millis: Option<u64>,
}

/// Builds a valid [`ExecutionStageIdempotencyKeyConstructorParams`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_execution_stage_idempotency_key_constructor_params(
    overrides: ExecutionStageIdempotencyKeyConstructorParamsOverrides,
) -> ExecutionStageIdempotencyKeyConstructorParams {
    ExecutionStageIdempotencyKeyConstructorParams {
        scope_kind: overrides
            .scope_kind
            .unwrap_or(ExecutionIdempotencyScopeKind::StageExecution),
        correlation_id: overrides
            .correlation_id
            .unwrap_or([DEFAULT_CORRELATION_ID_FILL_BYTE; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: overrides
            .stage_identity_digest
            .unwrap_or([DEFAULT_STAGE_DIGEST_FILL_BYTE; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        issued_at_unix_millis: overrides
            .issued_at_unix_millis
            .unwrap_or(DEFAULT_ISSUED_AT_UNIX_MILLIS),
    }
}

/// Builds a valid real [`ExecutionStageIdempotencyKey`] instance from [`build_execution_stage_idempotency_key_constructor_params`].
#[must_use]
pub fn build_execution_stage_idempotency_key(
    overrides: ExecutionStageIdempotencyKeyConstructorParamsOverrides,
) -> ExecutionStageIdempotencyKey {
    ExecutionStageIdempotencyKey::try_new(build_execution_stage_idempotency_key_constructor_params(
        overrides,
    ))
    .expect(
        "built ExecutionStageIdempotencyKeyConstructorParams satisfy non-zero identity and timestamp invariants",
    )
}

/// Optional field overrides for [`build_child_idempotency_key_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChildIdempotencyKeyParamsOverrides<'a> {
    /// Optional replacement child [`IdempotencyScopeKind`].
    pub child_scope_kind: Option<IdempotencyScopeKind>,
    /// Optional replacement child identity label slice.
    pub child_identity_label: Option<&'a [u8]>,
    /// Optional replacement child clock-issued Unix timestamp in milliseconds.
    pub issued_at_unix_millis: Option<u64>,
}

/// Builds a valid [`ChildIdempotencyKeyParams`] instance compatible with [`build_stage_idempotency_key`] defaults.
#[must_use]
pub fn build_child_idempotency_key_params<'a>(
    overrides: ChildIdempotencyKeyParamsOverrides<'a>,
) -> ChildIdempotencyKeyParams<'a> {
    ChildIdempotencyKeyParams {
        child_scope_kind: overrides
            .child_scope_kind
            .unwrap_or(IdempotencyScopeKind::InnerFamilyCall),
        child_identity_label: overrides
            .child_identity_label
            .unwrap_or(DEFAULT_CHILD_IDENTITY_LABEL),
        issued_at_unix_millis: overrides
            .issued_at_unix_millis
            .unwrap_or(DEFAULT_CHILD_ISSUED_AT_UNIX_MILLIS),
    }
}

/// Optional field overrides for [`build_fencing_token_constructor_params`] and [`build_fencing_token`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FencingTokenConstructorParamsOverrides {
    /// Optional replacement nonzero fencing-token sequence.
    pub sequence: Option<u64>,
}

/// Builds a valid [`FencingTokenConstructorParams`] instance with documented nonzero defaults.
#[must_use]
pub fn build_fencing_token_constructor_params(
    overrides: FencingTokenConstructorParamsOverrides,
) -> FencingTokenConstructorParams {
    FencingTokenConstructorParams {
        sequence: overrides.sequence.unwrap_or(INITIAL_FENCING_TOKEN_VALUE),
    }
}

/// Builds a valid real [`FencingToken`] instance from [`build_fencing_token_constructor_params`].
#[must_use]
pub fn build_fencing_token(overrides: FencingTokenConstructorParamsOverrides) -> FencingToken {
    FencingToken::try_new(build_fencing_token_constructor_params(overrides))
        .expect("built FencingTokenConstructorParams satisfy nonzero sequence invariant")
}

/// Optional field overrides for [`build_input_fingerprint_constructor_params`] and [`build_input_fingerprint`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct InputFingerprintConstructorParamsOverrides {
    /// Optional replacement [`KeyedDigest`].
    pub digest: Option<KeyedDigest>,
}

/// Builds a valid [`InputFingerprintConstructorParams`] instance delegating default digest creation to [`build_keyed_digest`].
#[must_use]
pub fn build_input_fingerprint_constructor_params(
    overrides: InputFingerprintConstructorParamsOverrides,
) -> InputFingerprintConstructorParams {
    InputFingerprintConstructorParams {
        digest: overrides
            .digest
            .unwrap_or_else(|| build_keyed_digest(Default::default())),
    }
}

/// Builds a valid real [`InputFingerprint`] instance from [`build_input_fingerprint_constructor_params`].
#[must_use]
pub fn build_input_fingerprint(
    overrides: InputFingerprintConstructorParamsOverrides,
) -> InputFingerprint {
    InputFingerprint::try_new(build_input_fingerprint_constructor_params(overrides))
        .expect("built InputFingerprintConstructorParams carry a non-zero KeyedDigest")
}

/// Optional field overrides for [`build_secret_input_fingerprint_params`] (handed `secret` taken as leading parameter).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SecretInputFingerprintParamsOverrides<'a> {
    /// Optional replacement `KMAC256` digest key slice.
    pub digest_key: Option<&'a [u8]>,
    /// Optional replacement `KMAC256` customization domain tag slice.
    pub customization: Option<&'a [u8]>,
    /// Optional replacement public stage context slice.
    pub public_context: Option<&'a [u8]>,
}

/// Builds a valid [`SecretInputFingerprintParams`] borrowing the handed [`SecretWrapper`] with documented defaults.
#[must_use]
pub fn build_secret_input_fingerprint_params<'a>(
    secret: &'a SecretWrapper,
    overrides: SecretInputFingerprintParamsOverrides<'a>,
) -> SecretInputFingerprintParams<'a> {
    SecretInputFingerprintParams {
        secret,
        digest_key: overrides
            .digest_key
            .unwrap_or(DEFAULT_FINGERPRINT_DIGEST_KEY),
        customization: overrides
            .customization
            .unwrap_or(DEFAULT_SECRET_FINGERPRINT_CUSTOMIZATION),
        public_context: overrides
            .public_context
            .unwrap_or(DEFAULT_SECRET_FINGERPRINT_CONTEXT),
    }
}

/// Optional field overrides for [`build_composite_input_fingerprint_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CompositeInputFingerprintParamsOverrides<'a> {
    /// Optional replacement `KMAC256` digest key slice.
    pub digest_key: Option<&'a [u8]>,
    /// Optional replacement `KMAC256` customization domain tag slice.
    pub customization: Option<&'a [u8]>,
    /// Optional replacement public non-secret input byte slice.
    pub public_input_bytes: Option<&'a [u8]>,
    /// Optional replacement pre-computed secret [`KeyedDigest`] slice.
    pub secret_digests: Option<&'a [KeyedDigest]>,
}

/// Builds a valid [`CompositeInputFingerprintParams`] instance with documented non-empty defaults.
#[must_use]
pub fn build_composite_input_fingerprint_params<'a>(
    overrides: CompositeInputFingerprintParamsOverrides<'a>,
) -> CompositeInputFingerprintParams<'a> {
    CompositeInputFingerprintParams {
        digest_key: overrides
            .digest_key
            .unwrap_or(DEFAULT_FINGERPRINT_DIGEST_KEY),
        customization: overrides
            .customization
            .unwrap_or(DEFAULT_COMPOSITE_CUSTOMIZATION),
        public_input_bytes: overrides
            .public_input_bytes
            .unwrap_or(DEFAULT_COMPOSITE_PUBLIC_INPUT),
        secret_digests: overrides
            .secret_digests
            .unwrap_or(DEFAULT_COMPOSITE_SECRET_DIGESTS),
    }
}

/// Optional field overrides for [`build_settled_output_slot_constructor_params`] and [`build_settled_output_slot`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SettledOutputSlotConstructorParamsOverrides {
    /// Optional replacement zero-based canonical output slot index.
    pub slot_index: Option<u16>,
    /// Optional replacement [`OutputSlotCustodyMode`].
    pub custody_mode: Option<OutputSlotCustodyMode>,
    /// Optional replacement canonical product or ciphertext payload bytes.
    pub encoded_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`SettledOutputSlotConstructorParams`] instance with documented non-empty payload defaults.
#[must_use]
pub fn build_settled_output_slot_constructor_params(
    overrides: SettledOutputSlotConstructorParamsOverrides,
) -> SettledOutputSlotConstructorParams {
    SettledOutputSlotConstructorParams {
        slot_index: overrides.slot_index.unwrap_or(0_u16),
        custody_mode: overrides
            .custody_mode
            .unwrap_or(OutputSlotCustodyMode::PublicMultiUse),
        encoded_bytes: overrides
            .encoded_bytes
            .unwrap_or_else(|| DEFAULT_OUTPUT_SLOT_BYTES.to_vec()),
    }
}

/// Builds a valid real [`SettledOutputSlot`] instance from [`build_settled_output_slot_constructor_params`].
#[must_use]
pub fn build_settled_output_slot(
    overrides: SettledOutputSlotConstructorParamsOverrides,
) -> SettledOutputSlot {
    SettledOutputSlot::try_new(build_settled_output_slot_constructor_params(overrides)).expect(
        "built SettledOutputSlotConstructorParams satisfy non-empty bounded payload invariants",
    )
}

/// Optional field overrides for [`build_observed_service_settlement_constructor_params`] and [`build_observed_service_settlement`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObservedServiceSettlementConstructorParamsOverrides {
    /// Optional replacement [`ObservedSettlementFactKind`].
    pub fact_kind: Option<ObservedSettlementFactKind>,
    /// Optional replacement observation Unix timestamp in milliseconds.
    pub observed_at_unix_millis: Option<u64>,
    /// Optional replacement canonical service-fact byte vector.
    pub observed_fact_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`ObservedServiceSettlementConstructorParams`] instance with documented defaults.
#[must_use]
pub fn build_observed_service_settlement_constructor_params(
    overrides: ObservedServiceSettlementConstructorParamsOverrides,
) -> ObservedServiceSettlementConstructorParams {
    ObservedServiceSettlementConstructorParams {
        fact_kind: overrides
            .fact_kind
            .unwrap_or(ObservedSettlementFactKind::NoEffectObserved),
        observed_at_unix_millis: overrides
            .observed_at_unix_millis
            .unwrap_or(DEFAULT_OBSERVED_AT_UNIX_MILLIS),
        observed_fact_bytes: overrides
            .observed_fact_bytes
            .unwrap_or_else(|| DEFAULT_OBSERVED_FACT_BYTES.to_vec()),
    }
}

/// Builds a valid real [`ObservedServiceSettlement`] instance from [`build_observed_service_settlement_constructor_params`].
#[must_use]
pub fn build_observed_service_settlement(
    overrides: ObservedServiceSettlementConstructorParamsOverrides,
) -> ObservedServiceSettlement {
    ObservedServiceSettlement::try_new(build_observed_service_settlement_constructor_params(
        overrides,
    ))
    .expect(
        "built ObservedServiceSettlementConstructorParams satisfy timestamp and fact-length bounds",
    )
}

/// Optional field overrides for [`build_settlement_outcome_envelope_constructor_params`] and [`build_settlement_outcome_envelope`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SettlementOutcomeEnvelopeConstructorParamsOverrides {
    /// Optional replacement [`SettlementOutcomeRecordVersion`].
    pub record_version: Option<SettlementOutcomeRecordVersion>,
    /// Optional replacement authoritative [`FencingToken`].
    pub fencing_token: Option<FencingToken>,
    /// Optional replacement settlement Unix timestamp in milliseconds.
    pub settled_at_unix_millis: Option<u64>,
    /// Optional replacement [`SettlementOutcomePayload`].
    pub payload: Option<SettlementOutcomePayload>,
}

/// Builds a valid [`SettlementOutcomeEnvelopeConstructorParams`] instance with documented defaults.
#[must_use]
pub fn build_settlement_outcome_envelope_constructor_params(
    overrides: SettlementOutcomeEnvelopeConstructorParamsOverrides,
) -> SettlementOutcomeEnvelopeConstructorParams {
    SettlementOutcomeEnvelopeConstructorParams {
        record_version: overrides
            .record_version
            .unwrap_or(SettlementOutcomeRecordVersion::V1),
        fencing_token: overrides
            .fencing_token
            .unwrap_or_else(|| build_fencing_token(Default::default())),
        settled_at_unix_millis: overrides
            .settled_at_unix_millis
            .unwrap_or(DEFAULT_SETTLED_AT_UNIX_MILLIS),
        payload: overrides
            .payload
            .unwrap_or_else(|| SettlementOutcomePayload::OutputProducts {
                slots: vec![build_settled_output_slot(Default::default())],
            }),
    }
}

/// Builds a valid real [`SettlementOutcomeEnvelope`] instance from [`build_settlement_outcome_envelope_constructor_params`].
#[must_use]
pub fn build_settlement_outcome_envelope(
    overrides: SettlementOutcomeEnvelopeConstructorParamsOverrides,
) -> SettlementOutcomeEnvelope {
    SettlementOutcomeEnvelope::try_new(build_settlement_outcome_envelope_constructor_params(
        overrides,
    ))
    .expect("built SettlementOutcomeEnvelopeConstructorParams satisfy timestamp and canonical slot invariants")
}

/// Optional field overrides for [`build_observed_settlement_outcome_constructor_params`] and [`build_observed_settlement_outcome`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObservedSettlementOutcomeConstructorParamsOverrides {
    /// Optional replacement [`SettlementOutcomeRecordVersion`].
    pub record_version: Option<SettlementOutcomeRecordVersion>,
    /// Optional replacement authoritative [`FencingToken`].
    pub fencing_token: Option<FencingToken>,
    /// Optional replacement settlement Unix timestamp in milliseconds.
    pub settled_at_unix_millis: Option<u64>,
    /// Optional replacement [`ObservedServiceSettlement`].
    pub observation: Option<ObservedServiceSettlement>,
}

/// Builds a valid [`ObservedSettlementOutcomeConstructorParams`] instance with documented defaults.
#[must_use]
pub fn build_observed_settlement_outcome_constructor_params(
    overrides: ObservedSettlementOutcomeConstructorParamsOverrides,
) -> ObservedSettlementOutcomeConstructorParams {
    ObservedSettlementOutcomeConstructorParams {
        record_version: overrides
            .record_version
            .unwrap_or(SettlementOutcomeRecordVersion::V1),
        fencing_token: overrides
            .fencing_token
            .unwrap_or_else(|| build_fencing_token(Default::default())),
        settled_at_unix_millis: overrides
            .settled_at_unix_millis
            .unwrap_or(DEFAULT_SETTLED_AT_UNIX_MILLIS),
        observation: overrides
            .observation
            .unwrap_or_else(|| build_observed_service_settlement(Default::default())),
    }
}

/// Builds a valid real [`ObservedSettlementOutcome`] instance from [`build_observed_settlement_outcome_constructor_params`].
#[must_use]
pub fn build_observed_settlement_outcome(
    overrides: ObservedSettlementOutcomeConstructorParamsOverrides,
) -> ObservedSettlementOutcome {
    ObservedSettlementOutcome::try_new(build_observed_settlement_outcome_constructor_params(
        overrides,
    ))
    .expect(
        "built ObservedSettlementOutcomeConstructorParams satisfy timestamp and observation causality invariants",
    )
}
