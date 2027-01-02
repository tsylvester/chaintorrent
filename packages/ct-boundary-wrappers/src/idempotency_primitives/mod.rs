//! Stage idempotency key, monotonic fencing-token, input-fingerprint, and additive-versioned
//! data-only settlement outcome-record envelope primitives over [`crate::secret_wrapper`].
//!
//! This `L0` folder in `ct-boundary-wrappers` depends exclusively on [`crate::secret_wrapper`]
//! with zero process-boundary dependencies and owns the foundational lease-fenced saga and
//! stage-idempotency value primitives consumed across family call payloads, durable idempotency
//! and saga stores, and reconciliation entrypoints (`wasm32-unknown-unknown --no-default-features`
//! clean):
//! - Closed execution-scope identifier `IdempotencyScopeKind` (`Clone`, `Copy`, `Debug`,
//!   `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) enumerating `SagaRun`, `StageExecution`,
//!   `InnerFamilyCall`, `SagaCompensation`, and `SagaFinalizer`, with `IdempotencyScopeKind::ALL`,
//!   total snake-case canonical spelling `IdempotencyScopeKind::name`, distinct nonzero
//!   discriminant tag `IdempotencyScopeKind::tag` (`1_u8..=5_u8`), and boundary tag admission
//!   `IdempotencyScopeKind::from_tag(tag: u8) -> IdempotencyScopeKindReturn`.
//! - Deterministic run- and stage-scoped key `StageIdempotencyKey` (`Clone`, `Copy`, `Debug`,
//!   `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding private `scope_kind`, non-zero
//!   `32`-byte `correlation_id`, non-zero `64`-byte `stage_identity_digest`, and caller-supplied
//!   clock-issued timestamp `issued_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS` (`1`),
//!   constructed via `StageIdempotencyKey::try_new`, derived for inner calls, compensations, and
//!   finalizers via `StageIdempotencyKey::derive_child` under `CHILD_IDEMPOTENCY_CUSTOMIZATION`
//!   (`b"chaintorrent.idempotency.child.v1"`), or widened from
//!   `ExecutionStageIdempotencyKey::into_stage_idempotency_key`, and exposing consuming narrowing
//!   `StageIdempotencyKey::into_narrowing(self) -> StageIdempotencyKeyNarrowing`.
//! - Closed non-`SagaRun` execution-scope subset `ExecutionIdempotencyScopeKind`, narrowed
//!   execution key `ExecutionStageIdempotencyKey`, and closed consuming key-narrowing sum
//!   `StageIdempotencyKeyNarrowing` (`SagaRun` and `Execution`).
//! - Closed grant-ordering classification `FencingTokenComparison` (`Superseded`, `Current`,
//!   `AheadOfGrant`) and nonzero monotonic lease token `FencingToken` (`>= INITIAL_FENCING_TOKEN_VALUE`).
//! - Secret-safe payload digest wrapper `InputFingerprint` wrapping a non-zero `64`-byte
//!   `KeyedDigest` from [`crate::secret_wrapper`] without exposing or copying raw secret bytes,
//!   derived via `try_new`, `from_secret_wrapper`, or `from_components`, and verified via
//!   `verify_matches`.
//! - Additive-versioned, strictly data-only settlement outcome-record envelope primitives
//!   (`SettlementOutcomeRecordVersion`, `SettlementOutcomeKind`, `OutputSlotCustodyMode`,
//!   `ObservedSettlementFactKind`, `SettledOutputSlot`, `ObservedServiceSettlement`,
//!   `SettlementOutcomePayload`, `SettlementOutcomeEnvelope`, `ObservedSettlementOutcome`, and
//!   `SettlementOutcomeNarrowing`) carrying zero stored error objects, zero error strings, zero
//!   error codes, and zero raw secret bytes.
//! - Secret-free, uniquely owned typed validation error `IdempotencyPrimitiveError` (`Clone`,
//!   `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`).
//! - `#[cfg(any(test, feature = "test-support"))]` builders for every owned object and parameter
//!   struct.
//!
//! Requirements:
//! - `XA-03@v4`
//!
//! Branches (`IdempotencyScopeKind`, `ExecutionIdempotencyScopeKind`, `StageIdempotencyKeyNarrowing`,
//! `FencingTokenComparison`, `SettlementOutcomeRecordVersion`, `SettlementOutcomeKind`,
//! `OutputSlotCustodyMode`, and `ObservedSettlementFactKind` canonical `Ord` and `ALL` ordering):
//! - `BRANCH-CLOSED-SET-ORDER@v2`: Condition: `ALL` on `IdempotencyScopeKind`,
//!   `ExecutionIdempotencyScopeKind`, `FencingTokenComparison`, `SettlementOutcomeRecordVersion`,
//!   `SettlementOutcomeKind`, `OutputSlotCustodyMode`, and `ObservedSettlementFactKind`, plus
//!   `StageIdempotencyKeyNarrowing` (`SagaRun` and `Execution`) arms, are inspected across
//!   adjacent pairs and `BTreeSet` insertion. Decision: derived `Ord` ranks every unit closed-set
//!   variant in strictly ascending `ALL` order (matching ascending `tag` `1_u8..=N_u8` on tagged
//!   identifiers and widened `IdempotencyScopeKind` order on `ExecutionIdempotencyScopeKind`) and
//!   orders `StageIdempotencyKeyNarrowing::SagaRun` ahead of
//!   `StageIdempotencyKeyNarrowing::Execution` while ordering same-arm values by their inner key.
//!   Dependency: `Ord::cmp`, each tagged closed set's `tag`, and
//!   `ExecutionIdempotencyScopeKind::into_scope_kind`. Outcome: `ALL` and `BTreeSet` iteration
//!   orders match identically in strictly ascending order.
//!
//! Branches (`IdempotencyScopeKind::name`, `tag`, and `from_tag`):
//! - `BRANCH-SCOPE-KIND-SPELLING`: Condition: `self` is any closed `IdempotencyScopeKind` variant.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical snake-case
//!   `&'static str` spelling. Dependency: none. Outcome: returns the canonical `&'static str`.
//! - `BRANCH-SCOPE-KIND-TAG`: Condition: `self` is any closed `IdempotencyScopeKind` variant.
//!   Decision: exhaustive `match` maps `SagaRun..=SagaFinalizer` to `1_u8..=5_u8`. Dependency:
//!   none. Outcome: returns the variant's distinct nonzero `u8` framing tag.
//! - `BRANCH-SCOPE-KIND-FROM-TAG-VALID`: Condition: `tag` lies within `1_u8..=5_u8`. Decision:
//!   exhaustive `match` maps the nonzero framing tag to its unique `IdempotencyScopeKind` variant.
//!   Dependency: none. Outcome: returns `Ok(IdempotencyScopeKind)`.
//! - `BRANCH-SCOPE-KIND-FROM-TAG-UNKNOWN`: Condition: `tag == 0_u8` or `tag > 5_u8`. Decision:
//!   rejects unrecognized framing tag at the decode boundary. Dependency: none. Outcome: returns
//!   `Err(IdempotencyPrimitiveError::UnknownScopeKindTag { tag })`.
//!
//! Branches (`StageIdempotencyKey::try_new`, `derive_child`, and accessors):
//! - `BRANCH-KEY-TRY-NEW-ZERO-CORRELATION-ID`: Condition:
//!   `params.correlation_id == [0_u8; CORRELATION_ID_BYTE_LENGTH]`. Decision: rejects all-zero
//!   correlation identity bytes. Dependency: none. Outcome: returns
//!   `Err(IdempotencyPrimitiveError::ZeroCorrelationId)`.
//! - `BRANCH-KEY-TRY-NEW-ZERO-STAGE-DIGEST`: Condition: non-zero `correlation_id` and
//!   `params.stage_identity_digest == [0_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]`. Decision:
//!   rejects all-zero stage identity digest bytes. Dependency: none. Outcome: returns
//!   `Err(IdempotencyPrimitiveError::ZeroStageIdentityDigest)`.
//! - `BRANCH-KEY-TRY-NEW-ZERO-ISSUE-TIMESTAMP`: Condition: non-zero `correlation_id` and
//!   `stage_identity_digest`, and `params.issued_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS`.
//!   Decision: rejects zero issue timestamp. Dependency: none. Outcome: returns
//!   `Err(IdempotencyPrimitiveError::ZeroIssueTimestamp)`.
//! - `BRANCH-KEY-TRY-NEW-VALID`: Condition: non-zero `correlation_id` and `stage_identity_digest`,
//!   and `params.issued_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS`. Decision: admits fields into
//!   private storage. Dependency: none. Outcome: returns `Ok(StageIdempotencyKey)`.
//! - `BRANCH-KEY-DERIVE-CHILD-INVALID-SCOPE`: Condition:
//!   `params.child_scope_kind == IdempotencyScopeKind::SagaRun`. Decision: refuses `SagaRun` as a
//!   derived child scope kind. Dependency: none. Outcome: returns
//!   `Err(IdempotencyPrimitiveError::InvalidChildScopeKind { scope_kind: params.child_scope_kind })`.
//! - `BRANCH-KEY-DERIVE-CHILD-EMPTY-LABEL`: Condition: non-`SagaRun` child scope and
//!   `params.child_identity_label.is_empty()`. Decision: refuses empty label prior to sponge
//!   initialization. Dependency: none. Outcome: returns
//!   `Err(IdempotencyPrimitiveError::EmptyChildIdentityLabel)`.
//! - `BRANCH-KEY-DERIVE-CHILD-LABEL-EXCEEDS-MAXIMUM`: Condition: non-`SagaRun` child scope and
//!   `params.child_identity_label.len() > MAX_CHILD_IDENTITY_LABEL_BYTE_LENGTH`. Decision: refuses
//!   oversized label prior to sponge initialization. Dependency: none. Outcome: returns
//!   `Err(IdempotencyPrimitiveError::ChildIdentityLabelExceedsMaximum { .. })`.
//! - `BRANCH-KEY-DERIVE-CHILD-ZERO-TIMESTAMP`: Condition: valid child scope and label, and
//!   `params.issued_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS`. Decision: rejects zero child
//!   timestamp. Dependency: none. Outcome: returns
//!   `Err(IdempotencyPrimitiveError::ZeroIssueTimestamp)`.
//! - `BRANCH-KEY-DERIVE-CHILD-TIMESTAMP-PRECEDES-PARENT`: Condition: valid child scope, label, and
//!   nonzero timestamp, and `params.issued_at_unix_millis < self.issued_at_unix_millis()`.
//!   Decision: rejects child timestamp preceding parent timestamp. Dependency:
//!   `StageIdempotencyKey::issued_at_unix_millis`. Outcome: returns
//!   `Err(IdempotencyPrimitiveError::ChildTimestampPrecedesParent { .. })`.
//! - `BRANCH-KEY-DERIVE-CHILD-SUCCESS`: Condition: valid non-`SagaRun` child scope, bounded
//!   non-empty label, and `params.issued_at_unix_millis >= self.issued_at_unix_millis()`.
//!   Decision: derives `64`-byte child `stage_identity_digest` via `Kmac::v256` under
//!   `CHILD_IDEMPOTENCY_CUSTOMIZATION` and constructs child key via `StageIdempotencyKey::try_new`.
//!   Dependency: `IdempotencyScopeKind::tag`, `tiny_keccak::Kmac::v256`, `tiny_keccak::Hasher`,
//!   and `StageIdempotencyKey::try_new`. Outcome: returns `Ok(StageIdempotencyKey)`.
//! - `BRANCH-KEY-INSPECT-SCOPE-KIND`: Condition: `StageIdempotencyKey` borrowed by shared ref.
//!   Decision: reads `scope_kind` by copy. Dependency: none. Outcome: returns
//!   `IdempotencyScopeKind`.
//! - `BRANCH-KEY-INSPECT-CORRELATION-ID`: Condition: `StageIdempotencyKey` borrowed by shared ref.
//!   Decision: borrows private `32`-byte `correlation_id` in place. Dependency: none. Outcome:
//!   returns `&[u8; CORRELATION_ID_BYTE_LENGTH]`.
//! - `BRANCH-KEY-INSPECT-STAGE-DIGEST`: Condition: `StageIdempotencyKey` borrowed by shared ref.
//!   Decision: borrows private `64`-byte `stage_identity_digest` in place. Dependency: none.
//!   Outcome: returns `&[u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]`.
//! - `BRANCH-KEY-INSPECT-ISSUED-AT`: Condition: `StageIdempotencyKey` borrowed by shared ref.
//!   Decision: reads `issued_at_unix_millis` by copy. Dependency: none. Outcome: returns `u64`.
//!
//! Branches (`ExecutionIdempotencyScopeKind`, `ExecutionStageIdempotencyKey`, and `into_narrowing`):
//! - `BRANCH-EXECUTION-SCOPE-KIND-SPELLING-AND-WIDENING`: Condition: `self` is any closed
//!   `ExecutionIdempotencyScopeKind` variant. Decision: exhaustive `match` maps `name(self)` to
//!   canonical snake-case `&'static str` and `into_scope_kind(self)` to its matching non-`SagaRun`
//!   `IdempotencyScopeKind`. Dependency: none. Outcome: returns canonical spelling or widened
//!   `IdempotencyScopeKind`.
//! - `BRANCH-EXECUTION-KEY-TRY-NEW-AND-WIDENING`: Condition:
//!   `ExecutionStageIdempotencyKey::try_new(params)` evaluated across zero or non-zero identities
//!   and timestamps, or inspected and widened via `into_stage_idempotency_key(self)`. Decision:
//!   refuses zero correlation ID, zero stage digest, or zero timestamp; otherwise seals fields,
//!   exposes accessors, and widens infallibly to `StageIdempotencyKey`. Dependency:
//!   `ExecutionIdempotencyScopeKind::into_scope_kind`. Outcome: returns
//!   `Err(IdempotencyPrimitiveError)` or `Ok(ExecutionStageIdempotencyKey)` and widened key.
//! - `BRANCH-KEY-NARROW-SAGA-RUN`: Condition: `self.scope_kind == IdempotencyScopeKind::SagaRun`.
//!   Decision: exhaustive consuming `match` returns `self` unchanged. Dependency: none. Outcome:
//!   returns `StageIdempotencyKeyNarrowing::SagaRun(self)`.
//! - `BRANCH-KEY-NARROW-EXECUTION`: Condition: `self.scope_kind` is a non-`SagaRun` variant.
//!   Decision: exhaustive consuming `match` maps to `ExecutionStageIdempotencyKey` without
//!   re-validation. Dependency: none. Outcome: returns
//!   `StageIdempotencyKeyNarrowing::Execution(ExecutionStageIdempotencyKey)`.
//!
//! Branches (`FencingTokenComparison` and `FencingToken`):
//! - `BRANCH-FENCING-COMPARISON-SPELLING`: Condition: `self` is any closed
//!   `FencingTokenComparison` variant. Decision: exhaustive `match` maps to canonical snake-case
//!   `&'static str`. Dependency: none. Outcome: returns canonical `&'static str`.
//! - `BRANCH-FENCING-COMPARISON-TAG`: Condition: `self` is any closed `FencingTokenComparison`
//!   variant. Decision: exhaustive `match` maps to `1_u8..=3_u8`. Dependency: none. Outcome:
//!   returns nonzero `u8` tag.
//! - `BRANCH-FENCING-TOKEN-INITIAL`: Condition: invoked for a fresh lease grant. Decision:
//!   constructs `FencingToken` at `INITIAL_FENCING_TOKEN_VALUE` (`1_u64`). Dependency: none.
//!   Outcome: returns `FencingToken` with `sequence == 1_u64`.
//! - `BRANCH-FENCING-TOKEN-TRY-NEW-ZERO`: Condition:
//!   `params.sequence < INITIAL_FENCING_TOKEN_VALUE`. Decision: rejects zero sequence. Dependency:
//!   none. Outcome: returns `Err(IdempotencyPrimitiveError::ZeroFencingToken)`.
//! - `BRANCH-FENCING-TOKEN-TRY-NEW-VALID`: Condition:
//!   `params.sequence >= INITIAL_FENCING_TOKEN_VALUE`. Decision: admits nonzero `sequence`.
//!   Dependency: none. Outcome: returns `Ok(FencingToken)`.
//! - `BRANCH-FENCING-TOKEN-SEQUENCE`: Condition: `FencingToken` passed by value. Decision: reads
//!   private nonzero `sequence`. Dependency: none. Outcome: returns `u64`.
//! - `BRANCH-FENCING-TOKEN-ADVANCE-OVERFLOW`: Condition: `self.sequence == u64::MAX`. Decision:
//!   `u64::checked_add(1)` refuses wrap-around. Dependency: `u64::checked_add`. Outcome: returns
//!   `Err(IdempotencyPrimitiveError::FencingTokenOverflow)`.
//! - `BRANCH-FENCING-TOKEN-ADVANCE-SUCCESS`: Condition: `self.sequence < u64::MAX`. Decision:
//!   `u64::checked_add(1)` computes strictly greater successor sequence. Dependency:
//!   `u64::checked_add`. Outcome: returns `Ok(FencingToken)`.
//! - `BRANCH-FENCING-TOKEN-COMPARE-SUPERSEDED`: Condition: `self.sequence < current_grant.sequence`.
//!   Decision: classifies `self` as superseded. Dependency: `Ord::cmp`. Outcome: returns
//!   `FencingTokenComparison::Superseded`.
//! - `BRANCH-FENCING-TOKEN-COMPARE-CURRENT`: Condition: `self.sequence == current_grant.sequence`.
//!   Decision: classifies `self` as active current grant. Dependency: `Ord::cmp`. Outcome: returns
//!   `FencingTokenComparison::Current`.
//! - `BRANCH-FENCING-TOKEN-COMPARE-AHEAD`: Condition: `self.sequence > current_grant.sequence`.
//!   Decision: classifies `self` as ahead of highest issued grant. Dependency: `Ord::cmp`.
//!   Outcome: returns `FencingTokenComparison::AheadOfGrant`.
//! - `BRANCH-FENCING-TOKEN-IS-SUPERSEDED-TRUE`: Condition: `self.sequence < current_grant.sequence`.
//!   Decision: `compare_to_grant` equals `Superseded`. Dependency:
//!   `FencingToken::compare_to_grant`. Outcome: returns `true`.
//! - `BRANCH-FENCING-TOKEN-IS-SUPERSEDED-FALSE`: Condition:
//!   `self.sequence >= current_grant.sequence`. Decision: `compare_to_grant` does not equal
//!   `Superseded`. Dependency: `FencingToken::compare_to_grant`. Outcome: returns `false`.
//! - `BRANCH-FENCING-TOKEN-VERIFY-SUPERSEDED`: Condition: `compare_to_grant` equals `Superseded`.
//!   Decision: rejects superseded lease holder. Dependency: `FencingToken::compare_to_grant`.
//!   Outcome: returns `Err(IdempotencyPrimitiveError::SupersededFencingToken { .. })`.
//! - `BRANCH-FENCING-TOKEN-VERIFY-UNISSUED`: Condition: `compare_to_grant` equals `AheadOfGrant`.
//!   Decision: rejects unissued ahead-of-grant token. Dependency:
//!   `FencingToken::compare_to_grant`. Outcome: returns
//!   `Err(IdempotencyPrimitiveError::UnissuedFencingToken { .. })`.
//! - `BRANCH-FENCING-TOKEN-VERIFY-ACTIVE`: Condition: `compare_to_grant` equals `Current`.
//!   Decision: confirms active lease write authority. Dependency:
//!   `FencingToken::compare_to_grant`. Outcome: returns `Ok(self)`.
//! - `BRANCH-FENCING-TOKEN-DISPLAY`: Condition: `FencingToken` formatted via `Display`. Decision:
//!   formats `FencingToken(<sequence>)`. Dependency: `FencingToken::sequence` and
//!   `std::fmt::Formatter::write_fmt`. Outcome: returns `std::fmt::Result`.
//!
//! Branches (`InputFingerprint`):
//! - `BRANCH-FINGERPRINT-TRY-NEW-ZERO-DIGEST`: Condition:
//!   `params.digest.bytes == [0_u8; KEYED_DIGEST_BYTE_LENGTH]`. Decision: rejects all-zero digest.
//!   Dependency: none. Outcome: returns
//!   `Err(IdempotencyPrimitiveError::ZeroInputFingerprintDigest)`.
//! - `BRANCH-FINGERPRINT-TRY-NEW-VALID`: Condition: non-zero `params.digest.bytes`. Decision:
//!   wraps `KeyedDigest` in `InputFingerprint`. Dependency: none. Outcome: returns
//!   `Ok(InputFingerprint)`.
//! - `BRANCH-FINGERPRINT-FROM-SECRET-DIGEST-ERROR`: Condition:
//!   `params.secret.keyed_digest(..)` returns `Err(error)`. Decision: propagates
//!   `SecretWrapperError` unchanged inside `IdempotencyPrimitiveError::SecretWrapper`. Dependency:
//!   `SecretWrapper::keyed_digest`. Outcome: returns
//!   `Err(IdempotencyPrimitiveError::SecretWrapper(error))`.
//! - `BRANCH-FINGERPRINT-FROM-SECRET-SUCCESS`: Condition: `params.secret.keyed_digest(..)` returns
//!   `Ok(digest)`. Decision: validates non-zero digest via `InputFingerprint::try_new` without
//!   exposing raw secret bytes. Dependency: `SecretWrapper::keyed_digest` and
//!   `InputFingerprint::try_new`. Outcome: returns `Ok(InputFingerprint)`.
//! - `BRANCH-FINGERPRINT-COMPONENTS-EMPTY-KEY`: Condition: `params.digest_key.is_empty()`.
//!   Decision: refuses empty digest key. Dependency: none. Outcome: returns
//!   `Err(IdempotencyPrimitiveError::EmptyFingerprintDigestKey)`.
//! - `BRANCH-FINGERPRINT-COMPONENTS-KEY-EXCEEDS-MAXIMUM`: Condition:
//!   `params.digest_key.len() > MAX_DIGEST_KEY_BYTE_LENGTH`. Decision: refuses oversized digest
//!   key. Dependency: none. Outcome: returns
//!   `Err(IdempotencyPrimitiveError::FingerprintDigestKeyExceedsMaximum { .. })`.
//! - `BRANCH-FINGERPRINT-COMPONENTS-EMPTY-CUSTOMIZATION`: Condition: valid key and
//!   `params.customization.is_empty()`. Decision: refuses empty customization tag. Dependency:
//!   none. Outcome: returns `Err(IdempotencyPrimitiveError::EmptyFingerprintCustomization)`.
//! - `BRANCH-FINGERPRINT-COMPONENTS-CUSTOMIZATION-EXCEEDS-MAXIMUM`: Condition: valid key and
//!   `params.customization.len() > MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH`. Decision: refuses
//!   oversized customization tag. Dependency: none. Outcome: returns
//!   `Err(IdempotencyPrimitiveError::FingerprintCustomizationExceedsMaximum { .. })`.
//! - `BRANCH-FINGERPRINT-COMPONENTS-EMPTY-INPUT`: Condition: valid key and customization, and both
//!   `public_input_bytes` and `secret_digests` are empty. Decision: refuses vacuous composite
//!   input. Dependency: none. Outcome: returns
//!   `Err(IdempotencyPrimitiveError::EmptyFingerprintInput)`.
//! - `BRANCH-FINGERPRINT-COMPONENTS-PUBLIC-INPUT-EXCEEDS-MAXIMUM`: Condition: valid key and
//!   customization, and `params.public_input_bytes.len() > MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH`.
//!   Decision: refuses oversized public input slice. Dependency: none. Outcome: returns
//!   `Err(IdempotencyPrimitiveError::FingerprintPublicInputExceedsMaximum { .. })`.
//! - `BRANCH-FINGERPRINT-COMPONENTS-SECRET-COUNT-EXCEEDS-MAXIMUM`: Condition: valid key,
//!   customization, and public input length, and
//!   `params.secret_digests.len() > MAX_FINGERPRINT_SECRET_DIGEST_COUNT`. Decision: refuses
//!   oversized secret digest slice. Dependency: none. Outcome: returns
//!   `Err(IdempotencyPrimitiveError::FingerprintSecretDigestCountExceedsMaximum { .. })`.
//! - `BRANCH-FINGERPRINT-COMPONENTS-SUCCESS`: Condition: valid key, customization, bounded public
//!   bytes, bounded secret digests, and non-empty composite input. Decision: derives `64`-byte
//!   `KMAC256` `KeyedDigest` across length-framed public bytes and ordered secret digests and
//!   wraps via `InputFingerprint::try_new`. Dependency: `tiny_keccak::Kmac::v256`,
//!   `tiny_keccak::Hasher`, and `InputFingerprint::try_new`. Outcome: returns
//!   `Ok(InputFingerprint)`.
//! - `BRANCH-FINGERPRINT-INSPECT-KEYED-DIGEST`: Condition: `InputFingerprint` borrowed by shared
//!   ref. Decision: copies wrapped `KeyedDigest`. Dependency: none. Outcome: returns
//!   `KeyedDigest`.
//! - `BRANCH-FINGERPRINT-AS-BYTES`: Condition: `InputFingerprint` borrowed by shared ref.
//!   Decision: borrows wrapped `64`-byte digest array in place. Dependency: none. Outcome: returns
//!   `&[u8; KEYED_DIGEST_BYTE_LENGTH]`.
//! - `BRANCH-FINGERPRINT-VERIFY-MATCH`: Condition: `self == candidate`. Decision: confirms
//!   fingerprint match. Dependency: `PartialEq::eq`. Outcome: returns `Ok(*self)`.
//! - `BRANCH-FINGERPRINT-VERIFY-MISMATCH`: Condition: `self != candidate`. Decision: detects
//!   divergent payload digest reuse. Dependency: `PartialEq::eq`. Outcome: returns
//!   `Err(IdempotencyPrimitiveError::InputFingerprintMismatch)`.
//!
//! Branches (settlement outcome-record identifiers, records, envelopes, and narrowing):
//! - `BRANCH-OUTCOME-VERSION-SPELLING`: Condition: `self` is `SettlementOutcomeRecordVersion::V1`.
//!   Decision: maps `V1` to `"v1"`. Dependency: none. Outcome: returns `"v1"`.
//! - `BRANCH-OUTCOME-VERSION-TAG`: Condition: `self` is `SettlementOutcomeRecordVersion::V1`.
//!   Decision: maps `V1` to `1_u8`. Dependency: none. Outcome: returns `1_u8`.
//! - `BRANCH-OUTCOME-VERSION-FROM-TAG-VALID`: Condition: `tag == 1_u8`. Decision: admits retained
//!   version tag into `SettlementOutcomeRecordVersion::V1`. Dependency: none. Outcome: returns
//!   `Ok(SettlementOutcomeRecordVersion::V1)`.
//! - `BRANCH-OUTCOME-VERSION-FROM-TAG-UNKNOWN`: Condition: `tag == 0_u8` or `tag > 1_u8`.
//!   Decision: refuses unrecognized record-version tag fail-closed. Dependency: none. Outcome:
//!   returns `Err(IdempotencyPrimitiveError::UnknownSettlementOutcomeRecordVersionTag { tag })`.
//! - `BRANCH-OUTCOME-KIND-SPELLING`: Condition: `self` is any `SettlementOutcomeKind` variant.
//!   Decision: maps to canonical snake-case `&'static str`. Dependency: none. Outcome: returns
//!   canonical `&'static str`.
//! - `BRANCH-OUTCOME-KIND-TAG`: Condition: `self` is any `SettlementOutcomeKind` variant.
//!   Decision: maps to `1_u8` or `2_u8`. Dependency: none. Outcome: returns nonzero `u8` tag.
//! - `BRANCH-OUTCOME-KIND-FROM-TAG-VALID`: Condition: `tag` in `1_u8..=2_u8`. Decision: admits
//!   framing tag into `SettlementOutcomeKind`. Dependency: none. Outcome: returns
//!   `Ok(SettlementOutcomeKind)`.
//! - `BRANCH-OUTCOME-KIND-FROM-TAG-UNKNOWN`: Condition: `tag == 0_u8` or `tag > 2_u8`. Decision:
//!   refuses unknown tag. Dependency: none. Outcome: returns
//!   `Err(IdempotencyPrimitiveError::UnknownSettlementOutcomeKindTag { tag })`.
//! - `BRANCH-CUSTODY-MODE-SPELLING`: Condition: `self` is any `OutputSlotCustodyMode` variant.
//!   Decision: maps to canonical snake-case `&'static str`. Dependency: none. Outcome: returns
//!   canonical `&'static str`.
//! - `BRANCH-CUSTODY-MODE-TAG`: Condition: `self` is any `OutputSlotCustodyMode` variant.
//!   Decision: maps to `1_u8..=4_u8`. Dependency: none. Outcome: returns nonzero `u8` tag.
//! - `BRANCH-CUSTODY-MODE-FROM-TAG-VALID`: Condition: `tag` in `1_u8..=4_u8`. Decision: admits
//!   framing tag into `OutputSlotCustodyMode`. Dependency: none. Outcome: returns
//!   `Ok(OutputSlotCustodyMode)`.
//! - `BRANCH-CUSTODY-MODE-FROM-TAG-UNKNOWN`: Condition: `tag == 0_u8` or `tag > 4_u8`. Decision:
//!   refuses unknown tag. Dependency: none. Outcome: returns
//!   `Err(IdempotencyPrimitiveError::UnknownOutputSlotCustodyModeTag { tag })`.
//! - `BRANCH-CUSTODY-MODE-SINGLE-USE-TRUE`: Condition: `self` is `PublicSingleUseClaimOnce` or
//!   `EncryptedSingleUseClaimOnce`. Decision: classifies claim-once slot. Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-CUSTODY-MODE-SINGLE-USE-FALSE`: Condition: `self` is `PublicMultiUse` or
//!   `EncryptedMultiUse`. Decision: classifies multi-use slot. Dependency: none. Outcome: returns
//!   `false`.
//! - `BRANCH-CUSTODY-MODE-ENCRYPTED-TRUE`: Condition: `self` is `EncryptedMultiUse` or
//!   `EncryptedSingleUseClaimOnce`. Decision: classifies ciphertext-at-rest slot. Dependency:
//!   none. Outcome: returns `true`.
//! - `BRANCH-CUSTODY-MODE-ENCRYPTED-FALSE`: Condition: `self` is `PublicMultiUse` or
//!   `PublicSingleUseClaimOnce`. Decision: classifies plain public slot. Dependency: none.
//!   Outcome: returns `false`.
//! - `BRANCH-OBSERVED-FACT-KIND-SPELLING`: Condition: `self` is any `ObservedSettlementFactKind`
//!   variant. Decision: maps to canonical snake-case `&'static str`. Dependency: none. Outcome:
//!   returns canonical `&'static str`.
//! - `BRANCH-OBSERVED-FACT-KIND-TAG`: Condition: `self` is any `ObservedSettlementFactKind`
//!   variant. Decision: maps to `1_u8..=4_u8`. Dependency: none. Outcome: returns nonzero `u8` tag.
//! - `BRANCH-OBSERVED-FACT-KIND-FROM-TAG-VALID`: Condition: `tag` in `1_u8..=4_u8`. Decision:
//!   admits framing tag into `ObservedSettlementFactKind`. Dependency: none. Outcome: returns
//!   `Ok(ObservedSettlementFactKind)`.
//! - `BRANCH-OBSERVED-FACT-KIND-FROM-TAG-UNKNOWN`: Condition: `tag == 0_u8` or `tag > 4_u8`.
//!   Decision: refuses unknown tag. Dependency: none. Outcome: returns
//!   `Err(IdempotencyPrimitiveError::UnknownObservedSettlementFactKindTag { tag })`.
//! - `BRANCH-OUTPUT-SLOT-TRY-NEW-EMPTY`: Condition: `params.encoded_bytes.is_empty()`. Decision:
//!   rejects empty payload. Dependency: none. Outcome: returns
//!   `Err(IdempotencyPrimitiveError::EmptyOutcomePayload)`.
//! - `BRANCH-OUTPUT-SLOT-TRY-NEW-EXCEEDS-MAXIMUM`: Condition:
//!   `params.encoded_bytes.len() > MAX_OUTCOME_PAYLOAD_BYTE_LENGTH`. Decision: rejects oversized
//!   payload. Dependency: none. Outcome: returns
//!   `Err(IdempotencyPrimitiveError::OutcomePayloadExceedsMaximum { .. })`.
//! - `BRANCH-OUTPUT-SLOT-TRY-NEW-VALID`: Condition: `params.encoded_bytes.len()` in
//!   `1..=MAX_OUTCOME_PAYLOAD_BYTE_LENGTH`. Decision: moves payload into `SettledOutputSlot`.
//!   Dependency: none. Outcome: returns `Ok(SettledOutputSlot)`.
//! - `BRANCH-OUTPUT-SLOT-INSPECT-INDEX`: Condition: `SettledOutputSlot` borrowed by shared ref.
//!   Decision: reads `slot_index` by copy. Dependency: none. Outcome: returns `u16`.
//! - `BRANCH-OUTPUT-SLOT-INSPECT-CUSTODY-MODE`: Condition: `SettledOutputSlot` borrowed by shared
//!   ref. Decision: reads `custody_mode` by copy. Dependency: none. Outcome: returns
//!   `OutputSlotCustodyMode`.
//! - `BRANCH-OUTPUT-SLOT-INSPECT-BYTES`: Condition: `SettledOutputSlot` borrowed by shared ref.
//!   Decision: borrows private `encoded_bytes` slice in place. Dependency: none. Outcome: returns
//!   `&[u8]`.
//! - `BRANCH-OBSERVED-SETTLEMENT-TRY-NEW-ZERO-TIMESTAMP`: Condition:
//!   `params.observed_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS`. Decision: rejects zero
//!   observation timestamp. Dependency: none. Outcome: returns
//!   `Err(IdempotencyPrimitiveError::ZeroObservationTimestamp)`.
//! - `BRANCH-OBSERVED-SETTLEMENT-TRY-NEW-EXCEEDS-MAXIMUM`: Condition: nonzero timestamp and
//!   `params.observed_fact_bytes.len() > MAX_OBSERVED_FACT_BYTE_LENGTH`. Decision: rejects
//!   oversized service-fact bytes. Dependency: none. Outcome: returns
//!   `Err(IdempotencyPrimitiveError::ObservedFactExceedsMaximum { .. })`.
//! - `BRANCH-OBSERVED-SETTLEMENT-TRY-NEW-VALID`: Condition: nonzero timestamp and bounded
//!   `observed_fact_bytes`. Decision: moves fields into `ObservedServiceSettlement`. Dependency:
//!   none. Outcome: returns `Ok(ObservedServiceSettlement)`.
//! - `BRANCH-OBSERVED-SETTLEMENT-INSPECT-FACT-KIND`: Condition: `ObservedServiceSettlement`
//!   borrowed by shared ref. Decision: reads `fact_kind` by copy. Dependency: none. Outcome:
//!   returns `ObservedSettlementFactKind`.
//! - `BRANCH-OBSERVED-SETTLEMENT-INSPECT-TIMESTAMP`: Condition: `ObservedServiceSettlement`
//!   borrowed by shared ref. Decision: reads `observed_at_unix_millis` by copy. Dependency: none.
//!   Outcome: returns `u64`.
//! - `BRANCH-OBSERVED-SETTLEMENT-INSPECT-BYTES`: Condition: `ObservedServiceSettlement` borrowed
//!   by shared ref. Decision: borrows private `observed_fact_bytes` slice in place. Dependency:
//!   none. Outcome: returns `&[u8]`.
//! - `BRANCH-ENVELOPE-TRY-NEW-ZERO-TIMESTAMP`: Condition:
//!   `params.settled_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS`. Decision: rejects zero
//!   settlement timestamp. Dependency: none. Outcome: returns
//!   `Err(IdempotencyPrimitiveError::ZeroSettlementTimestamp)`.
//! - `BRANCH-ENVELOPE-TRY-NEW-EMPTY-SLOTS`: Condition: nonzero settlement timestamp and empty
//!   `OutputProducts` slots. Decision: rejects empty output slot list. Dependency: none. Outcome:
//!   returns `Err(IdempotencyPrimitiveError::EmptyOutputSlotList)`.
//! - `BRANCH-ENVELOPE-TRY-NEW-SLOTS-EXCEED-MAXIMUM`: Condition: nonzero settlement timestamp and
//!   `slots.len() > MAX_SETTLED_OUTPUT_SLOTS`. Decision: rejects oversized slot list. Dependency:
//!   none. Outcome: returns `Err(IdempotencyPrimitiveError::OutputSlotCountExceedsMaximum { .. })`.
//! - `BRANCH-ENVELOPE-TRY-NEW-NON-ASCENDING-SLOTS`: Condition: nonzero settlement timestamp,
//!   bounded non-empty `slots`, and any adjacent pair has
//!   `previous.slot_index() >= current.slot_index()`. Decision: rejects duplicate or descending
//!   slot indices. Dependency: `SettledOutputSlot::slot_index`. Outcome: returns
//!   `Err(IdempotencyPrimitiveError::NonAscendingOutputSlotOrder { .. })`.
//! - `BRANCH-ENVELOPE-TRY-NEW-OUTPUT-PRODUCTS-VALID@v2`: Condition: nonzero settlement timestamp
//!   and bounded non-empty strictly ascending `OutputProducts` slots. Decision: admits envelope
//!   fields into `SettlementOutcomeEnvelope`. Dependency: `SettledOutputSlot::slot_index`.
//!   Outcome: returns `Ok(SettlementOutcomeEnvelope)`.
//! - `BRANCH-ENVELOPE-TRY-NEW-PRECEDES-OBSERVATION`: Condition: nonzero settlement timestamp,
//!   `ObservedSettlement(observed)` payload, and
//!   `params.settled_at_unix_millis < observed.observed_at_unix_millis()`. Decision: rejects
//!   settlement timestamp preceding observation. Dependency:
//!   `ObservedServiceSettlement::observed_at_unix_millis`. Outcome: returns
//!   `Err(IdempotencyPrimitiveError::SettlementTimestampPrecedesObservation { .. })`.
//! - `BRANCH-ENVELOPE-TRY-NEW-OBSERVED-SETTLEMENT-VALID@v2`: Condition: nonzero settlement
//!   timestamp, `ObservedSettlement(observed)` payload, and
//!   `params.settled_at_unix_millis >= observed.observed_at_unix_millis()`. Decision: admits
//!   envelope fields into `SettlementOutcomeEnvelope`. Dependency:
//!   `ObservedServiceSettlement::observed_at_unix_millis`. Outcome: returns
//!   `Ok(SettlementOutcomeEnvelope)`.
//! - `BRANCH-ENVELOPE-INSPECT-RECORD-VERSION`: Condition: `SettlementOutcomeEnvelope` borrowed by
//!   shared ref. Decision: reads `record_version` by copy. Dependency: none. Outcome: returns
//!   `SettlementOutcomeRecordVersion`.
//! - `BRANCH-ENVELOPE-KIND-OUTPUT-PRODUCTS`: Condition: `self.payload` is `OutputProducts`.
//!   Decision: classifies arm as `SettlementOutcomeKind::OutputProducts`. Dependency: none.
//!   Outcome: returns `SettlementOutcomeKind::OutputProducts`.
//! - `BRANCH-ENVELOPE-KIND-OBSERVED-SETTLEMENT`: Condition: `self.payload` is `ObservedSettlement`.
//!   Decision: classifies arm as `SettlementOutcomeKind::ObservedServiceSettlement`. Dependency:
//!   none. Outcome: returns `SettlementOutcomeKind::ObservedServiceSettlement`.
//! - `BRANCH-ENVELOPE-INSPECT-FENCING-TOKEN`: Condition: `SettlementOutcomeEnvelope` borrowed by
//!   shared ref. Decision: reads `fencing_token` by copy. Dependency: none. Outcome: returns
//!   `FencingToken`.
//! - `BRANCH-ENVELOPE-INSPECT-SETTLED-AT`: Condition: `SettlementOutcomeEnvelope` borrowed by
//!   shared ref. Decision: reads `settled_at_unix_millis` by copy. Dependency: none. Outcome:
//!   returns `u64`.
//! - `BRANCH-ENVELOPE-INSPECT-PAYLOAD`: Condition: `SettlementOutcomeEnvelope` borrowed by shared
//!   ref. Decision: borrows private `payload` in place. Dependency: none. Outcome: returns
//!   `&SettlementOutcomePayload`.
//! - `BRANCH-OBSERVED-OUTCOME-TRY-NEW-ZERO-TIMESTAMP`: Condition:
//!   `params.settled_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS`. Decision: rejects zero
//!   settlement timestamp. Dependency: none. Outcome: returns
//!   `Err(IdempotencyPrimitiveError::ZeroSettlementTimestamp)`.
//! - `BRANCH-OBSERVED-OUTCOME-TRY-NEW-PRECEDES-OBSERVATION`: Condition: nonzero settlement
//!   timestamp and `params.settled_at_unix_millis < params.observation.observed_at_unix_millis()`.
//!   Decision: rejects settlement timestamp preceding observation. Dependency:
//!   `ObservedServiceSettlement::observed_at_unix_millis`. Outcome: returns
//!   `Err(IdempotencyPrimitiveError::SettlementTimestampPrecedesObservation { .. })`.
//! - `BRANCH-OBSERVED-OUTCOME-TRY-NEW-VALID`: Condition: nonzero settlement timestamp at or after
//!   observation timestamp. Decision: moves fields into `ObservedSettlementOutcome` and exposes
//!   `record_version`, `fencing_token`, `settled_at_unix_millis`, and `observation`. Dependency:
//!   none. Outcome: returns `Ok(ObservedSettlementOutcome)`.
//! - `BRANCH-ENVELOPE-NARROW-OUTPUT-PRODUCTS`: Condition: `self.payload` is `OutputProducts`.
//!   Decision: exhaustive consuming `match` returns `self` unchanged. Dependency: none. Outcome:
//!   returns `SettlementOutcomeNarrowing::OutputProducts(self)`.
//! - `BRANCH-ENVELOPE-NARROW-OBSERVED-SETTLEMENT`: Condition: `self.payload` is
//!   `ObservedSettlement(observation)`. Decision: exhaustive consuming `match` moves fields into
//!   `ObservedSettlementOutcome` without re-validation. Dependency: none. Outcome: returns
//!   `SettlementOutcomeNarrowing::ObservedSettlement(ObservedSettlementOutcome)`.
//!
//! Branches (`IdempotencyPrimitiveError` `Display` and `std::error::Error`):
//! - `BRANCH-ERROR-DISPLAY-SECRET-FREE@v2`: Condition: any `IdempotencyPrimitiveError` variant
//!   formatted via `Display`. Decision: exhaustive `match` formats secret-free diagnostics or
//!   delegates `SecretWrapper(error)` to `SecretWrapperError::fmt`. Dependency:
//!   `IdempotencyScopeKind::name`, `FencingToken::fmt`, `SecretWrapperError::fmt`, and
//!   `std::fmt::Formatter::write_fmt`. Outcome: returns `std::fmt::Result`.
//! - `BRANCH-ERROR-SOURCE-SECRET-WRAPPER`: Condition: `self` matches
//!   `IdempotencyPrimitiveError::SecretWrapper(error)`. Decision: exposes `Some(error)` via
//!   `Error::source`. Dependency: none. Outcome: returns `Some(error)`.
//! - `BRANCH-ERROR-SOURCE-LOCAL@v2`: Condition: `self` matches any local validation variant.
//!   Decision: reports no nested error cause. Dependency: none. Outcome: returns `None`.

mod error;
mod execution_key;
mod fencing_token;
mod fingerprint;
mod interface;
mod interface_error;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod outcome_and_error;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_envelope_and_error;
#[cfg(test)]
mod test_execution_key;
#[cfg(test)]
mod test_fencing_token;
#[cfg(test)]
mod test_fingerprint;
#[cfg(test)]
mod test_outcome_records;

use tiny_keccak::{Hasher, Kmac};

pub use self::interface::{
    CHILD_IDEMPOTENCY_CUSTOMIZATION, CORRELATION_ID_BYTE_LENGTH, ChildIdempotencyKeyParams,
    CompositeInputFingerprintParams, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParams, ExecutionStageIdempotencyKeyReturn,
    FencingToken, FencingTokenComparison, FencingTokenConstructorParams, FencingTokenReturn,
    INITIAL_FENCING_TOKEN_VALUE, IdempotencyPrimitiveError, IdempotencyScopeKind,
    IdempotencyScopeKindReturn, InputFingerprint, InputFingerprintConstructorParams,
    InputFingerprintReturn, MAX_CHILD_IDENTITY_LABEL_BYTE_LENGTH,
    MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH, MAX_FINGERPRINT_SECRET_DIGEST_COUNT,
    MAX_OBSERVED_FACT_BYTE_LENGTH, MAX_OUTCOME_PAYLOAD_BYTE_LENGTH, MAX_SETTLED_OUTPUT_SLOTS,
    MIN_ISSUED_AT_UNIX_MILLIS, ObservedServiceSettlement,
    ObservedServiceSettlementConstructorParams, ObservedServiceSettlementReturn,
    ObservedSettlementFactKind, ObservedSettlementFactKindReturn, ObservedSettlementOutcome,
    ObservedSettlementOutcomeConstructorParams, ObservedSettlementOutcomeReturn,
    OutputSlotCustodyMode, OutputSlotCustodyModeReturn, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    SecretInputFingerprintParams, SettledOutputSlot, SettledOutputSlotConstructorParams,
    SettledOutputSlotReturn, SettlementOutcomeEnvelope, SettlementOutcomeEnvelopeConstructorParams,
    SettlementOutcomeEnvelopeReturn, SettlementOutcomeKind, SettlementOutcomeKindReturn,
    SettlementOutcomeNarrowing, SettlementOutcomePayload, SettlementOutcomeRecordVersion,
    SettlementOutcomeRecordVersionReturn, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParams, StageIdempotencyKeyNarrowing, StageIdempotencyKeyReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    ChildIdempotencyKeyParamsOverrides, CompositeInputFingerprintParamsOverrides,
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, FencingTokenConstructorParamsOverrides,
    InputFingerprintConstructorParamsOverrides,
    ObservedServiceSettlementConstructorParamsOverrides,
    ObservedSettlementOutcomeConstructorParamsOverrides, SecretInputFingerprintParamsOverrides,
    SettledOutputSlotConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides,
    StageIdempotencyKeyConstructorParamsOverrides, build_child_idempotency_key_params,
    build_composite_input_fingerprint_params, build_execution_stage_idempotency_key,
    build_execution_stage_idempotency_key_constructor_params, build_fencing_token,
    build_fencing_token_constructor_params, build_input_fingerprint,
    build_input_fingerprint_constructor_params, build_observed_service_settlement,
    build_observed_service_settlement_constructor_params, build_observed_settlement_outcome,
    build_observed_settlement_outcome_constructor_params, build_secret_input_fingerprint_params,
    build_settled_output_slot, build_settled_output_slot_constructor_params,
    build_settlement_outcome_envelope, build_settlement_outcome_envelope_constructor_params,
    build_stage_idempotency_key, build_stage_idempotency_key_constructor_params,
};

impl IdempotencyScopeKind {
    /// All closed [`IdempotencyScopeKind`] variants in canonical ascending `tag` (`1_u8..=5_u8`) and `Ord` order.
    pub const ALL: [Self; 5] = [
        Self::SagaRun,
        Self::StageExecution,
        Self::InnerFamilyCall,
        Self::SagaCompensation,
        Self::SagaFinalizer,
    ];

    /// Returns the total canonical snake-case spelling for this execution scope kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SagaRun => "saga_run",
            Self::StageExecution => "stage_execution",
            Self::InnerFamilyCall => "inner_family_call",
            Self::SagaCompensation => "saga_compensation",
            Self::SagaFinalizer => "saga_finalizer",
        }
    }

    /// Returns the distinct nonzero `u8` framing tag (`1_u8..=5_u8`) for this execution scope kind.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::SagaRun => 1_u8,
            Self::StageExecution => 2_u8,
            Self::InnerFamilyCall => 3_u8,
            Self::SagaCompensation => 4_u8,
            Self::SagaFinalizer => 5_u8,
        }
    }

    /// Admits a nonzero framing tag (`1_u8..=5_u8`) into [`IdempotencyScopeKind`] at a decode boundary.
    pub const fn from_tag(tag: u8) -> IdempotencyScopeKindReturn {
        match tag {
            1_u8 => Ok(Self::SagaRun),
            2_u8 => Ok(Self::StageExecution),
            3_u8 => Ok(Self::InnerFamilyCall),
            4_u8 => Ok(Self::SagaCompensation),
            5_u8 => Ok(Self::SagaFinalizer),
            0_u8 | 6_u8..=u8::MAX => Err(IdempotencyPrimitiveError::UnknownScopeKindTag { tag }),
        }
    }
}

impl StageIdempotencyKey {
    /// Validates non-zero correlation identity, non-zero stage digest, and nonzero issue timestamp and constructs [`StageIdempotencyKey`].
    pub fn try_new(params: StageIdempotencyKeyConstructorParams) -> StageIdempotencyKeyReturn {
        if params.correlation_id == [0_u8; CORRELATION_ID_BYTE_LENGTH] {
            return Err(IdempotencyPrimitiveError::ZeroCorrelationId);
        }
        if params.stage_identity_digest == [0_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH] {
            return Err(IdempotencyPrimitiveError::ZeroStageIdentityDigest);
        }
        if params.issued_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
            return Err(IdempotencyPrimitiveError::ZeroIssueTimestamp);
        }
        Ok(Self {
            scope_kind: params.scope_kind,
            correlation_id: params.correlation_id,
            stage_identity_digest: params.stage_identity_digest,
            issued_at_unix_millis: params.issued_at_unix_millis,
        })
    }

    /// Derives a deterministic domain-separated `KMAC256` child key for an inner irreversible call, compensation, or finalizer.
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: XA-03@v4, BRANCH-KEY-TRY-NEW-VALID, BRANCH-KEY-DERIVE-CHILD-SUCCESS
    /// // Contract: StageIdempotencyKey::try_new admits non-zero identities and derive_child binds a distinct child digest to the parent correlation_id.
    /// // Arrange: construct a StageExecution parent key and InnerFamilyCall ChildIdempotencyKeyParams.
    /// // Act: derive a child key via StageIdempotencyKey::derive_child.
    /// // Assert: child key preserves the 32-byte correlation_id, updates scope_kind and timestamp, and derives a distinct stage_identity_digest.
    /// use ct_boundary_wrappers::idempotency_primitives::{
    ///     CORRELATION_ID_BYTE_LENGTH, ChildIdempotencyKeyParams, IdempotencyPrimitiveError,
    ///     IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey,
    ///     StageIdempotencyKeyConstructorParams,
    /// };
    ///
    /// // Arrange
    /// let parent = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
    ///     scope_kind: IdempotencyScopeKind::StageExecution,
    ///     correlation_id: [0x41_u8; CORRELATION_ID_BYTE_LENGTH],
    ///     stage_identity_digest: [0x52_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
    ///     issued_at_unix_millis: 1_700_000_000_000,
    /// })?;
    /// let child_params = ChildIdempotencyKeyParams {
    ///     child_scope_kind: IdempotencyScopeKind::InnerFamilyCall,
    ///     child_identity_label: b"escrow-lock-call",
    ///     issued_at_unix_millis: 1_700_000_000_250,
    /// };
    ///
    /// // Act
    /// let child = parent.derive_child(child_params)?;
    ///
    /// // Assert
    /// assert_eq!(child.scope_kind(), IdempotencyScopeKind::InnerFamilyCall);
    /// assert_eq!(child.correlation_id(), &[0x41_u8; CORRELATION_ID_BYTE_LENGTH]);
    /// assert_ne!(child.stage_identity_digest(), parent.stage_identity_digest());
    /// assert_eq!(child.issued_at_unix_millis(), 1_700_000_000_250);
    /// Ok::<(), IdempotencyPrimitiveError>(())
    /// ```
    pub fn derive_child(&self, params: ChildIdempotencyKeyParams<'_>) -> StageIdempotencyKeyReturn {
        if params.child_scope_kind == IdempotencyScopeKind::SagaRun {
            return Err(IdempotencyPrimitiveError::InvalidChildScopeKind {
                scope_kind: params.child_scope_kind,
            });
        }
        if params.child_identity_label.is_empty() {
            return Err(IdempotencyPrimitiveError::EmptyChildIdentityLabel);
        }
        if params.child_identity_label.len() > MAX_CHILD_IDENTITY_LABEL_BYTE_LENGTH {
            return Err(
                IdempotencyPrimitiveError::ChildIdentityLabelExceedsMaximum {
                    actual_byte_length: params.child_identity_label.len(),
                    max_byte_length: MAX_CHILD_IDENTITY_LABEL_BYTE_LENGTH,
                },
            );
        }
        if params.issued_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
            return Err(IdempotencyPrimitiveError::ZeroIssueTimestamp);
        }
        let parent_issued_at_unix_millis = self.issued_at_unix_millis();
        if params.issued_at_unix_millis < parent_issued_at_unix_millis {
            return Err(IdempotencyPrimitiveError::ChildTimestampPrecedesParent {
                parent_issued_at_unix_millis,
                child_issued_at_unix_millis: params.issued_at_unix_millis,
            });
        }

        let Ok(label_len_u32) = u32::try_from(params.child_identity_label.len()) else {
            return Err(
                IdempotencyPrimitiveError::ChildIdentityLabelExceedsMaximum {
                    actual_byte_length: params.child_identity_label.len(),
                    max_byte_length: MAX_CHILD_IDENTITY_LABEL_BYTE_LENGTH,
                },
            );
        };

        let mut kmac = Kmac::v256(&self.correlation_id, CHILD_IDEMPOTENCY_CUSTOMIZATION);
        kmac.update(&[self.scope_kind.tag()]);
        kmac.update(&self.stage_identity_digest);
        kmac.update(&self.issued_at_unix_millis.to_le_bytes());
        kmac.update(&[params.child_scope_kind.tag()]);
        kmac.update(&label_len_u32.to_le_bytes());
        kmac.update(params.child_identity_label);

        let mut stage_identity_digest = [0_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH];
        kmac.finalize(&mut stage_identity_digest);
        Self::try_new(StageIdempotencyKeyConstructorParams {
            scope_kind: params.child_scope_kind,
            correlation_id: self.correlation_id,
            stage_identity_digest,
            issued_at_unix_millis: params.issued_at_unix_millis,
        })
    }

    /// Returns this key's [`IdempotencyScopeKind`] classification.
    #[must_use]
    pub const fn scope_kind(&self) -> IdempotencyScopeKind {
        self.scope_kind
    }

    /// Borrows this key's `32`-byte correlation identifier in place.
    #[must_use]
    pub const fn correlation_id(&self) -> &[u8; CORRELATION_ID_BYTE_LENGTH] {
        &self.correlation_id
    }

    /// Borrows this key's `64`-byte stage or derived child identity digest in place.
    #[must_use]
    pub const fn stage_identity_digest(&self) -> &[u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH] {
        &self.stage_identity_digest
    }

    /// Returns this key's clock-issued Unix timestamp in milliseconds.
    #[must_use]
    pub const fn issued_at_unix_millis(&self) -> u64 {
        self.issued_at_unix_millis
    }
}
