//! Stage idempotency key, monotonic fencing-token, input-fingerprint, and additive-versioned data-only settlement outcome-record envelope primitives over [`crate::secret_wrapper`].
//!
//! This shared-product folder depends exclusively on [`crate::secret_wrapper`] with zero process-boundary dependencies and owns the foundational lease-fenced saga and stage-idempotency value primitives consumed across family call payloads, durable idempotency and saga stores, and reconciliation entrypoints:
//! - Closed execution-scope identifier `IdempotencyScopeKind` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) enumerating `SagaRun`, `StageExecution`, `InnerFamilyCall`, `SagaCompensation`, and `SagaFinalizer`, with `IdempotencyScopeKind::ALL`, total snake-case canonical spelling `IdempotencyScopeKind::name` (`"saga_run"`, `"stage_execution"`, `"inner_family_call"`, `"saga_compensation"`, `"saga_finalizer"`), distinct nonzero discriminant tag `IdempotencyScopeKind::tag` (`1_u8..=5_u8`), and boundary tag admission `IdempotencyScopeKind::from_tag(tag: u8) -> IdempotencyScopeKindReturn` (`Result<IdempotencyScopeKind, IdempotencyPrimitiveError>`).
//! - Deterministic run- and stage-scoped key `StageIdempotencyKey` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - Holds private `scope_kind: IdempotencyScopeKind`, non-zero correlation identifier `correlation_id: [u8; CORRELATION_ID_BYTE_LENGTH]` (`CORRELATION_ID_BYTE_LENGTH = 32`), non-zero stage or call digest `stage_identity_digest: [u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]` (`STAGE_IDENTITY_DIGEST_BYTE_LENGTH = 64`), and caller-supplied clock-issued timestamp `issued_at_unix_millis: u64` (`>= MIN_ISSUED_AT_UNIX_MILLIS` where `MIN_ISSUED_AT_UNIX_MILLIS = 1`).
//!   - Constructed exclusively via `StageIdempotencyKey::try_new(params: StageIdempotencyKeyConstructorParams) -> StageIdempotencyKeyReturn` (`Result<StageIdempotencyKey, IdempotencyPrimitiveError>`), derived for inner irreversible calls, compensations, and finalizers via `StageIdempotencyKey::derive_child(&self, params: ChildIdempotencyKeyParams<'_>) -> StageIdempotencyKeyReturn` under `CHILD_IDEMPOTENCY_CUSTOMIZATION` (`b"chaintorrent.idempotency.child.v1"`, `child_identity_label` bounded to `1..=MAX_CHILD_IDENTITY_LABEL_BYTE_LENGTH` where `MAX_CHILD_IDENTITY_LABEL_BYTE_LENGTH = 256`), or widened from `ExecutionStageIdempotencyKey::into_stage_idempotency_key`, and exposing the consuming narrowing `StageIdempotencyKey::into_narrowing(self) -> StageIdempotencyKeyNarrowing`.
//! - Closed non-`SagaRun` execution-scope subset `ExecutionIdempotencyScopeKind` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) enumerating `StageExecution`, `InnerFamilyCall`, `SagaCompensation`, and `SagaFinalizer`, with `ExecutionIdempotencyScopeKind::ALL` (`[Self; 4]` in strictly ascending `Ord` order), total snake-case canonical spelling `const fn name(self) -> &'static str` (`"stage_execution"`, `"inner_family_call"`, `"saga_compensation"`, `"saga_finalizer"`), and total infallible widening `const fn into_scope_kind(self) -> IdempotencyScopeKind`.
//! - Narrowed non-`SagaRun` execution key `ExecutionStageIdempotencyKey` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - Holds private `scope_kind: ExecutionIdempotencyScopeKind`, non-zero `correlation_id: [u8; CORRELATION_ID_BYTE_LENGTH]`, non-zero `stage_identity_digest: [u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]`, and `issued_at_unix_millis: u64` (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
//!   - Constructed via `ExecutionStageIdempotencyKey::try_new(params: ExecutionStageIdempotencyKeyConstructorParams) -> ExecutionStageIdempotencyKeyReturn` (`ExecutionStageIdempotencyKeyConstructorParams { pub scope_kind: ExecutionIdempotencyScopeKind, pub correlation_id: [u8; CORRELATION_ID_BYTE_LENGTH], pub stage_identity_digest: [u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH], pub issued_at_unix_millis: u64 }`, `ExecutionStageIdempotencyKeyReturn = Result<ExecutionStageIdempotencyKey, IdempotencyPrimitiveError>`, reusing `ZeroCorrelationId`, `ZeroStageIdentityDigest`, and `ZeroIssueTimestamp`) or narrowed from a validated `StageIdempotencyKey` via `StageIdempotencyKey::into_narrowing(self) -> StageIdempotencyKeyNarrowing`.
//!   - Exposes `const fn execution_scope_kind(&self) -> ExecutionIdempotencyScopeKind`, `const fn scope_kind(&self) -> IdempotencyScopeKind`, `const fn correlation_id(&self) -> &[u8; CORRELATION_ID_BYTE_LENGTH]`, `const fn stage_identity_digest(&self) -> &[u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]`, `const fn issued_at_unix_millis(&self) -> u64`, and total infallible widening `const fn into_stage_idempotency_key(self) -> StageIdempotencyKey`.
//! - Closed consuming key-narrowing sum `StageIdempotencyKeyNarrowing` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) enumerating `SagaRun(StageIdempotencyKey)` and `Execution(ExecutionStageIdempotencyKey)`, returned by `StageIdempotencyKey::into_narrowing(self) -> StageIdempotencyKeyNarrowing` via one exhaustive consuming `match` on `self.scope_kind` checking nothing again.
//! - Closed grant-ordering classification `FencingTokenComparison` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) enumerating `Superseded`, `Current`, and `AheadOfGrant`, with `FencingTokenComparison::ALL`, total canonical spelling `FencingTokenComparison::name` (`"superseded"`, `"current"`, `"ahead_of_grant"`), and distinct nonzero tag `FencingTokenComparison::tag` (`1_u8..=3_u8`).
//! - Nonzero monotonic lease token `FencingToken` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`) holding a private `u64` sequence bounded to `>= INITIAL_FENCING_TOKEN_VALUE` (`INITIAL_FENCING_TOKEN_VALUE = 1`), exposing `FencingToken::initial() -> FencingToken`, `FencingToken::try_new(params: FencingTokenConstructorParams) -> FencingTokenReturn` (`Result<FencingToken, IdempotencyPrimitiveError>`), `FencingToken::sequence(self) -> u64`, overflow-checked increment `FencingToken::advance(self) -> FencingTokenReturn`, and grant checks `FencingToken::compare_to_grant`, `FencingToken::is_superseded_by`, and `FencingToken::verify_active_grant`.
//! - Secret-safe payload digest wrapper `InputFingerprint` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) wrapping a non-zero `64`-byte `KeyedDigest` (`KEYED_DIGEST_BYTE_LENGTH = 64`) from [`crate::secret_wrapper`] without exposing or copying raw secret bytes:
//!   - Constructed via `InputFingerprint::try_new(params: InputFingerprintConstructorParams) -> InputFingerprintReturn` (`Result<InputFingerprint, IdempotencyPrimitiveError>`) or derived directly from `&SecretWrapper` via `InputFingerprint::from_secret_wrapper(params: SecretInputFingerprintParams<'_>) -> InputFingerprintReturn` delegating to `SecretWrapper::keyed_digest`.
//!   - Derived across public non-secret input encodings (`0..=MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH` where `MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH = 1_048_576`) and pre-computed `KeyedDigest` slices (`0..=MAX_FINGERPRINT_SECRET_DIGEST_COUNT` where `MAX_FINGERPRINT_SECRET_DIGEST_COUNT = 64`) via `InputFingerprint::from_components(params: CompositeInputFingerprintParams<'_>) -> InputFingerprintReturn` (reusing `MAX_DIGEST_KEY_BYTE_LENGTH = 1024` and `MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH = 256` from [`crate::secret_wrapper`]), with `keyed_digest`, `as_bytes`, and `verify_matches`.
//! - Additive-versioned, strictly data-only settlement outcome-record envelope primitives carrying zero stored error objects, zero error strings, zero error codes, and zero raw secret bytes:
//!   - Closed additive record-version identifier `SettlementOutcomeRecordVersion` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) enumerating `V1` (so schema evolution adds new variants without redefining retained versions), with `SettlementOutcomeRecordVersion::ALL`, total canonical spelling `SettlementOutcomeRecordVersion::name` (`"v1"`), distinct nonzero framing tag `SettlementOutcomeRecordVersion::tag` (`1_u8`), and boundary tag admission `SettlementOutcomeRecordVersion::from_tag(tag: u8) -> SettlementOutcomeRecordVersionReturn` (`Result<SettlementOutcomeRecordVersion, IdempotencyPrimitiveError>`) admitting every retained record version and refusing unrecognized tags fail-closed.
//!   - Closed settlement arm identifier `SettlementOutcomeKind` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `OutputProducts`, `ObservedServiceSettlement`) with `ALL`, `name`, `tag` (`1_u8`, `2_u8`), and `from_tag(tag: u8) -> SettlementOutcomeKindReturn`.
//!   - Closed output-slot custody identifier `OutputSlotCustodyMode` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `PublicMultiUse`, `EncryptedMultiUse`, `PublicSingleUseClaimOnce`, `EncryptedSingleUseClaimOnce`) distinguishing non-secret canonical product encodings from at-rest ciphertexts and multi-use outputs from single-use claim-once outputs, with `ALL`, `name`, `tag` (`1_u8..=4_u8`), `from_tag(tag: u8) -> OutputSlotCustodyModeReturn`, `is_single_use`, and `is_encrypted_at_rest`.
//!   - Closed external-state observation identifier `ObservedSettlementFactKind` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `NoEffectObserved`, `CounterpartyStateOccupied`, `DeadlineElapsedUnfulfilled`, `RevertedOnServiceState`) recording objective outside-service settlement facts for `ReplayedFailure` replay without error reconstruction, with `ALL`, `name`, `tag` (`1_u8..=4_u8`), and `from_tag(tag: u8) -> ObservedSettlementFactKindReturn`.
//!   - Owned output-slot record `SettledOutputSlot` (`Clone`, `Debug`, `PartialEq`, `Eq`) holding `slot_index: u16`, `custody_mode: OutputSlotCustodyMode`, and non-empty canonical product or at-rest-encrypted payload bytes (`1..=MAX_OUTCOME_PAYLOAD_BYTE_LENGTH` where `MAX_OUTCOME_PAYLOAD_BYTE_LENGTH = 16_777_216`) constructed via `SettledOutputSlot::try_new(params: SettledOutputSlotConstructorParams) -> SettledOutputSlotReturn`.
//!   - Owned service-state observation record `ObservedServiceSettlement` (`Clone`, `Debug`, `PartialEq`, `Eq`) holding `fact_kind: ObservedSettlementFactKind`, `observed_at_unix_millis: u64` (`>= MIN_ISSUED_AT_UNIX_MILLIS`), and bounded non-secret canonical service-fact bytes (`0..=MAX_OBSERVED_FACT_BYTE_LENGTH` where `MAX_OBSERVED_FACT_BYTE_LENGTH = 65_536`) constructed via `ObservedServiceSettlement::try_new(params: ObservedServiceSettlementConstructorParams) -> ObservedServiceSettlementReturn`.
//!   - Closed two-arm data payload `SettlementOutcomePayload` (`OutputProducts { slots: Vec<SettledOutputSlot> }` bounded to `1..=MAX_SETTLED_OUTPUT_SLOTS` where `MAX_SETTLED_OUTPUT_SLOTS = 16` in strictly ascending `slot_index` order, or `ObservedSettlement(ObservedServiceSettlement)`) wrapped inside additive-versioned `SettlementOutcomeEnvelope` (`Clone`, `Debug`, `PartialEq`, `Eq`) holding explicit `record_version: SettlementOutcomeRecordVersion`, authoritative `fencing_token: FencingToken`, `settled_at_unix_millis: u64` (`>= MIN_ISSUED_AT_UNIX_MILLIS`), and `payload: SettlementOutcomePayload`, constructed exclusively via `SettlementOutcomeEnvelope::try_new(params: SettlementOutcomeEnvelopeConstructorParams) -> SettlementOutcomeEnvelopeReturn` and exposing the consuming narrowing `SettlementOutcomeEnvelope::into_narrowing(self) -> SettlementOutcomeNarrowing`.
//!   - Owned lease-fenced settled-failure record `ObservedSettlementOutcome` (`Clone`, `Debug`, `PartialEq`, `Eq`):
//!     - Holds private `record_version: SettlementOutcomeRecordVersion`, `fencing_token: FencingToken`, `settled_at_unix_millis: u64` (`>= MIN_ISSUED_AT_UNIX_MILLIS` and `>= observation.observed_at_unix_millis()`), and `observation: ObservedServiceSettlement`.
//!     - Constructed via `ObservedSettlementOutcome::try_new(params: ObservedSettlementOutcomeConstructorParams) -> ObservedSettlementOutcomeReturn` (`ObservedSettlementOutcomeConstructorParams { pub record_version: SettlementOutcomeRecordVersion, pub fencing_token: FencingToken, pub settled_at_unix_millis: u64, pub observation: ObservedServiceSettlement }`, `ObservedSettlementOutcomeReturn = Result<ObservedSettlementOutcome, IdempotencyPrimitiveError>`) or narrowed from a validated `SettlementOutcomeEnvelope` via `SettlementOutcomeEnvelope::into_narrowing`.
//!     - Exposes `const fn record_version(&self) -> SettlementOutcomeRecordVersion`, `const fn fencing_token(&self) -> FencingToken`, `const fn settled_at_unix_millis(&self) -> u64`, and `const fn observation(&self) -> &ObservedServiceSettlement`.
//!   - Closed consuming outcome-narrowing sum `SettlementOutcomeNarrowing` (`Clone`, `Debug`, `PartialEq`, `Eq`) with arms `OutputProducts(SettlementOutcomeEnvelope)` and `ObservedSettlement(ObservedSettlementOutcome)`, partitioning a validated `SettlementOutcomeEnvelope` so stage replay returns recorded output products on `OutputProducts` and constructs family `ReplayedFailure` errors from `ObservedSettlement` without fallible re-validation.
//! - Secret-free, uniquely owned typed validation error `IdempotencyPrimitiveError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc`):
//!   - Key and scope variants: `UnknownScopeKindTag { tag: u8 }`, `ZeroCorrelationId`, `ZeroStageIdentityDigest`, `ZeroIssueTimestamp`, `InvalidChildScopeKind { scope_kind: IdempotencyScopeKind }`, `EmptyChildIdentityLabel`, `ChildIdentityLabelExceedsMaximum { actual_byte_length: usize, max_byte_length: usize }`, and `ChildTimestampPrecedesParent { parent_issued_at_unix_millis: u64, child_issued_at_unix_millis: u64 }`.
//!   - Lease fencing variants: `ZeroFencingToken`, `FencingTokenOverflow`, `SupersededFencingToken { presented: FencingToken, current_grant: FencingToken }`, and `UnissuedFencingToken { presented: FencingToken, current_grant: FencingToken }`.
//!   - Fingerprint variants: `ZeroInputFingerprintDigest`, `EmptyFingerprintDigestKey`, `FingerprintDigestKeyExceedsMaximum { actual_byte_length: usize, max_byte_length: usize }`, `EmptyFingerprintCustomization`, `FingerprintCustomizationExceedsMaximum { actual_byte_length: usize, max_byte_length: usize }`, `EmptyFingerprintInput`, `FingerprintPublicInputExceedsMaximum { actual_byte_length: usize, max_byte_length: usize }`, `FingerprintSecretDigestCountExceedsMaximum { actual_count: usize, max_count: usize }`, `InputFingerprintMismatch`, and `SecretWrapper(SecretWrapperError)`.
//!   - Outcome-record variants: `UnknownSettlementOutcomeRecordVersionTag { tag: u8 }`, `UnknownSettlementOutcomeKindTag { tag: u8 }`, `UnknownOutputSlotCustodyModeTag { tag: u8 }`, `UnknownObservedSettlementFactKindTag { tag: u8 }`, `EmptyOutcomePayload`, `OutcomePayloadExceedsMaximum { actual_byte_length: usize, max_byte_length: usize }`, `ZeroObservationTimestamp`, `ObservedFactExceedsMaximum { actual_byte_length: usize, max_byte_length: usize }`, `ZeroSettlementTimestamp`, `EmptyOutputSlotList`, `OutputSlotCountExceedsMaximum { actual_count: usize, max_count: usize }`, `NonAscendingOutputSlotOrder { previous_slot_index: u16, offending_slot_index: u16 }`, and `SettlementTimestampPrecedesObservation { observed_at_unix_millis: u64, settled_at_unix_millis: u64 }`.
//! - `#[cfg(any(test, feature = "test-support"))]` builders for every owned object and parameter struct (with zero enum builders on `StageIdempotencyKeyNarrowing`, `SettlementOutcomePayload`, or `SettlementOutcomeNarrowing`, whose arm object payloads each have their own builders):
//!   - Key and token builders: `StageIdempotencyKeyConstructorParamsOverrides`, `build_stage_idempotency_key_constructor_params`, `build_stage_idempotency_key`, `ExecutionStageIdempotencyKeyConstructorParamsOverrides`, `build_execution_stage_idempotency_key_constructor_params`, `build_execution_stage_idempotency_key`, `ChildIdempotencyKeyParamsOverrides`, `build_child_idempotency_key_params`, `FencingTokenConstructorParamsOverrides`, `build_fencing_token_constructor_params`, and `build_fencing_token`.
//!   - Fingerprint builders: `InputFingerprintConstructorParamsOverrides`, `build_input_fingerprint_constructor_params`, `build_input_fingerprint`, `SecretInputFingerprintParamsOverrides`, `build_secret_input_fingerprint_params` (taking handed `&'a SecretWrapper` ahead of `overrides`), `CompositeInputFingerprintParamsOverrides`, and `build_composite_input_fingerprint_params`.
//!   - Outcome-record builders: `SettledOutputSlotConstructorParamsOverrides`, `build_settled_output_slot_constructor_params`, `build_settled_output_slot`, `ObservedServiceSettlementConstructorParamsOverrides`, `build_observed_service_settlement_constructor_params`, `build_observed_service_settlement`, `SettlementOutcomeEnvelopeConstructorParamsOverrides`, `build_settlement_outcome_envelope_constructor_params`, `build_settlement_outcome_envelope`, `ObservedSettlementOutcomeConstructorParamsOverrides`, `build_observed_settlement_outcome_constructor_params`, and `build_observed_settlement_outcome`.
//!
//! Requirements:
//! - `XA-03@v4`
//!
//! Branches (`IdempotencyScopeKind`, `ExecutionIdempotencyScopeKind`, `StageIdempotencyKeyNarrowing`, `FencingTokenComparison`, `SettlementOutcomeRecordVersion`, `SettlementOutcomeKind`, `OutputSlotCustodyMode`, and `ObservedSettlementFactKind` canonical `Ord` and `ALL` ordering):
//! - `BRANCH-CLOSED-SET-ORDER@v2`: Condition: `ALL` on `IdempotencyScopeKind`, `ExecutionIdempotencyScopeKind`, `FencingTokenComparison`, `SettlementOutcomeRecordVersion`, `SettlementOutcomeKind`, `OutputSlotCustodyMode`, and `ObservedSettlementFactKind`, plus `StageIdempotencyKeyNarrowing` (`SagaRun` and `Execution`) arms, are inspected across adjacent pairs and `BTreeSet` insertion. Decision: derived `Ord` ranks every unit closed-set variant in strictly ascending `ALL` order (matching ascending `tag` `1_u8..=N_u8` on tagged identifiers and widened `IdempotencyScopeKind` order on `ExecutionIdempotencyScopeKind`) and orders `StageIdempotencyKeyNarrowing::SagaRun` ahead of `StageIdempotencyKeyNarrowing::Execution` while ordering same-arm values by their inner key. Dependency: `Ord::cmp`, each tagged closed set's `tag`, and `ExecutionIdempotencyScopeKind::into_scope_kind`. Outcome: `ALL` and `BTreeSet` iteration orders match identically in strictly ascending order.
//!
//! Branches (`IdempotencyScopeKind::name`):
//! - `BRANCH-SCOPE-KIND-SPELLING`: Condition: `self` is any closed `IdempotencyScopeKind` variant (`SagaRun`, `StageExecution`, `InnerFamilyCall`, `SagaCompensation`, or `SagaFinalizer`). Decision: exhaustive `match` maps each variant to its distinct canonical snake-case `&'static str` spelling (`"saga_run"`, `"stage_execution"`, `"inner_family_call"`, `"saga_compensation"`, `"saga_finalizer"`). Dependency: none. Outcome: returns the variant's canonical `&'static str` spelling.
//!
//! Branches (`IdempotencyScopeKind::tag`):
//! - `BRANCH-SCOPE-KIND-TAG`: Condition: `self` is any closed `IdempotencyScopeKind` variant. Decision: exhaustive `match` maps `SagaRun` to `1_u8`, `StageExecution` to `2_u8`, `InnerFamilyCall` to `3_u8`, `SagaCompensation` to `4_u8`, and `SagaFinalizer` to `5_u8`. Dependency: none. Outcome: returns the variant's distinct nonzero `u8` framing tag.
//!
//! Branches (`IdempotencyScopeKind::from_tag`):
//! - `BRANCH-SCOPE-KIND-FROM-TAG-VALID`: Condition: `tag` lies within `1_u8..=5_u8`. Decision: exhaustive `match` maps the nonzero framing tag to its unique `IdempotencyScopeKind` variant. Dependency: none. Outcome: returns `Ok(IdempotencyScopeKind)`.
//! - `BRANCH-SCOPE-KIND-FROM-TAG-UNKNOWN`: Condition: `tag == 0_u8` or `tag > 5_u8`. Decision: rejects unrecognized framing tag at the decode boundary. Dependency: none. Outcome: returns `Err(IdempotencyPrimitiveError::UnknownScopeKindTag { tag })`.
//!
//! Branches (`StageIdempotencyKey::try_new`):
//! - `BRANCH-KEY-TRY-NEW-ZERO-CORRELATION-ID`: Condition: `params.correlation_id == [0_u8; CORRELATION_ID_BYTE_LENGTH]`. Decision: rejects all-zero uninitialized correlation identity bytes. Dependency: none. Outcome: returns `Err(IdempotencyPrimitiveError::ZeroCorrelationId)`.
//! - `BRANCH-KEY-TRY-NEW-ZERO-STAGE-DIGEST`: Condition: `params.correlation_id != [0_u8; CORRELATION_ID_BYTE_LENGTH]` and `params.stage_identity_digest == [0_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]`. Decision: rejects all-zero uninitialized stage or call identity digest bytes. Dependency: none. Outcome: returns `Err(IdempotencyPrimitiveError::ZeroStageIdentityDigest)`.
//! - `BRANCH-KEY-TRY-NEW-ZERO-ISSUE-TIMESTAMP`: Condition: `params.correlation_id != [0_u8; CORRELATION_ID_BYTE_LENGTH]`, `params.stage_identity_digest != [0_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]`, and `params.issued_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS` (`0_u64`). Decision: rejects zero issue timestamp below `MIN_ISSUED_AT_UNIX_MILLIS`. Dependency: none. Outcome: returns `Err(IdempotencyPrimitiveError::ZeroIssueTimestamp)`.
//! - `BRANCH-KEY-TRY-NEW-VALID`: Condition: `params.correlation_id != [0_u8; CORRELATION_ID_BYTE_LENGTH]`, `params.stage_identity_digest != [0_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]`, and `params.issued_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS`. Decision: admits scope kind, non-zero correlation identity, non-zero `64`-byte stage identity digest, and clock-issued timestamp into private fields. Dependency: none. Outcome: returns `Ok(StageIdempotencyKey)`.
//!
//! Branches (`StageIdempotencyKey::derive_child`):
//! - `BRANCH-KEY-DERIVE-CHILD-INVALID-SCOPE`: Condition: `params.child_scope_kind == IdempotencyScopeKind::SagaRun`. Decision: refuses `SagaRun` as a derived child scope kind because `SagaRun` designates only an enclosing run-level key. Dependency: none. Outcome: returns `Err(IdempotencyPrimitiveError::InvalidChildScopeKind { scope_kind: params.child_scope_kind })`.
//! - `BRANCH-KEY-DERIVE-CHILD-EMPTY-LABEL`: Condition: `params.child_scope_kind != IdempotencyScopeKind::SagaRun` and `params.child_identity_label.is_empty()`. Decision: refuses unlabelled child derivation prior to sponge initialization. Dependency: none. Outcome: returns `Err(IdempotencyPrimitiveError::EmptyChildIdentityLabel)`.
//! - `BRANCH-KEY-DERIVE-CHILD-LABEL-EXCEEDS-MAXIMUM`: Condition: `params.child_scope_kind != IdempotencyScopeKind::SagaRun` and `params.child_identity_label.len() > MAX_CHILD_IDENTITY_LABEL_BYTE_LENGTH` (`256`). Decision: refuses oversized child identity label exceeding `MAX_CHILD_IDENTITY_LABEL_BYTE_LENGTH` prior to sponge initialization. Dependency: none. Outcome: returns `Err(IdempotencyPrimitiveError::ChildIdentityLabelExceedsMaximum { actual_byte_length: params.child_identity_label.len(), max_byte_length: MAX_CHILD_IDENTITY_LABEL_BYTE_LENGTH })`.
//! - `BRANCH-KEY-DERIVE-CHILD-ZERO-TIMESTAMP`: Condition: `params.child_scope_kind != IdempotencyScopeKind::SagaRun`, `params.child_identity_label.len()` lies within `[1, MAX_CHILD_IDENTITY_LABEL_BYTE_LENGTH]`, and `params.issued_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS` (`0_u64`). Decision: rejects zero child issue timestamp prior to sponge initialization. Dependency: none. Outcome: returns `Err(IdempotencyPrimitiveError::ZeroIssueTimestamp)`.
//! - `BRANCH-KEY-DERIVE-CHILD-TIMESTAMP-PRECEDES-PARENT`: Condition: `params.child_scope_kind != IdempotencyScopeKind::SagaRun`, `params.child_identity_label.len()` lies within `[1, MAX_CHILD_IDENTITY_LABEL_BYTE_LENGTH]`, `params.issued_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS`, and `params.issued_at_unix_millis < self.issued_at_unix_millis()`. Decision: rejects child issue timestamp causally preceding the enclosing key's `issued_at_unix_millis`. Dependency: `StageIdempotencyKey::issued_at_unix_millis`. Outcome: returns `Err(IdempotencyPrimitiveError::ChildTimestampPrecedesParent { parent_issued_at_unix_millis: self.issued_at_unix_millis(), child_issued_at_unix_millis: params.issued_at_unix_millis })`.
//! - `BRANCH-KEY-DERIVE-CHILD-SUCCESS`: Condition: `params.child_scope_kind != IdempotencyScopeKind::SagaRun`, `params.child_identity_label.len()` lies within `[1, MAX_CHILD_IDENTITY_LABEL_BYTE_LENGTH]`, and `params.issued_at_unix_millis >= self.issued_at_unix_millis()`.
//!   Decision: feeds `tiny_keccak::Kmac::v256(&self.correlation_id, CHILD_IDEMPOTENCY_CUSTOMIZATION)` with `[self.scope_kind.tag()]`, `self.stage_identity_digest`, `self.issued_at_unix_millis.to_le_bytes()`, `[params.child_scope_kind.tag()]`, `u32::try_from(params.child_identity_label.len())` little-endian bytes, and `params.child_identity_label` to finalize a `64`-byte child `stage_identity_digest`, then constructs the child key via `StageIdempotencyKey::try_new`.
//!   Dependency: `IdempotencyScopeKind::tag`, `tiny_keccak::Kmac::v256`, `tiny_keccak::Hasher` (`update`, `finalize`), and `StageIdempotencyKey::try_new`. Outcome: returns `Ok(StageIdempotencyKey)` bound to `self.correlation_id`, `params.child_scope_kind`, the derived `64`-byte `stage_identity_digest`, and `params.issued_at_unix_millis`.
//!
//! Branches (`StageIdempotencyKey::scope_kind`):
//! - `BRANCH-KEY-INSPECT-SCOPE-KIND`: Condition: `StageIdempotencyKey` borrowed by shared reference. Decision: reads `scope_kind` by copy. Dependency: none. Outcome: returns `IdempotencyScopeKind`.
//!
//! Branches (`StageIdempotencyKey::correlation_id`):
//! - `BRANCH-KEY-INSPECT-CORRELATION-ID`: Condition: `StageIdempotencyKey` borrowed by shared reference. Decision: borrows the private `32`-byte `correlation_id` array in place. Dependency: none. Outcome: returns `&[u8; CORRELATION_ID_BYTE_LENGTH]`.
//!
//! Branches (`StageIdempotencyKey::stage_identity_digest`):
//! - `BRANCH-KEY-INSPECT-STAGE-DIGEST`: Condition: `StageIdempotencyKey` borrowed by shared reference. Decision: borrows the private `64`-byte `stage_identity_digest` array in place. Dependency: none. Outcome: returns `&[u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]`.
//!
//! Branches (`StageIdempotencyKey::issued_at_unix_millis`):
//! - `BRANCH-KEY-INSPECT-ISSUED-AT`: Condition: `StageIdempotencyKey` borrowed by shared reference. Decision: reads `issued_at_unix_millis` by copy. Dependency: none. Outcome: returns `u64` (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
//!
//! Branches (`ExecutionIdempotencyScopeKind::name` and `ExecutionIdempotencyScopeKind::into_scope_kind`):
//! - `BRANCH-EXECUTION-SCOPE-KIND-SPELLING-AND-WIDENING`: Condition: `self` is any closed `ExecutionIdempotencyScopeKind` variant (`StageExecution`, `InnerFamilyCall`, `SagaCompensation`, or `SagaFinalizer`). Decision: exhaustive `match` maps each variant in `name(self)` to its distinct canonical snake-case `&'static str` spelling (`"stage_execution"`, `"inner_family_call"`, `"saga_compensation"`, `"saga_finalizer"`) and maps each variant in `into_scope_kind(self)` to its matching non-`SagaRun` `IdempotencyScopeKind` variant (`StageExecution`, `InnerFamilyCall`, `SagaCompensation`, `SagaFinalizer`). Dependency: none. Outcome: returns the variant's canonical `&'static str` spelling or widened `IdempotencyScopeKind` preserving spelling identity.
//!
//! Branches (`ExecutionStageIdempotencyKey::try_new`, accessors `execution_scope_kind`, `scope_kind`, `correlation_id`, `stage_identity_digest`, and `issued_at_unix_millis`, and `into_stage_idempotency_key`):
//! - `BRANCH-EXECUTION-KEY-TRY-NEW-AND-WIDENING`: Condition: `ExecutionStageIdempotencyKey::try_new(params)` is evaluated across zero or non-zero `correlation_id`, zero or non-zero `stage_identity_digest`, and zero or nonzero `issued_at_unix_millis`, or a validated `ExecutionStageIdempotencyKey` is inspected and widened via `into_stage_idempotency_key(self)`.
//!   Decision: refuses `[0_u8; CORRELATION_ID_BYTE_LENGTH]` with `ZeroCorrelationId`, `[0_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]` with `ZeroStageIdentityDigest`, and `issued_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS` with `ZeroIssueTimestamp`; otherwise seals `params` into private storage, exposes `execution_scope_kind`, `scope_kind` (via `ExecutionIdempotencyScopeKind::into_scope_kind`), `correlation_id`, `stage_identity_digest`, and `issued_at_unix_millis`, and widens infallibly to `StageIdempotencyKey` preserving identical scope, correlation ID, stage digest, and issue timestamp with zero runtime checks.
//!   Dependency: `ExecutionIdempotencyScopeKind::into_scope_kind`. Outcome: returns `Err(IdempotencyPrimitiveError)` (`ZeroCorrelationId`, `ZeroStageIdentityDigest`, or `ZeroIssueTimestamp`) on invalid boundary values, or `Ok(ExecutionStageIdempotencyKey)` and widened `StageIdempotencyKey`.
//!
//! Branches (`StageIdempotencyKey::into_narrowing`):
//! - `BRANCH-KEY-NARROW-SAGA-RUN`: Condition: `self.scope_kind` is `IdempotencyScopeKind::SagaRun`. Decision: exhaustive consuming `match` on `self.scope_kind` returns the validated `StageIdempotencyKey` unchanged without checking any field again. Dependency: none. Outcome: returns `StageIdempotencyKeyNarrowing::SagaRun(self)`.
//! - `BRANCH-KEY-NARROW-EXECUTION`: Condition: `self.scope_kind` is `IdempotencyScopeKind::StageExecution`, `IdempotencyScopeKind::InnerFamilyCall`, `IdempotencyScopeKind::SagaCompensation`, or `IdempotencyScopeKind::SagaFinalizer`. Decision: exhaustive consuming `match` on `self.scope_kind` maps the non-`SagaRun` scope onto its `ExecutionIdempotencyScopeKind` counterpart and moves `correlation_id`, `stage_identity_digest`, and `issued_at_unix_millis` directly into `ExecutionStageIdempotencyKey` without checking them again, because `StageIdempotencyKey` invariants already guarantee non-zero `correlation_id`, non-zero `stage_identity_digest`, and `issued_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS`. Dependency: none. Outcome: returns `StageIdempotencyKeyNarrowing::Execution(ExecutionStageIdempotencyKey)`, whose fields equal `self`'s.
//!
//! Branches (`FencingTokenComparison::name`):
//! - `BRANCH-FENCING-COMPARISON-SPELLING`: Condition: `self` is any closed `FencingTokenComparison` variant (`Superseded`, `Current`, or `AheadOfGrant`). Decision: exhaustive `match` maps `Superseded` to `"superseded"`, `Current` to `"current"`, and `AheadOfGrant` to `"ahead_of_grant"`. Dependency: none. Outcome: returns the variant's canonical `&'static str` spelling.
//!
//! Branches (`FencingTokenComparison::tag`):
//! - `BRANCH-FENCING-COMPARISON-TAG`: Condition: `self` is any closed `FencingTokenComparison` variant. Decision: exhaustive `match` maps `Superseded` to `1_u8`, `Current` to `2_u8`, and `AheadOfGrant` to `3_u8`. Dependency: none. Outcome: returns the variant's distinct nonzero `u8` tag.
//!
//! Branches (`FencingToken::initial`):
//! - `BRANCH-FENCING-TOKEN-INITIAL`: Condition: invoked for a fresh lease grant record with no prior grant history. Decision: constructs `FencingToken` at `INITIAL_FENCING_TOKEN_VALUE` (`1_u64`). Dependency: none. Outcome: returns `FencingToken` with `sequence == 1_u64`.
//!
//! Branches (`FencingToken::try_new`):
//! - `BRANCH-FENCING-TOKEN-TRY-NEW-ZERO`: Condition: `params.sequence < INITIAL_FENCING_TOKEN_VALUE` (`0_u64`). Decision: rejects zero fencing-token sequence so uninitialized counters cannot authorize lease renewals or outcome writes. Dependency: none. Outcome: returns `Err(IdempotencyPrimitiveError::ZeroFencingToken)`.
//! - `BRANCH-FENCING-TOKEN-TRY-NEW-VALID`: Condition: `params.sequence >= INITIAL_FENCING_TOKEN_VALUE`. Decision: admits nonzero `sequence` into `FencingToken`. Dependency: none. Outcome: returns `Ok(FencingToken)`.
//!
//! Branches (`FencingToken::sequence`):
//! - `BRANCH-FENCING-TOKEN-SEQUENCE`: Condition: `FencingToken` passed by value. Decision: reads the private nonzero `sequence` counter. Dependency: none. Outcome: returns `u64` (`>= INITIAL_FENCING_TOKEN_VALUE`).
//!
//! Branches (`FencingToken::advance`):
//! - `BRANCH-FENCING-TOKEN-ADVANCE-OVERFLOW`: Condition: `self.sequence == u64::MAX`. Decision: `u64::checked_add(1)` detects counter saturation and refuses wrap-around to preserve strict monotonicity. Dependency: `u64::checked_add`. Outcome: returns `Err(IdempotencyPrimitiveError::FencingTokenOverflow)`.
//! - `BRANCH-FENCING-TOKEN-ADVANCE-SUCCESS`: Condition: `self.sequence < u64::MAX`. Decision: `u64::checked_add(1)` computes the strictly greater successor grant sequence. Dependency: `u64::checked_add`. Outcome: returns `Ok(FencingToken)` with `sequence == self.sequence + 1`.
//!
//! Branches (`FencingToken::compare_to_grant`):
//! - `BRANCH-FENCING-TOKEN-COMPARE-SUPERSEDED`: Condition: `self.sequence < current_grant.sequence`. Decision: orders `self` below `current_grant` as a stale lease holder superseded by a newer grant. Dependency: `Ord::cmp`. Outcome: returns `FencingTokenComparison::Superseded`.
//! - `BRANCH-FENCING-TOKEN-COMPARE-CURRENT`: Condition: `self.sequence == current_grant.sequence`. Decision: matches `self` to the active lease grant sequence. Dependency: `Ord::cmp`. Outcome: returns `FencingTokenComparison::Current`.
//! - `BRANCH-FENCING-TOKEN-COMPARE-AHEAD`: Condition: `self.sequence > current_grant.sequence`. Decision: classifies `self` as exceeding the store's highest issued grant sequence. Dependency: `Ord::cmp`. Outcome: returns `FencingTokenComparison::AheadOfGrant`.
//!
//! Branches (`FencingToken::is_superseded_by`):
//! - `BRANCH-FENCING-TOKEN-IS-SUPERSEDED-TRUE`: Condition: `self.sequence < current_grant.sequence`. Decision: `self.compare_to_grant(current_grant)` equals `FencingTokenComparison::Superseded`. Dependency: `FencingToken::compare_to_grant`. Outcome: returns `true`.
//! - `BRANCH-FENCING-TOKEN-IS-SUPERSEDED-FALSE`: Condition: `self.sequence >= current_grant.sequence`. Decision: `self.compare_to_grant(current_grant)` does not equal `FencingTokenComparison::Superseded`. Dependency: `FencingToken::compare_to_grant`. Outcome: returns `false`.
//!
//! Branches (`FencingToken::verify_active_grant`):
//! - `BRANCH-FENCING-TOKEN-VERIFY-SUPERSEDED`: Condition: `self.compare_to_grant(current_grant)` equals `FencingTokenComparison::Superseded`. Decision: rejects lease renewal or outcome write from a superseded token holder. Dependency: `FencingToken::compare_to_grant`. Outcome: returns `Err(IdempotencyPrimitiveError::SupersededFencingToken { presented: self, current_grant })`.
//! - `BRANCH-FENCING-TOKEN-VERIFY-UNISSUED`: Condition: `self.compare_to_grant(current_grant)` equals `FencingTokenComparison::AheadOfGrant`. Decision: rejects token sequence ahead of `current_grant` fail-closed. Dependency: `FencingToken::compare_to_grant`. Outcome: returns `Err(IdempotencyPrimitiveError::UnissuedFencingToken { presented: self, current_grant })`.
//! - `BRANCH-FENCING-TOKEN-VERIFY-ACTIVE`: Condition: `self.compare_to_grant(current_grant)` equals `FencingTokenComparison::Current`. Decision: confirms `self` holds active lease write authority for `current_grant`. Dependency: `FencingToken::compare_to_grant`. Outcome: returns `Ok(self)`.
//!
//! Branches (`FencingToken::fmt` for `std::fmt::Display`):
//! - `BRANCH-FENCING-TOKEN-DISPLAY`: Condition: `FencingToken` formatted via `std::fmt::Display`. Decision: formats `FencingToken(<sequence>)` from `self.sequence()`. Dependency: `FencingToken::sequence` and `std::fmt::Formatter::write_fmt`. Outcome: writes the token summary and returns `std::fmt::Result`.
//!
//! Branches (`InputFingerprint::try_new`):
//! - `BRANCH-FINGERPRINT-TRY-NEW-ZERO-DIGEST`: Condition: `params.digest.bytes == [0_u8; KEYED_DIGEST_BYTE_LENGTH]`. Decision: rejects all-zero uninitialized `64`-byte digest buffer. Dependency: none. Outcome: returns `Err(IdempotencyPrimitiveError::ZeroInputFingerprintDigest)`.
//! - `BRANCH-FINGERPRINT-TRY-NEW-VALID`: Condition: `params.digest.bytes != [0_u8; KEYED_DIGEST_BYTE_LENGTH]`. Decision: wraps the non-zero `KeyedDigest` inside `InputFingerprint`. Dependency: none. Outcome: returns `Ok(InputFingerprint)`.
//!
//! Branches (`InputFingerprint::from_secret_wrapper`):
//! - `BRANCH-FINGERPRINT-FROM-SECRET-DIGEST-ERROR`: Condition: `params.secret.keyed_digest(KeyedDigestParams { digest_key: params.digest_key, customization: params.customization, context: params.public_context })` returns `Err(error)`. Decision: propagates the `SecretWrapperError` unchanged inside `IdempotencyPrimitiveError::SecretWrapper` without reading or exposing raw secret bytes. Dependency: `SecretWrapper::keyed_digest`. Outcome: returns `Err(IdempotencyPrimitiveError::SecretWrapper(error))`.
//! - `BRANCH-FINGERPRINT-FROM-SECRET-SUCCESS`: Condition: `params.secret.keyed_digest(KeyedDigestParams { digest_key: params.digest_key, customization: params.customization, context: params.public_context })` returns `Ok(digest)`. Decision: computes the domain-separated `KMAC256` `KeyedDigest` inside [`crate::secret_wrapper`] without exposing raw secret bytes and validates non-zero digest custody via `InputFingerprint::try_new`. Dependency: `SecretWrapper::keyed_digest` and `InputFingerprint::try_new`. Outcome: returns `Ok(InputFingerprint)`.
//!
//! Branches (`InputFingerprint::from_components`):
//! - `BRANCH-FINGERPRINT-COMPONENTS-EMPTY-KEY`: Condition: `params.digest_key.is_empty()`. Decision: refuses unkeyed composite input fingerprinting prior to sponge initialization. Dependency: none. Outcome: returns `Err(IdempotencyPrimitiveError::EmptyFingerprintDigestKey)`.
//! - `BRANCH-FINGERPRINT-COMPONENTS-KEY-EXCEEDS-MAXIMUM`: Condition: `params.digest_key.len() > MAX_DIGEST_KEY_BYTE_LENGTH` (`1024`). Decision: refuses oversized digest key exceeding `MAX_DIGEST_KEY_BYTE_LENGTH` prior to sponge initialization. Dependency: none. Outcome: returns `Err(IdempotencyPrimitiveError::FingerprintDigestKeyExceedsMaximum { actual_byte_length: params.digest_key.len(), max_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH })`.
//! - `BRANCH-FINGERPRINT-COMPONENTS-EMPTY-CUSTOMIZATION`: Condition: `params.digest_key.len()` lies within `[1, MAX_DIGEST_KEY_BYTE_LENGTH]` and `params.customization.is_empty()`. Decision: refuses un-domain-separated composite `KMAC256` fingerprinting prior to sponge initialization. Dependency: none. Outcome: returns `Err(IdempotencyPrimitiveError::EmptyFingerprintCustomization)`.
//! - `BRANCH-FINGERPRINT-COMPONENTS-CUSTOMIZATION-EXCEEDS-MAXIMUM`: Condition: `params.digest_key.len()` lies within `[1, MAX_DIGEST_KEY_BYTE_LENGTH]` and `params.customization.len() > MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH` (`256`). Decision: refuses customization tag exceeding `MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH` prior to sponge initialization. Dependency: none. Outcome: returns `Err(IdempotencyPrimitiveError::FingerprintCustomizationExceedsMaximum { actual_byte_length: params.customization.len(), max_byte_length: MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH })`.
//! - `BRANCH-FINGERPRINT-COMPONENTS-EMPTY-INPUT`: Condition: `params.digest_key.len()` lies within `[1, MAX_DIGEST_KEY_BYTE_LENGTH]`, `params.customization.len()` lies within `[1, MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH]`, `params.public_input_bytes.is_empty()`, and `params.secret_digests.is_empty()`. Decision: refuses vacuous composite input carrying neither public input bytes nor pre-computed secret `KeyedDigest` components. Dependency: none. Outcome: returns `Err(IdempotencyPrimitiveError::EmptyFingerprintInput)`.
//! - `BRANCH-FINGERPRINT-COMPONENTS-PUBLIC-INPUT-EXCEEDS-MAXIMUM`: Condition: `params.digest_key.len()` lies within `[1, MAX_DIGEST_KEY_BYTE_LENGTH]`, `params.customization.len()` lies within `[1, MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH]`, and `params.public_input_bytes.len() > MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH` (`1_048_576`). Decision: refuses oversized public input slice exceeding `MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH` prior to sponge initialization. Dependency: none. Outcome: returns `Err(IdempotencyPrimitiveError::FingerprintPublicInputExceedsMaximum { actual_byte_length: params.public_input_bytes.len(), max_byte_length: MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH })`.
//! - `BRANCH-FINGERPRINT-COMPONENTS-SECRET-COUNT-EXCEEDS-MAXIMUM`: Condition: `params.digest_key.len()` lies within `[1, MAX_DIGEST_KEY_BYTE_LENGTH]`, `params.customization.len()` lies within `[1, MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH]`, `params.public_input_bytes.len() <= MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH`, and `params.secret_digests.len() > MAX_FINGERPRINT_SECRET_DIGEST_COUNT` (`64`). Decision: refuses secret-digest component slice exceeding `MAX_FINGERPRINT_SECRET_DIGEST_COUNT` prior to sponge initialization. Dependency: none. Outcome: returns `Err(IdempotencyPrimitiveError::FingerprintSecretDigestCountExceedsMaximum { actual_count: params.secret_digests.len(), max_count: MAX_FINGERPRINT_SECRET_DIGEST_COUNT })`.
//! - `BRANCH-FINGERPRINT-COMPONENTS-SUCCESS`: Condition: `params.digest_key.len()` lies within `[1, MAX_DIGEST_KEY_BYTE_LENGTH]`, `params.customization.len()` lies within `[1, MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH]`, `params.public_input_bytes.len() <= MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH`, `params.secret_digests.len() <= MAX_FINGERPRINT_SECRET_DIGEST_COUNT`, and `!params.public_input_bytes.is_empty() || !params.secret_digests.is_empty()`.
//!   Decision: feeds `tiny_keccak::Kmac::v256(params.digest_key, params.customization)` with `u32::try_from(params.public_input_bytes.len())` little-endian bytes, `params.public_input_bytes`, `u32::try_from(params.secret_digests.len())` little-endian bytes, and each component `KeyedDigest`'s `64`-byte `bytes` array in slice order, finalizing a `64`-byte `KeyedDigest` and constructing `InputFingerprint` via `InputFingerprint::try_new`.
//!   Dependency: `tiny_keccak::Kmac::v256`, `tiny_keccak::Hasher` (`update`, `finalize`), and `InputFingerprint::try_new`. Outcome: returns `Ok(InputFingerprint)`.
//!
//! Branches (`InputFingerprint::keyed_digest`):
//! - `BRANCH-FINGERPRINT-INSPECT-KEYED-DIGEST`: Condition: `InputFingerprint` borrowed by shared reference. Decision: copies the wrapped `KeyedDigest`. Dependency: none. Outcome: returns `KeyedDigest` by value.
//!
//! Branches (`InputFingerprint::as_bytes`):
//! - `BRANCH-FINGERPRINT-AS-BYTES`: Condition: `InputFingerprint` borrowed by shared reference. Decision: borrows the wrapped `64`-byte `KeyedDigest` byte array in place. Dependency: none. Outcome: returns `&[u8; KEYED_DIGEST_BYTE_LENGTH]`.
//!
//! Branches (`InputFingerprint::verify_matches`):
//! - `BRANCH-FINGERPRINT-VERIFY-MATCH`: Condition: `self == candidate`. Decision: confirms the presented `InputFingerprint` matches the recorded stage fingerprint for idempotent replay or resumption. Dependency: `PartialEq::eq`. Outcome: returns `Ok(*self)`.
//! - `BRANCH-FINGERPRINT-VERIFY-MISMATCH`: Condition: `self != candidate`. Decision: detects divergent payload digest reuse under an existing `StageIdempotencyKey` so callers surface `KeyPayloadMismatch`. Dependency: `PartialEq::eq`. Outcome: returns `Err(IdempotencyPrimitiveError::InputFingerprintMismatch)`.
//!
//! Branches (`SettlementOutcomeRecordVersion::name`):
//! - `BRANCH-OUTCOME-VERSION-SPELLING`: Condition: `self` is any closed `SettlementOutcomeRecordVersion` variant (`V1`). Decision: exhaustive `match` maps `V1` to `"v1"`. Dependency: none. Outcome: returns the variant's canonical `&'static str` spelling.
//!
//! Branches (`SettlementOutcomeRecordVersion::tag`):
//! - `BRANCH-OUTCOME-VERSION-TAG`: Condition: `self` is any closed `SettlementOutcomeRecordVersion` variant. Decision: exhaustive `match` maps `V1` to `1_u8` without redefining existing versions as future variants are added. Dependency: none. Outcome: returns the variant's distinct nonzero `u8` record-version framing tag.
//!
//! Branches (`SettlementOutcomeRecordVersion::from_tag`):
//! - `BRANCH-OUTCOME-VERSION-FROM-TAG-VALID`: Condition: `tag` equals `1_u8` (an admitted retained `SettlementOutcomeRecordVersion` framing tag). Decision: exhaustive `match` admits the retained record-version tag into its `SettlementOutcomeRecordVersion` variant so store adapters read every retained outcome-record version. Dependency: none. Outcome: returns `Ok(SettlementOutcomeRecordVersion)`.
//! - `BRANCH-OUTCOME-VERSION-FROM-TAG-UNKNOWN`: Condition: `tag == 0_u8` or `tag > 1_u8`. Decision: rejects unrecognized or unretained settlement outcome-record version tag fail-closed at the decode boundary so store adapters refuse unreadable versions as value refusals. Dependency: none. Outcome: returns `Err(IdempotencyPrimitiveError::UnknownSettlementOutcomeRecordVersionTag { tag })`.
//!
//! Branches (`SettlementOutcomeKind::name`):
//! - `BRANCH-OUTCOME-KIND-SPELLING`: Condition: `self` is any closed `SettlementOutcomeKind` variant (`OutputProducts` or `ObservedServiceSettlement`). Decision: exhaustive `match` maps `OutputProducts` to `"output_products"` and `ObservedServiceSettlement` to `"observed_service_settlement"`. Dependency: none. Outcome: returns the variant's canonical `&'static str` spelling.
//!
//! Branches (`SettlementOutcomeKind::tag`):
//! - `BRANCH-OUTCOME-KIND-TAG`: Condition: `self` is any closed `SettlementOutcomeKind` variant. Decision: exhaustive `match` maps `OutputProducts` to `1_u8` and `ObservedServiceSettlement` to `2_u8`. Dependency: none. Outcome: returns the variant's distinct nonzero `u8` framing tag.
//!
//! Branches (`SettlementOutcomeKind::from_tag`):
//! - `BRANCH-OUTCOME-KIND-FROM-TAG-VALID`: Condition: `tag` equals `1_u8` or `2_u8`. Decision: exhaustive `match` admits the framing tag into its `SettlementOutcomeKind` variant. Dependency: none. Outcome: returns `Ok(SettlementOutcomeKind)`.
//! - `BRANCH-OUTCOME-KIND-FROM-TAG-UNKNOWN`: Condition: `tag == 0_u8` or `tag > 2_u8`. Decision: rejects unrecognized settlement outcome kind tag at the decode boundary. Dependency: none. Outcome: returns `Err(IdempotencyPrimitiveError::UnknownSettlementOutcomeKindTag { tag })`.
//!
//! Branches (`OutputSlotCustodyMode::name`):
//! - `BRANCH-CUSTODY-MODE-SPELLING`: Condition: `self` is any closed `OutputSlotCustodyMode` variant (`PublicMultiUse`, `EncryptedMultiUse`, `PublicSingleUseClaimOnce`, or `EncryptedSingleUseClaimOnce`). Decision: exhaustive `match` maps each variant to `"public_multi_use"`, `"encrypted_multi_use"`, `"public_single_use_claim_once"`, or `"encrypted_single_use_claim_once"`. Dependency: none. Outcome: returns the variant's canonical `&'static str` spelling.
//!
//! Branches (`OutputSlotCustodyMode::tag`):
//! - `BRANCH-CUSTODY-MODE-TAG`: Condition: `self` is any closed `OutputSlotCustodyMode` variant. Decision: exhaustive `match` maps `PublicMultiUse` to `1_u8`, `EncryptedMultiUse` to `2_u8`, `PublicSingleUseClaimOnce` to `3_u8`, and `EncryptedSingleUseClaimOnce` to `4_u8`. Dependency: none. Outcome: returns the variant's distinct nonzero `u8` framing tag.
//!
//! Branches (`OutputSlotCustodyMode::from_tag`):
//! - `BRANCH-CUSTODY-MODE-FROM-TAG-VALID`: Condition: `tag` lies within `1_u8..=4_u8`. Decision: exhaustive `match` admits the framing tag into its `OutputSlotCustodyMode` variant. Dependency: none. Outcome: returns `Ok(OutputSlotCustodyMode)`.
//! - `BRANCH-CUSTODY-MODE-FROM-TAG-UNKNOWN`: Condition: `tag == 0_u8` or `tag > 4_u8`. Decision: rejects unrecognized output-slot custody tag at the decode boundary. Dependency: none. Outcome: returns `Err(IdempotencyPrimitiveError::UnknownOutputSlotCustodyModeTag { tag })`.
//!
//! Branches (`OutputSlotCustodyMode::is_single_use`):
//! - `BRANCH-CUSTODY-MODE-SINGLE-USE-TRUE`: Condition: `self` is `PublicSingleUseClaimOnce` or `EncryptedSingleUseClaimOnce`. Decision: exhaustive `match` classifies claim-once output slots requiring single-delivery erasure and `AlreadyClaimedSingleUseOutput` enforcement on duplicate claims. Dependency: none. Outcome: returns `true`.
//! - `BRANCH-CUSTODY-MODE-SINGLE-USE-FALSE`: Condition: `self` is `PublicMultiUse` or `EncryptedMultiUse`. Decision: exhaustive `match` classifies replayable multi-use output slots. Dependency: none. Outcome: returns `false`.
//!
//! Branches (`OutputSlotCustodyMode::is_encrypted_at_rest`):
//! - `BRANCH-CUSTODY-MODE-ENCRYPTED-TRUE`: Condition: `self` is `EncryptedMultiUse` or `EncryptedSingleUseClaimOnce`. Decision: exhaustive `match` classifies slots carrying at-rest authenticated ciphertext rather than plain public encodings. Dependency: none. Outcome: returns `true`.
//! - `BRANCH-CUSTODY-MODE-ENCRYPTED-FALSE`: Condition: `self` is `PublicMultiUse` or `PublicSingleUseClaimOnce`. Decision: exhaustive `match` classifies slots carrying plain public non-secret product encodings. Dependency: none. Outcome: returns `false`.
//!
//! Branches (`ObservedSettlementFactKind::name`):
//! - `BRANCH-OBSERVED-FACT-KIND-SPELLING`: Condition: `self` is any closed `ObservedSettlementFactKind` variant (`NoEffectObserved`, `CounterpartyStateOccupied`, `DeadlineElapsedUnfulfilled`, or `RevertedOnServiceState`). Decision: exhaustive `match` maps each variant to `"no_effect_observed"`, `"counterparty_state_occupied"`, `"deadline_elapsed_unfulfilled"`, or `"reverted_on_service_state"`. Dependency: none. Outcome: returns the variant's canonical `&'static str` spelling.
//!
//! Branches (`ObservedSettlementFactKind::tag`):
//! - `BRANCH-OBSERVED-FACT-KIND-TAG`: Condition: `self` is any closed `ObservedSettlementFactKind` variant. Decision: exhaustive `match` maps `NoEffectObserved` to `1_u8`, `CounterpartyStateOccupied` to `2_u8`, `DeadlineElapsedUnfulfilled` to `3_u8`, and `RevertedOnServiceState` to `4_u8`. Dependency: none. Outcome: returns the variant's distinct nonzero `u8` framing tag.
//!
//! Branches (`ObservedSettlementFactKind::from_tag`):
//! - `BRANCH-OBSERVED-FACT-KIND-FROM-TAG-VALID`: Condition: `tag` lies within `1_u8..=4_u8`. Decision: exhaustive `match` admits the framing tag into its `ObservedSettlementFactKind` variant. Dependency: none. Outcome: returns `Ok(ObservedSettlementFactKind)`.
//! - `BRANCH-OBSERVED-FACT-KIND-FROM-TAG-UNKNOWN`: Condition: `tag == 0_u8` or `tag > 4_u8`. Decision: rejects unrecognized observed-settlement fact tag at the decode boundary. Dependency: none. Outcome: returns `Err(IdempotencyPrimitiveError::UnknownObservedSettlementFactKindTag { tag })`.
//!
//! Branches (`SettledOutputSlot::try_new`):
//! - `BRANCH-OUTPUT-SLOT-TRY-NEW-EMPTY`: Condition: `params.encoded_bytes.is_empty()`. Decision: rejects empty output-slot payload bytes. Dependency: none. Outcome: returns `Err(IdempotencyPrimitiveError::EmptyOutcomePayload)`.
//! - `BRANCH-OUTPUT-SLOT-TRY-NEW-EXCEEDS-MAXIMUM`: Condition: `params.encoded_bytes.len() > MAX_OUTCOME_PAYLOAD_BYTE_LENGTH` (`16_777_216`). Decision: rejects output-slot payload exceeding `MAX_OUTCOME_PAYLOAD_BYTE_LENGTH`. Dependency: none. Outcome: returns `Err(IdempotencyPrimitiveError::OutcomePayloadExceedsMaximum { actual_byte_length: params.encoded_bytes.len(), max_byte_length: MAX_OUTCOME_PAYLOAD_BYTE_LENGTH })`.
//! - `BRANCH-OUTPUT-SLOT-TRY-NEW-VALID`: Condition: `params.encoded_bytes.len()` lies within `[1, MAX_OUTCOME_PAYLOAD_BYTE_LENGTH]`. Decision: moves data-only `params.encoded_bytes` alongside `params.slot_index` and `params.custody_mode` into `SettledOutputSlot` without copying. Dependency: none. Outcome: returns `Ok(SettledOutputSlot)`.
//!
//! Branches (`SettledOutputSlot::slot_index`):
//! - `BRANCH-OUTPUT-SLOT-INSPECT-INDEX`: Condition: `SettledOutputSlot` borrowed by shared reference. Decision: reads `slot_index` by copy. Dependency: none. Outcome: returns `u16`.
//!
//! Branches (`SettledOutputSlot::custody_mode`):
//! - `BRANCH-OUTPUT-SLOT-INSPECT-CUSTODY-MODE`: Condition: `SettledOutputSlot` borrowed by shared reference. Decision: reads `custody_mode` by copy. Dependency: none. Outcome: returns `OutputSlotCustodyMode`.
//!
//! Branches (`SettledOutputSlot::encoded_bytes`):
//! - `BRANCH-OUTPUT-SLOT-INSPECT-BYTES`: Condition: `SettledOutputSlot` borrowed by shared reference. Decision: borrows the private data-only `encoded_bytes` slice in place. Dependency: none. Outcome: returns `&[u8]`.
//!
//! Branches (`ObservedServiceSettlement::try_new`):
//! - `BRANCH-OBSERVED-SETTLEMENT-TRY-NEW-ZERO-TIMESTAMP`: Condition: `params.observed_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS` (`0_u64`). Decision: rejects zero service-observation timestamp. Dependency: none. Outcome: returns `Err(IdempotencyPrimitiveError::ZeroObservationTimestamp)`.
//! - `BRANCH-OBSERVED-SETTLEMENT-TRY-NEW-EXCEEDS-MAXIMUM`: Condition: `params.observed_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS` and `params.observed_fact_bytes.len() > MAX_OBSERVED_FACT_BYTE_LENGTH` (`65_536`). Decision: rejects observed service-fact payload exceeding `MAX_OBSERVED_FACT_BYTE_LENGTH`. Dependency: none. Outcome: returns `Err(IdempotencyPrimitiveError::ObservedFactExceedsMaximum { actual_byte_length: params.observed_fact_bytes.len(), max_byte_length: MAX_OBSERVED_FACT_BYTE_LENGTH })`.
//! - `BRANCH-OBSERVED-SETTLEMENT-TRY-NEW-VALID`: Condition: `params.observed_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS` and `params.observed_fact_bytes.len() <= MAX_OBSERVED_FACT_BYTE_LENGTH`. Decision: moves data-only `params.observed_fact_bytes` alongside `params.fact_kind` and `params.observed_at_unix_millis` into `ObservedServiceSettlement` with zero error objects, error codes, or raw secrets. Dependency: none. Outcome: returns `Ok(ObservedServiceSettlement)`.
//!
//! Branches (`ObservedServiceSettlement::fact_kind`):
//! - `BRANCH-OBSERVED-SETTLEMENT-INSPECT-FACT-KIND`: Condition: `ObservedServiceSettlement` borrowed by shared reference. Decision: reads `fact_kind` by copy. Dependency: none. Outcome: returns `ObservedSettlementFactKind`.
//!
//! Branches (`ObservedServiceSettlement::observed_at_unix_millis`):
//! - `BRANCH-OBSERVED-SETTLEMENT-INSPECT-TIMESTAMP`: Condition: `ObservedServiceSettlement` borrowed by shared reference. Decision: reads `observed_at_unix_millis` by copy. Dependency: none. Outcome: returns `u64` (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
//!
//! Branches (`ObservedServiceSettlement::observed_fact_bytes`):
//! - `BRANCH-OBSERVED-SETTLEMENT-INSPECT-BYTES`: Condition: `ObservedServiceSettlement` borrowed by shared reference. Decision: borrows the private data-only `observed_fact_bytes` slice in place. Dependency: none. Outcome: returns `&[u8]`.
//!
//! Branches (`SettlementOutcomeEnvelope::try_new`):
//! - `BRANCH-ENVELOPE-TRY-NEW-ZERO-TIMESTAMP`: Condition: `params.settled_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS` (`0_u64`). Decision: rejects zero settlement timestamp. Dependency: none. Outcome: returns `Err(IdempotencyPrimitiveError::ZeroSettlementTimestamp)`.
//! - `BRANCH-ENVELOPE-TRY-NEW-EMPTY-SLOTS`: Condition: `params.settled_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS` and `params.payload` matches `SettlementOutcomePayload::OutputProducts { slots }` where `slots.is_empty()`. Decision: rejects committed output-product settlement carrying zero output slots. Dependency: none. Outcome: returns `Err(IdempotencyPrimitiveError::EmptyOutputSlotList)`.
//! - `BRANCH-ENVELOPE-TRY-NEW-SLOTS-EXCEED-MAXIMUM`: Condition: `params.settled_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS` and `params.payload` matches `SettlementOutcomePayload::OutputProducts { slots }` where `slots.len() > MAX_SETTLED_OUTPUT_SLOTS` (`16`). Decision: rejects output-slot vector exceeding `MAX_SETTLED_OUTPUT_SLOTS`. Dependency: none. Outcome: returns `Err(IdempotencyPrimitiveError::OutputSlotCountExceedsMaximum { actual_count: slots.len(), max_count: MAX_SETTLED_OUTPUT_SLOTS })`.
//! - `BRANCH-ENVELOPE-TRY-NEW-NON-ASCENDING-SLOTS`: Condition: `params.settled_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS`, `params.payload` matches `SettlementOutcomePayload::OutputProducts { slots }` with `slots.len()` in `[1, MAX_SETTLED_OUTPUT_SLOTS]`, and any adjacent pair in `slots` satisfies `previous.slot_index() >= current.slot_index()`. Decision: rejects duplicate or out-of-order `slot_index` entries so recorded output slots remain strictly ascending and canonical. Dependency: `SettledOutputSlot::slot_index`. Outcome: returns `Err(IdempotencyPrimitiveError::NonAscendingOutputSlotOrder { previous_slot_index, offending_slot_index })`.
//! - `BRANCH-ENVELOPE-TRY-NEW-OUTPUT-PRODUCTS-VALID@v2`: Condition: `params.settled_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS`, `params.payload` matches `SettlementOutcomePayload::OutputProducts { slots }` with `slots.len()` in `[1, MAX_SETTLED_OUTPUT_SLOTS]`, and every adjacent pair in `slots` satisfies `previous.slot_index() < current.slot_index()`. Decision: admits explicit `params.record_version`, authoritative `params.fencing_token`, `params.settled_at_unix_millis`, and the canonical data-only `OutputProducts` payload into `SettlementOutcomeEnvelope`. Dependency: `SettledOutputSlot::slot_index`. Outcome: returns `Ok(SettlementOutcomeEnvelope)`.
//! - `BRANCH-ENVELOPE-TRY-NEW-PRECEDES-OBSERVATION`: Condition: `params.settled_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS`, `params.payload` matches `SettlementOutcomePayload::ObservedSettlement(observed)`, and `params.settled_at_unix_millis < observed.observed_at_unix_millis()`. Decision: rejects envelope settlement timestamp causally preceding the underlying service observation timestamp. Dependency: `ObservedServiceSettlement::observed_at_unix_millis`. Outcome: returns `Err(IdempotencyPrimitiveError::SettlementTimestampPrecedesObservation { observed_at_unix_millis: observed.observed_at_unix_millis(), settled_at_unix_millis: params.settled_at_unix_millis })`.
//! - `BRANCH-ENVELOPE-TRY-NEW-OBSERVED-SETTLEMENT-VALID@v2`: Condition: `params.settled_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS`, `params.payload` matches `SettlementOutcomePayload::ObservedSettlement(observed)`, and `params.settled_at_unix_millis >= observed.observed_at_unix_millis()`. Decision: admits explicit `params.record_version`, authoritative `params.fencing_token`, `params.settled_at_unix_millis`, and the data-only `ObservedSettlement` payload into `SettlementOutcomeEnvelope`. Dependency: `ObservedServiceSettlement::observed_at_unix_millis`. Outcome: returns `Ok(SettlementOutcomeEnvelope)`.
//!
//! Branches (`SettlementOutcomeEnvelope::record_version`):
//! - `BRANCH-ENVELOPE-INSPECT-RECORD-VERSION`: Condition: `SettlementOutcomeEnvelope` borrowed by shared reference. Decision: reads `record_version` by copy. Dependency: none. Outcome: returns `SettlementOutcomeRecordVersion`.
//!
//! Branches (`SettlementOutcomeEnvelope::outcome_kind`):
//! - `BRANCH-ENVELOPE-KIND-OUTPUT-PRODUCTS`: Condition: `self.payload` matches `SettlementOutcomePayload::OutputProducts { .. }`. Decision: classifies the envelope arm as committed output product encodings. Dependency: none. Outcome: returns `SettlementOutcomeKind::OutputProducts`.
//! - `BRANCH-ENVELOPE-KIND-OBSERVED-SETTLEMENT`: Condition: `self.payload` matches `SettlementOutcomePayload::ObservedSettlement(_)`. Decision: classifies the envelope arm as an observed external-service settlement fact. Dependency: none. Outcome: returns `SettlementOutcomeKind::ObservedServiceSettlement`.
//!
//! Branches (`SettlementOutcomeEnvelope::fencing_token`):
//! - `BRANCH-ENVELOPE-INSPECT-FENCING-TOKEN`: Condition: `SettlementOutcomeEnvelope` borrowed by shared reference. Decision: reads `fencing_token` by copy. Dependency: none. Outcome: returns `FencingToken`.
//!
//! Branches (`SettlementOutcomeEnvelope::settled_at_unix_millis`):
//! - `BRANCH-ENVELOPE-INSPECT-SETTLED-AT`: Condition: `SettlementOutcomeEnvelope` borrowed by shared reference. Decision: reads `settled_at_unix_millis` by copy. Dependency: none. Outcome: returns `u64` (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
//!
//! Branches (`SettlementOutcomeEnvelope::payload`):
//! - `BRANCH-ENVELOPE-INSPECT-PAYLOAD`: Condition: `SettlementOutcomeEnvelope` borrowed by shared reference. Decision: borrows the private data-only `SettlementOutcomePayload` in place. Dependency: none. Outcome: returns `&SettlementOutcomePayload`.
//!
//! Branches (`ObservedSettlementOutcome::try_new` and `ObservedSettlementOutcome` accessors `record_version`, `fencing_token`, `settled_at_unix_millis`, and `observation`):
//! - `BRANCH-OBSERVED-OUTCOME-TRY-NEW-ZERO-TIMESTAMP`: Condition: `params.settled_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS` (`0_u64`). Decision: fails closed by rejecting a zero settlement timestamp. Dependency: none. Outcome: returns `Err(IdempotencyPrimitiveError::ZeroSettlementTimestamp)`.
//! - `BRANCH-OBSERVED-OUTCOME-TRY-NEW-PRECEDES-OBSERVATION`: Condition: `params.settled_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS` and `params.settled_at_unix_millis < params.observation.observed_at_unix_millis()`. Decision: fails closed by rejecting a settlement timestamp causally preceding the underlying service observation timestamp. Dependency: `ObservedServiceSettlement::observed_at_unix_millis`. Outcome: returns `Err(IdempotencyPrimitiveError::SettlementTimestampPrecedesObservation { observed_at_unix_millis: params.observation.observed_at_unix_millis(), settled_at_unix_millis: params.settled_at_unix_millis })`.
//! - `BRANCH-OBSERVED-OUTCOME-TRY-NEW-VALID`: Condition: `params.settled_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS` and `params.settled_at_unix_millis >= params.observation.observed_at_unix_millis()`. Decision: moves `params.record_version`, `params.fencing_token`, `params.settled_at_unix_millis`, and `params.observation` into private storage on `ObservedSettlementOutcome`, readable via `record_version`, `fencing_token`, `settled_at_unix_millis`, and `observation`. Dependency: none. Outcome: returns `Ok(ObservedSettlementOutcome)`.
//!
//! Branches (`SettlementOutcomeEnvelope::into_narrowing`):
//! - `BRANCH-ENVELOPE-NARROW-OUTPUT-PRODUCTS`: Condition: `self.payload` is `SettlementOutcomePayload::OutputProducts { .. }`. Decision: exhaustive `match` returns the envelope unchanged. Dependency: none. Outcome: returns `SettlementOutcomeNarrowing::OutputProducts(self)`.
//! - `BRANCH-ENVELOPE-NARROW-OBSERVED-SETTLEMENT`: Condition: `self.payload` is `SettlementOutcomePayload::ObservedSettlement(observation)`. Decision: exhaustive `match` moves `record_version`, `fencing_token`, `settled_at_unix_millis`, and `observation` into `ObservedSettlementOutcome` without checking them again, because `SettlementOutcomeEnvelope::try_new` already enforced the timestamp floor and settlement-after-observation causality on this arm. Dependency: none. Outcome: returns `SettlementOutcomeNarrowing::ObservedSettlement(ObservedSettlementOutcome)`, whose fields equal the envelope's.
//!
//! Branches (`IdempotencyPrimitiveError::fmt` for `std::fmt::Display`):
//! - `BRANCH-ERROR-DISPLAY-SECRET-FREE@v2`: Condition: any `IdempotencyPrimitiveError` variant formatted via `std::fmt::Display`. Decision: exhaustive `match` formats bound, record-version or framing tag, timestamp, slot-order, fencing-token, or fingerprint-mismatch diagnostics from non-secret values and `IdempotencyScopeKind::name`, or delegates `IdempotencyPrimitiveError::SecretWrapper(error)` to `SecretWrapperError`'s secret-free `Display` implementation. Dependency: `IdempotencyScopeKind::name`, `FencingToken::fmt`, `SecretWrapperError::fmt`, and `std::fmt::Formatter::write_fmt`. Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//!
//! Branches (`IdempotencyPrimitiveError::source` for `std::error::Error`):
//! - `BRANCH-ERROR-SOURCE-SECRET-WRAPPER`: Condition: `self` matches `IdempotencyPrimitiveError::SecretWrapper(error)`. Decision: exposes the wrapped `SecretWrapperError` reference as the underlying error cause. Dependency: none. Outcome: returns `Some(error)` as `Option<&(dyn std::error::Error + 'static)>`.
//! - `BRANCH-ERROR-SOURCE-LOCAL@v2`: Condition: `self` matches any local validation, record-version or framing tag, ordering, overflow, or mismatch variant of `IdempotencyPrimitiveError`. Decision: reports no nested error cause. Dependency: none. Outcome: returns `None`.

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
    /// use boundary_wrappers::idempotency_primitives::{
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
