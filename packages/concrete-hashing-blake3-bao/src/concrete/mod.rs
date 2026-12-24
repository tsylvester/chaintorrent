//! Synchronous `IHashingPort` concrete implementation over private `blake3` and `bao` for classical `Base` ciphertext and sidecar suites, verified via `hashing-port` contract runners and benchmarked via `criterion` (`bench.rs`), over [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::merkle_commitment`], [`hashing_port::declaration`], [`hashing_port::error`], [`hashing_port::port`], [`hashing_port::acceptance`], and [`hashing_port::call`].
//!
//! This concrete folder sits at the top of `concrete-hashing-blake3-bao` above [`crate::settings`], [`crate::declaration`], and [`crate::error`] with zero process-boundary dependencies, zero inner family selections, zero sibling-concrete edges, and zero leaked `blake3`, `bao`, or `std::io::Error` vendor types.
//! It owns the post-fold constructor `construct_blake3_bao_hashing` returning a `HashingCallMember` (`declaration` + `SharedHashingPort` from [`hashing_port::call`] and [`hashing_port::port`]) backed by a private synchronous `IHashingPort` concrete for `HashingIdentifier::Blake3Bao` (`CommitmentSchemeId::Blake3Bao1k`, `1 KiB` leaves, `32`-byte chaining values, `64`-byte parent nodes, `HashingSecurityTier::Classical128`).
//! Enforces Option C1 exclusions of `PlaintextRootDisclosureMode::Public`, `MerkleObjectRole::ClaimSet`, and `HashingByteInputRole::ClaimSetTranscript`, pre-decode acceptance via [`hashing_port::acceptance`], borrow-only single-use receipt inspection with pre-effect move recovery, secret and key zeroization, direct workspace `tracing` instrumentation, `hashing-port` producer and consumer contract-runner verification, and external `criterion` throughput microbenchmarks (`src/concrete/bench.rs`).
//!
//! Requirements:
//! - `CR-02`
//! - `CR-11`
//! - `E93`
//!
//! Architectural surface and owned types:
//! - Post-fold standalone four-slot concrete constructor surface (invoked solely at composition roots or concrete test and benchmark targets after pre-fold settings admission and DAG fold admission, returning `HashingCallMember` from [`hashing_port::call`] so the concrete implementation type stays private behind `SharedHashingPort`):
//!   - `ConstructBlake3BaoHashingDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`; fieldless because `HashingIdentifier::Blake3Bao` declares empty `inner_selections` over uninhabited `HashingInnerSelection` and invokes zero injected ports or inner family calls).
//!   - `ConstructBlake3BaoHashingParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`; fieldless because member identity, commitment scheme, security tier, Option C1 capability slices, and capacity ceilings are statically fixed by [`crate::declaration`]).
//!   - `ConstructBlake3BaoHashingPayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, omitting `Default`) holding `pub settings: Blake3BaoSettings` from [`crate::settings`]. Requiring `Blake3BaoSettings` (constructed exclusively through `admit_blake3_bao_settings`) proves at the type level that pre-fold zero-setting admission ran before post-fold concrete construction.
//!   - `ConstructBlake3BaoHashingSuccessReturn` (`Clone`, metadata-only `Debug`, `Send + Sync + 'static`) holding `pub member: HashingCallMember` (`declaration: HashingMemberDeclaration` paired with `port: SharedHashingPort`), `ConstructBlake3BaoHashingErrorReturn = HashingDeclarationError` (propagating `blake3_bao_declaration`'s typed error intact without panicking or wrapping), `ConstructBlake3BaoHashingReturn = Result<ConstructBlake3BaoHashingSuccessReturn, ConstructBlake3BaoHashingErrorReturn>`, and `ConstructBlake3BaoHashingFn = fn(&ConstructBlake3BaoHashingDeps, ConstructBlake3BaoHashingParams, ConstructBlake3BaoHashingPayload) -> ConstructBlake3BaoHashingReturn`.
//!   - `construct_blake3_bao_hashing(deps: &ConstructBlake3BaoHashingDeps, params: ConstructBlake3BaoHashingParams, payload: ConstructBlake3BaoHashingPayload) -> ConstructBlake3BaoHashingReturn`, assembling `HashingMemberDeclaration` via `blake3_bao_declaration`, wrapping private `Blake3BaoHashingConcrete` in `SharedHashingPort`, and emitting a secret-free direct `tracing` debug span and outcome event.
//! - Private synchronous `IHashingPort` concrete (`Blake3BaoHashingConcrete`, non-public, `Clone`, metadata-only `Debug`, `Send + Sync + 'static`, holding its validated `HashingMemberDeclaration` from [`crate::declaration`]) implementing `IHashingPort::invoke(&self, params: HashingPortParams, payload: HashingPortPayload) -> HashingPortReturn`:
//!   - Direct workspace `tracing` instrumentation (with zero injected logger or metrics adapter):
//!     - Enters `tracing::info_span!("concrete_hashing_blake3_bao.invoke", ...)` carrying `run_key` (lowercase hex of `payload.idempotency_key.correlation_id()` from [`boundary_wrappers::idempotency_primitives`]), `stage_id` (`"<scope_kind>:<stage_identity_digest_hex>"`), `member_id = BLAKE3_BAO_IDENTIFIER.name()`, `operation_kind = params.operation_kind().name()`, and `invocation_kind = payload.kind().name()`.
//!     - Measures operational `duration_micros: u64` via monotonic `std::time::Instant::now()` under `#[cfg(not(target_arch = "wasm32"))]` (`0_u64` under `wasm32`, strictly telemetry affecting zero branch decision, return value, or error payload).
//!     - Emits a secret-free structured `tracing::info!` completion event on `Ok(output)` carrying `duration_micros`, `operation_kind`, `output_form_kind`, and closed `HashingSlotForm::StageOutput(output.form())` metadata, and a secret-free structured `tracing::warn!` failure event on every `Err(error)` carrying `duration_micros`, `disposition = error.disposition().name()`, `cause_kind`, `member_id`, `unconsumed_single_use_count`, and closed refusal/error-kind metadata without ever reading or logging raw secret, single-use, verification-secret, or payload bytes.
//!   - Private `blake3` (`1.8.7`) and `bao` (`0.13.1`) engine confinement:
//!     - Unkeyed `Ciphertext` and `Sidecar` Merkle commitments, slice extraction, slice proof verification, custody-challenge answering, and custody-response auditing execute over private `bao` (`bao::encode::outboard`, `bao::encode::SliceExtractor`, `bao::decode::SliceDecoder`, `bao::Hash`), splitting and re-interleaving Bao's `u64le(total_byte_length)` + pre-order `64`-byte parent-node stream cleanly across `MerkleOutboardView::outboard_bytes`, `MerkleVerifiedSliceView::{proof_bytes, leading_leaf_prefix_bytes, slice_bytes, trailing_leaf_suffix_bytes}`, and `MerkleCustodyChallengeAuditPacketView::{merkle_path_bytes, leaf_bytes}`, zero-right-padding active `32`-byte Bao roots to `MERKLE_ROOT_BYTE_LENGTH` (`64`), and confining every `std::io::Error` through `Blake3BaoEngineFailureCategory::from_io_error_kind` in [`crate::error`].
//!     - Keyed plaintext (`PlaintextRootDisclosureMode::Keyed`) Merkle operations execute over private `blake3::Hasher::new_keyed(&key_32)` (with `key_32` verified at exact `BLAKE3_BAO_CHAINING_VALUE_BYTES` `32` bytes and scrubbed via `zeroize::Zeroize` alongside intermediate hashers) over the identical `1 KiB`-leaf left-balanced Bao binary split (`u64le(total_byte_length)` prefix + pre-order `64`-byte parent nodes), domain-separating keyed leaves (`b"chaintorrent.blake3_bao.keyed_leaf.v1"`, `is_root`, `u64le(leaf_index)`, `u64le(total_byte_length)`, `u32le(leaf_len)`, `leaf_bytes`) from keyed parent nodes (`b"chaintorrent.blake3_bao.keyed_parent.v1"`, `is_root`, `u64le(total_byte_length)`, `left_cv`, `right_cv`) and verifying roots in constant time via `subtle::ConstantTimeEq`.
//!     - Keyed-tree rationale: `bao` `0.13.1` exposes only unkeyed `BLAKE3` trees, whereas Option C1 `PlaintextKeyed` under `CommitmentSchemeId::Blake3Bao1k` requires a `32`-byte verification secret bound into every leaf and parent node while preserving `CommitmentSchemeId::Blake3Bao1k`'s exact `1 KiB`-leaf, `32`-byte CV, `64`-byte parent-node, and `u64le` header geometry across `MerkleOutboardProduct`, `MerkleVerifiedSliceProduct`, and `MerkleCustodyChallengeProduct`.
//!     - Classical `DigestBytes64` (`64` bytes) and `ExpandXof` (`1..=262_144` bytes) execute over private `blake3::Hasher::new()` (`Uncustomized`, matching official `BLAKE3` known-answer and XOF vectors bit-for-bit when `public_prefix` is absent and absorbing `prefix` then `source` when present) or `blake3::Hasher::new_keyed(&domain_key)` (`DomainSeparated`, deriving `domain_key` via `blake3::Hasher::new_derive_key("chaintorrent.blake3_bao.domain_separated.v1")` over `[u32le(domain_tag.len()), domain_tag]` so arbitrary non-UTF-8 `1..=256`-byte `HashingDomainTag`s work injectively, then absorbing `[1_u8, u64le(prefix.len()), prefix]` or `[0_u8]` followed by `source`), scrubbing `domain_key`, `blake3::Hasher`, `blake3::OutputReader`, and temporary confidential output buffers via `zeroize::Zeroize` on every confidential exit path.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for every owned public struct (`ConstructBlake3BaoHashingDeps`, `ConstructBlake3BaoHashingParams`, `ConstructBlake3BaoHashingPayload` defaulting `settings` via `build_blake3_bao_settings` from [`crate::settings`], and `ConstructBlake3BaoHashingSuccessReturn` defaulting `member` via `construct_blake3_bao_hashing`), plus `mock_construct_blake3_bao_hashing` matching `ConstructBlake3BaoHashingFn`.
//! - Test verification and external microbenchmark (`E93`):
//!   - Unit and contract tests (`#[cfg(test)]`) execute `run_hashing_producer_contract` and `run_hashing_consumer_contract` from [`hashing_port::call`] against the constructed `HashingCallMember`, assert official `BLAKE3` / `Bao` known-answer vectors (`CR-02`, `CR-11`), Option C1 exclusions, `0`-byte root-leaf and boundary-leaf slice proofs, keyed-plaintext root and custody verification, opaque `&Blake3BaoError` downcasting, single-use move recovery, and required `tracing` instrumentation captured exclusively through `telemetry_capture::capture` (`telemetry-capture` in `[dev-dependencies]` with `features = ["test-support"]`, zero local `tracing::Subscriber`, `set_global_default`, `set_default`, `with_default`, or `rebuild_interest_cache`).
//!   - External `criterion` `harness = false` microbenchmark target `src/concrete/bench.rs` (`required-features = ["test-support"]`, declared in `Cargo.toml` with zero `mod bench;` in `mod.rs`), exercising strictly the public and `test-support` surface (`admit_blake3_bao_settings`, `construct_blake3_bao_hashing`, `call_hashing`) over deterministic fixed-seed inputs to measure `CommitMerkle` (`Ciphertext` with outboard across `16 KiB` piece-group and `1 MiB` payloads), `ExtractVerifiedSlice` + `VerifySliceProof`, `AnswerCustodyChallenge` + `AuditCustodyResponse`, `DigestBytes64`, and `ExpandXof` throughput and latency (`E93`).
//!
//! Branches (`construct_blake3_bao_hashing`):
//! - `BRANCH-CONSTRUCT-BLAKE3-BAO-HASHING`: Condition: `payload.settings` is an admitted `Blake3BaoSettings` value carrying `HashingIdentifier::Blake3Bao`.
//!   Decision: delegates static declaration assembly to `blake3_bao_declaration(&Blake3BaoDeclarationDeps {}, Blake3BaoDeclarationParams {}, Blake3BaoDeclarationPayload { settings: payload.settings })` (propagating `HashingDeclarationError` intact via `?` without panicking), constructs private `Blake3BaoHashingConcrete` wrapping that `HashingMemberDeclaration` inside `SharedHashingPort` (`std::sync::Arc::new`), pairs `(declaration, port)` into `HashingCallMember`, and emits a secret-free direct `tracing` debug span and outcome event carrying `BLAKE3_BAO_IDENTIFIER.name()`, `BLAKE3_BAO_COMMITMENT_SCHEME_ID.name()`, and `BLAKE3_BAO_SECURITY_TIER.name()`.
//!   Dependency: `blake3_bao_declaration`, `tracing::debug_span!`, `tracing::debug!`.
//!   Outcome: returns `Ok(ConstructBlake3BaoHashingSuccessReturn { member })` where `member.declaration.identifier() == HashingIdentifier::Blake3Bao` and `member.port` is a thread-safe `SharedHashingPort` implementing `IHashingPort`.
//!
//! Branches (`IHashingPort::invoke` on private `Blake3BaoHashingConcrete` — envelope, pre-decode receipt acceptance, and receipt decoding):
//! - `BRANCH-INVOKE-RESUME-BY-KEY-REFUSED`: Condition: `payload.envelope` is `HashingInvocationEnvelope::ResumeByKey` (`!payload.kind().admits_in_process_hashing()`).
//!   Decision: inside `"concrete_hashing_blake3_bao.invoke"` carrying `(run_key, stage_id, member_id, operation_kind, invocation_kind)`, refuses key-only resume on `HashingEffectProfile::PureInProcessDeterministic` ahead of any decode or cryptographic work, constructs `Blake3BaoError::new` (`operation: params.operation_kind()`, `disposition: HashingRecoverableDisposition::ValueRefusal`, `kind: Blake3BaoErrorKind::HashingDeclaration(HashingDeclarationError::ViewDoesNotMatchForm)`, empty `unconsumed_single_use_inputs`), lifts via `into_hashing_error()`, and emits a secret-free `tracing::warn!` outcome event recording `duration_micros` and failure metadata.
//!   Dependency: `HashingPortPayload::kind`, `HashingInvocationKind::admits_in_process_hashing`, `HashingPortParams::operation_kind`, `Blake3BaoError::new`, `Blake3BaoError::into_hashing_error`, `tracing::info_span!`, `tracing::warn!`.
//!   Outcome: emits the structured `tracing::warn!` event inside `"concrete_hashing_blake3_bao.invoke"` and returns `Err(HashingError)` with `HashingDisposition::ValueRefusal`, opaque `MemberSource` downcasting to `&Blake3BaoError` (`Blake3BaoErrorKind::HashingDeclaration(HashingDeclarationError::ViewDoesNotMatchForm)`), and empty `unconsumed_single_use_inputs`.
//! - `BRANCH-INVOKE-RECEIPT-ACCEPTANCE-MEMBER-REFUSAL`: Condition: `payload.envelope` is `HashingInvocationEnvelope::Fresh(input)` and pre-decode `accept_hashing_forms` returns a `HashingCompositionRefusal` mapping to a member-originated `Blake3BaoErrorKind` (`SecurityTierMismatch` -> `UnsupportedSecurityTier`, `OptionC1RequiresCtMerkle512` / `UnacceptedObjectRole { ClaimSet }` / `UnacceptedDisclosureMode { Public }` / `UnacceptedByteInputRole { ClaimSetTranscript }` -> `OptionC1Exclusion`, `ConfidentialSourceRequiresSecretOutput` -> `ConfidentialSourcePublicOutput`, `MissingVerificationSecretForKeyedPlaintext` / `UnexpectedVerificationSecret` -> `VerificationSecretPresenceMismatch`, over-ceiling input `FormBoundOutOfRange` -> `InputCeilingExceeded`, or out-of-range output `FormBoundOutOfRange` / `SecretDigestWidthMismatch` -> `OutputByteLengthOutOfRange`).
//!   Decision: invokes `accept_hashing_forms` ahead of every `decode_receipt`, extracts all unconsumed `SingleUseWrapper` inputs by move via `input.into_unconsumed_single_use_wrappers()`, maps the refusal to its matched `Blake3BaoErrorKind` inside `Blake3BaoError::new` (`HashingRecoverableDisposition::ValueRefusal`), lifts via `into_hashing_error()`, and emits a secret-free `tracing::warn!` outcome event inside `"concrete_hashing_blake3_bao.invoke"`.
//!   Dependency: `HashingInput::form`, `accept_hashing_forms`, `HashingInput::into_unconsumed_single_use_wrappers`, `Blake3BaoError::new`, `Blake3BaoError::into_hashing_error`, `tracing::info_span!`, `tracing::warn!`.
//!   Outcome: emits the structured `tracing::warn!` event inside `"concrete_hashing_blake3_bao.invoke"` and returns `Err(HashingError)` with `HashingDisposition::ValueRefusal`, opaque `MemberSource` downcasting to `&Blake3BaoError` carrying the matched `Blake3BaoErrorKind`, and all unconsumed `SingleUseWrapper` inputs preserved by move.
//! - `BRANCH-INVOKE-RECEIPT-ACCEPTANCE-FORM-REFUSAL`: Condition: `payload.envelope` is `HashingInvocationEnvelope::Fresh(input)` and pre-decode `accept_hashing_forms` returns any structural `HashingCompositionRefusal` outside the member-originated subset (`OperationKindMismatch`, `CommitmentSchemeMismatch`, non-`ClaimSet` `UnacceptedObjectRole`, non-`Public` `UnacceptedDisclosureMode`, `UnacceptedCodecKind`, non-`ClaimSetTranscript` `UnacceptedByteInputRole`, `ByteInputRoleMismatch`, `UnacceptedCustomizationMode`, `MissingRequiredCrossSlotRelation`, `SliceRangeExceedsStageLimit`, `OutboardUnsupportedForRootForm`, `UnsupportedRootFormForSliceVerification`, `ExpectedRootSliceMismatch`, `InvalidCustodyChallengeSlotPhase`, `NoUnkeyedCustodyAuditRoleDeclared`, `PublicSourceCannotEmitSecretOutput`, or under-minimum `FormBoundOutOfRange`).
//!   Decision: invokes `accept_hashing_forms` ahead of every `decode_receipt`, projects the refusal onto `HashingReceiptSlot` (`InputSlot(slot)` with that slot's present `HashingSlotForm` whenever the refusal names a present input slot, or `StageInputEnvelope(operation)` with `HashingSlotForm::StageInput(input_form)` otherwise), extracts all unconsumed `SingleUseWrapper` inputs by move via `input.into_unconsumed_single_use_wrappers()`, constructs `HashingError::new` with `HashingErrorOrigin::PreEffectRefusal` (`ValueRefusal`, `ReceiptForm { slot, expected_form: None, received_form }`), and emits a secret-free `tracing::warn!` outcome event inside `"concrete_hashing_blake3_bao.invoke"`.
//!   Dependency: `HashingInput::form`, `accept_hashing_forms`, `HashingInput::into_unconsumed_single_use_wrappers`, `HashingError::new`, `tracing::info_span!`, `tracing::warn!`.
//!   Outcome: emits the structured `tracing::warn!` event inside `"concrete_hashing_blake3_bao.invoke"` and returns `Err(HashingError)` with `HashingDisposition::ValueRefusal`, `HashingRefusalDetail::ReceiptFormRefusal { slot, expected_form: None, received_form }`, and all unconsumed `SingleUseWrapper` inputs preserved by move.
//! - `BRANCH-INVOKE-DECODE-RECEIPT-REFUSAL`: Condition: `payload.envelope` is `HashingInvocationEnvelope::Fresh(input)` whose `input.form()` passes `accept_hashing_forms`, and any input slot's owning `decode_receipt` fails (including `MerkleCommitmentError` lifted into `HashingDeclarationError::MerkleCommitment`, or borrow-only `HashingSingleUseInputProduct::decode_receipt`), or a decoded `PlaintextKeyed` verification secret width differs from `BLAKE3_BAO_CHAINING_VALUE_BYTES` (`32`).
//!   Decision: decodes every input slot before committing any `SingleUseWrapper` or executing cryptographic transforms, moves all unconsumed `SingleUseWrapper` inputs out of `input` untouched, constructs `Blake3BaoError::new` (`ValueRefusal`, `Blake3BaoErrorKind::HashingDeclaration` or `KeyedVerificationSecretWidthMismatch`), lifts via `into_hashing_error()`, and emits a secret-free `tracing::warn!` outcome event inside `"concrete_hashing_blake3_bao.invoke"`.
//!   Dependency: owning `decode_receipt` methods in [`protocol_products::merkle_commitment`] and [`hashing_port::declaration`], `HashingInput::into_unconsumed_single_use_wrappers`, `Blake3BaoError::new`, `Blake3BaoError::into_hashing_error`, `tracing::info_span!`, `tracing::warn!`.
//!   Outcome: emits the structured `tracing::warn!` event inside `"concrete_hashing_blake3_bao.invoke"` and returns `Err(HashingError)` with `HashingDisposition::ValueRefusal`, opaque `MemberSource` downcasting to `&Blake3BaoError` (preserving upstream `HashingDeclarationError` / `MerkleCommitmentError` on `std::error::Error::source`), and all unconsumed `SingleUseWrapper` inputs preserved by move.
//!
//! Branches (`IHashingPort::invoke` on private `Blake3BaoHashingConcrete` — `CommitMerkle`, `ExtractVerifiedSlice`, `VerifySliceProof`, `AnswerCustodyChallenge`, and `AuditCustodyResponse`):
//! - `BRANCH-INVOKE-COMMIT-MERKLE-SUCCESS`: Condition: `params.plan_params` is `HashingStagePlanParams::CommitMerkle { target_root_form, emit_outboard }` (`PlaintextKeyed`, `PlaintextAbsent`, `Ciphertext`, or `Sidecar` under `CommitmentSchemeId::Blake3Bao1k`) and all decoded inputs pass receipt validation.
//!   Decision: on `PlaintextAbsent`, encodes `MerkleRootProduct` (`MerkleRootView::PlaintextAbsent`) with `outboard: None`; on unkeyed `Ciphertext`/`Sidecar`, runs private `bao::encode::outboard` (`0`-byte input supported natively, zero-right-padding the `32`-byte Bao hash into `MERKLE_ROOT_BYTE_LENGTH` `64` bytes for `MerkleRoot::try_new`); on `PlaintextKeyed`, builds the `1 KiB`-leaf left-balanced keyed-`BLAKE3` Merkle root and pre-order `64`-byte parent-node outboard (`u64le(total_byte_length)` prefix) over private `blake3::Hasher::new_keyed(&key_32)` while scrubbing temporary key copies and hashers via `zeroize::Zeroize`; encodes `MerkleRootProduct` and optional `MerkleOutboardProduct` (`emit_outboard == true`) via `try_new` (mapping any encoding or engine failure into `Blake3BaoError` `ValueRefusal`), and emits a secret-free `tracing::info!` completion event inside `"concrete_hashing_blake3_bao.invoke"`.
//!   Dependency: `accept_hashing_forms`, `HashingByteInputProduct::decode_receipt`, `MerkleVerificationSecretProduct::decode_receipt`, private `bao::encode::outboard` and `blake3::Hasher::new_keyed`, `zeroize::Zeroize::zeroize`, `MerkleRoot::try_new`, `MerkleRootProduct::try_new`, `MerkleOutboardProduct::try_new`, `tracing::info_span!`, `tracing::info!`.
//!   Outcome: emits the structured `tracing::info!` completion event inside `"concrete_hashing_blake3_bao.invoke"` and returns `Ok(HashingOutput::CommitMerkle { root, outboard })` matching `expected_output_form`.
//! - `BRANCH-INVOKE-EXTRACT-VERIFIED-SLICE-SUCCESS`: Condition: `params.plan_params` is `HashingStagePlanParams::ExtractVerifiedSlice { max_slice_bytes }`, decoded `object_bytes`, `outboard`, `slice_range`, and optional `verification_secret` satisfy `outboard.total_byte_length == object_bytes.len()`, `outboard.outboard_bytes.len() == expected_outboard_bytes`, valid slice bounds (`(0, 0)` on `0`-byte objects, or `1..=max_slice_bytes` with checked `slice_start + slice_byte_length <= object_bytes.len()`), and verified slice root agreement against `outboard.root`.
//!   Decision: computes spanned leaf indices `[first_leaf_index..=last_leaf_index]`, captures `leading_leaf_prefix_bytes`, `slice_bytes`, and `trailing_leaf_suffix_bytes`, extracts `u64le(total_byte_length)` + pre-order `64`-byte parent nodes into `proof_bytes` (via private `bao::encode::SliceExtractor` + deterministic pre-order split for unkeyed `Ciphertext`/`Sidecar`, or keyed-`BLAKE3` Bao left-balanced subtree traversal for `PlaintextKeyed`), verifies the extracted slice proof against `outboard.root` (via `bao::decode::SliceDecoder` or keyed-`BLAKE3` verification with `subtle::ConstantTimeEq` and `zeroize::Zeroize`), encodes `MerkleVerifiedSliceProduct::try_new` (`V2` `13`-field frame), and emits a secret-free `tracing::info!` completion event inside `"concrete_hashing_blake3_bao.invoke"`.
//!   Dependency: `accept_hashing_forms`, owning `decode_receipt` methods, `CommitmentSchemeId::expected_outboard_byte_length`, private `bao::encode::SliceExtractor` / `bao::decode::SliceDecoder` and `blake3::Hasher::new_keyed`, `subtle::ConstantTimeEq`, `zeroize::Zeroize::zeroize`, `MerkleVerifiedSliceProduct::try_new`, `tracing::info_span!`, `tracing::info!`.
//!   Outcome: emits the structured `tracing::info!` completion event inside `"concrete_hashing_blake3_bao.invoke"` and returns `Ok(HashingOutput::ExtractVerifiedSlice { verified_slice })` matching `expected_output_form`.
//! - `BRANCH-INVOKE-EXTRACT-VERIFIED-SLICE-REFUSAL`: Condition: on `ExtractVerifiedSlice` (after `accept_hashing_forms` and `decode_receipt` succeed), `outboard.total_byte_length != object_bytes.len()` or `outboard.outboard_bytes.len() != expected_outboard_bytes`, `slice_range` overflows `u64`, extends past `object_bytes.len()`, supplies `slice_byte_length == 0` on a non-empty object, or supplies a non-zero range on a `0`-byte object, `outboard.root` fails canonical zero-tail checking or disagrees with the verified slice root (corrupted `object_bytes`, corrupted `outboard_bytes`, or wrong `verification_secret`), or `bao` returns an I/O stream error.
//!   Decision: refuses ahead of output emission with `Blake3BaoErrorKind::OutboardLengthMismatch`, `SliceRangeOutOfBounds`, `NonCanonicalRootPadding`, `VerifiedSliceRootMismatch`, or `BaoEngine { stage: SliceExtract | SliceDecode, category: from_io_error_kind(...) }` (scrubbing temporary key buffers via `zeroize::Zeroize`), lifts via `Blake3BaoError::into_hashing_error()`, and emits a secret-free `tracing::warn!` outcome event inside `"concrete_hashing_blake3_bao.invoke"`.
//!   Dependency: `CommitmentSchemeId::expected_outboard_byte_length`, `Blake3BaoEngineFailureCategory::from_io_error_kind`, `zeroize::Zeroize::zeroize`, `Blake3BaoError::new`, `Blake3BaoError::into_hashing_error`, `tracing::info_span!`, `tracing::warn!`.
//!   Outcome: emits the structured `tracing::warn!` event inside `"concrete_hashing_blake3_bao.invoke"` and returns `Err(HashingError)` with `HashingDisposition::ValueRefusal` and opaque `MemberSource` downcasting to `&Blake3BaoError`.
//! - `BRANCH-INVOKE-VERIFY-SLICE-PROOF-SUCCESS`: Condition: `params.plan_params` is `HashingStagePlanParams::VerifySliceProof { max_slice_bytes }`, decoded `expected_root`, `candidate_slice`, and optional `verification_secret` satisfy `candidate_slice.slice_bytes.len() <= max_slice_bytes`, `candidate_slice.root == expected_root` (compared in constant time via `subtle::ConstantTimeEq`), and cryptographic Bao or keyed-`BLAKE3` verification of `proof_bytes` over `[leading_leaf_prefix_bytes || slice_bytes || trailing_leaf_suffix_bytes]` reproduces `expected_root.as_bytes()[0..32]` with canonical zero tail.
//!   Decision: enforces `candidate_slice.slice_bytes.len() <= max_slice_bytes` and canonical zero-tail padding on `expected_root`, verifies `proof_bytes` and reconstructed full spanned leaves against `expected_root.as_bytes()[0..32]` via private `bao::decode::SliceDecoder` (unkeyed `Ciphertext`/`Sidecar`) or keyed-`BLAKE3` Bao subtree verification with `subtle::ConstantTimeEq` and `zeroize::Zeroize` (`PlaintextKeyed`), confirms decoded spanned leaves equal `[leading_leaf_prefix_bytes || slice_bytes || trailing_leaf_suffix_bytes]`, encodes `HashingVerifiedBytesProduct::try_new`, and emits a secret-free `tracing::info!` completion event inside `"concrete_hashing_blake3_bao.invoke"`.
//!   Dependency: `accept_hashing_forms`, owning `decode_receipt` methods, private `bao::decode::SliceDecoder` and `blake3::Hasher::new_keyed`, `subtle::ConstantTimeEq`, `zeroize::Zeroize::zeroize`, `HashingVerifiedBytesProduct::try_new`, `tracing::info_span!`, `tracing::info!`.
//!   Outcome: emits the structured `tracing::info!` completion event inside `"concrete_hashing_blake3_bao.invoke"` and returns `Ok(HashingOutput::VerifySliceProof { verified_bytes })` matching `expected_output_form`.
//! - `BRANCH-INVOKE-VERIFY-SLICE-PROOF-REFUSAL`: Condition: on `VerifySliceProof` (after `accept_hashing_forms` and `decode_receipt` succeed), `candidate_slice.slice_bytes.len() > max_slice_bytes`, `expected_root` fails canonical zero-tail checking, `candidate_slice.root` disagrees with `expected_root`, corrupted `proof_bytes`, `slice_bytes`, `leading_leaf_prefix_bytes`, `trailing_leaf_suffix_bytes`, or wrong `verification_secret` fails Bao or keyed-`BLAKE3` root verification, or `bao::decode::SliceDecoder` surfaces a non-proof stream error.
//!   Decision: refuses ahead of output emission with `Blake3BaoErrorKind::VerifiedSliceLengthMismatch`, `NonCanonicalRootPadding`, `VerifiedSliceRootMismatch`, or `BaoEngine { stage: SliceDecode, category: from_io_error_kind(...) }` (scrubbing temporary key buffers via `zeroize::Zeroize`), lifts via `Blake3BaoError::into_hashing_error()`, and emits a secret-free `tracing::warn!` outcome event inside `"concrete_hashing_blake3_bao.invoke"`.
//!   Dependency: `Blake3BaoEngineFailureCategory::from_io_error_kind`, `zeroize::Zeroize::zeroize`, `Blake3BaoError::new`, `Blake3BaoError::into_hashing_error`, `tracing::info_span!`, `tracing::warn!`.
//!   Outcome: emits the structured `tracing::warn!` event inside `"concrete_hashing_blake3_bao.invoke"` and returns `Err(HashingError)` with `HashingDisposition::ValueRefusal` and opaque `MemberSource` downcasting to `&Blake3BaoError`.
//! - `BRANCH-INVOKE-ANSWER-CUSTODY-CHALLENGE-SUCCESS`: Condition: `params.plan_params` is `HashingStagePlanParams::AnswerCustodyChallenge { output_codec_kind }`, decoded `object_bytes`, optional `outboard`, `challenge_request`, and optional `verification_secret` satisfy `object_bytes.len() == challenge_request.total_byte_length`, matching `outboard.total_byte_length` and `outboard.root == challenge_request.target_root` when `outboard` is `Some` (or freshly computed root `== challenge_request.target_root` when `outboard` is `None`), in-bounds `challenged_leaf_index < total_leaf_count`, and verified single-leaf proof against `challenge_request.target_root`.
//!   Decision: computes the Bao or keyed-`BLAKE3` outboard on demand when `outboard` is `None` (or validates the supplied `outboard`), extracts `leaf_bytes` and pre-order single-leaf `merkle_path_bytes` (`u64le(total_byte_length)` + ancestor `64`-byte parent nodes of exact length `expected_single_leaf_path_byte_length`), verifies `(merkle_path_bytes, leaf_bytes)` against `challenge_request.target_root` (via `bao::decode::SliceDecoder` or keyed-`BLAKE3` verification with `subtle::ConstantTimeEq` and `zeroize::Zeroize`), encodes `MerkleCustodyChallengeProduct::try_new` (`AuditPacket`), and emits a secret-free `tracing::info!` completion event inside `"concrete_hashing_blake3_bao.invoke"`.
//!   Dependency: `accept_hashing_forms`, owning `decode_receipt` methods, `CommitmentSchemeId::total_leaf_count`, `CommitmentSchemeId::expected_leaf_byte_length`, `CommitmentSchemeId::expected_outboard_byte_length`, private `bao::encode::outboard` / `bao::encode::SliceExtractor` / `bao::decode::SliceDecoder` and `blake3::Hasher::new_keyed`, `subtle::ConstantTimeEq`, `zeroize::Zeroize::zeroize`, `MerkleCustodyChallengeProduct::try_new`, `tracing::info_span!`, `tracing::info!`.
//!   Outcome: emits the structured `tracing::info!` completion event inside `"concrete_hashing_blake3_bao.invoke"` and returns `Ok(HashingOutput::AnswerCustodyChallenge { audit_packet })` matching `expected_output_form`.
//! - `BRANCH-INVOKE-ANSWER-CUSTODY-CHALLENGE-REFUSAL`: Condition: on `AnswerCustodyChallenge` (after `accept_hashing_forms` and `decode_receipt` succeed), `object_bytes.len()` disagrees with `challenge_request.total_byte_length` or `outboard.total_byte_length`, `outboard` byte length disagrees with `expected_outboard_byte_length`, computed or supplied root disagrees with `challenge_request.target_root`, `challenged_leaf_index >= total_leaf_count`, extracted leaf length disagrees with `expected_leaf_byte_length`, single-leaf proof verification fails against `challenge_request.target_root`, or `bao` returns an I/O stream error.
//!   Decision: refuses ahead of output emission with `Blake3BaoErrorKind::OutboardLengthMismatch`, `NonCanonicalRootPadding`, `CustodyChallengeMismatch { field: TotalByteLength | TargetRoot | ChallengedLeafIndex | LeafByteLength | LeafProof }`, or `BaoEngine { stage: OutboardEncode | SliceExtract | CustodyVerify, category: from_io_error_kind(...) }` (scrubbing temporary key buffers via `zeroize::Zeroize`), lifts via `Blake3BaoError::into_hashing_error()`, and emits a secret-free `tracing::warn!` outcome event inside `"concrete_hashing_blake3_bao.invoke"`.
//!   Dependency: `CommitmentSchemeId::total_leaf_count`, `CommitmentSchemeId::expected_leaf_byte_length`, `CommitmentSchemeId::expected_outboard_byte_length`, `Blake3BaoEngineFailureCategory::from_io_error_kind`, `zeroize::Zeroize::zeroize`, `Blake3BaoError::new`, `Blake3BaoError::into_hashing_error`, `tracing::info_span!`, `tracing::warn!`.
//!   Outcome: emits the structured `tracing::warn!` event inside `"concrete_hashing_blake3_bao.invoke"` and returns `Err(HashingError)` with `HashingDisposition::ValueRefusal` and opaque `MemberSource` downcasting to `&Blake3BaoError`.
//! - `BRANCH-INVOKE-AUDIT-CUSTODY-RESPONSE-SUCCESS`: Condition: `params.plan_params` is `HashingStagePlanParams::AuditCustodyResponse`, decoded `challenge_request`, `audit_packet` (decoded with `expected_request: None` so per-field `Blake3BaoCustodyMismatchField` classification runs explicitly), and optional `verification_secret` match across `challenge_nonce`, `target_root`, `total_byte_length`, `challenged_leaf_index`, and `expected_leaf_byte_length`, and cryptographic Bao (`verification_secret: None`) or keyed-`BLAKE3` (`verification_secret: Some`) verification of `(merkle_path_bytes, leaf_bytes)` reproduces `challenge_request.target_root` in constant time.
//!   Decision: verifies `challenge_nonce`, `target_root`, `total_byte_length`, `challenged_leaf_index`, and `leaf_bytes.len()` in sequence, confirms canonical zero-tail padding on `target_root`, verifies the single-leaf path against `target_root.as_bytes()[0..32]` via private `bao::decode::SliceDecoder` or keyed-`BLAKE3` path verification with `subtle::ConstantTimeEq` and `zeroize::Zeroize`, encodes `HashingCustodyAuditOutcomeProduct::try_new`, and emits a secret-free `tracing::info!` completion event inside `"concrete_hashing_blake3_bao.invoke"`.
//!   Dependency: `accept_hashing_forms`, owning `decode_receipt` methods, `CommitmentSchemeId::expected_leaf_byte_length`, private `bao::decode::SliceDecoder` and `blake3::Hasher::new_keyed`, `subtle::ConstantTimeEq`, `zeroize::Zeroize::zeroize`, `HashingCustodyAuditOutcomeProduct::try_new`, `tracing::info_span!`, `tracing::info!`.
//!   Outcome: emits the structured `tracing::info!` completion event inside `"concrete_hashing_blake3_bao.invoke"` and returns `Ok(HashingOutput::AuditCustodyResponse { outcome })` matching `expected_output_form`.
//! - `BRANCH-INVOKE-AUDIT-CUSTODY-RESPONSE-REFUSAL`: Condition: on `AuditCustodyResponse` (after `accept_hashing_forms` and `decode_receipt` succeed), `audit_packet` disagrees with `challenge_request` on `challenge_nonce`, `target_root`, `total_byte_length`, `challenged_leaf_index`, or `leaf_bytes.len()`, `target_root` fails canonical zero-tail checking, single-leaf proof verification fails against `target_root` (corrupted `merkle_path_bytes`, corrupted `leaf_bytes`, or wrong `verification_secret`), or `bao::decode::SliceDecoder` surfaces a non-proof stream error.
//!   Decision: refuses ahead of output emission with `Blake3BaoErrorKind::CustodyChallengeMismatch { field: Nonce | TargetRoot | TotalByteLength | ChallengedLeafIndex | LeafByteLength | LeafProof }`, `NonCanonicalRootPadding`, or `BaoEngine { stage: CustodyVerify, category: from_io_error_kind(...) }` (scrubbing temporary key buffers via `zeroize::Zeroize`), lifts via `Blake3BaoError::into_hashing_error()`, and emits a secret-free `tracing::warn!` outcome event inside `"concrete_hashing_blake3_bao.invoke"`.
//!   Dependency: `Blake3BaoEngineFailureCategory::from_io_error_kind`, `zeroize::Zeroize::zeroize`, `Blake3BaoError::new`, `Blake3BaoError::into_hashing_error`, `tracing::info_span!`, `tracing::warn!`.
//!   Outcome: emits the structured `tracing::warn!` event inside `"concrete_hashing_blake3_bao.invoke"` and returns `Err(HashingError)` with `HashingDisposition::ValueRefusal` and opaque `MemberSource` downcasting to `&Blake3BaoError`.
//!
//! Branches (`IHashingPort::invoke` on private `Blake3BaoHashingConcrete` — `DigestBytes64` and `ExpandXof`):
//! - `BRANCH-INVOKE-DIGEST-BYTES64-SUCCESS`: Condition: `params.plan_params` is `HashingStagePlanParams::DigestBytes64 { expected_security_tier: HashingSecurityTier::Classical128, domain_tag, secret_output_form }` and decoded `public_prefix` plus `source` (`PublicBytes`, `SecretMaterial`, or borrowed `SingleUseMaterial`) pass receipt validation.
//!   Decision: initializes private `blake3::Hasher::new()` (`Uncustomized`) or `blake3::Hasher::new_keyed(&domain_key)` derived via `blake3::Hasher::new_derive_key("chaintorrent.blake3_bao.domain_separated.v1")` over `[u32le(domain_tag.len()), domain_tag]` (`DomainSeparated`, scrubbing `domain_key` via `zeroize::Zeroize`), absorbs optional `public_prefix` (streaming bytes on `Uncustomized`, or `[1_u8, u64le(prefix.len()), prefix]` vs `[0_u8]` on `DomainSeparated`) and borrowed `source` bytes without consuming `SingleUseWrapper` custody yet, and squeezes `BYTES64_DIGEST_BYTE_LENGTH` (`64`) bytes via `finalize_xof().fill(...)` while scrubbing confidential `blake3::Hasher`, `blake3::OutputReader`, and temporary buffers via `zeroize::Zeroize`.
//!   Builds `HashingBytes64DigestProduct::try_new` (public) or `SecretWrapper::try_new` + `HashingSecretXofOutputProduct::try_new` (secret), commits `SingleUseMaterial` via `commit_for_output_emission` solely after output construction succeeds (propagating any wrapper, encoding, or commit error as `Blake3BaoError` `ValueRefusal` with unconsumed `SingleUseWrapper` preserved by move), and emits a secret-free `tracing::info!` completion event inside `"concrete_hashing_blake3_bao.invoke"`.
//!   Dependency: `accept_hashing_forms`, owning `decode_receipt` methods, private `blake3::Hasher`, `zeroize::Zeroize::zeroize`, `SecretWrapper::try_new`, `HashingBytes64DigestProduct::try_new`, `HashingSecretXofOutputProduct::try_new`, `HashingSingleUseInputProduct::commit_for_output_emission`, `Blake3BaoError::from_single_use_commit_error`, `tracing::info_span!`, `tracing::info!`.
//!   Outcome: emits the structured `tracing::info!` completion event inside `"concrete_hashing_blake3_bao.invoke"` and returns `Ok(HashingOutput::DigestBytes64 { digest })` matching `expected_output_form`.
//! - `BRANCH-INVOKE-EXPAND-XOF-SUCCESS`: Condition: `params.plan_params` is `HashingStagePlanParams::ExpandXof { expected_security_tier: HashingSecurityTier::Classical128, domain_tag, output_target }` and decoded `public_prefix` plus `source` (`PublicBytes`, `SecretMaterial`, or borrowed `SingleUseMaterial`) pass receipt validation.
//!   Decision: initializes private `blake3::Hasher` identically to `DigestBytes64` (`Uncustomized` vs `DomainSeparated`), absorbs optional `public_prefix` and borrowed `source` bytes, squeezes exact `output_byte_length` (`1..=BLAKE3_BAO_MAX_XOF_OUTPUT_BYTES`) or `output_secret_form.declared_byte_length()` (`1..=BLAKE3_BAO_MAX_SECRET_XOF_OUTPUT_BYTES`) bytes via `finalize_xof().fill(...)` while scrubbing confidential `blake3::Hasher`, `blake3::OutputReader`, and temporary buffers via `zeroize::Zeroize`, builds `HashingXofOutputProduct::try_new` (public) or `SecretWrapper::try_new` + `HashingSecretXofOutputProduct::try_new` (secret), commits `SingleUseMaterial` via `commit_for_output_emission` solely after output construction succeeds (propagating any wrapper, encoding, or commit error as `Blake3BaoError` `ValueRefusal` with unconsumed `SingleUseWrapper` preserved by move), and emits a secret-free `tracing::info!` completion event inside `"concrete_hashing_blake3_bao.invoke"`.
//!   Dependency: `accept_hashing_forms`, owning `decode_receipt` methods, private `blake3::Hasher`, `zeroize::Zeroize::zeroize`, `SecretWrapper::try_new`, `HashingXofOutputProduct::try_new`, `HashingSecretXofOutputProduct::try_new`, `HashingSingleUseInputProduct::commit_for_output_emission`, `Blake3BaoError::from_single_use_commit_error`, `tracing::info_span!`, `tracing::info!`.
//!   Outcome: emits the structured `tracing::info!` completion event inside `"concrete_hashing_blake3_bao.invoke"` and returns `Ok(HashingOutput::ExpandXof { xof_output })` matching `expected_output_form`.

mod acceptance_mapping;
mod bao_engine;
mod custody_ops;
mod digest_ops;
mod dispatch;
mod interface;
mod keyed_engine;
mod merkle_ops;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod telemetry;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_acceptance_and_decode;
#[cfg(test)]
mod test_contracts;
#[cfg(test)]
mod test_custody_and_digest;
#[cfg(test)]
mod test_decode_and_bounds;
#[cfg(test)]
mod test_digest;
#[cfg(test)]
mod test_keyed_slices;
#[cfg(test)]
mod test_merkle_and_slices;
#[cfg(test)]
mod test_telemetry;

use std::sync::Arc;

use hashing_port::acceptance::{
    HashingAcceptanceDeps, HashingAcceptanceParams, HashingAcceptancePayload, accept_hashing_forms,
};
use hashing_port::call::HashingCallMember;
use hashing_port::declaration::HashingDeclarationError;
use hashing_port::error::{
    HashingError, HashingErrorConstructorParams, HashingErrorOrigin, HashingRecoverableDisposition,
    HashingRecoverableRefusalDetail,
};
use hashing_port::port::{
    HashingInvocationEnvelope, HashingPortParams, HashingPortPayload, HashingPortReturn,
    IHashingPort, SharedHashingPort,
};

use crate::declaration::{
    BLAKE3_BAO_COMMITMENT_SCHEME_ID, BLAKE3_BAO_IDENTIFIER, BLAKE3_BAO_SECURITY_TIER,
    Blake3BaoDeclarationDeps, Blake3BaoDeclarationParams, Blake3BaoDeclarationPayload,
    blake3_bao_declaration,
};
use crate::error::{Blake3BaoError, Blake3BaoErrorConstructorParams, Blake3BaoErrorKind};

use self::acceptance_mapping::{AcceptanceRefusalClassification, classify_acceptance_refusal};
use self::dispatch::dispatch_accepted_operation;
use self::interface::Blake3BaoHashingConcrete;
use self::telemetry::{InvokeTimer, build_invoke_span, emit_err_event, emit_ok_event};

pub use self::interface::{
    ConstructBlake3BaoHashingDeps, ConstructBlake3BaoHashingErrorReturn,
    ConstructBlake3BaoHashingFn, ConstructBlake3BaoHashingParams, ConstructBlake3BaoHashingPayload,
    ConstructBlake3BaoHashingReturn, ConstructBlake3BaoHashingSuccessReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    ConstructBlake3BaoHashingDepsOverrides, ConstructBlake3BaoHashingParamsOverrides,
    ConstructBlake3BaoHashingPayloadOverrides, ConstructBlake3BaoHashingSuccessReturnOverrides,
    build_construct_blake3_bao_hashing_deps, build_construct_blake3_bao_hashing_params,
    build_construct_blake3_bao_hashing_payload, build_construct_blake3_bao_hashing_success_return,
    mock_construct_blake3_bao_hashing,
};

/// Post-fold standalone four-slot constructor assembling the `HashingIdentifier::Blake3Bao`
/// [`HashingCallMember`] (`declaration` + `SharedHashingPort`) from an already-admitted
/// [`crate::settings::Blake3BaoSettings`] token.
///
/// # Examples
///
/// ```
/// // Covers: CR-02, CR-11, E93, BRANCH-CONSTRUCT-BLAKE3-BAO-HASHING, BRANCH-INVOKE-COMMIT-MERKLE-SUCCESS, BRANCH-INVOKE-EXTRACT-VERIFIED-SLICE-SUCCESS, BRANCH-INVOKE-VERIFY-SLICE-PROOF-SUCCESS, BRANCH-INVOKE-DIGEST-BYTES64-SUCCESS, BRANCH-INVOKE-EXPAND-XOF-SUCCESS
/// // Contract: construct_blake3_bao_hashing constructs a Blake3Bao HashingCallMember executing verified-streaming Ciphertext Bao commitments, slice proofs, and BLAKE3 DigestBytes64/ExpandXof over &dyn IHashingPort.
/// // Arrange: admitted Blake3BaoSettings from {}, StageIdempotencyKey, a 2_048-byte ciphertext payload, and empty uncustomized digest input.
/// // Act: construct the member, commit ciphertext with outboard, extract and verify a slice proof, and compute DigestBytes64 and ExpandXof.
/// // Assert: declaration reports Blake3Bao/Blake3Bao1k/Classical128, verified slice bytes equal the exact source slice, and ExpandXof starts with DigestBytes64.
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use concrete_hashing_blake3_bao::concrete::{
///     ConstructBlake3BaoHashingDeps, ConstructBlake3BaoHashingParams,
///     ConstructBlake3BaoHashingPayload, construct_blake3_bao_hashing,
/// };
/// use concrete_hashing_blake3_bao::settings::{
///     AdmitBlake3BaoSettingsDeps, AdmitBlake3BaoSettingsParams, admit_blake3_bao_settings,
/// };
/// use hashing_port::declaration::{
///     DecodeHashingBytes64DigestParams, DecodeHashingVerifiedBytesParams,
///     DecodeHashingXofOutputParams, HashingByteInputForm, HashingByteInputProduct,
///     HashingByteInputProductConstructorParams, HashingByteInputRole, HashingByteInputView,
///     HashingCustomizationMode, HashingDigestOutput, HashingDigestSourceInput, HashingDomainTag,
///     HashingDomainTagConstructorParams, HashingIdentifier, HashingInput, HashingOutput,
///     HashingSecurityTier, HashingSliceRangeForm, HashingSliceRangeProduct,
///     HashingSliceRangeProductConstructorParams, HashingSliceRangeView, HashingStagePlanParams,
///     HashingVerifiedBytesView, HashingXofOutputEnvelope, HashingXofOutputTarget,
/// };
/// use hashing_port::port::{HashingInvocationEnvelope, HashingPortParams, HashingPortPayload};
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MerkleCodecKind, MerkleRootForm,
/// };
///
/// // Arrange
/// let settings = admit_blake3_bao_settings(
///     &AdmitBlake3BaoSettingsDeps {},
///     AdmitBlake3BaoSettingsParams {},
///     serde_json::json!({}),
/// )?
/// .settings;
/// let member = construct_blake3_bao_hashing(
///     &ConstructBlake3BaoHashingDeps {},
///     ConstructBlake3BaoHashingParams {},
///     ConstructBlake3BaoHashingPayload { settings },
/// )?
/// .member;
/// let key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let payload: Vec<u8> = (0..2_048).map(|idx| (idx % 251) as u8).collect();
/// let ct_input = HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
///     form: HashingByteInputForm {
///         input_role: HashingByteInputRole::EncryptedPayload,
///         max_payload_bytes: 4_096,
///     },
///     view: HashingByteInputView {
///         input_role: HashingByteInputRole::EncryptedPayload,
///         payload_bytes: payload.clone(),
///     },
/// })?;
/// let slice_range = HashingSliceRangeProduct::try_new(HashingSliceRangeProductConstructorParams {
///     form: HashingSliceRangeForm {
///         max_slice_bytes: 1_024,
///     },
///     view: HashingSliceRangeView {
///         slice_start: 500,
///         slice_byte_length: 700,
///     },
/// })?;
/// let uncustomized = HashingDomainTag::try_new(HashingDomainTagConstructorParams {
///     customization_mode: HashingCustomizationMode::Uncustomized,
///     tag_bytes: Vec::new(),
/// })?;
/// let empty_msg = HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
///     form: HashingByteInputForm {
///         input_role: HashingByteInputRole::DomainMessage,
///         max_payload_bytes: 64,
///     },
///     view: HashingByteInputView {
///         input_role: HashingByteInputRole::DomainMessage,
///         payload_bytes: Vec::new(),
///     },
/// })?;
///
/// // Act
/// let HashingOutput::CommitMerkle {
///     root,
///     outboard: Some(outboard),
/// } = member.port.invoke(
///     HashingPortParams {
///         plan_params: HashingStagePlanParams::CommitMerkle {
///             target_root_form: MerkleRootForm::Ciphertext {
///                 scheme_id: CommitmentSchemeId::Blake3Bao1k,
///                 codec_kind: MerkleCodecKind::FieldFrame,
///             },
///             emit_outboard: true,
///         },
///     },
///     HashingPortPayload {
///         idempotency_key: key,
///         envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
///             payload_bytes: ct_input.clone(),
///             verification_secret: None,
///         }),
///     },
/// )?
/// else {
///     return Err("expected CommitMerkle with outboard".into());
/// };
/// let HashingOutput::ExtractVerifiedSlice { verified_slice } = member.port.invoke(
///     HashingPortParams {
///         plan_params: HashingStagePlanParams::ExtractVerifiedSlice {
///             max_slice_bytes: 1_024,
///         },
///     },
///     HashingPortPayload {
///         idempotency_key: key,
///         envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExtractVerifiedSlice {
///             object_bytes: ct_input,
///             outboard,
///             slice_range,
///             verification_secret: None,
///         }),
///     },
/// )?
/// else {
///     return Err("expected ExtractVerifiedSlice".into());
/// };
/// let HashingOutput::VerifySliceProof { verified_bytes } = member.port.invoke(
///     HashingPortParams {
///         plan_params: HashingStagePlanParams::VerifySliceProof {
///             max_slice_bytes: 1_024,
///         },
///     },
///     HashingPortPayload {
///         idempotency_key: key,
///         envelope: HashingInvocationEnvelope::Fresh(HashingInput::VerifySliceProof {
///             expected_root: root,
///             candidate_slice: verified_slice,
///             verification_secret: None,
///         }),
///     },
/// )?
/// else {
///     return Err("expected VerifySliceProof".into());
/// };
/// let HashingVerifiedBytesView::Ciphertext {
///     verified_bytes: verified_slice_bytes,
///     ..
/// } = verified_bytes
///     .decode_receipt(DecodeHashingVerifiedBytesParams {
///         accepted_form: verified_bytes.form(),
///     })?
///     .view
/// else {
///     return Err("expected Ciphertext verified bytes".into());
/// };
/// let HashingOutput::DigestBytes64 {
///     digest: HashingDigestOutput::PublicDigest(digest_prod),
/// } = member.port.invoke(
///     HashingPortParams {
///         plan_params: HashingStagePlanParams::DigestBytes64 {
///             expected_security_tier: HashingSecurityTier::Classical128,
///             domain_tag: uncustomized.clone(),
///             secret_output_form: None,
///         },
///     },
///     HashingPortPayload {
///         idempotency_key: key,
///         envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
///             public_prefix: None,
///             source: HashingDigestSourceInput::PublicBytes(empty_msg.clone()),
///         }),
///     },
/// )?
/// else {
///     return Err("expected PublicDigest".into());
/// };
/// let HashingOutput::ExpandXof {
///     xof_output: HashingXofOutputEnvelope::PublicStream(xof_prod),
/// } = member.port.invoke(
///     HashingPortParams {
///         plan_params: HashingStagePlanParams::ExpandXof {
///             expected_security_tier: HashingSecurityTier::Classical128,
///             domain_tag: uncustomized,
///             output_target: HashingXofOutputTarget::PublicBytes {
///                 output_byte_length: 96,
///             },
///         },
///     },
///     HashingPortPayload {
///         idempotency_key: key,
///         envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExpandXof {
///             public_prefix: None,
///             source: HashingDigestSourceInput::PublicBytes(empty_msg),
///         }),
///     },
/// )?
/// else {
///     return Err("expected PublicStream".into());
/// };
/// let digest_bytes = digest_prod
///     .decode_receipt(DecodeHashingBytes64DigestParams {
///         accepted_form: digest_prod.form(),
///     })?
///     .view
///     .digest_bytes;
/// let xof_bytes = xof_prod
///     .decode_receipt(DecodeHashingXofOutputParams {
///         accepted_form: xof_prod.form(),
///     })?
///     .view
///     .output_bytes;
///
/// // Assert
/// assert_eq!(member.declaration.identifier(), HashingIdentifier::Blake3Bao);
/// assert_eq!(verified_slice_bytes, &payload[500..1_200]);
/// assert_eq!(&digest_bytes[..4], &[0xAF, 0x13, 0x49, 0xB9]);
/// assert_eq!(&xof_bytes[..64], &digest_bytes);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn construct_blake3_bao_hashing(
    deps: &ConstructBlake3BaoHashingDeps,
    params: ConstructBlake3BaoHashingParams,
    payload: ConstructBlake3BaoHashingPayload,
) -> ConstructBlake3BaoHashingReturn {
    let ConstructBlake3BaoHashingDeps {} = *deps;
    let ConstructBlake3BaoHashingParams {} = params;

    let span = tracing::debug_span!(
        "construct_blake3_bao_hashing",
        member = BLAKE3_BAO_IDENTIFIER.name(),
        commitment_scheme = BLAKE3_BAO_COMMITMENT_SCHEME_ID.name(),
        security_tier = BLAKE3_BAO_SECURITY_TIER.name(),
    );
    let _entered = span.enter();

    let declaration = blake3_bao_declaration(
        &Blake3BaoDeclarationDeps {},
        Blake3BaoDeclarationParams {},
        Blake3BaoDeclarationPayload {
            settings: payload.settings,
        },
    )?
    .declaration;

    let port: SharedHashingPort = Arc::new(Blake3BaoHashingConcrete {
        declaration: declaration.clone(),
    });
    let member = HashingCallMember { declaration, port };

    tracing::debug!(
        member = BLAKE3_BAO_IDENTIFIER.name(),
        commitment_scheme = BLAKE3_BAO_COMMITMENT_SCHEME_ID.name(),
        security_tier = BLAKE3_BAO_SECURITY_TIER.name(),
        outcome = "constructed",
        "constructed BLAKE3/Bao hashing member"
    );

    Ok(ConstructBlake3BaoHashingSuccessReturn { member })
}

const _: ConstructBlake3BaoHashingFn = construct_blake3_bao_hashing;

impl IHashingPort for Blake3BaoHashingConcrete {
    fn invoke(&self, params: HashingPortParams, payload: HashingPortPayload) -> HashingPortReturn {
        let timer = InvokeTimer::start();
        let span = build_invoke_span(&params, &payload);
        let _entered = span.enter();

        let outcome = self.invoke_inner(params, payload);
        let duration_micros = timer.elapsed_micros();
        match &outcome {
            Ok(output) => emit_ok_event(duration_micros, output),
            Err(error) => emit_err_event(duration_micros, error),
        }
        outcome
    }
}

impl Blake3BaoHashingConcrete {
    fn invoke_inner(
        &self,
        params: HashingPortParams,
        payload: HashingPortPayload,
    ) -> HashingPortReturn {
        let operation = params.operation_kind();
        if !payload.kind().admits_in_process_hashing() {
            return Err(Blake3BaoError::new(Blake3BaoErrorConstructorParams {
                operation,
                disposition: HashingRecoverableDisposition::ValueRefusal,
                kind: Blake3BaoErrorKind::HashingDeclaration(
                    HashingDeclarationError::ViewDoesNotMatchForm,
                ),
                unconsumed_single_use_inputs: Vec::new(),
            })
            .into_hashing_error());
        }

        let input = match payload.envelope {
            HashingInvocationEnvelope::Fresh(input) => input,
            HashingInvocationEnvelope::ResumeByKey => {
                return Err(Blake3BaoError::new(Blake3BaoErrorConstructorParams {
                    operation,
                    disposition: HashingRecoverableDisposition::ValueRefusal,
                    kind: Blake3BaoErrorKind::HashingDeclaration(
                        HashingDeclarationError::ViewDoesNotMatchForm,
                    ),
                    unconsumed_single_use_inputs: Vec::new(),
                })
                .into_hashing_error());
            }
        };

        let input_form = input.form();
        let expected_output_form = match accept_hashing_forms(
            &HashingAcceptanceDeps,
            HashingAcceptanceParams {
                member_declaration: self.declaration.clone(),
                stage_params: params.plan_params.clone(),
            },
            HashingAcceptancePayload { input_form },
        ) {
            Ok(form) => form,
            Err(refusal) => {
                let recovered = input.into_unconsumed_single_use_wrappers();
                return match classify_acceptance_refusal(operation, input_form, refusal) {
                    AcceptanceRefusalClassification::MemberRefusal(kind) => {
                        Err(Blake3BaoError::new(Blake3BaoErrorConstructorParams {
                            operation,
                            disposition: HashingRecoverableDisposition::ValueRefusal,
                            kind,
                            unconsumed_single_use_inputs: recovered,
                        })
                        .into_hashing_error())
                    }
                    AcceptanceRefusalClassification::StructuralFormRefusal(target) => {
                        Err(HashingError::new(HashingErrorConstructorParams {
                            origin: HashingErrorOrigin::PreEffectRefusal {
                                disposition: HashingRecoverableDisposition::ValueRefusal,
                                detail: HashingRecoverableRefusalDetail::ReceiptForm {
                                    slot: target.slot,
                                    expected_form: None,
                                    received_form: target.received_form,
                                },
                                unconsumed_single_use_inputs: recovered,
                            },
                        }))
                    }
                };
            }
        };

        dispatch_accepted_operation(params.plan_params, input, expected_output_form)
    }
}
