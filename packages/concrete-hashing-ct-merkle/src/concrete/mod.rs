//! `CT-MERKLE-512-4K-V1` `IHashingPort` concrete implementation dispatching verified-streaming Merkle commitments, outboard, slice, and custody-challenge verification, raw `bytes64` digests, and extendable-output `XOF` derivation, proven against NIST CAVP vectors and `hashing-port` contract runners.
//!
//! Composes [`crate::settings`], [`crate::declaration`], [`crate::error`], [`crate::tree_engine`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::merkle_commitment`], [`hashing_port::declaration`], [`hashing_port::error`], [`hashing_port::port`], [`hashing_port::acceptance`], and [`hashing_port::call`].
//!
//! This top-level concrete folder implements the synchronous dynamically dispatchable `IHashingPort` trait from [`hashing_port::port`] for `HashingIdentifier::CtMerkle` (`CommitmentSchemeId::CtMerkle512_4kV1`, `HashingSecurityTier::PostQuantumCategory5`), with zero production consumers outside composition roots, zero sibling concrete or adapter dependencies, zero process-boundary handles, and zero `tiny-keccak` vendor types crossing the crate boundary.
//! Rationale: separating boundary product receipt acceptance, receipt decoding, private concrete input/output mapping, single-use input commit ordering, and direct workspace `tracing` instrumentation in this concrete folder from the `pub(crate)` `Keccak-f[1600]` tree and sponge engine in [`crate::tree_engine`] enforces pre-decode form acceptance against [`hashing_port::acceptance`], guarantees every unconsumed `SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`] returns intact by move on any pre-effect `ValueRefusal`, keeps vendor sponge state private to the package, and proves full `hashing-port` producer/consumer contract conformance alongside deterministic `criterion` `bench.rs` throughput measurements (`E93`).
//!
//! Requirements:
//! - `CR-02`
//! - `CR-11`
//! - `EC-02`
//! - `SW-04`
//! - `E93`
//!
//! Architectural surface and owned types:
//! - Post-fold concrete constructor parameters and `IHashingPort` concrete struct (implementing zero `Default` trait in production code and hosting zero standalone exported functions beside the concrete struct):
//!   - `CtMerkleHashingConcreteConstructorParams { pub settings: CtMerkleSettings, pub declaration: CtMerkleDeclaration }` (`Clone`, `Debug`, `PartialEq`, `Eq`), pairing the admitted zero-setting token from [`crate::settings`] with the validated static `CT-MERKLE-512-4K-V1` declaration from [`crate::declaration`].
//!   - `CtMerkleHashingConcrete` (`Clone`, custom secret-free `std::fmt::Debug` rendering `settings` and `declaration` metadata alone, `Send + Sync + 'static`) holding private `settings: CtMerkleSettings` and private `declaration: CtMerkleDeclaration`:
//!     - `CtMerkleHashingConcrete::new(params: CtMerkleHashingConcreteConstructorParams) -> Self`: total infallible post-fold constructor (rationale: `CtMerkleSettings` is already a sealed zero-setting token fixed to `HashingIdentifier::CtMerkle` and `CtMerkleDeclaration` is already a sealed `CT-MERKLE-512-4K-V1` declaration fixed to `HashingIdentifier::CtMerkle`, `CommitmentSchemeId::CtMerkle512_4kV1`, and `HashingSecurityTier::PostQuantumCategory5`, so every `(settings, declaration)` pair is valid by construction with zero fallible runtime branch and zero `unwrap`/`expect`/`panic`).
//!     - Read-only metadata accessors: `settings(&self) -> CtMerkleSettings`, `declaration(&self) -> &CtMerkleDeclaration`, and `member_declaration(&self) -> &HashingMemberDeclaration`.
//!     - `impl IHashingPort for CtMerkleHashingConcrete`: synchronous `invoke(&self, params: HashingPortParams, payload: HashingPortPayload) -> HashingPortReturn` (reusing `IHashingPort`, `HashingPortParams`, `HashingPortPayload`, and `HashingPortReturn` from [`hashing_port::port`], returning `HashingOutput` from [`hashing_port::declaration`] or `HashingError` from [`hashing_port::error`] directly with zero per-function return wrapper).
//! - Private concrete-boundary translation, decode-before-commit single-use custody, and direct workspace `tracing` instrumentation:
//!   - Direct `tracing::info_span!("concrete_hashing_ct_merkle.invoke", ...)` carrying `run_key` (lowercase hex of `payload.idempotency_key.correlation_id()` from [`boundary_wrappers::idempotency_primitives`]), `stage_id` (`"<scope_kind>:<stage_identity_digest_hex>"` over `scope_kind().name()` and `stage_identity_digest()`), `member_id = CT_MERKLE_MEMBER_IDENTIFIER.name()`, `operation_kind = params.operation_kind().name()`, and `invocation_kind = payload.kind().name()`, emitting secret-free structured `tracing::info!` completion events (carrying `operation_kind` and closed `output_form_kind`) and `tracing::warn!` failure events (carrying `disposition`, `cause_kind`, `unconsumed_single_use_count`, and closed `CtMerkleFailureCategory::name` or `HashingReceiptSlot`/`HashingSlotForm` descriptors with zero secret, single-use, or raw payload bytes).
//!   - Private concrete input/output types inside `concrete` hold decoded typed views from [`protocol_products::merkle_commitment`] and [`hashing_port::declaration`] prior to calling `execute_ct_merkle_tree_engine` ([`crate::tree_engine`]), map `MerkleCommitmentError` through `CtMerkleError::HashingDeclaration(HashingDeclarationError::MerkleCommitment(_))` ([`crate::error`]) so full `Error::source` chains remain intact, scrub any temporary concatenated `public_prefix || source` buffer via `zeroize::Zeroize::zeroize` on every exit path whenever `source` carries `SecretMaterial` or `SingleUseMaterial`, and encode every emitted boundary product exclusively via its owning `try_new` encoder ahead of committing single-use custody.
//!   - Single-use custody ordering: on `DigestBytes64` and `ExpandXof`, `HashingSingleUseInputProduct` is borrowed non-consumingly via `decode_receipt` while all inputs decode, the sponge executes, and the complete output product is encoded; `HashingSingleUseInputProduct::commit_for_output_emission` runs solely after output encoding succeeds, and any prior refusal (including `accept_hashing_forms`, `public_prefix` decoding, single-use form admission/decoding, engine execution, output encoding, or `SingleUseCommitError`) returns the unconsumed `SingleUseWrapper` intact by move inside `HashingError` (`ValueRefusal`) via `CtMerkleSingleUseRecovery` ([`crate::error`]).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned constructor-params and real-instance builders (`#[derive(Default)]` strictly on `*Overrides`; never mocking or invalidating `CtMerkleHashingConcrete`): `CtMerkleHashingConcreteConstructorParamsOverrides { pub settings: Option<CtMerkleSettings>, pub declaration: Option<CtMerkleDeclaration> }`, `build_ct_merkle_hashing_concrete_constructor_params` (defaulting via `build_ct_merkle_settings` from [`crate::settings`] and `build_ct_merkle_declaration` from [`crate::declaration`]), and `build_ct_merkle_hashing_concrete` (constructing a real `CtMerkleHashingConcrete` via `CtMerkleHashingConcrete::new`).
//! - Verification suites (`#[cfg(test)]`) and external `[[bench]]` target `src/concrete/bench.rs` (`harness = false`, `required-features = ["test-support"]`, never declared via `mod bench;` in `mod.rs`):
//!   - Unit tests cover every `Requirements:` tag and branch tag across `FIPS 202` `SHAKE256` and `NIST SP 800-185` `cSHAKE256`/`KMAC256` known-answer vectors (`CR-11`), `0`-byte, single-leaf, multi-leaf, `16 KiB`/`4 MiB` (`1_416`-byte proof), non-leaf-aligned boundary-witness, and `5,256`-byte `9`-level `4 KiB`-leaf audit-packet flows across Option C1 `Public`/`Keyed`/`Absent` modes and `FieldFrame`/`EvmAbi` codecs, all corruption and refusal dispositions with opaque `&CtMerkleError` downcasting and intact `SingleUseWrapper` move recovery, and reusable `run_hashing_producer_contract` and `run_hashing_consumer_contract` runners from [`hashing_port::call`].
//!   - External `criterion` `src/concrete/bench.rs` (`E93`) exercises only public and `test-support` surfaces via `CtMerkleHashingConcrete` and `call_hashing` ([`hashing_port::call`]), measuring deterministic synchronous CPU throughput and latency across `4 KiB`-leaf and multi-leaf `CommitMerkle` (`Public` `cSHAKE256-512` and `Keyed` `KMAC256` with `3.125%` outboard), `16 KiB`/`4 MiB` `ExtractVerifiedSlice`/`VerifySliceProof`, `5,256`-byte `9`-level `AnswerCustodyChallenge`/`AuditCustodyResponse`, and `DigestBytes64`/`ExpandXof`.
//!   - Zero fuzz target is declared on `concrete`: untrusted JSON settings admission is fuzzed in [`crate::settings`], and untrusted boundary product encodings are fuzzed at their owning receipt decoders in [`protocol_products::merkle_commitment`] and [`hashing_port::declaration`].
//!
//! Branches (`CtMerkleHashingConcrete::new`, `settings`, `declaration`, `member_declaration`, `Clone`, and `std::fmt::Debug`):
//! - `BRANCH-CONCRETE-CONSTRUCT-ACCESSORS-AND-DIAGNOSTICS`: Condition: `CtMerkleHashingConcrete::new` constructs a post-fold concrete from `CtMerkleHashingConcreteConstructorParams { settings, declaration }`, or `settings`, `declaration`, `member_declaration`, `Clone::clone`, or `std::fmt::Debug::fmt` is invoked on `CtMerkleHashingConcrete`.
//!   Decision: moves `params.settings` and `params.declaration` directly into private fields without fallible checks or hidden defaults, projects copies or borrows via `settings`, `declaration`, and `CtMerkleDeclaration::member_declaration`, clones metadata cleanly, and renders only `settings` and `declaration` metadata in `Debug` with zero secret material.
//!   Dependency: `CtMerkleDeclaration::member_declaration`, `CtMerkleSettings::fmt`, `CtMerkleDeclaration::fmt`, `std::fmt::Formatter::debug_struct`.
//!   Outcome: returns `CtMerkleHashingConcrete`, `CtMerkleSettings`, `&CtMerkleDeclaration`, `&HashingMemberDeclaration`, or deterministic secret-free `std::fmt::Result`.
//!
//! Branches (`IHashingPort::invoke` — pre-dispatch `ResumeByKey` and on-receipt `accept_hashing_forms` gates):
//! - `BRANCH-INVOKE-RESUME-BY-KEY-REFUSED`: Condition: `payload.envelope` is `HashingInvocationEnvelope::ResumeByKey` (`!payload.kind().admits_in_process_hashing()`).
//!   Decision: inside the `"concrete_hashing_ct_merkle.invoke"` `tracing` span carrying `(run_key, stage_id, member_id, operation_kind, invocation_kind)`, refuses key-only resume ahead of acceptance, receipt decoding, and tree-engine execution by lifting `CtMerkleError::ResumeByKeyUnsupported { operation: params.operation_kind() }` with `CtMerkleSingleUseRecovery::Empty` and emitting a secret-free `tracing::warn!` event.
//!   Dependency: `HashingPortPayload::kind`, `HashingInvocationKind::admits_in_process_hashing`, `HashingPortParams::operation_kind`, `CtMerkleError::into_hashing_error`, `tracing::info_span!`, `tracing::warn!`.
//!   Outcome: returns `Err(HashingError)` (`HashingDisposition::ValueRefusal`, `HashingErrorCause::MemberSource` for `HashingIdentifier::CtMerkle` downcasting to `&CtMerkleError::ResumeByKeyUnsupported { operation }`, and empty `unconsumed_single_use_inputs`).
//! - `BRANCH-INVOKE-RECEIPT-ACCEPTANCE-REFUSED`: Condition: `payload.envelope` is `HashingInvocationEnvelope::Fresh(input)` and `accept_hashing_forms` returns `Err(composition_refusal)` for `self.declaration.member_declaration()`, `params.plan_params`, and `input.form()`.
//!   Decision: inside `"concrete_hashing_ct_merkle.invoke"`, refuses unaccepted stage-plan or slot-form descriptors ahead of every product `decode_receipt` and ahead of `execute_ct_merkle_tree_engine`, projecting `composition_refusal` onto `HashingReceiptSlot::InputSlot(slot)` with that slot's present `HashingSlotForm` whenever `composition_refusal` names a present input slot (`CommitmentSchemeMismatch`, `UnacceptedCodecKind`, `UnacceptedByteInputRole`, `ByteInputRoleMismatch`, `FormBoundOutOfRange` with `Some(slot)`, `SliceRangeExceedsStageLimit`, `UnsupportedRootFormForSliceVerification`, `UnexpectedVerificationSecret`, `ExpectedRootSliceMismatch`, or `InvalidCustodyChallengeSlotPhase`) and `HashingReceiptSlot::StageInputEnvelope(params.operation_kind())` with `HashingSlotForm::StageInput(input_form)` otherwise.
//!   Moves unconsumed `SingleUseWrapper` inputs out of `input` via `HashingInput::into_unconsumed_single_use_wrappers` into `HashingError::new` (`HashingErrorOrigin::PreEffectRefusal`, `HashingRecoverableDisposition::ValueRefusal`, `HashingRecoverableRefusalDetail::ReceiptForm`) and emits a secret-free `tracing::warn!` event.
//!   Dependency: `HashingInput::form`, `CtMerkleDeclaration::member_declaration`, `accept_hashing_forms`, `HashingPortParams::operation_kind`, `HashingInput::into_unconsumed_single_use_wrappers`, `HashingError::new`, `tracing::info_span!`, `tracing::warn!`.
//!   Outcome: returns `Err(HashingError)` (`HashingDisposition::ValueRefusal`, `HashingRefusalDetail::ReceiptFormRefusal { slot, expected_form: None, received_form }`, and all unconsumed `SingleUseWrapper` inputs preserved by move).
//!
//! Branches (`IHashingPort::invoke` — `CommitMerkle`):
//! - `BRANCH-COMMIT-MERKLE-RECEIPT-OR-ENGINE-REFUSED`: Condition: accepted `CommitMerkle` receives a malformed `payload_bytes` or `verification_secret` boundary encoding, fails `admit_verification_secret_form` or `resolve_tree_compression_mode`, fails `execute_ct_merkle_tree_engine` (`BuildOutboard`, such as `OutboardExceedsCapacity`, `AllZeroMerkleRoot`, or `VerificationSecretLengthMismatch`), or fails `MerkleRootProduct::try_new` or `MerkleOutboardProduct::try_new`.
//!   Decision: decodes every supplied input receipt (including `payload_bytes` under `PlaintextAbsent`) before dispatching, wraps `HashingDeclarationError` and `MerkleCommitmentError` into `CtMerkleError` preserving `Error::source`, lifts `CtMerkleError` via `into_hashing_error` (`CtMerkleSingleUseRecovery::Empty`), and emits a secret-free `tracing::warn!` event.
//!   Dependency: `CtMerkleDeclaration::resolve_tree_compression_mode`, `CtMerkleDeclaration::admit_verification_secret_form`, `HashingByteInputProduct::decode_receipt`, `MerkleVerificationSecretProduct::decode_receipt`, `execute_ct_merkle_tree_engine`, `MerkleRootProduct::try_new`, `MerkleOutboardProduct::try_new`, `CtMerkleError::into_hashing_error`, `tracing::warn!`.
//!   Outcome: returns `Err(HashingError)` (`HashingDisposition::ValueRefusal`, `HashingErrorCause::MemberSource` for `HashingIdentifier::CtMerkle` downcasting to `&CtMerkleError`, and empty `unconsumed_single_use_inputs`).
//! - `BRANCH-COMMIT-MERKLE-ABSENT-SUCCESS`: Condition: accepted `CommitMerkle` targets `MerkleRootForm::PlaintextAbsent { codec_kind }` with `emit_outboard == false`, `verification_secret: None`, and a valid decoded `payload_bytes` receipt.
//!   Decision: resolves `CtMerkleTreeCompressionMode::AbsentSentinel`, omits tree hashing without calling `execute_ct_merkle_tree_engine`, encodes `MerkleRootProduct` over `MerkleRootView::PlaintextAbsent`, and emits a secret-free `tracing::info!` completion event.
//!   Dependency: `CtMerkleDeclaration::resolve_tree_compression_mode`, `HashingByteInputProduct::decode_receipt`, `MerkleRootProduct::try_new`, `tracing::info!`.
//!   Outcome: returns `Ok(HashingOutput::CommitMerkle { root, outboard: None })` carrying the `PlaintextAbsent` root product.
//! - `BRANCH-COMMIT-MERKLE-TREE-SUCCESS`: Condition: accepted `CommitMerkle` targets `PlaintextPublic`, `PlaintextKeyed`, `Ciphertext`, `Sidecar`, or `ClaimSet` (covering `0`-byte root-leaf, single-leaf `<= 4 KiB`, and multi-leaf payloads, with `emit_outboard` `false` or `true` and matching `FieldFrame` or `EvmAbi` codec), with valid decoded `payload_bytes` and matching optional `verification_secret`.
//!   Decision: resolves `UnkeyedCshake256_512` or `KeyedKmac256_512`, computes `declared_total_bytes` via `u64::try_from`, executes `BuildOutboard` via `execute_ct_merkle_tree_engine` (enforcing `4 KiB` leaves, `u64le(i)` leaf index, `u64le(total_len)` root flag, `0`-byte root check, and exact `3.125%` outboard geometry), widens `built.root.into_merkle_root()`, encodes `MerkleRootProduct` and optional `MerkleOutboardProduct` via `try_new`, and emits a secret-free `tracing::info!` completion event.
//!   Dependency: `CtMerkleDeclaration::resolve_tree_compression_mode`, `CtMerkleDeclaration::admit_verification_secret_form`, `HashingByteInputProduct::decode_receipt`, `MerkleVerificationSecretProduct::decode_receipt`, `execute_ct_merkle_tree_engine`, `CtMerkle512Root::into_merkle_root`, `MerkleRootProduct::try_new`, `MerkleOutboardProduct::try_new`, `tracing::info!`.
//!   Outcome: returns `Ok(HashingOutput::CommitMerkle { root, outboard })` matching the accepted `HashingOutputForm`.
//!
//! Branches (`IHashingPort::invoke` — `ExtractVerifiedSlice`):
//! - `BRANCH-EXTRACT-SLICE-RECEIPT-OR-ENGINE-REFUSED`: Condition: accepted `ExtractVerifiedSlice` receives a malformed `object_bytes`, `outboard`, `slice_range`, or `verification_secret` receipt, fails `admit_verification_secret_form` or `MerkleRoot::into_narrowing`, fails `execute_ct_merkle_tree_engine` (`ExtractSlice`, covering object/outboard length or prefix mismatch, range overflow/out-of-bounds/empty-on-non-empty, or constant-time outboard/root authentication failure), or fails `MerkleVerifiedSliceProduct::try_new`.
//!   Decision: decodes all input receipts ahead of engine dispatch, wraps declaration and commitment errors into `CtMerkleError`, lifts `CtMerkleError` via `into_hashing_error` (`CtMerkleSingleUseRecovery::Empty`), and emits a secret-free `tracing::warn!` event.
//!   Dependency: `CtMerkleDeclaration::resolve_tree_compression_mode`, `CtMerkleDeclaration::admit_verification_secret_form`, `HashingByteInputProduct::decode_receipt`, `MerkleOutboardProduct::decode_receipt`, `HashingSliceRangeProduct::decode_receipt`, `MerkleVerificationSecretProduct::decode_receipt`, `MerkleRoot::into_narrowing`, `execute_ct_merkle_tree_engine`, `MerkleVerifiedSliceProduct::try_new`, `CtMerkleError::into_hashing_error`, `tracing::warn!`.
//!   Outcome: returns `Err(HashingError)` (`HashingDisposition::ValueRefusal`, `HashingErrorCause::MemberSource` for `HashingIdentifier::CtMerkle` downcasting to `&CtMerkleError`, and empty `unconsumed_single_use_inputs`).
//! - `BRANCH-EXTRACT-SLICE-SUCCESS`: Condition: accepted `ExtractVerifiedSlice` receives valid decoded `object_bytes`, authenticated `outboard`, in-bounds `slice_range` (`0`-byte, single-leaf, leaf/EOF-aligned multi-leaf including `1_416`-byte `16 KiB`/`4 MiB` piece proof, or non-leaf-aligned range), and matching optional `verification_secret`.
//!   Decision: narrows `outboard_view.root.into_narrowing()` to `CtMerkle512Root`, dispatches `ExtractSlice` to `execute_ct_merkle_tree_engine`, encodes `MerkleVerifiedSliceProduct` (`V2` carrying exact `leading_leaf_prefix_bytes` and `trailing_leaf_suffix_bytes` boundary-leaf witnesses alongside `proof_bytes` and `slice_bytes`), and emits a secret-free `tracing::info!` completion event.
//!   Dependency: `CtMerkleDeclaration::resolve_tree_compression_mode`, `CtMerkleDeclaration::admit_verification_secret_form`, `HashingByteInputProduct::decode_receipt`, `MerkleOutboardProduct::decode_receipt`, `HashingSliceRangeProduct::decode_receipt`, `MerkleVerificationSecretProduct::decode_receipt`, `MerkleRoot::into_narrowing`, `execute_ct_merkle_tree_engine`, `CtMerkle512Root::into_merkle_root`, `MerkleVerifiedSliceProduct::try_new`, `tracing::info!`.
//!   Outcome: returns `Ok(HashingOutput::ExtractVerifiedSlice { verified_slice })` matching the accepted `HashingOutputForm`.
//!
//! Branches (`IHashingPort::invoke` — `VerifySliceProof`):
//! - `BRANCH-VERIFY-SLICE-RECEIPT-BOUND-OR-ENGINE-REFUSED`: Condition: accepted `VerifySliceProof` receives a malformed `expected_root`, `candidate_slice` (`V1` or `V2`), or `verification_secret` receipt, fails `admit_verification_secret_form` or `MerkleRoot::into_narrowing`, receives `candidate_slice` whose decoded `slice_bytes.len()` exceeds `params.plan_params`'s `max_slice_bytes` (`CtMerkleError::SliceLengthExceedsBound`), fails `execute_ct_merkle_tree_engine` (`VerifySlice`, covering corrupted chunks, boundary witnesses, parent nodes, shifted `u64le(i)` leaf indices, altered `u64le(total_len)` bindings, wrong keyed verification secret, or mismatched expected root), or fails `HashingVerifiedBytesProduct::try_new`.
//!   Decision: decodes all input receipts and enforces `slice_bytes.len() <= usize::try_from(max_slice_bytes)` ahead of sponge hashing, lifts `CtMerkleError` via `into_hashing_error` (`CtMerkleSingleUseRecovery::Empty`), and emits a secret-free `tracing::warn!` event.
//!   Dependency: `CtMerkleDeclaration::resolve_tree_compression_mode`, `CtMerkleDeclaration::admit_verification_secret_form`, `MerkleRootProduct::decode_receipt`, `MerkleVerifiedSliceProduct::decode_receipt`, `MerkleVerificationSecretProduct::decode_receipt`, `MerkleRoot::into_narrowing`, `execute_ct_merkle_tree_engine`, `HashingVerifiedBytesProduct::try_new`, `CtMerkleError::into_hashing_error`, `tracing::warn!`.
//!   Outcome: returns `Err(HashingError)` (`HashingDisposition::ValueRefusal`, `HashingErrorCause::MemberSource` for `HashingIdentifier::CtMerkle` downcasting to `&CtMerkleError`, and empty `unconsumed_single_use_inputs`).
//! - `BRANCH-VERIFY-SLICE-SUCCESS`: Condition: accepted `VerifySliceProof` receives valid decoded `expected_root` (`PlaintextPublic`, `PlaintextKeyed`, `Ciphertext`, or `Sidecar`), valid decoded `candidate_slice` (`V1` leaf/EOF-aligned or `V2` leaf/EOF-aligned or non-leaf-aligned with boundary witnesses, `slice_bytes.len() <= max_slice_bytes`, including `0`-byte root leaf and `1_416`-byte `16 KiB`/`4 MiB` piece proof), and matching optional `verification_secret` authenticating against `expected_root`.
//!   Decision: narrows `expected_root` to `CtMerkle512Root`, dispatches `VerifySlice` to `execute_ct_merkle_tree_engine` (authenticating streamed per-leaf bytes in constant time), encodes `HashingVerifiedBytesProduct` matching `expected_output_form`, and emits a secret-free `tracing::info!` completion event.
//!   Dependency: `CtMerkleDeclaration::resolve_tree_compression_mode`, `CtMerkleDeclaration::admit_verification_secret_form`, `MerkleRootProduct::decode_receipt`, `MerkleVerifiedSliceProduct::decode_receipt`, `MerkleVerificationSecretProduct::decode_receipt`, `MerkleRoot::into_narrowing`, `execute_ct_merkle_tree_engine`, `CtMerkle512Root::into_merkle_root`, `HashingVerifiedBytesProduct::try_new`, `tracing::info!`.
//!   Outcome: returns `Ok(HashingOutput::VerifySliceProof { verified_bytes })` matching the accepted `HashingOutputForm`.
//!
//! Branches (`IHashingPort::invoke` — `AnswerCustodyChallenge`):
//! - `BRANCH-ANSWER-CHALLENGE-RECEIPT-OR-ENGINE-REFUSED`: Condition: accepted `AnswerCustodyChallenge` receives a malformed `object_bytes`, optional `outboard`, `challenge_request`, or `verification_secret` receipt, receives a non-`Request` decoded challenge view, fails `admit_verification_secret_form`, fails `execute_ct_merkle_tree_engine` (`BuildOutboard` when `outboard` is `None`, or `AnswerChallenge` covering object length mismatch, outboard capacity/length/prefix mismatch, root or parent-chaining mismatch, all-zero nonce, or out-of-bounds leaf index), or fails `MerkleCustodyChallengeProduct::try_new`.
//!   Decision: decodes all supplied input receipts ahead of engine dispatch, lifts `CtMerkleError` via `into_hashing_error` (`CtMerkleSingleUseRecovery::Empty`), and emits a secret-free `tracing::warn!` event.
//!   Dependency: `CtMerkleDeclaration::resolve_tree_compression_mode`, `CtMerkleDeclaration::admit_verification_secret_form`, `HashingByteInputProduct::decode_receipt`, `MerkleOutboardProduct::decode_receipt`, `MerkleCustodyChallengeProduct::decode_receipt`, `MerkleVerificationSecretProduct::decode_receipt`, `execute_ct_merkle_tree_engine`, `MerkleCustodyChallengeProduct::try_new`, `CtMerkleError::into_hashing_error`, `tracing::warn!`.
//!   Outcome: returns `Err(HashingError)` (`HashingDisposition::ValueRefusal`, `HashingErrorCause::MemberSource` for `HashingIdentifier::CtMerkle` downcasting to `&CtMerkleError`, and empty `unconsumed_single_use_inputs`).
//! - `BRANCH-ANSWER-CHALLENGE-WITH-OUTBOARD-SUCCESS`: Condition: accepted `AnswerCustodyChallenge` receives valid decoded `object_bytes`, supplied `Some(outboard)`, valid `challenge_request` (`Request` view), and matching optional `verification_secret` authenticating against `challenge_request.target_root` (covering `0`-byte root leaf, partial final leaf, and `5,256`-byte `9`-level `4 KiB`-leaf audit packets).
//!   Decision: resolves `UnkeyedCshake256_512` or `KeyedKmac256_512` from `outboard`'s form descriptor, dispatches `AnswerChallenge` directly over the supplied `outboard_bytes` via `execute_ct_merkle_tree_engine`, encodes `MerkleCustodyChallengeProduct` (`AuditPacket` under `output_codec_kind`), and emits a secret-free `tracing::info!` completion event.
//!   Dependency: `CtMerkleDeclaration::resolve_tree_compression_mode`, `CtMerkleDeclaration::admit_verification_secret_form`, `HashingByteInputProduct::decode_receipt`, `MerkleOutboardProduct::decode_receipt`, `MerkleCustodyChallengeProduct::decode_receipt`, `MerkleVerificationSecretProduct::decode_receipt`, `execute_ct_merkle_tree_engine`, `MerkleCustodyChallengeProduct::try_new`, `tracing::info!`.
//!   Outcome: returns `Ok(HashingOutput::AnswerCustodyChallenge { audit_packet })` matching the accepted `HashingOutputForm`.
//! - `BRANCH-ANSWER-CHALLENGE-DERIVED-OUTBOARD-SUCCESS`: Condition: accepted `AnswerCustodyChallenge` receives valid decoded `object_bytes`, `outboard: None`, valid `challenge_request` (`Request` view), and matching optional `verification_secret` authenticating against `challenge_request.target_root`.
//!   Decision: selects `KeyedKmac256_512` when `verification_secret` is `Some` and `UnkeyedCshake256_512` when `None`, derives the `CT-MERKLE-512-4K-V1` outboard over `object_bytes` via `execute_ct_merkle_tree_engine` (`BuildOutboard`), extracts and authenticates the single-leaf audit path via `execute_ct_merkle_tree_engine` (`AnswerChallenge`), encodes `MerkleCustodyChallengeProduct` (`AuditPacket` under `output_codec_kind`), and emits a secret-free `tracing::info!` completion event.
//!   Dependency: `CtMerkleDeclaration::admit_verification_secret_form`, `HashingByteInputProduct::decode_receipt`, `MerkleCustodyChallengeProduct::decode_receipt`, `MerkleVerificationSecretProduct::decode_receipt`, `execute_ct_merkle_tree_engine`, `MerkleCustodyChallengeProduct::try_new`, `tracing::info!`.
//!   Outcome: returns `Ok(HashingOutput::AnswerCustodyChallenge { audit_packet })` matching the accepted `HashingOutputForm`.
//!
//! Branches (`IHashingPort::invoke` — `AuditCustodyResponse`):
//! - `BRANCH-AUDIT-CHALLENGE-RECEIPT-OR-ENGINE-REFUSED`: Condition: accepted `AuditCustodyResponse` receives a malformed `challenge_request`, `audit_packet` (including relational `expected_request: Some(&challenge_request)` mismatch), or `verification_secret` receipt, fails `admit_verification_secret_form`, fails `execute_ct_merkle_tree_engine` (`AuditChallenge`, covering false delegated possession, tampered leaf bytes, shifted leaf index, altered `u64le(total_len)`, corrupted sibling chaining values, or wrong keyed verification secret), or fails `HashingCustodyAuditOutcomeProduct::try_new`.
//!   Decision: decodes `challenge_request` and relationally decodes `audit_packet` with `expected_request: Some(&challenge_request)` ahead of `AuditChallenge` engine verification, lifts `CtMerkleError` via `into_hashing_error` (`CtMerkleSingleUseRecovery::Empty`), and emits a secret-free `tracing::warn!` event.
//!   Dependency: `CtMerkleDeclaration::admit_verification_secret_form`, `MerkleCustodyChallengeProduct::decode_receipt`, `MerkleVerificationSecretProduct::decode_receipt`, `execute_ct_merkle_tree_engine`, `HashingCustodyAuditOutcomeProduct::try_new`, `CtMerkleError::into_hashing_error`, `tracing::warn!`.
//!   Outcome: returns `Err(HashingError)` (`HashingDisposition::ValueRefusal`, `HashingErrorCause::MemberSource` for `HashingIdentifier::CtMerkle` downcasting to `&CtMerkleError`, and empty `unconsumed_single_use_inputs`).
//! - `BRANCH-AUDIT-CHALLENGE-SUCCESS`: Condition: accepted `AuditCustodyResponse` receives valid relationally matched `(challenge_request, audit_packet)` (covering `0`-byte root leaf, partial final leaf, and `5,256`-byte `9`-level `4 KiB`-leaf audit packet) and matching optional `verification_secret` authenticating root-to-leaf against `target_root`.
//!   Decision: selects `KeyedKmac256_512` when `verification_secret` is `Some` and `UnkeyedCshake256_512` when `None`, verifies root-to-leaf custody in constant time via `execute_ct_merkle_tree_engine` (`AuditChallenge`), encodes `HashingCustodyAuditOutcomeProduct`, and emits a secret-free `tracing::info!` completion event.
//!   Dependency: `CtMerkleDeclaration::admit_verification_secret_form`, `MerkleCustodyChallengeProduct::decode_receipt`, `MerkleVerificationSecretProduct::decode_receipt`, `execute_ct_merkle_tree_engine`, `CtMerkle512Root::into_merkle_root`, `HashingCustodyAuditOutcomeProduct::try_new`, `tracing::info!`.
//!   Outcome: returns `Ok(HashingOutput::AuditCustodyResponse { outcome })` matching the accepted `HashingOutputForm`.
//!
//! Branches (`IHashingPort::invoke` — `DigestBytes64`):
//! - `BRANCH-DIGEST-BYTES64-RECEIPT-OR-ENGINE-REFUSED`: Condition: accepted `DigestBytes64` fails `public_prefix` receipt decoding, fails `admit_secret_input_form`, `admit_single_use_input_form`, or `admit_secret_output_form`, fails `PublicBytes`, `SecretMaterial`, or borrow-only `SingleUseMaterial` receipt decoding, overflows checked `prefix || source` length, fails `execute_ct_merkle_tree_engine` (`DigestBytes64`), fails `HashingBytes64DigestProduct::try_new` or `HashingSecretXofOutputProduct::try_new`, or fails `HashingSingleUseInputProduct::commit_for_output_emission`.
//!   Decision: decodes `public_prefix` before unpacking `source`, borrows `HashingSingleUseInputProduct` without consuming custody through decoding, engine execution, and output encoding, scrubs any temporary concatenated confidential input buffer via `zeroize::Zeroize::zeroize`, lifts `CtMerkleError` via `into_hashing_error` carrying `CtMerkleSingleUseRecovery::DigestSource`, `SingleUseProduct`, `UnconsumedWrapper` (recovered via `SingleUseCommitError::into_unconsumed`), or `Empty`, and emits a secret-free `tracing::warn!` event.
//!   Dependency: `CtMerkleSpongeMode::from_customization_mode`, `CtMerkleDeclaration::admit_secret_input_form`, `CtMerkleDeclaration::admit_single_use_input_form`, `CtMerkleDeclaration::admit_secret_output_form`, `HashingByteInputProduct::decode_receipt`, `HashingSecretInputProduct::decode_receipt`, `HashingSingleUseInputProduct::decode_receipt`, `HashingSingleUseInputProduct::commit_for_output_emission`, `SingleUseCommitError::into_unconsumed`, `execute_ct_merkle_tree_engine`, `HashingBytes64DigestProduct::try_new`, `HashingSecretXofOutputProduct::try_new`, `CtMerkleError::into_hashing_error`, `zeroize::Zeroize::zeroize`, `tracing::warn!`.
//!   Outcome: returns `Err(HashingError)` (`HashingDisposition::ValueRefusal`, `HashingErrorCause::MemberSource` for `HashingIdentifier::CtMerkle` downcasting to `&CtMerkleError`, and every unconsumed `SingleUseWrapper` preserved intact by move).
//! - `BRANCH-DIGEST-BYTES64-PUBLIC-OR-SECRET-SUCCESS`: Condition: accepted `DigestBytes64` receives valid optional `public_prefix` and valid `PublicBytes` or `SecretMaterial` `source` under `Uncustomized` (`FIPS 202` `SHAKE256`) or `DomainSeparated` (`NIST SP 800-185` `cSHAKE256`), targeting `PublicDigest` or `SecretDigest` (`64` bytes).
//!   Decision: maps `domain_tag.customization_mode()` via `CtMerkleSpongeMode::from_customization_mode`, borrows `source` directly when `public_prefix` is `None` or concatenates `prefix || source` (scrubbing temporary confidential buffers via `zeroize::Zeroize::zeroize`), executes `DigestBytes64` via `execute_ct_merkle_tree_engine`, encodes `HashingBytes64DigestProduct` or `HashingSecretXofOutputProduct`, and emits a secret-free `tracing::info!` completion event.
//!   Dependency: `CtMerkleSpongeMode::from_customization_mode`, `CtMerkleDeclaration::admit_secret_input_form`, `CtMerkleDeclaration::admit_secret_output_form`, `HashingByteInputProduct::decode_receipt`, `HashingSecretInputProduct::decode_receipt`, `SecretWrapper::expose_secret_bytes`, `execute_ct_merkle_tree_engine`, `HashingBytes64DigestProduct::try_new`, `HashingSecretXofOutputProduct::try_new`, `zeroize::Zeroize::zeroize`, `tracing::info!`.
//!   Outcome: returns `Ok(HashingOutput::DigestBytes64 { digest })` matching the accepted `HashingOutputForm` and `FIPS 202` / `NIST SP 800-185` known-answer vectors.
//! - `BRANCH-DIGEST-BYTES64-SINGLE-USE-COMMIT-SUCCESS`: Condition: accepted `DigestBytes64` receives valid optional `public_prefix` and valid `SingleUseMaterial` `source` (`SingleUsePayloadKind::Public` targeting `PublicDigest`, or `SingleUsePayloadKind::Secret` targeting `SecretDigest`).
//!   Decision: admits and borrows single-use bytes non-consumingly via `HashingSingleUseInputProduct::decode_receipt`, executes `DigestBytes64` via `execute_ct_merkle_tree_engine` (scrubbing any temporary concatenated confidential buffer via `zeroize::Zeroize::zeroize`), encodes the complete `HashingDigestOutput` product prior to consumption, commits `SingleUseWrapper` once via `HashingSingleUseInputProduct::commit_for_output_emission`, and emits a secret-free `tracing::info!` completion event.
//!   Dependency: `CtMerkleSpongeMode::from_customization_mode`, `CtMerkleDeclaration::admit_single_use_input_form`, `CtMerkleDeclaration::admit_secret_output_form`, `HashingByteInputProduct::decode_receipt`, `HashingSingleUseInputProduct::decode_receipt`, `SingleUseWrapper::expose_secret_bytes`, `execute_ct_merkle_tree_engine`, `HashingBytes64DigestProduct::try_new`, `HashingSecretXofOutputProduct::try_new`, `HashingSingleUseInputProduct::commit_for_output_emission`, `zeroize::Zeroize::zeroize`, `tracing::info!`.
//!   Outcome: consumes single-use custody once (`SingleUseCommitMode::OutputEmission`) and returns `Ok(HashingOutput::DigestBytes64 { digest })` matching the accepted `HashingOutputForm`.
//!
//! Branches (`IHashingPort::invoke` — `ExpandXof`):
//! - `BRANCH-EXPAND-XOF-RECEIPT-OR-ENGINE-REFUSED`: Condition: accepted `ExpandXof` fails `public_prefix` receipt decoding, fails `admit_secret_input_form`, `admit_single_use_input_form`, or `admit_secret_output_form`, fails `PublicBytes`, `SecretMaterial`, or borrow-only `SingleUseMaterial` receipt decoding, overflows checked `prefix || source` length, fails `execute_ct_merkle_tree_engine` (`ExpandXof`), fails `HashingXofOutputProduct::try_new` or `HashingSecretXofOutputProduct::try_new`, or fails `HashingSingleUseInputProduct::commit_for_output_emission`.
//!   Decision: decodes `public_prefix` before unpacking `source`, borrows `HashingSingleUseInputProduct` without consuming custody through decoding, engine execution, and output encoding, scrubs any temporary concatenated confidential input buffer via `zeroize::Zeroize::zeroize`, lifts `CtMerkleError` via `into_hashing_error` carrying `CtMerkleSingleUseRecovery::DigestSource`, `SingleUseProduct`, `UnconsumedWrapper` (recovered via `SingleUseCommitError::into_unconsumed`), or `Empty`, and emits a secret-free `tracing::warn!` event.
//!   Dependency: `CtMerkleSpongeMode::from_customization_mode`, `CtMerkleDeclaration::admit_secret_input_form`, `CtMerkleDeclaration::admit_single_use_input_form`, `CtMerkleDeclaration::admit_secret_output_form`, `HashingByteInputProduct::decode_receipt`, `HashingSecretInputProduct::decode_receipt`, `HashingSingleUseInputProduct::decode_receipt`, `HashingSingleUseInputProduct::commit_for_output_emission`, `SingleUseCommitError::into_unconsumed`, `execute_ct_merkle_tree_engine`, `HashingXofOutputProduct::try_new`, `HashingSecretXofOutputProduct::try_new`, `CtMerkleError::into_hashing_error`, `zeroize::Zeroize::zeroize`, `tracing::warn!`.
//!   Outcome: returns `Err(HashingError)` (`HashingDisposition::ValueRefusal`, `HashingErrorCause::MemberSource` for `HashingIdentifier::CtMerkle` downcasting to `&CtMerkleError`, and every unconsumed `SingleUseWrapper` preserved intact by move).
//! - `BRANCH-EXPAND-XOF-PUBLIC-OR-SECRET-SUCCESS`: Condition: accepted `ExpandXof` receives valid optional `public_prefix` and valid `PublicBytes` or `SecretMaterial` `source` under `Uncustomized` (`FIPS 202` `SHAKE256`) or `DomainSeparated` (`NIST SP 800-185` `cSHAKE256`), targeting `PublicStream` (`1..=262_144` bytes) or `SecretStream` (`1..=262_144` bytes).
//!   Decision: maps `domain_tag.customization_mode()` via `CtMerkleSpongeMode::from_customization_mode`, borrows `source` directly when `public_prefix` is `None` or concatenates `prefix || source` (scrubbing temporary confidential buffers via `zeroize::Zeroize::zeroize`), executes `ExpandXof` via `execute_ct_merkle_tree_engine`, encodes `HashingXofOutputProduct` or `HashingSecretXofOutputProduct`, and emits a secret-free `tracing::info!` completion event.
//!   Dependency: `CtMerkleSpongeMode::from_customization_mode`, `CtMerkleDeclaration::admit_secret_input_form`, `CtMerkleDeclaration::admit_secret_output_form`, `HashingByteInputProduct::decode_receipt`, `HashingSecretInputProduct::decode_receipt`, `SecretWrapper::expose_secret_bytes`, `execute_ct_merkle_tree_engine`, `HashingXofOutputProduct::try_new`, `HashingSecretXofOutputProduct::try_new`, `zeroize::Zeroize::zeroize`, `tracing::info!`.
//!   Outcome: returns `Ok(HashingOutput::ExpandXof { xof_output })` matching the accepted `HashingOutputForm` and prefix-consistent `FIPS 202` / `NIST SP 800-185` known-answer streams.
//! - `BRANCH-EXPAND-XOF-SINGLE-USE-COMMIT-SUCCESS`: Condition: accepted `ExpandXof` receives valid optional `public_prefix` and valid `SingleUseMaterial` `source` (`SingleUsePayloadKind::Public` targeting `PublicStream`, or `SingleUsePayloadKind::Secret` targeting `SecretStream`).
//!   Decision: admits and borrows single-use bytes non-consumingly via `HashingSingleUseInputProduct::decode_receipt`, executes `ExpandXof` via `execute_ct_merkle_tree_engine` (scrubbing any temporary concatenated confidential buffer via `zeroize::Zeroize::zeroize`), encodes the complete `HashingXofOutputEnvelope` product prior to consumption, commits `SingleUseWrapper` once via `HashingSingleUseInputProduct::commit_for_output_emission`, and emits a secret-free `tracing::info!` completion event.
//!   Dependency: `CtMerkleSpongeMode::from_customization_mode`, `CtMerkleDeclaration::admit_single_use_input_form`, `CtMerkleDeclaration::admit_secret_output_form`, `HashingByteInputProduct::decode_receipt`, `HashingSingleUseInputProduct::decode_receipt`, `SingleUseWrapper::expose_secret_bytes`, `execute_ct_merkle_tree_engine`, `HashingXofOutputProduct::try_new`, `HashingSecretXofOutputProduct::try_new`, `HashingSingleUseInputProduct::commit_for_output_emission`, `zeroize::Zeroize::zeroize`, `tracing::info!`.
//!   Outcome: consumes single-use custody once (`SingleUseCommitMode::OutputEmission`) and returns `Ok(HashingOutput::ExpandXof { xof_output })` matching the accepted `HashingOutputForm`.

mod challenge_dispatch;
mod interface;
mod merkle_dispatch;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod operation_dispatch;
mod receipt_projection;
mod sponge_dispatch;
mod telemetry;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_acceptance_gate;
#[cfg(test)]
mod test_challenge_ops;
#[cfg(test)]
mod test_contracts;
#[cfg(test)]
mod test_merkle_ops;
#[cfg(test)]
mod test_slice_ops;
#[cfg(test)]
mod test_sponge_and_single_use;
#[cfg(test)]
mod test_sponge_refusals;

use std::fmt::{Debug, Formatter};

use hashing_port::acceptance::{
    HashingAcceptanceDeps, HashingAcceptanceParams, HashingAcceptancePayload, accept_hashing_forms,
};
use hashing_port::declaration::HashingMemberDeclaration;
use hashing_port::error::{
    HashingError, HashingErrorConstructorParams, HashingErrorOrigin, HashingRecoverableDisposition,
    HashingRecoverableRefusalDetail,
};
use hashing_port::port::{
    HashingInvocationEnvelope, HashingPortParams, HashingPortPayload, HashingPortReturn,
    IHashingPort,
};

use crate::declaration::CtMerkleDeclaration;
use crate::error::{CtMerkleError, CtMerkleHashingErrorParams, CtMerkleSingleUseRecovery};
use crate::settings::CtMerkleSettings;

use self::operation_dispatch::dispatch_accepted_operation;
use self::receipt_projection::project_composition_refusal_target;
use self::telemetry::{
    build_concrete_invoke_span, emit_concrete_err_event, emit_concrete_ok_event,
};

pub use self::interface::{CtMerkleHashingConcrete, CtMerkleHashingConcreteConstructorParams};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    CtMerkleHashingConcreteConstructorParamsOverrides, build_ct_merkle_hashing_concrete,
    build_ct_merkle_hashing_concrete_constructor_params,
};

impl CtMerkleHashingConcrete {
    /// Total infallible post-fold constructor moving pre-validated [`CtMerkleSettings`] and [`CtMerkleDeclaration`]
    /// into private concrete state without hidden defaults or fallible runtime checks.
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: CR-02, EC-02, SW-04, E93, BRANCH-COMMIT-MERKLE-ABSENT-SUCCESS, BRANCH-COMMIT-MERKLE-TREE-SUCCESS, BRANCH-EXTRACT-SLICE-SUCCESS, BRANCH-VERIFY-SLICE-SUCCESS, BRANCH-ANSWER-CHALLENGE-WITH-OUTBOARD-SUCCESS, BRANCH-ANSWER-CHALLENGE-DERIVED-OUTBOARD-SUCCESS, BRANCH-AUDIT-CHALLENGE-SUCCESS
    /// // Contract: CtMerkleHashingConcrete commits PlaintextAbsent and PlaintextPublic Merkle trees, extracts and verifies non-leaf-aligned slices, answers custody challenges with supplied or derived outboards, and audits responses.
    /// // Arrange: CtMerkleHashingConcrete, an 8_200-byte payload, StageIdempotencyKey, non-leaf-aligned slice range [500..4_600), and custody challenge Request on leaf 2.
    /// // Act: invoke CommitMerkle (Absent and Public with outboard), ExtractVerifiedSlice, VerifySliceProof, AnswerCustodyChallenge (with and without outboard), and AuditCustodyResponse.
    /// // Assert: Absent omits outboard, verified slice recovers exact payload[500..4_600], and both custody audit packets authenticate leaf 2 cleanly.
    /// use boundary_wrappers::idempotency_primitives::{
    ///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    ///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
    /// };
    /// use concrete_hashing_ct_merkle::concrete::{
    ///     CtMerkleHashingConcrete, CtMerkleHashingConcreteConstructorParams,
    /// };
    /// use concrete_hashing_ct_merkle::declaration::{
    ///     CtMerkleDeclaration, CtMerkleDeclarationConstructorParams,
    /// };
    /// use concrete_hashing_ct_merkle::settings::{
    ///     CtMerkleSettings, CtMerkleSettingsConstructorParams,
    /// };
    /// use hashing_port::declaration::{
    ///     DecodeHashingCustodyAuditOutcomeParams, DecodeHashingVerifiedBytesParams,
    ///     HashingByteInputForm, HashingByteInputProduct, HashingByteInputProductConstructorParams,
    ///     HashingByteInputRole, HashingByteInputView, HashingInput, HashingOutput,
    ///     HashingSliceRangeForm, HashingSliceRangeProduct, HashingSliceRangeProductConstructorParams,
    ///     HashingSliceRangeView, HashingStagePlanParams, HashingVerifiedBytesView,
    /// };
    /// use hashing_port::port::{
    ///     HashingInvocationEnvelope, HashingPortParams, HashingPortPayload, IHashingPort,
    /// };
    /// use protocol_products::merkle_commitment::{
    ///     CUSTODY_CHALLENGE_NONCE_BYTES, CommitmentSchemeId, DecodeMerkleRootParams, MerkleCodecKind,
    ///     MerkleCustodyChallengeForm, MerkleCustodyChallengeProduct,
    ///     MerkleCustodyChallengeProductConstructorParams, MerkleCustodyChallengeRequestView,
    ///     MerkleCustodyChallengeView, MerkleRootForm, MerkleRootView,
    /// };
    ///
    /// // Arrange
    /// let settings = CtMerkleSettings::try_new(CtMerkleSettingsConstructorParams {
    ///     raw_settings: serde_json::json!({}),
    /// })?;
    /// let declaration = CtMerkleDeclaration::try_new(CtMerkleDeclarationConstructorParams {
    ///     member_declaration_params: CtMerkleDeclaration::canonical_member_declaration_params(),
    ///     admitted_settings: Some(settings),
    /// })?;
    /// let concrete = CtMerkleHashingConcrete::new(CtMerkleHashingConcreteConstructorParams {
    ///     settings,
    ///     declaration,
    /// });
    /// let key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
    ///     scope_kind: IdempotencyScopeKind::StageExecution,
    ///     correlation_id: [0x21_u8; CORRELATION_ID_BYTE_LENGTH],
    ///     stage_identity_digest: [0x32_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
    ///     issued_at_unix_millis: 1_700_000_000_000,
    /// })?;
    /// let payload: Vec<u8> = (0_usize..8_200)
    ///     .map(|i| u8::try_from(i % 251))
    ///     .collect::<Result<Vec<u8>, _>>()?;
    /// let byte_product = HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
    ///     form: HashingByteInputForm {
    ///         input_role: HashingByteInputRole::AsServedPlaintext,
    ///         max_payload_bytes: 16_384,
    ///     },
    ///     view: HashingByteInputView {
    ///         input_role: HashingByteInputRole::AsServedPlaintext,
    ///         payload_bytes: payload.clone(),
    ///     },
    /// })?;
    /// let absent_form = MerkleRootForm::PlaintextAbsent {
    ///     codec_kind: MerkleCodecKind::FieldFrame,
    /// };
    /// let public_form = MerkleRootForm::PlaintextPublic {
    ///     codec_kind: MerkleCodecKind::FieldFrame,
    /// };
    ///
    /// // Act
    /// let absent_out = concrete.invoke(
    ///     HashingPortParams {
    ///         plan_params: HashingStagePlanParams::CommitMerkle {
    ///             target_root_form: absent_form,
    ///             emit_outboard: false,
    ///         },
    ///     },
    ///     HashingPortPayload {
    ///         idempotency_key: key,
    ///         envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
    ///             payload_bytes: byte_product.clone(),
    ///             verification_secret: None,
    ///         }),
    ///     },
    /// )?;
    /// let HashingOutput::CommitMerkle {
    ///     root,
    ///     outboard: Some(outboard),
    /// } = concrete.invoke(
    ///     HashingPortParams {
    ///         plan_params: HashingStagePlanParams::CommitMerkle {
    ///             target_root_form: public_form,
    ///             emit_outboard: true,
    ///         },
    ///     },
    ///     HashingPortPayload {
    ///         idempotency_key: key,
    ///         envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
    ///             payload_bytes: byte_product.clone(),
    ///             verification_secret: None,
    ///         }),
    ///     },
    /// )?
    /// else {
    ///     return Err("expected CommitMerkle with outboard".into());
    /// };
    /// let slice_range = HashingSliceRangeProduct::try_new(HashingSliceRangeProductConstructorParams {
    ///     form: HashingSliceRangeForm {
    ///         max_slice_bytes: 8_192,
    ///     },
    ///     view: HashingSliceRangeView {
    ///         slice_start: 500,
    ///         slice_byte_length: 4_100,
    ///     },
    /// })?;
    /// let HashingOutput::ExtractVerifiedSlice { verified_slice } = concrete.invoke(
    ///     HashingPortParams {
    ///         plan_params: HashingStagePlanParams::ExtractVerifiedSlice {
    ///             max_slice_bytes: 8_192,
    ///         },
    ///     },
    ///     HashingPortPayload {
    ///         idempotency_key: key,
    ///         envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExtractVerifiedSlice {
    ///             object_bytes: byte_product.clone(),
    ///             outboard: outboard.clone(),
    ///             slice_range,
    ///             verification_secret: None,
    ///         }),
    ///     },
    /// )?
    /// else {
    ///     return Err("expected ExtractVerifiedSlice".into());
    /// };
    /// let HashingOutput::VerifySliceProof { verified_bytes } = concrete.invoke(
    ///     HashingPortParams {
    ///         plan_params: HashingStagePlanParams::VerifySliceProof {
    ///             max_slice_bytes: 8_192,
    ///         },
    ///     },
    ///     HashingPortPayload {
    ///         idempotency_key: key,
    ///         envelope: HashingInvocationEnvelope::Fresh(HashingInput::VerifySliceProof {
    ///             expected_root: root.clone(),
    ///             candidate_slice: verified_slice,
    ///             verification_secret: None,
    ///         }),
    ///     },
    /// )?
    /// else {
    ///     return Err("expected VerifySliceProof".into());
    /// };
    /// let decoded_verified = verified_bytes.decode_receipt(DecodeHashingVerifiedBytesParams {
    ///     accepted_form: verified_bytes.form(),
    /// })?;
    /// let MerkleRootView::PlaintextPublic { root: raw_root } = root
    ///     .decode_receipt(DecodeMerkleRootParams {
    ///         accepted_form: public_form,
    ///     })?
    ///     .view
    /// else {
    ///     return Err("expected PlaintextPublic root".into());
    /// };
    /// let challenge_request = MerkleCustodyChallengeProduct::try_new(
    ///     MerkleCustodyChallengeProductConstructorParams {
    ///         form: MerkleCustodyChallengeForm::Request {
    ///             scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
    ///             codec_kind: MerkleCodecKind::FieldFrame,
    ///         },
    ///         view: MerkleCustodyChallengeView::Request(MerkleCustodyChallengeRequestView {
    ///             scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
    ///             challenge_nonce: [0x5A_u8; CUSTODY_CHALLENGE_NONCE_BYTES],
    ///             target_root: raw_root,
    ///             total_byte_length: 8_200,
    ///             challenged_leaf_index: 2,
    ///             expected_leaf_byte_length: 8,
    ///         }),
    ///     },
    /// )?;
    /// let HashingOutput::AnswerCustodyChallenge {
    ///     audit_packet: supplied_packet,
    /// } = concrete.invoke(
    ///     HashingPortParams {
    ///         plan_params: HashingStagePlanParams::AnswerCustodyChallenge {
    ///             output_codec_kind: MerkleCodecKind::FieldFrame,
    ///         },
    ///     },
    ///     HashingPortPayload {
    ///         idempotency_key: key,
    ///         envelope: HashingInvocationEnvelope::Fresh(HashingInput::AnswerCustodyChallenge {
    ///             object_bytes: byte_product.clone(),
    ///             outboard: Some(outboard),
    ///             challenge_request: challenge_request.clone(),
    ///             verification_secret: None,
    ///         }),
    ///     },
    /// )?
    /// else {
    ///     return Err("expected AnswerCustodyChallenge".into());
    /// };
    /// let HashingOutput::AnswerCustodyChallenge {
    ///     audit_packet: derived_packet,
    /// } = concrete.invoke(
    ///     HashingPortParams {
    ///         plan_params: HashingStagePlanParams::AnswerCustodyChallenge {
    ///             output_codec_kind: MerkleCodecKind::FieldFrame,
    ///         },
    ///     },
    ///     HashingPortPayload {
    ///         idempotency_key: key,
    ///         envelope: HashingInvocationEnvelope::Fresh(HashingInput::AnswerCustodyChallenge {
    ///             object_bytes: byte_product,
    ///             outboard: None,
    ///             challenge_request: challenge_request.clone(),
    ///             verification_secret: None,
    ///         }),
    ///     },
    /// )?
    /// else {
    ///     return Err("expected AnswerCustodyChallenge".into());
    /// };
    /// let HashingOutput::AuditCustodyResponse { outcome } = concrete.invoke(
    ///     HashingPortParams {
    ///         plan_params: HashingStagePlanParams::AuditCustodyResponse,
    ///     },
    ///     HashingPortPayload {
    ///         idempotency_key: key,
    ///         envelope: HashingInvocationEnvelope::Fresh(HashingInput::AuditCustodyResponse {
    ///             challenge_request,
    ///             audit_packet: derived_packet.clone(),
    ///             verification_secret: None,
    ///         }),
    ///     },
    /// )?
    /// else {
    ///     return Err("expected AuditCustodyResponse".into());
    /// };
    /// let decoded_outcome = outcome.decode_receipt(DecodeHashingCustodyAuditOutcomeParams {
    ///     accepted_form: outcome.form(),
    /// })?;
    ///
    /// // Assert
    /// assert!(matches!(
    ///     absent_out,
    ///     HashingOutput::CommitMerkle { outboard: None, .. }
    /// ));
    /// assert!(matches!(
    ///     decoded_verified.view,
    ///     HashingVerifiedBytesView::PlaintextPublic { ref verified_bytes, .. }
    ///         if verified_bytes.as_slice() == &payload[500..4_600]
    /// ));
    /// assert_eq!(supplied_packet, derived_packet);
    /// assert_eq!(decoded_outcome.view.verified_leaf_byte_length, 8);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn new(params: CtMerkleHashingConcreteConstructorParams) -> Self {
        Self {
            settings: params.settings,
            declaration: params.declaration,
        }
    }

    /// Returns the admitted zero-setting [`CtMerkleSettings`] token held by this concrete.
    #[must_use]
    pub const fn settings(&self) -> CtMerkleSettings {
        self.settings
    }

    /// Borrows the validated static [`CtMerkleDeclaration`] held by this concrete.
    #[must_use]
    pub const fn declaration(&self) -> &CtMerkleDeclaration {
        &self.declaration
    }

    /// Borrows the underlying family-level [`HashingMemberDeclaration`] from [`Self::declaration`].
    #[must_use]
    pub const fn member_declaration(&self) -> &HashingMemberDeclaration {
        self.declaration.member_declaration()
    }
}

impl Debug for CtMerkleHashingConcrete {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CtMerkleHashingConcrete")
            .field("settings", &self.settings)
            .field("declaration", &self.declaration)
            .finish()
    }
}

impl IHashingPort for CtMerkleHashingConcrete {
    fn invoke(&self, params: HashingPortParams, payload: HashingPortPayload) -> HashingPortReturn {
        let span = build_concrete_invoke_span(&params, &payload);
        let _entered = span.enter();

        let operation = params.operation_kind();
        let invocation_kind = payload.kind();
        let input =
            match payload.envelope {
                HashingInvocationEnvelope::Fresh(input)
                    if invocation_kind.admits_in_process_hashing() =>
                {
                    input
                }
                HashingInvocationEnvelope::Fresh(input) => {
                    let err = CtMerkleError::ResumeByKeyUnsupported { operation }
                        .into_hashing_error(CtMerkleHashingErrorParams {
                            recovery: CtMerkleSingleUseRecovery::StageInput(input),
                        });
                    emit_concrete_err_event(&err);
                    return Err(err);
                }
                HashingInvocationEnvelope::ResumeByKey => {
                    let err = CtMerkleError::ResumeByKeyUnsupported { operation }
                        .into_hashing_error(CtMerkleHashingErrorParams {
                            recovery: CtMerkleSingleUseRecovery::Empty,
                        });
                    emit_concrete_err_event(&err);
                    return Err(err);
                }
            };

        let input_form = input.form();
        let expected_output_form = match accept_hashing_forms(
            &HashingAcceptanceDeps,
            HashingAcceptanceParams {
                member_declaration: self.declaration.member_declaration().clone(),
                stage_params: params.plan_params.clone(),
            },
            HashingAcceptancePayload { input_form },
        ) {
            Ok(output_form) => output_form,
            Err(composition_refusal) => {
                let target =
                    project_composition_refusal_target(operation, input_form, composition_refusal);
                let unconsumed_single_use_inputs = input.into_unconsumed_single_use_wrappers();
                let err = HashingError::new(HashingErrorConstructorParams {
                    origin: HashingErrorOrigin::PreEffectRefusal {
                        disposition: HashingRecoverableDisposition::ValueRefusal,
                        detail: HashingRecoverableRefusalDetail::ReceiptForm {
                            slot: target.slot,
                            expected_form: None,
                            received_form: target.received_form,
                        },
                        unconsumed_single_use_inputs,
                    },
                });
                emit_concrete_err_event(&err);
                return Err(err);
            }
        };

        let outcome = dispatch_accepted_operation(
            &self.declaration,
            params.plan_params,
            input,
            expected_output_form,
        );

        match &outcome {
            Ok(output) => emit_concrete_ok_event(output),
            Err(err) => emit_concrete_err_event(err),
        }
        outcome
    }
}
