//! Uniquely owned secret-free thread-safe `Blake3BaoError` confining `blake3` and `bao` failures and recovering unconsumed `SingleUseWrapper` inputs by move over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`hashing_port::declaration`], and [`hashing_port::error`].
//!
//! This concrete-error folder sits directly above [`crate::declaration`] in `concrete-hashing-blake3-bao` with zero process-boundary dependencies, zero inner family selections, zero sibling-concrete edges, and zero leaked `blake3`, `bao`, or `std::io::Error` vendor types. It owns the typed member error surface raised by `concrete-hashing-blake3-bao` on pre-effect `CR-02` verification, Option C1 exclusion, keyed-secret, bound, slice, custody-challenge, and confined `blake3`/`bao` engine refusals, preserving upstream typed dependency errors unchanged, retaining move-only `SingleUseWrapper` custody until caller recovery or transfer into `HashingError`, and supporting typed reference downcasting through `HashingError::downcast_member_source`.
//!
//! Requirements:
//! - `CR-02`
//!
//! Architectural surface and owned types:
//! - Closed failure classification enums (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, each exposing `ALL` in strictly ascending `Ord` and nonzero `wire_code` order reserving `0_u8` so zeroed bytes never masquerade as valid discriminants, total canonical snake-case `name(self) -> &'static str`, and nonzero `wire_code(self) -> u8`, with zero shared prefix or suffix across variants):
//!   - `Blake3BaoExclusionReason` (`PublicPlaintextRoot`, `ClaimSetObjectRole`, `ClaimSetTranscriptInput`; `ALL`, `name` `"public_plaintext_root"`, `"claim_set_object_role"`, `"claim_set_transcript_input"`, `wire_code` `1_u8..=3_u8`) classifying Option C1 universal `CtMerkle512_4kV1` exclusions refused by `BLAKE3_BAO_IDENTIFIER` (`HashingIdentifier::Blake3Bao`) from [`crate::declaration`].
//!   - `Blake3BaoCustodyMismatchField` (`Nonce`, `TargetRoot`, `TotalByteLength`, `ChallengedLeafIndex`, `LeafByteLength`, `LeafProof`; `ALL`, `name` `"nonce"`, `"target_root"`, `"total_byte_length"`, `"challenged_leaf_index"`, `"leaf_byte_length"`, `"leaf_proof"`, `wire_code` `1_u8..=6_u8`) classifying per-field `CR-02` storage-custody challenge and audit-packet verification refusals.
//!   - `Blake3BaoEngineStage` (`OutboardEncode`, `SliceExtract`, `SliceDecode`, `CustodyVerify`; `ALL`, `name` `"outboard_encode"`, `"slice_extract"`, `"slice_decode"`, `"custody_verify"`, `wire_code` `1_u8..=4_u8`) identifying the private `bao` / `blake3` processing stage that surfaced a confined engine failure.
//!   - `Blake3BaoEngineFailureCategory` (`InvalidProofData`, `UnexpectedEndOfStream`, `InvalidInputRange`, `InternalStreamIo`; `ALL`, `name` `"invalid_proof_data"`, `"unexpected_end_of_stream"`, `"invalid_input_range"`, `"internal_stream_io"`, `wire_code` `1_u8..=4_u8`) alongside `Blake3BaoEngineFailureCategory::from_io_error_kind(kind: std::io::ErrorKind) -> Self` mapping `std::io::ErrorKind` (`InvalidData`, `UnexpectedEof`, `InvalidInput`, and any other `ErrorKind`) into owned secret-free facts so raw `std::io::Error` handles from `bao` never leak across the error boundary and `Blake3BaoError` retains full `PartialEq` and `Eq`.
//! - Secret-free typed member failure classification `Blake3BaoErrorKind` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `Send + Sync + 'static`, omitting `Copy` because `HashingDeclarationError` owns a `String`; zero shared prefix or suffix across variants):
//!   - Upstream dependency errors carried unchanged (surfaced by `std::error::Error::source` on `Blake3BaoError`):
//!     - `HashingDeclaration(HashingDeclarationError)` from [`hashing_port::declaration`] (preserving nested `MerkleCommitmentError` and product/domain/frame refusals unchanged);
//!     - `SecretWrapper(SecretWrapperError)` from [`boundary_wrappers::secret_wrapper`];
//!     - `SingleUseWrapper(SingleUseWrapperError)` from [`boundary_wrappers::single_use_wrapper`].
//!   - Member-originated Option C1, security-tier, confidentiality, keyed-secret, bound, Merkle/Bao verification, and confined engine refusals (zero lower error source):
//!     - `UnsupportedSecurityTier { requested_tier: HashingSecurityTier }` (refusing `PostQuantumCategory5` on `Classical128`-only `Blake3Bao`);
//!     - `OptionC1Exclusion { reason: Blake3BaoExclusionReason }`;
//!     - `ConfidentialSourcePublicOutput` (refusing `SecretMaterial` or `SingleUseMaterial` digest/XOF sources paired with a public output target);
//!     - `VerificationSecretPresenceMismatch { expected_present: bool, actual_present: bool }` (refusing missing verification secret on `PlaintextKeyed` or unexpected verification secret on `Ciphertext`, `Sidecar`, or `PlaintextAbsent`);
//!     - `KeyedVerificationSecretWidthMismatch { expected_bytes: usize, actual_bytes: usize }` (refusing keyed verification secrets whose width differs from `BLAKE3_BAO_CHAINING_VALUE_BYTES` (`32`));
//!     - `InputCeilingExceeded { field: HashingBoundedField, ceiling_bytes: usize, actual_bytes: usize }` (refusing payloads, tags, or slices violating `BLAKE3_BAO_MAX_*_BYTES` ceilings);
//!     - `OutputByteLengthOutOfRange { min_bytes: usize, max_bytes: usize, actual_bytes: usize }` (refusing zero or out-of-range XOF or `BYTES64_DIGEST_BYTE_LENGTH` output widths);
//!     - `NonCanonicalRootPadding { expected_zero_tail_bytes: usize }` (refusing `CommitmentSchemeId::Blake3Bao1k` `64`-byte roots carrying non-zero bytes in their `32`-byte zero-right-padded tail);
//!     - `OutboardLengthMismatch { object_byte_length: u64, expected_outboard_bytes: usize, actual_outboard_bytes: usize }` (refusing missing, truncated, or trailing-byte `Bao` `1 KiB`-leaf outboards);
//!     - `SliceRangeOutOfBounds { object_byte_length: u64, slice_start: u64, slice_byte_length: u32 }` (refusing `u64` offset overflow or slice ranges extending past `object_byte_length`);
//!     - `VerifiedSliceRootMismatch` (refusing corrupted slice bytes, corrupted parent chaining values, wrong verification key, or mismatched `expected_root`);
//!     - `VerifiedSliceLengthMismatch { expected_bytes: usize, actual_bytes: usize }` (refusing decoded slice lengths disagreeing with declared `slice_byte_length` or `0`-byte root-leaf length);
//!     - `CustodyChallengeMismatch { field: Blake3BaoCustodyMismatchField }`;
//!     - `BaoEngine { stage: Blake3BaoEngineStage, category: Blake3BaoEngineFailureCategory }`.
//!   - Exposes total canonical snake-case spelling `Blake3BaoErrorKind::kind_name(&self) -> &'static str` mapping every variant to its distinct diagnostic identifier.
//! - Thread-safe move-only member error `Blake3BaoError`, constructor parameter structs, and consuming decomposition `Blake3BaoErrorParts`:
//!   - `Blake3BaoErrorConstructorParams { pub operation: HashingOperationKind, pub disposition: HashingRecoverableDisposition, pub kind: Blake3BaoErrorKind, pub unconsumed_single_use_inputs: Vec<SingleUseWrapper> }` (`Debug`, `Send + Sync + 'static`, omitting `Clone`, `Copy`, and `Default`).
//!   - `Blake3BaoSingleUseCommitErrorParams { pub operation: HashingOperationKind, pub disposition: HashingRecoverableDisposition, pub commit_error: SingleUseCommitError }` (`Debug`, `Send + Sync + 'static`, omitting `Clone`, `Copy`, and `Default`).
//!   - `Blake3BaoSingleUseEncodeErrorParams { pub operation: HashingOperationKind, pub disposition: HashingRecoverableDisposition, pub encode_error: HashingSingleUseEncodeError }` (`Debug`, `Send + Sync + 'static`, omitting `Clone`, `Copy`, and `Default`).
//!   - `Blake3BaoErrorParts { pub operation: HashingOperationKind, pub disposition: HashingRecoverableDisposition, pub kind: Blake3BaoErrorKind, pub unconsumed_single_use_inputs: Vec<SingleUseWrapper> }` (`Debug`, `Display`, `PartialEq`, `Eq`, `Send + Sync + 'static`, omitting `Clone`, `Copy`, and `Default`).
//!   - `Blake3BaoError` (move-only, omitting `Clone`, `Copy`, and `Default`; `Debug`, `Display`, `PartialEq`, `Eq`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc`) holding private `operation: HashingOperationKind`, private `disposition: HashingRecoverableDisposition`, private `kind: Blake3BaoErrorKind`, and private `unconsumed_single_use_inputs: Vec<SingleUseWrapper>`:
//!     - Recoverable-disposition narrowing rationale: `concrete-hashing-blake3-bao` declares `HashingEffectProfile::PureInProcessDeterministic` and `HashingPostAdmissionRefusalBehavior::CanRaisePreEffectValueRefusalOnly` in [`crate::declaration`], so typing `disposition` as `HashingRecoverableDisposition` from [`hashing_port::error`] makes `SettledPostEffectFailure` and `AmbiguousInFlightFailure` unrepresentable at compile time on `Blake3BaoError`.
//!     - Constructor totality rationale: every `Blake3BaoErrorConstructorParams`, `Blake3BaoSingleUseCommitErrorParams`, and `Blake3BaoSingleUseEncodeErrorParams` value carries already-admitted closed types and `SingleUseWrapper` custody, so `Blake3BaoError::new(params: Blake3BaoErrorConstructorParams) -> Blake3BaoError` (`From<Blake3BaoErrorConstructorParams> for Blake3BaoError`), `Blake3BaoError::from_single_use_commit_error(params: Blake3BaoSingleUseCommitErrorParams) -> Blake3BaoError`, and `Blake3BaoError::from_single_use_encode_error(params: Blake3BaoSingleUseEncodeErrorParams) -> Blake3BaoError` are total (`-> Blake3BaoError`), avoiding fallible error-of-error recursion or panicking unwraps on `-> Result<HashingOutput, HashingError>` paths while keeping fields private so `SingleUseWrapper` custody is extracted exclusively by move.
//!     - Non-consuming inspection: `member_identifier(&self) -> HashingIdentifier` (returning `BLAKE3_BAO_IDENTIFIER`), `operation(&self) -> HashingOperationKind`, `disposition(&self) -> HashingRecoverableDisposition`, `hashing_disposition(&self) -> HashingDisposition`, `kind(&self) -> &Blake3BaoErrorKind`, `unconsumed_single_use_inputs(&self) -> &[SingleUseWrapper]`, and `std::error::Error::source(&self) -> BorrowedStdErrorSource<'_>` from [`hashing_port::error`].
//!     - Consuming single-use recovery, decomposition, and family-error lifting: `into_unconsumed_single_use_inputs(self) -> Vec<SingleUseWrapper>`, `into_parts(self) -> Blake3BaoErrorParts`, and `into_hashing_error(self) -> HashingError` (`From<Blake3BaoError> for HashingError`).
//!     - Single-use transfer rationale on `into_hashing_error`: because `SingleUseWrapper` is move-only and `HashingError` owns single-use recovery across the family boundary in [`hashing_port::error`], `into_hashing_error` moves `self.unconsumed_single_use_inputs` into `HashingErrorOrigin::PreEffectMember` alongside `BLAKE3_BAO_IDENTIFIER` and boxes a detached `Blake3BaoError` holding identical `operation`, `disposition`, and `kind` with empty `unconsumed_single_use_inputs`, so callers both recover every unconsumed `SingleUseWrapper` via `HashingError::into_unconsumed_single_use_inputs` and downcast `&Blake3BaoError` intact via `HashingError::downcast_member_source`.
//!     - Equality rationale: `Blake3BaoError` and `Blake3BaoErrorParts` implement `PartialEq` and `Eq` across all build configurations — comparing `operation`, `disposition`, `kind`, and `unconsumed_single_use_inputs` (comparing length and `SingleUseWrapper::form_descriptor` metadata in production where `SingleUseWrapper` omits content equality to prevent secret-byte comparison oracles, and delegating to constant-time `SingleUseWrapper::eq` under `#[cfg(any(test, feature = "test-support"))]`) — matching [`hashing_port::error`] so callers downcasting `HashingError` assert whole-value `Blake3BaoError` equality in every build configuration while tests prove constant-time single-use content equality alongside move extraction.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for every owned struct: `Blake3BaoErrorConstructorParamsOverrides`, `build_blake3_bao_error_constructor_params`, `build_blake3_bao_error` (accepting `Blake3BaoErrorConstructorParamsOverrides` and constructing a real `Blake3BaoError` via `Blake3BaoError::new`), `Blake3BaoSingleUseCommitErrorParamsOverrides`, `build_blake3_bao_single_use_commit_error_params`, `Blake3BaoSingleUseEncodeErrorParamsOverrides`, `build_blake3_bao_single_use_encode_error_params`, `Blake3BaoErrorPartsOverrides`, and `build_blake3_bao_error_parts`.
//!   - No invalidator or fuzz target is owned by this folder because every constructor accepts only already-admitted closed types and wrappers rather than untrusted boundary input; untrusted product frames are fuzzed in [`hashing_port::declaration`].
//!
//! Branches (`Blake3BaoExclusionReason`, `Blake3BaoCustodyMismatchField`, `Blake3BaoEngineStage`, and `Blake3BaoEngineFailureCategory` canonical `Ord`, `ALL`, `name`, and `wire_code`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `Blake3BaoExclusionReason::ALL`, `Blake3BaoCustodyMismatchField::ALL`, `Blake3BaoEngineStage::ALL`, and `Blake3BaoEngineFailureCategory::ALL` are compared across adjacent pairs and `BTreeSet` insertion.
//!   Decision: derived `Ord` ranks every parameterless variant in strictly ascending `ALL` and `wire_code` order (`1_u8..=N_u8`, reserving `0_u8`).
//!   Dependency: `Ord::cmp`, `Blake3BaoExclusionReason::wire_code`, `Blake3BaoCustodyMismatchField::wire_code`, `Blake3BaoEngineStage::wire_code`, `Blake3BaoEngineFailureCategory::wire_code`.
//!   Outcome: returns `std::cmp::Ordering` with every `ALL` slice and `wire_code` sequence strictly ascending and `BTreeSet` iteration matching `ALL`.
//! - `BRANCH-CLOSED-SET-SPELLING-AND-WIRE-CODE`: Condition: `self` is any closed variant of `Blake3BaoExclusionReason`, `Blake3BaoCustodyMismatchField`, `Blake3BaoEngineStage`, or `Blake3BaoEngineFailureCategory`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical snake-case `&'static str` spelling (`name`) or distinct nonzero `u8` discriminant (`wire_code`).
//!   Dependency: none.
//!   Outcome: returns the variant's canonical `&'static str` spelling or nonzero `u8` wire code.
//!
//! Branches (`Blake3BaoEngineFailureCategory::from_io_error_kind`):
//! - `BRANCH-IO-KIND-INVALID-DATA`: Condition: `kind` equals `std::io::ErrorKind::InvalidData`.
//!   Decision: classifies Bao proof, hash, or frame-integrity `InvalidData` failures as `InvalidProofData` without retaining `std::io::Error`.
//!   Dependency: none.
//!   Outcome: returns `Blake3BaoEngineFailureCategory::InvalidProofData`.
//! - `BRANCH-IO-KIND-UNEXPECTED-EOF`: Condition: `kind` equals `std::io::ErrorKind::UnexpectedEof`.
//!   Decision: classifies truncated outboard or slice proof stream `UnexpectedEof` failures as `UnexpectedEndOfStream`.
//!   Dependency: none.
//!   Outcome: returns `Blake3BaoEngineFailureCategory::UnexpectedEndOfStream`.
//! - `BRANCH-IO-KIND-INVALID-INPUT`: Condition: `kind` equals `std::io::ErrorKind::InvalidInput`.
//!   Decision: classifies rejected slice-offset or stream-parameter `InvalidInput` failures as `InvalidInputRange`.
//!   Dependency: none.
//!   Outcome: returns `Blake3BaoEngineFailureCategory::InvalidInputRange`.
//! - `BRANCH-IO-KIND-OTHER-INTERNAL-STREAM`: Condition: `kind` is any `std::io::ErrorKind` variant other than `InvalidData`, `UnexpectedEof`, or `InvalidInput`.
//!   Decision: confines all remaining non-exhaustive stdlib I/O error kinds via `PartialEq` branching (with zero wildcard enum match arm) into `InternalStreamIo` without leaking OS or vendor strings.
//!   Dependency: none.
//!   Outcome: returns `Blake3BaoEngineFailureCategory::InternalStreamIo`.
//!
//! Branches (`Blake3BaoErrorKind::kind_name`):
//! - `BRANCH-ERROR-KIND-SPELLING`: Condition: `self` is any closed variant of `Blake3BaoErrorKind`.
//!   Decision: exhaustive `match` maps each of the 17 variants to its distinct canonical snake-case `&'static str` diagnostic identifier.
//!   Dependency: none.
//!   Outcome: returns the variant's canonical `&'static str` spelling.
//!
//! Branches (`Blake3BaoError::new`, `From<Blake3BaoErrorConstructorParams> for Blake3BaoError`, `Blake3BaoError::from_single_use_commit_error`, and `Blake3BaoError::from_single_use_encode_error`):
//! - `BRANCH-NEW-MEMBER-ERROR`: Condition: `Blake3BaoError::new` (or `Blake3BaoError::from`) receives `Blake3BaoErrorConstructorParams { operation, disposition, kind, unconsumed_single_use_inputs }`.
//!   Decision: moves `operation`, `disposition`, `kind`, and `unconsumed_single_use_inputs` directly into private `Blake3BaoError` custody without copying, exposing, or consuming single-use payloads.
//!   Dependency: none.
//!   Outcome: returns `Blake3BaoError` holding the supplied metadata, kind, and moved `unconsumed_single_use_inputs`.
//! - `BRANCH-FROM-SINGLE-USE-COMMIT-ERROR`: Condition: `Blake3BaoError::from_single_use_commit_error` receives `Blake3BaoSingleUseCommitErrorParams { operation, disposition, commit_error }`.
//!   Decision: extracts `commit_error.reason` intact into `Blake3BaoErrorKind::SingleUseWrapper(reason)` and moves `commit_error.into_unconsumed()` into a single-element `unconsumed_single_use_inputs` vector.
//!   Dependency: `SingleUseCommitError::into_unconsumed`.
//!   Outcome: returns `Blake3BaoError` carrying `Blake3BaoErrorKind::SingleUseWrapper(reason)` and the recovered `SingleUseWrapper` by move.
//! - `BRANCH-FROM-SINGLE-USE-ENCODE-ERROR`: Condition: `Blake3BaoError::from_single_use_encode_error` receives `Blake3BaoSingleUseEncodeErrorParams { operation, disposition, encode_error }`.
//!   Decision: clones `encode_error.reason()` intact into `Blake3BaoErrorKind::HashingDeclaration(reason)` and moves `encode_error.into_unconsumed_input()` into a single-element `unconsumed_single_use_inputs` vector.
//!   Dependency: `HashingSingleUseEncodeError::reason`, `HashingSingleUseEncodeError::into_unconsumed_input`.
//!   Outcome: returns `Blake3BaoError` carrying `Blake3BaoErrorKind::HashingDeclaration(reason)` and the recovered `SingleUseWrapper` by move.
//!
//! Branches (`Blake3BaoError::member_identifier`, `operation`, `disposition`, `hashing_disposition`, `kind`, and `unconsumed_single_use_inputs`):
//! - `BRANCH-INSPECT-MEMBER-ERROR-METADATA`: Condition: `Blake3BaoError` is borrowed by shared reference for `member_identifier`, `operation`, `disposition`, `hashing_disposition`, `kind`, or `unconsumed_single_use_inputs`.
//!   Decision: returns `BLAKE3_BAO_IDENTIFIER` (`HashingIdentifier::Blake3Bao`), `self.operation`, `self.disposition`, `self.disposition.into_disposition()`, `&self.kind`, or `&self.unconsumed_single_use_inputs` in place without consuming `self` or reading secret bytes.
//!   Dependency: `HashingRecoverableDisposition::into_disposition`.
//!   Outcome: returns `HashingIdentifier`, `HashingOperationKind`, `HashingRecoverableDisposition`, `HashingDisposition`, `&Blake3BaoErrorKind`, or `&[SingleUseWrapper]`.
//!
//! Branches (`std::error::Error::source` for `Blake3BaoError`):
//! - `BRANCH-ERROR-SOURCE-DEPENDENCY`: Condition: `self.kind` is `Blake3BaoErrorKind::HashingDeclaration(inner)`, `Blake3BaoErrorKind::SecretWrapper(inner)`, or `Blake3BaoErrorKind::SingleUseWrapper(inner)`.
//!   Decision: exhaustive `match` surfaces the carried upstream typed error reference unchanged as `std::error::Error::source`.
//!   Dependency: none.
//!   Outcome: returns `Some(inner)` as `BorrowedStdErrorSource<'_>`.
//! - `BRANCH-ERROR-SOURCE-MEMBER-ORIGINATED-NONE`: Condition: `self.kind` is any of the 14 member-originated refusal variants (`UnsupportedSecurityTier`, `OptionC1Exclusion`, `ConfidentialSourcePublicOutput`, `VerificationSecretPresenceMismatch`, `KeyedVerificationSecretWidthMismatch`, `InputCeilingExceeded`, `OutputByteLengthOutOfRange`, `NonCanonicalRootPadding`, `OutboardLengthMismatch`, `SliceRangeOutOfBounds`, `VerifiedSliceRootMismatch`, `VerifiedSliceLengthMismatch`, `CustodyChallengeMismatch`, or `BaoEngine`).
//!   Decision: exhaustive `match` reports that the failure originated directly in `concrete-hashing-blake3-bao` with zero lower typed error source.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`Blake3BaoError::into_unconsumed_single_use_inputs`, `Blake3BaoError::into_parts`, `Blake3BaoError::into_hashing_error`, `From<Blake3BaoError> for HashingError`, and drop zeroization):
//! - `BRANCH-CONSUME-INTO-SINGLE-USE-INPUTS-AND-PARTS`: Condition: caller consumes `Blake3BaoError` by value via `into_unconsumed_single_use_inputs(self)` or `into_parts(self)`.
//!   Decision: moves `self.unconsumed_single_use_inputs` out by value (alongside `self.operation`, `self.disposition`, and `self.kind` inside `Blake3BaoErrorParts` for `into_parts`) without cloning, copying, or committing any `SingleUseWrapper`.
//!   Dependency: none.
//!   Outcome: returns `Vec<SingleUseWrapper>` or `Blake3BaoErrorParts`.
//! - `BRANCH-LIFT-INTO-HASHING-ERROR-WITH-SINGLE-USE-TRANSFER`: Condition: caller lifts `Blake3BaoError` into `HashingError` via `into_hashing_error(self)` or `HashingError::from(self)`.
//!   Decision: moves `self.unconsumed_single_use_inputs` out of `self`, boxes a detached `Blake3BaoError` carrying identical `self.operation`, `self.disposition`, and `self.kind` with an empty `unconsumed_single_use_inputs` vector, and delegates family-error construction to `HashingError::new` with `HashingErrorOrigin::PreEffectMember { disposition: self.disposition, member_identifier: BLAKE3_BAO_IDENTIFIER, source, unconsumed_single_use_inputs }`.
//!   Dependency: `HashingError::new`.
//!   Outcome: returns `HashingError` whose `disposition()` equals `self.disposition.into_disposition()`, whose `member_identifier()` equals `Some(HashingIdentifier::Blake3Bao)`, whose `downcast_member_source::<Blake3BaoError>()` returns `Some(&detached_member_error)`, and whose `into_unconsumed_single_use_inputs()` returns every moved `SingleUseWrapper` unchanged.
//! - `BRANCH-DROP-UNRECOVERED-SCRUBS-SINGLE-USE-INPUTS`: Condition: a `Blake3BaoError` or `Blake3BaoErrorParts` holding unconsumed `SingleUseWrapper` values drops without caller extraction or transfer.
//!   Decision: drops `unconsumed_single_use_inputs: Vec<SingleUseWrapper>`, invoking `SingleUseWrapper::drop` across every element so private `SecretWrapper` or public single-use byte buffers zeroize in place prior to heap release.
//!   Dependency: `SingleUseWrapper::drop`.
//!   Outcome: leaves zero residual secret or single-use payload bytes in memory on error unwind.
//!
//! Branches (`std::fmt::Debug` and `std::fmt::Display` across `Blake3BaoErrorKind`, `Blake3BaoError`, `Blake3BaoErrorConstructorParams`, `Blake3BaoSingleUseCommitErrorParams`, `Blake3BaoSingleUseEncodeErrorParams`, and `Blake3BaoErrorParts`):
//! - `BRANCH-DIAGNOSTICS-DEBUG-AND-DISPLAY-SECRET-FREE`: Condition: any owned error, error-kind, parameter, or parts type in this folder is formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: exhaustive `match` and structured formatting emit only `BLAKE3_BAO_IDENTIFIER.name()`, `HashingOperationKind::name`, `HashingRecoverableDisposition::name`, `Blake3BaoErrorKind::kind_name`, closed enum `name()` spellings, numeric bounds/offsets/lengths, secret-free upstream error diagnostics, and `SingleUseWrapper` form-descriptor-only `Debug` and `Display` summaries, never reading, encoding, or emitting raw secret or single-use payload bytes.
//!   Dependency: `HashingIdentifier::name`, `HashingOperationKind::name`, `HashingRecoverableDisposition::name`, `Blake3BaoErrorKind::kind_name`, `SingleUseWrapper::fmt`, `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free diagnostic output safe for direct workspace instrumentation and returns `std::fmt::Result`.
//!
//! Branches (`PartialEq::eq` across `Blake3BaoError` and `Blake3BaoErrorParts`):
//! - `BRANCH-EQ-MATCH`: Condition: two `Blake3BaoError` or two `Blake3BaoErrorParts` values carry equal `operation`, `disposition`, `kind`, and `unconsumed_single_use_inputs` (comparing slice length and `SingleUseWrapper::form_descriptor` metadata in production, and constant-time `SingleUseWrapper::eq` under `#[cfg(any(test, feature = "test-support"))]`).
//!   Decision: compares `operation`, `disposition`, `kind`, and each paired `SingleUseWrapper` element in order.
//!   Dependency: `Blake3BaoErrorKind::eq`, `SingleUseWrapper::eq` (under `#[cfg(any(test, feature = "test-support"))]`) or `SingleUseWrapper::form_descriptor` (under `#[cfg(not(any(test, feature = "test-support")))]`).
//!   Outcome: returns `true`.
//! - `BRANCH-EQ-FIELD-OR-SINGLE-USE-MISMATCH`: Condition: two `Blake3BaoError` or two `Blake3BaoErrorParts` values differ in `operation`, `disposition`, `kind`, or `unconsumed_single_use_inputs` (length, `SingleUseFormDescriptor`, or under `#[cfg(any(test, feature = "test-support"))]` constant-time `SingleUseWrapper` payload bytes).
//!   Decision: detects the mismatch across outer fields or single-use wrappers, using constant-time `SingleUseWrapper::eq` under test/test-support configuration and form-descriptor metadata equality in production without reading raw secret bytes.
//!   Dependency: `Blake3BaoErrorKind::eq`, `SingleUseWrapper::eq` (under `#[cfg(any(test, feature = "test-support"))]`) or `SingleUseWrapper::form_descriptor` (under `#[cfg(not(any(test, feature = "test-support")))]`).
//!   Outcome: returns `false`.

mod diagnostics;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_diagnostics_and_equality;
#[cfg(test)]
mod test_lifting_and_recovery;

use std::io::ErrorKind;

use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use hashing_port::declaration::{HashingIdentifier, HashingOperationKind};
use hashing_port::error::{
    HashingDisposition, HashingError, HashingErrorConstructorParams, HashingErrorOrigin,
    HashingRecoverableDisposition,
};

use crate::declaration::BLAKE3_BAO_IDENTIFIER;

pub use self::interface::{
    Blake3BaoCustodyMismatchField, Blake3BaoEngineFailureCategory, Blake3BaoEngineStage,
    Blake3BaoError, Blake3BaoErrorConstructorParams, Blake3BaoErrorKind, Blake3BaoErrorParts,
    Blake3BaoExclusionReason, Blake3BaoSingleUseCommitErrorParams,
    Blake3BaoSingleUseEncodeErrorParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    Blake3BaoErrorConstructorParamsOverrides, Blake3BaoErrorPartsOverrides,
    Blake3BaoSingleUseCommitErrorParamsOverrides, Blake3BaoSingleUseEncodeErrorParamsOverrides,
    build_blake3_bao_error, build_blake3_bao_error_constructor_params,
    build_blake3_bao_error_parts, build_blake3_bao_single_use_commit_error_params,
    build_blake3_bao_single_use_encode_error_params,
};

impl Blake3BaoExclusionReason {
    /// Complete ordered list of all closed [`Blake3BaoExclusionReason`] variants in strictly
    /// ascending `Ord` and nonzero `wire_code` order.
    pub const ALL: [Self; 3] = [
        Self::PublicPlaintextRoot,
        Self::ClaimSetObjectRole,
        Self::ClaimSetTranscriptInput,
    ];

    /// Returns the total canonical snake-case spelling for this Option C1 exclusion reason.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PublicPlaintextRoot => "public_plaintext_root",
            Self::ClaimSetObjectRole => "claim_set_object_role",
            Self::ClaimSetTranscriptInput => "claim_set_transcript_input",
        }
    }

    /// Returns the nonzero canonical `u8` wire discriminant reserving `0_u8`.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PublicPlaintextRoot => 1_u8,
            Self::ClaimSetObjectRole => 2_u8,
            Self::ClaimSetTranscriptInput => 3_u8,
        }
    }
}

impl Blake3BaoCustodyMismatchField {
    /// Complete ordered list of all closed [`Blake3BaoCustodyMismatchField`] variants in strictly
    /// ascending `Ord` and nonzero `wire_code` order.
    pub const ALL: [Self; 6] = [
        Self::Nonce,
        Self::TargetRoot,
        Self::TotalByteLength,
        Self::ChallengedLeafIndex,
        Self::LeafByteLength,
        Self::LeafProof,
    ];

    /// Returns the total canonical snake-case spelling for this custody-challenge mismatch field.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Nonce => "nonce",
            Self::TargetRoot => "target_root",
            Self::TotalByteLength => "total_byte_length",
            Self::ChallengedLeafIndex => "challenged_leaf_index",
            Self::LeafByteLength => "leaf_byte_length",
            Self::LeafProof => "leaf_proof",
        }
    }

    /// Returns the nonzero canonical `u8` wire discriminant reserving `0_u8`.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Nonce => 1_u8,
            Self::TargetRoot => 2_u8,
            Self::TotalByteLength => 3_u8,
            Self::ChallengedLeafIndex => 4_u8,
            Self::LeafByteLength => 5_u8,
            Self::LeafProof => 6_u8,
        }
    }
}

impl Blake3BaoEngineStage {
    /// Complete ordered list of all closed [`Blake3BaoEngineStage`] variants in strictly
    /// ascending `Ord` and nonzero `wire_code` order.
    pub const ALL: [Self; 4] = [
        Self::OutboardEncode,
        Self::SliceExtract,
        Self::SliceDecode,
        Self::CustodyVerify,
    ];

    /// Returns the total canonical snake-case spelling for this confined `bao`/`blake3` stage.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::OutboardEncode => "outboard_encode",
            Self::SliceExtract => "slice_extract",
            Self::SliceDecode => "slice_decode",
            Self::CustodyVerify => "custody_verify",
        }
    }

    /// Returns the nonzero canonical `u8` wire discriminant reserving `0_u8`.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::OutboardEncode => 1_u8,
            Self::SliceExtract => 2_u8,
            Self::SliceDecode => 3_u8,
            Self::CustodyVerify => 4_u8,
        }
    }
}

impl Blake3BaoEngineFailureCategory {
    /// Complete ordered list of all closed [`Blake3BaoEngineFailureCategory`] variants in strictly
    /// ascending `Ord` and nonzero `wire_code` order.
    pub const ALL: [Self; 4] = [
        Self::InvalidProofData,
        Self::UnexpectedEndOfStream,
        Self::InvalidInputRange,
        Self::InternalStreamIo,
    ];

    /// Returns the total canonical snake-case spelling for this confined engine failure category.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::InvalidProofData => "invalid_proof_data",
            Self::UnexpectedEndOfStream => "unexpected_end_of_stream",
            Self::InvalidInputRange => "invalid_input_range",
            Self::InternalStreamIo => "internal_stream_io",
        }
    }

    /// Returns the nonzero canonical `u8` wire discriminant reserving `0_u8`.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::InvalidProofData => 1_u8,
            Self::UnexpectedEndOfStream => 2_u8,
            Self::InvalidInputRange => 3_u8,
            Self::InternalStreamIo => 4_u8,
        }
    }

    /// Maps a confined `bao` [`std::io::ErrorKind`] into an owned secret-free
    /// [`Blake3BaoEngineFailureCategory`] without retaining `std::io::Error`.
    #[must_use]
    pub fn from_io_error_kind(kind: ErrorKind) -> Self {
        if kind == ErrorKind::InvalidData {
            Self::InvalidProofData
        } else if kind == ErrorKind::UnexpectedEof {
            Self::UnexpectedEndOfStream
        } else if kind == ErrorKind::InvalidInput {
            Self::InvalidInputRange
        } else {
            Self::InternalStreamIo
        }
    }
}

impl Blake3BaoErrorKind {
    /// Returns the total canonical snake-case diagnostic identifier for this error kind.
    #[must_use]
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::HashingDeclaration(_) => "hashing_declaration",
            Self::SecretWrapper(_) => "secret_wrapper",
            Self::SingleUseWrapper(_) => "single_use_wrapper",
            Self::UnsupportedSecurityTier { .. } => "unsupported_security_tier",
            Self::OptionC1Exclusion { .. } => "option_c1_exclusion",
            Self::ConfidentialSourcePublicOutput => "confidential_source_public_output",
            Self::VerificationSecretPresenceMismatch { .. } => {
                "verification_secret_presence_mismatch"
            }
            Self::KeyedVerificationSecretWidthMismatch { .. } => {
                "keyed_verification_secret_width_mismatch"
            }
            Self::InputCeilingExceeded { .. } => "input_ceiling_exceeded",
            Self::OutputByteLengthOutOfRange { .. } => "output_byte_length_out_of_range",
            Self::NonCanonicalRootPadding { .. } => "non_canonical_root_padding",
            Self::OutboardLengthMismatch { .. } => "outboard_length_mismatch",
            Self::SliceRangeOutOfBounds { .. } => "slice_range_out_of_bounds",
            Self::VerifiedSliceRootMismatch => "verified_slice_root_mismatch",
            Self::VerifiedSliceLengthMismatch { .. } => "verified_slice_length_mismatch",
            Self::CustodyChallengeMismatch { .. } => "custody_challenge_mismatch",
            Self::BaoEngine { .. } => "bao_engine",
        }
    }
}

impl Blake3BaoError {
    /// Constructs a uniquely owned [`Blake3BaoError`] moving metadata, kind, and unconsumed
    /// [`SingleUseWrapper`] custody directly into private fields.
    #[must_use]
    pub fn new(params: Blake3BaoErrorConstructorParams) -> Self {
        Self {
            operation: params.operation,
            disposition: params.disposition,
            kind: params.kind,
            unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
        }
    }

    /// Constructs a [`Blake3BaoError`] from a [`boundary_wrappers::single_use_wrapper::SingleUseCommitError`],
    /// preserving `commit_error.reason` in [`Blake3BaoErrorKind::SingleUseWrapper`] and moving the
    /// unconsumed [`SingleUseWrapper`] into `unconsumed_single_use_inputs`.
    #[must_use]
    pub fn from_single_use_commit_error(params: Blake3BaoSingleUseCommitErrorParams) -> Self {
        let reason = params.commit_error.reason;
        let unconsumed = params.commit_error.into_unconsumed();
        Self {
            operation: params.operation,
            disposition: params.disposition,
            kind: Blake3BaoErrorKind::SingleUseWrapper(reason),
            unconsumed_single_use_inputs: vec![unconsumed],
        }
    }

    /// Constructs a [`Blake3BaoError`] from a [`hashing_port::declaration::HashingSingleUseEncodeError`],
    /// cloning `encode_error.reason()` into [`Blake3BaoErrorKind::HashingDeclaration`] and moving
    /// the unconsumed [`SingleUseWrapper`] into `unconsumed_single_use_inputs`.
    #[must_use]
    pub fn from_single_use_encode_error(params: Blake3BaoSingleUseEncodeErrorParams) -> Self {
        let reason = params.encode_error.reason().clone();
        let unconsumed = params.encode_error.into_unconsumed_input();
        Self {
            operation: params.operation,
            disposition: params.disposition,
            kind: Blake3BaoErrorKind::HashingDeclaration(reason),
            unconsumed_single_use_inputs: vec![unconsumed],
        }
    }

    /// Returns the static member identifier [`BLAKE3_BAO_IDENTIFIER`] (`HashingIdentifier::Blake3Bao`).
    #[must_use]
    pub const fn member_identifier(&self) -> HashingIdentifier {
        BLAKE3_BAO_IDENTIFIER
    }

    /// Returns the closed `hashing-port` operation that raised this refusal.
    #[must_use]
    pub const fn operation(&self) -> HashingOperationKind {
        self.operation
    }

    /// Returns this refusal's pre-effect recoverable disposition (`ValueRefusal` or `PreEffectFailure`).
    #[must_use]
    pub const fn disposition(&self) -> HashingRecoverableDisposition {
        self.disposition
    }

    /// Projects this refusal's recoverable disposition into [`HashingDisposition`].
    #[must_use]
    pub const fn hashing_disposition(&self) -> HashingDisposition {
        self.disposition.into_disposition()
    }

    /// Borrows this refusal's secret-free typed [`Blake3BaoErrorKind`] in place.
    #[must_use]
    pub const fn kind(&self) -> &Blake3BaoErrorKind {
        &self.kind
    }

    /// Borrows the slice of unconsumed [`SingleUseWrapper`] inputs held by this error without
    /// consuming `self` or reading secret bytes.
    #[must_use]
    pub fn unconsumed_single_use_inputs(&self) -> &[SingleUseWrapper] {
        &self.unconsumed_single_use_inputs
    }

    /// Consumes this error and extracts all unconsumed [`SingleUseWrapper`] inputs by move for
    /// caller recovery.
    #[must_use]
    pub fn into_unconsumed_single_use_inputs(self) -> Vec<SingleUseWrapper> {
        self.unconsumed_single_use_inputs
    }

    /// Consumes this error into its owned [`Blake3BaoErrorParts`] decomposition.
    #[must_use]
    pub fn into_parts(self) -> Blake3BaoErrorParts {
        Blake3BaoErrorParts {
            operation: self.operation,
            disposition: self.disposition,
            kind: self.kind,
            unconsumed_single_use_inputs: self.unconsumed_single_use_inputs,
        }
    }

    /// Lifts `self` into [`HashingError`] under [`HashingErrorOrigin::PreEffectMember`], moving
    /// `self.unconsumed_single_use_inputs` into the outer family error and boxing a detached
    /// [`Blake3BaoError`] carrying identical `operation`, `disposition`, and `kind` with empty
    /// single-use custody so `HashingError::downcast_member_source::<Blake3BaoError>()` succeeds.
    #[must_use]
    pub fn into_hashing_error(self) -> HashingError {
        let Self {
            operation,
            disposition,
            kind,
            unconsumed_single_use_inputs,
        } = self;
        let detached_source = Self {
            operation,
            disposition,
            kind,
            unconsumed_single_use_inputs: Vec::new(),
        };
        HashingError::new(HashingErrorConstructorParams {
            origin: HashingErrorOrigin::PreEffectMember {
                disposition,
                member_identifier: BLAKE3_BAO_IDENTIFIER,
                source: Box::new(detached_source),
                unconsumed_single_use_inputs,
            },
        })
    }
}

impl From<Blake3BaoErrorConstructorParams> for Blake3BaoError {
    fn from(params: Blake3BaoErrorConstructorParams) -> Self {
        Self::new(params)
    }
}

impl From<Blake3BaoError> for HashingError {
    fn from(error: Blake3BaoError) -> Self {
        error.into_hashing_error()
    }
}
