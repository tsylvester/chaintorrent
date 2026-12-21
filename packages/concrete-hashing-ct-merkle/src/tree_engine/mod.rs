//! Package-internal pure-Rust `tiny-keccak` (`cSHAKE256-512`, `KMAC256`, and `SHAKE256`) `CT-MERKLE-512-4K-V1` `4 KiB`-leaf `3.125%` outboard builder, streaming slice extractor and verifier, `5,256 B` custody-challenge audit-packet proof engine, and raw `bytes64` digest and extendable-output `XOF` sponge engine enforcing `u64le(i)` leaf indexing, `u64le(total_len)` length binding, and all-zero root rejection over [`crate::declaration`], [`crate::error`], [`boundary_wrappers::secret_wrapper`], and [`protocol_products::merkle_commitment`].
//!
//! This `pub(crate)` cryptographic engine folder sits above [`crate::declaration`] and [`crate::error`] with zero `hashing-port`, process-boundary, or sibling-concrete dependencies and encapsulates all private `tiny-keccak` (`Keccak-f[1600]`), `subtle`, and `zeroize` operations for `CT-MERKLE-512-4K-V1`:
//! - Option H1 tree compression (`UnkeyedCshake256_512` via `cSHAKE256` with `N = CT_MERKLE_CSHAKE_FUNCTION_NAME` (`b""`) and `S = CT_MERKLE_UNKEYED_TREE_CUSTOMIZATION` (`b"CT-MERKLE-512-4K-V1"`); `KeyedKmac256_512` deriving a local zeroizing `64`-byte tree key `K = KMAC256(verification_secret, b"", 512, CT_MERKLE_KEYED_PLAINTEXT_CUSTOMIZATION)` (`b"plaintext-root-v1"`) and compressing nodes with `KMAC256(K, frame, 512, CT_MERKLE_UNKEYED_TREE_CUSTOMIZATION)`), with `AbsentSentinel` refused ahead of hashing.
//! - Left-balanced Bao-isomorphic binary tree geometry matching `CommitmentSchemeId::CtMerkle512_4kV1` from [`protocol_products::merkle_commitment`]: for every subtree of `sub_leaves >= 2` leaves, `left_leaves = 1_u64.checked_shl(63_u32.checked_sub(sub_leaves.checked_sub(1)?.leading_zeros())?)`, with pre-order parent-node layout (`u64le(total_byte_length)` followed by `total_leaf_count - 1` `128`-byte `(CV_L || CV_R)` parent nodes, yielding `3.125%` outboard overhead, `1_416`-byte `16 KiB`-piece proofs inside `4 MiB` objects, and `5_256`-byte single-leaf audit payloads on `9`-level `4 KiB`-leaf interior leaves).
//! - Domain-separated leaf and parent framing: `CV_leaf(i, b_root, B) = H_mode(0x00 || b_root || u64le(i) || u32le(|B|) || B)` and `CV_parent(b_root, CV_L, CV_R) = H_mode(0x01 || b_root || CV_L || CV_R)`, with `b_root = 0x01 || u64le(total_byte_length)` at the root node (including `0`-byte root leaf `CV_leaf(0, 0x01 || u64le(0), b"")`) and `b_root = 0x00` internally, sealing non-zero roots via `CtMerkle512Root::try_new`.
//! - Rationale: isolating the pure-Rust `tiny-keccak` tree, streaming slice boundary-witness, custody-challenge, and raw sponge engine inside one `pub(crate)` four-slot dispatch folder keeps vendor sponge types off every exported crate boundary, prevents illegal `(operation, payload)` mismatches by carrying each operation's exact typed parameters and borrows on one closed payload enum (`ExecuteCtMerkleTreeEnginePayload`), verifies non-leaf-aligned slices by streaming `leading_leaf_prefix_bytes`, `slice_bytes`, and `trailing_leaf_suffix_bytes` directly into per-leaf `Hasher::update` calls with zero full-slice reassembly buffer, and compares all chaining values in constant time via `subtle::ConstantTimeEq` while scrubbing derived `KMAC256` keys and temporary secret buffers in place via `zeroize::Zeroize::zeroize`.
//!
//! Requirements:
//! - `CR-02`
//! - `CR-11`
//! - `EC-02`
//! - `SW-04`
//!
//! Architectural surface and owned types (`pub(crate)`):
//! - Closed operation and sponge-output target identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, implementing zero `Default` trait in production code):
//!   - `CtMerkleTreeEngineOperation` (`BuildOutboard`, `#[cfg(test)]` `VerifyOutboard`, `ExtractSlice`, `VerifySlice`, `AnswerChallenge`, `AuditChallenge`, `DigestBytes64`, `ExpandXof`; `#[cfg(test)]` `ALL: [Self; 8]` in strictly ascending `Ord` declaration order and total canonical spelling `name(self) -> &'static str` mapping to `"build_outboard"`, `#[cfg(test)]` `"verify_outboard"`, `"extract_slice"`, `"verify_slice"`, `"answer_challenge"`, `"audit_challenge"`, `"digest_bytes64"`, `"expand_xof"`).
//!   - `CtMerkleDigestOutputTarget` (`PublicFixed`, `SecretWrapped { output_secret_form: SecretFormDescriptor }` reusing `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`]).
//!   - `CtMerkleXofOutputTarget` (`PublicStream { output_byte_length: usize }`, `SecretWrapped { output_secret_form: SecretFormDescriptor }`).
//! - Per-operation typed request payload structs (`Clone`, `Copy`, custom secret-free `std::fmt::Debug` rendering only closed identifiers, `SecretFormDescriptor` summaries, `CtMerkle512Root`, and non-secret byte/leaf/offset counts without ever formatting raw `object_bytes`, `input_bytes`, or `verification_secret` bytes; `PartialEq` and `Eq` gated behind `#[cfg(any(test, feature = "test-support"))]` on non-test structs holding `Option<&'a SecretWrapper>`, derived directly on `#[cfg(test)]` `CtMerkleVerifyOutboardPayload<'a>` and on sponge payloads; zero `Default` trait in production code):
//!   - `CtMerkleBuildOutboardPayload<'a> { pub(crate) compression_mode: CtMerkleTreeCompressionMode, pub(crate) verification_secret: Option<&'a SecretWrapper>, pub(crate) declared_total_bytes: u64, pub(crate) object_bytes: &'a [u8] }`.
//!   - `#[cfg(test)]` `CtMerkleVerifyOutboardPayload<'a> { pub(crate) compression_mode: CtMerkleTreeCompressionMode, pub(crate) verification_secret: Option<&'a SecretWrapper>, pub(crate) expected_root: CtMerkle512Root, pub(crate) total_byte_length: u64, pub(crate) object_bytes: &'a [u8], pub(crate) outboard_bytes: &'a [u8] }`.
//!   - `CtMerkleExtractSlicePayload<'a> { pub(crate) compression_mode: CtMerkleTreeCompressionMode, pub(crate) verification_secret: Option<&'a SecretWrapper>, pub(crate) expected_root: CtMerkle512Root, pub(crate) total_byte_length: u64, pub(crate) slice_start: u64, pub(crate) slice_byte_length: u32, pub(crate) object_bytes: &'a [u8], pub(crate) outboard_bytes: &'a [u8] }`.
//!   - `CtMerkleVerifySlicePayload<'a> { pub(crate) compression_mode: CtMerkleTreeCompressionMode, pub(crate) verification_secret: Option<&'a SecretWrapper>, pub(crate) expected_root: CtMerkle512Root, pub(crate) expected_total_bytes: u64, pub(crate) expected_slice_start: u64, pub(crate) expected_slice_byte_length: u32, pub(crate) slice_view: &'a MerkleVerifiedSliceView }` (reusing `MerkleVerifiedSliceView` carrying `leading_leaf_prefix_bytes` and `trailing_leaf_suffix_bytes` from [`protocol_products::merkle_commitment`]).
//!   - `CtMerkleAnswerChallengePayload<'a> { pub(crate) compression_mode: CtMerkleTreeCompressionMode, pub(crate) verification_secret: Option<&'a SecretWrapper>, pub(crate) request: &'a MerkleCustodyChallengeRequestView, pub(crate) object_bytes: &'a [u8], pub(crate) outboard_bytes: &'a [u8] }` (reusing `MerkleCustodyChallengeRequestView` from [`protocol_products::merkle_commitment`]).
//!   - `CtMerkleAuditChallengePayload<'a> { pub(crate) compression_mode: CtMerkleTreeCompressionMode, pub(crate) verification_secret: Option<&'a SecretWrapper>, pub(crate) request: &'a MerkleCustodyChallengeRequestView, pub(crate) audit_packet: &'a MerkleCustodyChallengeAuditPacketView }` (reusing `MerkleCustodyChallengeAuditPacketView` from [`protocol_products::merkle_commitment`]).
//!   - `CtMerkleDigestBytes64Payload<'a> { pub(crate) sponge_mode: CtMerkleSpongeMode, pub(crate) domain_tag: &'a [u8], pub(crate) input_bytes: &'a [u8], pub(crate) output_target: CtMerkleDigestOutputTarget }`.
//!   - `CtMerkleExpandXofPayload<'a> { pub(crate) sponge_mode: CtMerkleSpongeMode, pub(crate) domain_tag: &'a [u8], pub(crate) input_bytes: &'a [u8], pub(crate) output_target: CtMerkleXofOutputTarget }`.
//! - Typed success output structs and enums (implementing zero `Default` trait in production code):
//!   - `CtMerkleBuiltOutboard { pub(crate) root: CtMerkle512Root, pub(crate) total_byte_length: u64, pub(crate) total_leaf_count: u64, pub(crate) outboard_bytes: Vec<u8> }` (`Clone`, `Debug`, `PartialEq`, `Eq`).
//!   - `#[cfg(test)]` `CtMerkleVerifiedOutboardSummary { pub(crate) root: CtMerkle512Root, pub(crate) total_byte_length: u64, pub(crate) total_leaf_count: u64, pub(crate) verified_parent_nodes: u64 }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`).
//!   - `CtMerkleExtractedSlice { pub(crate) root: CtMerkle512Root, pub(crate) total_byte_length: u64, pub(crate) slice_start: u64, pub(crate) first_leaf_index: u64, pub(crate) spanned_leaf_count: u32, pub(crate) final_leaf_byte_length: u32, pub(crate) proof_bytes: Vec<u8>, pub(crate) slice_bytes: Vec<u8>, pub(crate) leading_leaf_prefix_bytes: Vec<u8>, pub(crate) trailing_leaf_suffix_bytes: Vec<u8> }` (`Clone`, `Debug`, `PartialEq`, `Eq`).
//!   - `CtMerkleVerifiedSliceSummary { pub(crate) root: CtMerkle512Root, pub(crate) total_byte_length: u64, pub(crate) slice_start: u64, pub(crate) slice_byte_length: u32, pub(crate) first_leaf_index: u64, pub(crate) spanned_leaf_count: u32, pub(crate) final_leaf_byte_length: u32 }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`).
//!   - `CtMerkleAuditedChallengeSummary { pub(crate) target_root: CtMerkle512Root, pub(crate) challenge_nonce: [u8; CT_MERKLE_CHALLENGE_NONCE_BYTES], pub(crate) total_byte_length: u64, pub(crate) challenged_leaf_index: u64, pub(crate) verified_leaf_bytes: u32, pub(crate) verified_path_bytes: usize }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`).
//!   - `CtMerkleDigestBytes64Output` (`PublicFixed([u8; CT_MERKLE_CHAINING_VALUE_BYTES])`, `SecretWrapped(SecretWrapper)`; `Clone`, secret-free `Debug`, plus `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`).
//!   - `CtMerkleExpandXofOutput` (`PublicStream(Vec<u8>)`, `SecretWrapped(SecretWrapper)`; `Clone`, secret-free `Debug`, plus `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`).
//! - Primary four-slot trusted engine function and envelope types:
//!   - `ExecuteCtMerkleTreeEngineDeps {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, fieldless collaborator struct holding zero port handles under least authority) and `ExecuteCtMerkleTreeEngineParams {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, fieldless control struct).
//!   - `ExecuteCtMerkleTreeEnginePayload<'a>` (`Clone`, `Copy`, custom secret-free `std::fmt::Debug`, plus `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`, with zero shared prefix or suffix across variants) enumerating `BuildOutboard(CtMerkleBuildOutboardPayload<'a>)`, `#[cfg(test)]` `VerifyOutboard(CtMerkleVerifyOutboardPayload<'a>)`, `ExtractSlice(CtMerkleExtractSlicePayload<'a>)`, `VerifySlice(CtMerkleVerifySlicePayload<'a>)`, `AnswerChallenge(CtMerkleAnswerChallengePayload<'a>)`, `AuditChallenge(CtMerkleAuditChallengePayload<'a>)`, `DigestBytes64(CtMerkleDigestBytes64Payload<'a>)`, and `ExpandXof(CtMerkleExpandXofPayload<'a>)`, exposing `operation(&self) -> CtMerkleTreeEngineOperation`.
//!   - `ExecuteCtMerkleTreeEngineSuccessReturn` (`Clone`, secret-free `Debug`, plus `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`, with zero shared prefix or suffix across variants) enumerating `BuiltOutboard(CtMerkleBuiltOutboard)`, `#[cfg(test)]` `VerifiedOutboard(CtMerkleVerifiedOutboardSummary)`, `ExtractedSlice(CtMerkleExtractedSlice)`, `VerifiedSlice(CtMerkleVerifiedSliceSummary)`, `AnsweredChallenge(MerkleCustodyChallengeAuditPacketView)`, `AuditedChallenge(CtMerkleAuditedChallengeSummary)`, `DigestedBytes64(CtMerkleDigestBytes64Output)`, and `ExpandedXof(CtMerkleExpandXofOutput)`.
//!   - `ExecuteCtMerkleTreeEngineReturn = Result<ExecuteCtMerkleTreeEngineSuccessReturn, CtMerkleError>` (reusing `CtMerkleError` from [`crate::error`]) and `#[cfg(test)]` `ExecuteCtMerkleTreeEngineFn = for<'a> fn(&ExecuteCtMerkleTreeEngineDeps, ExecuteCtMerkleTreeEngineParams, ExecuteCtMerkleTreeEnginePayload<'a>) -> ExecuteCtMerkleTreeEngineReturn`.
//!   - `execute_ct_merkle_tree_engine(deps: &ExecuteCtMerkleTreeEngineDeps, params: ExecuteCtMerkleTreeEngineParams, payload: ExecuteCtMerkleTreeEnginePayload<'_>) -> ExecuteCtMerkleTreeEngineReturn`, executing inside a structured `tracing` span carrying `scheme = CT_MERKLE_COMMITMENT_SCHEME_ID.name()` and `operation = payload.operation().name()`, emitting secret-free outcome events carrying closed identifier spellings (`CtMerkleFailureCategory::name` on refusal) and non-secret sizes/counts, and enforcing checked integer arithmetic (`checked_add`, `checked_sub`, `checked_mul`, `checked_div`, `checked_shl`, `TryFrom`) with zero bare operators and zero `as` casts.
//! - Behind `#[cfg(test)]` (`pub(crate) mod mock` for request/control builders and `pub(crate) mod mock_outputs` for output builders and the standalone function mock; gated together with `VerifyOutboard`, `VerifiedOutboard`, `CtMerkleVerifyOutboardPayload`, `CtMerkleVerifiedOutboardSummary`, `CtMerkleTreeEngineOperation::ALL`, and `ExecuteCtMerkleTreeEngineFn` because production callers inside the crate dispatch only the non-test engine operations and construct no internal mock builders or function-pointer aliases):
//!   - Builders (`#[derive(Default)]` strictly on `*Overrides` structs; every borrowed field handed as a leading parameter ahead of `overrides` in field order):
//!     - `mock`: `ExecuteCtMerkleTreeEngineDepsOverrides` + `build_execute_ct_merkle_tree_engine_deps`, `ExecuteCtMerkleTreeEngineParamsOverrides` + `build_execute_ct_merkle_tree_engine_params`.
//!     - `mock`: `CtMerkleBuildOutboardPayloadOverrides` + `build_ct_merkle_build_outboard_payload(verification_secret, object_bytes, overrides)`, `CtMerkleVerifyOutboardPayloadOverrides` + `build_ct_merkle_verify_outboard_payload(verification_secret, object_bytes, outboard_bytes, overrides)`, `CtMerkleExtractSlicePayloadOverrides` + `build_ct_merkle_extract_slice_payload(verification_secret, object_bytes, outboard_bytes, overrides)`, `CtMerkleVerifySlicePayloadOverrides` + `build_ct_merkle_verify_slice_payload(verification_secret, slice_view, overrides)`.
//!     - `mock`: `CtMerkleAnswerChallengePayloadOverrides` + `build_ct_merkle_answer_challenge_payload(verification_secret, request, object_bytes, outboard_bytes, overrides)`, `CtMerkleAuditChallengePayloadOverrides` + `build_ct_merkle_audit_challenge_payload(verification_secret, request, audit_packet, overrides)`, `CtMerkleDigestBytes64PayloadOverrides` + `build_ct_merkle_digest_bytes64_payload(domain_tag, input_bytes, overrides)`, `CtMerkleExpandXofPayloadOverrides` + `build_ct_merkle_expand_xof_payload(domain_tag, input_bytes, overrides)`.
//!     - `mock_outputs`: `CtMerkleBuiltOutboardOverrides` + `build_ct_merkle_built_outboard`, `CtMerkleVerifiedOutboardSummaryOverrides` + `build_ct_merkle_verified_outboard_summary`, `CtMerkleExtractedSliceOverrides` + `build_ct_merkle_extracted_slice`, `CtMerkleVerifiedSliceSummaryOverrides` + `build_ct_merkle_verified_slice_summary`, `CtMerkleAuditedChallengeSummaryOverrides` + `build_ct_merkle_audited_challenge_summary`.
//!   - Standalone function mock (`mock_outputs`): `mock_execute_ct_merkle_tree_engine` implementing `#[cfg(test)]` `ExecuteCtMerkleTreeEngineFn` with identical signature and zero extra parameters, returning the built default `Ok(ExecuteCtMerkleTreeEngineSuccessReturn)` variant matching `payload.operation()`.
//!
//! Branches (`CtMerkleTreeEngineOperation`, `CtMerkleDigestOutputTarget`, `CtMerkleXofOutputTarget`, and `ExecuteCtMerkleTreeEnginePayload::operation`):
//! - `BRANCH-CLOSED-SET-SPELLING-AND-ORDER`: Condition: `CtMerkleTreeEngineOperation::name` is called on any closed variant, `ExecuteCtMerkleTreeEnginePayload::operation` is queried on any payload arm, or `CtMerkleTreeEngineOperation`, `CtMerkleDigestOutputTarget`, or `CtMerkleXofOutputTarget` values are compared via `PartialOrd` or `Ord` or collected into `BTreeSet`.
//!   Decision: exhaustive `match` maps every `CtMerkleTreeEngineOperation` variant to its distinct snake-case `&'static str` spelling and every `ExecuteCtMerkleTreeEnginePayload` arm to its owning `CtMerkleTreeEngineOperation`, and derived `Ord` orders `#[cfg(test)]` `CtMerkleTreeEngineOperation::ALL` in strictly ascending declaration order.
//!   Dependency: none.
//!   Outcome: returns canonical `&'static str`, `CtMerkleTreeEngineOperation`, or `std::cmp::Ordering` matching `#[cfg(test)]` `ALL` and `BTreeSet` iteration order.
//!
//! Branches (`execute_ct_merkle_tree_engine` — tree-compression and verification-secret admission across `BuildOutboard`, `#[cfg(test)]` `VerifyOutboard`, `ExtractSlice`, `VerifySlice`, `AnswerChallenge`, and `AuditChallenge`):
//! - `BRANCH-TREE-COMPRESSION-ABSENT-FORBIDDEN`: Condition: any Merkle tree, outboard, verified-slice, or custody-challenge payload supplies `compression_mode == CtMerkleTreeCompressionMode::AbsentSentinel`.
//!   Decision: refuses tree construction, outboard verification, slice extraction/verification, and custody-challenge proof generation/audit under `Absent` disclosure mode ahead of key derivation and sponge execution.
//!   Dependency: none.
//!   Outcome: returns `Err(CtMerkleError::AbsentDisclosureForbidsTreeProof)`.
//! - `BRANCH-TREE-COMPRESSION-SECRET-MISMATCH`: Condition: a Merkle payload supplies `UnkeyedCshake256_512` with `verification_secret: Some(_)`, supplies `KeyedKmac256_512` with `verification_secret: None`, or supplies `KeyedKmac256_512` with `Some(secret)` whose `SecretFormDescriptor` has `material_kind() != SecretMaterialKind::VerificationSecret` or `custody_class() != SecretCustodyClass::MemoryOnly` or whose byte length differs from `CT_MERKLE_VERIFICATION_SECRET_BYTES` (`32`).
//!   Decision: enforces exact `CtMerkleTreeCompressionMode::requires_verification_secret` pairing, verifies `SecretMaterialKind::VerificationSecret` and `SecretCustodyClass::MemoryOnly` ahead of `32`-byte width admission, and refuses mismatches without reading or logging secret bytes.
//!   Dependency: `CtMerkleTreeCompressionMode::requires_verification_secret`, `SecretWrapper::form_descriptor`, `SecretFormDescriptor::material_kind`, `SecretFormDescriptor::custody_class`, `SecretWrapper::expose_secret_bytes`.
//!   Outcome: returns `Err(CtMerkleError::UnexpectedVerificationSecret { compression_mode: CtMerkleTreeCompressionMode::UnkeyedCshake256_512 })`, `Err(CtMerkleError::MissingKeyedVerificationSecret)`, `Err(CtMerkleError::Declaration(CtMerkleDeclarationError::InvalidVerificationSecretForm { expected, actual }))`, or `Err(CtMerkleError::VerificationSecretLengthMismatch { expected_bytes: CT_MERKLE_VERIFICATION_SECRET_BYTES, actual_bytes })`.
//!
//! Branches (`execute_ct_merkle_tree_engine` — `BuildOutboard`):
//! - `BRANCH-BUILD-OUTBOARD-LENGTH-OR-CAPACITY-REFUSED`: Condition: `BuildOutboard` receives `object_bytes` whose `u64::try_from(object_bytes.len())` differs from `declared_total_bytes`, or receives `declared_total_bytes` for which `CT_MERKLE_COMMITMENT_SCHEME_ID.expected_outboard_byte_length(declared_total_bytes)` returns `None` (exceeding `CT_MERKLE_MAX_OUTBOARD_BYTES`).
//!   Decision: compares actual object length against `declared_total_bytes` and checks `expected_outboard_byte_length` ahead of allocating the outboard buffer or running the sponge.
//!   Dependency: `CommitmentSchemeId::expected_outboard_byte_length`.
//!   Outcome: returns `Err(CtMerkleError::ObjectLengthMismatch { declared_total_bytes, actual_object_bytes })` or `Err(CtMerkleError::OutboardExceedsCapacity { max_outboard_bytes: CT_MERKLE_MAX_OUTBOARD_BYTES, actual_outboard_bytes })`.
//! - `BRANCH-BUILD-OUTBOARD-ZERO-BYTE-AND-SINGLE-LEAF`: Condition: `BuildOutboard` passes compression-mode admission with `u64::try_from(object_bytes.len()) == Ok(declared_total_bytes)` and `declared_total_bytes <= u64::try_from(CT_MERKLE_LEAF_BYTES)` (`0` or `1..=4_096`).
//!   Decision: derives and zeroizes-on-exit `K = KMAC256(verification_secret, b"", 512, CT_MERKLE_KEYED_PLAINTEXT_CUSTOMIZATION)` under `KeyedKmac256_512`, computes single root leaf `CV_leaf(0, 0x01 || u64le(declared_total_bytes), object_bytes)` via `cSHAKE256` or `KMAC256` with `S = CT_MERKLE_UNKEYED_TREE_CUSTOMIZATION`, seals the non-zero root via `CtMerkle512Root::try_new` (mapping `[0_u8; 64]` to `CtMerkleError::AllZeroMerkleRoot`), and emits the `8`-byte `declared_total_bytes.to_le_bytes()` outboard with `total_leaf_count = 1`.
//!   Dependency: `CommitmentSchemeId::total_leaf_count`, `CommitmentSchemeId::expected_outboard_byte_length`, `SecretWrapper::expose_secret_bytes`, `CtMerkle512Root::try_new`, `tiny_keccak::CShake`, `tiny_keccak::Kmac`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(ExecuteCtMerkleTreeEngineSuccessReturn::BuiltOutboard(CtMerkleBuiltOutboard))` carrying a non-zero `CtMerkle512Root` (even for `0`-byte input) and `8`-byte `outboard_bytes`.
//! - `BRANCH-BUILD-OUTBOARD-MULTI-LEAF`: Condition: `BuildOutboard` passes compression-mode admission with `u64::try_from(object_bytes.len()) == Ok(declared_total_bytes)`, `declared_total_bytes > u64::try_from(CT_MERKLE_LEAF_BYTES)` (`>= 4_097`, covering power-of-two and non-power-of-two leaf counts), and `expected_outboard_byte_length(declared_total_bytes)` within `CT_MERKLE_MAX_OUTBOARD_BYTES`.
//!   Decision: derives and zeroizes-on-exit `K` under `KeyedKmac256_512`, walks the left-balanced Bao binary split using checked shift/subtraction arithmetic, hashes every `4 KiB` (or trailing partial) leaf with `0x00 || 0x00 || u64le(i) || u32le(|B|) || B`, writes each `128`-byte `(CV_L || CV_R)` parent node in pre-order after the `8`-byte `declared_total_bytes.to_le_bytes()` prefix, hashes internal parents with `0x01 || 0x00 || CV_L || CV_R` and the root parent with `0x01 || 0x01 || u64le(declared_total_bytes) || CV_L || CV_R`, and seals the non-zero root via `CtMerkle512Root::try_new` (mapping `[0_u8; 64]` to `CtMerkleError::AllZeroMerkleRoot`).
//!   Dependency: `CommitmentSchemeId::total_leaf_count`, `CommitmentSchemeId::expected_outboard_byte_length`, `SecretWrapper::expose_secret_bytes`, `CtMerkle512Root::try_new`, `tiny_keccak::CShake`, `tiny_keccak::Kmac`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(ExecuteCtMerkleTreeEngineSuccessReturn::BuiltOutboard(CtMerkleBuiltOutboard))` with exact `3.125%` (`8 + (total_leaf_count - 1) * 128`-byte) `outboard_bytes`.
//!
//! Branches (`execute_ct_merkle_tree_engine` — `#[cfg(test)]` `VerifyOutboard`):
//! - `BRANCH-VERIFY-OUTBOARD-LENGTH-OR-CAPACITY-REFUSED`: Condition: `VerifyOutboard` receives `outboard_bytes.len() > CT_MERKLE_MAX_OUTBOARD_BYTES`, `expected_outboard_byte_length(total_byte_length)` returning `None`, `u64::try_from(object_bytes.len()) != Ok(total_byte_length)`, `outboard_bytes.len() != expected_outboard_bytes`, or `u64::from_le_bytes(outboard_bytes[0..8]) != total_byte_length`.
//!   Decision: enforces outboard capacity ceiling, exact object byte length, exact expected pre-order outboard byte length, and exact `u64le(total_byte_length)` outboard header prefix ahead of sponge verification.
//!   Dependency: `CommitmentSchemeId::expected_outboard_byte_length`.
//!   Outcome: returns `Err(CtMerkleError::OutboardExceedsCapacity)`, `Err(CtMerkleError::ObjectLengthMismatch)`, or `Err(CtMerkleError::OutboardByteLengthMismatch)`.
//! - `BRANCH-VERIFY-OUTBOARD-CHAINING-OR-ROOT-MISMATCH`: Condition: `VerifyOutboard` passes length checks and either an internal parent node's stored `(CV_L, CV_R)` at `parent_node_index` disagrees in constant time with its recursively computed child chaining values, or the computed root chaining value (single-leaf or root parent with `b_root = 0x01 || u64le(total_byte_length)`) disagrees in constant time with `expected_root.as_bytes()`.
//!   Decision: authenticates every pre-order parent node and leaf against `outboard_bytes` and `expected_root` via `subtle::ConstantTimeEq`, scrubbing any derived `KMAC256` key via `zeroize::Zeroize::zeroize` on exit.
//!   Dependency: `CommitmentSchemeId::total_leaf_count`, `CtMerkle512Root::as_bytes`, `subtle::ConstantTimeEq::ct_eq`, `tiny_keccak::CShake`, `tiny_keccak::Kmac`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(CtMerkleError::OutboardParentChainingMismatch { parent_node_index, total_parent_nodes })` or `Err(CtMerkleError::OutboardRootMismatch { total_byte_length })`.
//! - `BRANCH-VERIFY-OUTBOARD-SUCCESS`: Condition: `VerifyOutboard` authenticates every pre-order parent node and leaf of `object_bytes` and `outboard_bytes` against `expected_root` under `UnkeyedCshake256_512` or `KeyedKmac256_512`.
//!   Decision: completes full pre-order authentication with zero discrepancies and scrubs any derived `KMAC256` key via `zeroize::Zeroize::zeroize`.
//!   Dependency: `CommitmentSchemeId::total_leaf_count`, `CtMerkle512Root::as_bytes`, `subtle::ConstantTimeEq::ct_eq`, `tiny_keccak::CShake`, `tiny_keccak::Kmac`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(ExecuteCtMerkleTreeEngineSuccessReturn::VerifiedOutboard(CtMerkleVerifiedOutboardSummary))`.
//!
//! Branches (`execute_ct_merkle_tree_engine` — `ExtractSlice`):
//! - `BRANCH-EXTRACT-SLICE-OUTBOARD-OR-METADATA-REFUSED`: Condition: `ExtractSlice` receives `outboard_bytes.len() > CT_MERKLE_MAX_OUTBOARD_BYTES`, `expected_outboard_byte_length(total_byte_length)` returning `None`, `u64::try_from(object_bytes.len()) != Ok(total_byte_length)`, `outboard_bytes.len() != expected_outboard_bytes`, or `u64::from_le_bytes(outboard_bytes[0..8]) != total_byte_length`.
//!   Decision: enforces outboard capacity ceiling, object byte length, pre-order outboard byte length, and `u64le(total_byte_length)` outboard header agreement ahead of slice extraction.
//!   Dependency: `CommitmentSchemeId::expected_outboard_byte_length`.
//!   Outcome: returns `Err(CtMerkleError::OutboardExceedsCapacity)`, `Err(CtMerkleError::ObjectLengthMismatch)`, `Err(CtMerkleError::OutboardByteLengthMismatch)`, or `Err(CtMerkleError::SliceMetadataMismatch { expected_total_bytes: total_byte_length, candidate_total_bytes })`.
//! - `BRANCH-EXTRACT-SLICE-RANGE-OR-BOUND-REFUSED`: Condition: `ExtractSlice` receives `usize::try_from(slice_byte_length) > CT_MERKLE_MAX_VERIFIED_SLICE_BYTES`, `slice_start.checked_add(u64::from(slice_byte_length))` overflowing `u64`, `total_byte_length > 0 && slice_byte_length == 0`, `(total_byte_length == 0 && (slice_start != 0 || slice_byte_length != 0)) || slice_end > total_byte_length`, or `expected_slice_proof_byte_length` returning `None`.
//!   Decision: enforces verified-slice ceiling, overflow-checked range bounds, `0`-byte root-leaf versus non-empty slice range rules, and `CT_MERKLE_MAX_SLICE_PROOF_BYTES` proof bound ahead of tree traversal.
//!   Dependency: `CommitmentSchemeId::expected_slice_proof_byte_length`.
//!   Outcome: returns `Err(CtMerkleError::SliceLengthExceedsBound)`, `Err(CtMerkleError::SliceRangeOverflow)`, `Err(CtMerkleError::EmptySliceOnNonEmptyObject)`, `Err(CtMerkleError::SliceOutOfObjectBounds)`, or `Err(CtMerkleError::SliceProofByteLengthMismatch)`.
//! - `BRANCH-EXTRACT-SLICE-OUTBOARD-AUTHENTICATION-REFUSED`: Condition: during `ExtractSlice` pre-order descent over visited parent nodes and spanned leaves `[first_leaf_index..=last_leaf_index]`, the computed root chaining value disagrees in constant time with `expected_root.as_bytes()`, or a visited internal parent node disagrees in constant time with its expected parent chaining value or covered leaf chaining value.
//!   Decision: authenticates every visited parent node and spanned leaf before releasing an extracted proof, scrubbing any derived `KMAC256` key via `zeroize::Zeroize::zeroize` on exit.
//!   Dependency: `CommitmentSchemeId::total_leaf_count`, `CtMerkle512Root::as_bytes`, `subtle::ConstantTimeEq::ct_eq`, `tiny_keccak::CShake`, `tiny_keccak::Kmac`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(CtMerkleError::OutboardRootMismatch { total_byte_length })` or `Err(CtMerkleError::OutboardParentChainingMismatch { parent_node_index, total_parent_nodes })`.
//! - `BRANCH-EXTRACT-SLICE-SUCCESS`: Condition: `ExtractSlice` receives valid `(object_bytes, outboard_bytes)` authenticating against `expected_root` and a valid `0`-byte, single-leaf, leaf/EOF-aligned multi-leaf (including `1_416`-byte `16 KiB` piece proof inside a `4 MiB` object), or non-leaf-aligned byte range.
//!   Decision: emits `u64le(total_byte_length)` followed by exact pre-order `128`-byte parent nodes covering `[first_leaf_index..=last_leaf_index]`, extracts `slice_bytes`, computes `final_leaf_byte_length` via `expected_leaf_byte_length`, extracts exact `leading_leaf_prefix_bytes` (`object_bytes[first_leaf_index * 4_096 .. slice_start]`, empty on `0`-byte or leaf-aligned start) and `trailing_leaf_suffix_bytes` (`object_bytes[slice_end .. last_leaf_index * 4_096 + final_leaf_byte_length]`, empty on `0`-byte, leaf-aligned end, or EOF), and scrubs any derived `KMAC256` key via `zeroize::Zeroize::zeroize`.
//!   Dependency: `CommitmentSchemeId::total_leaf_count`, `CommitmentSchemeId::expected_leaf_byte_length`, `CommitmentSchemeId::expected_slice_proof_byte_length`, `CtMerkle512Root::as_bytes`, `subtle::ConstantTimeEq::ct_eq`, `tiny_keccak::CShake`, `tiny_keccak::Kmac`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(ExecuteCtMerkleTreeEngineSuccessReturn::ExtractedSlice(CtMerkleExtractedSlice))`.
//!
//! Branches (`execute_ct_merkle_tree_engine` — `VerifySlice`):
//! - `BRANCH-VERIFY-SLICE-SCHEME-OR-METADATA-REFUSED`: Condition: `VerifySlice` receives `slice_view.scheme_id != CT_MERKLE_COMMITMENT_SCHEME_ID`, `slice_view.root.into_narrowing()` yielding `MerkleRootNarrowing::Blake3Bao1k`, `slice_view.total_byte_length != expected_total_bytes`, or `u64::from_le_bytes(slice_view.proof_bytes[0..8]) != expected_total_bytes`.
//!   Decision: narrows `slice_view.root` via `MerkleRoot::into_narrowing`, enforces `CT_MERKLE_COMMITMENT_SCHEME_ID`, and validates both `slice_view.total_byte_length` and the `u64le` proof header prefix against `expected_total_bytes`.
//!   Dependency: `MerkleRoot::into_narrowing`.
//!   Outcome: returns `Err(CtMerkleError::Declaration(CtMerkleDeclarationError::CommitmentSchemeMismatch { expected: CT_MERKLE_COMMITMENT_SCHEME_ID, actual }))` or `Err(CtMerkleError::SliceMetadataMismatch { expected_total_bytes, candidate_total_bytes })`.
//! - `BRANCH-VERIFY-SLICE-RANGE-LENGTH-GEOMETRY-OR-WITNESS-REFUSED`: Condition: `VerifySlice` receives `expected_slice_byte_length` or `slice_view.slice_bytes.len()` exceeding `CT_MERKLE_MAX_VERIFIED_SLICE_BYTES`, checked `slice_start + slice_byte_length` overflowing `u64`, `slice_view.slice_bytes.len() != usize::try_from(expected_slice_byte_length)`, `expected_total_bytes > 0 && expected_slice_byte_length == 0`, out-of-bounds `(slice_start, slice_byte_length)` for `expected_total_bytes`, `slice_view.(first_leaf_index, spanned_leaf_count, final_leaf_byte_length)` disagreeing with checked spanned leaf geometry, `slice_view.(leading_leaf_prefix_bytes.len(), trailing_leaf_suffix_bytes.len())` disagreeing with checked boundary-leaf witness byte lengths, or `slice_view.proof_bytes.len()` disagreeing with `expected_slice_proof_byte_length`.
//!   Decision: validates slice length bounds, overflow-checked range, candidate byte count, leaf-interval and final-leaf geometry, leading/trailing boundary-leaf witness byte lengths, and exact Bao pre-order proof width ahead of sponge leaf hashing.
//!   Dependency: `CommitmentSchemeId::expected_leaf_byte_length`, `CommitmentSchemeId::expected_slice_proof_byte_length`.
//!   Outcome: returns `Err(CtMerkleError::SliceLengthExceedsBound)`, `Err(CtMerkleError::SliceRangeOverflow)`, `Err(CtMerkleError::CandidateSliceLengthMismatch)`, `Err(CtMerkleError::EmptySliceOnNonEmptyObject)`, `Err(CtMerkleError::SliceOutOfObjectBounds)`, `Err(CtMerkleError::SliceLeafGeometryMismatch)`, `Err(CtMerkleError::SliceBoundaryWitnessLengthMismatch)`, or `Err(CtMerkleError::SliceProofByteLengthMismatch)`.
//! - `BRANCH-VERIFY-SLICE-AUTHENTICATION-FAILED`: Condition: `VerifySlice` passes all geometry, witness-length, metadata, and proof-length checks, and either narrowed `slice_view.root != expected_root`, `slice_view.slice_start != expected_slice_start`, or pre-order Bao verification over `proof_bytes` and streamed per-leaf segments across `(leading_leaf_prefix_bytes, slice_bytes, trailing_leaf_suffix_bytes)` fails constant-time chaining-value equality at any parent node or leaf (including corrupted chunk bytes, corrupted boundary-witness bytes, corrupted parent nodes, shifted `u64le(i)` indices, altered `u64le(total_byte_length)` length bindings, or wrong keyed verification secret).
//!   Decision: streams each spanned leaf directly into `cSHAKE256` or `KMAC256` without allocating a reassembled slice buffer, verifies every parent node and leaf in constant time via `subtle::ConstantTimeEq`, and scrubs any derived `KMAC256` key via `zeroize::Zeroize::zeroize` on exit.
//!   Dependency: `MerkleRoot::into_narrowing`, `CommitmentSchemeId::total_leaf_count`, `CtMerkle512Root::as_bytes`, `subtle::ConstantTimeEq::ct_eq`, `tiny_keccak::CShake`, `tiny_keccak::Kmac`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(CtMerkleError::SliceAuthenticationFailed { total_byte_length: expected_total_bytes, slice_start: slice_view.slice_start, slice_byte_length: expected_slice_byte_length })`.
//! - `BRANCH-VERIFY-SLICE-SUCCESS`: Condition: `VerifySlice` authenticates a valid `0`-byte, single-leaf, leaf/EOF-aligned multi-leaf (including `1_416`-byte `16 KiB` piece proof inside a `4 MiB` object), or non-leaf-aligned `MerkleVerifiedSliceView` carrying exact `leading_leaf_prefix_bytes` and `trailing_leaf_suffix_bytes` against `expected_root` under `UnkeyedCshake256_512` or `KeyedKmac256_512`, exhausting `proof_bytes` cleanly.
//!   Decision: completes streaming pre-order Bao verification with zero unconsumed proof bytes and scrubs any derived `KMAC256` key via `zeroize::Zeroize::zeroize`.
//!   Dependency: `MerkleRoot::into_narrowing`, `CommitmentSchemeId::total_leaf_count`, `CommitmentSchemeId::expected_leaf_byte_length`, `CommitmentSchemeId::expected_slice_proof_byte_length`, `CtMerkle512Root::as_bytes`, `subtle::ConstantTimeEq::ct_eq`, `tiny_keccak::CShake`, `tiny_keccak::Kmac`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(ExecuteCtMerkleTreeEngineSuccessReturn::VerifiedSlice(CtMerkleVerifiedSliceSummary))`.
//!
//! Branches (`execute_ct_merkle_tree_engine` — `AnswerChallenge`):
//! - `BRANCH-ANSWER-CHALLENGE-REQUEST-OR-OUTBOARD-REFUSED`: Condition: `AnswerChallenge` receives `request.scheme_id != CT_MERKLE_COMMITMENT_SCHEME_ID` or `request.target_root.into_narrowing()` yielding `Blake3Bao1k`, `request.challenge_nonce == [0_u8; 32]`, `request.challenged_leaf_index >= total_leaf_count`, `request.expected_leaf_byte_length != expected_leaf_bytes`, `outboard_bytes.len() > CT_MERKLE_MAX_OUTBOARD_BYTES` or `expected_outboard_byte_length` returning `None`, `u64::try_from(object_bytes.len()) != Ok(request.total_byte_length)` or `u64::from_le_bytes(outboard_bytes[0..8]) != request.total_byte_length`, `outboard_bytes.len() != expected_outboard_bytes`, or a visited root, parent, or leaf chaining-value mismatch against `request.target_root`.
//!   Decision: validates challenge scheme, root narrowing, non-zero nonce, leaf index and expected byte width, outboard capacity/length/prefix, and constant-time root-to-leaf outboard authentication ahead of returning an audit packet, scrubbing any derived `KMAC256` key via `zeroize::Zeroize::zeroize`.
//!   Dependency: `MerkleRoot::into_narrowing`, `CommitmentSchemeId::total_leaf_count`, `CommitmentSchemeId::expected_leaf_byte_length`, `CommitmentSchemeId::expected_outboard_byte_length`, `CtMerkle512Root::as_bytes`, `subtle::ConstantTimeEq::ct_eq`, `tiny_keccak::CShake`, `tiny_keccak::Kmac`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(CtMerkleError::ChallengePacketMismatch { mismatched_field: CtMerkleChallengeField::CommitmentScheme })`, `Err(CtMerkleError::AllZeroChallengeNonce)`, `Err(CtMerkleError::ChallengeLeafOutOfBounds)`, `Err(CtMerkleError::ChallengeLeafLengthMismatch)`, `Err(CtMerkleError::OutboardExceedsCapacity)`, `Err(CtMerkleError::ObjectLengthMismatch)`, `Err(CtMerkleError::OutboardByteLengthMismatch)`, `Err(CtMerkleError::OutboardRootMismatch)`, or `Err(CtMerkleError::OutboardParentChainingMismatch)`.
//! - `BRANCH-ANSWER-CHALLENGE-SUCCESS`: Condition: `AnswerChallenge` receives a valid `MerkleCustodyChallengeRequestView` and authenticated `(object_bytes, outboard_bytes)` (covering `0`-byte root leaf, single-leaf, final partial leaf, and `5,256 B` `9`-level `4 KiB`-leaf interior leaves carrying `1_160`-byte `merkle_path_bytes` + `4_096`-byte `leaf_bytes`).
//!   Decision: extracts `u64le(total_byte_length)` plus ancestor `128`-byte parent nodes along the single left-balanced Bao path to `challenged_leaf_index` alongside the single leaf's bytes, verifies exact `expected_single_leaf_path_byte_length`, and scrubs any derived `KMAC256` key via `zeroize::Zeroize::zeroize`.
//!   Dependency: `MerkleRoot::into_narrowing`, `CommitmentSchemeId::total_leaf_count`, `CommitmentSchemeId::expected_leaf_byte_length`, `CommitmentSchemeId::expected_single_leaf_path_byte_length`, `CtMerkle512Root::into_merkle_root`, `subtle::ConstantTimeEq::ct_eq`, `tiny_keccak::CShake`, `tiny_keccak::Kmac`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(ExecuteCtMerkleTreeEngineSuccessReturn::AnsweredChallenge(MerkleCustodyChallengeAuditPacketView))`.
//!
//! Branches (`execute_ct_merkle_tree_engine` — `AuditChallenge`):
//! - `BRANCH-AUDIT-CHALLENGE-FIELD-OR-GEOMETRY-REFUSED`: Condition: `AuditChallenge` receives non-`CT_MERKLE_COMMITMENT_SCHEME_ID` scheme or `Blake3Bao1k` root on `request` or `audit_packet`, all-zero `challenge_nonce` on `request` or `audit_packet`, disagreement between `request` and `audit_packet` on `challenge_nonce`, `target_root`, `total_byte_length` (including `u64::from_le_bytes(audit_packet.merkle_path_bytes[0..8]) != request.total_byte_length`), or `challenged_leaf_index`, `challenged_leaf_index >= total_leaf_count`, `request.expected_leaf_byte_length` or `audit_packet.leaf_bytes.len()` disagreeing with `expected_leaf_bytes`, or `audit_packet.merkle_path_bytes.len()` disagreeing with `expected_single_leaf_path_byte_length`.
//!   Decision: validates all relational `(request, audit_packet)` field bindings, non-zero replay nonce, leaf bounds, single-leaf byte width, exact Bao root-to-leaf path width, and `u64le(total_byte_length)` path prefix ahead of cryptographic verification.
//!   Dependency: `MerkleRoot::into_narrowing`, `CommitmentSchemeId::total_leaf_count`, `CommitmentSchemeId::expected_leaf_byte_length`, `CommitmentSchemeId::expected_single_leaf_path_byte_length`.
//!   Outcome: returns `Err(CtMerkleError::ChallengePacketMismatch { mismatched_field })` (covering `CommitmentScheme`, `ChallengeNonce`, `TargetRoot`, `TotalByteLength`, `ChallengedLeafIndex`), `Err(CtMerkleError::AllZeroChallengeNonce)`, `Err(CtMerkleError::ChallengeLeafOutOfBounds)`, `Err(CtMerkleError::ChallengeLeafLengthMismatch)`, or `Err(CtMerkleError::ChallengePathByteLengthMismatch)`.
//! - `BRANCH-AUDIT-CHALLENGE-AUTHENTICATION-FAILED`: Condition: `AuditChallenge` passes field and geometry checks, and any ancestor parent node in `audit_packet.merkle_path_bytes` or `CV_leaf(challenged_leaf_index, is_root, total_byte_length, &audit_packet.leaf_bytes)` disagrees in constant time with `request.target_root` (catching false delegated possession, tampered leaf bytes, swapped leaf index, altered `u64le(total_byte_length)`, corrupted sibling chaining values, or wrong keyed verification secret).
//!   Decision: walks root-to-leaf along the left-balanced Bao split comparing every parent node and the challenged leaf in constant time via `subtle::ConstantTimeEq`, scrubbing any derived `KMAC256` key via `zeroize::Zeroize::zeroize` on exit.
//!   Dependency: `MerkleRoot::into_narrowing`, `CommitmentSchemeId::total_leaf_count`, `CtMerkle512Root::as_bytes`, `subtle::ConstantTimeEq::ct_eq`, `tiny_keccak::CShake`, `tiny_keccak::Kmac`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(CtMerkleError::ChallengeAuthenticationFailed { total_byte_length: request.total_byte_length, challenged_leaf_index: request.challenged_leaf_index })`.
//! - `BRANCH-AUDIT-CHALLENGE-SUCCESS`: Condition: `AuditChallenge` authenticates a valid matching `(request, audit_packet)` pair (including `0`-byte root leaf, final partial leaf, and `5,256 B` `9`-level `4 KiB`-leaf interior audit packet carrying `1_160`-byte `merkle_path_bytes` + `4_096`-byte `leaf_bytes`) root-to-leaf against `request.target_root` with zero unconsumed path bytes.
//!   Decision: completes constant-time root-to-leaf verification and scrubs any derived `KMAC256` key via `zeroize::Zeroize::zeroize`.
//!   Dependency: `MerkleRoot::into_narrowing`, `CommitmentSchemeId::total_leaf_count`, `CommitmentSchemeId::expected_leaf_byte_length`, `CommitmentSchemeId::expected_single_leaf_path_byte_length`, `CtMerkle512Root::as_bytes`, `subtle::ConstantTimeEq::ct_eq`, `tiny_keccak::CShake`, `tiny_keccak::Kmac`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(ExecuteCtMerkleTreeEngineSuccessReturn::AuditedChallenge(CtMerkleAuditedChallengeSummary))`.
//!
//! Branches (`execute_ct_merkle_tree_engine` — `DigestBytes64` and `ExpandXof`):
//! - `BRANCH-SPONGE-CUSTOMIZATION-OR-LENGTH-REFUSED`: Condition: `DigestBytes64` or `ExpandXof` receives `UncustomizedShake256` with non-empty `domain_tag`, `DomainSeparatedCshake256` with empty `domain_tag` or `domain_tag.len() > CT_MERKLE_MAX_DOMAIN_TAG_BYTES` (`256`), `DigestBytes64` `SecretWrapped` with `output_secret_form.declared_byte_length() != CT_MERKLE_CHAINING_VALUE_BYTES` (`64`), `ExpandXof` `PublicStream` with `output_byte_length` outside `1..=CT_MERKLE_MAX_XOF_OUTPUT_BYTES` (`1..=262_144`), or `ExpandXof` `SecretWrapped` with `output_secret_form.declared_byte_length()` outside `MIN_SECRET_BYTE_LENGTH..=CT_MERKLE_MAX_SECRET_XOF_OUTPUT_BYTES` (`1..=262_144`).
//!   Decision: enforces strict disjointness between uncustomized `FIPS 202` `SHAKE256` (`0`-byte customization) and domain-separated `NIST SP 800-185` `cSHAKE256` (`1..=256`-byte customization) plus exact digest/XOF output width bounds ahead of sponge allocation.
//!   Dependency: `SecretFormDescriptor::declared_byte_length`.
//!   Outcome: returns `Err(CtMerkleError::InvalidSpongeCustomization { sponge_mode, domain_tag_bytes, max_domain_tag_bytes })` or `Err(CtMerkleError::XofOutputLengthOutOfRange { min_bytes, max_bytes, actual_bytes })`.
//! - `BRANCH-DIGEST-BYTES64-SUCCESS`: Condition: `DigestBytes64` passes customization and output-width admission under `UncustomizedShake256` or `DomainSeparatedCshake256` targeting `PublicFixed` or `SecretWrapped` (`declared_byte_length == 64`).
//!   Decision: absorbs `input_bytes` directly into `tiny_keccak::Shake::v256` or `tiny_keccak::CShake::v256(CT_MERKLE_CSHAKE_FUNCTION_NAME, domain_tag)` with zero input copy, squeezes `64` bytes into `[u8; 64]` or moves a `64`-byte `Vec<u8>` into `SecretWrapper::try_new` (scrubbing temporary bytes via `zeroize::Zeroize::zeroize` on any error).
//!   Dependency: `tiny_keccak::Shake`, `tiny_keccak::CShake`, `SecretWrapper::try_new`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(ExecuteCtMerkleTreeEngineSuccessReturn::DigestedBytes64(CtMerkleDigestBytes64Output))` matching `FIPS 202` / `NIST SP 800-185` known-answer vectors.
//! - `BRANCH-EXPAND-XOF-SUCCESS`: Condition: `ExpandXof` passes customization and output-width admission (`1..=262_144` bytes) under `UncustomizedShake256` or `DomainSeparatedCshake256` targeting `PublicStream` or `SecretWrapped`.
//!   Decision: absorbs `input_bytes` directly into `tiny_keccak::Shake::v256` or `tiny_keccak::CShake::v256(CT_MERKLE_CSHAKE_FUNCTION_NAME, domain_tag)` with zero input copy, squeezes exact requested byte count into `Vec<u8>`, and returns `PublicStream(bytes)` or moves `bytes` into `SecretWrapper::try_new` (scrubbing temporary bytes via `zeroize::Zeroize::zeroize` on any error).
//!   Dependency: `tiny_keccak::Shake`, `tiny_keccak::CShake`, `SecretWrapper::try_new`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(ExecuteCtMerkleTreeEngineSuccessReturn::ExpandedXof(CtMerkleExpandXofOutput))` preserving prefix-consistent `SHAKE256` / `cSHAKE256` extendable-output streams.
//!
//! Branches (`std::fmt::Debug` across engine payload and success-return types):
//! - `BRANCH-DIAGNOSTICS-SECRET-FREE`: Condition: `std::fmt::Debug::fmt` is invoked on `ExecuteCtMerkleTreeEnginePayload<'_>` (or any per-operation payload struct) or `ExecuteCtMerkleTreeEngineSuccessReturn` (or `CtMerkleDigestBytes64Output`, `CtMerkleExpandXofOutput`).
//!   Decision: formats only closed identifier variants, `SecretFormDescriptor` summaries (delegating to `SecretWrapper::fmt`), `CtMerkle512Root`, and non-secret byte, leaf, or offset counts, never reading or emitting raw `object_bytes`, `input_bytes`, `verification_secret` bytes, or `SecretWrapper` bytes.
//!   Dependency: `SecretWrapper::fmt`, `std::fmt::Formatter::debug_struct`.
//!   Outcome: writes deterministic secret-free diagnostic output (`std::fmt::Result`) safe for direct workspace instrumentation.

#[cfg(not(target_arch = "wasm32"))]
use std::time::Instant;

use crate::declaration::CT_MERKLE_COMMITMENT_SCHEME_ID;

mod challenge_ops;
mod crypto;
mod diagnostics;
pub(crate) mod interface;
#[cfg(test)]
pub(crate) mod mock;
#[cfg(test)]
pub(crate) mod mock_outputs;
mod outboard_ops;
mod slice_ops;
mod slice_verify;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_challenge;
#[cfg(test)]
mod test_challenge_audit;
#[cfg(test)]
mod test_diagnostics;
#[cfg(test)]
mod test_outboard;
#[cfg(test)]
mod test_outboard_verify;
#[cfg(test)]
mod test_slice;
#[cfg(test)]
mod test_slice_roundtrip;
#[cfg(test)]
mod test_slice_verify;
#[cfg(test)]
mod test_sponge;

use self::interface::{
    CtMerkleExpandXofOutput, ExecuteCtMerkleTreeEngineDeps, ExecuteCtMerkleTreeEngineParams,
    ExecuteCtMerkleTreeEnginePayload, ExecuteCtMerkleTreeEngineReturn,
    ExecuteCtMerkleTreeEngineSuccessReturn,
};

/// Executes one pure-Rust `CT-MERKLE-512-4K-V1` tree, verified-slice, custody-challenge, or `Keccak-f[1600]`
/// sponge operation inside a structured `tracing` span with secret-free outcome instrumentation.
pub(crate) fn execute_ct_merkle_tree_engine(
    deps: &ExecuteCtMerkleTreeEngineDeps,
    params: ExecuteCtMerkleTreeEngineParams,
    payload: ExecuteCtMerkleTreeEnginePayload<'_>,
) -> ExecuteCtMerkleTreeEngineReturn {
    let _ = (deps, params);
    let operation = payload.operation();
    #[cfg(not(target_arch = "wasm32"))]
    let started_at = Instant::now();
    let span = tracing::info_span!(
        "execute_ct_merkle_tree_engine",
        scheme = CT_MERKLE_COMMITMENT_SCHEME_ID.name(),
        operation = operation.name(),
    );
    let _entered = span.enter();

    let result = match payload {
        ExecuteCtMerkleTreeEnginePayload::BuildOutboard(inner) => {
            outboard_ops::execute_build_outboard(inner)
        }
        #[cfg(test)]
        ExecuteCtMerkleTreeEnginePayload::VerifyOutboard(inner) => {
            outboard_ops::execute_verify_outboard(inner)
        }
        ExecuteCtMerkleTreeEnginePayload::ExtractSlice(inner) => {
            slice_ops::execute_extract_slice(inner)
        }
        ExecuteCtMerkleTreeEnginePayload::VerifySlice(inner) => {
            slice_verify::execute_verify_slice(inner)
        }
        ExecuteCtMerkleTreeEnginePayload::AnswerChallenge(inner) => {
            challenge_ops::execute_answer_challenge(inner)
        }
        ExecuteCtMerkleTreeEnginePayload::AuditChallenge(inner) => {
            challenge_ops::execute_audit_challenge(inner)
        }
        ExecuteCtMerkleTreeEnginePayload::DigestBytes64(inner) => {
            crypto::execute_digest_bytes64(inner)
        }
        ExecuteCtMerkleTreeEnginePayload::ExpandXof(inner) => crypto::execute_expand_xof(inner),
    };

    #[cfg(not(target_arch = "wasm32"))]
    let duration_us = u64::try_from(started_at.elapsed().as_micros()).unwrap_or(u64::MAX);
    #[cfg(target_arch = "wasm32")]
    let duration_us: u64 = 0;
    match &result {
        Ok(outcome) => {
            let output_bytes = match outcome {
                ExecuteCtMerkleTreeEngineSuccessReturn::BuiltOutboard(built) => {
                    built.outboard_bytes.len()
                }
                #[cfg(test)]
                ExecuteCtMerkleTreeEngineSuccessReturn::VerifiedOutboard(summary) => {
                    usize::try_from(summary.verified_parent_nodes).unwrap_or(usize::MAX)
                }
                ExecuteCtMerkleTreeEngineSuccessReturn::ExtractedSlice(slice) => {
                    slice.slice_bytes.len()
                }
                ExecuteCtMerkleTreeEngineSuccessReturn::VerifiedSlice(summary) => {
                    usize::try_from(summary.slice_byte_length).unwrap_or(usize::MAX)
                }
                ExecuteCtMerkleTreeEngineSuccessReturn::AnsweredChallenge(packet) => {
                    packet.merkle_path_bytes.len()
                }
                ExecuteCtMerkleTreeEngineSuccessReturn::AuditedChallenge(summary) => {
                    summary.verified_path_bytes
                }
                ExecuteCtMerkleTreeEngineSuccessReturn::DigestedBytes64(_) => {
                    crate::declaration::CT_MERKLE_CHAINING_VALUE_BYTES
                }
                ExecuteCtMerkleTreeEngineSuccessReturn::ExpandedXof(
                    CtMerkleExpandXofOutput::PublicStream(bytes),
                ) => bytes.len(),
                ExecuteCtMerkleTreeEngineSuccessReturn::ExpandedXof(
                    CtMerkleExpandXofOutput::SecretWrapped(wrapper),
                ) => wrapper.form_descriptor().declared_byte_length(),
            };
            tracing::info!(
                scheme = CT_MERKLE_COMMITMENT_SCHEME_ID.name(),
                operation = operation.name(),
                duration_us,
                output_bytes,
                "completed CT-MERKLE-512-4K-V1 tree engine operation"
            );
        }
        Err(refusal) => {
            tracing::warn!(
                scheme = CT_MERKLE_COMMITMENT_SCHEME_ID.name(),
                operation = operation.name(),
                duration_us,
                failure_category = refusal.category().name(),
                refusal = %refusal,
                "refused CT-MERKLE-512-4K-V1 tree engine operation"
            );
        }
    }

    result
}
