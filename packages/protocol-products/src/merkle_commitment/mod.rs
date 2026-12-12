//! Multi-family commitment-scheme, plaintext-root disclosure mode, Merkle root, verification-secret, outboard, verified-slice, and streaming custody-challenge boundary product forms over [`boundary_wrappers::secret_wrapper`], [`canonical_codec::field_frame`], and [`canonical_codec::evm_abi`].
//!
//! This shared-product folder sits in `protocol-products` with zero process-boundary dependencies and owns the canonical verified-streaming Merkle commitment domain types, closed bounded form descriptors, private canonical encodings, fallible form-encoder constructors, receipt-decoder conformance checks, and `#[cfg(any(test, feature = "test-support"))]` `proptest` form builders, shrinking malformed-encoding generators, and persisted-regression conformance runner consumed across sibling `protocol-products` folders, `hashing-port`, `transport-port`, `seed-host-port`, `cas-port`, `ingest-port`, `sidecar-stage-port`, `chain-forms-port`, `chain-port`, and their concretes and adapters.
//!
//! Requirements:
//! - `CR-02`
//! - `EC-02`
//! - `SW-04`
//! - `XA-01`
//!
//! Architectural surface and owned types:
//! - Width and frame-ceiling constants:
//!   - Commitment and secret widths: `MERKLE_ROOT_BYTE_LENGTH` (`64`), `VERIFICATION_SECRET_BYTE_LENGTH` (`32`), `CUSTODY_CHALLENGE_NONCE_BYTES` (`32`), and `OUTBOARD_HEADER_BYTE_LENGTH` (`8`, little-endian `u64le` total object byte length prefix).
//!   - Scheme geometry widths: `CT_MERKLE_512_4K_LEAF_BYTES` (`4_096`), `CT_MERKLE_512_CHAINING_VALUE_BYTES` (`64`), `CT_MERKLE_512_PARENT_NODE_BYTES` (`128`, yielding `3.125%` outboard overhead), `BLAKE3_BAO_1K_LEAF_BYTES` (`1_024`), `BLAKE3_BAO_CHAINING_VALUE_BYTES` (`32`), and `BLAKE3_BAO_PARENT_NODE_BYTES` (`64`, yielding `6.25%` outboard overhead).
//!   - Frame and payload ceilings: `MAX_MERKLE_ROOT_ENCODED_BYTES` (`256`), `MAX_VERIFICATION_SECRET_ENCODED_BYTES` (`128`), `MAX_OUTBOARD_PAYLOAD_BYTES` (`2_096_128`), `MAX_MERKLE_OUTBOARD_ENCODED_BYTES` (`2_097_152`), `MAX_SLICE_PROOF_BYTES` (`524_288`), `MAX_VERIFIED_SLICE_BYTES` (`1_048_576`), `MAX_MERKLE_SLICE_ENCODED_BYTES` (`2_097_152`), `MAX_CUSTODY_CHALLENGE_REQUEST_ENCODED_BYTES` (`512`), `MAX_CHALLENGE_LEAF_BYTES` (`4_096`), `MAX_CHALLENGE_PATH_BYTES` (`16_384`), and `MAX_CUSTODY_CHALLENGE_AUDIT_PACKET_ENCODED_BYTES` (`65_536`).
//! - Closed commitment-scheme identifier `CommitmentSchemeId` (`CtMerkle512_4kV1`, `Blake3Bao1k`; `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`):
//!   - Boundary spellings and wire codes: `CommitmentSchemeId::ALL`, total canonical spelling `CommitmentSchemeId::name` (`"ct_merkle_512_4k_v1"`, `"blake3_bao_1k"`), text boundary admission `CommitmentSchemeId::try_from_name(name: &str) -> CommitmentSchemeIdAdmitReturn` (`TryFrom<&str>`), nonzero `u8` on-chain/wire code `CommitmentSchemeId::wire_code` (`1_u8`, `2_u8`), wire-code admission `CommitmentSchemeId::try_from_wire_code(wire_code: u8) -> CommitmentSchemeIdAdmitReturn` (`TryFrom<u8>`, `CommitmentSchemeIdAdmitReturn = Result<CommitmentSchemeId, MerkleCommitmentError>`), and scheme geometry accessors `leaf_byte_length`, `chaining_value_byte_length`, and `parent_node_byte_length`.
//!   - Overflow-free Bao left-balanced binary tree sizing helpers: `total_leaf_count(self, total_byte_length: u64) -> u64`, `expected_outboard_byte_length(self, total_byte_length: u64) -> Option<usize>`, `expected_leaf_byte_length(self, params: LeafGeometryParams) -> Option<u32>`, `expected_single_leaf_path_byte_length(self, params: LeafGeometryParams) -> Option<usize>`, and `expected_slice_proof_byte_length(self, params: SliceGeometryParams) -> Option<usize>` over `LeafGeometryParams { total_byte_length: u64, leaf_index: u64 }` and `SliceGeometryParams { total_byte_length: u64, first_leaf_index: u64, last_leaf_index: u64 }`.
//! - Closed plaintext-root disclosure mode identifier `PlaintextRootDisclosureMode` (`Public`, `Keyed`, `Absent`; `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`) with `PlaintextRootDisclosureMode::ALL`, canonical spelling `PlaintextRootDisclosureMode::name` (`"public"`, `"keyed"`, `"absent"`), `PlaintextRootDisclosureMode::try_from_name(name: &str) -> PlaintextRootDisclosureModeAdmitReturn` (`TryFrom<&str>`), nonzero `u8` wire code `PlaintextRootDisclosureMode::wire_code` (`1_u8`, `2_u8`, `3_u8`), and `PlaintextRootDisclosureMode::try_from_wire_code(wire_code: u8) -> PlaintextRootDisclosureModeAdmitReturn` (`TryFrom<u8>`, `PlaintextRootDisclosureModeAdmitReturn = Result<PlaintextRootDisclosureMode, MerkleCommitmentError>`).
//! - Closed canonical wire-codec selector `MerkleCodecKind` (`FieldFrame`, `EvmAbi`; `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`) selecting deterministic self-tagged byte framing (`FieldFrameCodec` from [`canonical_codec::field_frame`]) or 32-byte word canonical EVM ABI framing (`EvmAbiCodec` from [`canonical_codec::evm_abi`]) via `ICanonicalWordCodec`, with `MerkleCodecKind::ALL`, `name` (`"field_frame"`, `"evm_abi"`), `try_from_name(name: &str) -> MerkleCodecKindAdmitReturn` (`TryFrom<&str>`), `wire_code` (`1_u8`, `2_u8`), and `try_from_wire_code(wire_code: u8) -> MerkleCodecKindAdmitReturn` (`TryFrom<u8>`, `MerkleCodecKindAdmitReturn = Result<MerkleCodecKind, MerkleCommitmentError>`), plus closed target-role identifier `MerkleObjectRole` (`Plaintext`, `Ciphertext`, `Sidecar`, `ClaimSet`; `ALL`, `name`, `wire_code` `1_u8..=4_u8`).
//! - Validated non-zero `64`-byte commitment value object `MerkleRoot` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) with private `scheme_id` and `bytes: [u8; MERKLE_ROOT_BYTE_LENGTH]`, constructed exclusively via `MerkleRoot::try_new(params: MerkleRootConstructorParams) -> MerkleRootTryNewReturn` (refusing `[0_u8; 64]` under `CtMerkle512_4kV1`, and under `Blake3Bao1k` refusing all-zero active bytes `bytes[0..32] == [0_u8; 32]` or non-zero trailing padding `bytes[32..64] != [0_u8; 32]`), exposing `scheme_id`, `as_bytes`, `to_bytes`, `to_field_value` (`FieldValue::Bytes64`), and `MerkleRoot::try_from_field_value(params: MerkleRootFromFieldValueParams<'_>) -> MerkleRootTryNewReturn`.
//! - Decoupled Option C1 plaintext-root value object `PlaintextRootCommitment` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`) constructed exclusively via `PlaintextRootCommitment::try_new(params: PlaintextRootCommitmentConstructorParams) -> PlaintextRootCommitmentTryNewReturn` over `{ disclosure_mode: PlaintextRootDisclosureMode, deployment_scheme_id: CommitmentSchemeId, root_bytes: [u8; MERKLE_ROOT_BYTE_LENGTH] }` (enforcing universal `CtMerkle512_4kV1` non-zero `MerkleRoot` when `Public`, `deployment_scheme_id` non-zero canonical `MerkleRoot` when `Keyed`, and `[0_u8; 64]` absence sentinel when `Absent`), exposing `disclosure_mode`, `root(&self) -> Option<MerkleRoot>`, and `wire_root_bytes(&self) -> [u8; MERKLE_ROOT_BYTE_LENGTH]`.
//! - Owned boundary product wrappers (each holding its closed form descriptor and private canonical encoding, constructed exclusively via `try_new` from its form and typed view, and read exclusively via `decode_receipt` under an accepted form descriptor):
//!   - `MerkleRootProduct` (`Clone`, `Debug`, `PartialEq`, `Eq`):
//!     - Form descriptor and typed view: closed `MerkleRootForm` (`PlaintextPublic { codec_kind }`, `PlaintextKeyed { scheme_id, codec_kind }`, `PlaintextAbsent { codec_kind }`, `Ciphertext { scheme_id, codec_kind }`, `Sidecar { scheme_id, codec_kind }`, `ClaimSet { codec_kind }`; `ALL`, `role`, `scheme_id`, `disclosure_mode`, `codec_kind`) and `MerkleRootView` (`PlaintextPublic { root }`, `PlaintextKeyed { scheme_id, root }`, `PlaintextAbsent`, `Ciphertext { scheme_id, root }`, `Sidecar { scheme_id, root }`, `ClaimSet { root }`).
//!     - Operations: `MerkleRootProduct::try_new(params: MerkleRootProductConstructorParams) -> MerkleRootProductTryNewReturn`, `MerkleRootProduct::form(&self) -> MerkleRootForm`, and `MerkleRootProduct::decode_receipt(&self, params: DecodeMerkleRootParams) -> DecodeMerkleRootReturn`.
//!   - `MerkleVerificationSecretProduct` (`Clone`):
//!     - Form descriptor and typed view: closed `MerkleVerificationSecretForm { scheme_id: CommitmentSchemeId, codec_kind: MerkleCodecKind }` (`ALL`) and `MerkleVerificationSecretView { scheme_id: CommitmentSchemeId, verification_secret: SecretWrapper }` (`SecretFormDescriptor::VerificationSecret { declared_byte_length: VERIFICATION_SECRET_BYTE_LENGTH }` from [`boundary_wrappers::secret_wrapper`], `MemoryOnly` custody, non-zero `32`-byte key), holding its private canonical frame encoding inside a private `SecretWrapper` and rendering only form-descriptor metadata in `Debug` and `Display`.
//!     - Operations and test-configuration equality: `MerkleVerificationSecretProduct::try_new(params: MerkleVerificationSecretProductConstructorParams) -> MerkleVerificationSecretProductTryNewReturn`, `form`, `keyed_digest(&self, params: KeyedDigestParams<'_>) -> MerkleKeyedDigestReturn`, and `decode_receipt(&self, params: DecodeMerkleVerificationSecretParams) -> DecodeMerkleVerificationSecretReturn`, plus constant-time `PartialEq` and `Eq` delegating to `SecretWrapper::eq` strictly under `#[cfg(any(test, feature = "test-support"))]` (with `PartialEq` and `Eq` on `MerkleVerificationSecretView`, `MerkleVerificationSecretProductConstructorParams`, and `DecodeMerkleVerificationSecretSuccessReturn` likewise gated behind `#[cfg(any(test, feature = "test-support"))]`).
//!   - `MerkleOutboardProduct` (`Clone`, `Debug`, `PartialEq`, `Eq`):
//!     - Form descriptor and typed view: closed `MerkleOutboardForm` (`PlaintextPublic { codec_kind }`, `PlaintextKeyed { scheme_id, codec_kind }`, `Ciphertext { scheme_id, codec_kind }`, `Sidecar { scheme_id, codec_kind }`; `ALL`, `role`, `scheme_id`, `disclosure_mode`, `codec_kind`) and `MerkleOutboardView { scheme_id: CommitmentSchemeId, disclosure_mode: Option<PlaintextRootDisclosureMode>, root: MerkleRoot, total_byte_length: u64, outboard_bytes: Vec<u8> }`.
//!     - Conformance invariants: enforces non-zero canonical `root`, Option C1 `CtMerkle512_4kV1` on `PlaintextPublic`, `u64le(total_byte_length)` in `outboard_bytes[0..8]`, and exact `8 + (total_leaf_count - 1) * parent_node_byte_length` length within `MAX_OUTBOARD_PAYLOAD_BYTES`.
//!     - Operations: `MerkleOutboardProduct::try_new(params: MerkleOutboardProductConstructorParams) -> MerkleOutboardProductTryNewReturn` (`Result<MerkleOutboardProduct, MerkleCommitmentError>`), `MerkleOutboardProduct::form(&self) -> MerkleOutboardForm`, and `MerkleOutboardProduct::decode_receipt(&self, params: DecodeMerkleOutboardParams) -> DecodeMerkleOutboardReturn` (`Result<DecodeMerkleOutboardSuccessReturn, MerkleCommitmentError>`).
//!   - `MerkleVerifiedSliceProduct` (`Clone`, `Debug`, `PartialEq`, `Eq`):
//!     - Form descriptor and typed view: closed `MerkleVerifiedSliceForm` (`PlaintextPublic { codec_kind }`, `PlaintextKeyed { scheme_id, codec_kind }`, `Ciphertext { scheme_id, codec_kind }`, `Sidecar { scheme_id, codec_kind }`; `ALL`, `role`, `scheme_id`, `disclosure_mode`, `codec_kind`) and `MerkleVerifiedSliceView { scheme_id: CommitmentSchemeId, disclosure_mode: Option<PlaintextRootDisclosureMode>, root: MerkleRoot, total_byte_length: u64, slice_start: u64, first_leaf_index: u64, spanned_leaf_count: u32, final_leaf_byte_length: u32, proof_bytes: Vec<u8>, slice_bytes: Vec<u8> }`.
//!     - Conformance invariants: enforces Option C1 `CtMerkle512_4kV1` on `PlaintextPublic`, `0`-byte root-leaf vs non-empty slice range bounds, exact `first_leaf_index` and `spanned_leaf_count`, mandatory `final_leaf_byte_length` check prior to EOF exposure, `u64le(total_byte_length)` in `proof_bytes[0..8]`, and exact Bao pre-order parent-node byte length on `proof_bytes` (including `1_416`-byte proof overhead for a `16 KiB` piece inside a `4 MiB` `CT-MERKLE-512-4K-V1` object).
//!     - Operations: `MerkleVerifiedSliceProduct::try_new(params: MerkleVerifiedSliceProductConstructorParams) -> MerkleVerifiedSliceProductTryNewReturn` (`Result<MerkleVerifiedSliceProduct, MerkleCommitmentError>`), `MerkleVerifiedSliceProduct::form(&self) -> MerkleVerifiedSliceForm`, and `MerkleVerifiedSliceProduct::decode_receipt(&self, params: DecodeMerkleVerifiedSliceParams) -> DecodeMerkleVerifiedSliceReturn` (`Result<DecodeMerkleVerifiedSliceSuccessReturn, MerkleCommitmentError>`).
//!   - `MerkleCustodyChallengeProduct` (`Clone`, `Debug`, `PartialEq`, `Eq`):
//!     - Form descriptor and typed view: closed `MerkleCustodyChallengeForm` (`Request { scheme_id, codec_kind }`, `AuditPacket { scheme_id, codec_kind }`; `ALL`, `scheme_id`, `codec_kind`, `is_audit_packet`) and `MerkleCustodyChallengeView` (`Request(MerkleCustodyChallengeRequestView)`, `AuditPacket(MerkleCustodyChallengeAuditPacketView)`).
//!     - Conformance invariants: enforces non-zero `32`-byte `challenge_nonce`, non-zero canonical `target_root`, in-bounds `challenged_leaf_index`, exact `expected_leaf_byte_length` / `leaf_bytes.len()`, `u64le(total_byte_length)` in `merkle_path_bytes[0..8]`, exact single-leaf root-to-leaf Bao path length on `merkle_path_bytes` (yielding exact `5_256`-byte `merkle_path_bytes.len() + leaf_bytes.len()` audit packets on `9`-level `4 KiB`-leaf `CT-MERKLE-512-4K-V1` interior leaves), and optional relational `(Request, AuditPacket)` matching through `DecodeMerkleCustodyChallengeParams<'_> { accepted_form, expected_request }`.
//!     - Operations: `MerkleCustodyChallengeProduct::try_new(params: MerkleCustodyChallengeProductConstructorParams) -> MerkleCustodyChallengeProductTryNewReturn` (`Result<MerkleCustodyChallengeProduct, MerkleCommitmentError>`), `MerkleCustodyChallengeProduct::form(&self) -> MerkleCustodyChallengeForm`, and `MerkleCustodyChallengeProduct::decode_receipt(&self, params: DecodeMerkleCustodyChallengeParams<'_>) -> DecodeMerkleCustodyChallengeReturn` (`Result<DecodeMerkleCustodyChallengeSuccessReturn, MerkleCommitmentError>`).
//! - Secret-free uniquely owned thread-safe error `MerkleCommitmentError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`):
//!   - Inner dependency and identifier refusals: `SecretWrapper(SecretWrapperError)`, `CanonicalCodec(CanonicalCodecError)`, `UnknownCommitmentSchemeName { unrecognized_name: String }`, `UnknownCommitmentSchemeWireCode { unrecognized_wire_code: u8 }`, `UnknownDisclosureModeName { unrecognized_name: String }`, `UnknownDisclosureModeWireCode { unrecognized_wire_code: u8 }`, `UnknownCodecKindName { unrecognized_name: String }`, and `UnknownCodecKindWireCode { unrecognized_wire_code: u8 }`.
//!   - Root, disclosure-mode, secret, and framing refusals: `UnexpectedRootFieldKind { actual_kind: FieldKind }`, `AllZeroMerkleRoot { scheme_id: CommitmentSchemeId }`, `NonCanonicalBlake3RootPadding`, `PublicPlaintextRequiresCtMerkle512 { actual_scheme_id: CommitmentSchemeId }`, `AbsentPlaintextCarriesNonZeroRoot`, `FormDescriptorMismatch`, `ViewDoesNotMatchForm`, `EncodedHeaderTagMismatch`, `NonCanonicalReencoding`, `InvalidVerificationSecretDescriptor { expected_byte_length: usize, actual_descriptor: SecretFormDescriptor }`, and `AllZeroVerificationSecret`.
//!   - Outboard and slice refusals: `OutboardLengthPrefixMismatch { declared_total_bytes: u64, prefix_total_bytes: u64 }`, `OutboardExceedsMaxPayloadBytes { max_payload_bytes: usize, required_payload_bytes: u64 }`, `OutboardByteLengthMismatch { expected_bytes: usize, actual_bytes: usize }`, `SliceRangeOutOfBounds { total_byte_length: u64, slice_start: u64, slice_byte_length: usize }`, `SliceLeafGeometryMismatch { expected_first_leaf_index: u64, actual_first_leaf_index: u64, expected_spanned_leaves: u32, actual_spanned_leaves: u32 }`, `SliceFinalLeafLengthMismatch { expected_final_leaf_bytes: u32, actual_final_leaf_bytes: u32 }`, `SliceProofLengthPrefixMismatch { declared_total_bytes: u64, prefix_total_bytes: u64 }`, and `SliceProofByteLengthMismatch { expected_proof_bytes: usize, actual_proof_bytes: usize }`.
//!   - Custody-challenge refusals: `AllZeroChallengeNonce`, `ChallengeLeafIndexOutOfBounds { total_leaf_count: u64, challenged_leaf_index: u64 }`, `ChallengeLeafByteLengthMismatch { expected_leaf_bytes: u32, actual_leaf_bytes: u32 }`, `ChallengePathLengthPrefixMismatch { declared_total_bytes: u64, prefix_total_bytes: u64 }`, `ChallengePathByteLengthMismatch { expected_path_bytes: usize, actual_path_bytes: usize }`, and `CustodyChallengeRelationMismatch`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` and `build_<type>` builders for value and root/secret product types: `LeafGeometryParams`, `SliceGeometryParams`, `MerkleRootConstructorParams` + `build_merkle_root`, `MerkleRootFromFieldValueParams` (handing borrowed `&FieldValue`), `PlaintextRootCommitmentConstructorParams` + `build_plaintext_root_commitment`, `MerkleRootProductConstructorParams` + `build_merkle_root_product`, `DecodeMerkleRootParams`, `DecodeMerkleRootSuccessReturn`, `MerkleVerificationSecretForm`, `MerkleVerificationSecretView`, `MerkleVerificationSecretProductConstructorParams` + `build_merkle_verification_secret_product`, `DecodeMerkleVerificationSecretParams`, and `DecodeMerkleVerificationSecretSuccessReturn`.
//!   - Standard `<Type>Overrides` and `build_<type>` builders for outboard, slice, and custody-challenge product types: `MerkleOutboardView`, `MerkleOutboardProductConstructorParams` + `build_merkle_outboard_product`, `DecodeMerkleOutboardParams`, `DecodeMerkleOutboardSuccessReturn`, `MerkleVerifiedSliceView`, `MerkleVerifiedSliceProductConstructorParams` + `build_merkle_verified_slice_product`, `DecodeMerkleVerifiedSliceParams`, `DecodeMerkleVerifiedSliceSuccessReturn`, `MerkleCustodyChallengeRequestView`, `MerkleCustodyChallengeAuditPacketView`, `MerkleCustodyChallengeProductConstructorParams` + `build_merkle_custody_challenge_product`, `DecodeMerkleCustodyChallengeParams` (handing `Option<&MerkleCustodyChallengeProduct>` ahead of `overrides`), and `DecodeMerkleCustodyChallengeSuccessReturn`.
//!   - Multi-sample deterministic seeded `proptest` form builders and sample-batch emitters (`MerkleFormSampleParams`, `RelatedCustodyChallengeStrategyParams`, `RelatedMerkleCustodyChallengePair`, plus their `Overrides` and `build_*` builders) covering every closed form-descriptor variant, boundary extremes (`0`-byte objects, single-leaf `1..=leaf_byte_length`, `leaf_byte_length + 1`, non-power-of-two `3`-leaf trees, `1_416`-byte `16 KiB`/`4 MiB` slice proofs, `5_256`-byte `9`-level `4 KiB` audit packets, and max bounds), seeded interior ranges, and relational `(Request, AuditPacket)` pairs:
//!     - Root, secret, and outboard generators: `arb_merkle_root_product`, `build_merkle_root_form_samples`, `arb_merkle_verification_secret_product`, `build_merkle_verification_secret_form_samples`, `arb_merkle_outboard_product`, and `build_merkle_outboard_form_samples`.
//!     - Slice and custody-challenge generators: `arb_merkle_verified_slice_product`, `build_merkle_verified_slice_form_samples`, `arb_merkle_custody_challenge_product`, `arb_related_merkle_custody_challenge_pair`, `build_merkle_custody_challenge_form_samples`, and `build_related_merkle_custody_challenge_samples`.
//!   - Shrinking malformed-encoding `proptest` generators (`arb_malformed_merkle_root_product`, `arb_malformed_merkle_verification_secret_product`, `arb_malformed_merkle_outboard_product`, `arb_malformed_merkle_verified_slice_product`, `arb_malformed_merkle_custody_challenge_product`, and `arb_mismatched_merkle_custody_challenge_pair`) composing wire-level `arb_malformed_frame_bytes` ([`canonical_codec::field_frame`]) and `arb_malformed_evm_abi_bytes` ([`canonical_codec::evm_abi`]) corruptions with domain-level root, disclosure-mode, secret, length-prefix, tree-depth, range, and relational corruptions wrapped under valid form descriptors.
//!   - Four-slot product-form conformance runner `run_merkle_commitment_form_conformance(deps: &MerkleFormConformanceDeps, params: MerkleFormConformanceParams, payload: MerkleFormConformancePayload) -> MerkleFormConformanceReturn` (`MerkleFormConformanceFn`, `mock_run_merkle_commitment_form_conformance`):
//!     - Persisted regression replay: `MerkleFormConformanceRegressionCase` carrying closed subject enum `MerkleFormConformanceCaseSubject` (`Root { accepted_form, product }`, `VerificationSecret { accepted_form, product }`, `Outboard { accepted_form, product }`, `VerifiedSlice { accepted_form, product }`, `CustodyChallenge { accepted_form, product }`, `CustodyChallengePair { accepted_audit_form, pair }`), replayed ahead of new seeded `proptest` samples alongside `FileFailurePersistence::SourceParallel("proptest-regressions")`.
//!     - Conformance outcomes and builders: closed check identifier `MerkleFormConformanceCheck` (`ALL`, `name`), `MerkleFormConformanceSuccessReturn`, `MerkleFormConformanceError`, and `<Type>Overrides` and `build_<type>` builders for `MerkleFormConformanceDeps`, `MerkleFormConformanceParams`, `MerkleFormConformancePayload`, `MerkleFormConformanceRegressionCase`, `MerkleFormConformanceSuccessReturn`, and `MerkleFormConformanceError`.
//!
//! Branches (`CommitmentSchemeId::name`):
//! - `BRANCH-SCHEME-ID-NAME`: Condition: `self` is any closed `CommitmentSchemeId` variant (`CtMerkle512_4kV1` or `Blake3Bao1k`).
//!   Decision: exhaustive `match` maps `CtMerkle512_4kV1` to `"ct_merkle_512_4k_v1"` and `Blake3Bao1k` to `"blake3_bao_1k"`.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct canonical `&'static str` spelling.
//!
//! Branches (`CommitmentSchemeId::try_from_name` and `TryFrom<&str> for CommitmentSchemeId`):
//! - `BRANCH-SCHEME-ID-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one of the spellings in `CommitmentSchemeId::ALL`.
//!   Decision: compares `name` against `CommitmentSchemeId::name` across `CommitmentSchemeId::ALL`.
//!   Dependency: `CommitmentSchemeId::name`.
//!   Outcome: returns `Ok(CommitmentSchemeId)` for the matched variant.
//! - `BRANCH-SCHEME-ID-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in `CommitmentSchemeId::ALL`.
//!   Decision: exhausts `CommitmentSchemeId::ALL` without match.
//!   Dependency: `CommitmentSchemeId::name`.
//!   Outcome: returns `Err(MerkleCommitmentError::UnknownCommitmentSchemeName { unrecognized_name: name.to_owned() })`.
//!
//! Branches (`CommitmentSchemeId::wire_code`):
//! - `BRANCH-SCHEME-ID-WIRE-CODE`: Condition: `self` is any closed `CommitmentSchemeId` variant.
//!   Decision: exhaustive `match` maps `CtMerkle512_4kV1` to `1_u8` and `Blake3Bao1k` to `2_u8`.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct nonzero `u8` wire code.
//!
//! Branches (`CommitmentSchemeId::try_from_wire_code` and `TryFrom<u8> for CommitmentSchemeId`):
//! - `BRANCH-SCHEME-ID-ADMIT-KNOWN-WIRE-CODE`: Condition: `wire_code` equals `1_u8` or `2_u8`.
//!   Decision: compares `wire_code` against `CommitmentSchemeId::wire_code` across `CommitmentSchemeId::ALL`.
//!   Dependency: `CommitmentSchemeId::wire_code`.
//!   Outcome: returns `Ok(CommitmentSchemeId)` for the matched wire code.
//! - `BRANCH-SCHEME-ID-REFUSE-UNKNOWN-WIRE-CODE`: Condition: `wire_code` is `0_u8` or greater than `2_u8`.
//!   Decision: exhausts `CommitmentSchemeId::ALL` without match.
//!   Dependency: `CommitmentSchemeId::wire_code`.
//!   Outcome: returns `Err(MerkleCommitmentError::UnknownCommitmentSchemeWireCode { unrecognized_wire_code: wire_code })`.
//!
//! Branches (`CommitmentSchemeId::leaf_byte_length`, `chaining_value_byte_length`, and `parent_node_byte_length`):
//! - `BRANCH-SCHEME-ID-GEOMETRY-CONSTANTS`: Condition: `self` is `CtMerkle512_4kV1` or `Blake3Bao1k`.
//!   Decision: exhaustive `match` projects `CtMerkle512_4kV1` onto `(4_096, 64, 128)` and `Blake3Bao1k` onto `(1_024, 32, 64)`.
//!   Dependency: none.
//!   Outcome: returns the scheme's fixed `usize` leaf, chaining-value, or parent-node byte width.
//!
//! Branches (`CommitmentSchemeId::total_leaf_count`):
//! - `BRANCH-TOTAL-LEAF-COUNT-EMPTY-OBJECT`: Condition: `total_byte_length == 0`.
//!   Decision: assigns the single empty root leaf required for `0`-byte verified-streaming commitments.
//!   Dependency: none.
//!   Outcome: returns `1_u64`.
//! - `BRANCH-TOTAL-LEAF-COUNT-NON-EMPTY-OBJECT`: Condition: `total_byte_length > 0`.
//!   Decision: computes overflow-free `total_byte_length.div_ceil(u64::try_from(self.leaf_byte_length()))`.
//!   Dependency: `CommitmentSchemeId::leaf_byte_length`.
//!   Outcome: returns the exact `u64` leaf count (`>= 1`).
//!
//! Branches (`CommitmentSchemeId::expected_outboard_byte_length`):
//! - `BRANCH-EXPECTED-OUTBOARD-BYTES-OVERFLOW`: Condition: `8 + (self.total_leaf_count(total_byte_length) - 1) * parent_node_bytes` overflows `u64` or `usize` or exceeds `MAX_OUTBOARD_PAYLOAD_BYTES`.
//!   Decision: checked integer arithmetic detects payload ceiling or target `usize` overflow.
//!   Dependency: `CommitmentSchemeId::total_leaf_count`, `CommitmentSchemeId::parent_node_byte_length`.
//!   Outcome: returns `None`.
//! - `BRANCH-EXPECTED-OUTBOARD-BYTES-IN-BOUNDS`: Condition: `8 + (self.total_leaf_count(total_byte_length) - 1) * parent_node_bytes` fits within `OUTBOARD_HEADER_BYTE_LENGTH..=MAX_OUTBOARD_PAYLOAD_BYTES`.
//!   Decision: computes the exact `8`-byte `u64le` header plus `(leaf_count - 1)` pre-order parent-node byte count.
//!   Dependency: `CommitmentSchemeId::total_leaf_count`, `CommitmentSchemeId::parent_node_byte_length`.
//!   Outcome: returns `Some(expected_bytes)`.
//!
//! Branches (`CommitmentSchemeId::expected_leaf_byte_length`):
//! - `BRANCH-EXPECTED-LEAF-BYTES-OUT-OF-BOUNDS`: Condition: `params.leaf_index >= self.total_leaf_count(params.total_byte_length)`.
//!   Decision: leaf-index range guard rejects `leaf_index` at or past `total_leaf_count`.
//!   Dependency: `CommitmentSchemeId::total_leaf_count`.
//!   Outcome: returns `None`.
//! - `BRANCH-EXPECTED-LEAF-BYTES-ZERO-LENGTH-OBJECT`: Condition: `params.total_byte_length == 0` and `params.leaf_index == 0`.
//!   Decision: single empty root leaf carries `0` payload bytes.
//!   Dependency: `CommitmentSchemeId::total_leaf_count`.
//!   Outcome: returns `Some(0_u32)`.
//! - `BRANCH-EXPECTED-LEAF-BYTES-NON-EMPTY-OBJECT`: Condition: `params.total_byte_length > 0` and `params.leaf_index < self.total_leaf_count(params.total_byte_length)`.
//!   Decision: returns full `leaf_byte_length` when `params.leaf_index + 1 < total_leaf_count`, and `((params.total_byte_length - 1) % leaf_bytes_u64) + 1` on the final leaf `params.leaf_index + 1 == total_leaf_count`.
//!   Dependency: `CommitmentSchemeId::total_leaf_count`, `CommitmentSchemeId::leaf_byte_length`.
//!   Outcome: returns `Some(expected_leaf_bytes)` in `1..=leaf_byte_length`.
//!
//! Branches (`CommitmentSchemeId::expected_single_leaf_path_byte_length`):
//! - `BRANCH-SINGLE-LEAF-PATH-OUT-OF-BOUNDS`: Condition: `params.leaf_index >= self.total_leaf_count(params.total_byte_length)`.
//!   Decision: rejects out-of-range `leaf_index` before tree-depth traversal.
//!   Dependency: `CommitmentSchemeId::total_leaf_count`.
//!   Outcome: returns `None`.
//! - `BRANCH-SINGLE-LEAF-PATH-VALID`: Condition: `params.leaf_index < self.total_leaf_count(params.total_byte_length)`.
//!   Decision: walks the left-balanced Bao binary split (`left_leaves = 1_u64 << (63 - (remaining_leaves - 1).leading_zeros())` while `remaining_leaves > 1`) to count exact ancestor parent nodes `depth` and computes `8 + depth * self.parent_node_byte_length()`.
//!   Dependency: `CommitmentSchemeId::total_leaf_count`, `CommitmentSchemeId::parent_node_byte_length`.
//!   Outcome: returns `Some(expected_path_bytes)` within `OUTBOARD_HEADER_BYTE_LENGTH..=MAX_CHALLENGE_PATH_BYTES`.
//!
//! Branches (`CommitmentSchemeId::expected_slice_proof_byte_length`):
//! - `BRANCH-SLICE-PROOF-BYTES-INVALID-RANGE`: Condition: `params.first_leaf_index > params.last_leaf_index`, `params.last_leaf_index >= self.total_leaf_count(params.total_byte_length)`, or the resulting byte count exceeds `MAX_SLICE_PROOF_BYTES`.
//!   Decision: rejects inverted, out-of-bounds, or over-ceiling leaf ranges.
//!   Dependency: `CommitmentSchemeId::total_leaf_count`, `CommitmentSchemeId::parent_node_byte_length`.
//!   Outcome: returns `None`.
//! - `BRANCH-SLICE-PROOF-BYTES-VALID`: Condition: `params.first_leaf_index <= params.last_leaf_index < self.total_leaf_count(params.total_byte_length)` and the resulting proof byte length is at most `MAX_SLICE_PROOF_BYTES`.
//!   Decision: counts exact Bao pre-order parent nodes spanning `[first_leaf_index..=last_leaf_index]` (`sub_leaves - 1` on any fully covered subtree, descending left/right along `1_u64 << (63 - (sub_leaves - 1).leading_zeros())` on boundary subtrees) and computes `8 + parent_nodes * self.parent_node_byte_length()`.
//!   Dependency: `CommitmentSchemeId::total_leaf_count`, `CommitmentSchemeId::parent_node_byte_length`.
//!   Outcome: returns `Some(expected_proof_bytes)`.
//!
//! Branches (`PlaintextRootDisclosureMode::name`, `try_from_name`, `wire_code`, and `try_from_wire_code`):
//! - `BRANCH-DISCLOSURE-MODE-NAME-AND-WIRE-CODE`: Condition: `self` is `Public`, `Keyed`, or `Absent`.
//!   Decision: exhaustive `match` maps `Public` to `("public", 1_u8)`, `Keyed` to `("keyed", 2_u8)`, and `Absent` to `("absent", 3_u8)`.
//!   Dependency: none.
//!   Outcome: returns canonical `&'static str` spelling or nonzero `u8` wire code.
//! - `BRANCH-DISCLOSURE-MODE-ADMIT-KNOWN`: Condition: boundary `name` or `wire_code` matches a variant in `PlaintextRootDisclosureMode::ALL`.
//!   Decision: total comparison over `PlaintextRootDisclosureMode::ALL` matches the unique owning variant.
//!   Dependency: `PlaintextRootDisclosureMode::name` or `PlaintextRootDisclosureMode::wire_code`.
//!   Outcome: returns `Ok(PlaintextRootDisclosureMode)`.
//! - `BRANCH-DISCLOSURE-MODE-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no variant in `PlaintextRootDisclosureMode::ALL`.
//!   Decision: exhausts `PlaintextRootDisclosureMode::ALL` without match.
//!   Dependency: `PlaintextRootDisclosureMode::name`.
//!   Outcome: returns `Err(MerkleCommitmentError::UnknownDisclosureModeName { unrecognized_name: name.to_owned() })`.
//! - `BRANCH-DISCLOSURE-MODE-REFUSE-UNKNOWN-WIRE-CODE`: Condition: boundary `wire_code` lies outside `1_u8..=3_u8`.
//!   Decision: exhausts `PlaintextRootDisclosureMode::ALL` without match.
//!   Dependency: `PlaintextRootDisclosureMode::wire_code`.
//!   Outcome: returns `Err(MerkleCommitmentError::UnknownDisclosureModeWireCode { unrecognized_wire_code: wire_code })`.
//!
//! Branches (`MerkleCodecKind::name`, `try_from_name`, `wire_code`, `try_from_wire_code`, and `MerkleObjectRole::name`, `wire_code`):
//! - `BRANCH-CODEC-KIND-AND-ROLE-PROJECTION`: Condition: `MerkleCodecKind` (`FieldFrame`, `EvmAbi`) or `MerkleObjectRole` (`Plaintext`, `Ciphertext`, `Sidecar`, `ClaimSet`) queried for `name` or `wire_code`.
//!   Decision: exhaustive `match` maps `FieldFrame` to `("field_frame", 1_u8)`, `EvmAbi` to `("evm_abi", 2_u8)`, and `MerkleObjectRole` variants to `("plaintext", 1_u8)`, `("ciphertext", 2_u8)`, `("sidecar", 3_u8)`, and `("claim_set", 4_u8)`.
//!   Dependency: none.
//!   Outcome: returns canonical `&'static str` spelling or nonzero `u8` wire code.
//! - `BRANCH-CODEC-KIND-ADMIT-KNOWN`: Condition: boundary `name` or `wire_code` matches `MerkleCodecKind::FieldFrame` or `MerkleCodecKind::EvmAbi`.
//!   Decision: total comparison over `MerkleCodecKind::ALL` matches the owning variant.
//!   Dependency: `MerkleCodecKind::name` or `MerkleCodecKind::wire_code`.
//!   Outcome: returns `Ok(MerkleCodecKind)`.
//! - `BRANCH-CODEC-KIND-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches neither `"field_frame"` nor `"evm_abi"`.
//!   Decision: exhausts `MerkleCodecKind::ALL` without match.
//!   Dependency: `MerkleCodecKind::name`.
//!   Outcome: returns `Err(MerkleCommitmentError::UnknownCodecKindName { unrecognized_name: name.to_owned() })`.
//! - `BRANCH-CODEC-KIND-REFUSE-UNKNOWN-WIRE-CODE`: Condition: boundary `wire_code` lies outside `1_u8..=2_u8`.
//!   Decision: exhausts `MerkleCodecKind::ALL` without match.
//!   Dependency: `MerkleCodecKind::wire_code`.
//!   Outcome: returns `Err(MerkleCommitmentError::UnknownCodecKindWireCode { unrecognized_wire_code: wire_code })`.
//!
//! Branches (`MerkleRoot::try_new`, `scheme_id`, `as_bytes`, `to_bytes`, `to_field_value`, and `try_from_field_value`):
//! - `BRANCH-MERKLE-ROOT-ALL-ZERO-REFUSED`: Condition: `params.scheme_id == CtMerkle512_4kV1` with `params.bytes == [0_u8; 64]`, or `params.scheme_id == Blake3Bao1k` with `params.bytes[0..32] == [0_u8; 32]`.
//!   Decision: rejects all-zero active root bytes for `params.scheme_id`.
//!   Dependency: none.
//!   Outcome: returns `Err(MerkleCommitmentError::AllZeroMerkleRoot { scheme_id: params.scheme_id })`.
//! - `BRANCH-MERKLE-ROOT-BLAKE3-PADDING-REFUSED`: Condition: `params.scheme_id == Blake3Bao1k`, `params.bytes[0..32] != [0_u8; 32]`, and `params.bytes[32..64] != [0_u8; 32]`.
//!   Decision: rejects non-canonical non-zero trailing `bytes64` padding for a `32`-byte `BLAKE3`/`Bao` root.
//!   Dependency: none.
//!   Outcome: returns `Err(MerkleCommitmentError::NonCanonicalBlake3RootPadding)`.
//! - `BRANCH-MERKLE-ROOT-VALID`: Condition: `params.scheme_id == CtMerkle512_4kV1` with `params.bytes != [0_u8; 64]`, or `params.scheme_id == Blake3Bao1k` with `params.bytes[0..32] != [0_u8; 32]` and `params.bytes[32..64] == [0_u8; 32]`.
//!   Decision: constructs validated `MerkleRoot`, projecting `scheme_id`, `as_bytes`, `to_bytes`, and `FieldValue::Bytes64(self.bytes)` deterministically.
//!   Dependency: none.
//!   Outcome: returns `Ok(MerkleRoot)`.
//! - `BRANCH-MERKLE-ROOT-FROM-FIELD-VALUE-WRONG-KIND`: Condition: `params.field_value` is any `FieldValue` variant other than `FieldValue::Bytes64`.
//!   Decision: rejects non-`Bytes64` field value via `FieldValue::kind`.
//!   Dependency: `FieldValue::kind`.
//!   Outcome: returns `Err(MerkleCommitmentError::UnexpectedRootFieldKind { actual_kind: params.field_value.kind() })`.
//! - `BRANCH-MERKLE-ROOT-FROM-FIELD-VALUE-DELEGATE`: Condition: `params.field_value` is `FieldValue::Bytes64(bytes)`.
//!   Decision: delegates root validation to `MerkleRoot::try_new` with `params.scheme_id` and `bytes`.
//!   Dependency: `MerkleRoot::try_new`.
//!   Outcome: returns `MerkleRootTryNewReturn`.
//!
//! Branches (`PlaintextRootCommitment::try_new`, `disclosure_mode`, `root`, and `wire_root_bytes`):
//! - `BRANCH-PLAINTEXT-COMMITMENT-PUBLIC-VALID-OR-REFUSED`: Condition: `params.disclosure_mode == PlaintextRootDisclosureMode::Public`.
//!   Decision: enforces Option C1 universal `CtMerkle512_4kV1` plaintext identity by validating `params.root_bytes` exclusively under `CommitmentSchemeId::CtMerkle512_4kV1` regardless of `params.deployment_scheme_id`.
//!   Dependency: `MerkleRoot::try_new`.
//!   Outcome: returns `Ok(PlaintextRootCommitment)` with `Some(MerkleRoot)` (`CtMerkle512_4kV1`) when `params.root_bytes != [0_u8; 64]`, or `Err(MerkleCommitmentError::AllZeroMerkleRoot { scheme_id: CommitmentSchemeId::CtMerkle512_4kV1 })` when all-zero.
//! - `BRANCH-PLAINTEXT-COMMITMENT-KEYED-VALID-OR-REFUSED`: Condition: `params.disclosure_mode == PlaintextRootDisclosureMode::Keyed`.
//!   Decision: validates `params.root_bytes` under `params.deployment_scheme_id` via `MerkleRoot::try_new`.
//!   Dependency: `MerkleRoot::try_new`.
//!   Outcome: returns `Ok(PlaintextRootCommitment)` with `Some(MerkleRoot)` or propagates `AllZeroMerkleRoot` / `NonCanonicalBlake3RootPadding`.
//! - `BRANCH-PLAINTEXT-COMMITMENT-ABSENT-NON-ZERO-REFUSED`: Condition: `params.disclosure_mode == PlaintextRootDisclosureMode::Absent` and `params.root_bytes != [0_u8; 64]`.
//!   Decision: refuses non-zero root payload paired with `Absent` disclosure mode.
//!   Dependency: none.
//!   Outcome: returns `Err(MerkleCommitmentError::AbsentPlaintextCarriesNonZeroRoot)`.
//! - `BRANCH-PLAINTEXT-COMMITMENT-ABSENT-VALID`: Condition: `params.disclosure_mode == PlaintextRootDisclosureMode::Absent` and `params.root_bytes == [0_u8; 64]`.
//!   Decision: constructs `PlaintextRootCommitment` carrying `None` for `root()` and `[0_u8; 64]` for `wire_root_bytes()`.
//!   Dependency: none.
//!   Outcome: returns `Ok(PlaintextRootCommitment)`.
//!
//! Branches (form-descriptor projections on `MerkleRootForm`, `MerkleOutboardForm`, `MerkleVerifiedSliceForm`, and `MerkleCustodyChallengeForm`):
//! - `BRANCH-FORM-DESCRIPTOR-METADATA`: Condition: any closed form descriptor variant is queried for `role`, `scheme_id`, `disclosure_mode`, `codec_kind`, or `is_audit_packet`.
//!   Decision: exhaustive `match` projects `PlaintextPublic` and `ClaimSet` unconditionally onto `CommitmentSchemeId::CtMerkle512_4kV1`, `PlaintextAbsent` onto `None` for `scheme_id` and `Some(PlaintextRootDisclosureMode::Absent)` for `disclosure_mode`, and scheme-parameterized variants onto their declared `CommitmentSchemeId`, `MerkleObjectRole`, `Option<PlaintextRootDisclosureMode>`, and `MerkleCodecKind`.
//!   Dependency: none.
//!   Outcome: returns the form descriptor's closed typed metadata value.
//!
//! Branches (`MerkleRootProduct::try_new`, `form`, and `decode_receipt`):
//! - `BRANCH-ROOT-PRODUCT-ENCODE-VIEW-MISMATCH`: Condition: `params.view` variant or `root.scheme_id()` disagrees with `params.form` (including a `Blake3Bao1k` `MerkleRoot` supplied to `PlaintextPublic` or `ClaimSet`, or mismatched `scheme_id` on `PlaintextKeyed`, `Ciphertext`, or `Sidecar`).
//!   Decision: rejects mismatched `(form, view)` pair before frame serialization; surfaces `PublicPlaintextRequiresCtMerkle512` when a non-`CtMerkle512_4kV1` root is supplied for `PlaintextPublic`, and `ViewDoesNotMatchForm` on variant or scheme mismatch.
//!   Dependency: `MerkleRoot::scheme_id`.
//!   Outcome: returns `Err(MerkleCommitmentError::PublicPlaintextRequiresCtMerkle512 { actual_scheme_id })` or `Err(MerkleCommitmentError::ViewDoesNotMatchForm)`.
//! - `BRANCH-ROOT-PRODUCT-ENCODE-SUCCESS`: Condition: `params.view` matches `params.form` and its `MerkleRoot` (where root-bearing) matches `params.form.scheme_id()`.
//!   Decision: builds the `4`-field `FieldFrame` `[Uint8(role.wire_code()), Uint8(scheme_wire_code), Uint8(disclosure_wire_code), Bytes64(root_or_zero)]`, encodes it via `FieldFrameCodec` or `EvmAbiCodec` per `params.form.codec_kind()`, and stores `(params.form, canonical_bytes)` privately (`form(&self)` returning `self.form`).
//!   Dependency: `FieldFrameSchema::try_new`, `FieldFrame::try_new`, `ICanonicalWordCodec::encode_frame`.
//!   Outcome: returns `Ok(MerkleRootProduct)` (or `Err(MerkleCommitmentError::CanonicalCodec(error))` if codec framing refuses).
//! - `BRANCH-ROOT-PRODUCT-DECODE-FORM-MISMATCH`: Condition: `self.form != params.accepted_form`.
//!   Decision: refuses wrapper whose form descriptor does not equal `params.accepted_form` before byte decoding.
//!   Dependency: none.
//!   Outcome: returns `Err(MerkleCommitmentError::FormDescriptorMismatch)`.
//! - `BRANCH-ROOT-PRODUCT-DECODE-CODEC-ERROR`: Condition: `self.form == params.accepted_form` and `self.canonical_bytes` fails `FieldFrameCodec::decode_frame` or `EvmAbiCodec::decode_frame` against the `4`-field root schema.
//!   Decision: propagates the underlying `CanonicalCodecError` intact.
//!   Dependency: `ICanonicalWordCodec::decode_frame`.
//!   Outcome: returns `Err(MerkleCommitmentError::CanonicalCodec(error))`.
//! - `BRANCH-ROOT-PRODUCT-DECODE-DOMAIN-OR-CANONICAL-REFUSAL`: Condition: `self.canonical_bytes` decodes as a `4`-field `FieldFrame`, and any decoded header tag disagrees with `params.accepted_form`, `PlaintextAbsent` carries non-zero `Bytes64`, a root-bearing form carries an all-zero root or non-canonical `Blake3Bao1k` right-padding, or canonical re-encoding does not equal `self.canonical_bytes`.
//!   Decision: enforces header-tag agreement, `AbsentPlaintextCarriesNonZeroRoot`, `MerkleRoot::try_new` (`AllZeroMerkleRoot` / `NonCanonicalBlake3RootPadding`), and canonical re-encoding byte equality.
//!   Dependency: `ICanonicalWordCodec::decode_frame`, `MerkleRoot::try_new`, `ICanonicalWordCodec::encode_frame`.
//!   Outcome: returns `Err(MerkleCommitmentError)` naming the specific violated invariant.
//! - `BRANCH-ROOT-PRODUCT-DECODE-SUCCESS`: Condition: `self.form == params.accepted_form`, `self.canonical_bytes` decodes cleanly with matching header tags and valid `MerkleRoot` (or zero sentinel on `PlaintextAbsent`), and canonical re-encoding equals `self.canonical_bytes`.
//!   Decision: projects the validated fields into `MerkleRootView` exposing only the properties `params.accepted_form` declares.
//!   Dependency: `ICanonicalWordCodec::decode_frame`, `MerkleRoot::try_new`, `ICanonicalWordCodec::encode_frame`.
//!   Outcome: returns `Ok(DecodeMerkleRootSuccessReturn { view })`.
//!
//! Branches (`MerkleVerificationSecretProduct::try_new`, `form`, `keyed_digest`, `decode_receipt`, `fmt`, and `#[cfg(any(test, feature = "test-support"))]` `eq`):
//! - `BRANCH-SECRET-PRODUCT-ENCODE-MISMATCH-OR-INVALID-DESCRIPTOR`: Condition: `params.view.scheme_id != params.form.scheme_id`, or `params.view.verification_secret.form_descriptor()` is not `SecretFormDescriptor::VerificationSecret { declared_byte_length: VERIFICATION_SECRET_BYTE_LENGTH }`.
//!   Decision: refuses mismatched `scheme_id` with `ViewDoesNotMatchForm`, or wrong `SecretFormDescriptor` with `InvalidVerificationSecretDescriptor`.
//!   Dependency: `SecretWrapper::form_descriptor`.
//!   Outcome: returns `Err(MerkleCommitmentError::ViewDoesNotMatchForm)` or `Err(MerkleCommitmentError::InvalidVerificationSecretDescriptor { expected_byte_length: VERIFICATION_SECRET_BYTE_LENGTH, actual_descriptor })`.
//! - `BRANCH-SECRET-PRODUCT-ENCODE-ALL-ZERO-REFUSED`: Condition: `params.view.verification_secret` has descriptor `VerificationSecret { declared_byte_length: 32 }` and its borrowed bytes equal `[0_u8; 32]`.
//!   Decision: refuses degenerate all-zero `Keyed`-mode verification key without copying or leaking secret bytes.
//!   Dependency: `SecretWrapper::expose_secret_bytes`.
//!   Outcome: returns `Err(MerkleCommitmentError::AllZeroVerificationSecret)`.
//! - `BRANCH-SECRET-PRODUCT-ENCODE-SUCCESS`: Condition: `params.view.scheme_id == params.form.scheme_id` and `params.view.verification_secret` is a non-zero `32`-byte `VerificationSecret` `SecretWrapper`.
//!   Decision: serializes `[Uint8(scheme_id.wire_code()), Bytes32(secret_bytes)]` through `FieldFrameCodec` or `EvmAbiCodec`, moves the resulting canonical frame bytes directly into a `SecretWrapper` (`SecretFormDescriptor::VerificationSecret { declared_byte_length }`), and scrubs temporary stack buffers in place via `slice::fill` and `std::hint::black_box` before returning.
//!   Dependency: `SecretWrapper::expose_secret_bytes`, `ICanonicalWordCodec::encode_frame`, `SecretWrapper::try_new`, `std::hint::black_box`.
//!   Outcome: returns `Ok(MerkleVerificationSecretProduct)`.
//! - `BRANCH-SECRET-PRODUCT-KEYED-DIGEST`: Condition: caller invokes `keyed_digest(&self, params)` for idempotency fingerprinting.
//!   Decision: delegates directly to `self.encoded_secret.keyed_digest(params)` without exposing raw secret bytes, mapping any `SecretWrapperError` into `MerkleCommitmentError::SecretWrapper`.
//!   Dependency: `SecretWrapper::keyed_digest`.
//!   Outcome: returns `Ok(KeyedDigest)` or `Err(MerkleCommitmentError::SecretWrapper(error))`.
//! - `BRANCH-SECRET-PRODUCT-DECODE-REFUSAL`: Condition: `self.form != params.accepted_form`, `self.encoded_secret` carries an unexpected `SecretMaterialKind`, canonical frame decoding fails, `scheme_wire_code != params.accepted_form.scheme_id.wire_code()`, decoded `32`-byte key is `[0_u8; 32]`, or canonical re-encoding disagrees with `self.encoded_secret.expose_secret_bytes()`.
//!   Decision: scrubs any temporary decoded or re-encoded secret buffer in place via `slice::fill` and `std::hint::black_box` and returns the corresponding typed refusal (`FormDescriptorMismatch`, `InvalidVerificationSecretDescriptor`, `CanonicalCodec`, `EncodedHeaderTagMismatch`, `AllZeroVerificationSecret`, or `NonCanonicalReencoding`).
//!   Dependency: `SecretWrapper::form_descriptor`, `SecretWrapper::expose_secret_bytes`, `ICanonicalWordCodec::decode_frame`, `ICanonicalWordCodec::encode_frame`, `std::hint::black_box`.
//!   Outcome: returns `Err(MerkleCommitmentError)`.
//! - `BRANCH-SECRET-PRODUCT-DECODE-SUCCESS`: Condition: `self.form == params.accepted_form`, canonical frame decodes to matching `scheme_wire_code` and non-zero `32`-byte key, and canonical re-encoding matches `self.encoded_secret.expose_secret_bytes()`.
//!   Decision: moves the `32`-byte key into `SecretWrapper` (`SecretFormDescriptor::VerificationSecret { declared_byte_length: VERIFICATION_SECRET_BYTE_LENGTH }`), scrubs temporary decoded and re-encoded buffers in place via `slice::fill` and `std::hint::black_box`, and returns `MerkleVerificationSecretView`.
//!   Dependency: `SecretWrapper::expose_secret_bytes`, `ICanonicalWordCodec::decode_frame`, `ICanonicalWordCodec::encode_frame`, `SecretWrapper::try_new`, `std::hint::black_box`.
//!   Outcome: returns `Ok(DecodeMerkleVerificationSecretSuccessReturn { view })`.
//! - `BRANCH-SECRET-PRODUCT-DEBUG-DISPLAY-AND-TEST-CT-EQ`: Condition: `MerkleVerificationSecretProduct` formatted via `Debug` or `Display`, or compared under `#[cfg(any(test, feature = "test-support"))]` via `PartialEq::eq`.
//!   Decision: `Debug` and `Display` format only `self.form` and `self.encoded_secret` (which renders solely its `SecretFormDescriptor`); under test/test-support configuration, `PartialEq::eq` combines non-short-circuiting bitwise wire-code equality over `self.form` (`scheme_id.wire_code()`, `codec_kind.wire_code()`) with `SecretWrapper::eq(&self.encoded_secret, &other.encoded_secret)`.
//!   Dependency: `SecretWrapper::fmt`, `SecretWrapper::eq`.
//!   Outcome: emits secret-free diagnostic text or constant-time `bool`.
//!
//! Branches (`MerkleOutboardProduct::try_new`, `form`, and `decode_receipt`):
//! - `BRANCH-OUTBOARD-PRODUCT-VALIDATION-REFUSAL`: Condition: during `try_new` (or `decode_receipt` after frame decode), `view` disagrees with `form` on `scheme_id` or `disclosure_mode` (including non-`CtMerkle512_4kV1` on `PlaintextPublic`), `root.scheme_id() != form.scheme_id()`, `outboard_bytes.len() < OUTBOARD_HEADER_BYTE_LENGTH`, `u64::from_le_bytes(outboard_bytes[0..8]) != total_byte_length`, `expected_outboard_byte_length(total_byte_length)` exceeds `MAX_OUTBOARD_PAYLOAD_BYTES`, or `outboard_bytes.len() != expected_outboard_bytes`.
//!   Decision: enforces Option C1 `PublicPlaintextRequiresCtMerkle512`, form/view metadata agreement, `OutboardLengthPrefixMismatch`, `OutboardExceedsMaxPayloadBytes`, and exact Bao pre-order `OutboardByteLengthMismatch` (`8 + (leaf_count - 1) * parent_node_bytes`).
//!   Dependency: `MerkleRoot::scheme_id`, `CommitmentSchemeId::expected_outboard_byte_length`.
//!   Outcome: returns `Err(MerkleCommitmentError)` naming the exact violated outboard invariant.
//! - `BRANCH-OUTBOARD-PRODUCT-ENCODE-SUCCESS`: Condition: `params.view` satisfies all form, Option C1, `MerkleRoot`, `u64le` header-prefix, and exact pre-order parent-node byte-length invariants for `params.form`.
//!   Decision: encodes the `6`-field `FieldFrame` via `FieldFrameCodec` or `EvmAbiCodec` per `params.form.codec_kind()` and wraps `(params.form, canonical_bytes)`.
//!   Dependency: `CommitmentSchemeId::expected_outboard_byte_length`, `FieldFrame::try_new`, `ICanonicalWordCodec::encode_frame`.
//!   Outcome: returns `Ok(MerkleOutboardProduct)`.
//! - `BRANCH-OUTBOARD-PRODUCT-DECODE-FORM-OR-CODEC-REFUSAL`: Condition: `self.form != params.accepted_form`, `self.canonical_bytes` fails `ICanonicalWordCodec::decode_frame`, decoded header tags or root bytes fail admission, or canonical re-encoding disagrees with `self.canonical_bytes`.
//!   Decision: refuses mismatched `accepted_form` before decode, propagates `CanonicalCodecError` intact, and checks header tags, `MerkleRoot::try_new`, outboard length invariants, and canonical re-encoding equality.
//!   Dependency: `ICanonicalWordCodec::decode_frame`, `MerkleRoot::try_new`, `CommitmentSchemeId::expected_outboard_byte_length`, `ICanonicalWordCodec::encode_frame`.
//!   Outcome: returns `Err(MerkleCommitmentError)`.
//! - `BRANCH-OUTBOARD-PRODUCT-DECODE-SUCCESS`: Condition: `self.form == params.accepted_form` and `self.canonical_bytes` decodes and re-encodes canonically with valid non-zero `MerkleRoot`, matching `u64le(total_byte_length)` prefix, and exact pre-order outboard byte count.
//!   Decision: constructs `MerkleOutboardView` for `params.accepted_form`.
//!   Dependency: `ICanonicalWordCodec::decode_frame`, `MerkleRoot::try_new`, `CommitmentSchemeId::expected_outboard_byte_length`, `ICanonicalWordCodec::encode_frame`.
//!   Outcome: returns `Ok(DecodeMerkleOutboardSuccessReturn { view })`.
//!
//! Branches (`MerkleVerifiedSliceProduct::try_new`, `form`, and `decode_receipt`):
//! - `BRANCH-SLICE-PRODUCT-VALIDATION-REFUSAL`:
//!   Condition: during `try_new` (or `decode_receipt` after frame decode), `view` disagrees with `form` on `scheme_id` or `disclosure_mode` (including non-`CtMerkle512_4kV1` on `PlaintextPublic`), `root.scheme_id() != form.scheme_id()`, or slice range violates `0`-byte root-leaf (`total_byte_length == 0` requiring `slice_start == 0` and `slice_bytes.is_empty()`) or non-empty range (`1..=MAX_VERIFIED_SLICE_BYTES` and `slice_start + slice_bytes.len() <= total_byte_length`).
//!   Also triggers when `(first_leaf_index, spanned_leaf_count)` disagrees with the spanned leaf interval, `final_leaf_byte_length` disagrees with `expected_leaf_byte_length(total_byte_length, last_leaf_index)`, `proof_bytes.len() < 8` or `u64::from_le_bytes(proof_bytes[0..8]) != total_byte_length`, or `proof_bytes.len()` disagrees with `expected_slice_proof_byte_length`.
//!   Decision: enforces Option C1 `PublicPlaintextRequiresCtMerkle512`, `ViewDoesNotMatchForm`, `SliceRangeOutOfBounds`, `SliceLeafGeometryMismatch`, mandatory pre-EOF `SliceFinalLeafLengthMismatch`, `SliceProofLengthPrefixMismatch`, and exact Bao pre-order `SliceProofByteLengthMismatch`.
//!   Dependency: `MerkleRoot::scheme_id`, `CommitmentSchemeId::leaf_byte_length`, `CommitmentSchemeId::expected_leaf_byte_length`, `CommitmentSchemeId::expected_slice_proof_byte_length`.
//!   Outcome: returns `Err(MerkleCommitmentError)` naming the exact violated slice invariant.
//! - `BRANCH-SLICE-PRODUCT-ENCODE-SUCCESS`: Condition: `params.view` satisfies all form, Option C1, `MerkleRoot`, slice range, leaf geometry, final-leaf byte length, `u64le` proof prefix, and exact Bao pre-order proof byte-length invariants.
//!   Decision: encodes the `11`-field slice `FieldFrame` via `FieldFrameCodec` or `EvmAbiCodec` per `params.form.codec_kind()` and wraps `(params.form, canonical_bytes)`.
//!   Dependency: `CommitmentSchemeId::expected_leaf_byte_length`, `CommitmentSchemeId::expected_slice_proof_byte_length`, `FieldFrame::try_new`, `ICanonicalWordCodec::encode_frame`.
//!   Outcome: returns `Ok(MerkleVerifiedSliceProduct)`.
//! - `BRANCH-SLICE-PRODUCT-DECODE-FORM-OR-CODEC-REFUSAL`: Condition: `self.form != params.accepted_form`, `self.canonical_bytes` fails `ICanonicalWordCodec::decode_frame`, decoded header tags, `MerkleRoot`, or slice geometry invariants fail, or canonical re-encoding disagrees with `self.canonical_bytes`.
//!   Decision: refuses mismatched `accepted_form` before decode, propagates `CanonicalCodecError` intact, and validates all slice invariants plus canonical re-encoding byte equality.
//!   Dependency: `ICanonicalWordCodec::decode_frame`, `MerkleRoot::try_new`, `CommitmentSchemeId::expected_leaf_byte_length`, `CommitmentSchemeId::expected_slice_proof_byte_length`, `ICanonicalWordCodec::encode_frame`.
//!   Outcome: returns `Err(MerkleCommitmentError)`.
//! - `BRANCH-SLICE-PRODUCT-DECODE-SUCCESS`: Condition: `self.form == params.accepted_form` and `self.canonical_bytes` decodes and re-encodes canonically with valid non-zero `MerkleRoot`, valid slice range and final-leaf length, and exact Bao pre-order proof byte count.
//!   Decision: constructs `MerkleVerifiedSliceView` for `params.accepted_form`.
//!   Dependency: `ICanonicalWordCodec::decode_frame`, `MerkleRoot::try_new`, `CommitmentSchemeId::expected_leaf_byte_length`, `CommitmentSchemeId::expected_slice_proof_byte_length`, `ICanonicalWordCodec::encode_frame`.
//!   Outcome: returns `Ok(DecodeMerkleVerifiedSliceSuccessReturn { view })`.
//!
//! Branches (`MerkleCustodyChallengeProduct::try_new`, `form`, and `decode_receipt`):
//! - `BRANCH-CHALLENGE-PRODUCT-VALIDATION-REFUSAL`: Condition: during `try_new` (or `decode_receipt` after frame decode), `view` phase (`Request` vs `AuditPacket`) or `scheme_id` disagrees with `form`, `target_root.scheme_id() != form.scheme_id()`, `challenge_nonce == [0_u8; 32]`, `challenged_leaf_index >= scheme_id.total_leaf_count(total_byte_length)`, `expected_leaf_byte_length` (on `Request`) or `leaf_bytes.len()` (on `AuditPacket`) disagrees with `scheme_id.expected_leaf_byte_length`, or on `AuditPacket` `merkle_path_bytes.len() < 8`, `u64::from_le_bytes(merkle_path_bytes[0..8]) != total_byte_length`, or `merkle_path_bytes.len()` disagrees with `scheme_id.expected_single_leaf_path_byte_length`.
//!   Decision: enforces `ViewDoesNotMatchForm`, `AllZeroChallengeNonce`, `ChallengeLeafIndexOutOfBounds`, `ChallengeLeafByteLengthMismatch`, `ChallengePathLengthPrefixMismatch`, and exact left-balanced Bao depth `ChallengePathByteLengthMismatch`.
//!   Dependency: `MerkleRoot::scheme_id`, `CommitmentSchemeId::total_leaf_count`, `CommitmentSchemeId::expected_leaf_byte_length`, `CommitmentSchemeId::expected_single_leaf_path_byte_length`.
//!   Outcome: returns `Err(MerkleCommitmentError)` naming the exact violated challenge invariant.
//! - `BRANCH-CHALLENGE-PRODUCT-ENCODE-SUCCESS`: Condition: `params.view` satisfies all `Request` or `AuditPacket` invariants for `params.form`.
//!   Decision: encodes the `7`-field `Request` frame or `8`-field `AuditPacket` frame via `FieldFrameCodec` or `EvmAbiCodec` per `params.form.codec_kind()` and wraps `(params.form, canonical_bytes)`.
//!   Dependency: `CommitmentSchemeId::expected_leaf_byte_length`, `CommitmentSchemeId::expected_single_leaf_path_byte_length`, `FieldFrame::try_new`, `ICanonicalWordCodec::encode_frame`.
//!   Outcome: returns `Ok(MerkleCustodyChallengeProduct)`.
//! - `BRANCH-CHALLENGE-PRODUCT-DECODE-FORM-CODEC-OR-RELATION-REFUSAL`: Condition: `self.form != params.accepted_form`, `self.canonical_bytes` fails `ICanonicalWordCodec::decode_frame`, decoded challenge fields or canonical re-encoding fail validation, or `params.expected_request` is `Some(request)` and either `params.accepted_form` is not `AuditPacket`, `request` fails `Request` receipt decoding for `scheme_id`, or `AuditPacket`'s `(challenge_nonce, target_root, total_byte_length, challenged_leaf_index)` differs from `request`'s decoded `MerkleCustodyChallengeRequestView`.
//!   Decision: validates standalone receipt conformance first and, when `params.expected_request` is `Some(request)`, decodes `request` and enforces exact tuple equality across `(challenge_nonce, target_root, total_byte_length, challenged_leaf_index)`.
//!   Dependency: `ICanonicalWordCodec::decode_frame`, `MerkleRoot::try_new`, `CommitmentSchemeId::expected_leaf_byte_length`, `CommitmentSchemeId::expected_single_leaf_path_byte_length`, `ICanonicalWordCodec::encode_frame`.
//!   Outcome: returns `Err(MerkleCommitmentError)` (`FormDescriptorMismatch`, `CanonicalCodec`, domain refusal, or `CustodyChallengeRelationMismatch`).
//! - `BRANCH-CHALLENGE-PRODUCT-DECODE-SUCCESS`: Condition: `self.form == params.accepted_form`, `self.canonical_bytes` decodes and re-encodes canonically with valid challenge invariants, and any supplied `params.expected_request` decodes as a matching `Request` for the same `(scheme_id, challenge_nonce, target_root, total_byte_length, challenged_leaf_index)`.
//!   Decision: constructs `MerkleCustodyChallengeView` for `params.accepted_form`.
//!   Dependency: `ICanonicalWordCodec::decode_frame`, `MerkleRoot::try_new`, `CommitmentSchemeId::expected_leaf_byte_length`, `CommitmentSchemeId::expected_single_leaf_path_byte_length`, `ICanonicalWordCodec::encode_frame`.
//!   Outcome: returns `Ok(DecodeMerkleCustodyChallengeSuccessReturn { view })`.
//!
//! Branches (`MerkleCommitmentError::fmt` for `std::fmt::Display`):
//! - `BRANCH-ERROR-DISPLAY-SECRET-FREE`: Condition: any `MerkleCommitmentError` variant formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` formats non-secret lengths, indices, wire codes, canonical identifier spellings (`CommitmentSchemeId::name`), `SecretFormDescriptor` summaries, or inner `SecretWrapperError` / `CanonicalCodecError` diagnostics without reading raw secret bytes.
//!   Dependency: `CommitmentSchemeId::name`, `SecretWrapperError::fmt`, `CanonicalCodecError::fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` product form builders, shrinking malformed-encoding generators, and `run_merkle_commitment_form_conformance`):
//! - `BRANCH-PROPTEST-VALID-FORM-BUILDERS`: Condition: caller requests `proptest` strategies or deterministic seeded sample batches for `MerkleRootForm`, `MerkleVerificationSecretForm`, `MerkleOutboardForm`, `MerkleVerifiedSliceForm`, `MerkleCustodyChallengeForm`, or relational `(Request, AuditPacket)` pairs.
//!   Decision: generates valid product instances encoded exclusively through each product's `try_new` encoder covering every closed descriptor variant, `0`-byte/single-leaf/multi-leaf/EOF/max boundary cases, seeded interior extents across `FieldFrame` and `EvmAbi`, and matching `(Request, AuditPacket)` tuples.
//!   Dependency: `MerkleRootProduct::try_new`, `MerkleVerificationSecretProduct::try_new`, `MerkleOutboardProduct::try_new`, `MerkleVerifiedSliceProduct::try_new`, `MerkleCustodyChallengeProduct::try_new`.
//!   Outcome: returns `BoxedStrategy` or `Vec` of valid product instances that pass `decode_receipt`.
//! - `BRANCH-PROPTEST-MALFORMED-ENCODING-GENERATORS`: Condition: caller requests shrinking malformed-encoding `proptest` strategies for any owned product form or mismatched `(Request, AuditPacket)` custody-challenge pair.
//!   Decision: composes `arb_malformed_frame_bytes` ([`canonical_codec::field_frame`]) and `arb_malformed_evm_abi_bytes` ([`canonical_codec::evm_abi`]) wire corruptions with domain-level frame mutations (all-zero roots, non-canonical `Blake3Bao1k` right-padding, non-zero `PlaintextAbsent` root, wrong header tags, all-zero `32`-byte verification secret, mismatched `u64le` length prefixes, wrong pre-order parent-node counts, out-of-bounds slice or challenge indices/lengths, all-zero challenge nonces, and mismatched relational challenge fields) wrapped under valid form descriptors.
//!   Dependency: `arb_malformed_frame_bytes`, `arb_malformed_evm_abi_bytes`, `SecretWrapper::try_new`.
//!   Outcome: returns `BoxedStrategy` emitting shrinking malformed product instances refused by `decode_receipt`.
//! - `BRANCH-FORM-CONFORMANCE-RUNNER-VIOLATION`: Condition: persisted regression case or seeded `proptest` sample across any closed form variant fails `decode_receipt` round-trip equality on a form-builder instance or unexpectedly succeeds on a malformed-encoding or mismatched-challenge instance.
//!   Decision: replays `payload.regression_cases` and `FileFailurePersistence::SourceParallel("proptest-regressions")` fixtures before generating new seeded cases and halts at the first violated check, capturing `MerkleFormConformanceError`.
//!   Dependency: `MerkleRootProduct::decode_receipt`, `MerkleVerificationSecretProduct::decode_receipt`, `MerkleOutboardProduct::decode_receipt`, `MerkleVerifiedSliceProduct::decode_receipt`, `MerkleCustodyChallengeProduct::decode_receipt`.
//!   Outcome: returns `Err(MerkleFormConformanceError)`.
//! - `BRANCH-FORM-CONFORMANCE-RUNNER-SUCCESS`: Condition: every persisted regression case, boundary sample, and seeded `proptest` form-builder sample across all closed form variants passes `decode_receipt` and every malformed-encoding and mismatched-relation sample fails `decode_receipt`.
//!   Decision: completes all conformance checks across all five product wrappers without discrepancy.
//!   Dependency: `MerkleRootProduct::decode_receipt`, `MerkleVerificationSecretProduct::decode_receipt`, `MerkleOutboardProduct::decode_receipt`, `MerkleVerifiedSliceProduct::decode_receipt`, `MerkleCustodyChallengeProduct::decode_receipt`.
//!   Outcome: returns `Ok(MerkleFormConformanceSuccessReturn { cases_verified })`.

mod codec_framing;
mod custody_challenge;
mod form_descriptors;
mod identifiers;
mod interface;
mod interface_products;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance_runner;
#[cfg(any(test, feature = "test-support"))]
mod mock_malformed;
#[cfg(any(test, feature = "test-support"))]
mod mock_malformed_streaming;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest_streaming;
#[cfg(any(test, feature = "test-support"))]
mod mock_streaming;
mod root_and_secret;
mod streaming_products;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_conformance;
#[cfg(test)]
mod test_error;
#[cfg(test)]
mod test_form_descriptors;
#[cfg(test)]
mod test_root_and_secret;
#[cfg(test)]
mod test_streaming_products;

pub use self::interface::{
    BLAKE3_BAO_1K_LEAF_BYTES, BLAKE3_BAO_CHAINING_VALUE_BYTES, BLAKE3_BAO_PARENT_NODE_BYTES,
    CT_MERKLE_512_4K_LEAF_BYTES, CT_MERKLE_512_CHAINING_VALUE_BYTES,
    CT_MERKLE_512_PARENT_NODE_BYTES, CUSTODY_CHALLENGE_NONCE_BYTES, CommitmentSchemeId,
    CommitmentSchemeIdAdmitReturn, DecodeMerkleCustodyChallengeReturn, DecodeMerkleOutboardReturn,
    DecodeMerkleRootReturn, DecodeMerkleVerificationSecretReturn, DecodeMerkleVerifiedSliceReturn,
    LeafGeometryParams, MAX_CHALLENGE_LEAF_BYTES, MAX_CHALLENGE_PATH_BYTES,
    MAX_CUSTODY_CHALLENGE_AUDIT_PACKET_ENCODED_BYTES, MAX_CUSTODY_CHALLENGE_REQUEST_ENCODED_BYTES,
    MAX_MERKLE_OUTBOARD_ENCODED_BYTES, MAX_MERKLE_ROOT_ENCODED_BYTES,
    MAX_MERKLE_SLICE_ENCODED_BYTES, MAX_OUTBOARD_PAYLOAD_BYTES, MAX_SLICE_PROOF_BYTES,
    MAX_VERIFICATION_SECRET_ENCODED_BYTES, MAX_VERIFIED_SLICE_BYTES, MERKLE_ROOT_BYTE_LENGTH,
    MerkleCodecKind, MerkleCodecKindAdmitReturn, MerkleCommitmentError,
    MerkleCustodyChallengeProductTryNewReturn, MerkleKeyedDigestReturn, MerkleObjectRole,
    MerkleOutboardProductTryNewReturn, MerkleRoot, MerkleRootConstructorParams,
    MerkleRootFromFieldValueParams, MerkleRootProductTryNewReturn, MerkleRootTryNewReturn,
    MerkleVerificationSecretProductTryNewReturn, MerkleVerifiedSliceProductTryNewReturn,
    OUTBOARD_HEADER_BYTE_LENGTH, PlaintextRootCommitment, PlaintextRootCommitmentConstructorParams,
    PlaintextRootCommitmentTryNewReturn, PlaintextRootDisclosureMode,
    PlaintextRootDisclosureModeAdmitReturn, SliceGeometryParams, VERIFICATION_SECRET_BYTE_LENGTH,
};
pub use self::interface_products::{
    DecodeMerkleCustodyChallengeParams, DecodeMerkleCustodyChallengeSuccessReturn,
    DecodeMerkleOutboardParams, DecodeMerkleOutboardSuccessReturn, DecodeMerkleRootParams,
    DecodeMerkleRootSuccessReturn, DecodeMerkleVerificationSecretParams,
    DecodeMerkleVerificationSecretSuccessReturn, DecodeMerkleVerifiedSliceParams,
    DecodeMerkleVerifiedSliceSuccessReturn, MerkleCustodyChallengeAuditPacketView,
    MerkleCustodyChallengeForm, MerkleCustodyChallengeProduct,
    MerkleCustodyChallengeProductConstructorParams, MerkleCustodyChallengeRequestView,
    MerkleCustodyChallengeView, MerkleOutboardForm, MerkleOutboardProduct,
    MerkleOutboardProductConstructorParams, MerkleOutboardView, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParams, MerkleRootView, MerkleVerificationSecretForm,
    MerkleVerificationSecretProduct, MerkleVerificationSecretProductConstructorParams,
    MerkleVerificationSecretView, MerkleVerifiedSliceForm, MerkleVerifiedSliceProduct,
    MerkleVerifiedSliceProductConstructorParams, MerkleVerifiedSliceView,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    DecodeMerkleRootParamsOverrides, DecodeMerkleRootSuccessReturnOverrides,
    DecodeMerkleVerificationSecretParamsOverrides,
    DecodeMerkleVerificationSecretSuccessReturnOverrides, LeafGeometryParamsOverrides,
    MerkleRootConstructorParamsOverrides, MerkleRootFromFieldValueParamsOverrides,
    MerkleRootProductConstructorParamsOverrides, MerkleVerificationSecretFormOverrides,
    MerkleVerificationSecretProductConstructorParamsOverrides,
    MerkleVerificationSecretViewOverrides, PlaintextRootCommitmentConstructorParamsOverrides,
    SliceGeometryParamsOverrides, build_decode_merkle_root_params,
    build_decode_merkle_root_success_return, build_decode_merkle_verification_secret_params,
    build_decode_merkle_verification_secret_success_return, build_leaf_geometry_params,
    build_merkle_root, build_merkle_root_constructor_params,
    build_merkle_root_from_field_value_params, build_merkle_root_product,
    build_merkle_root_product_constructor_params, build_merkle_verification_secret_form,
    build_merkle_verification_secret_product,
    build_merkle_verification_secret_product_constructor_params,
    build_merkle_verification_secret_view, build_plaintext_root_commitment,
    build_plaintext_root_commitment_constructor_params, build_slice_geometry_params,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_conformance::{
    MerkleFormConformanceCaseSubject, MerkleFormConformanceCheck, MerkleFormConformanceDeps,
    MerkleFormConformanceDepsOverrides, MerkleFormConformanceError,
    MerkleFormConformanceErrorOverrides, MerkleFormConformanceFn, MerkleFormConformanceParams,
    MerkleFormConformanceParamsOverrides, MerkleFormConformancePayload,
    MerkleFormConformancePayloadOverrides, MerkleFormConformanceRegressionCase,
    MerkleFormConformanceRegressionCaseOverrides, MerkleFormConformanceReturn,
    MerkleFormConformanceSuccessReturn, MerkleFormConformanceSuccessReturnOverrides,
    build_merkle_form_conformance_deps, build_merkle_form_conformance_error,
    build_merkle_form_conformance_params, build_merkle_form_conformance_payload,
    build_merkle_form_conformance_regression_case, build_merkle_form_conformance_success_return,
    mock_run_merkle_commitment_form_conformance,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_conformance_runner::run_merkle_commitment_form_conformance;
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_malformed::{
    arb_malformed_merkle_outboard_product, arb_malformed_merkle_root_product,
    arb_malformed_merkle_verification_secret_product,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_malformed_streaming::{
    arb_malformed_merkle_custody_challenge_product, arb_malformed_merkle_verified_slice_product,
    arb_mismatched_merkle_custody_challenge_pair,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proptest::{
    MerkleFormSampleParams, MerkleFormSampleParamsOverrides, RelatedCustodyChallengeStrategyParams,
    RelatedCustodyChallengeStrategyParamsOverrides, RelatedMerkleCustodyChallengePair,
    RelatedMerkleCustodyChallengePairOverrides, arb_merkle_outboard_product,
    arb_merkle_root_product, arb_merkle_verification_secret_product,
    build_merkle_form_sample_params, build_merkle_outboard_form_samples,
    build_merkle_root_form_samples, build_merkle_verification_secret_form_samples,
    build_related_custody_challenge_strategy_params, build_related_merkle_custody_challenge_pair,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proptest_streaming::{
    arb_merkle_custody_challenge_product, arb_merkle_verified_slice_product,
    arb_related_merkle_custody_challenge_pair, build_merkle_custody_challenge_form_samples,
    build_merkle_verified_slice_form_samples, build_related_merkle_custody_challenge_samples,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_streaming::{
    DecodeMerkleCustodyChallengeParamsOverrides,
    DecodeMerkleCustodyChallengeSuccessReturnOverrides, DecodeMerkleOutboardParamsOverrides,
    DecodeMerkleOutboardSuccessReturnOverrides, DecodeMerkleVerifiedSliceParamsOverrides,
    DecodeMerkleVerifiedSliceSuccessReturnOverrides,
    MerkleCustodyChallengeAuditPacketViewOverrides,
    MerkleCustodyChallengeProductConstructorParamsOverrides,
    MerkleCustodyChallengeRequestViewOverrides, MerkleOutboardProductConstructorParamsOverrides,
    MerkleOutboardViewOverrides, MerkleVerifiedSliceProductConstructorParamsOverrides,
    MerkleVerifiedSliceViewOverrides, build_decode_merkle_custody_challenge_params,
    build_decode_merkle_custody_challenge_success_return, build_decode_merkle_outboard_params,
    build_decode_merkle_outboard_success_return, build_decode_merkle_verified_slice_params,
    build_decode_merkle_verified_slice_success_return,
    build_merkle_custody_challenge_audit_packet_view, build_merkle_custody_challenge_product,
    build_merkle_custody_challenge_product_constructor_params,
    build_merkle_custody_challenge_request_view, build_merkle_outboard_product,
    build_merkle_outboard_product_constructor_params, build_merkle_outboard_view,
    build_merkle_verified_slice_product, build_merkle_verified_slice_product_constructor_params,
    build_merkle_verified_slice_view,
};
