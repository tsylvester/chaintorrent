//! Closed hashing member identifier, concrete-independent commitment, slice, custody-challenge, raw `bytes64` digest, and extendable-output (`XOF`) form descriptors, single-family hashing products, and static member declarations over [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], and [`protocol_products::merkle_commitment`].
//!
//! This leaf family-declaration folder sits at the bottom of `hashing-port` with zero sibling or process-boundary dependencies and owns the concrete-independent byte-only hashing vocabulary consumed across sibling `hashing-port` folders, hashing concretes, `sidecar-stage-port`, cryptographic concretes, swarm and storage adapters, `plan-orchestrator`, `settings-catalogue`, and composition roots, consuming secret custody from [`boundary_wrappers::secret_wrapper`], move-only single-use custody from [`boundary_wrappers::single_use_wrapper`], and multi-family Merkle commitment schemes, disclosure modes, forms, and products from [`protocol_products::merkle_commitment`].
//! Every operation, form descriptor, and product operates strictly over bytes with zero operation, slot, or identifier deriving an asset or package identity from a name, and zero `SHAKE256` or concrete sponge pinning on the port.
//!
//! Requirements:
//! - `CR-02`
//! - `CR-11`
//! - `PR-02`
//!
//! Architectural surface and owned types:
//! - Width and frame-ceiling constants (reusing `MERKLE_ROOT_BYTE_LENGTH`, `CUSTODY_CHALLENGE_NONCE_BYTES`, and `MAX_VERIFIED_SLICE_BYTES` from [`protocol_products::merkle_commitment`]):
//!   - `BYTES64_DIGEST_BYTE_LENGTH` (`64`, fixed `512`-bit raw non-scalar byte-digest width providing `256`-bit collision and `512`-bit preimage resistance under post-quantum suites while occupying two `32`-byte EVM words and one `64`-byte `QRVM` word).
//!   - `MAX_HASHING_DOMAIN_TAG_BYTES` (`256`, bounding explicit domain-separation byte tags to `NIST SP 800-185` customization-string overhead without naming concrete sponge primitives on the port).
//!   - `MAX_HASHING_PUBLIC_INPUT_BYTES` (`16_777_216`, `16 MiB`, bounding pre-parse in-memory byte buffering while enclosing `4 MiB` `CT-MERKLE-512-4K-V1` multi-piece objects, `9`-level `4 KiB`-leaf custody-challenge trees, tarballs, and sidecars, and admitting `0` bytes for `0`-byte root-leaf commitments) and `MAX_HASHING_PUBLIC_INPUT_ENCODED_BYTES` (`16_777_280`, adding `64` bytes of additive version and header headroom).
//!   - `MAX_HASHING_SECRET_INPUT_BYTES` (`65_536`, `64 KiB`) and `MAX_HASHING_SECRET_INPUT_ENCODED_BYTES` (`65_600`, bounding secret seed and re-encryption input allocations inside `SecretWrapper` custody with `64` bytes of versioned header headroom) alongside `HASHING_SECRET_INPUT_HEADER_BYTES` (`7`, `[version_wire_tag, material_kind_tag, custody_class_tag, u32le(declared_byte_length)]`).
//!   - `MAX_HASHING_SINGLE_USE_INPUT_BYTES` (`65_536`, `64 KiB`, bounding move-only single-use coin and preimage inputs within `SingleUseWrapper` limits), `MAX_HASHING_SINGLE_USE_HEADER_ENCODED_BYTES` (`64`, bounding additive-versioned single-use header frames), and `HASHING_SINGLE_USE_HEADER_BYTES` (`8`, `V1` header `[version_wire_tag, scope_tag, payload_kind_tag, material_tag, u32le(declared_byte_length)]` paired beside the custodied `SingleUseWrapper` so single-use bytes are never copied or consumed prior to output emission).
//!   - `MAX_HASHING_SLICE_RANGE_ENCODED_BYTES` (`32`, bounding the `1`-byte version tag plus `[u32le(max_slice_bytes), u64le(slice_start), u32le(slice_byte_length)]` slice-range frame with headroom for additive version fields).
//!   - `MAX_HASHING_VERIFIED_BYTES_ENCODED_BYTES` (`1_048_704`, `MAX_VERIFIED_SLICE_BYTES` (`1_048_576`) plus `128` bytes of additive version and metadata framing).
//!   - `MAX_HASHING_CUSTODY_OUTCOME_ENCODED_BYTES` (`160`, bounding the `1`-byte version tag plus `[scheme_wire_code, challenge_nonce(32B), target_root(64B), u64le(total_byte_length), u64le(challenged_leaf_index), u32le(verified_leaf_byte_length)]` with additive version headroom).
//!   - `MAX_HASHING_BYTES64_DIGEST_ENCODED_BYTES` (`96`, bounding the `1`-byte version tag plus `[security_tier_wire_code, customization_mode_wire_code, digest_bytes(64B)]` with additive version headroom).
//!   - `MAX_HASHING_XOF_OUTPUT_BYTES` (`262_144`, `256 KiB`) and `MAX_HASHING_XOF_OUTPUT_ENCODED_BYTES` (`262_208`, bounding public extendable-output byte streams while accommodating multi-kilobyte public matrix and transcript expansions).
//!   - `MAX_HASHING_SECRET_XOF_OUTPUT_BYTES` (`262_144`, `256 KiB`), `MAX_HASHING_SECRET_XOF_OUTPUT_ENCODED_BYTES` (`262_208`, bounding secret-wrapped extendable-output byte streams such as `C12-MP` `G_FO` derandomized noise coins inside `SecretWrapper` custody), and `HASHING_SECRET_XOF_HEADER_BYTES` (`9`, `[version_wire_tag, security_tier_wire_code, customization_mode_wire_code, material_kind_tag, custody_class_tag, u32le(declared_byte_length)]`).
//! - Closed family, security, role, operation, encoding-version, declaration, and refusal-target identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, each exposing `ALL` in strictly ascending `Ord` and `wire_code`/`wire_tag` order, reserving `0_u8` across all wire codes and tags so zeroed bytes never masquerade as valid discriminants):
//!   - `HashingIdentifier` (`CtMerkle`, `Blake3Bao`) with `ALL`, total canonical spelling `name(self) -> &'static str` (`"ct_merkle"`, `"blake3_bao"`), `try_from_name(name: &str) -> HashingIdentifierAdmitReturn` (`TryFrom<&str>`), nonzero `wire_code(self) -> u8` (`1_u8`, `2_u8`), and `try_from_wire_code(wire_code: u8) -> HashingIdentifierAdmitReturn` (`TryFrom<u8>`).
//!   - `HashingSecurityTier` (`PostQuantumCategory5`, `Classical128`; `ALL`, `name` `"post_quantum_category_5"` / `"classical_128"`, `try_from_name(name: &str) -> HashingSecurityTierAdmitReturn` (`TryFrom<&str>`), `wire_code` `1_u8` / `2_u8`, `try_from_wire_code(wire_code: u8) -> HashingSecurityTierAdmitReturn` (`TryFrom<u8>`)) distinguishing Category 5 `256`-bit collision / `512`-bit preimage strength from `128`-bit classical `Base`-only strength as a closed form property checked by the DAG fold without pinning `SHAKE256` or sponge internals.
//!   - `HashingCustomizationMode` (`Uncustomized`, `DomainSeparated`; `ALL`, `name` `"uncustomized"` / `"domain_separated"`, `try_from_name(name: &str) -> HashingCustomizationModeAdmitReturn` (`TryFrom<&str>`), `wire_code` `1_u8` / `2_u8`, `try_from_wire_code(wire_code: u8) -> HashingCustomizationModeAdmitReturn` (`TryFrom<u8>`)) paired with validated `HashingDomainTag` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) constructed exclusively via `HashingDomainTag::try_new(params: HashingDomainTagConstructorParams) -> HashingDomainTagTryNewReturn` (admitting `0` bytes when `Uncustomized`, refusing non-empty bytes when `Uncustomized`, refusing empty bytes when `DomainSeparated`, and refusing tags exceeding `MAX_HASHING_DOMAIN_TAG_BYTES`), exposing `customization_mode(&self) -> HashingCustomizationMode` and `as_bytes(&self) -> &[u8]`.
//!   - `HashingByteInputRole` (`AsServedPlaintext`, `EncryptedPayload`, `HeaderSidecar`, `ClaimSetTranscript`, `DomainMessage`; `ALL`, `name`, `try_from_name(name: &str) -> HashingByteInputRoleAdmitReturn` (`TryFrom<&str>`), `wire_code` `1_u8..=5_u8`, `try_from_wire_code(wire_code: u8) -> HashingByteInputRoleAdmitReturn` (`TryFrom<u8>`)) classifying raw byte payloads alone with zero variant representing a package name, registry alias, or string identifier (`PR-02`).
//!   - `HashingOperationKind` (`CommitMerkle`, `ExtractVerifiedSlice`, `VerifySliceProof`, `AnswerCustodyChallenge`, `AuditCustodyResponse`, `DigestBytes64`, `ExpandXof`; `ALL`, `name`, `try_from_name(name: &str) -> HashingOperationKindAdmitReturn` (`TryFrom<&str>`), `wire_code` `1_u8..=7_u8`, `try_from_wire_code(wire_code: u8) -> HashingOperationKindAdmitReturn` (`TryFrom<u8>`)).
//!   - `HashingEncodingVersion` (`V1`; `ALL`, `name` `"v1"`, `wire_tag` `1_u8`, `try_from_wire_tag(wire_tag: u8) -> HashingEncodingVersionAdmitReturn`, `TryFrom<u8>`) governing additive-versioned private canonical encodings across all nine single-family boundary product wrappers.
//!   - Slot-inheritance and declaration descriptors:
//!     - `HashingInputSlot` (`PayloadBytes`, `ObjectBytes`, `VerificationSecret`, `Outboard`, `SliceRange`, `ExpectedRoot`, `CandidateSlice`, `ChallengeRequest`, `AuditPacket`, `PublicPrefix`, `DigestSource`; `ALL`, `name`, `wire_code` `1_u8..=11_u8`) and `HashingInheritedProperty` (`ObjectRole`, `CommitmentScheme`, `DisclosureMode`, `CodecKind`; `ALL`, `name`, `wire_code` `1_u8..=4_u8`).
//!     - `HashingCrossSlotRelation` (`KeyedPlaintextRequiresMatchingVerificationSecret`, `ExpectedRootMatchesCandidateSlice`, `CustodyChallengeMatchesScheme`, `ConfidentialSourceRequiresSecretOutput`; `ALL`, `name`, `wire_code` `1_u8..=4_u8`), `HashingEffectProfile` (`PureInProcessDeterministic`; `ALL`, `name`, `wire_code` `1_u8`), `HashingCrashRepetition` (`SafeDeterministicReplay`; `ALL`, `name`, `wire_code` `1_u8`), and `HashingPostAdmissionRefusalBehavior` (`CanRaisePreEffectValueRefusalOnly`; `ALL`, `name`, `wire_code` `1_u8`).
//!   - Closed refusal-target identifiers (`ALL`, `name`, `wire_code`):
//!     - `HashingIdentifierCategory` (`Identifier`, `SecurityTier`, `CustomizationMode`, `ByteInputRole`, `OperationKind`; `1_u8..=5_u8`) and `HashingDeclarationSetField` (`ObjectRoles`, `DisclosureModes`, `CodecKinds`, `ByteInputRoles`, `CustomizationModes`, `CrossSlotRelations`; `1_u8..=6_u8`).
//!     - `HashingBoundedField` (`MaxPublicInputBytes`, `MaxSecretInputBytes`, `MaxSingleUseInputBytes`, `MaxVerifiedSliceBytes`, `MaxDomainTagBytes`, `MaxXofOutputBytes`, `MaxSecretXofOutputBytes`, `ByteInputMaxPayloadBytes`, `SliceMaxBytes`, `XofOutputByteLength`, `SecretInputDeclaredBytes`, `SecretXofDeclaredBytes`, `SingleUseDeclaredBytes`; `1_u8..=13_u8`).
//! - Owned single-family boundary product wrappers (each holding its closed `Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash` form descriptor computable from stage plan parameters and declarations alone alongside an additive-versioned private canonical encoding prefixed by `HashingEncodingVersion::V1.wire_tag()` (`1_u8`) within its `MAX_HASHING_*_ENCODED_BYTES` ceiling, constructed exclusively via `try_new`, and read exclusively via `decode_receipt` refusing mismatched descriptors with `FormDescriptorMismatch`, empty encodings across the seven `Vec<u8>`-framed wrappers with `EmptyCanonicalEncoding` — guarding byte-`0` access on the two `MIN_SECRET_BYTE_LENGTH = 1` `SecretWrapper`-backed wrappers via `.first().copied().ok_or(EmptyCanonicalEncoding)` — and `0_u8` or unrecognized version wire tags with `UnsupportedEncodingVersion { unsupported_wire_tag }` ahead of frame decoding):
//!   - `HashingByteInputProduct` (`Clone`, `Debug`, `PartialEq`, `Eq`):
//!     - Form descriptor and typed view: `HashingByteInputForm { input_role: HashingByteInputRole, max_payload_bytes: u32 }` (`max_payload_bytes <= MAX_HASHING_PUBLIC_INPUT_BYTES`, declaring a static pre-run byte ceiling rather than runtime payload length so form descriptors never read runtime payload values) and `HashingByteInputView { input_role: HashingByteInputRole, payload_bytes: Vec<u8> }` (`payload_bytes.len() <= usize::try_from(form.max_payload_bytes)`).
//!     - Operations: `HashingByteInputProduct::try_new(params: HashingByteInputProductConstructorParams) -> HashingByteInputProductTryNewReturn`, `form(&self) -> HashingByteInputForm`, and `decode_receipt(&self, params: DecodeHashingByteInputParams) -> DecodeHashingByteInputReturn`.
//!   - `HashingSecretInputProduct` (`Clone`):
//!     - Form descriptor and typed view: `HashingSecretInputForm { secret_form: SecretFormDescriptor }` (`declared_byte_length` in `1..=MAX_HASHING_SECRET_INPUT_BYTES`) and `HashingSecretInputView { secret_bytes: SecretWrapper }` (`secret_bytes.form_descriptor() == form.secret_form`), holding its `V1`-prefixed `HASHING_SECRET_INPUT_HEADER_BYTES`-headed canonical frame inside a private `SecretWrapper` (moving exact-capacity heap allocations directly into `SecretWrapper::try_new` zeroize-on-drop custody without intermediate secret copies), rendering only form-descriptor metadata in `Debug` and `Display`, and implementing constant-time `PartialEq` and `Eq` behind `#[cfg(any(test, feature = "test-support"))]`.
//!     - Operations: `HashingSecretInputProduct::try_new(params: HashingSecretInputProductConstructorParams) -> HashingSecretInputProductTryNewReturn`, `form`, `keyed_digest(&self, params: KeyedDigestParams<'_>) -> HashingKeyedDigestReturn`, and `decode_receipt(&self, params: DecodeHashingSecretInputParams) -> DecodeHashingSecretInputReturn`.
//!   - `HashingSingleUseInputProduct` (move-only, omitting `Clone` and `Copy`, `Send + Sync + 'static`):
//!     - Form descriptor and views: `HashingSingleUseInputForm { single_use_form: SingleUseFormDescriptor }` (`declared_byte_length` in `1..=MAX_HASHING_SINGLE_USE_INPUT_BYTES`), constructor view `HashingSingleUseInputView { single_use_input: SingleUseWrapper }`, and non-consuming borrowed receipt view `HashingSingleUseBorrowedView<'a> { single_use_form: SingleUseFormDescriptor, single_use_input: &'a SingleUseWrapper }` (`Debug`, plus `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`), pairing private `header_bytes: Vec<u8>` (`HASHING_SINGLE_USE_HEADER_BYTES` `8`-byte `V1`-prefixed canonical header within `MAX_HASHING_SINGLE_USE_HEADER_ENCODED_BYTES`) beside private `custodied_wrapper: SingleUseWrapper` so single-use bytes are never copied or consumed before output emission.
//!     - Operations: `HashingSingleUseInputProduct::try_new(params: HashingSingleUseInputProductConstructorParams) -> HashingSingleUseInputProductTryNewReturn` (`Result<HashingSingleUseInputProduct, HashingSingleUseEncodeError>` returning unconsumed `SingleUseWrapper` by move inside `HashingSingleUseEncodeError` on refusal), `form`,
//!       borrow-only `decode_receipt(&self, params: DecodeHashingSingleUseInputParams) -> DecodeHashingSingleUseInputReturn<'_>` (`Result<DecodeHashingSingleUseInputSuccessReturn<'_>, HashingDeclarationError>` over `DecodeHashingSingleUseInputSuccessReturn<'a> { view: HashingSingleUseBorrowedView<'a> }` with `Debug` and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`),
//!       `keyed_digest`, `commit_for_output_emission(self) -> SingleUseCommitReturn` (`SingleUseCommitMode::OutputEmission`), `into_unconsumed_single_use_wrapper(self) -> SingleUseWrapper`, form-descriptor-only `Debug`/`Display`, and `#[cfg(any(test, feature = "test-support"))]` `subtle::ConstantTimeEq`, `PartialEq`, and `Eq`.
//!   - `HashingSliceRangeProduct` (`Clone`, `Debug`, `PartialEq`, `Eq`):
//!     - Form descriptor and typed view: `HashingSliceRangeForm { max_slice_bytes: u32 }` (`max_slice_bytes <= MAX_VERIFIED_SLICE_BYTES`) and `HashingSliceRangeView { slice_start: u64, slice_byte_length: u32 }` (enforcing `slice_byte_length <= form.max_slice_bytes` and checked `slice_start.checked_add(u64::from(slice_byte_length)).is_some()`), with `try_new`, `form`, and `decode_receipt`.
//!   - `HashingVerifiedBytesProduct` (`Clone`, `Debug`, `PartialEq`, `Eq`):
//!     - Form descriptor: closed `HashingVerifiedBytesForm` (`PlaintextPublic { max_slice_bytes: u32 }`, `PlaintextKeyed { scheme_id: CommitmentSchemeId, max_slice_bytes: u32 }`, `Ciphertext { scheme_id: CommitmentSchemeId, max_slice_bytes: u32 }`, `Sidecar { scheme_id: CommitmentSchemeId, max_slice_bytes: u32 }`; `role`, `scheme_id`, `disclosure_mode`, `max_slice_bytes`, nonzero `variant_wire_code` `1_u8..=4_u8`, making `PlaintextAbsent`, `ClaimSet` slices, non-`CtMerkle512_4kV1` `PlaintextPublic`, and invalid role/disclosure pairings unrepresentable).
//!     - Typed view: closed `HashingVerifiedBytesView` (`PlaintextPublic { root, total_byte_length, slice_start, verified_bytes }`, `PlaintextKeyed { scheme_id, root, total_byte_length, slice_start, verified_bytes }`, `Ciphertext { scheme_id, root, total_byte_length, slice_start, verified_bytes }`, `Sidecar { scheme_id, root, total_byte_length, slice_start, verified_bytes }` over `scheme_id: CommitmentSchemeId`, `root: MerkleRoot`, `total_byte_length: u64`, `slice_start: u64`, and `verified_bytes: Vec<u8>`).
//!     - Conformance invariants and operations: enforces `usize::try_from(form.max_slice_bytes()) <= MAX_VERIFIED_SLICE_BYTES`, matching `(form, view)` variant and `scheme_id`, Option C1 `CtMerkle512_4kV1` on `PlaintextPublic` (`root.scheme_id() == form.scheme_id()`), `verified_bytes.len() <= usize::try_from(form.max_slice_bytes())`, and `0`-byte root-leaf versus checked non-empty `slice_start.checked_add(u64::try_from(verified_bytes.len()))` yielding `Some(slice_end)` with `slice_end <= total_byte_length`, with `try_new`, `form`, and `decode_receipt`.
//!   - `HashingCustodyAuditOutcomeProduct` (`Clone`, `Debug`, `PartialEq`, `Eq`):
//!     - Form descriptor and typed view: `HashingCustodyAuditOutcomeForm { scheme_id: CommitmentSchemeId }` and `HashingCustodyAuditOutcomeView { scheme_id: CommitmentSchemeId, challenge_nonce: [u8; CUSTODY_CHALLENGE_NONCE_BYTES], target_root: MerkleRoot, total_byte_length: u64, challenged_leaf_index: u64, verified_leaf_byte_length: u32 }` (enforcing non-zero `challenge_nonce`, `target_root.scheme_id() == form.scheme_id`, `challenged_leaf_index < form.scheme_id.total_leaf_count(total_byte_length)`, and exact `CommitmentSchemeId::expected_leaf_byte_length`), with `try_new`, `form`, and `decode_receipt`.
//!   - `HashingBytes64DigestProduct` (`Clone`, `Debug`, `PartialEq`, `Eq`):
//!     - Form descriptor and typed view: `HashingBytes64DigestForm { security_tier: HashingSecurityTier, customization_mode: HashingCustomizationMode }` and `HashingBytes64DigestView { security_tier: HashingSecurityTier, customization_mode: HashingCustomizationMode, digest_bytes: [u8; BYTES64_DIGEST_BYTE_LENGTH] }`, with `try_new`, `form`, and `decode_receipt`.
//!   - `HashingXofOutputProduct` (`Clone`, `Debug`, `PartialEq`, `Eq`):
//!     - Form descriptor and typed view: `HashingXofOutputForm { security_tier: HashingSecurityTier, customization_mode: HashingCustomizationMode, output_byte_length: u32 }` (`1..=MAX_HASHING_XOF_OUTPUT_BYTES`) and `HashingXofOutputView { security_tier: HashingSecurityTier, customization_mode: HashingCustomizationMode, output_bytes: Vec<u8> }` (`output_bytes.len() == usize::try_from(form.output_byte_length)`), with `try_new`, `form`, and `decode_receipt`.
//!   - `HashingSecretXofOutputProduct` (`Clone`):
//!     - Form descriptor and typed view: `HashingSecretXofOutputForm { security_tier: HashingSecurityTier, customization_mode: HashingCustomizationMode, output_secret_form: SecretFormDescriptor }` (`declared_byte_length` in `1..=MAX_HASHING_SECRET_XOF_OUTPUT_BYTES`) and `HashingSecretXofOutputView { security_tier: HashingSecurityTier, customization_mode: HashingCustomizationMode, output_secret: SecretWrapper }`, holding its `V1`-prefixed `HASHING_SECRET_XOF_HEADER_BYTES`-headed canonical frame inside a private `SecretWrapper`, exposing `try_new`, `form`, `keyed_digest`, `decode_receipt`, secret-free `Debug`/`Display`, and `#[cfg(any(test, feature = "test-support"))]` constant-time `PartialEq` and `Eq`.
//! - Secret-free uniquely owned thread-safe errors (`std::error::Error`, `Send + Sync + 'static`):
//!   - `HashingDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`):
//!     - Dependency, version, and identifier admissions: `SecretWrapper(SecretWrapperError)`, `SingleUseWrapper(SingleUseWrapperError)`, `MerkleCommitment(MerkleCommitmentError)`, `EmptyCanonicalEncoding`, `UnsupportedEncodingVersion { unsupported_wire_tag: u8 }`, `EncodedFrameExceedsCeiling { max_encoded_bytes: usize, actual_encoded_bytes: usize }`, `TruncatedCanonicalFrame { minimum_bytes: usize, actual_bytes: usize }`, `UnrecognizedIdentifierName { category: HashingIdentifierCategory, unrecognized_name: String }`, and `UnrecognizedIdentifierWireCode { category: HashingIdentifierCategory, unrecognized_wire_code: u8 }`.
//!     - Domain and bound refusals: `EmptyDomainTagForSeparatedMode`, `DomainTagExceedsMaximum { max_bytes: usize, actual_bytes: usize }`, `FormBoundOutOfRange { field: HashingBoundedField, min_bytes: usize, max_bytes: usize, actual_bytes: usize }`, `PayloadExceedsFormBound { max_bytes: usize, actual_bytes: usize }`, `PayloadByteLengthMismatch { expected_bytes: usize, actual_bytes: usize }`, `FormDescriptorMismatch`, `ViewDoesNotMatchForm`, and `EncodedHeaderTagMismatch`.
//!     - Slice, Option C1, custody-challenge, and declaration refusals: `SliceOffsetOverflow { slice_start: u64, slice_byte_length: u32 }`, `VerifiedSliceOutOfObjectBounds { total_byte_length: u64, slice_start: u64, slice_byte_length: usize }`, `PublicOrClaimSetRequiresCtMerkle512 { actual_scheme_id: CommitmentSchemeId }`, `AllZeroCustodyChallengeNonce`, `CustodyChallengeLeafOutOfBounds { total_leaf_count: u64, challenged_leaf_index: u64 }`, `CustodyChallengeLeafLengthMismatch { expected_leaf_bytes: u32, actual_leaf_bytes: u32 }`, and `EmptyMemberDeclarationSet { field: HashingDeclarationSetField }`.
//!   - `HashingSingleUseEncodeError` (move-only, omitting `Clone` and `Copy`, `Debug`, `Display`, `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`) carrying `reason: HashingDeclarationError` and private `unconsumed_input: SingleUseWrapper`, exposing `reason(&self) -> &HashingDeclarationError` and consuming `into_unconsumed_input(self) -> SingleUseWrapper`.
//! - Family stage plan parameters, boundary envelopes, slot-inheritance projection, and static member declaration (every closed form/plan/inheritance type deriving `PartialOrd, Ord`):
//!   - `HashingXofOutputTarget` (`PublicBytes { output_byte_length: u32 }`, `SecretMaterial { output_secret_form: SecretFormDescriptor }`) and `HashingStagePlanParams` (`CommitMerkle { target_root_form: MerkleRootForm, emit_outboard: bool }`, `ExtractVerifiedSlice { max_slice_bytes: u32 }`, `VerifySliceProof { max_slice_bytes: u32 }`, `AnswerCustodyChallenge { output_codec_kind: MerkleCodecKind }`, `AuditCustodyResponse`, `DigestBytes64 { expected_security_tier: HashingSecurityTier, domain_tag: HashingDomainTag, secret_output_form: Option<SecretFormDescriptor> }`, `ExpandXof { expected_security_tier: HashingSecurityTier, domain_tag: HashingDomainTag, output_target: HashingXofOutputTarget }`), exposing `operation_kind(&self) -> HashingOperationKind`.
//!   - `HashingDigestSourceForm` (`PublicBytes(HashingByteInputForm)`, `SecretMaterial(HashingSecretInputForm)`, `SingleUseMaterial(HashingSingleUseInputForm)`) and move-aware `HashingDigestSourceInput` (`PublicBytes(HashingByteInputProduct)`, `SecretMaterial(HashingSecretInputProduct)`, `SingleUseMaterial(HashingSingleUseInputProduct)`) with `form(&self) -> HashingDigestSourceForm` and `into_unconsumed_single_use_wrapper(self) -> Option<SingleUseWrapper>`.
//!   - `HashingInputForm` and `HashingInput` spanning all `HashingOperationKind` arms:
//!     - `HashingInputForm` (`CommitMerkle { payload_bytes: HashingByteInputForm, verification_secret: Option<MerkleVerificationSecretForm> }`, `ExtractVerifiedSlice { object_bytes: HashingByteInputForm, outboard: MerkleOutboardForm, slice_range: HashingSliceRangeForm, verification_secret: Option<MerkleVerificationSecretForm> }`, `VerifySliceProof { expected_root: MerkleRootForm, candidate_slice: MerkleVerifiedSliceForm, verification_secret: Option<MerkleVerificationSecretForm> }`,
//!       `AnswerCustodyChallenge { object_bytes: HashingByteInputForm, outboard: Option<MerkleOutboardForm>, challenge_request: MerkleCustodyChallengeForm, verification_secret: Option<MerkleVerificationSecretForm> }`, `AuditCustodyResponse { challenge_request: MerkleCustodyChallengeForm, audit_packet: MerkleCustodyChallengeForm, verification_secret: Option<MerkleVerificationSecretForm> }`, `DigestBytes64 { public_prefix: Option<HashingByteInputForm>, source: HashingDigestSourceForm }`, `ExpandXof { public_prefix: Option<HashingByteInputForm>, source: HashingDigestSourceForm }`), exposing `HashingInputForm::operation_kind(&self) -> HashingOperationKind`.
//!     - `HashingInput` (`CommitMerkle { payload_bytes: HashingByteInputProduct, verification_secret: Option<MerkleVerificationSecretProduct> }`, `ExtractVerifiedSlice { object_bytes: HashingByteInputProduct, outboard: MerkleOutboardProduct, slice_range: HashingSliceRangeProduct, verification_secret: Option<MerkleVerificationSecretProduct> }`, `VerifySliceProof { expected_root: MerkleRootProduct, candidate_slice: MerkleVerifiedSliceProduct, verification_secret: Option<MerkleVerificationSecretProduct> }`,
//!       `AnswerCustodyChallenge { object_bytes: HashingByteInputProduct, outboard: Option<MerkleOutboardProduct>, challenge_request: MerkleCustodyChallengeProduct, verification_secret: Option<MerkleVerificationSecretProduct> }`, `AuditCustodyResponse { challenge_request: MerkleCustodyChallengeProduct, audit_packet: MerkleCustodyChallengeProduct, verification_secret: Option<MerkleVerificationSecretProduct> }`, `DigestBytes64 { public_prefix: Option<HashingByteInputProduct>, source: HashingDigestSourceInput }`, `ExpandXof { public_prefix: Option<HashingByteInputProduct>, source: HashingDigestSourceInput }`), exposing `HashingInput::form(&self) -> HashingInputForm` and `HashingInput::into_unconsumed_single_use_wrappers(self) -> Vec<SingleUseWrapper>`.
//!   - `HashingDigestOutputForm` (`PublicDigest(HashingBytes64DigestForm)`, `SecretDigest(HashingSecretXofOutputForm)`) / `HashingDigestOutput` (`PublicDigest(HashingBytes64DigestProduct)`, `SecretDigest(HashingSecretXofOutputProduct)` with `declared_byte_length == BYTES64_DIGEST_BYTE_LENGTH`, exposing `form(&self) -> HashingDigestOutputForm`), and `HashingXofOutputEnvelopeForm` (`PublicStream(HashingXofOutputForm)`, `SecretStream(HashingSecretXofOutputForm)`) / `HashingXofOutputEnvelope` (`PublicStream(HashingXofOutputProduct)`, `SecretStream(HashingSecretXofOutputProduct)`, exposing `form(&self) -> HashingXofOutputEnvelopeForm`).
//!   - `HashingFormInheritanceRule { property: HashingInheritedProperty, source_slot: HashingInputSlot }` and `HashingOutputForm` (`CommitMerkle { root: MerkleRootForm, outboard: Option<MerkleOutboardForm> }`, `ExtractVerifiedSlice { verified_slice: MerkleVerifiedSliceForm }`, `VerifySliceProof { verified_bytes: HashingVerifiedBytesForm }`, `AnswerCustodyChallenge { audit_packet: MerkleCustodyChallengeForm }`, `AuditCustodyResponse { outcome: HashingCustodyAuditOutcomeForm }`, `DigestBytes64 { digest: HashingDigestOutputForm }`, `ExpandXof { xof_output: HashingXofOutputEnvelopeForm }`), exposing `HashingOutputForm::operation_kind` and `HashingOutputForm::inherited_properties(&self) -> BTreeSet<HashingFormInheritanceRule>` (declaring exact input-slot provenance for every inherited output property).
//!   - `HashingOutput` (`CommitMerkle { root: MerkleRootProduct, outboard: Option<MerkleOutboardProduct> }`, `ExtractVerifiedSlice { verified_slice: MerkleVerifiedSliceProduct }`, `VerifySliceProof { verified_bytes: HashingVerifiedBytesProduct }`, `AnswerCustodyChallenge { audit_packet: MerkleCustodyChallengeProduct }`, `AuditCustodyResponse { outcome: HashingCustodyAuditOutcomeProduct }`, `DigestBytes64 { digest: HashingDigestOutput }`, `ExpandXof { xof_output: HashingXofOutputEnvelope }`), exposing `HashingOutput::form(&self) -> HashingOutputForm`, with `PartialEq` and `Eq` on secret- or single-use-bearing envelopes gated behind `#[cfg(any(test, feature = "test-support"))]`.
//!   - Uninhabited `HashingInnerSelection` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, proving at the type level that leaf in-process hashing concretes declare zero inner family calls), `HashingMemberDeclarationConstructorParams` (`Clone`, `Debug`, `PartialEq`, `Eq`), and `HashingMemberDeclaration` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) constructed exclusively via `HashingMemberDeclaration::try_new(params: HashingMemberDeclarationConstructorParams) -> HashingMemberDeclarationTryNewReturn`:
//!     - Identity, security, capability-set, and capacity-ceiling fields: `identifier: HashingIdentifier`, `commitment_scheme_id: CommitmentSchemeId`, and `security_tier: HashingSecurityTier`, non-empty `BTreeSet` capability sets (`accepted_object_roles: BTreeSet<MerkleObjectRole>`, `accepted_disclosure_modes: BTreeSet<PlaintextRootDisclosureMode>`, `accepted_codec_kinds: BTreeSet<MerkleCodecKind>`, `accepted_byte_input_roles: BTreeSet<HashingByteInputRole>`, `accepted_customization_modes: BTreeSet<HashingCustomizationMode>`, `cross_slot_relations: BTreeSet<HashingCrossSlotRelation>`), and seven non-zero `usize` capacity-ceiling fields (`max_public_input_bytes: usize`, `max_secret_input_bytes: usize`, `max_single_use_input_bytes: usize`, `max_verified_slice_bytes: usize`, `max_domain_tag_bytes: usize`, `max_xof_output_bytes: usize`, `max_secret_xof_output_bytes: usize`) bounded by `MAX_HASHING_*` and `MAX_VERIFIED_SLICE_BYTES`.
//!     - Admission invariants and fixed leaf properties: enforces Option C1 exclusion of `PlaintextRootDisclosureMode::Public` and `MerkleObjectRole::ClaimSet` whenever `commitment_scheme_id != CommitmentSchemeId::CtMerkle512_4kV1`, non-empty `BTreeSet` capability sets, and non-zero bounded byte ceilings, and fixes private empty `inner_selections: BTreeSet<HashingInnerSelection>`, `effect_profile: HashingEffectProfile` (`PureInProcessDeterministic`), `crash_repetition: HashingCrashRepetition` (`SafeDeterministicReplay`), and `post_admission_refusal_behavior: HashingPostAdmissionRefusalBehavior` (`CanRaisePreEffectValueRefusalOnly`).
//!     - Read-only accessors: `identifier`, `commitment_scheme_id`, `security_tier`, `accepted_object_roles`, `accepted_disclosure_modes`, `accepted_codec_kinds`, `accepted_byte_input_roles`, `accepted_customization_modes`, `cross_slot_relations`, `max_public_input_bytes`, `max_secret_input_bytes`, `max_single_use_input_bytes`, `max_verified_slice_bytes`, `max_domain_tag_bytes`, `max_xof_output_bytes`, `max_secret_xof_output_bytes`, `inner_selections`, `effect_profile`, `crash_repetition`, and `post_admission_refusal_behavior`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` and `build_<type>` builders for all owned structs, constructor params, decode params, decode return structs, views, envelopes, `HashingDomainTag`, and `HashingMemberDeclaration`.
//!   - Multi-sample deterministic seeded `proptest` form builders and sample-batch emitters (`HashingFormSampleParams` + `Overrides` + `build_hashing_form_sample_params`) covering every closed form-descriptor variant, `0`-byte / `1`-byte / leaf / ceiling boundary extremes, and seeded interior ranges across all nine single-family boundary products:
//!     - Input and range generators: `arb_hashing_byte_input_product`, `build_hashing_byte_input_form_samples`, `arb_hashing_secret_input_product`, `build_hashing_secret_input_form_samples`, `arb_hashing_single_use_input_product`, `build_hashing_single_use_input_form_samples`, `arb_hashing_slice_range_product`, and `build_hashing_slice_range_form_samples`.
//!     - Output generators: `arb_hashing_verified_bytes_product`, `build_hashing_verified_bytes_form_samples`, `arb_hashing_custody_audit_outcome_product`, `build_hashing_custody_audit_outcome_form_samples`, `arb_hashing_bytes64_digest_product`, `build_hashing_bytes64_digest_form_samples`, `arb_hashing_xof_output_product`, `build_hashing_xof_output_form_samples`, `arb_hashing_secret_xof_output_product`, and `build_hashing_secret_xof_output_form_samples`.
//!   - Shrinking malformed-encoding `proptest` generators (`arb_malformed_hashing_byte_input_product`, `arb_malformed_hashing_secret_input_product`, `arb_malformed_hashing_single_use_input_product`, `arb_malformed_hashing_slice_range_product`, `arb_malformed_hashing_verified_bytes_product`, `arb_malformed_hashing_custody_audit_outcome_product`, `arb_malformed_hashing_bytes64_digest_product`, `arb_malformed_hashing_xof_output_product`, and `arb_malformed_hashing_secret_xof_output_product`):
//!     Composes empty encodings across the seven `Vec<u8>`-framed wrappers (including empty `header_bytes` on `HashingSingleUseInputProduct`), over-ceiling frames (including `header_bytes` exceeding `MAX_HASHING_SINGLE_USE_HEADER_ENCODED_BYTES`), unsupported `HashingEncodingVersion` wire tags (`0_u8` and `2_u8..=u8::MAX` across all nine wrappers), truncated or trailing-byte frames, invalid or mismatched header/variant/scheme wire tags (including `variant_wire_code` outside `1_u8..=4_u8` and `Blake3Bao1k` wire code on `PlaintextPublic`), length-prefix and bound violations, `u64` offset overflows, and all-zero or non-canonical `MerkleRoot` and `challenge_nonce` corruptions under valid form descriptors.
//!   - Four-slot product-form conformance runner `run_hashing_declaration_form_conformance(deps: &HashingFormConformanceDeps, params: HashingFormConformanceParams, payload: HashingFormConformancePayload) -> HashingFormConformanceReturn` (`HashingFormConformanceFn`, `mock_run_hashing_declaration_form_conformance`):
//!     Replays persisted `HashingFormConformanceRegressionCase` fixtures (`HashingFormConformanceCaseSubject` covering all nine single-family product wrappers) ahead of new seeded `proptest` cases alongside `FileFailurePersistence::SourceParallel("proptest-regressions")`, reporting `HashingFormConformanceSuccessReturn` or `HashingFormConformanceError` keyed by closed `HashingFormConformanceCheck` (`ValidFormRoundTrip`, `EmptyEncodingRefused`, `UnsupportedVersionRejected`, `MalformedPayloadDenied`, `SingleUseRecoveryPreserved`; `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `ALL`, `name`).
//!     Covers valid round-trip equality (`ValidFormRoundTrip`), empty-encoding refusal across the seven `Vec<u8>`-framed wrappers (`EmptyEncodingRefused`), unsupported-version wire-tag refusal (`UnsupportedVersionRejected`), shrinking malformed-encoding refusal (`MalformedPayloadDenied`), and unconsumed single-use recovery preservation (`SingleUseRecoveryPreserved`) with zero shared prefix or suffix across variants.
//! - Coverage-guided fuzz target `fuzz/fuzz_targets/declaration.rs` in `packages/hashing-port/fuzz` (`CR-02`, `CR-11`, `PR-02`):
//!   Exercises `decode_receipt` across all nine single-family boundary product wrappers, `try_from_name` and `try_from_wire_code` across `HashingIdentifier`, `HashingSecurityTier`, `HashingCustomizationMode`, `HashingByteInputRole`, and `HashingOperationKind`, `HashingEncodingVersion::try_from_wire_tag`, `HashingDomainTag::try_new`, and `HashingMemberDeclaration::try_new` through the public and `test-support` surface alone, seeded from the nine `arb_malformed_hashing_*` generators with every reduced failing input persisted as a regression fixture replayed by the unit tests.
//!
//! Branches (boundary admissions (`try_from_name`, `try_from_wire_code`) across `HashingIdentifier`, `HashingSecurityTier`, `HashingCustomizationMode`, `HashingByteInputRole`, and `HashingOperationKind`, closed spellings and wire codes (`name`, `wire_code`) across those five enums plus `HashingInputSlot`, `HashingInheritedProperty`, `HashingCrossSlotRelation`, `HashingEffectProfile`, `HashingCrashRepetition`, `HashingPostAdmissionRefusalBehavior`, `HashingIdentifierCategory`, `HashingBoundedField`, and `HashingDeclarationSetField`, and `HashingFormConformanceCheck::name`):
//! - `BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE`: Condition: `self` is any closed variant of `HashingIdentifier` or any sibling closed identifier, descriptor, or refusal-target enum in this module (or `HashingFormConformanceCheck` for `name`).
//!   Decision: exhaustive `match` maps each variant to its distinct canonical snake-case `&'static str` spelling (`name`) or distinct nonzero `u8` discriminant (`wire_code`, reserving `0_u8`).
//!   Dependency: none.
//!   Outcome: returns the variant's canonical `&'static str` spelling or nonzero `u8` wire code.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` on `HashingIdentifier`, `HashingSecurityTier`, `HashingCustomizationMode`, `HashingByteInputRole`, or `HashingOperationKind` matches `variant.name()` for a variant in the target identifier's `ALL` slice.
//!   Decision: compares `name` against `Self::name` across `Self::ALL`.
//!   Dependency: `Self::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target boundary-admitted identifier's `ALL` slice.
//!   Decision: exhausts `Self::ALL` without match and fails closed with the target's `HashingIdentifierCategory`.
//!   Dependency: `Self::name`.
//!   Outcome: returns `Err(HashingDeclarationError::UnrecognizedIdentifierName { category, unrecognized_name: name.to_owned() })` with `category: HashingIdentifierCategory` (`Identifier`, `SecurityTier`, `CustomizationMode`, `ByteInputRole`, or `OperationKind`).
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: boundary `wire_code` on `HashingIdentifier`, `HashingSecurityTier`, `HashingCustomizationMode`, `HashingByteInputRole`, or `HashingOperationKind` matches `variant.wire_code()` for a variant in the target identifier's `ALL` slice.
//!   Decision: compares `wire_code` against `Self::wire_code` across `Self::ALL`.
//!   Dependency: `Self::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`: Condition: boundary `wire_code` is `0_u8` or outside the target boundary-admitted identifier's declared nonzero wire codes.
//!   Decision: exhausts `Self::ALL` without match and fails closed with the target's `HashingIdentifierCategory`.
//!   Dependency: `Self::wire_code`.
//!   Outcome: returns `Err(HashingDeclarationError::UnrecognizedIdentifierWireCode { category, unrecognized_wire_code: wire_code })` with `category: HashingIdentifierCategory` (`Identifier`, `SecurityTier`, `CustomizationMode`, `ByteInputRole`, or `OperationKind`).
//!
//! Branches (`HashingEncodingVersion::name`, `wire_tag`, `try_from_wire_tag`, and `TryFrom<u8>`):
//! - `BRANCH-ENCODING-VERSION-METADATA`: Condition: `self` is `HashingEncodingVersion::V1`.
//!   Decision: exhaustive `match` maps `V1` to `"v1"` for `name` and `1_u8` for `wire_tag`.
//!   Dependency: none.
//!   Outcome: returns `"v1"` or `1_u8`.
//! - `BRANCH-ENCODING-VERSION-ADMIT-KNOWN-TAG`: Condition: `wire_tag == 1_u8`.
//!   Decision: matches `wire_tag` against `HashingEncodingVersion::wire_tag` across `HashingEncodingVersion::ALL`.
//!   Dependency: `HashingEncodingVersion::wire_tag`.
//!   Outcome: returns `Ok(HashingEncodingVersion::V1)`.
//! - `BRANCH-ENCODING-VERSION-REFUSE-UNSUPPORTED-TAG`: Condition: `wire_tag` is `0_u8` or greater than `1_u8`.
//!   Decision: refuses `0_u8` and unrecognized version wire tags as a value refusal ahead of frame decoding.
//!   Dependency: `HashingEncodingVersion::wire_tag`.
//!   Outcome: returns `Err(HashingDeclarationError::UnsupportedEncodingVersion { unsupported_wire_tag: wire_tag })`.
//!
//! Branches (`HashingDomainTag::try_new`, `customization_mode`, and `as_bytes`):
//! - `BRANCH-DOMAIN-TAG-UNCUSTOMIZED`: Condition: `HashingDomainTag::try_new` receives `params.customization_mode == HashingCustomizationMode::Uncustomized` with empty `params.tag_bytes`.
//!   Decision: constructs an uncustomized domain tag holding `0` bytes and `HashingCustomizationMode::Uncustomized`.
//!   Dependency: none.
//!   Outcome: returns `Ok(HashingDomainTag)` whose `customization_mode()` is `Uncustomized` and `as_bytes()` is `&[]`.
//! - `BRANCH-DOMAIN-TAG-MODE-EMPTY-MISMATCH`: Condition: `HashingDomainTag::try_new` receives `DomainSeparated` with `tag_bytes.is_empty()`, or `Uncustomized` with `!tag_bytes.is_empty()`.
//!   Decision: refuses empty customization bytes under `DomainSeparated` and non-empty bytes under `Uncustomized` so domain separation is never silently omitted or ignored.
//!   Dependency: none.
//!   Outcome: returns `Err(HashingDeclarationError::EmptyDomainTagForSeparatedMode)` or `Err(HashingDeclarationError::ViewDoesNotMatchForm)`.
//! - `BRANCH-DOMAIN-TAG-EXCEEDS-MAXIMUM`: Condition: `params.tag_bytes.len() > MAX_HASHING_DOMAIN_TAG_BYTES` (`256`).
//!   Decision: rejects oversized domain tag exceeding `MAX_HASHING_DOMAIN_TAG_BYTES`.
//!   Dependency: none.
//!   Outcome: returns `Err(HashingDeclarationError::DomainTagExceedsMaximum { max_bytes: MAX_HASHING_DOMAIN_TAG_BYTES, actual_bytes: params.tag_bytes.len() })`.
//! - `BRANCH-DOMAIN-TAG-SEPARATED-VALID`: Condition: `params.customization_mode == HashingCustomizationMode::DomainSeparated` and `params.tag_bytes.len()` lies in `1..=MAX_HASHING_DOMAIN_TAG_BYTES`.
//!   Decision: stores owned `tag_bytes` with `HashingCustomizationMode::DomainSeparated`.
//!   Dependency: none.
//!   Outcome: returns `Ok(HashingDomainTag)` exposing `HashingCustomizationMode::DomainSeparated` and `&[u8]`.
//!
//! Branches (`HashingVerifiedBytesForm`, `HashingStagePlanParams`, `HashingDigestSourceInput`, `HashingInputForm`, `HashingInput`, `HashingDigestOutput`, `HashingXofOutputEnvelope`, `HashingOutputForm`, and `HashingOutput` projections and single-use recovery):
//! - `BRANCH-ENVELOPE-OPERATION-AND-FORM-PROJECTION`: Condition: metadata, `operation_kind`, or `form` is queried on any closed variant of `HashingVerifiedBytesForm` (`role`, `scheme_id`, `disclosure_mode`, `max_slice_bytes`, `variant_wire_code`), `HashingStagePlanParams`, `HashingInputForm`, `HashingDigestSourceInput`, `HashingInput`, `HashingDigestOutput`, `HashingXofOutputEnvelope`, `HashingOutputForm`, or `HashingOutput` (or test-configuration `PartialEq::eq` compares two envelopes).
//!   Decision: exhaustive `match` projects `HashingVerifiedBytesForm` variants onto their closed `(role, scheme_id, disclosure_mode, max_slice_bytes, variant_wire_code)` metadata (`PlaintextPublic` fixed to `CommitmentSchemeId::CtMerkle512_4kV1`), maps stage/input/output forms onto `HashingOperationKind`, or delegates `.form()` to carried product wrappers (comparing carried wrappers using constant-time equality on secret and single-use variants under `#[cfg(any(test, feature = "test-support"))]`).
//!   Dependency: `MerkleRootProduct::form`, `MerkleVerificationSecretProduct::form`, `MerkleOutboardProduct::form`, `MerkleVerifiedSliceProduct::form`, `MerkleCustodyChallengeProduct::form`, and single-family product `form` / `eq` accessors.
//!   Outcome: returns the deterministic closed form metadata, `HashingOperationKind`, `HashingDigestSourceForm`, `HashingInputForm`, `HashingDigestOutputForm`, `HashingXofOutputEnvelopeForm`, `HashingOutputForm`, or test-configuration `bool`.
//! - `BRANCH-INPUT-RECOVERY-SINGLE-USE-PRESENT`: Condition: `into_unconsumed_single_use_wrappers` (or `HashingDigestSourceInput::into_unconsumed_single_use_wrapper`) is invoked on `DigestBytes64` or `ExpandXof` carrying `HashingDigestSourceInput::SingleUseMaterial(product)`.
//!   Decision: moves the unconsumed `SingleUseWrapper` out of `product` without copying or committing its payload.
//!   Dependency: `HashingSingleUseInputProduct::into_unconsumed_single_use_wrapper`.
//!   Outcome: returns `vec![single_use_wrapper]` (or `Some(single_use_wrapper)`).
//! - `BRANCH-INPUT-RECOVERY-NO-SINGLE-USE`: Condition: `into_unconsumed_single_use_wrappers` is invoked on any `HashingInput` arm carrying only public or multi-use `SecretWrapper` products.
//!   Decision: exhaustive `match` confirms zero `SingleUseWrapper` custody is held by the input envelope.
//!   Dependency: none.
//!   Outcome: returns an empty `Vec<SingleUseWrapper>` (or `None`).
//! - `BRANCH-OUTPUT-INHERITED-PROPERTIES-FROM-SLOTS`: Condition: `HashingOutputForm::inherited_properties` is queried on `ExtractVerifiedSlice`, `VerifySliceProof`, `AnswerCustodyChallenge`, or `AuditCustodyResponse`.
//!   Decision: exhaustive `match` declares `ObjectRole`, `CommitmentScheme`, `DisclosureMode`, and `CodecKind` inherited from `HashingInputSlot::Outboard` on `ExtractVerifiedSlice`; `ObjectRole`, `CommitmentScheme`, and `DisclosureMode` from `HashingInputSlot::ExpectedRoot` on `VerifySliceProof`; and `CommitmentScheme` from `HashingInputSlot::ChallengeRequest` on `AnswerCustodyChallenge` and `AuditCustodyResponse`.
//!   Dependency: none.
//!   Outcome: returns the non-empty `BTreeSet<HashingFormInheritanceRule>` naming each inherited property and its source slot.
//! - `BRANCH-OUTPUT-INHERITED-PROPERTIES-PLAN-FIXED`: Condition: `HashingOutputForm::inherited_properties` is queried on `CommitMerkle`, `DigestBytes64`, or `ExpandXof`.
//!   Decision: exhaustive `match` identifies that all output form properties are fixed directly by `HashingStagePlanParams` and `HashingMemberDeclaration`.
//!   Dependency: none.
//!   Outcome: returns an empty `BTreeSet<HashingFormInheritanceRule>`.
//!
//! Branches (`HashingMemberDeclaration::try_new` and declaration accessors):
//! - `BRANCH-MEMBER-DECLARATION-OPTION-C1-VIOLATION`: Condition: `params.commitment_scheme_id != CommitmentSchemeId::CtMerkle512_4kV1` and `params.accepted_disclosure_modes` contains `PlaintextRootDisclosureMode::Public` or `params.accepted_object_roles` contains `MerkleObjectRole::ClaimSet`.
//!   Decision: enforces Option C1 universal `CtMerkle512_4kV1` ownership over `Public` `asset_root`, local CAS, and `ClaimSet` commitments by refusing non-`CtMerkle512_4kV1` declarations claiming them.
//!   Dependency: none.
//!   Outcome: returns `Err(HashingDeclarationError::PublicOrClaimSetRequiresCtMerkle512 { actual_scheme_id: params.commitment_scheme_id })`.
//! - `BRANCH-MEMBER-DECLARATION-EMPTY-SET`: Condition: any required accepted-form or relation `BTreeSet` (`accepted_object_roles`, `accepted_disclosure_modes`, `accepted_codec_kinds`, `accepted_byte_input_roles`, `accepted_customization_modes`, `cross_slot_relations`) is empty.
//!   Decision: refuses underspecified empty capability sets before fold admission (`BTreeSet` fields make duplicate entries unrepresentable by type).
//!   Dependency: none.
//!   Outcome: returns `Err(HashingDeclarationError::EmptyMemberDeclarationSet { field })` with `field: HashingDeclarationSetField` (`ObjectRoles`, `DisclosureModes`, `CodecKinds`, `ByteInputRoles`, `CustomizationModes`, or `CrossSlotRelations`).
//! - `BRANCH-MEMBER-DECLARATION-BOUND-OUT-OF-RANGE`: Condition: any declared capacity ceiling (`max_public_input_bytes`, `max_secret_input_bytes`, `max_single_use_input_bytes`, `max_verified_slice_bytes`, `max_domain_tag_bytes`, `max_xof_output_bytes`, `max_secret_xof_output_bytes`) is `0` or exceeds its corresponding `MAX_HASHING_*` / `MAX_VERIFIED_SLICE_BYTES` family ceiling.
//!   Decision: refuses zero-capacity or over-ceiling member bounds.
//!   Dependency: none.
//!   Outcome: returns `Err(HashingDeclarationError::FormBoundOutOfRange { field, min_bytes: 1, max_bytes, actual_bytes })` with `field: HashingBoundedField` (`MaxPublicInputBytes`, `MaxSecretInputBytes`, `MaxSingleUseInputBytes`, `MaxVerifiedSliceBytes`, `MaxDomainTagBytes`, `MaxXofOutputBytes`, or `MaxSecretXofOutputBytes`).
//! - `BRANCH-MEMBER-DECLARATION-VALID`: Condition: `params` satisfies Option C1 scheme restrictions, non-empty capability `BTreeSet`s, and in-range capacity bounds.
//!   Decision: constructs `HashingMemberDeclaration` fixing `inner_selections: BTreeSet::new()`, `HashingEffectProfile::PureInProcessDeterministic`, `HashingCrashRepetition::SafeDeterministicReplay`, and `HashingPostAdmissionRefusalBehavior::CanRaisePreEffectValueRefusalOnly`, projected deterministically through its read-only `&BTreeSet<...>` and scalar accessors.
//!   Dependency: none.
//!   Outcome: returns `Ok(HashingMemberDeclaration)`.
//!
//! Branches (`HashingByteInputProduct::try_new`, `form`, and `decode_receipt`):
//! - `BRANCH-BYTE-INPUT-ENCODE-REFUSAL`: Condition: `usize::try_from(params.form.max_payload_bytes)` exceeds `MAX_HASHING_PUBLIC_INPUT_BYTES`, `params.view.input_role != params.form.input_role`, or `params.view.payload_bytes.len() > usize::try_from(params.form.max_payload_bytes)`.
//!   Decision: rejects over-ceiling `max_payload_bytes`, mismatched `input_role`, or payload exceeding `form.max_payload_bytes` before frame serialization.
//!   Dependency: none.
//!   Outcome: returns `Err(HashingDeclarationError::FormBoundOutOfRange { field: HashingBoundedField::ByteInputMaxPayloadBytes, min_bytes: 0, max_bytes: MAX_HASHING_PUBLIC_INPUT_BYTES, actual_bytes })`, `Err(HashingDeclarationError::ViewDoesNotMatchForm)`, or `Err(HashingDeclarationError::PayloadExceedsFormBound { max_bytes, actual_bytes })`.
//! - `BRANCH-BYTE-INPUT-ENCODE-SUCCESS`: Condition: `params.form.max_payload_bytes <= MAX_HASHING_PUBLIC_INPUT_BYTES`, `params.view.input_role == params.form.input_role`, and `params.view.payload_bytes.len() <= usize::try_from(params.form.max_payload_bytes)`.
//!   Decision: writes `[HashingEncodingVersion::V1.wire_tag(), input_role.wire_code(), u32le(max_payload_bytes), u32le(payload_len), ..payload_bytes]` using checked capacity and stores `(params.form, canonical_bytes)` privately (`form(&self)` returning `self.form`).
//!   Dependency: `HashingEncodingVersion::wire_tag`, `HashingByteInputRole::wire_code`.
//!   Outcome: returns `Ok(HashingByteInputProduct)`.
//! - `BRANCH-BYTE-INPUT-DECODE-PRECHECK-REFUSAL`: Condition: `self.form != params.accepted_form`, `self.canonical_bytes.is_empty()`, `self.canonical_bytes.len() > MAX_HASHING_PUBLIC_INPUT_ENCODED_BYTES`, or `self.canonical_bytes[0]` fails `HashingEncodingVersion::try_from_wire_tag`.
//!   Decision: refuses mismatched descriptor, empty encoding, over-ceiling encoding, or unsupported version wire tag ahead of `V1` frame parsing.
//!   Dependency: `HashingEncodingVersion::try_from_wire_tag`.
//!   Outcome: returns `Err(HashingDeclarationError)` (`FormDescriptorMismatch`, `EmptyCanonicalEncoding`, `EncodedFrameExceedsCeiling`, or `UnsupportedEncodingVersion`).
//! - `BRANCH-BYTE-INPUT-DECODE-FRAME-REFUSAL`: Condition: `self.form == params.accepted_form`, `self.canonical_bytes[0]` admits `V1`, and `self.canonical_bytes` is shorter than the `10`-byte `V1` header, carries an unrecognized header `input_role` wire code or a header `input_role` or `max_payload_bytes` unequal to `params.accepted_form`, declares `max_payload_bytes` exceeding `MAX_HASHING_PUBLIC_INPUT_BYTES`, declares `payload_len > max_payload_bytes`, or has `self.canonical_bytes.len()` unequal to checked `10 + payload_len`.
//!   Decision: enforces exact `V1` header agreement, `MAX_HASHING_PUBLIC_INPUT_BYTES` ceiling, `payload_len <= max_payload_bytes`, and exact trailing-byte-free frame length.
//!   Dependency: `HashingByteInputRole::try_from_wire_code`.
//!   Outcome: returns `Err(HashingDeclarationError)` (`TruncatedCanonicalFrame`, `UnrecognizedIdentifierWireCode`, `EncodedHeaderTagMismatch`, `FormBoundOutOfRange` on `HashingBoundedField::ByteInputMaxPayloadBytes`, `PayloadExceedsFormBound`, or `PayloadByteLengthMismatch`).
//! - `BRANCH-BYTE-INPUT-DECODE-SUCCESS`: Condition: `self.form == params.accepted_form` and `self.canonical_bytes` is a canonical `V1` frame matching `params.accepted_form`.
//!   Decision: extracts `HashingByteInputView` exposing only the properties `params.accepted_form` declares.
//!   Dependency: `HashingEncodingVersion::try_from_wire_tag`, `HashingByteInputRole::try_from_wire_code`.
//!   Outcome: returns `Ok(DecodeHashingByteInputSuccessReturn { view })`.
//!
//! Branches (`HashingSliceRangeProduct::try_new`, `form`, and `decode_receipt`):
//! - `BRANCH-SLICE-RANGE-ENCODE-REFUSAL`: Condition: `usize::try_from(params.form.max_slice_bytes)` exceeds `MAX_VERIFIED_SLICE_BYTES`, `params.view.slice_byte_length > params.form.max_slice_bytes`, or `params.view.slice_start.checked_add(u64::from(params.view.slice_byte_length)).is_none()`.
//!   Decision: rejects over-ceiling `max_slice_bytes`, `slice_byte_length` exceeding `form.max_slice_bytes`, or `u64` offset-plus-length overflow.
//!   Dependency: none.
//!   Outcome: returns `Err(HashingDeclarationError)` (`FormBoundOutOfRange { field: HashingBoundedField::SliceMaxBytes, min_bytes: 0, max_bytes: MAX_VERIFIED_SLICE_BYTES, actual_bytes }`, `PayloadExceedsFormBound`, or `SliceOffsetOverflow`).
//! - `BRANCH-SLICE-RANGE-ENCODE-SUCCESS`: Condition: `params.form.max_slice_bytes` lies within `MAX_VERIFIED_SLICE_BYTES`, `params.view.slice_byte_length <= params.form.max_slice_bytes`, and `slice_start + u64::from(slice_byte_length)` does not overflow `u64`.
//!   Decision: encodes the `17`-byte `V1` frame `[V1.wire_tag(), u32le(max_slice_bytes), u64le(slice_start), u32le(slice_byte_length)]` within `MAX_HASHING_SLICE_RANGE_ENCODED_BYTES` and stores `(params.form, canonical_bytes)` privately.
//!   Dependency: `HashingEncodingVersion::wire_tag`.
//!   Outcome: returns `Ok(HashingSliceRangeProduct)`.
//! - `BRANCH-SLICE-RANGE-DECODE-REFUSAL`: Condition: `self.form != params.accepted_form`, `self.canonical_bytes` is empty, exceeds `MAX_HASHING_SLICE_RANGE_ENCODED_BYTES`, fails `HashingEncodingVersion::try_from_wire_tag`, has length unequal to `17` under `V1`, carries `max_slice_bytes` unequal to `params.accepted_form.max_slice_bytes` or above `MAX_VERIFIED_SLICE_BYTES`, carries `slice_byte_length > max_slice_bytes`, or overflows `slice_start.checked_add(u64::from(slice_byte_length))`.
//!   Decision: refuses non-conforming or overflowing slice-range encodings ahead of returning any view.
//!   Dependency: `HashingEncodingVersion::try_from_wire_tag`.
//!   Outcome: returns `Err(HashingDeclarationError)` (`FormDescriptorMismatch`, `EmptyCanonicalEncoding`, `EncodedFrameExceedsCeiling`, `UnsupportedEncodingVersion`, `TruncatedCanonicalFrame`, `PayloadByteLengthMismatch`, `EncodedHeaderTagMismatch`, `FormBoundOutOfRange` on `HashingBoundedField::SliceMaxBytes`, `PayloadExceedsFormBound`, or `SliceOffsetOverflow`).
//! - `BRANCH-SLICE-RANGE-DECODE-SUCCESS`: Condition: `self.form == params.accepted_form` and `self.canonical_bytes` is a valid `17`-byte `V1` slice-range frame.
//!   Decision: projects `HashingSliceRangeView { slice_start, slice_byte_length }`.
//!   Dependency: `HashingEncodingVersion::try_from_wire_tag`.
//!   Outcome: returns `Ok(DecodeHashingSliceRangeSuccessReturn { view })`.
//!
//! Branches (`HashingVerifiedBytesProduct::try_new`, `form`, and `decode_receipt`):
//! - `BRANCH-VERIFIED-BYTES-VALIDATION-REFUSAL`: Condition: during `try_new` or `V1` `decode_receipt`, `usize::try_from(form.max_slice_bytes())` exceeds `MAX_VERIFIED_SLICE_BYTES`, `PlaintextPublic` receives a non-`CtMerkle512_4kV1` `root.scheme_id()`, `(form, view)` variant or `scheme_id` disagrees or `root.scheme_id() != form.scheme_id()`, `verified_bytes.len() > usize::try_from(form.max_slice_bytes())`, `total_byte_length == 0` with `slice_start != 0 || !verified_bytes.is_empty()`, or `total_byte_length > 0` with `verified_bytes.is_empty()` or checked `slice_start.checked_add(u64::try_from(verified_bytes.len()))` returning `None` or exceeding `total_byte_length`.
//!   Decision: enforces `MAX_VERIFIED_SLICE_BYTES` ceiling, Option C1 universal `CtMerkle512_4kV1` on `PlaintextPublic`, closed `(form, view)` variant and `MerkleRoot::scheme_id` agreement, and checked `0`-byte versus non-empty object slice bounds.
//!   Dependency: `HashingVerifiedBytesForm::max_slice_bytes`, `HashingVerifiedBytesForm::scheme_id`, `MerkleRoot::scheme_id`.
//!   Outcome: returns `Err(HashingDeclarationError)` (`FormBoundOutOfRange { field: HashingBoundedField::SliceMaxBytes, min_bytes: 0, max_bytes: MAX_VERIFIED_SLICE_BYTES, actual_bytes }`, `PublicOrClaimSetRequiresCtMerkle512`, `ViewDoesNotMatchForm`, `PayloadExceedsFormBound`, or `VerifiedSliceOutOfObjectBounds`).
//! - `BRANCH-VERIFIED-BYTES-ENCODE-SUCCESS`: Condition: `params.form` and `params.view` match in closed variant and `scheme_id` and satisfy Option C1, `root.scheme_id() == params.form.scheme_id()`, `MAX_VERIFIED_SLICE_BYTES`, and checked slice-range invariants.
//!   Decision: serializes the `91`-byte `V1` header plus payload `[V1.wire_tag(), form.variant_wire_code(), form.scheme_id().wire_code(), u32le(form.max_slice_bytes()), root.to_bytes()(64B), u64le(total_byte_length), u64le(slice_start), u32le(verified_len), ..verified_bytes]` within `MAX_HASHING_VERIFIED_BYTES_ENCODED_BYTES` and stores `(params.form, canonical_bytes)` privately.
//!   Dependency: `HashingEncodingVersion::wire_tag`, `HashingVerifiedBytesForm::variant_wire_code`, `HashingVerifiedBytesForm::scheme_id`, `HashingVerifiedBytesForm::max_slice_bytes`, `CommitmentSchemeId::wire_code`, `MerkleRoot::to_bytes`.
//!   Outcome: returns `Ok(HashingVerifiedBytesProduct)`.
//! - `BRANCH-VERIFIED-BYTES-DECODE-WIRE-REFUSAL`: Condition: `self.form != params.accepted_form`, `self.canonical_bytes` is empty, exceeds `MAX_HASHING_VERIFIED_BYTES_ENCODED_BYTES`, fails `HashingEncodingVersion::try_from_wire_tag`, is shorter than the `91`-byte `V1` header, carries `variant_wire_code` outside `1_u8..=4_u8` or unequal to `params.accepted_form.variant_wire_code()`, carries an invalid or mismatched `scheme_id` wire code (surfacing `PublicOrClaimSetRequiresCtMerkle512` when `PlaintextPublic` carries a non-`CtMerkle512_4kV1` `CommitmentSchemeId` wire code) or `max_slice_bytes != params.accepted_form.max_slice_bytes()`, fails `MerkleRoot::try_new`, or has `self.canonical_bytes.len()` unequal to checked `91 + verified_len`.
//!   Decision: refuses descriptor, empty or over-ceiling wire, version, `91`-byte header tag, `MerkleRoot`, or framing length mismatches before domain slice-bound checks.
//!   Dependency: `HashingEncodingVersion::try_from_wire_tag`, `HashingVerifiedBytesForm::variant_wire_code`, `HashingVerifiedBytesForm::scheme_id`, `HashingVerifiedBytesForm::max_slice_bytes`, `CommitmentSchemeId::try_from_wire_code`, `MerkleRoot::try_new`.
//!   Outcome: returns `Err(HashingDeclarationError)` (`FormDescriptorMismatch`, `EmptyCanonicalEncoding`, `EncodedFrameExceedsCeiling`, `UnsupportedEncodingVersion`, `TruncatedCanonicalFrame`, `PublicOrClaimSetRequiresCtMerkle512`, `EncodedHeaderTagMismatch`, `MerkleCommitment`, or `PayloadByteLengthMismatch`).
//! - `BRANCH-VERIFIED-BYTES-DECODE-SUCCESS`: Condition: `self.form == params.accepted_form` and `self.canonical_bytes` decodes cleanly through all `V1` `91`-byte wire, `MerkleRoot`, Option C1, and slice-range checks.
//!   Decision: projects the closed `HashingVerifiedBytesView` variant matching `params.accepted_form`.
//!   Dependency: `HashingEncodingVersion::try_from_wire_tag`, `MerkleRoot::try_new`.
//!   Outcome: returns `Ok(DecodeHashingVerifiedBytesSuccessReturn { view })`.
//!
//! Branches (`HashingCustodyAuditOutcomeProduct::try_new`, `form`, and `decode_receipt`):
//! - `BRANCH-CUSTODY-OUTCOME-VALIDATION-REFUSAL`: Condition: during `try_new` or `V1` `decode_receipt`, `view.scheme_id != form.scheme_id`, `view.target_root.scheme_id() != form.scheme_id`, `view.challenge_nonce == [0_u8; CUSTODY_CHALLENGE_NONCE_BYTES]`, `view.challenged_leaf_index >= form.scheme_id.total_leaf_count(view.total_byte_length)`, or `Some(view.verified_leaf_byte_length) != form.scheme_id.expected_leaf_byte_length(LeafGeometryParams { total_byte_length: view.total_byte_length, leaf_index: view.challenged_leaf_index })`.
//!   Decision: enforces scheme agreement, non-zero `32`-byte replay-prevention `challenge_nonce`, in-bounds `challenged_leaf_index`, and exact `CommitmentSchemeId::expected_leaf_byte_length`.
//!   Dependency: `MerkleRoot::scheme_id`, `CommitmentSchemeId::total_leaf_count`, `CommitmentSchemeId::expected_leaf_byte_length`.
//!   Outcome: returns `Err(HashingDeclarationError)` (`ViewDoesNotMatchForm`, `AllZeroCustodyChallengeNonce`, `CustodyChallengeLeafOutOfBounds`, or `CustodyChallengeLeafLengthMismatch`).
//! - `BRANCH-CUSTODY-OUTCOME-ENCODE-SUCCESS`: Condition: `params.view` satisfies all custody-audit outcome invariants for `params.form`.
//!   Decision: encodes the `118`-byte `V1` frame `[V1.wire_tag(), scheme_id.wire_code(), challenge_nonce(32B), target_root.to_bytes()(64B), u64le(total_byte_length), u64le(challenged_leaf_index), u32le(verified_leaf_byte_length)]` within `MAX_HASHING_CUSTODY_OUTCOME_ENCODED_BYTES`.
//!   Dependency: `HashingEncodingVersion::wire_tag`, `CommitmentSchemeId::wire_code`, `MerkleRoot::to_bytes`.
//!   Outcome: returns `Ok(HashingCustodyAuditOutcomeProduct)`.
//! - `BRANCH-CUSTODY-OUTCOME-DECODE-WIRE-REFUSAL`: Condition: `self.form != params.accepted_form`, `self.canonical_bytes` is empty, exceeds `MAX_HASHING_CUSTODY_OUTCOME_ENCODED_BYTES`, fails `HashingEncodingVersion::try_from_wire_tag`, has length unequal to `118` under `V1`, carries mismatched `scheme_id` wire code, or fails `MerkleRoot::try_new`.
//!   Decision: refuses malformed `V1` custody-outcome frames or invalid `MerkleRoot` encodings.
//!   Dependency: `HashingEncodingVersion::try_from_wire_tag`, `CommitmentSchemeId::try_from_wire_code`, `MerkleRoot::try_new`.
//!   Outcome: returns `Err(HashingDeclarationError)`.
//! - `BRANCH-CUSTODY-OUTCOME-DECODE-SUCCESS`: Condition: `self.form == params.accepted_form` and `self.canonical_bytes` is a valid `118`-byte `V1` custody-audit outcome frame.
//!   Decision: projects `HashingCustodyAuditOutcomeView`.
//!   Dependency: `HashingEncodingVersion::try_from_wire_tag`, `MerkleRoot::try_new`, `CommitmentSchemeId::expected_leaf_byte_length`.
//!   Outcome: returns `Ok(DecodeHashingCustodyAuditOutcomeSuccessReturn { view })`.
//!
//! Branches (`HashingBytes64DigestProduct` and `HashingXofOutputProduct` `try_new`, `form`, and `decode_receipt`):
//! - `BRANCH-PUBLIC-DIGEST-AND-XOF-ENCODE-REFUSAL`: Condition: `view.security_tier != form.security_tier` or `view.customization_mode != form.customization_mode`, or on `HashingXofOutputProduct` `form.output_byte_length == 0`, `usize::try_from(form.output_byte_length) > MAX_HASHING_XOF_OUTPUT_BYTES`, or `view.output_bytes.len() != usize::try_from(form.output_byte_length)`.
//!   Decision: refuses mismatched security-tier or customization metadata, zero or over-ceiling `output_byte_length`, or mismatched `output_bytes` length.
//!   Dependency: none.
//!   Outcome: returns `Err(HashingDeclarationError)` (`ViewDoesNotMatchForm`, `FormBoundOutOfRange { field: HashingBoundedField::XofOutputByteLength, min_bytes: 1, max_bytes: MAX_HASHING_XOF_OUTPUT_BYTES, actual_bytes }`, or `PayloadByteLengthMismatch`).
//! - `BRANCH-PUBLIC-DIGEST-AND-XOF-ENCODE-SUCCESS`: Condition: `params.form` and `params.view` match and satisfy all byte-width bounds.
//!   Decision: encodes `[V1.wire_tag(), security_tier.wire_code(), customization_mode.wire_code(), ..digest_bytes(64B)]` (`67` bytes) for `HashingBytes64DigestProduct` or `[V1.wire_tag(), security_tier.wire_code(), customization_mode.wire_code(), u32le(output_byte_length), ..output_bytes]` (`7 + output_byte_length` bytes) for `HashingXofOutputProduct`.
//!   Dependency: `HashingEncodingVersion::wire_tag`, `HashingSecurityTier::wire_code`, `HashingCustomizationMode::wire_code`.
//!   Outcome: returns `Ok(HashingBytes64DigestProduct)` or `Ok(HashingXofOutputProduct)`.
//! - `BRANCH-PUBLIC-DIGEST-AND-XOF-DECODE-REFUSAL`: Condition: `self.form != params.accepted_form`, `self.canonical_bytes` is empty, exceeds its `MAX_HASHING_*_ENCODED_BYTES` ceiling, fails `HashingEncodingVersion::try_from_wire_tag`, disagrees with `params.accepted_form` header tags or declared `output_byte_length` bounds, or has `self.canonical_bytes.len()` unequal to `67` (digest) or checked `7 + output_byte_length` (XOF).
//!   Decision: refuses non-canonical or mismatched digest and XOF encodings.
//!   Dependency: `HashingEncodingVersion::try_from_wire_tag`, `HashingSecurityTier::try_from_wire_code`, `HashingCustomizationMode::try_from_wire_code`.
//!   Outcome: returns `Err(HashingDeclarationError)` (including `FormBoundOutOfRange` on `HashingBoundedField::XofOutputByteLength`).
//! - `BRANCH-PUBLIC-DIGEST-AND-XOF-DECODE-SUCCESS`: Condition: `self.form == params.accepted_form` and `self.canonical_bytes` is a valid `V1` digest or XOF frame.
//!   Decision: projects `HashingBytes64DigestView` or `HashingXofOutputView`.
//!   Dependency: `HashingEncodingVersion::try_from_wire_tag`, `HashingSecurityTier::try_from_wire_code`, `HashingCustomizationMode::try_from_wire_code`.
//!   Outcome: returns `Ok(DecodeHashingBytes64DigestSuccessReturn { view })` or `Ok(DecodeHashingXofOutputSuccessReturn { view })`.
//!
//! Branches (`HashingSecretInputProduct` and `HashingSecretXofOutputProduct` `try_new`, `form`, `keyed_digest`, `decode_receipt`, `fmt`, and `#[cfg(any(test, feature = "test-support"))]` `eq`):
//! - `BRANCH-SECRET-PRODUCT-ENCODE-REFUSAL`: Condition: `declared_byte_length` is `0` or exceeds `MAX_HASHING_SECRET_INPUT_BYTES` (input) / `MAX_HASHING_SECRET_XOF_OUTPUT_BYTES` (XOF), `SecretWrapper::form_descriptor()` disagrees with `form`'s `SecretFormDescriptor`, or on `HashingSecretXofOutputProduct` `view.security_tier` or `view.customization_mode` disagrees with `form`.
//!   Decision: refuses out-of-range secret bounds or mismatched descriptor metadata without copying secret bytes.
//!   Dependency: `SecretFormDescriptor::declared_byte_length`, `SecretWrapper::form_descriptor`.
//!   Outcome: returns `Err(HashingDeclarationError)` (`FormBoundOutOfRange { field, min_bytes: 1, max_bytes, actual_bytes }` with `field = HashingBoundedField::SecretInputDeclaredBytes` or `HashingBoundedField::SecretXofDeclaredBytes`, or `ViewDoesNotMatchForm`).
//! - `BRANCH-SECRET-PRODUCT-ENCODE-SUCCESS`: Condition: `params.form` and `params.view` match and `declared_byte_length` lies within the product's secret byte ceiling.
//!   Decision: allocates one exact-capacity `Vec::with_capacity(header_len + declared_byte_length)` buffer writing the `V1` fixed header (`HASHING_SECRET_INPUT_HEADER_BYTES` or `HASHING_SECRET_XOF_HEADER_BYTES`) plus `expose_secret_bytes()` with zero reallocation and moves that buffer directly into `SecretWrapper::try_new` zeroize-on-drop custody.
//!   Dependency: `HashingEncodingVersion::wire_tag`, `SecretMaterialKind::tag`, `SecretCustodyClass::tag`, `SecretWrapper::expose_secret_bytes`, `SecretWrapper::try_new`.
//!   Outcome: returns `Ok(HashingSecretInputProduct)` or `Ok(HashingSecretXofOutputProduct)` (mapping any `SecretWrapperError` to `HashingDeclarationError::SecretWrapper`).
//! - `BRANCH-SECRET-PRODUCT-KEYED-DIGEST`: Condition: caller invokes `keyed_digest(&self, params)` for idempotency fingerprinting.
//!   Decision: delegates directly to `self.encoded_secret.keyed_digest(params)` without exposing raw secret bytes.
//!   Dependency: `SecretWrapper::keyed_digest`.
//!   Outcome: returns `Ok(KeyedDigest)` or `Err(HashingDeclarationError::SecretWrapper(error))`.
//! - `BRANCH-SECRET-PRODUCT-DECODE-REFUSAL`: Condition: `self.form != params.accepted_form`, `self.encoded_secret.expose_secret_bytes()` exceeds the product's `MAX_HASHING_*_ENCODED_BYTES` ceiling, its leading byte read via `.first().copied().ok_or(HashingDeclarationError::EmptyCanonicalEncoding)` fails `HashingEncodingVersion::try_from_wire_tag` (`0_u8` or unrecognized version wire tag, with `SecretWrapper`'s `MIN_SECRET_BYTE_LENGTH = 1` guaranteeing non-empty bytes and `.first()` avoiding slice-indexing panics), is shorter than `header_len`, carries header tags or `u32le(declared_byte_length)` disagreeing with `params.accepted_form` or its secret byte ceiling, or has total length unequal to checked `header_len + declared_byte_length`.
//!   Decision: validates form agreement, byte ceiling, version wire tag via `.first().copied().ok_or(HashingDeclarationError::EmptyCanonicalEncoding)` and `HashingEncodingVersion::try_from_wire_tag`, header tags, secret byte bounds (`HashingBoundedField::SecretInputDeclaredBytes` or `HashingBoundedField::SecretXofDeclaredBytes`), and exact canonical length in place on the borrowed `&[u8]` slice with zero temporary secret heap allocation and refuses on mismatch.
//!   Dependency: `SecretWrapper::expose_secret_bytes`, `HashingEncodingVersion::try_from_wire_tag`.
//!   Outcome: returns `Err(HashingDeclarationError)` (`FormDescriptorMismatch`, `EncodedFrameExceedsCeiling`, `UnsupportedEncodingVersion`, `TruncatedCanonicalFrame`, `EncodedHeaderTagMismatch`, `FormBoundOutOfRange`, or `PayloadByteLengthMismatch`).
//! - `BRANCH-SECRET-PRODUCT-DECODE-SUCCESS`: Condition: `self.form == params.accepted_form` and `self.encoded_secret.expose_secret_bytes()` passes all in-place `V1` header, bound, and exact-length canonicality checks.
//!   Decision: allocates one exact-capacity `Vec::with_capacity(declared_byte_length)` slice from `&exposed_bytes[header_len..]` and moves it directly into `SecretWrapper::try_new` under `params.accepted_form`'s `SecretFormDescriptor`.
//!   Dependency: `SecretWrapper::expose_secret_bytes`, `HashingEncodingVersion::try_from_wire_tag`, `SecretWrapper::try_new`.
//!   Outcome: returns `Ok(DecodeHashingSecretInputSuccessReturn { view })` or `Ok(DecodeHashingSecretXofOutputSuccessReturn { view })`.
//! - `BRANCH-SECRET-PRODUCT-DEBUG-DISPLAY-AND-TEST-CT-EQ`: Condition: `HashingSecretInputProduct` or `HashingSecretXofOutputProduct` is formatted via `Debug` or `Display`, or compared under `#[cfg(any(test, feature = "test-support"))]` via `PartialEq::eq`.
//!   Decision: `Debug` and `Display` format only `self.form` and `self.encoded_secret` (which renders solely its `SecretFormDescriptor`); under test/test-support configuration, `PartialEq::eq` combines non-short-circuiting bitwise form-tag equality with `SecretWrapper::eq(&self.encoded_secret, &other.encoded_secret)`.
//!   Dependency: `SecretWrapper::fmt`, `SecretWrapper::eq`.
//!   Outcome: emits secret-free diagnostic text or constant-time `bool`.
//!
//! Branches (`HashingSingleUseInputProduct` and `HashingSingleUseEncodeError` operations, `fmt`, and `#[cfg(any(test, feature = "test-support"))]` constant-time equality):
//! - `BRANCH-SINGLE-USE-INPUT-ENCODE-REFUSAL-RECOVERED`: Condition: `params.form.single_use_form.declared_byte_length()` lies outside `1..=MAX_HASHING_SINGLE_USE_INPUT_BYTES`, `params.view.single_use_input.form_descriptor() != params.form.single_use_form`, or `params.view.single_use_input.inspect_for_receipt` refuses.
//!   Decision: refuses invalid single-use product construction without copying or committing `params.view.single_use_input`, moving the unconsumed `SingleUseWrapper` into `HashingSingleUseEncodeError` (recoverable via `into_unconsumed_input`).
//!   Dependency: `SingleUseFormDescriptor::declared_byte_length`, `SingleUseWrapper::form_descriptor`, `SingleUseWrapper::inspect_for_receipt`.
//!   Outcome: returns `Err(HashingSingleUseEncodeError)` holding `reason` (`FormBoundOutOfRange` on `HashingBoundedField::SingleUseDeclaredBytes`, `ViewDoesNotMatchForm`, or `SingleUseWrapper`) and unconsumed `SingleUseWrapper`.
//! - `BRANCH-SINGLE-USE-INPUT-ENCODE-SUCCESS`: Condition: `params.form.single_use_form.declared_byte_length()` lies in `1..=MAX_HASHING_SINGLE_USE_INPUT_BYTES` and `params.view.single_use_input` passes `inspect_for_receipt` under `params.form.single_use_form`.
//!   Decision: constructs the `HASHING_SINGLE_USE_HEADER_BYTES` (`8`-byte) `V1` canonical `header_bytes: Vec<u8>` (`[V1.wire_tag(), scope.tag(), payload_kind.tag(), material_tag, u32le(declared_byte_length)]` within `MAX_HASHING_SINGLE_USE_HEADER_ENCODED_BYTES`) and moves `params.view.single_use_input` into private `custodied_wrapper` custody untouched.
//!   Dependency: `HashingEncodingVersion::wire_tag`, `SingleUseScope::tag`, `SingleUsePayloadKind::tag`, `SingleUseWrapper::inspect_for_receipt`.
//!   Outcome: returns `Ok(HashingSingleUseInputProduct)`.
//! - `BRANCH-SINGLE-USE-INPUT-DECODE-REFUSAL-UNCONSUMED`: Condition: during borrow-only `decode_receipt(&self, params)`, `self.form != params.accepted_form`, `self.header_bytes.is_empty()`, `self.header_bytes.len() > MAX_HASHING_SINGLE_USE_HEADER_ENCODED_BYTES`, leading byte `0` of `self.header_bytes` fails `HashingEncodingVersion::try_from_wire_tag`, `params.accepted_form.single_use_form.declared_byte_length()` lies outside `1..=MAX_HASHING_SINGLE_USE_INPUT_BYTES`, `self.header_bytes.len() != HASHING_SINGLE_USE_HEADER_BYTES` under `V1`, `&self.header_bytes[1..HASHING_SINGLE_USE_HEADER_BYTES]` disagrees with `params.accepted_form`'s canonical header bytes, or `self.custodied_wrapper.inspect_for_receipt` refuses.
//!   Decision: refuses mismatched descriptor, empty, over-ceiling, unsupported-version, truncated or oversized, or tag-mismatched `header_bytes`, out-of-range `SingleUseDeclaredBytes` bound, or `inspect_for_receipt` refusal without consuming `self.custodied_wrapper` so callers can still recover the unconsumed `SingleUseWrapper` by move.
//!   Dependency: `HashingEncodingVersion::try_from_wire_tag`, `SingleUseWrapper::inspect_for_receipt`.
//!   Outcome: returns `Err(HashingDeclarationError)` (`FormDescriptorMismatch`, `EmptyCanonicalEncoding`, `EncodedFrameExceedsCeiling`, `UnsupportedEncodingVersion`, `FormBoundOutOfRange` on `HashingBoundedField::SingleUseDeclaredBytes`, `TruncatedCanonicalFrame`, `PayloadByteLengthMismatch`, `EncodedHeaderTagMismatch`, or `SingleUseWrapper`) while leaving `self.custodied_wrapper` unconsumed.
//! - `BRANCH-SINGLE-USE-INPUT-DECODE-BORROW-SUCCESS`: Condition: `self.form == params.accepted_form`, `self.header_bytes` equals the `HASHING_SINGLE_USE_HEADER_BYTES` (`8`-byte) `V1` canonical header for `params.accepted_form`, and `self.custodied_wrapper.inspect_for_receipt` succeeds.
//!   Decision: validates receipt conformance via `self.custodied_wrapper.inspect_for_receipt` and borrows `single_use_input: &SingleUseWrapper` from `&self.custodied_wrapper` without exposing raw unwrapped secret bytes on the view, copying, or consuming single-use custody.
//!   Dependency: `HashingEncodingVersion::try_from_wire_tag`, `SingleUseWrapper::inspect_for_receipt`.
//!   Outcome: returns `Ok(DecodeHashingSingleUseInputSuccessReturn { view: HashingSingleUseBorrowedView { single_use_form: params.accepted_form.single_use_form, single_use_input: &self.custodied_wrapper } })`.
//! - `BRANCH-SINGLE-USE-INPUT-KEYED-DIGEST`: Condition: caller invokes `keyed_digest(&self, params)`.
//!   Decision: delegates fingerprinting directly to `self.custodied_wrapper.keyed_digest(params)` without exposing raw bytes.
//!   Dependency: `SingleUseWrapper::keyed_digest`.
//!   Outcome: returns `Ok(KeyedDigest)` or `Err(HashingDeclarationError::SingleUseWrapper(error))`.
//! - `BRANCH-SINGLE-USE-INPUT-COMMIT-AND-MOVE-RECOVERY`: Condition: caller consumes `self` via `commit_for_output_emission(self)` upon valid output emission or via `into_unconsumed_single_use_wrapper(self)` upon pre-effect refusal (or extracts `HashingSingleUseEncodeError::into_unconsumed_input(self)`).
//!   Decision: `commit_for_output_emission` delegates to `self.custodied_wrapper.commit(SingleUseCommitParams { mode: SingleUseCommitMode::OutputEmission })`, while `into_unconsumed_single_use_wrapper` and `into_unconsumed_input` return the original `SingleUseWrapper` unchanged by move.
//!   Dependency: `SingleUseWrapper::commit`.
//!   Outcome: returns `SingleUseCommitReturn` or the unconsumed `SingleUseWrapper`.
//! - `BRANCH-SINGLE-USE-INPUT-DEBUG-DISPLAY-AND-TEST-CT-EQ`: Condition: `HashingSingleUseInputProduct` or `HashingSingleUseEncodeError` is formatted via `Debug` or `Display`, or compared under `#[cfg(any(test, feature = "test-support"))]` via `ct_eq` / `PartialEq::eq`.
//!   Decision: `Debug` and `Display` emit only form-descriptor and error metadata without reading payload bytes; under test/test-support configuration, `ct_eq` combines `self.header_bytes.ct_eq(&other.header_bytes)` with `self.custodied_wrapper.ct_eq(&other.custodied_wrapper)`.
//!   Dependency: `SingleUseWrapper::fmt`, `subtle::ConstantTimeEq::ct_eq`, `SingleUseWrapper::ct_eq`.
//!   Outcome: emits secret-free diagnostic text or constant-time `subtle::Choice` / `bool`.
//!
//! Branches (`HashingDeclarationError::fmt` for `std::fmt::Display`):
//! - `BRANCH-DECLARATION-ERROR-DISPLAY-SECRET-FREE`: Condition: any `HashingDeclarationError` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` renders non-secret bounds, closed refusal-target spellings (`HashingIdentifierCategory::name`, `HashingBoundedField::name`, `HashingDeclarationSetField::name`), version tags, or delegated `SecretWrapperError`, `SingleUseWrapperError`, or `MerkleCommitmentError` messages with zero raw secret or single-use payload bytes.
//!   Dependency: `HashingIdentifierCategory::name`, `HashingBoundedField::name`, `HashingDeclarationSetField::name`, `SecretWrapperError::fmt`, `SingleUseWrapperError::fmt`, `MerkleCommitmentError::fmt`, `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//!
//! Branches (`run_hashing_declaration_form_conformance`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONFORMANCE-REGRESSION-OR-GENERATED-FAILURE`: Condition: any persisted `HashingFormConformanceRegressionCase` replayed ahead of seeded generation or any `proptest`-generated valid/malformed sample across the nine single-family boundary products violates round-trip decode equality, accepts an empty (across the seven `Vec<u8>`-framed products), unsupported-version, or malformed encoding, or loses unconsumed `SingleUseWrapper` recovery on refusal.
//!   Decision: shrinks any generated failure to a minimal case (persisting via `FileFailurePersistence::SourceParallel("proptest-regressions")`) and halts immediately at the failing `HashingFormConformanceCheck`.
//!   Dependency: single-family product `decode_receipt`, `into_unconsumed_single_use_wrapper`, `proptest::test_runner::TestRunner::run`.
//!   Outcome: returns `Err(HashingFormConformanceError { failed_check, detail })`.
//! - `BRANCH-CONFORMANCE-ALL-FORMS-VERIFIED`: Condition: every persisted regression fixture and every seeded `proptest` valid-form, empty-encoding (across the seven `Vec<u8>`-framed products), unsupported-version, malformed-encoding, and single-use-recovery case across all nine single-family boundary products satisfies its conformance assertion.
//!   Decision: tallies verified cases using checked integer addition across all nine product families.
//!   Dependency: single-family product `try_new`, `decode_receipt`, `into_unconsumed_single_use_wrapper`, `proptest::test_runner::TestRunner::run`.
//!   Outcome: returns `Ok(HashingFormConformanceSuccessReturn { cases_verified })`.
//!
//! Branches (canonical closed-set ordering across all closed identifiers, form descriptors, `HashingStagePlanParams`, `HashingInputForm`, `HashingOutputForm`, `HashingFormInheritanceRule`, `HashingMemberDeclaration`, and `#[cfg(any(test, feature = "test-support"))]` `HashingFormConformanceCheck`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set values in `declaration` are compared through `PartialOrd` or `Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every closed set strictly in declaration and ascending `wire_code` / `wire_tag` order matching its `ALL` slice.
//!   Dependency: none.
//!   Outcome: returns `std::cmp::Ordering` with every `ALL` slice strictly ascending.

mod custody_outcome_product;
mod declaration_identifiers;
mod declarations;
mod digest_and_xof_products;
mod domain_and_error;
mod identifiers;
mod interface;
mod interface_declarations;
mod interface_output_products;
mod interface_products;
mod member_declaration;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance_runner;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance_runner_outputs;
#[cfg(any(test, feature = "test-support"))]
mod mock_declarations;
#[cfg(any(test, feature = "test-support"))]
mod mock_digest_and_xof;
#[cfg(any(test, feature = "test-support"))]
mod mock_malformed;
#[cfg(any(test, feature = "test-support"))]
mod mock_malformed_outputs;
#[cfg(any(test, feature = "test-support"))]
mod mock_outputs;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest_outputs;
#[cfg(any(test, feature = "test-support"))]
mod mock_slice_range;
mod output_declarations;
mod public_products;
mod secret_and_single_use_products;
mod secret_xof_product;
mod single_use_products;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_admissions_and_domain;
#[cfg(test)]
mod test_conformance;
#[cfg(test)]
mod test_envelopes;
#[cfg(test)]
mod test_member_declaration;
#[cfg(test)]
mod test_public_products;
#[cfg(test)]
mod test_secret_and_single_use;
#[cfg(test)]
mod test_single_use_products;
#[cfg(test)]
mod test_verified_and_digest_products;
mod verified_and_custody_products;

pub use self::interface::{
    BYTES64_DIGEST_BYTE_LENGTH, DecodeHashingByteInputParams, DecodeHashingByteInputReturn,
    DecodeHashingByteInputSuccessReturn, DecodeHashingBytes64DigestParams,
    DecodeHashingBytes64DigestReturn, DecodeHashingBytes64DigestSuccessReturn,
    DecodeHashingCustodyAuditOutcomeParams, DecodeHashingCustodyAuditOutcomeReturn,
    DecodeHashingCustodyAuditOutcomeSuccessReturn, DecodeHashingSecretInputParams,
    DecodeHashingSecretInputReturn, DecodeHashingSecretInputSuccessReturn,
    DecodeHashingSecretXofOutputParams, DecodeHashingSecretXofOutputReturn,
    DecodeHashingSecretXofOutputSuccessReturn, DecodeHashingSingleUseInputParams,
    DecodeHashingSingleUseInputReturn, DecodeHashingSingleUseInputSuccessReturn,
    DecodeHashingSliceRangeParams, DecodeHashingSliceRangeReturn,
    DecodeHashingSliceRangeSuccessReturn, DecodeHashingVerifiedBytesParams,
    DecodeHashingVerifiedBytesReturn, DecodeHashingVerifiedBytesSuccessReturn,
    DecodeHashingXofOutputParams, DecodeHashingXofOutputReturn,
    DecodeHashingXofOutputSuccessReturn, HASHING_SECRET_INPUT_HEADER_BYTES,
    HASHING_SECRET_XOF_HEADER_BYTES, HASHING_SINGLE_USE_HEADER_BYTES, HashingBoundedField,
    HashingByteInputForm, HashingByteInputProduct, HashingByteInputProductConstructorParams,
    HashingByteInputProductTryNewReturn, HashingByteInputRole, HashingByteInputRoleAdmitReturn,
    HashingByteInputView, HashingBytes64DigestForm, HashingBytes64DigestProduct,
    HashingBytes64DigestProductConstructorParams, HashingBytes64DigestProductTryNewReturn,
    HashingBytes64DigestView, HashingCrashRepetition, HashingCrossSlotRelation,
    HashingCustodyAuditOutcomeForm, HashingCustodyAuditOutcomeProduct,
    HashingCustodyAuditOutcomeProductConstructorParams,
    HashingCustodyAuditOutcomeProductTryNewReturn, HashingCustodyAuditOutcomeView,
    HashingCustomizationMode, HashingCustomizationModeAdmitReturn, HashingDeclarationError,
    HashingDeclarationSetField, HashingDigestOutput, HashingDigestOutputForm,
    HashingDigestSourceForm, HashingDigestSourceInput, HashingDomainTag,
    HashingDomainTagConstructorParams, HashingDomainTagTryNewReturn, HashingEffectProfile,
    HashingEncodingVersion, HashingEncodingVersionAdmitReturn, HashingFormInheritanceRule,
    HashingIdentifier, HashingIdentifierAdmitReturn, HashingIdentifierCategory,
    HashingInheritedProperty, HashingInnerSelection, HashingInput, HashingInputForm,
    HashingInputSlot, HashingKeyedDigestReturn, HashingMemberDeclaration,
    HashingMemberDeclarationConstructorParams, HashingMemberDeclarationTryNewReturn,
    HashingOperationKind, HashingOperationKindAdmitReturn, HashingOutput, HashingOutputForm,
    HashingPostAdmissionRefusalBehavior, HashingSecretInputForm, HashingSecretInputProduct,
    HashingSecretInputProductConstructorParams, HashingSecretInputProductTryNewReturn,
    HashingSecretInputView, HashingSecretXofOutputForm, HashingSecretXofOutputProduct,
    HashingSecretXofOutputProductConstructorParams, HashingSecretXofOutputProductTryNewReturn,
    HashingSecretXofOutputView, HashingSecurityTier, HashingSecurityTierAdmitReturn,
    HashingSingleUseBorrowedView, HashingSingleUseEncodeError, HashingSingleUseInputForm,
    HashingSingleUseInputProduct, HashingSingleUseInputProductConstructorParams,
    HashingSingleUseInputProductTryNewReturn, HashingSingleUseInputView, HashingSliceRangeForm,
    HashingSliceRangeProduct, HashingSliceRangeProductConstructorParams,
    HashingSliceRangeProductTryNewReturn, HashingSliceRangeView, HashingStagePlanParams,
    HashingVerifiedBytesForm, HashingVerifiedBytesProduct,
    HashingVerifiedBytesProductConstructorParams, HashingVerifiedBytesProductTryNewReturn,
    HashingVerifiedBytesView, HashingXofOutputEnvelope, HashingXofOutputEnvelopeForm,
    HashingXofOutputForm, HashingXofOutputProduct, HashingXofOutputProductConstructorParams,
    HashingXofOutputProductTryNewReturn, HashingXofOutputTarget, HashingXofOutputView,
    MAX_HASHING_BYTES64_DIGEST_ENCODED_BYTES, MAX_HASHING_CUSTODY_OUTCOME_ENCODED_BYTES,
    MAX_HASHING_DOMAIN_TAG_BYTES, MAX_HASHING_PUBLIC_INPUT_BYTES,
    MAX_HASHING_PUBLIC_INPUT_ENCODED_BYTES, MAX_HASHING_SECRET_INPUT_BYTES,
    MAX_HASHING_SECRET_INPUT_ENCODED_BYTES, MAX_HASHING_SECRET_XOF_OUTPUT_BYTES,
    MAX_HASHING_SECRET_XOF_OUTPUT_ENCODED_BYTES, MAX_HASHING_SINGLE_USE_HEADER_ENCODED_BYTES,
    MAX_HASHING_SINGLE_USE_INPUT_BYTES, MAX_HASHING_SLICE_RANGE_ENCODED_BYTES,
    MAX_HASHING_VERIFIED_BYTES_ENCODED_BYTES, MAX_HASHING_XOF_OUTPUT_BYTES,
    MAX_HASHING_XOF_OUTPUT_ENCODED_BYTES,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    DecodeHashingByteInputParamsOverrides, DecodeHashingByteInputSuccessReturnOverrides,
    DecodeHashingSecretInputParamsOverrides, DecodeHashingSecretInputSuccessReturnOverrides,
    DecodeHashingSingleUseInputParamsOverrides, DecodeHashingSingleUseInputSuccessReturnOverrides,
    DecodeHashingSliceRangeParamsOverrides, DecodeHashingSliceRangeSuccessReturnOverrides,
    HashingByteInputFormOverrides, HashingByteInputProductConstructorParamsOverrides,
    HashingByteInputViewOverrides, HashingDomainTagConstructorParamsOverrides,
    HashingFormSampleParams, HashingFormSampleParamsOverrides, HashingSecretInputFormOverrides,
    HashingSecretInputProductConstructorParamsOverrides, HashingSecretInputViewOverrides,
    HashingSingleUseBorrowedViewOverrides, HashingSingleUseEncodeErrorOverrides,
    HashingSingleUseInputFormOverrides, HashingSingleUseInputProductConstructorParamsOverrides,
    HashingSingleUseInputViewOverrides, HashingSliceRangeFormOverrides,
    HashingSliceRangeProductConstructorParamsOverrides, HashingSliceRangeViewOverrides,
    arb_hashing_byte_input_product, arb_hashing_bytes64_digest_product,
    arb_hashing_custody_audit_outcome_product, arb_hashing_secret_input_product,
    arb_hashing_secret_xof_output_product, arb_hashing_single_use_input_product,
    arb_hashing_slice_range_product, arb_hashing_verified_bytes_product,
    arb_hashing_xof_output_product, arb_malformed_hashing_byte_input_product,
    arb_malformed_hashing_bytes64_digest_product,
    arb_malformed_hashing_custody_audit_outcome_product,
    arb_malformed_hashing_secret_input_product, arb_malformed_hashing_secret_xof_output_product,
    arb_malformed_hashing_single_use_input_product, arb_malformed_hashing_slice_range_product,
    arb_malformed_hashing_verified_bytes_product, arb_malformed_hashing_xof_output_product,
    build_decode_hashing_byte_input_params, build_decode_hashing_byte_input_success_return,
    build_decode_hashing_secret_input_params, build_decode_hashing_secret_input_success_return,
    build_decode_hashing_single_use_input_params,
    build_decode_hashing_single_use_input_success_return, build_decode_hashing_slice_range_params,
    build_decode_hashing_slice_range_success_return, build_hashing_byte_input_form,
    build_hashing_byte_input_form_samples, build_hashing_byte_input_product,
    build_hashing_byte_input_product_constructor_params, build_hashing_byte_input_view,
    build_hashing_bytes64_digest_form_samples, build_hashing_custody_audit_outcome_form_samples,
    build_hashing_domain_tag, build_hashing_domain_tag_constructor_params,
    build_hashing_form_sample_params, build_hashing_secret_input_form,
    build_hashing_secret_input_form_samples, build_hashing_secret_input_product,
    build_hashing_secret_input_product_constructor_params, build_hashing_secret_input_view,
    build_hashing_secret_xof_output_form_samples, build_hashing_single_use_borrowed_view,
    build_hashing_single_use_encode_error, build_hashing_single_use_input_form,
    build_hashing_single_use_input_form_samples, build_hashing_single_use_input_product,
    build_hashing_single_use_input_product_constructor_params, build_hashing_single_use_input_view,
    build_hashing_slice_range_form, build_hashing_slice_range_form_samples,
    build_hashing_slice_range_product, build_hashing_slice_range_product_constructor_params,
    build_hashing_slice_range_view, build_hashing_verified_bytes_form_samples,
    build_hashing_xof_output_form_samples,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_conformance::{
    HashingFormConformanceCaseSubject, HashingFormConformanceCheck, HashingFormConformanceDeps,
    HashingFormConformanceDepsOverrides, HashingFormConformanceError,
    HashingFormConformanceErrorOverrides, HashingFormConformanceFn, HashingFormConformanceParams,
    HashingFormConformanceParamsOverrides, HashingFormConformancePayload,
    HashingFormConformancePayloadOverrides, HashingFormConformanceRegressionCase,
    HashingFormConformanceRegressionCaseOverrides, HashingFormConformanceReturn,
    HashingFormConformanceSuccessReturn, HashingFormConformanceSuccessReturnOverrides,
    build_hashing_form_conformance_deps, build_hashing_form_conformance_error,
    build_hashing_form_conformance_params, build_hashing_form_conformance_payload,
    build_hashing_form_conformance_regression_case, build_hashing_form_conformance_success_return,
    mock_run_hashing_declaration_form_conformance,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_conformance_runner::run_hashing_declaration_form_conformance;
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_declarations::{
    HashingDigestOutputFormOverrides, HashingDigestOutputOverrides,
    HashingDigestSourceFormOverrides, HashingDigestSourceInputOverrides,
    HashingFormInheritanceRuleOverrides, HashingInputFormOverrides, HashingInputOverrides,
    HashingMemberDeclarationConstructorParamsOverrides, HashingOutputFormOverrides,
    HashingOutputOverrides, HashingStagePlanParamsOverrides, HashingXofOutputEnvelopeFormOverrides,
    HashingXofOutputEnvelopeOverrides, HashingXofOutputTargetOverrides,
    build_hashing_digest_output, build_hashing_digest_output_form,
    build_hashing_digest_source_form, build_hashing_digest_source_input,
    build_hashing_form_inheritance_rule, build_hashing_input, build_hashing_input_form,
    build_hashing_member_declaration, build_hashing_member_declaration_constructor_params,
    build_hashing_output, build_hashing_output_form, build_hashing_stage_plan_params,
    build_hashing_xof_output_envelope, build_hashing_xof_output_envelope_form,
    build_hashing_xof_output_target,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_outputs::{
    DecodeHashingBytes64DigestParamsOverrides, DecodeHashingBytes64DigestSuccessReturnOverrides,
    DecodeHashingCustodyAuditOutcomeParamsOverrides,
    DecodeHashingCustodyAuditOutcomeSuccessReturnOverrides,
    DecodeHashingSecretXofOutputParamsOverrides,
    DecodeHashingSecretXofOutputSuccessReturnOverrides, DecodeHashingVerifiedBytesParamsOverrides,
    DecodeHashingVerifiedBytesSuccessReturnOverrides, DecodeHashingXofOutputParamsOverrides,
    DecodeHashingXofOutputSuccessReturnOverrides, HashingBytes64DigestFormOverrides,
    HashingBytes64DigestProductConstructorParamsOverrides, HashingBytes64DigestViewOverrides,
    HashingCustodyAuditOutcomeFormOverrides,
    HashingCustodyAuditOutcomeProductConstructorParamsOverrides,
    HashingCustodyAuditOutcomeViewOverrides, HashingSecretXofOutputFormOverrides,
    HashingSecretXofOutputProductConstructorParamsOverrides, HashingSecretXofOutputViewOverrides,
    HashingVerifiedBytesFormOverrides, HashingVerifiedBytesProductConstructorParamsOverrides,
    HashingVerifiedBytesViewOverrides, HashingXofOutputFormOverrides,
    HashingXofOutputProductConstructorParamsOverrides, HashingXofOutputViewOverrides,
    build_decode_hashing_bytes64_digest_params, build_decode_hashing_bytes64_digest_success_return,
    build_decode_hashing_custody_audit_outcome_params,
    build_decode_hashing_custody_audit_outcome_success_return,
    build_decode_hashing_secret_xof_output_params,
    build_decode_hashing_secret_xof_output_success_return,
    build_decode_hashing_verified_bytes_params, build_decode_hashing_verified_bytes_success_return,
    build_decode_hashing_xof_output_params, build_decode_hashing_xof_output_success_return,
    build_hashing_bytes64_digest_form, build_hashing_bytes64_digest_product,
    build_hashing_bytes64_digest_product_constructor_params, build_hashing_bytes64_digest_view,
    build_hashing_custody_audit_outcome_form, build_hashing_custody_audit_outcome_product,
    build_hashing_custody_audit_outcome_product_constructor_params,
    build_hashing_custody_audit_outcome_view, build_hashing_secret_xof_output_form,
    build_hashing_secret_xof_output_product,
    build_hashing_secret_xof_output_product_constructor_params,
    build_hashing_secret_xof_output_view, build_hashing_verified_bytes_form,
    build_hashing_verified_bytes_product, build_hashing_verified_bytes_product_constructor_params,
    build_hashing_verified_bytes_view, build_hashing_xof_output_form,
    build_hashing_xof_output_product, build_hashing_xof_output_product_constructor_params,
    build_hashing_xof_output_view,
};
