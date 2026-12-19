//! Uniquely owned secret-safe thread-safe `CtMerkleError` over slice, outboard, and custody-challenge refusals with zero vendor type leakage over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`hashing_port::declaration`], and [`hashing_port::error`].
//!
//! This concrete-error folder sits directly above [`crate::declaration`] with zero process-boundary or sibling-concrete dependencies and defines the closed failure-classification vocabulary, uniquely owned thread-safe `CtMerkleError` member error, and explicit single-use-input-preserving lifting into `HashingError` from [`hashing_port::error`] over `CT-MERKLE-512-4K-V1` geometry, tree-compression, sponge-mode, and slot-form admissions from [`crate::declaration`], secret and move-only single-use custody wrappers from [`boundary_wrappers::secret_wrapper`] and [`boundary_wrappers::single_use_wrapper`], and hashing operation, slot, cross-slot, and boundary-product envelopes from [`hashing_port::declaration`].
//! Rationale: `concrete-hashing-ct-merkle` executes pure in-process deterministic `Keccak-f[1600]` (`cSHAKE256-512`, `KMAC256`, and `FIPS 202` `SHAKE256`) transforms whose internal `tiny-keccak` state never crosses the package boundary, while its package-internal tree engine (`pub(crate)`) imports [`crate::declaration`] and this folder without importing `hashing-port`.
//! Concentrating self-contained `CT-MERKLE-512-4K-V1` outboard, streaming-slice, custody-challenge, disclosure-mode, and sponge/XOF refusal variants alongside intact `CtMerkleDeclarationError` and `HashingDeclarationError` wrappers and explicit `CtMerkleSingleUseRecovery`-parameterized `HashingError` construction here gives both the internal tree engine and the `IHashingPort` concrete a single secret-free error surface while preventing implicit `?` conversions from dropping unconsumed single-use inputs.
//!
//! Requirements:
//! - `CR-02@v3`
//! - `EC-02@v2`
//!
//! Architectural surface and owned types:
//! - Closed identifier-set, failure-category, and challenge-field descriptors (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, each exposing `ALL` in strictly ascending `Ord` declaration order and total canonical spelling `name(self) -> &'static str`, implementing zero `Default` trait in production code):
//!   - `CtMerkleErrorIdentifierSet` (`FailureCategory`, `ChallengeField`; `ALL: [Self; 2]`, `name` `"failure_category"` / `"challenge_field"`).
//!   - `CtMerkleFailureCategory` (`Declaration`, `InputOrDisclosure`, `Outboard`, `VerifiedSlice`, `CustodyChallenge`, `SpongeOrXof`; `ALL: [Self; 6]`, `name` `"declaration"` / `"input_or_disclosure"` / `"outboard"` / `"verified_slice"` / `"custody_challenge"` / `"sponge_or_xof"`, `try_from_name(name: &str) -> CtMerkleFailureCategoryAdmitReturn`, and `TryFrom<&str, Error = CtMerkleError>` where `CtMerkleFailureCategoryAdmitReturn = Result<CtMerkleFailureCategory, CtMerkleError>`).
//!   - `CtMerkleChallengeField` (`PacketKind`, `CommitmentScheme`, `ChallengeNonce`, `TargetRoot`, `TotalByteLength`, `ChallengedLeafIndex`; `ALL: [Self; 6]`, `name` `"packet_kind"` / `"commitment_scheme"` / `"challenge_nonce"` / `"target_root"` / `"total_byte_length"` / `"challenged_leaf_index"`, `try_from_name(name: &str) -> CtMerkleChallengeFieldAdmitReturn`, and `TryFrom<&str, Error = CtMerkleError>` where `CtMerkleChallengeFieldAdmitReturn = Result<CtMerkleChallengeField, CtMerkleError>`).
//! - Move-only pre-effect single-use input recovery carrier and family-error conversion parameters (implementing zero `Default` trait in production code, reusing `SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`] alongside `HashingInput`, `HashingDigestSourceInput`, and `HashingSingleUseInputProduct` from [`hashing_port::declaration`]):
//!   - `CtMerkleSingleUseRecovery` (move-only, omitting `Clone` and `Copy`, `Debug`, `Send + Sync + 'static`, plus `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`, with zero shared prefix or suffix across variants) enumerating `Empty`, `StageInput(HashingInput)`, `DigestSource(HashingDigestSourceInput)`, `SingleUseProduct(HashingSingleUseInputProduct)`, and `UnconsumedWrapper(SingleUseWrapper)`.
//!   - `CtMerkleHashingErrorParams { pub recovery: CtMerkleSingleUseRecovery }` (move-only, omitting `Clone` and `Copy`, `Debug`, `Send + Sync + 'static`, plus `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`).
//! - Secret-free uniquely owned thread-safe concrete member error `CtMerkleError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc`, zero `tiny-keccak` vendor type leakage, zero raw secret or derived keyed-digest bytes, with zero shared prefix or suffix across variants):
//!   - Upstream declaration, product-frame, and boundary-identifier admissions (reusing `CtMerkleDeclarationError` from [`crate::declaration`] and `HashingDeclarationError` from [`hashing_port::declaration`]): `Declaration(CtMerkleDeclarationError)` (`From<CtMerkleDeclarationError> for CtMerkleError`), `HashingDeclaration(HashingDeclarationError)` (`From<HashingDeclarationError> for CtMerkleError`), and `UnrecognizedIdentifierName { identifier_set: CtMerkleErrorIdentifierSet, unrecognized_name: String }`.
//!   - Stage, `ResumeByKey` invocation, slot-capacity, cross-slot, and Option C1 disclosure / verification-secret refusals (reusing `CtMerkleTreeCompressionMode` from [`crate::declaration`] and `HashingOperationKind`, `HashingCrossSlotRelation`, and `HashingInputSlot` from [`hashing_port::declaration`]): `OperationKindMismatch { expected: HashingOperationKind, actual: HashingOperationKind }`, `ResumeByKeyUnsupported { operation: HashingOperationKind }`, `CrossSlotRelationViolation { relation: HashingCrossSlotRelation }`, `PayloadExceedsCapacityCeiling { slot: HashingInputSlot, max_bytes: usize, actual_bytes: usize }`, `MissingKeyedVerificationSecret`, `UnexpectedVerificationSecret { compression_mode: CtMerkleTreeCompressionMode }`, `VerificationSecretLengthMismatch { expected_bytes: usize, actual_bytes: usize }`, and `AbsentDisclosureForbidsTreeProof`.
//!   - Root and `3.125%` `128`-byte-parent outboard refusals: `AllZeroMerkleRoot`, `ObjectLengthMismatch { declared_total_bytes: u64, actual_object_bytes: u64 }`, `OutboardExceedsCapacity { max_outboard_bytes: usize, actual_outboard_bytes: usize }`, `OutboardByteLengthMismatch { total_byte_length: u64, expected_outboard_bytes: usize, actual_outboard_bytes: usize }`, `OutboardParentChainingMismatch { parent_node_index: u64, total_parent_nodes: u64 }`, and `OutboardRootMismatch { total_byte_length: u64 }`.
//!   - Streaming `4 KiB`-leaf verified-slice extraction and verification refusals (`u64le(i)` leaf indexing, `u64le(total_byte_length)` root-flag length binding, `0`-byte root-leaf geometry, and direct `MerkleVerifiedSliceView` leaf-interval and boundary-witness checks ahead of sponge leaf hashing):
//!     - Range, geometry, and boundary-witness variants: `SliceRangeOverflow { slice_start: u64, slice_byte_length: u32 }`, `SliceLengthExceedsBound { max_slice_bytes: u32, actual_slice_bytes: usize }`, `EmptySliceOnNonEmptyObject { total_byte_length: u64, slice_start: u64 }`, `SliceOutOfObjectBounds { total_byte_length: u64, slice_start: u64, slice_byte_length: u32 }`, `SliceLeafGeometryMismatch { expected_first_leaf_index: u64, actual_first_leaf_index: u64, expected_spanned_leaves: u32, actual_spanned_leaves: u32, expected_final_leaf_bytes: u32, actual_final_leaf_bytes: u32 }`, and `SliceBoundaryWitnessLengthMismatch { expected_leading_prefix_bytes: usize, actual_leading_prefix_bytes: usize, expected_trailing_suffix_bytes: usize, actual_trailing_suffix_bytes: usize }`.
//!     - Candidate, proof-width, and authentication variants: `CandidateSliceLengthMismatch { expected_slice_bytes: u32, actual_slice_bytes: usize }`, `SliceMetadataMismatch { expected_total_bytes: u64, candidate_total_bytes: u64 }`, `SliceProofByteLengthMismatch { total_byte_length: u64, slice_start: u64, slice_byte_length: u32, expected_proof_bytes: usize, actual_proof_bytes: usize }`, and `SliceAuthenticationFailed { total_byte_length: u64, slice_start: u64, slice_byte_length: u32 }`.
//!   - Random custody-challenge answer and `5,256 B` single-leaf audit-packet verification refusals: `AllZeroChallengeNonce`, `ChallengePacketMismatch { mismatched_field: CtMerkleChallengeField }`, `ChallengeLeafOutOfBounds { total_byte_length: u64, total_leaf_count: u64, challenged_leaf_index: u64 }`, `ChallengeLeafLengthMismatch { challenged_leaf_index: u64, expected_leaf_bytes: u32, actual_leaf_bytes: usize }`, `ChallengePathByteLengthMismatch { total_byte_length: u64, challenged_leaf_index: u64, expected_path_bytes: usize, actual_path_bytes: usize }`, and `ChallengeAuthenticationFailed { total_byte_length: u64, challenged_leaf_index: u64 }`.
//!   - Sponge customization and `SHAKE256` / `cSHAKE256` extendable-output (`XOF`) refusals (reusing `CtMerkleSpongeMode` from [`crate::declaration`]): `InvalidSpongeCustomization { sponge_mode: CtMerkleSpongeMode, domain_tag_bytes: usize, max_domain_tag_bytes: usize }` and `XofOutputLengthOutOfRange { min_bytes: usize, max_bytes: usize, actual_bytes: usize }`.
//!   - Secret-safety and whole-error equality rationale: root, outboard-parent, slice-proof, and custody-challenge authentication-mismatch variants carry deterministic non-secret coordinate metadata (`total_byte_length`, `slice_start`, `slice_byte_length`, `parent_node_index`, `challenged_leaf_index`) rather than raw `64`-byte recomputed chaining values, preventing intermediate `KMAC256`-keyed digests under `PlaintextRootDisclosureMode::Keyed` from entering `Debug`, `Display`, or `tracing` diagnostics while enabling whole-error `PartialEq` assertions without precomputing corrupted sponge digests.
//!   - Inspection and family-error lifting operations (reusing `HashingIdentifier` from [`hashing_port::declaration`] and `BorrowedStdErrorSource`, `HashingDisposition`, `HashingError`, `HashingErrorConstructorParams`, `HashingErrorOrigin`, `HashingRecoverableDisposition`, and `OpaqueHashingMemberError` from [`hashing_port::error`]):
//!     - `category(&self) -> CtMerkleFailureCategory`, `member_identifier(&self) -> HashingIdentifier` (`HashingIdentifier::CtMerkle`), `recoverable_disposition(&self) -> HashingRecoverableDisposition` (`HashingRecoverableDisposition::ValueRefusal`), and `disposition(&self) -> HashingDisposition` (`HashingDisposition::ValueRefusal`).
//!     - `into_opaque_member_error(self) -> OpaqueHashingMemberError` (`From<CtMerkleError> for OpaqueHashingMemberError`) and `into_hashing_error(self, params: CtMerkleHashingErrorParams) -> HashingError`.
//!     - Explicit conversion rationale: `From<CtMerkleError> for HashingError` is omitted so `IHashingPort` entrypoints supply `CtMerkleHashingErrorParams` (`CtMerkleSingleUseRecovery`), guaranteeing unconsumed `SingleUseWrapper` custody inside `HashingInput`, `HashingDigestSourceInput`, `HashingSingleUseInputProduct`, or a bare `SingleUseWrapper` recovered from `SingleUseCommitError::into_unconsumed` is never discarded by implicit `?` propagation on a `ValueRefusal`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Builders (`#[derive(Default)]` strictly on `*Overrides` structs): `CtMerkleHashingErrorParamsOverrides { pub recovery: Option<CtMerkleSingleUseRecovery> }` and `build_ct_merkle_hashing_error_params(overrides: CtMerkleHashingErrorParamsOverrides) -> CtMerkleHashingErrorParams` (defaulting `recovery` to `CtMerkleSingleUseRecovery::Empty`).
//!
//! Branches (`CtMerkleErrorIdentifierSet`, `CtMerkleFailureCategory`, and `CtMerkleChallengeField` `name`, `try_from_name`, `TryFrom<&str>`, and canonical `Ord` and `ALL` ordering):
//! - `BRANCH-CLOSED-SET-SPELLING-AND-ORDER`: Condition: `name` is called on any closed variant of `CtMerkleErrorIdentifierSet`, `CtMerkleFailureCategory`, or `CtMerkleChallengeField`, or closed-set values of those types are compared through `PartialOrd` or `Ord` or collected into `BTreeSet`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical snake-case `&'static str` spelling, and derived `Ord` orders every closed set strictly in ascending `ALL` declaration order.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct canonical `&'static str` spelling or `std::cmp::Ordering` with every `ALL` slice strictly ascending and matching `BTreeSet` iteration order.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` passed to `CtMerkleFailureCategory::try_from_name` or `CtMerkleChallengeField::try_from_name` (or `TryFrom<&str>`) matches `variant.name()` for a variant in the target identifier's `ALL` slice.
//!   Decision: compares `name` against `Self::name` across `Self::ALL`.
//!   Dependency: `CtMerkleFailureCategory::name` or `CtMerkleChallengeField::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` passed to `CtMerkleFailureCategory::try_from_name` or `CtMerkleChallengeField::try_from_name` (or `TryFrom<&str>`) matches no spelling in the target identifier's `ALL` slice.
//!   Decision: exhausts `Self::ALL` without match and fails closed with the target's `CtMerkleErrorIdentifierSet` (`FailureCategory` or `ChallengeField`).
//!   Dependency: `CtMerkleFailureCategory::name` or `CtMerkleChallengeField::name`.
//!   Outcome: returns `Err(CtMerkleError::UnrecognizedIdentifierName { identifier_set, unrecognized_name: name.to_owned() })`.
//!
//! Branches (`CtMerkleError::category`, `member_identifier`, `recoverable_disposition`, `disposition`, `From<CtMerkleDeclarationError>`, and `From<HashingDeclarationError>`):
//! - `BRANCH-CATEGORY-DECLARATION-AND-INPUT-DISCLOSURE@v2`: Condition: `CtMerkleError::category` is evaluated on `Declaration`, `HashingDeclaration`, or `UnrecognizedIdentifierName` (including values wrapped unchanged via `From<CtMerkleDeclarationError>` or `From<HashingDeclarationError>`), or on `OperationKindMismatch`, `ResumeByKeyUnsupported`, `CrossSlotRelationViolation`, `PayloadExceedsCapacityCeiling`, `MissingKeyedVerificationSecret`, `UnexpectedVerificationSecret`, `VerificationSecretLengthMismatch`, or `AbsentDisclosureForbidsTreeProof`.
//!   Decision: `From::from` wraps upstream `CtMerkleDeclarationError` and `HashingDeclarationError` values unchanged, and exhaustive `match` classifies declaration and identifier boundary refusals as `CtMerkleFailureCategory::Declaration` and stage, `ResumeByKey` invocation, cross-slot, capacity, verification-secret, and Option C1 `Absent`-disclosure refusals as `CtMerkleFailureCategory::InputOrDisclosure`.
//!   Dependency: none.
//!   Outcome: returns `CtMerkleError::Declaration(error)` or `CtMerkleError::HashingDeclaration(error)` from `From::from`, and returns `CtMerkleFailureCategory::Declaration` or `CtMerkleFailureCategory::InputOrDisclosure` from `category`.
//! - `BRANCH-CATEGORY-MERKLE-OUTBOARD-SLICE-CHALLENGE-AND-SPONGE@v2`: Condition: `CtMerkleError::category` is evaluated on an outboard or root refusal (`AllZeroMerkleRoot`, `ObjectLengthMismatch`, `OutboardExceedsCapacity`, `OutboardByteLengthMismatch`, `OutboardParentChainingMismatch`, `OutboardRootMismatch`), a streaming slice refusal (`SliceRangeOverflow`, `SliceLengthExceedsBound`, `EmptySliceOnNonEmptyObject`, `SliceOutOfObjectBounds`, `SliceLeafGeometryMismatch`, `SliceBoundaryWitnessLengthMismatch`, `CandidateSliceLengthMismatch`, `SliceMetadataMismatch`, `SliceProofByteLengthMismatch`, `SliceAuthenticationFailed`), a custody-challenge refusal (`AllZeroChallengeNonce`, `ChallengePacketMismatch`, `ChallengeLeafOutOfBounds`, `ChallengeLeafLengthMismatch`, `ChallengePathByteLengthMismatch`, `ChallengeAuthenticationFailed`), or a sponge/XOF refusal (`InvalidSpongeCustomization`, `XofOutputLengthOutOfRange`).
//!   Decision: exhaustive `match` classifies each refusal into `CtMerkleFailureCategory::Outboard`, `CtMerkleFailureCategory::VerifiedSlice`, `CtMerkleFailureCategory::CustodyChallenge`, or `CtMerkleFailureCategory::SpongeOrXof`.
//!   Dependency: none.
//!   Outcome: returns the matching `CtMerkleFailureCategory` variant.
//! - `BRANCH-MEMBER-IDENTITY-AND-VALUE-REFUSAL-DISPOSITION`: Condition: `member_identifier`, `recoverable_disposition`, or `disposition` is queried on any `CtMerkleError` value.
//!   Decision: binds every refusal of pure in-process deterministic `CT-MERKLE-512-4K-V1` to `HashingIdentifier::CtMerkle`, `HashingRecoverableDisposition::ValueRefusal`, and `HashingDisposition::ValueRefusal`.
//!   Dependency: none.
//!   Outcome: returns `HashingIdentifier::CtMerkle`, `HashingRecoverableDisposition::ValueRefusal`, or `HashingDisposition::ValueRefusal`.
//!
//! Branches (`CtMerkleError::into_opaque_member_error`, `From<CtMerkleError> for OpaqueHashingMemberError`, and `CtMerkleError::into_hashing_error`):
//! - `BRANCH-INTO-OPAQUE-MEMBER-ERROR`: Condition: `CtMerkleError::into_opaque_member_error(self)` or `OpaqueHashingMemberError::from(error)` consumes a `CtMerkleError`.
//!   Decision: boxes `self` into a uniquely owned thread-safe `Box<dyn std::error::Error + Send + Sync + 'static>` with zero `Arc` or `Rc` sharing and zero erasure of its concrete runtime type or nested `Error::source` chain.
//!   Dependency: none.
//!   Outcome: returns `OpaqueHashingMemberError` recoverable by reference via `HashingError::downcast_member_source::<CtMerkleError>()`.
//! - `BRANCH-INTO-HASHING-ERROR-EMPTY-OR-NON-SINGLE-USE-RECOVERY`: Condition: `CtMerkleError::into_hashing_error(self, params)` receives `CtMerkleSingleUseRecovery::Empty`, or receives `CtMerkleSingleUseRecovery::StageInput(input)` or `CtMerkleSingleUseRecovery::DigestSource(source)` carrying only public or multi-use `SecretWrapper` products.
//!   Decision: extracts an empty unconsumed single-use wrapper vector via exhaustive `match` on `params.recovery` and constructs `HashingError` via `HashingError::new` under `HashingErrorOrigin::PreEffectMember` with `HashingRecoverableDisposition::ValueRefusal`, `HashingIdentifier::CtMerkle`, and `Box::new(self)`.
//!   Dependency: `HashingInput::into_unconsumed_single_use_wrappers`, `HashingDigestSourceInput::into_unconsumed_single_use_wrapper`, `HashingError::new`.
//!   Outcome: returns `HashingError` (`HashingDisposition::ValueRefusal`, `HashingErrorCause::MemberSource` for `HashingIdentifier::CtMerkle` downcasting to `&CtMerkleError`, and empty `unconsumed_single_use_inputs`).
//! - `BRANCH-INTO-HASHING-ERROR-PRESERVES-SINGLE-USE-INPUT@v2`: Condition: `CtMerkleError::into_hashing_error(self, params)` receives `CtMerkleSingleUseRecovery::StageInput(input)` or `CtMerkleSingleUseRecovery::DigestSource(source)` carrying `HashingDigestSourceInput::SingleUseMaterial`, `CtMerkleSingleUseRecovery::SingleUseProduct(product)`, or `CtMerkleSingleUseRecovery::UnconsumedWrapper(wrapper)`.
//!   Decision: moves the unconsumed `SingleUseWrapper` out of the carried [`hashing_port::declaration`] envelope or product, or moves `wrapper` directly from `CtMerkleSingleUseRecovery::UnconsumedWrapper(wrapper)` into `vec![wrapper]`, without copying or committing its payload, and seals `Box::new(self)` alongside the moved wrapper vector inside `HashingErrorOrigin::PreEffectMember` (`HashingRecoverableDisposition::ValueRefusal`, `HashingIdentifier::CtMerkle`).
//!   Dependency: `HashingInput::into_unconsumed_single_use_wrappers`, `HashingDigestSourceInput::into_unconsumed_single_use_wrapper`, `HashingSingleUseInputProduct::into_unconsumed_single_use_wrapper`, `HashingError::new`.
//!   Outcome: returns `HashingError` (`HashingDisposition::ValueRefusal`, `HashingErrorCause::MemberSource` for `HashingIdentifier::CtMerkle` downcasting to `&CtMerkleError`, and the unconsumed `SingleUseWrapper` recoverable by move via `HashingError::into_unconsumed_single_use_inputs`).
//!
//! Branches (`CtMerkleError`, `CtMerkleSingleUseRecovery`, and `CtMerkleHashingErrorParams` `std::fmt::Debug`, `std::fmt::Display`, `std::error::Error::source`, and `PartialEq` / `Eq`):
//! - `BRANCH-ERROR-SOURCE-DELEGATION-AND-LOCAL-NONE@v3`: Condition: `std::error::Error::source(&self)` is called on `CtMerkleError`.
//!   Decision: exhaustive `match` returns `Some(inner)` strictly on `CtMerkleError::Declaration(inner)` and `CtMerkleError::HashingDeclaration(inner)`, and returns `None` on `ResumeByKeyUnsupported` and every other locally originated `CT-MERKLE-512-4K-V1` refusal variant (including `SliceLeafGeometryMismatch` and `SliceBoundaryWitnessLengthMismatch`).
//!   Dependency: none.
//!   Outcome: returns `BorrowedStdErrorSource<'_>` (`Some(&(dyn std::error::Error + 'static))` for wrapped upstream declaration errors; `None` for local variants).
//! - `BRANCH-ERROR-DIAGNOSTICS-AND-EQUALITY-SECRET-FREE@v3`: Condition: any `CtMerkleError` variant (including `ResumeByKeyUnsupported`, `SliceLeafGeometryMismatch`, and `SliceBoundaryWitnessLengthMismatch`) or `CtMerkleHashingErrorParams` / `CtMerkleSingleUseRecovery` (including `UnconsumedWrapper(wrapper)`) is formatted via `std::fmt::Debug` or `std::fmt::Display`, or two `CtMerkleError` values (or, under `#[cfg(any(test, feature = "test-support"))]`, two `CtMerkleHashingErrorParams` or `CtMerkleSingleUseRecovery` values) are compared via `PartialEq::eq`.
//!   Decision: `Display::fmt` exhaustively renders canonical closed identifier spellings (`CtMerkleErrorIdentifierSet::name`, `HashingOperationKind::name` including `ResumeByKeyUnsupported { operation }`, `HashingCrossSlotRelation::name`, `HashingInputSlot::name`, `CtMerkleTreeCompressionMode::name`, `CtMerkleChallengeField::name`, `CtMerkleSpongeMode::name`), non-secret byte, leaf, and offset bounds, or delegated secret-free declaration error messages; `Debug` on `CtMerkleHashingErrorParams` and `CtMerkleSingleUseRecovery` delegates to form-descriptor-only product `Debug` and `SingleUseWrapper` `Debug` on `UnconsumedWrapper(wrapper)`; `PartialEq` compares `CtMerkleError` discriminants and fields across all builds and delegates `UnconsumedWrapper(wrapper)` equality in test configurations to constant-time `SingleUseWrapper` equality.
//!   Dependency: `CtMerkleDeclarationError::fmt`, `HashingDeclarationError::fmt`, `SingleUseWrapper::fmt`, `SingleUseWrapper::eq`, closed identifier `name` methods, `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes deterministic secret-free diagnostic output (`std::fmt::Result`) safe for direct workspace instrumentation, or returns exact structural `bool` equality (constant-time on `UnconsumedWrapper` in test configurations).

use hashing_port::declaration::{HashingDeclarationError, HashingIdentifier};
use hashing_port::error::{
    HashingDisposition, HashingError, HashingErrorConstructorParams, HashingErrorOrigin,
    HashingRecoverableDisposition, OpaqueHashingMemberError,
};

use crate::declaration::CtMerkleDeclarationError;

mod diagnostics;
mod interface;
mod interface_descriptors;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_category_and_disposition;
#[cfg(test)]
mod test_diagnostics_and_equality;
#[cfg(test)]
mod test_lifting_and_recovery;
#[cfg(test)]
mod test_source_and_equality;

pub use self::interface::CtMerkleError;
pub use self::interface_descriptors::{
    CtMerkleChallengeField, CtMerkleChallengeFieldAdmitReturn, CtMerkleErrorIdentifierSet,
    CtMerkleFailureCategory, CtMerkleFailureCategoryAdmitReturn, CtMerkleHashingErrorParams,
    CtMerkleSingleUseRecovery,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{CtMerkleHashingErrorParamsOverrides, build_ct_merkle_hashing_error_params};

impl CtMerkleErrorIdentifierSet {
    /// Complete ordered list of all closed [`CtMerkleErrorIdentifierSet`] variants in strictly ascending `Ord`
    /// declaration order.
    pub const ALL: [Self; 2] = [Self::FailureCategory, Self::ChallengeField];

    /// Returns the total canonical snake-case spelling for this error identifier set.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::FailureCategory => "failure_category",
            Self::ChallengeField => "challenge_field",
        }
    }
}

impl CtMerkleFailureCategory {
    /// Complete ordered list of all closed [`CtMerkleFailureCategory`] variants in strictly ascending `Ord`
    /// declaration order.
    pub const ALL: [Self; 6] = [
        Self::Declaration,
        Self::InputOrDisclosure,
        Self::Outboard,
        Self::VerifiedSlice,
        Self::CustodyChallenge,
        Self::SpongeOrXof,
    ];

    /// Returns the total canonical snake-case spelling for this failure category.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Declaration => "declaration",
            Self::InputOrDisclosure => "input_or_disclosure",
            Self::Outboard => "outboard",
            Self::VerifiedSlice => "verified_slice",
            Self::CustodyChallenge => "custody_challenge",
            Self::SpongeOrXof => "sponge_or_xof",
        }
    }

    /// Admits boundary text into [`CtMerkleFailureCategory`] by comparing against [`Self::ALL`].
    pub fn try_from_name(name: &str) -> CtMerkleFailureCategoryAdmitReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(CtMerkleError::UnrecognizedIdentifierName {
            identifier_set: CtMerkleErrorIdentifierSet::FailureCategory,
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for CtMerkleFailureCategory {
    type Error = CtMerkleError;

    fn try_from(value: &str) -> CtMerkleFailureCategoryAdmitReturn {
        Self::try_from_name(value)
    }
}

impl CtMerkleChallengeField {
    /// Complete ordered list of all closed [`CtMerkleChallengeField`] variants in strictly ascending `Ord` declaration
    /// order.
    pub const ALL: [Self; 6] = [
        Self::PacketKind,
        Self::CommitmentScheme,
        Self::ChallengeNonce,
        Self::TargetRoot,
        Self::TotalByteLength,
        Self::ChallengedLeafIndex,
    ];

    /// Returns the total canonical snake-case spelling for this custody-challenge packet field.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PacketKind => "packet_kind",
            Self::CommitmentScheme => "commitment_scheme",
            Self::ChallengeNonce => "challenge_nonce",
            Self::TargetRoot => "target_root",
            Self::TotalByteLength => "total_byte_length",
            Self::ChallengedLeafIndex => "challenged_leaf_index",
        }
    }

    /// Admits boundary text into [`CtMerkleChallengeField`] by comparing against [`Self::ALL`].
    pub fn try_from_name(name: &str) -> CtMerkleChallengeFieldAdmitReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(CtMerkleError::UnrecognizedIdentifierName {
            identifier_set: CtMerkleErrorIdentifierSet::ChallengeField,
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for CtMerkleChallengeField {
    type Error = CtMerkleError;

    fn try_from(value: &str) -> CtMerkleChallengeFieldAdmitReturn {
        Self::try_from_name(value)
    }
}

impl CtMerkleError {
    /// Classifies this refusal into its closed [`CtMerkleFailureCategory`] domain.
    #[must_use]
    pub const fn category(&self) -> CtMerkleFailureCategory {
        match self {
            Self::Declaration(_)
            | Self::HashingDeclaration(_)
            | Self::UnrecognizedIdentifierName { .. } => CtMerkleFailureCategory::Declaration,
            Self::OperationKindMismatch { .. }
            | Self::ResumeByKeyUnsupported { .. }
            | Self::CrossSlotRelationViolation { .. }
            | Self::PayloadExceedsCapacityCeiling { .. }
            | Self::MissingKeyedVerificationSecret
            | Self::UnexpectedVerificationSecret { .. }
            | Self::VerificationSecretLengthMismatch { .. }
            | Self::AbsentDisclosureForbidsTreeProof => CtMerkleFailureCategory::InputOrDisclosure,
            Self::AllZeroMerkleRoot
            | Self::ObjectLengthMismatch { .. }
            | Self::OutboardExceedsCapacity { .. }
            | Self::OutboardByteLengthMismatch { .. }
            | Self::OutboardParentChainingMismatch { .. }
            | Self::OutboardRootMismatch { .. } => CtMerkleFailureCategory::Outboard,
            Self::SliceRangeOverflow { .. }
            | Self::SliceLengthExceedsBound { .. }
            | Self::EmptySliceOnNonEmptyObject { .. }
            | Self::SliceOutOfObjectBounds { .. }
            | Self::SliceLeafGeometryMismatch { .. }
            | Self::SliceBoundaryWitnessLengthMismatch { .. }
            | Self::CandidateSliceLengthMismatch { .. }
            | Self::SliceMetadataMismatch { .. }
            | Self::SliceProofByteLengthMismatch { .. }
            | Self::SliceAuthenticationFailed { .. } => CtMerkleFailureCategory::VerifiedSlice,
            Self::AllZeroChallengeNonce
            | Self::ChallengePacketMismatch { .. }
            | Self::ChallengeLeafOutOfBounds { .. }
            | Self::ChallengeLeafLengthMismatch { .. }
            | Self::ChallengePathByteLengthMismatch { .. }
            | Self::ChallengeAuthenticationFailed { .. } => {
                CtMerkleFailureCategory::CustodyChallenge
            }
            Self::InvalidSpongeCustomization { .. } | Self::XofOutputLengthOutOfRange { .. } => {
                CtMerkleFailureCategory::SpongeOrXof
            }
        }
    }

    /// Returns the closed hashing member identifier ([`HashingIdentifier::CtMerkle`]) owning this refusal.
    #[must_use]
    pub const fn member_identifier(&self) -> HashingIdentifier {
        HashingIdentifier::CtMerkle
    }

    /// Returns the pre-effect recoverable failure disposition ([`HashingRecoverableDisposition::ValueRefusal`]) for
    /// pure in-process deterministic `CT-MERKLE-512-4K-V1` refusals.
    #[must_use]
    pub const fn recoverable_disposition(&self) -> HashingRecoverableDisposition {
        HashingRecoverableDisposition::ValueRefusal
    }

    /// Returns the concrete-independent family failure disposition ([`HashingDisposition::ValueRefusal`]) for pure
    /// in-process deterministic `CT-MERKLE-512-4K-V1` refusals.
    #[must_use]
    pub const fn disposition(&self) -> HashingDisposition {
        HashingDisposition::ValueRefusal
    }

    /// Boxes `self` into a uniquely owned thread-safe [`OpaqueHashingMemberError`] preserving runtime downcasting and
    /// nested `std::error::Error::source` chains.
    #[must_use]
    pub fn into_opaque_member_error(self) -> OpaqueHashingMemberError {
        Box::new(self)
    }

    /// Lifts `self` into [`HashingError`] under [`HashingErrorOrigin::PreEffectMember`], moving any unconsumed
    /// [`boundary_wrappers::single_use_wrapper::SingleUseWrapper`] out of `params.recovery` without copying or
    /// committing single-use custody.
    #[must_use]
    pub fn into_hashing_error(self, params: CtMerkleHashingErrorParams) -> HashingError {
        let unconsumed_single_use_inputs = match params.recovery {
            CtMerkleSingleUseRecovery::Empty => Vec::new(),
            CtMerkleSingleUseRecovery::StageInput(input) => {
                input.into_unconsumed_single_use_wrappers()
            }
            CtMerkleSingleUseRecovery::DigestSource(source) => {
                match source.into_unconsumed_single_use_wrapper() {
                    Some(wrapper) => vec![wrapper],
                    None => Vec::new(),
                }
            }
            CtMerkleSingleUseRecovery::SingleUseProduct(product) => {
                vec![product.into_unconsumed_single_use_wrapper()]
            }
            CtMerkleSingleUseRecovery::UnconsumedWrapper(wrapper) => vec![wrapper],
        };
        let disposition = self.recoverable_disposition();
        let member_identifier = self.member_identifier();
        HashingError::new(HashingErrorConstructorParams {
            origin: HashingErrorOrigin::PreEffectMember {
                disposition,
                member_identifier,
                source: self.into_opaque_member_error(),
                unconsumed_single_use_inputs,
            },
        })
    }
}

impl From<CtMerkleDeclarationError> for CtMerkleError {
    fn from(error: CtMerkleDeclarationError) -> Self {
        Self::Declaration(error)
    }
}

impl From<HashingDeclarationError> for CtMerkleError {
    fn from(error: HashingDeclarationError) -> Self {
        Self::HashingDeclaration(error)
    }
}
