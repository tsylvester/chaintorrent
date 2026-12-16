//! Secret-free thread-safe `CipherDeclarationError` and `test-support` conformance runner types for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use protocol_products::capsule_and_key_forms::CapsuleAndKeyFormsError;
use protocol_products::compatibility_suite::CompatibilitySuiteError;
use protocol_products::deployment_identity::DeploymentIdentityError;
use protocol_products::piece_geometry::{CounterLayout, PieceGeometryError};

use super::interface::{
    CipherDeclarationDomain, CipherDeclarationInvariantViolation, CipherIvCustodyMode,
    CipherIvFormDescriptor, CipherIvSlotFormDescriptor, CipherKeyCustodyMode,
    CipherKeySlotFormDescriptor, CipherOperation, CipherSliceFormDescriptor,
    CipherSlicePayloadKind,
};
#[cfg(any(test, feature = "test-support"))]
use super::interface_products::{
    CipherIvProduct, CipherSliceProduct, RelatedCipherWindowAndSliceSample,
    SingleUseCipherIvProduct,
};

/// Uniquely owned secret-free thread-safe error surface for [`super`] (`CR-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CipherDeclarationError {
    /// Underlying [`SecretWrapperError`] surfaced unchanged from [`boundary_wrappers::secret_wrapper`].
    SecretWrapper(SecretWrapperError),
    /// Underlying [`SingleUseWrapperError`] surfaced unchanged from [`boundary_wrappers::single_use_wrapper`].
    SingleUseWrapper(SingleUseWrapperError),
    /// Underlying [`DeploymentIdentityError`] surfaced unchanged from [`protocol_products::deployment_identity`].
    DeploymentIdentity(DeploymentIdentityError),
    /// Underlying [`PieceGeometryError`] surfaced unchanged from [`protocol_products::piece_geometry`].
    PieceGeometry(PieceGeometryError),
    /// Underlying [`CapsuleAndKeyFormsError`] surfaced unchanged from [`protocol_products::capsule_and_key_forms`].
    CapsuleAndKeyForms(CapsuleAndKeyFormsError),
    /// Underlying [`CompatibilitySuiteError`] surfaced unchanged from [`protocol_products::compatibility_suite`].
    CompatibilitySuite(CompatibilitySuiteError),
    /// Unrecognized boundary text spelling for a closed identifier or form-descriptor `domain`.
    UnknownIdentifierName {
        /// Closed domain whose `ALL` slice contained no matching spelling.
        domain: CipherDeclarationDomain,
        /// Rejected boundary text spelling.
        unrecognized_name: String,
    },
    /// Unrecognized or reserved (`0_u8`) wire code for a closed identifier or form-descriptor `domain`.
    UnknownWireCode {
        /// Closed domain whose `ALL` slice contained no matching wire code.
        domain: CipherDeclarationDomain,
        /// Rejected boundary `u8` wire code.
        wire_code: u8,
    },
    /// Product receipt buffer was `0` bytes long.
    EmptyProductEncoding,
    /// Leading encoding-version tag byte did not match any declared [`super::CipherEncodingVersion`].
    UnsupportedEncodingVersion {
        /// Unrecognized leading `u8` version discriminant.
        wire_code: u8,
    },
    /// Versioned product buffer ended ahead of the required minimum `V1` frame header.
    TruncatedProductEncoding {
        /// Minimum required frame byte length.
        min_bytes: usize,
        /// Actual byte length encountered.
        actual_bytes: usize,
    },
    /// Versioned product buffer exceeded its declared form ceiling prior to parsing.
    ProductEncodingExceedsMaximum {
        /// Inclusive maximum encoded byte ceiling.
        max_bytes: usize,
        /// Actual byte length encountered.
        actual_bytes: usize,
    },
    /// Versioned product buffer length disagreed with the exact frame length required by its header or form.
    InvalidProductEncodingLength {
        /// Exact expected encoded byte length.
        expected_bytes: usize,
        /// Actual byte length encountered.
        actual_bytes: usize,
    },
    /// Canonical boolean flag byte lay outside `{0_u8, 1_u8}`.
    NonCanonicalBooleanFlag {
        /// Rejected wire flag byte.
        wire_byte: u8,
    },
    /// Initialization-vector form descriptor disagreed with the expected or view-projected [`CipherIvFormDescriptor`].
    IvFormMismatch {
        /// Expected [`CipherIvFormDescriptor`].
        expected_form: CipherIvFormDescriptor,
        /// Actual [`CipherIvFormDescriptor`] encountered.
        actual_form: CipherIvFormDescriptor,
    },
    /// Initialization-vector slot form descriptor disagreed with the expected [`CipherIvSlotFormDescriptor`].
    IvSlotFormMismatch {
        /// Expected [`CipherIvSlotFormDescriptor`].
        expected_form: CipherIvSlotFormDescriptor,
        /// Actual [`CipherIvSlotFormDescriptor`] encountered.
        actual_form: CipherIvSlotFormDescriptor,
    },
    /// Piece-group key slot form descriptor disagreed with the expected [`CipherKeySlotFormDescriptor`].
    KeySlotFormMismatch {
        /// Expected [`CipherKeySlotFormDescriptor`].
        expected_form: CipherKeySlotFormDescriptor,
        /// Actual [`CipherKeySlotFormDescriptor`] encountered.
        actual_form: CipherKeySlotFormDescriptor,
    },
    /// Slice form descriptor disagreed with the expected or view-projected [`CipherSliceFormDescriptor`].
    SliceFormMismatch {
        /// Expected [`CipherSliceFormDescriptor`].
        expected_form: CipherSliceFormDescriptor,
        /// Actual [`CipherSliceFormDescriptor`] encountered.
        actual_form: CipherSliceFormDescriptor,
    },
    /// Wire slice payload kind disagreed with the accepted [`CipherSlicePayloadKind`].
    SlicePayloadKindMismatch {
        /// Expected [`CipherSlicePayloadKind`].
        expected_kind: CipherSlicePayloadKind,
        /// Actual [`CipherSlicePayloadKind`] encountered.
        actual_kind: CipherSlicePayloadKind,
    },
    /// Counter layout disagreed across geometry, initialization vector, wire header, or counter window.
    CounterLayoutMismatch {
        /// Expected [`CounterLayout`].
        expected_layout: CounterLayout,
        /// Actual [`CounterLayout`] encountered.
        actual_layout: CounterLayout,
    },
    /// Initialization-vector custody mode disagreed with the expected [`CipherIvCustodyMode`].
    IvCustodyModeMismatch {
        /// Expected [`CipherIvCustodyMode`].
        expected_mode: CipherIvCustodyMode,
        /// Actual [`CipherIvCustodyMode`] encountered.
        actual_mode: CipherIvCustodyMode,
    },
    /// Cipher operation disallowed the requested [`CipherIvCustodyMode`] (`SingleUseAllocation` on `Decrypt`).
    OperationDisallowsIvCustodyMode {
        /// Cipher operation rejecting `custody_mode`.
        operation: CipherOperation,
        /// Disallowed [`CipherIvCustodyMode`].
        custody_mode: CipherIvCustodyMode,
    },
    /// Piece-group key custody mode disagreed with the expected [`CipherKeyCustodyMode`].
    KeyCustodyModeMismatch {
        /// Expected [`CipherKeyCustodyMode`].
        expected_mode: CipherKeyCustodyMode,
        /// Actual [`CipherKeyCustodyMode`] encountered.
        actual_mode: CipherKeyCustodyMode,
    },
    /// Slice payload had `0` bytes, below [`super::MIN_CIPHER_SLICE_BYTES`].
    EmptySlicePayload,
    /// Slice payload exceeded [`super::MAX_CIPHER_SLICE_BYTES`] (`4 MiB`).
    SliceLengthExceedsMaximum {
        /// Inclusive maximum slice payload byte width ([`super::MAX_CIPHER_SLICE_BYTES`]).
        max_bytes: u32,
        /// Actual slice payload byte length encountered.
        actual_bytes: usize,
    },
    /// Zero-based piece-group index lay at or above manifest `group_count`.
    GroupIndexOutOfRange {
        /// Rejected zero-based piece-group index.
        group_index: u64,
        /// Manifest piece-group count (`0` on empty deployments).
        group_count: u64,
    },
    /// Intra-group byte offset was not an exact multiple of [`super::CIPHER_BLOCK_BYTES`] (`16`).
    GroupOffsetNotBlockAligned {
        /// Required cipher block alignment in bytes (`16`).
        block_bytes: u32,
        /// Unaligned intra-group byte offset.
        group_byte_offset: u32,
    },
    /// Non-terminal slice byte length was not an exact multiple of [`super::CIPHER_BLOCK_BYTES`] (`16`).
    NonTerminalSliceNotBlockAligned {
        /// Required cipher block alignment in bytes (`16`).
        block_bytes: u32,
        /// Unaligned non-terminal slice byte length.
        slice_byte_length: u32,
    },
    /// `(group_index, group_byte_offset, starting_block_index)` violated `16 KiB..=MAX_PIECE_GROUP_SIZE_BYTES` group-block geometry.
    GroupCounterOffsetMismatch {
        /// Zero-based piece-group index.
        group_index: u64,
        /// Intra-group byte offset.
        group_byte_offset: u32,
        /// Inconsistent starting `16`-byte block counter index.
        starting_block_index: u64,
    },
    /// Slice span `group_byte_offset + slice_byte_length` straddled or exceeded the containing piece-group byte span.
    SliceExceedsGroupBounds {
        /// Zero-based piece-group index.
        group_index: u64,
        /// Containing piece-group byte length.
        group_byte_length: u32,
        /// Intra-group starting byte offset.
        group_byte_offset: u32,
        /// Requested slice byte length.
        slice_byte_length: u32,
    },
    /// Checked `u32`, `u64`, `u128`, or `usize` arithmetic or conversion overflowed.
    ArithmeticOverflow,
    /// Block counter exceeded or wrapped past the layout's `64`-bit (`u64::MAX`) or `32`-bit (`u32::MAX`) counter ceiling.
    CounterBlockOverflow {
        /// Governing [`CounterLayout`].
        counter_layout: CounterLayout,
        /// Starting `16`-byte block counter index.
        starting_block_index: u64,
        /// Number of `16`-byte cipher blocks requested from `starting_block_index`.
        block_count: u32,
    },
    /// Slice end byte exceeded `counter_layout.max_addressable_bytes()` (`2^68` or `2^36`).
    ExtentExceedsMaxAddressableBytes {
        /// Governing [`CounterLayout`].
        counter_layout: CounterLayout,
        /// Maximum non-wrapping addressable byte extent for `counter_layout`.
        max_addressable_bytes: u128,
        /// Actual slice end byte offset in the deployment stream.
        actual_end_byte: u128,
    },
    /// Requested intra-slice `block_offset` lay at or above `block_count`.
    BlockOffsetOutOfRange {
        /// Rejected zero-based block offset within the slice window.
        block_offset: u32,
        /// Total `16`-byte cipher blocks covered by the slice window.
        block_count: u32,
    },
    /// Decoded [`super::CipherSliceView`] disagreed with the resolved [`super::CipherCounterWindow`].
    SliceWindowMismatch {
        /// Expected starting block index from [`super::CipherCounterWindow`].
        expected_starting_block_index: u64,
        /// Actual starting block index on [`super::CipherSliceView`].
        actual_starting_block_index: u64,
        /// Expected slice byte length from [`super::CipherCounterWindow`].
        expected_byte_length: u32,
        /// Actual slice byte length on [`super::CipherSliceView`].
        actual_byte_length: u32,
        /// Expected terminal-slice flag from [`super::CipherCounterWindow`].
        expected_is_final: bool,
        /// Actual terminal-slice flag on [`super::CipherSliceView`].
        actual_is_final: bool,
    },
    /// Candidate [`super::CipherMemberDeclaration`] violated a closed static declaration invariant.
    InvalidMemberDeclaration {
        /// Closed invariant violation reason.
        reason: CipherDeclarationInvariantViolation,
    },
    /// Caller-supplied public `context` exceeded [`super::MAX_CIPHER_DECLARATION_DIGEST_CONTEXT_BYTES`] (`32_768`).
    DigestContextExceedsMaximum {
        /// Actual caller context byte length.
        actual_bytes: usize,
        /// Inclusive maximum context byte length (`32_768`).
        max_bytes: usize,
    },
    /// Checked `u32` or `usize` keyed-digest transcript sizing overflowed.
    DigestTranscriptLengthOverflow {
        /// Caller context byte length.
        context_bytes: usize,
        /// Encoded product byte length.
        encoding_bytes: usize,
    },
}

/// Closed identifier naming every valid round-trip, window-consistency, and malformed-refusal conformance check across [`super`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CipherDeclarationConformanceCheck {
    /// Valid [`CipherIvProduct`] decode round-trip and deterministic re-encoding check.
    IvValidRoundTrip,
    /// Malformed [`CipherIvProduct`] receipt-decoder refusal check.
    IvMalformedRefusal,
    /// Valid [`SingleUseCipherIvProduct`] decode round-trip, deterministic re-encoding, pre-effect recovery, and commit check.
    SingleUseIvValidRoundTrip,
    /// Malformed [`SingleUseCipherIvProduct`] receipt-decoder refusal check.
    SingleUseIvMalformedRefusal,
    /// Valid [`CipherSliceProduct`] decode round-trip and deterministic re-encoding check.
    SliceValidRoundTrip,
    /// Malformed [`CipherSliceProduct`] receipt-decoder refusal check.
    SliceMalformedRefusal,
    /// Valid [`RelatedCipherWindowAndSliceSample`] decode round-trip and [`super::CipherSliceView::validate_against_window`] agreement check.
    RelatedWindowAndSliceValid,
}

/// Closed boundary-product sample carried by move inside a [`CipherDeclarationRegressionCase`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, PartialEq, Eq)]
pub enum CipherDeclarationProductSample {
    /// Owned [`CipherIvProduct`] fixture.
    CipherIv(CipherIvProduct),
    /// Move-only [`SingleUseCipherIvProduct`] fixture.
    SingleUseCipherIv(SingleUseCipherIvProduct),
    /// Owned [`CipherSliceProduct`] fixture.
    CipherSlice(CipherSliceProduct),
    /// Related [`RelatedCipherWindowAndSliceSample`] window-and-slice fixture.
    RelatedWindowAndSlice(Box<RelatedCipherWindowAndSliceSample>),
}

/// Persisted product-form regression fixture replayed ahead of seeded `proptest` generation in [`super::run_cipher_declaration_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, PartialEq, Eq)]
pub struct CipherDeclarationRegressionCase {
    /// Target [`CipherDeclarationConformanceCheck`] governing expected round-trip vs refusal behavior.
    pub check: CipherDeclarationConformanceCheck,
    /// Product wrapper or related window-and-slice sample replayed by move against `check`.
    pub sample: CipherDeclarationProductSample,
}

/// Stateless collaborator dependencies slot for [`super::run_cipher_declaration_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CipherDeclarationConformanceDeps;

/// Seed and sample-count control parameters for [`super::run_cipher_declaration_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CipherDeclarationConformanceParams {
    /// Number of seeded `proptest` cases executed per closed form-descriptor strategy.
    pub proptest_cases: u32,
    /// Deterministic `32`-byte ChaCha seed driving `proptest` generation.
    pub seed: [u8; 32],
}

/// Persisted regression-replay payload for [`super::run_cipher_declaration_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, PartialEq, Eq)]
pub struct CipherDeclarationConformancePayload {
    /// In-package persisted regression fixtures replayed before `proptest` generation.
    pub regression_cases: Vec<CipherDeclarationRegressionCase>,
}

/// Success return value of [`super::run_cipher_declaration_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CipherDeclarationConformanceSuccessReturn {
    /// Total number of persisted regressions, boundary fixtures, and `proptest` samples verified.
    pub cases_verified: usize,
}

/// Typed conformance violation returned by [`super::run_cipher_declaration_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, PartialEq, Eq)]
pub enum CipherDeclarationConformanceError {
    /// A valid-form sample failed `decode_receipt` or `try_new` re-encoding.
    ValidSampleDecodeFailed {
        /// Violated [`CipherDeclarationConformanceCheck`].
        check: CipherDeclarationConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: Box<CipherDeclarationRegressionCase>,
        /// Underlying [`CipherDeclarationError`] returned by `decode_receipt` or `try_new`.
        error: CipherDeclarationError,
    },
    /// Re-encoding the decoded typed view produced different canonical bytes.
    NonDeterministicReencode {
        /// Violated [`CipherDeclarationConformanceCheck`].
        check: CipherDeclarationConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: Box<CipherDeclarationRegressionCase>,
        /// Original encoded byte length.
        first_byte_length: usize,
        /// Re-encoded byte length.
        second_byte_length: usize,
    },
    /// A move-only [`SingleUseCipherIvProduct`] violated pre-effect commit refusal, `into_unconsumed` preservation, or commit transition invariants.
    SingleUseRecoveryViolation {
        /// Violated [`CipherDeclarationConformanceCheck`].
        check: CipherDeclarationConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: Box<CipherDeclarationRegressionCase>,
    },
    /// A related window-and-slice sample failed [`super::CipherSliceView::validate_against_window`] or window re-resolution.
    WindowConsistencyViolation {
        /// Violated [`CipherDeclarationConformanceCheck`].
        check: CipherDeclarationConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: Box<CipherDeclarationRegressionCase>,
        /// Underlying [`CipherDeclarationError`] raised by window validation.
        error: CipherDeclarationError,
    },
    /// A malformed-encoding sample unexpectedly succeeded under `decode_receipt` (or mismatched check vs sample variant).
    MalformedSampleAccepted {
        /// Violated [`CipherDeclarationConformanceCheck`].
        check: CipherDeclarationConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: Box<CipherDeclarationRegressionCase>,
    },
}

/// Two-arm return type for [`super::run_cipher_declaration_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
pub type CipherDeclarationConformanceReturn =
    Result<CipherDeclarationConformanceSuccessReturn, CipherDeclarationConformanceError>;

/// Four-slot standalone function type for [`super::run_cipher_declaration_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
pub type CipherDeclarationConformanceFn = fn(
    &CipherDeclarationConformanceDeps,
    CipherDeclarationConformanceParams,
    CipherDeclarationConformancePayload,
) -> CipherDeclarationConformanceReturn;
