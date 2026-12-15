//! Uniquely owned secret-free `CapsuleAndKeyFormsError` and `test-support` form-conformance types and aliases for [`super`].

use boundary_wrappers::secret_wrapper::{SecretMaterialKind, SecretWrapperError};
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use canonical_codec::field_frame::CanonicalCodecError;

use crate::credential_forms::{CredentialForm, CredentialFormsError, IdentityScope};
use crate::deployment_identity::DeploymentIdentityError;
use crate::piece_geometry::{CounterLayout, PieceGeometryError};

use super::interface::{
    CapsuleAndKeyFormsDomain, CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor,
    PieceGroupKeyFormDescriptor, SidecarEntryFormDescriptor, SidecarWrapSuiteIdentifier,
    WrappedPieceGroupKeyFormDescriptor,
};
#[cfg(any(test, feature = "test-support"))]
use super::interface_keys_and_error::{
    PieceGroupKeyProduct, SidecarEntryProduct, SingleUsePieceGroupKeyProduct,
    WrappedPieceGroupKeyProduct,
};
#[cfg(any(test, feature = "test-support"))]
use super::interface_products::{
    CapsuleProduct, EncapsulatedKeyProduct, SingleUseEncapsulatedKeyProduct,
};

/// Uniquely owned thread-safe secret-free error surface for [`super`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CapsuleAndKeyFormsError {
    /// Underlying canonical frame or `EvmAbiCodec` refusal.
    CanonicalCodec(CanonicalCodecError),
    /// Underlying [`boundary_wrappers::secret_wrapper::SecretWrapper`] bound or custody refusal.
    SecretWrapper(SecretWrapperError),
    /// Underlying [`boundary_wrappers::single_use_wrapper::SingleUseWrapper`] scope, receipt-form, or custody refusal.
    SingleUseWrapper(SingleUseWrapperError),
    /// Underlying [`crate::deployment_identity`] identifier refusal.
    DeploymentIdentity(DeploymentIdentityError),
    /// Underlying [`crate::piece_geometry`] counter-layout or group-index refusal.
    PieceGeometry(PieceGeometryError),
    /// Underlying [`crate::credential_forms`] wire-code refusal.
    CredentialForms(CredentialFormsError),
    /// Product encoding buffer was empty (`0` bytes) and lacked the leading `1`-byte encoding-version wire tag.
    EmptyProductEncoding,
    /// Product encoding carried an unrecognized or unsupported leading encoding-version `u8` wire code.
    UnsupportedEncodingVersion {
        /// Unrecognized or unsupported leading encoding-version `u8` wire code.
        wire_code: u8,
    },
    /// Boundary text matched no closed variant in `domain`.
    UnknownIdentifierName {
        /// Closed identifier or form-descriptor domain that rejected `unrecognized_name`.
        domain: CapsuleAndKeyFormsDomain,
        /// Unrecognized boundary spelling.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no closed variant in `domain`.
    UnknownWireCode {
        /// Closed identifier or form-descriptor domain that rejected `wire_code`.
        domain: CapsuleAndKeyFormsDomain,
        /// Unrecognized `u8` wire code.
        wire_code: u8,
    },
    /// `(credential_form, wrap_suite)` paired a lattice-bearing suite with classical `BLAKE3` keyed wrapping.
    UnsupportedCredentialWrapSuiteCombination {
        /// Requested [`CredentialForm`].
        credential_form: CredentialForm,
        /// Requested [`SidecarWrapSuiteIdentifier`].
        wrap_suite: SidecarWrapSuiteIdentifier,
    },
    /// Caller-supplied keyed-digest `context` exceeded [`super::interface::MAX_CAPSULE_AND_KEY_FORMS_DIGEST_CONTEXT_BYTES`].
    DigestContextExceedsMaximum {
        /// Actual `context` byte length supplied.
        actual_bytes: usize,
        /// Maximum permitted `context` byte length (`32_768`).
        max_bytes: usize,
    },
    /// Checked `KMAC256` keyed-digest transcript or chunk dimension overflowed `u32` or `usize`.
    DigestTranscriptLengthOverflow {
        /// Caller `context` byte length.
        context_bytes: usize,
        /// Product `encoding` byte length.
        encoding_bytes: usize,
    },
    /// Capsule form descriptor disagreed with the view or accepted receipt form.
    CapsuleFormMismatch {
        /// Expected capsule form descriptor.
        expected_form: CapsuleFormDescriptor,
        /// Actual capsule form descriptor encountered.
        actual_form: CapsuleFormDescriptor,
    },
    /// Encapsulated-key form descriptor disagreed with the view or accepted receipt form.
    EncapsulatedKeyFormMismatch {
        /// Expected encapsulated-key form descriptor.
        expected_form: EncapsulatedKeyFormDescriptor,
        /// Actual encapsulated-key form descriptor encountered.
        actual_form: EncapsulatedKeyFormDescriptor,
    },
    /// Piece-group key form descriptor disagreed with the view or accepted receipt form.
    PieceGroupKeyFormMismatch {
        /// Expected piece-group key form descriptor.
        expected_form: PieceGroupKeyFormDescriptor,
        /// Actual piece-group key form descriptor encountered.
        actual_form: PieceGroupKeyFormDescriptor,
    },
    /// Wrapped piece-group key form descriptor disagreed with the view or accepted receipt form.
    WrappedPieceGroupKeyFormMismatch {
        /// Expected wrapped piece-group key form descriptor.
        expected_form: WrappedPieceGroupKeyFormDescriptor,
        /// Actual wrapped piece-group key form descriptor encountered.
        actual_form: WrappedPieceGroupKeyFormDescriptor,
    },
    /// Header-sidecar entry form descriptor disagreed with the view or accepted receipt form.
    SidecarEntryFormMismatch {
        /// Expected header-sidecar entry form descriptor.
        expected_form: SidecarEntryFormDescriptor,
        /// Actual header-sidecar entry form descriptor encountered.
        actual_form: SidecarEntryFormDescriptor,
    },
    /// Decoded wire header [`CredentialForm`] disagreed with the accepted form descriptor.
    CredentialFormMismatch {
        /// Expected [`CredentialForm`] projected by the accepted form descriptor.
        expected_form: CredentialForm,
        /// Actual [`CredentialForm`] decoded from the wire header.
        actual_form: CredentialForm,
    },
    /// Decoded wire header [`IdentityScope`] disagreed with the accepted form descriptor.
    IdentityScopeMismatch {
        /// Expected [`IdentityScope`] projected by the accepted form descriptor.
        expected_scope: IdentityScope,
        /// Actual [`IdentityScope`] decoded from the wire header.
        actual_scope: IdentityScope,
    },
    /// Decoded wire header [`SidecarWrapSuiteIdentifier`] disagreed with the accepted form descriptor.
    WrapSuiteMismatch {
        /// Expected [`SidecarWrapSuiteIdentifier`] projected by the accepted form descriptor.
        expected_suite: SidecarWrapSuiteIdentifier,
        /// Actual [`SidecarWrapSuiteIdentifier`] decoded from the wire header.
        actual_suite: SidecarWrapSuiteIdentifier,
    },
    /// Decoded wire header [`CounterLayout`] disagreed with the accepted form descriptor.
    CounterLayoutMismatch {
        /// Expected [`CounterLayout`] projected by the accepted form descriptor.
        expected_layout: CounterLayout,
        /// Actual [`CounterLayout`] decoded from the wire header.
        actual_layout: CounterLayout,
    },
    /// At least one `C12-MP` capsule slice or `BonehBoyen` capsule group element was all-zero (`CR-06`, `CR-08`).
    ZeroCapsuleComponent,
    /// A `64`-byte `EIP-2537` `BLS12-381` coordinate word had non-zero leading bytes in `word[0..16]` (`XA-01`).
    NonCanonicalEip2537CoordinatePadding,
    /// A `32`-byte XOR-wrapped piece-group key was all-zero (`CR-06`, `XA-01`).
    ZeroWrappedPieceGroupKey,
    /// An encapsulated-key `SecretWrapper` carried a `SecretMaterialKind` other than `SecretMaterialKind::DerivedKeyMaterial` (`CR-07`).
    EncapsulatedKeyMaterialMismatch {
        /// Expected material kind (`SecretMaterialKind::DerivedKeyMaterial`).
        expected_kind: SecretMaterialKind,
        /// Actual material kind encountered.
        actual_kind: SecretMaterialKind,
    },
    /// An encapsulated-key `SecretWrapper` declared byte length disagreed with the form's required key byte width (`64`, `576`, or `384`).
    EncapsulatedKeyByteLengthMismatch {
        /// Required byte length for the form descriptor.
        expected_bytes: usize,
        /// Actual declared byte length encountered.
        actual_bytes: usize,
    },
    /// An encapsulated key was all-zero (`CR-08`).
    ZeroEncapsulatedKey,
    /// A piece-group key `SecretWrapper` carried a `SecretMaterialKind` other than `SecretMaterialKind::PieceGroupKey` (`CR-07`).
    PieceGroupKeyMaterialMismatch {
        /// Expected material kind (`SecretMaterialKind::PieceGroupKey`).
        expected_kind: SecretMaterialKind,
        /// Actual material kind encountered.
        actual_kind: SecretMaterialKind,
    },
    /// A piece-group key `SecretWrapper` declared byte length disagreed with [`super::interface::AES_256_PIECE_GROUP_KEY_BYTES`] (`32`).
    PieceGroupKeyByteLengthMismatch {
        /// Required byte length (`32`).
        expected_bytes: usize,
        /// Actual declared byte length encountered.
        actual_bytes: usize,
    },
    /// A `32`-byte symmetric piece-group key was all-zero (`CR-07`, `CR-08`).
    ZeroPieceGroupKey,
}

/// Closed identifier naming every valid round-trip and malformed-refusal conformance check across [`super`]'s seven boundary products.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CapsuleAndKeyFormsConformanceCheck {
    /// Valid [`CapsuleProduct`] decode round-trip and deterministic re-encoding check.
    CapsuleValidRoundTrip,
    /// Malformed [`CapsuleProduct`] receipt-decoder refusal check.
    CapsuleMalformedRefusal,
    /// Valid [`EncapsulatedKeyProduct`] memory-only custody-refusal, decode round-trip, and deterministic re-encoding check.
    EncapsulatedKeyValidRoundTrip,
    /// Malformed [`EncapsulatedKeyProduct`] receipt-decoder refusal check.
    EncapsulatedKeyMalformedRefusal,
    /// Valid [`SingleUseEncapsulatedKeyProduct`] memory-only custody-refusal, single-use pre-effect recovery, decode round-trip, and deterministic re-encoding check.
    SingleUseEncapsulatedKeyValidRoundTrip,
    /// Malformed [`SingleUseEncapsulatedKeyProduct`] receipt-decoder refusal check.
    SingleUseEncapsulatedKeyMalformedRefusal,
    /// Valid [`PieceGroupKeyProduct`] memory-only custody-refusal, decode round-trip, and deterministic re-encoding check.
    PieceGroupKeyValidRoundTrip,
    /// Malformed [`PieceGroupKeyProduct`] receipt-decoder refusal check.
    PieceGroupKeyMalformedRefusal,
    /// Valid [`SingleUsePieceGroupKeyProduct`] memory-only custody-refusal, single-use pre-effect recovery, decode round-trip, and deterministic re-encoding check.
    SingleUsePieceGroupKeyValidRoundTrip,
    /// Malformed [`SingleUsePieceGroupKeyProduct`] receipt-decoder refusal check.
    SingleUsePieceGroupKeyMalformedRefusal,
    /// Valid [`WrappedPieceGroupKeyProduct`] decode round-trip and deterministic re-encoding check.
    WrappedPieceGroupKeyValidRoundTrip,
    /// Malformed [`WrappedPieceGroupKeyProduct`] receipt-decoder refusal check.
    WrappedPieceGroupKeyMalformedRefusal,
    /// Valid [`SidecarEntryProduct`] decode round-trip, deterministic re-encoding, and standalone component-extraction check.
    SidecarEntryValidRoundTrip,
    /// Malformed [`SidecarEntryProduct`] receipt-decoder refusal check.
    SidecarEntryMalformedRefusal,
}

/// Closed boundary-product sample carried by move inside a [`CapsuleAndKeyFormsRegressionCase`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, PartialEq, Eq)]
pub enum CapsuleAndKeyFormsProductSample {
    /// Owned [`CapsuleProduct`] fixture.
    Capsule(CapsuleProduct),
    /// Owned [`EncapsulatedKeyProduct`] fixture.
    EncapsulatedKey(EncapsulatedKeyProduct),
    /// Move-only [`SingleUseEncapsulatedKeyProduct`] fixture.
    SingleUseEncapsulatedKey(SingleUseEncapsulatedKeyProduct),
    /// Owned [`PieceGroupKeyProduct`] fixture.
    PieceGroupKey(PieceGroupKeyProduct),
    /// Move-only [`SingleUsePieceGroupKeyProduct`] fixture.
    SingleUsePieceGroupKey(SingleUsePieceGroupKeyProduct),
    /// Owned [`WrappedPieceGroupKeyProduct`] fixture.
    WrappedPieceGroupKey(WrappedPieceGroupKeyProduct),
    /// Owned [`SidecarEntryProduct`] fixture.
    SidecarEntry(SidecarEntryProduct),
}

/// Persisted product-form regression fixture replayed ahead of seeded `proptest` generation in [`super::run_capsule_and_key_forms_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, PartialEq, Eq)]
pub struct CapsuleAndKeyFormsRegressionCase {
    /// Target [`CapsuleAndKeyFormsConformanceCheck`] governing expected round-trip vs refusal behavior.
    pub check: CapsuleAndKeyFormsConformanceCheck,
    /// Product wrapper instance replayed by move against `check`.
    pub sample: CapsuleAndKeyFormsProductSample,
}

/// Stateless collaborator dependencies slot for [`super::run_capsule_and_key_forms_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CapsuleAndKeyFormsConformanceDeps;

/// Seed and sample-count control parameters for [`super::run_capsule_and_key_forms_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CapsuleAndKeyFormsConformanceParams {
    /// Number of seeded `proptest` cases executed per closed form-descriptor strategy.
    pub proptest_cases: u32,
    /// Deterministic `32`-byte ChaCha seed driving `proptest` generation.
    pub seed: [u8; 32],
}

/// Persisted regression-replay payload for [`super::run_capsule_and_key_forms_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, PartialEq, Eq)]
pub struct CapsuleAndKeyFormsConformancePayload {
    /// In-package persisted regression fixtures replayed before `proptest` generation.
    pub regression_cases: Vec<CapsuleAndKeyFormsRegressionCase>,
}

/// Success return value of [`super::run_capsule_and_key_forms_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CapsuleAndKeyFormsConformanceSuccessReturn {
    /// Total number of persisted regressions, boundary fixtures, and `proptest` samples verified.
    pub cases_verified: usize,
}

/// Typed conformance violation returned by [`super::run_capsule_and_key_forms_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, PartialEq, Eq)]
pub enum CapsuleAndKeyFormsConformanceError {
    /// A valid-form sample failed `decode_receipt`, `try_new` re-encoding, or sidecar component extraction.
    ValidSampleDecodeFailed {
        /// Violated [`CapsuleAndKeyFormsConformanceCheck`].
        check: CapsuleAndKeyFormsConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: Box<CapsuleAndKeyFormsRegressionCase>,
        /// Underlying [`CapsuleAndKeyFormsError`] returned by `decode_receipt`, `try_new`, or extraction.
        error: CapsuleAndKeyFormsError,
    },
    /// Re-encoding the decoded typed view (or extracted sidecar component) produced different canonical bytes.
    NonDeterministicReencode {
        /// Violated [`CapsuleAndKeyFormsConformanceCheck`].
        check: CapsuleAndKeyFormsConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: Box<CapsuleAndKeyFormsRegressionCase>,
        /// Original encoded byte length.
        first_byte_length: usize,
        /// Re-encoded byte length.
        second_byte_length: usize,
    },
    /// A secret or single-use product violated its `CR-07` memory-only custody-class persistence invariant (`expose_for_custody`).
    CustodyClassViolation {
        /// Violated [`CapsuleAndKeyFormsConformanceCheck`].
        check: CapsuleAndKeyFormsConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: Box<CapsuleAndKeyFormsRegressionCase>,
    },
    /// A single-use product violated pre-effect commit refusal or `into_unconsumed` preservation invariants.
    SingleUseRecoveryViolation {
        /// Violated [`CapsuleAndKeyFormsConformanceCheck`].
        check: CapsuleAndKeyFormsConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: Box<CapsuleAndKeyFormsRegressionCase>,
    },
    /// A malformed-encoding sample unexpectedly succeeded under `decode_receipt` (or mismatched check vs sample variant).
    MalformedSampleAccepted {
        /// Violated [`CapsuleAndKeyFormsConformanceCheck`].
        check: CapsuleAndKeyFormsConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: Box<CapsuleAndKeyFormsRegressionCase>,
    },
}

/// Two-arm return type for [`super::run_capsule_and_key_forms_conformance`].
#[cfg(any(test, feature = "test-support"))]
pub type CapsuleAndKeyFormsConformanceReturn =
    Result<CapsuleAndKeyFormsConformanceSuccessReturn, CapsuleAndKeyFormsConformanceError>;

/// Four-slot standalone function type for [`super::run_capsule_and_key_forms_conformance`].
#[cfg(any(test, feature = "test-support"))]
pub type CapsuleAndKeyFormsConformanceFn = fn(
    &CapsuleAndKeyFormsConformanceDeps,
    CapsuleAndKeyFormsConformanceParams,
    CapsuleAndKeyFormsConformancePayload,
) -> CapsuleAndKeyFormsConformanceReturn;
