//! Uniquely owned thread-safe secret-free `EnvelopeFormsError` and `test-support` strategy aliases and four-slot conformance types for [`super`].

use boundary_wrappers::secret_wrapper::{SecretMaterialKind, SecretWrapperError};
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use canonical_codec::field_frame::CanonicalCodecError;
#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;

use crate::credential_forms::{CredentialForm, CredentialFormsError};
use crate::deployment_identity::{DeploymentIdentityError, PrincipalIdFormDescriptor};
use crate::key_commitment::{KeyCommitmentError, PqKeyCommitmentFormDescriptor};

use super::interface::{
    EnvelopeAlgebraIdentifier, EnvelopeFormsDomain, EnvelopeProductFormDescriptor,
    EnvelopePublicKeyFormDescriptor, EnvelopeSecretKeyFormDescriptor, PopStatementFormDescriptor,
    WrapCoinsFormDescriptor,
};
#[cfg(any(test, feature = "test-support"))]
use super::interface_envelope_and_error::{EnvelopeProduct, WrapCoinsProduct};
#[cfg(any(test, feature = "test-support"))]
use super::interface_keys_and_pop::{
    EnvelopePublicKeyProduct, EnvelopeSecretKeyProduct, PopStatementProduct,
};

/// Uniquely owned thread-safe secret-free error surface for [`super`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EnvelopeFormsError {
    /// Underlying canonical frame or `EvmAbiCodec` refusal.
    CanonicalCodec(CanonicalCodecError),
    /// Underlying [`boundary_wrappers::secret_wrapper::SecretWrapper`] bound or custody refusal.
    SecretWrapper(SecretWrapperError),
    /// Underlying [`boundary_wrappers::single_use_wrapper::SingleUseWrapper`] scope, receipt-form, or custody refusal.
    SingleUseWrapper(SingleUseWrapperError),
    /// Underlying [`crate::deployment_identity`] product refusal.
    DeploymentIdentity(DeploymentIdentityError),
    /// Underlying [`crate::key_commitment`] product refusal.
    KeyCommitment(KeyCommitmentError),
    /// Underlying [`crate::credential_forms`] identifier refusal.
    CredentialForms(CredentialFormsError),
    /// Product encoding buffer was empty and lacked the leading `1`-byte [`super::EnvelopeFormsEncodingVersion`] wire tag (`XA-01@v2`).
    EmptyProductEncoding,
    /// Product encoding carried an unrecognized or unsupported leading [`super::EnvelopeFormsEncodingVersion`] wire byte (`XA-01@v2`).
    UnsupportedEncodingVersion {
        /// Unrecognized or unsupported leading encoding-version `u8` wire code.
        wire_code: u8,
    },
    /// Boundary text matched no closed variant in `domain`.
    UnknownIdentifierName {
        /// Closed identifier or form-descriptor domain that rejected `unrecognized_name`.
        domain: EnvelopeFormsDomain,
        /// Unrecognized boundary spelling.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no closed variant in `domain`.
    UnknownWireCode {
        /// Closed identifier or form-descriptor domain that rejected `wire_code`.
        domain: EnvelopeFormsDomain,
        /// Unrecognized `u8` wire code.
        wire_code: u8,
    },
    /// Caller-supplied keyed-digest `context` exceeded [`crate::deployment_identity::MAX_PRODUCT_DIGEST_CONTEXT_BYTES`].
    DigestContextExceedsMaximum {
        /// Actual `context` byte length supplied.
        actual_bytes: usize,
        /// Maximum permitted `context` byte length (`32_768`).
        max_bytes: usize,
    },
    /// Checked `u32::try_from` conversion or `usize::checked_add` transcript/chunk sizing overflowed `u32` or `usize`.
    DigestTranscriptLengthOverflow {
        /// Caller `context` byte length evaluated during checked sizing.
        context_bytes: usize,
        /// Product `encoding` byte length evaluated during checked sizing.
        encoding_bytes: usize,
    },
    /// Public-key form descriptor disagreed with the view or accepted receipt form.
    EnvelopePublicKeyFormMismatch {
        /// Expected public-key form descriptor.
        expected_form: EnvelopePublicKeyFormDescriptor,
        /// Actual public-key form descriptor encountered.
        actual_form: EnvelopePublicKeyFormDescriptor,
    },
    /// Secret-key form descriptor disagreed with the view or accepted receipt form.
    EnvelopeSecretKeyFormMismatch {
        /// Expected secret-key form descriptor.
        expected_form: EnvelopeSecretKeyFormDescriptor,
        /// Actual secret-key form descriptor encountered.
        actual_form: EnvelopeSecretKeyFormDescriptor,
    },
    /// PoP statement form descriptor disagreed with the view or accepted receipt form.
    PopStatementFormMismatch {
        /// Expected PoP statement form descriptor.
        expected_form: PopStatementFormDescriptor,
        /// Actual PoP statement form descriptor encountered.
        actual_form: PopStatementFormDescriptor,
    },
    /// Envelope product form descriptor disagreed with the view or accepted receipt form.
    EnvelopeProductFormMismatch {
        /// Expected envelope product form descriptor.
        expected_form: EnvelopeProductFormDescriptor,
        /// Actual envelope product form descriptor encountered.
        actual_form: EnvelopeProductFormDescriptor,
    },
    /// Wrap-coins form descriptor disagreed with the view or accepted receipt form.
    WrapCoinsFormMismatch {
        /// Expected wrap-coins form descriptor.
        expected_form: WrapCoinsFormDescriptor,
        /// Actual wrap-coins form descriptor encountered.
        actual_form: WrapCoinsFormDescriptor,
    },
    /// Decoded wire header [`EnvelopeAlgebraIdentifier`] disagreed with the accepted form descriptor.
    EnvelopeAlgebraMismatch {
        /// Expected [`EnvelopeAlgebraIdentifier`] projected by the accepted form descriptor.
        expected_algebra: EnvelopeAlgebraIdentifier,
        /// Actual [`EnvelopeAlgebraIdentifier`] decoded from the wire header.
        actual_algebra: EnvelopeAlgebraIdentifier,
    },
    /// Supplied or decoded [`CredentialForm`] disagreed with the target envelope or wrap-coins form descriptor.
    CredentialFormMismatch {
        /// Expected [`CredentialForm`] projected by the form descriptor.
        expected_form: CredentialForm,
        /// Actual [`CredentialForm`] encountered.
        actual_form: CredentialForm,
    },
    /// Decoded wire header paired an incompatible `(envelope_algebra, credential_form)` combination (`CR-04`, `IW-05`).
    IncompatibleCredentialFormForAlgebra {
        /// Decoded [`EnvelopeAlgebraIdentifier`].
        envelope_algebra: EnvelopeAlgebraIdentifier,
        /// Incompatible [`CredentialForm`].
        credential_form: CredentialForm,
    },
    /// A `Q17g` pairwise form carried a rotated rather than compact [`PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor`] anchor (`IW-05`).
    NonInitialPqAnchorForm {
        /// Non-initial [`PqKeyCommitmentFormDescriptor`] supplied.
        actual_form: PqKeyCommitmentFormDescriptor,
    },
    /// Decoded registration PoP principal slice width disagreed with its [`PrincipalIdFormDescriptor`] (`20` vs `64` B).
    InvalidPrincipalByteWidth {
        /// Declared [`PrincipalIdFormDescriptor`].
        form_descriptor: PrincipalIdFormDescriptor,
        /// Actual decoded byte length (`21..=63` or mismatched endpoint).
        actual_bytes: usize,
    },
    /// `Q17g` pairwise sync envelope specified identical root and reader post-quantum key commitments (`IW-05`).
    SelfPairingDeviceCommitmentRefused,
    /// At least one public-key seed, vector, curve point, or `FIPS 203` `rho` seed was all-zero (`CR-04`, `LC-08`, `XA-01`).
    ZeroPublicKeyComponent,
    /// A `64`-byte `EIP-2537` `BLS12-381` base-field coordinate word had non-zero top-`16`-byte padding (`XA-01`).
    NonCanonicalEip2537CoordinatePadding,
    /// A `Q17g` `FIPS 203` `ML-KEM-1024` encapsulation key `ek` differed from `1,568` bytes (`IW-05`).
    InvalidFips203EncapsulationKeyLength {
        /// Expected `ek` byte width (`1_568`).
        expected_bytes: usize,
        /// Actual `ek` byte width supplied.
        actual_bytes: usize,
    },
    /// A `12`-bit `FIPS 203` §7.2 NTT coefficient in `ek[0..1_536]` was `>= 3_329` (`IW-05`, `XA-01`).
    NonCanonicalFips203EncapsulationKeyCoefficient {
        /// Offending `0`-based coefficient index (`0..1_024`).
        coefficient_index: usize,
        /// Offending `12`-bit value (`>= 3_329`).
        coefficient_value: u16,
    },
    /// A `P-384` public key failed `97`-byte uncompressed `SEC1` (`0x04` tag plus non-zero `X` and `Y`) validation (`IW-05`, `XA-01`).
    InvalidP384UncompressedPublicKey {
        /// Actual byte length of the rejected `P-384` public-key slice.
        actual_bytes: usize,
    },
    /// At least one PoP digest, `T1` proof slice, Schnorr commitment/response, or `ML-DSA-87` signature was all-zero.
    ZeroPopStatementComponent,
    /// A `Q17g` pairwise device-binding `ML-DSA-87` signature differed from `4,627` bytes (`IW-05`).
    InvalidPairwisePopMlDsa87SignatureLength {
        /// Expected `ML-DSA-87` signature width (`4_627`).
        expected_bytes: usize,
        /// Actual signature byte length supplied.
        actual_bytes: usize,
    },
    /// At least one envelope digest, KEM/AEAD ciphertext slice, `AES-256-GCM` nonce, or group element was all-zero.
    ZeroEnvelopeComponent,
    /// An envelope secret-key `SecretWrapper` carried a mismatched [`SecretMaterialKind`] (`IW-05`).
    EnvelopeSecretKeyMaterialMismatch {
        /// Expected [`SecretMaterialKind`] (`RecipientEnvelopeSecret` vs `EphemeralPairingSecret`).
        expected_kind: SecretMaterialKind,
        /// Actual [`SecretMaterialKind`] encountered.
        actual_kind: SecretMaterialKind,
    },
    /// An envelope secret-key component violated its declared byte-length bounds.
    EnvelopeSecretKeyByteLengthOutOfBounds {
        /// Inclusive minimum permitted byte length.
        min_bytes: usize,
        /// Inclusive maximum permitted byte length.
        max_bytes: usize,
        /// Actual declared byte length encountered.
        actual_bytes: usize,
    },
    /// An envelope secret-key component was all-zero (`CR-04`, `LC-08`).
    ZeroEnvelopeSecretKeyComponent,
    /// An `ElGamal` or `Alternative D` secret key reused equal `G1`/`G2` scalars (`scalar_x == scalar_y`, `CR-04`, `LC-08`).
    DuplicateElGamalSecretScalars,
    /// A wrap-coins `SecretWrapper` carried a mismatched [`SecretMaterialKind`] (`CR-04`, `IW-05`).
    WrapCoinsMaterialMismatch {
        /// Expected [`SecretMaterialKind`] (`ProtocolWitness` vs `EphemeralPairingSecret`).
        expected_kind: SecretMaterialKind,
        /// Actual [`SecretMaterialKind`] encountered.
        actual_kind: SecretMaterialKind,
    },
    /// A wrap-coins component violated its declared byte-length bounds.
    WrapCoinsByteLengthOutOfBounds {
        /// Inclusive minimum permitted byte length.
        min_bytes: usize,
        /// Inclusive maximum permitted byte length.
        max_bytes: usize,
        /// Actual declared byte length encountered.
        actual_bytes: usize,
    },
    /// A wrap-coins transcript digest or secret randomness component was all-zero (`CR-04`, `IW-05`, `S32`).
    ZeroWrapCoinsComponent,
    /// An `ElGamal` or `Alternative D` wrap-coins view reused equal `G1`/`G2` coins (`coin_rho == coin_sigma`, `CR-04`, `S32`).
    DuplicateElGamalWrapCoins,
}

/// Seeded `proptest` strategy alias for [`EnvelopePublicKeyProduct`].
#[cfg(any(test, feature = "test-support"))]
pub type EnvelopePublicKeyProductStrategy = BoxedStrategy<EnvelopePublicKeyProduct>;
/// Seeded `proptest` strategy alias for [`EnvelopeSecretKeyProduct`].
#[cfg(any(test, feature = "test-support"))]
pub type EnvelopeSecretKeyProductStrategy = BoxedStrategy<EnvelopeSecretKeyProduct>;
/// Seeded `proptest` strategy alias for [`PopStatementProduct`].
#[cfg(any(test, feature = "test-support"))]
pub type PopStatementProductStrategy = BoxedStrategy<PopStatementProduct>;
/// Seeded `proptest` strategy alias for [`EnvelopeProduct`].
#[cfg(any(test, feature = "test-support"))]
pub type EnvelopeProductStrategy = BoxedStrategy<EnvelopeProduct>;
/// Seeded `proptest` strategy alias for [`WrapCoinsProduct`].
#[cfg(any(test, feature = "test-support"))]
pub type WrapCoinsProductStrategy = BoxedStrategy<WrapCoinsProduct>;

/// Closed identifier naming every valid round-trip and malformed-refusal conformance check across [`super`]'s five boundary products.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EnvelopeFormsConformanceCheck {
    /// Valid [`EnvelopePublicKeyProduct`] decode round-trip and deterministic re-encoding check.
    EnvelopePublicKeyValidRoundTrip,
    /// Malformed [`EnvelopePublicKeyProduct`] receipt-decoder refusal check.
    EnvelopePublicKeyMalformedRefusal,
    /// Valid [`EnvelopeSecretKeyProduct`] custody-class (`RecipientEnvelopeSecret` vs `IW-05` `EphemeralPairingSecret`), decode round-trip, and deterministic re-encoding check.
    EnvelopeSecretKeyValidRoundTrip,
    /// Malformed [`EnvelopeSecretKeyProduct`] receipt-decoder refusal check.
    EnvelopeSecretKeyMalformedRefusal,
    /// Valid [`PopStatementProduct`] decode round-trip and deterministic re-encoding check.
    PopStatementValidRoundTrip,
    /// Malformed [`PopStatementProduct`] receipt-decoder refusal check.
    PopStatementMalformedRefusal,
    /// Valid [`EnvelopeProduct`] decode round-trip and deterministic re-encoding check.
    EnvelopeValidRoundTrip,
    /// Malformed [`EnvelopeProduct`] receipt-decoder refusal check.
    EnvelopeMalformedRefusal,
    /// Valid [`WrapCoinsProduct`] memory-only custody-refusal, grant-scope gating, decode round-trip, and deterministic re-encoding check.
    WrapCoinsValidRoundTrip,
    /// Malformed [`WrapCoinsProduct`] receipt-decoder refusal check.
    WrapCoinsMalformedRefusal,
}

/// Closed boundary-product sample carried by move inside an [`EnvelopeFormsRegressionCase`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, PartialEq, Eq)]
pub enum EnvelopeFormsProductSample {
    /// Owned [`EnvelopePublicKeyProduct`] fixture.
    EnvelopePublicKey(EnvelopePublicKeyProduct),
    /// Owned [`EnvelopeSecretKeyProduct`] fixture.
    EnvelopeSecretKey(EnvelopeSecretKeyProduct),
    /// Owned [`PopStatementProduct`] fixture.
    PopStatement(PopStatementProduct),
    /// Owned [`EnvelopeProduct`] fixture.
    Envelope(EnvelopeProduct),
    /// Move-only [`WrapCoinsProduct`] fixture.
    WrapCoins(WrapCoinsProduct),
}

/// Persisted product-form regression fixture replayed ahead of seeded `proptest` generation in [`super::run_envelope_forms_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, PartialEq, Eq)]
pub struct EnvelopeFormsRegressionCase {
    /// Target [`EnvelopeFormsConformanceCheck`] governing expected round-trip vs refusal behavior.
    pub check: EnvelopeFormsConformanceCheck,
    /// Product wrapper instance replayed by move against `check`.
    pub sample: EnvelopeFormsProductSample,
}

/// Stateless collaborator dependencies slot for [`super::run_envelope_forms_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnvelopeFormsConformanceDeps;

/// Seed and sample-count control parameters for [`super::run_envelope_forms_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnvelopeFormsConformanceParams {
    /// Number of seeded `proptest` cases executed per closed form-descriptor strategy.
    pub proptest_cases: u32,
    /// Deterministic `32`-byte ChaCha seed driving `proptest` generation.
    pub seed: [u8; 32],
}

/// Persisted regression-replay payload for [`super::run_envelope_forms_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, PartialEq, Eq)]
pub struct EnvelopeFormsConformancePayload {
    /// In-package persisted regression fixtures replayed before `proptest` generation.
    pub regression_cases: Vec<EnvelopeFormsRegressionCase>,
}

/// Success return value of [`super::run_envelope_forms_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnvelopeFormsConformanceSuccessReturn {
    /// Total number of persisted regressions, boundary fixtures, and `proptest` samples verified.
    pub cases_verified: usize,
}

/// Typed conformance violation returned by [`super::run_envelope_forms_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, PartialEq, Eq)]
pub enum EnvelopeFormsConformanceError {
    /// A valid-form sample failed `decode_receipt` or `try_new` re-encoding.
    ValidSampleDecodeFailed {
        /// Violated [`EnvelopeFormsConformanceCheck`].
        check: EnvelopeFormsConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: Box<EnvelopeFormsRegressionCase>,
        /// Underlying [`EnvelopeFormsError`] returned by `decode_receipt` or `try_new`.
        error: EnvelopeFormsError,
    },
    /// Re-encoding the decoded typed view produced different canonical bytes.
    NonDeterministicReencode {
        /// Violated [`EnvelopeFormsConformanceCheck`].
        check: EnvelopeFormsConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: Box<EnvelopeFormsRegressionCase>,
        /// Original encoded byte length.
        first_byte_length: usize,
        /// Re-encoded byte length.
        second_byte_length: usize,
    },
    /// A secret or single-use product violated its custody-class persistence invariant (`expose_for_custody`).
    CustodyClassViolation {
        /// Violated [`EnvelopeFormsConformanceCheck`].
        check: EnvelopeFormsConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: Box<EnvelopeFormsRegressionCase>,
    },
    /// A `WrapCoinsProduct` violated its holder-assisted grant scope invariant (`admit_holder_assisted_grant`).
    GrantScopeViolation {
        /// Violated [`EnvelopeFormsConformanceCheck`].
        check: EnvelopeFormsConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: Box<EnvelopeFormsRegressionCase>,
    },
    /// A malformed-encoding sample unexpectedly succeeded under `decode_receipt` (or mismatched check vs sample variant).
    MalformedSampleAccepted {
        /// Violated [`EnvelopeFormsConformanceCheck`].
        check: EnvelopeFormsConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: Box<EnvelopeFormsRegressionCase>,
    },
}

/// Two-arm return type for [`super::run_envelope_forms_conformance`].
#[cfg(any(test, feature = "test-support"))]
pub type EnvelopeFormsConformanceReturn =
    Result<EnvelopeFormsConformanceSuccessReturn, EnvelopeFormsConformanceError>;

/// Four-slot standalone function type for [`super::run_envelope_forms_conformance`].
#[cfg(any(test, feature = "test-support"))]
pub type EnvelopeFormsConformanceFn = fn(
    &EnvelopeFormsConformanceDeps,
    EnvelopeFormsConformanceParams,
    EnvelopeFormsConformancePayload,
) -> EnvelopeFormsConformanceReturn;
