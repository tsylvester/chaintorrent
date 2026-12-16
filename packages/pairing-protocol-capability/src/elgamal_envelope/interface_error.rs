//! Uniquely owned thread-safe secret-free `ElGamalEnvelopeError` and `test-support` conformance and cross-library parity types for [`super`].

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapperError};
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapperError};
use hash_to_scalar_capability::scalar_hash_trait::{
    HashToScalarAlgorithmId, ScalarFieldModulusId, ScalarHashError,
};
#[cfg(any(test, feature = "test-support"))]
use pairing_capability::pairing_trait::SCALAR_CANONICAL_BYTES;
use pairing_capability::pairing_trait::{
    PairingCapabilityError, PairingCurveIdentifier, PairingGroupIdentifier,
};
use protocol_products::credential_forms::{CredentialForm, CredentialFormsError};
use protocol_products::envelope_and_pop_forms::{EnvelopeAlgebraIdentifier, EnvelopeFormsError};

#[cfg(any(test, feature = "test-support"))]
use super::interface::BYTES64_DIGEST_LENGTH;
use super::interface::{
    ElGamalEnvelopeIdentifierDomain, ElGamalPopContextField, ElGamalSecretSlot,
};
#[cfg(any(test, feature = "test-support"))]
use super::interface_material::{ElGamalDerivedKeypair, ElGamalEnvelopeCapability};

/// Uniquely owned secret-free thread-safe error returned by identifier admission, PoP context construction, capability construction, and [`super::IElGamalEnvelopeCapability`] operations.
///
/// # Examples
///
/// ```
/// // Covers: CR-04, LC-08, BRANCH-ERROR-DISPLAY-SECRET-FREE, BRANCH-ERROR-SOURCE-DELEGATE, BRANCH-ERROR-SOURCE-LEAF
/// // Contract: ElGamalEnvelopeError renders secret-free Display text, delegates Error::source on callee variants, and returns None on leaf variants.
/// // Arrange: one callee SecretWrapper error variant and one direct DuplicateRecipientSecretScalars leaf variant.
/// // Act: format both errors via Display and inspect std::error::Error::source.
/// // Assert: callee variant delegates source() to SecretWrapperError and leaf variant returns None with secret-free message text.
/// use std::error::Error;
/// use boundary_wrappers::secret_wrapper::SecretWrapperError;
/// use pairing_protocol_capability::elgamal_envelope::ElGamalEnvelopeError;
///
/// // Arrange
/// let callee_err = ElGamalEnvelopeError::SecretWrapper(SecretWrapperError::ZeroDeclaredByteLength);
/// let leaf_err = ElGamalEnvelopeError::DuplicateRecipientSecretScalars;
///
/// // Act
/// let callee_text = callee_err.to_string();
/// let leaf_text = leaf_err.to_string();
/// let callee_source = callee_err
///     .source()
///     .and_then(|src| src.downcast_ref::<SecretWrapperError>())
///     .copied();
/// let leaf_source_is_none = leaf_err.source().is_none();
///
/// // Assert
/// assert!(!callee_text.is_empty());
/// assert!(leaf_text.contains("scalar"));
/// assert_eq!(callee_source, Some(SecretWrapperError::ZeroDeclaredByteLength));
/// assert!(leaf_source_is_none);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ElGamalEnvelopeError {
    /// Underlying [`SecretWrapperError`] surfaced unchanged.
    SecretWrapper(SecretWrapperError),
    /// Underlying [`SingleUseWrapperError`] surfaced unchanged.
    SingleUseWrapper(SingleUseWrapperError),
    /// Underlying [`CredentialFormsError`] surfaced unchanged.
    CredentialForms(CredentialFormsError),
    /// Underlying [`EnvelopeFormsError`] surfaced unchanged.
    EnvelopeForms(EnvelopeFormsError),
    /// Underlying [`PairingCapabilityError`] surfaced unchanged.
    PairingCapability(PairingCapabilityError),
    /// Underlying [`ScalarHashError`] surfaced unchanged.
    ScalarHash(ScalarHashError),
    /// Boundary text matched no closed variant spelling in `domain`.
    UnknownIdentifierName {
        /// Closed identifier domain that rejected `unrecognized_name`.
        domain: ElGamalEnvelopeIdentifierDomain,
        /// Unrecognized boundary identifier text.
        unrecognized_name: String,
    },
    /// Injected `IHashToScalarCapability` algorithm disagreed with expected suite algorithm.
    ScalarHashAlgorithmMismatch {
        /// Expected hash-to-scalar algorithm identifier.
        expected_algorithm: HashToScalarAlgorithmId,
        /// Actual hash-to-scalar algorithm identifier reported by the collaborator.
        actual_algorithm: HashToScalarAlgorithmId,
    },
    /// Curve prime subgroup order disagreed with [`ScalarFieldModulusId::modulus_be_bytes`].
    ScalarModulusDisagreesWithCurve {
        /// Pairing curve identifier under construction.
        curve: PairingCurveIdentifier,
        /// Mapped scalar-field modulus identifier whose bytes disagreed.
        modulus_id: ScalarFieldModulusId,
    },
    /// Supplied [`EnvelopeAlgebraIdentifier`] does not use bilinear pairing algebra.
    NonPairingEnvelopeAlgebra {
        /// Non-pairing envelope algebra identifier (`ModuleLweCat5`, `ModuleLweCat3`, `MlKem1024Pairwise`, or `MlKem1024P384Pairwise`).
        envelope_algebra: EnvelopeAlgebraIdentifier,
    },
    /// Pairing [`EnvelopeAlgebraIdentifier`] belongs to a curve other than `curve`.
    EnvelopeAlgebraIncompatibleWithCurve {
        /// Suite pairing curve identifier.
        curve: PairingCurveIdentifier,
        /// Cross-curve pairing envelope algebra identifier.
        envelope_algebra: EnvelopeAlgebraIdentifier,
    },
    /// Material struct carried a `curve` disagreeing with the capability's suite curve.
    CurveDisagreement {
        /// Expected suite [`PairingCurveIdentifier`].
        expected_curve: PairingCurveIdentifier,
        /// Actual [`PairingCurveIdentifier`] carried by the material struct.
        actual_curve: PairingCurveIdentifier,
    },
    /// Material or PoP context carried an `envelope_algebra` disagreeing with the operation's `envelope_algebra`.
    EnvelopeAlgebraDisagreement {
        /// Expected [`EnvelopeAlgebraIdentifier`].
        expected_algebra: EnvelopeAlgebraIdentifier,
        /// Actual [`EnvelopeAlgebraIdentifier`] encountered.
        actual_algebra: EnvelopeAlgebraIdentifier,
    },
    /// Supplied [`CredentialForm`] does not use bilinear pairing algebra (`C12MpCat5Asset` or `C12MpCat3Asset`).
    NonPairingCredentialForm {
        /// Non-pairing credential form identifier.
        credential_form: CredentialForm,
    },
    /// Supplied `(envelope_algebra, credential_form)` pair is algebraically incompatible.
    CredentialFormIncompatibleWithAlgebra {
        /// Selected [`EnvelopeAlgebraIdentifier`].
        envelope_algebra: EnvelopeAlgebraIdentifier,
        /// Incompatible [`CredentialForm`].
        credential_form: CredentialForm,
    },
    /// Material struct carried a `credential_form` disagreeing with the operation's `credential_form`.
    CredentialFormDisagreement {
        /// Expected [`CredentialForm`].
        expected_form: CredentialForm,
        /// Actual [`CredentialForm`] carried by the material struct.
        actual_form: CredentialForm,
    },
    /// Standalone classical product wrap/unwrap was invoked under `DualModuleLweBls12_381`.
    ClassicalProductOperationRejectsDualAlgebra {
        /// Rejected dual [`EnvelopeAlgebraIdentifier`].
        envelope_algebra: EnvelopeAlgebraIdentifier,
    },
    /// Cached wire or `SecretWrapper` bytes on a material struct disagreed with canonical element serialization.
    InconsistentMaterialEncoding,
    /// Single-use seed input carried non-secret [`SingleUseFormDescriptor::PublicUnscoped`].
    PublicSingleUseSeedRejected {
        /// Target secret scalar slot that refused the public single-use wrapper.
        slot: ElGamalSecretSlot,
        /// Rejected non-secret [`SingleUseFormDescriptor`].
        actual_form: SingleUseFormDescriptor,
    },
    /// Secret seed input carried a [`SecretFormDescriptor`] incompatible with `(slot, is_wide)`.
    SecretSeedFormMismatch {
        /// Target secret scalar slot.
        slot: ElGamalSecretSlot,
        /// Canonical expected [`SecretFormDescriptor`] for `(slot, is_wide)`.
        expected_form: SecretFormDescriptor,
        /// Rejected actual [`SecretFormDescriptor`].
        actual_form: SecretFormDescriptor,
    },
    /// Recipient `G1` and `G2` ElGamal secret scalars were equal (`x == y`).
    DuplicateRecipientSecretScalars,
    /// `G1` and `G2` Schnorr PoP nonce scalars were equal (`k1 == k2`).
    DuplicatePopNonceScalars,
    /// Public-key element in `group` was the group identity `O`.
    IdentityPublicKeyElement {
        /// Source group (`G1` or `G2`) holding the identity public-key point.
        group: PairingGroupIdentifier,
    },
    /// Schnorr PoP commitment element in `group` was the group identity `O`.
    IdentityPopCommitmentElement {
        /// Source group (`G1` or `G2`) holding the identity commitment point.
        group: PairingGroupIdentifier,
    },
    /// Registration PoP context component `field` was all-zero.
    ZeroPopContextComponent {
        /// Closed PoP context field that was all-zero.
        field: ElGamalPopContextField,
    },
    /// Registration PoP context `signer_scheme_id` wire code was `0`.
    ZeroPopSignerSchemeId,
    /// Checked `u32::try_from` or `usize::checked_add` overflowed while framing the Schnorr PoP transcript.
    PopTranscriptLengthOverflow {
        /// Byte length of the transcript component at which checked framing overflowed.
        component_byte_length: usize,
    },
    /// Decoded or supplied secret key disagreed with `expected_public_key` (`g^x != pk`) in `group`.
    SecretKeyPublicKeyMismatch {
        /// Source group (`G1` or `G2`) whose public key disagreed with the secret scalar.
        group: PairingGroupIdentifier,
    },
    /// Decoded `EnvelopePublicKeyProduct` and `PopStatementProduct` carried different `suite_id` values.
    SuiteIdDisagreementBetweenPublicKeyAndPop,
    /// Schnorr PoP `public_key_digest` disagreed with `ElGamalPopContext::public_key_digest`.
    PublicKeyDigestDisagreementInPop,
    /// Computed or decoded Schnorr PoP scalar response in `group` was `0 mod r`.
    ZeroSchnorrPopResponse {
        /// Source group (`G1` or `G2`) whose Schnorr response was zero.
        group: PairingGroupIdentifier,
    },
    /// Algebraic Schnorr PoP verification equation failed in `group`.
    SchnorrPopVerificationFailed {
        /// Source group (`G1` or `G2`) whose Schnorr verification check failed.
        group: PairingGroupIdentifier,
    },
    /// `G1` and `G2` ElGamal wrap coins were equal (`rho == sigma`).
    DuplicateWrapCoinScalars,
    /// Credential element `A` (`G1`) or `B` (`G2`) was the group identity `O`.
    IdentityCredentialElement {
        /// Source group (`G1` or `G2`) holding the identity credential element.
        group: PairingGroupIdentifier,
    },
    /// ElGamal ciphertext element `C1`/`C2` (`G1`) or `D1`/`D2` (`G2`) was the group identity `O`.
    IdentityEnvelopeCiphertextElement {
        /// Source group (`G1` or `G2`) holding the identity ciphertext element.
        group: PairingGroupIdentifier,
    },
    /// Unwrapped credential element `A = C2 * C1^{-x}` (`G1`) or `B = D2 * D1^{-y}` (`G2`) unmasked to `O`.
    IdentityRecoveredCredentialElement {
        /// Source group (`G1` or `G2`) whose recovered credential unmasked to identity.
        group: PairingGroupIdentifier,
    },
}

/// Closed identifier naming each conformance or cross-library parity obligation verified by [`super::run_elgamal_envelope_conformance`] and [`super::run_cross_library_elgamal_envelope_parity`].
///
/// # Examples
///
/// ```
/// // Covers: CR-04, LC-08, BRANCH-TEST-BUILDERS-AND-CONFORMANCE-CHECK-SPELLING
/// // Contract: ElGamalEnvelopeConformanceCheck maps closed variants to canonical snake-case spellings and build_elgamal_envelope_suite_declaration constructs curve-consistent declarations.
/// // Arrange: ElGamalEnvelopeConformanceCheck::SchnorrPopCompletenessAndSoundness and BLS12-381 suite declaration overrides.
/// // Act: query check.name(), admit via try_from_name, and build a BLS12-381 ElGamalEnvelopeSuiteDeclaration.
/// // Assert: ALL has 9 variants, spelling round-trips, and built declaration projects Bls12_381.
/// use pairing_capability::pairing_trait::PairingCurveIdentifier;
/// use pairing_protocol_capability::elgamal_envelope::{
///     ElGamalEnvelopeConformanceCheck, ElGamalEnvelopeError,
///     ElGamalEnvelopeSuiteDeclarationOverrides, build_elgamal_envelope_suite_declaration,
/// };
///
/// // Arrange
/// let check = ElGamalEnvelopeConformanceCheck::SchnorrPopCompletenessAndSoundness;
///
/// // Act
/// let spelling = check.name();
/// let admitted = ElGamalEnvelopeConformanceCheck::try_from_name(spelling)?;
/// let decl = build_elgamal_envelope_suite_declaration(ElGamalEnvelopeSuiteDeclarationOverrides {
///     curve: Some(PairingCurveIdentifier::Bls12_381),
///     ..ElGamalEnvelopeSuiteDeclarationOverrides::default()
/// });
///
/// // Assert
/// assert_eq!(ElGamalEnvelopeConformanceCheck::ALL.len(), 9);
/// assert_eq!(spelling, "schnorr_pop_completeness_and_soundness");
/// assert_eq!(admitted, check);
/// assert_eq!(decl.curve(), PairingCurveIdentifier::Bls12_381);
/// # Ok::<(), ElGamalEnvelopeError>(())
/// ```
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ElGamalEnvelopeConformanceCheck {
    /// Suite declaration projection, curve-algebra admission, and cross-capability collaboration checks.
    SuiteDeclarationAdmission,
    /// Dual-secret recipient keygen hygiene (`x, y in Fr \ {0}`, `x != y`, `CustodyProtected` custody, non-consuming `SingleUseWrapper` seed refusals).
    DualSecretKeygenHygiene,
    /// Public-key and PoP receipt, curve/subgroup, and identity-element rejection checks.
    PublicKeyAndPopSubgroupRejection,
    /// Dual-group Schnorr PoP completeness and mutation soundness (`BothSourceGroupsMsm` direct `G2` MSM vs `G1ArithmeticOnly` 3-pair pairing product).
    SchnorrPopCompletenessAndSoundness,
    /// `Alternative D` `DualModuleLweBls12_381` pairing-half key, PoP, wrap, and unwrap parity.
    AlternativeDDualPairingHalfParity,
    /// Independent wrap-coin (`rho != sigma`) enforcement, `SingleUseScope` preservation, and material wrap/unwrap round-trip fidelity.
    IndependentWrapCoinsAndMaterialRoundTrip,
    /// Classical `EnvelopeProduct` / `WrapCoinsProduct` / `CredentialProduct` round-trip fidelity and non-consuming `SingleUseCredentialProduct` preservation.
    ClassicalProductRoundTripAndSingleUsePreservation,
    /// Cross-algebra and cross-curve isolation refusing `ModuleLweCat5`, `ModuleLweCat3`, `C12MpCat5Asset`, `C12MpCat3Asset`, `MlKem1024Pairwise`, and `MlKem1024P384Pairwise`.
    CrossAlgebraAndCrossCurveIsolation,
    /// Deterministic bit-for-bit cross-library byte parity across keygen, Schnorr PoP, and ElGamal wrap/unwrap.
    CrossLibraryByteParity,
}

/// Named two-arm outcome of [`ElGamalEnvelopeConformanceCheck::try_from_name`] and `TryFrom<&str>`.
#[cfg(any(test, feature = "test-support"))]
pub type ElGamalEnvelopeConformanceCheckAdmissionReturn =
    Result<ElGamalEnvelopeConformanceCheck, ElGamalEnvelopeError>;

/// Persisted deterministic keygen, Schnorr PoP, and ElGamal wrap/unwrap seed fixture replayed by [`super::run_elgamal_envelope_conformance`] and [`super::run_cross_library_elgamal_envelope_parity`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElGamalEnvelopeRegressionCase {
    /// Non-secret diagnostic label identifying this regression fixture.
    pub label: String,
    /// Canonical `32`-byte big-endian seed for `G1` recipient secret scalar `x` (`!= scalar_y_seed`).
    pub scalar_x_seed: [u8; SCALAR_CANONICAL_BYTES],
    /// Canonical `32`-byte big-endian seed for `G2` recipient secret scalar `y` (`!= scalar_x_seed`).
    pub scalar_y_seed: [u8; SCALAR_CANONICAL_BYTES],
    /// Canonical `32`-byte big-endian seed for `G1` Schnorr PoP nonce `k1` (`!= nonce_k2_seed`).
    pub nonce_k1_seed: [u8; SCALAR_CANONICAL_BYTES],
    /// Canonical `32`-byte big-endian seed for `G2` Schnorr PoP nonce `k2` (`!= nonce_k1_seed`).
    pub nonce_k2_seed: [u8; SCALAR_CANONICAL_BYTES],
    /// Canonical `32`-byte big-endian seed for `G1` ElGamal wrap coin `rho` (`!= coin_sigma_seed`).
    pub coin_rho_seed: [u8; SCALAR_CANONICAL_BYTES],
    /// Canonical `32`-byte big-endian seed for `G2` ElGamal wrap coin `sigma` (`!= coin_rho_seed`).
    pub coin_sigma_seed: [u8; SCALAR_CANONICAL_BYTES],
    /// Canonical `32`-byte big-endian generator-exponent seed constructing credential point `A in G1 \ {O}`.
    pub credential_a_seed: [u8; SCALAR_CANONICAL_BYTES],
    /// Canonical `32`-byte big-endian generator-exponent seed constructing credential point `B in G2 \ {O}`.
    pub credential_b_seed: [u8; SCALAR_CANONICAL_BYTES],
    /// Non-zero `64`-byte compatibility-suite digest bound into the Schnorr PoP context.
    pub suite_id_bytes: [u8; BYTES64_DIGEST_LENGTH],
    /// Non-zero `64`-byte recipient public-key digest bound into the Schnorr PoP context and envelope product.
    pub public_key_digest: [u8; BYTES64_DIGEST_LENGTH],
}

/// Collaborator dependency slot for [`super::run_elgamal_envelope_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ElGamalEnvelopeConformanceDeps<P, H> {
    /// Constructed [`ElGamalEnvelopeCapability`] instance under conformance verification.
    pub capability: ElGamalEnvelopeCapability<P, H>,
}

/// Control parameters slot for [`super::run_elgamal_envelope_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ElGamalEnvelopeConformanceParams {
    /// Expected pairing curve identifier of `deps.capability`.
    pub expected_curve: PairingCurveIdentifier,
    /// Expected hash-to-scalar algorithm identifier of `deps.capability`.
    pub expected_scalar_hash_algorithm: HashToScalarAlgorithmId,
    /// Number of seeded `proptest` samples executed across keygen, PoP, and ElGamal wrap/unwrap checks.
    pub proptest_cases: u32,
    /// Deterministic `32`-byte ChaCha seed driving `proptest` sample generation.
    pub seed: [u8; 32],
}

/// Persisted regression-replay payload slot for [`super::run_elgamal_envelope_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElGamalEnvelopeConformancePayload {
    /// Persisted regression fixtures replayed ahead of seeded `proptest` sampling.
    pub regression_cases: Vec<ElGamalEnvelopeRegressionCase>,
}

/// Success summary returned when [`super::run_elgamal_envelope_conformance`] passes every obligation.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ElGamalEnvelopeConformanceSuccessReturn {
    /// Total number of persisted regressions, boundary checks, and seeded `proptest` samples verified.
    pub cases_verified: usize,
}

/// Secret-free typed conformance or cross-library parity violation returned by [`super::run_elgamal_envelope_conformance`] and [`super::run_cross_library_elgamal_envelope_parity`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElGamalEnvelopeConformanceError {
    /// Closed [`ElGamalEnvelopeConformanceCheck`] obligation that failed.
    pub failed_check: ElGamalEnvelopeConformanceCheck,
    /// Secret-free diagnostic context describing the violated algebraic or parity property.
    pub detail: String,
    /// Optional minimized or replayed [`ElGamalEnvelopeRegressionCase`] triggering the failure.
    pub minimized_regression: Option<Box<ElGamalEnvelopeRegressionCase>>,
}

/// Named two-arm outcome of [`super::run_elgamal_envelope_conformance`].
#[cfg(any(test, feature = "test-support"))]
pub type ElGamalEnvelopeConformanceReturn =
    Result<ElGamalEnvelopeConformanceSuccessReturn, ElGamalEnvelopeConformanceError>;

#[cfg(any(test, feature = "test-support"))]
pub(super) type InternalConformanceUnitReturn = Result<(), ElGamalEnvelopeConformanceError>;

#[cfg(any(test, feature = "test-support"))]
pub(super) type InternalDerivedKeypairConformanceReturn<S, G1, G2> =
    Result<ElGamalDerivedKeypair<S, G1, G2>, ElGamalEnvelopeConformanceError>;

/// Collaborator dependency slot for [`super::run_cross_library_elgamal_envelope_parity`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CrossLibraryElGamalEnvelopeParityDeps<PL, HL, PR, HR> {
    /// Left `(PL, HL)` capability backend under cross-library byte-parity verification.
    pub left: ElGamalEnvelopeCapability<PL, HL>,
    /// Right `(PR, HR)` capability backend under cross-library byte-parity verification.
    pub right: ElGamalEnvelopeCapability<PR, HR>,
}

/// Control parameters slot for [`super::run_cross_library_elgamal_envelope_parity`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CrossLibraryElGamalEnvelopeParityParams {
    /// Shared [`PairingCurveIdentifier`] expected on both `deps.left` and `deps.right`.
    pub expected_curve: PairingCurveIdentifier,
}

/// Deterministic fixture payload slot for [`super::run_cross_library_elgamal_envelope_parity`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrossLibraryElGamalEnvelopeParityPayload {
    /// Seeded keygen, Schnorr PoP, and ElGamal wrap/unwrap fixtures compared bit-for-bit across `left` and `right`.
    pub fixtures: Vec<ElGamalEnvelopeRegressionCase>,
}

/// Success summary returned when [`super::run_cross_library_elgamal_envelope_parity`] confirms bit-for-bit parity.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CrossLibraryElGamalEnvelopeParitySuccessReturn {
    /// Total number of cross-library keygen, Schnorr PoP, and ElGamal wrap/unwrap parity cases verified.
    pub cases_verified: usize,
}

/// Named two-arm outcome of [`super::run_cross_library_elgamal_envelope_parity`].
#[cfg(any(test, feature = "test-support"))]
pub type CrossLibraryElGamalEnvelopeParityReturn =
    Result<CrossLibraryElGamalEnvelopeParitySuccessReturn, ElGamalEnvelopeConformanceError>;
