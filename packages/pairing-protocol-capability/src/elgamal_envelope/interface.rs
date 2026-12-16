//! Constants, closed typed identifiers, Schnorr PoP registration context, suite declaration, and non-consuming seed/credential borrow inputs for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};
use hash_to_scalar_capability::scalar_hash_trait::{HashToScalarAlgorithmId, ScalarFieldModulusId};
#[cfg(test)]
use pairing_capability::pairing_trait::{PairingCapabilityError, SCALAR_CANONICAL_BYTES};
use pairing_capability::pairing_trait::{
    PairingCurveIdentifier, PairingVerifierFormIdentifier, TargetGroupEncodingIdentifier,
};
use protocol_products::credential_forms::{
    CredentialProduct, CredentialView, SingleUseCredentialProduct,
};
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;

use super::interface_error::ElGamalEnvelopeError;
#[cfg(any(test, feature = "test-support"))]
use super::interface_material::ElGamalCredentialMaterial;

/// Canonical visible-ASCII Fiat–Shamir challenge domain-separation tag for dual-group Schnorr PoP (`46` bytes, within `1..=MAX_SCALAR_HASH_DOMAIN_TAG_BYTES`).
pub const ELGAMAL_SCHNORR_POP_CHALLENGE_DOMAIN_TAG: &str =
    "chaintorrent.elgamal-envelope.schnorr-pop.v1";

/// Fixed `64`-byte width of suite, key-commitment, public-key, and transcript digests.
pub const BYTES64_DIGEST_LENGTH: usize = 64;

/// Exact byte length of an EVM `bytes20` recipient principal (`20`).
pub const EVM_PRINCIPAL_BYTE_LENGTH: usize = 20;

/// Exact `u16` byte length of an EVM `bytes20` recipient principal (`20_u16`).
pub const EVM_PRINCIPAL_BYTE_LENGTH_U16: u16 = 20_u16;

/// Exact byte length of a `bytes64` post-quantum protocol recipient principal (`64`).
pub const PROTOCOL_PRINCIPAL_BYTE_LENGTH: usize = 64;

/// Exact `u16` byte length of a `bytes64` post-quantum protocol recipient principal (`64_u16`).
pub const PROTOCOL_PRINCIPAL_BYTE_LENGTH_U16: u16 = 64_u16;

/// Distinct nonzero framing tag (`1_u8`) partitioning `20`-byte EVM principals in the Schnorr PoP transcript.
pub const EVM_PRINCIPAL_FRAME_TAG: u8 = 1_u8;

/// Distinct nonzero framing tag (`2_u8`) partitioning `64`-byte protocol principals in the Schnorr PoP transcript.
pub const PROTOCOL_PRINCIPAL_FRAME_TAG: u8 = 2_u8;

pub(super) type InternalUnitReturn = Result<(), ElGamalEnvelopeError>;
pub(super) type InternalScalarReturn<S> = Result<S, ElGamalEnvelopeError>;
pub(super) type InternalG1Return<G1> = Result<G1, ElGamalEnvelopeError>;
pub(super) type InternalG2Return<G2> = Result<G2, ElGamalEnvelopeError>;
pub(super) type InternalBytesReturn = Result<Vec<u8>, ElGamalEnvelopeError>;
pub(super) type InternalCredentialViewReturn = Result<CredentialView, ElGamalEnvelopeError>;
pub(super) type InternalSecretWrapperReturn = Result<SecretWrapper, ElGamalEnvelopeError>;
pub(super) type InternalSingleUseWrapperReturn = Result<SingleUseWrapper, ElGamalEnvelopeError>;
#[cfg(any(test, feature = "test-support"))]
pub(super) type InternalCredentialMaterialReturn<G1, G2> =
    Result<ElGamalCredentialMaterial<G1, G2>, ElGamalEnvelopeError>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct TranscriptLengthStep {
    pub(super) len_u32: u32,
    pub(super) next_total: usize,
}

pub(super) type InternalTranscriptLengthStepReturn =
    Result<TranscriptLengthStep, ElGamalEnvelopeError>;

pub(super) struct DecodedDualScalars<S> {
    pub(super) first: S,
    pub(super) second: S,
}

pub(super) type InternalDualScalarsReturn<S> = Result<DecodedDualScalars<S>, ElGamalEnvelopeError>;

pub(super) struct ExtractedPublicKeySlices<'a> {
    pub(super) pk1_slice: &'a [u8],
    pub(super) pk2_slice: &'a [u8],
}

pub(super) struct ExtractedPopSlices<'a> {
    pub(super) public_key_digest: [u8; BYTES64_DIGEST_LENGTH],
    pub(super) r1_slice: &'a [u8],
    pub(super) s1_slice: &'a [u8],
    pub(super) r2_slice: &'a [u8],
    pub(super) s2_slice: &'a [u8],
}

pub(super) struct ExtractedEnvelopeSlices<'a> {
    pub(super) c1_slice: &'a [u8],
    pub(super) c2_slice: &'a [u8],
    pub(super) d1_slice: &'a [u8],
    pub(super) d2_slice: &'a [u8],
}

#[cfg(test)]
pub(super) struct RawBigEndianAddStep {
    pub(super) sum: [u8; SCALAR_CANONICAL_BYTES],
    pub(super) carry: bool,
}

#[cfg(test)]
pub(super) type InternalDecodedPointDlogReturn =
    Result<[u8; SCALAR_CANONICAL_BYTES], PairingCapabilityError>;

/// Closed identifier domain classifying unknown boundary text refusals without holding domain names as text.
///
/// # Examples
///
/// ```
/// // Covers: CR-04, LC-08, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// // Contract: ElGamalEnvelopeIdentifierDomain maps all closed variants to distinct snake-case spellings, admits known names, and refuses unknown names.
/// // Arrange: ElGamalEnvelopeIdentifierDomain::ALL and an unrecognized string "unknown_domain".
/// // Act: project name(), admit "secret_slot" via try_from_name, and refuse "unknown_domain".
/// // Assert: spellings match the four canonical domain labels, "secret_slot" maps to SecretSlot, and "unknown_domain" returns UnknownIdentifierName(Domain).
/// use pairing_protocol_capability::elgamal_envelope::{
///     ElGamalEnvelopeError, ElGamalEnvelopeIdentifierDomain,
/// };
///
/// // Arrange
/// let all = ElGamalEnvelopeIdentifierDomain::ALL;
///
/// // Act
/// let spellings = all.map(ElGamalEnvelopeIdentifierDomain::name);
/// let admitted = ElGamalEnvelopeIdentifierDomain::try_from_name("secret_slot")?;
/// let refused = ElGamalEnvelopeIdentifierDomain::try_from_name("unknown_domain");
///
/// // Assert
/// assert_eq!(
///     spellings,
///     ["domain", "secret_slot", "pop_context_field", "conformance_check"]
/// );
/// assert_eq!(admitted, ElGamalEnvelopeIdentifierDomain::SecretSlot);
/// assert_eq!(
///     refused,
///     Err(ElGamalEnvelopeError::UnknownIdentifierName {
///         domain: ElGamalEnvelopeIdentifierDomain::Domain,
///         unrecognized_name: String::from("unknown_domain"),
///     })
/// );
/// # Ok::<(), ElGamalEnvelopeError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ElGamalEnvelopeIdentifierDomain {
    /// Identifier-domain meta-classification (`"domain"`).
    Domain,
    /// Secret-scalar seed slot classification (`"secret_slot"`).
    SecretSlot,
    /// Schnorr PoP registration-context field classification (`"pop_context_field"`).
    PopContextField,
    /// `test-support` conformance-check identifier classification (`"conformance_check"`).
    ConformanceCheck,
}

/// Named two-arm outcome of [`ElGamalEnvelopeIdentifierDomain::try_from_name`] and `TryFrom<&str>`.
pub type ElGamalEnvelopeIdentifierDomainAdmissionReturn =
    Result<ElGamalEnvelopeIdentifierDomain, ElGamalEnvelopeError>;

/// Closed secret-scalar seed slot identifier classifying recipient scalars, Schnorr PoP nonces, and ElGamal wrap coins.
///
/// # Examples
///
/// ```
/// // Covers: CR-04, LC-08, BRANCH-SECRET-SLOT-MATERIAL-CLASSIFICATION
/// // Contract: ElGamalSecretSlot classifies CustodyProtected recipient secrets vs MemoryOnly PoP nonces and wrap coins, and admits matching canonical or 64-byte EntropyDraw seed descriptors.
/// // Arrange: RecipientScalarX, PopNonceK1, and WrapCoinRho alongside 32-byte canonical and 64-byte EntropyDraw SecretFormDescriptors.
/// // Act: inspect canonical_secret_form, expected_seed_secret_form, and admits_seed_secret_form across canonical and wide widths.
/// // Assert: recipient keys use CustodyProtected RecipientEnvelopeSecret, nonces use MemoryOnly EphemeralPairingSecret, wrap coins use MemoryOnly ProtocolWitness, and admits_seed_secret_form accepts 64-byte EntropyDraw only when is_wide is true.
/// use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretFormDescriptor};
/// use pairing_capability::pairing_trait::{SCALAR_CANONICAL_BYTES, WIDE_SCALAR_REDUCTION_BYTES};
/// use pairing_protocol_capability::elgamal_envelope::ElGamalSecretSlot;
///
/// // Arrange
/// let key_slot = ElGamalSecretSlot::RecipientScalarX;
/// let nonce_slot = ElGamalSecretSlot::PopNonceK1;
/// let coin_slot = ElGamalSecretSlot::WrapCoinRho;
/// let wide_entropy = SecretFormDescriptor::EntropyDraw {
///     declared_byte_length: WIDE_SCALAR_REDUCTION_BYTES,
/// };
///
/// // Act
/// let key_form = key_slot.canonical_secret_form();
/// let nonce_form = nonce_slot.canonical_secret_form();
/// let coin_form = coin_slot.canonical_secret_form();
///
/// // Assert
/// assert_eq!(
///     key_form,
///     SecretFormDescriptor::RecipientEnvelopeSecret {
///         declared_byte_length: SCALAR_CANONICAL_BYTES,
///     }
/// );
/// assert_eq!(key_form.custody_class(), SecretCustodyClass::CustodyProtected);
/// assert_eq!(nonce_form.custody_class(), SecretCustodyClass::MemoryOnly);
/// assert_eq!(coin_form.custody_class(), SecretCustodyClass::MemoryOnly);
/// assert_eq!(key_slot.expected_seed_secret_form(true), wide_entropy);
/// assert!(key_slot.admits_seed_secret_form(false, key_form));
/// assert!(key_slot.admits_seed_secret_form(true, wide_entropy));
/// assert!(!key_slot.admits_seed_secret_form(false, wide_entropy));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ElGamalSecretSlot {
    /// `G1` recipient decryption scalar `x` (`"recipient_scalar_x"`, `RecipientEnvelopeSecret`).
    RecipientScalarX,
    /// `G2` recipient decryption scalar `y` (`"recipient_scalar_y"`, `RecipientEnvelopeSecret`).
    RecipientScalarY,
    /// `G1` Schnorr PoP first-message nonce `k1` (`"pop_nonce_k1"`, `EphemeralPairingSecret`).
    PopNonceK1,
    /// `G2` Schnorr PoP first-message nonce `k2` (`"pop_nonce_k2"`, `EphemeralPairingSecret`).
    PopNonceK2,
    /// `G1` ElGamal credential-wrap coin `rho` (`"wrap_coin_rho"`, `ProtocolWitness`).
    WrapCoinRho,
    /// `G2` ElGamal credential-wrap coin `sigma` (`"wrap_coin_sigma"`, `ProtocolWitness`).
    WrapCoinSigma,
}

/// Named two-arm outcome of [`ElGamalSecretSlot::try_from_name`] and `TryFrom<&str>`.
pub type ElGamalSecretSlotAdmissionReturn = Result<ElGamalSecretSlot, ElGamalEnvelopeError>;

/// Closed identifier naming each non-zero registration-commitment component of [`ElGamalPopContext`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ElGamalPopContextField {
    /// `64`-byte compatibility-suite identifier (`"suite_id"`).
    SuiteId,
    /// `20`-byte EVM or `64`-byte protocol recipient principal (`"recipient_principal"`).
    RecipientPrincipal,
    /// `64`-byte authorizing signer key commitment (`"signer_key_commitment"`).
    SignerKeyCommitment,
    /// `64`-byte registered recipient public-key digest (`"public_key_digest"`).
    PublicKeyDigest,
}

/// Named two-arm outcome of [`ElGamalPopContextField::try_from_name`] and `TryFrom<&str>`.
pub type ElGamalPopContextFieldAdmissionReturn =
    Result<ElGamalPopContextField, ElGamalEnvelopeError>;

/// Closed principal-width value enum partitioning `20`-byte EVM and `64`-byte post-quantum protocol principals in the Schnorr PoP registration transcript.
///
/// # Examples
///
/// ```
/// // Covers: CR-04, LC-08, BRANCH-POP-PRINCIPAL-PROJECTIONS, BRANCH-CLOSED-SET-ORDER
/// // Contract: ElGamalPopPrincipalBytes projects nonzero frame_tag, exact byte_length_u16, borrowed byte slice, all-zero detection, and ascending canonical order.
/// // Arrange: one nonzero Evm20 principal, one all-zero Protocol64 principal, and a nonzero Protocol64 principal.
/// // Act: inspect frame_tag, byte_length_u16, as_bytes, is_all_zero, and Ord comparison.
/// // Assert: Evm20 maps to (1_u8, 20_u16), Protocol64 maps to (2_u8, 64_u16), is_all_zero distinguishes zero vs nonzero, and Evm20 orders strictly before Protocol64.
/// use pairing_protocol_capability::elgamal_envelope::{
///     EVM_PRINCIPAL_BYTE_LENGTH, EVM_PRINCIPAL_BYTE_LENGTH_U16, EVM_PRINCIPAL_FRAME_TAG,
///     ElGamalPopPrincipalBytes, PROTOCOL_PRINCIPAL_BYTE_LENGTH,
///     PROTOCOL_PRINCIPAL_BYTE_LENGTH_U16, PROTOCOL_PRINCIPAL_FRAME_TAG,
/// };
///
/// // Arrange
/// let evm = ElGamalPopPrincipalBytes::Evm20([0x11_u8; EVM_PRINCIPAL_BYTE_LENGTH]);
/// let zero_pq = ElGamalPopPrincipalBytes::Protocol64([0_u8; PROTOCOL_PRINCIPAL_BYTE_LENGTH]);
/// let pq = ElGamalPopPrincipalBytes::Protocol64([0x22_u8; PROTOCOL_PRINCIPAL_BYTE_LENGTH]);
///
/// // Act
/// let evm_meta = (evm.frame_tag(), evm.byte_length_u16(), evm.as_bytes().len(), evm.is_all_zero());
/// let pq_meta = (pq.frame_tag(), pq.byte_length_u16(), pq.as_bytes().len(), pq.is_all_zero());
///
/// // Assert
/// assert_eq!(evm_meta, (EVM_PRINCIPAL_FRAME_TAG, EVM_PRINCIPAL_BYTE_LENGTH_U16, 20, false));
/// assert_eq!(pq_meta, (PROTOCOL_PRINCIPAL_FRAME_TAG, PROTOCOL_PRINCIPAL_BYTE_LENGTH_U16, 64, false));
/// assert!(zero_pq.is_all_zero());
/// assert!(evm < pq);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ElGamalPopPrincipalBytes {
    /// `20`-byte EVM principal framed under [`EVM_PRINCIPAL_FRAME_TAG`] (`1_u8`).
    Evm20([u8; EVM_PRINCIPAL_BYTE_LENGTH]),
    /// `64`-byte post-quantum protocol principal framed under [`PROTOCOL_PRINCIPAL_FRAME_TAG`] (`2_u8`).
    Protocol64([u8; PROTOCOL_PRINCIPAL_BYTE_LENGTH]),
}

/// Constructor parameters for [`ElGamalPopContext::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ElGamalPopContextConstructorParams {
    /// Target pairing recipient envelope algebra (`ElGamalBls12_381`, `ElGamalBn254`, or `DualModuleLweBls12_381`).
    pub envelope_algebra: EnvelopeAlgebraIdentifier,
    /// Non-zero `64`-byte compatibility-suite identifier digest.
    pub suite_id_bytes: [u8; BYTES64_DIGEST_LENGTH],
    /// Non-zero `20`-byte EVM or `64`-byte protocol recipient principal.
    pub recipient_principal: ElGamalPopPrincipalBytes,
    /// Non-zero `u16` authorizing signature-scheme wire code.
    pub signer_scheme_id: u16,
    /// Non-zero `64`-byte authorizing handshake signer key commitment digest.
    pub signer_key_commitment_bytes: [u8; BYTES64_DIGEST_LENGTH],
    /// Non-zero `64`-byte registered recipient envelope public-key digest (combined dual digest under `DualModuleLweBls12_381`).
    pub public_key_digest: [u8; BYTES64_DIGEST_LENGTH],
}

/// Validated Schnorr proof-of-possession registration transcript context binding algebra, suite, principal, signer key commitment, and public-key digest.
///
/// # Examples
///
/// ```
/// // Covers: CR-04, LC-08, BRANCH-POP-CONTEXT-NON-PAIRING-ALGEBRA, BRANCH-POP-CONTEXT-VALID-AND-INSPECT
/// // Contract: ElGamalPopContext::try_new refuses non-pairing algebras and constructs validated registration context exposing read-only value accessors.
/// // Arrange: valid DualModuleLweBls12_381 ElGamalPopContextConstructorParams and non-pairing ModuleLweCat5 params.
/// // Act: call ElGamalPopContext::try_new on both parameter structs.
/// // Assert: non-pairing algebra returns NonPairingEnvelopeAlgebra and valid params return Ok with exact accessor projections.
/// use pairing_protocol_capability::elgamal_envelope::{
///     BYTES64_DIGEST_LENGTH, EVM_PRINCIPAL_BYTE_LENGTH, ElGamalEnvelopeError,
///     ElGamalPopContext, ElGamalPopContextConstructorParams, ElGamalPopPrincipalBytes,
/// };
/// use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
///
/// // Arrange
/// let valid_params = ElGamalPopContextConstructorParams {
///     envelope_algebra: EnvelopeAlgebraIdentifier::DualModuleLweBls12_381,
///     suite_id_bytes: [0x11_u8; BYTES64_DIGEST_LENGTH],
///     recipient_principal: ElGamalPopPrincipalBytes::Evm20([0x22_u8; EVM_PRINCIPAL_BYTE_LENGTH]),
///     signer_scheme_id: 1_u16,
///     signer_key_commitment_bytes: [0x33_u8; BYTES64_DIGEST_LENGTH],
///     public_key_digest: [0x44_u8; BYTES64_DIGEST_LENGTH],
/// };
/// let non_pairing_params = ElGamalPopContextConstructorParams {
///     envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
///     ..valid_params
/// };
///
/// // Act
/// let refused = ElGamalPopContext::try_new(non_pairing_params);
/// let ctx = ElGamalPopContext::try_new(valid_params)?;
///
/// // Assert
/// assert_eq!(
///     refused,
///     Err(ElGamalEnvelopeError::NonPairingEnvelopeAlgebra {
///         envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
///     })
/// );
/// assert_eq!(ctx.envelope_algebra(), EnvelopeAlgebraIdentifier::DualModuleLweBls12_381);
/// assert_eq!(ctx.signer_scheme_id(), 1_u16);
/// assert_eq!(ctx.public_key_digest(), [0x44_u8; BYTES64_DIGEST_LENGTH]);
/// # Ok::<(), ElGamalEnvelopeError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ElGamalPopContext {
    pub(super) envelope_algebra: EnvelopeAlgebraIdentifier,
    pub(super) suite_id_bytes: [u8; BYTES64_DIGEST_LENGTH],
    pub(super) recipient_principal: ElGamalPopPrincipalBytes,
    pub(super) signer_scheme_id: u16,
    pub(super) signer_key_commitment_bytes: [u8; BYTES64_DIGEST_LENGTH],
    pub(super) public_key_digest: [u8; BYTES64_DIGEST_LENGTH],
}

/// Named two-arm outcome of [`ElGamalPopContext::try_new`].
pub type ElGamalPopContextTryNewReturn = Result<ElGamalPopContext, ElGamalEnvelopeError>;

/// Parameter-free validated suite capability descriptor projecting curve, verifier form, target-group encoding, scalar modulus, and scalar-hash algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ElGamalEnvelopeSuiteDeclaration {
    pub(super) curve: PairingCurveIdentifier,
    pub(super) verifier_form: PairingVerifierFormIdentifier,
    pub(super) target_group_encoding: TargetGroupEncodingIdentifier,
    pub(super) scalar_modulus_id: ScalarFieldModulusId,
    pub(super) scalar_hash_algorithm: HashToScalarAlgorithmId,
}

/// Non-consuming secret-scalar seed input borrowing a `SecretWrapper` or move-only `SingleUseWrapper` via `inspect_for_receipt` without consuming single-use custody.
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum SecretScalarMaterialInput<'a> {
    /// Borrowed `32`-byte canonical [`SecretWrapper`] (`SCALAR_CANONICAL_BYTES`).
    CanonicalSecret(&'a SecretWrapper),
    /// Borrowed `64`-byte wide-reduction [`SecretWrapper`] (`WIDE_SCALAR_REDUCTION_BYTES`).
    WideSecret(&'a SecretWrapper),
    /// Borrowed `32`-byte secret-backed move-only [`SingleUseWrapper`] verified non-consumingly against `accepted_form`.
    SingleUseCanonical {
        /// Move-only single-use wrapper borrowed in place without consumption.
        wrapper: &'a SingleUseWrapper,
        /// Expected secret-backed `32`-byte single-use form descriptor.
        accepted_form: SingleUseFormDescriptor,
    },
    /// Borrowed `64`-byte secret-backed move-only [`SingleUseWrapper`] verified non-consumingly against `accepted_form`.
    SingleUseWide {
        /// Move-only single-use wrapper borrowed in place without consumption.
        wrapper: &'a SingleUseWrapper,
        /// Expected secret-backed `64`-byte single-use form descriptor.
        accepted_form: SingleUseFormDescriptor,
    },
}

/// Non-consuming credential product borrow input inspecting multi-use or single-use credentials via `decode_receipt` without premature single-use consumption.
#[derive(Clone, Copy)]
pub enum ElGamalCredentialSource<'a> {
    /// Borrowed multi-use [`CredentialProduct`].
    Credential(&'a CredentialProduct),
    /// Borrowed move-only [`SingleUseCredentialProduct`] left unconsumed for caller recovery or output commit.
    SingleUseCredential(&'a SingleUseCredentialProduct),
}
