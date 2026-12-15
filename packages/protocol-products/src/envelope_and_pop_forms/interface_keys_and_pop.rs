//! Typed views, constructor/receipt parameter structs, return aliases, and owned boundary product wrappers for recipient/pairwise public keys, secret keys, and proof-of-possession statements.

use boundary_wrappers::secret_wrapper::{KeyedDigest, SecretWrapper};

use crate::credential_forms::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES, BN254_EIP196_G1_BYTES,
    BN254_EIP197_G2_BYTES, PAIRING_SCALAR_BYTES,
};
use crate::deployment_identity::{BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, PrincipalId};
use crate::key_commitment::{HandshakeKeyCommitment, PqKeyCommitment};

use super::interface::{
    EnvelopePublicKeyFormDescriptor, EnvelopeSecretKeyFormDescriptor, MLWE_MATRIX_SEED_B_BYTES,
    PopStatementFormDescriptor,
};
use super::interface_error::EnvelopeFormsError;

/// Two-arm `64`-byte `KMAC256` digest outcome returned by `<Product>::keyed_digest`.
pub type EnvelopeKeyedDigestReturn = Result<KeyedDigest, EnvelopeFormsError>;

/// Two-arm custody byte-slice outcome returned by `<Product>::expose_for_custody`.
pub type EnvelopeCustodyBytesReturn<'a> = Result<&'a [u8], EnvelopeFormsError>;

/// Decoded `Module-LWE` recipient envelope public-key view.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MlweEnvelopePublicKeyView {
    /// Non-zero [`CompatibilitySuiteId`] bound into the frame header (`LC-08`).
    pub suite_id: CompatibilitySuiteId,
    /// Non-zero `32`-byte public matrix seed `B`.
    pub matrix_seed_b: [u8; MLWE_MATRIX_SEED_B_BYTES],
    /// Non-zero public vector `t_B` (`1_024..=16_384` B).
    pub public_vector_t_b: Vec<u8>,
}

/// Decoded `BLS12-381` `ElGamal` recipient envelope public-key view (`EIP-2537` canonical coordinate padding).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ElGamalBls12_381PublicKeyView {
    /// Non-zero [`CompatibilitySuiteId`] bound into the frame header (`LC-08`).
    pub suite_id: CompatibilitySuiteId,
    /// Non-zero `128`-byte `EIP-2537` `BLS12-381` `G1` public key `pk_1`.
    pub pk1_g1: [u8; BLS12_381_EIP2537_G1_BYTES],
    /// Non-zero `256`-byte `EIP-2537` `BLS12-381` `G2` public key `pk_2`.
    pub pk2_g2: [u8; BLS12_381_EIP2537_G2_BYTES],
}

/// Decoded `BN254` `ElGamal` recipient envelope public-key view (`EIP-196`/`197` point widths).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ElGamalBn254PublicKeyView {
    /// Non-zero [`CompatibilitySuiteId`] bound into the frame header (`LC-08`).
    pub suite_id: CompatibilitySuiteId,
    /// Non-zero `64`-byte `EIP-196` `BN254` `G1` public key `pk_1`.
    pub pk1_g1: [u8; BN254_EIP196_G1_BYTES],
    /// Non-zero `128`-byte `EIP-197` `BN254` `G2` public key `pk_2`.
    pub pk2_g2: [u8; BN254_EIP197_G2_BYTES],
}

/// Decoded `Alternative D` dual (`Module-LWE` + `BLS12-381`) recipient envelope public-key view (`S32`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AlternativeDPublicKeyView {
    /// Non-zero [`CompatibilitySuiteId`] bound into the frame header (`LC-08`).
    pub suite_id: CompatibilitySuiteId,
    /// Non-zero `32`-byte `Module-LWE` public matrix seed `B`.
    pub matrix_seed_b: [u8; MLWE_MATRIX_SEED_B_BYTES],
    /// Non-zero `Module-LWE` public vector `t_B` (`1_024..=16_384` B).
    pub public_vector_t_b: Vec<u8>,
    /// Non-zero `128`-byte `EIP-2537` `BLS12-381` `G1` public key `pk_1`.
    pub pk1_g1: [u8; BLS12_381_EIP2537_G1_BYTES],
    /// Non-zero `256`-byte `EIP-2537` `BLS12-381` `G2` public key `pk_2`.
    pub pk2_g2: [u8; BLS12_381_EIP2537_G2_BYTES],
}

/// Decoded `Q17g` pure `FIPS 203` `ML-KEM-1024` pairwise ephemeral public-key view (`IW-05`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MlKem1024PairwisePublicKeyView {
    /// Initial `ML-DSA-87` reader post-quantum anchor commitment (`InitialMlDsa87Anchor`).
    pub reader_pq_key_commitment: PqKeyCommitment,
    /// Canonical `1,568`-byte `FIPS 203` `ML-KEM-1024` encapsulation key `ek` (`12`-bit coefficients `< 3_329` and non-zero seed `rho`).
    pub encapsulation_key_ek: Vec<u8>,
}

/// Decoded `Q17g` hybrid `MLKEM1024-P384` pairwise ephemeral public-key view (`IW-05`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MlKem1024P384PairwisePublicKeyView {
    /// Initial `ML-DSA-87` reader post-quantum anchor commitment (`InitialMlDsa87Anchor`).
    pub reader_pq_key_commitment: PqKeyCommitment,
    /// Canonical `1,568`-byte `FIPS 203` `ML-KEM-1024` encapsulation key `ek`.
    pub encapsulation_key_ek: Vec<u8>,
    /// Canonical `97`-byte uncompressed `SEC1` (`0x04` tag plus non-zero `X` and `Y`) `P-384` ephemeral public key.
    pub p384_public_key_sec1: Vec<u8>,
}

/// Closed decoded typed view for [`EnvelopePublicKeyProduct`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum EnvelopePublicKeyView {
    /// Category 5 `Module-LWE` recipient public key ([`EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient`]).
    ModuleLweCat5Recipient(MlweEnvelopePublicKeyView),
    /// Category 3 `Module-LWE` recipient public key ([`EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient`]).
    ModuleLweCat3Recipient(MlweEnvelopePublicKeyView),
    /// `BLS12-381` `ElGamal` recipient public key ([`EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient`]).
    ElGamalBls12_381Recipient(ElGamalBls12_381PublicKeyView),
    /// `BN254` `ElGamal` recipient public key ([`EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient`]).
    ElGamalBn254Recipient(ElGamalBn254PublicKeyView),
    /// `Alternative D` dual recipient public key ([`EnvelopePublicKeyFormDescriptor::AlternativeDDualRecipient`]).
    AlternativeDDualRecipient(AlternativeDPublicKeyView),
    /// `Q17g` `ML-KEM-1024` pairwise ephemeral public key ([`EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral`]).
    MlKem1024PairwiseEphemeral(MlKem1024PairwisePublicKeyView),
    /// `Q17g` `MLKEM1024-P384` pairwise ephemeral public key ([`EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral`]).
    MlKem1024P384PairwiseEphemeral(MlKem1024P384PairwisePublicKeyView),
}

/// Form-encoder input parameters for [`EnvelopePublicKeyProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EnvelopePublicKeyProductConstructorParams {
    /// Expected closed [`EnvelopePublicKeyFormDescriptor`].
    pub form_descriptor: EnvelopePublicKeyFormDescriptor,
    /// Typed public-key view matching `form_descriptor`.
    pub view: EnvelopePublicKeyView,
}

/// Receipt-decoder conformance parameters for [`EnvelopePublicKeyProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EnvelopePublicKeyProductReceiptParams {
    /// Accepted [`EnvelopePublicKeyFormDescriptor`] checked before wire decoding.
    pub accepted_form: EnvelopePublicKeyFormDescriptor,
}

/// Two-arm form-encoder return type for [`EnvelopePublicKeyProduct::try_new`].
pub type EnvelopePublicKeyProductTryNewReturn =
    Result<EnvelopePublicKeyProduct, EnvelopeFormsError>;
/// Two-arm receipt-decoder return type for [`EnvelopePublicKeyProduct::decode_receipt`].
pub type EnvelopePublicKeyProductDecodeReceiptReturn =
    Result<EnvelopePublicKeyView, EnvelopeFormsError>;

/// Owned recipient or pairwise envelope public-key boundary product pairing [`EnvelopePublicKeyFormDescriptor`] with a private additive-versioned canonical `EvmAbiCodec` encoding.
///
/// # Examples
///
/// ```
/// // Covers: CR-04@v2, LC-08@v2, XA-01@v2, BRANCH-PUBLIC-KEY-ENCODE-VALID@v2, BRANCH-PUBLIC-KEY-DECODE-VALID@v2, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR
/// // Contract: EnvelopePublicKeyProduct::try_new encodes canonical BN254 ElGamal recipient public-key material with V1 framing and round-trips via decode_receipt.
/// // Arrange: non-zero CompatibilitySuiteId and BN254 G1/G2 public-key arrays under ElGamalBn254Recipient.
/// // Act: encode EnvelopePublicKeyProduct via try_new, read form_descriptor, and decode via decode_receipt.
/// // Assert: form_descriptor equals ElGamalBn254Recipient and decoded view equals the input EnvelopePublicKeyView.
/// use protocol_products::credential_forms::{BN254_EIP196_G1_BYTES, BN254_EIP197_G2_BYTES};
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
///     CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdView,
/// };
/// use protocol_products::envelope_and_pop_forms::{
///     ElGamalBn254PublicKeyView, EnvelopeFormsError, EnvelopePublicKeyFormDescriptor,
///     EnvelopePublicKeyProduct, EnvelopePublicKeyProductConstructorParams,
///     EnvelopePublicKeyProductReceiptParams, EnvelopePublicKeyView,
/// };
///
/// // Arrange
/// let suite_id = CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
///     form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
///     view: CompatibilitySuiteIdView { bytes: [0x22_u8; BYTES64_IDENTIFIER_BYTES] },
/// })
/// .map_err(EnvelopeFormsError::DeploymentIdentity)?;
/// let expected_view = EnvelopePublicKeyView::ElGamalBn254Recipient(ElGamalBn254PublicKeyView {
///     suite_id,
///     pk1_g1: [0x41_u8; BN254_EIP196_G1_BYTES],
///     pk2_g2: [0x52_u8; BN254_EIP197_G2_BYTES],
/// });
///
/// // Act
/// let product = EnvelopePublicKeyProduct::try_new(EnvelopePublicKeyProductConstructorParams {
///     form_descriptor: EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient,
///     view: expected_view.clone(),
/// })?;
/// let decoded = product.decode_receipt(EnvelopePublicKeyProductReceiptParams {
///     accepted_form: EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient,
/// })?;
///
/// // Assert
/// assert_eq!(product.form_descriptor(), EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient);
/// assert_eq!(decoded, expected_view);
/// # Ok::<(), EnvelopeFormsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EnvelopePublicKeyProduct {
    pub(super) form_descriptor: EnvelopePublicKeyFormDescriptor,
    pub(super) encoding: Vec<u8>,
}

/// Decoded `Module-LWE` recipient envelope secret-key view (`RecipientEnvelopeSecret`, `CustodyProtected`).
#[derive(Clone, Debug)]
pub struct MlweEnvelopeSecretKeyView {
    /// Non-zero [`CompatibilitySuiteId`] bound into the frame header (`LC-08`).
    pub suite_id: CompatibilitySuiteId,
    /// Secret `Module-LWE` short key `s_B` held in [`SecretWrapper`] (`256..=24_576` B).
    pub short_secret_s_b: SecretWrapper,
}

/// Decoded `ElGamal` recipient envelope secret-key view enforcing constant-time `scalar_x != scalar_y` (`RecipientEnvelopeSecret`, `CustodyProtected`).
#[derive(Clone, Debug)]
pub struct ElGamalRecipientSecretKeyView {
    /// Non-zero [`CompatibilitySuiteId`] bound into the frame header (`LC-08`).
    pub suite_id: CompatibilitySuiteId,
    /// Secret `32`-byte `G1` `ElGamal` decryption scalar `x` held in [`SecretWrapper`].
    pub scalar_x: SecretWrapper,
    /// Distinct secret `32`-byte `G2` `ElGamal` decryption scalar `y` held in [`SecretWrapper`] (`scalar_x != scalar_y`).
    pub scalar_y: SecretWrapper,
}

/// Decoded `Alternative D` dual recipient envelope secret-key view (`RecipientEnvelopeSecret`, `CustodyProtected`).
#[derive(Clone, Debug)]
pub struct AlternativeDSecretKeyView {
    /// Non-zero [`CompatibilitySuiteId`] bound into the frame header (`LC-08`).
    pub suite_id: CompatibilitySuiteId,
    /// Secret `Module-LWE` short key `s_B` held in [`SecretWrapper`] (`256..=24_576` B).
    pub short_secret_s_b: SecretWrapper,
    /// Secret `32`-byte `G1` `ElGamal` decryption scalar `x` held in [`SecretWrapper`].
    pub scalar_x: SecretWrapper,
    /// Distinct secret `32`-byte `G2` `ElGamal` decryption scalar `y` held in [`SecretWrapper`] (`scalar_x != scalar_y`).
    pub scalar_y: SecretWrapper,
}

/// Decoded `Q17g` pure `ML-KEM-1024` pairwise ephemeral secret-key view (`EphemeralPairingSecret`, `MemoryOnly` per `IW-05`).
#[derive(Clone, Debug)]
pub struct MlKem1024PairwiseSecretKeyView {
    /// Initial `ML-DSA-87` reader post-quantum anchor commitment (`InitialMlDsa87Anchor`).
    pub reader_pq_key_commitment: PqKeyCommitment,
    /// Secret `3,168`-byte `FIPS 203` `ML-KEM-1024` decapsulation key `dk` held in [`SecretWrapper`].
    pub decapsulation_key_dk: SecretWrapper,
}

/// Decoded `Q17g` hybrid `MLKEM1024-P384` pairwise ephemeral secret-key view (`EphemeralPairingSecret`, `MemoryOnly` per `IW-05`).
#[derive(Clone, Debug)]
pub struct MlKem1024P384PairwiseSecretKeyView {
    /// Initial `ML-DSA-87` reader post-quantum anchor commitment (`InitialMlDsa87Anchor`).
    pub reader_pq_key_commitment: PqKeyCommitment,
    /// Secret `3,168`-byte `FIPS 203` `ML-KEM-1024` decapsulation key `dk` held in [`SecretWrapper`].
    pub decapsulation_key_dk: SecretWrapper,
    /// Secret `48`-byte `P-384` ephemeral secret scalar held in [`SecretWrapper`].
    pub p384_secret_scalar: SecretWrapper,
}

/// Closed decoded typed view for [`EnvelopeSecretKeyProduct`].
#[derive(Clone, Debug)]
pub enum EnvelopeSecretKeyView {
    /// Category 5 `Module-LWE` recipient secret key ([`EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient`]).
    ModuleLweCat5Recipient(MlweEnvelopeSecretKeyView),
    /// Category 3 `Module-LWE` recipient secret key ([`EnvelopeSecretKeyFormDescriptor::ModuleLweCat3Recipient`]).
    ModuleLweCat3Recipient(MlweEnvelopeSecretKeyView),
    /// `BLS12-381` `ElGamal` recipient secret key ([`EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient`]).
    ElGamalBls12_381Recipient(ElGamalRecipientSecretKeyView),
    /// `BN254` `ElGamal` recipient secret key ([`EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient`]).
    ElGamalBn254Recipient(ElGamalRecipientSecretKeyView),
    /// `Alternative D` dual recipient secret key ([`EnvelopeSecretKeyFormDescriptor::AlternativeDDualRecipient`]).
    AlternativeDDualRecipient(AlternativeDSecretKeyView),
    /// `Q17g` memory-only `ML-KEM-1024` pairwise `dk_pair` ([`EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral`]).
    MlKem1024PairwiseEphemeral(MlKem1024PairwiseSecretKeyView),
    /// `Q17g` memory-only `MLKEM1024-P384` pairwise `dk_pair` ([`EnvelopeSecretKeyFormDescriptor::MlKem1024P384PairwiseEphemeral`]).
    MlKem1024P384PairwiseEphemeral(MlKem1024P384PairwiseSecretKeyView),
}

/// Form-encoder input parameters for [`EnvelopeSecretKeyProduct::try_new`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct EnvelopeSecretKeyProductConstructorParams {
    /// Expected closed [`EnvelopeSecretKeyFormDescriptor`].
    pub form_descriptor: EnvelopeSecretKeyFormDescriptor,
    /// Secret-wrapped key view matching `form_descriptor`.
    pub view: EnvelopeSecretKeyView,
}

/// Receipt-decoder conformance parameters for [`EnvelopeSecretKeyProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EnvelopeSecretKeyProductReceiptParams {
    /// Accepted [`EnvelopeSecretKeyFormDescriptor`] checked before wire decoding.
    pub accepted_form: EnvelopeSecretKeyFormDescriptor,
}

/// Two-arm form-encoder return type for [`EnvelopeSecretKeyProduct::try_new`].
pub type EnvelopeSecretKeyProductTryNewReturn =
    Result<EnvelopeSecretKeyProduct, EnvelopeFormsError>;
/// Two-arm receipt-decoder return type for [`EnvelopeSecretKeyProduct::decode_receipt`].
pub type EnvelopeSecretKeyProductDecodeReceiptReturn =
    Result<EnvelopeSecretKeyView, EnvelopeFormsError>;

/// Owned secret-wrapped recipient (`CustodyProtected`) or `Q17g` pairwise (`MemoryOnly` `dk_pair` per `IW-05@v2`) envelope secret-key boundary product.
///
/// # Examples
///
/// ```
/// // Covers: CR-04@v2, IW-05@v2, BRANCH-SECRET-KEY-ENCODE-VALID@v2, BRANCH-SECRET-KEY-EXPOSE-FOR-CUSTODY-ADMITTED-RECIPIENT@v2, BRANCH-SECRET-KEY-EXPOSE-FOR-CUSTODY-REFUSED-PAIRWISE-MEMORY-ONLY
/// // Contract: EnvelopeSecretKeyProduct admits expose_for_custody on CustodyProtected recipient keys and refuses at-rest custody on MemoryOnly Q17g pairwise dk_pair keys.
/// // Arrange: one ElGamalBn254Recipient EnvelopeSecretKeyProduct and one MlKem1024PairwiseEphemeral EnvelopeSecretKeyProduct.
/// // Act: invoke expose_for_custody on both secret-key products.
/// // Assert: recipient key returns Ok with 161 V1-prefixed canonical encoded bytes and pairwise key fails with MemoryOnlySecretPersistenceRefused(EphemeralPairingSecret).
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretMaterialKind, SecretWrapper, SecretWrapperConstructorParams,
///     SecretWrapperError,
/// };
/// use protocol_products::credential_forms::PAIRING_SCALAR_BYTES;
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
///     CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdView,
/// };
/// use protocol_products::envelope_and_pop_forms::{
///     ELGAMAL_SECRET_KEY_ENCODED_BYTES, ElGamalRecipientSecretKeyView, EnvelopeFormsError,
///     EnvelopeSecretKeyFormDescriptor, EnvelopeSecretKeyProduct,
///     EnvelopeSecretKeyProductConstructorParams, EnvelopeSecretKeyView,
///     FIPS203_ML_KEM_1024_DECAPSULATION_KEY_BYTES, MlKem1024PairwiseSecretKeyView,
/// };
/// use protocol_products::key_commitment::{
///     InitialPqKeyCommitmentView, PqKeyCommitment, PqKeyCommitmentConstructorParams,
///     PqKeyCommitmentFormDescriptor, PqKeyCommitmentView, SignatureSchemeId,
/// };
///
/// // Arrange
/// let suite_id = CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
///     form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
///     view: CompatibilitySuiteIdView { bytes: [0x22_u8; BYTES64_IDENTIFIER_BYTES] },
/// })?;
/// let scalar_form = SecretFormDescriptor::RecipientEnvelopeSecret {
///     declared_byte_length: PAIRING_SCALAR_BYTES,
/// };
/// let recipient_sk = EnvelopeSecretKeyProduct::try_new(EnvelopeSecretKeyProductConstructorParams {
///     form_descriptor: EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient,
///     view: EnvelopeSecretKeyView::ElGamalBn254Recipient(ElGamalRecipientSecretKeyView {
///         suite_id,
///         scalar_x: SecretWrapper::try_new(SecretWrapperConstructorParams {
///             form_descriptor: scalar_form,
///             secret_bytes: vec![0x31_u8; PAIRING_SCALAR_BYTES],
///         })?,
///         scalar_y: SecretWrapper::try_new(SecretWrapperConstructorParams {
///             form_descriptor: scalar_form,
///             secret_bytes: vec![0x62_u8; PAIRING_SCALAR_BYTES],
///         })?,
///     }),
/// })?;
/// let reader_anchor = PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
///     form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///     view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
///         scheme_id: SignatureSchemeId::MlDsa87,
///         commitment: [0x77_u8; BYTES64_IDENTIFIER_BYTES],
///     }),
/// })?;
/// let pairwise_sk = EnvelopeSecretKeyProduct::try_new(EnvelopeSecretKeyProductConstructorParams {
///     form_descriptor: EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral,
///     view: EnvelopeSecretKeyView::MlKem1024PairwiseEphemeral(MlKem1024PairwiseSecretKeyView {
///         reader_pq_key_commitment: reader_anchor,
///         decapsulation_key_dk: SecretWrapper::try_new(SecretWrapperConstructorParams {
///             form_descriptor: SecretFormDescriptor::EphemeralPairingSecret {
///                 declared_byte_length: FIPS203_ML_KEM_1024_DECAPSULATION_KEY_BYTES,
///             },
///             secret_bytes: vec![0x95_u8; FIPS203_ML_KEM_1024_DECAPSULATION_KEY_BYTES],
///         })?,
///     }),
/// })?;
///
/// // Act
/// let recipient_custody_len = recipient_sk.expose_for_custody()?.len();
/// let pairwise_custody = pairwise_sk.expose_for_custody();
///
/// // Assert
/// assert_eq!(recipient_custody_len, ELGAMAL_SECRET_KEY_ENCODED_BYTES);
/// assert_eq!(
///     pairwise_custody,
///     Err(EnvelopeFormsError::SecretWrapper(
///         SecretWrapperError::MemoryOnlySecretPersistenceRefused {
///             material_kind: SecretMaterialKind::EphemeralPairingSecret,
///         }
///     ))
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct EnvelopeSecretKeyProduct {
    pub(super) form_descriptor: EnvelopeSecretKeyFormDescriptor,
    pub(super) encoding: SecretWrapper,
}

/// Decoded `Module-LWE` `T1` short-key recipient registration proof-of-possession statement view.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MlweT1PopStatementView {
    /// Non-zero [`CompatibilitySuiteId`] bound into the PoP header (`LC-08`).
    pub suite_id: CompatibilitySuiteId,
    /// Recipient [`PrincipalId`] (`EvmBytes20` or `ProtocolBytes64`) bound into the PoP header (`LC-08`).
    pub recipient_principal: PrincipalId,
    /// Scheme-tagged [`HandshakeKeyCommitment`] authorizing registration (`LC-08`).
    pub signer_key_commitment: HandshakeKeyCommitment,
    /// Non-zero `64`-byte digest of the registered recipient envelope public key.
    pub public_key_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `T1` lattice short-key proof-of-possession payload (`1_024..=262_144` B).
    pub t1_pop_proof_bytes: Vec<u8>,
}

/// Decoded `BLS12-381` Schnorr recipient registration proof-of-possession statement view (`EIP-2537` canonical padding).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SchnorrBls12_381PopStatementView {
    /// Non-zero [`CompatibilitySuiteId`] bound into the PoP header (`LC-08`).
    pub suite_id: CompatibilitySuiteId,
    /// Recipient [`PrincipalId`] bound into the PoP header (`LC-08`).
    pub recipient_principal: PrincipalId,
    /// Scheme-tagged [`HandshakeKeyCommitment`] authorizing registration (`LC-08`).
    pub signer_key_commitment: HandshakeKeyCommitment,
    /// Non-zero `64`-byte digest of the registered recipient envelope public key.
    pub public_key_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `128`-byte `EIP-2537` `BLS12-381` `G1` Schnorr first message `R_1`.
    pub commitment_r1_g1: [u8; BLS12_381_EIP2537_G1_BYTES],
    /// Non-zero `32`-byte Schnorr scalar response `s_1`.
    pub response_s1: [u8; PAIRING_SCALAR_BYTES],
    /// Non-zero `256`-byte `EIP-2537` `BLS12-381` `G2` Schnorr first message `R_2`.
    pub commitment_r2_g2: [u8; BLS12_381_EIP2537_G2_BYTES],
    /// Non-zero `32`-byte Schnorr scalar response `s_2`.
    pub response_s2: [u8; PAIRING_SCALAR_BYTES],
}

/// Decoded `BN254` Schnorr recipient registration proof-of-possession statement view (`EIP-196`/`197` point widths).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SchnorrBn254PopStatementView {
    /// Non-zero [`CompatibilitySuiteId`] bound into the PoP header (`LC-08`).
    pub suite_id: CompatibilitySuiteId,
    /// Recipient [`PrincipalId`] bound into the PoP header (`LC-08`).
    pub recipient_principal: PrincipalId,
    /// Scheme-tagged [`HandshakeKeyCommitment`] authorizing registration (`LC-08`).
    pub signer_key_commitment: HandshakeKeyCommitment,
    /// Non-zero `64`-byte digest of the registered recipient envelope public key.
    pub public_key_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `64`-byte `EIP-196` `BN254` `G1` Schnorr first message `R_1`.
    pub commitment_r1_g1: [u8; BN254_EIP196_G1_BYTES],
    /// Non-zero `32`-byte Schnorr scalar response `s_1`.
    pub response_s1: [u8; PAIRING_SCALAR_BYTES],
    /// Non-zero `128`-byte `EIP-197` `BN254` `G2` Schnorr first message `R_2`.
    pub commitment_r2_g2: [u8; BN254_EIP197_G2_BYTES],
    /// Non-zero `32`-byte Schnorr scalar response `s_2`.
    pub response_s2: [u8; PAIRING_SCALAR_BYTES],
}

/// Decoded `Alternative D` dual (`T1` + `BLS12-381` Schnorr) recipient registration proof-of-possession statement view (`S32`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AlternativeDDualPopStatementView {
    /// Non-zero [`CompatibilitySuiteId`] bound into the PoP header (`LC-08`).
    pub suite_id: CompatibilitySuiteId,
    /// Recipient [`PrincipalId`] bound into the PoP header (`LC-08`).
    pub recipient_principal: PrincipalId,
    /// Scheme-tagged [`HandshakeKeyCommitment`] authorizing registration (`LC-08`).
    pub signer_key_commitment: HandshakeKeyCommitment,
    /// Non-zero `64`-byte digest of the registered dual recipient envelope public key.
    pub public_key_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `T1` lattice short-key proof-of-possession payload (`1_024..=262_144` B).
    pub t1_pop_proof_bytes: Vec<u8>,
    /// Non-zero `128`-byte `EIP-2537` `BLS12-381` `G1` Schnorr first message `R_1`.
    pub commitment_r1_g1: [u8; BLS12_381_EIP2537_G1_BYTES],
    /// Non-zero `32`-byte Schnorr scalar response `s_1`.
    pub response_s1: [u8; PAIRING_SCALAR_BYTES],
    /// Non-zero `256`-byte `EIP-2537` `BLS12-381` `G2` Schnorr first message `R_2`.
    pub commitment_r2_g2: [u8; BLS12_381_EIP2537_G2_BYTES],
    /// Non-zero `32`-byte Schnorr scalar response `s_2`.
    pub response_s2: [u8; PAIRING_SCALAR_BYTES],
}

/// Decoded `Q17g` pairwise `ML-DSA-87` device-binding statement view (`IW-05`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PairwiseDeviceBindingPopView {
    /// Initial `ML-DSA-87` reader post-quantum anchor commitment (`InitialMlDsa87Anchor`).
    pub reader_pq_key_commitment: PqKeyCommitment,
    /// Non-zero `64`-byte digest of the reader's ephemeral pairwise public key `ek_pair`.
    pub ephemeral_public_key_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `64`-byte pairwise pairing-session transcript commitment digest.
    pub session_commitment_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `4,627`-byte `FIPS 204` `ML-DSA-87` device-binding signature.
    pub reader_mldsa87_signature: Vec<u8>,
}

/// Closed decoded typed view for [`PopStatementProduct`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum PopStatementView {
    /// Category 5 `Module-LWE` `T1` short-key PoP ([`PopStatementFormDescriptor::MlweCat5T1ShortKeyPop`]).
    MlweCat5T1ShortKeyPop(MlweT1PopStatementView),
    /// Category 3 `Module-LWE` `T1` short-key PoP ([`PopStatementFormDescriptor::MlweCat3T1ShortKeyPop`]).
    MlweCat3T1ShortKeyPop(MlweT1PopStatementView),
    /// `BLS12-381` Schnorr PoP ([`PopStatementFormDescriptor::SchnorrBls12_381Pop`]).
    SchnorrBls12_381Pop(SchnorrBls12_381PopStatementView),
    /// `BN254` Schnorr PoP ([`PopStatementFormDescriptor::SchnorrBn254Pop`]).
    SchnorrBn254Pop(SchnorrBn254PopStatementView),
    /// `Alternative D` dual PoP ([`PopStatementFormDescriptor::AlternativeDDualPop`]).
    AlternativeDDualPop(AlternativeDDualPopStatementView),
    /// `Q17g` `ML-KEM-1024` pairwise device-binding PoP ([`PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding`]).
    MlKem1024PairwiseDeviceBinding(PairwiseDeviceBindingPopView),
    /// `Q17g` `MLKEM1024-P384` pairwise device-binding PoP ([`PopStatementFormDescriptor::MlKem1024P384PairwiseDeviceBinding`]).
    MlKem1024P384PairwiseDeviceBinding(PairwiseDeviceBindingPopView),
}

/// Form-encoder input parameters for [`PopStatementProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PopStatementProductConstructorParams {
    /// Expected closed [`PopStatementFormDescriptor`].
    pub form_descriptor: PopStatementFormDescriptor,
    /// Typed PoP statement view matching `form_descriptor`.
    pub view: PopStatementView,
}

/// Receipt-decoder conformance parameters for [`PopStatementProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PopStatementProductReceiptParams {
    /// Accepted [`PopStatementFormDescriptor`] checked before wire decoding.
    pub accepted_form: PopStatementFormDescriptor,
}

/// Two-arm form-encoder return type for [`PopStatementProduct::try_new`].
pub type PopStatementProductTryNewReturn = Result<PopStatementProduct, EnvelopeFormsError>;
/// Two-arm receipt-decoder return type for [`PopStatementProduct::decode_receipt`].
pub type PopStatementProductDecodeReceiptReturn = Result<PopStatementView, EnvelopeFormsError>;

/// Owned recipient registration proof-of-possession or `Q17g` pairwise device-binding statement boundary product.
///
/// # Examples
///
/// ```
/// // Covers: IW-05@v2, LC-08@v2, XA-01@v2, BRANCH-POP-ENCODE-VALID@v2, BRANCH-POP-DECODE-VALID@v2
/// // Contract: PopStatementProduct::try_new encodes a Q17g ML-DSA-87 pairwise device-binding statement with V1 framing and round-trips via decode_receipt.
/// // Arrange: InitialMlDsa87Anchor PqKeyCommitment, non-zero ephemeral key and session digests, and a 4,627-byte ML-DSA-87 signature.
/// // Act: encode PopStatementProduct via try_new and decode via decode_receipt.
/// // Assert: decoded PopStatementView equals MlKem1024PairwiseDeviceBinding(expected_view).
/// use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
/// use protocol_products::envelope_and_pop_forms::{
///     PairwiseDeviceBindingPopView, PopStatementFormDescriptor, PopStatementProduct,
///     PopStatementProductConstructorParams, PopStatementProductReceiptParams, PopStatementView,
/// };
/// use protocol_products::key_commitment::{
///     InitialPqKeyCommitmentView, ML_DSA_87_SIGNATURE_BYTES, PqKeyCommitment,
///     PqKeyCommitmentConstructorParams, PqKeyCommitmentFormDescriptor, PqKeyCommitmentView,
///     SignatureSchemeId,
/// };
///
/// // Arrange
/// let reader_anchor = PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
///     form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///     view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
///         scheme_id: SignatureSchemeId::MlDsa87,
///         commitment: [0x3D_u8; BYTES64_IDENTIFIER_BYTES],
///     }),
/// })?;
/// let expected_inner = PairwiseDeviceBindingPopView {
///     reader_pq_key_commitment: reader_anchor,
///     ephemeral_public_key_digest: [0x4E_u8; BYTES64_IDENTIFIER_BYTES],
///     session_commitment_digest: [0x5F_u8; BYTES64_IDENTIFIER_BYTES],
///     reader_mldsa87_signature: vec![0x6A_u8; ML_DSA_87_SIGNATURE_BYTES],
/// };
///
/// // Act
/// let pop = PopStatementProduct::try_new(PopStatementProductConstructorParams {
///     form_descriptor: PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding,
///     view: PopStatementView::MlKem1024PairwiseDeviceBinding(expected_inner.clone()),
/// })?;
/// let decoded = pop.decode_receipt(PopStatementProductReceiptParams {
///     accepted_form: PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding,
/// })?;
///
/// // Assert
/// assert_eq!(decoded, PopStatementView::MlKem1024PairwiseDeviceBinding(expected_inner));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PopStatementProduct {
    pub(super) form_descriptor: PopStatementFormDescriptor,
    pub(super) encoding: Vec<u8>,
}
