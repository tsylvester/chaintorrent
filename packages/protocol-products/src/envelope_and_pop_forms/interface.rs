//! Public width, bound, code-point, frame-ceiling, and domain-customization constants, closed domain and envelope-algebra identifiers, closed bounded form descriptors, and internal helper structs and return aliases for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use canonical_codec::field_frame::{FieldFrame, FieldFrameSchema, FieldValue};
#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;

#[cfg(any(test, feature = "test-support"))]
use crate::credential_forms::PAIRING_SCALAR_BYTES;
use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, ParameterSetDigest, PrincipalId,
};
use crate::key_commitment::{HandshakeKeyCommitment, PqKeyCommitment};

use super::interface_error::EnvelopeFormsError;

/// Exact byte width of a `Module-LWE` public matrix seed `B` (`32`).
pub const MLWE_MATRIX_SEED_B_BYTES: usize = 32;
/// Inclusive minimum byte length of a `Module-LWE` recipient public vector `t_B` (`1_024`).
pub const MIN_MLWE_PUBLIC_VECTOR_TB_BYTES: usize = 1_024;
/// Inclusive maximum byte length of a `Module-LWE` recipient public vector `t_B` (`16_384`).
pub const MAX_MLWE_PUBLIC_VECTOR_TB_BYTES: usize = 16_384;
/// Inclusive minimum byte length of a `Module-LWE` recipient short secret key `s_B` (`256`).
pub const MIN_MLWE_SECRET_KEY_BYTES: usize = 256;
/// Inclusive maximum byte length of a `Module-LWE` recipient short secret key `s_B` (`24_576`).
pub const MAX_MLWE_SECRET_KEY_BYTES: usize = 24_576;
/// Inclusive minimum byte length of a `Module-LWE` `T1` short-key proof-of-possession payload (`1_024`).
pub const MIN_MLWE_T1_POP_PROOF_BYTES: usize = 1_024;
/// Inclusive maximum byte length of a `Module-LWE` `T1` short-key proof-of-possession payload (`262_144`).
pub const MAX_MLWE_T1_POP_PROOF_BYTES: usize = 262_144;
/// Inclusive minimum byte length of a `Module-LWE` `E81` KEM ciphertext header `ct_kem` (`1_024`).
pub const MIN_MLWE_ENVELOPE_CT_KEM_BYTES: usize = 1_024;
/// Inclusive maximum byte length of a `Module-LWE` `E81` KEM ciphertext header `ct_kem` (`32_768`).
pub const MAX_MLWE_ENVELOPE_CT_KEM_BYTES: usize = 32_768;
/// Inclusive minimum byte length of a `Module-LWE` `E81` encrypted payload stream `ct_pay` (`4_096`).
pub const MIN_MLWE_ENVELOPE_CT_PAY_BYTES: usize = 4_096;
/// Inclusive maximum byte length of a `Module-LWE` `E81` encrypted payload stream `ct_pay` (`131_072`).
pub const MAX_MLWE_ENVELOPE_CT_PAY_BYTES: usize = 131_072;
/// Inclusive minimum byte length of `Module-LWE` wrap-coins witness randomness (`256`).
pub const MIN_MLWE_WRAP_COINS_BYTES: usize = 256;
/// Inclusive maximum byte length of `Module-LWE` wrap-coins witness randomness (`65_536`).
pub const MAX_MLWE_WRAP_COINS_BYTES: usize = 65_536;

/// Exact `FIPS 203` `ML-KEM-1024` encapsulation key `ek` byte length (`1_568`).
pub const FIPS203_ML_KEM_1024_ENCAPSULATION_KEY_BYTES: usize = 1_568;
/// Exact `FIPS 203` `ML-KEM-1024` `12`-bit NTT polynomial vector prefix byte length inside `ek` (`1_536`).
pub const FIPS203_ML_KEM_1024_POLY_VECTOR_BYTES: usize = 1_536;
/// Prime field modulus `q` enforced by `FIPS 203` §7.2 `12`-bit `ek` coefficient checks (`3_329`).
pub const FIPS203_ML_KEM_FIELD_MODULUS_Q: u16 = 3_329_u16;
/// Exact `FIPS 203` `ML-KEM-1024` decapsulation key `dk` byte length (`3_168`).
pub const FIPS203_ML_KEM_1024_DECAPSULATION_KEY_BYTES: usize = 3_168;
/// Exact `FIPS 203` `ML-KEM-1024` KEM ciphertext `ct` byte length (`1_568`).
pub const FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES: usize = 1_568;
/// Exact `FIPS 203` `ML-KEM-1024` hedged encapsulation coin `m` byte length (`32`).
pub const FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES: usize = 32;
/// Exact `NIST P-384` secret scalar byte length (`48`).
pub const P384_SECRET_SCALAR_BYTES: usize = 48;
/// `SEC1` uncompressed elliptic-curve point leading format tag (`0x04`).
pub const SEC1_UNCOMPRESSED_POINT_TAG: u8 = 0x04_u8;
/// `draft-ietf-hpke-pq-05` `HPKE` KEM identifier for pure `ML-KEM-1024` (`0x0042`).
pub const HPKE_KEM_ID_ML_KEM_1024: u16 = 0x0042_u16;
/// `draft-ietf-hpke-pq-05` `HPKE` KEM identifier for hybrid `MLKEM1024-P384` (`0x0051`).
pub const HPKE_KEM_ID_MLKEM1024_P384: u16 = 0x0051_u16;
/// Exact `AES-256-GCM` nonce byte length (`12`).
pub const AES_256_GCM_NONCE_BYTES: usize = 12;
/// Exact `AES-256-GCM` authentication tag byte length (`16`).
pub const AES_256_GCM_TAG_BYTES: usize = 16;
/// Inclusive minimum byte length of a `Q17g` pairwise `AES-256-GCM`-wrapped `envelope_secrets` payload (`32`).
pub const MIN_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES: usize = 32;
/// Inclusive maximum byte length of a `Q17g` pairwise `AES-256-GCM`-wrapped `envelope_secrets` payload (`262_144`).
pub const MAX_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES: usize = 262_144;

/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `ModuleLweRecipient` public keys (`16_576`).
pub const MAX_MLWE_PUBLIC_KEY_ENCODED_BYTES: usize = 16_576;
/// Exact canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `BLS12-381` `ElGamal` public keys (`608`).
pub const BLS12_381_PUBLIC_KEY_ENCODED_BYTES: usize = 608;
/// Exact canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `BN254` `ElGamal` public keys (`416`).
pub const BN254_PUBLIC_KEY_ENCODED_BYTES: usize = 416;
/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `Alternative D` dual public keys (`17_088`).
pub const MAX_ALTERNATIVE_D_PUBLIC_KEY_ENCODED_BYTES: usize = 17_088;
/// Exact canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `Q17g` `ML-KEM-1024` pairwise public keys (`1_760`).
pub const ML_KEM_1024_PAIRWISE_PUBLIC_KEY_ENCODED_BYTES: usize = 1_760;
/// Exact canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `Q17g` `MLKEM1024-P384` pairwise public keys (`1_952`).
pub const ML_KEM_1024_P384_PAIRWISE_PUBLIC_KEY_ENCODED_BYTES: usize = 1_952;
/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `ModuleLweRecipient` secret keys (`24_736`).
pub const MAX_MLWE_SECRET_KEY_ENCODED_BYTES: usize = 24_736;
/// Exact canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `BLS12-381` and `BN254` `ElGamal` secret keys (`160`).
pub const ELGAMAL_SECRET_KEY_ENCODED_BYTES: usize = 160;
/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `Alternative D` dual secret keys (`24_800`).
pub const MAX_ALTERNATIVE_D_SECRET_KEY_ENCODED_BYTES: usize = 24_800;
/// Exact canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `Q17g` `ML-KEM-1024` pairwise secret keys (`3_360`).
pub const ML_KEM_1024_PAIRWISE_SECRET_KEY_ENCODED_BYTES: usize = 3_360;
/// Exact canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `Q17g` `MLKEM1024-P384` pairwise secret keys (`3_488`).
pub const ML_KEM_1024_P384_PAIRWISE_SECRET_KEY_ENCODED_BYTES: usize = 3_488;

/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `Module-LWE` `T1` PoP statements (`262_656`).
pub const MAX_MLWE_T1_POP_STATEMENT_ENCODED_BYTES: usize = 262_656;
/// Exact canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `BLS12-381` Schnorr PoP statements (`1_024`).
pub const BLS12_381_SCHNORR_POP_STATEMENT_ENCODED_BYTES: usize = 1_024;
/// Exact canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `BN254` Schnorr PoP statements (`832`).
pub const BN254_SCHNORR_POP_STATEMENT_ENCODED_BYTES: usize = 832;
/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `Alternative D` dual PoP statements (`263_232`).
pub const MAX_ALTERNATIVE_D_DUAL_POP_STATEMENT_ENCODED_BYTES: usize = 263_232;
/// Exact canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `Q17g` pairwise device-binding PoP statements (`4_960`).
pub const PAIRWISE_DEVICE_BINDING_POP_ENCODED_BYTES: usize = 4_960;
/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `C12-MP` `Module-LWE` credential envelopes (`164_160`).
pub const MAX_MLWE_ENVELOPE_ENCODED_BYTES: usize = 164_160;
/// Exact canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `BLS12-381` `ElGamal` credential envelopes (`1_216`).
pub const BLS12_381_ELGAMAL_ENVELOPE_ENCODED_BYTES: usize = 1_216;
/// Exact canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `BN254` `ElGamal` credential envelopes (`832`).
pub const BN254_ELGAMAL_ENVELOPE_ENCODED_BYTES: usize = 832;
/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `Alternative D` dual credential envelopes (`165_184`).
pub const MAX_ALTERNATIVE_D_ENVELOPE_ENCODED_BYTES: usize = 165_184;
/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `Q17g` `ML-KEM-1024` pairwise sync envelopes (`264_224`).
pub const MAX_ML_KEM_1024_PAIRWISE_ENVELOPE_ENCODED_BYTES: usize = 264_224;
/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `Q17g` `MLKEM1024-P384` pairwise sync envelopes (`264_416`).
pub const MAX_ML_KEM_1024_P384_PAIRWISE_ENVELOPE_ENCODED_BYTES: usize = 264_416;

/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `C12-MP` `Module-LWE` wrap coins (`65_728`).
pub const MAX_MLWE_WRAP_COINS_ENCODED_BYTES: usize = 65_728;
/// Exact canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `BLS12-381` and `BN254` `ElGamal` wrap coins (`192`).
pub const ELGAMAL_WRAP_COINS_ENCODED_BYTES: usize = 192;
/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `Alternative D` dual wrap coins (`65_792`).
pub const MAX_ALTERNATIVE_D_WRAP_COINS_ENCODED_BYTES: usize = 65_792;
/// Exact canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `Q17g` `ML-KEM-1024` pairwise hedged coins (`128`).
pub const ML_KEM_1024_PAIRWISE_WRAP_COINS_ENCODED_BYTES: usize = 128;
/// Exact canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `Q17g` `MLKEM1024-P384` pairwise hedged coins (`256`).
pub const ML_KEM_1024_P384_PAIRWISE_WRAP_COINS_ENCODED_BYTES: usize = 256;
/// Domain-separation `NIST SP 800-185` `KMAC256` customization string `S` folding `32_768`-byte slices of public encodings.
pub const ENVELOPE_FORMS_ENCODING_CHUNK_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.envelope-forms.encoding-chunk.v1";
/// Domain-separation `NIST SP 800-185` `KMAC256` customization string `S` passed to `SecretWrapper::keyed_digest` and `SingleUseWrapper::keyed_digest`.
pub const ENVELOPE_FORMS_KEYED_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.envelope-forms.digest.v1";

pub(super) type InternalAdmissionReturn<T> = Result<T, EnvelopeFormsError>;
pub(super) type InternalUnitReturn = Result<(), EnvelopeFormsError>;
pub(super) type InternalBytesReturn = Result<Vec<u8>, EnvelopeFormsError>;
pub(super) type InternalBytes64Return = Result<[u8; BYTES64_IDENTIFIER_BYTES], EnvelopeFormsError>;
pub(super) type InternalFieldValueReturn = Result<FieldValue, EnvelopeFormsError>;
pub(super) type InternalFrameReturn = Result<FieldFrame, EnvelopeFormsError>;
pub(super) type InternalDigestReturn = Result<ParameterSetDigest, EnvelopeFormsError>;
pub(super) type InternalSuiteIdReturn = Result<CompatibilitySuiteId, EnvelopeFormsError>;
pub(super) type InternalPrincipalIdReturn = Result<PrincipalId, EnvelopeFormsError>;
pub(super) type InternalHandshakeCommitmentReturn =
    Result<HandshakeKeyCommitment, EnvelopeFormsError>;
pub(super) type InternalPqCommitmentReturn = Result<PqKeyCommitment, EnvelopeFormsError>;
pub(super) type InternalFixedBytesReturn<const N: usize> = Result<[u8; N], EnvelopeFormsError>;
pub(super) type InternalSecretWrapperReturn = Result<SecretWrapper, EnvelopeFormsError>;
pub(super) type InternalSingleUseWrapperReturn = Result<SingleUseWrapper, EnvelopeFormsError>;

pub(super) struct ExtractedInitialPqAnchor {
    pub(super) scheme_code: u16,
    pub(super) commitment: [u8; BYTES64_IDENTIFIER_BYTES],
}

pub(super) type InternalExtractedPqAnchorReturn =
    Result<ExtractedInitialPqAnchor, EnvelopeFormsError>;

pub(super) struct ExtractedPrincipalWire {
    pub(super) form_code: u8,
    pub(super) bytes: Vec<u8>,
}

pub(super) type InternalExtractedPrincipalReturn =
    Result<ExtractedPrincipalWire, EnvelopeFormsError>;

pub(super) struct ExtractedSignerCommitmentWire {
    pub(super) form_code: u8,
    pub(super) scheme_code: u16,
    pub(super) commitment: [u8; BYTES64_IDENTIFIER_BYTES],
}

pub(super) type InternalExtractedSignerReturn =
    Result<ExtractedSignerCommitmentWire, EnvelopeFormsError>;

#[cfg(any(test, feature = "test-support"))]
pub(super) type RawBytesStrategy = BoxedStrategy<Vec<u8>>;
#[cfg(any(test, feature = "test-support"))]
pub(super) type FixedBytesStrategy<const N: usize> = BoxedStrategy<[u8; N]>;
#[cfg(any(test, feature = "test-support"))]
pub(super) type SecretWrapperStrategy = BoxedStrategy<SecretWrapper>;

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DistinctScalarBytesPair {
    pub(super) first: [u8; PAIRING_SCALAR_BYTES],
    pub(super) second: [u8; PAIRING_SCALAR_BYTES],
}

#[cfg(any(test, feature = "test-support"))]
pub(super) type DistinctScalarPairStrategy = BoxedStrategy<DistinctScalarBytesPair>;

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PairwiseSyncHeaderSample {
    pub(super) root_pq_key_commitment: PqKeyCommitment,
    pub(super) reader_pq_key_commitment: PqKeyCommitment,
    pub(super) transcript_digest: [u8; BYTES64_IDENTIFIER_BYTES],
}

#[cfg(any(test, feature = "test-support"))]
pub(super) type PairwiseSyncHeaderStrategy = BoxedStrategy<PairwiseSyncHeaderSample>;

/// Closed identifier naming every identifier and form-descriptor domain in [`super`] for typed boundary refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EnvelopeFormsDomain {
    /// Domain identifier set itself (`"domain"`, wire code `1`).
    Domain,
    /// Envelope-algebra identifier set (`"envelope_algebra"`, wire code `2`).
    EnvelopeAlgebra,
    /// Recipient and pairwise public-key form-descriptor set (`"envelope_public_key_form"`, wire code `3`).
    EnvelopePublicKeyForm,
    /// Recipient and pairwise secret-key form-descriptor set (`"envelope_secret_key_form"`, wire code `4`).
    EnvelopeSecretKeyForm,
    /// Proof-of-possession and pairwise device-binding form-descriptor set (`"pop_statement_form"`, wire code `5`).
    PopStatementForm,
    /// Wrapped-credential and pairwise secret-sync envelope form-descriptor set (`"envelope_product_form"`, wire code `6`).
    EnvelopeProductForm,
    /// Single-use wrap-coins form-descriptor set (`"wrap_coins_form"`, wire code `7`).
    WrapCoinsForm,
}

/// Two-arm boundary admission return type for [`EnvelopeFormsDomain`].
pub type EnvelopeFormsDomainAdmissionReturn = Result<EnvelopeFormsDomain, EnvelopeFormsError>;

/// Closed envelope-algebra identifier (`CR-04`, `IW-05`, `LC-08`, `S32`).
///
/// # Examples
///
/// ```
/// // Covers: CR-04, IW-05, S32, BRANCH-DOMAIN-IDENTIFIER-SPELLING, BRANCH-ALGEBRA-FAMILY-AND-CUSTODY-PROJECTIONS, BRANCH-ALGEBRA-CREDENTIAL-FORM-COMPATIBLE, BRANCH-ALGEBRA-CREDENTIAL-FORM-INCOMPATIBLE
/// // Contract: EnvelopeAlgebraIdentifier separates CustodyProtected recipient delivery algebras from MemoryOnly Q17g pairwise device-pairing algebras and enforces credential-form compatibility.
/// // Arrange: EnvelopeAlgebraIdentifier::ModuleLwe and EnvelopeAlgebraIdentifier::MlKem1024Pairwise alongside CredentialForm::C12MpAsset.
/// // Act: inspect spellings, custody material kinds, HPKE KEM IDs, and credential-form compatibility on both algebras.
/// // Assert: ModuleLwe maps to "module_lwe" with RecipientEnvelopeSecret, None HPKE ID, and true C12MpAsset admission; MlKem1024Pairwise maps to "ml_kem_1024_pairwise" with EphemeralPairingSecret, Some(0x0042), and false credential admission.
/// use boundary_wrappers::secret_wrapper::SecretMaterialKind;
/// use protocol_products::credential_forms::CredentialForm;
/// use protocol_products::envelope_and_pop_forms::{
///     EnvelopeAlgebraIdentifier, HPKE_KEM_ID_ML_KEM_1024,
/// };
///
/// // Arrange
/// let mlwe = EnvelopeAlgebraIdentifier::ModuleLwe;
/// let pairwise = EnvelopeAlgebraIdentifier::MlKem1024Pairwise;
/// let c12_asset = CredentialForm::C12MpAsset;
///
/// // Act
/// let mlwe_kind = mlwe.secret_key_material_kind();
/// let pairwise_kind = pairwise.secret_key_material_kind();
/// let mlwe_admits = mlwe.admits_credential_form(c12_asset);
/// let pairwise_admits = pairwise.admits_credential_form(c12_asset);
///
/// // Assert
/// assert_eq!(mlwe.name(), "module_lwe");
/// assert_eq!(mlwe_kind, SecretMaterialKind::RecipientEnvelopeSecret);
/// assert_eq!(mlwe.hpke_kem_id(), None);
/// assert!(mlwe_admits);
/// assert_eq!(pairwise.name(), "ml_kem_1024_pairwise");
/// assert_eq!(pairwise_kind, SecretMaterialKind::EphemeralPairingSecret);
/// assert_eq!(pairwise.hpke_kem_id(), Some(HPKE_KEM_ID_ML_KEM_1024));
/// assert!(!pairwise_admits);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EnvelopeAlgebraIdentifier {
    /// Post-quantum `Module-LWE` recipient delivery algebra (`"module_lwe"`, wire code `1`).
    ModuleLwe,
    /// Classical `BLS12-381` (`EIP-2537`) `ElGamal` recipient delivery algebra (`"elgamal_bls12_381"`, wire code `2`).
    ElGamalBls12_381,
    /// Classical `BN254` (`EIP-196`/`197`) `ElGamal` recipient delivery algebra (`"elgamal_bn254"`, wire code `3`).
    ElGamalBn254,
    /// `Alternative D` dual (`Module-LWE` + `BLS12-381`) recipient delivery algebra (`"dual_module_lwe_bls12_381"`, wire code `4`).
    DualModuleLweBls12_381,
    /// `Q17g` pure `FIPS 203` `ML-KEM-1024` pairwise device-pairing algebra (`"ml_kem_1024_pairwise"`, wire code `5`).
    MlKem1024Pairwise,
    /// `Q17g` hybrid `MLKEM1024-P384` pairwise device-pairing algebra (`"ml_kem_1024_p384_pairwise"`, wire code `6`).
    MlKem1024P384Pairwise,
}

/// Two-arm boundary admission return type for [`EnvelopeAlgebraIdentifier`].
pub type EnvelopeAlgebraIdentifierAdmissionReturn =
    Result<EnvelopeAlgebraIdentifier, EnvelopeFormsError>;

/// Two-arm return type for `<*FormDescriptor>::schema`.
pub type EnvelopeFormSchemaReturn = Result<FieldFrameSchema, EnvelopeFormsError>;

/// Closed bounded form descriptor for [`super::interface_keys_and_pop::EnvelopePublicKeyProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EnvelopePublicKeyFormDescriptor {
    /// `Module-LWE` recipient envelope public key (`"envelope_public_key_module_lwe_recipient"`, wire code `1`).
    ModuleLweRecipient,
    /// `BLS12-381` `ElGamal` recipient envelope public key (`"envelope_public_key_elgamal_bls12_381_recipient"`, wire code `2`).
    ElGamalBls12_381Recipient,
    /// `BN254` `ElGamal` recipient envelope public key (`"envelope_public_key_elgamal_bn254_recipient"`, wire code `3`).
    ElGamalBn254Recipient,
    /// `Alternative D` dual recipient envelope public key (`"envelope_public_key_alternative_d_dual_recipient"`, wire code `4`).
    AlternativeDDualRecipient,
    /// `Q17g` `ML-KEM-1024` pairwise ephemeral public key (`"envelope_public_key_ml_kem_1024_pairwise_ephemeral"`, wire code `5`).
    MlKem1024PairwiseEphemeral,
    /// `Q17g` `MLKEM1024-P384` pairwise ephemeral public key (`"envelope_public_key_ml_kem_1024_p384_pairwise_ephemeral"`, wire code `6`).
    MlKem1024P384PairwiseEphemeral,
}

/// Two-arm boundary admission return type for [`EnvelopePublicKeyFormDescriptor`].
pub type EnvelopePublicKeyFormDescriptorAdmissionReturn =
    Result<EnvelopePublicKeyFormDescriptor, EnvelopeFormsError>;

/// Closed bounded form descriptor for [`super::interface_keys_and_pop::EnvelopeSecretKeyProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EnvelopeSecretKeyFormDescriptor {
    /// `Module-LWE` recipient envelope secret key (`"envelope_secret_key_module_lwe_recipient"`, wire code `1`).
    ModuleLweRecipient,
    /// `BLS12-381` `ElGamal` recipient envelope secret key (`"envelope_secret_key_elgamal_bls12_381_recipient"`, wire code `2`).
    ElGamalBls12_381Recipient,
    /// `BN254` `ElGamal` recipient envelope secret key (`"envelope_secret_key_elgamal_bn254_recipient"`, wire code `3`).
    ElGamalBn254Recipient,
    /// `Alternative D` dual recipient envelope secret key (`"envelope_secret_key_alternative_d_dual_recipient"`, wire code `4`).
    AlternativeDDualRecipient,
    /// `Q17g` memory-only `ML-KEM-1024` pairwise ephemeral `dk_pair` (`"envelope_secret_key_ml_kem_1024_pairwise_ephemeral"`, wire code `5`).
    MlKem1024PairwiseEphemeral,
    /// `Q17g` memory-only `MLKEM1024-P384` pairwise ephemeral `dk_pair` (`"envelope_secret_key_ml_kem_1024_p384_pairwise_ephemeral"`, wire code `6`).
    MlKem1024P384PairwiseEphemeral,
}

/// Two-arm boundary admission return type for [`EnvelopeSecretKeyFormDescriptor`].
pub type EnvelopeSecretKeyFormDescriptorAdmissionReturn =
    Result<EnvelopeSecretKeyFormDescriptor, EnvelopeFormsError>;

/// Closed bounded form descriptor for [`super::interface_keys_and_pop::PopStatementProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PopStatementFormDescriptor {
    /// `Module-LWE` `T1` short-key recipient registration PoP (`"pop_statement_mlwe_t1_short_key_pop"`, wire code `1`).
    MlweT1ShortKeyPop,
    /// `BLS12-381` Schnorr recipient registration PoP (`"pop_statement_schnorr_bls12_381_pop"`, wire code `2`).
    SchnorrBls12_381Pop,
    /// `BN254` Schnorr recipient registration PoP (`"pop_statement_schnorr_bn254_pop"`, wire code `3`).
    SchnorrBn254Pop,
    /// `Alternative D` dual (`T1` + `BLS12-381` Schnorr) recipient registration PoP (`"pop_statement_alternative_d_dual_pop"`, wire code `4`).
    AlternativeDDualPop,
    /// `Q17g` `ML-KEM-1024` pairwise `ML-DSA-87` device-binding PoP (`"pop_statement_ml_kem_1024_pairwise_device_binding"`, wire code `5`).
    MlKem1024PairwiseDeviceBinding,
    /// `Q17g` `MLKEM1024-P384` pairwise `ML-DSA-87` device-binding PoP (`"pop_statement_ml_kem_1024_p384_pairwise_device_binding"`, wire code `6`).
    MlKem1024P384PairwiseDeviceBinding,
}

/// Two-arm boundary admission return type for [`PopStatementFormDescriptor`].
pub type PopStatementFormDescriptorAdmissionReturn =
    Result<PopStatementFormDescriptor, EnvelopeFormsError>;

/// Closed bounded form descriptor for [`super::interface_envelope_and_error::EnvelopeProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EnvelopeProductFormDescriptor {
    /// `C12-MP` asset-scoped `Module-LWE` `E81` stream credential envelope (`"envelope_c12_mp_asset_mlwe"`, wire code `1`).
    C12MpAssetMlwe,
    /// `BonehBoyen` `BLS12-381` asset-scoped `ElGamal` credential envelope (`"envelope_boneh_boyen_bls12_381_asset_elgamal"`, wire code `2`).
    BonehBoyenBls12_381AssetElGamal,
    /// `BonehBoyen` `BLS12-381` entitlement-scoped `ElGamal` credential envelope (`"envelope_boneh_boyen_bls12_381_entitlement_elgamal"`, wire code `3`).
    BonehBoyenBls12_381EntitlementElGamal,
    /// `BonehBoyen` `BN254` asset-scoped `ElGamal` credential envelope (`"envelope_boneh_boyen_bn254_asset_elgamal"`, wire code `4`).
    BonehBoyenBn254AssetElGamal,
    /// `BonehBoyen` `BN254` entitlement-scoped `ElGamal` credential envelope (`"envelope_boneh_boyen_bn254_entitlement_elgamal"`, wire code `5`).
    BonehBoyenBn254EntitlementElGamal,
    /// `Alternative D` dual entitlement-scoped credential envelope (`"envelope_alternative_d_dual_entitlement"`, wire code `6`).
    AlternativeDDualEntitlement,
    /// `Q17g` `ML-KEM-1024` pairwise `envelope_secrets`-sync envelope (`"envelope_ml_kem_1024_pairwise_secret_sync"`, wire code `7`).
    MlKem1024PairwiseSecretSync,
    /// `Q17g` `MLKEM1024-P384` pairwise `envelope_secrets`-sync envelope (`"envelope_ml_kem_1024_p384_pairwise_secret_sync"`, wire code `8`).
    MlKem1024P384PairwiseSecretSync,
}

/// Two-arm boundary admission return type for [`EnvelopeProductFormDescriptor`].
pub type EnvelopeProductFormDescriptorAdmissionReturn =
    Result<EnvelopeProductFormDescriptor, EnvelopeFormsError>;

/// Closed bounded form descriptor for [`super::interface_envelope_and_error::WrapCoinsProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WrapCoinsFormDescriptor {
    /// Single-use `C12-MP` asset-scoped `Module-LWE` wrap coins (`"wrap_coins_c12_mp_asset_mlwe"`, wire code `1`).
    C12MpAssetMlwe,
    /// Single-use `BonehBoyen` `BLS12-381` asset-scoped `ElGamal` wrap coins (`"wrap_coins_boneh_boyen_bls12_381_asset_elgamal"`, wire code `2`).
    BonehBoyenBls12_381AssetElGamal,
    /// Single-use `BonehBoyen` `BLS12-381` entitlement-scoped `ElGamal` wrap coins (`"wrap_coins_boneh_boyen_bls12_381_entitlement_elgamal"`, wire code `3`).
    BonehBoyenBls12_381EntitlementElGamal,
    /// Single-use `BonehBoyen` `BN254` asset-scoped `ElGamal` wrap coins (`"wrap_coins_boneh_boyen_bn254_asset_elgamal"`, wire code `4`).
    BonehBoyenBn254AssetElGamal,
    /// Single-use `BonehBoyen` `BN254` entitlement-scoped `ElGamal` wrap coins (`"wrap_coins_boneh_boyen_bn254_entitlement_elgamal"`, wire code `5`).
    BonehBoyenBn254EntitlementElGamal,
    /// Single-use `Alternative D` dual entitlement-scoped wrap coins (`"wrap_coins_alternative_d_dual_entitlement"`, wire code `6`).
    AlternativeDDualEntitlement,
    /// Single-use `Q17g` `ML-KEM-1024` pairwise hedged coin `m` (`"wrap_coins_ml_kem_1024_pairwise_secret_sync"`, wire code `7`).
    MlKem1024PairwiseSecretSync,
    /// Single-use `Q17g` `MLKEM1024-P384` pairwise hedged coin `m` and `P-384` ephemeral scalar (`"wrap_coins_ml_kem_1024_p384_pairwise_secret_sync"`, wire code `8`).
    MlKem1024P384PairwiseSecretSync,
}

/// Two-arm boundary admission return type for [`WrapCoinsFormDescriptor`].
pub type WrapCoinsFormDescriptorAdmissionReturn =
    Result<WrapCoinsFormDescriptor, EnvelopeFormsError>;
