//! Typed views, constructor/receipt parameters, return aliases, and owned boundary product wrappers for wrapped-credential/pairwise-sync envelopes and single-use wrap coins.

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::{SingleUseCommitReceipt, SingleUseWrapper};

use crate::credential_forms::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES, BN254_EIP196_G1_BYTES,
    BN254_EIP197_G2_BYTES, CredentialForm,
};
use crate::deployment_identity::{BYTES64_IDENTIFIER_BYTES, ParameterSetDigest};
use crate::key_commitment::PqKeyCommitment;

use super::interface::{
    AES_256_GCM_NONCE_BYTES, EnvelopeProductFormDescriptor, WrapCoinsFormDescriptor,
};
use super::interface_error::EnvelopeFormsError;

/// Decoded `C12-MP` `Module-LWE` `E81` stream credential envelope view.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MlweCredentialEnvelopeView {
    /// Non-zero [`ParameterSetDigest`] bound into the envelope header.
    pub parameter_set_digest: ParameterSetDigest,
    /// Non-zero `64`-byte digest of the target recipient envelope public key.
    pub recipient_public_key_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `Module-LWE` `E81` KEM ciphertext `ct_kem` (`1_024..=32_768` B).
    pub kem_ciphertext_ct_kem: Vec<u8>,
    /// Non-zero `Module-LWE` `E81` payload stream ciphertext `ct_pay` (`4_096..=131_072` B).
    pub payload_stream_ct_pay: Vec<u8>,
}

/// Decoded `BLS12-381` `ElGamal` wrapped-credential envelope view (`EIP-2537` canonical coordinate padding).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ElGamalBls12_381EnvelopeView {
    /// Admitted `BLS12-381` [`CredentialForm`] (`BonehBoyenBls12_381Asset` or `BonehBoyenBls12_381Entitlement`).
    pub credential_form: CredentialForm,
    /// Non-zero [`ParameterSetDigest`] bound into the envelope header.
    pub parameter_set_digest: ParameterSetDigest,
    /// Non-zero `64`-byte digest of the target recipient envelope public key.
    pub recipient_public_key_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `128`-byte `EIP-2537` `BLS12-381` `G1` ciphertext component `C_1`.
    pub c1_g1: [u8; BLS12_381_EIP2537_G1_BYTES],
    /// Non-zero `128`-byte `EIP-2537` `BLS12-381` `G1` ciphertext component `C_2`.
    pub c2_g1: [u8; BLS12_381_EIP2537_G1_BYTES],
    /// Non-zero `256`-byte `EIP-2537` `BLS12-381` `G2` ciphertext component `D_1`.
    pub d1_g2: [u8; BLS12_381_EIP2537_G2_BYTES],
    /// Non-zero `256`-byte `EIP-2537` `BLS12-381` `G2` ciphertext component `D_2`.
    pub d2_g2: [u8; BLS12_381_EIP2537_G2_BYTES],
}

/// Decoded `BN254` `ElGamal` wrapped-credential envelope view (`EIP-196`/`197` point widths).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ElGamalBn254EnvelopeView {
    /// Admitted `BN254` [`CredentialForm`] (`BonehBoyenBn254Asset` or `BonehBoyenBn254Entitlement`).
    pub credential_form: CredentialForm,
    /// Non-zero [`ParameterSetDigest`] bound into the envelope header.
    pub parameter_set_digest: ParameterSetDigest,
    /// Non-zero `64`-byte digest of the target recipient envelope public key.
    pub recipient_public_key_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `64`-byte `EIP-196` `BN254` `G1` ciphertext component `C_1`.
    pub c1_g1: [u8; BN254_EIP196_G1_BYTES],
    /// Non-zero `64`-byte `EIP-196` `BN254` `G1` ciphertext component `C_2`.
    pub c2_g1: [u8; BN254_EIP196_G1_BYTES],
    /// Non-zero `128`-byte `EIP-197` `BN254` `G2` ciphertext component `D_1`.
    pub d1_g2: [u8; BN254_EIP197_G2_BYTES],
    /// Non-zero `128`-byte `EIP-197` `BN254` `G2` ciphertext component `D_2`.
    pub d2_g2: [u8; BN254_EIP197_G2_BYTES],
}

/// Decoded `Alternative D` dual (`Module-LWE` + `BLS12-381` `ElGamal`) entitlement envelope view (`S32`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AlternativeDEnvelopeView {
    /// Non-zero [`ParameterSetDigest`] bound into the envelope header.
    pub parameter_set_digest: ParameterSetDigest,
    /// Non-zero `64`-byte digest of the target dual recipient envelope public key.
    pub recipient_public_key_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `Module-LWE` `E81` KEM ciphertext `ct_kem` (`1_024..=32_768` B).
    pub kem_ciphertext_ct_kem: Vec<u8>,
    /// Non-zero `Module-LWE` `E81` payload stream ciphertext `ct_pay` (`4_096..=131_072` B).
    pub payload_stream_ct_pay: Vec<u8>,
    /// Non-zero `128`-byte `EIP-2537` `BLS12-381` `G1` ciphertext component `C_1`.
    pub c1_g1: [u8; BLS12_381_EIP2537_G1_BYTES],
    /// Non-zero `128`-byte `EIP-2537` `BLS12-381` `G1` ciphertext component `C_2`.
    pub c2_g1: [u8; BLS12_381_EIP2537_G1_BYTES],
    /// Non-zero `256`-byte `EIP-2537` `BLS12-381` `G2` ciphertext component `D_1`.
    pub d1_g2: [u8; BLS12_381_EIP2537_G2_BYTES],
    /// Non-zero `256`-byte `EIP-2537` `BLS12-381` `G2` ciphertext component `D_2`.
    pub d2_g2: [u8; BLS12_381_EIP2537_G2_BYTES],
}

/// Decoded `Q17g` pure `ML-KEM-1024` pairwise `envelope_secrets`-sync envelope view (`IW-05`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MlKem1024PairwiseEnvelopeView {
    /// Initial `ML-DSA-87` root device post-quantum anchor commitment (`!= reader_pq_key_commitment`).
    pub root_pq_key_commitment: PqKeyCommitment,
    /// Initial `ML-DSA-87` reader device post-quantum anchor commitment (`!= root_pq_key_commitment`).
    pub reader_pq_key_commitment: PqKeyCommitment,
    /// Non-zero `64`-byte pairwise pairing transcript digest.
    pub transcript_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `1,568`-byte `FIPS 203` `ML-KEM-1024` KEM ciphertext `ct`.
    pub mlkem_ciphertext_ct: Vec<u8>,
    /// Non-zero `12`-byte `AES-256-GCM` nonce.
    pub aes_gcm_nonce: [u8; AES_256_GCM_NONCE_BYTES],
    /// Non-zero `AES-256-GCM`-wrapped `envelope_secrets` ciphertext plus tag (`32..=262_144` B).
    pub wrapped_envelope_secrets_ciphertext: Vec<u8>,
}

/// Decoded `Q17g` hybrid `MLKEM1024-P384` pairwise `envelope_secrets`-sync envelope view (`IW-05`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MlKem1024P384PairwiseEnvelopeView {
    /// Initial `ML-DSA-87` root device post-quantum anchor commitment (`!= reader_pq_key_commitment`).
    pub root_pq_key_commitment: PqKeyCommitment,
    /// Initial `ML-DSA-87` reader device post-quantum anchor commitment (`!= root_pq_key_commitment`).
    pub reader_pq_key_commitment: PqKeyCommitment,
    /// Non-zero `64`-byte pairwise pairing transcript digest.
    pub transcript_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `1,568`-byte `FIPS 203` `ML-KEM-1024` KEM ciphertext `ct`.
    pub mlkem_ciphertext_ct: Vec<u8>,
    /// Canonical `97`-byte uncompressed `SEC1` (`0x04` tag plus non-zero `X` and `Y`) `P-384` ephemeral public key.
    pub p384_ephemeral_public_key_sec1: Vec<u8>,
    /// Non-zero `12`-byte `AES-256-GCM` nonce.
    pub aes_gcm_nonce: [u8; AES_256_GCM_NONCE_BYTES],
    /// Non-zero `AES-256-GCM`-wrapped `envelope_secrets` ciphertext plus tag (`32..=262_144` B).
    pub wrapped_envelope_secrets_ciphertext: Vec<u8>,
}

/// Closed decoded typed view for [`EnvelopeProduct`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum EnvelopeView {
    /// `C12-MP` Category 5 asset-scoped `Module-LWE` envelope ([`EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe`]).
    C12MpCat5AssetMlwe(MlweCredentialEnvelopeView),
    /// `C12-MP` Category 3 asset-scoped `Module-LWE` envelope ([`EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe`]).
    C12MpCat3AssetMlwe(MlweCredentialEnvelopeView),
    /// `BonehBoyen` `BLS12-381` asset-scoped `ElGamal` envelope ([`EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal`]).
    BonehBoyenBls12_381AssetElGamal(ElGamalBls12_381EnvelopeView),
    /// `BonehBoyen` `BLS12-381` entitlement-scoped `ElGamal` envelope ([`EnvelopeProductFormDescriptor::BonehBoyenBls12_381EntitlementElGamal`]).
    BonehBoyenBls12_381EntitlementElGamal(ElGamalBls12_381EnvelopeView),
    /// `BonehBoyen` `BN254` asset-scoped `ElGamal` envelope ([`EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal`]).
    BonehBoyenBn254AssetElGamal(ElGamalBn254EnvelopeView),
    /// `BonehBoyen` `BN254` entitlement-scoped `ElGamal` envelope ([`EnvelopeProductFormDescriptor::BonehBoyenBn254EntitlementElGamal`]).
    BonehBoyenBn254EntitlementElGamal(ElGamalBn254EnvelopeView),
    /// `Alternative D` dual entitlement-scoped envelope ([`EnvelopeProductFormDescriptor::AlternativeDDualEntitlement`]).
    AlternativeDDualEntitlement(AlternativeDEnvelopeView),
    /// `Q17g` `ML-KEM-1024` pairwise `envelope_secrets`-sync envelope ([`EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync`]).
    MlKem1024PairwiseSecretSync(MlKem1024PairwiseEnvelopeView),
    /// `Q17g` `MLKEM1024-P384` pairwise `envelope_secrets`-sync envelope ([`EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync`]).
    MlKem1024P384PairwiseSecretSync(MlKem1024P384PairwiseEnvelopeView),
}

/// Form-encoder input parameters for [`EnvelopeProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EnvelopeProductConstructorParams {
    /// Expected closed [`EnvelopeProductFormDescriptor`].
    pub form_descriptor: EnvelopeProductFormDescriptor,
    /// Typed envelope view matching `form_descriptor`.
    pub view: EnvelopeView,
}

/// Receipt-decoder conformance parameters for [`EnvelopeProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EnvelopeProductReceiptParams {
    /// Accepted [`EnvelopeProductFormDescriptor`] checked before wire decoding.
    pub accepted_form: EnvelopeProductFormDescriptor,
}

/// Two-arm form-encoder return type for [`EnvelopeProduct::try_new`].
pub type EnvelopeProductTryNewReturn = Result<EnvelopeProduct, EnvelopeFormsError>;
/// Two-arm receipt-decoder return type for [`EnvelopeProduct::decode_receipt`].
pub type EnvelopeProductDecodeReceiptReturn = Result<EnvelopeView, EnvelopeFormsError>;

/// Owned wrapped-credential or `Q17g` pairwise `envelope_secrets`-sync envelope boundary product.
///
/// # Examples
///
/// ```
/// // Covers: CR-04@v2, XA-01@v2, BRANCH-ENVELOPE-ENCODE-VALID@v2, BRANCH-ENVELOPE-DECODE-VALID@v2
/// // Contract: EnvelopeProduct::try_new encodes canonical BN254 ElGamal wrapped-credential material with V1 framing and round-trips via decode_receipt.
/// // Arrange: ParameterSetDigest and non-zero BN254 G1/G2 ciphertext points under BonehBoyenBn254AssetElGamal.
/// // Act: encode EnvelopeProduct via try_new and decode via decode_receipt.
/// // Assert: decoded EnvelopeView equals the arranged BonehBoyenBn254AssetElGamal view.
/// use protocol_products::credential_forms::{
///     BN254_EIP196_G1_BYTES, BN254_EIP197_G2_BYTES, CredentialForm,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, ParameterSetDigest, ParameterSetDigestConstructorParams,
///     ParameterSetDigestFormDescriptor, ParameterSetDigestView,
/// };
/// use protocol_products::envelope_and_pop_forms::{
///     ElGamalBn254EnvelopeView, EnvelopeProduct, EnvelopeProductConstructorParams,
///     EnvelopeProductFormDescriptor, EnvelopeProductReceiptParams, EnvelopeView,
/// };
///
/// // Arrange
/// let digest = ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
///     form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
///     view: ParameterSetDigestView { bytes: [0x33_u8; BYTES64_IDENTIFIER_BYTES] },
/// })?;
/// let expected_view = EnvelopeView::BonehBoyenBn254AssetElGamal(ElGamalBn254EnvelopeView {
///     credential_form: CredentialForm::BonehBoyenBn254Asset,
///     parameter_set_digest: digest,
///     recipient_public_key_digest: [0x44_u8; BYTES64_IDENTIFIER_BYTES],
///     c1_g1: [0x51_u8; BN254_EIP196_G1_BYTES],
///     c2_g1: [0x52_u8; BN254_EIP196_G1_BYTES],
///     d1_g2: [0x61_u8; BN254_EIP197_G2_BYTES],
///     d2_g2: [0x62_u8; BN254_EIP197_G2_BYTES],
/// });
///
/// // Act
/// let envelope = EnvelopeProduct::try_new(EnvelopeProductConstructorParams {
///     form_descriptor: EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal,
///     view: expected_view.clone(),
/// })?;
/// let decoded = envelope.decode_receipt(EnvelopeProductReceiptParams {
///     accepted_form: EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal,
/// })?;
///
/// // Assert
/// assert_eq!(decoded, expected_view);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EnvelopeProduct {
    pub(super) form_descriptor: EnvelopeProductFormDescriptor,
    pub(super) encoding: Vec<u8>,
}

/// Decoded single-use `Module-LWE` wrap-coins view (`ProtocolWitness`, `MemoryOnly`).
#[derive(Clone, Debug)]
pub struct MlweWrapCoinsView {
    /// Non-zero [`ParameterSetDigest`] bound into the wrap-coins header.
    pub parameter_set_digest: ParameterSetDigest,
    /// Secret `Module-LWE` wrap randomness held in [`SecretWrapper`] (`256..=65_536` B).
    pub lattice_wrap_coins: SecretWrapper,
}

/// Decoded single-use `ElGamal` wrap-coins view enforcing constant-time `coin_rho != coin_sigma` (`ProtocolWitness`, `MemoryOnly`).
#[derive(Clone, Debug)]
pub struct ElGamalWrapCoinsView {
    /// Admitted `BonehBoyen` [`CredentialForm`] bound into the wrap-coins header.
    pub credential_form: CredentialForm,
    /// Non-zero [`ParameterSetDigest`] bound into the wrap-coins header.
    pub parameter_set_digest: ParameterSetDigest,
    /// Secret `32`-byte `G1` `ElGamal` encryption scalar `rho` held in [`SecretWrapper`].
    pub coin_rho: SecretWrapper,
    /// Distinct secret `32`-byte `G2` `ElGamal` encryption scalar `sigma` held in [`SecretWrapper`] (`coin_rho != coin_sigma`).
    pub coin_sigma: SecretWrapper,
}

/// Decoded single-use `Alternative D` dual wrap-coins view (`ProtocolWitness`, `MemoryOnly`).
#[derive(Clone, Debug)]
pub struct AlternativeDWrapCoinsView {
    /// Non-zero [`ParameterSetDigest`] bound into the wrap-coins header.
    pub parameter_set_digest: ParameterSetDigest,
    /// Secret `Module-LWE` wrap randomness held in [`SecretWrapper`] (`256..=65_536` B).
    pub lattice_wrap_coins: SecretWrapper,
    /// Secret `32`-byte `G1` `ElGamal` encryption scalar `rho` held in [`SecretWrapper`].
    pub coin_rho: SecretWrapper,
    /// Distinct secret `32`-byte `G2` `ElGamal` encryption scalar `sigma` held in [`SecretWrapper`] (`coin_rho != coin_sigma`).
    pub coin_sigma: SecretWrapper,
}

/// Decoded single-use `Q17g` pure `ML-KEM-1024` pairwise hedged-coin view (`EphemeralPairingSecret`, `MemoryOnly` per `IW-05`).
#[derive(Clone, Debug)]
pub struct MlKem1024PairwiseWrapCoinsView {
    /// Non-zero `64`-byte pairwise pairing transcript digest.
    pub transcript_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Secret `32`-byte `FIPS 203` `ML-KEM-1024` hedged coin `m` held in [`SecretWrapper`].
    pub hedged_mlkem_coin_m: SecretWrapper,
}

/// Decoded single-use `Q17g` hybrid `MLKEM1024-P384` pairwise hedged-coin view (`EphemeralPairingSecret`, `MemoryOnly` per `IW-05`).
#[derive(Clone, Debug)]
pub struct MlKem1024P384PairwiseWrapCoinsView {
    /// Non-zero `64`-byte pairwise pairing transcript digest.
    pub transcript_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Secret `32`-byte `FIPS 203` `ML-KEM-1024` hedged coin `m` held in [`SecretWrapper`].
    pub hedged_mlkem_coin_m: SecretWrapper,
    /// Secret `48`-byte `P-384` ephemeral scalar held in [`SecretWrapper`].
    pub p384_ephemeral_scalar: SecretWrapper,
}

/// Closed decoded typed view for [`WrapCoinsProduct`].
#[derive(Clone, Debug)]
pub enum WrapCoinsView {
    /// `C12-MP` Category 5 asset-scoped `Module-LWE` wrap coins ([`WrapCoinsFormDescriptor::C12MpCat5AssetMlwe`]).
    C12MpCat5AssetMlwe(MlweWrapCoinsView),
    /// `C12-MP` Category 3 asset-scoped `Module-LWE` wrap coins ([`WrapCoinsFormDescriptor::C12MpCat3AssetMlwe`]).
    C12MpCat3AssetMlwe(MlweWrapCoinsView),
    /// `BonehBoyen` `BLS12-381` asset-scoped `ElGamal` wrap coins ([`WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal`]).
    BonehBoyenBls12_381AssetElGamal(ElGamalWrapCoinsView),
    /// `BonehBoyen` `BLS12-381` entitlement-scoped `ElGamal` wrap coins ([`WrapCoinsFormDescriptor::BonehBoyenBls12_381EntitlementElGamal`]).
    BonehBoyenBls12_381EntitlementElGamal(ElGamalWrapCoinsView),
    /// `BonehBoyen` `BN254` asset-scoped `ElGamal` wrap coins ([`WrapCoinsFormDescriptor::BonehBoyenBn254AssetElGamal`]).
    BonehBoyenBn254AssetElGamal(ElGamalWrapCoinsView),
    /// `BonehBoyen` `BN254` entitlement-scoped `ElGamal` wrap coins ([`WrapCoinsFormDescriptor::BonehBoyenBn254EntitlementElGamal`]).
    BonehBoyenBn254EntitlementElGamal(ElGamalWrapCoinsView),
    /// `Alternative D` dual entitlement-scoped wrap coins ([`WrapCoinsFormDescriptor::AlternativeDDualEntitlement`]).
    AlternativeDDualEntitlement(AlternativeDWrapCoinsView),
    /// `Q17g` `ML-KEM-1024` pairwise hedged coin `m` ([`WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync`]).
    MlKem1024PairwiseSecretSync(MlKem1024PairwiseWrapCoinsView),
    /// `Q17g` `MLKEM1024-P384` pairwise hedged coin `m` and `P-384` scalar ([`WrapCoinsFormDescriptor::MlKem1024P384PairwiseSecretSync`]).
    MlKem1024P384PairwiseSecretSync(MlKem1024P384PairwiseWrapCoinsView),
}

/// Form-encoder input parameters for [`WrapCoinsProduct::try_new`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct WrapCoinsProductConstructorParams {
    /// Expected closed [`WrapCoinsFormDescriptor`].
    pub form_descriptor: WrapCoinsFormDescriptor,
    /// Secret-wrapped wrap-coins view matching `form_descriptor`.
    pub view: WrapCoinsView,
}

/// Receipt-decoder conformance parameters for [`WrapCoinsProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WrapCoinsProductReceiptParams {
    /// Accepted [`WrapCoinsFormDescriptor`] checked before non-consuming wrapper inspection and wire decoding.
    pub accepted_form: WrapCoinsFormDescriptor,
}

/// Two-arm form-encoder return type for [`WrapCoinsProduct::try_new`].
pub type WrapCoinsProductTryNewReturn = Result<WrapCoinsProduct, EnvelopeFormsError>;
/// Two-arm receipt-decoder return type for [`WrapCoinsProduct::decode_receipt`].
pub type WrapCoinsProductDecodeReceiptReturn = Result<WrapCoinsView, EnvelopeFormsError>;
/// Two-arm scope-gating grant-admission return type for [`WrapCoinsProduct::admit_holder_assisted_grant`].
pub type WrapCoinsGrantAdmissionReturn = Result<WrapCoinsFormDescriptor, EnvelopeFormsError>;
/// Two-arm consuming commit return type for [`WrapCoinsProduct::commit`].
pub type WrapCoinsCommitReturn = Result<SingleUseCommitReceipt, WrapCoinsCommitError>;

/// Move-only `!Clone` single-use memory-only wrap-coins boundary product (`ProtocolWitness` on recipient delivery forms; `Unscoped` `EphemeralPairingSecret` on `Q17g` pairwise forms per `IW-05@v2`).
///
/// # Examples
///
/// ```
/// // Covers: CR-04@v2, IW-05@v2, BRANCH-WRAP-COINS-ENCODE-VALID@v2, BRANCH-WRAP-COINS-EXPOSE-FOR-CUSTODY-REFUSED-MEMORY-ONLY, BRANCH-WRAP-COINS-GRANT-REFUSED-NON-ASSET-SCOPE, BRANCH-WRAP-COINS-COMMIT-SUCCESS
/// // Contract: Q17g pairwise WrapCoinsProduct refuses persistent custody and holder-assisted grant admission without consuming self, and commits once under OutputEmission.
/// // Arrange: MlKem1024PairwiseWrapCoinsView with non-zero 64-byte transcript digest and 32-byte EphemeralPairingSecret hedged coin m.
/// // Act: evaluate expose_for_custody and admit_holder_assisted_grant by shared reference, then consume via commit(OutputEmission).
/// // Assert: expose_for_custody fails with MemoryOnlySecretPersistenceRefused, admit_holder_assisted_grant fails with HolderAssistedGrantRefusedForScope(Unscoped), and commit returns OutputEmission receipt.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretMaterialKind, SecretWrapper, SecretWrapperConstructorParams,
///     SecretWrapperError,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseCommitMode, SingleUseCommitParams, SingleUseScope, SingleUseWrapperError,
/// };
/// use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
/// use protocol_products::envelope_and_pop_forms::{
///     EnvelopeFormsError, FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES,
///     MlKem1024PairwiseWrapCoinsView, WrapCoinsFormDescriptor, WrapCoinsProduct,
///     WrapCoinsProductConstructorParams, WrapCoinsView,
/// };
///
/// // Arrange
/// let coin_m = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::EphemeralPairingSecret {
///         declared_byte_length: FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES,
///     },
///     secret_bytes: vec![0xB7_u8; FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES],
/// })?;
/// let coins = WrapCoinsProduct::try_new(WrapCoinsProductConstructorParams {
///     form_descriptor: WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
///     view: WrapCoinsView::MlKem1024PairwiseSecretSync(MlKem1024PairwiseWrapCoinsView {
///         transcript_digest: [0x89_u8; BYTES64_IDENTIFIER_BYTES],
///         hedged_mlkem_coin_m: coin_m,
///     }),
/// })?;
///
/// // Act
/// let custody_refusal = coins.expose_for_custody().map(<[u8]>::to_vec);
/// let grant_refusal = coins.admit_holder_assisted_grant();
/// let receipt = coins.commit(SingleUseCommitParams {
///     mode: SingleUseCommitMode::OutputEmission,
/// })?;
///
/// // Assert
/// assert_eq!(
///     custody_refusal,
///     Err(EnvelopeFormsError::SingleUseWrapper(
///         SingleUseWrapperError::SecretWrapper(
///             SecretWrapperError::MemoryOnlySecretPersistenceRefused {
///                 material_kind: SecretMaterialKind::EphemeralPairingSecret,
///             }
///         )
///     ))
/// );
/// assert_eq!(
///     grant_refusal,
///     Err(EnvelopeFormsError::SingleUseWrapper(
///         SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
///             scope: SingleUseScope::Unscoped,
///         }
///     ))
/// );
/// assert_eq!(receipt.commit_mode, SingleUseCommitMode::OutputEmission);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct WrapCoinsProduct {
    pub(super) form_descriptor: WrapCoinsFormDescriptor,
    pub(super) encoding: SingleUseWrapper,
}

/// Move-only pre-effect commit refusal pairing a secret-free [`EnvelopeFormsError`] reason with the intact unconsumed [`WrapCoinsProduct`].
pub struct WrapCoinsCommitError {
    pub(super) reason: EnvelopeFormsError,
    pub(super) unconsumed: Box<WrapCoinsProduct>,
}
