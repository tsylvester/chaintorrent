//! Fixed 3-arity method `Params`, `Payload`, and two-arm `*Return` types and generic [`IElGamalEnvelopeCapability`] trait for [`super`].

use protocol_products::credential_forms::CredentialForm;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProduct, EnvelopePublicKeyProduct, EnvelopeSecretKeyProduct,
    PopStatementProduct, WrapCoinsProduct,
};

use super::interface::{
    BYTES64_DIGEST_LENGTH, ElGamalCredentialSource, ElGamalEnvelopeSuiteDeclaration,
    ElGamalPopContext, SecretScalarMaterialInput,
};
use super::interface_error::ElGamalEnvelopeError;
use super::interface_material::{
    ElGamalCiphertextMaterial, ElGamalClassicalUnwrapOutput, ElGamalClassicalWrapOutput,
    ElGamalCredentialMaterial, ElGamalDerivedKeypair, ElGamalPublicKeyMaterial,
    ElGamalSecretKeyMaterial, ElGamalWrapCoinsMaterial, ElGamalWrappedMaterialOutput,
    SchnorrPopProofMaterial, SchnorrPopVerifiedOutput,
};

/// Fieldless control parameters for [`IElGamalEnvelopeCapability::suite_declaration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SuiteDeclarationParams;

/// Fieldless runtime payload for [`IElGamalEnvelopeCapability::suite_declaration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SuiteDeclarationPayload;

/// Control parameters for [`IElGamalEnvelopeCapability::derive_recipient_keypair`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DeriveRecipientKeypairParams {
    /// Target pairing recipient envelope algebra (`ElGamalBls12_381`, `ElGamalBn254`, or `DualModuleLweBls12_381`).
    pub envelope_algebra: EnvelopeAlgebraIdentifier,
}

/// Non-consuming secret-seed runtime payload for [`IElGamalEnvelopeCapability::derive_recipient_keypair`].
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct DeriveRecipientKeypairPayload<'a> {
    /// Borrowed `32`-byte canonical or `64`-byte wide secret seed for `G1` recipient scalar `x`.
    pub scalar_x_seed: SecretScalarMaterialInput<'a>,
    /// Borrowed `32`-byte canonical or `64`-byte wide secret seed for `G2` recipient scalar `y` (`x != y`).
    pub scalar_y_seed: SecretScalarMaterialInput<'a>,
}

/// Named two-arm outcome of [`IElGamalEnvelopeCapability::derive_recipient_keypair`].
pub type DeriveRecipientKeypairReturn<S, G1, G2> =
    Result<ElGamalDerivedKeypair<S, G1, G2>, ElGamalEnvelopeError>;

/// Control parameters for [`IElGamalEnvelopeCapability::decode_public_key_product`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodePublicKeyProductParams {
    /// Expected pairing envelope algebra (`ElGamalBls12_381`, `ElGamalBn254`, or `DualModuleLweBls12_381`).
    pub expected_algebra: EnvelopeAlgebraIdentifier,
}

/// Borrowed boundary-product runtime payload for [`IElGamalEnvelopeCapability::decode_public_key_product`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodePublicKeyProductPayload<'a> {
    /// Borrowed [`EnvelopePublicKeyProduct`] decoded via non-consuming `decode_receipt`.
    pub public_key_product: &'a EnvelopePublicKeyProduct,
}

/// Named two-arm outcome of [`IElGamalEnvelopeCapability::decode_public_key_product`].
pub type DecodePublicKeyProductReturn<G1, G2> =
    Result<ElGamalPublicKeyMaterial<G1, G2>, ElGamalEnvelopeError>;

/// Control parameters for [`IElGamalEnvelopeCapability::decode_secret_key_product`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeSecretKeyProductParams {
    /// Expected pairing envelope algebra (`ElGamalBls12_381`, `ElGamalBn254`, or `DualModuleLweBls12_381`).
    pub expected_algebra: EnvelopeAlgebraIdentifier,
}

/// Borrowed boundary-product runtime payload for [`IElGamalEnvelopeCapability::decode_secret_key_product`].
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct DecodeSecretKeyProductPayload<'a, G1, G2> {
    /// Borrowed [`EnvelopeSecretKeyProduct`] decoded via non-consuming `decode_receipt`.
    pub secret_key_product: &'a EnvelopeSecretKeyProduct,
    /// Optional validated recipient public key against which `(g1^x == pk1, g2^y == pk2)` is enforced.
    pub expected_public_key: Option<&'a ElGamalPublicKeyMaterial<G1, G2>>,
}

/// Named two-arm outcome of [`IElGamalEnvelopeCapability::decode_secret_key_product`].
pub type DecodeSecretKeyProductReturn<S> =
    Result<ElGamalSecretKeyMaterial<S>, ElGamalEnvelopeError>;

/// Control parameters for [`IElGamalEnvelopeCapability::decode_pop_proof_product`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodePopProofProductParams {
    /// Expected pairing envelope algebra (`ElGamalBls12_381`, `ElGamalBn254`, or `DualModuleLweBls12_381`).
    pub expected_algebra: EnvelopeAlgebraIdentifier,
}

/// Borrowed boundary-product runtime payload for [`IElGamalEnvelopeCapability::decode_pop_proof_product`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodePopProofProductPayload<'a> {
    /// Borrowed [`PopStatementProduct`] decoded via non-consuming `decode_receipt`.
    pub pop_statement_product: &'a PopStatementProduct,
}

/// Named two-arm outcome of [`IElGamalEnvelopeCapability::decode_pop_proof_product`].
pub type DecodePopProofProductReturn<G1, G2, S> =
    Result<SchnorrPopProofMaterial<G1, G2, S>, ElGamalEnvelopeError>;

/// Control parameters for [`IElGamalEnvelopeCapability::prove_schnorr_pop`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProveSchnorrPopParams {
    /// Target pairing envelope algebra (`ElGamalBls12_381`, `ElGamalBn254`, or `DualModuleLweBls12_381`).
    pub envelope_algebra: EnvelopeAlgebraIdentifier,
}

/// Borrowed keypair, registration context, and non-consuming nonce-seed runtime payload for [`IElGamalEnvelopeCapability::prove_schnorr_pop`].
#[derive(Clone, Copy, Debug)]
pub struct ProveSchnorrPopPayload<'a, S: zeroize::Zeroize, G1, G2> {
    /// Borrowed validated recipient public key `(pk1, pk2)`.
    pub public_key: &'a ElGamalPublicKeyMaterial<G1, G2>,
    /// Borrowed validated recipient secret key `(x, y)`.
    pub secret_key: &'a ElGamalSecretKeyMaterial<S>,
    /// Borrowed validated Schnorr PoP registration context.
    pub pop_context: &'a ElGamalPopContext,
    /// Borrowed `32`-byte canonical or `64`-byte wide secret seed for `G1` Schnorr nonce `k1`.
    pub nonce_k1_seed: SecretScalarMaterialInput<'a>,
    /// Borrowed `32`-byte canonical or `64`-byte wide secret seed for `G2` Schnorr nonce `k2` (`k1 != k2`).
    pub nonce_k2_seed: SecretScalarMaterialInput<'a>,
}

/// Named two-arm outcome of [`IElGamalEnvelopeCapability::prove_schnorr_pop`].
pub type ProveSchnorrPopReturn<G1, G2, S> =
    Result<SchnorrPopProofMaterial<G1, G2, S>, ElGamalEnvelopeError>;

/// Control parameters for [`IElGamalEnvelopeCapability::verify_schnorr_pop`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifySchnorrPopParams {
    /// Target pairing envelope algebra (`ElGamalBls12_381`, `ElGamalBn254`, or `DualModuleLweBls12_381`).
    pub envelope_algebra: EnvelopeAlgebraIdentifier,
}

/// Borrowed public key, registration context, and proof material runtime payload for [`IElGamalEnvelopeCapability::verify_schnorr_pop`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifySchnorrPopPayload<'a, G1, G2, S> {
    /// Borrowed validated recipient public key `(pk1, pk2)`.
    pub public_key: &'a ElGamalPublicKeyMaterial<G1, G2>,
    /// Borrowed validated Schnorr PoP registration context.
    pub pop_context: &'a ElGamalPopContext,
    /// Borrowed candidate dual-group Schnorr PoP material `(R1, s1, R2, s2)`.
    pub pop_proof: &'a SchnorrPopProofMaterial<G1, G2, S>,
}

/// Named two-arm outcome of [`IElGamalEnvelopeCapability::verify_schnorr_pop`].
pub type VerifySchnorrPopReturn = Result<SchnorrPopVerifiedOutput, ElGamalEnvelopeError>;

/// Control parameters for [`IElGamalEnvelopeCapability::verify_pop_products`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifyPopProductsParams {
    /// Expected pairing envelope algebra (`ElGamalBls12_381`, `ElGamalBn254`, or `DualModuleLweBls12_381`).
    pub expected_algebra: EnvelopeAlgebraIdentifier,
}

/// Borrowed public-key product, PoP statement product, and registration context runtime payload for [`IElGamalEnvelopeCapability::verify_pop_products`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifyPopProductsPayload<'a> {
    /// Borrowed [`EnvelopePublicKeyProduct`] under registration verification.
    pub public_key_product: &'a EnvelopePublicKeyProduct,
    /// Borrowed [`PopStatementProduct`] under registration verification.
    pub pop_statement_product: &'a PopStatementProduct,
    /// Borrowed validated Schnorr PoP registration context.
    pub pop_context: &'a ElGamalPopContext,
}

/// Named two-arm outcome of [`IElGamalEnvelopeCapability::verify_pop_products`].
pub type VerifyPopProductsReturn = Result<SchnorrPopVerifiedOutput, ElGamalEnvelopeError>;

/// Control parameters for [`IElGamalEnvelopeCapability::decode_credential_material`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeCredentialMaterialParams {
    /// Target pairing envelope algebra (`ElGamalBls12_381`, `ElGamalBn254`, or `DualModuleLweBls12_381`).
    pub envelope_algebra: EnvelopeAlgebraIdentifier,
    /// Expected pairing credential form compatible with `envelope_algebra`.
    pub expected_credential_form: CredentialForm,
}

/// Non-consuming credential borrow runtime payload for [`IElGamalEnvelopeCapability::decode_credential_material`].
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct DecodeCredentialMaterialPayload<'a> {
    /// Borrowed multi-use or single-use credential product inspected without consuming single-use custody.
    pub credential_source: ElGamalCredentialSource<'a>,
}

/// Named two-arm outcome of [`IElGamalEnvelopeCapability::decode_credential_material`].
pub type DecodeCredentialMaterialReturn<G1, G2> =
    Result<ElGamalCredentialMaterial<G1, G2>, ElGamalEnvelopeError>;

/// Control parameters for [`IElGamalEnvelopeCapability::decode_wrap_coins_product`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeWrapCoinsProductParams {
    /// Target pairing envelope algebra (`ElGamalBls12_381`, `ElGamalBn254`, or `DualModuleLweBls12_381`).
    pub envelope_algebra: EnvelopeAlgebraIdentifier,
    /// Expected pairing credential form compatible with `envelope_algebra`.
    pub expected_credential_form: CredentialForm,
}

/// Non-consuming wrap-coins product borrow runtime payload for [`IElGamalEnvelopeCapability::decode_wrap_coins_product`].
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct DecodeWrapCoinsProductPayload<'a> {
    /// Borrowed move-only [`WrapCoinsProduct`] inspected via `decode_receipt` without consumption.
    pub wrap_coins_product: &'a WrapCoinsProduct,
}

/// Named two-arm outcome of [`IElGamalEnvelopeCapability::decode_wrap_coins_product`].
pub type DecodeWrapCoinsProductReturn<S> =
    Result<ElGamalWrapCoinsMaterial<S>, ElGamalEnvelopeError>;

/// Control parameters for [`IElGamalEnvelopeCapability::decode_envelope_product`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeEnvelopeProductParams {
    /// Target pairing envelope algebra (`ElGamalBls12_381`, `ElGamalBn254`, or `DualModuleLweBls12_381`).
    pub envelope_algebra: EnvelopeAlgebraIdentifier,
    /// Expected pairing credential form compatible with `envelope_algebra`.
    pub expected_credential_form: CredentialForm,
}

/// Borrowed envelope product runtime payload for [`IElGamalEnvelopeCapability::decode_envelope_product`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeEnvelopeProductPayload<'a> {
    /// Borrowed [`EnvelopeProduct`] decoded via non-consuming `decode_receipt`.
    pub envelope_product: &'a EnvelopeProduct,
}

/// Named two-arm outcome of [`IElGamalEnvelopeCapability::decode_envelope_product`].
pub type DecodeEnvelopeProductReturn<G1, G2> =
    Result<ElGamalCiphertextMaterial<G1, G2>, ElGamalEnvelopeError>;

/// Control parameters for [`IElGamalEnvelopeCapability::wrap_credential_material`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WrapCredentialMaterialParams {
    /// Target pairing envelope algebra (`ElGamalBls12_381`, `ElGamalBn254`, or `DualModuleLweBls12_381`).
    pub envelope_algebra: EnvelopeAlgebraIdentifier,
    /// Target pairing credential form compatible with `envelope_algebra`.
    pub credential_form: CredentialForm,
}

/// Borrowed public key, credential material, and non-consuming coin-seed runtime payload for [`IElGamalEnvelopeCapability::wrap_credential_material`].
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct WrapCredentialMaterialPayload<'a, G1, G2> {
    /// Borrowed validated non-identity recipient public key `(pk1, pk2)`.
    pub recipient_public_key: &'a ElGamalPublicKeyMaterial<G1, G2>,
    /// Borrowed validated non-identity credential group-element pair `(A, B)`.
    pub credential: &'a ElGamalCredentialMaterial<G1, G2>,
    /// Borrowed `32`-byte canonical or `64`-byte wide secret seed for `G1` ElGamal coin `rho`.
    pub coin_rho_seed: SecretScalarMaterialInput<'a>,
    /// Borrowed `32`-byte canonical or `64`-byte wide secret seed for `G2` ElGamal coin `sigma` (`rho != sigma`).
    pub coin_sigma_seed: SecretScalarMaterialInput<'a>,
}

/// Named two-arm outcome of [`IElGamalEnvelopeCapability::wrap_credential_material`].
pub type WrapCredentialMaterialReturn<S, G1, G2> =
    Result<ElGamalWrappedMaterialOutput<S, G1, G2>, ElGamalEnvelopeError>;

/// Control parameters for [`IElGamalEnvelopeCapability::wrap_classical_credential`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WrapClassicalCredentialParams {
    /// Target classical pairing envelope algebra (`ElGamalBls12_381` or `ElGamalBn254`; refuses `DualModuleLweBls12_381`).
    pub envelope_algebra: EnvelopeAlgebraIdentifier,
    /// Target classical `BonehBoyen*` credential form compatible with `envelope_algebra`.
    pub credential_form: CredentialForm,
}

/// Borrowed boundary products, digests, and non-consuming coin-seed runtime payload for [`IElGamalEnvelopeCapability::wrap_classical_credential`].
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct WrapClassicalCredentialPayload<'a> {
    /// Borrowed recipient [`EnvelopePublicKeyProduct`].
    pub recipient_public_key_product: &'a EnvelopePublicKeyProduct,
    /// Borrowed multi-use or single-use credential product left unconsumed across wrapping.
    pub credential_source: ElGamalCredentialSource<'a>,
    /// Non-zero `64`-byte digest of the target recipient envelope public key.
    pub recipient_public_key_digest: [u8; BYTES64_DIGEST_LENGTH],
    /// Non-zero `64`-byte delivery transcript digest validated ahead of product emission.
    pub transcript_digest: [u8; BYTES64_DIGEST_LENGTH],
    /// Borrowed `32`-byte canonical or `64`-byte wide secret seed for `G1` ElGamal coin `rho`.
    pub coin_rho_seed: SecretScalarMaterialInput<'a>,
    /// Borrowed `32`-byte canonical or `64`-byte wide secret seed for `G2` ElGamal coin `sigma` (`rho != sigma`).
    pub coin_sigma_seed: SecretScalarMaterialInput<'a>,
}

/// Named two-arm outcome of [`IElGamalEnvelopeCapability::wrap_classical_credential`].
pub type WrapClassicalCredentialReturn<S, G1, G2> =
    Result<ElGamalClassicalWrapOutput<S, G1, G2>, ElGamalEnvelopeError>;

/// Control parameters for [`IElGamalEnvelopeCapability::unwrap_envelope_material`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct UnwrapEnvelopeMaterialParams {
    /// Target pairing envelope algebra (`ElGamalBls12_381`, `ElGamalBn254`, or `DualModuleLweBls12_381`).
    pub envelope_algebra: EnvelopeAlgebraIdentifier,
    /// Target pairing credential form compatible with `envelope_algebra`.
    pub credential_form: CredentialForm,
}

/// Borrowed recipient secret key and ciphertext material runtime payload for [`IElGamalEnvelopeCapability::unwrap_envelope_material`].
#[derive(Clone, Copy, Debug)]
pub struct UnwrapEnvelopeMaterialPayload<'a, S: zeroize::Zeroize, G1, G2> {
    /// Borrowed validated recipient secret key `(x, y)`.
    pub recipient_secret_key: &'a ElGamalSecretKeyMaterial<S>,
    /// Borrowed validated dual-group ElGamal ciphertext `(C1, C2, D1, D2)`.
    pub ciphertext: &'a ElGamalCiphertextMaterial<G1, G2>,
}

/// Named two-arm outcome of [`IElGamalEnvelopeCapability::unwrap_envelope_material`].
pub type UnwrapEnvelopeMaterialReturn<G1, G2> =
    Result<ElGamalCredentialMaterial<G1, G2>, ElGamalEnvelopeError>;

/// Control parameters for [`IElGamalEnvelopeCapability::unwrap_classical_envelope`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct UnwrapClassicalEnvelopeParams {
    /// Target classical pairing envelope algebra (`ElGamalBls12_381` or `ElGamalBn254`; refuses `DualModuleLweBls12_381`).
    pub envelope_algebra: EnvelopeAlgebraIdentifier,
    /// Target classical `BonehBoyen*` credential form compatible with `envelope_algebra`.
    pub credential_form: CredentialForm,
}

/// Borrowed boundary-product runtime payload for [`IElGamalEnvelopeCapability::unwrap_classical_envelope`].
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct UnwrapClassicalEnvelopePayload<'a> {
    /// Borrowed recipient [`EnvelopeSecretKeyProduct`].
    pub recipient_secret_key_product: &'a EnvelopeSecretKeyProduct,
    /// Borrowed [`EnvelopeProduct`] unmasked into a memory-only [`protocol_products::credential_forms::CredentialProduct`].
    pub envelope_product: &'a EnvelopeProduct,
}

/// Named two-arm outcome of [`IElGamalEnvelopeCapability::unwrap_classical_envelope`].
pub type UnwrapClassicalEnvelopeReturn<G1, G2> =
    Result<ElGamalClassicalUnwrapOutput<G1, G2>, ElGamalEnvelopeError>;

/// Cohesive generic algebraic-capability trait for dual-secret pairing ElGamal recipient envelopes and dual-group Schnorr proofs of possession.
pub trait IElGamalEnvelopeCapability: Send + Sync + 'static {
    /// Prime-field scalar `Fr` element with limb-redacting `Debug`, constant-time equality, and zeroization.
    type Scalar: Clone
        + std::fmt::Debug
        + PartialEq
        + Eq
        + subtle::ConstantTimeEq
        + zeroize::Zeroize
        + Send
        + Sync
        + 'static;

    /// Base-field prime-order `r`-torsion subgroup element in `G1`.
    type G1Element: Clone + std::fmt::Debug + PartialEq + Eq + Send + Sync + 'static;

    /// Sextic-twist prime-order `r`-torsion subgroup element in `G2`.
    type G2Element: Clone + std::fmt::Debug + PartialEq + Eq + Send + Sync + 'static;

    /// Projects the validated [`ElGamalEnvelopeSuiteDeclaration`] for this capability instantiation.
    fn suite_declaration(
        &self,
        params: SuiteDeclarationParams,
        payload: SuiteDeclarationPayload,
    ) -> ElGamalEnvelopeSuiteDeclaration;

    /// Derives a dual-secret recipient keypair `(pk1 = g1^x, pk2 = g2^y; x != y)` without consuming any single-use seed wrapper.
    fn derive_recipient_keypair(
        &self,
        params: DeriveRecipientKeypairParams,
        payload: DeriveRecipientKeypairPayload<'_>,
    ) -> DeriveRecipientKeypairReturn<Self::Scalar, Self::G1Element, Self::G2Element>;

    /// Decodes and subgroup-verifies a recipient [`EnvelopePublicKeyProduct`] into [`ElGamalPublicKeyMaterial`].
    fn decode_public_key_product(
        &self,
        params: DecodePublicKeyProductParams,
        payload: DecodePublicKeyProductPayload<'_>,
    ) -> DecodePublicKeyProductReturn<Self::G1Element, Self::G2Element>;

    /// Decodes a recipient [`EnvelopeSecretKeyProduct`] into [`ElGamalSecretKeyMaterial`], enforcing `x != y` and optional public-key consistency.
    fn decode_secret_key_product(
        &self,
        params: DecodeSecretKeyProductParams,
        payload: DecodeSecretKeyProductPayload<'_, Self::G1Element, Self::G2Element>,
    ) -> DecodeSecretKeyProductReturn<Self::Scalar>;

    /// Decodes and subgroup-verifies a [`PopStatementProduct`] into [`SchnorrPopProofMaterial`].
    fn decode_pop_proof_product(
        &self,
        params: DecodePopProofProductParams,
        payload: DecodePopProofProductPayload<'_>,
    ) -> DecodePopProofProductReturn<Self::G1Element, Self::G2Element, Self::Scalar>;

    /// Proves a dual-group (`G1`, `G2`) Fiat–Shamir Schnorr proof of possession without consuming any single-use nonce wrapper.
    fn prove_schnorr_pop(
        &self,
        params: ProveSchnorrPopParams,
        payload: ProveSchnorrPopPayload<'_, Self::Scalar, Self::G1Element, Self::G2Element>,
    ) -> ProveSchnorrPopReturn<Self::G1Element, Self::G2Element, Self::Scalar>;

    /// Verifies a dual-group Schnorr proof of possession via `G1`/`G2` MSMs (`BLS12-381`) or `G1` MSM + 3-pair pairing product (`BN254`).
    fn verify_schnorr_pop(
        &self,
        params: VerifySchnorrPopParams,
        payload: VerifySchnorrPopPayload<'_, Self::G1Element, Self::G2Element, Self::Scalar>,
    ) -> VerifySchnorrPopReturn;

    /// Verifies a recipient [`EnvelopePublicKeyProduct`] and [`PopStatementProduct`] registration bundle against [`ElGamalPopContext`].
    fn verify_pop_products(
        &self,
        params: VerifyPopProductsParams,
        payload: VerifyPopProductsPayload<'_>,
    ) -> VerifyPopProductsReturn;

    /// Borrow-decodes and subgroup-verifies `(A, B)` from [`ElGamalCredentialSource`] without consuming any [`protocol_products::credential_forms::SingleUseCredentialProduct`].
    fn decode_credential_material(
        &self,
        params: DecodeCredentialMaterialParams,
        payload: DecodeCredentialMaterialPayload<'_>,
    ) -> DecodeCredentialMaterialReturn<Self::G1Element, Self::G2Element>;

    /// Borrow-decodes a [`WrapCoinsProduct`] into move-only scoped [`ElGamalWrapCoinsMaterial`] without consuming `wrap_coins_product`.
    fn decode_wrap_coins_product(
        &self,
        params: DecodeWrapCoinsProductParams,
        payload: DecodeWrapCoinsProductPayload<'_>,
    ) -> DecodeWrapCoinsProductReturn<Self::Scalar>;

    /// Decodes and subgroup-verifies `(C1, C2, D1, D2)` from an [`EnvelopeProduct`].
    fn decode_envelope_product(
        &self,
        params: DecodeEnvelopeProductParams,
        payload: DecodeEnvelopeProductPayload<'_>,
    ) -> DecodeEnvelopeProductReturn<Self::G1Element, Self::G2Element>;

    /// Encrypts credential material `(A, B)` into `(C1 = g1^rho, C2 = A*pk1^rho, D1 = g2^sigma, D2 = B*pk2^sigma)` with independent nonzero coins `rho != sigma`.
    fn wrap_credential_material(
        &self,
        params: WrapCredentialMaterialParams,
        payload: WrapCredentialMaterialPayload<'_, Self::G1Element, Self::G2Element>,
    ) -> WrapCredentialMaterialReturn<Self::Scalar, Self::G1Element, Self::G2Element>;

    /// Wraps a borrowed classical `BonehBoyen*` credential product into [`EnvelopeProduct`] and move-only [`WrapCoinsProduct`] without consuming single-use credentials.
    fn wrap_classical_credential(
        &self,
        params: WrapClassicalCredentialParams,
        payload: WrapClassicalCredentialPayload<'_>,
    ) -> WrapClassicalCredentialReturn<Self::Scalar, Self::G1Element, Self::G2Element>;

    /// Unmasks ciphertext `(C1, C2, D1, D2)` under `(x, y)` into memory-only `(A = C2*C1^{-x}, B = D2*D1^{-y})`, refusing identity recovery.
    fn unwrap_envelope_material(
        &self,
        params: UnwrapEnvelopeMaterialParams,
        payload: UnwrapEnvelopeMaterialPayload<'_, Self::Scalar, Self::G1Element, Self::G2Element>,
    ) -> UnwrapEnvelopeMaterialReturn<Self::G1Element, Self::G2Element>;

    /// Unwraps a classical `BonehBoyen*` [`EnvelopeProduct`] under [`EnvelopeSecretKeyProduct`] into a memory-only [`protocol_products::credential_forms::CredentialProduct`].
    fn unwrap_classical_envelope(
        &self,
        params: UnwrapClassicalEnvelopeParams,
        payload: UnwrapClassicalEnvelopePayload<'_>,
    ) -> UnwrapClassicalEnvelopeReturn<Self::G1Element, Self::G2Element>;
}
