//! Owned algebraic material, output structs, and generic [`ElGamalEnvelopeCapability`] struct for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use hash_to_scalar_capability::scalar_hash_trait::HashToScalarAlgorithmId;
use pairing_capability::pairing_trait::{
    PairingCurveIdentifier, PairingVerifierFormIdentifier, SCALAR_CANONICAL_BYTES,
};
use protocol_products::credential_forms::{CredentialForm, CredentialProduct, IdentityScope};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProduct, WrapCoinsProduct,
};

use super::interface::{BYTES64_DIGEST_LENGTH, ElGamalEnvelopeSuiteDeclaration};
use super::interface_error::ElGamalEnvelopeError;

/// Validated non-identity prime-subgroup dual-group ElGamal recipient public-key material (`pk1 = g1^x`, `pk2 = g2^y`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElGamalPublicKeyMaterial<G1, G2> {
    /// Validated pairing curve identifier (`Bn254` or `Bls12_381`).
    pub curve: PairingCurveIdentifier,
    /// Admitted pairing envelope algebra (`ElGamalBls12_381`, `ElGamalBn254`, or `DualModuleLweBls12_381`).
    pub envelope_algebra: EnvelopeAlgebraIdentifier,
    /// Validated non-identity `G1` public-key element `pk1`.
    pub pk1_g1: G1,
    /// Validated non-identity `G2` public-key element `pk2`.
    pub pk2_g2: G2,
    /// Canonical `SourceGroupEncodingFormat::EvmPrecompile` encoding of `pk1_g1`.
    pub pk1_g1_evm_bytes: Vec<u8>,
    /// Canonical `SourceGroupEncodingFormat::EvmPrecompile` encoding of `pk2_g2`.
    pub pk2_g2_evm_bytes: Vec<u8>,
}

/// Zeroize-on-drop dual-secret ElGamal recipient secret-key material enforcing constant-time `scalar_x != scalar_y`.
#[derive(Clone)]
pub struct ElGamalSecretKeyMaterial<S: zeroize::Zeroize> {
    /// Validated pairing curve identifier (`Bn254` or `Bls12_381`).
    pub curve: PairingCurveIdentifier,
    /// Admitted pairing envelope algebra (`ElGamalBls12_381`, `ElGamalBn254`, or `DualModuleLweBls12_381`).
    pub envelope_algebra: EnvelopeAlgebraIdentifier,
    /// Nonzero `G1` secret scalar `x in Fr \ {0}` zeroized on drop.
    pub scalar_x: S,
    /// Distinct nonzero `G2` secret scalar `y in Fr \ {0}` (`x != y`) zeroized on drop.
    pub scalar_y: S,
    /// `CustodyProtected` `RecipientEnvelopeSecret` (`32` B) wrapper holding canonical `x` bytes.
    pub scalar_x_secret: SecretWrapper,
    /// `CustodyProtected` `RecipientEnvelopeSecret` (`32` B) wrapper holding canonical `y` bytes.
    pub scalar_y_secret: SecretWrapper,
}

/// Derived dual-group ElGamal recipient keypair pairing [`ElGamalPublicKeyMaterial`] with [`ElGamalSecretKeyMaterial`].
#[derive(Clone)]
pub struct ElGamalDerivedKeypair<S: zeroize::Zeroize, G1, G2> {
    /// Validated non-identity prime-subgroup recipient public key.
    pub public_key: ElGamalPublicKeyMaterial<G1, G2>,
    /// Zeroize-on-drop independent dual-scalar recipient secret key.
    pub secret_key: ElGamalSecretKeyMaterial<S>,
}

/// Validated dual-group (`G1`, `G2`) Schnorr proof-of-possession material (`R1 = g1^{k1}`, `s1 = k1 + c*x`, `R2 = g2^{k2}`, `s2 = k2 + c*y`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrPopProofMaterial<G1, G2, S> {
    /// Validated pairing curve identifier (`Bn254` or `Bls12_381`).
    pub curve: PairingCurveIdentifier,
    /// Admitted pairing envelope algebra (`ElGamalBls12_381`, `ElGamalBn254`, or `DualModuleLweBls12_381`).
    pub envelope_algebra: EnvelopeAlgebraIdentifier,
    /// Non-zero `64`-byte recipient public-key digest bound into the registration transcript.
    pub public_key_digest: [u8; BYTES64_DIGEST_LENGTH],
    /// Non-identity `G1` Schnorr first-message commitment `R1 in G1 \ {O}`.
    pub commitment_r1_g1: G1,
    /// Nonzero `G1` Schnorr scalar response `s1 in Fr \ {0}`.
    pub response_s1: S,
    /// Non-identity `G2` Schnorr first-message commitment `R2 in G2 \ {O}` (`G2` first message on both `BLS12-381` and `BN254`).
    pub commitment_r2_g2: G2,
    /// Nonzero `G2` Schnorr scalar response `s2 in Fr \ {0}`.
    pub response_s2: S,
    /// Canonical `SourceGroupEncodingFormat::EvmPrecompile` encoding of `commitment_r1_g1`.
    pub commitment_r1_g1_evm_bytes: Vec<u8>,
    /// Canonical `32`-byte big-endian encoding of `response_s1`.
    pub response_s1_be_bytes: [u8; SCALAR_CANONICAL_BYTES],
    /// Canonical `SourceGroupEncodingFormat::EvmPrecompile` encoding of `commitment_r2_g2`.
    pub commitment_r2_g2_evm_bytes: Vec<u8>,
    /// Canonical `32`-byte big-endian encoding of `response_s2`.
    pub response_s2_be_bytes: [u8; SCALAR_CANONICAL_BYTES],
}

/// Non-secret confirmation record returned upon successful Schnorr proof-of-possession verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SchnorrPopVerifiedOutput {
    /// Verified pairing curve identifier (`Bn254` or `Bls12_381`).
    pub curve: PairingCurveIdentifier,
    /// Verified pairing envelope algebra (`ElGamalBls12_381`, `ElGamalBn254`, or `DualModuleLweBls12_381`).
    pub envelope_algebra: EnvelopeAlgebraIdentifier,
    /// Verifier equation form applied (`BothSourceGroupsMsm` on `BLS12-381`; `G1ArithmeticOnly` 3-pair pairing product on `BN254`).
    pub verifier_form: PairingVerifierFormIdentifier,
    /// Canonical `32`-byte big-endian Fiat–Shamir challenge `c in Fr \ {0}` under which the proof verified.
    pub challenge_be_bytes: [u8; SCALAR_CANONICAL_BYTES],
}

/// Validated non-identity memory-only bearer credential group-element pair `(A in G1 \ {O}, B in G2 \ {O})`.
#[derive(Clone)]
pub struct ElGamalCredentialMaterial<G1, G2> {
    /// Validated pairing curve identifier (`Bn254` or `Bls12_381`).
    pub curve: PairingCurveIdentifier,
    /// Admitted pairing credential form (`BonehBoyen*` or `AlternativeDDualEntitlement`).
    pub credential_form: CredentialForm,
    /// Non-identity `G1` credential point `A`.
    pub point_a_g1: G1,
    /// Non-identity `G2` credential point `B`.
    pub point_b_g2: G2,
    /// `MemoryOnly` `DecryptedCredential` `SecretWrapper` holding canonical `EvmPrecompile` bytes of `point_a_g1`.
    pub point_a_g1_secret: SecretWrapper,
    /// `MemoryOnly` `DecryptedCredential` `SecretWrapper` holding canonical `EvmPrecompile` bytes of `point_b_g2`.
    pub point_b_g2_secret: SecretWrapper,
}

/// Move-only `!Clone` zeroize-on-drop dual-group ElGamal wrap coins `(rho, sigma)` enforcing constant-time `coin_rho != coin_sigma` and scoped single-use custody.
pub struct ElGamalWrapCoinsMaterial<S: zeroize::Zeroize> {
    /// Validated pairing curve identifier (`Bn254` or `Bls12_381`).
    pub curve: PairingCurveIdentifier,
    /// Admitted pairing credential form (`BonehBoyen*` or `AlternativeDDualEntitlement`).
    pub credential_form: CredentialForm,
    /// Projected credential identity scope (`Asset` vs `Entitlement`) governing `SingleUseWrapper` grant admission.
    pub identity_scope: IdentityScope,
    /// Nonzero `G1` ElGamal encryption coin `rho in Fr \ {0}` zeroized on drop.
    pub coin_rho: S,
    /// Distinct nonzero `G2` ElGamal encryption coin `sigma in Fr \ {0}` (`rho != sigma`) zeroized on drop.
    pub coin_sigma: S,
    /// `MemoryOnly` `ProtocolWitness` (`32` B) `SecretWrapper` holding canonical `rho` bytes.
    pub coin_rho_secret: SecretWrapper,
    /// `MemoryOnly` `ProtocolWitness` (`32` B) `SecretWrapper` holding canonical `sigma` bytes.
    pub coin_sigma_secret: SecretWrapper,
    /// Move-only `AssetScoped` or `EntitlementScoped` `SingleUseWrapper` holding `ProtocolWitness` `rho` bytes.
    pub coin_rho_single_use: SingleUseWrapper,
    /// Move-only `AssetScoped` or `EntitlementScoped` `SingleUseWrapper` holding `ProtocolWitness` `sigma` bytes.
    pub coin_sigma_single_use: SingleUseWrapper,
}

/// Validated non-identity dual-group ElGamal ciphertext tuple `(C1, C2 in G1 \ {O}; D1, D2 in G2 \ {O})`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElGamalCiphertextMaterial<G1, G2> {
    /// Validated pairing curve identifier (`Bn254` or `Bls12_381`).
    pub curve: PairingCurveIdentifier,
    /// Admitted pairing envelope algebra (`ElGamalBls12_381`, `ElGamalBn254`, or `DualModuleLweBls12_381`).
    pub envelope_algebra: EnvelopeAlgebraIdentifier,
    /// Admitted pairing credential form (`BonehBoyen*` or `AlternativeDDualEntitlement`).
    pub credential_form: CredentialForm,
    /// Non-identity `G1` ephemeral ciphertext component `C1 = g1^rho`.
    pub c1_g1: G1,
    /// Non-identity `G1` masked credential ciphertext component `C2 = A * pk1^rho`.
    pub c2_g1: G1,
    /// Non-identity `G2` ephemeral ciphertext component `D1 = g2^sigma`.
    pub d1_g2: G2,
    /// Non-identity `G2` masked credential ciphertext component `D2 = B * pk2^sigma`.
    pub d2_g2: G2,
    /// Canonical `SourceGroupEncodingFormat::EvmPrecompile` encoding of `c1_g1`.
    pub c1_g1_evm_bytes: Vec<u8>,
    /// Canonical `SourceGroupEncodingFormat::EvmPrecompile` encoding of `c2_g1`.
    pub c2_g1_evm_bytes: Vec<u8>,
    /// Canonical `SourceGroupEncodingFormat::EvmPrecompile` encoding of `d1_g2`.
    pub d1_g2_evm_bytes: Vec<u8>,
    /// Canonical `SourceGroupEncodingFormat::EvmPrecompile` encoding of `d2_g2`.
    pub d2_g2_evm_bytes: Vec<u8>,
}

/// Move-only `!Clone` material output of [`super::IElGamalEnvelopeCapability::wrap_credential_material`] pairing ciphertext elements with single-use wrap coins.
pub struct ElGamalWrappedMaterialOutput<S: zeroize::Zeroize, G1, G2> {
    /// Validated non-identity dual-group ElGamal ciphertext `(C1, C2, D1, D2)`.
    pub ciphertext: ElGamalCiphertextMaterial<G1, G2>,
    /// Move-only scoped single-use wrap coins `(rho, sigma)`.
    pub wrap_coins: ElGamalWrapCoinsMaterial<S>,
}

/// Move-only `!Clone` classical product and material output of [`super::IElGamalEnvelopeCapability::wrap_classical_credential`].
pub struct ElGamalClassicalWrapOutput<S: zeroize::Zeroize, G1, G2> {
    /// Canonically encoded classical [`EnvelopeProduct`].
    pub envelope_product: EnvelopeProduct,
    /// Canonically encoded move-only single-use [`WrapCoinsProduct`].
    pub wrap_coins_product: WrapCoinsProduct,
    /// Validated non-identity dual-group ElGamal ciphertext `(C1, C2, D1, D2)`.
    pub ciphertext: ElGamalCiphertextMaterial<G1, G2>,
    /// Move-only scoped single-use wrap coins `(rho, sigma)`.
    pub wrap_coins: ElGamalWrapCoinsMaterial<S>,
}

/// Classical credential product and material output of [`super::IElGamalEnvelopeCapability::unwrap_classical_envelope`].
#[derive(Clone)]
pub struct ElGamalClassicalUnwrapOutput<G1, G2> {
    /// Canonically encoded memory-only [`CredentialProduct`] preserving the envelope's `parameter_set_digest`.
    pub credential_product: CredentialProduct,
    /// Validated non-identity recovered bearer credential `(A, B)`.
    pub credential: ElGamalCredentialMaterial<G1, G2>,
}

/// Collaborator and expected-suite constructor parameters for [`ElGamalEnvelopeCapability::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ElGamalEnvelopeCapabilityConstructorParams<P, H> {
    /// Expected pairing curve identifier (`Bn254` or `Bls12_381`) verified against `pairing.declaration(...)`.
    pub expected_curve: PairingCurveIdentifier,
    /// Expected hash-to-scalar algorithm identifier verified against `scalar_hash.algorithm_id(...)`.
    pub expected_scalar_hash_algorithm: HashToScalarAlgorithmId,
    /// Owned curve pairing capability collaborator implementing `IPairingCapability`.
    pub pairing: P,
    /// Owned Fiat–Shamir hash-to-scalar capability collaborator implementing `IHashToScalarCapability`.
    pub scalar_hash: H,
}

/// Generic dual-secret pairing ElGamal recipient envelope and Schnorr proof-of-possession algebraic capability over `IPairingCapability` and `IHashToScalarCapability`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ElGamalEnvelopeCapability<P, H> {
    pub(super) declaration: ElGamalEnvelopeSuiteDeclaration,
    pub(super) pairing: P,
    pub(super) scalar_hash: H,
}

/// Named two-arm outcome of [`ElGamalEnvelopeCapability::try_new`].
pub type ElGamalEnvelopeCapabilityTryNewReturn<P, H> =
    Result<ElGamalEnvelopeCapability<P, H>, ElGamalEnvelopeError>;
