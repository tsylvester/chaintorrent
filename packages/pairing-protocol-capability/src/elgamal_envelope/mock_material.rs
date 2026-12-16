//! Reusable `test-support` `Overrides` and `build_*` builders for public-key, secret-key, and derived-keypair structs.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::SecretWrapper;
use pairing_capability::pairing_trait::{
    DeclarationParams, DeclarationPayload, EncodePointParams, EncodeSecretScalarParams,
    GroupConstantParams, GroupConstantPayload, GroupElementBuilderOverrides, GroupInspectPayload,
    GroupScalarMulParams, GroupScalarMulPayload, IPairingCapability, PairingCurveIdentifier,
    PairingScalarBuilderOverrides, ScalarInspectPayload, SourceGroupEncodingFormat,
    build_g1_element, build_g2_element, build_pairing_scalar,
};
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;

use super::interface::ElGamalSecretSlot;
use super::interface_material::{
    ElGamalDerivedKeypair, ElGamalPublicKeyMaterial, ElGamalSecretKeyMaterial,
};
use super::mock::default_algebra_for_curve;
pub use super::mock_pop_and_credential::{
    ElGamalCredentialMaterialOverrides, SchnorrPopProofMaterialOverrides,
    SchnorrPopVerifiedOutputOverrides, build_elgamal_credential_material,
    build_schnorr_pop_proof_material, build_schnorr_pop_verified_output,
};

pub(super) const DEFAULT_SCALAR_X_SEED: u64 = 7;
pub(super) const DEFAULT_SCALAR_Y_SEED: u64 = 11;

/// Optional field overrides for [`build_elgamal_public_key_material`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElGamalPublicKeyMaterialOverrides<G1, G2> {
    /// Optional replacement `curve`.
    pub curve: Option<PairingCurveIdentifier>,
    /// Optional replacement `envelope_algebra`.
    pub envelope_algebra: Option<EnvelopeAlgebraIdentifier>,
    /// Optional replacement `pk1_g1`.
    pub pk1_g1: Option<G1>,
    /// Optional replacement `pk2_g2`.
    pub pk2_g2: Option<G2>,
    /// Optional replacement `pk1_g1_evm_bytes`.
    pub pk1_g1_evm_bytes: Option<Vec<u8>>,
    /// Optional replacement `pk2_g2_evm_bytes`.
    pub pk2_g2_evm_bytes: Option<Vec<u8>>,
}

impl<G1, G2> Default for ElGamalPublicKeyMaterialOverrides<G1, G2> {
    fn default() -> Self {
        Self {
            curve: None,
            envelope_algebra: None,
            pk1_g1: None,
            pk2_g2: None,
            pk1_g1_evm_bytes: None,
            pk2_g2_evm_bytes: None,
        }
    }
}

/// Builds a valid curve-consistent [`ElGamalPublicKeyMaterial`] over handed `pairing`.
#[must_use]
pub fn build_elgamal_public_key_material<P: IPairingCapability>(
    pairing: &P,
    overrides: ElGamalPublicKeyMaterialOverrides<P::G1Element, P::G2Element>,
) -> ElGamalPublicKeyMaterial<P::G1Element, P::G2Element> {
    let decl_curve = pairing
        .declaration(DeclarationParams, DeclarationPayload)
        .curve();
    let curve = overrides.curve.unwrap_or(decl_curve);
    let envelope_algebra = overrides
        .envelope_algebra
        .unwrap_or_else(|| default_algebra_for_curve(curve));
    let pk1_g1 = overrides.pk1_g1.unwrap_or_else(|| {
        build_g1_element(
            pairing,
            GroupElementBuilderOverrides {
                seed: Some(DEFAULT_SCALAR_X_SEED),
            },
        )
    });
    let pk2_g2 = overrides.pk2_g2.unwrap_or_else(|| {
        build_g2_element(
            pairing,
            GroupElementBuilderOverrides {
                seed: Some(DEFAULT_SCALAR_Y_SEED),
            },
        )
    });
    let pk1_g1_evm_bytes = overrides.pk1_g1_evm_bytes.unwrap_or_else(|| {
        pairing
            .encode_g1(
                EncodePointParams {
                    format: SourceGroupEncodingFormat::EvmPrecompile,
                },
                GroupInspectPayload { element: &pk1_g1 },
            )
            .bytes
    });
    let pk2_g2_evm_bytes = overrides.pk2_g2_evm_bytes.unwrap_or_else(|| {
        pairing
            .encode_g2(
                EncodePointParams {
                    format: SourceGroupEncodingFormat::EvmPrecompile,
                },
                GroupInspectPayload { element: &pk2_g2 },
            )
            .bytes
    });
    ElGamalPublicKeyMaterial {
        curve,
        envelope_algebra,
        pk1_g1,
        pk2_g2,
        pk1_g1_evm_bytes,
        pk2_g2_evm_bytes,
    }
}

/// Optional field overrides for [`build_elgamal_secret_key_material`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElGamalSecretKeyMaterialOverrides<S> {
    /// Optional replacement `curve`.
    pub curve: Option<PairingCurveIdentifier>,
    /// Optional replacement `envelope_algebra`.
    pub envelope_algebra: Option<EnvelopeAlgebraIdentifier>,
    /// Optional replacement `scalar_x`.
    pub scalar_x: Option<S>,
    /// Optional replacement `scalar_y`.
    pub scalar_y: Option<S>,
    /// Optional replacement `scalar_x_secret`.
    pub scalar_x_secret: Option<SecretWrapper>,
    /// Optional replacement `scalar_y_secret`.
    pub scalar_y_secret: Option<SecretWrapper>,
}

impl<S> Default for ElGamalSecretKeyMaterialOverrides<S> {
    fn default() -> Self {
        Self {
            curve: None,
            envelope_algebra: None,
            scalar_x: None,
            scalar_y: None,
            scalar_x_secret: None,
            scalar_y_secret: None,
        }
    }
}

/// Builds a valid curve-consistent [`ElGamalSecretKeyMaterial`] (`x = 7`, `y = 11`) over handed `pairing`.
#[must_use]
pub fn build_elgamal_secret_key_material<P: IPairingCapability>(
    pairing: &P,
    overrides: ElGamalSecretKeyMaterialOverrides<P::Scalar>,
) -> ElGamalSecretKeyMaterial<P::Scalar> {
    let decl_curve = pairing
        .declaration(DeclarationParams, DeclarationPayload)
        .curve();
    let curve = overrides.curve.unwrap_or(decl_curve);
    let envelope_algebra = overrides
        .envelope_algebra
        .unwrap_or_else(|| default_algebra_for_curve(curve));
    let scalar_x = overrides.scalar_x.unwrap_or_else(|| {
        build_pairing_scalar(
            pairing,
            PairingScalarBuilderOverrides {
                seed: Some(DEFAULT_SCALAR_X_SEED),
            },
        )
    });
    let scalar_y = overrides.scalar_y.unwrap_or_else(|| {
        build_pairing_scalar(
            pairing,
            PairingScalarBuilderOverrides {
                seed: Some(DEFAULT_SCALAR_Y_SEED),
            },
        )
    });
    let secret_form = ElGamalSecretSlot::RecipientScalarX.canonical_secret_form();
    let scalar_x_secret = overrides.scalar_x_secret.unwrap_or_else(|| {
        pairing
            .encode_secret_scalar(
                EncodeSecretScalarParams {
                    form_descriptor: secret_form,
                },
                ScalarInspectPayload { scalar: &scalar_x },
            )
            .expect("RecipientEnvelopeSecret 32-byte form constructs valid SecretWrapper")
    });
    let scalar_y_secret = overrides.scalar_y_secret.unwrap_or_else(|| {
        pairing
            .encode_secret_scalar(
                EncodeSecretScalarParams {
                    form_descriptor: secret_form,
                },
                ScalarInspectPayload { scalar: &scalar_y },
            )
            .expect("RecipientEnvelopeSecret 32-byte form constructs valid SecretWrapper")
    });
    ElGamalSecretKeyMaterial {
        curve,
        envelope_algebra,
        scalar_x,
        scalar_y,
        scalar_x_secret,
        scalar_y_secret,
    }
}

/// Optional field overrides for [`build_elgamal_derived_keypair`].
#[derive(Clone, Debug)]
pub struct ElGamalDerivedKeypairOverrides<S: zeroize::Zeroize, G1, G2> {
    /// Optional replacement `public_key`.
    pub public_key: Option<ElGamalPublicKeyMaterial<G1, G2>>,
    /// Optional replacement `secret_key`.
    pub secret_key: Option<ElGamalSecretKeyMaterial<S>>,
}

impl<S: zeroize::Zeroize + subtle::ConstantTimeEq, G1: PartialEq, G2: PartialEq> PartialEq
    for ElGamalDerivedKeypairOverrides<S, G1, G2>
{
    fn eq(&self, other: &Self) -> bool {
        self.public_key == other.public_key && self.secret_key == other.secret_key
    }
}

impl<S: zeroize::Zeroize + subtle::ConstantTimeEq, G1: Eq, G2: Eq> Eq
    for ElGamalDerivedKeypairOverrides<S, G1, G2>
{
}

impl<S: zeroize::Zeroize, G1, G2> Default for ElGamalDerivedKeypairOverrides<S, G1, G2> {
    fn default() -> Self {
        Self {
            public_key: None,
            secret_key: None,
        }
    }
}

/// Builds an algebraically consistent [`ElGamalDerivedKeypair`] (`pk1 = g1^x`, `pk2 = g2^y`) over handed `pairing`.
#[must_use]
pub fn build_elgamal_derived_keypair<P: IPairingCapability>(
    pairing: &P,
    overrides: ElGamalDerivedKeypairOverrides<P::Scalar, P::G1Element, P::G2Element>,
) -> ElGamalDerivedKeypair<P::Scalar, P::G1Element, P::G2Element> {
    let secret_key = overrides.secret_key.unwrap_or_else(|| {
        build_elgamal_secret_key_material(pairing, ElGamalSecretKeyMaterialOverrides::default())
    });
    let public_key = overrides.public_key.unwrap_or_else(|| {
        let g1 = pairing.g1_generator(GroupConstantParams, GroupConstantPayload);
        let g2 = pairing.g2_generator(GroupConstantParams, GroupConstantPayload);
        let pk1_g1 = pairing.g1_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &g1,
                scalar: &secret_key.scalar_x,
            },
        );
        let pk2_g2 = pairing.g2_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &g2,
                scalar: &secret_key.scalar_y,
            },
        );
        build_elgamal_public_key_material(
            pairing,
            ElGamalPublicKeyMaterialOverrides {
                curve: Some(secret_key.curve),
                envelope_algebra: Some(secret_key.envelope_algebra),
                pk1_g1: Some(pk1_g1),
                pk2_g2: Some(pk2_g2),
                ..ElGamalPublicKeyMaterialOverrides::default()
            },
        )
    });
    ElGamalDerivedKeypair {
        public_key,
        secret_key,
    }
}
