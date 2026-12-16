//! Reusable `test-support` `Overrides` and `build_*` builders for wrap-coins, ciphertext, and wrap/unwrap output structs.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use pairing_capability::pairing_trait::{
    DeclarationParams, DeclarationPayload, EncodePointParams, EncodeSecretScalarParams,
    GroupElementBuilderOverrides, GroupInspectPayload, IPairingCapability, PairingCurveIdentifier,
    PairingScalarBuilderOverrides, ScalarInspectPayload, SourceGroupEncodingFormat,
    build_g1_element, build_g2_element, build_pairing_scalar,
};
use protocol_products::credential_forms::{CredentialForm, CredentialProduct, IdentityScope};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProduct, WrapCoinsProduct,
};

use super::interface::ElGamalSecretSlot;
use super::interface_material::{
    ElGamalCiphertextMaterial, ElGamalClassicalUnwrapOutput, ElGamalClassicalWrapOutput,
    ElGamalCredentialMaterial, ElGamalWrapCoinsMaterial, ElGamalWrappedMaterialOutput,
};
use super::mock::{default_algebra_for_curve, default_credential_form_for_curve};
use super::mock_pop_and_credential::{
    ElGamalCredentialMaterialOverrides, build_elgamal_credential_material,
};
use super::mock_product_helpers::{
    encode_credential_product_from_material, encode_envelope_product_from_material,
    encode_wrap_coins_product_from_material,
};

const DEFAULT_COIN_RHO_SEED: u64 = 37;
const DEFAULT_COIN_SIGMA_SEED: u64 = 41;
const DEFAULT_CT_C1_SEED: u64 = 43;
const DEFAULT_CT_C2_SEED: u64 = 47;
const DEFAULT_CT_D1_SEED: u64 = 53;
const DEFAULT_CT_D2_SEED: u64 = 59;

/// Optional field overrides for [`build_elgamal_wrap_coins_material`].
#[derive(Debug, PartialEq, Eq)]
pub struct ElGamalWrapCoinsMaterialOverrides<S> {
    /// Optional replacement `curve`.
    pub curve: Option<PairingCurveIdentifier>,
    /// Optional replacement `credential_form`.
    pub credential_form: Option<CredentialForm>,
    /// Optional replacement `identity_scope`.
    pub identity_scope: Option<IdentityScope>,
    /// Optional replacement `coin_rho`.
    pub coin_rho: Option<S>,
    /// Optional replacement `coin_sigma`.
    pub coin_sigma: Option<S>,
    /// Optional replacement `coin_rho_secret`.
    pub coin_rho_secret: Option<SecretWrapper>,
    /// Optional replacement `coin_sigma_secret`.
    pub coin_sigma_secret: Option<SecretWrapper>,
    /// Optional replacement `coin_rho_single_use`.
    pub coin_rho_single_use: Option<SingleUseWrapper>,
    /// Optional replacement `coin_sigma_single_use`.
    pub coin_sigma_single_use: Option<SingleUseWrapper>,
}

impl<S> Default for ElGamalWrapCoinsMaterialOverrides<S> {
    fn default() -> Self {
        Self {
            curve: None,
            credential_form: None,
            identity_scope: None,
            coin_rho: None,
            coin_sigma: None,
            coin_rho_secret: None,
            coin_sigma_secret: None,
            coin_rho_single_use: None,
            coin_sigma_single_use: None,
        }
    }
}

/// Builds a valid move-only [`ElGamalWrapCoinsMaterial`] (`rho = 37`, `sigma = 41`) over handed `pairing`.
#[must_use]
pub fn build_elgamal_wrap_coins_material<P: IPairingCapability>(
    pairing: &P,
    overrides: ElGamalWrapCoinsMaterialOverrides<P::Scalar>,
) -> ElGamalWrapCoinsMaterial<P::Scalar> {
    let decl_curve = pairing
        .declaration(DeclarationParams, DeclarationPayload)
        .curve();
    let curve = overrides.curve.unwrap_or(decl_curve);
    let credential_form = overrides
        .credential_form
        .unwrap_or_else(|| default_credential_form_for_curve(curve));
    let identity_scope = overrides
        .identity_scope
        .unwrap_or_else(|| credential_form.identity_scope());
    let coin_rho = overrides.coin_rho.unwrap_or_else(|| {
        build_pairing_scalar(
            pairing,
            PairingScalarBuilderOverrides {
                seed: Some(DEFAULT_COIN_RHO_SEED),
            },
        )
    });
    let coin_sigma = overrides.coin_sigma.unwrap_or_else(|| {
        build_pairing_scalar(
            pairing,
            PairingScalarBuilderOverrides {
                seed: Some(DEFAULT_COIN_SIGMA_SEED),
            },
        )
    });
    let witness_form = ElGamalSecretSlot::WrapCoinRho.canonical_secret_form();
    let coin_rho_secret = overrides.coin_rho_secret.unwrap_or_else(|| {
        pairing
            .encode_secret_scalar(
                EncodeSecretScalarParams {
                    form_descriptor: witness_form,
                },
                ScalarInspectPayload { scalar: &coin_rho },
            )
            .expect("32-byte ProtocolWitness form constructs valid SecretWrapper")
    });
    let coin_sigma_secret = overrides.coin_sigma_secret.unwrap_or_else(|| {
        pairing
            .encode_secret_scalar(
                EncodeSecretScalarParams {
                    form_descriptor: witness_form,
                },
                ScalarInspectPayload {
                    scalar: &coin_sigma,
                },
            )
            .expect("32-byte ProtocolWitness form constructs valid SecretWrapper")
    });
    let single_use_form = identity_scope.to_single_use_form_descriptor(witness_form);
    let coin_rho_single_use = overrides.coin_rho_single_use.unwrap_or_else(|| {
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(single_use_form),
            material: Some(SingleUseMaterial::Secret(coin_rho_secret.clone())),
        })
    });
    let coin_sigma_single_use = overrides.coin_sigma_single_use.unwrap_or_else(|| {
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(single_use_form),
            material: Some(SingleUseMaterial::Secret(coin_sigma_secret.clone())),
        })
    });
    ElGamalWrapCoinsMaterial {
        curve,
        credential_form,
        identity_scope,
        coin_rho,
        coin_sigma,
        coin_rho_secret,
        coin_sigma_secret,
        coin_rho_single_use,
        coin_sigma_single_use,
    }
}

/// Optional field overrides for [`build_elgamal_ciphertext_material`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElGamalCiphertextMaterialOverrides<G1, G2> {
    /// Optional replacement `curve`.
    pub curve: Option<PairingCurveIdentifier>,
    /// Optional replacement `envelope_algebra`.
    pub envelope_algebra: Option<EnvelopeAlgebraIdentifier>,
    /// Optional replacement `credential_form`.
    pub credential_form: Option<CredentialForm>,
    /// Optional replacement `c1_g1`.
    pub c1_g1: Option<G1>,
    /// Optional replacement `c2_g1`.
    pub c2_g1: Option<G1>,
    /// Optional replacement `d1_g2`.
    pub d1_g2: Option<G2>,
    /// Optional replacement `d2_g2`.
    pub d2_g2: Option<G2>,
    /// Optional replacement `c1_g1_evm_bytes`.
    pub c1_g1_evm_bytes: Option<Vec<u8>>,
    /// Optional replacement `c2_g1_evm_bytes`.
    pub c2_g1_evm_bytes: Option<Vec<u8>>,
    /// Optional replacement `d1_g2_evm_bytes`.
    pub d1_g2_evm_bytes: Option<Vec<u8>>,
    /// Optional replacement `d2_g2_evm_bytes`.
    pub d2_g2_evm_bytes: Option<Vec<u8>>,
}

impl<G1, G2> Default for ElGamalCiphertextMaterialOverrides<G1, G2> {
    fn default() -> Self {
        Self {
            curve: None,
            envelope_algebra: None,
            credential_form: None,
            c1_g1: None,
            c2_g1: None,
            d1_g2: None,
            d2_g2: None,
            c1_g1_evm_bytes: None,
            c2_g1_evm_bytes: None,
            d1_g2_evm_bytes: None,
            d2_g2_evm_bytes: None,
        }
    }
}

/// Builds a valid curve-consistent [`ElGamalCiphertextMaterial`] over handed `pairing`.
#[must_use]
pub fn build_elgamal_ciphertext_material<P: IPairingCapability>(
    pairing: &P,
    overrides: ElGamalCiphertextMaterialOverrides<P::G1Element, P::G2Element>,
) -> ElGamalCiphertextMaterial<P::G1Element, P::G2Element> {
    let decl_curve = pairing
        .declaration(DeclarationParams, DeclarationPayload)
        .curve();
    let curve = overrides.curve.unwrap_or(decl_curve);
    let envelope_algebra = overrides
        .envelope_algebra
        .unwrap_or_else(|| default_algebra_for_curve(curve));
    let credential_form = overrides
        .credential_form
        .unwrap_or_else(|| default_credential_form_for_curve(curve));
    let c1_g1 = overrides.c1_g1.unwrap_or_else(|| {
        build_g1_element(
            pairing,
            GroupElementBuilderOverrides {
                seed: Some(DEFAULT_CT_C1_SEED),
            },
        )
    });
    let c2_g1 = overrides.c2_g1.unwrap_or_else(|| {
        build_g1_element(
            pairing,
            GroupElementBuilderOverrides {
                seed: Some(DEFAULT_CT_C2_SEED),
            },
        )
    });
    let d1_g2 = overrides.d1_g2.unwrap_or_else(|| {
        build_g2_element(
            pairing,
            GroupElementBuilderOverrides {
                seed: Some(DEFAULT_CT_D1_SEED),
            },
        )
    });
    let d2_g2 = overrides.d2_g2.unwrap_or_else(|| {
        build_g2_element(
            pairing,
            GroupElementBuilderOverrides {
                seed: Some(DEFAULT_CT_D2_SEED),
            },
        )
    });
    let fmt = EncodePointParams {
        format: SourceGroupEncodingFormat::EvmPrecompile,
    };
    let c1_g1_evm_bytes = overrides.c1_g1_evm_bytes.unwrap_or_else(|| {
        pairing
            .encode_g1(fmt, GroupInspectPayload { element: &c1_g1 })
            .bytes
    });
    let c2_g1_evm_bytes = overrides.c2_g1_evm_bytes.unwrap_or_else(|| {
        pairing
            .encode_g1(fmt, GroupInspectPayload { element: &c2_g1 })
            .bytes
    });
    let d1_g2_evm_bytes = overrides.d1_g2_evm_bytes.unwrap_or_else(|| {
        pairing
            .encode_g2(fmt, GroupInspectPayload { element: &d1_g2 })
            .bytes
    });
    let d2_g2_evm_bytes = overrides.d2_g2_evm_bytes.unwrap_or_else(|| {
        pairing
            .encode_g2(fmt, GroupInspectPayload { element: &d2_g2 })
            .bytes
    });
    ElGamalCiphertextMaterial {
        curve,
        envelope_algebra,
        credential_form,
        c1_g1,
        c2_g1,
        d1_g2,
        d2_g2,
        c1_g1_evm_bytes,
        c2_g1_evm_bytes,
        d1_g2_evm_bytes,
        d2_g2_evm_bytes,
    }
}

/// Optional field overrides for [`build_elgamal_wrapped_material_output`].
#[derive(Debug)]
pub struct ElGamalWrappedMaterialOutputOverrides<S: zeroize::Zeroize, G1, G2> {
    /// Optional replacement `ciphertext`.
    pub ciphertext: Option<ElGamalCiphertextMaterial<G1, G2>>,
    /// Optional replacement `wrap_coins`.
    pub wrap_coins: Option<ElGamalWrapCoinsMaterial<S>>,
}

impl<S: zeroize::Zeroize + subtle::ConstantTimeEq, G1: PartialEq, G2: PartialEq> PartialEq
    for ElGamalWrappedMaterialOutputOverrides<S, G1, G2>
{
    fn eq(&self, other: &Self) -> bool {
        self.ciphertext == other.ciphertext && self.wrap_coins == other.wrap_coins
    }
}

impl<S: zeroize::Zeroize + subtle::ConstantTimeEq, G1: Eq, G2: Eq> Eq
    for ElGamalWrappedMaterialOutputOverrides<S, G1, G2>
{
}

impl<S: zeroize::Zeroize, G1, G2> Default for ElGamalWrappedMaterialOutputOverrides<S, G1, G2> {
    fn default() -> Self {
        Self {
            ciphertext: None,
            wrap_coins: None,
        }
    }
}

/// Builds a move-only [`ElGamalWrappedMaterialOutput`] over handed `pairing`.
#[must_use]
pub fn build_elgamal_wrapped_material_output<P: IPairingCapability>(
    pairing: &P,
    overrides: ElGamalWrappedMaterialOutputOverrides<P::Scalar, P::G1Element, P::G2Element>,
) -> ElGamalWrappedMaterialOutput<P::Scalar, P::G1Element, P::G2Element> {
    let ciphertext = overrides.ciphertext.unwrap_or_else(|| {
        build_elgamal_ciphertext_material(pairing, ElGamalCiphertextMaterialOverrides::default())
    });
    let wrap_coins = overrides.wrap_coins.unwrap_or_else(|| {
        build_elgamal_wrap_coins_material(
            pairing,
            ElGamalWrapCoinsMaterialOverrides {
                curve: Some(ciphertext.curve),
                credential_form: Some(ciphertext.credential_form),
                ..ElGamalWrapCoinsMaterialOverrides::default()
            },
        )
    });
    ElGamalWrappedMaterialOutput {
        ciphertext,
        wrap_coins,
    }
}

/// Optional field overrides for [`build_elgamal_classical_wrap_output`].
#[derive(Debug)]
pub struct ElGamalClassicalWrapOutputOverrides<S: zeroize::Zeroize, G1, G2> {
    /// Optional replacement `envelope_product`.
    pub envelope_product: Option<EnvelopeProduct>,
    /// Optional replacement `wrap_coins_product`.
    pub wrap_coins_product: Option<WrapCoinsProduct>,
    /// Optional replacement `ciphertext`.
    pub ciphertext: Option<ElGamalCiphertextMaterial<G1, G2>>,
    /// Optional replacement `wrap_coins`.
    pub wrap_coins: Option<ElGamalWrapCoinsMaterial<S>>,
}

impl<S: zeroize::Zeroize + subtle::ConstantTimeEq, G1: PartialEq, G2: PartialEq> PartialEq
    for ElGamalClassicalWrapOutputOverrides<S, G1, G2>
{
    fn eq(&self, other: &Self) -> bool {
        self.envelope_product == other.envelope_product
            && self.wrap_coins_product == other.wrap_coins_product
            && self.ciphertext == other.ciphertext
            && self.wrap_coins == other.wrap_coins
    }
}

impl<S: zeroize::Zeroize + subtle::ConstantTimeEq, G1: Eq, G2: Eq> Eq
    for ElGamalClassicalWrapOutputOverrides<S, G1, G2>
{
}

impl<S: zeroize::Zeroize, G1, G2> Default for ElGamalClassicalWrapOutputOverrides<S, G1, G2> {
    fn default() -> Self {
        Self {
            envelope_product: None,
            wrap_coins_product: None,
            ciphertext: None,
            wrap_coins: None,
        }
    }
}

/// Builds a move-only [`ElGamalClassicalWrapOutput`] over handed `pairing`.
#[must_use]
pub fn build_elgamal_classical_wrap_output<P: IPairingCapability>(
    pairing: &P,
    overrides: ElGamalClassicalWrapOutputOverrides<P::Scalar, P::G1Element, P::G2Element>,
) -> ElGamalClassicalWrapOutput<P::Scalar, P::G1Element, P::G2Element> {
    let ciphertext = overrides.ciphertext.unwrap_or_else(|| {
        build_elgamal_ciphertext_material(pairing, ElGamalCiphertextMaterialOverrides::default())
    });
    let wrap_coins = overrides.wrap_coins.unwrap_or_else(|| {
        build_elgamal_wrap_coins_material(
            pairing,
            ElGamalWrapCoinsMaterialOverrides {
                curve: Some(ciphertext.curve),
                credential_form: Some(ciphertext.credential_form),
                ..ElGamalWrapCoinsMaterialOverrides::default()
            },
        )
    });
    let envelope_product = overrides
        .envelope_product
        .unwrap_or_else(|| encode_envelope_product_from_material(&ciphertext));
    let wrap_coins_product = overrides
        .wrap_coins_product
        .unwrap_or_else(|| encode_wrap_coins_product_from_material(&wrap_coins));
    ElGamalClassicalWrapOutput {
        envelope_product,
        wrap_coins_product,
        ciphertext,
        wrap_coins,
    }
}

/// Optional field overrides for [`build_elgamal_classical_unwrap_output`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElGamalClassicalUnwrapOutputOverrides<G1, G2> {
    /// Optional replacement `credential_product`.
    pub credential_product: Option<CredentialProduct>,
    /// Optional replacement `credential`.
    pub credential: Option<ElGamalCredentialMaterial<G1, G2>>,
}

impl<G1, G2> Default for ElGamalClassicalUnwrapOutputOverrides<G1, G2> {
    fn default() -> Self {
        Self {
            credential_product: None,
            credential: None,
        }
    }
}

/// Builds a valid [`ElGamalClassicalUnwrapOutput`] over handed `pairing`.
#[must_use]
pub fn build_elgamal_classical_unwrap_output<P: IPairingCapability>(
    pairing: &P,
    overrides: ElGamalClassicalUnwrapOutputOverrides<P::G1Element, P::G2Element>,
) -> ElGamalClassicalUnwrapOutput<P::G1Element, P::G2Element> {
    let credential = overrides.credential.unwrap_or_else(|| {
        build_elgamal_credential_material(pairing, ElGamalCredentialMaterialOverrides::default())
    });
    let credential_product = overrides
        .credential_product
        .unwrap_or_else(|| encode_credential_product_from_material(&credential));
    ElGamalClassicalUnwrapOutput {
        credential_product,
        credential,
    }
}
