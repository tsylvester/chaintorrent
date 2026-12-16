//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`super::Bb1KemCapability`] constructor, decoded parameter-set, setup, and bound-identity types.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};
use hash_to_scalar_capability::scalar_hash_trait::{
    AlgorithmIdParams, AlgorithmIdPayload, HashToScalarAlgorithmId, IHashToScalarCapability,
};
use pairing_capability::pairing_trait::{
    DeclarationParams, DeclarationPayload, EncodePointParams, EncodeSecretScalarParams,
    GroupConstantParams, GroupConstantPayload, GroupElementBuilderOverrides, GroupInspectPayload,
    GroupScalarMulParams, GroupScalarMulPayload, IPairingCapability, PairingCurveIdentifier,
    PairingScalarBuilderOverrides, SCALAR_CANONICAL_BYTES, ScalarInspectPayload,
    SourceGroupEncodingFormat, build_g1_element, build_g2_element, build_pairing_scalar,
};
use protocol_products::credential_forms::{CredentialForm, IdentityScope};

use super::interface::{Bb1KemCapability, Bb1KemCapabilityConstructorParams};
use super::interface_types::{Bb1BoundIdentity, Bb1DecodedParameterSet, Bb1SetupSuccessReturn};

const DEFAULT_U0_SEED: u64 = 13;
const DEFAULT_U1_SEED: u64 = 17;
const DEFAULT_ALPHA_SEED: u64 = 19;
const DEFAULT_IDENTITY_SCALAR_SEED: u64 = 23;
const DEFAULT_TARGET_F_I_SEED: u64 = 29;

const fn default_credential_form_for_curve(curve: PairingCurveIdentifier) -> CredentialForm {
    match curve {
        PairingCurveIdentifier::Bn254 => CredentialForm::BonehBoyenBn254Asset,
        PairingCurveIdentifier::Bls12_381 => CredentialForm::BonehBoyenBls12_381Asset,
    }
}

/// Optional field overrides for [`build_bb1_kem_capability_constructor_params`] and [`build_bb1_kem_capability`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bb1KemCapabilityConstructorParamsOverrides {
    /// Optional replacement `expected_curve`.
    pub expected_curve: Option<PairingCurveIdentifier>,
    /// Optional replacement `expected_hash_algorithm`.
    pub expected_hash_algorithm: Option<HashToScalarAlgorithmId>,
}

/// Builds curve- and hash-aligned [`Bb1KemCapabilityConstructorParams`] over handed `pairing` and `scalar_hash` collaborators.
#[must_use]
pub fn build_bb1_kem_capability_constructor_params<
    P: IPairingCapability,
    H: IHashToScalarCapability + 'static,
>(
    pairing: P,
    scalar_hash: H,
    overrides: Bb1KemCapabilityConstructorParamsOverrides,
) -> Bb1KemCapabilityConstructorParams<P, H> {
    let expected_curve = overrides.expected_curve.unwrap_or_else(|| {
        pairing
            .declaration(DeclarationParams, DeclarationPayload)
            .curve()
    });
    let expected_hash_algorithm = overrides
        .expected_hash_algorithm
        .unwrap_or_else(|| scalar_hash.algorithm_id(AlgorithmIdParams, AlgorithmIdPayload));
    Bb1KemCapabilityConstructorParams {
        expected_curve,
        expected_hash_algorithm,
        pairing,
        scalar_hash,
    }
}

/// Builds a validated [`Bb1KemCapability`] via [`Bb1KemCapability::try_new`].
#[must_use]
pub fn build_bb1_kem_capability<P: IPairingCapability, H: IHashToScalarCapability + 'static>(
    pairing: P,
    scalar_hash: H,
    overrides: Bb1KemCapabilityConstructorParamsOverrides,
) -> Bb1KemCapability<P, H> {
    Bb1KemCapability::try_new(build_bb1_kem_capability_constructor_params(
        pairing,
        scalar_hash,
        overrides,
    ))
    .expect("built Bb1KemCapabilityConstructorParams match handed collaborator declarations")
}

/// Generic optional field overrides for [`build_bb1_decoded_parameter_set`] without `Default` bounds on `G1` or `G2`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bb1DecodedParameterSetOverrides<G1, G2> {
    /// Optional replacement [`CredentialForm`].
    pub credential_form: Option<CredentialForm>,
    /// Optional replacement [`IdentityScope`].
    pub identity_scope: Option<IdentityScope>,
    /// Optional replacement [`PairingCurveIdentifier`].
    pub curve: Option<PairingCurveIdentifier>,
    /// Optional replacement `G1` generator `g1`.
    pub g1: Option<G1>,
    /// Optional replacement `G1` public generator `u0`.
    pub u0: Option<G1>,
    /// Optional replacement `G1` public generator `u1`.
    pub u1: Option<G1>,
    /// Optional replacement `G2` generator `g2`.
    pub g2: Option<G2>,
    /// Optional replacement `G2` issuer public key `hpub`.
    pub hpub: Option<G2>,
}

impl<G1, G2> Default for Bb1DecodedParameterSetOverrides<G1, G2> {
    fn default() -> Self {
        Self {
            credential_form: None,
            identity_scope: None,
            curve: None,
            g1: None,
            u0: None,
            u1: None,
            g2: None,
            hpub: None,
        }
    }
}

/// Builds a valid [`Bb1DecodedParameterSet`] over `pairing`.
#[must_use]
pub fn build_bb1_decoded_parameter_set<P: IPairingCapability>(
    pairing: &P,
    overrides: Bb1DecodedParameterSetOverrides<P::G1Element, P::G2Element>,
) -> Bb1DecodedParameterSet<P::G1Element, P::G2Element> {
    let curve = overrides.curve.unwrap_or_else(|| {
        pairing
            .declaration(DeclarationParams, DeclarationPayload)
            .curve()
    });
    let credential_form = overrides
        .credential_form
        .unwrap_or_else(|| default_credential_form_for_curve(curve));
    let identity_scope = overrides
        .identity_scope
        .unwrap_or_else(|| credential_form.identity_scope());
    Bb1DecodedParameterSet {
        credential_form,
        identity_scope,
        curve,
        g1: overrides
            .g1
            .unwrap_or_else(|| pairing.g1_generator(GroupConstantParams, GroupConstantPayload)),
        u0: overrides.u0.unwrap_or_else(|| {
            build_g1_element(
                pairing,
                GroupElementBuilderOverrides {
                    seed: Some(DEFAULT_U0_SEED),
                },
            )
        }),
        u1: overrides.u1.unwrap_or_else(|| {
            build_g1_element(
                pairing,
                GroupElementBuilderOverrides {
                    seed: Some(DEFAULT_U1_SEED),
                },
            )
        }),
        g2: overrides
            .g2
            .unwrap_or_else(|| pairing.g2_generator(GroupConstantParams, GroupConstantPayload)),
        hpub: overrides.hpub.unwrap_or_else(|| {
            build_g2_element(
                pairing,
                GroupElementBuilderOverrides {
                    seed: Some(DEFAULT_ALPHA_SEED),
                },
            )
        }),
    }
}

/// Generic optional field overrides for [`build_bb1_setup_success_return`] without `Default` bounds on `G1` or `G2`.
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct Bb1SetupSuccessReturnOverrides<G1, G2> {
    /// Optional replacement [`CredentialForm`].
    pub credential_form: Option<CredentialForm>,
    /// Optional replacement [`IdentityScope`].
    pub identity_scope: Option<IdentityScope>,
    /// Optional replacement [`PairingCurveIdentifier`].
    pub curve: Option<PairingCurveIdentifier>,
    /// Optional replacement `G1` generator `g1`.
    pub g1: Option<G1>,
    /// Optional replacement `G1` generator `u0`.
    pub u0: Option<G1>,
    /// Optional replacement `G1` generator `u1`.
    pub u1: Option<G1>,
    /// Optional replacement `G2` generator `g2`.
    pub g2: Option<G2>,
    /// Optional replacement `G2` issuer public key `hpub`.
    pub hpub: Option<G2>,
    /// Optional replacement EVM encoding of `g1`.
    pub g1_evm_bytes: Option<Vec<u8>>,
    /// Optional replacement EVM encoding of `u0`.
    pub u0_evm_bytes: Option<Vec<u8>>,
    /// Optional replacement EVM encoding of `u1`.
    pub u1_evm_bytes: Option<Vec<u8>>,
    /// Optional replacement EVM encoding of `g2`.
    pub g2_evm_bytes: Option<Vec<u8>>,
    /// Optional replacement EVM encoding of `hpub`.
    pub hpub_evm_bytes: Option<Vec<u8>>,
    /// Optional replacement `master_scalar_alpha`.
    pub master_scalar_alpha: Option<SecretWrapper>,
}

impl<G1, G2> Default for Bb1SetupSuccessReturnOverrides<G1, G2> {
    fn default() -> Self {
        Self {
            credential_form: None,
            identity_scope: None,
            curve: None,
            g1: None,
            u0: None,
            u1: None,
            g2: None,
            hpub: None,
            g1_evm_bytes: None,
            u0_evm_bytes: None,
            u1_evm_bytes: None,
            g2_evm_bytes: None,
            hpub_evm_bytes: None,
            master_scalar_alpha: None,
        }
    }
}

/// Builds a coherent [`Bb1SetupSuccessReturn`] over `pairing` where `hpub == g2^alpha`.
#[must_use]
pub fn build_bb1_setup_success_return<P: IPairingCapability>(
    pairing: &P,
    overrides: Bb1SetupSuccessReturnOverrides<P::G1Element, P::G2Element>,
) -> Bb1SetupSuccessReturn<P::G1Element, P::G2Element> {
    let curve = overrides.curve.unwrap_or_else(|| {
        pairing
            .declaration(DeclarationParams, DeclarationPayload)
            .curve()
    });
    let credential_form = overrides
        .credential_form
        .unwrap_or_else(|| default_credential_form_for_curve(curve));
    let identity_scope = overrides
        .identity_scope
        .unwrap_or_else(|| credential_form.identity_scope());
    let alpha = build_pairing_scalar(
        pairing,
        PairingScalarBuilderOverrides {
            seed: Some(DEFAULT_ALPHA_SEED),
        },
    );
    let g1 = overrides
        .g1
        .unwrap_or_else(|| pairing.g1_generator(GroupConstantParams, GroupConstantPayload));
    let u0 = overrides.u0.unwrap_or_else(|| {
        build_g1_element(
            pairing,
            GroupElementBuilderOverrides {
                seed: Some(DEFAULT_U0_SEED),
            },
        )
    });
    let u1 = overrides.u1.unwrap_or_else(|| {
        build_g1_element(
            pairing,
            GroupElementBuilderOverrides {
                seed: Some(DEFAULT_U1_SEED),
            },
        )
    });
    let g2 = overrides
        .g2
        .unwrap_or_else(|| pairing.g2_generator(GroupConstantParams, GroupConstantPayload));
    let hpub = overrides.hpub.unwrap_or_else(|| {
        pairing.g2_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &g2,
                scalar: &alpha,
            },
        )
    });
    let evm_encode = EncodePointParams {
        format: SourceGroupEncodingFormat::EvmPrecompile,
    };
    let g1_evm_bytes = overrides.g1_evm_bytes.unwrap_or_else(|| {
        pairing
            .encode_g1(evm_encode, GroupInspectPayload { element: &g1 })
            .bytes
    });
    let u0_evm_bytes = overrides.u0_evm_bytes.unwrap_or_else(|| {
        pairing
            .encode_g1(evm_encode, GroupInspectPayload { element: &u0 })
            .bytes
    });
    let u1_evm_bytes = overrides.u1_evm_bytes.unwrap_or_else(|| {
        pairing
            .encode_g1(evm_encode, GroupInspectPayload { element: &u1 })
            .bytes
    });
    let g2_evm_bytes = overrides.g2_evm_bytes.unwrap_or_else(|| {
        pairing
            .encode_g2(evm_encode, GroupInspectPayload { element: &g2 })
            .bytes
    });
    let hpub_evm_bytes = overrides.hpub_evm_bytes.unwrap_or_else(|| {
        pairing
            .encode_g2(evm_encode, GroupInspectPayload { element: &hpub })
            .bytes
    });
    let master_scalar_alpha = overrides.master_scalar_alpha.unwrap_or_else(|| {
        pairing
            .encode_secret_scalar(
                EncodeSecretScalarParams {
                    form_descriptor: SecretFormDescriptor::IssuanceSecret {
                        declared_byte_length: SCALAR_CANONICAL_BYTES,
                    },
                },
                ScalarInspectPayload { scalar: &alpha },
            )
            .expect("32-byte IssuanceSecret form descriptor encodes valid canonical scalar")
    });
    Bb1SetupSuccessReturn {
        credential_form,
        identity_scope,
        curve,
        g1,
        u0,
        u1,
        g2,
        hpub,
        g1_evm_bytes,
        u0_evm_bytes,
        u1_evm_bytes,
        g2_evm_bytes,
        hpub_evm_bytes,
        master_scalar_alpha,
    }
}

/// Generic optional field overrides for [`build_bb1_bound_identity`] without `Default` bounds on `S` or `G1`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bb1BoundIdentityOverrides<S, G1> {
    /// Optional replacement [`CredentialForm`].
    pub credential_form: Option<CredentialForm>,
    /// Optional replacement [`IdentityScope`].
    pub identity_scope: Option<IdentityScope>,
    /// Optional replacement [`PairingCurveIdentifier`].
    pub curve: Option<PairingCurveIdentifier>,
    /// Optional replacement scalar `I`.
    pub identity_scalar_i: Option<S>,
    /// Optional replacement target point `F_I`.
    pub target_point_f_i: Option<G1>,
    /// Optional replacement EVM encoding of `target_point_f_i`.
    pub target_point_f_i_evm_bytes: Option<Vec<u8>>,
}

impl<S, G1> Default for Bb1BoundIdentityOverrides<S, G1> {
    fn default() -> Self {
        Self {
            credential_form: None,
            identity_scope: None,
            curve: None,
            identity_scalar_i: None,
            target_point_f_i: None,
            target_point_f_i_evm_bytes: None,
        }
    }
}

/// Builds a valid [`Bb1BoundIdentity`] over `pairing`.
#[must_use]
pub fn build_bb1_bound_identity<P: IPairingCapability>(
    pairing: &P,
    overrides: Bb1BoundIdentityOverrides<P::Scalar, P::G1Element>,
) -> Bb1BoundIdentity<P::Scalar, P::G1Element> {
    let curve = overrides.curve.unwrap_or_else(|| {
        pairing
            .declaration(DeclarationParams, DeclarationPayload)
            .curve()
    });
    let credential_form = overrides
        .credential_form
        .unwrap_or_else(|| default_credential_form_for_curve(curve));
    let identity_scope = overrides
        .identity_scope
        .unwrap_or_else(|| credential_form.identity_scope());
    let identity_scalar_i = overrides.identity_scalar_i.unwrap_or_else(|| {
        build_pairing_scalar(
            pairing,
            PairingScalarBuilderOverrides {
                seed: Some(DEFAULT_IDENTITY_SCALAR_SEED),
            },
        )
    });
    let target_point_f_i = overrides.target_point_f_i.unwrap_or_else(|| {
        build_g1_element(
            pairing,
            GroupElementBuilderOverrides {
                seed: Some(DEFAULT_TARGET_F_I_SEED),
            },
        )
    });
    let target_point_f_i_evm_bytes = overrides.target_point_f_i_evm_bytes.unwrap_or_else(|| {
        pairing
            .encode_g1(
                EncodePointParams {
                    format: SourceGroupEncodingFormat::EvmPrecompile,
                },
                GroupInspectPayload {
                    element: &target_point_f_i,
                },
            )
            .bytes
    });
    Bb1BoundIdentity {
        credential_form,
        identity_scope,
        curve,
        identity_scalar_i,
        target_point_f_i,
        target_point_f_i_evm_bytes,
    }
}
