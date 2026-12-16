//! Reusable `test-support` `Overrides` and `build_*` builders for [`SchnorrPopProofMaterial`], [`SchnorrPopVerifiedOutput`], and [`ElGamalCredentialMaterial`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use pairing_capability::pairing_trait::{
    DeclarationParams, DeclarationPayload, EncodePointParams, EncodeScalarParams,
    GroupElementBuilderOverrides, GroupInspectPayload, IPairingCapability, PairingCurveIdentifier,
    PairingScalarBuilderOverrides, PairingVerifierFormIdentifier, SCALAR_CANONICAL_BYTES,
    ScalarInspectPayload, SourceGroupEncodingFormat, build_g1_element, build_g2_element,
    build_pairing_scalar,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;

use super::interface::BYTES64_DIGEST_LENGTH;
use super::interface_material::{
    ElGamalCredentialMaterial, SchnorrPopProofMaterial, SchnorrPopVerifiedOutput,
};
use super::mock::{
    DEFAULT_PUBLIC_KEY_DIGEST_BYTE, default_algebra_for_curve, default_credential_form_for_curve,
};

const DEFAULT_POP_R1_SEED: u64 = 13;
const DEFAULT_POP_S1_SEED: u64 = 17;
const DEFAULT_POP_R2_SEED: u64 = 19;
const DEFAULT_POP_S2_SEED: u64 = 23;
const DEFAULT_CHALLENGE_BYTE: u8 = 0x1D;
const DEFAULT_CREDENTIAL_A_SEED: u64 = 29;
const DEFAULT_CREDENTIAL_B_SEED: u64 = 31;

/// Optional field overrides for [`build_schnorr_pop_proof_material`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrPopProofMaterialOverrides<G1, G2, S> {
    /// Optional replacement `curve`.
    pub curve: Option<PairingCurveIdentifier>,
    /// Optional replacement `envelope_algebra`.
    pub envelope_algebra: Option<EnvelopeAlgebraIdentifier>,
    /// Optional replacement `public_key_digest`.
    pub public_key_digest: Option<[u8; BYTES64_DIGEST_LENGTH]>,
    /// Optional replacement `commitment_r1_g1`.
    pub commitment_r1_g1: Option<G1>,
    /// Optional replacement `response_s1`.
    pub response_s1: Option<S>,
    /// Optional replacement `commitment_r2_g2`.
    pub commitment_r2_g2: Option<G2>,
    /// Optional replacement `response_s2`.
    pub response_s2: Option<S>,
    /// Optional replacement `commitment_r1_g1_evm_bytes`.
    pub commitment_r1_g1_evm_bytes: Option<Vec<u8>>,
    /// Optional replacement `response_s1_be_bytes`.
    pub response_s1_be_bytes: Option<[u8; SCALAR_CANONICAL_BYTES]>,
    /// Optional replacement `commitment_r2_g2_evm_bytes`.
    pub commitment_r2_g2_evm_bytes: Option<Vec<u8>>,
    /// Optional replacement `response_s2_be_bytes`.
    pub response_s2_be_bytes: Option<[u8; SCALAR_CANONICAL_BYTES]>,
}

impl<G1, G2, S> Default for SchnorrPopProofMaterialOverrides<G1, G2, S> {
    fn default() -> Self {
        Self {
            curve: None,
            envelope_algebra: None,
            public_key_digest: None,
            commitment_r1_g1: None,
            response_s1: None,
            commitment_r2_g2: None,
            response_s2: None,
            commitment_r1_g1_evm_bytes: None,
            response_s1_be_bytes: None,
            commitment_r2_g2_evm_bytes: None,
            response_s2_be_bytes: None,
        }
    }
}

/// Builds encoding-consistent [`SchnorrPopProofMaterial`] over handed `pairing`.
#[must_use]
pub fn build_schnorr_pop_proof_material<P: IPairingCapability>(
    pairing: &P,
    overrides: SchnorrPopProofMaterialOverrides<P::G1Element, P::G2Element, P::Scalar>,
) -> SchnorrPopProofMaterial<P::G1Element, P::G2Element, P::Scalar> {
    let decl_curve = pairing
        .declaration(DeclarationParams, DeclarationPayload)
        .curve();
    let curve = overrides.curve.unwrap_or(decl_curve);
    let envelope_algebra = overrides
        .envelope_algebra
        .unwrap_or_else(|| default_algebra_for_curve(curve));
    let commitment_r1_g1 = overrides.commitment_r1_g1.unwrap_or_else(|| {
        build_g1_element(
            pairing,
            GroupElementBuilderOverrides {
                seed: Some(DEFAULT_POP_R1_SEED),
            },
        )
    });
    let response_s1 = overrides.response_s1.unwrap_or_else(|| {
        build_pairing_scalar(
            pairing,
            PairingScalarBuilderOverrides {
                seed: Some(DEFAULT_POP_S1_SEED),
            },
        )
    });
    let commitment_r2_g2 = overrides.commitment_r2_g2.unwrap_or_else(|| {
        build_g2_element(
            pairing,
            GroupElementBuilderOverrides {
                seed: Some(DEFAULT_POP_R2_SEED),
            },
        )
    });
    let response_s2 = overrides.response_s2.unwrap_or_else(|| {
        build_pairing_scalar(
            pairing,
            PairingScalarBuilderOverrides {
                seed: Some(DEFAULT_POP_S2_SEED),
            },
        )
    });
    let commitment_r1_g1_evm_bytes = overrides.commitment_r1_g1_evm_bytes.unwrap_or_else(|| {
        pairing
            .encode_g1(
                EncodePointParams {
                    format: SourceGroupEncodingFormat::EvmPrecompile,
                },
                GroupInspectPayload {
                    element: &commitment_r1_g1,
                },
            )
            .bytes
    });
    let response_s1_be_bytes = overrides.response_s1_be_bytes.unwrap_or_else(|| {
        pairing
            .encode_scalar(
                EncodeScalarParams,
                ScalarInspectPayload {
                    scalar: &response_s1,
                },
            )
            .bytes
    });
    let commitment_r2_g2_evm_bytes = overrides.commitment_r2_g2_evm_bytes.unwrap_or_else(|| {
        pairing
            .encode_g2(
                EncodePointParams {
                    format: SourceGroupEncodingFormat::EvmPrecompile,
                },
                GroupInspectPayload {
                    element: &commitment_r2_g2,
                },
            )
            .bytes
    });
    let response_s2_be_bytes = overrides.response_s2_be_bytes.unwrap_or_else(|| {
        pairing
            .encode_scalar(
                EncodeScalarParams,
                ScalarInspectPayload {
                    scalar: &response_s2,
                },
            )
            .bytes
    });
    SchnorrPopProofMaterial {
        curve,
        envelope_algebra,
        public_key_digest: overrides
            .public_key_digest
            .unwrap_or([DEFAULT_PUBLIC_KEY_DIGEST_BYTE; BYTES64_DIGEST_LENGTH]),
        commitment_r1_g1,
        response_s1,
        commitment_r2_g2,
        response_s2,
        commitment_r1_g1_evm_bytes,
        response_s1_be_bytes,
        commitment_r2_g2_evm_bytes,
        response_s2_be_bytes,
    }
}

/// Optional field overrides for [`build_schnorr_pop_verified_output`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SchnorrPopVerifiedOutputOverrides {
    /// Optional replacement `curve`.
    pub curve: Option<PairingCurveIdentifier>,
    /// Optional replacement `envelope_algebra`.
    pub envelope_algebra: Option<EnvelopeAlgebraIdentifier>,
    /// Optional replacement `verifier_form`.
    pub verifier_form: Option<PairingVerifierFormIdentifier>,
    /// Optional replacement `challenge_be_bytes`.
    pub challenge_be_bytes: Option<[u8; SCALAR_CANONICAL_BYTES]>,
}

/// Builds a curve-consistent [`SchnorrPopVerifiedOutput`] (`Bn254` by default).
#[must_use]
pub fn build_schnorr_pop_verified_output(
    overrides: SchnorrPopVerifiedOutputOverrides,
) -> SchnorrPopVerifiedOutput {
    let curve = overrides.curve.unwrap_or(PairingCurveIdentifier::Bn254);
    SchnorrPopVerifiedOutput {
        curve,
        envelope_algebra: overrides
            .envelope_algebra
            .unwrap_or_else(|| default_algebra_for_curve(curve)),
        verifier_form: overrides
            .verifier_form
            .unwrap_or_else(|| curve.verifier_form()),
        challenge_be_bytes: overrides
            .challenge_be_bytes
            .unwrap_or([DEFAULT_CHALLENGE_BYTE; SCALAR_CANONICAL_BYTES]),
    }
}

/// Optional field overrides for [`build_elgamal_credential_material`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElGamalCredentialMaterialOverrides<G1, G2> {
    /// Optional replacement `curve`.
    pub curve: Option<PairingCurveIdentifier>,
    /// Optional replacement `credential_form`.
    pub credential_form: Option<CredentialForm>,
    /// Optional replacement `point_a_g1`.
    pub point_a_g1: Option<G1>,
    /// Optional replacement `point_b_g2`.
    pub point_b_g2: Option<G2>,
    /// Optional replacement `point_a_g1_secret`.
    pub point_a_g1_secret: Option<SecretWrapper>,
    /// Optional replacement `point_b_g2_secret`.
    pub point_b_g2_secret: Option<SecretWrapper>,
}

impl<G1, G2> Default for ElGamalCredentialMaterialOverrides<G1, G2> {
    fn default() -> Self {
        Self {
            curve: None,
            credential_form: None,
            point_a_g1: None,
            point_b_g2: None,
            point_a_g1_secret: None,
            point_b_g2_secret: None,
        }
    }
}

/// Builds a valid curve-consistent [`ElGamalCredentialMaterial`] over handed `pairing`.
#[must_use]
pub fn build_elgamal_credential_material<P: IPairingCapability>(
    pairing: &P,
    overrides: ElGamalCredentialMaterialOverrides<P::G1Element, P::G2Element>,
) -> ElGamalCredentialMaterial<P::G1Element, P::G2Element> {
    let decl_curve = pairing
        .declaration(DeclarationParams, DeclarationPayload)
        .curve();
    let curve = overrides.curve.unwrap_or(decl_curve);
    let credential_form = overrides
        .credential_form
        .unwrap_or_else(|| default_credential_form_for_curve(curve));
    let point_a_g1 = overrides.point_a_g1.unwrap_or_else(|| {
        build_g1_element(
            pairing,
            GroupElementBuilderOverrides {
                seed: Some(DEFAULT_CREDENTIAL_A_SEED),
            },
        )
    });
    let point_b_g2 = overrides.point_b_g2.unwrap_or_else(|| {
        build_g2_element(
            pairing,
            GroupElementBuilderOverrides {
                seed: Some(DEFAULT_CREDENTIAL_B_SEED),
            },
        )
    });
    let point_a_g1_secret = overrides.point_a_g1_secret.unwrap_or_else(|| {
        let a_bytes = pairing
            .encode_g1(
                EncodePointParams {
                    format: SourceGroupEncodingFormat::EvmPrecompile,
                },
                GroupInspectPayload {
                    element: &point_a_g1,
                },
            )
            .bytes;
        let declared_byte_length = a_bytes.len();
        build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::DecryptedCredential {
                declared_byte_length,
            }),
            secret_bytes: Some(a_bytes),
        })
    });
    let point_b_g2_secret = overrides.point_b_g2_secret.unwrap_or_else(|| {
        let b_bytes = pairing
            .encode_g2(
                EncodePointParams {
                    format: SourceGroupEncodingFormat::EvmPrecompile,
                },
                GroupInspectPayload {
                    element: &point_b_g2,
                },
            )
            .bytes;
        let declared_byte_length = b_bytes.len();
        build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::DecryptedCredential {
                declared_byte_length,
            }),
            secret_bytes: Some(b_bytes),
        })
    });
    ElGamalCredentialMaterial {
        curve,
        credential_form,
        point_a_g1,
        point_b_g2,
        point_a_g1_secret,
        point_b_g2_secret,
    }
}
