//! Shared `BLS12-381` `arkworks` pairing and product construction helpers for [`super::mock_sample_source`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use hash_to_scalar_capability::keccak256_scalar::{
    Keccak256ScalarHasher, Keccak256ScalarHasherConstructorParams,
};
use hash_to_scalar_capability::scalar_hash_trait::HashToScalarAlgorithmId;
use pairing_capability::bls12_381_arkworks::{
    Bls12_381ArkworksCapability, Bls12_381ArkworksConstructorParams,
};
use pairing_capability::pairing_trait::{
    DecodeScalarParams, DecodeScalarPayload, EncodePointParams, GroupBinaryParams,
    GroupBinaryPayload, GroupConstantParams, GroupConstantPayload, GroupInspectPayload,
    GroupScalarMulParams, GroupScalarMulPayload, IPairingCapability, PairingCurveIdentifier,
    SCALAR_CANONICAL_BYTES, ScalarZeroPolicy, SourceGroupEncodingFormat,
};
use pairing_protocol_capability::schnorr_prover::{
    SchnorrProverCapability, SchnorrProverCapabilityConstructorParams,
};
use protocol_products::credential_forms::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES,
    BonehBoyenBls12_381ParameterSetMaterialView, CredentialForm, PAIRING_SCALAR_BYTES,
    ParameterSetFormDescriptor, ParameterSetProduct, ParameterSetProductConstructorParams,
    ParameterSetView,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, EVM_PRINCIPAL_ID_BYTES,
    EVM_UINT256_ENTITLEMENT_ID_BYTES, EntitlementId, EntitlementIdConstructorParams,
    EntitlementIdFormDescriptor, EntitlementIdView, EvmBytes20PrincipalView,
    EvmUint256EntitlementView, IntervalIndex, IntervalIndexConstructorParams,
    IntervalIndexFormDescriptor, IntervalIndexView, ParameterSetDigest, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
};
use protocol_products::envelope_and_pop_forms::{
    ElGamalBls12_381EnvelopeView, ElGamalBls12_381PublicKeyView, ElGamalRecipientSecretKeyView,
    ElGamalWrapCoinsView, EnvelopeProduct, EnvelopeProductConstructorParams,
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProduct,
    EnvelopePublicKeyProductConstructorParams, EnvelopePublicKeyView,
    EnvelopeSecretKeyFormDescriptor, EnvelopeSecretKeyProduct,
    EnvelopeSecretKeyProductConstructorParams, EnvelopeSecretKeyView, EnvelopeView,
    WrapCoinsFormDescriptor, WrapCoinsProduct, WrapCoinsProductConstructorParams, WrapCoinsView,
};

pub(super) fn make_prover()
-> SchnorrProverCapability<Bls12_381ArkworksCapability, Keccak256ScalarHasher> {
    let pairing = Bls12_381ArkworksCapability::try_new(Bls12_381ArkworksConstructorParams)
        .expect("BLS12-381 arkworks capability initializes");
    SchnorrProverCapability::try_new(SchnorrProverCapabilityConstructorParams {
        expected_curve: PairingCurveIdentifier::Bls12_381,
        expected_scalar_hash_algorithm: HashToScalarAlgorithmId::Keccak256,
        pairing,
        scalar_hash: Keccak256ScalarHasher::new(Keccak256ScalarHasherConstructorParams),
    })
    .expect("BLS12-381 Schnorr prover initializes")
}

pub(super) fn scalar_bytes_from_seed(seed: u64, slot: u8) -> [u8; SCALAR_CANONICAL_BYTES] {
    let mut bytes = [0_u8; SCALAR_CANONICAL_BYTES];
    let mixed = seed
        .wrapping_mul(0x9E37_79B9_7F4A_7C15_u64)
        .wrapping_add(u64::from(slot).wrapping_mul(0xBF58_476D_1CE4_E5B9_u64))
        .wrapping_add(1_u64);
    bytes[16..24].copy_from_slice(&mixed.to_be_bytes());
    bytes[24..31].copy_from_slice(&mixed.rotate_left(19).to_be_bytes()[..7]);
    bytes[31] = slot.wrapping_mul(2).wrapping_add(1);
    bytes
}

pub(super) fn decode_nonzero_scalar(
    pairing: &Bls12_381ArkworksCapability,
    bytes: &[u8; SCALAR_CANONICAL_BYTES],
) -> <Bls12_381ArkworksCapability as IPairingCapability>::Scalar {
    pairing
        .decode_scalar(
            DecodeScalarParams {
                zero_policy: ScalarZeroPolicy::Reject,
            },
            DecodeScalarPayload { bytes },
        )
        .expect("canonical nonzero BLS12-381 scalar")
}

pub(super) fn encode_g1_fixed(
    pairing: &Bls12_381ArkworksCapability,
    element: &<Bls12_381ArkworksCapability as IPairingCapability>::G1Element,
) -> [u8; BLS12_381_EIP2537_G1_BYTES] {
    let encoded = pairing.encode_g1(
        EncodePointParams {
            format: SourceGroupEncodingFormat::EvmPrecompile,
        },
        GroupInspectPayload { element },
    );
    encoded
        .bytes
        .try_into()
        .expect("EIP-2537 G1 encoding is 128 bytes")
}

pub(super) fn encode_g2_fixed(
    pairing: &Bls12_381ArkworksCapability,
    element: &<Bls12_381ArkworksCapability as IPairingCapability>::G2Element,
) -> [u8; BLS12_381_EIP2537_G2_BYTES] {
    let encoded = pairing.encode_g2(
        EncodePointParams {
            format: SourceGroupEncodingFormat::EvmPrecompile,
        },
        GroupInspectPayload { element },
    );
    encoded
        .bytes
        .try_into()
        .expect("EIP-2537 G2 encoding is 256 bytes")
}

pub(super) fn fill_nonzero_bytes<const N: usize>(seed: u64, tag: u8) -> [u8; N] {
    let mut out = [0_u8; N];
    let low = (seed % 200)
        .wrapping_add(u64::from(tag))
        .wrapping_add(1)
        .to_be_bytes()[7];
    let val = if low == 0 { 1 } else { low };
    out.fill(val);
    out[0] = tag.max(1);
    out
}

pub(super) fn wrap_scalar(
    kind: SecretFormDescriptor,
    bytes: [u8; PAIRING_SCALAR_BYTES],
) -> SecretWrapper {
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(kind),
        secret_bytes: Some(bytes.to_vec()),
    })
}

pub(super) fn make_evm_principal(bytes: [u8; EVM_PRINCIPAL_ID_BYTES]) -> PrincipalId {
    PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes }),
    })
    .expect("valid EVM principal")
}

pub(super) fn make_evm_entitlement(bytes: [u8; EVM_UINT256_ENTITLEMENT_ID_BYTES]) -> EntitlementId {
    EntitlementId::try_new(EntitlementIdConstructorParams {
        form_descriptor: EntitlementIdFormDescriptor::EvmUint256,
        view: EntitlementIdView::EvmUint256(EvmUint256EntitlementView { bytes }),
    })
    .expect("valid EVM entitlement")
}

pub(super) fn make_interval(form: IntervalIndexFormDescriptor, interval: u64) -> IntervalIndex {
    IntervalIndex::try_new(IntervalIndexConstructorParams {
        form_descriptor: form,
        view: IntervalIndexView { interval },
    })
    .expect("valid interval index")
}

pub(super) fn build_parameter_set(
    pairing: &Bls12_381ArkworksCapability,
    credential_form: CredentialForm,
    digest: ParameterSetDigest,
    seed: u64,
) -> (ParameterSetProduct, [u8; SCALAR_CANONICAL_BYTES]) {
    let g1 = pairing.g1_generator(GroupConstantParams, GroupConstantPayload);
    let g2 = pairing.g2_generator(GroupConstantParams, GroupConstantPayload);
    let u0_s = decode_nonzero_scalar(pairing, &scalar_bytes_from_seed(seed, 1));
    let u1_s = decode_nonzero_scalar(pairing, &scalar_bytes_from_seed(seed, 2));
    let alpha_bytes = scalar_bytes_from_seed(seed, 3);
    let alpha = decode_nonzero_scalar(pairing, &alpha_bytes);

    let u0 = pairing.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g1,
            scalar: &u0_s,
        },
    );
    let u1 = pairing.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g1,
            scalar: &u1_s,
        },
    );
    let hpub = pairing.g2_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g2,
            scalar: &alpha,
        },
    );
    let material = BonehBoyenBls12_381ParameterSetMaterialView {
        parameter_set_digest: digest,
        g1: encode_g1_fixed(pairing, &g1),
        u0: encode_g1_fixed(pairing, &u0),
        u1: encode_g1_fixed(pairing, &u1),
        g2: encode_g2_fixed(pairing, &g2),
        hpub: encode_g2_fixed(pairing, &hpub),
    };
    let (form_descriptor, view) = match credential_form {
        CredentialForm::BonehBoyenBls12_381Entitlement => (
            ParameterSetFormDescriptor::BonehBoyenBls12_381Entitlement,
            ParameterSetView::BonehBoyenBls12_381Entitlement(material),
        ),
        CredentialForm::BonehBoyenBls12_381Asset
        | CredentialForm::BonehBoyenBn254Asset
        | CredentialForm::BonehBoyenBn254Entitlement
        | CredentialForm::C12MpCat5Asset
        | CredentialForm::C12MpCat3Asset
        | CredentialForm::AlternativeDDualEntitlement => (
            ParameterSetFormDescriptor::BonehBoyenBls12_381Asset,
            ParameterSetView::BonehBoyenBls12_381Asset(material),
        ),
    };
    let product = ParameterSetProduct::try_new(ParameterSetProductConstructorParams {
        form_descriptor,
        view,
    })
    .expect("valid BLS12-381 ParameterSetProduct");
    (product, alpha_bytes)
}

pub(super) fn build_envelope_keypair(
    pairing: &Bls12_381ArkworksCapability,
    suite_id: CompatibilitySuiteId,
    seed: u64,
    x_slot: u8,
    y_slot: u8,
) -> (
    EnvelopePublicKeyProduct,
    EnvelopeSecretKeyProduct,
    <Bls12_381ArkworksCapability as IPairingCapability>::G1Element,
    <Bls12_381ArkworksCapability as IPairingCapability>::G2Element,
) {
    let g1 = pairing.g1_generator(GroupConstantParams, GroupConstantPayload);
    let g2 = pairing.g2_generator(GroupConstantParams, GroupConstantPayload);
    let x_bytes = scalar_bytes_from_seed(seed, x_slot);
    let y_bytes = scalar_bytes_from_seed(seed, y_slot);
    let x = decode_nonzero_scalar(pairing, &x_bytes);
    let y = decode_nonzero_scalar(pairing, &y_bytes);
    let pk1 = pairing.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g1,
            scalar: &x,
        },
    );
    let pk2 = pairing.g2_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g2,
            scalar: &y,
        },
    );
    let pk = EnvelopePublicKeyProduct::try_new(EnvelopePublicKeyProductConstructorParams {
        form_descriptor: EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
        view: EnvelopePublicKeyView::ElGamalBls12_381Recipient(ElGamalBls12_381PublicKeyView {
            suite_id: suite_id.clone(),
            pk1_g1: encode_g1_fixed(pairing, &pk1),
            pk2_g2: encode_g2_fixed(pairing, &pk2),
        }),
    })
    .expect("valid BLS12-381 recipient public key");
    let sk = EnvelopeSecretKeyProduct::try_new(EnvelopeSecretKeyProductConstructorParams {
        form_descriptor: EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient,
        view: EnvelopeSecretKeyView::ElGamalBls12_381Recipient(ElGamalRecipientSecretKeyView {
            suite_id,
            scalar_x: wrap_scalar(
                SecretFormDescriptor::RecipientEnvelopeSecret {
                    declared_byte_length: PAIRING_SCALAR_BYTES,
                },
                x_bytes,
            ),
            scalar_y: wrap_scalar(
                SecretFormDescriptor::RecipientEnvelopeSecret {
                    declared_byte_length: PAIRING_SCALAR_BYTES,
                },
                y_bytes,
            ),
        }),
    })
    .expect("valid BLS12-381 recipient secret key");
    (pk, sk, pk1, pk2)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_wrapped_envelope(
    pairing: &Bls12_381ArkworksCapability,
    credential_form: CredentialForm,
    digest: ParameterSetDigest,
    pk_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    pk1: &<Bls12_381ArkworksCapability as IPairingCapability>::G1Element,
    pk2: &<Bls12_381ArkworksCapability as IPairingCapability>::G2Element,
    cred_a: &<Bls12_381ArkworksCapability as IPairingCapability>::G1Element,
    cred_b: &<Bls12_381ArkworksCapability as IPairingCapability>::G2Element,
    rho_bytes: &[u8; SCALAR_CANONICAL_BYTES],
    sigma_bytes: &[u8; SCALAR_CANONICAL_BYTES],
) -> EnvelopeProduct {
    let g1 = pairing.g1_generator(GroupConstantParams, GroupConstantPayload);
    let g2 = pairing.g2_generator(GroupConstantParams, GroupConstantPayload);
    let rho = decode_nonzero_scalar(pairing, rho_bytes);
    let sigma = decode_nonzero_scalar(pairing, sigma_bytes);
    let c1 = pairing.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g1,
            scalar: &rho,
        },
    );
    let pk1_rho = pairing.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: pk1,
            scalar: &rho,
        },
    );
    let c2 = pairing.g1_add(
        GroupBinaryParams,
        GroupBinaryPayload {
            lhs: cred_a,
            rhs: &pk1_rho,
        },
    );
    let d1 = pairing.g2_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g2,
            scalar: &sigma,
        },
    );
    let pk2_sigma = pairing.g2_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: pk2,
            scalar: &sigma,
        },
    );
    let d2 = pairing.g2_add(
        GroupBinaryParams,
        GroupBinaryPayload {
            lhs: cred_b,
            rhs: &pk2_sigma,
        },
    );
    let inner = ElGamalBls12_381EnvelopeView {
        credential_form,
        parameter_set_digest: digest,
        recipient_public_key_digest: pk_digest,
        c1_g1: encode_g1_fixed(pairing, &c1),
        c2_g1: encode_g1_fixed(pairing, &c2),
        d1_g2: encode_g2_fixed(pairing, &d1),
        d2_g2: encode_g2_fixed(pairing, &d2),
    };
    let (form_descriptor, view) = match credential_form {
        CredentialForm::BonehBoyenBls12_381Entitlement => (
            EnvelopeProductFormDescriptor::BonehBoyenBls12_381EntitlementElGamal,
            EnvelopeView::BonehBoyenBls12_381EntitlementElGamal(inner),
        ),
        CredentialForm::BonehBoyenBls12_381Asset
        | CredentialForm::BonehBoyenBn254Asset
        | CredentialForm::BonehBoyenBn254Entitlement
        | CredentialForm::C12MpCat5Asset
        | CredentialForm::C12MpCat3Asset
        | CredentialForm::AlternativeDDualEntitlement => (
            EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal,
            EnvelopeView::BonehBoyenBls12_381AssetElGamal(inner),
        ),
    };
    EnvelopeProduct::try_new(EnvelopeProductConstructorParams {
        form_descriptor,
        view,
    })
    .expect("valid BLS12-381 EnvelopeProduct")
}

pub(super) fn build_wrap_coins(
    credential_form: CredentialForm,
    digest: ParameterSetDigest,
    rho_bytes: [u8; SCALAR_CANONICAL_BYTES],
    sigma_bytes: [u8; SCALAR_CANONICAL_BYTES],
) -> WrapCoinsProduct {
    let inner = ElGamalWrapCoinsView {
        credential_form,
        parameter_set_digest: digest,
        coin_rho: wrap_scalar(
            SecretFormDescriptor::ProtocolWitness {
                declared_byte_length: PAIRING_SCALAR_BYTES,
            },
            rho_bytes,
        ),
        coin_sigma: wrap_scalar(
            SecretFormDescriptor::ProtocolWitness {
                declared_byte_length: PAIRING_SCALAR_BYTES,
            },
            sigma_bytes,
        ),
    };
    let (form_descriptor, view) = match credential_form {
        CredentialForm::BonehBoyenBls12_381Entitlement => (
            WrapCoinsFormDescriptor::BonehBoyenBls12_381EntitlementElGamal,
            WrapCoinsView::BonehBoyenBls12_381EntitlementElGamal(inner),
        ),
        CredentialForm::BonehBoyenBls12_381Asset
        | CredentialForm::BonehBoyenBn254Asset
        | CredentialForm::BonehBoyenBn254Entitlement
        | CredentialForm::C12MpCat5Asset
        | CredentialForm::C12MpCat3Asset
        | CredentialForm::AlternativeDDualEntitlement => (
            WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal,
            WrapCoinsView::BonehBoyenBls12_381AssetElGamal(inner),
        ),
    };
    WrapCoinsProduct::try_new(WrapCoinsProductConstructorParams {
        form_descriptor,
        view,
    })
    .expect("valid BLS12-381 WrapCoinsProduct")
}
