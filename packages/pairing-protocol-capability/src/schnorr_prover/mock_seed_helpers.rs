//! Internal seed-scalar, secret-wrapper, and parameter-set encoding helpers for `schnorr_prover` `test-support` fixture builders and conformance runners.

#![allow(clippy::expect_used, clippy::too_many_arguments)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use pairing_capability::pairing_trait::{
    DecodeScalarParams, DecodeScalarPayload, EncodePointParams, GroupConstantParams,
    GroupConstantPayload, GroupInspectPayload, IPairingCapability, SCALAR_CANONICAL_BYTES,
    ScalarZeroPolicy, SourceGroupEncodingFormat,
};
use protocol_products::credential_forms::{
    AlternativeDParameterSetMaterialViewOverrides,
    BonehBoyenBls12_381ParameterSetMaterialViewOverrides,
    BonehBoyenBn254ParameterSetMaterialViewOverrides, CredentialForm, ParameterSetFormDescriptor,
    ParameterSetProduct, ParameterSetProductConstructorParamsOverrides, ParameterSetView,
    build_alternative_d_parameter_set_material_view,
    build_boneh_boyen_bls12_381_parameter_set_material_view,
    build_boneh_boyen_bn254_parameter_set_material_view, build_parameter_set_product,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ParameterSetDigest, ParameterSetDigestConstructorParams,
    ParameterSetDigestFormDescriptor, ParameterSetDigestView,
};

use super::interface::SchnorrSecretSlot;

pub(super) fn seed_bytes32(low_byte: u8) -> [u8; SCALAR_CANONICAL_BYTES] {
    let mut bytes = [0_u8; SCALAR_CANONICAL_BYTES];
    let safe_byte = if low_byte == 0 { 1_u8 } else { low_byte };
    bytes[SCALAR_CANONICAL_BYTES.saturating_sub(1)] = safe_byte;
    bytes
}

pub(super) fn wrap_secret_for_slot(
    slot: SchnorrSecretSlot,
    bytes: [u8; SCALAR_CANONICAL_BYTES],
) -> SecretWrapper {
    let form = match slot {
        SchnorrSecretSlot::MintMasterAlpha => SecretFormDescriptor::ProtocolWitness {
            declared_byte_length: SCALAR_CANONICAL_BYTES,
        },
        SchnorrSecretSlot::MintIssuanceR
        | SchnorrSecretSlot::TransferAuthorScalarX
        | SchnorrSecretSlot::TransferAuthorScalarY
        | SchnorrSecretSlot::TransferRerandomizationS
        | SchnorrSecretSlot::WrapCoinRho
        | SchnorrSecretSlot::WrapCoinSigma
        | SchnorrSecretSlot::NonceAlpha
        | SchnorrSecretSlot::NonceIssuanceR
        | SchnorrSecretSlot::NonceAuthorX
        | SchnorrSecretSlot::NonceAuthorY
        | SchnorrSecretSlot::NonceRerandomizationS
        | SchnorrSecretSlot::NonceWrapRho
        | SchnorrSecretSlot::NonceWrapSigma => slot.canonical_secret_form(),
    };
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(form),
        secret_bytes: Some(bytes.to_vec()),
    })
}

pub(super) fn decode_seed_scalar<P: IPairingCapability>(
    pairing: &P,
    bytes: [u8; SCALAR_CANONICAL_BYTES],
) -> P::Scalar {
    pairing
        .decode_scalar(
            DecodeScalarParams {
                zero_policy: ScalarZeroPolicy::Reject,
            },
            DecodeScalarPayload { bytes: &bytes },
        )
        .expect("nonzero small seed byte is strictly less than curve scalar modulus")
}

pub(super) fn encode_parameter_set_from_points<P: IPairingCapability>(
    pairing: &P,
    credential_form: CredentialForm,
    digest_bytes: [u8; BYTES64_IDENTIFIER_BYTES],
    u0: &P::G1Element,
    u1: &P::G1Element,
    hpub: &P::G2Element,
) -> ParameterSetProduct {
    let g1 = pairing.g1_generator(GroupConstantParams, GroupConstantPayload);
    let g2 = pairing.g2_generator(GroupConstantParams, GroupConstantPayload);
    let fmt = EncodePointParams {
        format: SourceGroupEncodingFormat::EvmPrecompile,
    };
    let g1_b = pairing
        .encode_g1(fmt, GroupInspectPayload { element: &g1 })
        .bytes;
    let u0_b = pairing
        .encode_g1(fmt, GroupInspectPayload { element: u0 })
        .bytes;
    let u1_b = pairing
        .encode_g1(fmt, GroupInspectPayload { element: u1 })
        .bytes;
    let g2_b = pairing
        .encode_g2(fmt, GroupInspectPayload { element: &g2 })
        .bytes;
    let hpub_b = pairing
        .encode_g2(fmt, GroupInspectPayload { element: hpub })
        .bytes;
    let digest = ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
        form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        view: ParameterSetDigestView {
            bytes: digest_bytes,
        },
    })
    .expect("non-zero parameter_set_digest_bytes");
    let form_descriptor = ParameterSetFormDescriptor::from_credential_form(credential_form);
    let view = match credential_form {
        CredentialForm::BonehBoyenBls12_381Asset => ParameterSetView::BonehBoyenBls12_381Asset(
            build_boneh_boyen_bls12_381_parameter_set_material_view(
                BonehBoyenBls12_381ParameterSetMaterialViewOverrides {
                    parameter_set_digest: Some(digest),
                    g1: Some(<[u8; 128]>::try_from(g1_b.as_slice()).expect("128B G1")),
                    u0: Some(<[u8; 128]>::try_from(u0_b.as_slice()).expect("128B G1")),
                    u1: Some(<[u8; 128]>::try_from(u1_b.as_slice()).expect("128B G1")),
                    g2: Some(<[u8; 256]>::try_from(g2_b.as_slice()).expect("256B G2")),
                    hpub: Some(<[u8; 256]>::try_from(hpub_b.as_slice()).expect("256B G2")),
                },
            ),
        ),
        CredentialForm::BonehBoyenBls12_381Entitlement => {
            ParameterSetView::BonehBoyenBls12_381Entitlement(
                build_boneh_boyen_bls12_381_parameter_set_material_view(
                    BonehBoyenBls12_381ParameterSetMaterialViewOverrides {
                        parameter_set_digest: Some(digest),
                        g1: Some(<[u8; 128]>::try_from(g1_b.as_slice()).expect("128B G1")),
                        u0: Some(<[u8; 128]>::try_from(u0_b.as_slice()).expect("128B G1")),
                        u1: Some(<[u8; 128]>::try_from(u1_b.as_slice()).expect("128B G1")),
                        g2: Some(<[u8; 256]>::try_from(g2_b.as_slice()).expect("256B G2")),
                        hpub: Some(<[u8; 256]>::try_from(hpub_b.as_slice()).expect("256B G2")),
                    },
                ),
            )
        }
        CredentialForm::BonehBoyenBn254Asset => ParameterSetView::BonehBoyenBn254Asset(
            build_boneh_boyen_bn254_parameter_set_material_view(
                BonehBoyenBn254ParameterSetMaterialViewOverrides {
                    parameter_set_digest: Some(digest),
                    g1: Some(<[u8; 64]>::try_from(g1_b.as_slice()).expect("64B G1")),
                    u0: Some(<[u8; 64]>::try_from(u0_b.as_slice()).expect("64B G1")),
                    u1: Some(<[u8; 64]>::try_from(u1_b.as_slice()).expect("64B G1")),
                    g2: Some(<[u8; 128]>::try_from(g2_b.as_slice()).expect("128B G2")),
                    hpub: Some(<[u8; 128]>::try_from(hpub_b.as_slice()).expect("128B G2")),
                },
            ),
        ),
        CredentialForm::BonehBoyenBn254Entitlement => ParameterSetView::BonehBoyenBn254Entitlement(
            build_boneh_boyen_bn254_parameter_set_material_view(
                BonehBoyenBn254ParameterSetMaterialViewOverrides {
                    parameter_set_digest: Some(digest),
                    g1: Some(<[u8; 64]>::try_from(g1_b.as_slice()).expect("64B G1")),
                    u0: Some(<[u8; 64]>::try_from(u0_b.as_slice()).expect("64B G1")),
                    u1: Some(<[u8; 64]>::try_from(u1_b.as_slice()).expect("64B G1")),
                    g2: Some(<[u8; 128]>::try_from(g2_b.as_slice()).expect("128B G2")),
                    hpub: Some(<[u8; 128]>::try_from(hpub_b.as_slice()).expect("128B G2")),
                },
            ),
        ),
        CredentialForm::AlternativeDDualEntitlement => {
            ParameterSetView::AlternativeDDualEntitlement(
                build_alternative_d_parameter_set_material_view(
                    AlternativeDParameterSetMaterialViewOverrides {
                        parameter_set_digest: Some(digest),
                        g1: Some(<[u8; 128]>::try_from(g1_b.as_slice()).expect("128B G1")),
                        u0: Some(<[u8; 128]>::try_from(u0_b.as_slice()).expect("128B G1")),
                        u1: Some(<[u8; 128]>::try_from(u1_b.as_slice()).expect("128B G1")),
                        g2: Some(<[u8; 256]>::try_from(g2_b.as_slice()).expect("256B G2")),
                        hpub: Some(<[u8; 256]>::try_from(hpub_b.as_slice()).expect("256B G2")),
                        ..AlternativeDParameterSetMaterialViewOverrides::default()
                    },
                ),
            )
        }
        CredentialForm::C12MpCat5Asset | CredentialForm::C12MpCat3Asset => {
            return build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
                form_descriptor: Some(form_descriptor),
                view: None,
            });
        }
    };
    build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: Some(view),
    })
}

pub(super) fn distinct_seed_byte(base: u8, offset: u8) -> u8 {
    let base_mod = u16::from(base).checked_rem(200_u16).unwrap_or(0_u16);
    let combined = base_mod
        .saturating_add(u16::from(offset))
        .saturating_add(1_u16);
    u8::try_from(combined).expect("1..=250 fits in u8")
}
