//! Shrinking malformed-encoding `proptest` generators for [`SignatureMessageProduct`], [`DigitalSignatureProduct`], and [`SignatureVerificationProduct`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use proptest::prelude::{Just, Strategy};
use proptest::prop_oneof;
use protocol_products::intent_and_voucher_forms::EIP712_HASH_BYTES;
use protocol_products::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};

use super::interface::{
    MAX_SIGNATURE_DOMAIN_CONTEXT_BYTES, SignatureContextPolicy, SignatureEncodingVersion,
    SignatureLayerRole, SignatureReplayBindingKind,
};
use super::interface_descriptors::{
    DigitalSignatureFormDescriptor, SignatureMessageFormDescriptor,
    SignatureVerificationFormDescriptor,
};
use super::interface_error::{
    DigitalSignatureProductStrategy, SignatureMessageProductStrategy,
    SignatureVerificationProductStrategy,
};
use super::interface_products::{
    DigitalSignatureProduct, SignatureMessageProduct, SignatureVerificationProduct,
};
use super::mock_malformed::{other_isolation, other_scheme, raw_wire_corruptions};
use super::mock_products_and_plan::{
    DigitalSignatureConstructorParamsOverrides, SignatureMessageConstructorParamsOverrides,
    SignatureVerificationConstructorParamsOverrides, build_digital_signature_product,
    build_signature_message_product, build_signature_verification_product,
};

fn disallowed_role_for_scheme(scheme_id: SignatureSchemeId) -> SignatureLayerRole {
    match scheme_id {
        SignatureSchemeId::MlDsa87 => SignatureLayerRole::UpstreamIngestAttestation,
        SignatureSchemeId::MlDsa65
        | SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
        | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512
        | SignatureSchemeId::Ed25519
        | SignatureSchemeId::Secp256k1
        | SignatureSchemeId::EcdsaP256
        | SignatureSchemeId::EcdsaP384 => SignatureLayerRole::PqAnchorRotationAndMigration,
    }
}

fn build_raw_msg_frame(
    role_code: u8,
    policy_code: u8,
    ctx: &[u8],
    replay_raw: &[u8],
    msg: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(SignatureEncodingVersion::V1.wire_code());
    out.push(role_code);
    out.push(policy_code);
    out.extend_from_slice(&u32::try_from(ctx.len()).expect("ctx u32").to_be_bytes());
    out.extend_from_slice(ctx);
    out.extend_from_slice(replay_raw);
    out.extend_from_slice(&u32::try_from(msg.len()).expect("msg u32").to_be_bytes());
    out.extend_from_slice(msg);
    out
}

/// Shrinking malformed-encoding `proptest` generator for [`SignatureMessageProduct`] under `form_descriptor`.
pub fn arb_malformed_signature_message_product(
    form_descriptor: SignatureMessageFormDescriptor,
) -> SignatureMessageProductStrategy {
    let valid_seed = build_signature_message_product(SignatureMessageConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: None,
    });
    let valid_bytes = valid_seed.encoding;

    let wrong_role = match form_descriptor.layer_role() {
        SignatureLayerRole::HandshakeAndContent => SignatureLayerRole::PqAnchorRotationAndMigration,
        SignatureLayerRole::DidRfc9964Profile
        | SignatureLayerRole::ClaimVoucherAttestation
        | SignatureLayerRole::BaseChainAccountAndIntent
        | SignatureLayerRole::ChainPqNativeIntent
        | SignatureLayerRole::ChainPqContractSigner
        | SignatureLayerRole::PqAnchorRotationAndMigration
        | SignatureLayerRole::UpstreamIngestAttestation => SignatureLayerRole::HandshakeAndContent,
    };
    let mut bad_role_bytes = valid_bytes.clone();
    bad_role_bytes[1] = wrong_role.wire_code();

    let wrong_policy = match form_descriptor.context_policy() {
        SignatureContextPolicy::RequiredNonEmpty => SignatureContextPolicy::EmptyExternalStandard,
        SignatureContextPolicy::EmptyExternalStandard => SignatureContextPolicy::RequiredNonEmpty,
    };
    let mut bad_policy_bytes = valid_bytes.clone();
    bad_policy_bytes[2] = wrong_policy.wire_code();

    let bad_ctx_vec: Vec<u8> = match form_descriptor.context_policy() {
        SignatureContextPolicy::RequiredNonEmpty => Vec::new(),
        SignatureContextPolicy::EmptyExternalStandard => vec![0x61_u8],
    };
    let oversize_ctx_vec = vec![0x62_u8; MAX_SIGNATURE_DOMAIN_CONTEXT_BYTES + 1];

    let valid_ctx: Vec<u8> = match form_descriptor.context_policy() {
        SignatureContextPolicy::RequiredNonEmpty => vec![0x41_u8],
        SignatureContextPolicy::EmptyExternalStandard => Vec::new(),
    };
    let valid_replay_raw: Vec<u8> = match form_descriptor.required_replay_keying_mode() {
        None => vec![SignatureReplayBindingKind::LayerScopedNoCounter.wire_code()],
        Some(ReplayKeyingModeIdentifier::IntentCounter) => {
            let mut r = vec![
                SignatureReplayBindingKind::ExplicitIntentCounter.wire_code(),
                ReplayKeyingModeIdentifier::IntentCounter.wire_code(),
            ];
            r.extend_from_slice(&1_u64.to_be_bytes());
            r
        }
        Some(ReplayKeyingModeIdentifier::VoucherIdentifier) => {
            let mut r = vec![
                SignatureReplayBindingKind::ExplicitVoucherIdentifier.wire_code(),
                ReplayKeyingModeIdentifier::VoucherIdentifier.wire_code(),
            ];
            r.extend_from_slice(&1_u64.to_be_bytes());
            r
        }
        Some(ReplayKeyingModeIdentifier::RotationCounter) => {
            let mut r = vec![SignatureReplayBindingKind::ExplicitRotationCounter.wire_code()];
            r.extend_from_slice(&1_u64.to_be_bytes());
            r
        }
    };
    let wrong_replay_raw: Vec<u8> = match form_descriptor.required_replay_keying_mode() {
        None => {
            let mut r = vec![SignatureReplayBindingKind::ExplicitRotationCounter.wire_code()];
            r.extend_from_slice(&1_u64.to_be_bytes());
            r
        }
        Some(_) => vec![SignatureReplayBindingKind::LayerScopedNoCounter.wire_code()],
    };
    let mut zero_rotation_raw =
        vec![SignatureReplayBindingKind::ExplicitRotationCounter.wire_code()];
    zero_rotation_raw.extend_from_slice(&0_u64.to_be_bytes());

    let mut zero_voucher_raw = vec![
        SignatureReplayBindingKind::ExplicitVoucherIdentifier.wire_code(),
        ReplayKeyingModeIdentifier::VoucherIdentifier.wire_code(),
    ];
    zero_voucher_raw.extend_from_slice(&0_u64.to_be_bytes());

    let role_c = form_descriptor.layer_role().wire_code();
    let pol_c = form_descriptor.context_policy().wire_code();
    let valid_msg = vec![0x99_u8; form_descriptor.message_byte_bounds().min_bytes()];
    let domain_corruptions = [
        bad_role_bytes,
        bad_policy_bytes,
        build_raw_msg_frame(role_c, pol_c, &bad_ctx_vec, &valid_replay_raw, &valid_msg),
        build_raw_msg_frame(
            role_c,
            pol_c,
            &oversize_ctx_vec,
            &valid_replay_raw,
            &valid_msg,
        ),
        build_raw_msg_frame(role_c, pol_c, &valid_ctx, &valid_replay_raw, &[]),
        build_raw_msg_frame(role_c, pol_c, &valid_ctx, &wrong_replay_raw, &valid_msg),
        build_raw_msg_frame(role_c, pol_c, &valid_ctx, &zero_rotation_raw, &valid_msg),
        build_raw_msg_frame(role_c, pol_c, &valid_ctx, &zero_voucher_raw, &valid_msg),
    ];

    let domain_strategy =
        (0_usize..domain_corruptions.len()).prop_map(move |idx| domain_corruptions[idx].clone());
    let invalid_width_strategy = match form_descriptor {
        SignatureMessageFormDescriptor::BaseChainEip712DigestIntent => {
            let ctx_for_width = valid_ctx;
            let replay_for_width = valid_replay_raw;
            prop_oneof![
                Just(0_usize),
                1_usize..EIP712_HASH_BYTES,
                (EIP712_HASH_BYTES + 1)..=(EIP712_HASH_BYTES + 64),
            ]
            .prop_map(move |bad_len| {
                let bad_payload = vec![0x99_u8; bad_len];
                build_raw_msg_frame(
                    role_c,
                    pol_c,
                    &ctx_for_width,
                    &replay_for_width,
                    &bad_payload,
                )
            })
            .boxed()
        }
        SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext
        | SignatureMessageFormDescriptor::DidRfc9964EmptyContext
        | SignatureMessageFormDescriptor::ClaimVoucherNonEmptyContext
        | SignatureMessageFormDescriptor::BaseChainExplicitContextIntent
        | SignatureMessageFormDescriptor::ChainPqNativeIntentNonEmptyContext
        | SignatureMessageFormDescriptor::ChainPqContractIntentNonEmptyContext
        | SignatureMessageFormDescriptor::PqAnchorRotationNonEmptyContext
        | SignatureMessageFormDescriptor::UpstreamIngestEmptyContext
        | SignatureMessageFormDescriptor::UpstreamIngestNonEmptyContext => {
            let empty_frame =
                build_raw_msg_frame(role_c, pol_c, &valid_ctx, &valid_replay_raw, &[]);
            Just(empty_frame).boxed()
        }
    };
    prop_oneof![
        raw_wire_corruptions(valid_bytes),
        domain_strategy,
        invalid_width_strategy,
    ]
    .prop_map(move |encoding| SignatureMessageProduct {
        form_descriptor,
        encoding,
    })
    .boxed()
}

/// Shrinking malformed-encoding `proptest` generator for [`DigitalSignatureProduct`] under `form_descriptor`.
pub fn arb_malformed_digital_signature_product(
    form_descriptor: DigitalSignatureFormDescriptor,
) -> DigitalSignatureProductStrategy {
    let valid_seed = build_digital_signature_product(DigitalSignatureConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: None,
    });
    let valid_bytes = valid_seed.encoding;

    let mut wrong_scheme = valid_bytes.clone();
    let ws = other_scheme(form_descriptor.scheme_id())
        .wire_code()
        .to_be_bytes();
    wrong_scheme[1] = ws[0];
    wrong_scheme[2] = ws[1];

    let mut unknown_scheme = valid_bytes.clone();
    unknown_scheme[1] = 0xFF;
    unknown_scheme[2] = 0x00;

    let mut wrong_isolation = valid_bytes.clone();
    wrong_isolation[3] = other_isolation(form_descriptor.usage_isolation()).wire_code();

    let disallowed_role = disallowed_role_for_scheme(form_descriptor.scheme_id());
    let mut disallowed_layer_bytes = valid_bytes.clone();
    disallowed_layer_bytes[4] = disallowed_role.wire_code();

    let mut disallowed_policy_bytes = valid_bytes.clone();
    disallowed_policy_bytes[4] = SignatureLayerRole::ClaimVoucherAttestation.wire_code();
    disallowed_policy_bytes[5] = SignatureContextPolicy::EmptyExternalStandard.wire_code();

    let mut zero_commitment = valid_bytes.clone();
    zero_commitment[6..70].fill(0_u8);

    let mut zero_sig = valid_bytes.clone();
    zero_sig[74..].fill(0_u8);

    let short_sig_len = form_descriptor
        .signature_byte_bounds()
        .min_bytes()
        .saturating_sub(1);
    let mut out_of_bounds_sig = valid_bytes[..70].to_vec();
    out_of_bounds_sig.extend_from_slice(
        &u32::try_from(short_sig_len)
            .expect("short_sig_len fits in u32")
            .to_be_bytes(),
    );
    out_of_bounds_sig.extend_from_slice(&vec![0x77_u8; short_sig_len]);

    let domain_corruptions = [
        wrong_scheme,
        unknown_scheme,
        wrong_isolation,
        disallowed_layer_bytes,
        disallowed_policy_bytes,
        zero_commitment,
        zero_sig,
        out_of_bounds_sig,
    ];
    let domain_strategy =
        (0_usize..domain_corruptions.len()).prop_map(move |idx| domain_corruptions[idx].clone());
    prop_oneof![raw_wire_corruptions(valid_bytes), domain_strategy]
        .prop_map(move |encoding| DigitalSignatureProduct {
            form_descriptor,
            encoding,
        })
        .boxed()
}

/// Shrinking malformed-encoding `proptest` generator for [`SignatureVerificationProduct`] under `form_descriptor`.
pub fn arb_malformed_signature_verification_product(
    form_descriptor: SignatureVerificationFormDescriptor,
) -> SignatureVerificationProductStrategy {
    let valid_seed =
        build_signature_verification_product(SignatureVerificationConstructorParamsOverrides {
            form_descriptor: Some(form_descriptor),
            view: None,
        });
    let valid_bytes = valid_seed.encoding;

    let mut wrong_scheme = valid_bytes.clone();
    let ws = other_scheme(form_descriptor.scheme_id())
        .wire_code()
        .to_be_bytes();
    wrong_scheme[1] = ws[0];
    wrong_scheme[2] = ws[1];

    let mut unknown_scheme = valid_bytes.clone();
    unknown_scheme[1] = 0x00;
    unknown_scheme[2] = 0x00;

    let disallowed_role = disallowed_role_for_scheme(form_descriptor.scheme_id());
    let mut disallowed_layer_bytes = valid_bytes.clone();
    disallowed_layer_bytes[3] = disallowed_role.wire_code();

    let mut disallowed_policy_bytes = valid_bytes.clone();
    disallowed_policy_bytes[3] = SignatureLayerRole::ClaimVoucherAttestation.wire_code();
    disallowed_policy_bytes[4] = SignatureContextPolicy::EmptyExternalStandard.wire_code();

    let mut zero_commitment = valid_bytes.clone();
    zero_commitment[5..69].fill(0_u8);

    let mut zero_rotation_replay = valid_bytes[..69].to_vec();
    zero_rotation_replay.push(SignatureReplayBindingKind::ExplicitRotationCounter.wire_code());
    zero_rotation_replay.extend_from_slice(&0_u64.to_be_bytes());

    let mut mismatched_replay = valid_bytes[..69].to_vec();
    if valid_bytes[69] == SignatureReplayBindingKind::LayerScopedNoCounter.wire_code() {
        mismatched_replay.push(SignatureReplayBindingKind::ExplicitRotationCounter.wire_code());
        mismatched_replay.extend_from_slice(&5_u64.to_be_bytes());
    } else {
        mismatched_replay.push(SignatureReplayBindingKind::LayerScopedNoCounter.wire_code());
    }

    let domain_corruptions = [
        wrong_scheme,
        unknown_scheme,
        disallowed_layer_bytes,
        disallowed_policy_bytes,
        zero_commitment,
        zero_rotation_replay,
        mismatched_replay,
    ];
    let domain_strategy =
        (0_usize..domain_corruptions.len()).prop_map(move |idx| domain_corruptions[idx].clone());
    prop_oneof![raw_wire_corruptions(valid_bytes), domain_strategy]
        .prop_map(move |encoding| SignatureVerificationProduct {
            form_descriptor,
            encoding,
        })
        .boxed()
}
