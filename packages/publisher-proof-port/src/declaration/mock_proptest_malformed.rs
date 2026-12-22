//! Shrinking malformed-encoding `proptest` generators for [`PublisherProofEvidenceProduct`] and [`super::PublisherProofVerdictProduct`] in [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use proptest::collection::vec as prop_vec;
use proptest::prelude::{Strategy, any, prop_oneof};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use super::interface::{
    PublisherProofEncodingVersion, PublisherProofEvidenceFormDescriptor,
    PublisherProofVerdictFormDescriptor,
};
use super::interface_error::{
    PublisherProofEvidenceProductStrategy, PublisherProofVerdictProductStrategy,
};
use super::interface_products::PublisherProofEvidenceProduct;
use super::mock_products::{
    PublisherProofEvidenceConstructorParamsOverrides, build_publisher_proof_evidence_product,
    build_publisher_proof_evidence_product_from_secret,
};
use super::mock_verdict::{
    PublisherProofVerdictConstructorParamsOverrides, build_publisher_proof_verdict_product,
    build_publisher_proof_verdict_product_from_bytes,
};

fn wrap_evidence_bytes(
    form: PublisherProofEvidenceFormDescriptor,
    bytes: Vec<u8>,
) -> PublisherProofEvidenceProduct {
    let non_empty = if bytes.is_empty() { vec![0_u8] } else { bytes };
    let declared_byte_length = non_empty.len();
    let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::VerificationSecret {
            declared_byte_length,
        },
        secret_bytes: non_empty,
    })
    .expect("non-empty malformed evidence bytes wrap into VerificationSecret");
    build_publisher_proof_evidence_product_from_secret(form, secret)
}

fn flipped_evidence_variant_code(form: PublisherProofEvidenceFormDescriptor) -> u8 {
    match form {
        PublisherProofEvidenceFormDescriptor::SigstoreProvenance { .. } => 2_u8,
        PublisherProofEvidenceFormDescriptor::NpmMaintainerOauth { .. } => 1_u8,
    }
}

fn flipped_verdict_variant_code(form: PublisherProofVerdictFormDescriptor) -> u8 {
    match form {
        PublisherProofVerdictFormDescriptor::Provenance { .. } => 2_u8,
        PublisherProofVerdictFormDescriptor::MaintainerOauth { .. } => 1_u8,
    }
}

fn flipped_principal_form_code(form: PrincipalIdFormDescriptor) -> u8 {
    match form {
        PrincipalIdFormDescriptor::EvmBytes20 => {
            PrincipalIdFormDescriptor::ProtocolBytes64.wire_code()
        }
        PrincipalIdFormDescriptor::ProtocolBytes64 => {
            PrincipalIdFormDescriptor::EvmBytes20.wire_code()
        }
    }
}

/// Shrinking malformed-encoding `proptest` generator whose outputs must always be refused by [`PublisherProofEvidenceProduct::decode_receipt`].
pub fn arb_malformed_publisher_proof_evidence_product(
    form: PublisherProofEvidenceFormDescriptor,
) -> PublisherProofEvidenceProductStrategy {
    let baseline =
        build_publisher_proof_evidence_product(PublisherProofEvidenceConstructorParamsOverrides {
            form_descriptor: Some(form),
            view: None,
        });
    let baseline_bytes = baseline.encoding.expose_secret_bytes().to_vec();
    let max_bytes = form.max_encoded_bytes();
    let base_len = baseline_bytes.len();
    let trunc_base = baseline_bytes.clone();
    let trail_base = baseline_bytes.clone();
    let wrong_variant_base = baseline_bytes.clone();
    let wrong_principal_base = baseline_bytes.clone();
    let zero_principal_base = baseline_bytes.clone();
    let zero_ts_base = baseline_bytes.clone();
    let bad_utf8_base = baseline_bytes;

    let version_v1 = PublisherProofEncodingVersion::V1.wire_code();
    let principal_offset = match form {
        PublisherProofEvidenceFormDescriptor::SigstoreProvenance { .. } => 5_usize,
        PublisherProofEvidenceFormDescriptor::NpmMaintainerOauth { .. } => 4_usize,
    };
    let principal_width = match form.principal_form() {
        PrincipalIdFormDescriptor::EvmBytes20 => 20_usize,
        PrincipalIdFormDescriptor::ProtocolBytes64 => 64_usize,
    };

    prop_oneof![
        // 1. Unsupported version tag (0 or 2..=255)
        prop_oneof![proptest::strategy::Just(0_u8), 2_u8..=255_u8,].prop_map(move |bad_ver| {
            wrap_evidence_bytes(form, vec![bad_ver, form.variant_wire_code()])
        }),
        // 2. Truncated canonical frame
        (1_usize..base_len)
            .prop_map(move |cut| wrap_evidence_bytes(form, trunc_base[..cut].to_vec())),
        // 3. Trailing bytes appended after EOF
        prop_vec(any::<u8>(), 1..=16).prop_map(move |extra| {
            let mut bytes = trail_base.clone();
            bytes.extend_from_slice(&extra);
            wrap_evidence_bytes(form, bytes)
        }),
        // 4. Exceeding max_encoded_bytes ceiling
        (1_usize..=16).prop_map(move |over| {
            let mut bytes = vec![version_v1; max_bytes + over];
            bytes[0] = version_v1;
            wrap_evidence_bytes(form, bytes)
        }),
        // 5. Wrong variant wire code in header
        proptest::strategy::Just(()).prop_map(move |()| {
            let mut bytes = wrong_variant_base.clone();
            bytes[1] = flipped_evidence_variant_code(form);
            wrap_evidence_bytes(form, bytes)
        }),
        // 6. Wrong principal form wire code in header
        proptest::strategy::Just(()).prop_map(move |()| {
            let mut bytes = wrong_principal_base.clone();
            bytes[3] = flipped_principal_form_code(form.principal_form());
            wrap_evidence_bytes(form, bytes)
        }),
        // 7. All-zero principal bytes
        proptest::strategy::Just(()).prop_map(move |()| {
            let mut bytes = zero_principal_base.clone();
            for slot in &mut bytes[principal_offset..principal_offset + principal_width] {
                *slot = 0_u8;
            }
            wrap_evidence_bytes(form, bytes)
        }),
        // 8. Zero presented_at_unix_seconds timestamp
        proptest::strategy::Just(()).prop_map(move |()| {
            let mut bytes = zero_ts_base.clone();
            let start = bytes.len() - 8;
            for slot in &mut bytes[start..] {
                *slot = 0_u8;
            }
            wrap_evidence_bytes(form, bytes)
        }),
        // 9. Invalid UTF-8 byte in package_namespace
        proptest::strategy::Just(()).prop_map(move |()| {
            let mut bytes = bad_utf8_base.clone();
            let ns_first_byte = principal_offset + principal_width + 4;
            bytes[ns_first_byte] = 0xFF_u8;
            wrap_evidence_bytes(form, bytes)
        }),
    ]
    .boxed()
}

/// Shrinking malformed-encoding `proptest` generator whose outputs must always be refused by [`super::PublisherProofVerdictProduct::decode_receipt`].
pub fn arb_malformed_publisher_proof_verdict_product(
    form: PublisherProofVerdictFormDescriptor,
) -> PublisherProofVerdictProductStrategy {
    let baseline =
        build_publisher_proof_verdict_product(PublisherProofVerdictConstructorParamsOverrides {
            form_descriptor: Some(form),
            view: None,
        });
    let baseline_bytes = baseline.encoding.clone();
    let max_bytes = form.max_encoded_bytes();
    let base_len = baseline_bytes.len();
    let trunc_base = baseline_bytes.clone();
    let trail_base = baseline_bytes.clone();
    let wrong_variant_base = baseline_bytes.clone();
    let wrong_principal_base = baseline_bytes.clone();
    let zero_principal_base = baseline_bytes.clone();
    let inverted_window_base = baseline_bytes.clone();
    let bad_utf8_base = baseline_bytes;

    let version_v1 = PublisherProofEncodingVersion::V1.wire_code();
    let principal_offset = match form {
        PublisherProofVerdictFormDescriptor::Provenance { .. } => 7_usize,
        PublisherProofVerdictFormDescriptor::MaintainerOauth { .. } => 6_usize,
    };
    let principal_width = match form.principal_form() {
        PrincipalIdFormDescriptor::EvmBytes20 => 20_usize,
        PrincipalIdFormDescriptor::ProtocolBytes64 => 64_usize,
    };

    prop_oneof![
        // 1. Empty encoding
        proptest::strategy::Just(build_publisher_proof_verdict_product_from_bytes(
            form,
            Vec::new(),
        )),
        // 2. Unsupported version tag
        prop_oneof![proptest::strategy::Just(0_u8), 2_u8..=255_u8,].prop_map(move |bad_ver| {
            build_publisher_proof_verdict_product_from_bytes(
                form,
                vec![bad_ver, form.variant_wire_code()],
            )
        }),
        // 3. Truncated canonical frame
        (1_usize..base_len).prop_map(move |cut| {
            build_publisher_proof_verdict_product_from_bytes(form, trunc_base[..cut].to_vec())
        }),
        // 4. Trailing bytes appended after EOF
        prop_vec(any::<u8>(), 1..=16).prop_map(move |extra| {
            let mut bytes = trail_base.clone();
            bytes.extend_from_slice(&extra);
            build_publisher_proof_verdict_product_from_bytes(form, bytes)
        }),
        // 5. Exceeding max_encoded_bytes ceiling
        (1_usize..=16).prop_map(move |over| {
            let bytes = vec![version_v1; max_bytes + over];
            build_publisher_proof_verdict_product_from_bytes(form, bytes)
        }),
        // 6. Wrong variant wire code in header
        proptest::strategy::Just(()).prop_map(move |()| {
            let mut bytes = wrong_variant_base.clone();
            bytes[1] = flipped_verdict_variant_code(form);
            build_publisher_proof_verdict_product_from_bytes(form, bytes)
        }),
        // 7. Wrong principal form wire code in header
        proptest::strategy::Just(()).prop_map(move |()| {
            let mut bytes = wrong_principal_base.clone();
            bytes[3] = flipped_principal_form_code(form.principal_form());
            build_publisher_proof_verdict_product_from_bytes(form, bytes)
        }),
        // 8. All-zero principal bytes
        proptest::strategy::Just(()).prop_map(move |()| {
            let mut bytes = zero_principal_base.clone();
            for slot in &mut bytes[principal_offset..principal_offset + principal_width] {
                *slot = 0_u8;
            }
            build_publisher_proof_verdict_product_from_bytes(form, bytes)
        }),
        // 9. Inverted validity window (expires_at == verified_at)
        proptest::strategy::Just(()).prop_map(move |()| {
            let mut bytes = inverted_window_base.clone();
            let verified_start = bytes.len() - 16;
            let expires_start = bytes.len() - 8;
            let verified_copy = bytes[verified_start..expires_start].to_vec();
            bytes[expires_start..].copy_from_slice(&verified_copy);
            build_publisher_proof_verdict_product_from_bytes(form, bytes)
        }),
        // 10. Invalid UTF-8 byte in package_namespace
        proptest::strategy::Just(()).prop_map(move |()| {
            let mut bytes = bad_utf8_base.clone();
            let ns_first_byte = principal_offset + principal_width + 4;
            bytes[ns_first_byte] = 0xFF_u8;
            build_publisher_proof_verdict_product_from_bytes(form, bytes)
        }),
    ]
    .boxed()
}
