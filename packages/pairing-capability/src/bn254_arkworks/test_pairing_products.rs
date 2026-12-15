//! Unit tests proving `IPairingCapability` target-group `GT` pairing-product arity bounds, boolean verdicts, secret custody refusals, and exact `(p^12 - 1) / r` `Bn254Eip197` serialization on [`super::Bn254ArkworksPairingCapability`].

use std::error::Error;

use ark_bn254::{G1Affine, G2Affine};
use boundary_wrappers::secret_wrapper::{
    MAX_SECRET_BYTE_LENGTH, SecretFormDescriptor, SecretWrapperError,
};

use crate::pairing_trait::{
    BN254_TARGET_GROUP_BYTES, EncodePairingProductParamsOverrides, GroupConstantParamsOverrides,
    GroupConstantPayloadOverrides, GroupUnaryParamsOverrides, GroupUnaryPayloadOverrides,
    IPairingCapability, MAX_PAIRING_PRODUCT_PAIRS, PairingCapabilityError, PairingCurveIdentifier,
    PairingProductParamsOverrides, PairingProductPayloadOverrides, PairingTermOverrides,
    build_encode_pairing_product_params, build_group_constant_params, build_group_constant_payload,
    build_group_unary_params, build_group_unary_payload, build_pairing_product_params,
    build_pairing_product_payload, build_pairing_term,
};

use super::test::exact_miller_loop_gt_bytes_oracle;
use super::{
    Bn254ArkworksG1ElementOverrides, Bn254ArkworksG2ElementOverrides,
    Bn254ArkworksPairingCapabilityConstructorParamsOverrides, build_bn254_arkworks_g1_element,
    build_bn254_arkworks_g2_element, build_bn254_arkworks_pairing_capability,
};

/// Covers: CR-10, E93, BRANCH-PAIRING-EMPTY-TERMS-REFUSED, BRANCH-PAIRING-TERMS-EXCEED-MAXIMUM, BRANCH-PAIRING-PRODUCT-IS-ONE-TRUE, BRANCH-PAIRING-PRODUCT-IS-ONE-FALSE
/// Contract: pairing_product_is_one and encode_pairing_product refuse 0 pairs and > MAX_PAIRING_PRODUCT_PAIRS (32) pairs, and pairing_product_is_one returns true iff the product equals 1_GT across identity, cancelling, and 32-pair equations.
/// Arrange: capability, G1/G2 identities and generators, 33-pair slice, 32-pair cancelling slice, identity pair, and non-cancelling generator pair.
/// Act: evaluate pairing_product_is_one and encode_pairing_product on 0 and 33 pairs, and pairing_product_is_one on identity, 32-pair cancelling, and non-identity products.
/// Assert: 0 pairs return EmptyPairingTerms, 33 pairs return PairingTermsExceedMaximum { actual_pairs: 33, max_pairs: 32 }, identity and 32-pair cancelling return Ok(true), and generator pair returns Ok(false).
#[test]
fn bn254_arkworks_pairing_product_enforces_arity_bounds_and_boolean_verdicts() {
    // Arrange
    let capability = build_bn254_arkworks_pairing_capability(
        Bn254ArkworksPairingCapabilityConstructorParamsOverrides,
    );
    let g1_id = capability.g1_identity(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let g1_gen = capability.g1_generator(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let g1_neg = capability.g1_neg(
        build_group_unary_params(GroupUnaryParamsOverrides),
        build_group_unary_payload(&g1_gen, GroupUnaryPayloadOverrides),
    );
    let g2_gen = capability.g2_generator(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );

    let over_33: Vec<_> = (0..=MAX_PAIRING_PRODUCT_PAIRS)
        .map(|_| build_pairing_term(&capability, PairingTermOverrides::default()))
        .collect();
    let cancel_32: Vec<_> = (0..MAX_PAIRING_PRODUCT_PAIRS)
        .map(|idx| {
            build_pairing_term(
                &capability,
                PairingTermOverrides {
                    g1: Some(if (idx & 1) == 0 {
                        g1_gen.clone()
                    } else {
                        g1_neg.clone()
                    }),
                    g2: Some(g2_gen.clone()),
                },
            )
        })
        .collect();
    let identity_pair = [build_pairing_term(
        &capability,
        PairingTermOverrides {
            g1: Some(g1_id),
            g2: Some(g2_gen.clone()),
        },
    )];
    let non_one_pair = [build_pairing_term(
        &capability,
        PairingTermOverrides {
            g1: Some(g1_gen),
            g2: Some(g2_gen),
        },
    )];

    // Act
    let check_empty = capability.pairing_product_is_one(
        build_pairing_product_params(PairingProductParamsOverrides),
        build_pairing_product_payload(&[], PairingProductPayloadOverrides),
    );
    let encode_empty = capability.encode_pairing_product(
        build_encode_pairing_product_params(EncodePairingProductParamsOverrides::default()),
        build_pairing_product_payload(&[], PairingProductPayloadOverrides),
    );
    let check_over = capability.pairing_product_is_one(
        build_pairing_product_params(PairingProductParamsOverrides),
        build_pairing_product_payload(&over_33, PairingProductPayloadOverrides),
    );
    let encode_over = capability.encode_pairing_product(
        build_encode_pairing_product_params(EncodePairingProductParamsOverrides::default()),
        build_pairing_product_payload(&over_33, PairingProductPayloadOverrides),
    );
    let check_id = capability.pairing_product_is_one(
        build_pairing_product_params(PairingProductParamsOverrides),
        build_pairing_product_payload(&identity_pair, PairingProductPayloadOverrides),
    );
    let check_cancel_32 = capability.pairing_product_is_one(
        build_pairing_product_params(PairingProductParamsOverrides),
        build_pairing_product_payload(&cancel_32, PairingProductPayloadOverrides),
    );
    let check_non_one = capability.pairing_product_is_one(
        build_pairing_product_params(PairingProductParamsOverrides),
        build_pairing_product_payload(&non_one_pair, PairingProductPayloadOverrides),
    );

    // Assert
    assert_eq!(check_empty, Err(PairingCapabilityError::EmptyPairingTerms));
    assert_eq!(encode_empty, Err(PairingCapabilityError::EmptyPairingTerms));
    assert_eq!(
        check_over,
        Err(PairingCapabilityError::PairingTermsExceedMaximum {
            actual_pairs: MAX_PAIRING_PRODUCT_PAIRS + 1,
            max_pairs: MAX_PAIRING_PRODUCT_PAIRS,
        })
    );
    assert_eq!(
        encode_over,
        Err(PairingCapabilityError::PairingTermsExceedMaximum {
            actual_pairs: MAX_PAIRING_PRODUCT_PAIRS + 1,
            max_pairs: MAX_PAIRING_PRODUCT_PAIRS,
        })
    );
    assert_eq!(check_id, Ok(true));
    assert_eq!(check_cancel_32, Ok(true));
    assert_eq!(check_non_one, Ok(false));
} // bn254_arkworks_pairing_product_enforces_arity_bounds_and_boolean_verdicts

/// Covers: CR-10, E93, BRANCH-ENCODE-PAIRING-PRODUCT-CUSTODY-REFUSED, BRANCH-ENCODE-PAIRING-PRODUCT-EXACT-VALID
/// Contract: encode_pairing_product maps SecretWrapper::try_new refusals unchanged with intact Error::source and serializes 12 unpadded 32-byte big-endian Fp coefficients matching exact (p^12 - 1) / r Miller-loop exponentiation into 384-byte SecretWrapper custody.
/// Arrange: capability, multi-pair terms ([3]G1, [5]G2) * ([7]G1, [11]G2) equal to ([92]G1, G2), num-bigint exact (p^12 - 1) / r oracle bytes, invalid SecretFormDescriptors (0, MAX + 1, 576), and valid 384-byte EphemeralPairingSecret descriptor.
/// Act: evaluate encode_pairing_product over each invalid SecretFormDescriptor and over both the two-pair and single-pair [92] equations under the valid 384-byte descriptor.
/// Assert: invalid descriptors return Err(PairingCapabilityError::SecretWrapper { source }) downcasting via Error::source to the exact SecretWrapperError, and both valid calls emit identical 384-byte buffers matching the num-bigint exact (p^12 - 1) / r oracle.
#[test]
fn bn254_arkworks_encode_pairing_product_enforces_custody_and_matches_exact_multipair_oracle() {
    // Arrange
    let capability = build_bn254_arkworks_pairing_capability(
        Bn254ArkworksPairingCapabilityConstructorParamsOverrides,
    );
    let g1_3 = build_bn254_arkworks_g1_element(Bn254ArkworksG1ElementOverrides { seed: Some(3) });
    let g2_5 = build_bn254_arkworks_g2_element(Bn254ArkworksG2ElementOverrides { seed: Some(5) });
    let g1_7 = build_bn254_arkworks_g1_element(Bn254ArkworksG1ElementOverrides { seed: Some(7) });
    let g2_11 = build_bn254_arkworks_g2_element(Bn254ArkworksG2ElementOverrides { seed: Some(11) });
    let g1_92 = build_bn254_arkworks_g1_element(Bn254ArkworksG1ElementOverrides { seed: Some(92) });
    let g2_gen = capability.g2_generator(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );

    let expected_exact_92 = exact_miller_loop_gt_bytes_oracle(&[
        (G1Affine::from(g1_3.inner), G2Affine::from(g2_5.inner)),
        (G1Affine::from(g1_7.inner), G2Affine::from(g2_11.inner)),
    ]);

    let two_pairs = [
        build_pairing_term(
            &capability,
            PairingTermOverrides {
                g1: Some(g1_3),
                g2: Some(g2_5),
            },
        ),
        build_pairing_term(
            &capability,
            PairingTermOverrides {
                g1: Some(g1_7),
                g2: Some(g2_11),
            },
        ),
    ];
    let single_92 = [build_pairing_term(
        &capability,
        PairingTermOverrides {
            g1: Some(g1_92),
            g2: Some(g2_gen),
        },
    )];

    let refusal_descriptors = [
        (
            SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: 0,
            },
            SecretWrapperError::ZeroDeclaredByteLength,
        ),
        (
            SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: MAX_SECRET_BYTE_LENGTH + 1,
            },
            SecretWrapperError::DeclaredByteLengthExceedsMaximum {
                declared_byte_length: MAX_SECRET_BYTE_LENGTH + 1,
                max_byte_length: MAX_SECRET_BYTE_LENGTH,
            },
        ),
        (
            SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: 576,
            },
            SecretWrapperError::ByteLengthMismatch {
                declared_byte_length: 576,
                actual_byte_length: BN254_TARGET_GROUP_BYTES,
            },
        ),
    ];
    let valid_gt_form = PairingCurveIdentifier::Bn254.ephemeral_target_group_secret_form();

    // Act
    let encoded_two_pairs = capability
        .encode_pairing_product(
            build_encode_pairing_product_params(EncodePairingProductParamsOverrides::default()),
            build_pairing_product_payload(&two_pairs, PairingProductPayloadOverrides),
        )
        .expect("384-byte two-pair encode_pairing_product succeeds");
    let encoded_single_92 = capability
        .encode_pairing_product(
            build_encode_pairing_product_params(EncodePairingProductParamsOverrides::default()),
            build_pairing_product_payload(&single_92, PairingProductPayloadOverrides),
        )
        .expect("384-byte single-pair encode_pairing_product succeeds");

    // Assert
    for (bad_form, expected_inner) in refusal_descriptors {
        let err = capability
            .encode_pairing_product(
                build_encode_pairing_product_params(EncodePairingProductParamsOverrides {
                    form_descriptor: Some(bad_form),
                }),
                build_pairing_product_payload(&single_92, PairingProductPayloadOverrides),
            )
            .expect_err("invalid GT SecretFormDescriptor must fail");
        assert_eq!(
            err,
            PairingCapabilityError::SecretWrapper {
                source: expected_inner,
            }
        );
        let downcast = err
            .source()
            .and_then(|src| src.downcast_ref::<SecretWrapperError>())
            .copied();
        assert_eq!(downcast, Some(expected_inner));
    }
    assert_eq!(encoded_two_pairs.form_descriptor(), valid_gt_form);
    assert_eq!(
        encoded_two_pairs.expose_secret_bytes(),
        expected_exact_92.as_slice()
    );
    assert_eq!(
        encoded_single_92.expose_secret_bytes(),
        expected_exact_92.as_slice()
    );
} // bn254_arkworks_encode_pairing_product_enforces_custody_and_matches_exact_multipair_oracle
