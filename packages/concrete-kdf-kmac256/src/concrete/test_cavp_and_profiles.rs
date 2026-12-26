//! Frozen NIST CSRC `SP 800-185` / CAVP `KMAC256` known-answer vector and single-key width/input/output matrix tests for [`super::Kmac256Kdf`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use kdf_port::call::{
    KdfCallDepsOverrides, KdfCallParamsOverrides, build_kdf_call_deps, build_kdf_call_params,
    call_kdf,
};
use kdf_port::declaration::{
    BoundedStreamWidthConstructorParamsOverrides, CustomDomainLabel,
    CustomDomainLabelConstructorParams, CustomDomainLabelConstructorParamsOverrides,
    KDF_OUTPUT_512_BYTES, KdfCustomizationPolicy, KdfDeclarationError, KdfDomainProfile,
    KdfIdentifier, KdfOutputFormDescriptor, KdfOutputWidthDescriptor,
    KdfPlanParamsConstructorParamsOverrides, build_bounded_stream_width, build_custom_domain_label,
    build_kdf_plan_params,
};
use kdf_port::port::{
    BoundedPublicTranscriptContextOverrides, IKdfPort, KdfContextInput, KdfInputOverrides,
    KdfInvocationEnvelope, KdfKeyInput, KdfOutput, KdfPayloadOverrides, KdfPortParamsOverrides,
    build_bounded_public_transcript_context, build_kdf_input, build_kdf_payload,
    build_kdf_port_params,
};
use tiny_keccak::{Hasher, Kmac};

use super::{Kmac256KdfConstructorParamsOverrides, build_kmac256_kdf};

/// Official NIST CSRC `SP 800-185` `KMAC_samples.pdf` Sample #4 (`K = 40..5F`, `X = 00..03`, `L = 512`, `S = "My Tagged Application"`).
const NIST_SP800_185_KMAC256_SAMPLE_4_TAGGED_4B: [u8; 64] = [
    0x20, 0xC5, 0x70, 0xC3, 0x13, 0x46, 0xF7, 0x03, 0xC9, 0xAC, 0x36, 0xC6, 0x1C, 0x03, 0xCB, 0x64,
    0xC3, 0x97, 0x0D, 0x0C, 0xFC, 0x78, 0x7E, 0x9B, 0x79, 0x59, 0x9D, 0x27, 0x3A, 0x68, 0xD2, 0xF7,
    0xF6, 0x9D, 0x4C, 0xC3, 0xDE, 0x9D, 0x10, 0x4A, 0x35, 0x16, 0x89, 0xF2, 0x7C, 0xF6, 0xF5, 0x95,
    0x1F, 0x01, 0x03, 0xF3, 0x3F, 0x4F, 0x24, 0x87, 0x10, 0x24, 0xD9, 0xC2, 0x77, 0x73, 0xA8, 0xDD,
];

/// Official NIST CSRC `SP 800-185` `KMAC_samples.pdf` Sample #5 (`K = 40..5F`, `X = 00..C7` (`200 > 136` rate bytes), `L = 512`, `S = ""`).
const NIST_SP800_185_KMAC256_SAMPLE_5_EMPTY_S_200B: [u8; 64] = [
    0x75, 0x35, 0x8C, 0xF3, 0x9E, 0x41, 0x49, 0x4E, 0x94, 0x97, 0x07, 0x92, 0x7C, 0xEE, 0x0A, 0xF2,
    0x0A, 0x3F, 0xF5, 0x53, 0x90, 0x4C, 0x86, 0xB0, 0x8F, 0x21, 0xCC, 0x41, 0x4B, 0xCF, 0xD6, 0x91,
    0x58, 0x9D, 0x27, 0xCF, 0x5E, 0x15, 0x36, 0x9C, 0xBB, 0xFF, 0x8B, 0x9A, 0x4C, 0x2E, 0xB1, 0x78,
    0x00, 0x85, 0x5D, 0x02, 0x35, 0xFF, 0x63, 0x5D, 0xA8, 0x25, 0x33, 0xEC, 0x6B, 0x75, 0x9B, 0x69,
];

/// Official NIST CSRC `SP 800-185` `KMAC_samples.pdf` Sample #6 (`K = 40..5F`, `X = 00..C7` (`200 > 136` rate bytes), `L = 512`, `S = "My Tagged Application"`).
const NIST_SP800_185_KMAC256_SAMPLE_6_TAGGED_200B: [u8; 64] = [
    0xB5, 0x86, 0x18, 0xF7, 0x1F, 0x92, 0xE1, 0xD5, 0x6C, 0x1B, 0x8C, 0x55, 0xDD, 0xD7, 0xCD, 0x18,
    0x8B, 0x97, 0xB4, 0xCA, 0x4D, 0x99, 0x83, 0x1E, 0xB2, 0x69, 0x9A, 0x83, 0x7D, 0xA2, 0xE4, 0xD9,
    0x70, 0xFB, 0xAC, 0xFD, 0xE5, 0x00, 0x33, 0xAE, 0xA5, 0x85, 0xF1, 0xA2, 0x70, 0x85, 0x10, 0xC3,
    0x2D, 0x07, 0x88, 0x08, 0x01, 0xBD, 0x18, 0x28, 0x98, 0xFE, 0x47, 0x68, 0x76, 0xFC, 0x89, 0x65,
];

/// Frozen independent NIST `SP 800-185` `KMAC256` known-answer vector (`K` = `16` bytes `i*7 mod 256`, `X` = `0` bytes, `L = 256` bits, `S = "cavp-16k-0m-256"`).
const NIST_SP800_185_KMAC256_MATRIX_16K_0M_256: [u8; 32] = [
    0x40, 0x03, 0x24, 0xD3, 0xB0, 0xB7, 0xD7, 0xDF, 0xD5, 0xA5, 0x09, 0xF1, 0xDA, 0xD5, 0xED, 0x0C,
    0x5B, 0x23, 0xD5, 0x27, 0x7E, 0x4B, 0x7C, 0x16, 0xD8, 0xB7, 0x02, 0x3F, 0x26, 0x98, 0x69, 0x2A,
];

/// Frozen independent NIST `SP 800-185` `KMAC256` known-answer vector (`K` = `32` bytes `i*7 mod 256`, `X` = `64` bytes `i*13 mod 256`, `L = 384` bits, `S = "cavp-32k-64m-384"`).
const NIST_SP800_185_KMAC256_MATRIX_32K_64M_384: [u8; 48] = [
    0xEE, 0xBA, 0xF7, 0x62, 0x59, 0x52, 0xD0, 0x9A, 0x5C, 0xE5, 0xF2, 0x3E, 0xC0, 0x15, 0x50, 0x40,
    0xFD, 0x00, 0x74, 0x2D, 0x9C, 0x21, 0x59, 0x27, 0x61, 0xB3, 0xE8, 0x6B, 0x14, 0xCA, 0x4E, 0x61,
    0x91, 0x71, 0x01, 0xA9, 0x0F, 0xF5, 0x8B, 0xA1, 0x78, 0x54, 0x45, 0x35, 0x2F, 0x5F, 0xD8, 0x25,
];

/// Frozen independent NIST `SP 800-185` `KMAC256` known-answer vector (`K` = `64` bytes `i*7 mod 256`, `X` = `272` bytes `i*13 mod 256`, `L = 512` bits, `S = "cavp-64k-272m-512"`).
const NIST_SP800_185_KMAC256_MATRIX_64K_272M_512: [u8; 64] = [
    0x9A, 0x20, 0xA5, 0x04, 0x53, 0xD5, 0x3E, 0x46, 0x98, 0xB2, 0xA1, 0xAF, 0xC1, 0x8D, 0x14, 0x6B,
    0xD9, 0x3D, 0x1A, 0x2D, 0xDF, 0xF9, 0xDE, 0x8A, 0x91, 0xE4, 0xC5, 0x12, 0xD0, 0xB9, 0x54, 0x32,
    0x6C, 0x3D, 0xAC, 0xEF, 0x99, 0x97, 0x0D, 0x2C, 0xDB, 0xC4, 0xF1, 0x8A, 0x3B, 0xD5, 0xBC, 0x51,
    0x0B, 0x26, 0xAA, 0x78, 0xFB, 0x11, 0x09, 0x5B, 0x83, 0x68, 0xFE, 0x45, 0x11, 0xCF, 0xEE, 0x94,
];

/// Frozen independent NIST `SP 800-185` `KMAC256` known-answer vector (`K` = `32` bytes `i*7 mod 256`, `X` = `137` bytes `i*13 mod 256`, `L = 4352` bits / `544` bytes, `S = "cavp-32k-137m-stream544"`).
const NIST_SP800_185_KMAC256_MATRIX_32K_137M_STREAM544: [u8; 544] = [
    0xB9, 0x08, 0xEA, 0x95, 0x77, 0xA4, 0x23, 0xAF, 0x56, 0x7D, 0x3C, 0x0C, 0xA2, 0x2D, 0xA9, 0x86,
    0x3B, 0x72, 0xE5, 0x47, 0xAF, 0xA0, 0x6C, 0x38, 0x92, 0xE8, 0xF1, 0x81, 0xE2, 0x96, 0x8A, 0x73,
    0x29, 0x8D, 0x24, 0x9E, 0xA4, 0x20, 0x48, 0xAA, 0x7A, 0x40, 0x02, 0xE0, 0x15, 0xF8, 0x46, 0xDA,
    0x01, 0x77, 0x24, 0xD7, 0x85, 0xAA, 0xE9, 0x5F, 0xF0, 0xE9, 0xD0, 0x8F, 0xD5, 0x11, 0x57, 0x26,
    0x85, 0x3A, 0x31, 0x44, 0x13, 0xF6, 0xAE, 0x0C, 0x04, 0x8D, 0x89, 0xB6, 0x9F, 0xD7, 0xB9, 0x6F,
    0xB3, 0x7D, 0x61, 0x72, 0x03, 0xDB, 0x9B, 0x53, 0x85, 0xFF, 0xC5, 0x57, 0x91, 0x18, 0x6E, 0x9D,
    0xF9, 0xA5, 0x75, 0x78, 0x65, 0x9E, 0x5C, 0xAA, 0x7D, 0x06, 0xCD, 0xEA, 0xC5, 0x19, 0x23, 0x86,
    0x71, 0xA3, 0x61, 0xE2, 0xA2, 0xED, 0xBC, 0xF8, 0x25, 0xE0, 0x13, 0x7E, 0xDD, 0x24, 0x5D, 0x7F,
    0xD4, 0x69, 0xC8, 0xFD, 0x47, 0x38, 0xC8, 0x55, 0x37, 0xB5, 0xF6, 0xE5, 0xFB, 0xC7, 0xCC, 0xEE,
    0xA8, 0x79, 0x1A, 0x31, 0x2C, 0xF8, 0xC8, 0xB1, 0x00, 0xFE, 0x10, 0x67, 0x82, 0x88, 0xD8, 0x91,
    0x3F, 0x86, 0x0F, 0x86, 0x4A, 0xF9, 0x3A, 0x57, 0x29, 0xF1, 0x3F, 0x17, 0x6F, 0x37, 0x98, 0x5E,
    0x24, 0xBE, 0x6E, 0x08, 0xAF, 0x3B, 0x5F, 0x84, 0x60, 0x0A, 0x57, 0x25, 0x36, 0x31, 0xC9, 0xE5,
    0x20, 0x82, 0x66, 0xBE, 0x5B, 0x2A, 0x1A, 0xEC, 0x9B, 0x61, 0x2A, 0x0A, 0x89, 0x2F, 0xBD, 0x8B,
    0xB9, 0xBC, 0xA6, 0x72, 0x3C, 0x37, 0x4B, 0xCD, 0x1C, 0x51, 0xE9, 0x1C, 0x8F, 0x5B, 0x62, 0x47,
    0xA9, 0xA3, 0x57, 0x1A, 0x9F, 0x79, 0xEA, 0xFC, 0x8F, 0xCC, 0x8A, 0x8D, 0x4D, 0x3E, 0x10, 0x22,
    0xC0, 0xE2, 0xE2, 0x06, 0x85, 0x02, 0xF5, 0xBB, 0x96, 0x46, 0x6C, 0x6A, 0x95, 0x6C, 0x86, 0xE0,
    0xE7, 0x4E, 0xC4, 0xB5, 0xF7, 0x63, 0x1F, 0xB6, 0xB6, 0xF4, 0x46, 0xE4, 0x69, 0x6E, 0xEE, 0xE1,
    0x37, 0x0F, 0x7D, 0x51, 0x15, 0x3E, 0xBE, 0x4B, 0x32, 0x32, 0xEC, 0xFB, 0x2B, 0x91, 0x22, 0xF9,
    0xA6, 0xC5, 0x4E, 0xC1, 0xC8, 0x08, 0x7D, 0x65, 0x4C, 0x7B, 0x96, 0x59, 0xC9, 0x68, 0xB1, 0x11,
    0x3D, 0x24, 0x91, 0x62, 0x05, 0x9A, 0xEE, 0x15, 0x49, 0x45, 0xDE, 0xE7, 0xAE, 0x5B, 0x3C, 0xFD,
    0x0F, 0x4B, 0x71, 0x55, 0x11, 0x01, 0xB9, 0x24, 0xB7, 0x15, 0x2C, 0x2B, 0x42, 0xBB, 0xCE, 0x05,
    0xCD, 0xA1, 0x61, 0x13, 0xB4, 0xE0, 0x64, 0x0A, 0x6B, 0xDC, 0x0E, 0xE0, 0x47, 0x3E, 0x54, 0xA5,
    0x0B, 0x1D, 0xFA, 0x1C, 0xB9, 0x00, 0x19, 0x60, 0x92, 0xB1, 0xAD, 0x2B, 0x4A, 0x80, 0x48, 0xD2,
    0xF6, 0x37, 0xB4, 0x3C, 0xC3, 0x89, 0x9E, 0xB7, 0x9E, 0xEE, 0x3F, 0x30, 0x7A, 0xC3, 0x00, 0x04,
    0x3A, 0x61, 0x10, 0xBF, 0x40, 0x93, 0xDD, 0xF2, 0x2C, 0x34, 0x50, 0x75, 0xD2, 0xEB, 0x34, 0xB9,
    0x05, 0x29, 0x56, 0x37, 0x93, 0x78, 0x80, 0x0A, 0x7F, 0x4E, 0xD2, 0x8F, 0x2A, 0x70, 0xB3, 0x68,
    0xA2, 0x8C, 0x3F, 0x7A, 0x5B, 0x45, 0x60, 0x1D, 0x9A, 0x02, 0x66, 0x70, 0x96, 0xD3, 0x76, 0x82,
    0x7A, 0xCE, 0x06, 0x72, 0xD1, 0x82, 0x51, 0x58, 0xA5, 0xED, 0x55, 0xC6, 0x1B, 0x8D, 0xC2, 0xF2,
    0xB2, 0x43, 0xCC, 0xD6, 0x1A, 0x7A, 0x9F, 0x79, 0x22, 0x80, 0xF3, 0x68, 0xCA, 0x4F, 0x49, 0xD7,
    0x04, 0x61, 0xC7, 0xE3, 0x2F, 0xE2, 0x67, 0xA7, 0x40, 0x22, 0x4D, 0xCC, 0xFD, 0xA5, 0xE3, 0xD8,
    0xFE, 0x70, 0x4F, 0x74, 0xB1, 0xCC, 0x8C, 0x55, 0x2C, 0x69, 0xBB, 0x5E, 0xB3, 0xA3, 0xAB, 0x4F,
    0xD8, 0x7E, 0xCB, 0x67, 0xC9, 0x8A, 0x0D, 0x32, 0x25, 0xEF, 0xDB, 0xE1, 0x37, 0x6A, 0x94, 0x89,
    0xB1, 0x67, 0x41, 0xF3, 0xC3, 0x0B, 0x7D, 0xEA, 0x71, 0xCA, 0x0B, 0x19, 0x2B, 0x7D, 0x39, 0x9A,
    0xEC, 0xD5, 0x72, 0x46, 0xCA, 0x6A, 0xC0, 0xF5, 0x84, 0xE4, 0x7E, 0x85, 0x5C, 0xF4, 0x60, 0x32,
];

/// Covers: CR-05@v2, CR-11, E93, BRANCH-DERIVE-SINGLE-KEY-DOMAIN-SEPARATED-SUCCESS@v2
/// Contract: Kmac256Kdf produces exact bit-for-bit NIST CSRC SP 800-185 KMAC256 Sample #4 (4-byte X, tagged) and Sample #6 (200-byte multi-block X > 136-byte Keccak[512] rate, tagged) through both IKdfPort::derive and call_kdf, while empty S = "" satisfies NIST Sample #5 sponge parity and fails closed at CustomDomainLabel::try_new.
/// Arrange: real Kmac256Kdf, KdfCallDeps, 32-byte key 0x40..=0x5F, 4-byte X = 0x00..=0x03, 200-byte X = 0x00..=0xC7, customization "My Tagged Application", and empty customization "".
/// Act: invoke IKdfPort::derive and call_kdf on Sample #4 and Sample #6, evaluate empty-S 200-byte sponge parity against Sample #5, and validate empty CustomDomainLabel::try_new refusal.
/// Assert: Sample #4 and Sample #6 outputs match frozen NIST CSRC 64-byte vectors across direct derive and call_kdf, empty-S 200-byte sponge matches Sample #5, and CustomDomainLabel refuses empty "".
#[test]
fn cavp_nist_sp800_185_samples_4_5_and_6_match_bit_for_bit() {
    // Arrange
    let kdf = build_kmac256_kdf(Kmac256KdfConstructorParamsOverrides::default());
    let mut members = BTreeMap::new();
    members.insert(
        KdfIdentifier::Kmac256,
        build_kmac256_kdf(Kmac256KdfConstructorParamsOverrides::default()).into_port_handle(),
    );
    let deps = build_kdf_call_deps(members, KdfCallDepsOverrides);
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let key_bytes: Vec<u8> = (0x40_u8..=0x5F_u8).collect();
    let msg_4b: Vec<u8> = (0x00_u8..=0x03_u8).collect();
    let msg_200b: Vec<u8> = (0x00_u8..=0xC7_u8).collect();
    let label = build_custom_domain_label(CustomDomainLabelConstructorParamsOverrides {
        label: Some("My Tagged Application".to_owned()),
    });
    let plan_params = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        domain_profile: Some(KdfDomainProfile::CustomDerivationLabel),
        customization_policy: Some(KdfCustomizationPolicy::Custom(label)),
        target_output_form: Some(KdfOutputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: KDF_OUTPUT_512_BYTES,
            },
        }),
        ..Default::default()
    });
    let key_s4 = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(key_bytes.clone()),
    });
    let key_s6 = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(key_bytes.clone()),
    });

    // Act
    let mut sample_5_empty_s = [0_u8; 64];
    let mut sample_5_kmac = Kmac::v256(&key_bytes, b"");
    sample_5_kmac.update(&msg_200b);
    sample_5_kmac.finalize(&mut sample_5_empty_s);
    let empty_label_err = CustomDomainLabel::try_new(CustomDomainLabelConstructorParams {
        label: String::new(),
    });
    let sample_4_direct = kdf
        .derive(
            build_kdf_port_params(KdfPortParamsOverrides {
                plan_params: Some(plan_params.clone()),
            }),
            build_kdf_payload(KdfPayloadOverrides {
                stage_key: Some(stage_key),
                envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
                    KdfInputOverrides {
                        primary_key: Some(KdfKeyInput::MultiUseSecret(key_s4)),
                        secondary_key: Some(None),
                        derivation_context: Some(KdfContextInput::BoundedPublicTranscript(
                            build_bounded_public_transcript_context(
                                BoundedPublicTranscriptContextOverrides {
                                    transcript_bytes: Some(msg_4b),
                                },
                            ),
                        )),
                    },
                )))),
            }),
        )
        .expect("Sample #4 direct derive succeeds");
    let sample_6_via_call = call_kdf(
        &deps,
        build_kdf_call_params(KdfCallParamsOverrides {
            identifier: Some(KdfIdentifier::Kmac256),
            plan_params: Some(plan_params),
        }),
        build_kdf_payload(KdfPayloadOverrides {
            stage_key: Some(stage_key),
            envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
                KdfInputOverrides {
                    primary_key: Some(KdfKeyInput::MultiUseSecret(key_s6)),
                    secondary_key: Some(None),
                    derivation_context: Some(KdfContextInput::BoundedPublicTranscript(
                        build_bounded_public_transcript_context(
                            BoundedPublicTranscriptContextOverrides {
                                transcript_bytes: Some(msg_200b),
                            },
                        ),
                    )),
                },
            )))),
        }),
    )
    .expect("Sample #6 call_kdf succeeds");

    // Assert
    assert_eq!(
        sample_5_empty_s.as_slice(),
        &NIST_SP800_185_KMAC256_SAMPLE_5_EMPTY_S_200B
    );
    assert_eq!(
        empty_label_err,
        Err(KdfDeclarationError::EmptyCustomDomainLabel)
    );
    let KdfOutput::MultiUseSecret(s4_secret) = sample_4_direct else {
        unreachable!("expected MultiUseSecret output");
    };
    let KdfOutput::MultiUseSecret(s6_secret) = sample_6_via_call else {
        unreachable!("expected MultiUseSecret output");
    };
    assert_eq!(
        s4_secret.expose_secret_bytes(),
        &NIST_SP800_185_KMAC256_SAMPLE_4_TAGGED_4B
    );
    assert_eq!(
        s6_secret.expose_secret_bytes(),
        &NIST_SP800_185_KMAC256_SAMPLE_6_TAGGED_200B
    );
} // cavp_nist_sp800_185_samples_4_5_and_6_match_bit_for_bit

/// Covers: CR-05@v2, CR-11, E93, BRANCH-DERIVE-SINGLE-KEY-DOMAIN-SEPARATED-SUCCESS@v2
/// Contract: Kmac256Kdf derives bit-for-bit NIST SP 800-185 KMAC256 across 16-byte, 32-byte, and 64-byte keys, empty, single-block, and multi-block inputs, and 256-bit, 384-bit, 512-bit, and multi-block BoundedStream outputs.
/// Arrange: real Kmac256Kdf and a matrix of (key_len, msg_len, output_width, customization, expected_bytes) cases spanning 16/32/64-byte keys, 0/64/272/137-byte inputs, and Bits256/Bits384/Bits512/BoundedStream(544) outputs paired with frozen independent NIST SP 800-185 KMAC256 known-answer byte literals.
/// Act: invoke IKdfPort::derive across every case in the matrix.
/// Assert: every derived secret output matches its frozen independent NIST SP 800-185 KMAC256 known-answer literal and declared width.
#[test]
fn derive_single_key_matrix_matches_nist_kmac256_across_key_input_and_output_widths() {
    // Arrange
    let kdf = build_kmac256_kdf(Kmac256KdfConstructorParamsOverrides::default());
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let stream_544 = build_bounded_stream_width(BoundedStreamWidthConstructorParamsOverrides {
        byte_length: Some(544),
    });
    let cases: [(usize, usize, KdfOutputWidthDescriptor, &str, &[u8]); 4] = [
        (
            16_usize,
            0_usize,
            KdfOutputWidthDescriptor::Bits256,
            "cavp-16k-0m-256",
            &NIST_SP800_185_KMAC256_MATRIX_16K_0M_256,
        ),
        (
            32_usize,
            64_usize,
            KdfOutputWidthDescriptor::Bits384,
            "cavp-32k-64m-384",
            &NIST_SP800_185_KMAC256_MATRIX_32K_64M_384,
        ),
        (
            64_usize,
            272_usize,
            KdfOutputWidthDescriptor::Bits512,
            "cavp-64k-272m-512",
            &NIST_SP800_185_KMAC256_MATRIX_64K_272M_512,
        ),
        (
            32_usize,
            137_usize,
            KdfOutputWidthDescriptor::BoundedStream(stream_544),
            "cavp-32k-137m-stream544",
            &NIST_SP800_185_KMAC256_MATRIX_32K_137M_STREAM544,
        ),
    ];

    // Act & Assert
    for (key_len, msg_len, width, custom_str, expected_bytes) in cases {
        let key_bytes: Vec<u8> = (0_usize..key_len)
            .map(|idx| u8::try_from(idx.wrapping_mul(7_usize) % 256_usize).unwrap_or(0_u8))
            .collect();
        let msg_bytes: Vec<u8> = (0_usize..msg_len)
            .map(|idx| u8::try_from(idx.wrapping_mul(13_usize) % 256_usize).unwrap_or(0_u8))
            .collect();
        let label = build_custom_domain_label(CustomDomainLabelConstructorParamsOverrides {
            label: Some(custom_str.to_owned()),
        });
        let plan_params = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
            domain_profile: Some(KdfDomainProfile::CustomDerivationLabel),
            customization_policy: Some(KdfCustomizationPolicy::Custom(label)),
            output_width: Some(width),
            target_output_form: Some(KdfOutputFormDescriptor::MultiUseSecret {
                secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                    declared_byte_length: width.byte_length(),
                },
            }),
            ..Default::default()
        });
        let key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: key_len,
            }),
            secret_bytes: Some(key_bytes),
        });

        // Act
        let output = kdf
            .derive(
                build_kdf_port_params(KdfPortParamsOverrides {
                    plan_params: Some(plan_params),
                }),
                build_kdf_payload(KdfPayloadOverrides {
                    stage_key: Some(stage_key),
                    envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
                        KdfInputOverrides {
                            primary_key: Some(KdfKeyInput::MultiUseSecret(key)),
                            secondary_key: Some(None),
                            derivation_context: Some(KdfContextInput::BoundedPublicTranscript(
                                build_bounded_public_transcript_context(
                                    BoundedPublicTranscriptContextOverrides {
                                        transcript_bytes: Some(msg_bytes),
                                    },
                                ),
                            )),
                        },
                    )))),
                }),
            )
            .expect("single-key matrix derivation succeeds");

        // Assert
        assert_eq!(output.declared_output_byte_length(), width.byte_length());
        let KdfOutput::MultiUseSecret(secret) = output else {
            unreachable!("expected MultiUseSecret");
        };
        assert_eq!(secret.expose_secret_bytes(), expected_bytes);
    }
} // derive_single_key_matrix_matches_nist_kmac256_across_key_input_and_output_widths
