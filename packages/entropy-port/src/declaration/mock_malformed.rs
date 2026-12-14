//! Shrinking malformed-encoding generators, persisted regression fixtures, and fuzz seed corpus helpers for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapper,
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use proptest::collection;
use proptest::prelude::{BoxedStrategy, Strategy, any};
use proptest::strategy::Union;

use super::interface::{
    DeclarationFuzzSeedCorpus, ENTROPY_DRAW_ENCODING_TAG, ENTROPY_DRAW_HEADER_BYTE_LENGTH,
    ENTROPY_ENCODING_VERSION_V1, ENTROPY_REQUEST_ENCODING_BYTE_LENGTH,
    ENTROPY_REQUEST_ENCODING_TAG, EntropyDrawFormDescriptor, EntropyDrawProduct,
    EntropyRequestFormDescriptor, EntropyRequestProduct, MAX_ENTROPY_DRAW_BYTE_LENGTH,
};
use super::mock::{
    EncodeEntropyDrawParamsOverrides, EncodeEntropyRequestParamsOverrides,
    build_entropy_draw_product, build_entropy_request_product, wrap_malformed_entropy_draw_product,
    wrap_malformed_entropy_request_product,
};
use super::mock_proptest::draw_width_strategy;

/// Pair of an accepted [`EntropyRequestFormDescriptor`] and a malformed [`EntropyRequestProduct`] that must fail receipt decoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MalformedEntropyRequestCase {
    /// Accepted request form descriptor handed to [`EntropyRequestProduct::decode_receipt`].
    pub accepted_form: EntropyRequestFormDescriptor,
    /// Corrupt request product wrapper under test.
    pub product: EntropyRequestProduct,
}

/// Pair of an accepted [`EntropyDrawFormDescriptor`] and a malformed [`EntropyDrawProduct`] that must fail receipt decoding.
#[derive(Clone, Debug)]
pub struct MalformedEntropyDrawCase {
    /// Accepted draw form descriptor handed to [`EntropyDrawProduct::decode_receipt`].
    pub accepted_form: EntropyDrawFormDescriptor,
    /// Corrupt secret draw product wrapper under test.
    pub product: EntropyDrawProduct,
}

fn canonical_request_frame(tag: u8, version: u8, encoded_width: u32) -> Vec<u8> {
    let [b0, b1, b2, b3] = encoded_width.to_le_bytes();
    vec![tag, version, b0, b1, b2, b3]
}

fn canonical_draw_frame(tag: u8, version: u8, encoded_width: u32, payload: &[u8]) -> SecretWrapper {
    let [b0, b1, b2, b3] = encoded_width.to_le_bytes();
    let total = ENTROPY_DRAW_HEADER_BYTE_LENGTH.saturating_add(payload.len());
    let mut bytes = Vec::with_capacity(total);
    bytes.extend_from_slice(&[tag, version, b0, b1, b2, b3]);
    bytes.extend_from_slice(payload);
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: bytes.len(),
        }),
        secret_bytes: Some(bytes),
    })
}

/// Shrinking malformed-encoding strategy for [`EntropyRequestProduct::decode_receipt`], including unsupported encoding versions.
pub fn malformed_entropy_request_product_strategy() -> BoxedStrategy<MalformedEntropyRequestCase> {
    let form_mismatch = (1_usize..MAX_ENTROPY_DRAW_BYTE_LENGTH).prop_map(|width| {
        let other_width = width.saturating_add(1);
        let accepted_form = EntropyRequestFormDescriptor::FreshDraw {
            draw_byte_length: width,
        };
        let actual_form = EntropyRequestFormDescriptor::FreshDraw {
            draw_byte_length: other_width,
        };
        MalformedEntropyRequestCase {
            accepted_form,
            product: build_entropy_request_product(EncodeEntropyRequestParamsOverrides {
                form_descriptor: Some(actual_form),
                ..Default::default()
            }),
        }
    });
    let truncated = (
        draw_width_strategy(),
        collection::vec(any::<u8>(), 0..ENTROPY_REQUEST_ENCODING_BYTE_LENGTH),
    )
        .prop_map(|(width, raw)| {
            let accepted_form = EntropyRequestFormDescriptor::FreshDraw {
                draw_byte_length: width,
            };
            MalformedEntropyRequestCase {
                accepted_form,
                product: wrap_malformed_entropy_request_product(accepted_form, raw),
            }
        });
    let trailing =
        (draw_width_strategy(), collection::vec(any::<u8>(), 7..=24)).prop_map(|(width, raw)| {
            let accepted_form = EntropyRequestFormDescriptor::FreshDraw {
                draw_byte_length: width,
            };
            MalformedEntropyRequestCase {
                accepted_form,
                product: wrap_malformed_entropy_request_product(accepted_form, raw),
            }
        });
    let bad_tag = (
        draw_width_strategy(),
        any::<u8>().prop_filter("non-request tag", |&tag| {
            tag != ENTROPY_REQUEST_ENCODING_TAG
        }),
    )
        .prop_map(|(width, tag)| {
            let accepted_form = EntropyRequestFormDescriptor::FreshDraw {
                draw_byte_length: width,
            };
            let width_u32 = u32::try_from(width).expect("bounded draw width fits u32");
            MalformedEntropyRequestCase {
                accepted_form,
                product: wrap_malformed_entropy_request_product(
                    accepted_form,
                    canonical_request_frame(tag, ENTROPY_ENCODING_VERSION_V1, width_u32),
                ),
            }
        });
    let bad_version = (
        draw_width_strategy(),
        any::<u8>().prop_filter("unsupported request version", |&ver| {
            ver != ENTROPY_ENCODING_VERSION_V1
        }),
    )
        .prop_map(|(width, version)| {
            let accepted_form = EntropyRequestFormDescriptor::FreshDraw {
                draw_byte_length: width,
            };
            let width_u32 = u32::try_from(width).expect("bounded draw width fits u32");
            MalformedEntropyRequestCase {
                accepted_form,
                product: wrap_malformed_entropy_request_product(
                    accepted_form,
                    canonical_request_frame(ENTROPY_REQUEST_ENCODING_TAG, version, width_u32),
                ),
            }
        });
    let bad_width = (draw_width_strategy(), any::<u32>())
        .prop_filter("mismatched encoded u32 width", |(width, encoded)| {
            usize::try_from(*encoded).ok() != Some(*width)
        })
        .prop_map(|(width, encoded)| {
            let accepted_form = EntropyRequestFormDescriptor::FreshDraw {
                draw_byte_length: width,
            };
            MalformedEntropyRequestCase {
                accepted_form,
                product: wrap_malformed_entropy_request_product(
                    accepted_form,
                    canonical_request_frame(
                        ENTROPY_REQUEST_ENCODING_TAG,
                        ENTROPY_ENCODING_VERSION_V1,
                        encoded,
                    ),
                ),
            }
        });
    Union::new([
        form_mismatch.boxed(),
        truncated.boxed(),
        trailing.boxed(),
        bad_tag.boxed(),
        bad_version.boxed(),
        bad_width.boxed(),
    ])
    .boxed()
}

/// Shrinking malformed-encoding strategy for [`EntropyDrawProduct::decode_receipt`], including unsupported encoding versions.
pub fn malformed_entropy_draw_product_strategy() -> BoxedStrategy<MalformedEntropyDrawCase> {
    let form_mismatch = (1_usize..128_usize).prop_map(|width| {
        let other_width = width.saturating_add(1);
        let accepted_form = EntropyDrawFormDescriptor::SecretRandomBytes {
            draw_byte_length: width,
        };
        let actual_form = EntropyDrawFormDescriptor::SecretRandomBytes {
            draw_byte_length: other_width,
        };
        MalformedEntropyDrawCase {
            accepted_form,
            product: build_entropy_draw_product(EncodeEntropyDrawParamsOverrides {
                form_descriptor: Some(actual_form),
                ..Default::default()
            }),
        }
    });
    let wrong_material = (1_usize..=64_usize).prop_map(|width| {
        let accepted_form = EntropyDrawFormDescriptor::SecretRandomBytes {
            draw_byte_length: width,
        };
        let total = ENTROPY_DRAW_HEADER_BYTE_LENGTH.saturating_add(width);
        let wrapper = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                declared_byte_length: total,
            }),
            secret_bytes: Some(vec![0xAA; total]),
        });
        MalformedEntropyDrawCase {
            accepted_form,
            product: wrap_malformed_entropy_draw_product(accepted_form, wrapper),
        }
    });
    let truncated_header = (
        1_usize..=64_usize,
        collection::vec(any::<u8>(), 1..ENTROPY_DRAW_HEADER_BYTE_LENGTH),
    )
        .prop_map(|(width, raw)| {
            let accepted_form = EntropyDrawFormDescriptor::SecretRandomBytes {
                draw_byte_length: width,
            };
            let wrapper = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
                    declared_byte_length: raw.len(),
                }),
                secret_bytes: Some(raw),
            });
            MalformedEntropyDrawCase {
                accepted_form,
                product: wrap_malformed_entropy_draw_product(accepted_form, wrapper),
            }
        });
    let bad_tag = (
        1_usize..=64_usize,
        any::<u8>().prop_filter("non-draw tag", |&tag| tag != ENTROPY_DRAW_ENCODING_TAG),
    )
        .prop_map(|(width, tag)| {
            let accepted_form = EntropyDrawFormDescriptor::SecretRandomBytes {
                draw_byte_length: width,
            };
            let width_u32 = u32::try_from(width).expect("bounded draw width fits u32");
            let payload = vec![0x42; width];
            MalformedEntropyDrawCase {
                accepted_form,
                product: wrap_malformed_entropy_draw_product(
                    accepted_form,
                    canonical_draw_frame(tag, ENTROPY_ENCODING_VERSION_V1, width_u32, &payload),
                ),
            }
        });
    let bad_version = (
        1_usize..=64_usize,
        any::<u8>().prop_filter("unsupported draw version", |&ver| {
            ver != ENTROPY_ENCODING_VERSION_V1
        }),
    )
        .prop_map(|(width, version)| {
            let accepted_form = EntropyDrawFormDescriptor::SecretRandomBytes {
                draw_byte_length: width,
            };
            let width_u32 = u32::try_from(width).expect("bounded draw width fits u32");
            let payload = vec![0x42; width];
            MalformedEntropyDrawCase {
                accepted_form,
                product: wrap_malformed_entropy_draw_product(
                    accepted_form,
                    canonical_draw_frame(ENTROPY_DRAW_ENCODING_TAG, version, width_u32, &payload),
                ),
            }
        });
    let bad_width = (1_usize..=64_usize, any::<u32>())
        .prop_filter("mismatched draw u32 width", |(width, encoded)| {
            usize::try_from(*encoded).ok() != Some(*width)
        })
        .prop_map(|(width, encoded)| {
            let accepted_form = EntropyDrawFormDescriptor::SecretRandomBytes {
                draw_byte_length: width,
            };
            let payload = vec![0x42; width];
            MalformedEntropyDrawCase {
                accepted_form,
                product: wrap_malformed_entropy_draw_product(
                    accepted_form,
                    canonical_draw_frame(
                        ENTROPY_DRAW_ENCODING_TAG,
                        ENTROPY_ENCODING_VERSION_V1,
                        encoded,
                        &payload,
                    ),
                ),
            }
        });
    let bad_payload_length = (2_usize..=64_usize, collection::vec(any::<u8>(), 0..=96))
        .prop_filter("mismatched payload byte count", |(width, payload)| {
            payload.len() != *width
        })
        .prop_map(|(width, payload)| {
            let accepted_form = EntropyDrawFormDescriptor::SecretRandomBytes {
                draw_byte_length: width,
            };
            let width_u32 = u32::try_from(width).expect("bounded draw width fits u32");
            MalformedEntropyDrawCase {
                accepted_form,
                product: wrap_malformed_entropy_draw_product(
                    accepted_form,
                    canonical_draw_frame(
                        ENTROPY_DRAW_ENCODING_TAG,
                        ENTROPY_ENCODING_VERSION_V1,
                        width_u32,
                        &payload,
                    ),
                ),
            }
        });
    Union::new([
        form_mismatch.boxed(),
        wrong_material.boxed(),
        truncated_header.boxed(),
        bad_tag.boxed(),
        bad_version.boxed(),
        bad_width.boxed(),
        bad_payload_length.boxed(),
    ])
    .boxed()
}

/// Persisted minimal regression fixtures replayed ahead of seeded malformed [`EntropyRequestProduct`] runs.
pub fn persisted_malformed_entropy_request_regressions() -> Vec<MalformedEntropyRequestCase> {
    let accepted_form = EntropyRequestFormDescriptor::FreshDraw {
        draw_byte_length: 16,
    };
    vec![
        MalformedEntropyRequestCase {
            accepted_form,
            product: wrap_malformed_entropy_request_product(
                accepted_form,
                vec![ENTROPY_REQUEST_ENCODING_TAG],
            ),
        },
        MalformedEntropyRequestCase {
            accepted_form,
            product: wrap_malformed_entropy_request_product(
                accepted_form,
                canonical_request_frame(ENTROPY_DRAW_ENCODING_TAG, ENTROPY_ENCODING_VERSION_V1, 16),
            ),
        },
        MalformedEntropyRequestCase {
            accepted_form,
            product: wrap_malformed_entropy_request_product(
                accepted_form,
                canonical_request_frame(ENTROPY_REQUEST_ENCODING_TAG, 0, 16),
            ),
        },
        MalformedEntropyRequestCase {
            accepted_form,
            product: wrap_malformed_entropy_request_product(
                accepted_form,
                canonical_request_frame(ENTROPY_REQUEST_ENCODING_TAG, 2, 16),
            ),
        },
        MalformedEntropyRequestCase {
            accepted_form,
            product: wrap_malformed_entropy_request_product(
                accepted_form,
                canonical_request_frame(
                    ENTROPY_REQUEST_ENCODING_TAG,
                    ENTROPY_ENCODING_VERSION_V1,
                    32,
                ),
            ),
        },
    ]
}

/// Persisted minimal regression fixtures replayed ahead of seeded malformed [`EntropyDrawProduct`] runs.
pub fn persisted_malformed_entropy_draw_regressions() -> Vec<MalformedEntropyDrawCase> {
    let accepted_form = EntropyDrawFormDescriptor::SecretRandomBytes {
        draw_byte_length: 8,
    };
    let payload = [0x11_u8; 8];
    vec![
        MalformedEntropyDrawCase {
            accepted_form,
            product: wrap_malformed_entropy_draw_product(
                accepted_form,
                build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
                        declared_byte_length: 5,
                    }),
                    secret_bytes: Some(vec![ENTROPY_DRAW_ENCODING_TAG, 1, 8, 0, 0]),
                }),
            ),
        },
        MalformedEntropyDrawCase {
            accepted_form,
            product: wrap_malformed_entropy_draw_product(
                accepted_form,
                canonical_draw_frame(
                    ENTROPY_REQUEST_ENCODING_TAG,
                    ENTROPY_ENCODING_VERSION_V1,
                    8,
                    &payload,
                ),
            ),
        },
        MalformedEntropyDrawCase {
            accepted_form,
            product: wrap_malformed_entropy_draw_product(
                accepted_form,
                canonical_draw_frame(ENTROPY_DRAW_ENCODING_TAG, 0, 8, &payload),
            ),
        },
        MalformedEntropyDrawCase {
            accepted_form,
            product: wrap_malformed_entropy_draw_product(
                accepted_form,
                canonical_draw_frame(ENTROPY_DRAW_ENCODING_TAG, 2, 8, &payload),
            ),
        },
        MalformedEntropyDrawCase {
            accepted_form,
            product: wrap_malformed_entropy_draw_product(
                accepted_form,
                canonical_draw_frame(
                    ENTROPY_DRAW_ENCODING_TAG,
                    ENTROPY_ENCODING_VERSION_V1,
                    16,
                    &payload,
                ),
            ),
        },
        MalformedEntropyDrawCase {
            accepted_form,
            product: wrap_malformed_entropy_draw_product(
                accepted_form,
                canonical_draw_frame(
                    ENTROPY_DRAW_ENCODING_TAG,
                    ENTROPY_ENCODING_VERSION_V1,
                    8,
                    &payload[..4],
                ),
            ),
        },
    ]
}

/// Maps a fuzzer tag byte deterministically onto one of the 16 closed [`SecretFormDescriptor`] variants.
pub fn secret_form_descriptor_for_fuzz_selector(
    selector: u8,
    declared_byte_length: usize,
) -> SecretFormDescriptor {
    match selector & 0x0F_u8 {
        0 => SecretFormDescriptor::EntropyDraw {
            declared_byte_length,
        },
        1 => SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length,
        },
        2 => SecretFormDescriptor::PostQuantumAnchorKey {
            declared_byte_length,
        },
        3 => SecretFormDescriptor::RecipientEnvelopeSecret {
            declared_byte_length,
        },
        4 => SecretFormDescriptor::IssuanceSecret {
            declared_byte_length,
        },
        5 => SecretFormDescriptor::HolderSeed {
            declared_byte_length,
        },
        6 => SecretFormDescriptor::PublisherDerivationSeed {
            declared_byte_length,
        },
        7 => SecretFormDescriptor::WrappingKey {
            declared_byte_length,
        },
        8 => SecretFormDescriptor::DecryptedCredential {
            declared_byte_length,
        },
        9 => SecretFormDescriptor::PieceGroupKey {
            declared_byte_length,
        },
        10 => SecretFormDescriptor::VerificationSecret {
            declared_byte_length,
        },
        11 => SecretFormDescriptor::CipherState {
            declared_byte_length,
        },
        12 => SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length,
        },
        13 => SecretFormDescriptor::TrapdoorSetupIntermediate {
            declared_byte_length,
        },
        14 => SecretFormDescriptor::ProtocolWitness {
            declared_byte_length,
        },
        _ => SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length,
        },
    }
}

/// Deterministic byte seed corpus combining persisted regression fixtures and malformed wire frames for `fuzz/fuzz_targets/declaration.rs`.
pub fn declaration_fuzz_seed_corpus() -> DeclarationFuzzSeedCorpus {
    let mut seeds: DeclarationFuzzSeedCorpus = vec![
        vec![0, b'o', b's'],
        vec![0],
        vec![0, b'O', b'S'],
        vec![0, b'm', b'o', b'c', b'k'],
    ];
    for req_case in persisted_malformed_entropy_request_regressions() {
        let width_u16 = u16::try_from(req_case.accepted_form.draw_byte_length()).unwrap_or(16);
        let [a0, a1] = width_u16.to_le_bytes();
        let p_u16 =
            u16::try_from(req_case.product.form_descriptor.draw_byte_length()).unwrap_or(16);
        let [p0, p1] = p_u16.to_le_bytes();
        let mut frame = vec![1, a0, a1, p0, p1];
        frame.extend_from_slice(&req_case.product.encoding);
        seeds.push(frame);
    }
    for draw_case in persisted_malformed_entropy_draw_regressions() {
        let width_u16 = u16::try_from(draw_case.accepted_form.draw_byte_length()).unwrap_or(8);
        let [a0, a1] = width_u16.to_le_bytes();
        let p_u16 =
            u16::try_from(draw_case.product.form_descriptor.draw_byte_length()).unwrap_or(8);
        let [p0, p1] = p_u16.to_le_bytes();
        let kind_sel = if draw_case.product.encoding.form_descriptor().material_kind()
            == SecretMaterialKind::EntropyDraw
        {
            0_u8
        } else {
            7_u8
        };
        let mut frame = vec![2, a0, a1, p0, p1, kind_sel];
        frame.extend_from_slice(draw_case.product.encoding.expose_secret_bytes());
        seeds.push(frame);
    }
    seeds
}
