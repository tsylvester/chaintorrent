//! Unit tests proving [`EntropyRequestProduct`] encoding, form inspection, receipt decoding, [`EntropyInput::input_forms`] projection, and seeded malformed-encoding replay.

use proptest::test_runner::{Config, FileFailurePersistence, TestRunner};

use super::interface::{
    DeclarationFuzzSeedCorpus, ENTROPY_DRAW_ENCODING_TAG, ENTROPY_ENCODING_VERSION_V1,
    ENTROPY_REQUEST_ENCODING_BYTE_LENGTH, ENTROPY_REQUEST_ENCODING_TAG, EntropyDeclarationError,
    EntropyInputForms, EntropyRequestFormDescriptor, EntropyRequestProduct, EntropyRequestView,
    MAX_ENTROPY_DRAW_BYTE_LENGTH, MIN_ENTROPY_DRAW_BYTE_LENGTH,
};
use super::mock::{
    EncodeEntropyRequestParamsOverrides, EntropyInputFormsOverrides, EntropyInputOverrides,
    EntropyRequestFormDescriptorOverrides, EntropyRequestViewOverrides,
    build_encode_entropy_request_params, build_entropy_input, build_entropy_input_forms,
    build_entropy_request_form_descriptor, build_entropy_request_product,
    build_entropy_request_view, build_seeded_entropy_request_form_samples,
    declaration_fuzz_seed_corpus, malformed_entropy_request_product_strategy,
    persisted_malformed_entropy_request_regressions, valid_entropy_request_product_strategy,
    wrap_malformed_entropy_request_product,
};

/// Covers: CR-05, BRANCH-ENCODE-REQUEST-ZERO-WIDTH, BRANCH-ENCODE-REQUEST-EXCEEDS-MAXIMUM, BRANCH-ENCODE-REQUEST-VIEW-WIDTH-MISMATCH
/// Contract: EntropyRequestProduct::encode refuses zero width, width exceeding MAX_ENTROPY_DRAW_BYTE_LENGTH, and descriptor/view width mismatches.
/// Arrange: table of invalid EncodeEntropyRequestParams covering width 0, width 4097, and descriptor width 32 vs view width 64.
/// Act: evaluate EntropyRequestProduct::encode on each invalid parameter set.
/// Assert: each case returns its exact typed EntropyDeclarationError variant.
#[test]
fn request_product_encode_refuses_out_of_bounds_and_mismatched_widths() {
    // Arrange
    let cases = [
        (
            "BRANCH-ENCODE-REQUEST-ZERO-WIDTH",
            build_encode_entropy_request_params(EncodeEntropyRequestParamsOverrides {
                form_descriptor: Some(build_entropy_request_form_descriptor(
                    EntropyRequestFormDescriptorOverrides {
                        draw_byte_length: Some(0),
                    },
                )),
                view: Some(build_entropy_request_view(EntropyRequestViewOverrides {
                    draw_byte_length: Some(0),
                })),
            }),
            EntropyDeclarationError::ZeroDrawByteLength,
        ),
        (
            "BRANCH-ENCODE-REQUEST-EXCEEDS-MAXIMUM",
            build_encode_entropy_request_params(EncodeEntropyRequestParamsOverrides {
                form_descriptor: Some(build_entropy_request_form_descriptor(
                    EntropyRequestFormDescriptorOverrides {
                        draw_byte_length: Some(4097),
                    },
                )),
                view: Some(build_entropy_request_view(EntropyRequestViewOverrides {
                    draw_byte_length: Some(4097),
                })),
            }),
            EntropyDeclarationError::DrawByteLengthExceedsMaximum {
                draw_byte_length: 4097,
                max_byte_length: MAX_ENTROPY_DRAW_BYTE_LENGTH,
            },
        ),
        (
            "BRANCH-ENCODE-REQUEST-VIEW-WIDTH-MISMATCH",
            build_encode_entropy_request_params(EncodeEntropyRequestParamsOverrides {
                form_descriptor: Some(build_entropy_request_form_descriptor(
                    EntropyRequestFormDescriptorOverrides {
                        draw_byte_length: Some(32),
                    },
                )),
                view: Some(build_entropy_request_view(EntropyRequestViewOverrides {
                    draw_byte_length: Some(64),
                })),
            }),
            EntropyDeclarationError::RequestViewWidthMismatch {
                descriptor_byte_length: 32,
                view_byte_length: 64,
            },
        ),
    ];

    for (case_name, params, expected_error) in cases {
        // Act
        let result = EntropyRequestProduct::encode(params);

        // Assert
        assert_eq!(result, Err(expected_error), "{case_name}");
    }
} // request_product_encode_refuses_out_of_bounds_and_mismatched_widths

/// Covers: CR-05, BRANCH-ENCODE-REQUEST-VALID, BRANCH-INSPECT-REQUEST-FORM-DESCRIPTOR, BRANCH-DECODE-REQUEST-VALID
/// Contract: EntropyRequestProduct::encode produces the exact 6-byte [0xE0, 1, u32_le] canonical frame, exposes form_descriptor, and decode_receipt recovers EntropyRequestView.
/// Arrange: valid request parameters at lower bound 1, interior width 32, and upper bound 4096 alongside independent expected 6-byte canonical frames.
/// Act: encode each EntropyRequestProduct, inspect form_descriptor, and decode_receipt against its accepted descriptor.
/// Assert: encoded product equals the exact literal 6-byte frame wrapper, form_descriptor matches, and decoded view carries the exact width.
#[test]
fn request_product_encodes_canonical_frame_and_decodes_receipt_across_bounds() {
    // Arrange
    let cases = [
        (
            "min-width-1",
            MIN_ENTROPY_DRAW_BYTE_LENGTH,
            [0xE0_u8, 0x01_u8, 0x01_u8, 0x00_u8, 0x00_u8, 0x00_u8],
        ),
        (
            "interior-width-32",
            32_usize,
            [0xE0_u8, 0x01_u8, 0x20_u8, 0x00_u8, 0x00_u8, 0x00_u8],
        ),
        (
            "max-width-4096",
            MAX_ENTROPY_DRAW_BYTE_LENGTH,
            [0xE0_u8, 0x01_u8, 0x00_u8, 0x10_u8, 0x00_u8, 0x00_u8],
        ),
    ];

    for (case_name, width, expected_bytes) in cases {
        let descriptor =
            build_entropy_request_form_descriptor(EntropyRequestFormDescriptorOverrides {
                draw_byte_length: Some(width),
            });
        let params = build_encode_entropy_request_params(EncodeEntropyRequestParamsOverrides {
            form_descriptor: Some(descriptor),
            ..Default::default()
        });
        let expected_wire =
            wrap_malformed_entropy_request_product(descriptor, expected_bytes.to_vec());

        // Act
        let product = EntropyRequestProduct::encode(params).expect("valid request encode");
        let inspected_form = product.form_descriptor();
        let decoded = product
            .decode_receipt(descriptor)
            .expect("valid request receipt decode");

        // Assert
        assert_eq!(product, expected_wire, "{case_name}");
        assert_eq!(inspected_form, descriptor, "{case_name}");
        assert_eq!(
            decoded,
            EntropyRequestView {
                draw_byte_length: width,
            },
            "{case_name}"
        );
    }
} // request_product_encodes_canonical_frame_and_decodes_receipt_across_bounds

/// Covers: CR-05, BRANCH-DECODE-REQUEST-ZERO-ACCEPTED-WIDTH, BRANCH-DECODE-REQUEST-ACCEPTED-WIDTH-EXCEEDS-MAXIMUM, BRANCH-DECODE-REQUEST-FORM-MISMATCH, BRANCH-DECODE-REQUEST-INVALID-ENCODING-LENGTH, BRANCH-DECODE-REQUEST-INVALID-TAG, BRANCH-DECODE-REQUEST-UNSUPPORTED-VERSION, BRANCH-DECODE-REQUEST-ENCODED-WIDTH-MISMATCH
/// Contract: EntropyRequestProduct::decode_receipt refuses out-of-bounds accepted descriptors, descriptor mismatches, truncated or trailing frame lengths, cross-slot or unknown tags, unsupported versions, and encoded u32 width mismatches.
/// Arrange: table of malformed or mismatched request receipt-decode cases built via builders and wrap_malformed_entropy_request_product.
/// Act: evaluate product.decode_receipt(accepted_form) on every refusal case.
/// Assert: every case returns its exact typed EntropyDeclarationError variant.
#[test]
fn request_product_decode_receipt_refuses_invalid_accepted_forms_and_malformed_frames() {
    // Arrange
    let accepted_32 =
        build_entropy_request_form_descriptor(EntropyRequestFormDescriptorOverrides {
            draw_byte_length: Some(32),
        });
    let actual_64 = build_entropy_request_form_descriptor(EntropyRequestFormDescriptorOverrides {
        draw_byte_length: Some(64),
    });
    let valid_32 = build_entropy_request_product(EncodeEntropyRequestParamsOverrides::default());
    let cases = [
        (
            "BRANCH-DECODE-REQUEST-ZERO-ACCEPTED-WIDTH",
            valid_32.clone(),
            EntropyRequestFormDescriptor::FreshDraw {
                draw_byte_length: 0,
            },
            EntropyDeclarationError::ZeroDrawByteLength,
        ),
        (
            "BRANCH-DECODE-REQUEST-ACCEPTED-WIDTH-EXCEEDS-MAXIMUM",
            valid_32,
            EntropyRequestFormDescriptor::FreshDraw {
                draw_byte_length: 4097,
            },
            EntropyDeclarationError::DrawByteLengthExceedsMaximum {
                draw_byte_length: 4097,
                max_byte_length: MAX_ENTROPY_DRAW_BYTE_LENGTH,
            },
        ),
        (
            "BRANCH-DECODE-REQUEST-FORM-MISMATCH",
            build_entropy_request_product(EncodeEntropyRequestParamsOverrides {
                form_descriptor: Some(actual_64),
                ..Default::default()
            }),
            accepted_32,
            EntropyDeclarationError::RequestFormMismatch {
                expected: accepted_32,
                actual: actual_64,
            },
        ),
        (
            "BRANCH-DECODE-REQUEST-INVALID-ENCODING-LENGTH:truncated",
            wrap_malformed_entropy_request_product(
                accepted_32,
                vec![
                    ENTROPY_REQUEST_ENCODING_TAG,
                    ENTROPY_ENCODING_VERSION_V1,
                    32,
                    0,
                    0,
                ],
            ),
            accepted_32,
            EntropyDeclarationError::InvalidRequestEncodingLength {
                expected_byte_length: ENTROPY_REQUEST_ENCODING_BYTE_LENGTH,
                actual_byte_length: 5,
            },
        ),
        (
            "BRANCH-DECODE-REQUEST-INVALID-ENCODING-LENGTH:trailing",
            wrap_malformed_entropy_request_product(
                accepted_32,
                vec![
                    ENTROPY_REQUEST_ENCODING_TAG,
                    ENTROPY_ENCODING_VERSION_V1,
                    32,
                    0,
                    0,
                    0,
                    0xFF,
                ],
            ),
            accepted_32,
            EntropyDeclarationError::InvalidRequestEncodingLength {
                expected_byte_length: ENTROPY_REQUEST_ENCODING_BYTE_LENGTH,
                actual_byte_length: 7,
            },
        ),
        (
            "BRANCH-DECODE-REQUEST-INVALID-TAG:cross-slot-draw-tag",
            wrap_malformed_entropy_request_product(
                accepted_32,
                vec![
                    ENTROPY_DRAW_ENCODING_TAG,
                    ENTROPY_ENCODING_VERSION_V1,
                    32,
                    0,
                    0,
                    0,
                ],
            ),
            accepted_32,
            EntropyDeclarationError::InvalidRequestEncodingTag {
                expected_tag: ENTROPY_REQUEST_ENCODING_TAG,
                actual_tag: ENTROPY_DRAW_ENCODING_TAG,
            },
        ),
        (
            "BRANCH-DECODE-REQUEST-UNSUPPORTED-VERSION:v0",
            wrap_malformed_entropy_request_product(
                accepted_32,
                vec![ENTROPY_REQUEST_ENCODING_TAG, 0_u8, 32, 0, 0, 0],
            ),
            accepted_32,
            EntropyDeclarationError::UnsupportedRequestEncodingVersion {
                actual_version: 0_u8,
            },
        ),
        (
            "BRANCH-DECODE-REQUEST-UNSUPPORTED-VERSION:v2",
            wrap_malformed_entropy_request_product(
                accepted_32,
                vec![ENTROPY_REQUEST_ENCODING_TAG, 2_u8, 32, 0, 0, 0],
            ),
            accepted_32,
            EntropyDeclarationError::UnsupportedRequestEncodingVersion {
                actual_version: 2_u8,
            },
        ),
        (
            "BRANCH-DECODE-REQUEST-ENCODED-WIDTH-MISMATCH",
            wrap_malformed_entropy_request_product(
                accepted_32,
                vec![
                    ENTROPY_REQUEST_ENCODING_TAG,
                    ENTROPY_ENCODING_VERSION_V1,
                    64,
                    0,
                    0,
                    0,
                ],
            ),
            accepted_32,
            EntropyDeclarationError::RequestEncodedWidthMismatch {
                expected_byte_length: 32,
                encoded_byte_length: 64,
            },
        ),
    ];

    for (case_name, product, accepted_form, expected_error) in cases {
        // Act
        let result = product.decode_receipt(accepted_form);

        // Assert
        assert_eq!(result, Err(expected_error), "{case_name}");
    }
} // request_product_decode_receipt_refuses_invalid_accepted_forms_and_malformed_frames

/// Covers: CR-05, BRANCH-INPUT-FORMS-PROJECTION
/// Contract: EntropyInput::input_forms projects self.request.form_descriptor() into EntropyInputForms without decoding private bytes.
/// Arrange: EntropyInput carrying a 96-byte malformed-payload request wrapper alongside a 32-byte counterfactual form.
/// Act: evaluate input.input_forms().
/// Assert: projected EntropyInputForms equals FreshDraw(96) and differs from FreshDraw(32).
#[test]
fn entropy_input_projects_request_form_descriptor_without_decoding_bytes() {
    // Arrange
    let form_96 = build_entropy_request_form_descriptor(EntropyRequestFormDescriptorOverrides {
        draw_byte_length: Some(96),
    });
    let input = build_entropy_input(EntropyInputOverrides {
        request: Some(wrap_malformed_entropy_request_product(
            form_96,
            vec![0x00_u8],
        )),
    });
    let counterfactual = build_entropy_input_forms(EntropyInputFormsOverrides::default());

    // Act
    let projected = input.input_forms();

    // Assert
    assert_eq!(projected, EntropyInputForms { request: form_96 });
    assert_ne!(projected, counterfactual);
} // entropy_input_projects_request_form_descriptor_without_decoding_bytes

/// Covers: CR-05, BRANCH-ENCODE-REQUEST-VALID, BRANCH-DECODE-REQUEST-VALID
/// Contract: every seeded and strategy-generated request form instance passes decode_receipt and every persisted or shrinking malformed request encoding fails decode_receipt.
/// Arrange: seeded valid request samples (bounds + 24 interior samples), persisted request regression fixtures, DeclarationFuzzSeedCorpus seeds, and a FileFailurePersistence TestRunner over valid_entropy_request_product_strategy and malformed_entropy_request_product_strategy.
/// Act: decode every seeded and strategy-generated valid request product and every persisted and shrinking malformed request case.
/// Assert: all 26 seeded valid samples and the valid strategy run return Ok matching their declared draw width, all persisted and shrinking malformed cases return Err, and the fuzz seed corpus is non-empty.
#[test]
fn seeded_request_form_samples_conform_and_malformed_generators_are_refused() {
    // Arrange
    let valid_samples = build_seeded_entropy_request_form_samples(0xEC05_0001_u64, 24);
    let regressions = persisted_malformed_entropy_request_regressions();
    let fuzz_seeds: DeclarationFuzzSeedCorpus = declaration_fuzz_seed_corpus();
    let mut runner = TestRunner::new(Config {
        cases: 48,
        failure_persistence: Some(Box::new(FileFailurePersistence::WithSource(
            "proptest-regressions",
        ))),
        ..Config::default()
    });
    let valid_strategy = valid_entropy_request_product_strategy();
    let malformed_strategy = malformed_entropy_request_product_strategy();

    // Act
    let valid_outcomes: Vec<_> = valid_samples
        .into_iter()
        .map(|product| {
            let form = product.form_descriptor();
            (form, product.decode_receipt(form))
        })
        .collect();
    let valid_strategy_outcome = runner.run(&valid_strategy, |product| {
        let form = product.form_descriptor();
        let decoded = product.decode_receipt(form).map_err(|err| {
            proptest::test_runner::TestCaseError::fail(format!(
                "valid request product strategy failed decode_receipt: {err}"
            ))
        })?;
        if decoded.draw_byte_length != form.draw_byte_length() {
            return Err(proptest::test_runner::TestCaseError::fail(format!(
                "decoded width {} disagreed with descriptor width {}",
                decoded.draw_byte_length,
                form.draw_byte_length()
            )));
        }
        Ok(())
    });
    let regression_outcomes: Vec<_> = regressions
        .into_iter()
        .map(|reg| reg.product.decode_receipt(reg.accepted_form))
        .collect();
    let malformed_strategy_outcome = runner.run(&malformed_strategy, |malformed| {
        if let Ok(unexpected) = malformed.product.decode_receipt(malformed.accepted_form) {
            return Err(proptest::test_runner::TestCaseError::fail(format!(
                "malformed request product unexpectedly decoded to {unexpected:?}"
            )));
        }
        Ok(())
    });

    // Assert
    assert_eq!(valid_outcomes.len(), 26);
    for (accepted_form, outcome) in valid_outcomes {
        assert_eq!(
            outcome,
            Ok(EntropyRequestView {
                draw_byte_length: accepted_form.draw_byte_length(),
            })
        );
    }
    assert!(valid_strategy_outcome.is_ok());
    for outcome in regression_outcomes {
        assert!(outcome.is_err());
    }
    assert!(malformed_strategy_outcome.is_ok());
    assert!(!fuzz_seeds.is_empty());
} // seeded_request_form_samples_conform_and_malformed_generators_are_refused
