//! Unit tests proving [`super::EntropyDrawProduct`] keyed fingerprinting, descriptor-only formatting, [`super::EntropyOutput::output_forms`], constant-time equality, and seeded malformed-encoding replay.

use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestParamsOverrides, SecretFormDescriptor,
    SecretWrapperConstructorParamsOverrides, SecretWrapperError, build_keyed_digest_params,
    build_secret_wrapper,
};
use proptest::test_runner::{Config, FileFailurePersistence, TestRunner};
use subtle::ConstantTimeEq;

use super::interface::{DeclarationFuzzSeedCorpus, EntropyDeclarationError, EntropyOutputForms};
use super::mock::{
    EncodeEntropyDrawParamsOverrides, EntropyDrawFormDescriptorOverrides, EntropyDrawViewOverrides,
    EntropyOutputFormsOverrides, EntropyOutputOverrides, build_encode_entropy_draw_params,
    build_entropy_draw_form_descriptor, build_entropy_draw_product, build_entropy_draw_view,
    build_entropy_output, build_entropy_output_forms, build_seeded_entropy_draw_form_samples,
    declaration_fuzz_seed_corpus, malformed_entropy_draw_product_strategy,
    persisted_malformed_entropy_draw_regressions, valid_entropy_draw_product_strategy,
};

/// Covers: CR-05, BRANCH-DRAW-KEYED-DIGEST-DELEGATE-ERROR, BRANCH-DRAW-KEYED-DIGEST-SUCCESS
/// Contract: EntropyDrawProduct::keyed_digest computes deterministic domain-separated 64-byte KMAC256 digests and wraps SecretWrapperError unchanged on invalid parameters.
/// Arrange: two draw products differing in payload bytes alongside valid KeyedDigestParams, altered customization params, and empty-key invalid params.
/// Act: evaluate keyed_digest across identical, altered-domain, altered-payload, and invalid-key calls.
/// Assert: identical calls match in 64 bytes, altered domain or payload produces distinct digests, and empty key returns Err(SecretWrapper(EmptyDigestKey)).
#[test]
fn draw_product_keyed_digest_computes_domain_separated_digest_and_propagates_errors() {
    // Arrange
    let first_product = build_entropy_draw_product(EncodeEntropyDrawParamsOverrides::default());
    let distinct_product = build_entropy_draw_product(EncodeEntropyDrawParamsOverrides {
        view: Some(build_entropy_draw_view(EntropyDrawViewOverrides {
            random_bytes: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
                        declared_byte_length: 32,
                    }),
                    secret_bytes: Some(vec![0x99_u8; 32]),
                },
            )),
        })),
        ..Default::default()
    });
    let valid_params = build_keyed_digest_params(KeyedDigestParamsOverrides::default());
    let other_domain = build_keyed_digest_params(KeyedDigestParamsOverrides {
        customization: Some(b"chaintorrent.entropy.draw.v2"),
        ..Default::default()
    });
    let empty_key_params = build_keyed_digest_params(KeyedDigestParamsOverrides {
        digest_key: Some(b""),
        ..Default::default()
    });

    // Act
    let digest_a = first_product
        .keyed_digest(valid_params)
        .expect("valid digest");
    let digest_b = first_product
        .keyed_digest(valid_params)
        .expect("valid digest");
    let digest_other_domain = first_product
        .keyed_digest(other_domain)
        .expect("other domain digest");
    let digest_other_payload = distinct_product
        .keyed_digest(valid_params)
        .expect("other payload digest");
    let refused = first_product.keyed_digest(empty_key_params);

    // Assert
    assert_eq!(digest_a.bytes.len(), KEYED_DIGEST_BYTE_LENGTH);
    assert_eq!(digest_a, digest_b);
    assert_ne!(digest_a, digest_other_domain);
    assert_ne!(digest_a, digest_other_payload);
    assert_eq!(
        refused,
        Err(EntropyDeclarationError::SecretWrapper(
            SecretWrapperError::EmptyDigestKey
        ))
    );
} // draw_product_keyed_digest_computes_domain_separated_digest_and_propagates_errors

/// Covers: CR-05, BRANCH-DRAW-VIEW-DISPLAY-DESCRIPTOR-ONLY, BRANCH-DRAW-PRODUCT-DEBUG-DESCRIPTOR-ONLY, BRANCH-DRAW-PRODUCT-DISPLAY-DESCRIPTOR-ONLY, BRANCH-OUTPUT-FORMS-PROJECTION
/// Contract: EntropyDrawView Display, EntropyDrawProduct Debug/Display, and EntropyOutput::output_forms emit form descriptors alone and never read or render secret payload bytes.
/// Arrange: 16-byte ASCII secret payload b"SENSITIVE_DRAW!!" wrapped in EntropyDrawView, EntropyDrawProduct, and EntropyOutput.
/// Act: format view Display, product Debug and Display, and project output.output_forms().
/// Assert: formatted texts equal exact descriptor-only strings omitting "SENSITIVE" and output_forms equals SecretRandomBytes(16).
#[test]
fn draw_view_product_and_output_expose_form_descriptors_alone_without_secret_leakage() {
    // Arrange
    let form_16 = build_entropy_draw_form_descriptor(EntropyDrawFormDescriptorOverrides {
        draw_byte_length: Some(16),
    });
    let view = build_entropy_draw_view(EntropyDrawViewOverrides {
        random_bytes: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
                    declared_byte_length: 16,
                }),
                secret_bytes: Some(b"SENSITIVE_DRAW!!".to_vec()),
            },
        )),
    });
    let product = build_entropy_draw_product(EncodeEntropyDrawParamsOverrides {
        form_descriptor: Some(form_16),
        view: Some(view.clone()),
    });
    let output = build_entropy_output(EntropyOutputOverrides {
        random_bytes: Some(product.clone()),
    });
    let counterfactual_forms = build_entropy_output_forms(EntropyOutputFormsOverrides::default());

    // Act
    let view_display = format!("{view}");
    let product_debug = format!("{product:?}");
    let product_display = format!("{product}");
    let projected_forms = output.output_forms();

    // Assert
    assert_eq!(
        view_display,
        "EntropyDrawView(entropy_draw:memory_only:16B)"
    );
    assert_eq!(
        product_debug,
        "EntropyDrawProduct { form_descriptor: SecretRandomBytes { draw_byte_length: 16 } }"
    );
    assert_eq!(
        product_display,
        "EntropyDrawProduct(entropy_draw:secret_random_bytes:16B)"
    );
    assert!(!view_display.contains("SENSITIVE"));
    assert!(!product_debug.contains("SENSITIVE"));
    assert!(!product_display.contains("SENSITIVE"));
    assert_eq!(
        projected_forms,
        EntropyOutputForms {
            random_bytes: form_16,
        }
    );
    assert_ne!(projected_forms, counterfactual_forms);
} // draw_view_product_and_output_expose_form_descriptors_alone_without_secret_leakage

/// Covers: CR-05, BRANCH-TEST-DRAW-CT-EQ-MATCH, BRANCH-TEST-DRAW-CT-EQ-MISMATCH
/// Contract: EntropyDrawView, EncodeEntropyDrawParams, EntropyDrawProduct, and EntropyOutput return Choice(1)/true on identical descriptors and secret bytes and Choice(0)/false when any byte or descriptor width differs.
/// Arrange: matching baseline view/params/product/output alongside byte-differing and width-differing variants.
/// Act: evaluate ct_eq and PartialEq::eq across matching, byte-mismatched, and width-mismatched pairs on all four types.
/// Assert: matching pairs yield Choice(1) and true; byte-mismatched and width-mismatched pairs yield Choice(0) and false.
#[test]
fn draw_secret_types_implement_constant_time_equality_and_partial_eq() {
    // Arrange
    let view_a = build_entropy_draw_view(EntropyDrawViewOverrides::default());
    let view_b = build_entropy_draw_view(EntropyDrawViewOverrides::default());
    let view_diff_bytes = build_entropy_draw_view(EntropyDrawViewOverrides {
        random_bytes: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
                    declared_byte_length: 32,
                }),
                secret_bytes: Some(vec![0x77_u8; 32]),
            },
        )),
    });
    let params_a = build_encode_entropy_draw_params(EncodeEntropyDrawParamsOverrides::default());
    let params_b = build_encode_entropy_draw_params(EncodeEntropyDrawParamsOverrides::default());
    let params_diff_width = build_encode_entropy_draw_params(EncodeEntropyDrawParamsOverrides {
        form_descriptor: Some(build_entropy_draw_form_descriptor(
            EntropyDrawFormDescriptorOverrides {
                draw_byte_length: Some(16),
            },
        )),
        view: Some(view_a.clone()),
    });
    let product_a = build_entropy_draw_product(EncodeEntropyDrawParamsOverrides::default());
    let product_b = build_entropy_draw_product(EncodeEntropyDrawParamsOverrides::default());
    let product_diff_bytes = build_entropy_draw_product(EncodeEntropyDrawParamsOverrides {
        view: Some(view_diff_bytes.clone()),
        ..Default::default()
    });
    let product_diff_width = build_entropy_draw_product(EncodeEntropyDrawParamsOverrides {
        form_descriptor: Some(build_entropy_draw_form_descriptor(
            EntropyDrawFormDescriptorOverrides {
                draw_byte_length: Some(16),
            },
        )),
        ..Default::default()
    });
    let output_a = build_entropy_output(EntropyOutputOverrides::default());
    let output_b = build_entropy_output(EntropyOutputOverrides::default());
    let output_diff = build_entropy_output(EntropyOutputOverrides {
        random_bytes: Some(product_diff_bytes.clone()),
    });

    // Act
    let matches = [
        view_a.ct_eq(&view_b).unwrap_u8(),
        params_a.ct_eq(&params_b).unwrap_u8(),
        product_a.ct_eq(&product_b).unwrap_u8(),
        output_a.ct_eq(&output_b).unwrap_u8(),
    ];
    let mismatches = [
        view_a.ct_eq(&view_diff_bytes).unwrap_u8(),
        params_a.ct_eq(&params_diff_width).unwrap_u8(),
        product_a.ct_eq(&product_diff_bytes).unwrap_u8(),
        product_a.ct_eq(&product_diff_width).unwrap_u8(),
        output_a.ct_eq(&output_diff).unwrap_u8(),
    ];

    // Assert
    assert_eq!(matches, [1_u8, 1_u8, 1_u8, 1_u8]);
    assert_eq!(mismatches, [0_u8, 0_u8, 0_u8, 0_u8, 0_u8]);
    assert_eq!(view_a, view_b);
    assert_ne!(view_a, view_diff_bytes);
    assert_eq!(params_a, params_b);
    assert_ne!(params_a, params_diff_width);
    assert_eq!(product_a, product_b);
    assert_ne!(product_a, product_diff_bytes);
    assert_ne!(product_a, product_diff_width);
    assert_eq!(output_a, output_b);
    assert_ne!(output_a, output_diff);
} // draw_secret_types_implement_constant_time_equality_and_partial_eq

/// Covers: CR-05, BRANCH-ENCODE-DRAW-VALID, BRANCH-DECODE-DRAW-VALID
/// Contract: every seeded and strategy-generated draw form instance passes decode_receipt and every persisted or shrinking malformed draw encoding fails decode_receipt.
/// Arrange: seeded valid draw samples (bounds + 16 interior samples), persisted draw regression fixtures, DeclarationFuzzSeedCorpus seeds, and a FileFailurePersistence TestRunner over valid_entropy_draw_product_strategy and malformed_entropy_draw_product_strategy.
/// Act: decode every seeded and strategy-generated valid draw product and every persisted and shrinking malformed draw case.
/// Assert: all 18 seeded valid samples and the valid strategy run return Ok matching their declared draw width, all persisted and shrinking malformed cases return Err, and the fuzz seed corpus is non-empty.
#[test]
fn seeded_draw_form_samples_conform_and_malformed_generators_are_refused() {
    // Arrange
    let valid_samples = build_seeded_entropy_draw_form_samples(0xEC05_0002_u64, 16);
    let regressions = persisted_malformed_entropy_draw_regressions();
    let fuzz_seeds: DeclarationFuzzSeedCorpus = declaration_fuzz_seed_corpus();
    let mut runner = TestRunner::new(Config {
        cases: 48,
        failure_persistence: Some(Box::new(FileFailurePersistence::WithSource(
            "proptest-regressions",
        ))),
        ..Config::default()
    });
    let valid_strategy = valid_entropy_draw_product_strategy();
    let malformed_strategy = malformed_entropy_draw_product_strategy();

    // Act
    let valid_lengths: Vec<_> = valid_samples
        .into_iter()
        .map(|product| {
            let form = product.form_descriptor();
            (
                form.draw_byte_length(),
                product
                    .decode_receipt(form)
                    .map(|view| view.random_bytes.expose_secret_bytes().len()),
            )
        })
        .collect();
    let valid_strategy_outcome = runner.run(&valid_strategy, |product| {
        let form = product.form_descriptor();
        let decoded = product.decode_receipt(form).map_err(|err| {
            proptest::test_runner::TestCaseError::fail(format!(
                "valid draw product strategy failed decode_receipt: {err}"
            ))
        })?;
        if decoded.random_bytes.expose_secret_bytes().len() != form.draw_byte_length() {
            return Err(proptest::test_runner::TestCaseError::fail(format!(
                "decoded draw byte length {} disagreed with descriptor width {}",
                decoded.random_bytes.expose_secret_bytes().len(),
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
                "malformed draw product unexpectedly decoded to {unexpected}"
            )));
        }
        Ok(())
    });

    // Assert
    assert_eq!(valid_lengths.len(), 18);
    for (expected_len, outcome) in valid_lengths {
        assert_eq!(outcome, Ok(expected_len));
    }
    assert!(valid_strategy_outcome.is_ok());
    for outcome in regression_outcomes {
        assert!(outcome.is_err());
    }
    assert!(malformed_strategy_outcome.is_ok());
    assert!(!fuzz_seeds.is_empty());
} // seeded_draw_form_samples_conform_and_malformed_generators_are_refused
