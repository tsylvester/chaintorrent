//! Coverage-guided `libfuzzer-sys` fuzz target for `chain_forms_port::declaration` untrusted intakes (`CR-09`, `LC-13`, `LC04`, `BS32`, `BS33`, `S32`, `X33`).

#![no_main]

use std::sync::Once;

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use chain_forms_port::declaration::{
    ChainDeliveryTranscriptFormDescriptor, ChainFormsDeclaration,
    ChainFormsDeclarationConformanceCheck, ChainFormsDeclarationConformanceDepsOverrides,
    ChainFormsDeclarationConformanceParamsOverrides,
    ChainFormsDeclarationConformancePayloadOverrides, ChainFormsDeclarationOverrides,
    ChainFormsDeclarationProductSample, ChainFormsDeclarationRegressionCaseOverrides,
    ChainFormsDomain, ChainFormsEncodingVersion, ChainFormsIdentifier, ChainFormsOperationKind,
    ChainFormsPlanParamsOverrides, ChainIdentityFormDescriptor,
    ChainIntentTranscriptConstructorParams, ChainIntentTranscriptConstructorParamsOverrides,
    ChainIntentTranscriptFormDescriptor, ChainIntentTranscriptProduct,
    ChainIntentTranscriptReceiptParams, ChainIntentTranscriptView,
    ChainPopTranscriptFormDescriptor, ChainStatementTranscriptConstructorParams,
    ChainStatementTranscriptConstructorParamsOverrides, ChainStatementTranscriptFormDescriptor,
    ChainStatementTranscriptProduct, ChainStatementTranscriptReceiptParams,
    ChainStatementTranscriptView, ChainWordLayout, StatementTranscriptKind,
    arb_chain_intent_transcript_product_for_form, arb_chain_statement_transcript_product_for_form,
    arb_malformed_chain_intent_transcript_product,
    arb_malformed_chain_statement_transcript_product, build_chain_forms_declaration,
    build_chain_forms_declaration_conformance_deps,
    build_chain_forms_declaration_conformance_params,
    build_chain_forms_declaration_conformance_payload,
    build_chain_forms_declaration_regression_case, build_chain_forms_plan_params,
    build_chain_intent_transcript_constructor_params, build_chain_intent_transcript_product,
    build_chain_statement_transcript_constructor_params, run_chain_forms_declaration_conformance,
};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::delivery_statements::DeliveryStatementFormDescriptor;
use protocol_products::deployment_identity::{
    ProductKeyedDigestParamsOverrides, build_product_keyed_digest_params,
};
use protocol_products::envelope_and_pop_forms::PopStatementFormDescriptor;

static REGRESSION_FIXTURES_CHECK: Once = Once::new();

fn verify_persisted_regressions_once() {
    REGRESSION_FIXTURES_CHECK.call_once(|| {
        let deps = build_chain_forms_declaration_conformance_deps(
            ChainFormsDeclarationConformanceDepsOverrides,
        );
        let params = build_chain_forms_declaration_conformance_params(
            ChainFormsDeclarationConformanceParamsOverrides {
                proptest_cases: Some(0),
                seed: None,
            },
        );
        let payload = build_chain_forms_declaration_conformance_payload(
            ChainFormsDeclarationConformancePayloadOverrides {
                regression_cases: Some(vec![
                    build_chain_forms_declaration_regression_case(
                        ChainFormsDeclarationRegressionCaseOverrides::default(),
                    ),
                    build_chain_forms_declaration_regression_case(
                        ChainFormsDeclarationRegressionCaseOverrides {
                            check: Some(
                                ChainFormsDeclarationConformanceCheck::IntentTranscriptValidRoundTrip,
                            ),
                            sample: Some(ChainFormsDeclarationProductSample::IntentTranscript(
                                build_chain_intent_transcript_product(
                                    ChainIntentTranscriptConstructorParamsOverrides::default(),
                                ),
                            )),
                        },
                    ),
                ]),
            },
        );
        assert!(run_chain_forms_declaration_conformance(&deps, params, payload).is_ok());
    });
}

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0xCF_u8; 32];
    for (idx, &byte) in data.iter().enumerate() {
        let slot = idx.checked_rem(32).unwrap_or(0);
        seed[slot] ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
    }
    seed
}

fn select_all<T: Copy, const N: usize>(all: &[T; N], selector: u8) -> T {
    let idx = usize::from(selector).checked_rem(N).unwrap_or(0);
    all.get(idx).copied().unwrap_or(all[0])
}

macro_rules! check_closed_u8_identifiers {
    ($b:expr, [ $($ty:ident),* $(,)? ]) => {
        $(
            if let Ok(v) = $ty::try_from_wire_code($b) {
                assert_eq!(v.wire_code(), $b);
                assert_eq!($ty::try_from($b), Ok(v));
                assert_eq!($ty::try_from_name(v.name()), Ok(v));
            }
        )*
    };
}

macro_rules! check_closed_names {
    ($t:expr, [ $($ty:ident),* $(,)? ]) => {
        $(
            if let Ok(v) = $ty::try_from_name($t) {
                assert_eq!(v.name(), $t);
                assert_eq!($ty::try_from($t), Ok(v));
            }
        )*
    };
}

fn exercise_boundary_identifiers_and_descriptors(data: &[u8]) {
    for &b in data.iter().take(16) {
        check_closed_u8_identifiers!(
            b,
            [
                ChainFormsDomain,
                ChainFormsEncodingVersion,
                ChainFormsIdentifier,
                ChainWordLayout,
                StatementTranscriptKind,
                ChainFormsOperationKind,
                ChainIdentityFormDescriptor,
                ChainDeliveryTranscriptFormDescriptor,
                ChainPopTranscriptFormDescriptor,
                ChainStatementTranscriptFormDescriptor,
                ChainIntentTranscriptFormDescriptor,
            ]
        );
    }

    if let Ok(text) = std::str::from_utf8(data) {
        check_closed_names!(
            text,
            [
                ChainFormsDomain,
                ChainFormsEncodingVersion,
                ChainFormsIdentifier,
                ChainWordLayout,
                StatementTranscriptKind,
                ChainFormsOperationKind,
                ChainIdentityFormDescriptor,
                ChainDeliveryTranscriptFormDescriptor,
                ChainPopTranscriptFormDescriptor,
                ChainStatementTranscriptFormDescriptor,
                ChainIntentTranscriptFormDescriptor,
            ]
        );
    }
}

fuzz_target!(|data: &[u8]| {
    verify_persisted_regressions_once();
    exercise_boundary_identifiers_and_descriptors(data);

    let selector_0 = data.first().copied().unwrap_or(0);
    let selector_1 = data.get(1).copied().unwrap_or(0);
    let chain_forms = select_all(&ChainFormsIdentifier::ALL, selector_0);
    let stmt_src = select_all(&DeliveryStatementFormDescriptor::ALL, selector_1);
    let pop_src = select_all(&PopStatementFormDescriptor::ALL, selector_1);
    let _ = ChainDeliveryTranscriptFormDescriptor::resolve(chain_forms, stmt_src);
    let _ = ChainPopTranscriptFormDescriptor::resolve(chain_forms, pop_src);

    let layout = select_all(&ChainWordLayout::ALL, selector_0);
    let _ = layout.is_word_aligned(data.len());
    let plan = build_chain_forms_plan_params(ChainFormsPlanParamsOverrides {
        expected_chain_forms: Some(chain_forms),
        expected_word_layout: Some(layout),
        ..ChainFormsPlanParamsOverrides::default()
    });
    let _ = plan.validate();
    let decl = build_chain_forms_declaration(ChainFormsDeclarationOverrides {
        identifier: Some(chain_forms),
        word_layout: Some(layout),
        ..ChainFormsDeclarationOverrides::default()
    });
    assert_eq!(
        decl.validate().is_ok(),
        decl == ChainFormsDeclaration::for_identifier(chain_forms)
    );

    let seed = derive_seed_32(data);
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed),
    );
    let stmt_form = select_all(&ChainStatementTranscriptFormDescriptor::ALL, selector_0);
    let intent_form = select_all(&ChainIntentTranscriptFormDescriptor::ALL, selector_1);

    if let Ok(tree) =
        arb_malformed_chain_statement_transcript_product(stmt_form).new_tree(&mut runner)
    {
        let malformed = tree.current();
        assert!(
            malformed
                .decode_receipt(ChainStatementTranscriptReceiptParams {
                    accepted_form: stmt_form,
                })
                .is_err()
        );
    }
    if let Ok(tree) =
        arb_malformed_chain_intent_transcript_product(intent_form).new_tree(&mut runner)
    {
        let malformed = tree.current();
        assert!(
            malformed
                .decode_receipt(ChainIntentTranscriptReceiptParams {
                    accepted_form: intent_form,
                })
                .is_err()
        );
    }

    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default());
    let digest_params = build_product_keyed_digest_params(
        &secret,
        b"chain-forms-fuzz-key",
        data,
        ProductKeyedDigestParamsOverrides,
    );

    if let Ok(tree) =
        arb_chain_statement_transcript_product_for_form(stmt_form).new_tree(&mut runner)
    {
        let valid = tree.current();
        let decoded = valid
            .decode_receipt(ChainStatementTranscriptReceiptParams {
                accepted_form: stmt_form,
            })
            .expect("valid statement transcript strategy sample must decode");
        let reencoded =
            ChainStatementTranscriptProduct::try_new(ChainStatementTranscriptConstructorParams {
                form_descriptor: stmt_form,
                view: decoded,
            })
            .expect("decoded view must re-encode canonically");
        assert_eq!(reencoded, valid);
        let _ = valid.keyed_digest(digest_params);
    }

    if let Ok(tree) =
        arb_chain_intent_transcript_product_for_form(intent_form).new_tree(&mut runner)
    {
        let valid = tree.current();
        let decoded = valid
            .decode_receipt(ChainIntentTranscriptReceiptParams {
                accepted_form: intent_form,
            })
            .expect("valid intent transcript strategy sample must decode");
        let reencoded =
            ChainIntentTranscriptProduct::try_new(ChainIntentTranscriptConstructorParams {
                form_descriptor: intent_form,
                view: decoded,
            })
            .expect("decoded intent view must re-encode canonically");
        assert_eq!(reencoded, valid);
        let _ = valid.keyed_digest(digest_params);
    }

    let mut mutated_stmt = build_chain_statement_transcript_constructor_params(
        ChainStatementTranscriptConstructorParamsOverrides {
            form_descriptor: Some(stmt_form),
            view: None,
        },
    );
    match &mut mutated_stmt.view {
        ChainStatementTranscriptView::EvmChainedSchnorr(v)
        | ChainStatementTranscriptView::EvmUnchainedLnp22(v) => {
            v.canonical_transcript_bytes = data.to_vec();
        }
        ChainStatementTranscriptView::EvmAlternativeDConjunctive(v) => {
            v.canonical_transcript_bytes = data.to_vec();
        }
        ChainStatementTranscriptView::PqUnchainedLnp22(v) => {
            v.canonical_transcript_bytes = data.to_vec();
        }
        ChainStatementTranscriptView::PqAlternativeDConjunctive(v) => {
            v.canonical_transcript_bytes = data.to_vec();
        }
        ChainStatementTranscriptView::EvmRecipientPop(v) => {
            v.canonical_transcript_bytes = data.to_vec();
        }
        ChainStatementTranscriptView::PqRecipientPop(v) => {
            v.canonical_transcript_bytes = data.to_vec();
        }
    }
    if let Ok(p) = ChainStatementTranscriptProduct::try_new(mutated_stmt) {
        assert!(
            p.decode_receipt(ChainStatementTranscriptReceiptParams {
                accepted_form: stmt_form,
            })
            .is_ok()
        );
    }

    let mut mutated_intent = build_chain_intent_transcript_constructor_params(
        ChainIntentTranscriptConstructorParamsOverrides {
            form_descriptor: Some(intent_form),
            view: None,
        },
    );
    match &mut mutated_intent.view {
        ChainIntentTranscriptView::EvmEip712(v) => {
            v.call_payload = data.to_vec();
        }
        ChainIntentTranscriptView::PqMlDsa87(v) => {
            v.call_payload = data.to_vec();
        }
    }
    if let Ok(p) = ChainIntentTranscriptProduct::try_new(mutated_intent) {
        assert!(
            p.decode_receipt(ChainIntentTranscriptReceiptParams {
                accepted_form: intent_form,
            })
            .is_ok()
        );
    }
});
