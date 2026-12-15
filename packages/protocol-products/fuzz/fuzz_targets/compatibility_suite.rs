//! Coverage-guided `libfuzzer-sys` fuzz target for `protocol_products::compatibility_suite` untrusted intakes (`CR-06@v2`, `IC-05@v2`, `IC-09@v2`, `LI-01@v2`, `XA-01@v2`).

#![no_main]

use std::sync::Once;

use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::compatibility_suite::{
    AdmitCompatibilityStatementParams, AdmitDeploymentHashCardParams, AdvisoryBacklinkPresence,
    CompatibilityStatementCommonContextOverrides, CompatibilityStatementConstructorParams,
    CompatibilityStatementConstructorParamsOverrides, CompatibilityStatementFormDescriptor,
    CompatibilityStatementProduct, CompatibilityStatementReceiptParams, CompatibilityStatementView,
    CompatibilitySuiteConformanceCheck, CompatibilitySuiteConformanceDepsOverrides,
    CompatibilitySuiteConformanceParamsOverrides, CompatibilitySuiteConformancePayloadOverrides,
    CompatibilitySuiteDomain, CompatibilitySuiteEncodingVersion, CompatibilitySuiteProductSample,
    CompatibilitySuiteRegressionCaseOverrides, DeploymentAuthorityPosture,
    DeploymentHashCardConstructorParams, DeploymentHashCardConstructorParamsOverrides,
    DeploymentHashCardFormDescriptor, DeploymentHashCardProduct, DeploymentHashCardReceiptParams,
    HashCardAdvisoryBacklinkView, HashCardUpstreamAttestationView, PayloadCipherIv,
    PayloadCipherIvConstructorParams, RelatedReleaseAndHashCardPairOverrides,
    ReleaseCompatibilitySetConstructorParams, ReleaseCompatibilitySetConstructorParamsOverrides,
    ReleaseCompatibilitySetFormDescriptor, ReleaseCompatibilitySetProduct,
    ReleaseCompatibilitySetReceiptParams, SignedUpstreamAttestationViewOverrides,
    SuiteCanonicalCodecIdentifier, SuiteChainFormsIdentifier, SuiteEnvelopeConstructionIdentifier,
    SuiteExtentWireWidthIdentifier, SuiteHashToScalarIdentifier, SuiteKdfIdentifier,
    SuiteKemConstructionIdentifier, SuitePayloadCipherIdentifier, SuiteProofConstructionIdentifier,
    SuiteTargetGroupEncodingIdentifier, UpstreamAttestationPresence,
    arb_admitted_release_and_hash_card_pair_for_form, arb_compatibility_statement_product_for_form,
    arb_deployment_hash_card_product_for_form, arb_malformed_compatibility_statement_product,
    arb_malformed_deployment_hash_card_product, arb_malformed_release_compatibility_set_product,
    arb_release_compatibility_set_product_for_form, arb_unadmitted_release_and_hash_card_pair,
    build_compatibility_statement_common_context, build_compatibility_statement_constructor_params,
    build_compatibility_suite_conformance_deps, build_compatibility_suite_conformance_params,
    build_compatibility_suite_conformance_payload, build_compatibility_suite_regression_case,
    build_deployment_hash_card_constructor_params, build_deployment_hash_card_product,
    build_related_release_and_hash_card_pair, build_release_compatibility_set_constructor_params,
    build_release_compatibility_set_product, build_signed_upstream_attestation_view,
    run_compatibility_suite_conformance,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};
use protocol_products::delivery_statements::{DeliveryStatementVersion, VerifierForm};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ContentTermsFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
use protocol_products::key_commitment::SignatureSchemeId;
use protocol_products::merkle_commitment::{CommitmentSchemeId, PlaintextRootDisclosureMode};
use protocol_products::piece_geometry::CounterLayout;

static REGRESSION_FIXTURES_CHECK: Once = Once::new();

fn verify_persisted_regressions_once() {
    REGRESSION_FIXTURES_CHECK.call_once(|| {
        let deps =
            build_compatibility_suite_conformance_deps(CompatibilitySuiteConformanceDepsOverrides);
        let params = build_compatibility_suite_conformance_params(
            CompatibilitySuiteConformanceParamsOverrides {
                proptest_cases: Some(0),
                seed: None,
            },
        );
        let payload = build_compatibility_suite_conformance_payload(
            CompatibilitySuiteConformancePayloadOverrides {
                regression_cases: Some(vec![
                    build_compatibility_suite_regression_case(
                        CompatibilitySuiteRegressionCaseOverrides::default(),
                    ),
                    build_compatibility_suite_regression_case(
                        CompatibilitySuiteRegressionCaseOverrides {
                            check: Some(
                                CompatibilitySuiteConformanceCheck::ReleaseSetValidRoundTrip,
                            ),
                            sample: Some(CompatibilitySuiteProductSample::ReleaseSet(
                                build_release_compatibility_set_product(
                                    ReleaseCompatibilitySetConstructorParamsOverrides::default(),
                                ),
                            )),
                        },
                    ),
                    build_compatibility_suite_regression_case(
                        CompatibilitySuiteRegressionCaseOverrides {
                            check: Some(CompatibilitySuiteConformanceCheck::HashCardValidRoundTrip),
                            sample: Some(CompatibilitySuiteProductSample::HashCard(
                                build_deployment_hash_card_product(
                                    DeploymentHashCardConstructorParamsOverrides::default(),
                                ),
                            )),
                        },
                    ),
                    build_compatibility_suite_regression_case(
                        CompatibilitySuiteRegressionCaseOverrides {
                            check: Some(
                                CompatibilitySuiteConformanceCheck::AdmittedReleasePairValid,
                            ),
                            sample: Some(CompatibilitySuiteProductSample::ReleaseAndHashCardPair(
                                build_related_release_and_hash_card_pair(
                                    RelatedReleaseAndHashCardPairOverrides::default(),
                                ),
                            )),
                        },
                    ),
                ]),
            },
        );
        assert!(run_compatibility_suite_conformance(&deps, params, payload).is_ok());
    });
}

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0xC5_u8; 32];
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

fn read_fixed_array<const N: usize>(data: &[u8], offset: usize) -> [u8; N] {
    let mut out = [0_u8; N];
    if let Some(slice) = data.get(offset..) {
        let copy_len = slice.len().min(N);
        out[..copy_len].copy_from_slice(&slice[..copy_len]);
    }
    out
}

fn read_u32_be(data: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes(read_fixed_array::<4>(data, offset))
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
                CompatibilitySuiteDomain,
                CompatibilitySuiteEncodingVersion,
                SuiteKemConstructionIdentifier,
                SuiteEnvelopeConstructionIdentifier,
                SuiteProofConstructionIdentifier,
                SuitePayloadCipherIdentifier,
                SuiteKdfIdentifier,
                SuiteCanonicalCodecIdentifier,
                SuiteExtentWireWidthIdentifier,
                SuiteChainFormsIdentifier,
                SuiteHashToScalarIdentifier,
                SuiteTargetGroupEncodingIdentifier,
                DeploymentAuthorityPosture,
                UpstreamAttestationPresence,
                AdvisoryBacklinkPresence,
                CompatibilityStatementFormDescriptor,
                ReleaseCompatibilitySetFormDescriptor,
                DeploymentHashCardFormDescriptor,
            ]
        );
        if let Ok(stmt_form) = CompatibilityStatementFormDescriptor::try_from_wire_code(b) {
            assert!(stmt_form.schema().is_ok());
        }
        if let Ok(rel_form) = ReleaseCompatibilitySetFormDescriptor::try_from_wire_code(b) {
            assert!(rel_form.schema().is_ok());
        }
        if let Ok(hc_form) = DeploymentHashCardFormDescriptor::try_from_wire_code(b) {
            assert!(hc_form.schema().is_ok());
        }
    }

    if let Ok(text) = std::str::from_utf8(data) {
        check_closed_names!(
            text,
            [
                CompatibilitySuiteDomain,
                CompatibilitySuiteEncodingVersion,
                SuiteKemConstructionIdentifier,
                SuiteEnvelopeConstructionIdentifier,
                SuiteProofConstructionIdentifier,
                SuitePayloadCipherIdentifier,
                SuiteKdfIdentifier,
                SuiteCanonicalCodecIdentifier,
                SuiteExtentWireWidthIdentifier,
                SuiteChainFormsIdentifier,
                SuiteHashToScalarIdentifier,
                SuiteTargetGroupEncodingIdentifier,
                DeploymentAuthorityPosture,
                UpstreamAttestationPresence,
                AdvisoryBacklinkPresence,
                CompatibilityStatementFormDescriptor,
                ReleaseCompatibilitySetFormDescriptor,
                DeploymentHashCardFormDescriptor,
            ]
        );
    }

    let s0 = data.first().copied().unwrap_or(0);
    let s1 = data.get(1).copied().unwrap_or(0);
    let s2 = data.get(2).copied().unwrap_or(0);
    let posture = select_all(&DeploymentAuthorityPosture::ALL, s0);
    let disclosure = select_all(&PlaintextRootDisclosureMode::ALL, s1);
    let terms_form = select_all(&ContentTermsFormDescriptor::ALL, s2);

    match DeploymentHashCardFormDescriptor::resolve(posture, disclosure, terms_form) {
        Ok(resolved_hc) => {
            assert_eq!(resolved_hc.authority_posture(), posture);
            assert!(resolved_hc.admits_disclosure_mode(disclosure));
            assert!(resolved_hc.admits_content_terms_form(terms_form));
        }
        Err(_) => {
            assert_eq!(posture, DeploymentAuthorityPosture::FirstFinderEscrow);
        }
    }

    let layout = select_all(&CounterLayout::ALL, s0);
    let iv_candidate = data.get(3..).unwrap_or(data);
    if let Ok(iv) = PayloadCipherIv::try_new(PayloadCipherIvConstructorParams {
        counter_layout: layout,
        bytes: iv_candidate,
    }) {
        assert_eq!(iv.counter_layout(), layout);
        assert_eq!(iv.as_bytes(), iv_candidate);
    }
}

fn exercise_direct_mutated_product_intakes(data: &[u8]) {
    let s0 = data.first().copied().unwrap_or(0);
    let s1 = data.get(1).copied().unwrap_or(0);
    let s2 = data.get(2).copied().unwrap_or(0);
    let payload = data.get(3..).unwrap_or(data);

    let stmt_form = select_all(&CompatibilityStatementFormDescriptor::ALL, s0);
    let other_stmt_form = select_all(
        &CompatibilityStatementFormDescriptor::ALL,
        s0.checked_add(1).unwrap_or(0),
    );
    let mut stmt_params = build_compatibility_statement_constructor_params(
        CompatibilityStatementConstructorParamsOverrides {
            form_descriptor: Some(stmt_form),
            view: None,
        },
    );
    let mutated_common = build_compatibility_statement_common_context(
        CompatibilityStatementCommonContextOverrides {
            kem_construction: Some(select_all(&SuiteKemConstructionIdentifier::ALL, s0)),
            credential_form: Some(select_all(&CredentialForm::ALL, s1)),
            identity_scope: Some(select_all(&IdentityScope::ALL, s2)),
            capability_choice: Some(select_all(&AlgebraicCapabilityChoice::ALL, s0)),
            envelope_construction: Some(select_all(&SuiteEnvelopeConstructionIdentifier::ALL, s1)),
            envelope_algebra: Some(select_all(&EnvelopeAlgebraIdentifier::ALL, s2)),
            proof_construction: Some(select_all(&SuiteProofConstructionIdentifier::ALL, s0)),
            statement_version: Some(select_all(&DeliveryStatementVersion::ALL, s1)),
            verifier_form: Some(select_all(&VerifierForm::ALL, s2)),
            payload_cipher: Some(select_all(&SuitePayloadCipherIdentifier::ALL, s0)),
            kdf: Some(select_all(&SuiteKdfIdentifier::ALL, s1)),
            commitment_scheme: Some(select_all(&CommitmentSchemeId::ALL, s2)),
            canonical_codec: Some(select_all(&SuiteCanonicalCodecIdentifier::ALL, s0)),
            chain_forms: Some(select_all(&SuiteChainFormsIdentifier::ALL, s1)),
            ..CompatibilityStatementCommonContextOverrides::default()
        },
    );
    match &mut stmt_params.view {
        CompatibilityStatementView::PurePostQuantumLattice(inner) => {
            if s2.checked_rem(2) == Some(1) {
                inner.common = mutated_common;
            }
        }
        CompatibilityStatementView::HybridDualCombiner(inner)
        | CompatibilityStatementView::ClassicalPairingLaunch(inner) => {
            if s2.checked_rem(2) == Some(1) {
                inner.common = mutated_common;
            }
            inner.pairing_collaborators.hash_to_scalar =
                select_all(&SuiteHashToScalarIdentifier::ALL, s1);
            inner.pairing_collaborators.target_group_encoding =
                select_all(&SuiteTargetGroupEncodingIdentifier::ALL, s2);
        }
    }
    let expected_stmt_view = stmt_params.view.clone();
    let built_stmt_opt = CompatibilityStatementProduct::try_new(stmt_params).ok();
    if let Some(ref stmt_prod) = built_stmt_opt {
        assert_eq!(stmt_prod.form_descriptor(), stmt_form);
        assert_eq!(
            stmt_prod.decode_receipt(CompatibilityStatementReceiptParams {
                accepted_form: stmt_form,
            }),
            Ok(expected_stmt_view)
        );
        if other_stmt_form != stmt_form {
            assert!(
                stmt_prod
                    .decode_receipt(CompatibilityStatementReceiptParams {
                        accepted_form: other_stmt_form,
                    })
                    .is_err()
            );
        }
    }

    let rel_form = select_all(&ReleaseCompatibilitySetFormDescriptor::ALL, s1);
    let mut rel_params = build_release_compatibility_set_constructor_params(
        ReleaseCompatibilitySetConstructorParamsOverrides {
            form_descriptor: Some(rel_form),
            view: None,
        },
    );
    if !payload.is_empty() {
        rel_params.view.release_set_digest =
            read_fixed_array::<BYTES64_IDENTIFIER_BYTES>(payload, 0);
    }
    let expected_rel_view = rel_params.view.clone();
    let built_rel_opt = ReleaseCompatibilitySetProduct::try_new(rel_params).ok();
    if let Some(ref rel_prod) = built_rel_opt {
        assert_eq!(
            rel_prod.decode_receipt(ReleaseCompatibilitySetReceiptParams {
                accepted_form: rel_form,
            }),
            Ok(expected_rel_view)
        );
        if let Some(ref stmt_prod) = built_stmt_opt {
            let _ = rel_prod.admit_statement(AdmitCompatibilityStatementParams {
                statement: stmt_prod,
            });
        }
    }

    let hc_form = select_all(&DeploymentHashCardFormDescriptor::ALL, s2);
    let mut hc_params = build_deployment_hash_card_constructor_params(
        DeploymentHashCardConstructorParamsOverrides {
            form_descriptor: Some(hc_form),
            view: None,
        },
    );
    hc_params.view.tau_soft_seconds = read_u32_be(payload, 0);
    hc_params.view.tau_wallet_seconds = read_u32_be(payload, 4);
    hc_params.view.is_priced = s0.checked_rem(2) == Some(1);
    hc_params.view.min_settlement_tier = select_all(&SettlementTierIdentifier::ALL, s1);
    if s2.checked_rem(2) == Some(1) {
        let scheme = select_all(&SignatureSchemeId::ALL, s0);
        let mut signed =
            build_signed_upstream_attestation_view(SignedUpstreamAttestationViewOverrides {
                attestation_scheme: Some(scheme),
                ..SignedUpstreamAttestationViewOverrides::default()
            });
        if !payload.is_empty() {
            signed.attested_statement_bytes = payload.to_vec();
        }
        hc_params.view.upstream_attestation =
            HashCardUpstreamAttestationView::SignedSourceStatement(signed);
        hc_params.view.advisory_backlink = HashCardAdvisoryBacklinkView::Anchored {
            advisory_root: read_fixed_array::<BYTES64_IDENTIFIER_BYTES>(payload, 0),
        };
    }
    let expected_hc_view = hc_params.view.clone();
    if let Ok(hc_prod) = DeploymentHashCardProduct::try_new(hc_params) {
        assert_eq!(
            hc_prod.decode_receipt(DeploymentHashCardReceiptParams {
                accepted_form: hc_form,
                admitted_release_set: None,
            }),
            Ok(expected_hc_view)
        );
        if let Some(ref rel_prod) = built_rel_opt {
            let gated_decode = hc_prod.decode_receipt(DeploymentHashCardReceiptParams {
                accepted_form: hc_form,
                admitted_release_set: Some(rel_prod),
            });
            let admit_outcome = rel_prod.admit_hash_card(AdmitDeploymentHashCardParams {
                accepted_hash_card_form: hc_form,
                hash_card: &hc_prod,
            });
            assert_eq!(gated_decode, admit_outcome);
        }
    }
}

fn check_seeded_strategy_pair<P, V, E>(
    runner: &mut TestRunner,
    malformed: proptest::strategy::BoxedStrategy<P>,
    valid: proptest::strategy::BoxedStrategy<P>,
    decode: impl Fn(&P) -> Result<V, E>,
    reencode: impl Fn(V) -> Result<P, E>,
) where
    P: std::fmt::Debug + PartialEq + 'static,
    E: std::fmt::Debug + PartialEq,
{
    if let Ok(tree) = malformed.new_tree(runner) {
        assert!(decode(&tree.current()).is_err());
    }
    if let Ok(tree) = valid.new_tree(runner) {
        let product = tree.current();
        let decoded = decode(&product);
        assert!(decoded.is_ok());
        if let Ok(view) = decoded {
            assert_eq!(reencode(view), Ok(product));
        }
    }
}

fn exercise_seeded_receipt_decoders(data: &[u8], seed: &[u8; 32]) {
    let s0 = data.first().copied().unwrap_or(0);
    let s1 = data.get(1).copied().unwrap_or(0);
    let s2 = data.get(2).copied().unwrap_or(0);
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );

    let stmt_form = select_all(&CompatibilityStatementFormDescriptor::ALL, s0);
    check_seeded_strategy_pair(
        &mut runner,
        arb_malformed_compatibility_statement_product(stmt_form),
        arb_compatibility_statement_product_for_form(stmt_form),
        |p| {
            p.decode_receipt(CompatibilityStatementReceiptParams {
                accepted_form: stmt_form,
            })
        },
        |view| {
            CompatibilityStatementProduct::try_new(CompatibilityStatementConstructorParams {
                form_descriptor: stmt_form,
                view,
            })
        },
    );

    let rel_form = select_all(&ReleaseCompatibilitySetFormDescriptor::ALL, s1);
    check_seeded_strategy_pair(
        &mut runner,
        arb_malformed_release_compatibility_set_product(rel_form),
        arb_release_compatibility_set_product_for_form(rel_form),
        |p| {
            let view = p.decode_receipt(ReleaseCompatibilitySetReceiptParams {
                accepted_form: rel_form,
            })?;
            if let Some(first_stmt) = view.admitted_statements.first() {
                assert!(
                    p.admit_statement(AdmitCompatibilityStatementParams {
                        statement: first_stmt,
                    })
                    .is_ok()
                );
            }
            Ok(view)
        },
        |view| {
            ReleaseCompatibilitySetProduct::try_new(ReleaseCompatibilitySetConstructorParams {
                form_descriptor: rel_form,
                view,
            })
        },
    );

    let hc_form = select_all(&DeploymentHashCardFormDescriptor::ALL, s2);
    check_seeded_strategy_pair(
        &mut runner,
        arb_malformed_deployment_hash_card_product(hc_form),
        arb_deployment_hash_card_product_for_form(hc_form),
        |p| {
            p.decode_receipt(DeploymentHashCardReceiptParams {
                accepted_form: hc_form,
                admitted_release_set: None,
            })
        },
        |view| {
            DeploymentHashCardProduct::try_new(DeploymentHashCardConstructorParams {
                form_descriptor: hc_form,
                view,
            })
        },
    );

    if let Ok(tree) = arb_unadmitted_release_and_hash_card_pair(hc_form).new_tree(&mut runner) {
        let bad_pair = tree.current();
        assert!(
            bad_pair
                .hash_card
                .decode_receipt(DeploymentHashCardReceiptParams {
                    accepted_form: hc_form,
                    admitted_release_set: Some(&bad_pair.release_set),
                })
                .is_err()
        );
        assert!(
            bad_pair
                .release_set
                .admit_hash_card(AdmitDeploymentHashCardParams {
                    accepted_hash_card_form: hc_form,
                    hash_card: &bad_pair.hash_card,
                })
                .is_err()
        );
    }
    if let Ok(tree) =
        arb_admitted_release_and_hash_card_pair_for_form(hc_form).new_tree(&mut runner)
    {
        let valid_pair = tree.current();
        assert!(
            valid_pair
                .hash_card
                .decode_receipt(DeploymentHashCardReceiptParams {
                    accepted_form: hc_form,
                    admitted_release_set: Some(&valid_pair.release_set),
                })
                .is_ok()
        );
        assert!(
            valid_pair
                .release_set
                .admit_hash_card(AdmitDeploymentHashCardParams {
                    accepted_hash_card_form: hc_form,
                    hash_card: &valid_pair.hash_card,
                })
                .is_ok()
        );
    }
}

fuzz_target!(|data: &[u8]| {
    verify_persisted_regressions_once();
    let seed = derive_seed_32(data);
    exercise_boundary_identifiers_and_descriptors(data);
    exercise_direct_mutated_product_intakes(data);
    exercise_seeded_receipt_decoders(data, &seed);
});
