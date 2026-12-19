//! `proptest` form-builder conformance and persisted regression-replay tests (`arb_*`, `arb_malformed_*`, and `malformed_*_regression_fixtures`).

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use proptest::test_runner::{
    Config, FileFailurePersistence, RngAlgorithm, TestCaseError, TestRng, TestRunner,
};
use protocol_products::capsule_and_key_forms::SidecarEntryFormDescriptor;

use super::{
    DecodeHeaderSidecarBundleParamsOverrides, DecodeKeyedVerificationSidecarEntryParamsOverrides,
    DecodeValidatedSidecarGateParamsOverrides, HeaderSidecarBundle,
    HeaderSidecarBundleConstructorParams, HeaderSidecarBundleFormOverrides,
    KeyedVerificationSidecarEntry, KeyedVerificationSidecarEntryConstructorParams,
    ValidatedSidecarGateFormOverrides, arb_header_sidecar_bundle,
    arb_header_sidecar_bundle_for_form, arb_header_sidecar_bundle_form,
    arb_keyed_verification_sidecar_entry, arb_keyed_verification_sidecar_entry_for_form,
    arb_malformed_header_sidecar_bundle, arb_malformed_header_sidecar_bundle_for_form,
    arb_malformed_keyed_verification_sidecar_entry,
    arb_malformed_keyed_verification_sidecar_entry_for_form, arb_malformed_validated_sidecar_gate,
    arb_malformed_validated_sidecar_gate_for_form, arb_sidecar_stage_plan_params,
    arb_validated_sidecar_gate, arb_validated_sidecar_gate_for_form,
    arb_validated_sidecar_gate_form, build_decode_header_sidecar_bundle_params,
    build_decode_keyed_verification_sidecar_entry_params,
    build_decode_validated_sidecar_gate_params, build_header_sidecar_bundle_form,
    build_validated_sidecar_gate_form, malformed_header_sidecar_bundle_regression_fixtures,
    malformed_keyed_verification_entry_regression_fixtures,
    malformed_validated_sidecar_gate_regression_fixtures,
};

const SIDECAR_DECLARATION_PROPTEST_SEED: [u8; 32] = [0x5B_u8; 32];

fn seeded_runner(cases: u32) -> TestRunner {
    TestRunner::new_with_rng(
        Config {
            cases,
            failure_persistence: Some(Box::new(FileFailurePersistence::SourceParallel(
                "proptest-regressions",
            ))),
            source_file: Some(file!()),
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &SIDECAR_DECLARATION_PROPTEST_SEED),
    )
}

/// Covers: CR-06, CR-11, EC-01, BRANCH-PROPTEST-VALID-FORM-BUILDERS
/// Contract: every valid proptest form builder across arb_sidecar_stage_plan_params, arb_keyed_verification_sidecar_entry*, arb_header_sidecar_bundle*, and arb_validated_sidecar_gate* emits instances passing validate and decode_receipt round-trip conformance.
/// Arrange: deterministic seeded FileFailurePersistence::SourceParallel("proptest-regressions") TestRunners across all nine valid proptest strategy constructors.
/// Act: execute validate() and decode_receipt() / try_new() round-trip checks on every generated sample.
/// Assert: every proptest strategy run completes with Ok(()).
#[test]
fn proptest_valid_form_builders_pass_validate_and_decode_receipt_conformance() {
    // Arrange
    let sample_entry_form = SidecarEntryFormDescriptor::C12MpCat3AssetKmac256;
    let sample_bundle_form =
        build_header_sidecar_bundle_form(HeaderSidecarBundleFormOverrides::default());
    let sample_gate_form =
        build_validated_sidecar_gate_form(ValidatedSidecarGateFormOverrides::default());

    // Act
    let r_plans = seeded_runner(32).run(&arb_sidecar_stage_plan_params(), |plan| {
        plan.validate()
            .map(|_| ())
            .map_err(|err| TestCaseError::fail(err.to_string()))
    });
    let r_keyed_for_form = seeded_runner(16).run(
        &arb_keyed_verification_sidecar_entry_for_form(sample_entry_form),
        |entry| {
            let view = entry
                .decode_receipt(build_decode_keyed_verification_sidecar_entry_params(
                    DecodeKeyedVerificationSidecarEntryParamsOverrides {
                        accepted_form: Some(sample_entry_form),
                    },
                ))
                .map_err(|err| TestCaseError::fail(err.to_string()))?;
            let reencoded = KeyedVerificationSidecarEntry::try_new(
                KeyedVerificationSidecarEntryConstructorParams {
                    form: sample_entry_form,
                    view,
                },
            )
            .map_err(|err| TestCaseError::fail(err.to_string()))?;
            if reencoded != entry {
                return Err(TestCaseError::fail("reencoded keyed entry differed"));
            }
            Ok(())
        },
    );
    let r_keyed_any = seeded_runner(22).run(&arb_keyed_verification_sidecar_entry(), |entry| {
        let form = entry.form();
        entry
            .decode_receipt(build_decode_keyed_verification_sidecar_entry_params(
                DecodeKeyedVerificationSidecarEntryParamsOverrides {
                    accepted_form: Some(form),
                },
            ))
            .map(|_| ())
            .map_err(|err| TestCaseError::fail(err.to_string()))
    });
    let r_bundle_forms = seeded_runner(32).run(&arb_header_sidecar_bundle_form(), |form| {
        form.validate()
            .map(|_| ())
            .map_err(|err| TestCaseError::fail(err.to_string()))
    });
    let r_bundle_for_form = seeded_runner(12).run(
        &arb_header_sidecar_bundle_for_form(sample_bundle_form),
        |bundle| {
            let view = bundle
                .decode_receipt(build_decode_header_sidecar_bundle_params(
                    DecodeHeaderSidecarBundleParamsOverrides {
                        accepted_form: Some(sample_bundle_form),
                    },
                ))
                .map_err(|err| TestCaseError::fail(err.to_string()))?;
            let reencoded = HeaderSidecarBundle::try_new(HeaderSidecarBundleConstructorParams {
                form: sample_bundle_form,
                view,
            })
            .map_err(|err| TestCaseError::fail(err.to_string()))?;
            if reencoded != bundle {
                return Err(TestCaseError::fail("reencoded bundle differed"));
            }
            Ok(())
        },
    );
    let r_bundle_any = seeded_runner(16).run(&arb_header_sidecar_bundle(), |bundle| {
        let form = bundle.form();
        bundle
            .decode_receipt(build_decode_header_sidecar_bundle_params(
                DecodeHeaderSidecarBundleParamsOverrides {
                    accepted_form: Some(form),
                },
            ))
            .map(|_| ())
            .map_err(|err| TestCaseError::fail(err.to_string()))
    });
    let r_gate_forms = seeded_runner(32).run(&arb_validated_sidecar_gate_form(), |form| {
        form.validate()
            .map(|_| ())
            .map_err(|err| TestCaseError::fail(err.to_string()))
    });
    let r_gate_for_form = seeded_runner(12).run(
        &arb_validated_sidecar_gate_for_form(sample_gate_form),
        |gate| {
            gate.decode_receipt(build_decode_validated_sidecar_gate_params(
                DecodeValidatedSidecarGateParamsOverrides {
                    accepted_form: Some(sample_gate_form),
                },
            ))
            .map(|_| ())
            .map_err(|err| TestCaseError::fail(err.to_string()))
        },
    );
    let r_gate_any = seeded_runner(16).run(&arb_validated_sidecar_gate(), |gate| {
        let form = gate.form();
        gate.decode_receipt(build_decode_validated_sidecar_gate_params(
            DecodeValidatedSidecarGateParamsOverrides {
                accepted_form: Some(form),
            },
        ))
        .map(|_| ())
        .map_err(|err| TestCaseError::fail(err.to_string()))
    });

    // Assert
    assert_eq!(r_plans, Ok(()));
    assert_eq!(r_keyed_for_form, Ok(()));
    assert_eq!(r_keyed_any, Ok(()));
    assert_eq!(r_bundle_forms, Ok(()));
    assert_eq!(r_bundle_for_form, Ok(()));
    assert_eq!(r_bundle_any, Ok(()));
    assert_eq!(r_gate_forms, Ok(()));
    assert_eq!(r_gate_for_form, Ok(()));
    assert_eq!(r_gate_any, Ok(()));
} // proptest_valid_form_builders_pass_validate_and_decode_receipt_conformance

/// Covers: CR-06, CR-11, EC-01, BRANCH-PROPTEST-MALFORMED-GENERATORS-AND-REGRESSION-REPLAY
/// Contract: persisted malformed_*_regression_fixtures replay ahead of seeded arb_malformed_* proptest cases under FileFailurePersistence::SourceParallel("proptest-regressions"), and every emitted malformed wrapper fails decode_receipt.
/// Arrange: sample entry, bundle, and gate form descriptors, their persisted regression fixture slices, and seeded SourceParallel TestRunners across all six arb_malformed_* strategies.
/// Act: replay every persisted regression fixture through decode_receipt first, then run each arb_malformed_* strategy.
/// Assert: every fixture list is non-empty, every replayed fixture returns Err from decode_receipt, and every proptest run returns Ok(()).
#[test]
fn proptest_malformed_generators_replay_persisted_fixtures_and_fail_decode_receipt() {
    // Arrange
    let entry_form = SidecarEntryFormDescriptor::C12MpCat5AssetKmac256;
    let bundle_form = build_header_sidecar_bundle_form(HeaderSidecarBundleFormOverrides::default());
    let gate_form = build_validated_sidecar_gate_form(ValidatedSidecarGateFormOverrides::default());

    let entry_fixtures = malformed_keyed_verification_entry_regression_fixtures(entry_form);
    let bundle_fixtures = malformed_header_sidecar_bundle_regression_fixtures(bundle_form);
    let gate_fixtures = malformed_validated_sidecar_gate_regression_fixtures(gate_form);

    // Act
    let entry_fixture_outcomes: Vec<_> = entry_fixtures
        .iter()
        .map(|fixture| {
            (
                fixture.form(),
                fixture.decode_receipt(build_decode_keyed_verification_sidecar_entry_params(
                    DecodeKeyedVerificationSidecarEntryParamsOverrides {
                        accepted_form: Some(entry_form),
                    },
                )),
            )
        })
        .collect();
    let bundle_fixture_outcomes: Vec<_> = bundle_fixtures
        .iter()
        .map(|fixture| {
            (
                fixture.form(),
                fixture.decode_receipt(build_decode_header_sidecar_bundle_params(
                    DecodeHeaderSidecarBundleParamsOverrides {
                        accepted_form: Some(bundle_form),
                    },
                )),
            )
        })
        .collect();
    let gate_fixture_outcomes: Vec<_> = gate_fixtures
        .iter()
        .map(|fixture| {
            (
                fixture.form(),
                fixture.decode_receipt(build_decode_validated_sidecar_gate_params(
                    DecodeValidatedSidecarGateParamsOverrides {
                        accepted_form: Some(gate_form),
                    },
                )),
            )
        })
        .collect();

    let r_entry_for_form = seeded_runner(24).run(
        &arb_malformed_keyed_verification_sidecar_entry_for_form(entry_form),
        |malformed| {
            if malformed
                .decode_receipt(build_decode_keyed_verification_sidecar_entry_params(
                    DecodeKeyedVerificationSidecarEntryParamsOverrides {
                        accepted_form: Some(entry_form),
                    },
                ))
                .is_ok()
            {
                return Err(TestCaseError::fail(
                    "malformed keyed entry unexpectedly decoded Ok",
                ));
            }
            Ok(())
        },
    );
    let r_entry_any = seeded_runner(24).run(
        &arb_malformed_keyed_verification_sidecar_entry(),
        |malformed| {
            let f = malformed.form();
            if malformed
                .decode_receipt(build_decode_keyed_verification_sidecar_entry_params(
                    DecodeKeyedVerificationSidecarEntryParamsOverrides {
                        accepted_form: Some(f),
                    },
                ))
                .is_ok()
            {
                return Err(TestCaseError::fail(
                    "any-form malformed keyed entry unexpectedly decoded Ok",
                ));
            }
            Ok(())
        },
    );
    let r_bundle_for_form = seeded_runner(20).run(
        &arb_malformed_header_sidecar_bundle_for_form(bundle_form),
        |malformed| {
            if malformed
                .decode_receipt(build_decode_header_sidecar_bundle_params(
                    DecodeHeaderSidecarBundleParamsOverrides {
                        accepted_form: Some(bundle_form),
                    },
                ))
                .is_ok()
            {
                return Err(TestCaseError::fail(
                    "malformed bundle unexpectedly decoded Ok",
                ));
            }
            Ok(())
        },
    );
    let r_bundle_any = seeded_runner(20).run(&arb_malformed_header_sidecar_bundle(), |malformed| {
        let f = malformed.form();
        if malformed
            .decode_receipt(build_decode_header_sidecar_bundle_params(
                DecodeHeaderSidecarBundleParamsOverrides {
                    accepted_form: Some(f),
                },
            ))
            .is_ok()
        {
            return Err(TestCaseError::fail(
                "any-form malformed bundle unexpectedly decoded Ok",
            ));
        }
        Ok(())
    });
    let r_gate_for_form = seeded_runner(20).run(
        &arb_malformed_validated_sidecar_gate_for_form(gate_form),
        |malformed| {
            if malformed
                .decode_receipt(build_decode_validated_sidecar_gate_params(
                    DecodeValidatedSidecarGateParamsOverrides {
                        accepted_form: Some(gate_form),
                    },
                ))
                .is_ok()
            {
                return Err(TestCaseError::fail(
                    "malformed gate unexpectedly decoded Ok",
                ));
            }
            Ok(())
        },
    );
    let r_gate_any = seeded_runner(20).run(&arb_malformed_validated_sidecar_gate(), |malformed| {
        let f = malformed.form();
        if malformed
            .decode_receipt(build_decode_validated_sidecar_gate_params(
                DecodeValidatedSidecarGateParamsOverrides {
                    accepted_form: Some(f),
                },
            ))
            .is_ok()
        {
            return Err(TestCaseError::fail(
                "any-form malformed gate unexpectedly decoded Ok",
            ));
        }
        Ok(())
    });

    // Assert
    assert!(!entry_fixture_outcomes.is_empty());
    for (idx, (actual_form, outcome)) in entry_fixture_outcomes.into_iter().enumerate() {
        assert_eq!(actual_form, entry_form);
        assert!(
            outcome.is_err(),
            "keyed entry regression fixture {idx} unexpectedly decoded Ok"
        );
    }
    assert!(!bundle_fixture_outcomes.is_empty());
    for (idx, (actual_form, outcome)) in bundle_fixture_outcomes.into_iter().enumerate() {
        assert_eq!(actual_form, bundle_form);
        assert!(
            outcome.is_err(),
            "bundle regression fixture {idx} unexpectedly decoded Ok"
        );
    }
    assert!(!gate_fixture_outcomes.is_empty());
    for (idx, (actual_form, outcome)) in gate_fixture_outcomes.into_iter().enumerate() {
        assert_eq!(actual_form, gate_form);
        assert!(
            outcome.is_err(),
            "gate regression fixture {idx} unexpectedly decoded Ok"
        );
    }
    assert_eq!(r_entry_for_form, Ok(()));
    assert_eq!(r_entry_any, Ok(()));
    assert_eq!(r_bundle_for_form, Ok(()));
    assert_eq!(r_bundle_any, Ok(()));
    assert_eq!(r_gate_for_form, Ok(()));
    assert_eq!(r_gate_any, Ok(()));
} // proptest_malformed_generators_replay_persisted_fixtures_and_fail_decode_receipt
