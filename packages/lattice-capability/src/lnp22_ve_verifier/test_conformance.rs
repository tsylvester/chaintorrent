//! Unit tests proving `run_lnp22_ve_verifier_conformance` (`BRANCH-CONFORMANCE-SUCCESS` and
//! `BRANCH-CONFORMANCE-VIOLATION`) across persisted regression cases, Category 3 and Category 5 presets
//! (`CompressingRegimeB`, `StatisticallyBindingRegimeA`, and `Alternative D`), and counterfactual violating fakes.

#![allow(clippy::expect_used)]

use std::error::Error;

use protocol_products::delivery_statements::{DeliveryPurpose, VerifierForm};

use crate::lnp22_ve_prover::{
    DEFAULT_LNP22_VE_TEST_SEED, Lnp22VeParameterPreset, Lnp22VeSeededDeliveryFixtureParams,
    build_seeded_lnp22_ve_delivery_fixture,
};

use super::test_prepare_and_decode::test_verifier_engine;
use super::{
    ILnp22VeVerifierCapability, Lnp22VeVerifierConformanceCheck,
    Lnp22VeVerifierConformanceDepsOverrides, Lnp22VeVerifierConformanceError,
    Lnp22VeVerifierConformanceErrorOverrides, Lnp22VeVerifierConformanceParamsOverrides,
    Lnp22VeVerifierConformancePayloadOverrides, Lnp22VeVerifierConformanceRegressionCaseOverrides,
    Lnp22VeVerifierEngine, Lnp22VeVerifierError, VerifierDecodeTranscriptParams,
    VerifierDecodeTranscriptPayload, VerifierDecodeTranscriptReturn,
    VerifierPrepareStatementParams, VerifierPrepareStatementPayload,
    VerifierPrepareStatementReturn, VerifyDeliveryProofProductParams,
    VerifyDeliveryProofProductPayload, VerifyDeliveryProofProductReturn,
    VerifyUnchainedTranscriptParams, VerifyUnchainedTranscriptPayload,
    VerifyUnchainedTranscriptReturn, build_lnp22_ve_verifier_conformance_deps,
    build_lnp22_ve_verifier_conformance_error, build_lnp22_ve_verifier_conformance_params,
    build_lnp22_ve_verifier_conformance_payload,
    build_lnp22_ve_verifier_conformance_regression_case, run_lnp22_ve_verifier_conformance,
};

#[derive(Clone, Debug)]
struct ParallelRepetitionAllowingVerifierFake {
    inner: Lnp22VeVerifierEngine,
}

impl ILnp22VeVerifierCapability for ParallelRepetitionAllowingVerifierFake {
    fn prepare_delivery_statement(
        &self,
        params: VerifierPrepareStatementParams,
        payload: VerifierPrepareStatementPayload<'_>,
    ) -> VerifierPrepareStatementReturn {
        self.inner.prepare_delivery_statement(params, payload)
    }

    fn decode_proof_transcript(
        &self,
        params: VerifierDecodeTranscriptParams,
        payload: VerifierDecodeTranscriptPayload<'_>,
    ) -> VerifierDecodeTranscriptReturn {
        self.inner.decode_proof_transcript(params, payload)
    }

    fn verify_unchained_transcript(
        &self,
        mut params: VerifyUnchainedTranscriptParams,
        payload: VerifyUnchainedTranscriptPayload<'_>,
    ) -> VerifyUnchainedTranscriptReturn {
        // Counterfactually coerce execution_count = 2 down to 1 instead of refusing X31.
        params.execution_count = 1;
        self.inner.verify_unchained_transcript(params, payload)
    }

    fn verify_delivery_proof_product(
        &self,
        params: VerifyDeliveryProofProductParams,
        payload: VerifyDeliveryProofProductPayload<'_>,
    ) -> VerifyDeliveryProofProductReturn {
        self.inner.verify_delivery_proof_product(params, payload)
    }
}

/// Covers: CD-03, CR-09, X29, X31, BRANCH-CONFORMANCE-SUCCESS
/// Contract: run_lnp22_ve_verifier_conformance verifies all CompressingRegimeB acceptance, mutation refusal, E84 chain order, exact-norm tamper, and repeatability laws on SubgaussianCat3RegimeB.
/// Arrange: default Lnp22VeVerifierEngine, SubgaussianCat3RegimeB preset, and sample_count = 1.
/// Act: execute run_lnp22_ve_verifier_conformance.
/// Assert: returns Ok with cases_verified == 4.
#[test]
fn verifier_conformance_passes_cat3_regime_b_laws() {
    // Arrange
    let engine = test_verifier_engine();
    let deps = build_lnp22_ve_verifier_conformance_deps(
        &engine,
        Lnp22VeVerifierConformanceDepsOverrides::default(),
    );
    let params = build_lnp22_ve_verifier_conformance_params(
        Lnp22VeVerifierConformanceParamsOverrides::default(),
    );
    let payload =
        build_lnp22_ve_verifier_conformance_payload(Lnp22VeVerifierConformancePayloadOverrides {
            presets: Some(vec![Lnp22VeParameterPreset::SubgaussianCat3RegimeB]),
            regression_cases: Some(Vec::new()),
        });

    // Act
    let result = run_lnp22_ve_verifier_conformance(&deps, params, payload);

    // Assert
    let ok = result.expect("Lnp22VeVerifierEngine satisfies Cat3 Regime B laws");
    assert_eq!(ok.cases_verified, 4);
} // verifier_conformance_passes_cat3_regime_b_laws

/// Covers: CD-03, CR-09, X29, X31, BRANCH-CONFORMANCE-SUCCESS
/// Contract: run_lnp22_ve_verifier_conformance verifies StatisticallyBindingRegimeA laws on SubgaussianCat3RegimeA.
/// Arrange: default Lnp22VeVerifierEngine, SubgaussianCat3RegimeA preset, and sample_count = 1.
/// Act: execute run_lnp22_ve_verifier_conformance.
/// Assert: returns Ok with cases_verified == 1.
#[test]
fn verifier_conformance_passes_cat3_regime_a_laws() {
    // Arrange
    let engine = test_verifier_engine();
    let deps = build_lnp22_ve_verifier_conformance_deps(
        &engine,
        Lnp22VeVerifierConformanceDepsOverrides::default(),
    );
    let params = build_lnp22_ve_verifier_conformance_params(
        Lnp22VeVerifierConformanceParamsOverrides::default(),
    );
    let payload =
        build_lnp22_ve_verifier_conformance_payload(Lnp22VeVerifierConformancePayloadOverrides {
            presets: Some(vec![Lnp22VeParameterPreset::SubgaussianCat3RegimeA]),
            regression_cases: Some(Vec::new()),
        });

    // Act
    let result = run_lnp22_ve_verifier_conformance(&deps, params, payload);

    // Assert
    let ok = result.expect("Lnp22VeVerifierEngine satisfies Cat3 Regime A laws");
    assert_eq!(ok.cases_verified, 1);
} // verifier_conformance_passes_cat3_regime_a_laws

/// Covers: CD-03, CR-09, X29, X31, BRANCH-CONFORMANCE-SUCCESS
/// Contract: run_lnp22_ve_verifier_conformance verifies Cat5 Regime B pure-PQ and Alternative D conjunctive laws on SubgaussianCat5RegimeB.
/// Arrange: default Lnp22VeVerifierEngine, SubgaussianCat5RegimeB preset, and sample_count = 1.
/// Act: execute run_lnp22_ve_verifier_conformance.
/// Assert: returns Ok with cases_verified == 5.
#[test]
fn verifier_conformance_passes_cat5_regime_b_and_alt_d_laws() {
    // Arrange
    let engine = test_verifier_engine();
    let deps = build_lnp22_ve_verifier_conformance_deps(
        &engine,
        Lnp22VeVerifierConformanceDepsOverrides::default(),
    );
    let params = build_lnp22_ve_verifier_conformance_params(
        Lnp22VeVerifierConformanceParamsOverrides::default(),
    );
    let payload =
        build_lnp22_ve_verifier_conformance_payload(Lnp22VeVerifierConformancePayloadOverrides {
            presets: Some(vec![Lnp22VeParameterPreset::SubgaussianCat5RegimeB]),
            regression_cases: Some(Vec::new()),
        });

    // Act
    let result = run_lnp22_ve_verifier_conformance(&deps, params, payload);

    // Assert
    let ok = result.expect("Lnp22VeVerifierEngine satisfies Cat5 Regime B + Alt D laws");
    assert_eq!(ok.cases_verified, 5);
} // verifier_conformance_passes_cat5_regime_b_and_alt_d_laws

/// Covers: CD-03, CR-09, X29, X31, BRANCH-CONFORMANCE-SUCCESS
/// Contract: run_lnp22_ve_verifier_conformance verifies Cat5 Regime A pure-PQ and Alternative D conjunctive laws on SubgaussianCat5RegimeA.
/// Arrange: default Lnp22VeVerifierEngine, SubgaussianCat5RegimeA preset, and sample_count = 1.
/// Act: execute run_lnp22_ve_verifier_conformance.
/// Assert: returns Ok with cases_verified == 2.
#[test]
fn verifier_conformance_passes_cat5_regime_a_and_alt_d_laws() {
    // Arrange
    let engine = test_verifier_engine();
    let deps = build_lnp22_ve_verifier_conformance_deps(
        &engine,
        Lnp22VeVerifierConformanceDepsOverrides::default(),
    );
    let params = build_lnp22_ve_verifier_conformance_params(
        Lnp22VeVerifierConformanceParamsOverrides::default(),
    );
    let payload =
        build_lnp22_ve_verifier_conformance_payload(Lnp22VeVerifierConformancePayloadOverrides {
            presets: Some(vec![Lnp22VeParameterPreset::SubgaussianCat5RegimeA]),
            regression_cases: Some(Vec::new()),
        });

    // Act
    let result = run_lnp22_ve_verifier_conformance(&deps, params, payload);

    // Assert
    let ok = result.expect("Lnp22VeVerifierEngine satisfies Cat5 Regime A + Alt D laws");
    assert_eq!(ok.cases_verified, 2);
} // verifier_conformance_passes_cat5_regime_a_and_alt_d_laws

/// Covers: CD-03, CR-09, X29, X31, BRANCH-CONFORMANCE-SUCCESS
/// Contract: run_lnp22_ve_verifier_conformance replays persisted CauchySchwarzCat5RegimeA Alternative D Transfer regression fixtures end-to-end.
/// Arrange: default Lnp22VeVerifierEngine and persisted CauchySchwarzCat5RegimeA Alternative D Resale regression fixture.
/// Act: execute run_lnp22_ve_verifier_conformance on the persisted regression case.
/// Assert: returns Ok with cases_verified == 1.
#[test]
fn verifier_conformance_replays_cauchy_schwarz_cat5_regime_a_alt_d_regression() {
    // Arrange
    let engine = test_verifier_engine();
    let deps = build_lnp22_ve_verifier_conformance_deps(
        &engine,
        Lnp22VeVerifierConformanceDepsOverrides::default(),
    );
    let params = build_lnp22_ve_verifier_conformance_params(
        Lnp22VeVerifierConformanceParamsOverrides::default(),
    );
    let reg_fixture = build_seeded_lnp22_ve_delivery_fixture(Lnp22VeSeededDeliveryFixtureParams {
        preset: Lnp22VeParameterPreset::CauchySchwarzCat5RegimeA,
        verifier_form: VerifierForm::AlternativeDConjunctiveRegimeA,
        purpose: DeliveryPurpose::Resale,
        seed: DEFAULT_LNP22_VE_TEST_SEED,
        sample_index: 0,
    });
    let reg_case = build_lnp22_ve_verifier_conformance_regression_case(
        Lnp22VeVerifierConformanceRegressionCaseOverrides {
            fixture: Some(reg_fixture),
        },
    );
    let payload =
        build_lnp22_ve_verifier_conformance_payload(Lnp22VeVerifierConformancePayloadOverrides {
            presets: Some(Vec::new()),
            regression_cases: Some(vec![reg_case]),
        });

    // Act
    let result = run_lnp22_ve_verifier_conformance(&deps, params, payload);

    // Assert
    let ok = result.expect("CauchySchwarzCat5RegimeA Alt D regression passes");
    assert_eq!(ok.cases_verified, 1);
} // verifier_conformance_replays_cauchy_schwarz_cat5_regime_a_alt_d_regression

/// Covers: X31, BRANCH-CONFORMANCE-VIOLATION
/// Contract: run_lnp22_ve_verifier_conformance fails closed with LawViolated when sample_count == 0 with empty regressions and RefusalContractBroken when a counterfactual capability allows execution_count == 2, while OperationFailed exposes non-empty Display and intact Error::source.
/// Arrange: real verifier engine with sample_count = 0, ParallelRepetitionAllowingVerifierFake with sample_count = 1, and an OperationFailed value.
/// Act: invoke run_lnp22_ve_verifier_conformance on both cases and inspect OperationFailed Display/source.
/// Assert: sample_count == 0 returns LawViolated, fake returns RefusalContractBroken on E84RoundChainOrderAndChallengeMutationRefusal, and OperationFailed source downcasts to ParameterSetMismatch.
#[test]
fn verifier_conformance_detects_zero_samples_and_parallel_repetition_violation() {
    // Arrange
    let engine = test_verifier_engine();
    let fake = ParallelRepetitionAllowingVerifierFake { inner: engine };
    let engine_deps = build_lnp22_ve_verifier_conformance_deps(
        &engine,
        Lnp22VeVerifierConformanceDepsOverrides::default(),
    );
    let fake_deps = build_lnp22_ve_verifier_conformance_deps(
        &fake,
        Lnp22VeVerifierConformanceDepsOverrides::default(),
    );
    let zero_params =
        build_lnp22_ve_verifier_conformance_params(Lnp22VeVerifierConformanceParamsOverrides {
            sample_count: Some(0),
            ..Default::default()
        });
    let one_params = build_lnp22_ve_verifier_conformance_params(
        Lnp22VeVerifierConformanceParamsOverrides::default(),
    );
    let empty_payload =
        build_lnp22_ve_verifier_conformance_payload(Lnp22VeVerifierConformancePayloadOverrides {
            presets: Some(vec![Lnp22VeParameterPreset::SubgaussianCat3RegimeB]),
            regression_cases: Some(Vec::new()),
        });
    let op_failure =
        build_lnp22_ve_verifier_conformance_error(Lnp22VeVerifierConformanceErrorOverrides {
            error: Some(Lnp22VeVerifierConformanceError::OperationFailed {
                check: Lnp22VeVerifierConformanceCheck::RegimeBPurePqAllPurposesAcceptance,
                preset: Lnp22VeParameterPreset::SubgaussianCat3RegimeB,
                purpose: DeliveryPurpose::Mint,
                sample_index: 0,
                error: Box::new(Lnp22VeVerifierError::ParameterSetMismatch),
            }),
        });

    // Act
    let err_zero =
        run_lnp22_ve_verifier_conformance(&engine_deps, zero_params, empty_payload.clone());
    let err_fake = run_lnp22_ve_verifier_conformance(&fake_deps, one_params, empty_payload);

    // Assert
    assert_eq!(
        err_zero,
        Err(Lnp22VeVerifierConformanceError::LawViolated {
            check: Lnp22VeVerifierConformanceCheck::RegimeBPurePqAllPurposesAcceptance,
            preset: Lnp22VeParameterPreset::SubgaussianCat3RegimeB,
            purpose: DeliveryPurpose::Mint,
            sample_index: 0,
        })
    );
    assert_eq!(
        err_fake,
        Err(Lnp22VeVerifierConformanceError::RefusalContractBroken {
            check: Lnp22VeVerifierConformanceCheck::E84RoundChainOrderAndChallengeMutationRefusal,
            preset: Lnp22VeParameterPreset::SubgaussianCat3RegimeB,
            purpose: DeliveryPurpose::Mint,
            sample_index: 0,
            actual_error: None,
        })
    );
    assert!(!op_failure.to_string().is_empty());
    assert_eq!(
        op_failure
            .source()
            .and_then(|s| s.downcast_ref::<Lnp22VeVerifierError>()),
        Some(&Lnp22VeVerifierError::ParameterSetMismatch)
    );
} // verifier_conformance_detects_zero_samples_and_parallel_repetition_violation
