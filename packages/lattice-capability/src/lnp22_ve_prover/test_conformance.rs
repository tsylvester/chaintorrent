//! Unit tests proving `run_lnp22_ve_prover_conformance` (`BRANCH-CONFORMANCE-SUCCESS` and
//! `BRANCH-CONFORMANCE-VIOLATION`) across persisted regression cases, boundary presets, and deterministic
//! violating `ILnp22VeProverCapability` fakes for [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::delivery_statements::{DeliveryPurpose, VerifierForm};

use crate::discrete_gaussian::MIN_SAMPLER_SEED_BYTE_LENGTH;

use super::{
    AssembleDeliveryProofProductParams, AssembleDeliveryProofProductPayload,
    AssembleDeliveryProofProductReturn, DEFAULT_LNP22_VE_TEST_SEED, DecodeProofTranscriptParams,
    DecodeProofTranscriptPayload, DecodeProofTranscriptReturn, EncodeProofTranscriptParams,
    EncodeProofTranscriptPayload, EncodeProofTranscriptReturn, ExtractDeliveryWitnessParams,
    ExtractDeliveryWitnessPayload, ExtractDeliveryWitnessReturn, ILnp22VeProverCapability,
    Lnp22VeConformanceCheck, Lnp22VeParameterPreset, Lnp22VeProverConformanceDeps,
    Lnp22VeProverConformanceError, Lnp22VeProverConformanceParams, Lnp22VeProverConformancePayload,
    Lnp22VeProverConformanceRegressionCase, Lnp22VeProverEngine, Lnp22VeProverError,
    Lnp22VeSeededDeliveryFixtureParams, PrepareDeliveryStatementParams,
    PrepareDeliveryStatementPayload, PrepareDeliveryStatementReturn, PreparePublicParametersParams,
    PreparePublicParametersPayload, PreparePublicParametersReturn, ProveSingleUseDeliveryParams,
    ProveSingleUseDeliveryPayload, ProveSingleUseDeliveryReturn, ProveUnchainedDeliveryParams,
    ProveUnchainedDeliveryPayload, ProveUnchainedDeliveryReturn,
    build_default_lnp22_ve_prover_engine, build_seeded_lnp22_ve_delivery_fixture,
    run_lnp22_ve_prover_conformance,
};

#[derive(Clone, Debug)]
struct ParallelRepetitionAllowingFake {
    inner: Lnp22VeProverEngine,
}

impl ILnp22VeProverCapability for ParallelRepetitionAllowingFake {
    fn prepare_public_parameters(
        &self,
        params: PreparePublicParametersParams,
        payload: PreparePublicParametersPayload<'_>,
    ) -> PreparePublicParametersReturn {
        self.inner.prepare_public_parameters(params, payload)
    }

    fn prepare_delivery_statement(
        &self,
        params: PrepareDeliveryStatementParams,
        payload: PrepareDeliveryStatementPayload<'_>,
    ) -> PrepareDeliveryStatementReturn {
        self.inner.prepare_delivery_statement(params, payload)
    }

    fn extract_delivery_witness(
        &self,
        params: ExtractDeliveryWitnessParams,
        payload: ExtractDeliveryWitnessPayload<'_>,
    ) -> ExtractDeliveryWitnessReturn {
        self.inner.extract_delivery_witness(params, payload)
    }

    fn prove_unchained_delivery(
        &self,
        mut params: ProveUnchainedDeliveryParams,
        payload: ProveUnchainedDeliveryPayload<'_>,
    ) -> ProveUnchainedDeliveryReturn {
        // Counterfactually coerce execution_count = 2 down to 1 instead of refusing X31!
        params.execution_count = 1;
        self.inner.prove_unchained_delivery(params, payload)
    }

    fn prove_single_use_delivery(
        &self,
        params: ProveSingleUseDeliveryParams,
        payload: ProveSingleUseDeliveryPayload<'_>,
    ) -> ProveSingleUseDeliveryReturn {
        self.inner.prove_single_use_delivery(params, payload)
    }

    fn encode_proof_transcript(
        &self,
        params: EncodeProofTranscriptParams,
        payload: EncodeProofTranscriptPayload<'_>,
    ) -> EncodeProofTranscriptReturn {
        self.inner.encode_proof_transcript(params, payload)
    }

    fn decode_proof_transcript(
        &self,
        params: DecodeProofTranscriptParams,
        payload: DecodeProofTranscriptPayload<'_>,
    ) -> DecodeProofTranscriptReturn {
        self.inner.decode_proof_transcript(params, payload)
    }

    fn assemble_delivery_proof_product(
        &self,
        params: AssembleDeliveryProofProductParams,
        payload: AssembleDeliveryProofProductPayload<'_>,
    ) -> AssembleDeliveryProofProductReturn {
        self.inner.assemble_delivery_proof_product(params, payload)
    }
}

/// Covers: CD-01, CD-02, CR-09, X29, X31, BRANCH-CONFORMANCE-SUCCESS
/// Contract: run_lnp22_ve_prover_conformance verifies all CompressingRegimeB, tamper, parallel-repetition, single-use recovery, and redaction laws on SubgaussianCat3RegimeB.
/// Arrange: default Lnp22VeProverEngine, SubgaussianCat3RegimeB preset, and sample_count = 1.
/// Act: execute run_lnp22_ve_prover_conformance.
/// Assert: returns Ok(Lnp22VeProverConformanceSuccessReturn) with cases_verified == 4.
#[test]
fn conformance_runner_passes_cat3_regime_b_laws() {
    // Arrange
    let engine = build_default_lnp22_ve_prover_engine();
    let payload = Lnp22VeProverConformancePayload {
        presets: vec![Lnp22VeParameterPreset::SubgaussianCat3RegimeB],
        regression_cases: Vec::new(),
    };

    // Act
    let result = run_lnp22_ve_prover_conformance(
        &Lnp22VeProverConformanceDeps {
            capability: &engine,
        },
        Lnp22VeProverConformanceParams {
            seed: DEFAULT_LNP22_VE_TEST_SEED,
            sample_count: 1,
        },
        payload,
    );

    // Assert
    let ok = result.expect("Lnp22VeProverEngine satisfies Cat3 Regime B conformance laws");
    assert_eq!(ok.cases_verified, 4);
} // conformance_runner_passes_cat3_regime_b_laws

/// Covers: CD-01, CD-02, CR-09, X29, X31, BRANCH-CONFORMANCE-SUCCESS
/// Contract: run_lnp22_ve_prover_conformance verifies all StatisticallyBindingRegimeA laws on SubgaussianCat3RegimeA.
/// Arrange: default Lnp22VeProverEngine, SubgaussianCat3RegimeA preset, and sample_count = 1.
/// Act: execute run_lnp22_ve_prover_conformance.
/// Assert: returns Ok(Lnp22VeProverConformanceSuccessReturn) with cases_verified == 1.
#[test]
fn conformance_runner_passes_cat3_regime_a_laws() {
    // Arrange
    let engine = build_default_lnp22_ve_prover_engine();
    let payload = Lnp22VeProverConformancePayload {
        presets: vec![Lnp22VeParameterPreset::SubgaussianCat3RegimeA],
        regression_cases: Vec::new(),
    };

    // Act
    let result = run_lnp22_ve_prover_conformance(
        &Lnp22VeProverConformanceDeps {
            capability: &engine,
        },
        Lnp22VeProverConformanceParams {
            seed: DEFAULT_LNP22_VE_TEST_SEED,
            sample_count: 1,
        },
        payload,
    );

    // Assert
    let ok = result.expect("Lnp22VeProverEngine satisfies Cat3 Regime A conformance laws");
    assert_eq!(ok.cases_verified, 1);
} // conformance_runner_passes_cat3_regime_a_laws

/// Covers: CD-01, CD-02, CR-09, X29, X31, BRANCH-CONFORMANCE-SUCCESS
/// Contract: run_lnp22_ve_prover_conformance verifies all StatisticallyBindingRegimeA and Alternative D laws on SubgaussianCat5RegimeA.
/// Arrange: default Lnp22VeProverEngine, SubgaussianCat5RegimeA preset, and sample_count = 1.
/// Act: execute run_lnp22_ve_prover_conformance.
/// Assert: returns Ok(Lnp22VeProverConformanceSuccessReturn) with cases_verified == 2.
#[test]
fn conformance_runner_passes_cat5_regime_a_and_alt_d_laws() {
    // Arrange
    let engine = build_default_lnp22_ve_prover_engine();
    let payload = Lnp22VeProverConformancePayload {
        presets: vec![Lnp22VeParameterPreset::SubgaussianCat5RegimeA],
        regression_cases: Vec::new(),
    };

    // Act
    let result = run_lnp22_ve_prover_conformance(
        &Lnp22VeProverConformanceDeps {
            capability: &engine,
        },
        Lnp22VeProverConformanceParams {
            seed: DEFAULT_LNP22_VE_TEST_SEED,
            sample_count: 1,
        },
        payload,
    );

    // Assert
    let ok = result.expect("Lnp22VeProverEngine satisfies Cat5 Regime A + AltD conformance laws");
    assert_eq!(ok.cases_verified, 2);
} // conformance_runner_passes_cat5_regime_a_and_alt_d_laws

/// Covers: CD-01, CD-02, CR-09, X29, X31, BRANCH-CONFORMANCE-SUCCESS
/// Contract: run_lnp22_ve_prover_conformance verifies all CompressingRegimeB, Alternative D, tamper, parallel-repetition, single-use recovery, and redaction laws on SubgaussianCat5RegimeB.
/// Arrange: default Lnp22VeProverEngine, SubgaussianCat5RegimeB preset, and sample_count = 1.
/// Act: execute run_lnp22_ve_prover_conformance.
/// Assert: returns Ok(Lnp22VeProverConformanceSuccessReturn) with cases_verified == 5.
#[test]
fn conformance_runner_passes_cat5_regime_b_and_alt_d_laws() {
    // Arrange
    let engine = build_default_lnp22_ve_prover_engine();
    let payload = Lnp22VeProverConformancePayload {
        presets: vec![Lnp22VeParameterPreset::SubgaussianCat5RegimeB],
        regression_cases: Vec::new(),
    };

    // Act
    let result = run_lnp22_ve_prover_conformance(
        &Lnp22VeProverConformanceDeps {
            capability: &engine,
        },
        Lnp22VeProverConformanceParams {
            seed: DEFAULT_LNP22_VE_TEST_SEED,
            sample_count: 1,
        },
        payload,
    );

    // Assert
    let ok = result.expect("Lnp22VeProverEngine satisfies Cat5 Regime B + AltD conformance laws");
    assert_eq!(ok.cases_verified, 5);
} // conformance_runner_passes_cat5_regime_b_and_alt_d_laws

/// Covers: CD-01, CD-02, CR-09, X29, X31, BRANCH-CONFORMANCE-SUCCESS
/// Contract: run_lnp22_ve_prover_conformance replays persisted CauchySchwarzCat5RegimeA Alternative D Transfer regression cases end-to-end.
/// Arrange: default Lnp22VeProverEngine and persisted CauchySchwarzCat5RegimeA Alternative D regression fixture.
/// Act: execute run_lnp22_ve_prover_conformance on the persisted regression case.
/// Assert: returns Ok(Lnp22VeProverConformanceSuccessReturn) with cases_verified == 1.
#[test]
fn conformance_runner_replays_cauchy_schwarz_cat5_regime_a_alt_d_regression_case() {
    // Arrange
    let engine = build_default_lnp22_ve_prover_engine();
    let reg_fixture = build_seeded_lnp22_ve_delivery_fixture(Lnp22VeSeededDeliveryFixtureParams {
        preset: Lnp22VeParameterPreset::CauchySchwarzCat5RegimeA,
        verifier_form: VerifierForm::AlternativeDConjunctiveRegimeA,
        purpose: DeliveryPurpose::Resale,
        seed: DEFAULT_LNP22_VE_TEST_SEED,
        sample_index: 0,
    });
    let proving_seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(DEFAULT_LNP22_VE_TEST_SEED.to_vec()),
    });
    let payload = Lnp22VeProverConformancePayload {
        presets: Vec::new(),
        regression_cases: vec![Lnp22VeProverConformanceRegressionCase {
            fixture: reg_fixture,
            proving_seed,
        }],
    };

    // Act
    let result = run_lnp22_ve_prover_conformance(
        &Lnp22VeProverConformanceDeps {
            capability: &engine,
        },
        Lnp22VeProverConformanceParams {
            seed: DEFAULT_LNP22_VE_TEST_SEED,
            sample_count: 1,
        },
        payload,
    );

    // Assert
    let ok = result.expect("CauchySchwarzCat5RegimeA AltD regression case passes conformance");
    assert_eq!(ok.cases_verified, 1);
} // conformance_runner_replays_cauchy_schwarz_cat5_regime_a_alt_d_regression_case

/// Covers: X31, BRANCH-CONFORMANCE-VIOLATION
/// Contract: run_lnp22_ve_prover_conformance fails closed with Lnp22VeProverConformanceError when sample_count == 0 with empty regressions or when a counterfactual capability violates ZeroOuterParallelRepetitionAndStageOrder.
/// Arrange: real engine with sample_count = 0, ParallelRepetitionAllowingFake with sample_count = 1, and an OperationFailed instance for Display/source inspection.
/// Act: invoke run_lnp22_ve_prover_conformance on sample_count = 0 and on ParallelRepetitionAllowingFake, and format/inspect conformance error variants.
/// Assert: sample_count = 0 returns LawViolated, fake capability returns RefusalContractBroken on ZeroOuterParallelRepetitionAndStageOrder, and OperationFailed exposes non-empty Display and Some(source).
#[test]
fn conformance_runner_detects_zero_sample_count_and_counterfactual_law_violations() {
    // Arrange
    let engine = build_default_lnp22_ve_prover_engine();
    let fake = ParallelRepetitionAllowingFake { inner: engine };
    let empty_payload = Lnp22VeProverConformancePayload {
        presets: vec![Lnp22VeParameterPreset::SubgaussianCat3RegimeB],
        regression_cases: Vec::new(),
    };
    let op_failure = Lnp22VeProverConformanceError::OperationFailed {
        check: Lnp22VeConformanceCheck::PublicParametersAndStatementDeterminism,
        preset: Lnp22VeParameterPreset::SubgaussianCat3RegimeB,
        purpose: DeliveryPurpose::Mint,
        sample_index: 0,
        error: Box::new(Lnp22VeProverError::ParameterSetMismatch),
    };

    // Act
    let err_zero_samples = run_lnp22_ve_prover_conformance(
        &Lnp22VeProverConformanceDeps {
            capability: &engine,
        },
        Lnp22VeProverConformanceParams {
            seed: DEFAULT_LNP22_VE_TEST_SEED,
            sample_count: 0,
        },
        empty_payload.clone(),
    );
    let err_parallel_fake = run_lnp22_ve_prover_conformance(
        &Lnp22VeProverConformanceDeps { capability: &fake },
        Lnp22VeProverConformanceParams {
            seed: DEFAULT_LNP22_VE_TEST_SEED,
            sample_count: 1,
        },
        empty_payload,
    );

    // Assert
    assert_eq!(
        err_zero_samples,
        Err(Lnp22VeProverConformanceError::LawViolated {
            check: Lnp22VeConformanceCheck::PublicParametersAndStatementDeterminism,
            preset: Lnp22VeParameterPreset::SubgaussianCat3RegimeB,
            purpose: DeliveryPurpose::Mint,
            sample_index: 0,
        })
    );
    assert_eq!(
        err_parallel_fake,
        Err(Lnp22VeProverConformanceError::RefusalContractBroken {
            check: Lnp22VeConformanceCheck::ZeroOuterParallelRepetitionAndStageOrder,
            preset: Lnp22VeParameterPreset::SubgaussianCat3RegimeB,
            purpose: DeliveryPurpose::Grant,
            sample_index: 0,
            actual_error: None,
        })
    );
    assert!(!format!("{op_failure}").is_empty());
    assert_eq!(
        op_failure
            .source()
            .and_then(|s| s.downcast_ref::<Lnp22VeProverError>()),
        Some(&Lnp22VeProverError::ParameterSetMismatch)
    );
} // conformance_runner_detects_zero_sample_count_and_counterfactual_law_violations
