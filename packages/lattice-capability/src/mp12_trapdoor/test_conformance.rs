//! Unit tests proving `run_mp12_trapdoor_conformance` passes over `Mp12TrapdoorEngine` (`BRANCH-CONFORMANCE-SUCCESS`)
//! and rejects defective implementations (`BRANCH-CONFORMANCE-VIOLATION`).

#![allow(clippy::expect_used)]

use crate::discrete_gaussian::{
    DiscreteGaussianEngineConstructorParamsOverrides, GaussianWidthConstructorParamsOverrides,
    build_discrete_gaussian_engine, build_gaussian_width,
};
use crate::ntt_ring::{
    CyclotomicDegree, E77_SET2_P, LatticeRingEngine, LatticeRingEngineConstructorParams,
};

use super::interface::{
    MAX_BEZOUT_SPECTRAL_TRIALS, Mp12TrapdoorError, TRAPDOOR_SEED_A_BAR_BYTE_LENGTH,
};
use super::interface_ops::{
    CompleteSampleDParams, CompleteSampleDPayload, CompleteSampleDReturn, ExpandABarPrimeParams,
    ExpandABarPrimePayload, ExpandABarPrimeReturn, GenTrapParams, GenTrapPayload, GenTrapReturn,
    GenerateErasedRzHintColumnsParams, GenerateErasedRzHintColumnsPayload,
    GenerateErasedRzHintColumnsReturn, IMp12TrapdoorCapability,
    InspectSingleUseTrapdoorSecretParams, InspectSingleUseTrapdoorSecretPayload,
    InspectSingleUseTrapdoorSecretReturn, PackSingleUseTrapdoorSecretParams,
    PackSingleUseTrapdoorSecretPayload, PackSingleUseTrapdoorSecretReturn,
    PackTrapdoorSecretParams, PackTrapdoorSecretPayload, PackTrapdoorSecretReturn,
    PlantBezoutHintColumnsParams, PlantBezoutHintColumnsPayload, PlantBezoutHintColumnsReturn,
    SampleDExtendedParams, SampleDExtendedPayload, SampleDExtendedReturn, SampleDParams,
    SampleDPayload, SampleDReturn, SampleGParams, SampleGPayload, SampleGReturn,
    SamplePerturbationParams, SamplePerturbationPayload, SamplePerturbationReturn,
    UnpackTrapdoorSecretParams, UnpackTrapdoorSecretPayload, UnpackTrapdoorSecretReturn,
    VerifyHintKernelRelationParams, VerifyHintKernelRelationPayload,
    VerifyHintKernelRelationReturn, VerifyTrapdoorRelationParams, VerifyTrapdoorRelationPayload,
    VerifyTrapdoorRelationReturn,
};
use super::mock::{Mp12TrapdoorEngineConstructorParamsOverrides, build_mp12_trapdoor_engine};
use super::mock_conformance::{
    Mp12TrapdoorConformanceCheck, Mp12TrapdoorConformanceDepsOverrides,
    Mp12TrapdoorConformanceError, Mp12TrapdoorConformanceParamsOverrides,
    Mp12TrapdoorConformancePayloadOverrides, Mp12TrapdoorConformanceSuccessReturn,
    build_mp12_trapdoor_conformance_deps, build_mp12_trapdoor_conformance_params,
    build_mp12_trapdoor_conformance_payload, run_mp12_trapdoor_conformance,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum ConformanceFaultMode {
    CorruptExpandABar,
    FailPlantBezout,
    AcceptSubSmoothingSampleG,
}

struct FaultyConformanceCapability<C> {
    inner: C,
    mode: ConformanceFaultMode,
}

impl<C: IMp12TrapdoorCapability> IMp12TrapdoorCapability for FaultyConformanceCapability<C> {
    fn expand_a_bar_prime(
        &self,
        params: ExpandABarPrimeParams,
        payload: ExpandABarPrimePayload<'_>,
    ) -> ExpandABarPrimeReturn {
        if self.mode == ConformanceFaultMode::CorruptExpandABar {
            let mut flipped = [0_u8; TRAPDOOR_SEED_A_BAR_BYTE_LENGTH];
            for (dst, &src) in flipped.iter_mut().zip(payload.seed_a_bar.iter()) {
                *dst = src ^ 0xFF;
            }
            return self.inner.expand_a_bar_prime(
                params,
                ExpandABarPrimePayload {
                    seed_a_bar: &flipped,
                    transcript_context: payload.transcript_context,
                },
            );
        }
        self.inner.expand_a_bar_prime(params, payload)
    }

    fn gen_trap(&self, params: GenTrapParams, payload: GenTrapPayload<'_>) -> GenTrapReturn {
        self.inner.gen_trap(params, payload)
    }

    fn generate_erased_rz_hint_columns(
        &self,
        params: GenerateErasedRzHintColumnsParams,
        payload: GenerateErasedRzHintColumnsPayload<'_>,
    ) -> GenerateErasedRzHintColumnsReturn {
        self.inner.generate_erased_rz_hint_columns(params, payload)
    }

    fn plant_bezout_hint_columns(
        &self,
        params: PlantBezoutHintColumnsParams,
        payload: PlantBezoutHintColumnsPayload<'_>,
    ) -> PlantBezoutHintColumnsReturn {
        if self.mode == ConformanceFaultMode::FailPlantBezout {
            return Err(Mp12TrapdoorError::SpectralFlatnessTrialBudgetExhausted {
                trials_attempted: params.max_trials,
            });
        }
        self.inner.plant_bezout_hint_columns(params, payload)
    }

    fn verify_trapdoor_relation(
        &self,
        params: VerifyTrapdoorRelationParams,
        payload: VerifyTrapdoorRelationPayload<'_>,
    ) -> VerifyTrapdoorRelationReturn {
        self.inner.verify_trapdoor_relation(params, payload)
    }

    fn verify_hint_kernel_relation(
        &self,
        params: VerifyHintKernelRelationParams,
        payload: VerifyHintKernelRelationPayload<'_>,
    ) -> VerifyHintKernelRelationReturn {
        self.inner.verify_hint_kernel_relation(params, payload)
    }

    fn sample_g(&self, mut params: SampleGParams, payload: SampleGPayload<'_>) -> SampleGReturn {
        if self.mode == ConformanceFaultMode::AcceptSubSmoothingSampleG {
            params.gadget_width = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
                numerator: Some(params.descriptor.gadget_base().saturating_add(1)),
                denominator: Some(1),
            });
        }
        self.inner.sample_g(params, payload)
    }

    fn sample_perturbation(
        &self,
        params: SamplePerturbationParams,
        payload: SamplePerturbationPayload<'_>,
    ) -> SamplePerturbationReturn {
        self.inner.sample_perturbation(params, payload)
    }

    fn complete_sample_d(
        &self,
        params: CompleteSampleDParams,
        payload: CompleteSampleDPayload<'_>,
    ) -> CompleteSampleDReturn {
        self.inner.complete_sample_d(params, payload)
    }

    fn sample_d(&self, params: SampleDParams, payload: SampleDPayload<'_>) -> SampleDReturn {
        self.inner.sample_d(params, payload)
    }

    fn sample_d_extended(
        &self,
        params: SampleDExtendedParams,
        payload: SampleDExtendedPayload<'_>,
    ) -> SampleDExtendedReturn {
        self.inner.sample_d_extended(params, payload)
    }

    fn pack_trapdoor_secret(
        &self,
        params: PackTrapdoorSecretParams,
        payload: PackTrapdoorSecretPayload<'_>,
    ) -> PackTrapdoorSecretReturn {
        self.inner.pack_trapdoor_secret(params, payload)
    }

    fn unpack_trapdoor_secret(
        &self,
        params: UnpackTrapdoorSecretParams,
        payload: UnpackTrapdoorSecretPayload<'_>,
    ) -> UnpackTrapdoorSecretReturn {
        self.inner.unpack_trapdoor_secret(params, payload)
    }

    fn pack_single_use_trapdoor_secret(
        &self,
        params: PackSingleUseTrapdoorSecretParams,
        payload: PackSingleUseTrapdoorSecretPayload<'_>,
    ) -> PackSingleUseTrapdoorSecretReturn {
        self.inner.pack_single_use_trapdoor_secret(params, payload)
    }

    fn inspect_single_use_trapdoor_secret(
        &self,
        params: InspectSingleUseTrapdoorSecretParams,
        payload: InspectSingleUseTrapdoorSecretPayload<'_>,
    ) -> InspectSingleUseTrapdoorSecretReturn {
        self.inner
            .inspect_single_use_trapdoor_secret(params, payload)
    }
}

/// Covers: CR-07@v2, CR-08@v2, E93, E94, BRANCH-CONFORMANCE-SUCCESS
/// Contract: run_mp12_trapdoor_conformance succeeds across E93 FiveModEight and E94 IncompleteNttNative rings over Primary256 and Subring128.
/// Arrange: default Mp12TrapdoorEngine, sample_count 1, and default conformance payload (1 regression case + 4 ring/base descriptors).
/// Act: invoke run_mp12_trapdoor_conformance.
/// Assert: returns Ok(Mp12TrapdoorConformanceSuccessReturn { cases_verified: 35 }) covering 7 laws across all 5 cases.
#[test]
fn run_mp12_trapdoor_conformance_succeeds_across_e93_and_e94_rings() {
    // Arrange
    let engine = build_mp12_trapdoor_engine(
        LatticeRingEngine::new(LatticeRingEngineConstructorParams),
        build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides),
        Mp12TrapdoorEngineConstructorParamsOverrides::default(),
    );
    let deps = build_mp12_trapdoor_conformance_deps(&engine, Mp12TrapdoorConformanceDepsOverrides);
    let params =
        build_mp12_trapdoor_conformance_params(Mp12TrapdoorConformanceParamsOverrides::default());
    let payload =
        build_mp12_trapdoor_conformance_payload(Mp12TrapdoorConformancePayloadOverrides::default());

    // Act
    let outcome = run_mp12_trapdoor_conformance(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Ok(Mp12TrapdoorConformanceSuccessReturn { cases_verified: 35 })
    );
} // run_mp12_trapdoor_conformance_succeeds_across_e93_and_e94_rings

/// Covers: CR-07@v2, CR-08@v2, E93, E94, BRANCH-CONFORMANCE-VIOLATION
/// Contract: run_mp12_trapdoor_conformance halts and identifies the exact violated check on LawViolated, OperationFailed, and RefusalContractBroken faults.
/// Arrange: three FaultyConformanceCapability instances corrupting A'_bar expansion, failing Planted-Bezout, and accepting sub-smoothing SampleG.
/// Act: run_mp12_trapdoor_conformance against each faulty capability and format each returned error.
/// Assert: each run returns Err naming the exact Mp12TrapdoorConformanceCheck variant and non-empty Display diagnostic.
#[test]
fn run_mp12_trapdoor_conformance_detects_law_operation_and_refusal_violations() {
    // Arrange
    let inner = build_mp12_trapdoor_engine(
        LatticeRingEngine::new(LatticeRingEngineConstructorParams),
        build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides),
        Mp12TrapdoorEngineConstructorParamsOverrides::default(),
    );
    let faulty_law = FaultyConformanceCapability {
        inner,
        mode: ConformanceFaultMode::CorruptExpandABar,
    };
    let faulty_op = FaultyConformanceCapability {
        inner,
        mode: ConformanceFaultMode::FailPlantBezout,
    };
    let faulty_refusal = FaultyConformanceCapability {
        inner,
        mode: ConformanceFaultMode::AcceptSubSmoothingSampleG,
    };
    let params = build_mp12_trapdoor_conformance_params(Mp12TrapdoorConformanceParamsOverrides {
        sample_count: Some(0),
        seed: None,
    });

    // Act
    let err_law = run_mp12_trapdoor_conformance(
        &build_mp12_trapdoor_conformance_deps(&faulty_law, Mp12TrapdoorConformanceDepsOverrides),
        params,
        build_mp12_trapdoor_conformance_payload(Mp12TrapdoorConformancePayloadOverrides {
            descriptors: Some(Vec::new()),
            regression_cases: None,
        }),
    )
    .expect_err("corrupted A'_bar violates Law 1");
    let err_op = run_mp12_trapdoor_conformance(
        &build_mp12_trapdoor_conformance_deps(&faulty_op, Mp12TrapdoorConformanceDepsOverrides),
        params,
        build_mp12_trapdoor_conformance_payload(Mp12TrapdoorConformancePayloadOverrides {
            descriptors: Some(Vec::new()),
            regression_cases: None,
        }),
    )
    .expect_err("failing bezout triggers OperationFailed on Law 3");
    let err_refusal = run_mp12_trapdoor_conformance(
        &build_mp12_trapdoor_conformance_deps(
            &faulty_refusal,
            Mp12TrapdoorConformanceDepsOverrides,
        ),
        params,
        build_mp12_trapdoor_conformance_payload(Mp12TrapdoorConformancePayloadOverrides {
            descriptors: Some(Vec::new()),
            regression_cases: None,
        }),
    )
    .expect_err("accepting sub-smoothing width breaks refusal contract on Law 6");

    // Assert
    assert_eq!(
        err_law,
        Mp12TrapdoorConformanceError::LawViolated {
            check: Mp12TrapdoorConformanceCheck::DeterministicABarExpansionAndGenTrapIdentity,
            degree: CyclotomicDegree::Subring128,
            modulus: E77_SET2_P,
            module_rank: 2,
            gadget_base: 64,
            sample_index: 0,
        }
    );
    assert_eq!(
        err_op,
        Mp12TrapdoorConformanceError::OperationFailed {
            check: Mp12TrapdoorConformanceCheck::PlantedBezoutHintKernelAndSpectralPositivity,
            degree: CyclotomicDegree::Subring128,
            modulus: E77_SET2_P,
            module_rank: 2,
            gadget_base: 64,
            sample_index: 0,
            error: Mp12TrapdoorError::SpectralFlatnessTrialBudgetExhausted {
                trials_attempted: MAX_BEZOUT_SPECTRAL_TRIALS,
            },
        }
    );
    assert_eq!(
        err_refusal,
        Mp12TrapdoorConformanceError::RefusalContractBroken {
            check: Mp12TrapdoorConformanceCheck::SingleUseCoinPreEffectRecoveryAndCommitConsumption,
            degree: CyclotomicDegree::Subring128,
            modulus: E77_SET2_P,
            module_rank: 2,
            gadget_base: 64,
            sample_index: 0,
            actual_error: None,
        }
    );
    assert!(err_law.to_string().contains("law violated"));
    assert!(err_op.to_string().contains("failed"));
    assert!(err_refusal.to_string().contains("refusal broken"));
} // run_mp12_trapdoor_conformance_detects_law_operation_and_refusal_violations
