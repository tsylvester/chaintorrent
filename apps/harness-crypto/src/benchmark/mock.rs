#![allow(dead_code, clippy::too_many_arguments)]

use super::interface::{
    ConsumePairingBenchmarkCaseParams, ConsumePairingBenchmarkCasePayload,
    IPairingBenchmarkCaseConsumer, PairingBenchmark, PairingBenchmarkCaseDeps,
    PairingBenchmarkCaseErrorReturn, PairingBenchmarkCaseParams, PairingBenchmarkCasePayload,
    PairingBenchmarkCaseReturn, PairingBenchmarkCaseSuccessReturn,
    PairingBenchmarkConstructorParams, PairingBenchmarkSuccessReturn, PairingOperationTimings,
    RunPairingBenchmarkCaseFn,
};
use core::num::NonZeroU32;
use core::time::Duration;
use pairing::{
    ADMIT_PAIRING_COMPOSITION_DEPS, ConsumePairingParams, ConsumePairingPayload,
    CreatePairingParams, CreatePairingParamsOverrides, CreatePairingPayload, IPairingArithmetic,
    IPairingConsumer, IPairingReference, MockIPairingAdapterFailureMode, PairingConcrete,
    admit_pairing_composition, build_create_pairing_deps, build_create_pairing_params,
    create_pairing, lookup_pairing_declaration,
};
use random::{
    ConsumeRandomSourceParams, ConsumeRandomSourcePayload, CreateRandomSourceParams,
    IRandomSourceAdapter, IRandomSourceConsumer, build_create_random_source_deps,
    build_create_random_source_params, build_create_random_source_payload, create_random_source,
};

#[derive(Default)]
pub struct PairingBenchmarkConstructorParamsOverrides {
    pub iterations: Option<NonZeroU32>,
}

pub fn build_pairing_benchmark_constructor_params<'a>(
    random: &'a dyn IRandomSourceAdapter,
    overrides: PairingBenchmarkConstructorParamsOverrides,
) -> PairingBenchmarkConstructorParams<'a> {
    PairingBenchmarkConstructorParams {
        random,
        iterations: overrides.iterations.unwrap_or(NonZeroU32::MIN),
    }
}

pub fn build_pairing_benchmark<'a>(
    random: &'a dyn IRandomSourceAdapter,
    overrides: PairingBenchmarkConstructorParamsOverrides,
) -> PairingBenchmark<'a> {
    let Ok(benchmark) = PairingBenchmark::try_new(build_pairing_benchmark_constructor_params(
        random, overrides,
    ));
    benchmark
}

#[derive(Default)]
pub struct PairingOperationTimingsOverrides {
    pub mul_g1: Option<Duration>,
    pub mul_g2: Option<Duration>,
    pub msm_g1: Option<Duration>,
    pub msm_g2: Option<Duration>,
    pub pairing_product: Option<Duration>,
}

pub fn build_pairing_operation_timings(
    overrides: PairingOperationTimingsOverrides,
) -> PairingOperationTimings {
    PairingOperationTimings {
        mul_g1: overrides.mul_g1.unwrap_or(Duration::ZERO),
        mul_g2: overrides.mul_g2.unwrap_or(Duration::ZERO),
        msm_g1: overrides.msm_g1.unwrap_or(Duration::ZERO),
        msm_g2: overrides.msm_g2.unwrap_or(Duration::ZERO),
        pairing_product: overrides.pairing_product.unwrap_or(Duration::ZERO),
    }
}

#[derive(Default)]
pub struct PairingBenchmarkSuccessReturnOverrides {
    pub concrete: Option<PairingConcrete>,
    pub iterations: Option<NonZeroU32>,
    pub timings: Option<PairingOperationTimings>,
}

pub fn build_pairing_benchmark_success_return(
    overrides: PairingBenchmarkSuccessReturnOverrides,
) -> PairingBenchmarkSuccessReturn {
    PairingBenchmarkSuccessReturn {
        concrete: overrides.concrete.unwrap_or(PairingConcrete::Mock(
            MockIPairingAdapterFailureMode::Succeeds,
        )),
        iterations: overrides.iterations.unwrap_or(NonZeroU32::MIN),
        timings: overrides
            .timings
            .unwrap_or_else(|| build_pairing_operation_timings(Default::default())),
    }
}

#[derive(Default)]
pub struct ConsumePairingBenchmarkCaseParamsOverrides;

pub fn build_consume_pairing_benchmark_case_params(
    _overrides: ConsumePairingBenchmarkCaseParamsOverrides,
) -> ConsumePairingBenchmarkCaseParams {
    ConsumePairingBenchmarkCaseParams
}

#[derive(Default)]
pub struct ConsumePairingBenchmarkCasePayloadOverrides;

pub fn build_consume_pairing_benchmark_case_payload<
    'a,
    P: IPairingArithmetic + IPairingReference,
>(
    random: &'a dyn IRandomSourceAdapter,
    pairing_params: ConsumePairingParams,
    pairing_payload: ConsumePairingPayload<P>,
    _overrides: ConsumePairingBenchmarkCasePayloadOverrides,
) -> ConsumePairingBenchmarkCasePayload<'a, P> {
    ConsumePairingBenchmarkCasePayload {
        random,
        pairing_params,
        pairing_payload,
    }
}

#[derive(Default)]
pub struct PairingBenchmarkCaseParamsOverrides {
    pub pairing: Option<CreatePairingParams>,
    pub random_source: Option<CreateRandomSourceParams>,
}

pub fn build_pairing_benchmark_case_params(
    overrides: PairingBenchmarkCaseParamsOverrides,
) -> PairingBenchmarkCaseParams {
    PairingBenchmarkCaseParams {
        pairing: overrides
            .pairing
            .unwrap_or_else(|| build_create_pairing_params(Default::default())),
        random_source: overrides
            .random_source
            .unwrap_or_else(|| build_create_random_source_params(Default::default())),
    }
}

#[derive(Default)]
pub struct PairingBenchmarkCaseDepsOverrides;

pub fn build_pairing_benchmark_case_deps<C: IPairingBenchmarkCaseConsumer>(
    consumer: C,
    _overrides: PairingBenchmarkCaseDepsOverrides,
) -> PairingBenchmarkCaseDeps<C> {
    PairingBenchmarkCaseDeps { consumer }
}

#[derive(Default)]
pub struct PairingBenchmarkCasePayloadOverrides;

pub fn build_pairing_benchmark_case_payload(
    _overrides: PairingBenchmarkCasePayloadOverrides,
) -> PairingBenchmarkCasePayload {
    PairingBenchmarkCasePayload
}

#[derive(Default)]
pub struct PairingBenchmarkCaseSuccessReturnOverrides;

pub fn build_pairing_benchmark_case_success_return<O>(
    output: O,
    _overrides: PairingBenchmarkCaseSuccessReturnOverrides,
) -> PairingBenchmarkCaseSuccessReturn<O> {
    PairingBenchmarkCaseSuccessReturn { output }
}

struct CaseAtPairing<'a, C: IPairingBenchmarkCaseConsumer> {
    consumer: &'a C,
    random: &'a dyn IRandomSourceAdapter,
}

impl<C: IPairingBenchmarkCaseConsumer> IPairingConsumer for CaseAtPairing<'_, C> {
    type Output = PairingBenchmarkCaseReturn<C::Output>;

    fn consume_pairing<P: IPairingArithmetic + IPairingReference>(
        &self,
        params: ConsumePairingParams,
        payload: ConsumePairingPayload<P>,
    ) -> Self::Output {
        let output = self.consumer.consume_pairing_benchmark_case(
            build_consume_pairing_benchmark_case_params(Default::default()),
            build_consume_pairing_benchmark_case_payload(
                self.random,
                params,
                payload,
                Default::default(),
            ),
        );
        Ok(build_pairing_benchmark_case_success_return(
            output,
            Default::default(),
        ))
    }
}

struct CaseAtRandomSource<'a, C: IPairingBenchmarkCaseConsumer> {
    consumer: &'a C,
    pairing: CreatePairingParams,
}

impl<C: IPairingBenchmarkCaseConsumer> IRandomSourceConsumer for CaseAtRandomSource<'_, C> {
    type Output = PairingBenchmarkCaseReturn<C::Output>;

    fn consume_random_source<K: IRandomSourceAdapter>(
        &self,
        _params: ConsumeRandomSourceParams,
        payload: ConsumeRandomSourcePayload<K>,
    ) -> Self::Output {
        let pairing_deps = build_create_pairing_deps(
            CaseAtPairing {
                consumer: self.consumer,
                random: &payload.source,
            },
            lookup_pairing_declaration,
            admit_pairing_composition,
            ADMIT_PAIRING_COMPOSITION_DEPS,
            Default::default(),
        );
        match create_pairing(
            &pairing_deps,
            build_create_pairing_params(CreatePairingParamsOverrides {
                concrete: Some(self.pairing.concrete),
                required_curve: Some(self.pairing.required_curve),
                required_verifier_group_arithmetic: Some(
                    self.pairing.required_verifier_group_arithmetic,
                ),
                required_precompile_encodings: Some(
                    self.pairing.required_precompile_encodings.clone(),
                ),
                required_target_group_encoding: Some(self.pairing.required_target_group_encoding),
            }),
            CreatePairingPayload,
        ) {
            Ok(created) => created.output,
            Err(error) => Err(PairingBenchmarkCaseErrorReturn::Pairing(error)),
        }
    }
}

pub fn run_pairing_benchmark_case<C: IPairingBenchmarkCaseConsumer>(
    deps: &PairingBenchmarkCaseDeps<C>,
    params: PairingBenchmarkCaseParams,
    _payload: PairingBenchmarkCasePayload,
) -> PairingBenchmarkCaseReturn<C::Output> {
    let _: RunPairingBenchmarkCaseFn<C> = run_pairing_benchmark_case::<C>;
    let random_deps = build_create_random_source_deps(
        CaseAtRandomSource {
            consumer: &deps.consumer,
            pairing: params.pairing,
        },
        Default::default(),
    );
    match create_random_source(
        &random_deps,
        params.random_source,
        build_create_random_source_payload(Default::default()),
    ) {
        Ok(created) => created.output,
        Err(error) => Err(PairingBenchmarkCaseErrorReturn::RandomSource(error)),
    }
}
