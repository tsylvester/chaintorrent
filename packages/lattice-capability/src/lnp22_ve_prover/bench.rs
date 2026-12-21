//! External deterministic `criterion` microbenchmark over [`lattice_capability::lnp22_ve_prover`]
//! hot-path `1`-step unchained `4`-round `E84` QROM proving (`prove_unchained_delivery`) across
//! `ErasedRzLinear` (`CompressingRegimeB`) and `PlantedBezoutOrthogonal` (`CD-01`, `CD-02`, `CR-09`, `X29`, `X31`).

#![allow(clippy::expect_used)]

use std::hint::black_box;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use lattice_capability::abdlop_commitment::SINGLE_PROTOCOL_EXECUTION_COUNT;
use lattice_capability::discrete_gaussian::MIN_SAMPLER_SEED_BYTE_LENGTH;
use lattice_capability::lnp22_ve_prover::{
    DEFAULT_LNP22_VE_TEST_SEED, ILnp22VeProverCapability, Lnp22VeParameterPreset,
    Lnp22VeSeededDeliveryFixtureParams, ProveUnchainedDeliveryParams,
    ProveUnchainedDeliveryPayload, build_default_lnp22_ve_prover_engine,
    build_seeded_lnp22_ve_delivery_fixture, build_seeded_planted_bezout_delivery_fixture,
};
use protocol_products::delivery_statements::{DeliveryPurpose, VerifierForm};

fn bench_prove_unchained_delivery_hot_path(c: &mut Criterion) {
    let engine = build_default_lnp22_ve_prover_engine();
    let proving_seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(DEFAULT_LNP22_VE_TEST_SEED.to_vec()),
    });

    let erased_fixture =
        build_seeded_lnp22_ve_delivery_fixture(Lnp22VeSeededDeliveryFixtureParams {
            preset: Lnp22VeParameterPreset::SubgaussianCat3RegimeB,
            verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
            purpose: DeliveryPurpose::Resale,
            seed: DEFAULT_LNP22_VE_TEST_SEED,
            sample_index: 0,
        });
    let bezout_fixture =
        build_seeded_planted_bezout_delivery_fixture(Lnp22VeSeededDeliveryFixtureParams {
            preset: Lnp22VeParameterPreset::SubgaussianCat3RegimeB,
            verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
            purpose: DeliveryPurpose::Resale,
            seed: DEFAULT_LNP22_VE_TEST_SEED,
            sample_index: 0,
        });

    let mut group = c.benchmark_group("lnp22_ve_prover_prove_unchained_delivery");
    group.throughput(Throughput::Elements(1));
    group.bench_function("cat3_regime_b_erased_rz_prove", |b| {
        b.iter(|| {
            black_box(
                engine
                    .prove_unchained_delivery(
                        ProveUnchainedDeliveryParams {
                            parameters: erased_fixture.parameter_set.clone(),
                            execution_count: SINGLE_PROTOCOL_EXECUTION_COUNT,
                        },
                        ProveUnchainedDeliveryPayload {
                            public_parameters: black_box(&erased_fixture.public_parameters),
                            prepared_statement: black_box(&erased_fixture.prepared_statement),
                            witness: black_box(&erased_fixture.witness),
                            proving_seed: black_box(&proving_seed),
                            transcript_context: black_box(&erased_fixture.transcript_context),
                        },
                    )
                    .expect("Cat3 Regime B ErasedRz proof succeeds"),
            )
        });
    });
    group.bench_function("cat3_regime_b_planted_bezout_prove", |b| {
        b.iter(|| {
            black_box(
                engine
                    .prove_unchained_delivery(
                        ProveUnchainedDeliveryParams {
                            parameters: bezout_fixture.parameter_set.clone(),
                            execution_count: SINGLE_PROTOCOL_EXECUTION_COUNT,
                        },
                        ProveUnchainedDeliveryPayload {
                            public_parameters: black_box(&bezout_fixture.public_parameters),
                            prepared_statement: black_box(&bezout_fixture.prepared_statement),
                            witness: black_box(&bezout_fixture.witness),
                            proving_seed: black_box(&proving_seed),
                            transcript_context: black_box(&bezout_fixture.transcript_context),
                        },
                    )
                    .expect("Cat3 Regime B PlantedBezout proof succeeds"),
            )
        });
    });
    group.finish();
}

criterion_group!(
    lnp22_ve_prover_benches,
    bench_prove_unchained_delivery_hot_path
);
criterion_main!(lnp22_ve_prover_benches);
