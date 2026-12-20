//! External deterministic `criterion` microbenchmark over [`lattice_capability::mlwe_envelope_pop`]
//! hot-path `0x09` `ctMlwePopVerify` `T1` short-key PoP verification (`Ro2AggregatedSystem` / `RO3`
//! CRT-NTT quadratic evaluation) and `E81` stream-envelope masking/unmasking (`CR-04@v2`, `LC-08`, `E93`).

#![allow(clippy::expect_used)]

use std::hint::black_box;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use lattice_capability::mlwe_envelope_pop::{
    IMlweEnvelopePopCapability, MaskCredentialStreamParams, MaskCredentialStreamPayload,
    MlweEnvelopeParameterSetConstructorParamsOverrides,
    MlwePopRegistrationContextConstructorParamsOverrides,
    MlweRecipientPublicKeyConstructorParamsOverrides, MlweT1PopProofConstructorParamsOverrides,
    SeededMlweEnvelopeFixtureParamsOverrides, UnmaskCredentialStreamParams,
    UnmaskCredentialStreamPayload, VerifyShortKeyPopParams, VerifyShortKeyPopPayload,
    build_default_mlwe_envelope_pop_engine, build_mlwe_envelope_parameter_set,
    build_mlwe_pop_registration_context, build_mlwe_recipient_public_key, build_mlwe_t1_pop_proof,
    build_seeded_mlwe_envelope_fixture, build_seeded_mlwe_envelope_fixture_params,
};

fn bench_t1_pop_verify_quadratic_algebra(c: &mut Criterion) {
    let engine = build_default_mlwe_envelope_pop_engine();
    let parameters = build_mlwe_envelope_parameter_set(
        MlweEnvelopeParameterSetConstructorParamsOverrides::default(),
    );
    let registration_context = build_mlwe_pop_registration_context(
        MlwePopRegistrationContextConstructorParamsOverrides::default(),
    );
    let public_key = build_mlwe_recipient_public_key(
        MlweRecipientPublicKeyConstructorParamsOverrides::default(),
    );
    let pop_proof = build_mlwe_t1_pop_proof(MlweT1PopProofConstructorParamsOverrides::default());

    let mut group = c.benchmark_group("mlwe_envelope_pop_t1_pop_verify");
    group.throughput(Throughput::Elements(1));
    group.bench_function("cat3_regime_b_verify_short_key_pop", |b| {
        b.iter(|| {
            black_box(
                engine
                    .verify_short_key_pop(
                        VerifyShortKeyPopParams {
                            parameters: parameters.clone(),
                        },
                        VerifyShortKeyPopPayload {
                            registration_context: black_box(&registration_context),
                            public_key: black_box(&public_key),
                            t1_pop_proof_bytes: black_box(pop_proof.t1_pop_proof_bytes()),
                        },
                    )
                    .expect("valid Cat3 T1 short-key PoP verifies"),
            )
        });
    });
    group.finish();
}

fn bench_e81_stream_envelope_mask_and_unmask(c: &mut Criterion) {
    let engine = build_default_mlwe_envelope_pop_engine();
    let fixture = build_seeded_mlwe_envelope_fixture(build_seeded_mlwe_envelope_fixture_params(
        SeededMlweEnvelopeFixtureParamsOverrides::default(),
    ));

    let mut group = c.benchmark_group("mlwe_envelope_pop_stream_envelope");
    group.throughput(Throughput::Elements(
        u64::try_from(fixture.parameters.e_rest_len()).expect("e_rest_len fits u64"),
    ));
    group.bench_function("cat3_mask_credential_stream", |b| {
        b.iter(|| {
            black_box(
                engine
                    .mask_credential_stream(
                        MaskCredentialStreamParams {
                            parameters: fixture.parameters.clone(),
                        },
                        MaskCredentialStreamPayload {
                            public_key: black_box(&fixture.public_key),
                            public_matrix: black_box(&fixture.public_matrix),
                            stream_matrix: black_box(&fixture.stream_matrix),
                            wrap_coins: black_box(&fixture.wrap_coins),
                            e_rest_polynomials: black_box(&fixture.e_rest_polynomials),
                        },
                    )
                    .expect("Cat3 stream masking succeeds"),
            )
        });
    });
    group.bench_function("cat3_unmask_credential_stream", |b| {
        b.iter(|| {
            black_box(
                engine
                    .unmask_credential_stream(
                        UnmaskCredentialStreamParams {
                            parameters: fixture.parameters.clone(),
                        },
                        UnmaskCredentialStreamPayload {
                            secret_key: black_box(&fixture.secret_key),
                            stream_matrix: black_box(&fixture.stream_matrix),
                            ciphertext: black_box(&fixture.ciphertext),
                        },
                    )
                    .expect("Cat3 stream unmasking succeeds"),
            )
        });
    });
    group.finish();
}

criterion_group!(
    mlwe_envelope_pop_benches,
    bench_t1_pop_verify_quadratic_algebra,
    bench_e81_stream_envelope_mask_and_unmask
);
criterion_main!(mlwe_envelope_pop_benches);
