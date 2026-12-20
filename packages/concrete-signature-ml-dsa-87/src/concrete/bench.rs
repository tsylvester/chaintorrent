//! External `criterion` microbenchmarks for Category 5 `FIPS 204` `ML-DSA-87` signing (seed and expanded key forms, persistent and single-use custody) and deterministic verification over the public and `test-support` surface (`E93`).

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::future::Future;
use std::hint::black_box;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use concrete_signature_ml_dsa_87::concrete::{
    MlDsa87SignatureConcreteConstructorParamsOverrides, build_ml_dsa_87_contract_keypair_fixtures,
    build_ml_dsa_87_signature_concrete,
};
use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use signature_port::declaration::{
    SignatureContextPolicy, SignatureLayerRole, SignatureMessageConstructorParams,
    SignatureMessageFormDescriptor, SignatureMessageProduct, SignatureMessageView,
    SignatureOperationKind, SignatureReplayBinding, SignatureStagePlanParams,
    SignatureStagePlanParamsInput, SigningKeyFormDescriptor, SigningKeyProduct,
    SigningMaterialSlot, SingleUseSigningMaterial,
};
use signature_port::port::{
    ISignaturePort, SignatureSignInput, SignatureSignParams, SignatureSignPayload,
    SignatureVerifyInput, SignatureVerifyParams, SignatureVerifyPayload,
};

fn poll_ready<F: Future>(future: std::pin::Pin<&mut F>) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    match future.poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => unreachable!("in-process ML-DSA-87 benchmark future resolved to Pending"),
    }
}

fn bench_stage_key() -> StageIdempotencyKey {
    StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind: IdempotencyScopeKind::StageExecution,
        correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
        stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        issued_at_unix_millis: 1_700_000_000_000,
    })
    .expect("valid benchmark StageIdempotencyKey")
}

fn bench_plan(operation: SignatureOperationKind) -> SignatureStagePlanParams {
    SignatureStagePlanParams::try_new(SignatureStagePlanParamsInput {
        operation,
        layer_role: SignatureLayerRole::HandshakeAndContent,
        context_policy: SignatureContextPolicy::RequiredNonEmpty,
        declared_context_bounds: SignatureContextPolicy::RequiredNonEmpty.context_byte_bounds(),
        required_replay_mode: None,
        disallowed_component_commitments: BTreeSet::new(),
    })
    .expect("valid benchmark stage plan")
}

fn bench_message() -> SignatureMessageProduct {
    SignatureMessageProduct::try_new(SignatureMessageConstructorParams {
        form_descriptor: SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext,
        view: SignatureMessageView {
            layer_role: SignatureLayerRole::HandshakeAndContent,
            context_policy: SignatureContextPolicy::RequiredNonEmpty,
            domain_context: b"chaintorrent.handshake.v1".to_vec(),
            replay_binding: SignatureReplayBinding::LayerScopedNoCounter,
            message_bytes: b"category5-ml-dsa-87-microbenchmark-message-transcript".to_vec(),
        },
    })
    .expect("valid benchmark message")
}

fn bench_ml_dsa_87_concrete(c: &mut Criterion) {
    let concrete = build_ml_dsa_87_signature_concrete(
        MlDsa87SignatureConcreteConstructorParamsOverrides::default(),
    );
    let fixtures = build_ml_dsa_87_contract_keypair_fixtures();
    let seed_fixture = fixtures
        .get(&SigningKeyFormDescriptor::MlDsa87IdentitySeed)
        .expect("seed fixture");
    let expanded_fixture = fixtures
        .get(&SigningKeyFormDescriptor::MlDsa87IdentityExpanded)
        .expect("expanded fixture");

    let seed_persistent =
        SigningKeyProduct::try_new(seed_fixture.signing_key_params.clone()).expect("seed sk");
    let expanded_persistent =
        SigningKeyProduct::try_new(expanded_fixture.signing_key_params.clone())
            .expect("expanded sk");

    let sign_plan = bench_plan(SignatureOperationKind::Sign);
    let verify_plan = bench_plan(SignatureOperationKind::Verify);
    let message = bench_message();
    let stage_key = bench_stage_key();

    let baseline_signature = poll_ready(pin!(concrete.sign(
        SignatureSignParams {
            plan_params: sign_plan.clone(),
        },
        SignatureSignPayload {
            idempotency_key: stage_key,
            input: SignatureSignInput {
                signing_material: SigningMaterialSlot::Persistent(seed_persistent.clone()),
                message: message.clone(),
            },
        },
    )))
    .expect("baseline signature must succeed");

    let mut group = c.benchmark_group("concrete_signature_ml_dsa_87");

    group.bench_function("sign_seed_persistent", |b| {
        b.iter(|| {
            let outcome = poll_ready(pin!(concrete.sign(
                SignatureSignParams {
                    plan_params: sign_plan.clone(),
                },
                SignatureSignPayload {
                    idempotency_key: stage_key,
                    input: SignatureSignInput {
                        signing_material: SigningMaterialSlot::Persistent(seed_persistent.clone()),
                        message: message.clone(),
                    },
                },
            )))
            .expect("seed persistent sign must succeed");
            black_box(outcome)
        });
    });

    group.bench_function("sign_seed_single_use", |b| {
        b.iter_batched(
            || {
                SingleUseSigningMaterial::try_new(seed_fixture.signing_key_params.clone())
                    .expect("single-use seed")
            },
            |single_use| {
                let outcome = poll_ready(pin!(concrete.sign(
                    SignatureSignParams {
                        plan_params: sign_plan.clone(),
                    },
                    SignatureSignPayload {
                        idempotency_key: stage_key,
                        input: SignatureSignInput {
                            signing_material: SigningMaterialSlot::SingleUse(single_use),
                            message: message.clone(),
                        },
                    },
                )))
                .expect("seed single-use sign must succeed");
                black_box(outcome)
            },
            BatchSize::SmallInput,
        );
    });

    group.bench_function("sign_expanded_persistent", |b| {
        b.iter(|| {
            let outcome = poll_ready(pin!(concrete.sign(
                SignatureSignParams {
                    plan_params: sign_plan.clone(),
                },
                SignatureSignPayload {
                    idempotency_key: stage_key,
                    input: SignatureSignInput {
                        signing_material: SigningMaterialSlot::Persistent(
                            expanded_persistent.clone(),
                        ),
                        message: message.clone(),
                    },
                },
            )))
            .expect("expanded persistent sign must succeed");
            black_box(outcome)
        });
    });

    group.bench_function("sign_expanded_single_use", |b| {
        b.iter_batched(
            || {
                SingleUseSigningMaterial::try_new(expanded_fixture.signing_key_params.clone())
                    .expect("single-use expanded")
            },
            |single_use| {
                let outcome = poll_ready(pin!(concrete.sign(
                    SignatureSignParams {
                        plan_params: sign_plan.clone(),
                    },
                    SignatureSignPayload {
                        idempotency_key: stage_key,
                        input: SignatureSignInput {
                            signing_material: SigningMaterialSlot::SingleUse(single_use),
                            message: message.clone(),
                        },
                    },
                )))
                .expect("expanded single-use sign must succeed");
                black_box(outcome)
            },
            BatchSize::SmallInput,
        );
    });

    group.bench_function("verify_ml_dsa_87", |b| {
        b.iter(|| {
            let outcome = poll_ready(pin!(concrete.verify(
                SignatureVerifyParams {
                    plan_params: verify_plan.clone(),
                },
                SignatureVerifyPayload {
                    idempotency_key: stage_key,
                    input: SignatureVerifyInput {
                        verifying_key: seed_fixture.verifying_key.clone(),
                        message: message.clone(),
                        signature: baseline_signature.clone(),
                    },
                },
            )))
            .expect("verify must succeed");
            black_box(outcome)
        });
    });

    group.finish();
}

criterion_group!(benches, bench_ml_dsa_87_concrete);
criterion_main!(benches);
