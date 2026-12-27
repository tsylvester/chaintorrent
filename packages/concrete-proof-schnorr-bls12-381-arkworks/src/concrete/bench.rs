//! External deterministic `criterion` microbenchmarks (`E93`) exercising `BLS12-381` `arkworks` `E_o`-chained `G2DirectMsm` Schnorr `prove_mint`, `prove_transfer`, and `verify` through `proof_port::call::call_delivery_proof` over the package's public and `test-support` surface.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::future::Future;
use std::hint::black_box;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use chain_forms_port::call::{ChainFormsCallDepsOverrides, build_chain_forms_call_deps};
use chain_forms_port::declaration::ChainFormsIdentifier;
use chain_forms_port::port::IChainFormsPort;
use concrete_chain_forms_evm::concrete::{
    EvmChainFormsConcreteConstructorParamsOverrides, build_evm_chain_forms_concrete,
};
use concrete_envelope_elgamal_bls12_381_arkworks::concrete::{
    ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides,
    build_elgamal_bls12_381_arkworks_concrete,
};
use concrete_hashing_ct_merkle::concrete::{
    CtMerkleHashingConcreteConstructorParamsOverrides, build_ct_merkle_hashing_concrete,
};
use concrete_proof_schnorr_bls12_381_arkworks::concrete::{
    SchnorrBls12_381ArkworksConcrete, SchnorrBls12_381ArkworksConcreteDeps,
    SchnorrBls12_381ArkworksConcreteParams, SchnorrBls12_381ArkworksValidSampleSource,
};
use concrete_proof_schnorr_bls12_381_arkworks::declaration::{
    SchnorrBls12_381ArkworksDeclarationOverrides, build_schnorr_bls12_381_arkworks_declaration,
};
use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use entropy_port::call::{EntropyCallDepsOverrides, build_entropy_call_deps};
use entropy_port::declaration::EntropyIdentifier;
use entropy_port::port::IEntropyPort;
use entropy_port::port_substitute::{
    EntropyPortSubstituteConstructorParamsOverrides, EntropySubstituteInitialState,
    build_entropy_port_substitute,
};
use envelope_port::call::{EnvelopeCallDeps, EnvelopeMemberMap};
use envelope_port::declaration::EnvelopeIdentifier;
use hashing_port::call::{HashingCallDeps, HashingCallMember};
use hashing_port::declaration::HashingIdentifier;
use kem_port::call::{KemCallDepsOverrides, build_kem_call_deps};
use proof_port::call::{
    BuildValidEnvelopeParams, BuildValidEnvelopePayload, DeliveryProofCallDeps,
    DeliveryProofCallParams, DeliveryProofCallPayload, DeliveryProofRegisteredMember,
    IDeliveryProofValidSampleSource, call_delivery_proof,
};
use proof_port::declaration::{
    DeliveryProofIdentifier, DeliveryProofOperationKind, DeliveryProofStagePlanParams,
};
use proof_port::port::DeliveryProofExecutionContext;
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::CredentialForm;
use protocol_products::delivery_statements::{DeliveryPurpose, VerifierForm};

fn poll_ready<T>(mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>) -> T {
    let mut cx = Context::from_waker(Waker::noop());
    let mut ready_value = None;
    for _ in 0..256_u32 {
        if let Poll::Ready(value) = future.as_mut().poll(&mut cx) {
            ready_value = Some(value);
            break;
        }
    }
    ready_value.expect("benchmark future remained pending past 256 polls")
}

fn build_bench_call_deps(seed: u64) -> DeliveryProofCallDeps {
    let decl = build_schnorr_bls12_381_arkworks_declaration(
        SchnorrBls12_381ArkworksDeclarationOverrides::default(),
    );
    let entropy_sub: Arc<dyn IEntropyPort> = Arc::new(build_entropy_port_substitute(
        EntropyPortSubstituteConstructorParamsOverrides {
            handle_scope: Some(decl.inner_selections().entropy_handle_scope()),
            initial_state: Some(EntropySubstituteInitialState::SeededHealthy { seed }),
            ..EntropyPortSubstituteConstructorParamsOverrides::default()
        },
    ));
    let mut entropy_members: BTreeMap<EntropyIdentifier, Arc<dyn IEntropyPort>> = BTreeMap::new();
    entropy_members.insert(EntropyIdentifier::Os, entropy_sub);
    let entropy_call_deps =
        build_entropy_call_deps(entropy_members, EntropyCallDepsOverrides::default());

    let ct_merkle = build_ct_merkle_hashing_concrete(
        CtMerkleHashingConcreteConstructorParamsOverrides::default(),
    );
    let hashing_call_deps = HashingCallDeps {
        members: BTreeMap::from([(
            HashingIdentifier::CtMerkle,
            HashingCallMember {
                declaration: ct_merkle.member_declaration().clone(),
                port: Arc::new(ct_merkle),
            },
        )]),
    };

    let evm_chain_forms =
        build_evm_chain_forms_concrete(EvmChainFormsConcreteConstructorParamsOverrides::default());
    let mut chain_members: BTreeMap<ChainFormsIdentifier, Arc<dyn IChainFormsPort>> =
        BTreeMap::new();
    chain_members.insert(ChainFormsIdentifier::Evm, Arc::new(evm_chain_forms));
    let chain_forms_call_deps =
        build_chain_forms_call_deps(chain_members, ChainFormsCallDepsOverrides::default());

    let kem_call_deps = build_kem_call_deps(KemCallDepsOverrides::default());

    let elgamal = build_elgamal_bls12_381_arkworks_concrete(
        entropy_call_deps.clone(),
        hashing_call_deps.clone(),
        ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides::default(),
    );
    let mut envelope_members: EnvelopeMemberMap = BTreeMap::new();
    envelope_members.insert(
        EnvelopeIdentifier::ElgamalBls12_381Arkworks,
        Arc::new(elgamal),
    );
    let envelope_call_deps = EnvelopeCallDeps {
        members: envelope_members,
    };

    let member_declaration = decl.member_declaration().clone();
    let concrete = SchnorrBls12_381ArkworksConcrete::try_new(
        SchnorrBls12_381ArkworksConcreteDeps {
            entropy_call_deps,
            hashing_call_deps,
            chain_forms_call_deps,
            kem_call_deps,
            envelope_call_deps,
        },
        SchnorrBls12_381ArkworksConcreteParams { declaration: decl },
    )
    .expect("benchmark concrete constructs cleanly");

    DeliveryProofCallDeps {
        members: BTreeMap::from([(
            DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
            DeliveryProofRegisteredMember {
                declaration: member_declaration,
                port: concrete.into_port_box(),
            },
        )]),
    }
}

fn bench_schnorr_bls12_381_delivery_proof(c: &mut Criterion) {
    let call_deps = build_bench_call_deps(9301);
    let exec_ctx = DeliveryProofExecutionContext {
        idempotency_key: build_stage_idempotency_key(
            StageIdempotencyKeyConstructorParamsOverrides::default(),
        ),
        input_fingerprint: None,
    };

    let mint_plan = DeliveryProofStagePlanParams {
        operation: DeliveryProofOperationKind::ProveMint,
        purpose: DeliveryPurpose::Mint,
        verifier_form: VerifierForm::SchnorrG2Direct,
        credential_form: CredentialForm::BonehBoyenBls12_381Asset,
        chain_forms: SuiteChainFormsIdentifier::Evm,
    };
    c.bench_function("schnorr_bls12_381/prove_mint_asset", |b| {
        b.iter_batched(
            || {
                SchnorrBls12_381ArkworksValidSampleSource.build_valid_envelope(
                    BuildValidEnvelopeParams {
                        identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
                        plan_params: mint_plan,
                    },
                    BuildValidEnvelopePayload { sample_seed: 1 },
                )
            },
            |envelope| {
                let out = poll_ready(call_delivery_proof(
                    &call_deps,
                    DeliveryProofCallParams {
                        identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
                        plan_params: mint_plan,
                    },
                    DeliveryProofCallPayload {
                        context: exec_ctx,
                        envelope,
                    },
                ))
                .expect("bench prove_mint succeeds");
                black_box(out);
            },
            BatchSize::SmallInput,
        );
    });

    let transfer_plan = DeliveryProofStagePlanParams {
        operation: DeliveryProofOperationKind::ProveTransfer,
        purpose: DeliveryPurpose::Resale,
        verifier_form: VerifierForm::SchnorrG2Direct,
        credential_form: CredentialForm::BonehBoyenBls12_381Asset,
        chain_forms: SuiteChainFormsIdentifier::Evm,
    };
    c.bench_function("schnorr_bls12_381/prove_transfer_resale_asset", |b| {
        b.iter_batched(
            || {
                SchnorrBls12_381ArkworksValidSampleSource.build_valid_envelope(
                    BuildValidEnvelopeParams {
                        identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
                        plan_params: transfer_plan,
                    },
                    BuildValidEnvelopePayload { sample_seed: 2 },
                )
            },
            |envelope| {
                let out = poll_ready(call_delivery_proof(
                    &call_deps,
                    DeliveryProofCallParams {
                        identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
                        plan_params: transfer_plan,
                    },
                    DeliveryProofCallPayload {
                        context: exec_ctx,
                        envelope,
                    },
                ))
                .expect("bench prove_transfer succeeds");
                black_box(out);
            },
            BatchSize::SmallInput,
        );
    });

    let verify_mint_plan = DeliveryProofStagePlanParams {
        operation: DeliveryProofOperationKind::Verify,
        ..mint_plan
    };
    c.bench_function("schnorr_bls12_381/verify_mint_asset", |b| {
        b.iter_batched(
            || {
                SchnorrBls12_381ArkworksValidSampleSource.build_valid_envelope(
                    BuildValidEnvelopeParams {
                        identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
                        plan_params: verify_mint_plan,
                    },
                    BuildValidEnvelopePayload { sample_seed: 3 },
                )
            },
            |envelope| {
                let out = poll_ready(call_delivery_proof(
                    &call_deps,
                    DeliveryProofCallParams {
                        identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
                        plan_params: verify_mint_plan,
                    },
                    DeliveryProofCallPayload {
                        context: exec_ctx,
                        envelope,
                    },
                ))
                .expect("bench verify mint succeeds");
                black_box(out);
            },
            BatchSize::SmallInput,
        );
    });

    let verify_transfer_plan = DeliveryProofStagePlanParams {
        operation: DeliveryProofOperationKind::Verify,
        ..transfer_plan
    };
    c.bench_function("schnorr_bls12_381/verify_transfer_resale_asset", |b| {
        b.iter_batched(
            || {
                SchnorrBls12_381ArkworksValidSampleSource.build_valid_envelope(
                    BuildValidEnvelopeParams {
                        identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
                        plan_params: verify_transfer_plan,
                    },
                    BuildValidEnvelopePayload { sample_seed: 4 },
                )
            },
            |envelope| {
                let out = poll_ready(call_delivery_proof(
                    &call_deps,
                    DeliveryProofCallParams {
                        identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
                        plan_params: verify_transfer_plan,
                    },
                    DeliveryProofCallPayload {
                        context: exec_ctx,
                        envelope,
                    },
                ))
                .expect("bench verify transfer succeeds");
                black_box(out);
            },
            BatchSize::SmallInput,
        );
    });
}

criterion_group!(benches, bench_schnorr_bls12_381_delivery_proof);
criterion_main!(benches);
