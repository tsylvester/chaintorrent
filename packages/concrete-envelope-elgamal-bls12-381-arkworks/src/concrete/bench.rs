//! Deterministic `criterion` microbenchmarks (`E93`) exercising `BLS12-381` `arkworks` recipient ElGamal and Schnorr PoP (`generate_keys`, `verify_pop`, `wrap`, and `unwrap` across `BonehBoyenBls12_381Asset` and `BonehBoyenBls12_381Entitlement`) over the public and `test-support` surface via `envelope_port::call::call_envelope`.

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
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use concrete_envelope_elgamal_bls12_381_arkworks::concrete::{
    ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides,
    build_elgamal_bls12_381_arkworks_concrete,
};
use concrete_envelope_elgamal_bls12_381_arkworks::declaration::{
    ElgamalBls12_381ArkworksDeclarationOverrides, build_elgamal_bls12_381_arkworks_declaration,
};
use concrete_hashing_ct_merkle::concrete::{
    CtMerkleHashingConcreteConstructorParamsOverrides, build_ct_merkle_hashing_concrete,
};
use criterion::{Criterion, criterion_group, criterion_main};
use entropy_port::call::{EntropyCallDepsOverrides, build_entropy_call_deps};
use entropy_port::declaration::EntropyIdentifier;
use entropy_port::port::IEntropyPort;
use entropy_port::port_substitute::{
    EntropyPortSubstituteConstructorParamsOverrides, EntropySubstituteInitialState,
    build_entropy_port_substitute,
};
use envelope_port::call::{
    EnvelopeCallDeps, EnvelopeCallInput, EnvelopeCallInvocation, EnvelopeCallOutput,
    EnvelopeCallParams, EnvelopeCallPayload, EnvelopeMemberMap, call_envelope,
};
use envelope_port::declaration::{
    EnvelopeIdentifier, EnvelopeStagePlanParams, MIN_KEY_GENERATION_SEED_BYTES,
    RecipientGenerateKeysPlanParams, RecipientUnwrapPlanParams, RecipientVerifyPopPlanParams,
    RecipientWrapPlanParams,
};
use envelope_port::port::{
    EnvelopeGenerateKeysInput, EnvelopeGenerateKeysOutput, EnvelopeUnwrapInput,
    EnvelopeVerifyPopInput, EnvelopeWrapInput, EnvelopeWrapOutput, RecipientGenerateKeysInput,
    RecipientUnwrapInput, RecipientVerifyPopInput, RecipientWrapInput,
};
use hashing_port::call::{HashingCallDeps, HashingCallMember};
use hashing_port::declaration::HashingIdentifier;
use pairing_capability::bls12_381_arkworks::{
    Bls12_381ArkworksCapability, Bls12_381ArkworksConstructorParams,
};
use pairing_capability::pairing_trait::{
    DecodeScalarParams, DecodeScalarPayload, EncodePointParams, GroupConstantParams,
    GroupConstantPayload, GroupInspectPayload, GroupScalarMulParams, GroupScalarMulPayload,
    IPairingCapability, ScalarZeroPolicy, SourceGroupEncodingFormat,
};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES,
    BonehBoyenBls12_381CredentialMaterialView, CredentialForm, CredentialProduct,
    CredentialProductConstructorParamsOverrides, CredentialProductFormDescriptor, CredentialView,
    PAIRING_SCALAR_BYTES, build_credential_product,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdConstructorParamsOverrides, ParameterSetDigest,
    ParameterSetDigestConstructorParamsOverrides, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, build_compatibility_suite_id, build_parameter_set_digest,
    build_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    ElGamalWrapCoinsView, WrapCoinsFormDescriptor, WrapCoinsProduct,
    WrapCoinsProductConstructorParamsOverrides, WrapCoinsView, build_wrap_coins_product,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
    build_handshake_key_commitment,
};

fn poll_ready<T>(mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>) -> T {
    let mut cx = Context::from_waker(Waker::noop());
    let mut ready_value = None;
    for _ in 0..256_u32 {
        if let Poll::Ready(value) = future.as_mut().poll(&mut cx) {
            ready_value = Some(value);
            break;
        }
    }
    ready_value.expect("benchmark future remained pending past poll bound")
}

#[derive(Clone, Copy)]
enum BenchBls12_381Scope {
    Asset,
    Entitlement,
}

impl BenchBls12_381Scope {
    const fn label(self) -> &'static str {
        match self {
            Self::Asset => "asset",
            Self::Entitlement => "entitlement",
        }
    }

    const fn credential_form(self) -> CredentialForm {
        match self {
            Self::Asset => CredentialForm::BonehBoyenBls12_381Asset,
            Self::Entitlement => CredentialForm::BonehBoyenBls12_381Entitlement,
        }
    }
}

fn build_envelope_deps(seed: u64) -> EnvelopeCallDeps {
    let declaration = build_elgamal_bls12_381_arkworks_declaration(
        ElgamalBls12_381ArkworksDeclarationOverrides::default(),
    );
    let entropy_sub = Arc::new(build_entropy_port_substitute(
        EntropyPortSubstituteConstructorParamsOverrides {
            handle_scope: Some(declaration.inner_selections().entropy().handle_scope()),
            initial_state: Some(EntropySubstituteInitialState::SeededHealthy { seed }),
            ..EntropyPortSubstituteConstructorParamsOverrides::default()
        },
    ));
    let mut entropy_members: BTreeMap<EntropyIdentifier, Arc<dyn IEntropyPort>> = BTreeMap::new();
    entropy_members.insert(EntropyIdentifier::Os, entropy_sub);
    let entropy_deps =
        build_entropy_call_deps(entropy_members, EntropyCallDepsOverrides::default());

    let ct_concrete = build_ct_merkle_hashing_concrete(
        CtMerkleHashingConcreteConstructorParamsOverrides::default(),
    );
    let hashing_deps = HashingCallDeps {
        members: BTreeMap::from([(
            HashingIdentifier::CtMerkle,
            HashingCallMember {
                declaration: ct_concrete.member_declaration().clone(),
                port: Arc::new(ct_concrete),
            },
        )]),
    };
    let concrete = Arc::new(build_elgamal_bls12_381_arkworks_concrete(
        entropy_deps,
        hashing_deps,
        ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides {
            declaration: Some(declaration),
        },
    ));
    let mut members: EnvelopeMemberMap = BTreeMap::new();
    members.insert(EnvelopeIdentifier::ElgamalBls12_381Arkworks, concrete);
    EnvelopeCallDeps { members }
}

fn build_bench_credential(
    scope: BenchBls12_381Scope,
    digest: ParameterSetDigest,
    a_exp: u8,
    b_exp: u8,
) -> CredentialProduct {
    let credential_form = scope.credential_form();
    let pairing = Bls12_381ArkworksCapability::try_new(Bls12_381ArkworksConstructorParams)
        .expect("BLS12-381 capability initializes");
    let mut a_bytes = [0_u8; PAIRING_SCALAR_BYTES];
    a_bytes[PAIRING_SCALAR_BYTES.saturating_sub(1)] = a_exp;
    let mut b_bytes = [0_u8; PAIRING_SCALAR_BYTES];
    b_bytes[PAIRING_SCALAR_BYTES.saturating_sub(1)] = b_exp;
    let s_a = pairing
        .decode_scalar(
            DecodeScalarParams {
                zero_policy: ScalarZeroPolicy::Reject,
            },
            DecodeScalarPayload { bytes: &a_bytes },
        )
        .expect("valid scalar a");
    let s_b = pairing
        .decode_scalar(
            DecodeScalarParams {
                zero_policy: ScalarZeroPolicy::Reject,
            },
            DecodeScalarPayload { bytes: &b_bytes },
        )
        .expect("valid scalar b");
    let g1 = pairing.g1_generator(GroupConstantParams, GroupConstantPayload);
    let g2 = pairing.g2_generator(GroupConstantParams, GroupConstantPayload);
    let pt_a = pairing.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g1,
            scalar: &s_a,
        },
    );
    let pt_b = pairing.g2_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g2,
            scalar: &s_b,
        },
    );
    let point_a_g1 = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: BLS12_381_EIP2537_G1_BYTES,
        }),
        secret_bytes: Some(
            pairing
                .encode_g1(
                    EncodePointParams {
                        format: SourceGroupEncodingFormat::EvmPrecompile,
                    },
                    GroupInspectPayload { element: &pt_a },
                )
                .bytes,
        ),
    });
    let point_b_g2 = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: BLS12_381_EIP2537_G2_BYTES,
        }),
        secret_bytes: Some(
            pairing
                .encode_g2(
                    EncodePointParams {
                        format: SourceGroupEncodingFormat::EvmPrecompile,
                    },
                    GroupInspectPayload { element: &pt_b },
                )
                .bytes,
        ),
    });
    let inner = BonehBoyenBls12_381CredentialMaterialView {
        parameter_set_digest: digest,
        point_a_g1,
        point_b_g2,
    };
    let form_descriptor = CredentialProductFormDescriptor::from_credential_form(credential_form);
    let view = match scope {
        BenchBls12_381Scope::Asset => CredentialView::BonehBoyenBls12_381Asset(inner),
        BenchBls12_381Scope::Entitlement => CredentialView::BonehBoyenBls12_381Entitlement(inner),
    };
    build_credential_product(CredentialProductConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: Some(view),
    })
}

fn build_bench_wrap_coins(
    scope: BenchBls12_381Scope,
    digest: ParameterSetDigest,
) -> WrapCoinsProduct {
    let credential_form = scope.credential_form();
    let mut rho = [0_u8; PAIRING_SCALAR_BYTES];
    rho[PAIRING_SCALAR_BYTES.saturating_sub(1)] = 17;
    let mut sigma = [0_u8; PAIRING_SCALAR_BYTES];
    sigma[PAIRING_SCALAR_BYTES.saturating_sub(1)] = 29;
    let inner = ElGamalWrapCoinsView {
        credential_form,
        parameter_set_digest: digest,
        coin_rho: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::ProtocolWitness {
                declared_byte_length: PAIRING_SCALAR_BYTES,
            }),
            secret_bytes: Some(rho.to_vec()),
        }),
        coin_sigma: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::ProtocolWitness {
                declared_byte_length: PAIRING_SCALAR_BYTES,
            }),
            secret_bytes: Some(sigma.to_vec()),
        }),
    };
    let (form_descriptor, view) = match scope {
        BenchBls12_381Scope::Asset => (
            WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal,
            WrapCoinsView::BonehBoyenBls12_381AssetElGamal(inner),
        ),
        BenchBls12_381Scope::Entitlement => (
            WrapCoinsFormDescriptor::BonehBoyenBls12_381EntitlementElGamal,
            WrapCoinsView::BonehBoyenBls12_381EntitlementElGamal(inner),
        ),
    };
    build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: Some(view),
    })
}

fn bench_elgamal_bls12_381_operations(c: &mut Criterion) {
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let suite =
        build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides::default());
    let principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        ..PrincipalIdConstructorParamsOverrides::default()
    });
    let signer = build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
        form_descriptor: Some(HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake),
        ..HandshakeKeyCommitmentConstructorParamsOverrides::default()
    });
    let digest =
        build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default());
    let seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: MIN_KEY_GENERATION_SEED_BYTES,
        }),
        secret_bytes: Some(vec![0x5A_u8; MIN_KEY_GENERATION_SEED_BYTES]),
    });

    let keygen_plan =
        EnvelopeStagePlanParams::RecipientGenerateKeys(RecipientGenerateKeysPlanParams {
            chain_forms: SuiteChainFormsIdentifier::Evm,
            signer_commitment_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
        });
    let setup_deps = build_envelope_deps(9001);
    let keypair = match poll_ready(call_envelope(
        &setup_deps,
        EnvelopeCallParams {
            identifier: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
            plan_params: keygen_plan,
        },
        EnvelopeCallPayload {
            idempotency_key: key,
            invocation: EnvelopeCallInvocation::Fresh(Box::new(EnvelopeCallInput::GenerateKeys(
                EnvelopeGenerateKeysInput::RecipientDelivery(RecipientGenerateKeysInput {
                    key_generation_seed: seed.clone(),
                    compatibility_suite: suite.clone(),
                    recipient_principal: principal.clone(),
                    signer_key_commitment: signer.clone(),
                }),
            ))),
        },
    ))
    .expect("benchmark keypair setup succeeds")
    {
        EnvelopeCallOutput::GenerateKeys(EnvelopeGenerateKeysOutput::RecipientDelivery(kp)) => {
            Some(kp)
        }
        EnvelopeCallOutput::GenerateKeys(EnvelopeGenerateKeysOutput::PairwiseDevicePairing(_))
        | EnvelopeCallOutput::VerifyPop(_)
        | EnvelopeCallOutput::Wrap(_)
        | EnvelopeCallOutput::Unwrap(_) => None,
    }
    .expect("expected RecipientDelivery keypair");

    c.bench_function("elgamal_bls12_381/generate_keys", |b| {
        b.iter_batched(
            || build_envelope_deps(9002),
            |deps| {
                let out = poll_ready(call_envelope(
                    &deps,
                    EnvelopeCallParams {
                        identifier: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
                        plan_params: keygen_plan,
                    },
                    EnvelopeCallPayload {
                        idempotency_key: key,
                        invocation: EnvelopeCallInvocation::Fresh(Box::new(
                            EnvelopeCallInput::GenerateKeys(
                                EnvelopeGenerateKeysInput::RecipientDelivery(
                                    RecipientGenerateKeysInput {
                                        key_generation_seed: seed.clone(),
                                        compatibility_suite: suite.clone(),
                                        recipient_principal: principal.clone(),
                                        signer_key_commitment: signer.clone(),
                                    },
                                ),
                            ),
                        )),
                    },
                ))
                .expect("bench generate_keys succeeds");
                black_box(out);
            },
            criterion::BatchSize::SmallInput,
        );
    });

    let verify_plan = EnvelopeStagePlanParams::RecipientVerifyPop(RecipientVerifyPopPlanParams {
        chain_forms: SuiteChainFormsIdentifier::Evm,
        signer_commitment_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
    });
    c.bench_function("elgamal_bls12_381/verify_pop", |b| {
        b.iter(|| {
            let out = poll_ready(call_envelope(
                &setup_deps,
                EnvelopeCallParams {
                    identifier: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
                    plan_params: verify_plan,
                },
                EnvelopeCallPayload {
                    idempotency_key: key,
                    invocation: EnvelopeCallInvocation::Fresh(Box::new(
                        EnvelopeCallInput::VerifyPop(EnvelopeVerifyPopInput::RecipientDelivery(
                            RecipientVerifyPopInput {
                                recipient_public_key: keypair.generated_public_key.clone(),
                                pop_statement: keypair.registration_pop.clone(),
                                compatibility_suite: suite.clone(),
                                recipient_principal: principal.clone(),
                                signer_key_commitment: signer.clone(),
                            },
                        )),
                    )),
                },
            ))
            .expect("bench verify_pop succeeds");
            black_box(out);
        });
    });

    for scope in [BenchBls12_381Scope::Asset, BenchBls12_381Scope::Entitlement] {
        let label = scope.label();
        let cred_form = scope.credential_form();
        let cred = build_bench_credential(scope, digest.clone(), 5, 7);
        let wrap_plan = EnvelopeStagePlanParams::RecipientWrap(RecipientWrapPlanParams {
            credential_form: cred_form,
            commit_mode: SingleUseCommitMode::OutputEmission,
        });
        c.bench_function(&format!("elgamal_bls12_381/wrap_{label}"), |b| {
            b.iter_batched(
                || build_bench_wrap_coins(scope, digest.clone()),
                |wrap_coins| {
                    let out = poll_ready(call_envelope(
                        &setup_deps,
                        EnvelopeCallParams {
                            identifier: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
                            plan_params: wrap_plan,
                        },
                        EnvelopeCallPayload {
                            idempotency_key: key,
                            invocation: EnvelopeCallInvocation::Fresh(Box::new(
                                EnvelopeCallInput::Wrap(Box::new(
                                    EnvelopeWrapInput::RecipientDelivery(RecipientWrapInput {
                                        recipient_public_key: keypair.generated_public_key.clone(),
                                        parameter_set_digest: digest.clone(),
                                        credential_payload: cred.clone(),
                                        wrap_coins,
                                    }),
                                )),
                            )),
                        },
                    ))
                    .expect("bench wrap succeeds");
                    black_box(out);
                },
                criterion::BatchSize::SmallInput,
            );
        });

        let wrap_out = match poll_ready(call_envelope(
            &setup_deps,
            EnvelopeCallParams {
                identifier: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
                plan_params: wrap_plan,
            },
            EnvelopeCallPayload {
                idempotency_key: key,
                invocation: EnvelopeCallInvocation::Fresh(Box::new(EnvelopeCallInput::Wrap(
                    Box::new(EnvelopeWrapInput::RecipientDelivery(RecipientWrapInput {
                        recipient_public_key: keypair.generated_public_key.clone(),
                        parameter_set_digest: digest.clone(),
                        credential_payload: cred,
                        wrap_coins: build_bench_wrap_coins(scope, digest.clone()),
                    })),
                ))),
            },
        ))
        .expect("bench unwrap fixture setup succeeds")
        {
            EnvelopeCallOutput::Wrap(EnvelopeWrapOutput::RecipientDelivery(out)) => Some(out),
            EnvelopeCallOutput::Wrap(EnvelopeWrapOutput::PairwiseDevicePairing(_))
            | EnvelopeCallOutput::GenerateKeys(_)
            | EnvelopeCallOutput::VerifyPop(_)
            | EnvelopeCallOutput::Unwrap(_) => None,
        }
        .expect("expected RecipientDelivery wrap output");
        let unwrap_plan = EnvelopeStagePlanParams::RecipientUnwrap(RecipientUnwrapPlanParams {
            credential_form: cred_form,
        });
        c.bench_function(&format!("elgamal_bls12_381/unwrap_{label}"), |b| {
            b.iter(|| {
                let out = poll_ready(call_envelope(
                    &setup_deps,
                    EnvelopeCallParams {
                        identifier: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
                        plan_params: unwrap_plan,
                    },
                    EnvelopeCallPayload {
                        idempotency_key: key,
                        invocation: EnvelopeCallInvocation::Fresh(Box::new(
                            EnvelopeCallInput::Unwrap(EnvelopeUnwrapInput::RecipientDelivery(
                                RecipientUnwrapInput {
                                    recipient_secret_key: keypair.generated_secret_key.clone(),
                                    recipient_public_key: keypair.generated_public_key.clone(),
                                    parameter_set_digest: digest.clone(),
                                    wrapped_envelope: wrap_out.wrapped_envelope.clone(),
                                },
                            )),
                        )),
                    },
                ))
                .expect("bench unwrap succeeds");
                black_box(out);
            });
        });
    }
}

criterion_group!(benches, bench_elgamal_bls12_381_operations);
criterion_main!(benches);
