//! External deterministic `criterion` microbenchmarks for Category 5 `[MP12]` `Module-LWE` `C12-MP` `setup`, `issue`, multi-hop 1D coset `reissue` (`R09`), `O(1)` `encapsulate` (`R01`), and `0`-byte `FO` `decapsulate` (`E93`, `E94`) over the public and `test-support` surface.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::future::Future;
use std::hint::black_box;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use concrete_hashing_ct_merkle::concrete::{
    CtMerkleHashingConcreteConstructorParamsOverrides, build_ct_merkle_hashing_concrete,
};
use concrete_kdf_kmac256::concrete::{Kmac256KdfConstructorParamsOverrides, build_kmac256_kdf};
use concrete_kem_c12_mp_cat5::concrete::{
    C12_MP_CAT5_CANONICAL_PROFILE, C12MpCat5KemConstructorParamsOverrides, build_c12_mp_cat5_kem,
};
use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use hashing_port::call::{HashingCallDeps, HashingCallMember};
use hashing_port::declaration::HashingIdentifier;
use kdf_port::call::KdfCallDeps;
use kdf_port::declaration::KdfIdentifier;
use kem_port::declaration::{KemOperation, KemStagePlanParams};
use kem_port::port::{
    IKemPort, KemAssetIdentityBinding, KemDecapsulateInput, KemDecapsulateParams,
    KemDecapsulatePayload, KemEncapsulateCoinSource, KemEncapsulateInput, KemEncapsulateParams,
    KemEncapsulatePayload, KemIdentityBinding, KemIssueInput, KemIssueParams, KemIssuePayload,
    KemPublisherSetupSeed, KemReissueInput, KemReissueParams, KemReissuePayload, KemSetupInput,
    KemSetupParams, KemSetupPayload, KemSetupSeedSource,
};
use protocol_products::credential_forms::IdentityScope;
use protocol_products::delivery_statements::DeliveryPurpose;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
    DeploymentIdFormDescriptor, DeploymentIdView,
};

fn poll_ready<F: Future>(future: std::pin::Pin<&mut F>) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    match future.poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => unreachable!("in-process C12MpCat5Kem benchmark future resolved Pending"),
    }
}

fn bench_c12_mp_cat5_concrete(c: &mut Criterion) {
    let ct_merkle = build_ct_merkle_hashing_concrete(
        CtMerkleHashingConcreteConstructorParamsOverrides::default(),
    );
    let hashing_decl = ct_merkle.declaration().member_declaration().clone();
    let mut hashing_members = BTreeMap::new();
    hashing_members.insert(
        HashingIdentifier::CtMerkle,
        HashingCallMember {
            declaration: hashing_decl.clone(),
            port: Arc::new(ct_merkle),
        },
    );
    let hashing_deps = HashingCallDeps {
        members: hashing_members,
    };

    let kmac = build_kmac256_kdf(Kmac256KdfConstructorParamsOverrides::default());
    let kdf_decl = kmac.member_declaration().clone();
    let mut kdf_members = BTreeMap::new();
    kdf_members.insert(KdfIdentifier::Kmac256, kmac.into_port_handle());
    let kdf_deps = KdfCallDeps {
        members: kdf_members,
    };

    let kem = build_c12_mp_cat5_kem(
        hashing_deps,
        kdf_deps,
        C12MpCat5KemConstructorParamsOverrides {
            parameter_profile: Some(C12_MP_CAT5_CANONICAL_PROFILE),
            hashing_declaration: Some(hashing_decl),
            kdf_declaration: Some(kdf_decl),
            ..C12MpCat5KemConstructorParamsOverrides::default()
        },
    );

    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
        form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
        view: DeploymentIdView {
            bytes: [0x2A_u8; BYTES64_IDENTIFIER_BYTES],
        },
    })
    .expect("valid benchmark DeploymentId");
    let binding = KemIdentityBinding::AssetDeployment(KemAssetIdentityBinding {
        deployment_id: deployment_id.clone(),
    });
    let pub_seed = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::PublisherDerivationSeed {
            declared_byte_length: 64,
        },
        secret_bytes: vec![0x5E_u8; 64],
    })
    .expect("valid benchmark publisher seed");

    let setup_plan = KemStagePlanParams {
        operation: KemOperation::Setup,
        identity_scope: IdentityScope::Asset,
        delivery_purpose: None,
    };
    let issue_plan = KemStagePlanParams {
        operation: KemOperation::Issue,
        identity_scope: IdentityScope::Asset,
        delivery_purpose: Some(DeliveryPurpose::Mint),
    };
    let reissue_plan = KemStagePlanParams {
        operation: KemOperation::Reissue,
        identity_scope: IdentityScope::Asset,
        delivery_purpose: Some(DeliveryPurpose::Resale),
    };
    let encaps_plan = KemStagePlanParams {
        operation: KemOperation::Encapsulate,
        identity_scope: IdentityScope::Asset,
        delivery_purpose: None,
    };
    let decaps_plan = KemStagePlanParams {
        operation: KemOperation::Decapsulate,
        identity_scope: IdentityScope::Asset,
        delivery_purpose: None,
    };

    let baseline_setup = poll_ready(pin!(kem.setup(
        KemSetupParams {
            plan_params: setup_plan,
        },
        KemSetupPayload {
            idempotency_key: stage_key,
            input: KemSetupInput {
                seed_source: KemSetupSeedSource::PublisherDerived(KemPublisherSetupSeed {
                    asset_derivation_seed: pub_seed.clone(),
                }),
            },
        },
    )))
    .expect("baseline setup must succeed");

    let baseline_issue = poll_ready(pin!(kem.issue(
        KemIssueParams {
            plan_params: issue_plan,
        },
        KemIssuePayload {
            idempotency_key: stage_key,
            input: KemIssueInput {
                parameter_set: baseline_setup.parameter_set.clone(),
                issuance_secret: baseline_setup.issuance_secret,
                identity_binding: binding.clone(),
            },
        },
    )))
    .expect("baseline issue must succeed");

    let baseline_encaps = poll_ready(pin!(kem.encapsulate(
        KemEncapsulateParams {
            plan_params: encaps_plan,
        },
        KemEncapsulatePayload {
            idempotency_key: stage_key,
            input: KemEncapsulateInput {
                parameter_set: baseline_setup.parameter_set.clone(),
                deployment_id: deployment_id.clone(),
                coin_source: KemEncapsulateCoinSource::FreshEntropy,
            },
        },
    )))
    .expect("baseline encapsulate must succeed");

    let mut group = c.benchmark_group("concrete_kem_c12_mp_cat5");
    group.sample_size(10);

    group.bench_function("setup_publisher_derived", |b| {
        b.iter(|| {
            let out = poll_ready(pin!(kem.setup(
                KemSetupParams {
                    plan_params: setup_plan,
                },
                KemSetupPayload {
                    idempotency_key: stage_key,
                    input: KemSetupInput {
                        seed_source: KemSetupSeedSource::PublisherDerived(KemPublisherSetupSeed {
                            asset_derivation_seed: pub_seed.clone(),
                        }),
                    },
                },
            )))
            .expect("bench setup must succeed");
            black_box(out)
        });
    });

    group.bench_function("issue_mint", |b| {
        b.iter_batched(
            || {
                poll_ready(pin!(kem.setup(
                    KemSetupParams {
                        plan_params: setup_plan,
                    },
                    KemSetupPayload {
                        idempotency_key: stage_key,
                        input: KemSetupInput {
                            seed_source: KemSetupSeedSource::PublisherDerived(
                                KemPublisherSetupSeed {
                                    asset_derivation_seed: pub_seed.clone(),
                                },
                            ),
                        },
                    },
                )))
                .expect("fresh issuance secret for bench issue")
                .issuance_secret
            },
            |issuance_secret| {
                let out = poll_ready(pin!(kem.issue(
                    KemIssueParams {
                        plan_params: issue_plan,
                    },
                    KemIssuePayload {
                        idempotency_key: stage_key,
                        input: KemIssueInput {
                            parameter_set: baseline_setup.parameter_set.clone(),
                            issuance_secret,
                            identity_binding: binding.clone(),
                        },
                    },
                )))
                .expect("bench issue must succeed");
                black_box(out)
            },
            BatchSize::SmallInput,
        );
    });

    group.bench_function("reissue_resale", |b| {
        b.iter_batched(
            || {
                baseline_issue
                    .issued_credential
                    .clone()
                    .into_single_use()
                    .expect("single-use credential for bench reissue")
            },
            |source_credential| {
                let out = poll_ready(pin!(kem.reissue(
                    KemReissueParams {
                        plan_params: reissue_plan,
                    },
                    KemReissuePayload {
                        idempotency_key: stage_key,
                        input: KemReissueInput {
                            parameter_set: baseline_setup.parameter_set.clone(),
                            source_credential,
                            identity_binding: binding.clone(),
                        },
                    },
                )))
                .expect("bench reissue must succeed");
                black_box(out)
            },
            BatchSize::SmallInput,
        );
    });

    group.bench_function("encapsulate_o1", |b| {
        b.iter(|| {
            let out = poll_ready(pin!(kem.encapsulate(
                KemEncapsulateParams {
                    plan_params: encaps_plan,
                },
                KemEncapsulatePayload {
                    idempotency_key: stage_key,
                    input: KemEncapsulateInput {
                        parameter_set: baseline_setup.parameter_set.clone(),
                        deployment_id: deployment_id.clone(),
                        coin_source: KemEncapsulateCoinSource::FreshEntropy,
                    },
                },
            )))
            .expect("bench encapsulate must succeed");
            black_box(out)
        });
    });

    group.bench_function("decapsulate_fo_zero_byte", |b| {
        b.iter(|| {
            let out = poll_ready(pin!(kem.decapsulate(
                KemDecapsulateParams {
                    plan_params: decaps_plan,
                },
                KemDecapsulatePayload {
                    idempotency_key: stage_key,
                    input: KemDecapsulateInput {
                        parameter_set: baseline_setup.parameter_set.clone(),
                        credential: baseline_issue.issued_credential.clone(),
                        capsule: baseline_encaps.capsule.clone(),
                        identity_binding: binding.clone(),
                    },
                },
            )))
            .expect("bench decapsulate must succeed");
            black_box(out)
        });
    });

    group.finish();
}

criterion_group!(benches, bench_c12_mp_cat5_concrete);
criterion_main!(benches);
