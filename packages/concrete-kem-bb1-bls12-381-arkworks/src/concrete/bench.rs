//! External `criterion` microbenchmark (`E93`) for `concrete-kem-bb1-bls12-381-arkworks` benchmarking `setup`, `issue`, `reissue`, `encapsulate`, and `decapsulate` strictly through the public and `test-support` surface.

#![allow(clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::future::Future;
use std::hint::black_box;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use concrete_hashing_ct_merkle::concrete::{
    CtMerkleHashingConcreteConstructorParamsOverrides, build_ct_merkle_hashing_concrete,
};
use concrete_kdf_kmac256::concrete::{Kmac256KdfConstructorParamsOverrides, build_kmac256_kdf};
use concrete_kem_bb1_bls12_381_arkworks::concrete::{
    Bb1Bls12_381ArkworksConcrete, Bb1Bls12_381ArkworksConcreteConstructorParamsOverrides,
    Bb1Bls12_381ArkworksConcreteDepsOverrides, build_bb1_bls12_381_arkworks_concrete,
    build_bb1_bls12_381_arkworks_concrete_deps,
};
use concrete_kem_bb1_bls12_381_arkworks::declaration::build_bb1_bls12_381_arkworks_declaration;
use criterion::{Criterion, criterion_group, criterion_main};
use entropy_port::call::{EntropyCallDeps, EntropyMemberMap};
use entropy_port::declaration::{
    EntropyDeclarationConstructorParamsOverrides, EntropyIdentifier, build_entropy_declaration,
};
use entropy_port::port_substitute::{
    EntropyPortSubstitute, EntropyPortSubstituteConstructorParams, EntropySubstituteInitialState,
};
use hashing_port::call::{HashingCallDeps, HashingCallMember};
use hashing_port::declaration::HashingIdentifier;
use kdf_port::call::{KdfCallDeps, KdfMemberMap};
use kdf_port::declaration::KdfIdentifier;
use kem_port::declaration::{KemOperation, KemStagePlanParams};
use kem_port::port::{
    IKemPort, KemAssetIdentityBinding, KemDecapsulateInput, KemDecapsulateParams,
    KemDecapsulatePayload, KemEncapsulateCoinSource, KemEncapsulateInput, KemEncapsulateParams,
    KemEncapsulatePayload, KemIdentityBinding, KemIssueInput, KemIssueParams, KemIssuePayload,
    KemReissueInput, KemReissueParams, KemReissuePayload, KemSetupInput, KemSetupParams,
    KemSetupPayload, KemSetupSeedSource,
};
use protocol_products::credential_forms::{
    CredentialProductFormDescriptor, CredentialProductReceiptParams, IdentityScope,
    SingleUseCredentialProduct, SingleUseCredentialProductConstructorParams,
};
use protocol_products::delivery_statements::DeliveryPurpose;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
    DeploymentIdFormDescriptor, DeploymentIdView,
};

fn poll_ready<T>(mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>) -> T {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("BB1 BLS12-381 benchmark future must resolve immediately"),
    }
}

fn bench_stage_key(seed_byte: u8) -> StageIdempotencyKey {
    StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind: IdempotencyScopeKind::StageExecution,
        correlation_id: [seed_byte.max(1); CORRELATION_ID_BYTE_LENGTH],
        stage_identity_digest: [seed_byte.wrapping_add(0x21).max(1);
            STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        issued_at_unix_millis: 1_700_000_000_000,
    })
    .expect("valid StageIdempotencyKey")
}

fn build_bench_concrete(seed: u64) -> Bb1Bls12_381ArkworksConcrete {
    let raw_entropy_decl =
        build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides::default());
    let concrete_decl = build_bb1_bls12_381_arkworks_declaration();
    let narrowed_entropy = concrete_decl
        .narrow_entropy_declaration(&raw_entropy_decl)
        .expect("narrowed entropy declaration");
    let entropy_sub = Arc::new(
        EntropyPortSubstitute::try_new(EntropyPortSubstituteConstructorParams {
            declaration: narrowed_entropy,
            handle_scope: concrete_decl.entropy_handle_scope(),
            initial_state: EntropySubstituteInitialState::SeededHealthy { seed },
        })
        .expect("valid EntropyPortSubstitute"),
    );
    let mut entropy_members = EntropyMemberMap::new();
    entropy_members.insert(EntropyIdentifier::Os, entropy_sub);

    let hashing_concrete = build_ct_merkle_hashing_concrete(
        CtMerkleHashingConcreteConstructorParamsOverrides::default(),
    );
    let hashing_decl = hashing_concrete.declaration().member_declaration().clone();
    let mut hashing_members = BTreeMap::new();
    hashing_members.insert(
        HashingIdentifier::CtMerkle,
        HashingCallMember {
            declaration: hashing_decl,
            port: Arc::new(hashing_concrete),
        },
    );

    let kdf_concrete = build_kmac256_kdf(Kmac256KdfConstructorParamsOverrides::default());
    let mut kdf_members = KdfMemberMap::new();
    kdf_members.insert(KdfIdentifier::Kmac256, Arc::new(kdf_concrete));

    let deps = build_bb1_bls12_381_arkworks_concrete_deps(
        EntropyCallDeps {
            members: entropy_members,
        },
        HashingCallDeps {
            members: hashing_members,
        },
        KdfCallDeps {
            members: kdf_members,
        },
        Bb1Bls12_381ArkworksConcreteDepsOverrides::default(),
    );
    build_bb1_bls12_381_arkworks_concrete(
        deps,
        Bb1Bls12_381ArkworksConcreteConstructorParamsOverrides::default(),
    )
}

fn bench_bb1_bls12_381_arkworks_concrete(c: &mut Criterion) {
    let concrete = build_bench_concrete(0x0E93_B151_2381);
    let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
        form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
        view: DeploymentIdView {
            bytes: [0x42_u8; BYTES64_IDENTIFIER_BYTES],
        },
    })
    .expect("valid DeploymentId");
    let binding = KemIdentityBinding::AssetDeployment(KemAssetIdentityBinding {
        deployment_id: deployment_id.clone(),
    });
    let setup_out = poll_ready(concrete.setup(
        KemSetupParams {
            plan_params: KemStagePlanParams {
                operation: KemOperation::Setup,
                identity_scope: IdentityScope::Asset,
                delivery_purpose: None,
            },
        },
        KemSetupPayload {
            idempotency_key: bench_stage_key(1),
            input: KemSetupInput {
                seed_source: KemSetupSeedSource::FreshEntropy,
            },
        },
    ))
    .expect("setup fixture");
    let issued_out = poll_ready(concrete.issue(
        KemIssueParams {
            plan_params: KemStagePlanParams {
                operation: KemOperation::Issue,
                identity_scope: IdentityScope::Asset,
                delivery_purpose: Some(DeliveryPurpose::Mint),
            },
        },
        KemIssuePayload {
            idempotency_key: bench_stage_key(2),
            input: KemIssueInput {
                parameter_set: setup_out.parameter_set.clone(),
                issuance_secret: setup_out.issuance_secret,
                identity_binding: binding.clone(),
            },
        },
    ))
    .expect("issue fixture");
    let encap_out = poll_ready(concrete.encapsulate(
        KemEncapsulateParams {
            plan_params: KemStagePlanParams {
                operation: KemOperation::Encapsulate,
                identity_scope: IdentityScope::Asset,
                delivery_purpose: None,
            },
        },
        KemEncapsulatePayload {
            idempotency_key: bench_stage_key(3),
            input: KemEncapsulateInput {
                parameter_set: setup_out.parameter_set.clone(),
                deployment_id: deployment_id.clone(),
                coin_source: KemEncapsulateCoinSource::FreshEntropy,
            },
        },
    ))
    .expect("encapsulate fixture");

    let mut group = c.benchmark_group("concrete_kem_bb1_bls12_381_arkworks");

    group.bench_function("setup_fresh_asset", |b| {
        b.iter(|| {
            let local = build_bench_concrete(0xE931);
            let out = poll_ready(local.setup(
                KemSetupParams {
                    plan_params: KemStagePlanParams {
                        operation: KemOperation::Setup,
                        identity_scope: IdentityScope::Asset,
                        delivery_purpose: None,
                    },
                },
                KemSetupPayload {
                    idempotency_key: bench_stage_key(10),
                    input: KemSetupInput {
                        seed_source: KemSetupSeedSource::FreshEntropy,
                    },
                },
            ))
            .expect("setup");
            black_box(out)
        });
    });

    let mut retained_secret = Some(issued_out.retained_issuance_secret);
    group.bench_function("issue_mint_asset", |b| {
        b.iter(|| {
            let local = build_bench_concrete(0xE932);
            let secret = retained_secret.take().expect("retained secret");
            let out = poll_ready(local.issue(
                KemIssueParams {
                    plan_params: KemStagePlanParams {
                        operation: KemOperation::Issue,
                        identity_scope: IdentityScope::Asset,
                        delivery_purpose: Some(DeliveryPurpose::Mint),
                    },
                },
                KemIssuePayload {
                    idempotency_key: bench_stage_key(11),
                    input: KemIssueInput {
                        parameter_set: setup_out.parameter_set.clone(),
                        issuance_secret: secret,
                        identity_binding: binding.clone(),
                    },
                },
            ))
            .expect("issue");
            retained_secret = Some(out.retained_issuance_secret);
            black_box(out.issued_credential)
        });
    });

    let cred_view = issued_out
        .issued_credential
        .decode_receipt(CredentialProductReceiptParams {
            accepted_form: CredentialProductFormDescriptor::BonehBoyenBls12_381Asset,
        })
        .expect("decode credential");
    group.bench_function("reissue_resale_asset", |b| {
        b.iter(|| {
            let local = build_bench_concrete(0xE933);
            let su_cred =
                SingleUseCredentialProduct::try_new(SingleUseCredentialProductConstructorParams {
                    form_descriptor: CredentialProductFormDescriptor::BonehBoyenBls12_381Asset,
                    view: cred_view.clone(),
                })
                .expect("single-use cred");
            let out = poll_ready(local.reissue(
                KemReissueParams {
                    plan_params: KemStagePlanParams {
                        operation: KemOperation::Reissue,
                        identity_scope: IdentityScope::Asset,
                        delivery_purpose: Some(DeliveryPurpose::Resale),
                    },
                },
                KemReissuePayload {
                    idempotency_key: bench_stage_key(12),
                    input: KemReissueInput {
                        parameter_set: setup_out.parameter_set.clone(),
                        source_credential: su_cred,
                        identity_binding: binding.clone(),
                    },
                },
            ))
            .expect("reissue");
            black_box(out)
        });
    });

    group.bench_function("encapsulate_fresh_asset", |b| {
        b.iter(|| {
            let local = build_bench_concrete(0xE934);
            let out = poll_ready(local.encapsulate(
                KemEncapsulateParams {
                    plan_params: KemStagePlanParams {
                        operation: KemOperation::Encapsulate,
                        identity_scope: IdentityScope::Asset,
                        delivery_purpose: None,
                    },
                },
                KemEncapsulatePayload {
                    idempotency_key: bench_stage_key(13),
                    input: KemEncapsulateInput {
                        parameter_set: setup_out.parameter_set.clone(),
                        deployment_id: deployment_id.clone(),
                        coin_source: KemEncapsulateCoinSource::FreshEntropy,
                    },
                },
            ))
            .expect("encapsulate");
            black_box(out)
        });
    });

    group.bench_function("decapsulate_asset", |b| {
        b.iter(|| {
            let out = poll_ready(concrete.decapsulate(
                KemDecapsulateParams {
                    plan_params: KemStagePlanParams {
                        operation: KemOperation::Decapsulate,
                        identity_scope: IdentityScope::Asset,
                        delivery_purpose: None,
                    },
                },
                KemDecapsulatePayload {
                    idempotency_key: bench_stage_key(14),
                    input: KemDecapsulateInput {
                        parameter_set: setup_out.parameter_set.clone(),
                        credential: issued_out.issued_credential.clone(),
                        capsule: encap_out.capsule.clone(),
                        identity_binding: binding.clone(),
                    },
                },
            ))
            .expect("decapsulate");
            black_box(out)
        });
    });

    group.finish();
}

criterion_group!(benches, bench_bb1_bls12_381_arkworks_concrete);
criterion_main!(benches);
