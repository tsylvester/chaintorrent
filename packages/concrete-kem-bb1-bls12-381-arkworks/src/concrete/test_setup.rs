//! Unit tests for [`super`] covering `IKemPort::setup` across fresh-entropy, publisher-derived, and inner-collaborator refusal paths.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use concrete_hashing_ct_merkle::concrete::{
    CtMerkleHashingConcreteConstructorParamsOverrides, build_ct_merkle_hashing_concrete,
};
use entropy_port::call::{EntropyCallDeps, EntropyMemberMap};
use entropy_port::declaration::EntropyIdentifier;
use entropy_port::error::{EntropyDisposition, EntropyError};
use entropy_port::port_substitute::EntropySubstituteInitialState;
use hashing_port::call::{HashingCallDeps, HashingCallMember};
use hashing_port::declaration::HashingIdentifier;
use hashing_port::error::{HashingDisposition, HashingError};
use kem_port::declaration::{KemOperation, KemStagePlanParams};
use kem_port::error::{KemDisposition, KemRefusalDetail};
use kem_port::port::{
    IKemPort, KemPublisherSetupSeed, KemSetupInput, KemSetupParams, KemSetupPayload,
    KemSetupSeedSource,
};
use protocol_products::credential_forms::{
    IdentityScope, IssuanceSecretFormDescriptor, ParameterSetFormDescriptor,
};
use protocol_products::delivery_statements::DeliveryPurpose;

use crate::error::{Bb1Bls12_381ArkworksError, Bb1Bls12_381ArkworksErrorKind};

use super::test::{
    FailingHashingPort, make_entropy_substitute, make_healthy_concrete_and_entropy,
    make_real_hashing_deps, make_real_kdf_deps, poll_ready, test_stage_key,
};
use super::{
    Bb1Bls12_381ArkworksConcreteConstructorParamsOverrides,
    Bb1Bls12_381ArkworksConcreteDepsOverrides, build_bb1_bls12_381_arkworks_concrete,
    build_bb1_bls12_381_arkworks_concrete_deps,
};

/// Covers: CR-08, BRANCH-SETUP-RECEIPT-ACCEPTANCE-REFUSAL, BRANCH-SETUP-PUBLISHER-SEED-MATERIAL-REFUSAL
/// Contract: `setup` refuses mismatched operation, unexpected delivery purpose, and foreign publisher seed material kind with `ValueRefusal`.
/// Arrange: healthy concrete member, invalid operation and delivery-purpose params, and a `DerivedKeyMaterial` secret wrapper.
/// Act:     invoke `setup` for each invalid input.
/// Assert:  each error has `ValueRefusal`, wrong-op carries `ReceiptFormRefusal`, and foreign seed downcasts to `InputEncoding`.
#[test]
fn setup_refuses_invalid_plan_and_foreign_publisher_seed() {
    // Arrange
    let (concrete, _entropy) = make_healthy_concrete_and_entropy(11);
    let wrong_op_params = KemSetupParams {
        plan_params: KemStagePlanParams {
            operation: KemOperation::Encapsulate,
            identity_scope: IdentityScope::Asset,
            delivery_purpose: None,
        },
    };
    let unexpected_purpose_params = KemSetupParams {
        plan_params: KemStagePlanParams {
            operation: KemOperation::Setup,
            identity_scope: IdentityScope::Asset,
            delivery_purpose: Some(DeliveryPurpose::Mint),
        },
    };
    let foreign_seed = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: 64,
        },
        secret_bytes: vec![0xAB_u8; 64],
    })
    .expect("valid foreign secret wrapper");

    // Act
    let wrong_op_err = poll_ready(concrete.setup(
        wrong_op_params,
        KemSetupPayload {
            idempotency_key: test_stage_key(1),
            input: KemSetupInput {
                seed_source: KemSetupSeedSource::FreshEntropy,
            },
        },
    ))
    .expect_err("mismatched operation must be refused");
    let purpose_err = poll_ready(concrete.setup(
        unexpected_purpose_params,
        KemSetupPayload {
            idempotency_key: test_stage_key(2),
            input: KemSetupInput {
                seed_source: KemSetupSeedSource::FreshEntropy,
            },
        },
    ))
    .expect_err("unexpected delivery purpose must be refused");
    let foreign_seed_err = poll_ready(concrete.setup(
        KemSetupParams {
            plan_params: KemStagePlanParams {
                operation: KemOperation::Setup,
                identity_scope: IdentityScope::Asset,
                delivery_purpose: None,
            },
        },
        KemSetupPayload {
            idempotency_key: test_stage_key(3),
            input: KemSetupInput {
                seed_source: KemSetupSeedSource::PublisherDerived(KemPublisherSetupSeed {
                    asset_derivation_seed: foreign_seed,
                }),
            },
        },
    ))
    .expect_err("foreign publisher seed material kind must be refused");

    // Assert
    assert_eq!(wrong_op_err.disposition(), KemDisposition::ValueRefusal);
    assert_eq!(
        wrong_op_err.refusal_detail(),
        Some(&KemRefusalDetail::ReceiptFormRefusal {
            operation: KemOperation::Setup,
            expected_slot: None,
        })
    );
    assert_eq!(purpose_err.disposition(), KemDisposition::ValueRefusal);
    assert_eq!(foreign_seed_err.disposition(), KemDisposition::ValueRefusal);
    let member_err = foreign_seed_err
        .downcast_member_source_ref::<Bb1Bls12_381ArkworksError>()
        .expect("foreign seed refusal must downcast to Bb1Bls12_381ArkworksError");
    assert_eq!(
        member_err.kind(),
        Bb1Bls12_381ArkworksErrorKind::InputEncoding
    );
} // setup_refuses_invalid_plan_and_foreign_publisher_seed

/// Covers: CR-08, BRANCH-SETUP-INNER-ENTROPY-OR-KDF-FAILURE, BRANCH-SETUP-INNER-HASHING-OR-CAPABILITY-FAILURE
/// Contract: `setup` preserves inner `EntropyError` and `HashingError` unchanged inside `Bb1Bls12_381ArkworksError` with `PreEffectFailure`.
/// Arrange: one concrete wired with `AlwaysUnavailable` entropy and one concrete wired with `FailingHashingPort`.
/// Act:     invoke fresh-entropy `setup` on both concrete instances.
/// Assert:  both errors have `PreEffectFailure` and downcast to `Entropy` / `Hashing` kinds preserving inner `PreEffectFailure` dispositions.
#[test]
fn setup_preserves_inner_entropy_and_hashing_failures() {
    // Arrange
    let unavailable_entropy =
        make_entropy_substitute(EntropySubstituteInitialState::AlwaysUnavailable);
    let mut entropy_members = EntropyMemberMap::new();
    entropy_members.insert(EntropyIdentifier::Os, unavailable_entropy);
    let concrete_bad_entropy = build_bb1_bls12_381_arkworks_concrete(
        build_bb1_bls12_381_arkworks_concrete_deps(
            EntropyCallDeps {
                members: entropy_members,
            },
            make_real_hashing_deps(),
            make_real_kdf_deps(),
            Bb1Bls12_381ArkworksConcreteDepsOverrides::default(),
        ),
        Bb1Bls12_381ArkworksConcreteConstructorParamsOverrides::default(),
    );

    let healthy_entropy =
        make_entropy_substitute(EntropySubstituteInitialState::SeededHealthy { seed: 21 });
    let mut healthy_entropy_members = EntropyMemberMap::new();
    healthy_entropy_members.insert(EntropyIdentifier::Os, healthy_entropy);
    let real_hashing_decl = build_ct_merkle_hashing_concrete(
        CtMerkleHashingConcreteConstructorParamsOverrides::default(),
    )
    .declaration()
    .member_declaration()
    .clone();
    let mut failing_hashing_members = BTreeMap::new();
    failing_hashing_members.insert(
        HashingIdentifier::CtMerkle,
        HashingCallMember {
            declaration: real_hashing_decl,
            port: Arc::new(FailingHashingPort),
        },
    );
    let concrete_bad_hashing = build_bb1_bls12_381_arkworks_concrete(
        build_bb1_bls12_381_arkworks_concrete_deps(
            EntropyCallDeps {
                members: healthy_entropy_members,
            },
            HashingCallDeps {
                members: failing_hashing_members,
            },
            make_real_kdf_deps(),
            Bb1Bls12_381ArkworksConcreteDepsOverrides::default(),
        ),
        Bb1Bls12_381ArkworksConcreteConstructorParamsOverrides::default(),
    );
    let setup_params = KemSetupParams {
        plan_params: KemStagePlanParams {
            operation: KemOperation::Setup,
            identity_scope: IdentityScope::Asset,
            delivery_purpose: None,
        },
    };

    // Act
    let entropy_err = poll_ready(concrete_bad_entropy.setup(
        setup_params,
        KemSetupPayload {
            idempotency_key: test_stage_key(4),
            input: KemSetupInput {
                seed_source: KemSetupSeedSource::FreshEntropy,
            },
        },
    ))
    .expect_err("unavailable entropy must fail setup");
    let hashing_err = poll_ready(concrete_bad_hashing.setup(
        setup_params,
        KemSetupPayload {
            idempotency_key: test_stage_key(5),
            input: KemSetupInput {
                seed_source: KemSetupSeedSource::FreshEntropy,
            },
        },
    ))
    .expect_err("failing hashing port must fail setup");

    // Assert
    assert_eq!(entropy_err.disposition(), KemDisposition::PreEffectFailure);
    let inner_ent = entropy_err
        .downcast_member_source_ref::<Bb1Bls12_381ArkworksError>()
        .expect("must downcast to Bb1Bls12_381ArkworksError");
    assert_eq!(inner_ent.kind(), Bb1Bls12_381ArkworksErrorKind::Entropy);
    assert_eq!(
        inner_ent.entropy_error().map(EntropyError::disposition),
        Some(EntropyDisposition::PreEffectFailure)
    );
    assert_eq!(hashing_err.disposition(), KemDisposition::PreEffectFailure);
    let inner_hash = hashing_err
        .downcast_member_source_ref::<Bb1Bls12_381ArkworksError>()
        .expect("must downcast to Bb1Bls12_381ArkworksError");
    assert_eq!(inner_hash.kind(), Bb1Bls12_381ArkworksErrorKind::Hashing);
    assert_eq!(
        inner_hash.hashing_error().map(HashingError::disposition),
        Some(HashingDisposition::PreEffectFailure)
    );
} // setup_preserves_inner_entropy_and_hashing_failures

/// Covers: CR-08, BRANCH-SETUP-SUCCESS
/// Contract: `setup` emits scope-matched parameter sets and issuance secrets for fresh entropy and deterministic `PublisherDerived` seeds.
/// Arrange: healthy concrete member and a 64-byte `PublisherDerivationSeed`.
/// Act:     call `setup` once with fresh entropy for `Asset` and twice with the same publisher seed for `Entitlement`.
/// Assert:  parameter-set and issuance-secret descriptors match each scope and repeated publisher-derived setups agree identically.
#[test]
fn setup_succeeds_for_fresh_entropy_and_deterministic_publisher_derived_across_scopes() {
    // Arrange
    let (concrete, _entropy) = make_healthy_concrete_and_entropy(33);
    let publisher_seed = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::PublisherDerivationSeed {
            declared_byte_length: 64,
        },
        secret_bytes: vec![0x5D_u8; 64],
    })
    .expect("valid 64-byte publisher seed");

    // Act
    let fresh_asset = poll_ready(concrete.setup(
        KemSetupParams {
            plan_params: KemStagePlanParams {
                operation: KemOperation::Setup,
                identity_scope: IdentityScope::Asset,
                delivery_purpose: None,
            },
        },
        KemSetupPayload {
            idempotency_key: test_stage_key(6),
            input: KemSetupInput {
                seed_source: KemSetupSeedSource::FreshEntropy,
            },
        },
    ))
    .expect("fresh asset setup must succeed");
    let pub_ent_1 = poll_ready(concrete.setup(
        KemSetupParams {
            plan_params: KemStagePlanParams {
                operation: KemOperation::Setup,
                identity_scope: IdentityScope::Entitlement,
                delivery_purpose: None,
            },
        },
        KemSetupPayload {
            idempotency_key: test_stage_key(7),
            input: KemSetupInput {
                seed_source: KemSetupSeedSource::PublisherDerived(KemPublisherSetupSeed {
                    asset_derivation_seed: publisher_seed.clone(),
                }),
            },
        },
    ))
    .expect("first publisher entitlement setup must succeed");
    let pub_ent_2 = poll_ready(concrete.setup(
        KemSetupParams {
            plan_params: KemStagePlanParams {
                operation: KemOperation::Setup,
                identity_scope: IdentityScope::Entitlement,
                delivery_purpose: None,
            },
        },
        KemSetupPayload {
            idempotency_key: test_stage_key(8),
            input: KemSetupInput {
                seed_source: KemSetupSeedSource::PublisherDerived(KemPublisherSetupSeed {
                    asset_derivation_seed: publisher_seed,
                }),
            },
        },
    ))
    .expect("second publisher entitlement setup must succeed");

    // Assert
    assert_eq!(
        fresh_asset.parameter_set.form_descriptor(),
        ParameterSetFormDescriptor::BonehBoyenBls12_381Asset
    );
    assert_eq!(
        fresh_asset.issuance_secret.form_descriptor(),
        IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset
    );
    assert_eq!(
        pub_ent_1.parameter_set.form_descriptor(),
        ParameterSetFormDescriptor::BonehBoyenBls12_381Entitlement
    );
    assert_eq!(
        pub_ent_1.issuance_secret.form_descriptor(),
        IssuanceSecretFormDescriptor::BonehBoyenBls12_381Entitlement
    );
    assert_eq!(pub_ent_1.parameter_set, pub_ent_2.parameter_set);
    assert_eq!(
        pub_ent_1.parameter_set_digest,
        pub_ent_2.parameter_set_digest
    );
} // setup_succeeds_for_fresh_entropy_and_deterministic_publisher_derived_across_scopes
