//! Unit tests for [`super`] covering `encapsulate` and `decapsulate` across `R01` `O(1)` capsule geometry, `EC-06` public pairing verification, deterministic `PublisherDerived` coins, and key agreement.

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
use entropy_port::port_substitute::{
    EntropySubstituteFaultDirective, EntropySubstituteFaultKind, EntropySubstituteInitialState,
};
use hashing_port::call::{HashingCallDeps, HashingCallMember};
use hashing_port::declaration::HashingIdentifier;
use hashing_port::error::{HashingDisposition, HashingError};
use kdf_port::declaration::MIN_KDF_KEY_BYTES;
use kem_port::declaration::{KemOperation, KemStagePlanParams};
use kem_port::error::KemDisposition;
use kem_port::port::{
    IKemPort, KemAssetIdentityBinding, KemDecapsulateInput, KemDecapsulateParams,
    KemDecapsulatePayload, KemEncapsulateCoinSource, KemEncapsulateInput, KemEncapsulateParams,
    KemEncapsulatePayload, KemIdentityBinding, KemIssueInput, KemIssueParams, KemIssuePayload,
    KemPublisherCapsuleSeed, KemSetupInput, KemSetupParams, KemSetupPayload, KemSetupSeedSource,
};
use protocol_products::capsule_and_key_forms::{
    BLS12_381_CAPSULE_ENCODED_BYTES, BLS12_381_GT_ENCAPSULATED_KEY_BYTES,
    BonehBoyenBls12_381CapsuleMaterialView, CapsuleFormDescriptor, CapsuleProduct,
    CapsuleProductConstructorParams, CapsuleView, EncapsulatedKeyFormDescriptor,
    SingleUseEncapsulatedKeyProductReceiptParams,
};
use protocol_products::credential_forms::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES, EIP2537_FP_WORD_BYTES,
    EIP2537_FP_ZERO_PAD_BYTES, IdentityScope,
};
use protocol_products::delivery_statements::DeliveryPurpose;
use protocol_products::piece_geometry::{GroupIndex, GroupIndexConstructorParams};

use crate::error::{Bb1Bls12_381ArkworksError, Bb1Bls12_381ArkworksErrorKind};

use super::test::{
    FailingHashingPort, make_entropy_substitute, make_healthy_concrete_and_entropy,
    make_real_kdf_deps, poll_ready, test_deployment_id, test_stage_key,
};
use super::{
    Bb1Bls12_381ArkworksConcreteConstructorParamsOverrides,
    Bb1Bls12_381ArkworksConcreteDepsOverrides, build_bb1_bls12_381_arkworks_concrete,
    build_bb1_bls12_381_arkworks_concrete_deps,
};

/// Covers: CR-08, EC-06, R01, R09, BRANCH-ENCAPSULATE-RECEIPT-ACCEPTANCE-REFUSAL, BRANCH-ENCAPSULATE-PUBLISHER-SEED-MATERIAL-REFUSAL, BRANCH-ENCAPSULATE-DECODE-COIN-OR-CAPABILITY-FAILURE, BRANCH-ENCAPSULATE-SUCCESS, BRANCH-DECAPSULATE-RECEIPT-ACCEPTANCE-REFUSAL, BRANCH-DECAPSULATE-VERIFICATION-OR-DECODE-REFUSAL, BRANCH-DECAPSULATE-SUCCESS
/// Contract: `encapsulate` and `decapsulate` refuse invalid receipts, foreign seeds, entropy faults, and malformed capsules (`EC-06`), emit deterministic `833`-byte capsules (`R01`), and agree on the `576`-byte `GT` key.
/// Arrange: healthy concrete with fault-injectable entropy, minted asset credential, valid and foreign publisher seeds, piece-group index, and structurally framed malformed capsule.
/// Act:     invoke `encapsulate` across receipt refusal, foreign seed refusal, entropy fault, and two deterministic publisher-derived calls, then invoke `decapsulate` for valid, scope-mismatch, and malformed capsules.
/// Assert:  all refusal dispositions and `PairingVerification` kind match, repeated capsules agree, capsule/key descriptors and byte widths match, and encapsulated and decapsulated `GT` keys match.
#[test]
fn encapsulate_and_decapsulate_enforce_ec06_r01_and_agree_on_576_byte_gt_key() {
    // Arrange
    let (concrete, entropy_sub) = make_healthy_concrete_and_entropy(303);
    let setup = poll_ready(concrete.setup(
        KemSetupParams {
            plan_params: KemStagePlanParams {
                operation: KemOperation::Setup,
                identity_scope: IdentityScope::Asset,
                delivery_purpose: None,
            },
        },
        KemSetupPayload {
            idempotency_key: test_stage_key(30),
            input: KemSetupInput {
                seed_source: KemSetupSeedSource::FreshEntropy,
            },
        },
    ))
    .expect("asset setup");
    let dep_id = test_deployment_id(42);
    let binding = KemIdentityBinding::AssetDeployment(KemAssetIdentityBinding {
        deployment_id: dep_id.clone(),
    });
    let issued = poll_ready(concrete.issue(
        KemIssueParams {
            plan_params: KemStagePlanParams {
                operation: KemOperation::Issue,
                identity_scope: IdentityScope::Asset,
                delivery_purpose: Some(DeliveryPurpose::Mint),
            },
        },
        KemIssuePayload {
            idempotency_key: test_stage_key(31),
            input: KemIssueInput {
                parameter_set: setup.parameter_set.clone(),
                issuance_secret: setup.issuance_secret,
                identity_binding: binding.clone(),
            },
        },
    ))
    .expect("asset issue");
    let pub_seed = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::PublisherDerivationSeed {
            declared_byte_length: 64,
        },
        secret_bytes: vec![0x77_u8; 64],
    })
    .expect("publisher seed");
    let foreign_seed = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: 64,
        },
        secret_bytes: vec![0x88_u8; 64],
    })
    .expect("foreign seed");
    let group_idx = GroupIndex::try_new(GroupIndexConstructorParams { index: 3 }).expect("group 3");
    let mut bad_g1 = [0_u8; BLS12_381_EIP2537_G1_BYTES];
    for word in bad_g1.as_chunks_mut::<EIP2537_FP_WORD_BYTES>().0 {
        word[EIP2537_FP_ZERO_PAD_BYTES..].fill(0x11);
    }
    let mut bad_g2 = [0_u8; BLS12_381_EIP2537_G2_BYTES];
    for word in bad_g2.as_chunks_mut::<EIP2537_FP_WORD_BYTES>().0 {
        word[EIP2537_FP_ZERO_PAD_BYTES..].fill(0x11);
    }
    let bad_capsule = CapsuleProduct::try_new(CapsuleProductConstructorParams {
        form_descriptor: CapsuleFormDescriptor::BonehBoyenBls12_381Asset,
        view: CapsuleView::BonehBoyenBls12_381Asset(BonehBoyenBls12_381CapsuleMaterialView {
            parameter_set_digest: setup.parameter_set_digest,
            point_u_g2: bad_g2,
            point_v_g1: bad_g1,
            point_w_g1: bad_g1,
        }),
    })
    .expect("structurally framed bad capsule");

    // Act
    let enc_receipt_err = poll_ready(concrete.encapsulate(
        KemEncapsulateParams {
            plan_params: KemStagePlanParams {
                operation: KemOperation::Encapsulate,
                identity_scope: IdentityScope::Asset,
                delivery_purpose: Some(DeliveryPurpose::Mint),
            },
        },
        KemEncapsulatePayload {
            idempotency_key: test_stage_key(32),
            input: KemEncapsulateInput {
                parameter_set: setup.parameter_set.clone(),
                deployment_id: dep_id.clone(),
                coin_source: KemEncapsulateCoinSource::FreshEntropy,
            },
        },
    ))
    .expect_err("encapsulate with purpose must be refused");
    let enc_foreign_err = poll_ready(concrete.encapsulate(
        KemEncapsulateParams {
            plan_params: KemStagePlanParams {
                operation: KemOperation::Encapsulate,
                identity_scope: IdentityScope::Asset,
                delivery_purpose: None,
            },
        },
        KemEncapsulatePayload {
            idempotency_key: test_stage_key(33),
            input: KemEncapsulateInput {
                parameter_set: setup.parameter_set.clone(),
                deployment_id: dep_id.clone(),
                coin_source: KemEncapsulateCoinSource::PublisherDerived(KemPublisherCapsuleSeed {
                    asset_derivation_seed: foreign_seed,
                    piece_group_index: group_idx,
                }),
            },
        },
    ))
    .expect_err("encapsulate with foreign seed material must be refused");
    entropy_sub
        .inject_fault(EntropySubstituteFaultDirective::FailNextDraws {
            count: 1,
            fault: EntropySubstituteFaultKind::PreDrawDeadlineElapsed,
        })
        .expect("inject fault");
    let enc_ent_err = poll_ready(concrete.encapsulate(
        KemEncapsulateParams {
            plan_params: KemStagePlanParams {
                operation: KemOperation::Encapsulate,
                identity_scope: IdentityScope::Asset,
                delivery_purpose: None,
            },
        },
        KemEncapsulatePayload {
            idempotency_key: test_stage_key(34),
            input: KemEncapsulateInput {
                parameter_set: setup.parameter_set.clone(),
                deployment_id: dep_id.clone(),
                coin_source: KemEncapsulateCoinSource::FreshEntropy,
            },
        },
    ))
    .expect_err("encapsulate under entropy fault must fail");

    let enc_1 = poll_ready(concrete.encapsulate(
        KemEncapsulateParams {
            plan_params: KemStagePlanParams {
                operation: KemOperation::Encapsulate,
                identity_scope: IdentityScope::Asset,
                delivery_purpose: None,
            },
        },
        KemEncapsulatePayload {
            idempotency_key: test_stage_key(35),
            input: KemEncapsulateInput {
                parameter_set: setup.parameter_set.clone(),
                deployment_id: dep_id.clone(),
                coin_source: KemEncapsulateCoinSource::PublisherDerived(KemPublisherCapsuleSeed {
                    asset_derivation_seed: pub_seed.clone(),
                    piece_group_index: group_idx,
                }),
            },
        },
    ))
    .expect("publisher-derived encapsulate must succeed");
    let enc_2 = poll_ready(concrete.encapsulate(
        KemEncapsulateParams {
            plan_params: KemStagePlanParams {
                operation: KemOperation::Encapsulate,
                identity_scope: IdentityScope::Asset,
                delivery_purpose: None,
            },
        },
        KemEncapsulatePayload {
            idempotency_key: test_stage_key(36),
            input: KemEncapsulateInput {
                parameter_set: setup.parameter_set.clone(),
                deployment_id: dep_id,
                coin_source: KemEncapsulateCoinSource::PublisherDerived(KemPublisherCapsuleSeed {
                    asset_derivation_seed: pub_seed,
                    piece_group_index: group_idx,
                }),
            },
        },
    ))
    .expect("second publisher-derived encapsulate must be deterministic");

    let dec_out = poll_ready(concrete.decapsulate(
        KemDecapsulateParams {
            plan_params: KemStagePlanParams {
                operation: KemOperation::Decapsulate,
                identity_scope: IdentityScope::Asset,
                delivery_purpose: None,
            },
        },
        KemDecapsulatePayload {
            idempotency_key: test_stage_key(37),
            input: KemDecapsulateInput {
                parameter_set: setup.parameter_set.clone(),
                credential: issued.issued_credential.clone(),
                capsule: enc_1.capsule.clone(),
                identity_binding: binding.clone(),
            },
        },
    ))
    .expect("decapsulate with valid credential and capsule must succeed");

    let dec_receipt_err = poll_ready(concrete.decapsulate(
        KemDecapsulateParams {
            plan_params: KemStagePlanParams {
                operation: KemOperation::Decapsulate,
                identity_scope: IdentityScope::Entitlement,
                delivery_purpose: None,
            },
        },
        KemDecapsulatePayload {
            idempotency_key: test_stage_key(38),
            input: KemDecapsulateInput {
                parameter_set: setup.parameter_set.clone(),
                credential: issued.issued_credential.clone(),
                capsule: enc_1.capsule.clone(),
                identity_binding: binding.clone(),
            },
        },
    ))
    .expect_err("scope mismatch decapsulate must be refused");

    let dec_ec06_err = poll_ready(concrete.decapsulate(
        KemDecapsulateParams {
            plan_params: KemStagePlanParams {
                operation: KemOperation::Decapsulate,
                identity_scope: IdentityScope::Asset,
                delivery_purpose: None,
            },
        },
        KemDecapsulatePayload {
            idempotency_key: test_stage_key(39),
            input: KemDecapsulateInput {
                parameter_set: setup.parameter_set,
                credential: issued.issued_credential,
                capsule: bad_capsule,
                identity_binding: binding,
            },
        },
    ))
    .expect_err("EC-06 must refuse invalid capsule before emitting key material");

    // Assert
    assert_eq!(enc_receipt_err.disposition(), KemDisposition::ValueRefusal);
    assert_eq!(enc_foreign_err.disposition(), KemDisposition::ValueRefusal);
    assert_eq!(enc_ent_err.disposition(), KemDisposition::PreEffectFailure);
    assert_eq!(enc_1.capsule, enc_2.capsule);
    assert_eq!(
        concrete.declaration().expected_capsule_encoded_bytes(),
        BLS12_381_CAPSULE_ENCODED_BYTES
    );
    assert_eq!(
        enc_1.capsule.form_descriptor(),
        CapsuleFormDescriptor::BonehBoyenBls12_381Asset
    );
    assert_eq!(
        enc_1.encapsulated_key.form_descriptor(),
        EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset
    );
    let enc_key_view = enc_1
        .encapsulated_key
        .decode_receipt(SingleUseEncapsulatedKeyProductReceiptParams {
            accepted_form: EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset,
        })
        .expect("decode enc key");
    let dec_key_view = dec_out
        .encapsulated_key
        .decode_receipt(SingleUseEncapsulatedKeyProductReceiptParams {
            accepted_form: EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset,
        })
        .expect("decode dec key");
    assert_eq!(enc_key_view, dec_key_view);
    assert_eq!(
        concrete.declaration().expected_encapsulated_key_bytes(),
        BLS12_381_GT_ENCAPSULATED_KEY_BYTES
    );
    assert_eq!(dec_receipt_err.disposition(), KemDisposition::ValueRefusal);
    assert_eq!(dec_ec06_err.disposition(), KemDisposition::ValueRefusal);
    assert_eq!(
        dec_ec06_err
            .downcast_member_source_ref::<Bb1Bls12_381ArkworksError>()
            .map(Bb1Bls12_381ArkworksError::kind),
        Some(Bb1Bls12_381ArkworksErrorKind::PairingVerification)
    );
} // encapsulate_and_decapsulate_enforce_ec06_r01_and_agree_on_576_byte_gt_key

/// Covers: CR-08, BRANCH-ENCAPSULATE-DECODE-COIN-OR-CAPABILITY-FAILURE, BRANCH-ENCAPSULATE-SUCCESS
/// Contract: `encapsulate` normalizes a `< MIN_KDF_KEY_BYTES` `PublisherDerivationSeed` via `HashingIdentifier::CtMerkle` deterministically and preserves inner `HashingError` when normalization fails.
/// Arrange: healthy concrete with asset parameter set, second concrete wired with `FailingHashingPort`, and a `PublisherDerivationSeed` shorter than `MIN_KDF_KEY_BYTES`.
/// Act:     invoke `PublisherDerived` `encapsulate` twice on the healthy concrete and once on the failing-hashing concrete.
/// Assert:  seed length is below `MIN_KDF_KEY_BYTES`, healthy capsules match with asset form descriptors, and the failing-hashing error has `PreEffectFailure` downcasting to `Hashing` with inner `PreEffectFailure`.
#[test]
fn encapsulate_normalizes_short_publisher_seed_via_ct_merkle_and_preserves_hashing_error() {
    // Arrange
    let (concrete_healthy, _entropy) = make_healthy_concrete_and_entropy(404);
    let setup = poll_ready(concrete_healthy.setup(
        KemSetupParams {
            plan_params: KemStagePlanParams {
                operation: KemOperation::Setup,
                identity_scope: IdentityScope::Asset,
                delivery_purpose: None,
            },
        },
        KemSetupPayload {
            idempotency_key: test_stage_key(40),
            input: KemSetupInput {
                seed_source: KemSetupSeedSource::FreshEntropy,
            },
        },
    ))
    .expect("asset setup");

    let healthy_entropy =
        make_entropy_substitute(EntropySubstituteInitialState::SeededHealthy { seed: 405 });
    let mut entropy_members = EntropyMemberMap::new();
    entropy_members.insert(EntropyIdentifier::Os, healthy_entropy);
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
                members: entropy_members,
            },
            HashingCallDeps {
                members: failing_hashing_members,
            },
            make_real_kdf_deps(),
            Bb1Bls12_381ArkworksConcreteDepsOverrides::default(),
        ),
        Bb1Bls12_381ArkworksConcreteConstructorParamsOverrides::default(),
    );

    let short_seed_len = MIN_KDF_KEY_BYTES.saturating_sub(1);
    let short_seed = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::PublisherDerivationSeed {
            declared_byte_length: short_seed_len,
        },
        secret_bytes: vec![0x3C_u8; short_seed_len],
    })
    .expect("valid short publisher seed");
    let dep_id = test_deployment_id(55);
    let group_idx = GroupIndex::try_new(GroupIndexConstructorParams { index: 5 }).expect("group 5");

    // Act
    let enc_1 = poll_ready(concrete_healthy.encapsulate(
        KemEncapsulateParams {
            plan_params: KemStagePlanParams {
                operation: KemOperation::Encapsulate,
                identity_scope: IdentityScope::Asset,
                delivery_purpose: None,
            },
        },
        KemEncapsulatePayload {
            idempotency_key: test_stage_key(41),
            input: KemEncapsulateInput {
                parameter_set: setup.parameter_set.clone(),
                deployment_id: dep_id.clone(),
                coin_source: KemEncapsulateCoinSource::PublisherDerived(KemPublisherCapsuleSeed {
                    asset_derivation_seed: short_seed.clone(),
                    piece_group_index: group_idx,
                }),
            },
        },
    ))
    .expect("first short-seed encapsulate must succeed via CtMerkle normalization");
    let enc_2 = poll_ready(concrete_healthy.encapsulate(
        KemEncapsulateParams {
            plan_params: KemStagePlanParams {
                operation: KemOperation::Encapsulate,
                identity_scope: IdentityScope::Asset,
                delivery_purpose: None,
            },
        },
        KemEncapsulatePayload {
            idempotency_key: test_stage_key(42),
            input: KemEncapsulateInput {
                parameter_set: setup.parameter_set.clone(),
                deployment_id: dep_id.clone(),
                coin_source: KemEncapsulateCoinSource::PublisherDerived(KemPublisherCapsuleSeed {
                    asset_derivation_seed: short_seed.clone(),
                    piece_group_index: group_idx,
                }),
            },
        },
    ))
    .expect("second short-seed encapsulate must be deterministic");
    let hashing_err = poll_ready(concrete_bad_hashing.encapsulate(
        KemEncapsulateParams {
            plan_params: KemStagePlanParams {
                operation: KemOperation::Encapsulate,
                identity_scope: IdentityScope::Asset,
                delivery_purpose: None,
            },
        },
        KemEncapsulatePayload {
            idempotency_key: test_stage_key(43),
            input: KemEncapsulateInput {
                parameter_set: setup.parameter_set,
                deployment_id: dep_id,
                coin_source: KemEncapsulateCoinSource::PublisherDerived(KemPublisherCapsuleSeed {
                    asset_derivation_seed: short_seed,
                    piece_group_index: group_idx,
                }),
            },
        },
    ))
    .expect_err("failing CtMerkle hashing during short-seed normalization must fail encapsulate");

    // Assert
    assert!(short_seed_len < MIN_KDF_KEY_BYTES);
    assert_eq!(enc_1.capsule, enc_2.capsule);
    assert_eq!(
        enc_1.capsule.form_descriptor(),
        CapsuleFormDescriptor::BonehBoyenBls12_381Asset
    );
    assert_eq!(
        enc_1.encapsulated_key.form_descriptor(),
        EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset
    );
    assert_eq!(hashing_err.disposition(), KemDisposition::PreEffectFailure);
    let member_err = hashing_err
        .downcast_member_source_ref::<Bb1Bls12_381ArkworksError>()
        .expect("must downcast to Bb1Bls12_381ArkworksError");
    assert_eq!(member_err.kind(), Bb1Bls12_381ArkworksErrorKind::Hashing);
    assert_eq!(
        member_err.hashing_error().map(HashingError::disposition),
        Some(HashingDisposition::PreEffectFailure)
    );
} // encapsulate_normalizes_short_publisher_seed_via_ct_merkle_and_preserves_hashing_error
