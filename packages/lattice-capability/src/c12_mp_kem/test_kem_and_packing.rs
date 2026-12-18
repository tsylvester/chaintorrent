//! Unit tests for [`super::C12MpKemEngine`] `encapsulate`, `check_capsule`, and `decapsulate`.

#![allow(clippy::expect_used)]

use boundary_wrappers::single_use_wrapper::{
    SingleUsePayloadKind, SingleUseWrapperConstructorParamsOverrides,
    build_public_single_use_wrapper,
};
use protocol_products::capsule_and_key_forms::CapsuleFormDescriptor;

use crate::discrete_gaussian::{
    DiscreteGaussianEngineConstructorParamsOverrides, build_discrete_gaussian_engine,
};
use crate::mp12_trapdoor::{
    Mp12TrapdoorEngineConstructorParamsOverrides, build_mp12_trapdoor_engine,
};
use crate::ntt_ring::{LatticeRingEngineConstructorParamsOverrides, build_lattice_ring_engine};

use super::{
    C12MpCapsuleConstructorParamsOverrides, C12MpKemEngineConstructorParamsOverrides,
    C12MpKemError, C12MpSingleUseCoinErrorConstructorParamsOverrides, CheckCapsuleParamsOverrides,
    CheckCapsulePayloadOverrides, DecapsulateC12MpParamsOverrides,
    DecapsulateC12MpPayloadOverrides, EncapsulateC12MpParamsOverrides,
    EncapsulateC12MpPayloadOverrides, IC12MpKemCapability, IssueCredentialParamsOverrides,
    IssueCredentialPayloadOverrides, MAX_CAPSULE_CONTEXT_BYTE_LENGTH, PackedC12MpCapsuleOverrides,
    ReissueCredentialParamsOverrides, ReissueCredentialPayloadOverrides, SetupC12MpParamsOverrides,
    SetupC12MpPayloadOverrides, build_c12_mp_capsule, build_c12_mp_credential,
    build_c12_mp_kem_engine, build_c12_mp_public_parameters, build_c12_mp_single_use_coin_error,
    build_check_capsule_params, build_check_capsule_payload, build_decapsulate_c12_mp_params,
    build_decapsulate_c12_mp_payload, build_encapsulate_c12_mp_params,
    build_encapsulate_c12_mp_payload, build_issue_credential_params,
    build_issue_credential_payload, build_packed_c12_mp_capsule, build_reissue_credential_params,
    build_reissue_credential_payload, build_setup_c12_mp_params, build_setup_c12_mp_payload,
};

/// Covers: CR-08, E93, E94, R09, BRANCH-ENCAPSULATE-COIN-OR-BOUNDS-REFUSAL-RECOVERED, BRANCH-ENCAPSULATE-SUCCESS-COMMITTED, BRANCH-CHECK-CAPSULE-AND-DECAPSULATE-PRECONDITION-REFUSAL, BRANCH-FO-CAPSULE-CHECK-FAILED, BRANCH-CHECK-CAPSULE-VALID, BRANCH-DECAPSULATE-VALID
/// Contract: encapsulate, check_capsule, and decapsulate agree on identical 64-byte KMAC256 keys across initial and multi-hop reissued holders on both 1-bit E93 and 2-bit E94 profiles, recover encapsulation_coin on pre-effect refusal, and reject descriptor mismatches, oversized contexts, or tampered capsules with FoCapsuleCheckFailed.
/// Arrange: E93 (1-bit UniformSecretGaussianNoise) and E94 (2-bit Cbd2SecretAndNoise) setups with initial and reissued credentials, plus a Public encapsulation coin, mismatched Cat5 capsule, oversized capsule_context, wrong capsule_context, and 1-bit flipped c_a_bytes capsule.
/// Act: run encapsulate, check_capsule, and decapsulate across valid holders and all refusal/tamper arrangements.
/// Assert: every holder recovers the identical 64-byte DerivedKeyMaterial key, capsule_form is C12MpCat3Asset, check_capsule verifies exact byte length, pre-effect refusal matches the whole expected C12MpSingleUseCoinError and recovers encapsulation_coin, preconditions fail closed, and tampered/wrong-context capsules fail with FoCapsuleCheckFailed.
#[test]
fn fo_encapsulate_check_capsule_and_decapsulate_agree_across_holders_and_reject_tampering() {
    // Arrange
    let ring = build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides);
    let gaussian = build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides);
    let trapdoor = build_mp12_trapdoor_engine(
        ring,
        gaussian,
        Mp12TrapdoorEngineConstructorParamsOverrides::default(),
    );
    let engine = build_c12_mp_kem_engine(
        ring,
        gaussian,
        trapdoor,
        C12MpKemEngineConstructorParamsOverrides::default(),
    );
    let e93_pp = build_c12_mp_public_parameters(
        super::C12MpPublicParametersConstructorParamsOverrides::default(),
    );
    let e93_cred0 =
        build_c12_mp_credential(super::C12MpCredentialConstructorParamsOverrides::default());
    let e93_cred1 = engine
        .reissue(
            build_reissue_credential_params(ReissueCredentialParamsOverrides::default()),
            build_reissue_credential_payload(
                &e93_pp,
                &e93_cred0,
                ReissueCredentialPayloadOverrides::default(),
            ),
        )
        .expect("E93 reissue valid")
        .credential;
    let e93_enc = engine
        .encapsulate(
            build_encapsulate_c12_mp_params(EncapsulateC12MpParamsOverrides),
            build_encapsulate_c12_mp_payload(&e93_pp, EncapsulateC12MpPayloadOverrides::default()),
        )
        .expect("E93 encapsulate valid");

    let e94_desc = super::mock_kem_ops::build_compact_e94_cat3_descriptor();
    let e94_setup = engine
        .setup(
            build_setup_c12_mp_params(SetupC12MpParamsOverrides {
                descriptor: Some(e94_desc),
            }),
            build_setup_c12_mp_payload(SetupC12MpPayloadOverrides::default()),
        )
        .expect("E94 setup valid");
    let e94_issued = engine
        .issue(
            build_issue_credential_params(IssueCredentialParamsOverrides),
            build_issue_credential_payload(
                &e94_setup.public_parameters,
                &e94_setup.issuance_secret,
                IssueCredentialPayloadOverrides::default(),
            ),
        )
        .expect("E94 issue valid");
    let e94_reissued = engine
        .reissue(
            build_reissue_credential_params(ReissueCredentialParamsOverrides::default()),
            build_reissue_credential_payload(
                &e94_setup.public_parameters,
                &e94_issued.credential,
                ReissueCredentialPayloadOverrides::default(),
            ),
        )
        .expect("E94 reissue valid");
    let e94_enc = engine
        .encapsulate(
            build_encapsulate_c12_mp_params(EncapsulateC12MpParamsOverrides),
            build_encapsulate_c12_mp_payload(
                &e94_setup.public_parameters,
                EncapsulateC12MpPayloadOverrides::default(),
            ),
        )
        .expect("E94 2-bit encapsulate valid");

    let pub_coin =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default());
    let expected_pub_coin =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default());
    let mut tampered_ca = e93_enc.capsule.c_a_bytes().to_vec();
    tampered_ca[0] ^= 0x01;
    let tampered_cap = build_c12_mp_capsule(C12MpCapsuleConstructorParamsOverrides {
        descriptor: Some(e93_pp.descriptor().clone()),
        c_a: Some(e93_enc.capsule.c_a().to_vec()),
        c_u: Some(e93_enc.capsule.c_u().clone()),
        packed_components: Some(build_packed_c12_mp_capsule(PackedC12MpCapsuleOverrides {
            c_a_bytes: Some(tampered_ca),
            c_u_bytes: Some(e93_enc.capsule.c_u_bytes().to_vec()),
        })),
    });
    let oversized_ctx = vec![0x11_u8; MAX_CAPSULE_CONTEXT_BYTE_LENGTH + 1];

    // Act
    let chk_e93 = engine
        .check_capsule(
            build_check_capsule_params(CheckCapsuleParamsOverrides),
            build_check_capsule_payload(
                &e93_pp,
                &e93_cred1,
                &e93_enc.capsule,
                CheckCapsulePayloadOverrides::default(),
            ),
        )
        .expect("E93 check_capsule valid");
    let dec_e93_0 = engine
        .decapsulate(
            build_decapsulate_c12_mp_params(DecapsulateC12MpParamsOverrides),
            build_decapsulate_c12_mp_payload(
                &e93_pp,
                &e93_cred0,
                &e93_enc.capsule,
                DecapsulateC12MpPayloadOverrides::default(),
            ),
        )
        .expect("E93 holder-0 decapsulate valid");
    let dec_e93_1 = engine
        .decapsulate(
            build_decapsulate_c12_mp_params(DecapsulateC12MpParamsOverrides),
            build_decapsulate_c12_mp_payload(
                &e93_pp,
                &e93_cred1,
                &e93_enc.capsule,
                DecapsulateC12MpPayloadOverrides::default(),
            ),
        )
        .expect("E93 holder-1 decapsulate valid");
    let dec_e94_0 = engine
        .decapsulate(
            build_decapsulate_c12_mp_params(DecapsulateC12MpParamsOverrides),
            build_decapsulate_c12_mp_payload(
                &e94_setup.public_parameters,
                &e94_issued.credential,
                &e94_enc.capsule,
                DecapsulateC12MpPayloadOverrides::default(),
            ),
        )
        .expect("E94 holder-0 decapsulate valid");
    let dec_e94_1 = engine
        .decapsulate(
            build_decapsulate_c12_mp_params(DecapsulateC12MpParamsOverrides),
            build_decapsulate_c12_mp_payload(
                &e94_setup.public_parameters,
                &e94_reissued.credential,
                &e94_enc.capsule,
                DecapsulateC12MpPayloadOverrides::default(),
            ),
        )
        .expect("E94 holder-1 decapsulate valid");

    let err_pub_coin = engine
        .encapsulate(
            build_encapsulate_c12_mp_params(EncapsulateC12MpParamsOverrides),
            build_encapsulate_c12_mp_payload(
                &e93_pp,
                EncapsulateC12MpPayloadOverrides {
                    encapsulation_coin: Some(pub_coin),
                    ..EncapsulateC12MpPayloadOverrides::default()
                },
            ),
        )
        .expect_err("public encapsulation coin refused");
    let err_desc_mismatch = engine.check_capsule(
        build_check_capsule_params(CheckCapsuleParamsOverrides),
        build_check_capsule_payload(
            &e93_pp,
            &e93_cred0,
            &e94_enc.capsule,
            CheckCapsulePayloadOverrides::default(),
        ),
    );
    let err_big_ctx = engine.decapsulate(
        build_decapsulate_c12_mp_params(DecapsulateC12MpParamsOverrides),
        build_decapsulate_c12_mp_payload(
            &e93_pp,
            &e93_cred0,
            &e93_enc.capsule,
            DecapsulateC12MpPayloadOverrides {
                capsule_context: Some(&oversized_ctx),
            },
        ),
    );
    let err_wrong_ctx = engine.check_capsule(
        build_check_capsule_params(CheckCapsuleParamsOverrides),
        build_check_capsule_payload(
            &e93_pp,
            &e93_cred0,
            &e93_enc.capsule,
            CheckCapsulePayloadOverrides {
                capsule_context: Some(b"wrong-capsule-context"),
            },
        ),
    );
    let err_tampered = engine.decapsulate(
        build_decapsulate_c12_mp_params(DecapsulateC12MpParamsOverrides),
        build_decapsulate_c12_mp_payload(
            &e93_pp,
            &e93_cred0,
            &tampered_cap,
            DecapsulateC12MpPayloadOverrides::default(),
        ),
    );

    // Assert
    assert_eq!(
        chk_e93.verified_capsule_bytes,
        e93_enc.capsule.c_a_bytes().len() + e93_enc.capsule.c_u_bytes().len()
    );
    assert_eq!(
        e93_enc.capsule.capsule_form(),
        CapsuleFormDescriptor::C12MpCat3Asset
    );
    assert_eq!(dec_e93_0.encapsulated_key, e93_enc.encapsulated_key);
    assert_eq!(dec_e93_1.encapsulated_key, e93_enc.encapsulated_key);
    assert_eq!(dec_e94_0.encapsulated_key, e94_enc.encapsulated_key);
    assert_eq!(dec_e94_1.encapsulated_key, e94_enc.encapsulated_key);
    assert_eq!(
        err_pub_coin,
        build_c12_mp_single_use_coin_error(C12MpSingleUseCoinErrorConstructorParamsOverrides {
            reason: Some(C12MpKemError::SingleUseCoinNotSecret {
                actual_kind: SingleUsePayloadKind::Public,
            }),
            unconsumed_coin: Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides::default(),
            )),
        })
    );
    assert_eq!(err_pub_coin.into_unconsumed_coin(), expected_pub_coin);
    assert_eq!(
        err_desc_mismatch,
        Err(C12MpKemError::ParameterDescriptorMismatch)
    );
    assert_eq!(
        err_big_ctx,
        Err(C12MpKemError::ContextExceedsMaximum {
            max_byte_length: MAX_CAPSULE_CONTEXT_BYTE_LENGTH,
            actual_byte_length: MAX_CAPSULE_CONTEXT_BYTE_LENGTH + 1,
        })
    );
    assert_eq!(err_wrong_ctx, Err(C12MpKemError::FoCapsuleCheckFailed));
    assert_eq!(err_tampered, Err(C12MpKemError::FoCapsuleCheckFailed));
} // fo_encapsulate_check_capsule_and_decapsulate_agree_across_holders_and_reject_tampering
