//! Unit tests for [`super::C12MpKemEngine`] `issue`, `reissue` (`∞`-hop `Z`-invariants & `CD-08`), and
//! `reissue_single_use_credential`.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseFormDescriptor, SingleUseWrapperConstructorParamsOverrides,
    SingleUseWrapperError, build_public_single_use_wrapper,
};
use protocol_products::credential_forms::{CredentialForm, IdentityScope};

use crate::discrete_gaussian::{
    DiscreteGaussianEngineConstructorParamsOverrides, MAX_DOMAIN_TAG_BYTE_LENGTH,
    build_discrete_gaussian_engine,
};
use crate::mp12_trapdoor::{
    Mp12TrapdoorEngineConstructorParamsOverrides, build_mp12_trapdoor_engine,
};
use crate::ntt_ring::{LatticeRingEngineConstructorParamsOverrides, build_lattice_ring_engine};

use super::{
    C12MpCredentialConstructorParamsOverrides, C12MpEvaluatedInvariants,
    C12MpIssuanceSecretConstructorParamsOverrides, C12MpKemEngineConstructorParamsOverrides,
    C12MpKemError, C12MpReissuePurpose, C12MpReissueRecoveryErrorConstructorParamsOverrides,
    C12MpSingleUseCoinErrorConstructorParamsOverrides, CheckCredentialParamsOverrides,
    CheckCredentialPayloadOverrides, IC12MpKemCapability, IssueCredentialParamsOverrides,
    IssueCredentialPayloadOverrides, PackSingleUseCredentialERestParamsOverrides,
    PackSingleUseCredentialERestPayloadOverrides, RecoveredReissueInputsOverrides,
    ReissueCredentialParamsOverrides, ReissueCredentialPayloadOverrides,
    ReissueSingleUseCredentialParamsOverrides, ReissueSingleUseCredentialPayloadOverrides,
    SetupC12MpParamsOverrides, SetupC12MpPayloadOverrides, build_c12_mp_credential,
    build_c12_mp_issuance_secret, build_c12_mp_kem_engine, build_c12_mp_public_parameters,
    build_c12_mp_reissue_recovery_error, build_c12_mp_single_use_coin_error,
    build_check_credential_params, build_check_credential_payload, build_issue_credential_params,
    build_issue_credential_payload, build_pack_single_use_credential_e_rest_params,
    build_pack_single_use_credential_e_rest_payload, build_recovered_reissue_inputs,
    build_reissue_credential_params, build_reissue_credential_payload,
    build_reissue_single_use_credential_params, build_reissue_single_use_credential_payload,
    build_setup_c12_mp_params, build_setup_c12_mp_payload,
};

/// Covers: CD-08, CR-08, E93, E94, R09, BRANCH-ISSUE-REFUSAL-RECOVERED, BRANCH-ISSUE-SUCCESS-COMMITTED, BRANCH-REISSUE-SCOPE-GRANT-OR-INPUT-REFUSAL-RECOVERED, BRANCH-REISSUE-ERASED-RZ-SUCCESS-COMMITTED, BRANCH-REISSUE-PLANTED-BEZOUT-SUCCESS-COMMITTED
/// Contract: issue and multi-hop 1D coset reissue preserve exact integer invariants (Phi_1, Phi_2 on ErasedRz; w_perp on PlantedBezout) across multiple hops while enforcing CD-08 HolderAssistedGrant refusal on EntitlementScope and recovering unconsumed coins on pre-effect failure.
/// Arrange: E93 Cat3Asset, E94 Cat3Asset, and Cat5 AlternativeDDualEntitlement setups, plus mismatched issuance secret, oversized domain_tag, mismatched IdentityScope, and HolderAssistedGrant on EntitlementScope.
/// Act: issue and run 2-hop reissue across E93 and E94, attempt HolderAssistedGrant on AlternativeDDualEntitlement, and trigger issue/reissue pre-effect refusals.
/// Assert: multi-hop reissued credentials differ from predecessors while keeping Phi_1, Phi_2, and w_perp identically equal over Z, Entitlement grant refuses with HolderAssistedGrantRefusedForScope, and all pre-effect refusals match whole expected C12MpSingleUseCoinError values and recover their SingleUseWrapper coins intact.
#[test]
fn issue_and_multihop_reissue_preserve_exact_z_invariants_and_gate_cd08_grants() {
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
    let e93_iss =
        build_c12_mp_issuance_secret(C12MpIssuanceSecretConstructorParamsOverrides::default());

    let e94_desc = super::mock_kem_ops::build_compact_e94_cat3_descriptor();
    let e94_setup = engine
        .setup(
            build_setup_c12_mp_params(SetupC12MpParamsOverrides {
                descriptor: Some(e94_desc),
            }),
            build_setup_c12_mp_payload(SetupC12MpPayloadOverrides::default()),
        )
        .expect("E94 setup valid");

    let alt_d_desc = super::mock_kem_ops::build_compact_cat5_descriptor(
        CredentialForm::AlternativeDDualEntitlement,
    );
    let alt_d_setup = engine
        .setup(
            build_setup_c12_mp_params(SetupC12MpParamsOverrides {
                descriptor: Some(alt_d_desc),
            }),
            build_setup_c12_mp_payload(SetupC12MpPayloadOverrides::default()),
        )
        .expect("Alternative D setup valid");
    let alt_d_issued = engine
        .issue(
            build_issue_credential_params(IssueCredentialParamsOverrides),
            build_issue_credential_payload(
                &alt_d_setup.public_parameters,
                &alt_d_setup.issuance_secret,
                IssueCredentialPayloadOverrides::default(),
            ),
        )
        .expect("Alternative D issue valid");

    let oversized_tag = vec![b'x'; MAX_DOMAIN_TAG_BYTE_LENGTH + 1];
    let expected_issue_coin = super::mock::build_default_secret_coin(0x42);
    let expected_reissue_coin = super::mock::build_default_secret_coin(0x53);

    // Act
    let e93_h0 = engine
        .issue(
            build_issue_credential_params(IssueCredentialParamsOverrides),
            build_issue_credential_payload(
                &e93_pp,
                &e93_iss,
                IssueCredentialPayloadOverrides::default(),
            ),
        )
        .expect("E93 issue valid");
    let e93_h1 = engine
        .reissue(
            build_reissue_credential_params(ReissueCredentialParamsOverrides::default()),
            build_reissue_credential_payload(
                &e93_pp,
                &e93_h0.credential,
                ReissueCredentialPayloadOverrides::default(),
            ),
        )
        .expect("E93 hop 1 valid");
    let e93_h2 = engine
        .reissue(
            build_reissue_credential_params(ReissueCredentialParamsOverrides {
                identity_scope: Some(IdentityScope::Asset),
                purpose: Some(C12MpReissuePurpose::HolderAssistedGrant),
            }),
            build_reissue_credential_payload(
                &e93_pp,
                &e93_h1.credential,
                ReissueCredentialPayloadOverrides::default(),
            ),
        )
        .expect("E93 asset grant hop 2 valid");

    let e94_h0 = engine
        .issue(
            build_issue_credential_params(IssueCredentialParamsOverrides),
            build_issue_credential_payload(
                &e94_setup.public_parameters,
                &e94_setup.issuance_secret,
                IssueCredentialPayloadOverrides::default(),
            ),
        )
        .expect("E94 issue valid");
    let e94_h1 = engine
        .reissue(
            build_reissue_credential_params(ReissueCredentialParamsOverrides::default()),
            build_reissue_credential_payload(
                &e94_setup.public_parameters,
                &e94_h0.credential,
                ReissueCredentialPayloadOverrides::default(),
            ),
        )
        .expect("E94 hop 1 valid");
    let e94_h2 = engine
        .reissue(
            build_reissue_credential_params(ReissueCredentialParamsOverrides::default()),
            build_reissue_credential_payload(
                &e94_setup.public_parameters,
                &e94_h1.credential,
                ReissueCredentialPayloadOverrides::default(),
            ),
        )
        .expect("E94 hop 2 valid");

    let err_issue_mismatch = engine
        .issue(
            build_issue_credential_params(IssueCredentialParamsOverrides),
            build_issue_credential_payload(
                &e93_pp,
                &e94_setup.issuance_secret,
                IssueCredentialPayloadOverrides::default(),
            ),
        )
        .expect_err("mismatched issuance_secret refused");
    let err_issue_tag = engine
        .issue(
            build_issue_credential_params(IssueCredentialParamsOverrides),
            build_issue_credential_payload(
                &e93_pp,
                &e93_iss,
                IssueCredentialPayloadOverrides {
                    domain_tag: Some(&oversized_tag),
                    ..IssueCredentialPayloadOverrides::default()
                },
            ),
        )
        .expect_err("oversized domain_tag refused");
    let err_scope_mismatch = engine
        .reissue(
            build_reissue_credential_params(ReissueCredentialParamsOverrides {
                identity_scope: Some(IdentityScope::Entitlement),
                purpose: Some(C12MpReissuePurpose::TransferOrResale),
            }),
            build_reissue_credential_payload(
                &e93_pp,
                &e93_h0.credential,
                ReissueCredentialPayloadOverrides::default(),
            ),
        )
        .expect_err("wrong IdentityScope refused");
    let err_cd08 = engine
        .reissue(
            build_reissue_credential_params(ReissueCredentialParamsOverrides {
                identity_scope: Some(IdentityScope::Entitlement),
                purpose: Some(C12MpReissuePurpose::HolderAssistedGrant),
            }),
            build_reissue_credential_payload(
                &alt_d_setup.public_parameters,
                &alt_d_issued.credential,
                ReissueCredentialPayloadOverrides::default(),
            ),
        )
        .expect_err("CD-08 entitlement grant refused");

    // Assert
    let r_e93_0 = engine
        .check_credential(
            build_check_credential_params(CheckCredentialParamsOverrides),
            build_check_credential_payload(
                &e93_pp,
                &e93_h0.credential,
                CheckCredentialPayloadOverrides,
            ),
        )
        .expect("e93 h0 valid")
        .reconstructed;
    let r_e93_2 = engine
        .check_credential(
            build_check_credential_params(CheckCredentialParamsOverrides),
            build_check_credential_payload(
                &e93_pp,
                &e93_h2.credential,
                CheckCredentialPayloadOverrides,
            ),
        )
        .expect("e93 h2 valid")
        .reconstructed;
    let erased_matched = match (
        r_e93_0.evaluated_invariants(),
        r_e93_2.evaluated_invariants(),
    ) {
        (
            C12MpEvaluatedInvariants::ErasedRz {
                phi1: p1_0,
                phi2: p2_0,
                ..
            },
            C12MpEvaluatedInvariants::ErasedRz {
                phi1: p1_2,
                phi2: p2_2,
                ..
            },
        ) => p1_0 == p1_2 && p2_0 == p2_2,
        (
            C12MpEvaluatedInvariants::ErasedRz { .. },
            C12MpEvaluatedInvariants::PlantedBezout { .. },
        )
        | (
            C12MpEvaluatedInvariants::PlantedBezout { .. },
            C12MpEvaluatedInvariants::ErasedRz { .. },
        )
        | (
            C12MpEvaluatedInvariants::PlantedBezout { .. },
            C12MpEvaluatedInvariants::PlantedBezout { .. },
        ) => false,
    };
    assert!(erased_matched);

    let r_e94_0 = engine
        .check_credential(
            build_check_credential_params(CheckCredentialParamsOverrides),
            build_check_credential_payload(
                &e94_setup.public_parameters,
                &e94_h0.credential,
                CheckCredentialPayloadOverrides,
            ),
        )
        .expect("e94 h0 valid")
        .reconstructed;
    let r_e94_2 = engine
        .check_credential(
            build_check_credential_params(CheckCredentialParamsOverrides),
            build_check_credential_payload(
                &e94_setup.public_parameters,
                &e94_h2.credential,
                CheckCredentialPayloadOverrides,
            ),
        )
        .expect("e94 h2 valid")
        .reconstructed;
    assert_eq!(
        r_e94_0.evaluated_invariants(),
        r_e94_2.evaluated_invariants()
    );
    assert_ne!(e93_h0.credential, e93_h1.credential);
    assert_ne!(e93_h1.credential, e93_h2.credential);
    assert_ne!(e94_h0.credential, e94_h1.credential);
    assert_ne!(e94_h1.credential, e94_h2.credential);

    assert_eq!(
        err_issue_mismatch,
        build_c12_mp_single_use_coin_error(C12MpSingleUseCoinErrorConstructorParamsOverrides {
            reason: Some(C12MpKemError::ParameterDescriptorMismatch),
            unconsumed_coin: Some(super::mock::build_default_secret_coin(0x42)),
        })
    );
    assert_eq!(
        err_issue_mismatch.into_unconsumed_coin(),
        expected_issue_coin
    );
    assert_eq!(
        err_issue_tag,
        build_c12_mp_single_use_coin_error(C12MpSingleUseCoinErrorConstructorParamsOverrides {
            reason: Some(C12MpKemError::DomainTagExceedsMaximum {
                max_byte_length: MAX_DOMAIN_TAG_BYTE_LENGTH,
                actual_byte_length: MAX_DOMAIN_TAG_BYTE_LENGTH + 1,
            }),
            unconsumed_coin: Some(super::mock::build_default_secret_coin(0x42)),
        })
    );
    assert_eq!(err_issue_tag.into_unconsumed_coin(), expected_issue_coin);
    assert_eq!(
        err_scope_mismatch,
        build_c12_mp_single_use_coin_error(C12MpSingleUseCoinErrorConstructorParamsOverrides {
            reason: Some(C12MpKemError::IdentityScopeMismatch {
                expected_scope: IdentityScope::Asset,
                actual_scope: IdentityScope::Entitlement,
            }),
            unconsumed_coin: Some(super::mock::build_default_secret_coin(0x53)),
        })
    );
    assert_eq!(
        err_scope_mismatch.into_unconsumed_coin(),
        expected_reissue_coin
    );
    assert_eq!(
        err_cd08,
        build_c12_mp_single_use_coin_error(C12MpSingleUseCoinErrorConstructorParamsOverrides {
            reason: Some(C12MpKemError::HolderAssistedGrantRefusedForScope {
                scope: IdentityScope::Entitlement,
            }),
            unconsumed_coin: Some(super::mock::build_default_secret_coin(0x53)),
        })
    );
    assert_eq!(err_cd08.into_unconsumed_coin(), expected_reissue_coin);
} // issue_and_multihop_reissue_preserve_exact_z_invariants_and_gate_cd08_grants

/// Covers: CD-08, CR-08, R09, BRANCH-REISSUE-SINGLE-USE-CREDENTIAL-REFUSAL-RECOVERED, BRANCH-REISSUE-SINGLE-USE-CREDENTIAL-SUCCESS-COMMITTED
/// Contract: reissue_single_use_credential non-consumingly inspects single_use_credential, enforces CD-08 scope/grant gates, commits single_use_credential under OutputEmission or HolderAssistedGrantEmission on success, and recovers both move-only wrappers intact inside C12MpReissueRecoveryError on any pre-effect failure.
/// Arrange: Asset-scoped and AlternativeDDualEntitlement public parameters, scoped single-use credentials, and an Unscoped single-use credential form mismatch.
/// Act: invoke reissue_single_use_credential for Asset HolderAssistedGrant, Entitlement HolderAssistedGrant (then recover and rerun TransferOrResale), and mismatched Unscoped wrapper.
/// Assert: Asset grant commits under HolderAssistedGrantEmission and OutputEmission, Entitlement grant and form mismatch match whole expected C12MpReissueRecoveryError values and recover both wrappers intact, and recovered Entitlement wrappers succeed on TransferOrResale under OutputEmission.
#[test]
fn reissue_single_use_credential_commits_by_purpose_and_recovers_both_wrappers_on_refusal() {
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
    let asset_pp = build_c12_mp_public_parameters(
        super::C12MpPublicParametersConstructorParamsOverrides::default(),
    );
    let asset_cred = build_c12_mp_credential(C12MpCredentialConstructorParamsOverrides::default());
    let asset_su_cred = engine
        .pack_single_use_credential_e_rest(
            build_pack_single_use_credential_e_rest_params(
                PackSingleUseCredentialERestParamsOverrides,
            ),
            build_pack_single_use_credential_e_rest_payload(
                &asset_cred,
                PackSingleUseCredentialERestPayloadOverrides,
            ),
        )
        .expect("pack asset single-use cred")
        .single_use_wrapper;

    let alt_d_desc = super::mock_kem_ops::build_compact_cat5_descriptor(
        CredentialForm::AlternativeDDualEntitlement,
    );
    let alt_d_setup = engine
        .setup(
            build_setup_c12_mp_params(SetupC12MpParamsOverrides {
                descriptor: Some(alt_d_desc),
            }),
            build_setup_c12_mp_payload(SetupC12MpPayloadOverrides::default()),
        )
        .expect("alt d setup");
    let alt_d_issued = engine
        .issue(
            build_issue_credential_params(IssueCredentialParamsOverrides),
            build_issue_credential_payload(
                &alt_d_setup.public_parameters,
                &alt_d_setup.issuance_secret,
                IssueCredentialPayloadOverrides::default(),
            ),
        )
        .expect("alt d issue");
    let alt_d_su_cred = engine
        .pack_single_use_credential_e_rest(
            build_pack_single_use_credential_e_rest_params(
                PackSingleUseCredentialERestParamsOverrides,
            ),
            build_pack_single_use_credential_e_rest_payload(
                &alt_d_issued.credential,
                PackSingleUseCredentialERestPayloadOverrides,
            ),
        )
        .expect("pack alt d single-use cred")
        .single_use_wrapper;
    let expected_alt_d_su_cred = engine
        .pack_single_use_credential_e_rest(
            build_pack_single_use_credential_e_rest_params(
                PackSingleUseCredentialERestParamsOverrides,
            ),
            build_pack_single_use_credential_e_rest_payload(
                &alt_d_issued.credential,
                PackSingleUseCredentialERestPayloadOverrides,
            ),
        )
        .expect("pack expected alt d single-use cred")
        .single_use_wrapper;

    let wrong_su_wrapper =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default());
    let expected_wrong_su =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default());
    let expected_bad_form_coin = super::mock::build_default_secret_coin(0x54);
    let expected_cred_form = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: 14_720,
        },
    };
    let expected_ent_refusal =
        build_c12_mp_reissue_recovery_error(C12MpReissueRecoveryErrorConstructorParamsOverrides {
            reason: Some(C12MpKemError::HolderAssistedGrantRefusedForScope {
                scope: IdentityScope::Entitlement,
            }),
            unconsumed: Some(build_recovered_reissue_inputs(
                RecoveredReissueInputsOverrides {
                    single_use_credential: Some(expected_alt_d_su_cred),
                    reissue_coin: Some(super::mock::build_default_secret_coin(0x54)),
                },
            )),
        });
    let expected_bad_form_refusal =
        build_c12_mp_reissue_recovery_error(C12MpReissueRecoveryErrorConstructorParamsOverrides {
            reason: Some(C12MpKemError::SingleUseWrapper(
                SingleUseWrapperError::ReceiptFormMismatch {
                    expected_form: expected_cred_form,
                    actual_form: expected_wrong_su.form_descriptor(),
                },
            )),
            unconsumed: Some(build_recovered_reissue_inputs(
                RecoveredReissueInputsOverrides {
                    single_use_credential: Some(build_public_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides::default(),
                    )),
                    reissue_coin: Some(super::mock::build_default_secret_coin(0x54)),
                },
            )),
        });

    // Act
    let asset_grant = engine
        .reissue_single_use_credential(
            build_reissue_single_use_credential_params(ReissueSingleUseCredentialParamsOverrides {
                identity_scope: Some(IdentityScope::Asset),
                purpose: Some(C12MpReissuePurpose::HolderAssistedGrant),
            }),
            build_reissue_single_use_credential_payload(
                &asset_pp,
                ReissueSingleUseCredentialPayloadOverrides {
                    single_use_credential: Some(asset_su_cred),
                    ..ReissueSingleUseCredentialPayloadOverrides::default()
                },
            ),
        )
        .expect("asset HolderAssistedGrant succeeds");

    let ent_refusal = engine
        .reissue_single_use_credential(
            build_reissue_single_use_credential_params(ReissueSingleUseCredentialParamsOverrides {
                identity_scope: Some(IdentityScope::Entitlement),
                purpose: Some(C12MpReissuePurpose::HolderAssistedGrant),
            }),
            build_reissue_single_use_credential_payload(
                &alt_d_setup.public_parameters,
                ReissueSingleUseCredentialPayloadOverrides {
                    single_use_credential: Some(alt_d_su_cred),
                    ..ReissueSingleUseCredentialPayloadOverrides::default()
                },
            ),
        )
        .expect_err("entitlement HolderAssistedGrant must refuse");
    let ent_refusal_matches = ent_refusal == expected_ent_refusal;
    let recovered_ent = ent_refusal.into_unconsumed();
    let ent_transfer = engine
        .reissue_single_use_credential(
            build_reissue_single_use_credential_params(ReissueSingleUseCredentialParamsOverrides {
                identity_scope: Some(IdentityScope::Entitlement),
                purpose: Some(C12MpReissuePurpose::TransferOrResale),
            }),
            build_reissue_single_use_credential_payload(
                &alt_d_setup.public_parameters,
                ReissueSingleUseCredentialPayloadOverrides {
                    single_use_credential: Some(recovered_ent.single_use_credential),
                    reissue_coin: Some(recovered_ent.reissue_coin),
                    ..ReissueSingleUseCredentialPayloadOverrides::default()
                },
            ),
        )
        .expect("recovered entitlement wrappers succeed on TransferOrResale");

    let bad_form_refusal = engine
        .reissue_single_use_credential(
            build_reissue_single_use_credential_params(
                ReissueSingleUseCredentialParamsOverrides::default(),
            ),
            build_reissue_single_use_credential_payload(
                &asset_pp,
                ReissueSingleUseCredentialPayloadOverrides {
                    single_use_credential: Some(wrong_su_wrapper),
                    ..ReissueSingleUseCredentialPayloadOverrides::default()
                },
            ),
        )
        .expect_err("public single_use_credential refused");

    // Assert
    assert_eq!(
        asset_grant.credential_commit_receipt.commit_mode,
        SingleUseCommitMode::HolderAssistedGrantEmission
    );
    assert_eq!(
        asset_grant.coin_commit_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
    assert!(ent_refusal_matches);
    assert_eq!(
        ent_transfer.credential_commit_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
    assert_eq!(bad_form_refusal, expected_bad_form_refusal);
    let recovered_bad = bad_form_refusal.into_unconsumed();
    assert_eq!(recovered_bad.single_use_credential, expected_wrong_su);
    assert_eq!(recovered_bad.reissue_coin, expected_bad_form_coin);
} // reissue_single_use_credential_commits_by_purpose_and_recovers_both_wrappers_on_refusal
