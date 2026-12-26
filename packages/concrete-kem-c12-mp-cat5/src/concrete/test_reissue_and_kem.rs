//! Unit tests for [`super::C12MpCat5Kem`] `IKemPort::reissue` (`CD-08`, `CR-08`, `E93`, `R09`).

#![allow(clippy::expect_used)]

use std::pin::pin;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use entropy_port::error::{EntropyDisposition, EntropyError, EntropyMemberSourceParams};
use entropy_port::port_substitute::{EntropySubstituteFaultKind, EntropySubstituteMemberError};
use kem_port::declaration::{
    KemCrossSlotRelation, KemInputSlot, KemOperation, KemStagePlanParamsOverrides,
    build_kem_stage_plan_params,
};
use kem_port::error::{KemError, KemUnconsumedInput};
use kem_port::port::{
    IKemPort, KemAssetIdentityBindingOverrides, KemIdentityBinding, KemIssueInputOverrides,
    KemIssueParamsOverrides, KemIssuePayloadOverrides, KemPublisherSetupSeedOverrides,
    KemReissueInputOverrides, KemReissueParamsOverrides, KemReissuePayloadOverrides,
    KemSetupInputOverrides, KemSetupParamsOverrides, KemSetupPayloadOverrides, KemSetupSeedSource,
    build_kem_asset_identity_binding, build_kem_issue_input, build_kem_issue_params,
    build_kem_issue_payload, build_kem_publisher_setup_seed, build_kem_reissue_input,
    build_kem_reissue_params, build_kem_reissue_payload, build_kem_setup_input,
    build_kem_setup_params, build_kem_setup_payload,
};
use protocol_products::credential_forms::{
    C12MpCredentialMaterialViewOverrides, CredentialProductFormDescriptor,
    CredentialProductReceiptParams, CredentialView, IdentityScope, ReissueWitnessFormDescriptor,
    ReissueWitnessProductReceiptParams, SingleUseCredentialProductConstructorParamsOverrides,
    WitnessOrigin, build_c12_mp_credential_material_view, build_single_use_credential_product,
};
use protocol_products::delivery_statements::DeliveryPurpose;

use crate::error::{C12MpCat5AlgebraicReason, C12MpCat5Error, C12MpCat5RefusalDetail};

use super::test::{
    WiredHashingCollaborator, WiredKdfCollaborator, build_unavailable_entropy_deps,
    distinct_digest, poll_ready, real_hashing_deps, real_kdf_deps,
};
use super::{
    C12MpCat5KemConstructorParamsOverrides, C12MpCat5ParameterProfile, build_c12_mp_cat5_kem,
};

/// Covers: CD-08, CR-08@v3, E93, R09, BRANCH-REISSUE-PRE-DECODE-SCOPE-GRANT-OR-SLOT-REFUSAL@v2, BRANCH-REISSUE-RECEIPT-BINDING-OR-CREDENTIAL-INVARIANT-REFUSAL, BRANCH-REISSUE-INNER-COLLABORATOR-OR-PRE-COMMIT-FAILURE, BRANCH-REISSUE-SUCCESS-COMMITTED@v2
/// Contract: IKemPort::reissue enforces CD-08 Entitlement Grant refusal, cross-slot ParameterSetDigest binding, credential head/invariant checks, and inner collaborator failure recovery while returning SingleUseCredentialProduct unconsumed by move, and succeeds across multi-hop Resale and Asset Grant reissuance with constant compact e_rest size.
/// Arrange: SubgaussianFo C12MpCat5Kem with setup + issued credential, plus Entitlement Grant, mismatched digest, corrupt e_rest, unavailable-entropy concrete, and multi-hop Resale -> Asset Grant inputs.
/// Act: execute every reissue refusal recovering SingleUseCredentialProduct by move, then execute Resale hop and Asset Grant hop.
/// Assert: every refusal matches whole expected outer KemError (including nested collaborator sources) and recovers intact SingleUseCredentialProduct in constant time, Resale commits OutputEmission, Asset Grant commits HolderAssistedGrantEmission, and e_rest byte length stays constant across hops.
#[test]
fn reissue_enforces_refusals_recovery_and_constant_size_multi_hop_resale_and_grant() {
    // Arrange
    let WiredHashingCollaborator {
        declaration: hashing_decl,
        call_deps: hashing_deps,
    } = real_hashing_deps();
    let WiredKdfCollaborator {
        declaration: kdf_decl,
        call_deps: kdf_deps,
    } = real_kdf_deps();
    let kem = build_c12_mp_cat5_kem(
        hashing_deps.clone(),
        kdf_deps.clone(),
        C12MpCat5KemConstructorParamsOverrides {
            parameter_profile: Some(C12MpCat5ParameterProfile::SubgaussianFo),
            hashing_declaration: Some(hashing_decl.clone()),
            kdf_declaration: Some(kdf_decl.clone()),
            ..C12MpCat5KemConstructorParamsOverrides::default()
        },
    );
    let ent_fail_kem = build_c12_mp_cat5_kem(
        hashing_deps,
        kdf_deps,
        C12MpCat5KemConstructorParamsOverrides {
            entropy_call_deps: Some(build_unavailable_entropy_deps()),
            hashing_declaration: Some(hashing_decl),
            kdf_declaration: Some(kdf_decl),
            ..C12MpCat5KemConstructorParamsOverrides::default()
        },
    );
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let binding = KemIdentityBinding::AssetDeployment(build_kem_asset_identity_binding(
        KemAssetIdentityBindingOverrides::default(),
    ));
    let resale_params = build_kem_reissue_params(KemReissueParamsOverrides::default());
    let entitlement_grant_params = build_kem_reissue_params(KemReissueParamsOverrides {
        plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
            operation: Some(KemOperation::Reissue),
            identity_scope: Some(IdentityScope::Entitlement),
            delivery_purpose: Some(Some(DeliveryPurpose::Grant)),
        })),
    });
    let asset_grant_params = build_kem_reissue_params(KemReissueParamsOverrides {
        plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
            operation: Some(KemOperation::Reissue),
            identity_scope: Some(IdentityScope::Asset),
            delivery_purpose: Some(Some(DeliveryPurpose::Grant)),
        })),
    });

    let setup_out = poll_ready(pin!(kem.setup(
        build_kem_setup_params(KemSetupParamsOverrides::default()),
        build_kem_setup_payload(KemSetupPayloadOverrides {
            idempotency_key: Some(key),
            input: Some(build_kem_setup_input(KemSetupInputOverrides {
                seed_source: Some(KemSetupSeedSource::PublisherDerived(
                    build_kem_publisher_setup_seed(KemPublisherSetupSeedOverrides::default()),
                )),
            })),
        }),
    )))
    .expect("setup must succeed");
    let issue_out = poll_ready(pin!(kem.issue(
        build_kem_issue_params(KemIssueParamsOverrides::default()),
        build_kem_issue_payload(KemIssuePayloadOverrides {
            idempotency_key: Some(key),
            input: Some(build_kem_issue_input(KemIssueInputOverrides {
                parameter_set: Some(setup_out.parameter_set.clone()),
                issuance_secret: Some(setup_out.issuance_secret),
                identity_binding: Some(binding.clone()),
            })),
        }),
    )))
    .expect("issue must succeed");

    let make_expected_su_cred = || {
        issue_out
            .issued_credential
            .clone()
            .into_single_use()
            .expect("issued credential transitions into SingleUseCredentialProduct")
    };
    let CredentialView::C12MpCat5Asset(cred_mat) = issue_out
        .issued_credential
        .decode_receipt(CredentialProductReceiptParams {
            accepted_form: CredentialProductFormDescriptor::C12MpCat5Asset,
        })
        .expect("issued credential decodes")
    else {
        panic!("expected C12MpCat5Asset credential");
    };
    let initial_e_rest_len = cred_mat.e_rest.expose_secret_bytes().len();
    let make_wrong_digest_cred = || {
        build_single_use_credential_product(SingleUseCredentialProductConstructorParamsOverrides {
            form_descriptor: Some(CredentialProductFormDescriptor::C12MpCat5Asset),
            view: Some(CredentialView::C12MpCat5Asset(
                build_c12_mp_credential_material_view(C12MpCredentialMaterialViewOverrides {
                    parameter_set_digest: Some(distinct_digest(&cred_mat.parameter_set_digest)),
                    e_rest: Some(cred_mat.e_rest.clone()),
                }),
            )),
        })
    };
    let mut bad_e_rest_bytes = cred_mat.e_rest.expose_secret_bytes().to_vec();
    bad_e_rest_bytes[0] ^= 0xFF;
    let make_corrupt_cred = || {
        build_single_use_credential_product(SingleUseCredentialProductConstructorParamsOverrides {
            form_descriptor: Some(CredentialProductFormDescriptor::C12MpCat5Asset),
            view: Some(CredentialView::C12MpCat5Asset(
                build_c12_mp_credential_material_view(C12MpCredentialMaterialViewOverrides {
                    parameter_set_digest: Some(cred_mat.parameter_set_digest.clone()),
                    e_rest: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::DecryptedCredential {
                                declared_byte_length: bad_e_rest_bytes.len(),
                            }),
                            secret_bytes: Some(bad_e_rest_bytes.clone()),
                        },
                    )),
                }),
            )),
        })
    };

    // Act
    let grant_ent_err = poll_ready(pin!(kem.reissue(
        entitlement_grant_params,
        build_kem_reissue_payload(KemReissuePayloadOverrides {
            idempotency_key: Some(key),
            input: Some(build_kem_reissue_input(KemReissueInputOverrides {
                parameter_set: Some(setup_out.parameter_set.clone()),
                source_credential: Some(make_expected_su_cred()),
                identity_binding: Some(binding.clone()),
            })),
        }),
    )))
    .expect_err("CD-08 Entitlement Grant must be refused pre-decode");
    let grant_ent_outer_matches = grant_ent_err
        == KemError::from_receipt_form_refusal(
            KemOperation::Reissue,
            None,
            Some(KemUnconsumedInput::Credential(make_expected_su_cred())),
        );
    let su_cred_after_grant_refusal = grant_ent_err
        .into_unconsumed_single_use()
        .expect("CD-08 refusal must recover SingleUseCredentialProduct")
        .try_into_credential()
        .expect("unconsumed input must be Credential");

    let reissue_cross_err = poll_ready(pin!(kem.reissue(
        resale_params,
        build_kem_reissue_payload(KemReissuePayloadOverrides {
            idempotency_key: Some(key),
            input: Some(build_kem_reissue_input(KemReissueInputOverrides {
                parameter_set: Some(setup_out.parameter_set.clone()),
                source_credential: Some(make_wrong_digest_cred()),
                identity_binding: Some(binding.clone()),
            })),
        }),
    )))
    .expect_err("cross-slot digest mismatch must fail reissue");
    let expected_cross_detail = C12MpCat5RefusalDetail::CrossSlotBinding {
        operation: KemOperation::Reissue,
        relation: KemCrossSlotRelation::MatchingParameterSetDigestAndIdentityScope,
        slot: KemInputSlot::SourceCredential,
    };
    let cross_outer_matches = reissue_cross_err
        == C12MpCat5Error::from(expected_cross_detail).into_kem_error(Some(
            KemUnconsumedInput::Credential(make_wrong_digest_cred()),
        ));
    let cross_member_matches = C12MpCat5Error::recover_from_kem_error(&reissue_cross_err)
        == Some(&C12MpCat5Error::from(expected_cross_detail));
    let recovered_wrong_digest_cred = reissue_cross_err
        .into_unconsumed_single_use()
        .expect("cross-slot refusal must recover SingleUseCredentialProduct")
        .try_into_credential()
        .expect("unconsumed input must be Credential");

    let corrupt_cred_err = poll_ready(pin!(kem.reissue(
        resale_params,
        build_kem_reissue_payload(KemReissuePayloadOverrides {
            idempotency_key: Some(key),
            input: Some(build_kem_reissue_input(KemReissueInputOverrides {
                parameter_set: Some(setup_out.parameter_set.clone()),
                source_credential: Some(make_corrupt_cred()),
                identity_binding: Some(binding.clone()),
            })),
        }),
    )))
    .expect_err("corrupt e_rest must fail reissue invariant check");
    let expected_corrupt_detail = C12MpCat5RefusalDetail::AlgebraicInvariant {
        operation: KemOperation::Reissue,
        reason: C12MpCat5AlgebraicReason::CredentialHeadReconstruction,
    };
    let corrupt_outer_matches = corrupt_cred_err
        == C12MpCat5Error::from(expected_corrupt_detail)
            .into_kem_error(Some(KemUnconsumedInput::Credential(make_corrupt_cred())));
    let corrupt_member_matches = C12MpCat5Error::recover_from_kem_error(&corrupt_cred_err)
        == Some(&C12MpCat5Error::from(expected_corrupt_detail));
    let recovered_corrupt_cred = corrupt_cred_err
        .into_unconsumed_single_use()
        .expect("corrupt credential refusal must recover SingleUseCredentialProduct")
        .try_into_credential()
        .expect("unconsumed input must be Credential");

    let reissue_ent_err = poll_ready(pin!(ent_fail_kem.reissue(
        resale_params,
        build_kem_reissue_payload(KemReissuePayloadOverrides {
            idempotency_key: Some(key),
            input: Some(build_kem_reissue_input(KemReissueInputOverrides {
                parameter_set: Some(setup_out.parameter_set.clone()),
                source_credential: Some(su_cred_after_grant_refusal),
                identity_binding: Some(binding.clone()),
            })),
        }),
    )))
    .expect_err("unavailable entropy must fail reissue and recover source_credential");
    let expected_ent_fault = EntropySubstituteMemberError::InjectedFault {
        fault: EntropySubstituteFaultKind::OsSourceUnavailable,
        call_index: 0,
    };
    let ent_outer_matches = reissue_ent_err
        == C12MpCat5Error::from(EntropyError::from_member_source(
            EntropyMemberSourceParams {
                disposition: EntropyDisposition::PreEffectFailure,
                source: expected_ent_fault,
            },
        ))
        .into_kem_error(Some(
            KemUnconsumedInput::Credential(make_expected_su_cred()),
        ));
    let ent_member_matches = C12MpCat5Error::recover_from_kem_error(&reissue_ent_err)
        == Some(&C12MpCat5Error::from(EntropyError::from_member_source(
            EntropyMemberSourceParams {
                disposition: EntropyDisposition::PreEffectFailure,
                source: expected_ent_fault,
            },
        )));
    let ent_nested_matches = C12MpCat5Error::recover_from_kem_error(&reissue_ent_err)
        .and_then(C12MpCat5Error::entropy_error)
        .and_then(EntropyError::downcast_member_source::<EntropySubstituteMemberError>)
        == Some(&expected_ent_fault);
    let su_cred_after_ent = reissue_ent_err
        .into_unconsumed_single_use()
        .expect("reissue entropy failure must recover SingleUseCredentialProduct")
        .try_into_credential()
        .expect("unconsumed input must be Credential");
    let su_cred_matches_baseline = su_cred_after_ent == make_expected_su_cred();

    let resale_hop = poll_ready(pin!(kem.reissue(
        resale_params,
        build_kem_reissue_payload(KemReissuePayloadOverrides {
            idempotency_key: Some(key),
            input: Some(build_kem_reissue_input(KemReissueInputOverrides {
                parameter_set: Some(setup_out.parameter_set.clone()),
                source_credential: Some(su_cred_after_ent),
                identity_binding: Some(binding.clone()),
            })),
        }),
    )))
    .expect("Resale reissue hop must succeed");
    let grant_hop_su = resale_hop
        .reissued_credential
        .into_single_use()
        .expect("Resale hop credential converts to SingleUseCredentialProduct");
    let grant_hop = poll_ready(pin!(kem.reissue(
        asset_grant_params,
        build_kem_reissue_payload(KemReissuePayloadOverrides {
            idempotency_key: Some(key),
            input: Some(build_kem_reissue_input(KemReissueInputOverrides {
                parameter_set: Some(setup_out.parameter_set.clone()),
                source_credential: Some(grant_hop_su),
                identity_binding: Some(binding),
            })),
        }),
    )))
    .expect("Asset Grant reissue hop must succeed");

    // Assert
    assert!(grant_ent_outer_matches);
    assert!(cross_outer_matches);
    assert!(cross_member_matches);
    assert_eq!(recovered_wrong_digest_cred, make_wrong_digest_cred());
    assert!(corrupt_outer_matches);
    assert!(corrupt_member_matches);
    assert_eq!(recovered_corrupt_cred, make_corrupt_cred());
    assert!(ent_outer_matches);
    assert!(ent_member_matches);
    assert!(ent_nested_matches);
    assert!(su_cred_matches_baseline);

    assert_eq!(
        resale_hop.source_credential_commit_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
    assert_eq!(
        resale_hop
            .reissue_witness
            .form_descriptor()
            .witness_origin(),
        WitnessOrigin::TransferReissue
    );
    let resale_wit = resale_hop
        .reissue_witness
        .decode_receipt(ReissueWitnessProductReceiptParams {
            accepted_form: ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer,
        })
        .expect("Resale hop transfer witness decodes");
    assert_eq!(
        resale_wit.parameter_set_digest(),
        &setup_out.parameter_set_digest
    );
    assert_eq!(
        grant_hop.source_credential_commit_receipt.commit_mode,
        SingleUseCommitMode::HolderAssistedGrantEmission
    );
    let CredentialView::C12MpCat5Asset(grant_mat) = grant_hop
        .reissued_credential
        .decode_receipt(CredentialProductReceiptParams {
            accepted_form: CredentialProductFormDescriptor::C12MpCat5Asset,
        })
        .expect("Asset Grant hop credential decodes")
    else {
        panic!("expected C12MpCat5Asset credential");
    };
    assert_eq!(
        grant_mat.e_rest.expose_secret_bytes().len(),
        initial_e_rest_len
    );
} // reissue_enforces_refusals_recovery_and_constant_size_multi_hop_resale_and_grant
