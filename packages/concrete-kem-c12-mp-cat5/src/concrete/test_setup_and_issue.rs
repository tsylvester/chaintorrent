//! Unit tests for [`super::C12MpCat5Kem`] deterministic `setup` and `IKemPort::issue` lifecycle branches (`CD-08`, `CR-08`, `E93`).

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
    IKemPort, KemAssetIdentityBindingOverrides, KemEntitlementIdentityBindingOverrides,
    KemIdentityBinding, KemIssueInputOverrides, KemIssueParamsOverrides, KemIssuePayloadOverrides,
    KemPublisherSetupSeedOverrides, KemSetupInputOverrides, KemSetupParamsOverrides,
    KemSetupPayloadOverrides, KemSetupSeedSource, build_kem_asset_identity_binding,
    build_kem_entitlement_identity_binding, build_kem_issue_input, build_kem_issue_params,
    build_kem_issue_payload, build_kem_publisher_setup_seed, build_kem_setup_input,
    build_kem_setup_params, build_kem_setup_payload,
};
use protocol_products::credential_forms::{
    C12MpIssuanceSecretMaterialViewOverrides, C12MpParameterSetMaterialViewOverrides,
    CredentialProductFormDescriptor, CredentialProductReceiptParams, IdentityScope,
    IssuanceSecretFormDescriptor, IssuanceSecretProductConstructorParamsOverrides,
    IssuanceSecretProductReceiptParams, IssuanceSecretView, ParameterSetFormDescriptor,
    ParameterSetProductConstructorParamsOverrides, ParameterSetProductReceiptParams,
    ParameterSetView, ReissueWitnessFormDescriptor, ReissueWitnessProductReceiptParams,
    WitnessOrigin, build_c12_mp_issuance_secret_material_view,
    build_c12_mp_parameter_set_material_view, build_issuance_secret_product,
    build_parameter_set_product,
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

/// Covers: CD-08, CR-08@v3, E93, BRANCH-SETUP-SUCCESS@v3, BRANCH-ISSUE-PRE-DECODE-RECEIPT-REFUSAL@v2, BRANCH-ISSUE-RECEIPT-BINDING-OR-TRAPDOOR-REFUSAL, BRANCH-ISSUE-INNER-COLLABORATOR-OR-PRE-COMMIT-FAILURE, BRANCH-ISSUE-SUCCESS-COMMITTED@v2
/// Contract: setup emits receipt-conforming C12MpCat5Asset products (deterministically for identical PublisherDerived seeds), issue enforces pre-decode refusal, cross-slot digest binding, parameter-set geometry, trapdoor geometry, and inner collaborator failure while returning IssuanceSecretProduct unconsumed by move, and valid Mint/Replacement issue commits incoming IssuanceSecretProduct once under OutputEmission while emitting retained_issuance_secret, memory-only issued_credential, and MintIssuance witness.
/// Arrange: real SubgaussianFo C12MpCat5Kem, a publisher-derived setup seed, an EntitlementToken binding, unavailable-entropy concrete, and Mint + Replacement issue parameters.
/// Act: execute setup twice with identical PublisherDerived seed, exercise every issue refusal branch recovering IssuanceSecretProduct by move, and execute valid Mint and Replacement issuances.
/// Assert: deterministic publisher-derived setup outputs match exactly, every issue refusal matches whole expected KemError (including nested collaborator sources) and recovers IssuanceSecretProduct unchanged in constant time, and valid Mint and Replacement issuances emit conforming C12MpCat5Asset products with OutputEmission commit receipts.
#[test]
fn setup_and_issue_lifecycle_determinism_refusals_and_single_use_recovery() {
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
    let setup_params = build_kem_setup_params(KemSetupParamsOverrides::default());
    let pub_seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::PublisherDerivationSeed {
            declared_byte_length: 64,
        }),
        secret_bytes: Some(vec![0x5B_u8; 64]),
    });
    let asset_binding = KemIdentityBinding::AssetDeployment(build_kem_asset_identity_binding(
        KemAssetIdentityBindingOverrides::default(),
    ));
    let entitlement_binding = KemIdentityBinding::EntitlementToken(
        build_kem_entitlement_identity_binding(KemEntitlementIdentityBindingOverrides::default()),
    );
    let mint_params = build_kem_issue_params(KemIssueParamsOverrides::default());
    let replacement_params = build_kem_issue_params(KemIssueParamsOverrides {
        plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
            operation: Some(KemOperation::Issue),
            identity_scope: Some(IdentityScope::Asset),
            delivery_purpose: Some(Some(DeliveryPurpose::Replacement)),
        })),
    });

    // Act
    let setup_a = poll_ready(pin!(kem.setup(
        setup_params,
        build_kem_setup_payload(KemSetupPayloadOverrides {
            idempotency_key: Some(key),
            input: Some(build_kem_setup_input(KemSetupInputOverrides {
                seed_source: Some(KemSetupSeedSource::PublisherDerived(
                    build_kem_publisher_setup_seed(KemPublisherSetupSeedOverrides {
                        asset_derivation_seed: Some(pub_seed.clone()),
                    }),
                )),
            })),
        }),
    )))
    .expect("publisher-derived setup A must succeed");
    let setup_b = poll_ready(pin!(kem.setup(
        setup_params,
        build_kem_setup_payload(KemSetupPayloadOverrides {
            idempotency_key: Some(key),
            input: Some(build_kem_setup_input(KemSetupInputOverrides {
                seed_source: Some(KemSetupSeedSource::PublisherDerived(
                    build_kem_publisher_setup_seed(KemPublisherSetupSeedOverrides {
                        asset_derivation_seed: Some(pub_seed.clone()),
                    }),
                )),
            })),
        }),
    )))
    .expect("publisher-derived setup B must succeed");
    let setup_c = poll_ready(pin!(kem.setup(
        setup_params,
        build_kem_setup_payload(KemSetupPayloadOverrides {
            idempotency_key: Some(key),
            input: Some(build_kem_setup_input(KemSetupInputOverrides {
                seed_source: Some(KemSetupSeedSource::PublisherDerived(
                    build_kem_publisher_setup_seed(KemPublisherSetupSeedOverrides {
                        asset_derivation_seed: Some(pub_seed),
                    }),
                )),
            })),
        }),
    )))
    .expect("publisher-derived setup C must succeed");

    let ParameterSetView::C12MpCat5Asset(ps_mat) = setup_a
        .parameter_set
        .decode_receipt(ParameterSetProductReceiptParams {
            accepted_form: ParameterSetFormDescriptor::C12MpCat5Asset,
        })
        .expect("emitted ParameterSetProduct passes receipt decode")
    else {
        panic!("expected C12MpCat5Asset parameter set");
    };

    let pre_decode_err = poll_ready(pin!(kem.issue(
        mint_params,
        build_kem_issue_payload(KemIssuePayloadOverrides {
            idempotency_key: Some(key),
            input: Some(build_kem_issue_input(KemIssueInputOverrides {
                parameter_set: Some(setup_a.parameter_set.clone()),
                issuance_secret: Some(setup_a.issuance_secret),
                identity_binding: Some(entitlement_binding),
            })),
        }),
    )))
    .expect_err("EntitlementToken binding on Asset issue must fail pre-decode");
    let pre_decode_matches_expected = pre_decode_err
        == KemError::from_receipt_form_refusal(
            KemOperation::Issue,
            Some(KemInputSlot::IdentityBinding),
            Some(KemUnconsumedInput::IssuanceSecret(setup_c.issuance_secret)),
        );
    let recovered_after_pre_decode = pre_decode_err
        .into_unconsumed_single_use()
        .expect("pre-decode issue refusal must recover IssuanceSecret")
        .try_into_issuance_secret()
        .expect("unconsumed input must be IssuanceSecret");

    let mismatched_ps =
        build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
            form_descriptor: Some(ParameterSetFormDescriptor::C12MpCat5Asset),
            view: Some(ParameterSetView::C12MpCat5Asset(
                build_c12_mp_parameter_set_material_view(C12MpParameterSetMaterialViewOverrides {
                    parameter_set_digest: Some(distinct_digest(&ps_mat.parameter_set_digest)),
                    matrix_a_bytes: Some(ps_mat.matrix_a_bytes.clone()),
                    target_syndrome_u_bytes: Some(ps_mat.target_syndrome_u_bytes.clone()),
                    public_hint_z_pub_bytes: Some(ps_mat.public_hint_z_pub_bytes.clone()),
                }),
            )),
        });
    let cross_slot_err = poll_ready(pin!(kem.issue(
        mint_params,
        build_kem_issue_payload(KemIssuePayloadOverrides {
            idempotency_key: Some(key),
            input: Some(build_kem_issue_input(KemIssueInputOverrides {
                parameter_set: Some(mismatched_ps),
                issuance_secret: Some(recovered_after_pre_decode),
                identity_binding: Some(asset_binding.clone()),
            })),
        }),
    )))
    .expect_err("cross-slot digest mismatch must fail issue");
    let cross_slot_member_matches = C12MpCat5Error::recover_from_kem_error(&cross_slot_err)
        == Some(&C12MpCat5Error::from(
            C12MpCat5RefusalDetail::CrossSlotBinding {
                operation: KemOperation::Issue,
                relation: KemCrossSlotRelation::MatchingParameterSetDigestAndIdentityScope,
                slot: KemInputSlot::IssuanceSecret,
            },
        ));
    let recovered_after_cross_slot = cross_slot_err
        .into_unconsumed_single_use()
        .expect("cross-slot refusal must recover IssuanceSecret")
        .try_into_issuance_secret()
        .expect("unconsumed input must be IssuanceSecret");

    let mut bad_u = ps_mat.target_syndrome_u_bytes.clone();
    bad_u[0] ^= 0x01;
    let tampered_ps = build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
        form_descriptor: Some(ParameterSetFormDescriptor::C12MpCat5Asset),
        view: Some(ParameterSetView::C12MpCat5Asset(
            build_c12_mp_parameter_set_material_view(C12MpParameterSetMaterialViewOverrides {
                parameter_set_digest: Some(ps_mat.parameter_set_digest.clone()),
                matrix_a_bytes: Some(ps_mat.matrix_a_bytes.clone()),
                target_syndrome_u_bytes: Some(bad_u),
                public_hint_z_pub_bytes: Some(ps_mat.public_hint_z_pub_bytes.clone()),
            }),
        )),
    });
    let geom_err = poll_ready(pin!(kem.issue(
        mint_params,
        build_kem_issue_payload(KemIssuePayloadOverrides {
            idempotency_key: Some(key),
            input: Some(build_kem_issue_input(KemIssueInputOverrides {
                parameter_set: Some(tampered_ps),
                issuance_secret: Some(recovered_after_cross_slot),
                identity_binding: Some(asset_binding.clone()),
            })),
        }),
    )))
    .expect_err("tampered public parameters must fail with ParameterSetGeometry");
    let geom_member_matches = C12MpCat5Error::recover_from_kem_error(&geom_err)
        == Some(&C12MpCat5Error::from(
            C12MpCat5RefusalDetail::AlgebraicInvariant {
                operation: KemOperation::Issue,
                reason: C12MpCat5AlgebraicReason::ParameterSetGeometry,
            },
        ));
    let recovered_after_geom = geom_err
        .into_unconsumed_single_use()
        .expect("geometry refusal must recover IssuanceSecret")
        .try_into_issuance_secret()
        .expect("unconsumed input must be IssuanceSecret");

    let IssuanceSecretView::C12MpCat5Asset(is_mat) = recovered_after_geom
        .decode_receipt(IssuanceSecretProductReceiptParams {
            accepted_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
        })
        .expect("valid issuance secret decodes")
    else {
        panic!("expected C12MpCat5Asset issuance secret");
    };
    let mut bad_t0_bytes = is_mat.trapdoor_t0.expose_secret_bytes().to_vec();
    bad_t0_bytes[0] ^= 0xFF;
    let build_bad_t0_secret = || {
        build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
            form_descriptor: Some(IssuanceSecretFormDescriptor::C12MpCat5Asset),
            view: Some(IssuanceSecretView::C12MpCat5Asset(
                build_c12_mp_issuance_secret_material_view(
                    C12MpIssuanceSecretMaterialViewOverrides {
                        parameter_set_digest: Some(is_mat.parameter_set_digest.clone()),
                        trapdoor_t0: Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::IssuanceSecret {
                                    declared_byte_length: bad_t0_bytes.len(),
                                }),
                                secret_bytes: Some(bad_t0_bytes.clone()),
                            },
                        )),
                    },
                ),
            )),
        })
    };
    let trapdoor_err = poll_ready(pin!(kem.issue(
        mint_params,
        build_kem_issue_payload(KemIssuePayloadOverrides {
            idempotency_key: Some(key),
            input: Some(build_kem_issue_input(KemIssueInputOverrides {
                parameter_set: Some(setup_a.parameter_set.clone()),
                issuance_secret: Some(build_bad_t0_secret()),
                identity_binding: Some(asset_binding.clone()),
            })),
        }),
    )))
    .expect_err("corrupt T_0 must fail with IssuanceTrapdoorGeometry");
    let expected_trapdoor_detail = C12MpCat5RefusalDetail::AlgebraicInvariant {
        operation: KemOperation::Issue,
        reason: C12MpCat5AlgebraicReason::IssuanceTrapdoorGeometry,
    };
    let trapdoor_outer_matches = trapdoor_err
        == C12MpCat5Error::from(expected_trapdoor_detail).into_kem_error(Some(
            KemUnconsumedInput::IssuanceSecret(build_bad_t0_secret()),
        ));
    let trapdoor_member_matches = C12MpCat5Error::recover_from_kem_error(&trapdoor_err)
        == Some(&C12MpCat5Error::from(expected_trapdoor_detail));
    let recovered_bad_t0 = trapdoor_err
        .into_unconsumed_single_use()
        .expect("trapdoor geometry refusal must recover IssuanceSecret")
        .try_into_issuance_secret()
        .expect("unconsumed input must be IssuanceSecret");

    let inner_ent_err = poll_ready(pin!(ent_fail_kem.issue(
        mint_params,
        build_kem_issue_payload(KemIssuePayloadOverrides {
            idempotency_key: Some(key),
            input: Some(build_kem_issue_input(KemIssueInputOverrides {
                parameter_set: Some(setup_a.parameter_set.clone()),
                issuance_secret: Some(recovered_after_geom),
                identity_binding: Some(asset_binding.clone()),
            })),
        }),
    )))
    .expect_err("unavailable entropy during issue must fail and recover IssuanceSecret");
    let expected_ent_fault = EntropySubstituteMemberError::InjectedFault {
        fault: EntropySubstituteFaultKind::OsSourceUnavailable,
        call_index: 0,
    };
    let inner_ent_member_matches = C12MpCat5Error::recover_from_kem_error(&inner_ent_err)
        == Some(&C12MpCat5Error::from(EntropyError::from_member_source(
            EntropyMemberSourceParams {
                disposition: EntropyDisposition::PreEffectFailure,
                source: expected_ent_fault,
            },
        )));
    let inner_ent_nested_matches = C12MpCat5Error::recover_from_kem_error(&inner_ent_err)
        .and_then(C12MpCat5Error::entropy_error)
        .and_then(EntropyError::downcast_member_source::<EntropySubstituteMemberError>)
        == Some(&expected_ent_fault);
    let recovered_after_ent = inner_ent_err
        .into_unconsumed_single_use()
        .expect("inner entropy failure must recover IssuanceSecret")
        .try_into_issuance_secret()
        .expect("unconsumed input must be IssuanceSecret");
    let recovered_matches_baseline = recovered_after_ent == setup_b.issuance_secret;

    let mint_out = poll_ready(pin!(kem.issue(
        mint_params,
        build_kem_issue_payload(KemIssuePayloadOverrides {
            idempotency_key: Some(key),
            input: Some(build_kem_issue_input(KemIssueInputOverrides {
                parameter_set: Some(setup_a.parameter_set.clone()),
                issuance_secret: Some(recovered_after_ent),
                identity_binding: Some(asset_binding.clone()),
            })),
        }),
    )))
    .expect("Mint issue must succeed");
    let repl_out = poll_ready(pin!(kem.issue(
        replacement_params,
        build_kem_issue_payload(KemIssuePayloadOverrides {
            idempotency_key: Some(key),
            input: Some(build_kem_issue_input(KemIssueInputOverrides {
                parameter_set: Some(setup_a.parameter_set.clone()),
                issuance_secret: Some(mint_out.retained_issuance_secret),
                identity_binding: Some(asset_binding),
            })),
        }),
    )))
    .expect("Replacement issue with retained_issuance_secret must succeed");

    // Assert
    assert_eq!(setup_a.parameter_set, setup_b.parameter_set);
    assert_eq!(setup_a.parameter_set_digest, setup_b.parameter_set_digest);
    assert_eq!(ps_mat.parameter_set_digest, setup_a.parameter_set_digest);
    assert!(setup_b.issuance_secret.expose_for_custody().is_ok());
    assert!(pre_decode_matches_expected);
    assert!(cross_slot_member_matches);
    assert!(geom_member_matches);
    assert!(trapdoor_outer_matches);
    assert!(trapdoor_member_matches);
    assert_eq!(recovered_bad_t0, build_bad_t0_secret());
    assert!(inner_ent_member_matches);
    assert!(inner_ent_nested_matches);
    assert!(recovered_matches_baseline);

    for (commit_receipt, issued_credential, reissue_witness) in [
        (
            mint_out.issuance_secret_commit_receipt,
            mint_out.issued_credential,
            mint_out.reissue_witness,
        ),
        (
            repl_out.issuance_secret_commit_receipt,
            repl_out.issued_credential,
            repl_out.reissue_witness,
        ),
    ] {
        assert_eq!(
            commit_receipt.commit_mode,
            SingleUseCommitMode::OutputEmission
        );
        assert!(issued_credential.expose_for_custody().is_err());
        assert!(reissue_witness.expose_for_custody().is_err());
        assert_eq!(
            reissue_witness.form_descriptor().witness_origin(),
            WitnessOrigin::MintIssuance
        );
        let cred_view = issued_credential
            .decode_receipt(CredentialProductReceiptParams {
                accepted_form: CredentialProductFormDescriptor::C12MpCat5Asset,
            })
            .expect("issued credential decodes");
        assert_eq!(
            cred_view.parameter_set_digest(),
            &setup_a.parameter_set_digest
        );
        let wit_view = reissue_witness
            .decode_receipt(ReissueWitnessProductReceiptParams {
                accepted_form: ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
            })
            .expect("mint witness decodes");
        assert_eq!(
            wit_view.parameter_set_digest(),
            &setup_a.parameter_set_digest
        );
    }
} // setup_and_issue_lifecycle_determinism_refusals_and_single_use_recovery
