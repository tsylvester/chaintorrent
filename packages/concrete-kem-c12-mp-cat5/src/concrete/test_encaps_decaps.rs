//! Unit tests for [`super::C12MpCat5Kem`] `IKemPort::encapsulate` and `IKemPort::decapsulate` (`CD-08`, `CR-08`, `E93`, `R01`, `R09`).

#![allow(clippy::expect_used)]

use std::pin::pin;

use boundary_wrappers::idempotency_primitives::{
    ChildIdempotencyKeyParams, IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use hashing_port::error::{
    HashingError, HashingErrorConstructorParams, HashingErrorOrigin, HashingRecoverableDisposition,
    HashingRecoverableRefusalDetail,
};
use kdf_port::declaration::{KdfDomainProfile, KdfIdentifier};
use kdf_port::error::{
    KdfError, KdfPreEffectDisposition, KdfUnconsumedInputs, KdfUnconsumedKeyInput,
    KdfUnselectedIdentifierErrorParams,
};
use kem_port::declaration::{
    KemInputSlot, KemOperation, KemStagePlanParamsOverrides, build_kem_stage_plan_params,
};
use kem_port::error::KemError;
use kem_port::port::{
    IKemPort, KemAssetIdentityBindingOverrides, KemDecapsulateInputOverrides,
    KemDecapsulateParamsOverrides, KemDecapsulatePayloadOverrides, KemEncapsulateCoinSource,
    KemEncapsulateInputOverrides, KemEncapsulateParamsOverrides, KemEncapsulatePayloadOverrides,
    KemIdentityBinding, KemIssueInputOverrides, KemIssueParamsOverrides, KemIssuePayloadOverrides,
    KemPublisherCapsuleSeedOverrides, KemPublisherSetupSeedOverrides, KemReissueInputOverrides,
    KemReissueParamsOverrides, KemReissuePayloadOverrides, KemSetupInputOverrides,
    KemSetupParamsOverrides, KemSetupPayloadOverrides, KemSetupSeedSource,
    build_kem_asset_identity_binding, build_kem_decapsulate_input, build_kem_decapsulate_params,
    build_kem_decapsulate_payload, build_kem_encapsulate_input, build_kem_encapsulate_params,
    build_kem_encapsulate_payload, build_kem_issue_input, build_kem_issue_params,
    build_kem_issue_payload, build_kem_publisher_capsule_seed, build_kem_publisher_setup_seed,
    build_kem_reissue_input, build_kem_reissue_params, build_kem_reissue_payload,
    build_kem_setup_input, build_kem_setup_params, build_kem_setup_payload,
};
use protocol_products::capsule_and_key_forms::{
    C12_MP_ENCAPSULATED_KEY_BYTES, C12MpCapsuleMaterialViewOverrides, CapsuleFormDescriptor,
    CapsuleProductConstructorParamsOverrides, CapsuleProductReceiptParams, CapsuleView,
    EncapsulatedKeyFormDescriptor, SingleUseEncapsulatedKeyProductReceiptParams,
    build_c12_mp_capsule_material_view, build_capsule_product,
};
use protocol_products::credential_forms::IdentityScope;
use protocol_products::deployment_identity::{
    DeploymentIdConstructorParamsOverrides, build_deployment_id,
};
use subtle::ConstantTimeEq;

use crate::error::{C12MpCat5AlgebraicReason, C12MpCat5Error, C12MpCat5RefusalDetail};

use super::test::{
    WiredHashingCollaborator, WiredKdfCollaborator, build_failing_hashing_deps,
    build_failing_kdf_deps, poll_ready, real_hashing_deps, real_kdf_deps,
};
use super::{
    C12_MP_CAT5_CHILD_KDF_ENCAPS_LABEL, C12MpCat5KemConstructorParamsOverrides,
    C12MpCat5ParameterProfile, build_c12_mp_cat5_kem,
};

/// Covers: CD-08, CR-08@v3, E93, R01, R09, BRANCH-ENCAPSULATE-PRE-DECODE-RECEIPT-REFUSAL@v2, BRANCH-ENCAPSULATE-RECEIPT-SEED-OR-GEOMETRY-REFUSAL, BRANCH-ENCAPSULATE-INNER-COLLABORATOR-OR-ENCODING-FAILURE, BRANCH-ENCAPSULATE-SUCCESS@v2, BRANCH-DECAPSULATE-PRE-DECODE-RECEIPT-REFUSAL@v2, BRANCH-DECAPSULATE-RECEIPT-BINDING-CREDENTIAL-OR-FO-CAPSULE-REFUSAL, BRANCH-DECAPSULATE-INNER-COLLABORATOR-OR-ENCODING-FAILURE, BRANCH-DECAPSULATE-SUCCESS@v2
/// Contract: encapsulate and decapsulate enforce pre-decode scope refusals, publisher seed material classification, 0-byte FO capsule tampering checks, and inner collaborator failure propagation while achieving exact 64-byte shared-key agreement across issued and multi-hop reissued credentials.
/// Arrange: SubgaussianFo setup + issued + reissued credentials alongside invalid Entitlement plans, wrong seed wrapper, failing KDF/hashing concretes, and a 1-bit flipped capsule.
/// Act: execute encapsulate and decapsulate across every refusal path, deterministic publisher-derived encapsulation, and multi-holder decapsulation.
/// Assert: every refusal matches whole expected outer KemError and downcast C12MpCat5Error (including inner KdfError and HashingError), tampered capsules fail with FoCapsuleReencryptionMismatch, and issued + reissued credentials derive identical 64-byte keys.
#[test]
fn encapsulate_and_decapsulate_enforce_refusals_and_multi_holder_key_agreement() {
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
    let WiredKdfCollaborator {
        declaration: fail_kdf_decl,
        call_deps: fail_kdf_deps,
    } = build_failing_kdf_deps();
    let kdf_fail_kem = build_c12_mp_cat5_kem(
        hashing_deps,
        fail_kdf_deps,
        C12MpCat5KemConstructorParamsOverrides {
            hashing_declaration: Some(hashing_decl),
            kdf_declaration: Some(fail_kdf_decl),
            ..C12MpCat5KemConstructorParamsOverrides::default()
        },
    );
    let WiredHashingCollaborator {
        declaration: fail_hash_decl,
        call_deps: fail_hash_deps,
    } = build_failing_hashing_deps();
    let dec_hash_fail_kem = build_c12_mp_cat5_kem(
        fail_hash_deps,
        kdf_deps,
        C12MpCat5KemConstructorParamsOverrides {
            hashing_declaration: Some(fail_hash_decl),
            kdf_declaration: Some(kdf_decl),
            ..C12MpCat5KemConstructorParamsOverrides::default()
        },
    );

    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let deployment_id = build_deployment_id(DeploymentIdConstructorParamsOverrides::default());
    let binding = KemIdentityBinding::AssetDeployment(build_kem_asset_identity_binding(
        KemAssetIdentityBindingOverrides {
            deployment_id: Some(deployment_id.clone()),
        },
    ));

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
    let hop_reissue = poll_ready(pin!(
        kem.reissue(
            build_kem_reissue_params(KemReissueParamsOverrides::default()),
            build_kem_reissue_payload(KemReissuePayloadOverrides {
                idempotency_key: Some(key),
                input: Some(build_kem_reissue_input(KemReissueInputOverrides {
                    parameter_set: Some(setup_out.parameter_set.clone()),
                    source_credential: Some(
                        issue_out
                            .issued_credential
                            .clone()
                            .into_single_use()
                            .expect("single-use credential"),
                    ),
                    identity_binding: Some(binding.clone()),
                })),
            }),
        )
    ))
    .expect("reissue hop must succeed");

    let bad_coin_seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: 64,
        }),
        secret_bytes: None,
    });
    let cap_seed = build_kem_publisher_capsule_seed(KemPublisherCapsuleSeedOverrides::default());
    let asset_encaps_params =
        build_kem_encapsulate_params(KemEncapsulateParamsOverrides::default());
    let entitlement_encaps_params = build_kem_encapsulate_params(KemEncapsulateParamsOverrides {
        plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
            operation: Some(KemOperation::Encapsulate),
            identity_scope: Some(IdentityScope::Entitlement),
            delivery_purpose: Some(None),
        })),
    });
    let asset_decaps_params =
        build_kem_decapsulate_params(KemDecapsulateParamsOverrides::default());
    let entitlement_decaps_params = build_kem_decapsulate_params(KemDecapsulateParamsOverrides {
        plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
            operation: Some(KemOperation::Decapsulate),
            identity_scope: Some(IdentityScope::Entitlement),
            delivery_purpose: Some(None),
        })),
    });

    // Act
    let enc_pre_err = poll_ready(pin!(kem.encapsulate(
        entitlement_encaps_params,
        build_kem_encapsulate_payload(KemEncapsulatePayloadOverrides {
            idempotency_key: Some(key),
            input: Some(build_kem_encapsulate_input(KemEncapsulateInputOverrides {
                parameter_set: Some(setup_out.parameter_set.clone()),
                deployment_id: Some(deployment_id.clone()),
                coin_source: None,
            })),
        }),
    )))
    .expect_err("Entitlement encapsulate must fail pre-decode");

    let enc_seed_err = poll_ready(pin!(kem.encapsulate(
        asset_encaps_params,
        build_kem_encapsulate_payload(KemEncapsulatePayloadOverrides {
            idempotency_key: Some(key),
            input: Some(build_kem_encapsulate_input(KemEncapsulateInputOverrides {
                parameter_set: Some(setup_out.parameter_set.clone()),
                deployment_id: Some(deployment_id.clone()),
                coin_source: Some(KemEncapsulateCoinSource::PublisherDerived(
                    build_kem_publisher_capsule_seed(KemPublisherCapsuleSeedOverrides {
                        asset_derivation_seed: Some(bad_coin_seed),
                        piece_group_index: None,
                    }),
                )),
            })),
        }),
    )))
    .expect_err("non-PublisherDerivationSeed coin source must be refused");

    let enc_kdf_err = poll_ready(pin!(kdf_fail_kem.encapsulate(
        asset_encaps_params,
        build_kem_encapsulate_payload(KemEncapsulatePayloadOverrides {
            idempotency_key: Some(key),
            input: Some(build_kem_encapsulate_input(KemEncapsulateInputOverrides {
                parameter_set: Some(setup_out.parameter_set.clone()),
                deployment_id: Some(deployment_id.clone()),
                coin_source: Some(KemEncapsulateCoinSource::PublisherDerived(cap_seed.clone())),
            })),
        }),
    )))
    .expect_err("failing KDF must fail encapsulate");

    let enc_a = poll_ready(pin!(kem.encapsulate(
        asset_encaps_params,
        build_kem_encapsulate_payload(KemEncapsulatePayloadOverrides {
            idempotency_key: Some(key),
            input: Some(build_kem_encapsulate_input(KemEncapsulateInputOverrides {
                parameter_set: Some(setup_out.parameter_set.clone()),
                deployment_id: Some(deployment_id.clone()),
                coin_source: Some(KemEncapsulateCoinSource::PublisherDerived(cap_seed.clone())),
            })),
        }),
    )))
    .expect("encapsulate A must succeed");
    let enc_b = poll_ready(pin!(kem.encapsulate(
        asset_encaps_params,
        build_kem_encapsulate_payload(KemEncapsulatePayloadOverrides {
            idempotency_key: Some(key),
            input: Some(build_kem_encapsulate_input(KemEncapsulateInputOverrides {
                parameter_set: Some(setup_out.parameter_set.clone()),
                deployment_id: Some(deployment_id),
                coin_source: Some(KemEncapsulateCoinSource::PublisherDerived(cap_seed)),
            })),
        }),
    )))
    .expect("encapsulate B must succeed");

    let dec_pre_err = poll_ready(pin!(kem.decapsulate(
        entitlement_decaps_params,
        build_kem_decapsulate_payload(KemDecapsulatePayloadOverrides {
            idempotency_key: Some(key),
            input: Some(build_kem_decapsulate_input(KemDecapsulateInputOverrides {
                parameter_set: Some(setup_out.parameter_set.clone()),
                credential: Some(issue_out.issued_credential.clone()),
                capsule: Some(enc_a.capsule.clone()),
                identity_binding: Some(binding.clone()),
            })),
        }),
    )))
    .expect_err("Entitlement decapsulate must fail pre-decode");

    let CapsuleView::C12MpCat5Asset(cap_mat) = enc_a
        .capsule
        .decode_receipt(CapsuleProductReceiptParams {
            accepted_form: CapsuleFormDescriptor::C12MpCat5Asset,
        })
        .expect("emitted capsule decodes")
    else {
        panic!("expected C12MpCat5Asset capsule");
    };
    let mut tampered_ca = cap_mat.c_a_bytes.clone();
    tampered_ca[0] ^= 0x01;
    let tampered_capsule = build_capsule_product(CapsuleProductConstructorParamsOverrides {
        form_descriptor: Some(CapsuleFormDescriptor::C12MpCat5Asset),
        view: Some(CapsuleView::C12MpCat5Asset(
            build_c12_mp_capsule_material_view(C12MpCapsuleMaterialViewOverrides {
                parameter_set_digest: Some(cap_mat.parameter_set_digest),
                c_a_bytes: Some(tampered_ca),
                c_u_bytes: Some(cap_mat.c_u_bytes),
            }),
        )),
    });
    let fo_err = poll_ready(pin!(kem.decapsulate(
        asset_decaps_params,
        build_kem_decapsulate_payload(KemDecapsulatePayloadOverrides {
            idempotency_key: Some(key),
            input: Some(build_kem_decapsulate_input(KemDecapsulateInputOverrides {
                parameter_set: Some(setup_out.parameter_set.clone()),
                credential: Some(issue_out.issued_credential.clone()),
                capsule: Some(tampered_capsule),
                identity_binding: Some(binding.clone()),
            })),
        }),
    )))
    .expect_err("tampered capsule must fail 0-byte FO verification");

    let dec_hash_err = poll_ready(pin!(dec_hash_fail_kem.decapsulate(
        asset_decaps_params,
        build_kem_decapsulate_payload(KemDecapsulatePayloadOverrides {
            idempotency_key: Some(key),
            input: Some(build_kem_decapsulate_input(KemDecapsulateInputOverrides {
                parameter_set: Some(setup_out.parameter_set.clone()),
                credential: Some(issue_out.issued_credential.clone()),
                capsule: Some(enc_a.capsule.clone()),
                identity_binding: Some(binding.clone()),
            })),
        }),
    )))
    .expect_err("failing hashing during decapsulate must surface HashingError");

    let dec_issued = poll_ready(pin!(kem.decapsulate(
        asset_decaps_params,
        build_kem_decapsulate_payload(KemDecapsulatePayloadOverrides {
            idempotency_key: Some(key),
            input: Some(build_kem_decapsulate_input(KemDecapsulateInputOverrides {
                parameter_set: Some(setup_out.parameter_set.clone()),
                credential: Some(issue_out.issued_credential),
                capsule: Some(enc_a.capsule.clone()),
                identity_binding: Some(binding.clone()),
            })),
        }),
    )))
    .expect("decapsulate must succeed for issued credential");
    let dec_reissued = poll_ready(pin!(kem.decapsulate(
        asset_decaps_params,
        build_kem_decapsulate_payload(KemDecapsulatePayloadOverrides {
            idempotency_key: Some(key),
            input: Some(build_kem_decapsulate_input(KemDecapsulateInputOverrides {
                parameter_set: Some(setup_out.parameter_set.clone()),
                credential: Some(hop_reissue.reissued_credential),
                capsule: Some(enc_a.capsule.clone()),
                identity_binding: Some(binding),
            })),
        }),
    )))
    .expect("decapsulate must succeed for reissued credential");

    // Assert
    assert_eq!(
        enc_pre_err,
        KemError::from_receipt_form_refusal(KemOperation::Encapsulate, None, None)
    );
    let expected_seed_detail = C12MpCat5RefusalDetail::InputProductReceipt {
        operation: KemOperation::Encapsulate,
        slot: KemInputSlot::ParameterSet,
    };
    assert_eq!(
        enc_seed_err,
        C12MpCat5Error::from(expected_seed_detail).into_kem_error(None)
    );
    assert_eq!(
        C12MpCat5Error::recover_from_kem_error(&enc_seed_err),
        Some(&C12MpCat5Error::from(expected_seed_detail))
    );

    let expected_kdf_child_key = key
        .derive_child(ChildIdempotencyKeyParams {
            child_scope_kind: IdempotencyScopeKind::InnerFamilyCall,
            child_identity_label: C12_MP_CAT5_CHILD_KDF_ENCAPS_LABEL,
            issued_at_unix_millis: key.issued_at_unix_millis(),
        })
        .expect("child key derives");
    let recovered_kdf_prekey = C12MpCat5Error::recover_from_kem_error(&enc_kdf_err)
        .and_then(C12MpCat5Error::kdf_error)
        .and_then(|ke| ke.unconsumed_inputs().primary_key.as_ref())
        .expect("FailingKdfPort preserves unconsumed SingleUseSecret prekey");
    let KdfUnconsumedKeyInput::SecretMaterial(prekey_ref) = recovered_kdf_prekey else {
        panic!("expected SecretMaterial prekey in KdfError");
    };
    let expected_prekey_copy =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
                secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                    declared_byte_length: C12_MP_ENCAPSULATED_KEY_BYTES,
                },
            }),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
                        declared_byte_length: C12_MP_ENCAPSULATED_KEY_BYTES,
                    }),
                    secret_bytes: Some(prekey_ref.expose_secret_bytes().to_vec()),
                },
            ))),
        });
    let expected_kdf_err = KdfError::unselected_identifier(KdfUnselectedIdentifierErrorParams {
        disposition: KdfPreEffectDisposition::PreEffectFailure,
        identifier: KdfIdentifier::Kmac256,
        domain_profile: Some(KdfDomainProfile::KemEncapsulatedKey),
        stage_key: Some(expected_kdf_child_key),
        unconsumed_inputs: KdfUnconsumedInputs {
            primary_key: Some(KdfUnconsumedKeyInput::SecretMaterial(expected_prekey_copy)),
            secondary_key: None,
        },
    });
    let expected_kdf_outer = C12MpCat5Error::from(KdfError::unselected_identifier(
        KdfUnselectedIdentifierErrorParams {
            disposition: KdfPreEffectDisposition::PreEffectFailure,
            identifier: KdfIdentifier::Kmac256,
            domain_profile: Some(KdfDomainProfile::KemEncapsulatedKey),
            stage_key: Some(expected_kdf_child_key),
            unconsumed_inputs: KdfUnconsumedInputs::empty(),
        },
    ))
    .into_kem_error(None);
    assert_eq!(enc_kdf_err, expected_kdf_outer);
    assert_eq!(
        C12MpCat5Error::recover_from_kem_error(&enc_kdf_err),
        Some(&C12MpCat5Error::from(expected_kdf_err))
    );

    assert_eq!(enc_a.capsule, enc_b.capsule);
    assert_eq!(enc_a.encapsulated_key, enc_b.encapsulated_key);
    assert!(enc_a.encapsulated_key.expose_for_custody().is_err());

    assert_eq!(
        dec_pre_err,
        KemError::from_receipt_form_refusal(KemOperation::Decapsulate, None, None)
    );
    let expected_fo_detail = C12MpCat5RefusalDetail::AlgebraicInvariant {
        operation: KemOperation::Decapsulate,
        reason: C12MpCat5AlgebraicReason::FoCapsuleReencryptionMismatch,
    };
    assert_eq!(
        fo_err,
        C12MpCat5Error::from(expected_fo_detail).into_kem_error(None)
    );
    assert_eq!(
        C12MpCat5Error::recover_from_kem_error(&fo_err),
        Some(&C12MpCat5Error::from(expected_fo_detail))
    );

    let expected_dec_hash_outer =
        C12MpCat5Error::from(HashingError::new(HashingErrorConstructorParams {
            origin: HashingErrorOrigin::PreEffectRefusal {
                disposition: HashingRecoverableDisposition::PreEffectFailure,
                detail: HashingRecoverableRefusalDetail::LiveLeaseConflict,
                unconsumed_single_use_inputs: Vec::new(),
            },
        }))
        .into_kem_error(None);
    let expected_dec_hash_member =
        C12MpCat5Error::from(HashingError::new(HashingErrorConstructorParams {
            origin: HashingErrorOrigin::PreEffectRefusal {
                disposition: HashingRecoverableDisposition::PreEffectFailure,
                detail: HashingRecoverableRefusalDetail::LiveLeaseConflict,
                unconsumed_single_use_inputs: Vec::new(),
            },
        }));
    assert_eq!(dec_hash_err, expected_dec_hash_outer);
    assert_eq!(
        C12MpCat5Error::recover_from_kem_error(&dec_hash_err),
        Some(&expected_dec_hash_member)
    );

    let enc_key_view = enc_a
        .encapsulated_key
        .decode_receipt(SingleUseEncapsulatedKeyProductReceiptParams {
            accepted_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
        })
        .expect("encapsulated key decodes");
    for dec_out in [dec_issued, dec_reissued] {
        let dec_key_view = dec_out
            .encapsulated_key
            .decode_receipt(SingleUseEncapsulatedKeyProductReceiptParams {
                accepted_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
            })
            .expect("decapsulated key decodes");
        assert_eq!(
            dec_key_view.parameter_set_digest,
            setup_out.parameter_set_digest
        );
        assert!(bool::from(
            enc_key_view.key_material.ct_eq(&dec_key_view.key_material)
        ));
    }
} // encapsulate_and_decapsulate_enforce_refusals_and_multi_holder_key_agreement
