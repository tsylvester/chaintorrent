//! Unit tests for [`super`] covering form-descriptor-only `Debug` secret redaction and `test-support` builder defaults and overrides.

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseFormDescriptor,
};
use protocol_products::capsule_and_key_forms::{
    C12_MP_ENCAPSULATED_KEY_BYTES, CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor,
    EncapsulatedKeyViewOverrides, SingleUseEncapsulatedKeyProductConstructorParamsOverrides,
    build_encapsulated_key_view, build_single_use_encapsulated_key_product,
};
use protocol_products::credential_forms::{
    C12MpCredentialMaterialViewOverrides, C12MpIssuanceSecretMaterialViewOverrides,
    C12MpTransferWitnessMaterialViewOverrides, CredentialForm,
    CredentialProductConstructorParamsOverrides, CredentialProductFormDescriptor, CredentialView,
    IdentityScope, IssuanceSecretFormDescriptor, IssuanceSecretProductConstructorParamsOverrides,
    IssuanceSecretView, MIN_C12_MP_COSET_PERTURBATION_R_BYTES, MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
    MIN_C12_MP_TRAPDOOR_T0_BYTES, ParameterSetFormDescriptor, ReissueWitnessFormDescriptor,
    ReissueWitnessProductConstructorParamsOverrides, ReissueWitnessView,
    SingleUseCredentialProductConstructorParamsOverrides, build_c12_mp_credential_material_view,
    build_c12_mp_issuance_secret_material_view, build_c12_mp_transfer_witness_material_view,
    build_credential_product, build_issuance_secret_product, build_reissue_witness_product,
    build_single_use_credential_product,
};
use protocol_products::delivery_statements::DeliveryPurpose;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdConstructorParamsOverrides, DeploymentIdFormDescriptor,
    DeploymentIdViewOverrides, EntitlementIdFormDescriptor, ParameterSetDigestFormDescriptor,
    build_deployment_id, build_deployment_id_view,
};
use protocol_products::piece_geometry::{GroupIndexConstructorParamsOverrides, build_group_index};

use crate::declaration::KemOperation;

use super::{
    KemAssetIdentityBindingOverrides, KemDecapsulateInputOverrides, KemDecapsulateOutputOverrides,
    KemDecapsulateParamsOverrides, KemDecapsulatePayloadOverrides, KemEncapsulateCoinSource,
    KemEncapsulateInputOverrides, KemEncapsulateOutputOverrides, KemEncapsulateParamsOverrides,
    KemEncapsulatePayloadOverrides, KemEntitlementIdentityBindingOverrides, KemIssueInputOverrides,
    KemIssueOutputOverrides, KemIssueParamsOverrides, KemIssuePayloadOverrides, KemPortInput,
    KemPortOutput, KemPublisherCapsuleSeedOverrides, KemPublisherSetupSeedOverrides,
    KemReissueInputOverrides, KemReissueOutputOverrides, KemReissueParamsOverrides,
    KemReissuePayloadOverrides, KemSetupInputOverrides, KemSetupOutputOverrides,
    KemSetupParamsOverrides, KemSetupPayloadOverrides, KemSetupSeedSource,
    build_kem_asset_identity_binding, build_kem_decapsulate_input, build_kem_decapsulate_output,
    build_kem_decapsulate_params, build_kem_decapsulate_payload, build_kem_encapsulate_input,
    build_kem_encapsulate_output, build_kem_encapsulate_params, build_kem_encapsulate_payload,
    build_kem_entitlement_identity_binding, build_kem_issue_input, build_kem_issue_output,
    build_kem_issue_params, build_kem_issue_payload, build_kem_publisher_capsule_seed,
    build_kem_publisher_setup_seed, build_kem_reissue_input, build_kem_reissue_output,
    build_kem_reissue_params, build_kem_reissue_payload, build_kem_setup_input,
    build_kem_setup_output, build_kem_setup_params, build_kem_setup_payload,
};

/// Covers: CR-08
/// Contract: `Debug` formatting across seed-lineage structs, per-operation payloads, per-operation outputs, `KemPortInput`, and `KemPortOutput` renders form descriptors alone and never leaks raw secret or witness bytes.
/// Arrange: distinct `64`-byte `[201, 202, 203, 204, ...]` publisher derivation seeds, `[205, 206, 207, 208, ...]` trapdoor and credential preimages, `[209, 210, 211, 212, ...]` witness perturbations, and `[213, 214, 215, 216, ...]` encapsulated key material wrapped inside every secret-bearing `kem-port::port` boundary type.
/// Act: format `KemSetupPayload`, `KemEncapsulatePayload`, `KemPortInput::Issue`, `KemPortInput::Reissue`, `KemDecapsulatePayload`, `KemPortOutput::Issue`, `KemPortOutput::Reissue`, and `KemPortOutput::Encapsulate` via `std::fmt::Debug`.
/// Assert: formatted `Debug` strings include each outer payload, seed, sum-variant, and form-descriptor name while excluding every arranged decimal byte pattern (`"201, 202, 203, 204"`, `"205, 206, 207, 208"`, `"209, 210, 211, 212"`, `"213, 214, 215, 216"`).
#[test]
fn debug_formatting_redacts_secret_bytes_across_seeds_payloads_outputs_and_sum_types() {
    // Arrange
    let mut seed_pattern = vec![0x5A_u8; 64];
    seed_pattern[..4].copy_from_slice(&[201, 202, 203, 204]);
    let setup_seed = build_kem_publisher_setup_seed(KemPublisherSetupSeedOverrides {
        asset_derivation_seed: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::PublisherDerivationSeed {
                    declared_byte_length: 64,
                }),
                secret_bytes: Some(seed_pattern.clone()),
            },
        )),
    });
    let capsule_seed = build_kem_publisher_capsule_seed(KemPublisherCapsuleSeedOverrides {
        asset_derivation_seed: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::PublisherDerivationSeed {
                    declared_byte_length: 64,
                }),
                secret_bytes: Some(seed_pattern),
            },
        )),
        piece_group_index: None,
    });
    let setup_payload = build_kem_setup_payload(KemSetupPayloadOverrides {
        input: Some(build_kem_setup_input(KemSetupInputOverrides {
            seed_source: Some(KemSetupSeedSource::PublisherDerived(setup_seed)),
        })),
        ..KemSetupPayloadOverrides::default()
    });
    let encap_payload = build_kem_encapsulate_payload(KemEncapsulatePayloadOverrides {
        input: Some(build_kem_encapsulate_input(KemEncapsulateInputOverrides {
            coin_source: Some(KemEncapsulateCoinSource::PublisherDerived(capsule_seed)),
            ..KemEncapsulateInputOverrides::default()
        })),
        ..KemEncapsulatePayloadOverrides::default()
    });

    let mut trapdoor_bytes = vec![0x96_u8; MIN_C12_MP_TRAPDOOR_T0_BYTES];
    trapdoor_bytes[..4].copy_from_slice(&[205, 206, 207, 208]);
    let secret_issuance =
        build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
            form_descriptor: Some(IssuanceSecretFormDescriptor::C12MpCat5Asset),
            view: Some(IssuanceSecretView::C12MpCat5Asset(
                build_c12_mp_issuance_secret_material_view(
                    C12MpIssuanceSecretMaterialViewOverrides {
                        parameter_set_digest: None,
                        trapdoor_t0: Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::IssuanceSecret {
                                    declared_byte_length: MIN_C12_MP_TRAPDOOR_T0_BYTES,
                                }),
                                secret_bytes: Some(trapdoor_bytes.clone()),
                            },
                        )),
                    },
                ),
            )),
        });
    let retained_secret_issuance =
        build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
            form_descriptor: Some(IssuanceSecretFormDescriptor::C12MpCat5Asset),
            view: Some(IssuanceSecretView::C12MpCat5Asset(
                build_c12_mp_issuance_secret_material_view(
                    C12MpIssuanceSecretMaterialViewOverrides {
                        parameter_set_digest: None,
                        trapdoor_t0: Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::IssuanceSecret {
                                    declared_byte_length: MIN_C12_MP_TRAPDOOR_T0_BYTES,
                                }),
                                secret_bytes: Some(trapdoor_bytes),
                            },
                        )),
                    },
                ),
            )),
        });

    let mut cred_bytes = vec![0xB8_u8; MIN_C12_MP_CREDENTIAL_E_REST_BYTES];
    cred_bytes[..4].copy_from_slice(&[205, 206, 207, 208]);
    let cred_view = CredentialView::C12MpCat5Asset(build_c12_mp_credential_material_view(
        C12MpCredentialMaterialViewOverrides {
            parameter_set_digest: None,
            e_rest: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::DecryptedCredential {
                        declared_byte_length: MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
                    }),
                    secret_bytes: Some(cred_bytes),
                },
            )),
        },
    ));
    let single_use_cred =
        build_single_use_credential_product(SingleUseCredentialProductConstructorParamsOverrides {
            form_descriptor: Some(CredentialProductFormDescriptor::C12MpCat5Asset),
            view: Some(cred_view.clone()),
        });
    let multi_use_cred = build_credential_product(CredentialProductConstructorParamsOverrides {
        form_descriptor: Some(CredentialProductFormDescriptor::C12MpCat5Asset),
        view: Some(cred_view),
    });

    let mut witness_bytes = vec![0xC9_u8; MIN_C12_MP_COSET_PERTURBATION_R_BYTES];
    witness_bytes[..4].copy_from_slice(&[209, 210, 211, 212]);
    let transfer_witness =
        build_reissue_witness_product(ReissueWitnessProductConstructorParamsOverrides {
            form_descriptor: Some(ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer),
            view: Some(ReissueWitnessView::C12MpCat5AssetTransfer(
                build_c12_mp_transfer_witness_material_view(
                    C12MpTransferWitnessMaterialViewOverrides {
                        coset_perturbation_r: Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::ProtocolWitness {
                                    declared_byte_length: MIN_C12_MP_COSET_PERTURBATION_R_BYTES,
                                }),
                                secret_bytes: Some(witness_bytes),
                            },
                        )),
                        ..C12MpTransferWitnessMaterialViewOverrides::default()
                    },
                ),
            )),
        });

    let mut key_bytes = vec![0x71_u8; C12_MP_ENCAPSULATED_KEY_BYTES];
    key_bytes[..4].copy_from_slice(&[213, 214, 215, 216]);
    let encap_key = build_single_use_encapsulated_key_product(
        SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
            view: Some(build_encapsulated_key_view(EncapsulatedKeyViewOverrides {
                form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                parameter_set_digest: None,
                key_material: Some(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
                            declared_byte_length: C12_MP_ENCAPSULATED_KEY_BYTES,
                        }),
                        secret_bytes: Some(key_bytes),
                    },
                )),
            })),
        },
    );

    let port_issue_input = KemPortInput::Issue(build_kem_issue_input(KemIssueInputOverrides {
        issuance_secret: Some(secret_issuance),
        ..KemIssueInputOverrides::default()
    }));
    let port_reissue_input =
        KemPortInput::Reissue(build_kem_reissue_input(KemReissueInputOverrides {
            source_credential: Some(single_use_cred),
            ..KemReissueInputOverrides::default()
        }));
    let decap_payload = build_kem_decapsulate_payload(KemDecapsulatePayloadOverrides {
        input: Some(build_kem_decapsulate_input(KemDecapsulateInputOverrides {
            credential: Some(multi_use_cred.clone()),
            ..KemDecapsulateInputOverrides::default()
        })),
        ..KemDecapsulatePayloadOverrides::default()
    });
    let port_issue_output = KemPortOutput::Issue(build_kem_issue_output(KemIssueOutputOverrides {
        retained_issuance_secret: Some(retained_secret_issuance),
        issued_credential: Some(multi_use_cred.clone()),
        ..KemIssueOutputOverrides::default()
    }));
    let port_reissue_output =
        KemPortOutput::Reissue(build_kem_reissue_output(KemReissueOutputOverrides {
            reissued_credential: Some(multi_use_cred),
            reissue_witness: Some(transfer_witness),
            ..KemReissueOutputOverrides::default()
        }));
    let port_encap_output = KemPortOutput::Encapsulate(build_kem_encapsulate_output(
        KemEncapsulateOutputOverrides {
            encapsulated_key: Some(encap_key),
            ..KemEncapsulateOutputOverrides::default()
        },
    ));

    // Act
    let combined_debug = format!(
        "{setup_payload:?}\n{encap_payload:?}\n{port_issue_input:?}\n{port_reissue_input:?}\n{decap_payload:?}\n{port_issue_output:?}\n{port_reissue_output:?}\n{port_encap_output:?}"
    );

    // Assert
    assert!(combined_debug.contains("KemSetupPayload"));
    assert!(combined_debug.contains("KemPublisherSetupSeed"));
    assert!(combined_debug.contains("KemEncapsulatePayload"));
    assert!(combined_debug.contains("KemPublisherCapsuleSeed"));
    assert!(combined_debug.contains("Issue(KemIssueInput"));
    assert!(combined_debug.contains("Reissue(KemReissueInput"));
    assert!(combined_debug.contains("KemDecapsulatePayload"));
    assert!(combined_debug.contains("Issue(KemIssueOutput"));
    assert!(combined_debug.contains("Reissue(KemReissueOutput"));
    assert!(combined_debug.contains("Encapsulate(KemEncapsulateOutput"));
    assert!(combined_debug.contains("PublisherDerivationSeed"));
    assert!(combined_debug.contains("C12MpCat5Asset"));
    assert!(combined_debug.contains("C12MpCat5AssetMint"));
    assert!(combined_debug.contains("C12MpCat5AssetTransfer"));
    assert!(!combined_debug.contains("201, 202, 203, 204"));
    assert!(!combined_debug.contains("205, 206, 207, 208"));
    assert!(!combined_debug.contains("209, 210, 211, 212"));
    assert!(!combined_debug.contains("213, 214, 215, 216"));
} // debug_formatting_redacts_secret_bytes_across_seeds_payloads_outputs_and_sum_types

/// Covers: CD-08, CR-08
/// Contract: `test-support` builders emit `64`-byte `PublisherDerivationSeed` seed defaults, operation-matched `IdentityScope::Asset` stage parameters, coherent `C12MpCat5Asset` product slots with matching `OutputEmission` single-use commit receipts and witness origins, and honor explicit field overrides.
/// Arrange: build default identity bindings, publisher setup/capsule seeds, all five `Kem<Op>Params`, all five `Kem<Op>Payload`s, all five `Kem<Op>Output`s, an actual committed `C12MpCat5Asset` `IssuanceSecretProduct` receipt and `SingleUseCredentialProduct` receipt, and overridden `KemPublisherCapsuleSeed` (`GroupIndex` `7`) and `KemAssetIdentityBinding`.
/// Act: inspect descriptors, scopes, commit receipts, witness origins, and overridden fields across all built objects.
/// Assert: default builders emit `EvmUint256` entitlement bindings, `64`-byte `CustodyProtected` `PublisherDerivationSeed` and `GroupIndex` `0` seeds, operation-matched `IdentityScope::Asset` stage parameters, `StageExecution` `FreshEntropy` setup payloads, `C12MpCat5Asset` and `CanonicalBytes64` product slots, and `AssetScoped` `OutputEmission` receipts paired with `C12MpCat5AssetMint` and `C12MpCat5AssetTransfer` witnesses, while explicit overrides replace `deployment_id` and `piece_group_index` without altering unoverridden `asset_derivation_seed`.
#[test]
fn test_support_builders_emit_coherent_c12_mp_cat5_asset_defaults_and_honor_overrides() {
    // Arrange
    let custom_deployment = build_deployment_id(DeploymentIdConstructorParamsOverrides {
        form_descriptor: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
        view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
            bytes: Some([0xAB_u8; BYTES64_IDENTIFIER_BYTES]),
        })),
    });
    let expected_issue_receipt =
        build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
            form_descriptor: Some(IssuanceSecretFormDescriptor::C12MpCat5Asset),
            view: None,
        })
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        })
        .expect("default C12MpCat5Asset issuance secret commits under OutputEmission");
    let expected_reissue_receipt =
        build_single_use_credential_product(SingleUseCredentialProductConstructorParamsOverrides {
            form_descriptor: Some(CredentialProductFormDescriptor::C12MpCat5Asset),
            view: None,
        })
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        })
        .expect("default C12MpCat5Asset single-use credential commits under OutputEmission");

    // Act
    let asset_binding = build_kem_asset_identity_binding(KemAssetIdentityBindingOverrides {
        deployment_id: Some(custom_deployment.clone()),
    });
    let entitlement_binding =
        build_kem_entitlement_identity_binding(KemEntitlementIdentityBindingOverrides::default());
    let setup_seed = build_kem_publisher_setup_seed(KemPublisherSetupSeedOverrides::default());
    let default_capsule_seed =
        build_kem_publisher_capsule_seed(KemPublisherCapsuleSeedOverrides::default());
    let overridden_capsule_seed =
        build_kem_publisher_capsule_seed(KemPublisherCapsuleSeedOverrides {
            asset_derivation_seed: None,
            piece_group_index: Some(build_group_index(GroupIndexConstructorParamsOverrides {
                index: Some(7),
            })),
        });
    let setup_params = build_kem_setup_params(KemSetupParamsOverrides::default());
    let issue_params = build_kem_issue_params(KemIssueParamsOverrides::default());
    let reissue_params = build_kem_reissue_params(KemReissueParamsOverrides::default());
    let encap_params = build_kem_encapsulate_params(KemEncapsulateParamsOverrides::default());
    let decap_params = build_kem_decapsulate_params(KemDecapsulateParamsOverrides::default());
    let setup_payload = build_kem_setup_payload(KemSetupPayloadOverrides::default());
    let issue_payload = build_kem_issue_payload(KemIssuePayloadOverrides::default());
    let reissue_payload = build_kem_reissue_payload(KemReissuePayloadOverrides::default());
    let encap_payload = build_kem_encapsulate_payload(KemEncapsulatePayloadOverrides::default());
    let decap_payload = build_kem_decapsulate_payload(KemDecapsulatePayloadOverrides::default());
    let setup_output = build_kem_setup_output(KemSetupOutputOverrides::default());
    let issue_output = build_kem_issue_output(KemIssueOutputOverrides::default());
    let reissue_output = build_kem_reissue_output(KemReissueOutputOverrides::default());
    let encap_output = build_kem_encapsulate_output(KemEncapsulateOutputOverrides::default());
    let decap_output = build_kem_decapsulate_output(KemDecapsulateOutputOverrides::default());

    // Assert
    assert_eq!(asset_binding.deployment_id, custom_deployment);
    assert_eq!(
        entitlement_binding.entitlement_id.form_descriptor(),
        EntitlementIdFormDescriptor::EvmUint256
    );
    assert_eq!(
        setup_seed.asset_derivation_seed.form_descriptor(),
        SecretFormDescriptor::PublisherDerivationSeed {
            declared_byte_length: 64,
        }
    );
    assert_eq!(
        setup_seed
            .asset_derivation_seed
            .form_descriptor()
            .custody_class(),
        SecretCustodyClass::CustodyProtected
    );
    assert_eq!(default_capsule_seed.piece_group_index.index(), 0);
    assert_eq!(overridden_capsule_seed.piece_group_index.index(), 7);
    assert_eq!(
        overridden_capsule_seed.asset_derivation_seed,
        default_capsule_seed.asset_derivation_seed
    );
    assert_eq!(
        (
            setup_params.plan_params.operation,
            setup_params.plan_params.identity_scope,
            setup_params.plan_params.delivery_purpose,
        ),
        (KemOperation::Setup, IdentityScope::Asset, None)
    );
    assert_eq!(
        (
            issue_params.plan_params.operation,
            issue_params.plan_params.identity_scope,
            issue_params.plan_params.delivery_purpose,
        ),
        (
            KemOperation::Issue,
            IdentityScope::Asset,
            Some(DeliveryPurpose::Mint),
        )
    );
    assert_eq!(
        (
            reissue_params.plan_params.operation,
            reissue_params.plan_params.identity_scope,
            reissue_params.plan_params.delivery_purpose,
        ),
        (
            KemOperation::Reissue,
            IdentityScope::Asset,
            Some(DeliveryPurpose::Resale),
        )
    );
    assert_eq!(
        (
            encap_params.plan_params.operation,
            encap_params.plan_params.identity_scope,
            encap_params.plan_params.delivery_purpose,
            decap_params.plan_params.operation,
            decap_params.plan_params.identity_scope,
            decap_params.plan_params.delivery_purpose,
        ),
        (
            KemOperation::Encapsulate,
            IdentityScope::Asset,
            None,
            KemOperation::Decapsulate,
            IdentityScope::Asset,
            None,
        )
    );
    assert_eq!(
        setup_payload.idempotency_key.scope_kind(),
        IdempotencyScopeKind::StageExecution
    );
    assert_eq!(
        setup_payload.input.seed_source,
        KemSetupSeedSource::FreshEntropy
    );
    assert_eq!(
        (
            issue_payload.input.parameter_set.form_descriptor(),
            issue_payload.input.issuance_secret.form_descriptor(),
            reissue_payload.input.source_credential.form_descriptor(),
            encap_payload.input.parameter_set.form_descriptor(),
            decap_payload.input.credential.form_descriptor(),
            decap_payload.input.capsule.form_descriptor(),
        ),
        (
            ParameterSetFormDescriptor::C12MpCat5Asset,
            IssuanceSecretFormDescriptor::C12MpCat5Asset,
            CredentialProductFormDescriptor::C12MpCat5Asset,
            ParameterSetFormDescriptor::C12MpCat5Asset,
            CredentialProductFormDescriptor::C12MpCat5Asset,
            CapsuleFormDescriptor::C12MpCat5Asset,
        )
    );
    assert_eq!(
        (
            setup_output.parameter_set.form_descriptor(),
            setup_output.issuance_secret.form_descriptor(),
            setup_output.parameter_set_digest.form_descriptor(),
        ),
        (
            ParameterSetFormDescriptor::C12MpCat5Asset,
            IssuanceSecretFormDescriptor::C12MpCat5Asset,
            ParameterSetDigestFormDescriptor::CanonicalBytes64,
        )
    );
    assert_eq!(
        issue_output.issuance_secret_commit_receipt,
        expected_issue_receipt
    );
    assert_eq!(
        issue_output.retained_issuance_secret.form_descriptor(),
        IssuanceSecretFormDescriptor::C12MpCat5Asset
    );
    assert_eq!(
        issue_output.reissue_witness.form_descriptor(),
        ReissueWitnessFormDescriptor::C12MpCat5AssetMint
    );
    assert_eq!(
        reissue_output.source_credential_commit_receipt,
        expected_reissue_receipt
    );
    assert_eq!(
        reissue_output.reissued_credential.form_descriptor(),
        CredentialProductFormDescriptor::C12MpCat5Asset
    );
    assert_eq!(
        reissue_output.reissue_witness.form_descriptor(),
        ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer
    );
    assert_eq!(
        (
            encap_output.capsule.form_descriptor(),
            encap_output.encapsulated_key.form_descriptor(),
            decap_output.encapsulated_key.form_descriptor(),
        ),
        (
            CapsuleFormDescriptor::C12MpCat5Asset,
            EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
            EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
        )
    );
    assert!(matches!(
        issue_output.issuance_secret_commit_receipt.form_descriptor,
        SingleUseFormDescriptor::AssetScoped { .. }
    ));
    assert_eq!(
        CredentialForm::C12MpCat5Asset,
        issue_output
            .issued_credential
            .form_descriptor()
            .credential_form()
    );
} // test_support_builders_emit_coherent_c12_mp_cat5_asset_defaults_and_honor_overrides
