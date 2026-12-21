//! Unit tests for `Ord` ordering, read-query/view record projections, operation-kind projections, and invocation envelope predicates.

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    DeploymentIdConstructorParamsOverrides, EntitlementIdConstructorParamsOverrides,
    IntervalIndexConstructorParamsOverrides, ParameterSetDigestConstructorParamsOverrides,
    build_deployment_id, build_entitlement_id, build_interval_index, build_parameter_set_digest,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductConstructorParamsOverrides, EnvelopeProductFormDescriptor,
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProductConstructorParamsOverrides,
    EnvelopeSecretKeyFormDescriptor, EnvelopeSecretKeyProductConstructorParamsOverrides,
    build_envelope_product, build_envelope_public_key_product, build_envelope_secret_key_product,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentConstructorParamsOverrides,
    build_handshake_key_commitment, build_pq_key_commitment,
};

use crate::declaration::{
    CustodyBlobHeaderOverrides, CustodyDerivationBranch, CustodyOperationKind, CustodyRecordKind,
    CustodyStagePlanParamsOverrides, DeviceRole, RecipientEnvelopeAlgebra,
    build_custody_blob_header, build_custody_stage_plan_params,
};

use super::interface::{
    CustodiedMaterialView, CustodyFamilyInput, CustodyFamilyOutput, CustodyInvocationEnvelope,
    CustodyReadQuery, MAX_CUSTODY_ADDITIONAL_ENVELOPE_SECRETS, MAX_CUSTODY_OPERATION_BLOB_HEADERS,
    MAX_CUSTODY_RECOVERY_ENVELOPES, MAX_CUSTODY_UPGRADE_HELD_ENVELOPES,
};
use super::mock::{
    CustodiedIssuanceSecretMaterialOverrides, CustodyInputFormProjectionParamsOverrides,
    CustodyOutputFormProjectionParamsOverrides, CustodyPortParamsOverrides,
    CustodyPortPayloadOverrides, build_custodied_issuance_secret_material,
    build_custody_input_form_projection_params, build_custody_output_form_projection_params,
    build_custody_port_params, build_custody_port_payload, build_finalize_verified_upgrade_request,
    build_finalize_verified_upgrade_response, build_held_envelope_upgrade_target,
    build_persist_entitlement_envelope_request, build_persist_entitlement_envelope_response,
    build_provision_device_and_envelope_secrets_request,
    build_provision_device_and_envelope_secrets_response, build_provision_root_authority_request,
    build_provision_root_authority_response, build_provisioned_recipient_envelope_key,
    build_purge_revoked_device_custody_request, build_purge_revoked_device_custody_response,
    build_read_custodied_material_request, build_read_custodied_material_response,
    build_recover_root_from_holder_seed_request, build_recover_root_from_holder_seed_response,
    build_recovered_entitlement_envelope, build_store_erased_rz_issuance_secret_request,
    build_store_erased_rz_issuance_secret_response,
    build_verify_and_stage_in_place_upgrade_request,
    build_verify_and_stage_in_place_upgrade_response,
};

/// Covers: IW-02, BRANCH-PORT-PARAMS-ORDER
/// Contract: CustodyPortParams, CustodyInputFormProjectionParams, and CustodyOutputFormProjectionParams delegate canonical Ord total ordering identically to CustodyStagePlanParams across BTreeSet insertion.
/// Arrange: three distinct CustodyStagePlanParams (Root ProvisionRootAuthority, Root ReadCustodiedMaterial, Reader ReadCustodiedMaterial) wrapped into CustodyPortParams, CustodyInputFormProjectionParams, and CustodyOutputFormProjectionParams.
/// Act: insert each trio in reverse order into a BTreeSet and collect sorted order alongside direct cmp comparisons.
/// Assert: each BTreeSet iteration order and Ord::cmp result matches CustodyStagePlanParams ordering identically, and collection-bound constants equal 4, 256, 256, and 256.
#[test]
fn port_and_projection_params_order_matches_stage_plan_params_and_bounds_hold() {
    // Arrange
    let p_root_prov = build_custody_stage_plan_params(CustodyStagePlanParamsOverrides {
        device_role: Some(DeviceRole::Root),
        operation_kind: Some(CustodyOperationKind::ProvisionRootAuthority),
        ..Default::default()
    });
    let p_root_read = build_custody_stage_plan_params(CustodyStagePlanParamsOverrides {
        device_role: Some(DeviceRole::Root),
        operation_kind: Some(CustodyOperationKind::ReadCustodiedMaterial),
        ..Default::default()
    });
    let p_reader_read = build_custody_stage_plan_params(CustodyStagePlanParamsOverrides {
        device_role: Some(DeviceRole::Reader),
        operation_kind: Some(CustodyOperationKind::ReadCustodiedMaterial),
        ..Default::default()
    });
    let expected_plans: Vec<_> = BTreeSet::from([p_reader_read, p_root_read, p_root_prov])
        .into_iter()
        .collect();

    let port_set = BTreeSet::from([
        build_custody_port_params(CustodyPortParamsOverrides {
            plan_params: Some(p_reader_read),
        }),
        build_custody_port_params(CustodyPortParamsOverrides {
            plan_params: Some(p_root_read),
        }),
        build_custody_port_params(CustodyPortParamsOverrides {
            plan_params: Some(p_root_prov),
        }),
    ]);
    let in_proj_set = BTreeSet::from([
        build_custody_input_form_projection_params(CustodyInputFormProjectionParamsOverrides {
            plan_params: Some(p_reader_read),
        }),
        build_custody_input_form_projection_params(CustodyInputFormProjectionParamsOverrides {
            plan_params: Some(p_root_read),
        }),
        build_custody_input_form_projection_params(CustodyInputFormProjectionParamsOverrides {
            plan_params: Some(p_root_prov),
        }),
    ]);
    let out_proj_set = BTreeSet::from([
        build_custody_output_form_projection_params(CustodyOutputFormProjectionParamsOverrides {
            plan_params: Some(p_reader_read),
        }),
        build_custody_output_form_projection_params(CustodyOutputFormProjectionParamsOverrides {
            plan_params: Some(p_root_read),
        }),
        build_custody_output_form_projection_params(CustodyOutputFormProjectionParamsOverrides {
            plan_params: Some(p_root_prov),
        }),
    ]);

    // Act
    let port_plans: Vec<_> = port_set.iter().map(|p| p.plan_params).collect();
    let in_plans: Vec<_> = in_proj_set.iter().map(|p| p.plan_params).collect();
    let out_plans: Vec<_> = out_proj_set.iter().map(|p| p.plan_params).collect();
    let cmp_port = build_custody_port_params(CustodyPortParamsOverrides {
        plan_params: Some(p_root_prov),
    })
    .cmp(&build_custody_port_params(CustodyPortParamsOverrides {
        plan_params: Some(p_reader_read),
    }));
    let cmp_in =
        build_custody_input_form_projection_params(CustodyInputFormProjectionParamsOverrides {
            plan_params: Some(p_root_prov),
        })
        .cmp(&build_custody_input_form_projection_params(
            CustodyInputFormProjectionParamsOverrides {
                plan_params: Some(p_reader_read),
            },
        ));
    let cmp_out =
        build_custody_output_form_projection_params(CustodyOutputFormProjectionParamsOverrides {
            plan_params: Some(p_root_prov),
        })
        .cmp(&build_custody_output_form_projection_params(
            CustodyOutputFormProjectionParamsOverrides {
                plan_params: Some(p_reader_read),
            },
        ));

    // Assert
    assert_eq!(port_plans, expected_plans);
    assert_eq!(in_plans, expected_plans);
    assert_eq!(out_plans, expected_plans);
    assert_eq!(cmp_port, p_root_prov.cmp(&p_reader_read));
    assert_eq!(cmp_in, p_root_prov.cmp(&p_reader_read));
    assert_eq!(cmp_out, p_root_prov.cmp(&p_reader_read));
    assert_eq!(MAX_CUSTODY_ADDITIONAL_ENVELOPE_SECRETS, 4_usize);
    assert_eq!(MAX_CUSTODY_OPERATION_BLOB_HEADERS, 256_usize);
    assert_eq!(MAX_CUSTODY_UPGRADE_HELD_ENVELOPES, 256_usize);
    assert_eq!(MAX_CUSTODY_RECOVERY_ENVELOPES, 256_usize);
} // port_and_projection_params_order_matches_stage_plan_params_and_bounds_hold

/// Covers: IW-04, CR-07, BRANCH-READ-QUERY-AND-VIEW-RECORD-PROJECTION
/// Contract: CustodyReadQuery::record_kind, CustodiedMaterialView::record_kind, and CustodiedMaterialView::blob_header map every closed variant 1-to-1 onto its CustodyRecordKind and carried CustodyBlobHeader.
/// Arrange: all eight CustodyReadQuery variants and all eight CustodiedMaterialView variants with distinct CustodyBlobHeader wrapping-key generations 1..=8.
/// Act: project record_kind() on all eight queries and both record_kind() and blob_header() on all eight views.
/// Assert: every query and view returns its exact 1-to-1 CustodyRecordKind and every view borrows the exact carried CustodyBlobHeader.
#[test]
fn read_query_and_material_view_project_all_eight_record_kinds_and_headers() {
    // Arrange
    let queries = [
        (CustodyReadQuery::HolderSeed, CustodyRecordKind::HolderSeed),
        (
            CustodyReadQuery::RootIdentitySigningKey,
            CustodyRecordKind::RootIdentitySigningKey,
        ),
        (
            CustodyReadQuery::RootPqAnchorKey,
            CustodyRecordKind::RootPqAnchorKey,
        ),
        (
            CustodyReadQuery::PublisherDerivationSeed,
            CustodyRecordKind::PublisherDerivationSeed,
        ),
        (
            CustodyReadQuery::ErasedRzIssuanceSecret {
                deployment_id: build_deployment_id(
                    DeploymentIdConstructorParamsOverrides::default(),
                ),
                credential_form: CredentialForm::C12MpCat5Asset,
            },
            CustodyRecordKind::ErasedRzIssuanceSecret,
        ),
        (
            CustodyReadQuery::DeviceMlDsa87SignerKey,
            CustodyRecordKind::DeviceMlDsa87SignerKey,
        ),
        (
            CustodyReadQuery::RecipientEnvelopeSecret {
                recipient_algebra: RecipientEnvelopeAlgebra::ModuleLweCat5,
            },
            CustodyRecordKind::RecipientEnvelopeSecret,
        ),
        (
            CustodyReadQuery::EntitlementEnvelopeRecord {
                entitlement_id: build_entitlement_id(
                    EntitlementIdConstructorParamsOverrides::default(),
                ),
                expected_interval: Some(build_interval_index(
                    IntervalIndexConstructorParamsOverrides::default(),
                )),
            },
            CustodyRecordKind::EntitlementEnvelopeRecord,
        ),
    ];

    let h_seed = build_custody_blob_header(CustodyBlobHeaderOverrides {
        record_kind: Some(CustodyRecordKind::HolderSeed),
        wrapping_key_generation: Some(1),
        ..Default::default()
    });
    let h_root_sig = build_custody_blob_header(CustodyBlobHeaderOverrides {
        record_kind: Some(CustodyRecordKind::RootIdentitySigningKey),
        wrapping_key_generation: Some(2),
        ..Default::default()
    });
    let h_pq = build_custody_blob_header(CustodyBlobHeaderOverrides {
        record_kind: Some(CustodyRecordKind::RootPqAnchorKey),
        wrapping_key_generation: Some(3),
        ..Default::default()
    });
    let h_pub = build_custody_blob_header(CustodyBlobHeaderOverrides {
        record_kind: Some(CustodyRecordKind::PublisherDerivationSeed),
        derivation_branch: Some(CustodyDerivationBranch::PublisherIssuance),
        wrapping_key_generation: Some(4),
        ..Default::default()
    });
    let h_iss = build_custody_blob_header(CustodyBlobHeaderOverrides {
        record_kind: Some(CustodyRecordKind::ErasedRzIssuanceSecret),
        derivation_branch: Some(CustodyDerivationBranch::PublisherIssuance),
        wrapping_key_generation: Some(5),
        ..Default::default()
    });
    let h_dev = build_custody_blob_header(CustodyBlobHeaderOverrides {
        device_role: Some(DeviceRole::Reader),
        record_kind: Some(CustodyRecordKind::DeviceMlDsa87SignerKey),
        derivation_branch: Some(CustodyDerivationBranch::EnvelopeSecrets),
        wrapping_key_generation: Some(6),
        ..Default::default()
    });
    let h_env_sec = build_custody_blob_header(CustodyBlobHeaderOverrides {
        device_role: Some(DeviceRole::Reader),
        record_kind: Some(CustodyRecordKind::RecipientEnvelopeSecret),
        derivation_branch: Some(CustodyDerivationBranch::EnvelopeSecrets),
        wrapping_key_generation: Some(7),
        ..Default::default()
    });
    let h_ent = build_custody_blob_header(CustodyBlobHeaderOverrides {
        device_role: Some(DeviceRole::Reader),
        record_kind: Some(CustodyRecordKind::EntitlementEnvelopeRecord),
        derivation_branch: Some(CustodyDerivationBranch::DirectWrap),
        wrapping_key_generation: Some(8),
        ..Default::default()
    });

    let views = [
        (
            CustodiedMaterialView::HolderSeed {
                blob_header: h_seed,
                holder_seed: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                        declared_byte_length: 32,
                    }),
                    secret_bytes: None,
                }),
            },
            CustodyRecordKind::HolderSeed,
            h_seed,
        ),
        (
            CustodiedMaterialView::RootIdentitySigningKey {
                blob_header: h_root_sig,
                signing_secret: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::IdentitySigningKey {
                        declared_byte_length: 32,
                    }),
                    secret_bytes: None,
                }),
                handshake_commitment: build_handshake_key_commitment(
                    HandshakeKeyCommitmentConstructorParamsOverrides::default(),
                ),
            },
            CustodyRecordKind::RootIdentitySigningKey,
            h_root_sig,
        ),
        (
            CustodiedMaterialView::RootPqAnchorKey {
                blob_header: h_pq,
                pq_anchor_secret: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::PostQuantumAnchorKey {
                        declared_byte_length: 32,
                    }),
                    secret_bytes: None,
                }),
                pq_anchor_commitment: build_pq_key_commitment(
                    PqKeyCommitmentConstructorParamsOverrides::default(),
                ),
            },
            CustodyRecordKind::RootPqAnchorKey,
            h_pq,
        ),
        (
            CustodiedMaterialView::PublisherDerivationSeed {
                blob_header: h_pub,
                publisher_seed: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::PublisherDerivationSeed {
                        declared_byte_length: 32,
                    }),
                    secret_bytes: None,
                }),
            },
            CustodyRecordKind::PublisherDerivationSeed,
            h_pub,
        ),
        (
            CustodiedMaterialView::ErasedRzIssuanceSecret(Box::new(
                build_custodied_issuance_secret_material(
                    CustodiedIssuanceSecretMaterialOverrides {
                        blob_header: Some(h_iss),
                        ..Default::default()
                    },
                ),
            )),
            CustodyRecordKind::ErasedRzIssuanceSecret,
            h_iss,
        ),
        (
            CustodiedMaterialView::DeviceMlDsa87SignerKey {
                blob_header: h_dev,
                device_signing_secret: build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SecretFormDescriptor::PostQuantumAnchorKey {
                            declared_byte_length: 32,
                        }),
                        secret_bytes: None,
                    },
                ),
                device_signer_commitment: build_handshake_key_commitment(
                    HandshakeKeyCommitmentConstructorParamsOverrides::default(),
                ),
            },
            CustodyRecordKind::DeviceMlDsa87SignerKey,
            h_dev,
        ),
        (
            CustodiedMaterialView::RecipientEnvelopeSecret {
                blob_header: h_env_sec,
                recipient_algebra: RecipientEnvelopeAlgebra::ModuleLweCat5,
                secret_key: build_envelope_secret_key_product(
                    EnvelopeSecretKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(
                            EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient,
                        ),
                        view: None,
                    },
                ),
                public_key: build_envelope_public_key_product(
                    EnvelopePublicKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(
                            EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                        ),
                        view: None,
                    },
                ),
            },
            CustodyRecordKind::RecipientEnvelopeSecret,
            h_env_sec,
        ),
        (
            CustodiedMaterialView::EntitlementEnvelopeRecord {
                blob_header: h_ent,
                entitlement_id: build_entitlement_id(
                    EntitlementIdConstructorParamsOverrides::default(),
                ),
                interval_index: build_interval_index(
                    IntervalIndexConstructorParamsOverrides::default(),
                ),
                parameter_set_digest: build_parameter_set_digest(
                    ParameterSetDigestConstructorParamsOverrides::default(),
                ),
                credential_form: CredentialForm::C12MpCat5Asset,
                envelope: build_envelope_product(EnvelopeProductConstructorParamsOverrides {
                    form_descriptor: Some(EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe),
                    view: None,
                }),
            },
            CustodyRecordKind::EntitlementEnvelopeRecord,
            h_ent,
        ),
    ];

    // Act
    let actual_query_kinds: Vec<_> = queries.iter().map(|(q, _)| q.record_kind()).collect();
    let expected_query_kinds: Vec<_> = queries.iter().map(|(_, k)| *k).collect();
    let actual_view_pairs: Vec<_> = views
        .iter()
        .map(|(v, _, _)| (v.record_kind(), *v.blob_header()))
        .collect();
    let expected_view_pairs: Vec<_> = views.iter().map(|(_, k, h)| (*k, *h)).collect();

    // Assert
    assert_eq!(actual_query_kinds, expected_query_kinds);
    assert_eq!(actual_view_pairs, expected_view_pairs);
} // read_query_and_material_view_project_all_eight_record_kinds_and_headers

/// Covers: IW-02, IW-04, IW-05, BRANCH-INPUT-AND-OUTPUT-OPERATION-KIND, BRANCH-INVOCATION-ENVELOPE-FRESH-OR-RESUME
/// Contract: CustodyFamilyInput::operation_kind and CustodyFamilyOutput::operation_kind map all nine variants 1-to-1 onto CustodyOperationKind, and CustodyInvocationEnvelope reports Fresh vs ResumeByKey accurately.
/// Arrange: all nine CustodyFamilyInput variants, all nine CustodyFamilyOutput variants, one Fresh envelope, one ResumeByKey envelope, and the auxiliary sub-record builders.
/// Act: evaluate operation_kind() on all nine inputs and outputs, and is_resume_by_key()/operation_kind() on both envelope arms.
/// Assert: every input and output maps 1-to-1 onto CustodyOperationKind::ALL, Fresh returns (false, Some(ProvisionRootAuthority)), and ResumeByKey returns (true, None).
#[test]
fn input_output_and_invocation_envelope_project_operation_kinds() {
    // Arrange
    let inputs = [
        CustodyFamilyInput::ProvisionRootAuthority(Box::new(
            build_provision_root_authority_request(Default::default()),
        )),
        CustodyFamilyInput::ProvisionDeviceAndEnvelopeSecrets(Box::new(
            build_provision_device_and_envelope_secrets_request(Default::default()),
        )),
        CustodyFamilyInput::StoreErasedRzIssuanceSecret(Box::new(
            build_store_erased_rz_issuance_secret_request(Default::default()),
        )),
        CustodyFamilyInput::PersistEntitlementEnvelope(Box::new(
            build_persist_entitlement_envelope_request(Default::default()),
        )),
        CustodyFamilyInput::VerifyAndStageInPlaceUpgrade(Box::new(
            build_verify_and_stage_in_place_upgrade_request(Default::default()),
        )),
        CustodyFamilyInput::FinalizeVerifiedUpgrade(build_finalize_verified_upgrade_request(
            Default::default(),
        )),
        CustodyFamilyInput::RecoverRootFromHolderSeed(Box::new(
            build_recover_root_from_holder_seed_request(Default::default()),
        )),
        CustodyFamilyInput::PurgeRevokedDeviceCustody(build_purge_revoked_device_custody_request(
            Default::default(),
        )),
        CustodyFamilyInput::ReadCustodiedMaterial(Box::new(build_read_custodied_material_request(
            Default::default(),
        ))),
    ];
    let outputs = [
        CustodyFamilyOutput::ProvisionRootAuthority(Box::new(
            build_provision_root_authority_response(Default::default()),
        )),
        CustodyFamilyOutput::ProvisionDeviceAndEnvelopeSecrets(Box::new(
            build_provision_device_and_envelope_secrets_response(Default::default()),
        )),
        CustodyFamilyOutput::StoreErasedRzIssuanceSecret(Box::new(
            build_store_erased_rz_issuance_secret_response(Default::default()),
        )),
        CustodyFamilyOutput::PersistEntitlementEnvelope(Box::new(
            build_persist_entitlement_envelope_response(Default::default()),
        )),
        CustodyFamilyOutput::VerifyAndStageInPlaceUpgrade(Box::new(
            build_verify_and_stage_in_place_upgrade_response(Default::default()),
        )),
        CustodyFamilyOutput::FinalizeVerifiedUpgrade(build_finalize_verified_upgrade_response(
            Default::default(),
        )),
        CustodyFamilyOutput::RecoverRootFromHolderSeed(Box::new(
            build_recover_root_from_holder_seed_response(Default::default()),
        )),
        CustodyFamilyOutput::PurgeRevokedDeviceCustody(
            build_purge_revoked_device_custody_response(Default::default()),
        ),
        CustodyFamilyOutput::ReadCustodiedMaterial(Box::new(
            build_read_custodied_material_response(Default::default()),
        )),
    ];
    let fresh_payload = build_custody_port_payload(CustodyPortPayloadOverrides::default());
    let resume_envelope = CustodyInvocationEnvelope::ResumeByKey;
    let _sub_key = build_provisioned_recipient_envelope_key(Default::default());
    let _sub_target = build_held_envelope_upgrade_target(Default::default());
    let _sub_recovered = build_recovered_entitlement_envelope(Default::default());

    // Act
    let actual_input_ops: Vec<_> = inputs
        .iter()
        .map(CustodyFamilyInput::operation_kind)
        .collect();
    let actual_output_ops: Vec<_> = outputs
        .iter()
        .map(CustodyFamilyOutput::operation_kind)
        .collect();
    let fresh_flags = (
        fresh_payload.envelope.is_resume_by_key(),
        fresh_payload.envelope.operation_kind(),
    );
    let resume_flags = (
        resume_envelope.is_resume_by_key(),
        resume_envelope.operation_kind(),
    );

    // Assert
    assert_eq!(actual_input_ops, CustodyOperationKind::ALL);
    assert_eq!(actual_output_ops, CustodyOperationKind::ALL);
    assert_eq!(
        fresh_flags,
        (false, Some(CustodyOperationKind::ProvisionRootAuthority))
    );
    assert_eq!(resume_flags, (true, None));
} // input_output_and_invocation_envelope_project_operation_kinds
