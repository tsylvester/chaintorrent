//! Test-only `ReadCustodiedMaterial` and `ResumeByKey` response synthesis helpers for [`super::test_support_port_responses`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    IntervalIndexConstructorParamsOverrides, ParameterSetDigestConstructorParamsOverrides,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, build_interval_index,
    build_parameter_set_digest, build_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductConstructorParamsOverrides, EnvelopeProductFormDescriptor,
    EnvelopePublicKeyProductConstructorParamsOverrides,
    EnvelopeSecretKeyProductConstructorParamsOverrides, build_envelope_product,
    build_envelope_public_key_product, build_envelope_secret_key_product,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentConstructorParamsOverrides,
    SignatureSchemeId, build_handshake_key_commitment, build_pq_key_commitment,
};

use crate::declaration::{
    CustodyBlobVersion, CustodyDerivationBranch, CustodyOperationKind, CustodyRecordKind,
    CustodyStagePlanParams, MIN_CUSTODY_KEY_GENERATION,
};
use crate::port::{
    CustodiedIssuanceSecretMaterialOverrides, CustodiedMaterialView, CustodyFamilyOutput,
    CustodyReadQuery, FinalizeVerifiedUpgradeResponse, ProvisionRootAuthorityResponse,
    PurgeRevokedDeviceCustodyResponse, ReadCustodiedMaterialRequest, ReadCustodiedMaterialResponse,
    build_custodied_issuance_secret_material,
};

use super::test_support_port::TestPortMode;
use super::test_support_port_responses::make_header;

pub(super) fn build_conforming_read_output(
    plan: CustodyStagePlanParams,
    req: ReadCustodiedMaterialRequest,
) -> CustodyFamilyOutput {
    let pform = req.principal_id_form;
    let material = match req.query {
        CustodyReadQuery::HolderSeed => {
            let holder_seed = SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: SecretFormDescriptor::HolderSeed {
                    declared_byte_length: 32,
                },
                secret_bytes: vec![0x33_u8; 32],
            })
            .expect("holder seed");
            CustodiedMaterialView::HolderSeed {
                blob_header: make_header(
                    plan,
                    CustodyRecordKind::HolderSeed,
                    CustodyDerivationBranch::ControlAuthority,
                    pform,
                ),
                holder_seed,
            }
        }
        CustodyReadQuery::RootIdentitySigningKey => CustodiedMaterialView::RootIdentitySigningKey {
            blob_header: make_header(
                plan,
                CustodyRecordKind::RootIdentitySigningKey,
                CustodyDerivationBranch::ControlAuthority,
                pform,
            ),
            signing_secret: SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: SecretFormDescriptor::IdentitySigningKey {
                    declared_byte_length: 32,
                },
                secret_bytes: vec![0x44_u8; 32],
            })
            .expect("signing secret"),
            handshake_commitment: build_handshake_key_commitment(
                HandshakeKeyCommitmentConstructorParamsOverrides::default(),
            ),
        },
        CustodyReadQuery::RootPqAnchorKey => CustodiedMaterialView::RootPqAnchorKey {
            blob_header: make_header(
                plan,
                CustodyRecordKind::RootPqAnchorKey,
                CustodyDerivationBranch::ControlAuthority,
                pform,
            ),
            pq_anchor_secret: SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: SecretFormDescriptor::PostQuantumAnchorKey {
                    declared_byte_length: 64,
                },
                secret_bytes: vec![0x55_u8; 64],
            })
            .expect("pq anchor secret"),
            pq_anchor_commitment: build_pq_key_commitment(
                PqKeyCommitmentConstructorParamsOverrides::default(),
            ),
        },
        CustodyReadQuery::PublisherDerivationSeed => {
            CustodiedMaterialView::PublisherDerivationSeed {
                blob_header: make_header(
                    plan,
                    CustodyRecordKind::PublisherDerivationSeed,
                    CustodyDerivationBranch::PublisherIssuance,
                    pform,
                ),
                publisher_seed: SecretWrapper::try_new(SecretWrapperConstructorParams {
                    form_descriptor: SecretFormDescriptor::PublisherDerivationSeed {
                        declared_byte_length: 32,
                    },
                    secret_bytes: vec![0x66_u8; 32],
                })
                .expect("publisher seed"),
            }
        }
        CustodyReadQuery::ErasedRzIssuanceSecret {
            deployment_id,
            credential_form,
        } => CustodiedMaterialView::ErasedRzIssuanceSecret(Box::new(
            build_custodied_issuance_secret_material(CustodiedIssuanceSecretMaterialOverrides {
                blob_header: Some(make_header(
                    plan,
                    CustodyRecordKind::ErasedRzIssuanceSecret,
                    CustodyDerivationBranch::PublisherIssuance,
                    pform,
                )),
                deployment_id: Some(deployment_id),
                credential_form: Some(credential_form),
                ..Default::default()
            }),
        )),
        CustodyReadQuery::DeviceMlDsa87SignerKey => CustodiedMaterialView::DeviceMlDsa87SignerKey {
            blob_header: make_header(
                plan,
                CustodyRecordKind::DeviceMlDsa87SignerKey,
                CustodyDerivationBranch::EnvelopeSecrets,
                pform,
            ),
            device_signing_secret: SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: SecretFormDescriptor::PostQuantumAnchorKey {
                    declared_byte_length: 64,
                },
                secret_bytes: vec![0x77_u8; 64],
            })
            .expect("device signer"),
            device_signer_commitment: build_handshake_key_commitment(
                HandshakeKeyCommitmentConstructorParamsOverrides::default(),
            ),
        },
        CustodyReadQuery::RecipientEnvelopeSecret { recipient_algebra } => {
            CustodiedMaterialView::RecipientEnvelopeSecret {
                blob_header: make_header(
                    plan,
                    CustodyRecordKind::RecipientEnvelopeSecret,
                    CustodyDerivationBranch::EnvelopeSecrets,
                    pform,
                ),
                recipient_algebra,
                secret_key: build_envelope_secret_key_product(
                    EnvelopeSecretKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(recipient_algebra.secret_key_form()),
                        view: None,
                    },
                ),
                public_key: build_envelope_public_key_product(
                    EnvelopePublicKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(recipient_algebra.public_key_form()),
                        view: None,
                    },
                ),
            }
        }
        CustodyReadQuery::EntitlementEnvelopeRecord {
            entitlement_id,
            expected_interval,
        } => {
            let credential_form = CredentialForm::C12MpCat5Asset;
            let envelope = build_envelope_product(EnvelopeProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopeProductFormDescriptor::from_credential_form(
                    credential_form,
                )),
                view: None,
            });
            let interval_index = expected_interval.unwrap_or_else(|| {
                build_interval_index(IntervalIndexConstructorParamsOverrides::default())
            });
            let parameter_set_digest =
                build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default());
            CustodiedMaterialView::EntitlementEnvelopeRecord {
                blob_header: make_header(
                    plan,
                    CustodyRecordKind::EntitlementEnvelopeRecord,
                    CustodyDerivationBranch::DirectWrap,
                    pform,
                ),
                entitlement_id,
                interval_index,
                parameter_set_digest,
                credential_form,
                envelope,
            }
        }
    };
    CustodyFamilyOutput::ReadCustodiedMaterial(Box::new(ReadCustodiedMaterialResponse {
        device_role: plan.device_role(),
        material,
    }))
}

pub(super) fn build_conforming_resume_output(
    plan: CustodyStagePlanParams,
    mode: TestPortMode,
) -> CustodyFamilyOutput {
    let op = plan.operation_kind();
    let role = plan.device_role();
    let ver = plan.expected_blob_version();
    let pform = PrincipalIdFormDescriptor::EvmBytes20;
    let principal_id = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(pform),
        view: None,
    });
    if mode == TestPortMode::MalformedWrongOutputVariant {
        return CustodyFamilyOutput::PurgeRevokedDeviceCustody(PurgeRevokedDeviceCustodyResponse {
            device_role: role,
            blob_version: ver,
            principal_id,
            purged_blob_headers: BTreeSet::from([make_header(
                plan,
                CustodyRecordKind::DeviceMlDsa87SignerKey,
                CustodyDerivationBranch::EnvelopeSecrets,
                pform,
            )]),
            purged_record_count: 1,
            wrapping_key_retired: true,
        });
    }
    match op {
        CustodyOperationKind::PurgeRevokedDeviceCustody => {
            CustodyFamilyOutput::PurgeRevokedDeviceCustody(PurgeRevokedDeviceCustodyResponse {
                device_role: role,
                blob_version: ver,
                principal_id,
                purged_blob_headers: BTreeSet::from([make_header(
                    plan,
                    CustodyRecordKind::DeviceMlDsa87SignerKey,
                    CustodyDerivationBranch::EnvelopeSecrets,
                    pform,
                )]),
                purged_record_count: 1,
                wrapping_key_retired: true,
            })
        }
        CustodyOperationKind::FinalizeVerifiedUpgrade => {
            CustodyFamilyOutput::FinalizeVerifiedUpgrade(FinalizeVerifiedUpgradeResponse {
                device_role: role,
                source_blob_version: CustodyBlobVersion::V1,
                active_blob_version: ver,
                principal_id,
                active_blob_headers: BTreeSet::from([make_header(
                    plan,
                    CustodyRecordKind::DeviceMlDsa87SignerKey,
                    CustodyDerivationBranch::EnvelopeSecrets,
                    pform,
                )]),
                retired_blob_count: 1,
                retired_wrapping_key_generation: MIN_CUSTODY_KEY_GENERATION,
            })
        }
        CustodyOperationKind::ProvisionRootAuthority
        | CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets
        | CustodyOperationKind::StoreErasedRzIssuanceSecret
        | CustodyOperationKind::PersistEntitlementEnvelope
        | CustodyOperationKind::VerifyAndStageInPlaceUpgrade
        | CustodyOperationKind::RecoverRootFromHolderSeed
        | CustodyOperationKind::ReadCustodiedMaterial => {
            let hdr = make_header(
                plan,
                CustodyRecordKind::HolderSeed,
                CustodyDerivationBranch::ControlAuthority,
                pform,
            );
            CustodyFamilyOutput::ProvisionRootAuthority(Box::new(ProvisionRootAuthorityResponse {
                principal_id,
                signing_scheme: SignatureSchemeId::MlDsa87,
                handshake_commitment: build_handshake_key_commitment(
                    HandshakeKeyCommitmentConstructorParamsOverrides::default(),
                ),
                pq_anchor_commitment: build_pq_key_commitment(
                    PqKeyCommitmentConstructorParamsOverrides::default(),
                ),
                holder_seed_header: hdr,
                identity_signing_header: make_header(
                    plan,
                    CustodyRecordKind::RootIdentitySigningKey,
                    CustodyDerivationBranch::ControlAuthority,
                    pform,
                ),
                pq_anchor_header: make_header(
                    plan,
                    CustodyRecordKind::RootPqAnchorKey,
                    CustodyDerivationBranch::ControlAuthority,
                    pform,
                ),
                publisher_seed_header: None,
            }))
        }
    }
}
