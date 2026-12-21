//! Test-only response synthesis helpers for [`super::test_support_port`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitReceiptOverrides, build_single_use_commit_receipt,
};
use protocol_products::credential_forms::IssuanceSecretFormDescriptor;
use protocol_products::deployment_identity::{
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, arb_malformed_principal_id,
    build_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyProductConstructorParamsOverrides, build_envelope_public_key_product,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentConstructorParamsOverrides,
    build_handshake_key_commitment, build_pq_key_commitment,
};

use crate::declaration::{
    CustodyBlobHeader, CustodyBlobHeaderOverrides, CustodyDerivationBranch, CustodyIdentifier,
    CustodyRecordKind, CustodyStagePlanParams, DeviceRole, MIN_CUSTODY_KEY_GENERATION,
    RecipientEnvelopeAlgebra, build_custody_blob_header,
};
use crate::port::{
    CustodyFamilyInput, CustodyFamilyOutput, FinalizeVerifiedUpgradeResponse,
    PersistEntitlementEnvelopeResponse, ProvisionDeviceAndEnvelopeSecretsResponse,
    ProvisionRootAuthorityResponse, ProvisionedRecipientEnvelopeKey,
    PurgeRevokedDeviceCustodyResponse, RecoverRootFromHolderSeedResponse,
    StoreErasedRzIssuanceSecretResponse, VerifyAndStageInPlaceUpgradeResponse,
};

use super::test_support_port::TestPortMode;
use super::test_support_port_reads::build_conforming_read_output;

pub(super) fn make_header(
    plan: CustodyStagePlanParams,
    record_kind: CustodyRecordKind,
    derivation_branch: CustodyDerivationBranch,
    principal_id_form: PrincipalIdFormDescriptor,
) -> CustodyBlobHeader {
    build_custody_blob_header(CustodyBlobHeaderOverrides {
        blob_version: Some(plan.expected_blob_version()),
        adapter_identifier: Some(CustodyIdentifier::Keyring),
        device_role: Some(plan.device_role()),
        record_kind: Some(record_kind),
        wrapping_key_protection: Some(plan.wrapping_key_protection()),
        kdf_profile: Some(plan.kdf_profile()),
        derivation_branch: Some(derivation_branch),
        principal_id_form: Some(principal_id_form),
        ..Default::default()
    })
}

pub(super) fn build_conforming_fresh_output(
    plan: CustodyStagePlanParams,
    input: CustodyFamilyInput,
    mode: TestPortMode,
) -> CustodyFamilyOutput {
    match input {
        CustodyFamilyInput::ProvisionRootAuthority(req) => {
            let principal_form = if mode == TestPortMode::MismatchedOutputPrincipalForm {
                match req.principal_id_form {
                    PrincipalIdFormDescriptor::EvmBytes20 => {
                        PrincipalIdFormDescriptor::ProtocolBytes64
                    }
                    PrincipalIdFormDescriptor::ProtocolBytes64 => {
                        PrincipalIdFormDescriptor::EvmBytes20
                    }
                }
            } else {
                req.principal_id_form
            };
            let holder_header = if mode == TestPortMode::EmitMismatchedHeaderRole {
                build_custody_blob_header(CustodyBlobHeaderOverrides {
                    blob_version: Some(plan.expected_blob_version()),
                    device_role: Some(DeviceRole::Reader),
                    record_kind: Some(CustodyRecordKind::DeviceMlDsa87SignerKey),
                    derivation_branch: Some(CustodyDerivationBranch::EnvelopeSecrets),
                    principal_id_form: Some(principal_form),
                    ..Default::default()
                })
            } else {
                make_header(
                    plan,
                    CustodyRecordKind::HolderSeed,
                    CustodyDerivationBranch::ControlAuthority,
                    principal_form,
                )
            };
            let principal_id = if mode == TestPortMode::EmitMalformedPrincipalId {
                let mut runner = super::contract_samples::new_seeded_runner(77);
                super::contract_samples::sample_value(
                    &arb_malformed_principal_id(principal_form),
                    &mut runner,
                )
                .expect("malformed principal id")
            } else {
                build_principal_id(PrincipalIdConstructorParamsOverrides {
                    form_descriptor: Some(principal_form),
                    view: None,
                })
            };
            CustodyFamilyOutput::ProvisionRootAuthority(Box::new(ProvisionRootAuthorityResponse {
                principal_id,
                signing_scheme: req.signing_scheme,
                handshake_commitment: build_handshake_key_commitment(
                    HandshakeKeyCommitmentConstructorParamsOverrides {
                        form_descriptor: Some(req.handshake_commitment_form),
                        view: None,
                    },
                ),
                pq_anchor_commitment: build_pq_key_commitment(
                    PqKeyCommitmentConstructorParamsOverrides {
                        form_descriptor: Some(req.pq_anchor_commitment_form),
                        view: None,
                    },
                ),
                holder_seed_header: holder_header,
                identity_signing_header: make_header(
                    plan,
                    CustodyRecordKind::RootIdentitySigningKey,
                    CustodyDerivationBranch::ControlAuthority,
                    principal_form,
                ),
                pq_anchor_header: make_header(
                    plan,
                    CustodyRecordKind::RootPqAnchorKey,
                    CustodyDerivationBranch::ControlAuthority,
                    principal_form,
                ),
                publisher_seed_header: req.publisher_derivation_seed.as_ref().map(|_| {
                    make_header(
                        plan,
                        CustodyRecordKind::PublisherDerivationSeed,
                        CustodyDerivationBranch::PublisherIssuance,
                        principal_form,
                    )
                }),
            }))
        }
        CustodyFamilyInput::ProvisionDeviceAndEnvelopeSecrets(req) => {
            let principal_form = req.principal_id.form_descriptor();
            let mut recipient_envelope_keys = BTreeMap::new();
            for key in std::iter::once(&req.primary_envelope_secret)
                .chain(req.additional_envelope_secrets.iter().flatten())
            {
                let alg = RecipientEnvelopeAlgebra::try_from_secret_key_form(key.form_descriptor())
                    .expect("admitted recipient algebra");
                recipient_envelope_keys.insert(
                    alg,
                    ProvisionedRecipientEnvelopeKey {
                        blob_header: make_header(
                            plan,
                            CustodyRecordKind::RecipientEnvelopeSecret,
                            CustodyDerivationBranch::EnvelopeSecrets,
                            principal_form,
                        ),
                        public_key: build_envelope_public_key_product(
                            EnvelopePublicKeyProductConstructorParamsOverrides {
                                form_descriptor: Some(alg.public_key_form()),
                                view: None,
                            },
                        ),
                    },
                );
            }
            CustodyFamilyOutput::ProvisionDeviceAndEnvelopeSecrets(Box::new(
                ProvisionDeviceAndEnvelopeSecretsResponse {
                    device_role: plan.device_role(),
                    principal_id: req.principal_id,
                    device_signer_header: make_header(
                        plan,
                        CustodyRecordKind::DeviceMlDsa87SignerKey,
                        CustodyDerivationBranch::EnvelopeSecrets,
                        principal_form,
                    ),
                    device_signer_commitment: build_handshake_key_commitment(
                        HandshakeKeyCommitmentConstructorParamsOverrides {
                            form_descriptor: Some(req.handshake_commitment_form),
                            view: None,
                        },
                    ),
                    recipient_envelope_keys,
                },
            ))
        }
        CustodyFamilyInput::StoreErasedRzIssuanceSecret(req) => {
            let issuance_form =
                IssuanceSecretFormDescriptor::from_credential_form(req.credential_form);
            let receipt_form = issuance_form
                .identity_scope()
                .to_single_use_form_descriptor(SecretFormDescriptor::IssuanceSecret {
                    declared_byte_length: 64,
                });
            CustodyFamilyOutput::StoreErasedRzIssuanceSecret(Box::new(
                StoreErasedRzIssuanceSecretResponse {
                    blob_header: make_header(
                        plan,
                        CustodyRecordKind::ErasedRzIssuanceSecret,
                        CustodyDerivationBranch::PublisherIssuance,
                        req.principal_id_form,
                    ),
                    deployment_id: req.deployment_id,
                    credential_form: req.credential_form,
                    parameter_set_digest: req.expected_parameter_set_digest,
                    issuance_origin: req.issuance_origin,
                    commit_receipt: build_single_use_commit_receipt(
                        SingleUseCommitReceiptOverrides {
                            form_descriptor: Some(receipt_form),
                            commit_mode: Some(SingleUseCommitMode::DurableStoreCustody),
                        },
                    ),
                },
            ))
        }
        CustodyFamilyInput::PersistEntitlementEnvelope(req) => {
            let credential_form = RecipientEnvelopeAlgebra::admit_entitlement_envelope_form(
                req.envelope.form_descriptor(),
            )
            .expect("admitted credential form");
            CustodyFamilyOutput::PersistEntitlementEnvelope(Box::new(
                PersistEntitlementEnvelopeResponse {
                    blob_header: make_header(
                        plan,
                        CustodyRecordKind::EntitlementEnvelopeRecord,
                        CustodyDerivationBranch::DirectWrap,
                        req.principal_id_form,
                    ),
                    entitlement_id: req.entitlement_id,
                    interval_index: req.interval_index,
                    parameter_set_digest: req.parameter_set_digest,
                    credential_form,
                },
            ))
        }
        CustodyFamilyInput::VerifyAndStageInPlaceUpgrade(req) => {
            let staged_blob_headers = req
                .retained_blob_headers
                .iter()
                .map(|hdr| {
                    build_custody_blob_header(CustodyBlobHeaderOverrides {
                        blob_version: Some(req.upgrade_form.target_blob_version()),
                        adapter_identifier: Some(CustodyIdentifier::Keyring),
                        device_role: Some(plan.device_role()),
                        record_kind: Some(hdr.record_kind()),
                        wrapping_key_protection: Some(plan.wrapping_key_protection()),
                        kdf_profile: Some(plan.kdf_profile()),
                        derivation_branch: Some(hdr.derivation_branch()),
                        principal_id_form: Some(req.expected_principal.form_descriptor()),
                        ..Default::default()
                    })
                })
                .collect();
            let verified_held_envelope_count =
                u32::try_from(req.held_envelopes_to_verify.len()).unwrap_or(u32::MAX);
            CustodyFamilyOutput::VerifyAndStageInPlaceUpgrade(Box::new(
                VerifyAndStageInPlaceUpgradeResponse {
                    source_blob_version: req.upgrade_form.source_blob_version(),
                    target_blob_version: req.upgrade_form.target_blob_version(),
                    device_role: plan.device_role(),
                    verified_principal: req.expected_principal,
                    verified_handshake_commitment: req.expected_handshake_commitment,
                    verified_pq_anchor_commitment: req.expected_pq_anchor_commitment,
                    verified_envelope_public_keys: req.expected_envelope_public_keys,
                    verified_held_suites: req.upgrade_form.held_envelope_suites().clone(),
                    staged_blob_headers,
                    verified_held_envelope_count,
                },
            ))
        }
        CustodyFamilyInput::FinalizeVerifiedUpgrade(req) => {
            let retired_blob_count =
                u32::try_from(req.superseded_blob_headers.len()).unwrap_or(u32::MAX);
            CustodyFamilyOutput::FinalizeVerifiedUpgrade(FinalizeVerifiedUpgradeResponse {
                device_role: plan.device_role(),
                source_blob_version: req.source_blob_version,
                active_blob_version: req.target_blob_version,
                principal_id: req.principal_id,
                active_blob_headers: req.staged_blob_headers,
                retired_blob_count,
                retired_wrapping_key_generation: MIN_CUSTODY_KEY_GENERATION,
            })
        }
        CustodyFamilyInput::RecoverRootFromHolderSeed(req) => {
            let principal_form = req.expected_principal.form_descriptor();
            let recovered_envelope_keys = req
                .target_envelope_algebras
                .iter()
                .map(|&alg| {
                    (
                        alg,
                        ProvisionedRecipientEnvelopeKey {
                            blob_header: make_header(
                                plan,
                                CustodyRecordKind::RecipientEnvelopeSecret,
                                CustodyDerivationBranch::EnvelopeSecrets,
                                principal_form,
                            ),
                            public_key: build_envelope_public_key_product(
                                EnvelopePublicKeyProductConstructorParamsOverrides {
                                    form_descriptor: Some(alg.public_key_form()),
                                    view: None,
                                },
                            ),
                        },
                    )
                })
                .collect();
            let restored_entitlement_headers = if req.chain_recovered_envelopes.is_empty() {
                BTreeSet::new()
            } else {
                BTreeSet::from([make_header(
                    plan,
                    CustodyRecordKind::EntitlementEnvelopeRecord,
                    CustodyDerivationBranch::DirectWrap,
                    principal_form,
                )])
            };
            CustodyFamilyOutput::RecoverRootFromHolderSeed(Box::new(
                RecoverRootFromHolderSeedResponse {
                    recovery_mode: req.recovery_mode,
                    recovered_principal: req.expected_principal,
                    signing_scheme: req.signing_scheme,
                    handshake_commitment: req.expected_handshake_commitment,
                    pq_anchor_commitment: req.expected_pq_anchor_commitment,
                    recovered_envelope_keys,
                    holder_seed_header: make_header(
                        plan,
                        CustodyRecordKind::HolderSeed,
                        CustodyDerivationBranch::ControlAuthority,
                        principal_form,
                    ),
                    identity_signing_header: make_header(
                        plan,
                        CustodyRecordKind::RootIdentitySigningKey,
                        CustodyDerivationBranch::ControlAuthority,
                        principal_form,
                    ),
                    pq_anchor_header: make_header(
                        plan,
                        CustodyRecordKind::RootPqAnchorKey,
                        CustodyDerivationBranch::ControlAuthority,
                        principal_form,
                    ),
                    publisher_seed_header: req.publisher_derivation_seed.as_ref().map(|_| {
                        make_header(
                            plan,
                            CustodyRecordKind::PublisherDerivationSeed,
                            CustodyDerivationBranch::PublisherIssuance,
                            principal_form,
                        )
                    }),
                    restored_entitlement_headers,
                },
            ))
        }
        CustodyFamilyInput::PurgeRevokedDeviceCustody(req) => {
            let purged_record_count =
                u32::try_from(req.target_blob_headers.len()).unwrap_or(u32::MAX);
            CustodyFamilyOutput::PurgeRevokedDeviceCustody(PurgeRevokedDeviceCustodyResponse {
                device_role: plan.device_role(),
                blob_version: plan.expected_blob_version(),
                principal_id: req.principal_id,
                purged_blob_headers: req.target_blob_headers,
                purged_record_count,
                wrapping_key_retired: true,
            })
        }
        CustodyFamilyInput::ReadCustodiedMaterial(req) => build_conforming_read_output(plan, *req),
    }
}
