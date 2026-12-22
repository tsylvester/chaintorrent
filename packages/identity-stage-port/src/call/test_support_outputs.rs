//! Shared `#[cfg(test)]` receipt-validation and output-synthesis helpers for [`super::test_support::ConfigurableIdentityStagePort`].

use std::collections::BTreeSet;

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::compatibility_suite::CompatibilityStatementReceiptParams;
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdReceiptParams, DeploymentIdReceiptParams, EVM_PRINCIPAL_ID_BYTES,
    EvmBytes20PrincipalViewOverrides, ParameterSetDigestReceiptParams,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdReceiptParams,
    PrincipalIdView, SettlementTierIdentifier, arb_malformed_deployment_id,
    arb_malformed_principal_id, build_evm_bytes20_principal_view, build_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductConstructorParamsOverrides, EnvelopeProductFormDescriptor,
    EnvelopePublicKeyProductReceiptParams, EnvelopeSecretKeyProductReceiptParams, EnvelopeView,
    MlKem1024PairwiseEnvelopeViewOverrides, PopStatementProductReceiptParams,
    WrapCoinsProductReceiptParams, arb_malformed_envelope_product,
    arb_malformed_envelope_public_key_product, build_envelope_product,
    build_ml_kem_1024_pairwise_envelope_view,
};
use protocol_products::intent_and_voucher_forms::SignedIntentReceiptParams;
use protocol_products::key_commitment::{
    DidDocumentAnchorReceiptParams, HandshakeKeyCommitmentReceiptParams,
    PqKeyCommitmentReceiptParams, arb_malformed_did_document_anchor,
    arb_malformed_handshake_key_commitment, arb_malformed_pq_key_commitment,
};

use crate::declaration::{
    BoundIdentityOutputOverrides, DeviceRegistryMutationOutputOverrides, IdentityDevicePermission,
    IdentityDeviceRole, IdentityStageFreshInput, IdentityStageInputSlot,
    IdentityStageOperationPlanParams, IdentityStageOutput, IdentityStageOutputFormBundle,
    IdentityStagePlanParameters, MIN_CUSTODY_ADAPTER_VERSION,
    PairedReaderEnvelopeSyncOutputConstructorParamsOverrides,
    PurgedRevokedDeviceOutputConstructorParamsOverrides, RecoveredIdentityOutputOverrides,
    RegisteredEnvelopeKeysOutputOverrides, RevokedDeviceOutputOverrides,
    RotatedAuthorityOutputConstructorParamsOverrides, RotatedPqKeyCommitmentOutputOverrides,
    UpgradedCustodyOutputConstructorParamsOverrides, build_bound_identity_output,
    build_device_registry_mutation_output, build_paired_reader_envelope_sync_output,
    build_purged_revoked_device_output, build_recovered_identity_output,
    build_registered_envelope_keys_output, build_revoked_device_output,
    build_rotated_authority_output, build_rotated_pq_key_commitment_output,
    build_upgraded_custody_output,
};

use super::test_support::TestPortFault;

pub(super) fn validate_fresh_receipts(
    input: &IdentityStageFreshInput,
) -> Result<(), IdentityStageInputSlot> {
    match input {
        IdentityStageFreshInput::BindIdentity(b) => {
            b.principal
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: b.principal.form_descriptor(),
                })
                .map_err(|_| IdentityStageInputSlot::Principal)?;
            b.signed_intent
                .decode_receipt(SignedIntentReceiptParams {
                    accepted_form: b.signed_intent.form_descriptor(),
                })
                .map_err(|_| IdentityStageInputSlot::SignedIntent)?;
            b.handshake_key_commitment
                .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                    accepted_form: b.handshake_key_commitment.form_descriptor(),
                })
                .map_err(|_| IdentityStageInputSlot::HandshakeKeyCommitment)?;
            b.pq_key_commitment
                .decode_receipt(PqKeyCommitmentReceiptParams {
                    accepted_form: b.pq_key_commitment.form_descriptor(),
                })
                .map_err(|_| IdentityStageInputSlot::PqKeyCommitment)?;
            b.did_document_anchor
                .decode_receipt(DidDocumentAnchorReceiptParams {
                    accepted_form: b.did_document_anchor.form_descriptor(),
                })
                .map_err(|_| IdentityStageInputSlot::DidDocumentAnchor)?;
            Ok(())
        }
        IdentityStageFreshInput::RegisterEnvelopeKeys(r) => {
            r.principal
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: r.principal.form_descriptor(),
                })
                .map_err(|_| IdentityStageInputSlot::Principal)?;
            r.signed_intent
                .decode_receipt(SignedIntentReceiptParams {
                    accepted_form: r.signed_intent.form_descriptor(),
                })
                .map_err(|_| IdentityStageInputSlot::SignedIntent)?;
            r.envelope_public_key
                .decode_receipt(EnvelopePublicKeyProductReceiptParams {
                    accepted_form: r.envelope_public_key.form_descriptor(),
                })
                .map_err(|_| IdentityStageInputSlot::EnvelopePublicKey)?;
            r.pop_statement
                .decode_receipt(PopStatementProductReceiptParams {
                    accepted_form: r.pop_statement.form_descriptor(),
                })
                .map_err(|_| IdentityStageInputSlot::PopStatement)?;
            r.compatibility_statement
                .decode_receipt(CompatibilityStatementReceiptParams {
                    accepted_form: r.compatibility_statement.form_descriptor(),
                })
                .map_err(|_| IdentityStageInputSlot::CompatibilityStatement)?;
            Ok(())
        }
        IdentityStageFreshInput::RotatePqKeyCommitment(r) => {
            r.principal
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: r.principal.form_descriptor(),
                })
                .map_err(|_| IdentityStageInputSlot::Principal)?;
            r.signed_intent
                .decode_receipt(SignedIntentReceiptParams {
                    accepted_form: r.signed_intent.form_descriptor(),
                })
                .map_err(|_| IdentityStageInputSlot::SignedIntent)?;
            r.current_pq_key_commitment
                .decode_receipt(PqKeyCommitmentReceiptParams {
                    accepted_form: r.current_pq_key_commitment.form_descriptor(),
                })
                .map_err(|_| IdentityStageInputSlot::PqKeyCommitment)?;
            r.next_pq_key_commitment
                .decode_receipt(PqKeyCommitmentReceiptParams {
                    accepted_form: r.next_pq_key_commitment.form_descriptor(),
                })
                .map_err(|_| IdentityStageInputSlot::PqKeyCommitment)?;
            Ok(())
        }
        IdentityStageFreshInput::CoordinateQ17gPairing(p) => {
            p.principal()
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: p.principal().form_descriptor(),
                })
                .map_err(|_| IdentityStageInputSlot::Principal)?;
            p.pairwise_public_key()
                .decode_receipt(EnvelopePublicKeyProductReceiptParams {
                    accepted_form: p.pairwise_public_key().form_descriptor(),
                })
                .map_err(|_| IdentityStageInputSlot::EnvelopePublicKey)?;
            p.pairwise_pop()
                .decode_receipt(PopStatementProductReceiptParams {
                    accepted_form: p.pairwise_pop().form_descriptor(),
                })
                .map_err(|_| IdentityStageInputSlot::PopStatement)?;
            p.recipient_envelope_secret()
                .decode_receipt(EnvelopeSecretKeyProductReceiptParams {
                    accepted_form: p.recipient_envelope_secret().form_descriptor(),
                })
                .map_err(|_| IdentityStageInputSlot::RecipientEnvelopeSecret)?;
            p.pairwise_wrap_coins()
                .decode_receipt(WrapCoinsProductReceiptParams {
                    accepted_form: p.pairwise_wrap_coins().form_descriptor(),
                })
                .map_err(|_| IdentityStageInputSlot::PairwiseWrapCoins)?;
            Ok(())
        }
        IdentityStageFreshInput::AdmitDevice(d)
        | IdentityStageFreshInput::RescopeDevice(d)
        | IdentityStageFreshInput::RevokeDevice(d) => {
            d.principal
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: d.principal.form_descriptor(),
                })
                .map_err(|_| IdentityStageInputSlot::Principal)?;
            d.signed_intent
                .decode_receipt(SignedIntentReceiptParams {
                    accepted_form: d.signed_intent.form_descriptor(),
                })
                .map_err(|_| IdentityStageInputSlot::SignedIntent)?;
            d.device_key_commitment
                .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                    accepted_form: d.device_key_commitment.form_descriptor(),
                })
                .map_err(|_| IdentityStageInputSlot::DeviceKeyCommitment)?;
            Ok(())
        }
        IdentityStageFreshInput::PurgeRevokedDeviceLocalState(p) => {
            p.principal()
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: p.principal().form_descriptor(),
                })
                .map_err(|_| IdentityStageInputSlot::Principal)?;
            p.device_key_commitment()
                .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                    accepted_form: p.device_key_commitment().form_descriptor(),
                })
                .map_err(|_| IdentityStageInputSlot::DeviceKeyCommitment)?;
            Ok(())
        }
        IdentityStageFreshInput::UpgradeCustodyInPlace(u) => {
            u.principal()
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: u.principal().form_descriptor(),
                })
                .map_err(|_| IdentityStageInputSlot::Principal)?;
            Ok(())
        }
        IdentityStageFreshInput::RecoverIdentity(r) => {
            r.principal
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: r.principal.form_descriptor(),
                })
                .map_err(|_| IdentityStageInputSlot::Principal)?;
            r.pq_key_commitment
                .decode_receipt(PqKeyCommitmentReceiptParams {
                    accepted_form: r.pq_key_commitment.form_descriptor(),
                })
                .map_err(|_| IdentityStageInputSlot::PqKeyCommitment)?;
            r.recipient_envelope_public_key
                .decode_receipt(EnvelopePublicKeyProductReceiptParams {
                    accepted_form: r.recipient_envelope_public_key.form_descriptor(),
                })
                .map_err(|_| IdentityStageInputSlot::EnvelopePublicKey)?;
            Ok(())
        }
        IdentityStageFreshInput::RotateAuthority(r) => {
            r.current_authority()
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: r.current_authority().form_descriptor(),
                })
                .map_err(|_| IdentityStageInputSlot::Principal)?;
            r.successor_authority()
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: r.successor_authority().form_descriptor(),
                })
                .map_err(|_| IdentityStageInputSlot::SuccessorPrincipal)?;
            r.signed_intent()
                .decode_receipt(SignedIntentReceiptParams {
                    accepted_form: r.signed_intent().form_descriptor(),
                })
                .map_err(|_| IdentityStageInputSlot::SignedIntent)?;
            r.successor_pq_key_commitment()
                .decode_receipt(PqKeyCommitmentReceiptParams {
                    accepted_form: r.successor_pq_key_commitment().form_descriptor(),
                })
                .map_err(|_| IdentityStageInputSlot::PqKeyCommitment)?;
            r.preserved_parameter_set()
                .decode_receipt(ParameterSetDigestReceiptParams {
                    accepted_form: r.preserved_parameter_set().form_descriptor(),
                })
                .map_err(|_| IdentityStageInputSlot::PreservedParameterSet)?;
            r.preserved_suite()
                .decode_receipt(CompatibilitySuiteIdReceiptParams {
                    accepted_form: r.preserved_suite().form_descriptor(),
                })
                .map_err(|_| IdentityStageInputSlot::PreservedSuite)?;
            r.preserved_deployment()
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: r.preserved_deployment().form_descriptor(),
                })
                .map_err(|_| IdentityStageInputSlot::PreservedDeployment)?;
            Ok(())
        }
    }
}

fn draw_one<S: Strategy>(strategy: S) -> S::Value {
    let mut runner = TestRunner::new_with_rng(
        Config {
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x3A; 32]),
    );
    strategy.new_tree(&mut runner).unwrap().current()
}

pub(super) fn build_output_for_fresh(
    plan_params: &IdentityStagePlanParameters,
    fresh: &IdentityStageFreshInput,
    output_form_bundle: IdentityStageOutputFormBundle,
    fault: TestPortFault,
) -> IdentityStageOutput {
    match fresh {
        IdentityStageFreshInput::BindIdentity(b) => {
            let principal = if fault == TestPortFault::CorruptOutputPrincipal {
                draw_one(arb_malformed_principal_id(b.principal.form_descriptor()))
            } else {
                b.principal.clone()
            };
            let handshake = if fault == TestPortFault::CorruptOutputHandshakeCommitment {
                draw_one(arb_malformed_handshake_key_commitment(
                    b.handshake_key_commitment.form_descriptor(),
                ))
            } else {
                b.handshake_key_commitment.clone()
            };
            let pq = if fault == TestPortFault::CorruptOutputPqCommitment {
                draw_one(arb_malformed_pq_key_commitment(
                    b.pq_key_commitment.form_descriptor(),
                ))
            } else {
                b.pq_key_commitment.clone()
            };
            let did = if fault == TestPortFault::CorruptOutputDidAnchor {
                draw_one(arb_malformed_did_document_anchor(
                    b.did_document_anchor.form_descriptor(),
                ))
            } else {
                b.did_document_anchor.clone()
            };
            IdentityStageOutput::BoundIdentity(build_bound_identity_output(
                BoundIdentityOutputOverrides {
                    principal: Some(principal),
                    handshake_key_commitment: Some(handshake),
                    pq_key_commitment: Some(pq),
                    did_document_anchor: Some(did),
                    output_form_bundle: Some(output_form_bundle),
                },
            ))
        }
        IdentityStageFreshInput::RegisterEnvelopeKeys(r) => {
            let pk = if fault == TestPortFault::CorruptOutputEnvelopePublicKey {
                draw_one(arb_malformed_envelope_public_key_product(
                    r.envelope_public_key.form_descriptor(),
                ))
            } else {
                r.envelope_public_key.clone()
            };
            IdentityStageOutput::RegisteredEnvelopeKeys(build_registered_envelope_keys_output(
                RegisteredEnvelopeKeysOutputOverrides {
                    principal: Some(r.principal.clone()),
                    envelope_public_key: Some(pk),
                    output_form_bundle: Some(output_form_bundle),
                },
            ))
        }
        IdentityStageFreshInput::RotatePqKeyCommitment(r) => {
            IdentityStageOutput::RotatedPqKeyCommitment(build_rotated_pq_key_commitment_output(
                RotatedPqKeyCommitmentOutputOverrides {
                    principal: Some(r.principal.clone()),
                    pq_key_commitment: Some(r.next_pq_key_commitment.clone()),
                    output_form_bundle: Some(output_form_bundle),
                },
            ))
        }
        IdentityStageFreshInput::CoordinateQ17gPairing(p) => {
            let env = if fault == TestPortFault::CorruptOutputPairwiseEnvelope {
                draw_one(arb_malformed_envelope_product(
                    EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync,
                ))
            } else if fault == TestPortFault::LeakSecretBytesIntoOutput {
                let raw = p.presence_confirmation().expose_secret_bytes().to_vec();
                build_envelope_product(EnvelopeProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync,
                    ),
                    view: Some(EnvelopeView::MlKem1024PairwiseSecretSync(
                        build_ml_kem_1024_pairwise_envelope_view(
                            MlKem1024PairwiseEnvelopeViewOverrides {
                                wrapped_envelope_secrets_ciphertext: Some(raw),
                                ..MlKem1024PairwiseEnvelopeViewOverrides::default()
                            },
                        ),
                    )),
                })
            } else {
                build_envelope_product(EnvelopeProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync,
                    ),
                    view: None,
                })
            };
            IdentityStageOutput::PairedReaderEnvelopeSync(build_paired_reader_envelope_sync_output(
                PairedReaderEnvelopeSyncOutputConstructorParamsOverrides {
                    principal: Some(p.principal().clone()),
                    pairwise_envelope: Some(env),
                    output_form_bundle: Some(output_form_bundle),
                },
            ))
        }
        IdentityStageFreshInput::AdmitDevice(d) => {
            let (role, mut perms) = match plan_params.operation_params() {
                IdentityStageOperationPlanParams::AdmitDevice(admit) => {
                    (admit.target_device_role, admit.granted_permissions.clone())
                }
                IdentityStageOperationPlanParams::BindIdentity(_)
                | IdentityStageOperationPlanParams::RegisterEnvelopeKeys(_)
                | IdentityStageOperationPlanParams::RotatePqKeyCommitment(_)
                | IdentityStageOperationPlanParams::CoordinateQ17gPairing(_)
                | IdentityStageOperationPlanParams::RescopeDevice(_)
                | IdentityStageOperationPlanParams::RevokeDevice(_)
                | IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(_)
                | IdentityStageOperationPlanParams::UpgradeCustodyInPlace(_)
                | IdentityStageOperationPlanParams::RecoverIdentity(_)
                | IdentityStageOperationPlanParams::RotateAuthority(_) => {
                    (IdentityDeviceRole::Reader, BTreeSet::new())
                }
            };
            if fault == TestPortFault::GrantControlBranchToReader {
                perms.insert(IdentityDevicePermission::ControlBranch);
            }
            IdentityStageOutput::AdmittedDevice(build_device_registry_mutation_output(
                DeviceRegistryMutationOutputOverrides {
                    principal: Some(d.principal.clone()),
                    device_key_commitment: Some(d.device_key_commitment.clone()),
                    target_device_role: Some(role),
                    active_permissions: Some(perms),
                    output_form_bundle: Some(output_form_bundle),
                },
            ))
        }
        IdentityStageFreshInput::RescopeDevice(d) => {
            let (role, perms) = match plan_params.operation_params() {
                IdentityStageOperationPlanParams::RescopeDevice(rescope) => (
                    rescope.target_device_role,
                    rescope.updated_permissions.clone(),
                ),
                IdentityStageOperationPlanParams::BindIdentity(_)
                | IdentityStageOperationPlanParams::RegisterEnvelopeKeys(_)
                | IdentityStageOperationPlanParams::RotatePqKeyCommitment(_)
                | IdentityStageOperationPlanParams::CoordinateQ17gPairing(_)
                | IdentityStageOperationPlanParams::AdmitDevice(_)
                | IdentityStageOperationPlanParams::RevokeDevice(_)
                | IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(_)
                | IdentityStageOperationPlanParams::UpgradeCustodyInPlace(_)
                | IdentityStageOperationPlanParams::RecoverIdentity(_)
                | IdentityStageOperationPlanParams::RotateAuthority(_) => {
                    (IdentityDeviceRole::Reader, BTreeSet::new())
                }
            };
            IdentityStageOutput::RescopedDevice(build_device_registry_mutation_output(
                DeviceRegistryMutationOutputOverrides {
                    principal: Some(d.principal.clone()),
                    device_key_commitment: Some(d.device_key_commitment.clone()),
                    target_device_role: Some(role),
                    active_permissions: Some(perms),
                    output_form_bundle: Some(output_form_bundle),
                },
            ))
        }
        IdentityStageFreshInput::RevokeDevice(d) => IdentityStageOutput::RevokedDevice(
            build_revoked_device_output(RevokedDeviceOutputOverrides {
                principal: Some(d.principal.clone()),
                device_key_commitment: Some(d.device_key_commitment.clone()),
                revocation_tier: Some(SettlementTierIdentifier::Hard),
                output_form_bundle: Some(output_form_bundle),
            }),
        ),
        IdentityStageFreshInput::PurgeRevokedDeviceLocalState(p) => {
            let purge_targets = match plan_params.operation_params() {
                IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(pp) => {
                    pp.purge_targets.clone()
                }
                IdentityStageOperationPlanParams::BindIdentity(_)
                | IdentityStageOperationPlanParams::RegisterEnvelopeKeys(_)
                | IdentityStageOperationPlanParams::RotatePqKeyCommitment(_)
                | IdentityStageOperationPlanParams::CoordinateQ17gPairing(_)
                | IdentityStageOperationPlanParams::AdmitDevice(_)
                | IdentityStageOperationPlanParams::RescopeDevice(_)
                | IdentityStageOperationPlanParams::RevokeDevice(_)
                | IdentityStageOperationPlanParams::UpgradeCustodyInPlace(_)
                | IdentityStageOperationPlanParams::RecoverIdentity(_)
                | IdentityStageOperationPlanParams::RotateAuthority(_) => BTreeSet::new(),
            };
            IdentityStageOutput::PurgedRevokedDevice(build_purged_revoked_device_output(
                PurgedRevokedDeviceOutputConstructorParamsOverrides {
                    principal: Some(p.principal().clone()),
                    device_key_commitment: Some(p.device_key_commitment().clone()),
                    purged_targets: Some(purge_targets),
                    output_form_bundle: Some(output_form_bundle),
                },
            ))
        }
        IdentityStageFreshInput::UpgradeCustodyInPlace(u) => {
            let target = match plan_params.operation_params() {
                IdentityStageOperationPlanParams::UpgradeCustodyInPlace(up) => {
                    if fault == TestPortFault::CustodyUpgradeDidNotMatchTarget {
                        up.target_adapter_version.saturating_add(1)
                    } else {
                        up.target_adapter_version
                    }
                }
                IdentityStageOperationPlanParams::BindIdentity(_)
                | IdentityStageOperationPlanParams::RegisterEnvelopeKeys(_)
                | IdentityStageOperationPlanParams::RotatePqKeyCommitment(_)
                | IdentityStageOperationPlanParams::CoordinateQ17gPairing(_)
                | IdentityStageOperationPlanParams::AdmitDevice(_)
                | IdentityStageOperationPlanParams::RescopeDevice(_)
                | IdentityStageOperationPlanParams::RevokeDevice(_)
                | IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(_)
                | IdentityStageOperationPlanParams::RecoverIdentity(_)
                | IdentityStageOperationPlanParams::RotateAuthority(_) => {
                    MIN_CUSTODY_ADAPTER_VERSION.saturating_add(1)
                }
            };
            let principal = if fault == TestPortFault::LeakSecretBytesIntoOutput {
                let mut raw20 = [0_u8; EVM_PRINCIPAL_ID_BYTES];
                let secret = u.custody_secret().expose_secret_bytes();
                let copy_len = secret.len().min(EVM_PRINCIPAL_ID_BYTES);
                raw20[..copy_len].copy_from_slice(&secret[..copy_len]);
                build_principal_id(PrincipalIdConstructorParamsOverrides {
                    form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
                    view: Some(PrincipalIdView::EvmBytes20(
                        build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                            bytes: Some(raw20),
                        }),
                    )),
                })
            } else {
                u.principal().clone()
            };
            IdentityStageOutput::UpgradedCustody(build_upgraded_custody_output(
                UpgradedCustodyOutputConstructorParamsOverrides {
                    principal: Some(principal),
                    retired_previous_adapter_version: Some(u.previous_adapter_version()),
                    active_adapter_version: Some(target),
                    output_form_bundle: Some(output_form_bundle),
                },
            ))
        }
        IdentityStageFreshInput::RecoverIdentity(r) => IdentityStageOutput::RecoveredIdentity(
            build_recovered_identity_output(RecoveredIdentityOutputOverrides {
                principal: Some(r.principal.clone()),
                pq_key_commitment: Some(r.pq_key_commitment.clone()),
                envelope_public_key: Some(r.recipient_envelope_public_key.clone()),
                output_form_bundle: Some(output_form_bundle),
            }),
        ),
        IdentityStageFreshInput::RotateAuthority(r) => {
            let deployment = if fault == TestPortFault::CorruptOutputPreservedBinding {
                draw_one(arb_malformed_deployment_id(
                    r.preserved_deployment().form_descriptor(),
                ))
            } else {
                r.preserved_deployment().clone()
            };
            IdentityStageOutput::RotatedAuthority(build_rotated_authority_output(
                RotatedAuthorityOutputConstructorParamsOverrides {
                    previous_authority: Some(r.current_authority().clone()),
                    successor_authority: Some(r.successor_authority().clone()),
                    successor_pq_key_commitment: Some(r.successor_pq_key_commitment().clone()),
                    preserved_parameter_set: Some(r.preserved_parameter_set().clone()),
                    preserved_suite: Some(r.preserved_suite().clone()),
                    preserved_deployment: Some(deployment),
                    output_form_bundle: Some(output_form_bundle),
                },
            ))
        }
    }
}
