//! Private `#[cfg(test)]` payload validation helper for [`super::test::InMemoryPairingStagePort`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::single_use_wrapper::{ReceiptInspectionParams, SingleUseCommitMode};
use protocol_products::compatibility_suite::{
    ReleaseCompatibilitySetFormDescriptor, SuiteKdfIdentifier,
};
use protocol_products::deployment_identity::{
    ParameterSetDigestFormDescriptor, ParameterSetDigestReceiptParams, PrincipalIdReceiptParams,
    SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductReceiptParams, EnvelopePublicKeyProductReceiptParams,
    EnvelopeSecretKeyProductReceiptParams, EnvelopeView, PopStatementProductReceiptParams,
    PopStatementView, WrapCoinsProductReceiptParams,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentReceiptParams,
    PqKeyCommitmentReceiptParams, SignatureSchemeId,
};

use crate::acceptance::{
    PairingStageAcceptanceDeps, PairingStageAcceptanceParams, PairingStageAcceptancePayload,
    admit_pairing_stage_composition,
};
use crate::declaration::{
    PAIRING_COMMITMENT_BYTES, PairingInnerCollaborator, PairingInputSlot, PairingStageDeclaration,
    PairingStagePlanParams, RecipientDeliverySecretForm, SyncedEnvelopeSecretSlotKey,
    SyncedEnvelopeSecretSlotKeyConstructorParams,
};
use crate::error::PairingPreEffectRefusalDetail;
use crate::port::{PairingStageInput, PairingStagePayload, RootWrapBootstrapInput};

pub(super) fn validate_test_port_payload(
    declaration: &PairingStageDeclaration,
    release_form: ReleaseCompatibilitySetFormDescriptor,
    plan_params: &PairingStagePlanParams,
    payload: &PairingStagePayload,
) -> Result<(), Box<PairingPreEffectRefusalDetail>> {
    let input_forms = payload.input.received_input_forms();
    let acceptance = admit_pairing_stage_composition(
        &PairingStageAcceptanceDeps,
        PairingStageAcceptanceParams {
            declaration: declaration.clone(),
            plan_params: plan_params.clone(),
            release_compatibility_form: release_form,
            wired_collaborators: BTreeSet::from(PairingInnerCollaborator::ALL),
            device_signer_scheme: SignatureSchemeId::MlDsa87,
            replay_keying_mode: payload.metadata.replay_keying_mode,
            session_kdf: payload.metadata.requested_session_kdf,
            required_credential_forms: BTreeSet::new(),
        },
        PairingStageAcceptancePayload {
            execution_scope: IdempotencyScopeKind::StageExecution,
            single_use_commit_mode: SingleUseCommitMode::OutputEmission,
            admission_settlement_tier: payload.metadata.observed_admission_settlement_tier,
            input_forms,
        },
    );
    if acceptance.is_err() {
        return Err(Box::new(
            PairingPreEffectRefusalDetail::ReceiptFormRefusal {
                slot: PairingInputSlot::PrincipalIdentity,
            },
        ));
    }
    if payload.metadata.observed_admission_settlement_tier == SettlementTierIdentifier::Included {
        return Err(Box::new(
            PairingPreEffectRefusalDetail::UnconfirmedDeviceAdmissionTier {
                observed_tier: SettlementTierIdentifier::Included,
                minimum_required_tier: plan_params.minimum_admission_tier(),
            },
        ));
    }
    if payload.transcript_context.explicit_session_nonce()
        < payload.metadata.minimum_unspent_session_nonce
    {
        return Err(Box::new(
            PairingPreEffectRefusalDetail::SessionNonceReplayOrFloor {
                keying_mode: payload.metadata.replay_keying_mode,
                presented_session_nonce: payload.transcript_context.explicit_session_nonce(),
                minimum_unspent_nonce: payload.metadata.minimum_unspent_session_nonce,
            },
        ));
    }
    if payload.metadata.requested_session_kdf != SuiteKdfIdentifier::Kmac256 {
        return Err(Box::new(
            PairingPreEffectRefusalDetail::ChainOrSessionKdfIncompatible {
                expected_chain_forms: plan_params.chain_forms(),
                actual_chain_forms: plan_params.chain_forms(),
                attempted_kdf: payload.metadata.requested_session_kdf,
            },
        ));
    }

    let expected_principal_form = plan_params.chain_forms().principal_form();
    let expected_pq_anchor_form = plan_params.pq_anchor_form();
    match &payload.input {
        PairingStageInput::BootstrapPrepare(b) => {
            b.principal_id
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: expected_principal_form,
                })
                .map_err(|_| PairingPreEffectRefusalDetail::ReceiptFormRefusal {
                    slot: PairingInputSlot::PrincipalIdentity,
                })?;
            b.identity_pq_anchor
                .decode_receipt(PqKeyCommitmentReceiptParams {
                    accepted_form: expected_pq_anchor_form,
                })
                .map_err(|_| PairingPreEffectRefusalDetail::ReceiptFormRefusal {
                    slot: PairingInputSlot::IdentityPqAnchor,
                })?;
            b.reader_device_commitment
                .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                    accepted_form:
                        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                })
                .map_err(|_| PairingPreEffectRefusalDetail::ReceiptFormRefusal {
                    slot: PairingInputSlot::ReaderDeviceCommitment,
                })?;
        }
        PairingStageInput::ChallengeEncapsulate(c) => {
            c.principal_id
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: expected_principal_form,
                })
                .map_err(|_| PairingPreEffectRefusalDetail::ReceiptFormRefusal {
                    slot: PairingInputSlot::PrincipalIdentity,
                })?;
            c.identity_pq_anchor
                .decode_receipt(PqKeyCommitmentReceiptParams {
                    accepted_form: expected_pq_anchor_form,
                })
                .map_err(|_| PairingPreEffectRefusalDetail::ReceiptFormRefusal {
                    slot: PairingInputSlot::IdentityPqAnchor,
                })?;
            let reader_view = c
                .reader_device_commitment
                .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                    accepted_form:
                        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                })
                .map_err(|_| PairingPreEffectRefusalDetail::ReceiptFormRefusal {
                    slot: PairingInputSlot::ReaderDeviceCommitment,
                })?;
            let root_view = c
                .root_device_commitment
                .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                    accepted_form:
                        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                })
                .map_err(|_| PairingPreEffectRefusalDetail::ReceiptFormRefusal {
                    slot: PairingInputSlot::RootDeviceCommitment,
                })?;
            if reader_view.commitment == root_view.commitment {
                return Err(Box::new(
                    PairingPreEffectRefusalDetail::DeviceIdentityBindingInvalid {
                        commitment_form: c.root_device_commitment.form_descriptor(),
                        anchor_form: c.identity_pq_anchor.form_descriptor(),
                        actual_scheme: SignatureSchemeId::MlDsa87,
                    },
                ));
            }
            c.reader_ephemeral_public_key
                .decode_receipt(EnvelopePublicKeyProductReceiptParams {
                    accepted_form: plan_params.kem_suite().ephemeral_public_key_form(),
                })
                .map_err(|_| PairingPreEffectRefusalDetail::ReceiptFormRefusal {
                    slot: PairingInputSlot::ReaderEphemeralPublicKey,
                })?;
            let pop_view = c
                .device_binding_pop
                .decode_receipt(PopStatementProductReceiptParams {
                    accepted_form: plan_params.kem_suite().device_binding_pop_form(),
                })
                .map_err(|_| PairingPreEffectRefusalDetail::ReceiptFormRefusal {
                    slot: PairingInputSlot::DeviceBindingPop,
                })?;
            let pop_session = match pop_view {
                PopStatementView::MlKem1024PairwiseDeviceBinding(v)
                | PopStatementView::MlKem1024P384PairwiseDeviceBinding(v) => {
                    v.session_commitment_digest
                }
                PopStatementView::MlweCat5T1ShortKeyPop(_)
                | PopStatementView::MlweCat3T1ShortKeyPop(_)
                | PopStatementView::SchnorrBls12_381Pop(_)
                | PopStatementView::SchnorrBn254Pop(_)
                | PopStatementView::AlternativeDDualPop(_) => [0_u8; PAIRING_COMMITMENT_BYTES],
            };
            if c.reader_pre_commitment == [0_u8; PAIRING_COMMITMENT_BYTES]
                || pop_session != c.reader_pre_commitment
            {
                return Err(Box::new(
                    PairingPreEffectRefusalDetail::CommitRevealBindingMismatch {
                        commit_reveal_form: plan_params.commit_reveal_form(),
                        session_form: plan_params.session_form(),
                        ephemeral_public_key_form: c.reader_ephemeral_public_key.form_descriptor(),
                    },
                ));
            }
            c.hedged_wrap_coins
                .decode_receipt(WrapCoinsProductReceiptParams {
                    accepted_form: plan_params.kem_suite().hedged_wrap_coins_form(),
                })
                .map_err(|_| PairingPreEffectRefusalDetail::ReceiptFormRefusal {
                    slot: PairingInputSlot::HedgedWrapCoins,
                })?;
        }
        PairingStageInput::ConfirmAndWrap(w) => {
            w.principal_id
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: expected_principal_form,
                })
                .map_err(|_| PairingPreEffectRefusalDetail::ReceiptFormRefusal {
                    slot: PairingInputSlot::PrincipalIdentity,
                })?;
            w.identity_pq_anchor
                .decode_receipt(PqKeyCommitmentReceiptParams {
                    accepted_form: expected_pq_anchor_form,
                })
                .map_err(|_| PairingPreEffectRefusalDetail::ReceiptFormRefusal {
                    slot: PairingInputSlot::IdentityPqAnchor,
                })?;
            let reader_view = w
                .reader_device_commitment
                .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                    accepted_form:
                        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                })
                .map_err(|_| PairingPreEffectRefusalDetail::ReceiptFormRefusal {
                    slot: PairingInputSlot::ReaderDeviceCommitment,
                })?;
            let root_view = w
                .root_device_commitment
                .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                    accepted_form:
                        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                })
                .map_err(|_| PairingPreEffectRefusalDetail::ReceiptFormRefusal {
                    slot: PairingInputSlot::RootDeviceCommitment,
                })?;
            if reader_view.commitment == root_view.commitment {
                return Err(Box::new(
                    PairingPreEffectRefusalDetail::DeviceIdentityBindingInvalid {
                        commitment_form: w.root_device_commitment.form_descriptor(),
                        anchor_form: w.identity_pq_anchor.form_descriptor(),
                        actual_scheme: SignatureSchemeId::MlDsa87,
                    },
                ));
            }
            w.reader_ephemeral_public_key
                .decode_receipt(EnvelopePublicKeyProductReceiptParams {
                    accepted_form: plan_params.kem_suite().ephemeral_public_key_form(),
                })
                .map_err(|_| PairingPreEffectRefusalDetail::ReceiptFormRefusal {
                    slot: PairingInputSlot::ReaderEphemeralPublicKey,
                })?;
            let pop_view = w
                .device_binding_pop
                .decode_receipt(PopStatementProductReceiptParams {
                    accepted_form: plan_params.kem_suite().device_binding_pop_form(),
                })
                .map_err(|_| PairingPreEffectRefusalDetail::ReceiptFormRefusal {
                    slot: PairingInputSlot::DeviceBindingPop,
                })?;
            let pop_session = match pop_view {
                PopStatementView::MlKem1024PairwiseDeviceBinding(v)
                | PopStatementView::MlKem1024P384PairwiseDeviceBinding(v) => {
                    v.session_commitment_digest
                }
                PopStatementView::MlweCat5T1ShortKeyPop(_)
                | PopStatementView::MlweCat3T1ShortKeyPop(_)
                | PopStatementView::SchnorrBls12_381Pop(_)
                | PopStatementView::SchnorrBn254Pop(_)
                | PopStatementView::AlternativeDDualPop(_) => [0_u8; PAIRING_COMMITMENT_BYTES],
            };
            match &w.bootstrap {
                RootWrapBootstrapInput::Qr512Direct(qr) => {
                    if qr.scanned_qr_commitment == [0_u8; PAIRING_COMMITMENT_BYTES]
                        || pop_session != qr.scanned_qr_commitment
                    {
                        return Err(Box::new(
                            PairingPreEffectRefusalDetail::CommitRevealBindingMismatch {
                                commit_reveal_form: plan_params.commit_reveal_form(),
                                session_form: plan_params.session_form(),
                                ephemeral_public_key_form: w
                                    .reader_ephemeral_public_key
                                    .form_descriptor(),
                            },
                        ));
                    }
                    qr.hedged_wrap_coins
                        .decode_receipt(WrapCoinsProductReceiptParams {
                            accepted_form: plan_params.kem_suite().hedged_wrap_coins_form(),
                        })
                        .map_err(|_| PairingPreEffectRefusalDetail::ReceiptFormRefusal {
                            slot: PairingInputSlot::HedgedWrapCoins,
                        })?;
                }
                RootWrapBootstrapInput::CommitRevealSession(session) => {
                    if session.reader_pre_commitment == [0_u8; PAIRING_COMMITMENT_BYTES]
                        || pop_session != session.reader_pre_commitment
                    {
                        return Err(Box::new(
                            PairingPreEffectRefusalDetail::CommitRevealBindingMismatch {
                                commit_reveal_form: plan_params.commit_reveal_form(),
                                session_form: plan_params.session_form(),
                                ephemeral_public_key_form: w
                                    .reader_ephemeral_public_key
                                    .form_descriptor(),
                            },
                        ));
                    }
                    session
                        .pre_established_session_key
                        .inspect_for_receipt(ReceiptInspectionParams {
                            accepted_form: session.pre_established_session_key.form_descriptor(),
                        })
                        .map_err(|_| PairingPreEffectRefusalDetail::ReceiptFormRefusal {
                            slot: PairingInputSlot::PreEstablishedSessionKey,
                        })?;
                    session
                        .commit_reveal_token
                        .inspect_for_receipt(ReceiptInspectionParams {
                            accepted_form: session.commit_reveal_token.form_descriptor(),
                        })
                        .map_err(|_| PairingPreEffectRefusalDetail::ReceiptFormRefusal {
                            slot: PairingInputSlot::CommitRevealToken,
                        })?;
                }
            }
            if w.recipient_secrets_bundle.is_empty() {
                return Err(Box::new(
                    PairingPreEffectRefusalDetail::ReceiptFormRefusal {
                        slot: PairingInputSlot::RecipientSecretsBundle,
                    },
                ));
            }
            for (slot_key, entry) in &w.recipient_secrets_bundle {
                let narrowed_form = RecipientDeliverySecretForm::try_from_envelope_secret_key_form(
                    entry.secret_key.form_descriptor(),
                )
                .map_err(|_| {
                    PairingPreEffectRefusalDetail::ForbiddenSyncedSecretKeyForm {
                        actual_form: entry.secret_key.form_descriptor(),
                    }
                })?;
                if !narrowed_form.admits_credential_form(entry.credential_form) {
                    return Err(Box::new(
                        PairingPreEffectRefusalDetail::CredentialScopeSecretIncompatible {
                            secret_form: narrowed_form,
                            capability_choice: narrowed_form.capability_choice(),
                            credential_form: entry.credential_form,
                            identity_scope: entry.credential_form.identity_scope(),
                        },
                    ));
                }
                let digest_view = entry
                    .parameter_set_digest
                    .decode_receipt(ParameterSetDigestReceiptParams {
                        accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                    })
                    .map_err(|_| PairingPreEffectRefusalDetail::ReceiptFormRefusal {
                        slot: PairingInputSlot::RecipientSecretsBundle,
                    })?;
                let expected_key = SyncedEnvelopeSecretSlotKey::try_new(
                    SyncedEnvelopeSecretSlotKeyConstructorParams {
                        secret_form: narrowed_form,
                        parameter_set_digest_bytes: digest_view.bytes,
                    },
                )
                .map_err(|_| {
                    PairingPreEffectRefusalDetail::ReceiptFormRefusal {
                        slot: PairingInputSlot::RecipientSecretsBundle,
                    }
                })?;
                if expected_key != *slot_key {
                    return Err(Box::new(
                        PairingPreEffectRefusalDetail::ReceiptFormRefusal {
                            slot: PairingInputSlot::RecipientSecretsBundle,
                        },
                    ));
                }
                entry
                    .secret_key
                    .decode_receipt(EnvelopeSecretKeyProductReceiptParams {
                        accepted_form: entry.secret_key.form_descriptor(),
                    })
                    .map_err(|_| PairingPreEffectRefusalDetail::ReceiptFormRefusal {
                        slot: PairingInputSlot::RecipientSecretsBundle,
                    })?;
            }
        }
        PairingStageInput::VerifyAndUnwrap(u) => {
            u.principal_id
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: expected_principal_form,
                })
                .map_err(|_| PairingPreEffectRefusalDetail::ReceiptFormRefusal {
                    slot: PairingInputSlot::PrincipalIdentity,
                })?;
            u.identity_pq_anchor
                .decode_receipt(PqKeyCommitmentReceiptParams {
                    accepted_form: expected_pq_anchor_form,
                })
                .map_err(|_| PairingPreEffectRefusalDetail::ReceiptFormRefusal {
                    slot: PairingInputSlot::IdentityPqAnchor,
                })?;
            let reader_view = u
                .reader_device_commitment
                .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                    accepted_form:
                        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                })
                .map_err(|_| PairingPreEffectRefusalDetail::ReceiptFormRefusal {
                    slot: PairingInputSlot::ReaderDeviceCommitment,
                })?;
            let root_view = u
                .root_device_commitment
                .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                    accepted_form:
                        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                })
                .map_err(|_| PairingPreEffectRefusalDetail::ReceiptFormRefusal {
                    slot: PairingInputSlot::RootDeviceCommitment,
                })?;
            if reader_view.commitment == root_view.commitment {
                return Err(Box::new(
                    PairingPreEffectRefusalDetail::DeviceIdentityBindingInvalid {
                        commitment_form: u.root_device_commitment.form_descriptor(),
                        anchor_form: u.identity_pq_anchor.form_descriptor(),
                        actual_scheme: SignatureSchemeId::MlDsa87,
                    },
                ));
            }
            u.reader_ephemeral_public_key
                .decode_receipt(EnvelopePublicKeyProductReceiptParams {
                    accepted_form: plan_params.kem_suite().ephemeral_public_key_form(),
                })
                .map_err(|_| PairingPreEffectRefusalDetail::ReceiptFormRefusal {
                    slot: PairingInputSlot::ReaderEphemeralPublicKey,
                })?;
            u.device_binding_pop
                .decode_receipt(PopStatementProductReceiptParams {
                    accepted_form: plan_params.kem_suite().device_binding_pop_form(),
                })
                .map_err(|_| PairingPreEffectRefusalDetail::ReceiptFormRefusal {
                    slot: PairingInputSlot::DeviceBindingPop,
                })?;
            let env_view = u
                .pairwise_sync_envelope
                .decode_receipt(EnvelopeProductReceiptParams {
                    accepted_form: plan_params.kem_suite().pairwise_sync_envelope_form(),
                })
                .map_err(|_| PairingPreEffectRefusalDetail::ReceiptFormRefusal {
                    slot: PairingInputSlot::PairwiseSyncEnvelope,
                })?;
            let env_sas = match env_view {
                EnvelopeView::MlKem1024PairwiseSecretSync(v) => v.transcript_digest,
                EnvelopeView::MlKem1024P384PairwiseSecretSync(v) => v.transcript_digest,
                EnvelopeView::C12MpCat5AssetMlwe(_)
                | EnvelopeView::C12MpCat3AssetMlwe(_)
                | EnvelopeView::BonehBoyenBls12_381AssetElGamal(_)
                | EnvelopeView::BonehBoyenBls12_381EntitlementElGamal(_)
                | EnvelopeView::BonehBoyenBn254AssetElGamal(_)
                | EnvelopeView::BonehBoyenBn254EntitlementElGamal(_)
                | EnvelopeView::AlternativeDDualEntitlement(_) => [0_u8; PAIRING_COMMITMENT_BYTES],
            };
            if u.expected_sas_transcript_digest == [0_u8; PAIRING_COMMITMENT_BYTES]
                || env_sas != u.expected_sas_transcript_digest
            {
                return Err(Box::new(
                    PairingPreEffectRefusalDetail::SasTranscriptMismatch {
                        sas_form: plan_params.sas_confirmation_form(),
                        commit_reveal_form: plan_params.commit_reveal_form(),
                        kem_suite: plan_params.kem_suite(),
                    },
                ));
            }
        }
    }
    Ok(())
}
