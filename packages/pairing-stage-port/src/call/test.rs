//! Private `#[cfg(test)]` in-memory [`IPairingStagePort`] test double with fault injection for [`super`], re-exporting test harness utilities from [`super::test_harness`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
use protocol_products::envelope_and_pop_forms::FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentReceiptParams,
    InitialPqKeyCommitmentView, PqKeyCommitment, PqKeyCommitmentConstructorParams,
    PqKeyCommitmentFormDescriptor, PqKeyCommitmentView, SignatureSchemeId,
};

use crate::declaration::{
    PAIRING_COMMITMENT_BYTES, PAIRING_RANDOMNESS_TOKEN_BYTES, PairingCommitRevealFormDescriptor,
    PairingInputSlot, PairingKemSuite, PairingRecoverableSingleUseInputs,
    PairingSessionFormDescriptor, PairingStageDeclaration, PairingStageIdentifier,
    PairingStagePlanParams, SingleUsePairingDecapsulationKey,
    SingleUsePairingDecapsulationKeyConstructorParams, SyncedEnvelopeSecretSlotKey,
};
use crate::error::{
    PairingFailedCapability, PairingPreEffectDisposition, PairingPreEffectMemberErrorParams,
    PairingPreEffectRefusalDetail, PairingPreEffectRefusalParams, PairingRecoveryAction,
    PairingStageError, build_synthetic_pairing_member_error,
};
use crate::port::{
    CommitRevealBootstrapArtifact, CommitRevealBootstrapArtifactConstructorParams,
    IPairingStagePort, IssuedRootChallengeOutput, IssuedRootChallengeOutputConstructorParams,
    MlKem1024ChallengeCiphertext, MlKem1024ChallengeCiphertextConstructorParams,
    MlKem1024P384ChallengeCiphertext, MlKem1024P384ChallengeCiphertextConstructorParams,
    PairingBootstrapCommitmentArtifact, PairingPayloadRefusalParams, PairingStageCallFuture,
    PairingStageInput, PairingStageOutput, PairingStagePayload, PairingStagePortParams,
    PairwiseKemChallengeCiphertext, PreparedReaderBootstrapOutput,
    PreparedReaderBootstrapOutputConstructorParams, ScannedQr512BootstrapArtifact,
    ScannedQr512BootstrapArtifactConstructorParams, SyncedReaderSecretsOutput,
    SyncedReaderSecretsOutputConstructorParams, SyncedRecipientSecretEntry, WrappedSecretsOutput,
    WrappedSecretsOutputConstructorParams, build_prepared_reader_bootstrap_output,
};

use super::interface::{PairingStageCallDeps, PairingStageMemberMap};
use super::test_double::validate_test_port_payload;
use super::test_double_outputs::{
    build_corrupted_pairwise_envelope, build_fallback_synced_secrets_for_plan,
    build_mismatched_synced_secrets_for_plan, build_valid_pairwise_envelope,
    compute_test_sas_digest, make_ephemeral_single_use, pq_anchor_from_handshake,
    valid_mlkem_ek_bytes, valid_p384_sec1_bytes,
};

pub(super) use super::test_harness::{
    CapturingTracingSubscriber, narrowed_single_suite_declaration, poll_ready_once,
};

/// Fault-injection modes for the private `#[cfg(test)]` [`InMemoryPairingStagePort`] double.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum TestPortFaultMode {
    /// Fully compliant in-memory pairing-stage behavior.
    Compliant,
    /// Forces an opaque `SyntheticPairingMemberError` on any invocation.
    OpaqueMemberError { sequence: u32 },
    /// Forces a `PreEffectFailure` refusal error on `RootChallengeEncapsulate` or any call.
    ForceCallRefusalOnSession(PairingSessionFormDescriptor),
    /// Emits `PreparedBootstrap` even when `IssuedChallenge` or another session was requested.
    WrongOutputSessionKindOn(PairingSessionFormDescriptor),
    /// Emits a corrupted `EnvelopeProduct` in `WrappedSecrets` so output receipt decode fails.
    CorruptedWrappedEnvelopeOutput,
    /// Emits a `HybridMlKem1024P384` `dk_pair` inside `PureMlKem1024` `PreparedBootstrap`.
    MismatchedSuiteDkPairInBootstrap,
    /// Omits or alters synced slots on `SyncedSecrets` so round-trip slot-set check fails.
    MismatchedSyncedSlotsOutput,
    /// Erroneously accepts an invalid/negative input for the targeted session form.
    ErroneouslyAcceptNegativeInput,
    /// Returns `PreEffectFailure` instead of `ValueRefusal` on negative input refusals.
    WrongRefusalDispositionOnNegative,
    /// Drops unconsumed single-use wrappers (`NoneSupplied`) on negative input refusals.
    DropSingleUseRecoveryOnNegative,
    /// Corrupts one byte of recovered single-use wrapper material on negative input refusals.
    CorruptSingleUseRecoveryOnNegative,
}

#[derive(Clone)]
struct StoredWrappedSession {
    synced_secrets: BTreeMap<SyncedEnvelopeSecretSlotKey, SyncedRecipientSecretEntry>,
}

/// Strictly private in-memory [`IPairingStagePort`] test double supporting full related-session chaining and targeted fault injection.
pub(super) struct InMemoryPairingStagePort {
    declaration: PairingStageDeclaration,
    release_form: ReleaseCompatibilitySetFormDescriptor,
    fault: TestPortFaultMode,
    wrapped_sessions: Mutex<BTreeMap<[u8; PAIRING_COMMITMENT_BYTES], StoredWrappedSession>>,
}

impl InMemoryPairingStagePort {
    pub(super) fn new(
        declaration: PairingStageDeclaration,
        release_form: ReleaseCompatibilitySetFormDescriptor,
        fault: TestPortFaultMode,
    ) -> Self {
        Self {
            declaration,
            release_form,
            fault,
            wrapped_sessions: Mutex::new(BTreeMap::new()),
        }
    }

    pub(super) fn deps_for_q17g(self) -> PairingStageCallDeps {
        let mut members: PairingStageMemberMap = BTreeMap::new();
        members.insert(PairingStageIdentifier::Q17g, Arc::new(self));
        PairingStageCallDeps { members }
    }

    fn make_refusal(
        &self,
        payload: PairingStagePayload,
        detail: PairingPreEffectRefusalDetail,
    ) -> PairingStageError {
        let disposition = if matches!(
            self.fault,
            TestPortFaultMode::WrongRefusalDispositionOnNegative
        ) {
            PairingPreEffectDisposition::PreEffectFailure
        } else {
            PairingPreEffectDisposition::ValueRefusal
        };
        let mut err = payload.into_pre_effect_refusal_error(PairingPayloadRefusalParams {
            disposition,
            detail,
        });
        if matches!(
            self.fault,
            TestPortFaultMode::DropSingleUseRecoveryOnNegative
        ) {
            let parts = err.into_parts();
            let refusal_detail = match parts.cause {
                crate::error::PairingStageCause::RefusalDetail(d) => match d.into_narrowing() {
                    crate::error::PairingRefusalDetailNarrowing::PreEffectRecoverable(pre) => pre,
                    crate::error::PairingRefusalDetailNarrowing::NonRecoverableCustody(_) => {
                        PairingPreEffectRefusalDetail::ReceiptFormRefusal {
                            slot: PairingInputSlot::PrincipalIdentity,
                        }
                    }
                },
                crate::error::PairingStageCause::MemberSource(_) => {
                    PairingPreEffectRefusalDetail::ReceiptFormRefusal {
                        slot: PairingInputSlot::PrincipalIdentity,
                    }
                }
            };
            err = PairingStageError::from_pre_effect_refusal(PairingPreEffectRefusalParams {
                disposition,
                detail: refusal_detail,
                recoverable_inputs: PairingRecoverableSingleUseInputs::NoneSupplied,
            });
        } else if matches!(
            self.fault,
            TestPortFaultMode::CorruptSingleUseRecoveryOnNegative
        ) {
            let parts = err.into_parts();
            let corrupted = match parts.recoverable_inputs {
                PairingRecoverableSingleUseInputs::NoneSupplied => {
                    PairingRecoverableSingleUseInputs::NoneSupplied
                }
                PairingRecoverableSingleUseInputs::HedgedCoins(_) => {
                    PairingRecoverableSingleUseInputs::HedgedCoins(
                        crate::declaration::build_hedged_coins_recovery(Default::default()),
                    )
                }
                PairingRecoverableSingleUseInputs::QrRootWrap(_) => {
                    PairingRecoverableSingleUseInputs::QrRootWrap(
                        crate::declaration::build_qr_root_wrap_recovery(Default::default()),
                    )
                }
                PairingRecoverableSingleUseInputs::CommitRevealRootWrap(_) => {
                    PairingRecoverableSingleUseInputs::CommitRevealRootWrap(
                        crate::declaration::build_commit_reveal_root_wrap_recovery(
                            Default::default(),
                        ),
                    )
                }
                PairingRecoverableSingleUseInputs::ReaderUnwrap(_) => {
                    PairingRecoverableSingleUseInputs::ReaderUnwrap(
                        crate::declaration::build_reader_unwrap_recovery(Default::default()),
                    )
                }
            };
            let refusal_detail = match parts.cause {
                crate::error::PairingStageCause::RefusalDetail(d) => match d.into_narrowing() {
                    crate::error::PairingRefusalDetailNarrowing::PreEffectRecoverable(pre) => pre,
                    crate::error::PairingRefusalDetailNarrowing::NonRecoverableCustody(_) => {
                        PairingPreEffectRefusalDetail::ReceiptFormRefusal {
                            slot: PairingInputSlot::PrincipalIdentity,
                        }
                    }
                },
                crate::error::PairingStageCause::MemberSource(_) => {
                    PairingPreEffectRefusalDetail::ReceiptFormRefusal {
                        slot: PairingInputSlot::PrincipalIdentity,
                    }
                }
            };
            err = PairingStageError::from_pre_effect_refusal(PairingPreEffectRefusalParams {
                disposition,
                detail: refusal_detail,
                recoverable_inputs: corrupted,
            });
        }
        err
    }

    fn synthesize_output_for_plan(
        &self,
        plan_params: &PairingStagePlanParams,
        payload: &PairingStagePayload,
    ) -> PairingStageOutput {
        let suite = plan_params.kem_suite();
        match plan_params.session_form() {
            PairingSessionFormDescriptor::ReaderBootstrapPrepare => {
                let reader_bytes = match &payload.input {
                    PairingStageInput::BootstrapPrepare(b) => b
                        .reader_device_commitment
                        .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                            accepted_form:
                                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                        })
                        .map(|v| v.commitment)
                        .unwrap_or([0x71_u8; PAIRING_COMMITMENT_BYTES]),
                    PairingStageInput::ChallengeEncapsulate(_)
                    | PairingStageInput::ConfirmAndWrap(_)
                    | PairingStageInput::VerifyAndUnwrap(_) => [0x71_u8; PAIRING_COMMITMENT_BYTES],
                };
                let reader_pq = PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
                    form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                    view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
                        scheme_id: SignatureSchemeId::MlDsa87,
                        commitment: reader_bytes,
                    }),
                })
                .expect("valid InitialMlDsa87Anchor");
                let ek =
                    protocol_products::envelope_and_pop_forms::build_envelope_public_key_product(
                        protocol_products::envelope_and_pop_forms::EnvelopePublicKeyProductConstructorParamsOverrides {
                            form_descriptor: Some(suite.ephemeral_public_key_form()),
                            view: Some(match suite {
                                PairingKemSuite::PureMlKem1024 => {
                                    protocol_products::envelope_and_pop_forms::EnvelopePublicKeyView::MlKem1024PairwiseEphemeral(
                                        protocol_products::envelope_and_pop_forms::MlKem1024PairwisePublicKeyView {
                                            reader_pq_key_commitment: reader_pq.clone(),
                                            encapsulation_key_ek: valid_mlkem_ek_bytes(),
                                        },
                                    )
                                }
                                PairingKemSuite::HybridMlKem1024P384 => {
                                    protocol_products::envelope_and_pop_forms::EnvelopePublicKeyView::MlKem1024P384PairwiseEphemeral(
                                        protocol_products::envelope_and_pop_forms::MlKem1024P384PairwisePublicKeyView {
                                            reader_pq_key_commitment: reader_pq.clone(),
                                            encapsulation_key_ek: valid_mlkem_ek_bytes(),
                                            p384_public_key_sec1: valid_p384_sec1_bytes().to_vec(),
                                        },
                                    )
                                }
                            }),
                        },
                    );
                let dk_suite = if matches!(
                    self.fault,
                    TestPortFaultMode::MismatchedSuiteDkPairInBootstrap
                ) {
                    match suite {
                        PairingKemSuite::PureMlKem1024 => PairingKemSuite::HybridMlKem1024P384,
                        PairingKemSuite::HybridMlKem1024P384 => PairingKemSuite::PureMlKem1024,
                    }
                } else {
                    suite
                };
                let dk_secret =
                    protocol_products::envelope_and_pop_forms::build_envelope_secret_key_product(
                        protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyProductConstructorParamsOverrides {
                            form_descriptor: Some(dk_suite.ephemeral_secret_key_form()),
                            view: None,
                        },
                    );
                let guard = make_ephemeral_single_use(0x41_u8);
                let dk = SingleUsePairingDecapsulationKey::try_new(
                    SingleUsePairingDecapsulationKeyConstructorParams {
                        kem_suite: dk_suite,
                        secret_key: dk_secret,
                        session_guard: guard,
                    },
                )
                .expect("valid SingleUsePairingDecapsulationKey");
                let mut cmt = reader_bytes;
                cmt[0] ^= 0x55_u8;
                if cmt == [0_u8; PAIRING_COMMITMENT_BYTES] {
                    cmt[0] = 0x55_u8;
                }
                let bootstrap_artifact = match plan_params.commit_reveal_form() {
                    PairingCommitRevealFormDescriptor::ScannedQr512Commitment => {
                        PairingBootstrapCommitmentArtifact::ScannedQr512(
                            ScannedQr512BootstrapArtifact::try_new(
                                ScannedQr512BootstrapArtifactConstructorParams {
                                    qr_commitment: cmt,
                                },
                            )
                            .expect("valid QR artifact"),
                        )
                    }
                    PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal => {
                        PairingBootstrapCommitmentArtifact::PreEncapsulationCommitReveal(
                            CommitRevealBootstrapArtifact::try_new(
                                CommitRevealBootstrapArtifactConstructorParams {
                                    pre_commitment_cmt_r: cmt,
                                    commit_reveal_token_r_r: make_ephemeral_single_use(0x42_u8),
                                },
                            )
                            .expect("valid commit-reveal artifact"),
                        )
                    }
                };
                PairingStageOutput::PreparedBootstrap(
                    PreparedReaderBootstrapOutput::try_new(
                        PreparedReaderBootstrapOutputConstructorParams {
                            kem_suite: suite,
                            reader_ephemeral_public_key: ek,
                            ephemeral_decapsulation_key: dk,
                            bootstrap_artifact,
                        },
                    )
                    .expect("valid PreparedReaderBootstrapOutput"),
                )
            }
            PairingSessionFormDescriptor::RootChallengeEncapsulate => {
                let root_commit = match &payload.input {
                    PairingStageInput::ChallengeEncapsulate(c) => c.root_device_commitment.clone(),
                    PairingStageInput::BootstrapPrepare(_)
                    | PairingStageInput::ConfirmAndWrap(_)
                    | PairingStageInput::VerifyAndUnwrap(_) => {
                        protocol_products::key_commitment::build_handshake_key_commitment(
                            Default::default(),
                        )
                    }
                };
                let ct = match suite {
                    PairingKemSuite::PureMlKem1024 => {
                        PairwiseKemChallengeCiphertext::PureMlKem1024(
                            MlKem1024ChallengeCiphertext::try_new(
                                MlKem1024ChallengeCiphertextConstructorParams {
                                    mlkem_ciphertext_ct: [0x21_u8;
                                        FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES],
                                },
                            )
                            .expect("valid 0x0042 challenge ct"),
                        )
                    }
                    PairingKemSuite::HybridMlKem1024P384 => {
                        PairwiseKemChallengeCiphertext::HybridMlKem1024P384(
                            MlKem1024P384ChallengeCiphertext::try_new(
                                MlKem1024P384ChallengeCiphertextConstructorParams {
                                    mlkem_ciphertext_ct: [0x22_u8;
                                        FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES],
                                    p384_ephemeral_public_key_sec1: valid_p384_sec1_bytes(),
                                },
                            )
                            .expect("valid 0x0051 challenge ct"),
                        )
                    }
                };
                PairingStageOutput::IssuedChallenge(
                    IssuedRootChallengeOutput::try_new(
                        IssuedRootChallengeOutputConstructorParams {
                            kem_suite: suite,
                            root_device_commitment: root_commit,
                            challenge_ciphertext: ct,
                            root_challenge_randomness_r_i: [0x33_u8;
                                PAIRING_RANDOMNESS_TOKEN_BYTES],
                            pre_established_session_key: make_ephemeral_single_use(0x43_u8),
                        },
                    )
                    .expect("valid IssuedRootChallengeOutput"),
                )
            }
            PairingSessionFormDescriptor::RootConfirmAndWrapSecrets => {
                let (root_commit, reader_commit, slot_keys, secrets_map) = match &payload.input {
                    PairingStageInput::ConfirmAndWrap(w) => (
                        w.root_device_commitment.clone(),
                        w.reader_device_commitment.clone(),
                        w.recipient_secrets_bundle.keys().copied().collect(),
                        w.recipient_secrets_bundle.clone(),
                    ),
                    PairingStageInput::BootstrapPrepare(_)
                    | PairingStageInput::ChallengeEncapsulate(_)
                    | PairingStageInput::VerifyAndUnwrap(_) => (
                        protocol_products::key_commitment::build_handshake_key_commitment(
                            Default::default(),
                        ),
                        protocol_products::key_commitment::build_handshake_key_commitment(
                            Default::default(),
                        ),
                        BTreeSet::from([
                            crate::declaration::build_synced_envelope_secret_slot_key(
                                Default::default(),
                            ),
                        ]),
                        BTreeMap::new(),
                    ),
                };
                let sas_digest = compute_test_sas_digest(
                    payload.transcript_context.admission_tx_digest(),
                    payload.transcript_context.explicit_session_nonce(),
                );
                let root_pq = pq_anchor_from_handshake(&root_commit, 0x81_u8);
                let reader_pq = pq_anchor_from_handshake(&reader_commit, 0x82_u8);
                let envelope = if matches!(
                    self.fault,
                    TestPortFaultMode::CorruptedWrappedEnvelopeOutput
                ) {
                    build_corrupted_pairwise_envelope(suite)
                } else {
                    build_valid_pairwise_envelope(suite, root_pq, reader_pq, sas_digest)
                };
                if let Ok(mut guard) = self.wrapped_sessions.lock() {
                    guard.insert(
                        sas_digest,
                        StoredWrappedSession {
                            synced_secrets: secrets_map,
                        },
                    );
                }
                PairingStageOutput::WrappedSecrets(
                    WrappedSecretsOutput::try_new(WrappedSecretsOutputConstructorParams {
                        kem_suite: suite,
                        commit_reveal_form: plan_params.commit_reveal_form(),
                        sas_confirmation_form: plan_params.sas_confirmation_form(),
                        root_device_commitment: root_commit,
                        sas_transcript_digest: sas_digest,
                        pairwise_sync_envelope: envelope,
                        synced_slot_keys: slot_keys,
                    })
                    .expect("valid WrappedSecretsOutput"),
                )
            }
            PairingSessionFormDescriptor::ReaderVerifyAndUnwrapSecrets => {
                let (principal_id, expected_sas) = match &payload.input {
                    PairingStageInput::VerifyAndUnwrap(u) => {
                        (u.principal_id.clone(), u.expected_sas_transcript_digest)
                    }
                    PairingStageInput::BootstrapPrepare(_)
                    | PairingStageInput::ChallengeEncapsulate(_)
                    | PairingStageInput::ConfirmAndWrap(_) => (
                        protocol_products::deployment_identity::build_principal_id(
                            protocol_products::deployment_identity::PrincipalIdConstructorParamsOverrides {
                                form_descriptor: Some(plan_params.chain_forms().principal_form()),
                                view: None,
                            },
                        ),
                        [0x74_u8; PAIRING_COMMITMENT_BYTES],
                    ),
                };
                let stored = self
                    .wrapped_sessions
                    .lock()
                    .ok()
                    .and_then(|g| g.get(&expected_sas).cloned());
                let mut synced_recipient_secrets = match stored {
                    Some(session) if !session.synced_secrets.is_empty() => session.synced_secrets,
                    _ => build_fallback_synced_secrets_for_plan(plan_params),
                };
                if matches!(self.fault, TestPortFaultMode::MismatchedSyncedSlotsOutput) {
                    synced_recipient_secrets =
                        build_mismatched_synced_secrets_for_plan(plan_params);
                }
                PairingStageOutput::SyncedSecrets(
                    SyncedReaderSecretsOutput::try_new(
                        SyncedReaderSecretsOutputConstructorParams {
                            chain_forms: plan_params.chain_forms(),
                            principal_id,
                            verified_sas_transcript_digest: expected_sas,
                            synced_recipient_secrets,
                        },
                    )
                    .expect("valid SyncedReaderSecretsOutput"),
                )
            }
        }
    }

    fn validate_payload(
        &self,
        plan_params: &PairingStagePlanParams,
        payload: &PairingStagePayload,
    ) -> Result<(), Box<PairingPreEffectRefusalDetail>> {
        validate_test_port_payload(&self.declaration, self.release_form, plan_params, payload)
    }
}

impl IPairingStagePort for InMemoryPairingStagePort {
    fn invoke<'a>(
        &'a self,
        params: PairingStagePortParams,
        payload: PairingStagePayload,
    ) -> PairingStageCallFuture<'a> {
        Box::pin(async move {
            if let TestPortFaultMode::OpaqueMemberError { sequence } = self.fault {
                let recoverable_inputs = payload.input.into_recoverable_single_use_inputs();
                return Err(PairingStageError::from_pre_effect_member_error(
                    PairingPreEffectMemberErrorParams {
                        disposition: PairingPreEffectDisposition::PreEffectFailure,
                        failed_capability: PairingFailedCapability::HedgedPairwiseKemAndSecretWrap,
                        recovery_action: PairingRecoveryAction::AbortAndStartFreshPairingSession,
                        member_source: Box::new(build_synthetic_pairing_member_error(
                            crate::error::SyntheticPairingMemberErrorOverrides {
                                sequence: Some(sequence),
                            },
                        )),
                        recoverable_inputs,
                    },
                ));
            }
            if let TestPortFaultMode::ForceCallRefusalOnSession(session) = self.fault
                && params.plan_params.session_form() == session
            {
                return Err(self.make_refusal(
                    payload,
                    PairingPreEffectRefusalDetail::ReceiptFormRefusal {
                        slot: PairingInputSlot::PrincipalIdentity,
                    },
                ));
            }

            let validation = self.validate_payload(&params.plan_params, &payload);
            if let Err(detail) = validation {
                if matches!(
                    self.fault,
                    TestPortFaultMode::ErroneouslyAcceptNegativeInput
                ) {
                    return Ok(self.synthesize_output_for_plan(&params.plan_params, &payload));
                }
                return Err(self.make_refusal(payload, *detail));
            }

            if let TestPortFaultMode::WrongOutputSessionKindOn(session) = self.fault
                && params.plan_params.session_form() == session
            {
                return Ok(PairingStageOutput::PreparedBootstrap(
                    build_prepared_reader_bootstrap_output(Default::default()),
                ));
            }

            let output = self.synthesize_output_for_plan(&params.plan_params, &payload);
            if let PairingStageInput::VerifyAndUnwrap(unwrap) = payload.input {
                let _ =
                    unwrap
                        .ephemeral_decapsulation_key
                        .consume_for_unwrap(SingleUseCommitParams {
                            mode: SingleUseCommitMode::OutputEmission,
                        });
                let _ = unwrap.local_presence_nonce.commit(SingleUseCommitParams {
                    mode: SingleUseCommitMode::OutputEmission,
                });
            }
            Ok(output)
        })
    }
}
