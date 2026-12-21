//! Non-consuming projections, `received_input_forms`, single-use move recovery on [`PairingStageInput`], and pre-effect refusal construction on [`PairingStagePayload`] for [`super`].

use std::collections::BTreeSet;

use protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyFormDescriptor;

use crate::declaration::{
    CommitRevealRootWrapRecovery, CommitRevealWrapBootstrapForms, HedgedCoinsRecovery,
    PairingCommitRevealFormDescriptor, PairingRecoverableSingleUseInputs,
    PairingSessionFormDescriptor, PairingStageInputForms, Qr512WrapBootstrapForms,
    QrRootWrapRecovery, ReaderBootstrapInputForms, ReaderUnwrapRecovery,
    ReaderUnwrapSecretsInputForms, RootChallengeInputForms, RootWrapBootstrapInputForms,
    RootWrapSecretsInputForms,
};
use crate::error::{
    PairingPreEffectRefusalParams, PairingRecoverableInputsKind, PairingStageError,
};

use super::interface::{
    PairingPayloadRefusalParams, PairingStageInput, PairingStagePayload, RootWrapBootstrapInput,
};

impl PairingStageInput {
    /// Projects the governing [`PairingSessionFormDescriptor`] without consuming `self`.
    #[must_use]
    pub const fn session_form(&self) -> PairingSessionFormDescriptor {
        match self {
            Self::BootstrapPrepare(_) => PairingSessionFormDescriptor::ReaderBootstrapPrepare,
            Self::ChallengeEncapsulate(_) => PairingSessionFormDescriptor::RootChallengeEncapsulate,
            Self::ConfirmAndWrap(_) => PairingSessionFormDescriptor::RootConfirmAndWrapSecrets,
            Self::VerifyAndUnwrap(_) => PairingSessionFormDescriptor::ReaderVerifyAndUnwrapSecrets,
        }
    }

    /// Projects the governing [`PairingCommitRevealFormDescriptor`] without consuming `self`.
    #[must_use]
    pub const fn commit_reveal_form(&self) -> PairingCommitRevealFormDescriptor {
        match self {
            Self::BootstrapPrepare(bootstrap) => bootstrap.commit_reveal_form,
            Self::ChallengeEncapsulate(_) => {
                PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal
            }
            Self::ConfirmAndWrap(wrap) => match &wrap.bootstrap {
                RootWrapBootstrapInput::Qr512Direct(_) => {
                    PairingCommitRevealFormDescriptor::ScannedQr512Commitment
                }
                RootWrapBootstrapInput::CommitRevealSession(_) => {
                    PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal
                }
            },
            Self::VerifyAndUnwrap(unwrap) => unwrap.commit_reveal_form,
        }
    }

    /// Classifies the active single-use recovery arm into [`PairingRecoverableInputsKind`] without consuming `self`.
    #[must_use]
    pub const fn recoverable_inputs_kind(&self) -> PairingRecoverableInputsKind {
        match self {
            Self::BootstrapPrepare(_) => PairingRecoverableInputsKind::NoneSupplied,
            Self::ChallengeEncapsulate(_) => PairingRecoverableInputsKind::HedgedCoins,
            Self::ConfirmAndWrap(wrap) => match &wrap.bootstrap {
                RootWrapBootstrapInput::Qr512Direct(_) => PairingRecoverableInputsKind::QrRootWrap,
                RootWrapBootstrapInput::CommitRevealSession(_) => {
                    PairingRecoverableInputsKind::CommitRevealRootWrap
                }
            },
            Self::VerifyAndUnwrap(_) => PairingRecoverableInputsKind::ReaderUnwrap,
        }
    }

    /// Projects every carried product and wrapper form descriptor into [`PairingStageInputForms`] with zero payload decoding and zero secret-byte reads.
    #[must_use]
    pub fn received_input_forms(&self) -> PairingStageInputForms {
        match self {
            Self::BootstrapPrepare(bootstrap) => {
                PairingStageInputForms::BootstrapPrepare(ReaderBootstrapInputForms {
                    kem_suite: bootstrap.kem_suite,
                    commit_reveal_form: bootstrap.commit_reveal_form,
                    principal_form: bootstrap.principal_id.form_descriptor(),
                    pq_anchor_form: bootstrap.identity_pq_anchor.form_descriptor(),
                    reader_device_commitment_form: bootstrap
                        .reader_device_commitment
                        .form_descriptor(),
                })
            }
            Self::ChallengeEncapsulate(challenge) => {
                PairingStageInputForms::ChallengeEncapsulate(RootChallengeInputForms {
                    kem_suite: challenge.kem_suite,
                    principal_form: challenge.principal_id.form_descriptor(),
                    pq_anchor_form: challenge.identity_pq_anchor.form_descriptor(),
                    reader_device_commitment_form: challenge
                        .reader_device_commitment
                        .form_descriptor(),
                    root_device_commitment_form: challenge.root_device_commitment.form_descriptor(),
                    reader_ephemeral_public_key_form: challenge
                        .reader_ephemeral_public_key
                        .form_descriptor(),
                    device_binding_pop_form: challenge.device_binding_pop.form_descriptor(),
                    root_static_hedge_salt_form: challenge.root_static_hedge_salt.form_descriptor(),
                    hedged_wrap_coins_form: challenge.hedged_wrap_coins.form_descriptor(),
                })
            }
            Self::ConfirmAndWrap(wrap) => {
                let bootstrap = match &wrap.bootstrap {
                    RootWrapBootstrapInput::Qr512Direct(qr) => {
                        RootWrapBootstrapInputForms::Qr512Direct(Qr512WrapBootstrapForms {
                            reader_ephemeral_public_key_form: wrap
                                .reader_ephemeral_public_key
                                .form_descriptor(),
                            device_binding_pop_form: wrap.device_binding_pop.form_descriptor(),
                            root_static_hedge_salt_form: qr
                                .root_static_hedge_salt
                                .form_descriptor(),
                            hedged_wrap_coins_form: qr.hedged_wrap_coins.form_descriptor(),
                        })
                    }
                    RootWrapBootstrapInput::CommitRevealSession(session) => {
                        RootWrapBootstrapInputForms::CommitRevealSession(
                            CommitRevealWrapBootstrapForms {
                                pre_established_session_key_form: session
                                    .pre_established_session_key
                                    .form_descriptor(),
                                commit_reveal_token_form: session
                                    .commit_reveal_token
                                    .form_descriptor(),
                            },
                        )
                    }
                };
                let recipient_secret_key_forms: BTreeSet<EnvelopeSecretKeyFormDescriptor> = wrap
                    .recipient_secrets_bundle
                    .values()
                    .map(|entry| entry.secret_key.form_descriptor())
                    .collect();
                PairingStageInputForms::ConfirmAndWrap(RootWrapSecretsInputForms {
                    kem_suite: wrap.kem_suite,
                    sas_confirmation_form: wrap.sas_confirmation_form,
                    principal_form: wrap.principal_id.form_descriptor(),
                    pq_anchor_form: wrap.identity_pq_anchor.form_descriptor(),
                    reader_device_commitment_form: wrap.reader_device_commitment.form_descriptor(),
                    root_device_commitment_form: wrap.root_device_commitment.form_descriptor(),
                    bootstrap,
                    local_presence_nonce_form: wrap.local_presence_nonce.form_descriptor(),
                    recipient_secret_key_forms,
                })
            }
            Self::VerifyAndUnwrap(unwrap) => {
                PairingStageInputForms::VerifyAndUnwrap(ReaderUnwrapSecretsInputForms {
                    kem_suite: unwrap.kem_suite,
                    commit_reveal_form: unwrap.commit_reveal_form,
                    sas_confirmation_form: unwrap.sas_confirmation_form,
                    principal_form: unwrap.principal_id.form_descriptor(),
                    pq_anchor_form: unwrap.identity_pq_anchor.form_descriptor(),
                    reader_device_commitment_form: unwrap
                        .reader_device_commitment
                        .form_descriptor(),
                    root_device_commitment_form: unwrap.root_device_commitment.form_descriptor(),
                    ephemeral_decapsulation_key_form: unwrap
                        .ephemeral_decapsulation_key
                        .secret_key_form_descriptor(),
                    decapsulation_session_guard_form: unwrap
                        .ephemeral_decapsulation_key
                        .session_guard_form_descriptor(),
                    local_presence_nonce_form: unwrap.local_presence_nonce.form_descriptor(),
                    pairwise_sync_envelope_form: unwrap.pairwise_sync_envelope.form_descriptor(),
                })
            }
        }
    }

    /// Moves every unconsumed single-use wrapper into [`PairingRecoverableSingleUseInputs`] while dropping multi-use secret wrappers so their `Drop` zeroizers scrub secret bytes in place (`IW-05`, `XA-02`, `X33`).
    #[must_use]
    pub fn into_recoverable_single_use_inputs(self) -> PairingRecoverableSingleUseInputs {
        match self {
            Self::BootstrapPrepare(_) => PairingRecoverableSingleUseInputs::NoneSupplied,
            Self::ChallengeEncapsulate(challenge) => {
                drop(challenge.root_static_hedge_salt);
                PairingRecoverableSingleUseInputs::HedgedCoins(HedgedCoinsRecovery {
                    hedged_wrap_coins: challenge.hedged_wrap_coins,
                })
            }
            Self::ConfirmAndWrap(wrap) => {
                drop(wrap.recipient_secrets_bundle);
                match wrap.bootstrap {
                    RootWrapBootstrapInput::Qr512Direct(qr) => {
                        drop(qr.root_static_hedge_salt);
                        PairingRecoverableSingleUseInputs::QrRootWrap(QrRootWrapRecovery {
                            hedged_wrap_coins: qr.hedged_wrap_coins,
                            local_presence_nonce: wrap.local_presence_nonce,
                        })
                    }
                    RootWrapBootstrapInput::CommitRevealSession(session) => {
                        PairingRecoverableSingleUseInputs::CommitRevealRootWrap(
                            CommitRevealRootWrapRecovery {
                                pre_established_session_key: session.pre_established_session_key,
                                commit_reveal_token: session.commit_reveal_token,
                                local_presence_nonce: wrap.local_presence_nonce,
                            },
                        )
                    }
                }
            }
            Self::VerifyAndUnwrap(unwrap) => {
                PairingRecoverableSingleUseInputs::ReaderUnwrap(ReaderUnwrapRecovery {
                    ephemeral_decapsulation_key: unwrap.ephemeral_decapsulation_key,
                    local_presence_nonce: unwrap.local_presence_nonce,
                })
            }
        }
    }
}

impl PairingStagePayload {
    /// Consumes `self`, recovers every unconsumed single-use wrapper by move, and constructs [`PairingStageError`] infallibly with zero runtime checks.
    #[must_use]
    pub fn into_pre_effect_refusal_error(
        self,
        params: PairingPayloadRefusalParams,
    ) -> PairingStageError {
        let recoverable_inputs = self.input.into_recoverable_single_use_inputs();
        PairingStageError::from_pre_effect_refusal(PairingPreEffectRefusalParams {
            disposition: params.disposition,
            detail: params.detail,
            recoverable_inputs,
        })
    }
}
