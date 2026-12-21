//! Related-session pipeline chaining (`ReaderBootstrapPrepare` -> `RootChallengeEncapsulate` -> `RootConfirmAndWrapSecrets` -> `ReaderVerifyAndUnwrapSecrets`) via [`super::call_dispatch::invoke_pairing_stage`] for producer and consumer contract runners in [`super`].

use std::collections::BTreeMap;

use protocol_products::compatibility_suite::SuiteKdfIdentifier;
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;

use crate::declaration::{
    PAIRING_COMMITMENT_BYTES, PAIRING_RANDOMNESS_TOKEN_BYTES, PairingCommitRevealFormDescriptor,
    PairingSessionFormDescriptor, PairingStageDeclaration, PairingStageIdentifier,
    PairingStagePlanParams, PairingStagePlanParamsConstructorParams,
    SingleUsePairingDecapsulationKey, SingleUsePairingDecapsulationKeyConstructorParams,
    SyncedEnvelopeSecretSlotKey, VerifiedAdmissionSettlementTier,
};
use crate::port::{
    CommitRevealWrapBootstrapInput, IssuedRootChallengeOutput, PairingBootstrapCommitmentArtifact,
    PairingExecutionMetadata, PairingOutputKind, PairingStageInput, PairingStageOutput,
    PairingStagePayload, PreparedReaderBootstrapOutput, Qr512WrapBootstrapInput,
    ReaderBootstrapInput, ReaderUnwrapSecretsInput, RootChallengeInput, RootWrapBootstrapInput,
    RootWrapSecretsInput, SyncedRecipientSecretEntry, WrappedSecretsOutput,
};

use super::call_dispatch::invoke_pairing_stage;
use super::contract_consumer_cases::make_fallback_pairwise_envelope;
use super::contract_shared::{
    SessionSeedBundle, build_recipient_secrets_bundle, make_device_binding_pop,
    make_ephemeral_single_use, make_execution_key_and_transcript, make_fallback_challenge_ct,
    make_handshake_commitment, make_presence_nonce, make_root_static_hedge_salt,
    non_zero_array_from_seed,
};
use super::interface::{PairingStageCallDeps, PairingStageCallParams};

pub(super) struct ChainedSessionPrepParams<'a> {
    pub(super) identifier: PairingStageIdentifier,
    pub(super) declaration: &'a PairingStageDeclaration,
    pub(super) plan_params: &'a PairingStagePlanParams,
    pub(super) observed_admission_tier: VerifiedAdmissionSettlementTier,
    pub(super) explicit_session_nonce: u64,
    pub(super) minimum_unspent_session_nonce: u64,
}

pub(super) struct PreparedChainedPayload {
    pub(super) payload: PairingStagePayload,
    pub(super) expected_wrapped_bundle:
        Option<BTreeMap<SyncedEnvelopeSecretSlotKey, SyncedRecipientSecretEntry>>,
}

pub(super) enum ChainedPrepFailure {
    Generator(String),
    UpstreamCall {
        session_form: PairingSessionFormDescriptor,
        error: Box<crate::error::PairingStageError>,
    },
    UpstreamWrongOutputKind {
        session_form: PairingSessionFormDescriptor,
        expected_kind: PairingOutputKind,
        actual_kind: PairingOutputKind,
    },
}

fn plan_for_session(
    base: &PairingStagePlanParams,
    session_form: PairingSessionFormDescriptor,
) -> Result<PairingStagePlanParams, String> {
    PairingStagePlanParams::try_new(PairingStagePlanParamsConstructorParams {
        kem_suite: base.kem_suite(),
        commit_reveal_form: base.commit_reveal_form(),
        sas_confirmation_form: base.sas_confirmation_form(),
        session_form,
        chain_forms: base.chain_forms(),
        pq_anchor_form: base.pq_anchor_form(),
        minimum_admission_tier: base.minimum_admission_tier(),
        synced_recipient_secret_forms: base.synced_recipient_secret_forms().clone(),
    })
    .map_err(|err| format!("plan_for_session failed: {err}"))
}

fn make_exec_metadata(
    execution_key: boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey,
    prep: &ChainedSessionPrepParams<'_>,
) -> PairingExecutionMetadata {
    PairingExecutionMetadata {
        execution_key,
        observed_admission_settlement_tier: prep.observed_admission_tier.into_settlement_tier(),
        replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
        minimum_unspent_session_nonce: prep.minimum_unspent_session_nonce,
        requested_session_kdf: SuiteKdfIdentifier::Kmac256,
    }
}

pub(super) async fn prepare_chained_session_payload(
    deps: &PairingStageCallDeps,
    prep: ChainedSessionPrepParams<'_>,
    bundle: SessionSeedBundle,
) -> Result<PreparedChainedPayload, ChainedPrepFailure> {
    let reader_commit = make_handshake_commitment(bundle.reader_commitment_bytes)
        .map_err(ChainedPrepFailure::Generator)?;
    let root_commit = make_handshake_commitment(bundle.root_commitment_bytes)
        .map_err(ChainedPrepFailure::Generator)?;

    let plan_params = prep.plan_params;
    let target_session = plan_params.session_form();
    if target_session == PairingSessionFormDescriptor::ReaderBootstrapPrepare {
        let (execution_key, transcript_context) = make_execution_key_and_transcript(
            plan_params,
            prep.observed_admission_tier,
            prep.explicit_session_nonce,
            &bundle.entropy_seed,
            0x21,
        )
        .map_err(ChainedPrepFailure::Generator)?;
        let payload = PairingStagePayload {
            metadata: make_exec_metadata(execution_key, &prep),
            transcript_context,
            input: PairingStageInput::BootstrapPrepare(ReaderBootstrapInput {
                kem_suite: plan_params.kem_suite(),
                commit_reveal_form: plan_params.commit_reveal_form(),
                sas_confirmation_form: plan_params.sas_confirmation_form(),
                principal_id: bundle.principal_id,
                identity_pq_anchor: bundle.identity_pq_anchor,
                reader_device_commitment: reader_commit,
            }),
        };
        return Ok(PreparedChainedPayload {
            payload,
            expected_wrapped_bundle: None,
        });
    }

    let bootstrap_out: Option<PreparedReaderBootstrapOutput> = if prep
        .declaration
        .accepted_session_forms()
        .contains(&PairingSessionFormDescriptor::ReaderBootstrapPrepare)
    {
        let boot_plan = plan_for_session(
            plan_params,
            PairingSessionFormDescriptor::ReaderBootstrapPrepare,
        )
        .map_err(ChainedPrepFailure::Generator)?;
        let (exec_key, tc) = make_execution_key_and_transcript(
            &boot_plan,
            prep.observed_admission_tier,
            prep.explicit_session_nonce,
            &bundle.entropy_seed,
            0x21,
        )
        .map_err(ChainedPrepFailure::Generator)?;
        let boot_payload = PairingStagePayload {
            metadata: make_exec_metadata(exec_key, &prep),
            transcript_context: tc,
            input: PairingStageInput::BootstrapPrepare(ReaderBootstrapInput {
                kem_suite: boot_plan.kem_suite(),
                commit_reveal_form: boot_plan.commit_reveal_form(),
                sas_confirmation_form: boot_plan.sas_confirmation_form(),
                principal_id: bundle.principal_id.clone(),
                identity_pq_anchor: bundle.identity_pq_anchor.clone(),
                reader_device_commitment: reader_commit.clone(),
            }),
        };
        let out = invoke_pairing_stage(
            deps,
            PairingStageCallParams {
                identifier: prep.identifier,
                plan_params: boot_plan,
            },
            boot_payload,
        )
        .await
        .map_err(|error| ChainedPrepFailure::UpstreamCall {
            session_form: PairingSessionFormDescriptor::ReaderBootstrapPrepare,
            error: Box::new(error),
        })?;
        match out {
            PairingStageOutput::PreparedBootstrap(b) => Some(b),
            PairingStageOutput::IssuedChallenge(_)
            | PairingStageOutput::WrappedSecrets(_)
            | PairingStageOutput::SyncedSecrets(_) => {
                return Err(ChainedPrepFailure::UpstreamWrongOutputKind {
                    session_form: PairingSessionFormDescriptor::ReaderBootstrapPrepare,
                    expected_kind: PairingOutputKind::PreparedBootstrap,
                    actual_kind: out.kind(),
                });
            }
        }
    } else {
        None
    };

    let (reader_ephemeral_pk, mut maybe_dk_pair, bootstrap_cmt_bytes, mut maybe_reveal_token) =
        match bootstrap_out {
            Some(boot) => {
                let parts = boot.into_parts();
                let cmt = *parts.bootstrap_artifact.commitment_bytes();
                let reveal = match parts.bootstrap_artifact {
                    PairingBootstrapCommitmentArtifact::ScannedQr512(_) => None,
                    PairingBootstrapCommitmentArtifact::PreEncapsulationCommitReveal(cr) => {
                        Some(cr.into_parts().commit_reveal_token_r_r)
                    }
                };
                (
                    parts.reader_ephemeral_public_key,
                    Some(parts.ephemeral_decapsulation_key),
                    cmt,
                    reveal,
                )
            }
            None => {
                let cmt = non_zero_array_from_seed::<PAIRING_COMMITMENT_BYTES>(
                    &bundle.entropy_seed,
                    0x29,
                );
                (bundle.fallback_ephemeral_pk, None, cmt, None)
            }
        };

    let device_binding_pop = make_device_binding_pop(
        plan_params.kem_suite(),
        bundle.reader_commitment_bytes,
        bootstrap_cmt_bytes,
        &bundle.entropy_seed,
    )
    .map_err(ChainedPrepFailure::Generator)?;

    let mut maybe_hedged_coins = Some(bundle.hedged_wrap_coins);
    if target_session == PairingSessionFormDescriptor::RootChallengeEncapsulate {
        let (execution_key, transcript_context) = make_execution_key_and_transcript(
            plan_params,
            prep.observed_admission_tier,
            prep.explicit_session_nonce,
            &bundle.entropy_seed,
            0x22,
        )
        .map_err(ChainedPrepFailure::Generator)?;
        let root_static_hedge_salt = make_root_static_hedge_salt(&bundle.entropy_seed)
            .map_err(ChainedPrepFailure::Generator)?;
        let hedged_wrap_coins = maybe_hedged_coins.take().ok_or_else(|| {
            ChainedPrepFailure::Generator("missing hedged_wrap_coins for challenge".to_owned())
        })?;
        let payload = PairingStagePayload {
            metadata: make_exec_metadata(execution_key, &prep),
            transcript_context,
            input: PairingStageInput::ChallengeEncapsulate(RootChallengeInput {
                kem_suite: plan_params.kem_suite(),
                sas_confirmation_form: plan_params.sas_confirmation_form(),
                principal_id: bundle.principal_id,
                identity_pq_anchor: bundle.identity_pq_anchor,
                reader_device_commitment: reader_commit,
                root_device_commitment: root_commit,
                reader_pre_commitment: bootstrap_cmt_bytes,
                reader_ephemeral_public_key: reader_ephemeral_pk,
                device_binding_pop,
                root_static_hedge_salt,
                hedged_wrap_coins,
            }),
        };
        return Ok(PreparedChainedPayload {
            payload,
            expected_wrapped_bundle: None,
        });
    }

    let challenge_out: Option<IssuedRootChallengeOutput> = if plan_params.commit_reveal_form()
        == PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal
        && prep
            .declaration
            .accepted_session_forms()
            .contains(&PairingSessionFormDescriptor::RootChallengeEncapsulate)
    {
        let ch_plan = plan_for_session(
            plan_params,
            PairingSessionFormDescriptor::RootChallengeEncapsulate,
        )
        .map_err(ChainedPrepFailure::Generator)?;
        let (exec_key, tc) = make_execution_key_and_transcript(
            &ch_plan,
            prep.observed_admission_tier,
            prep.explicit_session_nonce,
            &bundle.entropy_seed,
            0x22,
        )
        .map_err(ChainedPrepFailure::Generator)?;
        let salt = make_root_static_hedge_salt(&bundle.entropy_seed)
            .map_err(ChainedPrepFailure::Generator)?;
        let hedged_wrap_coins = maybe_hedged_coins.take().ok_or_else(|| {
            ChainedPrepFailure::Generator(
                "missing hedged_wrap_coins for chained challenge".to_owned(),
            )
        })?;
        let ch_payload = PairingStagePayload {
            metadata: make_exec_metadata(exec_key, &prep),
            transcript_context: tc,
            input: PairingStageInput::ChallengeEncapsulate(RootChallengeInput {
                kem_suite: ch_plan.kem_suite(),
                sas_confirmation_form: ch_plan.sas_confirmation_form(),
                principal_id: bundle.principal_id.clone(),
                identity_pq_anchor: bundle.identity_pq_anchor.clone(),
                reader_device_commitment: reader_commit.clone(),
                root_device_commitment: root_commit.clone(),
                reader_pre_commitment: bootstrap_cmt_bytes,
                reader_ephemeral_public_key: reader_ephemeral_pk.clone(),
                device_binding_pop: device_binding_pop.clone(),
                root_static_hedge_salt: salt,
                hedged_wrap_coins,
            }),
        };
        let out = invoke_pairing_stage(
            deps,
            PairingStageCallParams {
                identifier: prep.identifier,
                plan_params: ch_plan,
            },
            ch_payload,
        )
        .await
        .map_err(|error| ChainedPrepFailure::UpstreamCall {
            session_form: PairingSessionFormDescriptor::RootChallengeEncapsulate,
            error: Box::new(error),
        })?;
        match out {
            PairingStageOutput::IssuedChallenge(c) => Some(c),
            PairingStageOutput::PreparedBootstrap(_)
            | PairingStageOutput::WrappedSecrets(_)
            | PairingStageOutput::SyncedSecrets(_) => {
                return Err(ChainedPrepFailure::UpstreamWrongOutputKind {
                    session_form: PairingSessionFormDescriptor::RootChallengeEncapsulate,
                    expected_kind: PairingOutputKind::IssuedChallenge,
                    actual_kind: out.kind(),
                });
            }
        }
    } else {
        None
    };

    let secrets_bundle = build_recipient_secrets_bundle(bundle.bundle_entries)
        .map_err(ChainedPrepFailure::Generator)?;
    let wrap_bootstrap = match plan_params.commit_reveal_form() {
        PairingCommitRevealFormDescriptor::ScannedQr512Commitment => {
            let salt = make_root_static_hedge_salt(&bundle.entropy_seed)
                .map_err(ChainedPrepFailure::Generator)?;
            if challenge_out.is_some() {
                return Err(ChainedPrepFailure::Generator(
                    "unexpected challenge output under ScannedQr512Commitment".to_owned(),
                ));
            }
            let hedged_wrap_coins = maybe_hedged_coins.take().ok_or_else(|| {
                ChainedPrepFailure::Generator("missing hedged_wrap_coins for qr512 wrap".to_owned())
            })?;
            RootWrapBootstrapInput::Qr512Direct(Qr512WrapBootstrapInput {
                scanned_qr_commitment: bootstrap_cmt_bytes,
                root_static_hedge_salt: salt,
                hedged_wrap_coins,
            })
        }
        PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal => {
            let commit_reveal_token = match maybe_reveal_token.take() {
                Some(tok) => tok,
                None => make_ephemeral_single_use(&bundle.entropy_seed, 0x3A)
                    .map_err(ChainedPrepFailure::Generator)?,
            };
            let (root_challenge_randomness, challenge_ciphertext, pre_established_session_key) =
                match challenge_out {
                    Some(ch) => {
                        let parts = ch.into_parts();
                        (
                            parts.root_challenge_randomness_r_i,
                            parts.challenge_ciphertext,
                            parts.pre_established_session_key,
                        )
                    }
                    None => {
                        let r_i = non_zero_array_from_seed::<PAIRING_RANDOMNESS_TOKEN_BYTES>(
                            &bundle.entropy_seed,
                            0x3B,
                        );
                        let ct = make_fallback_challenge_ct(
                            plan_params.kem_suite(),
                            &bundle.entropy_seed,
                        )
                        .map_err(ChainedPrepFailure::Generator)?;
                        let sk = make_ephemeral_single_use(&bundle.entropy_seed, 0x3C)
                            .map_err(ChainedPrepFailure::Generator)?;
                        (r_i, ct, sk)
                    }
                };
            RootWrapBootstrapInput::CommitRevealSession(Box::new(CommitRevealWrapBootstrapInput {
                reader_pre_commitment: bootstrap_cmt_bytes,
                root_challenge_randomness,
                challenge_ciphertext,
                pre_established_session_key,
                commit_reveal_token,
            }))
        }
    };

    if target_session == PairingSessionFormDescriptor::RootConfirmAndWrapSecrets {
        let (execution_key, transcript_context) = make_execution_key_and_transcript(
            plan_params,
            prep.observed_admission_tier,
            prep.explicit_session_nonce,
            &bundle.entropy_seed,
            0x23,
        )
        .map_err(ChainedPrepFailure::Generator)?;
        let local_presence_nonce = make_presence_nonce(&bundle.entropy_seed, 0x41)
            .map_err(ChainedPrepFailure::Generator)?;
        let expected_wrapped_bundle = Some(secrets_bundle.clone());
        let payload = PairingStagePayload {
            metadata: make_exec_metadata(execution_key, &prep),
            transcript_context,
            input: PairingStageInput::ConfirmAndWrap(RootWrapSecretsInput {
                kem_suite: plan_params.kem_suite(),
                sas_confirmation_form: plan_params.sas_confirmation_form(),
                principal_id: bundle.principal_id,
                identity_pq_anchor: bundle.identity_pq_anchor,
                reader_device_commitment: reader_commit,
                root_device_commitment: root_commit,
                reader_ephemeral_public_key: reader_ephemeral_pk,
                device_binding_pop,
                local_presence_nonce,
                recipient_secrets_bundle: secrets_bundle,
                bootstrap: wrap_bootstrap,
            }),
        };
        return Ok(PreparedChainedPayload {
            payload,
            expected_wrapped_bundle,
        });
    }

    let wrapped_out: Option<WrappedSecretsOutput> = if prep
        .declaration
        .accepted_session_forms()
        .contains(&PairingSessionFormDescriptor::RootConfirmAndWrapSecrets)
    {
        let wrap_plan = plan_for_session(
            plan_params,
            PairingSessionFormDescriptor::RootConfirmAndWrapSecrets,
        )
        .map_err(ChainedPrepFailure::Generator)?;
        let (exec_key, tc) = make_execution_key_and_transcript(
            &wrap_plan,
            prep.observed_admission_tier,
            prep.explicit_session_nonce,
            &bundle.entropy_seed,
            0x23,
        )
        .map_err(ChainedPrepFailure::Generator)?;
        let presence_nonce = make_presence_nonce(&bundle.entropy_seed, 0x41)
            .map_err(ChainedPrepFailure::Generator)?;
        let wrap_payload = PairingStagePayload {
            metadata: make_exec_metadata(exec_key, &prep),
            transcript_context: tc,
            input: PairingStageInput::ConfirmAndWrap(RootWrapSecretsInput {
                kem_suite: wrap_plan.kem_suite(),
                sas_confirmation_form: wrap_plan.sas_confirmation_form(),
                principal_id: bundle.principal_id.clone(),
                identity_pq_anchor: bundle.identity_pq_anchor.clone(),
                reader_device_commitment: reader_commit.clone(),
                root_device_commitment: root_commit.clone(),
                reader_ephemeral_public_key: reader_ephemeral_pk.clone(),
                device_binding_pop: device_binding_pop.clone(),
                local_presence_nonce: presence_nonce,
                recipient_secrets_bundle: secrets_bundle.clone(),
                bootstrap: wrap_bootstrap,
            }),
        };
        let out = invoke_pairing_stage(
            deps,
            PairingStageCallParams {
                identifier: prep.identifier,
                plan_params: wrap_plan,
            },
            wrap_payload,
        )
        .await
        .map_err(|error| ChainedPrepFailure::UpstreamCall {
            session_form: PairingSessionFormDescriptor::RootConfirmAndWrapSecrets,
            error: Box::new(error),
        })?;
        match out {
            PairingStageOutput::WrappedSecrets(w) => Some(w),
            PairingStageOutput::PreparedBootstrap(_)
            | PairingStageOutput::IssuedChallenge(_)
            | PairingStageOutput::SyncedSecrets(_) => {
                return Err(ChainedPrepFailure::UpstreamWrongOutputKind {
                    session_form: PairingSessionFormDescriptor::RootConfirmAndWrapSecrets,
                    expected_kind: PairingOutputKind::WrappedSecrets,
                    actual_kind: out.kind(),
                });
            }
        }
    } else {
        None
    };

    let (expected_sas_transcript_digest, pairwise_sync_envelope, expected_wrapped_bundle) =
        match wrapped_out {
            Some(wrapped) => (
                *wrapped.sas_transcript_digest(),
                wrapped.pairwise_sync_envelope().clone(),
                Some(secrets_bundle),
            ),
            None => {
                let sas = non_zero_array_from_seed::<PAIRING_COMMITMENT_BYTES>(
                    &bundle.entropy_seed,
                    0x55,
                );
                let env = make_fallback_pairwise_envelope(
                    plan_params.kem_suite(),
                    bundle.root_commitment_bytes,
                    bundle.reader_commitment_bytes,
                    sas,
                    &bundle.entropy_seed,
                )
                .map_err(ChainedPrepFailure::Generator)?;
                (sas, env, None)
            }
        };

    let ephemeral_decapsulation_key = match maybe_dk_pair.take() {
        Some(dk) => dk,
        None => {
            let guard = make_ephemeral_single_use(&bundle.entropy_seed, 0x45)
                .map_err(ChainedPrepFailure::Generator)?;
            SingleUsePairingDecapsulationKey::try_new(
                SingleUsePairingDecapsulationKeyConstructorParams {
                    kem_suite: plan_params.kem_suite(),
                    secret_key: bundle.fallback_ephemeral_dk,
                    session_guard: guard,
                },
            )
            .map_err(|err| {
                ChainedPrepFailure::Generator(format!(
                    "fallback dk_pair construction failed: {err}"
                ))
            })?
        }
    };

    let (execution_key, transcript_context) = make_execution_key_and_transcript(
        plan_params,
        prep.observed_admission_tier,
        prep.explicit_session_nonce,
        &bundle.entropy_seed,
        0x24,
    )
    .map_err(ChainedPrepFailure::Generator)?;
    let local_presence_nonce =
        make_presence_nonce(&bundle.entropy_seed, 0x42).map_err(ChainedPrepFailure::Generator)?;
    let payload = PairingStagePayload {
        metadata: make_exec_metadata(execution_key, &prep),
        transcript_context,
        input: PairingStageInput::VerifyAndUnwrap(ReaderUnwrapSecretsInput {
            kem_suite: plan_params.kem_suite(),
            commit_reveal_form: plan_params.commit_reveal_form(),
            sas_confirmation_form: plan_params.sas_confirmation_form(),
            principal_id: bundle.principal_id,
            identity_pq_anchor: bundle.identity_pq_anchor,
            reader_device_commitment: reader_commit,
            root_device_commitment: root_commit,
            reader_ephemeral_public_key: reader_ephemeral_pk,
            device_binding_pop,
            expected_sas_transcript_digest,
            ephemeral_decapsulation_key,
            local_presence_nonce,
            pairwise_sync_envelope,
        }),
    };
    Ok(PreparedChainedPayload {
        payload,
        expected_wrapped_bundle,
    })
}
