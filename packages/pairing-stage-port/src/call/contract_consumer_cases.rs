//! Unaccepted closed-descriptor and outside-declared-bound negative case builders for [`super::contract_consumer`].

use std::collections::BTreeMap;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use protocol_products::compatibility_suite::SuiteKdfIdentifier;
use protocol_products::deployment_identity::{
    PrincipalIdFormDescriptor, SettlementTierIdentifier, arb_principal_id_for_form,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, EnvelopeSecretKeyFormDescriptor,
    arb_envelope_public_key_product_for_form, arb_envelope_secret_key_product_for_form,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParams,
    HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentView, ReplayKeyingModeIdentifier,
    SignatureSchemeId,
};

use crate::declaration::{
    MIN_PAIRING_SESSION_NONCE, PAIRING_COMMITMENT_BYTES, PAIRING_PRESENCE_NONCE_BYTES,
    PAIRING_RANDOMNESS_TOKEN_BYTES, PairingCommitRevealFormDescriptor, PairingKemSuite,
    PairingRecoverableSingleUseInputs, PairingSessionFormDescriptor, PairingStagePlanParams,
    SingleUsePairingDecapsulationKey, SingleUsePairingDecapsulationKeyConstructorParams,
    VerifiedAdmissionSettlementTier,
};
use crate::port::{
    CommitRevealWrapBootstrapInput, PairingExecutionMetadata, PairingStageInput,
    PairingStagePayload, Qr512WrapBootstrapInput, ReaderBootstrapInput, ReaderUnwrapSecretsInput,
    RootChallengeInput, RootWrapBootstrapInput, RootWrapSecretsInput,
};

use super::contract_shared::{
    SessionSeedBundle, build_recipient_secrets_bundle, incompatible_credential_form_for_secret,
    make_device_binding_pop, make_ephemeral_single_use, make_execution_key_and_transcript,
    make_handshake_commitment, make_initial_pq_anchor, make_presence_nonce,
    make_root_static_hedge_salt, non_zero_array_from_seed,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum UnacceptedDescriptorKind {
    MismatchedSessionArm,
    LaunchStageHandshakeCommitment,
    RecipientAlgebraOnPairwiseSlot,
    HolderSeedStaticSaltExport,
    WrongFormPresenceNonce,
    WrongFormSessionOrRevealToken,
    PairwiseDkInRecipientBundle,
}

impl UnacceptedDescriptorKind {
    pub(super) const ALL: [Self; 7] = [
        Self::MismatchedSessionArm,
        Self::LaunchStageHandshakeCommitment,
        Self::RecipientAlgebraOnPairwiseSlot,
        Self::HolderSeedStaticSaltExport,
        Self::WrongFormPresenceNonce,
        Self::WrongFormSessionOrRevealToken,
        Self::PairwiseDkInRecipientBundle,
    ];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum OutsideBoundKind {
    IncludedAdmissionTier,
    SubFloorConfirmedTier,
    ReplayedSessionNonce,
    NonIntentCounterReplayMode,
    Blake3KeyedSessionKdf,
    EmptyRecipientSecretsBundle,
    IncompatibleCredentialForm,
    SelfPairedDeviceCommitments,
    MismatchedCmtROrSasDigest,
}

impl OutsideBoundKind {
    pub(super) const ALL: [Self; 9] = [
        Self::IncludedAdmissionTier,
        Self::SubFloorConfirmedTier,
        Self::ReplayedSessionNonce,
        Self::NonIntentCounterReplayMode,
        Self::Blake3KeyedSessionKdf,
        Self::EmptyRecipientSecretsBundle,
        Self::IncompatibleCredentialForm,
        Self::SelfPairedDeviceCommitments,
        Self::MismatchedCmtROrSasDigest,
    ];
}

pub(super) fn build_standalone_payload_for_plan(
    plan_params: &PairingStagePlanParams,
    observed_tier: SettlementTierIdentifier,
    replay_keying_mode: ReplayKeyingModeIdentifier,
    requested_session_kdf: SuiteKdfIdentifier,
    explicit_session_nonce: u64,
    minimum_unspent_session_nonce: u64,
    bundle: SessionSeedBundle,
) -> Result<PairingStagePayload, String> {
    let reader_commit = make_handshake_commitment(bundle.reader_commitment_bytes)?;
    let root_commit = make_handshake_commitment(bundle.root_commitment_bytes)?;
    let tc_tier = match VerifiedAdmissionSettlementTier::try_from_settlement_tier(observed_tier) {
        Ok(v) => v,
        Err(_) => plan_params.minimum_admission_tier(),
    };
    let (execution_key, transcript_context) = make_execution_key_and_transcript(
        plan_params,
        tc_tier,
        explicit_session_nonce,
        &bundle.entropy_seed,
        0x71,
    )?;
    let cmt_bytes = bundle.reader_commitment_bytes;
    let pop = make_device_binding_pop(
        plan_params.kem_suite(),
        bundle.reader_commitment_bytes,
        cmt_bytes,
        &bundle.entropy_seed,
    )?;
    let metadata = PairingExecutionMetadata {
        execution_key,
        observed_admission_settlement_tier: observed_tier,
        replay_keying_mode,
        minimum_unspent_session_nonce,
        requested_session_kdf,
    };

    let input = match plan_params.session_form() {
        PairingSessionFormDescriptor::ReaderBootstrapPrepare => {
            PairingStageInput::BootstrapPrepare(ReaderBootstrapInput {
                kem_suite: plan_params.kem_suite(),
                commit_reveal_form: plan_params.commit_reveal_form(),
                sas_confirmation_form: plan_params.sas_confirmation_form(),
                principal_id: bundle.principal_id,
                identity_pq_anchor: bundle.identity_pq_anchor,
                reader_device_commitment: reader_commit,
            })
        }
        PairingSessionFormDescriptor::RootChallengeEncapsulate => {
            PairingStageInput::ChallengeEncapsulate(RootChallengeInput {
                kem_suite: plan_params.kem_suite(),
                sas_confirmation_form: plan_params.sas_confirmation_form(),
                principal_id: bundle.principal_id,
                identity_pq_anchor: bundle.identity_pq_anchor,
                reader_device_commitment: reader_commit,
                root_device_commitment: root_commit,
                reader_pre_commitment: cmt_bytes,
                reader_ephemeral_public_key: bundle.fallback_ephemeral_pk,
                device_binding_pop: pop,
                root_static_hedge_salt: make_root_static_hedge_salt(&bundle.entropy_seed)?,
                hedged_wrap_coins: bundle.hedged_wrap_coins,
            })
        }
        PairingSessionFormDescriptor::RootConfirmAndWrapSecrets => {
            let secrets_bundle = build_recipient_secrets_bundle(bundle.bundle_entries)?;
            let bootstrap = match plan_params.commit_reveal_form() {
                PairingCommitRevealFormDescriptor::ScannedQr512Commitment => {
                    RootWrapBootstrapInput::Qr512Direct(Qr512WrapBootstrapInput {
                        scanned_qr_commitment: cmt_bytes,
                        root_static_hedge_salt: make_root_static_hedge_salt(&bundle.entropy_seed)?,
                        hedged_wrap_coins: bundle.hedged_wrap_coins,
                    })
                }
                PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal => {
                    let challenge_ct = make_challenge_ct_for_suite(plan_params.kem_suite())?;
                    RootWrapBootstrapInput::CommitRevealSession(Box::new(
                        CommitRevealWrapBootstrapInput {
                            reader_pre_commitment: cmt_bytes,
                            root_challenge_randomness: [0x61_u8; PAIRING_RANDOMNESS_TOKEN_BYTES],
                            challenge_ciphertext: challenge_ct,
                            pre_established_session_key: make_ephemeral_single_use(
                                &bundle.entropy_seed,
                                0x62,
                            )?,
                            commit_reveal_token: make_ephemeral_single_use(
                                &bundle.entropy_seed,
                                0x63,
                            )?,
                        },
                    ))
                }
            };
            PairingStageInput::ConfirmAndWrap(RootWrapSecretsInput {
                kem_suite: plan_params.kem_suite(),
                sas_confirmation_form: plan_params.sas_confirmation_form(),
                principal_id: bundle.principal_id,
                identity_pq_anchor: bundle.identity_pq_anchor,
                reader_device_commitment: reader_commit,
                root_device_commitment: root_commit,
                reader_ephemeral_public_key: bundle.fallback_ephemeral_pk,
                device_binding_pop: pop,
                local_presence_nonce: make_presence_nonce(&bundle.entropy_seed, 0x64)?,
                recipient_secrets_bundle: secrets_bundle,
                bootstrap,
            })
        }
        PairingSessionFormDescriptor::ReaderVerifyAndUnwrapSecrets => {
            let sas = [0x74_u8; PAIRING_COMMITMENT_BYTES];
            let env = make_fallback_pairwise_envelope(
                plan_params.kem_suite(),
                bundle.root_commitment_bytes,
                bundle.reader_commitment_bytes,
                sas,
                &bundle.entropy_seed,
            )?;
            let dk = SingleUsePairingDecapsulationKey::try_new(
                SingleUsePairingDecapsulationKeyConstructorParams {
                    kem_suite: plan_params.kem_suite(),
                    secret_key: bundle.fallback_ephemeral_dk,
                    session_guard: make_ephemeral_single_use(&bundle.entropy_seed, 0x65)?,
                },
            )
            .map_err(|err| format!("dk_pair try_new failed: {err}"))?;
            PairingStageInput::VerifyAndUnwrap(ReaderUnwrapSecretsInput {
                kem_suite: plan_params.kem_suite(),
                commit_reveal_form: plan_params.commit_reveal_form(),
                sas_confirmation_form: plan_params.sas_confirmation_form(),
                principal_id: bundle.principal_id,
                identity_pq_anchor: bundle.identity_pq_anchor,
                reader_device_commitment: reader_commit,
                root_device_commitment: root_commit,
                reader_ephemeral_public_key: bundle.fallback_ephemeral_pk,
                device_binding_pop: pop,
                expected_sas_transcript_digest: sas,
                ephemeral_decapsulation_key: dk,
                local_presence_nonce: make_presence_nonce(&bundle.entropy_seed, 0x66)?,
                pairwise_sync_envelope: env,
            })
        }
    };
    Ok(PairingStagePayload {
        metadata,
        transcript_context,
        input,
    })
}

fn make_challenge_ct_for_suite(
    suite: PairingKemSuite,
) -> Result<crate::port::PairwiseKemChallengeCiphertext, String> {
    match suite {
        PairingKemSuite::PureMlKem1024 => crate::port::MlKem1024ChallengeCiphertext::try_new(
            crate::port::MlKem1024ChallengeCiphertextConstructorParams {
                mlkem_ciphertext_ct: [0x21_u8; protocol_products::envelope_and_pop_forms::FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES],
            },
        )
        .map(crate::port::PairwiseKemChallengeCiphertext::PureMlKem1024)
        .map_err(|err| format!("challenge ct failed: {err}")),
        PairingKemSuite::HybridMlKem1024P384 => {
            let mut p384 = [0x22_u8; protocol_products::key_commitment::ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES];
            p384[0] = protocol_products::envelope_and_pop_forms::SEC1_UNCOMPRESSED_POINT_TAG;
            crate::port::MlKem1024P384ChallengeCiphertext::try_new(
                crate::port::MlKem1024P384ChallengeCiphertextConstructorParams {
                    mlkem_ciphertext_ct: [0x21_u8; protocol_products::envelope_and_pop_forms::FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES],
                    p384_ephemeral_public_key_sec1: p384,
                },
            )
            .map(crate::port::PairwiseKemChallengeCiphertext::HybridMlKem1024P384)
            .map_err(|err| format!("hybrid challenge ct failed: {err}"))
        }
    }
}

pub(super) fn apply_unaccepted_descriptor_mutation(
    plan_params: &PairingStagePlanParams,
    kind: UnacceptedDescriptorKind,
    payload: &mut PairingStagePayload,
) -> Result<bool, String> {
    match kind {
        UnacceptedDescriptorKind::MismatchedSessionArm => {
            let wrong_principal = match plan_params.chain_forms().principal_form() {
                PrincipalIdFormDescriptor::EvmBytes20 => PrincipalIdFormDescriptor::ProtocolBytes64,
                PrincipalIdFormDescriptor::ProtocolBytes64 => PrincipalIdFormDescriptor::EvmBytes20,
            };
            let alt = super::contract_shared::materialize_strategy_sample(
                &arb_principal_id_for_form(wrong_principal),
                [0x44_u8; 32],
                &[],
            )?;
            match &mut payload.input {
                PairingStageInput::BootstrapPrepare(b) => b.principal_id = alt,
                PairingStageInput::ChallengeEncapsulate(c) => c.principal_id = alt,
                PairingStageInput::ConfirmAndWrap(w) => w.principal_id = alt,
                PairingStageInput::VerifyAndUnwrap(u) => u.principal_id = alt,
            }
            Ok(true)
        }
        UnacceptedDescriptorKind::LaunchStageHandshakeCommitment => {
            let bad_commit =
                HandshakeKeyCommitment::try_new(HandshakeKeyCommitmentConstructorParams {
                    form_descriptor: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                    view: HandshakeKeyCommitmentView {
                        scheme_id: SignatureSchemeId::Ed25519,
                        commitment: [0x33_u8; PAIRING_COMMITMENT_BYTES],
                    },
                })
                .map_err(|err| format!("LaunchStageHandshake commitment failed: {err}"))?;
            match &mut payload.input {
                PairingStageInput::BootstrapPrepare(b) => b.reader_device_commitment = bad_commit,
                PairingStageInput::ChallengeEncapsulate(c) => {
                    c.reader_device_commitment = bad_commit
                }
                PairingStageInput::ConfirmAndWrap(w) => w.reader_device_commitment = bad_commit,
                PairingStageInput::VerifyAndUnwrap(u) => u.reader_device_commitment = bad_commit,
            }
            Ok(true)
        }
        UnacceptedDescriptorKind::RecipientAlgebraOnPairwiseSlot => {
            let wrong_pk = super::contract_shared::materialize_strategy_sample(
                &arb_envelope_public_key_product_for_form(
                    EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                ),
                [0x45_u8; 32],
                &[],
            )?;
            match &mut payload.input {
                PairingStageInput::ChallengeEncapsulate(c) => {
                    c.reader_ephemeral_public_key = wrong_pk;
                    Ok(true)
                }
                PairingStageInput::ConfirmAndWrap(w) => {
                    w.reader_ephemeral_public_key = wrong_pk;
                    Ok(true)
                }
                PairingStageInput::VerifyAndUnwrap(u) => {
                    u.reader_ephemeral_public_key = wrong_pk;
                    Ok(true)
                }
                PairingStageInput::BootstrapPrepare(_) => Ok(false),
            }
        }
        UnacceptedDescriptorKind::HolderSeedStaticSaltExport => {
            let holder_seed = SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: SecretFormDescriptor::HolderSeed {
                    declared_byte_length: PAIRING_COMMITMENT_BYTES,
                },
                secret_bytes: vec![0x55_u8; PAIRING_COMMITMENT_BYTES],
            })
            .map_err(|err| format!("HolderSeed wrapper failed: {err}"))?;
            match &mut payload.input {
                PairingStageInput::ChallengeEncapsulate(c) => {
                    c.root_static_hedge_salt = holder_seed;
                    Ok(true)
                }
                PairingStageInput::ConfirmAndWrap(w) => match &mut w.bootstrap {
                    RootWrapBootstrapInput::Qr512Direct(qr) => {
                        qr.root_static_hedge_salt = holder_seed;
                        Ok(true)
                    }
                    RootWrapBootstrapInput::CommitRevealSession(_) => Ok(false),
                },
                PairingStageInput::BootstrapPrepare(_) | PairingStageInput::VerifyAndUnwrap(_) => {
                    Ok(false)
                }
            }
        }
        UnacceptedDescriptorKind::WrongFormPresenceNonce => {
            let bad_nonce = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
                form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::SignedIntent,
                    declared_byte_length: PAIRING_PRESENCE_NONCE_BYTES,
                },
                material: SingleUseMaterial::Public(vec![0x66_u8; PAIRING_PRESENCE_NONCE_BYTES]),
            })
            .map_err(|err| format!("wrong-form nonce failed: {err}"))?;
            match &mut payload.input {
                PairingStageInput::ConfirmAndWrap(w) => {
                    w.local_presence_nonce = bad_nonce;
                    Ok(true)
                }
                PairingStageInput::VerifyAndUnwrap(u) => {
                    u.local_presence_nonce = bad_nonce;
                    Ok(true)
                }
                PairingStageInput::BootstrapPrepare(_)
                | PairingStageInput::ChallengeEncapsulate(_) => Ok(false),
            }
        }
        UnacceptedDescriptorKind::WrongFormSessionOrRevealToken => {
            let PairingStageInput::ConfirmAndWrap(w) = &mut payload.input else {
                return Ok(false);
            };
            let RootWrapBootstrapInput::CommitRevealSession(session) = &mut w.bootstrap else {
                return Ok(false);
            };
            let wrong_token = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
                form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::SignedIntent,
                    declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
                },
                material: SingleUseMaterial::Public(vec![0x67_u8; PAIRING_RANDOMNESS_TOKEN_BYTES]),
            })
            .map_err(|err| format!("wrong-form reveal token failed: {err}"))?;
            session.commit_reveal_token = wrong_token;
            Ok(true)
        }
        UnacceptedDescriptorKind::PairwiseDkInRecipientBundle => {
            let PairingStageInput::ConfirmAndWrap(w) = &mut payload.input else {
                return Ok(false);
            };
            let pairwise_sk = super::contract_shared::materialize_strategy_sample(
                &arb_envelope_secret_key_product_for_form(
                    EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral,
                ),
                [0x46_u8; 32],
                &[],
            )?;
            if let Some(entry) = w.recipient_secrets_bundle.values_mut().next() {
                entry.secret_key = pairwise_sk;
                return Ok(true);
            }
            Ok(false)
        }
    }
}

pub(super) fn apply_outside_bound_mutation(
    plan_params: &PairingStagePlanParams,
    kind: OutsideBoundKind,
    payload: &mut PairingStagePayload,
) -> bool {
    match kind {
        OutsideBoundKind::IncludedAdmissionTier => {
            payload.metadata.observed_admission_settlement_tier =
                SettlementTierIdentifier::Included;
            true
        }
        OutsideBoundKind::SubFloorConfirmedTier => match plan_params.minimum_admission_tier() {
            VerifiedAdmissionSettlementTier::Soft => false,
            VerifiedAdmissionSettlementTier::Hard => {
                payload.metadata.observed_admission_settlement_tier =
                    SettlementTierIdentifier::Soft;
                true
            }
            VerifiedAdmissionSettlementTier::Settled => {
                payload.metadata.observed_admission_settlement_tier =
                    SettlementTierIdentifier::Hard;
                true
            }
        },
        OutsideBoundKind::ReplayedSessionNonce => {
            payload.metadata.minimum_unspent_session_nonce =
                MIN_PAIRING_SESSION_NONCE.saturating_add(1);
            true
        }
        OutsideBoundKind::NonIntentCounterReplayMode => {
            payload.metadata.replay_keying_mode = ReplayKeyingModeIdentifier::VoucherIdentifier;
            true
        }
        OutsideBoundKind::Blake3KeyedSessionKdf => {
            payload.metadata.requested_session_kdf = SuiteKdfIdentifier::Blake3Keyed;
            true
        }
        OutsideBoundKind::EmptyRecipientSecretsBundle => {
            if let PairingStageInput::ConfirmAndWrap(w) = &mut payload.input {
                w.recipient_secrets_bundle = BTreeMap::new();
                true
            } else {
                false
            }
        }
        OutsideBoundKind::IncompatibleCredentialForm => {
            if let PairingStageInput::ConfirmAndWrap(w) = &mut payload.input {
                for (slot_key, entry) in &mut w.recipient_secrets_bundle {
                    entry.credential_form =
                        incompatible_credential_form_for_secret(slot_key.secret_form());
                }
                true
            } else {
                false
            }
        }
        OutsideBoundKind::SelfPairedDeviceCommitments => match &mut payload.input {
            PairingStageInput::ChallengeEncapsulate(c) => {
                c.root_device_commitment = c.reader_device_commitment.clone();
                true
            }
            PairingStageInput::ConfirmAndWrap(w) => {
                w.root_device_commitment = w.reader_device_commitment.clone();
                true
            }
            PairingStageInput::VerifyAndUnwrap(u) => {
                u.root_device_commitment = u.reader_device_commitment.clone();
                true
            }
            PairingStageInput::BootstrapPrepare(_) => false,
        },
        OutsideBoundKind::MismatchedCmtROrSasDigest => match &mut payload.input {
            PairingStageInput::ChallengeEncapsulate(c) => {
                c.reader_pre_commitment[0] ^= 0xFF;
                true
            }
            PairingStageInput::ConfirmAndWrap(w) => match &mut w.bootstrap {
                RootWrapBootstrapInput::Qr512Direct(qr) => {
                    qr.scanned_qr_commitment[0] ^= 0xFF;
                    true
                }
                RootWrapBootstrapInput::CommitRevealSession(session) => {
                    session.reader_pre_commitment[0] ^= 0xFF;
                    true
                }
            },
            PairingStageInput::VerifyAndUnwrap(u) => {
                u.expected_sas_transcript_digest[0] ^= 0xFF;
                true
            }
            PairingStageInput::BootstrapPrepare(_) => false,
        },
    }
}

pub(super) fn make_fallback_pairwise_envelope(
    kem_suite: PairingKemSuite,
    root_commitment_bytes: [u8; PAIRING_COMMITMENT_BYTES],
    reader_commitment_bytes: [u8; PAIRING_COMMITMENT_BYTES],
    transcript_digest: [u8; PAIRING_COMMITMENT_BYTES],
    entropy_seed: &[u8; 32],
) -> Result<protocol_products::envelope_and_pop_forms::EnvelopeProduct, String> {
    use protocol_products::envelope_and_pop_forms::{
        AES_256_GCM_NONCE_BYTES, EnvelopeProduct, EnvelopeProductConstructorParams, EnvelopeView,
        FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES, MIN_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES,
        MlKem1024P384PairwiseEnvelopeView, MlKem1024PairwiseEnvelopeView,
        SEC1_UNCOMPRESSED_POINT_TAG,
    };
    use protocol_products::key_commitment::ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES;
    let root_pq = make_initial_pq_anchor(root_commitment_bytes)?;
    let reader_pq = make_initial_pq_anchor(reader_commitment_bytes)?;
    let ct_fill = non_zero_array_from_seed::<1>(entropy_seed, 0x91)[0];
    let nonce = non_zero_array_from_seed::<AES_256_GCM_NONCE_BYTES>(entropy_seed, 0x92);
    let body_fill = non_zero_array_from_seed::<1>(entropy_seed, 0x93)[0];
    let view = match kem_suite {
        PairingKemSuite::PureMlKem1024 => {
            EnvelopeView::MlKem1024PairwiseSecretSync(MlKem1024PairwiseEnvelopeView {
                root_pq_key_commitment: root_pq,
                reader_pq_key_commitment: reader_pq,
                transcript_digest,
                mlkem_ciphertext_ct: vec![ct_fill; FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES],
                aes_gcm_nonce: nonce,
                wrapped_envelope_secrets_ciphertext: vec![
                    body_fill;
                    MIN_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES
                ],
            })
        }
        PairingKemSuite::HybridMlKem1024P384 => {
            let mut p384 = non_zero_array_from_seed::<ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES>(
                entropy_seed,
                0x94,
            );
            p384[0] = SEC1_UNCOMPRESSED_POINT_TAG;
            EnvelopeView::MlKem1024P384PairwiseSecretSync(MlKem1024P384PairwiseEnvelopeView {
                root_pq_key_commitment: root_pq,
                reader_pq_key_commitment: reader_pq,
                transcript_digest,
                mlkem_ciphertext_ct: vec![ct_fill; FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES],
                p384_ephemeral_public_key_sec1: p384.to_vec(),
                aes_gcm_nonce: nonce,
                wrapped_envelope_secrets_ciphertext: vec![
                    body_fill;
                    MIN_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES
                ],
            })
        }
    };
    EnvelopeProduct::try_new(EnvelopeProductConstructorParams {
        form_descriptor: kem_suite.pairwise_sync_envelope_form(),
        view,
    })
    .map_err(|err| format!("fallback pairwise EnvelopeProduct construction failed: {err}"))
}

pub(super) fn expected_recovery_for_payload(
    payload: PairingStagePayload,
) -> (
    crate::error::PairingRecoverableInputsKind,
    PairingRecoverableSingleUseInputs,
) {
    let kind = payload.input.recoverable_inputs_kind();
    let recovered = payload.input.into_recoverable_single_use_inputs();
    (kind, recovered)
}
