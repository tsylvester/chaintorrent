//! `Q17g` pairwise reader `envelope_secrets` pairing dispatch for `Fresh` invocations in [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use envelope_port::call::{
    EnvelopeCallInput, EnvelopeCallInvocation, EnvelopeCallOutput, EnvelopeCallPayload,
    call_envelope,
};
use envelope_port::port::{EnvelopeWrapInput, EnvelopeWrapOutput, PairwiseWrapInput};
use identity_stage_port::declaration::{
    CoordinateQ17gPairingFreshInput, IdentityStageFreshInput, IdentityStageOperationKind,
    IdentityStagePlanParameters, IdentityStageUnconsumedInputs,
};
use identity_stage_port::error::IdentityStageError;
use pairing_stage_port::call::invoke_pairing_stage;
use pairing_stage_port::declaration::{
    PAIRING_COMMITMENT_BYTES, PairingKemSuite, PairingSasConfirmationFormDescriptor,
    PairingTranscriptContext, PairingTranscriptContextConstructorParams,
    VerifiedAdmissionSettlementTier,
};
use pairing_stage_port::port::{
    PairingExecutionMetadata, PairingStageInput, PairingStageOutput, PairingStagePayload,
    Qr512WrapBootstrapInput, RootWrapBootstrapInput, RootWrapSecretsInput,
};
use protocol_products::compatibility_suite::SuiteKdfIdentifier;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalId, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProduct, EnvelopeProductFormDescriptor,
};
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;

use crate::error::{
    IdentityLifecycleError, IdentityLifecycleProjectionParams, LifecycleStageRefusal,
};

use super::interface::AccountLifecycleStage;

pub(super) async fn dispatch_q17g_pairing(
    stage: &AccountLifecycleStage,
    plan_params: &IdentityStagePlanParameters,
    execution_key: ExecutionStageIdempotencyKey,
    stage_key: StageIdempotencyKey,
    pairwise_algebra: EnvelopeAlgebraIdentifier,
    req: CoordinateQ17gPairingFreshInput,
) -> Result<(PrincipalId, EnvelopeProduct), IdentityStageError> {
    let op = IdentityStageOperationKind::CoordinateQ17gPairing;
    let principal = req.principal().clone();
    let pairwise_public_key = req.pairwise_public_key().clone();
    let pairwise_pop = req.pairwise_pop().clone();
    let recipient_envelope_secret = req.recipient_envelope_secret().clone();

    let (pairwise_wrap_coins, presence_confirmation) =
        match IdentityStageFreshInput::CoordinateQ17gPairing(req)
            .into_unconsumed_single_use_inputs()
        {
            IdentityStageUnconsumedInputs::PairwisePairing {
                pairwise_wrap_coins,
                presence_confirmation,
            } => (*pairwise_wrap_coins, presence_confirmation),
            IdentityStageUnconsumedInputs::None
            | IdentityStageUnconsumedInputs::SignedIntent(_) => {
                return Err(IdentityLifecycleError::LifecycleStage(
                    LifecycleStageRefusal::MissingInFlightCheckpoint,
                )
                .into_identity_stage_error(IdentityLifecycleProjectionParams {
                    operation: op,
                    unconsumed_inputs: IdentityStageUnconsumedInputs::None,
                }));
            }
        };

    if let Some(pairing_params) = stage.runtime_config.pairing_stage_params.clone() {
        let transcript_context =
            match PairingTranscriptContext::try_new(PairingTranscriptContextConstructorParams {
                execution_key,
                chain_forms: plan_params.chain_forms(),
                observed_admission_tier: VerifiedAdmissionSettlementTier::Hard,
                admission_tx_digest: [0x22_u8; BYTES64_IDENTIFIER_BYTES],
                explicit_session_nonce: 1_u64,
            }) {
                Ok(ctx) => ctx,
                Err(_) => {
                    return Err(IdentityLifecycleError::LifecycleStage(
                        LifecycleStageRefusal::MissingInFlightCheckpoint,
                    )
                    .into_identity_stage_error(
                        IdentityLifecycleProjectionParams {
                            operation: op,
                            unconsumed_inputs: IdentityStageUnconsumedInputs::PairwisePairing {
                                pairwise_wrap_coins: Box::new(pairwise_wrap_coins),
                                presence_confirmation,
                            },
                        },
                    ));
                }
            };
        let kem_suite = match pairwise_algebra {
            EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise => {
                PairingKemSuite::HybridMlKem1024P384
            }
            EnvelopeAlgebraIdentifier::MlKem1024Pairwise
            | EnvelopeAlgebraIdentifier::ModuleLweCat5
            | EnvelopeAlgebraIdentifier::ElGamalBls12_381
            | EnvelopeAlgebraIdentifier::ElGamalBn254
            | EnvelopeAlgebraIdentifier::DualModuleLweBls12_381
            | EnvelopeAlgebraIdentifier::ModuleLweCat3 => PairingKemSuite::PureMlKem1024,
        };
        let hedge_salt = match SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: 64_usize,
            },
            secret_bytes: stage_key.stage_identity_digest().to_vec(),
        }) {
            Ok(salt) => salt,
            Err(_) => {
                return Err(IdentityLifecycleError::LifecycleStage(
                    LifecycleStageRefusal::MissingInFlightCheckpoint,
                )
                .into_identity_stage_error(IdentityLifecycleProjectionParams {
                    operation: op,
                    unconsumed_inputs: IdentityStageUnconsumedInputs::PairwisePairing {
                        pairwise_wrap_coins: Box::new(pairwise_wrap_coins),
                        presence_confirmation,
                    },
                }));
            }
        };
        let pairing_payload = PairingStagePayload {
            metadata: PairingExecutionMetadata {
                execution_key,
                observed_admission_settlement_tier: SettlementTierIdentifier::Hard,
                replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
                minimum_unspent_session_nonce: 1_u64,
                requested_session_kdf: SuiteKdfIdentifier::Kmac256,
            },
            transcript_context,
            input: PairingStageInput::ConfirmAndWrap(RootWrapSecretsInput {
                kem_suite,
                sas_confirmation_form: PairingSasConfirmationFormDescriptor::QrOutOfBandPresence,
                principal_id: principal.clone(),
                identity_pq_anchor: stage
                    .runtime_config
                    .resume_defaults
                    .pq_key_commitment
                    .clone(),
                reader_device_commitment: stage
                    .runtime_config
                    .resume_defaults
                    .handshake_key_commitment
                    .clone(),
                root_device_commitment: stage
                    .runtime_config
                    .resume_defaults
                    .handshake_key_commitment
                    .clone(),
                reader_ephemeral_public_key: pairwise_public_key,
                device_binding_pop: pairwise_pop,
                local_presence_nonce: presence_confirmation,
                recipient_secrets_bundle: BTreeMap::new(),
                bootstrap: RootWrapBootstrapInput::Qr512Direct(Qr512WrapBootstrapInput {
                    scanned_qr_commitment: [0x44_u8; PAIRING_COMMITMENT_BYTES],
                    root_static_hedge_salt: hedge_salt,
                    hedged_wrap_coins: pairwise_wrap_coins,
                }),
            }),
        };
        return match invoke_pairing_stage(
            &stage.deps.pairing_stage,
            pairing_params,
            pairing_payload,
        )
        .await
        {
            Ok(PairingStageOutput::WrappedSecrets(wrapped)) => {
                Ok((principal, wrapped.pairwise_sync_envelope().clone()))
            }
            Ok(
                PairingStageOutput::PreparedBootstrap(_)
                | PairingStageOutput::IssuedChallenge(_)
                | PairingStageOutput::SyncedSecrets(_),
            ) => Err(IdentityLifecycleError::LifecycleStage(
                LifecycleStageRefusal::MissingInFlightCheckpoint,
            )
            .into_identity_stage_error(IdentityLifecycleProjectionParams {
                operation: op,
                unconsumed_inputs: IdentityStageUnconsumedInputs::None,
            })),
            Err(pairing_err) => Err(IdentityLifecycleError::PairingStage(Box::new(pairing_err))
                .into_identity_stage_error(IdentityLifecycleProjectionParams {
                    operation: op,
                    unconsumed_inputs: IdentityStageUnconsumedInputs::None,
                })),
        };
    }

    if let Some(envelope_params) = stage.runtime_config.envelope_params {
        let secret_bytes = match recipient_envelope_secret.expose_for_custody() {
            Ok(bytes) => bytes.to_vec(),
            Err(_) => {
                return Err(IdentityLifecycleError::LifecycleStage(
                    LifecycleStageRefusal::MissingInFlightCheckpoint,
                )
                .into_identity_stage_error(IdentityLifecycleProjectionParams {
                    operation: op,
                    unconsumed_inputs: IdentityStageUnconsumedInputs::PairwisePairing {
                        pairwise_wrap_coins: Box::new(pairwise_wrap_coins),
                        presence_confirmation,
                    },
                }));
            }
        };
        let pairwise_secrets_payload =
            match SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: SecretFormDescriptor::RecipientEnvelopeSecret {
                    declared_byte_length: secret_bytes.len(),
                },
                secret_bytes,
            }) {
                Ok(w) => w,
                Err(_) => {
                    return Err(IdentityLifecycleError::LifecycleStage(
                        LifecycleStageRefusal::MissingInFlightCheckpoint,
                    )
                    .into_identity_stage_error(
                        IdentityLifecycleProjectionParams {
                            operation: op,
                            unconsumed_inputs: IdentityStageUnconsumedInputs::PairwisePairing {
                                pairwise_wrap_coins: Box::new(pairwise_wrap_coins),
                                presence_confirmation,
                            },
                        },
                    ));
                }
            };
        let env_payload = EnvelopeCallPayload {
            idempotency_key: stage_key,
            invocation: EnvelopeCallInvocation::Fresh(Box::new(EnvelopeCallInput::Wrap(Box::new(
                EnvelopeWrapInput::PairwiseDevicePairing(PairwiseWrapInput {
                    recipient_public_key: pairwise_public_key,
                    root_pq_anchor: stage
                        .runtime_config
                        .resume_defaults
                        .pq_key_commitment
                        .clone(),
                    reader_pq_anchor: stage
                        .runtime_config
                        .resume_defaults
                        .pq_key_commitment
                        .clone(),
                    pairwise_secrets_payload,
                    wrap_coins: pairwise_wrap_coins,
                }),
            )))),
        };
        let wrapped = match call_envelope(&stage.deps.envelope, envelope_params, env_payload).await
        {
            Ok(EnvelopeCallOutput::Wrap(EnvelopeWrapOutput::PairwiseDevicePairing(out))) => {
                out.wrapped_envelope
            }
            Ok(
                EnvelopeCallOutput::GenerateKeys(_)
                | EnvelopeCallOutput::VerifyPop(_)
                | EnvelopeCallOutput::Unwrap(_)
                | EnvelopeCallOutput::Wrap(EnvelopeWrapOutput::RecipientDelivery(_)),
            ) => {
                return Err(IdentityLifecycleError::LifecycleStage(
                    LifecycleStageRefusal::MissingInFlightCheckpoint,
                )
                .into_identity_stage_error(IdentityLifecycleProjectionParams {
                    operation: op,
                    unconsumed_inputs: IdentityStageUnconsumedInputs::None,
                }));
            }
            Err(env_err) => {
                return Err(IdentityLifecycleError::Envelope(Box::new(env_err))
                    .into_identity_stage_error(IdentityLifecycleProjectionParams {
                        operation: op,
                        unconsumed_inputs: IdentityStageUnconsumedInputs::None,
                    }));
            }
        };
        let _commit_receipt = presence_confirmation
            .commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::OutputEmission,
            })
            .map_err(|_| {
                IdentityLifecycleError::LifecycleStage(
                    LifecycleStageRefusal::MissingInFlightCheckpoint,
                )
                .into_identity_stage_error(IdentityLifecycleProjectionParams {
                    operation: op,
                    unconsumed_inputs: IdentityStageUnconsumedInputs::None,
                })
            })?;
        return Ok((principal, wrapped));
    }

    let target_form = match pairwise_algebra {
        EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise => {
            EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync
        }
        EnvelopeAlgebraIdentifier::MlKem1024Pairwise
        | EnvelopeAlgebraIdentifier::ModuleLweCat5
        | EnvelopeAlgebraIdentifier::ElGamalBls12_381
        | EnvelopeAlgebraIdentifier::ElGamalBn254
        | EnvelopeAlgebraIdentifier::DualModuleLweBls12_381
        | EnvelopeAlgebraIdentifier::ModuleLweCat3 => {
            EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync
        }
    };
    if stage
        .runtime_config
        .resume_defaults
        .pairwise_envelope
        .form_descriptor()
        != target_form
    {
        return Err(IdentityLifecycleError::LifecycleStage(
            LifecycleStageRefusal::MissingInFlightCheckpoint,
        )
        .into_identity_stage_error(IdentityLifecycleProjectionParams {
            operation: op,
            unconsumed_inputs: IdentityStageUnconsumedInputs::PairwisePairing {
                pairwise_wrap_coins: Box::new(pairwise_wrap_coins),
                presence_confirmation,
            },
        }));
    }
    let _commit_receipt = presence_confirmation
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        })
        .map_err(|_| {
            IdentityLifecycleError::LifecycleStage(LifecycleStageRefusal::MissingInFlightCheckpoint)
                .into_identity_stage_error(IdentityLifecycleProjectionParams {
                    operation: op,
                    unconsumed_inputs: IdentityStageUnconsumedInputs::None,
                })
        })?;
    drop(pairwise_wrap_coins);
    Ok((
        principal,
        stage
            .runtime_config
            .resume_defaults
            .pairwise_envelope
            .clone(),
    ))
}
