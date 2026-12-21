//! Fold-time acceptance and emitted output product receipt-decoder, `dk_pair` `OutputEmission`, and `CustodyProtected` round-trip verification helpers for [`super::contract_producer`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::single_use_wrapper::{
    ReceiptInspectionParams, SingleUseCommitMode, SingleUseCommitParams,
};
use protocol_products::compatibility_suite::SuiteKdfIdentifier;
use protocol_products::deployment_identity::{
    ParameterSetDigestFormDescriptor, ParameterSetDigestReceiptParams, PrincipalIdReceiptParams,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductReceiptParams, EnvelopePublicKeyProductReceiptParams,
    EnvelopeSecretKeyProductReceiptParams,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentReceiptParams,
    ReplayKeyingModeIdentifier, SignatureSchemeId,
};
use subtle::ConstantTimeEq;

use crate::acceptance::{
    PairingStageAcceptanceDeps, PairingStageAcceptanceParams, PairingStageAcceptancePayload,
    admit_pairing_stage_composition,
};
use crate::declaration::{
    PairingInnerCollaborator, PairingSessionFormDescriptor, PairingStageDeclarationError,
    PairingStagePlanParams, RecipientDeliverySecretForm, SyncedEnvelopeSecretSlotKey,
};
use crate::port::{
    PairingBootstrapCommitmentArtifact, PairingOutputKind, PairingStageOutput,
    SyncedRecipientSecretEntry,
};

use super::interface_contract::{
    PairingProducerContractCheck, PairingProducerRegressionCase, PairingStageProducerContractError,
    PairingStageProducerContractParams,
};

pub(super) const fn check_for_session_form(
    session_form: PairingSessionFormDescriptor,
) -> PairingProducerContractCheck {
    match session_form {
        PairingSessionFormDescriptor::ReaderBootstrapPrepare => {
            PairingProducerContractCheck::PreparedBootstrapConformance
        }
        PairingSessionFormDescriptor::RootChallengeEncapsulate => {
            PairingProducerContractCheck::IssuedChallengeConformance
        }
        PairingSessionFormDescriptor::RootConfirmAndWrapSecrets => {
            PairingProducerContractCheck::WrappedSecretsEnvelopeConformance
        }
        PairingSessionFormDescriptor::ReaderVerifyAndUnwrapSecrets => {
            PairingProducerContractCheck::SyncedReaderSecretsRoundTrip
        }
    }
}

pub(super) const fn expected_output_kind_for_session(
    session_form: PairingSessionFormDescriptor,
) -> PairingOutputKind {
    match session_form {
        PairingSessionFormDescriptor::ReaderBootstrapPrepare => {
            PairingOutputKind::PreparedBootstrap
        }
        PairingSessionFormDescriptor::RootChallengeEncapsulate => {
            PairingOutputKind::IssuedChallenge
        }
        PairingSessionFormDescriptor::RootConfirmAndWrapSecrets => {
            PairingOutputKind::WrappedSecrets
        }
        PairingSessionFormDescriptor::ReaderVerifyAndUnwrapSecrets => {
            PairingOutputKind::SyncedSecrets
        }
    }
}

pub(super) fn verify_fold_acceptance(
    params: &PairingStageProducerContractParams,
    regression: &PairingProducerRegressionCase,
) -> Result<(), Box<PairingStageProducerContractError>> {
    let plan = &regression.plan_params;
    let acceptance_params = PairingStageAcceptanceParams {
        declaration: params.declaration.clone(),
        plan_params: plan.clone(),
        release_compatibility_form: params.release_compatibility_form,
        wired_collaborators: BTreeSet::from(PairingInnerCollaborator::ALL),
        device_signer_scheme: SignatureSchemeId::MlDsa87,
        replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
        session_kdf: SuiteKdfIdentifier::Kmac256,
        required_credential_forms: BTreeSet::new(),
    };
    let acceptance_payload = PairingStageAcceptancePayload {
        execution_scope: IdempotencyScopeKind::StageExecution,
        single_use_commit_mode: SingleUseCommitMode::OutputEmission,
        admission_settlement_tier: regression.observed_admission_tier.into_settlement_tier(),
        input_forms: plan.expected_input_forms(),
    };
    match admit_pairing_stage_composition(
        &PairingStageAcceptanceDeps,
        acceptance_params,
        acceptance_payload,
    ) {
        Ok(computed) => {
            if computed != plan.computed_output_forms() {
                return Err(Box::new(
                    PairingStageProducerContractError::OutputProductConformanceFailed {
                        check: PairingProducerContractCheck::FoldComputedOutputForms,
                        minimized_regression: Box::new(regression.clone()),
                        detail: "admit_pairing_stage_composition output forms disagreed with plan_params.computed_output_forms()".to_owned(),
                    },
                ));
            }
            Ok(())
        }
        Err(refusal) => Err(Box::new(
            PairingStageProducerContractError::AcceptanceRejectedAdmittedPlan {
                check: PairingProducerContractCheck::FoldComputedOutputForms,
                minimized_regression: Box::new(regression.clone()),
                refusal: Box::new(refusal),
            },
        )),
    }
}

pub(super) fn verify_output_conformance(
    plan_params: &PairingStagePlanParams,
    regression: &PairingProducerRegressionCase,
    expected_wrapped_bundle: Option<
        BTreeMap<SyncedEnvelopeSecretSlotKey, SyncedRecipientSecretEntry>,
    >,
    output: PairingStageOutput,
) -> Result<(), Box<PairingStageProducerContractError>> {
    let check = check_for_session_form(plan_params.session_form());
    let expected_kind = expected_output_kind_for_session(plan_params.session_form());
    let actual_kind = output.kind();
    if actual_kind != expected_kind {
        return Err(Box::new(
            PairingStageProducerContractError::UnexpectedOutputSessionKind {
                check,
                minimized_regression: Box::new(regression.clone()),
                expected_kind,
                actual_kind,
            },
        ));
    }

    match output {
        PairingStageOutput::PreparedBootstrap(bootstrap) => {
            let parts = bootstrap.into_parts();
            parts
                .reader_ephemeral_public_key
                .decode_receipt(EnvelopePublicKeyProductReceiptParams {
                    accepted_form: plan_params.kem_suite().ephemeral_public_key_form(),
                })
                .map_err(|err| {
                    PairingStageProducerContractError::OutputProductConformanceFailed {
                        check,
                        minimized_regression: Box::new(regression.clone()),
                        detail: format!("reader_ephemeral_public_key decode_receipt failed: {err}"),
                    }
                })?;

            let expected_dk_form = plan_params.kem_suite().ephemeral_secret_key_form();
            let actual_dk_form = parts
                .ephemeral_decapsulation_key
                .secret_key_form_descriptor();
            if actual_dk_form != expected_dk_form {
                return Err(Box::new(
                    PairingStageProducerContractError::SingleUseDecapsulationKeyViolation {
                        check,
                        minimized_regression: Box::new(regression.clone()),
                        reason:
                            PairingStageDeclarationError::EphemeralDecapsulationKeyFormMismatch {
                                expected_form: expected_dk_form,
                                actual_form: actual_dk_form,
                            },
                    },
                ));
            }
            let consumed = parts
                .ephemeral_decapsulation_key
                .consume_for_unwrap(SingleUseCommitParams {
                    mode: SingleUseCommitMode::OutputEmission,
                })
                .map_err(|commit_err| {
                    PairingStageProducerContractError::SingleUseDecapsulationKeyViolation {
                        check,
                        minimized_regression: Box::new(regression.clone()),
                        reason: commit_err.reason().clone(),
                    }
                })?;
            consumed
                .secret_key
                .decode_receipt(EnvelopeSecretKeyProductReceiptParams {
                    accepted_form: expected_dk_form,
                })
                .map_err(|err| {
                    PairingStageProducerContractError::OutputProductConformanceFailed {
                        check,
                        minimized_regression: Box::new(regression.clone()),
                        detail: format!("ephemeral dk_pair decode_receipt failed: {err}"),
                    }
                })?;
            if consumed.secret_key.expose_for_custody().is_ok() {
                return Err(Box::new(
                    PairingStageProducerContractError::OutputProductConformanceFailed {
                        check,
                        minimized_regression: Box::new(regression.clone()),
                        detail:
                            "MemoryOnly pairwise dk_pair erroneously admitted expose_for_custody"
                                .to_owned(),
                    },
                ));
            }
            if let PairingBootstrapCommitmentArtifact::PreEncapsulationCommitReveal(cr) =
                parts.bootstrap_artifact
            {
                let token = cr.commit_reveal_token_r_r();
                token
                    .inspect_for_receipt(ReceiptInspectionParams {
                        accepted_form: token.form_descriptor(),
                    })
                    .map_err(|err| {
                        PairingStageProducerContractError::OutputProductConformanceFailed {
                            check,
                            minimized_regression: Box::new(regression.clone()),
                            detail: format!(
                                "commit_reveal_token inspect_for_receipt failed: {err}"
                            ),
                        }
                    })?;
            }
        }
        PairingStageOutput::IssuedChallenge(challenge) => {
            let parts = challenge.into_parts();
            parts
                .root_device_commitment
                .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                    accepted_form:
                        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                })
                .map_err(|err| {
                    PairingStageProducerContractError::OutputProductConformanceFailed {
                        check,
                        minimized_regression: Box::new(regression.clone()),
                        detail: format!("root_device_commitment decode_receipt failed: {err}"),
                    }
                })?;
            let session_key_form = parts.pre_established_session_key.form_descriptor();
            parts
                .pre_established_session_key
                .inspect_for_receipt(ReceiptInspectionParams {
                    accepted_form: session_key_form,
                })
                .map_err(|err| {
                    PairingStageProducerContractError::OutputProductConformanceFailed {
                        check,
                        minimized_regression: Box::new(regression.clone()),
                        detail: format!(
                            "pre_established_session_key inspect_for_receipt failed: {err}"
                        ),
                    }
                })?;
        }
        PairingStageOutput::WrappedSecrets(wrapped) => {
            wrapped
                .root_device_commitment()
                .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                    accepted_form:
                        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                })
                .map_err(|err| {
                    PairingStageProducerContractError::OutputProductConformanceFailed {
                        check,
                        minimized_regression: Box::new(regression.clone()),
                        detail: format!("wrapped root_device_commitment decode failed: {err}"),
                    }
                })?;
            wrapped
                .pairwise_sync_envelope()
                .decode_receipt(EnvelopeProductReceiptParams {
                    accepted_form: plan_params.kem_suite().pairwise_sync_envelope_form(),
                })
                .map_err(|err| {
                    PairingStageProducerContractError::OutputProductConformanceFailed {
                        check,
                        minimized_regression: Box::new(regression.clone()),
                        detail: format!("pairwise_sync_envelope decode_receipt failed: {err}"),
                    }
                })?;
            if let Some(expected_bundle) = expected_wrapped_bundle {
                let expected_slots: BTreeSet<SyncedEnvelopeSecretSlotKey> =
                    expected_bundle.keys().copied().collect();
                let actual_slots = wrapped.synced_slot_keys().clone();
                if actual_slots != expected_slots {
                    return Err(Box::new(
                        PairingStageProducerContractError::SyncedBundleConfinementOrRoundTripMismatch {
                            check,
                            minimized_regression: Box::new(regression.clone()),
                            expected_slots,
                            actual_slots,
                        },
                    ));
                }
            }
        }
        PairingStageOutput::SyncedSecrets(synced) => {
            synced
                .principal_id()
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: plan_params.chain_forms().principal_form(),
                })
                .map_err(|err| {
                    PairingStageProducerContractError::OutputProductConformanceFailed {
                        check,
                        minimized_regression: Box::new(regression.clone()),
                        detail: format!("synced principal_id decode_receipt failed: {err}"),
                    }
                })?;
            let mut observed_forms = BTreeSet::new();
            for entry in synced.synced_recipient_secrets().values() {
                entry
                    .parameter_set_digest
                    .decode_receipt(ParameterSetDigestReceiptParams {
                        accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                    })
                    .map_err(|err| {
                        PairingStageProducerContractError::OutputProductConformanceFailed {
                            check,
                            minimized_regression: Box::new(regression.clone()),
                            detail: format!("synced parameter_set_digest decode failed: {err}"),
                        }
                    })?;
                let narrowed_form = RecipientDeliverySecretForm::try_from_envelope_secret_key_form(
                    entry.secret_key.form_descriptor(),
                )
                .map_err(|err| {
                    PairingStageProducerContractError::OutputProductConformanceFailed {
                        check,
                        minimized_regression: Box::new(regression.clone()),
                        detail: format!(
                            "synced secret key violated CustodyProtected confinement: {err}"
                        ),
                    }
                })?;
                observed_forms.insert(narrowed_form);
                entry
                    .secret_key
                    .decode_receipt(EnvelopeSecretKeyProductReceiptParams {
                        accepted_form: entry.secret_key.form_descriptor(),
                    })
                    .map_err(|err| {
                        PairingStageProducerContractError::OutputProductConformanceFailed {
                            check,
                            minimized_regression: Box::new(regression.clone()),
                            detail: format!("synced secret_key decode_receipt failed: {err}"),
                        }
                    })?;
            }
            let actual_slots: BTreeSet<SyncedEnvelopeSecretSlotKey> =
                synced.synced_recipient_secrets().keys().copied().collect();
            if let Some(expected_bundle) = expected_wrapped_bundle {
                let expected_slots: BTreeSet<SyncedEnvelopeSecretSlotKey> =
                    expected_bundle.keys().copied().collect();
                let maps_equal = actual_slots == expected_slots
                    && expected_bundle.iter().all(|(k, expected_entry)| {
                        synced
                            .synced_recipient_secrets()
                            .get(k)
                            .is_some_and(|actual| bool::from(actual.ct_eq(expected_entry)))
                    });
                if !maps_equal {
                    return Err(Box::new(
                        PairingStageProducerContractError::SyncedBundleConfinementOrRoundTripMismatch {
                            check,
                            minimized_regression: Box::new(regression.clone()),
                            expected_slots,
                            actual_slots,
                        },
                    ));
                }
            } else if observed_forms != *plan_params.synced_recipient_secret_forms() {
                return Err(Box::new(
                    PairingStageProducerContractError::SyncedBundleConfinementOrRoundTripMismatch {
                        check,
                        minimized_regression: Box::new(regression.clone()),
                        expected_slots: BTreeSet::new(),
                        actual_slots,
                    },
                ));
            }
        }
    }

    Ok(())
}
