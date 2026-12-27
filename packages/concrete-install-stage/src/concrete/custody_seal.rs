//! At-rest cipher sealing, input-fingerprint derivation, and shared custody/store helpers for [`super::custody_and_store`].

use at_rest_cipher_port::call::{AtRestCipherCallParams, call_at_rest_cipher};
use at_rest_cipher_port::declaration::{
    AtRestAssociatedDataContext, AtRestContextConstructorParams, AtRestContextFormDescriptor,
    AtRestContextView, AtRestCustodySubject, AtRestRecoverableInput, InFlightLeaseContextView,
};
use at_rest_cipher_port::error::AtRestCipherDisposition;
use at_rest_cipher_port::port::{
    AtRestCipherInput, AtRestCipherInvocationEnvelope, AtRestCipherPayload, AtRestSealInput,
};
use boundary_wrappers::idempotency_primitives::{
    CompositeInputFingerprintParams, FencingToken, InputFingerprint, ObservedSettlementOutcome,
    ObservedSettlementOutcomeConstructorParams, SettlementOutcomeRecordVersion,
    StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::{KEYED_DIGEST_BYTE_LENGTH, KeyedDigest};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordForm, InputFingerprintRecord, InputFingerprintSlot,
    InputFingerprintSlotConstructorParams, InputFingerprintSlotForm, MultiUseOutputCustodyMode,
    ObservedSettlementOutcomeRecord, OutcomeOutputSlotDeclaration, SingleOutputOutcomeFormParams,
    SingleSlotInputFingerprintParams, ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
};
use install_stage_port::declaration::{
    InstallCheckpointKind, InstallOperationKind, InstallStageInputSlot,
};
use install_stage_port::error::{
    InstallStageError, InstallStageReplayedFailureParams, UnconsumedInstallStageInputEntry,
    UnconsumedInstallStageInputs,
};
use protocol_products::deployment_identity::{
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
    PrincipalIdFormDescriptor, PrincipalIdView,
};

use crate::error::{
    InstallCoordinatorError, InstallCoordinatorInnerError, InstallCoordinatorInnerErrorParams,
    InstallCoordinatorRefusal, InstallCoordinatorRefusalErrorParams,
};

use super::interface::{InstallCoordinatorDeps, InstallCoordinatorRuntimeConfig};

pub(super) fn expected_public_outcome_record_form(
    record_version: SettlementOutcomeRecordVersion,
) -> IdempotencyOutcomeRecordForm {
    let slot_decl = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: 0,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    });
    IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
        minimum_record_version: record_version,
        output_slot: slot_decl,
    })
}

pub(super) fn checkpoint_violation(
    operation: InstallOperationKind,
    expected_checkpoint: InstallCheckpointKind,
) -> InstallCoordinatorError {
    InstallCoordinatorError::from_refusal(InstallCoordinatorRefusalErrorParams {
        refusal: InstallCoordinatorRefusal::CheckpointSequenceViolation {
            expected_checkpoint,
            observed_checkpoint: None,
        },
        disposition_override: None,
        operation: Some(operation),
        checkpoint: Some(expected_checkpoint),
    })
}

pub(super) fn single_onboarding_unconsumed(
    wrapper: SingleUseWrapper,
) -> UnconsumedInstallStageInputs {
    UnconsumedInstallStageInputs::single(UnconsumedInstallStageInputEntry {
        slot: InstallStageInputSlot::OnboardingSecret,
        input: wrapper,
    })
}

pub(super) fn observed_record_to_stage_error(
    obs: &ObservedSettlementOutcomeRecord,
    operation: InstallOperationKind,
) -> InstallStageError {
    let outcome_res =
        ObservedSettlementOutcome::try_new(ObservedSettlementOutcomeConstructorParams {
            record_version: obs.record_version(),
            fencing_token: obs.fencing_token(),
            settled_at_unix_millis: obs.settled_at_unix_millis(),
            observation: obs.observed_settlement().clone(),
        });
    match outcome_res {
        Ok(outcome) => InstallStageError::replayed_failure(InstallStageReplayedFailureParams {
            outcome,
            operation: Some(operation),
            checkpoint: None,
        }),
        Err(_) => checkpoint_violation(operation, InstallCheckpointKind::PlatformDetected)
            .into_install_stage_error(UnconsumedInstallStageInputs::empty()),
    }
}

pub(super) fn derive_stage_input_fingerprint(
    operation: InstallOperationKind,
    stage_key: StageIdempotencyKey,
) -> Result<(InputFingerprintRecord, InputFingerprintSlotForm), InstallCoordinatorError> {
    let mut public_bytes = Vec::with_capacity(96);
    public_bytes.extend_from_slice(operation.name().as_bytes());
    public_bytes.extend_from_slice(stage_key.stage_identity_digest());
    let composite = InputFingerprint::from_components(CompositeInputFingerprintParams {
        digest_key: stage_key.correlation_id(),
        customization: b"chaintorrent.install-stage.input.v1",
        public_input_bytes: &public_bytes,
        secret_digests: &[],
    })
    .map_err(|_| checkpoint_violation(operation, InstallCheckpointKind::PlatformDetected))?;
    let mut digest_bytes = [0_u8; KEYED_DIGEST_BYTE_LENGTH];
    digest_bytes.copy_from_slice(stage_key.stage_identity_digest());
    let slot_digest = KeyedDigest {
        bytes: digest_bytes,
    };
    let slot_form = InputFingerprintSlotForm::PublicProductEncoding {
        declared_max_encoded_bytes: public_bytes.len().max(1),
    };
    let slot = InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
        slot_index: 0,
        slot_form,
        slot_digest,
    })
    .map_err(|_| checkpoint_violation(operation, InstallCheckpointKind::PlatformDetected))?;
    Ok((
        InputFingerprintRecord::from_single_slot(SingleSlotInputFingerprintParams {
            composite_fingerprint: composite,
            slot,
        }),
        slot_form,
    ))
}

fn recover_single_use_from_cipher(
    recoverable: Option<AtRestRecoverableInput>,
) -> UnconsumedInstallStageInputs {
    let Some(input) = recoverable else {
        return UnconsumedInstallStageInputs::empty();
    };
    match input.into_parts().subject {
        Some(AtRestCustodySubject::SingleUseBuffer(wrapper)) => {
            single_onboarding_unconsumed(wrapper)
        }
        Some(
            AtRestCustodySubject::SecretBuffer(_)
            | AtRestCustodySubject::EnvelopeSecretKey(_)
            | AtRestCustodySubject::IssuanceSecret(_)
            | AtRestCustodySubject::AllocatedDeploymentId(_)
            | AtRestCustodySubject::SignedIntent(_)
            | AtRestCustodySubject::ClaimVoucher(_)
            | AtRestCustodySubject::DecryptedCredential(_)
            | AtRestCustodySubject::SingleUseDecryptedCredential(_)
            | AtRestCustodySubject::ReissueWitness(_)
            | AtRestCustodySubject::EncapsulatedKey(_)
            | AtRestCustodySubject::SingleUseEncapsulatedKey(_)
            | AtRestCustodySubject::PieceGroupKey(_)
            | AtRestCustodySubject::SingleUsePieceGroupKey(_)
            | AtRestCustodySubject::WrapCoins(_),
        )
        | None => UnconsumedInstallStageInputs::empty(),
    }
}

pub(super) async fn seal_onboarding_secret_at_rest(
    deps: &InstallCoordinatorDeps,
    runtime_config: &InstallCoordinatorRuntimeConfig,
    cipher_params: AtRestCipherCallParams,
    operation: InstallOperationKind,
    stage_key: StageIdempotencyKey,
    input_fingerprint: InputFingerprint,
    secret_material: SingleUseWrapper,
) -> Result<(), InstallStageError> {
    let Ok(principal) = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0x11_u8; EVM_PRINCIPAL_ID_BYTES],
        }),
    }) else {
        return Err(checkpoint_violation(
            operation,
            InstallCheckpointKind::IdentityAndCustodyInitialized,
        )
        .into_install_stage_error(single_onboarding_unconsumed(secret_material)));
    };
    let Ok(context) = AtRestAssociatedDataContext::try_new(AtRestContextConstructorParams {
        form_descriptor: AtRestContextFormDescriptor::InFlightLeaseEvm,
        view: AtRestContextView::InFlightLease(InFlightLeaseContextView {
            holder_principal: principal,
            idempotency_key: stage_key,
            fencing_token: FencingToken::initial(),
            input_fingerprint,
            custody_slot_index: 0,
        }),
    }) else {
        return Err(checkpoint_violation(
            operation,
            InstallCheckpointKind::IdentityAndCustodyInitialized,
        )
        .into_install_stage_error(single_onboarding_unconsumed(secret_material)));
    };
    let seal_payload = AtRestCipherPayload {
        idempotency_key: stage_key,
        call_started_at_unix_millis: runtime_config.call_started_at_unix_millis,
        envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Seal(AtRestSealInput {
            subject: AtRestCustodySubject::SingleUseBuffer(secret_material),
            context,
            pairwise_session_key: None,
        })),
    };
    match call_at_rest_cipher(&deps.at_rest_cipher, cipher_params, seal_payload).await {
        Ok(_) => Ok(()),
        Err(cipher_err) => {
            let disposition = cipher_err.disposition();
            let split = cipher_err.split_unconsumed_input();
            let unconsumed = match disposition {
                AtRestCipherDisposition::ValueRefusal
                | AtRestCipherDisposition::PreEffectFailure => {
                    recover_single_use_from_cipher(split.unconsumed_input)
                }
                AtRestCipherDisposition::SettledPostEffectFailure
                | AtRestCipherDisposition::AmbiguousInFlightFailure => {
                    UnconsumedInstallStageInputs::empty()
                }
            };
            Err(
                InstallCoordinatorError::from_inner_error(InstallCoordinatorInnerErrorParams {
                    inner: InstallCoordinatorInnerError::from(split.error),
                    disposition_override: None,
                    operation: Some(operation),
                    checkpoint: Some(InstallCheckpointKind::IdentityAndCustodyInitialized),
                })
                .into_install_stage_error(unconsumed),
            )
        }
    }
}
