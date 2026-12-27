//! Bounded inner family-port invocation helpers (`entropy-port`, `kdf-port`, `filesystem-port`, `credential-store-port`, `idempotency-store-port`, `at-rest-cipher-port`, `signature-port`, `chain-port`) and `E-UX-05` `XA-02` backup-export presence verification for [`super`].

use std::collections::BTreeMap;
use std::time::Duration;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use custody_port::declaration::{
    CustodyOperationKind, CustodyRecordKind, CustodyStagePlanParams, CustodyUserPresenceMode,
    DeviceRole,
};
use custody_port::error::{
    CustodyError, CustodyFailedCapability, CustodyRecoveryAction, CustodyUnconsumedInputs,
    CustodyUnconsumedInputsInfallibleParams, CustodyUnconsumedSlotSet, PreCustodyDisposition,
};
use entropy_port::call::{EntropyCallParams, call_entropy};
use entropy_port::declaration::{
    EncodeEntropyRequestParams, EntropyInput, EntropyPlanParams, EntropyRequestFormDescriptor,
    EntropyRequestProduct, EntropyRequestView,
};
use entropy_port::port::{EntropyInvocationEnvelope, EntropyPortPayload};
use filesystem_port::call::{CallFilesystemDeps, FilesystemMemberBinding};
use kdf_port::call::{KdfCallParams, call_kdf};
use kdf_port::declaration::{
    KDF_OUTPUT_256_BYTES, KDF_OUTPUT_512_BYTES, KdfCustomizationPolicy, KdfDomainProfile,
    KdfOperationMode, KdfOutputFormDescriptor, KdfOutputWidthDescriptor, KdfPlanParams,
    KdfPlanParamsConstructorParams,
};
use kdf_port::port::{
    BoundedPublicTranscriptContext, KdfContextInput, KdfInput, KdfInvocationEnvelope, KdfKeyInput,
    KdfOutput, KdfPayload,
};
use tracing::Instrument;
use zeroize::Zeroizing;

use crate::error::{
    KeyringBackupExportPresenceReason, KeyringCustodyCause, KeyringCustodyError,
    KeyringCustodyErrorOutcome, KeyringCustodyErrorParams, KeyringCustodyInnerPortFamily,
    KeyringDeadlineTarget,
};

use super::interface::{
    BackupExportPresenceParams, BackupExportPresencePayload, KeyringCustodyAdapter,
};
use super::telemetry::{
    ErrorTelemetryFields, emit_deadline_expired_event, emit_error_event, inner_port_span,
};

pub(super) fn empty_unconsumed() -> CustodyUnconsumedInputs {
    CustodyUnconsumedInputs::new(CustodyUnconsumedInputsInfallibleParams {
        slots: CustodyUnconsumedSlotSet::Empty,
    })
}

pub(super) fn wrap_keyring_error(
    operation_kind: CustodyOperationKind,
    failed_capability: CustodyFailedCapability,
    recovery_action: CustodyRecoveryAction,
    stage_idempotency_key: Option<StageIdempotencyKey>,
    cause: KeyringCustodyCause,
    outcome: KeyringCustodyErrorOutcome,
) -> CustodyError {
    let err = KeyringCustodyError::new(KeyringCustodyErrorParams {
        operation_kind: Some(operation_kind),
        failed_capability,
        recovery_action,
        stage_idempotency_key,
        cause,
        outcome,
    });
    emit_error_event(ErrorTelemetryFields {
        operation_kind,
        disposition: err.disposition(),
        failed_capability: err.failed_capability(),
        recovery_action: err.recovery_action(),
        failure_category: Some(err.category()),
        refusal_kind: None,
        reason: err.category().name(),
    });
    err.into_custody_error()
}

pub(super) async fn draw_entropy_bytes(
    adapter: &KeyringCustodyAdapter,
    op: CustodyOperationKind,
    key: StageIdempotencyKey,
    width: usize,
) -> Result<Zeroizing<Vec<u8>>, CustodyError> {
    let request = EntropyRequestProduct::encode(EncodeEntropyRequestParams {
        form_descriptor: EntropyRequestFormDescriptor::FreshDraw {
            draw_byte_length: width,
        },
        view: EntropyRequestView {
            draw_byte_length: width,
        },
    })
    .map_err(|source| {
        wrap_keyring_error(
            op,
            CustodyFailedCapability::WrappingKeyAndUserPresence,
            CustodyRecoveryAction::UnlockKeystoreOrConfirmPresence,
            Some(key),
            KeyringCustodyCause::Entropy(Box::new(
                entropy_port::error::EntropyError::from_member_source(
                    entropy_port::error::EntropyMemberSourceParams {
                        disposition: entropy_port::error::EntropyDisposition::PreEffectFailure,
                        source,
                    },
                ),
            )),
            KeyringCustodyErrorOutcome::Recoverable {
                disposition: PreCustodyDisposition::PreEffectFailure,
                unconsumed_inputs: empty_unconsumed(),
            },
        )
    })?;
    let call_params = EntropyCallParams {
        identifier: adapter.selectors.entropy,
        plan_params: EntropyPlanParams {
            draw_byte_length: width,
        },
    };
    let call_payload = EntropyPortPayload {
        idempotency_key: key,
        envelope: EntropyInvocationEnvelope::Fresh(EntropyInput { request }),
    };
    let span = inner_port_span(KeyringCustodyInnerPortFamily::Entropy, op);
    let output = call_entropy(&adapter.deps.entropy, call_params, call_payload)
        .instrument(span)
        .await
        .map_err(|err| {
            wrap_keyring_error(
                op,
                CustodyFailedCapability::WrappingKeyAndUserPresence,
                CustodyRecoveryAction::UnlockKeystoreOrConfirmPresence,
                Some(key),
                KeyringCustodyCause::Entropy(Box::new(err)),
                KeyringCustodyErrorOutcome::Recoverable {
                    disposition: PreCustodyDisposition::PreEffectFailure,
                    unconsumed_inputs: empty_unconsumed(),
                },
            )
        })?;
    let expected_form = output.random_bytes.form_descriptor();
    let view = output
        .random_bytes
        .decode_receipt(expected_form)
        .map_err(|source| {
            wrap_keyring_error(
                op,
                CustodyFailedCapability::WrappingKeyAndUserPresence,
                CustodyRecoveryAction::UnlockKeystoreOrConfirmPresence,
                Some(key),
                KeyringCustodyCause::Entropy(Box::new(
                    entropy_port::error::EntropyError::from_member_source(
                        entropy_port::error::EntropyMemberSourceParams {
                            disposition: entropy_port::error::EntropyDisposition::PreEffectFailure,
                            source,
                        },
                    ),
                )),
                KeyringCustodyErrorOutcome::Recoverable {
                    disposition: PreCustodyDisposition::PreEffectFailure,
                    unconsumed_inputs: empty_unconsumed(),
                },
            )
        })?;
    Ok(Zeroizing::new(
        view.random_bytes.expose_secret_bytes().to_vec(),
    ))
}

pub(super) fn derive_kdf_bytes(
    adapter: &KeyringCustodyAdapter,
    op: CustodyOperationKind,
    key: StageIdempotencyKey,
    key_material: &SecretWrapper,
    context: &[u8],
    output_64: bool,
) -> Result<Zeroizing<Vec<u8>>, CustodyError> {
    let plan_params = KdfPlanParams::try_new(KdfPlanParamsConstructorParams {
        operation_mode: KdfOperationMode::DomainSeparatedDerivation,
        domain_profile: KdfDomainProfile::PublisherRoot,
        customization_policy: KdfCustomizationPolicy::ProtocolDefault,
        output_width: KdfOutputWidthDescriptor::Bits512,
        target_output_form: KdfOutputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length: KDF_OUTPUT_512_BYTES,
            },
        },
    })
    .map_err(|_decl_err| {
        wrap_keyring_error(
            op,
            CustodyFailedCapability::SigningAndAnchorAuthority,
            CustodyRecoveryAction::CorrectInputFormOrSelection,
            Some(key),
            KeyringCustodyCause::BlobFraming {
                reason: crate::error::KeyringBlobFramingReason::CorruptPayloadEncoding,
                blob_version: None,
                record_kind: None,
            },
            KeyringCustodyErrorOutcome::Recoverable {
                disposition: PreCustodyDisposition::PreEffectFailure,
                unconsumed_inputs: empty_unconsumed(),
            },
        )
    })?;
    let primary_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::HolderSeed {
            declared_byte_length: key_material.expose_secret_bytes().len(),
        },
        secret_bytes: key_material.expose_secret_bytes().to_vec(),
    })
    .map_err(|_| {
        wrap_keyring_error(
            op,
            CustodyFailedCapability::SigningAndAnchorAuthority,
            CustodyRecoveryAction::CorrectInputFormOrSelection,
            Some(key),
            KeyringCustodyCause::BlobFraming {
                reason: crate::error::KeyringBlobFramingReason::CorruptPayloadEncoding,
                blob_version: None,
                record_kind: None,
            },
            KeyringCustodyErrorOutcome::Recoverable {
                disposition: PreCustodyDisposition::PreEffectFailure,
                unconsumed_inputs: empty_unconsumed(),
            },
        )
    })?;
    let payload = KdfPayload {
        stage_key: key,
        envelope: KdfInvocationEnvelope::Fresh(Box::new(KdfInput {
            primary_key: KdfKeyInput::MultiUseSecret(primary_secret),
            secondary_key: None,
            derivation_context: KdfContextInput::BoundedPublicTranscript(
                BoundedPublicTranscriptContext {
                    transcript_bytes: context.to_vec(),
                },
            ),
        })),
    };
    let span = inner_port_span(KeyringCustodyInnerPortFamily::Kdf, op);
    let _entered = span.enter();
    let kdf_out = call_kdf(
        &adapter.deps.kdf,
        KdfCallParams {
            identifier: adapter.selectors.kdf,
            plan_params,
        },
        payload,
    )
    .map_err(|err| {
        wrap_keyring_error(
            op,
            CustodyFailedCapability::SigningAndAnchorAuthority,
            CustodyRecoveryAction::CorrectInputFormOrSelection,
            Some(key),
            KeyringCustodyCause::Kdf(Box::new(err)),
            KeyringCustodyErrorOutcome::Recoverable {
                disposition: PreCustodyDisposition::PreEffectFailure,
                unconsumed_inputs: empty_unconsumed(),
            },
        )
    })?;
    let full = match kdf_out {
        KdfOutput::MultiUseSecret(secret) => secret.expose_secret_bytes().to_vec(),
        KdfOutput::SingleUseSecret(su) => su.expose_secret_bytes().to_vec(),
        KdfOutput::MultiUsePieceGroupKey(_)
        | KdfOutput::SingleUsePieceGroupKey(_)
        | KdfOutput::MultiUseEncapsulatedKey(_)
        | KdfOutput::SingleUseEncapsulatedKey(_) => {
            return Err(wrap_keyring_error(
                op,
                CustodyFailedCapability::SigningAndAnchorAuthority,
                CustodyRecoveryAction::CorrectInputFormOrSelection,
                Some(key),
                KeyringCustodyCause::BlobFraming {
                    reason: crate::error::KeyringBlobFramingReason::CorruptPayloadEncoding,
                    blob_version: None,
                    record_kind: None,
                },
                KeyringCustodyErrorOutcome::Recoverable {
                    disposition: PreCustodyDisposition::PreEffectFailure,
                    unconsumed_inputs: empty_unconsumed(),
                },
            ));
        }
    };
    let target_len = if output_64 {
        KDF_OUTPUT_512_BYTES
    } else {
        KDF_OUTPUT_256_BYTES
    };
    let sliced = full.get(..target_len).unwrap_or(&full).to_vec();
    Ok(Zeroizing::new(sliced))
}

pub(super) fn build_call_filesystem_deps<'port>(
    deps: &'port super::interface::KeyringCustodyAdapterDeps,
    filesystem_id: filesystem_port::declaration::FilesystemIdentifier,
) -> CallFilesystemDeps<'port> {
    CallFilesystemDeps {
        members: BTreeMap::from([(
            filesystem_id,
            FilesystemMemberBinding {
                declaration: &deps.filesystem_declaration,
                port: deps.filesystem_port.as_ref(),
            },
        )]),
    }
}

pub(super) async fn verify_backup_export_presence_e_ux_05(
    adapter: &KeyringCustodyAdapter,
    plan: CustodyStagePlanParams,
    key: StageIdempotencyKey,
    record_kind: CustodyRecordKind,
) -> Result<(), CustodyError> {
    let op = CustodyOperationKind::ReadCustodiedMaterial;
    let role = plan.device_role();
    let user_presence_mode: CustodyUserPresenceMode = plan.user_presence_mode();
    if role != DeviceRole::Root {
        return Err(wrap_keyring_error(
            op,
            CustodyFailedCapability::WrappingKeyAndUserPresence,
            CustodyRecoveryAction::UnlockKeystoreOrConfirmPresence,
            Some(key),
            KeyringCustodyCause::BackupExportPresence {
                device_role: role,
                user_presence_mode,
                reason: KeyringBackupExportPresenceReason::RootRoleRequired,
            },
            KeyringCustodyErrorOutcome::Recoverable {
                disposition: PreCustodyDisposition::PreEffectFailure,
                unconsumed_inputs: empty_unconsumed(),
            },
        ));
    }
    let deadline_millis = adapter.settings.user_presence_prompt_deadline_millis();
    let params = BackupExportPresenceParams {
        device_role: role,
        record_kind,
        user_presence_mode,
        prompt_deadline_millis: deadline_millis,
    };
    let fut = adapter
        .deps
        .backup_export_presence
        .verify_backup_export_presence(params, BackupExportPresencePayload {});
    match tokio::time::timeout(Duration::from_millis(deadline_millis), fut).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(reason)) => Err(wrap_keyring_error(
            op,
            CustodyFailedCapability::WrappingKeyAndUserPresence,
            CustodyRecoveryAction::UnlockKeystoreOrConfirmPresence,
            Some(key),
            KeyringCustodyCause::BackupExportPresence {
                device_role: role,
                user_presence_mode,
                reason,
            },
            KeyringCustodyErrorOutcome::Recoverable {
                disposition: PreCustodyDisposition::PreEffectFailure,
                unconsumed_inputs: empty_unconsumed(),
            },
        )),
        Err(_elapsed) => {
            emit_deadline_expired_event(
                op,
                KeyringDeadlineTarget::UserPresencePrompt,
                deadline_millis,
            );
            Err(wrap_keyring_error(
                op,
                CustodyFailedCapability::WrappingKeyAndUserPresence,
                CustodyRecoveryAction::UnlockKeystoreOrConfirmPresence,
                Some(key),
                KeyringCustodyCause::BackupExportPresence {
                    device_role: role,
                    user_presence_mode,
                    reason: KeyringBackupExportPresenceReason::PromptTimedOut,
                },
                KeyringCustodyErrorOutcome::Recoverable {
                    disposition: PreCustodyDisposition::PreEffectFailure,
                    unconsumed_inputs: empty_unconsumed(),
                },
            ))
        }
    }
}
