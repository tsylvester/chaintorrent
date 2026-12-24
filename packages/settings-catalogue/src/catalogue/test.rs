//! Shared unit test helpers for [`super`].

#![allow(clippy::expect_used)]

use std::future::Future;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParams, FencingToken, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, ReceiptInspectionParams, SingleUseFormDescriptor,
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParamsOverrides,
    build_public_single_use_wrapper,
};
use ipc_port::declaration::{
    IpcCallerAuthorityTier, IpcPresenceConfirmationSurface, MIN_PRESENCE_NONCE_BYTES,
};
use storage_port::declaration::{
    STORAGE_BYTES64_WIDTH, STORAGE_PRESENCE_NONCE_BYTES, SingleUseCheckpointTicketView,
    SingleUseStorageCheckpointTicket, SingleUseStorageCheckpointTicketConstructorParams,
    StorageCheckpointForm, StorageRootIdentifier, StorageSchemaVersion, StorageTableId,
};
use telemetry_capture::capture::{ArmCaptureParams, CaptureGuard, arm};

use crate::declaration::{SettingIdentifier, SettingsSurfaceIdentifier};
use crate::error::{
    LocalRefusalSettingsErrorParams, ScopedSettingsCatalogueFailureContextParams,
    SettingsCatalogueError, SettingsCatalogueFailureContext, SettingsCatalogueFailureScope,
    SettingsLocalRefusalCause, SettingsSingleUseInputKind, SettingsSingleUseRecoveryInput,
};

use super::{
    SettingsCatalogueParams, SettingsCatalogueParamsOverrides, build_settings_catalogue_params,
};

pub(super) const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

pub(super) fn poll_ready<F: Future>(fut: F) -> F::Output {
    let mut boxed = Box::pin(fut);
    let mut cx = Context::from_waker(Waker::noop());
    match boxed.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("in-memory settings-catalogue future must resolve immediately"),
    }
}

pub(super) fn arm_catalogue_telemetry() -> CaptureGuard {
    arm(ArmCaptureParams {
        targets: vec!["settings_catalogue::catalogue".to_owned()],
        max_records: 64,
    })
}

pub(super) fn default_presence_nonce_wrapper() -> SingleUseWrapper {
    build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: MIN_PRESENCE_NONCE_BYTES,
        }),
        material: Some(SingleUseMaterial::Public(vec![
            0x5A_u8;
            MIN_PRESENCE_NONCE_BYTES
        ])),
    })
}

pub(super) fn default_migration_ticket(
    store_root: StorageRootIdentifier,
    source_version: StorageSchemaVersion,
    target_version: StorageSchemaVersion,
) -> SingleUseStorageCheckpointTicket {
    SingleUseStorageCheckpointTicket::try_new(SingleUseStorageCheckpointTicketConstructorParams {
        checkpoint_form: StorageCheckpointForm::PrepareMigration {
            store_root,
            source_version,
            target_version,
        },
        view: SingleUseCheckpointTicketView {
            presence_nonce: [0x3C_u8; STORAGE_PRESENCE_NONCE_BYTES],
            migration_target_commitment: [0x6D_u8; STORAGE_BYTES64_WIDTH],
            issued_at_unix_millis: 1_700_000_000_000,
        },
    })
    .expect("valid migration ticket params")
}

pub(super) fn step_idempotency_key(
    step: u8,
    issued_at_unix_millis: u64,
) -> ExecutionStageIdempotencyKey {
    let tag = step.max(1);
    ExecutionStageIdempotencyKey::try_new(ExecutionStageIdempotencyKeyConstructorParams {
        scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
        correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
        stage_identity_digest: [tag; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        issued_at_unix_millis,
    })
    .expect("valid stepped execution idempotency key")
}

pub(super) fn params_with_presence(
    step: u8,
    surface: SettingsSurfaceIdentifier,
) -> SettingsCatalogueParams {
    let key = step_idempotency_key(step, 1_700_000_000_000 + u64::from(step));
    build_settings_catalogue_params(SettingsCatalogueParamsOverrides {
        idempotency_key: Some(key),
        surface: Some(surface),
        authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence),
        confirmation_surface: Some(Some(IpcPresenceConfirmationSurface::DaemonDesktopDialog)),
        presence_proof: Some(Some(
            SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(
                default_presence_nonce_wrapper(),
            ),
        )),
        ..Default::default()
    })
}

pub(super) fn expected_catalogue_local_error(
    surface: SettingsSurfaceIdentifier,
    setting: Option<SettingIdentifier>,
    table_id: Option<StorageTableId>,
    idempotency_key: ExecutionStageIdempotencyKey,
    fencing_token: Option<FencingToken>,
    cause: SettingsLocalRefusalCause,
    unconsumed_single_use_input: Option<SettingsSingleUseRecoveryInput>,
) -> SettingsCatalogueError {
    SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
        cause,
        context: Some(SettingsCatalogueFailureContext::from_scope(
            ScopedSettingsCatalogueFailureContextParams {
                scope: match setting {
                    Some(id) => SettingsCatalogueFailureScope::Setting(id),
                    None => SettingsCatalogueFailureScope::Unscoped {
                        scope: None,
                        consent_item: None,
                        store_root: None,
                    },
                },
                surface: Some(surface),
                consent_operation: None,
                table_id,
                stage_idempotency_key: Some(idempotency_key.into_stage_idempotency_key()),
                fencing_token,
            },
        )),
        unconsumed_single_use_input,
    })
}

pub(super) fn assert_default_nonce_recovered(err: SettingsCatalogueError) {
    let expected_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: MIN_PRESENCE_NONCE_BYTES,
    };
    let recovered = err
        .into_unconsumed_single_use_input()
        .expect("presence nonce must be recovered intact by move");
    assert_eq!(
        recovered.kind(),
        SettingsSingleUseInputKind::PresenceConfirmationNonce
    );
    match recovered {
        SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(wrapper) => {
            let bytes = wrapper
                .inspect_for_receipt(ReceiptInspectionParams {
                    accepted_form: expected_form,
                })
                .expect("recovered nonce must remain inspectable");
            assert_eq!(bytes, &[0x5A_u8; MIN_PRESENCE_NONCE_BYTES]);
        }
        SettingsSingleUseRecoveryInput::StoreRootMigrationTicket(_) => {
            panic!("expected PresenceConfirmationNonce recovery input");
        }
    }
}

pub(super) fn assert_migration_ticket_recovered(
    err: SettingsCatalogueError,
    expected_store_root: StorageRootIdentifier,
) {
    let recovered = err
        .into_unconsumed_single_use_input()
        .expect("migration ticket must be recovered intact by move");
    assert_eq!(
        recovered.kind(),
        SettingsSingleUseInputKind::StoreRootMigrationTicket
    );
    assert_eq!(
        recovered,
        SettingsSingleUseRecoveryInput::StoreRootMigrationTicket(default_migration_ticket(
            expected_store_root,
            StorageSchemaVersion::V1,
            StorageSchemaVersion::V1,
        ))
    );
}
