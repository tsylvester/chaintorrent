//! Shared unit test helpers for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{FencingToken, StageIdempotencyKey};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, ReceiptInspectionParams, SingleUseFormDescriptor,
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParamsOverrides,
    build_public_single_use_wrapper,
};
use ipc_port::declaration::MIN_PRESENCE_NONCE_BYTES;

use crate::admission::{
    RawSettingsAdmissionCallerParamsOverrides, SettingsAdmissionCaller,
    SettingsAdmissionParamsOverrides, SettingsAdmissionPolicyContextConstructorParamsOverrides,
    build_raw_settings_admission_caller_params, build_settings_admission_params,
    build_settings_admission_policy_context,
};
use crate::declaration::{SettingIdentifier, SettingsSurfaceIdentifier};
use crate::error::{
    LocalRefusalSettingsErrorParams, ScopedSettingsCatalogueFailureContextParams,
    SettingsCatalogueError, SettingsCatalogueFailureContext, SettingsCatalogueFailureScope,
    SettingsLocalRefusalCause, SettingsSingleUseRecoveryInput,
};

use super::{
    ImportSettingsDocumentParams, ImportSettingsDocumentParamsOverrides,
    build_import_settings_document_params,
};

pub(super) const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

pub(super) fn params_with_correlation(
    surface: SettingsSurfaceIdentifier,
    stage_key: StageIdempotencyKey,
    fencing_token: FencingToken,
) -> ImportSettingsDocumentParams {
    let policy_context = build_settings_admission_policy_context(
        SettingsAdmissionPolicyContextConstructorParamsOverrides {
            stage_idempotency_key: Some(Some(stage_key)),
            fencing_token: Some(Some(fencing_token)),
            ..Default::default()
        },
    );
    let mut raw_caller = build_raw_settings_admission_caller_params(
        RawSettingsAdmissionCallerParamsOverrides::default(),
    );
    raw_caller.surface = surface;
    let caller = SettingsAdmissionCaller::from_raw(raw_caller);
    build_import_settings_document_params(ImportSettingsDocumentParamsOverrides {
        admission_params: Some(build_settings_admission_params(
            SettingsAdmissionParamsOverrides {
                policy_context: Some(policy_context),
                caller: Some(caller),
            },
        )),
        ..Default::default()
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

pub(super) fn expected_codec_local_error(
    surface: SettingsSurfaceIdentifier,
    setting: Option<SettingIdentifier>,
    stage_idempotency_key: Option<StageIdempotencyKey>,
    fencing_token: Option<FencingToken>,
    cause: SettingsLocalRefusalCause,
    with_default_nonce: bool,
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
                table_id: None,
                stage_idempotency_key,
                fencing_token,
            },
        )),
        unconsumed_single_use_input: with_default_nonce.then(|| {
            SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(
                default_presence_nonce_wrapper(),
            )
        }),
    })
}

pub(super) fn assert_default_nonce_recovered_intact(err: SettingsCatalogueError) {
    let expected_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: MIN_PRESENCE_NONCE_BYTES,
    };
    let recovered = err
        .into_unconsumed_single_use_input()
        .expect("default presence nonce must be recovered intact by move");
    assert_eq!(
        recovered,
        SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(default_presence_nonce_wrapper())
    );
    match recovered {
        SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(wrapper) => {
            let bytes = wrapper
                .inspect_for_receipt(ReceiptInspectionParams {
                    accepted_form: expected_form,
                })
                .expect("recovered presence nonce must remain unconsumed");
            assert_eq!(bytes, &[0x5A_u8; MIN_PRESENCE_NONCE_BYTES]);
        }
        SettingsSingleUseRecoveryInput::StoreRootMigrationTicket(_) => {
            unreachable!("expected PresenceConfirmationNonce recovery input");
        }
    }
}
