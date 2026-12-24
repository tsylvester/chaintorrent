//! Unit test shared helpers for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, ReceiptInspectionParams, SingleUseFormDescriptor,
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParamsOverrides,
    build_public_single_use_wrapper,
};
use ipc_port::declaration::MIN_PRESENCE_NONCE_BYTES;

use crate::declaration::{SettingIdentifier, SettingScopeIdentifier, SettingsSurfaceIdentifier};
use crate::error::{
    LocalRefusalSettingsErrorParams, ScopedSettingsCatalogueFailureContextParams,
    SettingsCatalogueError, SettingsCatalogueFailureContext, SettingsCatalogueFailureScope,
    SettingsLocalRefusalCause, SettingsSingleUseRecoveryInput,
};

pub(super) const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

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

pub(super) fn expected_setting_local_error(
    setting: SettingIdentifier,
    cause: SettingsLocalRefusalCause,
) -> SettingsCatalogueError {
    SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
        cause,
        context: Some(SettingsCatalogueFailureContext::from_scope(
            ScopedSettingsCatalogueFailureContextParams {
                scope: SettingsCatalogueFailureScope::Setting(setting),
                surface: None,
                consent_operation: None,
                table_id: None,
                stage_idempotency_key: None,
                fencing_token: None,
            },
        )),
        unconsumed_single_use_input: None,
    })
}

pub(super) fn expected_admit_local_error(
    surface: SettingsSurfaceIdentifier,
    setting: Option<SettingIdentifier>,
    scope: Option<SettingScopeIdentifier>,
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
                        scope,
                        consent_item: None,
                        store_root: None,
                    },
                },
                surface: Some(surface),
                consent_operation: None,
                table_id: None,
                stage_idempotency_key: None,
                fencing_token: None,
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
            panic!("expected PresenceConfirmationNonce recovery input");
        }
    }
}
