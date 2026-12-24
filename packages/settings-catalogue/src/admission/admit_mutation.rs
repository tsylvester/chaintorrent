//! Primary fail-closed pre-effect entrypoint [`admit_settings_mutation`] with direct secret-free `tracing` instrumentation and move-only single-use nonce recovery in [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUsePayloadKind, SingleUseWrapper,
};
use ipc_port::declaration::IpcCallerAuthorityTier;

use crate::declaration::{SettingIdentifier, SettingScopeIdentifier, SettingsSurfaceIdentifier};
use crate::error::{
    LocalRefusalSettingsErrorParams, ScopedSettingsCatalogueFailureContextParams,
    SettingsCatalogueError, SettingsCatalogueFailureContext, SettingsCatalogueFailureScope,
    SettingsClassifiedErrorCause, SettingsDocumentParseFailureKind, SettingsLocalRefusalCause,
    SettingsSingleUseRecoveryInput, StorageSettingsErrorParams,
};

use super::admit_envelope::{NarrowedPayload, narrow_payload};
use super::admit_invariants::{check_effective_invariants, check_setting_entry_rules};
use super::interface_identifiers::SettingsAdmissionReturn;
use super::interface_mutation::{
    AdmittedSettingUpdate, AdmittedSettingsMutation, AdmittedSettingsMutationOutcome,
    AdmittedSettingsSnapshot, SettingsAdmissionCaller, SettingsAdmissionDeps,
    SettingsAdmissionParams, SettingsAdmissionPayload, SettingsAdmissionPolicyContext,
    ValidatedPresenceConfirmationNonce, ValidatedPresenceConfirmationNonceConstructorParams,
};

fn enrich_context(
    existing: Option<SettingsCatalogueFailureContext>,
    policy: &SettingsAdmissionPolicyContext,
    surface: SettingsSurfaceIdentifier,
) -> Option<SettingsCatalogueFailureContext> {
    let scope = match existing {
        Some(ctx) => match ctx.setting() {
            Some(setting) => SettingsCatalogueFailureScope::Setting(setting),
            None => SettingsCatalogueFailureScope::Unscoped {
                scope: ctx.scope(),
                consent_item: ctx.consent_item(),
                store_root: ctx.store_root(),
            },
        },
        None => SettingsCatalogueFailureScope::Unscoped {
            scope: None,
            consent_item: None,
            store_root: None,
        },
    };
    Some(SettingsCatalogueFailureContext::from_scope(
        ScopedSettingsCatalogueFailureContextParams {
            scope,
            surface: Some(surface),
            consent_operation: existing.and_then(|c| c.consent_operation()),
            table_id: existing.and_then(|c| c.table_id()),
            stage_idempotency_key: existing
                .and_then(|c| c.stage_idempotency_key())
                .or_else(|| policy.stage_idempotency_key()),
            fencing_token: existing
                .and_then(|c| c.fencing_token())
                .or_else(|| policy.fencing_token()),
        },
    ))
}

pub(super) fn enrich_error_context(
    err: SettingsCatalogueError,
    policy: &SettingsAdmissionPolicyContext,
    surface: SettingsSurfaceIdentifier,
    nonce: Option<SingleUseWrapper>,
) -> SettingsCatalogueError {
    let parts = err.into_parts();
    let context = enrich_context(parts.context, policy, surface);
    let unconsumed_single_use_input = parts
        .unconsumed_single_use_input
        .or_else(|| nonce.map(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce));
    match parts.cause.classify_cause() {
        SettingsClassifiedErrorCause::Local(local) => {
            SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
                cause: local,
                context,
                unconsumed_single_use_input,
            })
        }
        SettingsClassifiedErrorCause::Storage { source, .. } => {
            SettingsCatalogueError::from_storage(StorageSettingsErrorParams {
                source: *source,
                context,
            })
        }
    }
}

fn finalize_refusal(
    err: SettingsCatalogueError,
    policy: &SettingsAdmissionPolicyContext,
    surface: SettingsSurfaceIdentifier,
    nonce: Option<SingleUseWrapper>,
) -> SettingsCatalogueError {
    let finalized = enrich_error_context(err, policy, surface, nonce);
    tracing::warn!(
        target: "settings_catalogue::admission",
        stage = "settings_admission",
        surface = surface.name(),
        refusal_kind = finalized.kind().name(),
        capability = finalized.capability().name(),
        recovery_action = finalized.recovery_action().name(),
        "settings_admission_refused"
    );
    finalized
}

fn build_context(
    policy: &SettingsAdmissionPolicyContext,
    surface: SettingsSurfaceIdentifier,
    setting: Option<SettingIdentifier>,
    scope: Option<SettingScopeIdentifier>,
) -> Option<SettingsCatalogueFailureContext> {
    Some(SettingsCatalogueFailureContext::from_scope(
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
            stage_idempotency_key: policy.stage_idempotency_key(),
            fencing_token: policy.fencing_token(),
        },
    ))
}

pub(super) fn refuse(
    policy: &SettingsAdmissionPolicyContext,
    surface: SettingsSurfaceIdentifier,
    setting: Option<SettingIdentifier>,
    scope: Option<SettingScopeIdentifier>,
    cause: SettingsLocalRefusalCause,
    nonce: Option<SingleUseWrapper>,
) -> SettingsCatalogueError {
    SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
        cause,
        context: build_context(policy, surface, setting, scope),
        unconsumed_single_use_input: nonce
            .map(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce),
    })
}

fn verify_caller_authority(
    caller: &mut SettingsAdmissionCaller,
    policy: &SettingsAdmissionPolicyContext,
    required_tier: IpcCallerAuthorityTier,
    setting: Option<SettingIdentifier>,
    scope: Option<SettingScopeIdentifier>,
) -> Result<(), SettingsCatalogueError> {
    let surface = caller.surface();
    if caller
        .presence_nonce
        .as_ref()
        .is_some_and(|w| w.form_descriptor().payload_kind() == SingleUsePayloadKind::Secret)
    {
        let wrapper = caller.presence_nonce.take();
        let (material_kind, custody_class) = wrapper
            .as_ref()
            .map(|w| {
                let d = w.form_descriptor();
                (
                    d.secret_form().map(|f| f.material_kind()),
                    d.custody_class(),
                )
            })
            .unwrap_or((None, None));
        return Err(refuse(
            policy,
            surface,
            setting,
            scope,
            SettingsLocalRefusalCause::SecretMaterialRefused {
                material_kind,
                custody_class,
            },
            wrapper,
        ));
    }

    if caller.authority_tier() == IpcCallerAuthorityTier::AnyLocalCaller
        || caller.principal().is_none()
    {
        return Err(refuse(
            policy,
            surface,
            setting,
            scope,
            SettingsLocalRefusalCause::ControlPrincipalRequired { surface, setting },
            caller.presence_nonce.take(),
        ));
    }

    if required_tier == IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence {
        if caller.authority_tier() != IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence
            || caller.confirmation_surface().is_none()
        {
            return Err(refuse(
                policy,
                surface,
                setting,
                scope,
                SettingsLocalRefusalCause::LocalPresenceRequired {
                    surface,
                    setting,
                    scope,
                    required_material: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                },
                caller.presence_nonce.take(),
            ));
        }
        let Some(wrapper) = caller.presence_nonce.take() else {
            return Err(refuse(
                policy,
                surface,
                setting,
                scope,
                SettingsLocalRefusalCause::LocalPresenceRequired {
                    surface,
                    setting,
                    scope,
                    required_material: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                },
                None,
            ));
        };
        let validated = ValidatedPresenceConfirmationNonce::try_new(
            ValidatedPresenceConfirmationNonceConstructorParams {
                surface,
                setting,
                scope,
                wrapper,
            },
        )?;
        caller.presence_nonce = Some(validated.into_single_use_wrapper());
    }
    Ok(())
}

/// Primary fail-closed pre-effect settings admission entrypoint matching [`super::AdmitSettingsMutationFn`] (`ST-01`, `ST-02`, `ST-03`, `ST-08`, `SI-19`, `SI-20`, `XA-01`, `XA-02`, `LC-03`, `LC-11`, `FF-04`, `S40`, `X31`, `X33`, `XA-11`, `PCN-CACHE-ONLY-MODE`).
pub fn admit_settings_mutation(
    _deps: &SettingsAdmissionDeps,
    mut params: SettingsAdmissionParams,
    payload: SettingsAdmissionPayload,
) -> SettingsAdmissionReturn {
    let surface = params.caller.surface();
    let span = tracing::info_span!(
        target: "settings_catalogue::admission",
        "admit_settings_mutation",
        stage = "settings_admission",
        surface = surface.name(),
        authority_tier = params.caller.authority_tier().name(),
    );
    let _entered = span.enter();

    let narrowed = match narrow_payload(payload, &params.policy_context, surface) {
        Ok(n) => n,
        Err(err) => {
            return Err(finalize_refusal(
                err,
                &params.policy_context,
                surface,
                params.caller.presence_nonce.take(),
            ));
        }
    };

    let (updates, required_authority_tier, auth_setting, auth_scope, is_single) = match narrowed {
        NarrowedPayload::SingleUpdate(setting, value) => {
            let entry = setting.catalogue_entry();
            if (setting == SettingIdentifier::ConsentWebsiteAccountLink
                || !entry.apply_mode.is_mutable())
                && let Err(err) =
                    check_setting_entry_rules(setting, &value, &params.policy_context, surface)
            {
                return Err(finalize_refusal(
                    err,
                    &params.policy_context,
                    surface,
                    params.caller.presence_nonce.take(),
                ));
            }
            let tier = entry.required_ipc_authority_tier();
            let mut map = BTreeMap::new();
            map.insert(setting, value);
            (map, tier, Some(setting), Some(entry.scope), true)
        }
        NarrowedPayload::FullSnapshot(entries) => {
            for (setting, value) in &entries {
                if (*setting == SettingIdentifier::ConsentWebsiteAccountLink
                    || !setting.catalogue_entry().apply_mode.is_mutable())
                    && let Err(err) =
                        check_setting_entry_rules(*setting, value, &params.policy_context, surface)
                {
                    return Err(finalize_refusal(
                        err,
                        &params.policy_context,
                        surface,
                        params.caller.presence_nonce.take(),
                    ));
                }
            }
            (
                entries,
                IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
                None,
                None,
                false,
            )
        }
    };

    if let Err(err) = verify_caller_authority(
        &mut params.caller,
        &params.policy_context,
        required_authority_tier,
        auth_setting,
        auth_scope,
    ) {
        return Err(finalize_refusal(
            err,
            &params.policy_context,
            surface,
            params.caller.presence_nonce.take(),
        ));
    }

    for (setting, value) in &updates {
        if let Err(err) =
            check_setting_entry_rules(*setting, value, &params.policy_context, surface)
        {
            return Err(finalize_refusal(
                err,
                &params.policy_context,
                surface,
                params.caller.presence_nonce.take(),
            ));
        }
    }

    let (effective_store_roots, effective_cache_only_mode) =
        match check_effective_invariants(&updates, &params.policy_context, surface) {
            Ok(pair) => pair,
            Err(err) => {
                return Err(finalize_refusal(
                    err,
                    &params.policy_context,
                    surface,
                    params.caller.presence_nonce.take(),
                ));
            }
        };

    let mut requires_daemon_restart = false;
    let mut requires_migration_job = false;
    for &setting in updates.keys() {
        let mode = setting.catalogue_entry().apply_mode;
        if mode.requires_daemon_restart() {
            requires_daemon_restart = true;
        }
        if mode.requires_migration_job() {
            requires_migration_job = true;
        }
    }

    let outcome = if is_single {
        let mut iter = updates.into_iter();
        let Some((setting, value)) = iter.next() else {
            return Err(finalize_refusal(
                refuse(
                    &params.policy_context,
                    surface,
                    None,
                    None,
                    SettingsLocalRefusalCause::DocumentParseFailure {
                        kind: SettingsDocumentParseFailureKind::EmptyDocument,
                        setting: None,
                    },
                    None,
                ),
                &params.policy_context,
                surface,
                params.caller.presence_nonce.take(),
            ));
        };
        AdmittedSettingsMutationOutcome::SingleUpdate(AdmittedSettingUpdate {
            setting,
            entry: setting.catalogue_entry(),
            value,
        })
    } else {
        AdmittedSettingsMutationOutcome::FullSnapshot(AdmittedSettingsSnapshot { entries: updates })
    };

    tracing::info!(
        target: "settings_catalogue::admission",
        stage = "settings_admission",
        surface = surface.name(),
        required_authority_tier = required_authority_tier.name(),
        requires_daemon_restart,
        requires_migration_job,
        effective_cache_only_mode,
        "settings_admission_succeeded"
    );

    Ok(AdmittedSettingsMutation {
        outcome,
        effective_store_roots,
        effective_cache_only_mode,
        required_authority_tier,
        requires_daemon_restart,
        requires_migration_job,
        presence_nonce: params.caller.presence_nonce,
    })
}
