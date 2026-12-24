//! Handlers for `RecordConsentTrace` and `ReadConsentTrace` in [`super`].

use std::num::NonZeroU64;

use boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;
use ipc_port::declaration::IpcCallerAuthorityTier;
use storage_port::declaration::StorageTableId;

use crate::admission::{
    ValidatedPresenceConfirmationNonce, ValidatedPresenceConfirmationNonceConstructorParams,
};
use crate::error::{
    SettingsCatalogueError, SettingsDocumentParseFailureKind, SettingsLocalRefusalCause,
    SettingsSingleUseRecoveryInput,
};

use super::codec::decode_consent_trace_row;
use super::interface::{
    ConsentTraceBatchReceipt, ConsentTraceEventId, ConsentTraceQueryView, ConsentTraceRecord,
    MAX_CONSENT_TRACE_BATCH_SIZE, MAX_CONSENT_TRACE_QUERY_LIMIT, MIN_CONSENT_TRACE_QUERY_LIMIT,
    ReadConsentTraceRequest, RecordConsentTraceRequest, SettingsCatalogueDeps,
    SettingsStorageKeyNamespace, SettingsStorageRecordVersion, ValidatedConsentTraceEventIdParams,
};
use super::ops_read_and_init::CallerAuthContext;
use super::storage_backup_and_trace::append_consent_trace_records;
use super::storage_ops::{RangeScanParams, StorageExecContext, range_scan_rows};
use super::values::namespace_range_bounds;

pub(super) async fn handle_record_consent_trace(
    deps: &SettingsCatalogueDeps,
    ctx: &StorageExecContext,
    mut auth: CallerAuthContext,
    req: RecordConsentTraceRequest,
) -> Result<ConsentTraceBatchReceipt, SettingsCatalogueError> {
    match auth.presence_proof.take() {
        Some(SettingsSingleUseRecoveryInput::StoreRootMigrationTicket(ticket)) => {
            return Err(ctx.local_error(
                None,
                None,
                SettingsLocalRefusalCause::DocumentParseFailure {
                    kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                    setting: None,
                },
                Some(SettingsSingleUseRecoveryInput::StoreRootMigrationTicket(
                    ticket,
                )),
            ));
        }
        Some(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(nonce)) => {
            auth.presence_proof = Some(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(
                nonce,
            ));
        }
        None => {}
    }

    if req.entries.is_empty() {
        return Err(ctx.local_error(
            None,
            None,
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::EmptyDocument,
                setting: None,
            },
            auth.presence_proof.take(),
        ));
    }
    if req.entries.len() > MAX_CONSENT_TRACE_BATCH_SIZE {
        return Err(ctx.local_error(
            None,
            None,
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                setting: None,
            },
            auth.presence_proof.take(),
        ));
    }

    let presence_required_entry = req
        .entries
        .iter()
        .find(|e| e.consent_item().requires_local_presence() && e.flags().acted);
    if let Some(entry) = presence_required_entry
        && (!auth
            .authority_tier
            .satisfies_required_tier(IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence)
            || auth.confirmation_surface.is_none()
            || auth.presence_proof.is_none())
    {
        return Err(ctx.local_error(
            entry.setting(),
            None,
            SettingsLocalRefusalCause::LocalPresenceRequired {
                surface: ctx.surface,
                setting: entry.setting(),
                scope: Some(entry.scope()),
                required_material: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            },
            auth.presence_proof.take(),
        ));
    }

    let custody_nonce = match auth.presence_proof.take() {
        Some(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(wrapper)) => {
            let validated = ValidatedPresenceConfirmationNonce::try_new(
                ValidatedPresenceConfirmationNonceConstructorParams {
                    surface: ctx.surface,
                    setting: presence_required_entry.and_then(|e| e.setting()),
                    scope: presence_required_entry.map(|e| e.scope()),
                    wrapper,
                },
            )?;
            Some(validated.into_single_use_wrapper())
        }
        Some(SettingsSingleUseRecoveryInput::StoreRootMigrationTicket(_)) | None => None,
    };

    let placeholder_event =
        ConsentTraceEventId::from_validated(ValidatedConsentTraceEventIdParams {
            recorded_at_unix_millis: ctx.timestamp,
            sequence: NonZeroU64::MIN,
        });
    let records: Vec<ConsentTraceRecord> = req
        .entries
        .into_iter()
        .map(|input| ConsentTraceRecord {
            event_id: placeholder_event,
            schema_version: ctx.schema_version,
            record_version: SettingsStorageRecordVersion::V1,
            surface: ctx.surface,
            principal: ctx.principal.clone(),
            setting: input.setting(),
            scope: input.scope(),
            consent_item: Some(input.consent_item()),
            old_value: input.old_value().cloned(),
            new_value: input.new_value().cloned(),
            operation: input.operation(),
            flags: input.flags(),
            recorded_at_unix_millis: ctx.timestamp,
        })
        .collect();

    let recorded_events =
        append_consent_trace_records(deps, ctx, records, "record_consent_trace", custody_nonce)
            .await?;

    Ok(ConsentTraceBatchReceipt { recorded_events })
}

pub(super) async fn handle_read_consent_trace(
    deps: &SettingsCatalogueDeps,
    ctx: &StorageExecContext,
    req: ReadConsentTraceRequest,
) -> Result<ConsentTraceQueryView, SettingsCatalogueError> {
    if req.max_records < MIN_CONSENT_TRACE_QUERY_LIMIT
        || req.max_records > MAX_CONSENT_TRACE_QUERY_LIMIT
    {
        return Err(ctx.local_error(
            None,
            Some(StorageTableId::ConsentTrace),
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                setting: None,
            },
            None,
        ));
    }

    let (start, end) = namespace_range_bounds(
        SettingsStorageKeyNamespace::ConsentTraceEntry,
        ctx.schema_version,
    );
    let mut no_proof = None;
    let scan_cap = usize::from(MAX_CONSENT_TRACE_QUERY_LIMIT).saturating_mul(4);
    let raw_rows = range_scan_rows(
        deps,
        ctx,
        RangeScanParams {
            table_id: StorageTableId::ConsentTrace,
            start_key: start,
            end_key: end,
            max_total: scan_cap,
            label_prefix: "read_consent_trace:scan",
        },
        &mut no_proof,
    )
    .await?;

    let limit = usize::from(req.max_records);
    let mut events = Vec::with_capacity(limit.min(raw_rows.len()));
    let mut truncated = false;
    for (_key, meta) in raw_rows {
        let record = match decode_consent_trace_row(&meta) {
            Ok(rec) => rec,
            Err(cause) => {
                return Err(ctx.local_error(None, Some(StorageTableId::ConsentTrace), cause, None));
            }
        };
        if let Some(ci) = req.consent_item_filter
            && record.consent_item != Some(ci)
        {
            continue;
        }
        if let Some(st) = req.setting_filter
            && record.setting != Some(st)
        {
            continue;
        }
        if let Some(sf) = req.surface_filter
            && record.surface != sf
        {
            continue;
        }
        if events.len() == limit {
            truncated = true;
            break;
        }
        events.push(record);
    }

    Ok(ConsentTraceQueryView { events, truncated })
}
