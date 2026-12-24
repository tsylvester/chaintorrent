//! Sole primary four-slot async entrypoint [`execute_settings_catalogue`] with direct secret-free `tracing`
//! span and outcome instrumentation (`ST-01`–`ST-08`, `SI-17`, `SI-19`, `SI-20`, `IC-04`, `RO-05`, `RO-07`, `PCN-CACHE-ONLY-MODE`).

use std::time::Instant;

use clock_port::declaration::{ClockTimestampForm, ClockTimestampView};
use ipc_port::declaration::IpcCallerAuthorityTier;
use protocol_products::deployment_identity::PrincipalIdReceiptParams;
use tracing::Instrument;

use crate::admission::ProposedSettingTarget;
use crate::declaration::{SettingIdentifier, SettingsSurfaceIdentifier};
use crate::document_codec::{
    SettingsDocumentTimestamp, SettingsDocumentTimestampConstructorParams,
};
use crate::error::{
    SettingsCatalogueError, SettingsDocumentParseFailureKind, SettingsLocalRefusalCause,
};

use super::interface::{
    SETTINGS_CATALOGUE_SPAN_NAME, SettingsCatalogueDeps, SettingsCatalogueFuture,
    SettingsCatalogueOperationKind, SettingsCatalogueOutcome, SettingsCatalogueParams,
    SettingsCataloguePayload, SettingsCatalogueReturn,
};
use super::ops_consent::{handle_read_consent_trace, handle_record_consent_trace};
use super::ops_documents::{handle_export_settings, handle_import_settings, handle_restore_backup};
use super::ops_migration_and_consent::handle_prepare_store_root_migration_plan;
use super::ops_mutate_and_docs::{handle_reset_setting, handle_update_setting};
use super::ops_read_and_init::{
    CallerAuthContext, handle_initialize_or_reinstall, handle_query_schema,
    handle_read_effective_settings,
};
use super::storage_ops::StorageExecContext;

fn encode_hex_prefix(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let take_len = bytes.len().min(8);
    let mut out = String::with_capacity(take_len.saturating_mul(2));
    for &b in &bytes[..take_len] {
        let hi = usize::from(b >> 4);
        let lo = usize::from(b & 0x0F);
        out.push(char::from(HEX[hi]));
        out.push(char::from(HEX[lo]));
    }
    out
}

fn payload_setting_hint(payload: &SettingsCataloguePayload) -> Option<SettingIdentifier> {
    match payload {
        SettingsCataloguePayload::UpdateSetting(req) => match &req.proposed_update.target {
            ProposedSettingTarget::Declared(id) => Some(*id),
            ProposedSettingTarget::ProtocolFixed(_)
            | ProposedSettingTarget::Forbidden(_)
            | ProposedSettingTarget::SecretAttempt { .. }
            | ProposedSettingTarget::RawKey(_) => None,
        },
        SettingsCataloguePayload::ResetSetting(req) => Some(req.setting),
        SettingsCataloguePayload::PrepareStoreRootMigrationPlan(req) => Some(req.setting),
        SettingsCataloguePayload::QuerySchema(_)
        | SettingsCataloguePayload::ReadEffectiveSettings(_)
        | SettingsCataloguePayload::InitializeOrReinstall(_)
        | SettingsCataloguePayload::ExportSettings(_)
        | SettingsCataloguePayload::ImportSettings(_)
        | SettingsCataloguePayload::RestoreBackup(_)
        | SettingsCataloguePayload::RecordConsentTrace(_)
        | SettingsCataloguePayload::ReadConsentTrace(_) => None,
    }
}

fn emit_outcome_telemetry(
    operation: SettingsCatalogueOperationKind,
    surface: SettingsSurfaceIdentifier,
    started: Instant,
    result: &SettingsCatalogueReturn,
) {
    let duration_micros = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    match result {
        Ok(
            SettingsCatalogueOutcome::Updated(receipt) | SettingsCatalogueOutcome::Reset(receipt),
        ) => {
            let backup_id = receipt
                .pre_apply_backup_id
                .map_or_else(|| "none".to_owned(), |id| id.to_string());
            tracing::info!(
                target: "settings_catalogue::catalogue",
                outcome = "ok",
                operation = operation.name(),
                surface = surface.name(),
                duration_micros = duration_micros,
                setting = receipt.setting.name(),
                scope = receipt.scope.name(),
                apply_mode = receipt.apply_mode.name(),
                backup_id = %backup_id,
                "settings_catalogue_operation_succeeded"
            );
        }
        Ok(
            SettingsCatalogueOutcome::Schema(_)
            | SettingsCatalogueOutcome::EffectiveSettings(_)
            | SettingsCatalogueOutcome::Initialized(_)
            | SettingsCatalogueOutcome::Exported(_)
            | SettingsCatalogueOutcome::Imported(_)
            | SettingsCatalogueOutcome::RestoredBackup(_)
            | SettingsCatalogueOutcome::StoreRootMigrationPrepared(_)
            | SettingsCatalogueOutcome::ConsentTraceRecorded(_)
            | SettingsCatalogueOutcome::ConsentTrace(_),
        ) => {
            tracing::info!(
                target: "settings_catalogue::catalogue",
                outcome = "ok",
                operation = operation.name(),
                surface = surface.name(),
                duration_micros = duration_micros,
                "settings_catalogue_operation_succeeded"
            );
        }
        Err(err) => {
            let storage_disposition = err
                .storage_disposition()
                .map(|d| d.name())
                .unwrap_or("none");
            tracing::warn!(
                target: "settings_catalogue::catalogue",
                outcome = "err",
                operation = operation.name(),
                surface = surface.name(),
                duration_micros = duration_micros,
                refusal_kind = err.kind().name(),
                capability = err.capability().name(),
                recovery_action = err.recovery_action().name(),
                storage_disposition = storage_disposition,
                "settings_catalogue_operation_refused"
            );
        }
    }
}

async fn run_settings_catalogue(
    deps: &SettingsCatalogueDeps,
    mut params: SettingsCatalogueParams,
    payload: SettingsCataloguePayload,
) -> SettingsCatalogueReturn {
    let operation = payload.operation_kind();
    let setting_hint = payload_setting_hint(&payload);

    let dummy_timestamp =
        SettingsDocumentTimestamp::try_new(SettingsDocumentTimestampConstructorParams {
            unix_millis: params.idempotency_key.issued_at_unix_millis(),
        })
        .map_err(|_| {
            SettingsCatalogueError::from_local_refusal(
                crate::error::LocalRefusalSettingsErrorParams {
                    cause: SettingsLocalRefusalCause::DocumentParseFailure {
                        kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                        setting: None,
                    },
                    context: None,
                    unconsumed_single_use_input: params.presence_proof.take(),
                },
            )
        })?;

    let mut ctx = StorageExecContext {
        storage_identifier: params.storage_identifier,
        schema_version: params.schema_version,
        principal_id_form: params.principal_id_form,
        idempotency_key: params.idempotency_key,
        fencing_token: params.fencing_token,
        timestamp: dummy_timestamp,
        surface: params.surface,
        principal: params.principal.clone(),
    };

    let decoded_clock = match params
        .timestamp_product
        .decode_receipt(ClockTimestampForm::WallClock)
    {
        Ok(ClockTimestampView::WallClock { unix_millis })
            if unix_millis >= params.idempotency_key.issued_at_unix_millis() =>
        {
            match SettingsDocumentTimestamp::try_new(SettingsDocumentTimestampConstructorParams {
                unix_millis,
            }) {
                Ok(ts) => ts,
                Err(_) => {
                    return Err(ctx.local_error(
                        None,
                        None,
                        SettingsLocalRefusalCause::DocumentParseFailure {
                            kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                            setting: None,
                        },
                        params.presence_proof.take(),
                    ));
                }
            }
        }
        Ok(
            ClockTimestampView::WallClock { .. }
            | ClockTimestampView::Monotonic { .. }
            | ClockTimestampView::FreshnessEvaluated { .. }
            | ClockTimestampView::RetryWindowCompleted { .. },
        )
        | Err(_) => {
            return Err(ctx.local_error(
                None,
                None,
                SettingsLocalRefusalCause::DocumentParseFailure {
                    kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                    setting: None,
                },
                params.presence_proof.take(),
            ));
        }
    };
    ctx.timestamp = decoded_clock;

    if operation.is_read_only() && params.presence_proof.is_some() {
        return Err(ctx.local_error(
            None,
            None,
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                setting: None,
            },
            params.presence_proof.take(),
        ));
    }

    let principal_valid = params
        .authority_tier
        .satisfies_required_tier(IpcCallerAuthorityTier::ControlPrincipal)
        && params.principal.as_ref().is_some_and(|p| {
            p.decode_receipt(PrincipalIdReceiptParams {
                accepted_form: params.principal_id_form,
            })
            .is_ok()
        });
    if !principal_valid {
        return Err(ctx.local_error(
            setting_hint,
            None,
            SettingsLocalRefusalCause::ControlPrincipalRequired {
                surface: params.surface,
                setting: setting_hint,
            },
            params.presence_proof.take(),
        ));
    }

    let auth = CallerAuthContext {
        authority_tier: params.authority_tier,
        confirmation_surface: params.confirmation_surface,
        presence_proof: params.presence_proof,
        policy_context: params.policy_context,
    };

    match payload {
        SettingsCataloguePayload::QuerySchema(req) => Ok(SettingsCatalogueOutcome::Schema(
            handle_query_schema(&ctx, req),
        )),
        SettingsCataloguePayload::ReadEffectiveSettings(req) => {
            let view = handle_read_effective_settings(deps, &ctx, req).await?;
            Ok(SettingsCatalogueOutcome::EffectiveSettings(view))
        }
        SettingsCataloguePayload::InitializeOrReinstall(req) => {
            let receipt = handle_initialize_or_reinstall(deps, &ctx, auth, req).await?;
            Ok(SettingsCatalogueOutcome::Initialized(receipt))
        }
        SettingsCataloguePayload::UpdateSetting(req) => {
            let receipt = handle_update_setting(deps, &ctx, auth, req).await?;
            Ok(SettingsCatalogueOutcome::Updated(receipt))
        }
        SettingsCataloguePayload::ResetSetting(req) => {
            let receipt = handle_reset_setting(deps, &ctx, auth, req).await?;
            Ok(SettingsCatalogueOutcome::Reset(receipt))
        }
        SettingsCataloguePayload::ExportSettings(req) => {
            let doc = handle_export_settings(deps, &ctx, &auth.policy_context, req).await?;
            Ok(SettingsCatalogueOutcome::Exported(doc))
        }
        SettingsCataloguePayload::ImportSettings(req) => {
            let receipt = handle_import_settings(deps, &ctx, auth, req).await?;
            Ok(SettingsCatalogueOutcome::Imported(receipt))
        }
        SettingsCataloguePayload::RestoreBackup(req) => {
            let receipt = handle_restore_backup(deps, &ctx, auth, req).await?;
            Ok(SettingsCatalogueOutcome::RestoredBackup(receipt))
        }
        SettingsCataloguePayload::PrepareStoreRootMigrationPlan(req) => {
            let plan = handle_prepare_store_root_migration_plan(deps, &ctx, auth, req).await?;
            Ok(SettingsCatalogueOutcome::StoreRootMigrationPrepared(
                Box::new(plan),
            ))
        }
        SettingsCataloguePayload::RecordConsentTrace(req) => {
            let receipt = handle_record_consent_trace(deps, &ctx, auth, req).await?;
            Ok(SettingsCatalogueOutcome::ConsentTraceRecorded(receipt))
        }
        SettingsCataloguePayload::ReadConsentTrace(req) => {
            let view = handle_read_consent_trace(deps, &ctx, req).await?;
            Ok(SettingsCatalogueOutcome::ConsentTrace(view))
        }
    }
}

/// Sole primary four-slot async entrypoint executing all eleven transactional `settings-catalogue`
/// operations over [`storage_port::call`] with caller-supplied `clock-port` timestamps and direct
/// secret-free `tracing` instrumentation (`ST-01`–`ST-08`, `SI-17`, `SI-19`, `SI-20`, `IC-04`, `RO-05`, `RO-07`, `PCN-CACHE-ONLY-MODE`).
///
/// # Examples
///
/// ```
/// // Covers: ST-01, ST-05, IC-04, BRANCH-CATALOGUE-QUERY-SCHEMA-IDENTICAL
/// // Contract: execute_settings_catalogue returns identical 70-setting schema views across Cli and Desktop surfaces with zero storage calls.
/// // Arrange: production SettingsCatalogueDeps (empty StorageCallDeps) and SettingsCatalogueParams for Cli and Desktop surfaces.
/// // Act: poll execute_settings_catalogue with QuerySchema on both surfaces.
/// // Assert: both resolve to Ok(SettingsCatalogueOutcome::Schema) with identical 70-item views.
/// use std::collections::BTreeMap;
/// use std::future::Future;
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
///     ExecutionStageIdempotencyKeyConstructorParams, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
/// };
/// use clock_port::declaration::{
///     ClockTimestampForm, ClockTimestampProduct, ClockTimestampView, EncodeClockTimestampParams,
/// };
/// use custody_port::declaration::DeviceRole;
/// use firewall_port::declaration::FirewallPortMappingPolicy;
/// use ipc_port::declaration::IpcCallerAuthorityTier;
/// use platform_paths_port::declaration::{PathSyntaxKind, StoreRootKind};
/// use protocol_products::deployment_identity::{
///     EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView, SettlementTierIdentifier,
/// };
/// use seed_host_port::declaration::SeedHostIdentifier;
/// use settings_catalogue::admission::{
///     SettingsAdmissionDeps, SettingsAdmissionPolicyContext, ValidatedDeploymentTierFloor,
///     ValidatedPublisherIssuancePolicy, ValidatedPublisherIssuanceSpec,
///     ValidatedPublisherIssuanceSpecParams, ValidatedSettingsAdmissionPolicyContextParams,
///     ValidatedStoreRootPath, ValidatedStoreRootPathConstructorParams, ValidatedStoreRootSet,
///     ValidatedStoreRootSetConstructorParams, admit_settings_mutation,
/// };
/// use settings_catalogue::catalogue::{
///     QuerySchemaRequest, SettingsCatalogueDeps, SettingsCatalogueOutcome,
///     SettingsCatalogueParams, SettingsCataloguePayload, execute_settings_catalogue,
/// };
/// use settings_catalogue::declaration::{
///     ChainNetworkProfileIdentifier, InstrumentationLevelIdentifier, SETTINGS_CATALOGUE_COUNT,
///     SettingsSurfaceIdentifier, TraceExportTargetIdentifier,
/// };
/// use settings_catalogue::document_codec::import_settings_document;
/// use storage_port::call::{StorageCallDeps, StorageCallDepsConstructorParams, call_storage};
/// use storage_port::declaration::{StorageIdentifier, StorageSchemaVersion};
///
/// // Arrange
/// let mut roots = BTreeMap::new();
/// for (root, suffix) in [
///     (StoreRootKind::Config, "config"),
///     (StoreRootKind::PlaintextCas, "cas"),
///     (StoreRootKind::CiphertextStore, "ciphertext"),
///     (StoreRootKind::JobStore, "jobs"),
///     (StoreRootKind::LogsAndMetrics, "logs"),
///     (StoreRootKind::Temporary, "tmp"),
/// ] {
///     roots.insert(
///         root,
///         ValidatedStoreRootPath::try_new(ValidatedStoreRootPathConstructorParams {
///             store_root: root,
///             path_syntax: PathSyntaxKind::PosixAbsolute,
///             raw_path: format!("/var/lib/chaintorrent/{suffix}"),
///         })?,
///     );
/// }
/// let store_roots = ValidatedStoreRootSet::try_new(ValidatedStoreRootSetConstructorParams {
///     path_syntax: PathSyntaxKind::PosixAbsolute,
///     roots,
/// })?;
/// let policy_context = SettingsAdmissionPolicyContext::from_validated(
///     ValidatedSettingsAdmissionPolicyContextParams {
///         tier_floor: ValidatedDeploymentTierFloor::Unpriced {
///             minimum_tier: SettlementTierIdentifier::Included,
///         },
///         device_role: DeviceRole::Root,
///         current_network_profile: ChainNetworkProfileIdentifier::BaseMainnet,
///         current_external_wallet: None,
///         current_publisher_issuance_policy: ValidatedPublisherIssuancePolicy::from_validated(
///             ValidatedPublisherIssuanceSpecParams {
///                 spec: ValidatedPublisherIssuanceSpec::NotAvailableForSale,
///             },
///         ),
///         current_cache_only_mode: false,
///         current_automatic_grant_requests: false,
///         current_prefetch_ciphertext: false,
///         current_first_finder_bootstrap: false,
///         current_port_mapping_policy: FirewallPortMappingPolicy::Off,
///         current_instrumentation_level: InstrumentationLevelIdentifier::LocalOnly,
///         current_trace_export_target: TraceExportTargetIdentifier::None,
///         current_seed_host_member: SeedHostIdentifier::Owned,
///         current_rqbit_endpoint_present: false,
///         current_store_roots: store_roots,
///         stage_idempotency_key: None,
///         fencing_token: None,
///     },
/// );
/// let idempotency_key = ExecutionStageIdempotencyKey::try_new(
///     ExecutionStageIdempotencyKeyConstructorParams {
///         scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///         correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: 1_700_000_000_000,
///     },
/// )?;
/// let timestamp_product = ClockTimestampProduct::encode(EncodeClockTimestampParams {
///     form: ClockTimestampForm::WallClock,
///     view: ClockTimestampView::WallClock {
///         unix_millis: 1_700_000_000_000,
///     },
/// })?;
/// let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x33_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let deps = SettingsCatalogueDeps {
///     storage_call_deps: StorageCallDeps::try_new(StorageCallDepsConstructorParams {
///         members: Vec::new(),
///     })?,
///     call_storage,
///     admission_deps: SettingsAdmissionDeps {},
///     admit_settings_mutation,
///     import_document: import_settings_document,
/// };
/// let cli_params = SettingsCatalogueParams {
///     storage_identifier: StorageIdentifier::Redb,
///     schema_version: StorageSchemaVersion::V1,
///     principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
///     idempotency_key,
///     fencing_token: None,
///     timestamp_product: timestamp_product.clone(),
///     policy_context: policy_context.clone(),
///     surface: SettingsSurfaceIdentifier::Cli,
///     authority_tier: IpcCallerAuthorityTier::ControlPrincipal,
///     principal: Some(principal.clone()),
///     confirmation_surface: None,
///     presence_proof: None,
/// };
/// let desktop_params = SettingsCatalogueParams {
///     storage_identifier: StorageIdentifier::Redb,
///     schema_version: StorageSchemaVersion::V1,
///     principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
///     idempotency_key,
///     fencing_token: None,
///     timestamp_product,
///     policy_context,
///     surface: SettingsSurfaceIdentifier::Desktop,
///     authority_tier: IpcCallerAuthorityTier::ControlPrincipal,
///     principal: Some(principal),
///     confirmation_surface: None,
///     presence_proof: None,
/// };
/// let req = QuerySchemaRequest {
///     category_filter: None,
///     exposure_filter: None,
/// };
/// let mut cx = Context::from_waker(Waker::noop());
///
/// // Act
/// let mut cli_fut = execute_settings_catalogue(
///     &deps,
///     cli_params,
///     SettingsCataloguePayload::QuerySchema(req),
/// );
/// let mut desktop_fut = execute_settings_catalogue(
///     &deps,
///     desktop_params,
///     SettingsCataloguePayload::QuerySchema(req),
/// );
/// let Poll::Ready(cli_res) = cli_fut.as_mut().poll(&mut cx) else {
///     return Err("future must resolve immediately".into());
/// };
/// let Poll::Ready(desktop_res) = desktop_fut.as_mut().poll(&mut cx) else {
///     return Err("future must resolve immediately".into());
/// };
///
/// // Assert
/// let SettingsCatalogueOutcome::Schema(cli_view) = cli_res? else {
///     return Err("expected Schema outcome".into());
/// };
/// let SettingsCatalogueOutcome::Schema(desktop_view) = desktop_res? else {
///     return Err("expected Schema outcome".into());
/// };
/// assert_eq!(cli_view, desktop_view);
/// assert_eq!(cli_view.total_declared_settings, SETTINGS_CATALOGUE_COUNT);
/// assert_eq!(cli_view.items.len(), SETTINGS_CATALOGUE_COUNT);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[must_use]
pub fn execute_settings_catalogue<'a>(
    deps: &'a SettingsCatalogueDeps,
    params: SettingsCatalogueParams,
    payload: SettingsCataloguePayload,
) -> SettingsCatalogueFuture<'a> {
    let operation = payload.operation_kind();
    let surface = params.surface;
    let run_key = encode_hex_prefix(params.idempotency_key.correlation_id());
    let stage_id = encode_hex_prefix(params.idempotency_key.stage_identity_digest());
    let span = tracing::info_span!(
        target: "settings_catalogue::catalogue",
        SETTINGS_CATALOGUE_SPAN_NAME,
        run_key = %run_key,
        stage_id = %stage_id,
        member_id = params.storage_identifier.name(),
        surface = surface.name(),
        operation = operation.name(),
        schema_version = params.schema_version.name(),
    );
    let started = Instant::now();
    Box::pin(
        async move {
            let result = run_settings_catalogue(deps, params, payload).await;
            emit_outcome_telemetry(operation, surface, started, &result);
            result
        }
        .instrument(span),
    )
}
