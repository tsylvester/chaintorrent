//! Reusable `test-support` four-slot dependency/parameter builders (`SettingsCatalogueDepsOverrides`,
//! `build_settings_catalogue_deps`, `SettingsCatalogueParamsOverrides`, `build_settings_catalogue_params`)
//! wiring stateful `InMemoryStoragePort` + `ClockPortSubstitute`/`call_clock`, and standalone function mock
//! [`mock_execute_settings_catalogue`] for [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    FencingToken, build_execution_stage_idempotency_key,
};
use clock_port::call::{
    CallClockDeps, CallClockParams, CallClockPayload, WiredClockMember, call_clock,
};
use clock_port::declaration::{
    ClockAuthorityScope, ClockIdentifier, ClockRequestForm, ClockRequestProduct, ClockRequestView,
    ClockStagePlanParams, ClockTimestampProduct, EncodeClockRequestParams,
};
use clock_port::port::ClockInvocationEnvelope;
use clock_port::port_substitute::{
    ClockPortSubstituteConstructorParamsOverrides, build_clock_port_substitute,
};
use ipc_port::declaration::{IpcCallerAuthorityTier, IpcPresenceConfirmationSurface};
use protocol_products::deployment_identity::{
    PrincipalId, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
    build_principal_id,
};
use storage_port::call::{
    StorageCallDeps, StorageCallDepsConstructorParamsOverrides, StorageCallFn,
    StorageRegisteredMemberOverrides, build_storage_call_deps, build_storage_registered_member,
    call_storage,
};
use storage_port::declaration::{
    MAX_TRANSACTION_OPERATIONS_U16, StorageCheckpointForm, StorageCrashRepetitionBehavior,
    StorageCrossSlotRelation, StorageDeclaration, StorageDeclarationConstructorParams,
    StorageFinalityMode, StorageIdentifier, StorageInnerBackingKind, StorageRootIdentifier,
    StorageSchemaVersion, StorageTableSchemaForm, StorageTransactionForm,
};
use storage_port::port_substitute::{
    InMemoryStoragePortConstructorParamsOverrides, StorageSubstituteServiceState,
    build_in_memory_storage_port,
};

use crate::admission::{
    AdmitSettingsMutationFn, SettingsAdmissionDeps, SettingsAdmissionDepsOverrides,
    SettingsAdmissionPolicyContext, SettingsAdmissionPolicyContextConstructorParamsOverrides,
    admit_settings_mutation, build_settings_admission_deps,
    build_settings_admission_policy_context,
};
use crate::declaration::SettingsSurfaceIdentifier;
use crate::document_codec::{ImportSettingsDocumentFn, import_settings_document};
use crate::error::SettingsSingleUseRecoveryInput;

use super::interface::{
    SettingsCatalogueDeps, SettingsCatalogueFuture, SettingsCatalogueOutcome,
    SettingsCatalogueParams, SettingsCataloguePayload,
};
use super::mock::DEFAULT_CATALOGUE_UNIX_MILLIS;
use super::mock_views::{SettingsSchemaViewOverrides, build_settings_schema_view};

/// Builds a six-store-root `StorageDeclaration` covering `Settings`, `ConsentTrace`, all transaction forms,
/// and all checkpoint/migration forms across every `StorageRootIdentifier::ALL` at `StorageSchemaVersion::V1`.
pub(super) fn build_settings_storage_declaration() -> StorageDeclaration {
    let scoped_store_roots: BTreeSet<StorageRootIdentifier> =
        StorageRootIdentifier::ALL.into_iter().collect();
    let mut accepted_table_schemas = BTreeSet::new();
    let mut accepted_transaction_forms = BTreeSet::new();
    for principal_id_form in PrincipalIdFormDescriptor::ALL {
        for table_schema in [
            StorageTableSchemaForm::Settings {
                schema_version: StorageSchemaVersion::V1,
                principal_id_form,
            },
            StorageTableSchemaForm::ConsentTrace {
                schema_version: StorageSchemaVersion::V1,
                principal_id_form,
            },
        ] {
            accepted_table_schemas.insert(table_schema);
            accepted_transaction_forms
                .insert(StorageTransactionForm::ReadSnapshot { table_schema });
            accepted_transaction_forms.insert(StorageTransactionForm::AtomicWrite { table_schema });
            accepted_transaction_forms
                .insert(StorageTransactionForm::LeaseFencedAtomicWrite { table_schema });
        }
    }
    let mut accepted_checkpoint_forms = BTreeSet::new();
    for store_root in StorageRootIdentifier::ALL {
        accepted_checkpoint_forms.insert(StorageCheckpointForm::CreateCheckpoint {
            store_root,
            schema_version: StorageSchemaVersion::V1,
        });
        accepted_checkpoint_forms.insert(StorageCheckpointForm::VerifyCheckpoint {
            store_root,
            schema_version: StorageSchemaVersion::V1,
        });
        accepted_checkpoint_forms.insert(StorageCheckpointForm::PrepareMigration {
            store_root,
            source_version: StorageSchemaVersion::V1,
            target_version: StorageSchemaVersion::V1,
        });
        accepted_checkpoint_forms.insert(StorageCheckpointForm::CommitMigration {
            store_root,
            source_version: StorageSchemaVersion::V1,
            target_version: StorageSchemaVersion::V1,
        });
        accepted_checkpoint_forms.insert(StorageCheckpointForm::RollbackCheckpoint {
            store_root,
            target_version: StorageSchemaVersion::V1,
        });
    }
    StorageDeclaration::try_new(StorageDeclarationConstructorParams {
        member_id: StorageIdentifier::Redb,
        scoped_store_roots,
        accepted_table_schemas,
        accepted_transaction_forms,
        accepted_checkpoint_forms,
        min_retained_schema_version: StorageSchemaVersion::V1,
        max_supported_schema_version: StorageSchemaVersion::V1,
        max_operations_per_transaction: MAX_TRANSACTION_OPERATIONS_U16,
        cross_slot_relations: StorageCrossSlotRelation::ALL.into_iter().collect(),
        inner_backing: StorageInnerBackingKind::ScopedFilesystem,
        performs_irreversible_effect: true,
        finality_mode: Some(StorageFinalityMode::Compensable),
        crash_repetition: StorageCrashRepetitionBehavior::AcidRollbackAndKeyIdempotent,
        can_raise_post_admission_refusal: true,
        refusal_can_follow_own_effect: false,
    })
    .expect("settings-catalogue six-root StorageDeclaration satisfies all declaration invariants")
}

/// Samples a real `WallClock` [`ClockTimestampProduct`] from [`clock_port::port_substitute::ClockPortSubstitute`] through [`call_clock`].
pub(super) fn sample_wall_clock_timestamp_via_substitute(
    wall_unix_millis: u64,
    idempotency_key: ExecutionStageIdempotencyKey,
) -> ClockTimestampProduct {
    let substitute = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
        initial_wall_unix_millis: Some(wall_unix_millis),
        ..Default::default()
    });
    let declaration = substitute.declaration().clone();
    let call_deps = CallClockDeps {
        members: BTreeMap::from([(
            ClockIdentifier::OsClock,
            WiredClockMember {
                declaration,
                port: Box::new(substitute),
            },
        )]),
    };
    let request = ClockRequestProduct::encode(EncodeClockRequestParams {
        form: ClockRequestForm::WallClockSample,
        view: ClockRequestView::WallClockSample,
    })
    .expect("WallClockSample encodes infallibly");
    let mut fut = call_clock(
        &call_deps,
        CallClockParams {
            identifier: ClockIdentifier::OsClock,
            plan_params: ClockStagePlanParams {
                required_authority_scope: ClockAuthorityScope::WallClockReadOnly,
                requested_form: ClockRequestForm::WallClockSample,
            },
        },
        CallClockPayload {
            idempotency_key: idempotency_key.into_stage_idempotency_key(),
            envelope: ClockInvocationEnvelope::Fresh(request),
        },
    );
    let mut cx = Context::from_waker(Waker::noop());
    let ready = match fut.as_mut().poll(&mut cx) {
        Poll::Ready(result) => Some(result),
        Poll::Pending => None,
    };
    ready
        .expect("ClockPortSubstitute future must resolve immediately")
        .expect("ClockPortSubstitute WallClockSample must succeed")
}

/// Optional field overrides for [`build_settings_catalogue_deps`].
#[derive(Clone, Debug, Default)]
pub struct SettingsCatalogueDepsOverrides {
    /// Optional replacement `storage-port` collaborator table.
    pub storage_call_deps: Option<StorageCallDeps>,
    /// Optional replacement `storage-port` family call entrypoint.
    pub call_storage: Option<StorageCallFn>,
    /// Optional replacement admission dependency bundle.
    pub admission_deps: Option<SettingsAdmissionDeps>,
    /// Optional replacement settings admission entrypoint.
    pub admit_settings_mutation: Option<AdmitSettingsMutationFn>,
    /// Optional replacement JSON settings document import entrypoint.
    pub import_document: Option<ImportSettingsDocumentFn>,
}

/// Builds valid [`SettingsCatalogueDeps`] wiring an operational six-root [`storage_port::port_substitute::InMemoryStoragePort`]
/// alongside real [`call_storage`], [`admit_settings_mutation`], and [`import_settings_document`].
#[must_use]
pub fn build_settings_catalogue_deps(
    overrides: SettingsCatalogueDepsOverrides,
) -> SettingsCatalogueDeps {
    SettingsCatalogueDeps {
        storage_call_deps: overrides.storage_call_deps.unwrap_or_else(|| {
            let declaration = build_settings_storage_declaration();
            let port = Arc::new(build_in_memory_storage_port(
                InMemoryStoragePortConstructorParamsOverrides {
                    declaration: Some(declaration.clone()),
                    initial_state: Some(StorageSubstituteServiceState::Operational {
                        initial_fencing_floor: None,
                    }),
                },
            ));
            let member = build_storage_registered_member(
                port,
                StorageRegisteredMemberOverrides {
                    declaration: Some(declaration),
                },
            );
            build_storage_call_deps(StorageCallDepsConstructorParamsOverrides {
                members: Some(vec![member]),
            })
        }),
        call_storage: overrides.call_storage.unwrap_or(call_storage),
        admission_deps: overrides.admission_deps.unwrap_or_else(|| {
            build_settings_admission_deps(SettingsAdmissionDepsOverrides::default())
        }),
        admit_settings_mutation: overrides
            .admit_settings_mutation
            .unwrap_or(admit_settings_mutation),
        import_document: overrides
            .import_document
            .unwrap_or(import_settings_document),
    }
}

/// Optional field overrides for [`build_settings_catalogue_params`].
#[derive(Debug, Default)]
pub struct SettingsCatalogueParamsOverrides {
    /// Optional replacement target `storage-port` member identifier.
    pub storage_identifier: Option<StorageIdentifier>,
    /// Optional replacement active storage schema version.
    pub schema_version: Option<StorageSchemaVersion>,
    /// Optional replacement principal-identifier form descriptor.
    pub principal_id_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement execution stage idempotency key.
    pub idempotency_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement lease fencing token.
    pub fencing_token: Option<Option<FencingToken>>,
    /// Optional replacement `WallClock` `ClockTimestampProduct`.
    pub timestamp_product: Option<ClockTimestampProduct>,
    /// Optional replacement baseline admission policy context.
    pub policy_context: Option<SettingsAdmissionPolicyContext>,
    /// Optional replacement control surface.
    pub surface: Option<SettingsSurfaceIdentifier>,
    /// Optional replacement caller authority tier.
    pub authority_tier: Option<IpcCallerAuthorityTier>,
    /// Optional replacement authenticated control principal.
    pub principal: Option<Option<PrincipalId>>,
    /// Optional replacement daemon confirmation surface.
    pub confirmation_surface: Option<Option<IpcPresenceConfirmationSurface>>,
    /// Optional replacement move-only single-use proof.
    pub presence_proof: Option<Option<SettingsSingleUseRecoveryInput>>,
}

/// Builds valid move-only [`SettingsCatalogueParams`] sampling a `WallClock` [`ClockTimestampProduct`] through
/// [`clock_port::port_substitute::ClockPortSubstitute`] and [`call_clock`] aligned with `idempotency_key` and `policy_context`.
#[must_use]
pub fn build_settings_catalogue_params(
    overrides: SettingsCatalogueParamsOverrides,
) -> SettingsCatalogueParams {
    let idempotency_key = overrides.idempotency_key.unwrap_or_else(|| {
        build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                issued_at_unix_millis: Some(DEFAULT_CATALOGUE_UNIX_MILLIS),
                ..Default::default()
            },
        )
    });
    let fencing_token = overrides.fencing_token.unwrap_or(None);
    let timestamp_product = overrides.timestamp_product.unwrap_or_else(|| {
        sample_wall_clock_timestamp_via_substitute(
            idempotency_key.issued_at_unix_millis(),
            idempotency_key,
        )
    });
    let policy_context = overrides.policy_context.unwrap_or_else(|| {
        build_settings_admission_policy_context(
            SettingsAdmissionPolicyContextConstructorParamsOverrides {
                stage_idempotency_key: Some(Some(idempotency_key.into_stage_idempotency_key())),
                fencing_token: Some(fencing_token),
                ..Default::default()
            },
        )
    });
    let principal_id_form = overrides
        .principal_id_form
        .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20);
    SettingsCatalogueParams {
        storage_identifier: overrides
            .storage_identifier
            .unwrap_or(StorageIdentifier::Redb),
        schema_version: overrides.schema_version.unwrap_or(StorageSchemaVersion::V1),
        principal_id_form,
        idempotency_key,
        fencing_token,
        timestamp_product,
        policy_context,
        surface: overrides.surface.unwrap_or(SettingsSurfaceIdentifier::Cli),
        authority_tier: overrides
            .authority_tier
            .unwrap_or(IpcCallerAuthorityTier::ControlPrincipal),
        principal: overrides.principal.unwrap_or_else(|| {
            Some(build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(principal_id_form),
                view: None,
            }))
        }),
        confirmation_surface: overrides.confirmation_surface.unwrap_or(None),
        presence_proof: overrides.presence_proof.unwrap_or(None),
    }
}

/// Standalone function mock matching [`super::ExecuteSettingsCatalogueFn`], returning built defaults.
#[must_use]
pub fn mock_execute_settings_catalogue<'a>(
    _deps: &'a SettingsCatalogueDeps,
    _params: SettingsCatalogueParams,
    _payload: SettingsCataloguePayload,
) -> SettingsCatalogueFuture<'a> {
    Box::pin(async move {
        Ok(SettingsCatalogueOutcome::Schema(
            build_settings_schema_view(SettingsSchemaViewOverrides::default()),
        ))
    })
}
