//! Unit tests for `storage-port` error propagation and corrupt/forbidden stored row detection
//! (`ST-03`, `ST-04`, `ST-08`, `IC-04`, `RO-05`).

#![allow(clippy::expect_used)]

use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ChildIdempotencyKeyParams, CompositeInputFingerprintParams, IdempotencyScopeKind,
    InputFingerprint,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use storage_port::call::{
    StorageCallDepsConstructorParamsOverrides, StorageCallParams, StorageRegisteredMemberOverrides,
    build_storage_call_deps, build_storage_registered_member, call_storage,
};
use storage_port::declaration::{
    MAX_TRANSACTION_OPERATIONS_U16, PrincipalScopedMetadataRecordView, STORAGE_BYTES64_WIDTH,
    StorageIdentifier, StoragePlanParams, StoragePlanParamsConstructorParams, StorageSchemaVersion,
    StorageStageOperationPlan, StorageTableId, StorageTableKeyView, StorageTableOperationView,
    StorageTableRecordView, StorageTableSchemaForm, StorageTransactionFencingView,
    StorageTransactionForm, StorageTransactionMode, StorageTransactionRequestConstructorParams,
    StorageTransactionRequestProduct, StorageTransactionRequestView,
};
use storage_port::error::{
    EmptyStorageUnconsumedInputsParams, PreCustodyMemberStorageErrorParams,
    ScopedStorageFailureContextParams, StorageDisposition, StorageError, StorageFailureContext,
    StorageFailureScope, StoragePreCustodyDisposition, StorageUnconsumedInputs,
};
use storage_port::port::{
    StorageInput, StorageInvocationEnvelope, StoragePayload, StorageTransactionInvocationInputs,
    StorageTransactionInvocationInputsParts,
};
use storage_port::port_substitute::{
    InMemoryStoragePortConstructorParamsOverrides, StorageOuterEdgePreCustodyFault,
    StorageSubstituteMemberError, StorageSubstituteServiceState, build_in_memory_storage_port,
};

use crate::declaration::{SettingIdentifier, SettingsSurfaceIdentifier};
use crate::error::{
    PreCustodyRecoverableStorageSource, PreCustodyStorageSettingsErrorParams,
    ScopedSettingsCatalogueFailureContextParams, SettingsBackupRefusalKind, SettingsCatalogueError,
    SettingsCatalogueFailureContext, SettingsCatalogueFailureScope, SettingsCatalogueRefusalKind,
    SettingsDocumentParseFailureKind, SettingsLocalRefusalCause, SettingsSingleUseRecoveryInput,
    StorageSettingsErrorParams,
};

use super::mock_deps::build_settings_storage_declaration;
use super::test::{
    arm_catalogue_telemetry, assert_default_nonce_recovered, default_presence_nonce_wrapper,
    expected_catalogue_local_error, params_with_presence, poll_ready, step_idempotency_key,
};
use super::{
    SETTINGS_CATALOGUE_FINGERPRINT_CUSTOMIZATION, SETTINGS_CATALOGUE_FINGERPRINT_KEY,
    SettingsCatalogueDepsOverrides, SettingsCataloguePayload, SettingsStorageKeyNamespace,
    build_read_effective_settings_request, build_settings_catalogue_deps,
    build_settings_catalogue_params, build_update_setting_request, execute_settings_catalogue,
};

fn seed_raw_settings_row(
    deps: &super::SettingsCatalogueDeps,
    key_bytes: [u8; STORAGE_BYTES64_WIDTH],
    raw_bytes: Vec<u8>,
) {
    let table_schema = StorageTableSchemaForm::Settings {
        schema_version: StorageSchemaVersion::V1,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
    };
    let tx_form = StorageTransactionForm::AtomicWrite { table_schema };
    let key = step_idempotency_key(99, 1_700_000_000_000).into_stage_idempotency_key();
    let fp = InputFingerprint::from_components(CompositeInputFingerprintParams {
        digest_key: SETTINGS_CATALOGUE_FINGERPRINT_KEY,
        customization: SETTINGS_CATALOGUE_FINGERPRINT_CUSTOMIZATION,
        public_input_bytes: &raw_bytes,
        secret_digests: &[],
    })
    .expect("fingerprint");
    let request =
        StorageTransactionRequestProduct::try_new(StorageTransactionRequestConstructorParams {
            form: tx_form,
            view: StorageTransactionRequestView {
                fencing: StorageTransactionFencingView::StageIdempotent {
                    idempotency_key: key,
                    input_fingerprint: fp,
                },
                operations: vec![StorageTableOperationView::UpsertRecord {
                    key: StorageTableKeyView::Bytes64Key(key_bytes),
                    record: StorageTableRecordView::PrincipalScopedMetadata(Box::new(
                        PrincipalScopedMetadataRecordView {
                            record_schema_version: StorageSchemaVersion::V1,
                            acting_principal: None,
                            recorded_at_unix_millis: 1_700_000_000_000,
                            canonical_data_bytes: raw_bytes,
                        },
                    )),
                }],
            },
        })
        .expect("tx request");
    let plan_params = StoragePlanParams::try_new(StoragePlanParamsConstructorParams {
        operation_plan: StorageStageOperationPlan::Transaction {
            expected_table_schema: table_schema,
            required_mode: StorageTransactionMode::ReadWriteAtomic,
            requires_fencing_token: false,
            max_batch_operations: MAX_TRANSACTION_OPERATIONS_U16,
        },
    })
    .expect("plan params");
    poll_ready(call_storage(
        &deps.storage_call_deps,
        StorageCallParams {
            identifier: StorageIdentifier::Redb,
            plan_params,
        },
        StoragePayload {
            idempotency_key: key,
            fencing_token: None,
            input_fingerprint: Some(fp),
            envelope: StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                StorageTransactionInvocationInputs::from_parts(
                    StorageTransactionInvocationInputsParts {
                        request,
                        attached_single_use_inputs: StorageUnconsumedInputs::from_empty(
                            EmptyStorageUnconsumedInputsParams,
                        ),
                    },
                ),
            )),
        },
    ))
    .expect("raw row seed must commit");
}

// Covers: ST-03, IC-04, RO-05, BRANCH-CATALOGUE-STORAGE-ERROR-PROPAGATED
// Contract: storage-port failures propagate unchanged inside SettingsCatalogueErrorCause::Storage preserving opaque StorageSubstituteMemberError downcasting, Error::source chain, table_id context, and pre-custody single-use recovery.
// Arrange: InMemoryStoragePort configured in OuterEdgePreCustodyFailure(PreEffectFailure, StoreUnavailable).
// Act: invoke ReadEffectiveSettings and UpdateSetting (with presence nonce) under armed telemetry capture.
// Assert: both return whole expected StorageFailure SettingsCatalogueError whose downcast_storage_member_source::<StorageSubstituteMemberError>() returns OuterEdgePreCustody(StoreUnavailable), Error::source() is Some, table_id is Some(Settings), and UpdateSetting recovers the presence nonce intact.
#[test]
fn storage_port_errors_propagate_opaque_member_source_and_pre_custody_recovery() {
    // Arrange
    let declaration = build_settings_storage_declaration();
    let faulted_port = Arc::new(build_in_memory_storage_port(
        InMemoryStoragePortConstructorParamsOverrides {
            declaration: Some(declaration.clone()),
            initial_state: Some(StorageSubstituteServiceState::OuterEdgePreCustodyFailure {
                disposition: StoragePreCustodyDisposition::PreEffectFailure,
                fault: StorageOuterEdgePreCustodyFault::StoreUnavailable,
            }),
        },
    ));
    let member = build_storage_registered_member(
        faulted_port,
        StorageRegisteredMemberOverrides {
            declaration: Some(declaration),
        },
    );
    let deps = build_settings_catalogue_deps(SettingsCatalogueDepsOverrides {
        storage_call_deps: Some(build_storage_call_deps(
            StorageCallDepsConstructorParamsOverrides {
                members: Some(vec![member]),
            },
        )),
        ..Default::default()
    });
    let read_params = build_settings_catalogue_params(Default::default());
    let read_key = read_params.idempotency_key;
    let write_params = params_with_presence(1, SettingsSurfaceIdentifier::Cli);
    let write_key = write_params.idempotency_key;
    let read_tx_form = StorageTransactionForm::ReadSnapshot {
        table_schema: StorageTableSchemaForm::Settings {
            schema_version: StorageSchemaVersion::V1,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        },
    };
    let expected_member = StorageSubstituteMemberError::OuterEdgePreCustody {
        fault: StorageOuterEdgePreCustodyFault::StoreUnavailable,
    };
    let read_child_key = read_key
        .into_stage_idempotency_key()
        .derive_child(ChildIdempotencyKeyParams {
            child_scope_kind: IdempotencyScopeKind::InnerFamilyCall,
            child_identity_label: b"read_effective:scan_settings:0",
            issued_at_unix_millis: read_key.issued_at_unix_millis(),
        })
        .expect("read child key");
    let write_child_key = write_key
        .into_stage_idempotency_key()
        .derive_child(ChildIdempotencyKeyParams {
            child_scope_kind: IdempotencyScopeKind::InnerFamilyCall,
            child_identity_label: b"mutate:scan_existing:0",
            issued_at_unix_millis: write_key.issued_at_unix_millis(),
        })
        .expect("write child key");
    let expected_read_err = SettingsCatalogueError::from_storage(StorageSettingsErrorParams {
        source: StorageError::from_pre_custody_member(PreCustodyMemberStorageErrorParams {
            disposition: StoragePreCustodyDisposition::PreEffectFailure,
            member_id: StorageIdentifier::Redb,
            source: Box::new(expected_member.clone()),
            context: Some(StorageFailureContext::from_scope(
                ScopedStorageFailureContextParams {
                    scope: StorageFailureScope::Transaction(read_tx_form),
                    stage_idempotency_key: Some(read_child_key),
                    fencing_token: None,
                },
            )),
            unconsumed_single_use_inputs: StorageUnconsumedInputs::from_empty(
                EmptyStorageUnconsumedInputsParams,
            ),
        }),
        context: Some(SettingsCatalogueFailureContext::from_scope(
            ScopedSettingsCatalogueFailureContextParams {
                scope: SettingsCatalogueFailureScope::Unscoped {
                    scope: None,
                    consent_item: None,
                    store_root: None,
                },
                surface: Some(SettingsSurfaceIdentifier::Cli),
                consent_operation: None,
                table_id: Some(StorageTableId::Settings),
                stage_idempotency_key: Some(read_key.into_stage_idempotency_key()),
                fencing_token: None,
            },
        )),
    });
    let expected_write_err =
        SettingsCatalogueError::from_pre_custody_storage(PreCustodyStorageSettingsErrorParams {
            pre_custody_storage: PreCustodyRecoverableStorageSource::Member(
                PreCustodyMemberStorageErrorParams {
                    disposition: StoragePreCustodyDisposition::PreEffectFailure,
                    member_id: StorageIdentifier::Redb,
                    source: Box::new(expected_member.clone()),
                    context: Some(StorageFailureContext::from_scope(
                        ScopedStorageFailureContextParams {
                            scope: StorageFailureScope::Transaction(read_tx_form),
                            stage_idempotency_key: Some(write_child_key),
                            fencing_token: None,
                        },
                    )),
                    unconsumed_single_use_inputs: StorageUnconsumedInputs::from_empty(
                        EmptyStorageUnconsumedInputsParams,
                    ),
                },
            ),
            context: Some(SettingsCatalogueFailureContext::from_scope(
                ScopedSettingsCatalogueFailureContextParams {
                    scope: SettingsCatalogueFailureScope::Unscoped {
                        scope: None,
                        consent_item: None,
                        store_root: None,
                    },
                    surface: Some(SettingsSurfaceIdentifier::Cli),
                    consent_operation: None,
                    table_id: Some(StorageTableId::Settings),
                    stage_idempotency_key: Some(write_key.into_stage_idempotency_key()),
                    fencing_token: None,
                },
            )),
            unconsumed_single_use_input: Some(
                SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(
                    default_presence_nonce_wrapper(),
                ),
            ),
        });
    let guard = arm_catalogue_telemetry();

    // Act
    let read_err = poll_ready(execute_settings_catalogue(
        &deps,
        read_params,
        SettingsCataloguePayload::ReadEffectiveSettings(build_read_effective_settings_request(
            Default::default(),
        )),
    ))
    .expect_err("faulted storage read must fail");
    let write_err = poll_ready(execute_settings_catalogue(
        &deps,
        write_params,
        SettingsCataloguePayload::UpdateSetting(build_update_setting_request(Default::default())),
    ))
    .expect_err("faulted storage write must fail");
    let captured = guard.finish();

    // Assert
    assert_eq!(read_err, expected_read_err);
    assert_eq!(write_err, expected_write_err);
    for err in [&read_err, &write_err] {
        assert_eq!(err.kind(), SettingsCatalogueRefusalKind::StorageFailure);
        assert_eq!(
            err.storage_disposition(),
            Some(StorageDisposition::PreEffectFailure)
        );
        assert_eq!(
            err.context().and_then(|c| c.table_id()),
            Some(StorageTableId::Settings)
        );
        assert!(err.source().is_some());
        assert_eq!(
            err.downcast_storage_member_source::<StorageSubstituteMemberError>(),
            Some(&expected_member)
        );
    }
    assert_default_nonce_recovered(write_err);
    assert_eq!(
        captured
            .events
            .iter()
            .filter(|e| e.field("outcome") == Some("err")
                && e.field("storage_disposition") == Some("pre_effect_failure"))
            .count(),
        2
    );
} // storage_port_errors_propagate_opaque_member_source_and_pre_custody_recovery

// Covers: ST-03, ST-04, ST-08, BRANCH-CATALOGUE-STORED-ROW-CORRUPT-OR-FORBIDDEN-REFUSED
// Contract: corrupt JSON, secret-bearing strings, or corrupt backup manifests in StorageTableId::Settings refuse fail-closed without echoing raw stored bytes or silently overwriting backups.
// Arrange: ActiveSettingEntry keys seeded with malformed JSON and a secret-bearing PEM payload, plus a BackupManifest key seeded with corrupt JSON ahead of UpdateSetting.
// Act: invoke ReadEffectiveSettings on the first two stores and UpdateSetting on the corrupt-manifest store.
// Assert: malformed JSON returns whole DocumentParseFailure(MalformedJsonSyntax), secret-bearing row returns SecretMaterialRefused without echoing secret markers, and corrupt backup manifest fails closed with BackupRecordMalformed preserving the presence nonce.
#[test]
fn corrupt_or_secret_bearing_stored_rows_are_refused_fail_closed() {
    // Arrange
    let mut key = [0_u8; STORAGE_BYTES64_WIDTH];
    key[0] = SettingsStorageKeyNamespace::ActiveSettingEntry.wire_code();
    key[1] = StorageSchemaVersion::V1.wire_code();
    key[2] = SettingIdentifier::UpstreamFallbackAllowed.wire_code();

    let deps_corrupt = build_settings_catalogue_deps(Default::default());
    seed_raw_settings_row(&deps_corrupt, key, b"{not valid json".to_vec());
    let params_corrupt = build_settings_catalogue_params(Default::default());
    let key_corrupt = params_corrupt.idempotency_key;

    let deps_secret = build_settings_catalogue_deps(Default::default());
    let secret_payload = br#"{"record_version":"v1","setting":"upstream_fallback_allowed","value":"-----BEGIN PRIVATE KEY-----LEAK_MARKER"}"#.to_vec();
    seed_raw_settings_row(&deps_secret, key, secret_payload);
    let params_secret = build_settings_catalogue_params(Default::default());
    let key_secret = params_secret.idempotency_key;

    let deps_corrupt_manifest = build_settings_catalogue_deps(Default::default());
    poll_ready(execute_settings_catalogue(
        &deps_corrupt_manifest,
        params_with_presence(1, SettingsSurfaceIdentifier::Cli),
        SettingsCataloguePayload::UpdateSetting(build_update_setting_request(Default::default())),
    ))
    .expect("initial seed update must succeed");
    let StorageTableKeyView::Bytes64Key(manifest_key) =
        super::SettingsBackupId::try_new(super::SettingsBackupIdConstructorParams { id: 1 })
            .expect("backup id 1")
            .to_manifest_key(StorageSchemaVersion::V1)
    else {
        panic!("expected Bytes64Key");
    };
    seed_raw_settings_row(&deps_corrupt_manifest, manifest_key, b"{corrupt".to_vec());
    let params_manifest = params_with_presence(2, SettingsSurfaceIdentifier::Cli);
    let key_manifest = params_manifest.idempotency_key;

    // Act
    let corrupt_err = poll_ready(execute_settings_catalogue(
        &deps_corrupt,
        params_corrupt,
        SettingsCataloguePayload::ReadEffectiveSettings(build_read_effective_settings_request(
            Default::default(),
        )),
    ))
    .expect_err("corrupt stored row must fail");
    let secret_err = poll_ready(execute_settings_catalogue(
        &deps_secret,
        params_secret,
        SettingsCataloguePayload::ReadEffectiveSettings(build_read_effective_settings_request(
            Default::default(),
        )),
    ))
    .expect_err("secret-bearing stored row must fail");
    let manifest_err = poll_ready(execute_settings_catalogue(
        &deps_corrupt_manifest,
        params_manifest,
        SettingsCataloguePayload::UpdateSetting(build_update_setting_request(Default::default())),
    ))
    .expect_err("corrupt backup manifest must fail closed during pre-apply backup scan");

    // Assert
    assert_eq!(
        corrupt_err,
        expected_catalogue_local_error(
            SettingsSurfaceIdentifier::Cli,
            None,
            Some(StorageTableId::Settings),
            key_corrupt,
            None,
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::MalformedJsonSyntax,
                setting: None,
            },
            None,
        )
    );
    assert_eq!(
        secret_err,
        expected_catalogue_local_error(
            SettingsSurfaceIdentifier::Cli,
            None,
            Some(StorageTableId::Settings),
            key_secret,
            None,
            SettingsLocalRefusalCause::SecretMaterialRefused {
                material_kind: None,
                custody_class: None,
            },
            None,
        )
    );
    assert!(!secret_err.to_string().contains("LEAK_MARKER"));
    assert_eq!(
        manifest_err,
        expected_catalogue_local_error(
            SettingsSurfaceIdentifier::Cli,
            None,
            Some(StorageTableId::Settings),
            key_manifest,
            None,
            SettingsLocalRefusalCause::BackupRestoreRefused {
                kind: SettingsBackupRefusalKind::BackupRecordMalformed,
                schema_version: Some(StorageSchemaVersion::V1),
            },
            Some(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(
                default_presence_nonce_wrapper(),
            )),
        )
    );
    assert_default_nonce_recovered(manifest_err);
} // corrupt_or_secret_bearing_stored_rows_are_refused_fail_closed
