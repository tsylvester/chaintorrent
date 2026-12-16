//! Domain validators checking table keys, table records, `SW-05` multi-homed ciphertext and CAS invariants,
//! transaction fencing headers, and per-record operations against [`StorageTableSchemaForm`] and
//! [`StorageTransactionForm`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, DeploymentIdReceiptParams, EntitlementIdReceiptParams,
    IntervalIndexReceiptParams, ParameterSetDigestFormDescriptor, ParameterSetDigestReceiptParams,
    PrincipalIdReceiptParams,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{
    DecodeSwarmLocatorParams, SwarmLocatorScope, SwarmLocatorTargetView,
};

use super::interface::{
    InternalUnitReturn, MAX_HELD_SIDECARS_PER_CIPHERTEXT, MAX_LOCATORS_PER_CIPHERTEXT,
    MAX_SNAPSHOT_RETURNED_RECORDS, MAX_STORED_OBJECT_BYTES, MAX_TABLE_RECORD_VALUE_BYTES,
    MIN_STORAGE_UNIX_MILLIS, STORAGE_BYTES64_WIDTH, StorageDeclarationError, StorageTableId,
};
use super::interface_forms::{StorageTableSchemaForm, StorageTransactionForm};
use super::interface_products::{
    StorageTableKeyView, StorageTableOperationView, StorageTableRecordView,
    StorageTransactionFencingView,
};

pub(super) fn validate_key_for_table_schema(
    table_schema: StorageTableSchemaForm,
    key: &StorageTableKeyView,
) -> InternalUnitReturn {
    match (table_schema, key) {
        (
            StorageTableSchemaForm::CiphertextIndex { scheme_id, .. },
            StorageTableKeyView::CiphertextRoot(root),
        ) => {
            if root.scheme_id() != scheme_id {
                return Err(StorageDeclarationError::KeyDoesNotMatchTableSchema);
            }
            Ok(())
        }
        (StorageTableSchemaForm::CasIndex { .. }, StorageTableKeyView::CasAssetRoot(root)) => {
            if root.scheme_id() != CommitmentSchemeId::CtMerkle512_4kV1 {
                return Err(StorageDeclarationError::CasIndexRequiresCtMerkle512 {
                    actual_scheme_id: root.scheme_id(),
                });
            }
            Ok(())
        }
        (
            StorageTableSchemaForm::Entitlements {
                entitlement_id_form,
                ..
            },
            StorageTableKeyView::Entitlement(entitlement_id),
        ) => {
            entitlement_id
                .decode_receipt(EntitlementIdReceiptParams {
                    accepted_form: entitlement_id_form,
                })
                .map_err(StorageDeclarationError::DeploymentIdentity)?;
            Ok(())
        }
        (
            StorageTableSchemaForm::Settings { .. }
            | StorageTableSchemaForm::ConsentTrace { .. }
            | StorageTableSchemaForm::Jobs { .. }
            | StorageTableSchemaForm::Resolutions { .. }
            | StorageTableSchemaForm::Requests { .. }
            | StorageTableSchemaForm::Independence { .. }
            | StorageTableSchemaForm::StateViews { .. }
            | StorageTableSchemaForm::Health { .. },
            StorageTableKeyView::Bytes64Key(bytes),
        ) => {
            if *bytes == [0_u8; STORAGE_BYTES64_WIDTH] {
                return Err(StorageDeclarationError::AllZeroBytes64Value);
            }
            Ok(())
        }
        (
            StorageTableSchemaForm::CiphertextIndex { .. },
            StorageTableKeyView::CasAssetRoot(_)
            | StorageTableKeyView::Entitlement(_)
            | StorageTableKeyView::Bytes64Key(_),
        )
        | (
            StorageTableSchemaForm::CasIndex { .. },
            StorageTableKeyView::CiphertextRoot(_)
            | StorageTableKeyView::Entitlement(_)
            | StorageTableKeyView::Bytes64Key(_),
        )
        | (
            StorageTableSchemaForm::Entitlements { .. },
            StorageTableKeyView::CiphertextRoot(_)
            | StorageTableKeyView::CasAssetRoot(_)
            | StorageTableKeyView::Bytes64Key(_),
        )
        | (
            StorageTableSchemaForm::Settings { .. }
            | StorageTableSchemaForm::ConsentTrace { .. }
            | StorageTableSchemaForm::Jobs { .. }
            | StorageTableSchemaForm::Resolutions { .. }
            | StorageTableSchemaForm::Requests { .. }
            | StorageTableSchemaForm::Independence { .. }
            | StorageTableSchemaForm::StateViews { .. }
            | StorageTableSchemaForm::Health { .. },
            StorageTableKeyView::CiphertextRoot(_)
            | StorageTableKeyView::CasAssetRoot(_)
            | StorageTableKeyView::Entitlement(_),
        ) => Err(StorageDeclarationError::KeyDoesNotMatchTableSchema),
    }
}

pub(super) fn validate_record_for_table_schema(
    table_schema: StorageTableSchemaForm,
    key: &StorageTableKeyView,
    record: &StorageTableRecordView,
) -> InternalUnitReturn {
    match (table_schema, record) {
        (
            StorageTableSchemaForm::CiphertextIndex {
                scheme_id,
                locator_kind,
                ..
            },
            StorageTableRecordView::CiphertextHolding(rec),
        ) => {
            let StorageTableKeyView::CiphertextRoot(ciphertext_root) = key else {
                return Err(StorageDeclarationError::KeyDoesNotMatchTableSchema);
            };
            if rec.ciphertext_byte_length == 0
                || rec.ciphertext_byte_length > MAX_STORED_OBJECT_BYTES
            {
                return Err(StorageDeclarationError::ObjectByteLengthExceedsMaximum {
                    actual_bytes: rec.ciphertext_byte_length,
                    max_bytes: MAX_STORED_OBJECT_BYTES,
                });
            }
            if let Some(ref dep_id) = rec.deployment_id {
                dep_id
                    .decode_receipt(DeploymentIdReceiptParams {
                        accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                    })
                    .map_err(StorageDeclarationError::DeploymentIdentity)?;
            }
            if rec.locators.is_empty() || rec.locators.len() > MAX_LOCATORS_PER_CIPHERTEXT {
                return Err(StorageDeclarationError::InvalidCiphertextLocatorCount {
                    actual_count: rec.locators.len(),
                    max_count: MAX_LOCATORS_PER_CIPHERTEXT,
                });
            }
            for (idx, locator) in rec.locators.iter().enumerate() {
                let loc_form = locator.form();
                if loc_form.scheme_id() != scheme_id
                    || loc_form.locator_kind() != locator_kind
                    || loc_form.scope() == SwarmLocatorScope::DeploymentSidecar
                {
                    return Err(StorageDeclarationError::DuplicateOrMismatchedCiphertextLocator);
                }
                let decoded_loc = locator
                    .decode_receipt(DecodeSwarmLocatorParams {
                        accepted_form: loc_form,
                    })
                    .map_err(StorageDeclarationError::SwarmLocators)?;
                match decoded_loc.view.target {
                    SwarmLocatorTargetView::RootOnly { object_root } => {
                        if object_root != *ciphertext_root {
                            return Err(
                                StorageDeclarationError::DuplicateOrMismatchedCiphertextLocator,
                            );
                        }
                    }
                    SwarmLocatorTargetView::DeploymentCiphertext {
                        ref deployment_id,
                        object_root,
                    } => {
                        if object_root != *ciphertext_root {
                            return Err(
                                StorageDeclarationError::DuplicateOrMismatchedCiphertextLocator,
                            );
                        }
                        if let Some(ref expected_dep) = rec.deployment_id
                            && deployment_id != expected_dep
                        {
                            return Err(
                                StorageDeclarationError::DuplicateOrMismatchedCiphertextLocator,
                            );
                        }
                    }
                    SwarmLocatorTargetView::DeploymentSidecar { .. } => {
                        return Err(
                            StorageDeclarationError::DuplicateOrMismatchedCiphertextLocator,
                        );
                    }
                }
                if rec.locators[..idx].contains(locator) {
                    return Err(StorageDeclarationError::DuplicateOrMismatchedCiphertextLocator);
                }
            }
            if rec.held_sidecars.len() > MAX_HELD_SIDECARS_PER_CIPHERTEXT {
                return Err(StorageDeclarationError::HeldSidecarsExceedMaximum {
                    actual_count: rec.held_sidecars.len(),
                    max_count: MAX_HELD_SIDECARS_PER_CIPHERTEXT,
                });
            }
            let mut seen_param_digests = BTreeSet::new();
            for sidecar in &rec.held_sidecars {
                let ps_view = sidecar
                    .parameter_set_digest
                    .decode_receipt(ParameterSetDigestReceiptParams {
                        accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                    })
                    .map_err(StorageDeclarationError::DeploymentIdentity)?;
                if sidecar.sidecar_root.scheme_id() != scheme_id
                    || !seen_param_digests.insert(ps_view.bytes)
                {
                    return Err(StorageDeclarationError::DuplicateOrMismatchedSidecarBinding);
                }
            }
            Ok(())
        }
        (StorageTableSchemaForm::CasIndex { .. }, StorageTableRecordView::CasIndex(rec)) => {
            if rec.tarball_byte_length == 0 || rec.tarball_byte_length > MAX_STORED_OBJECT_BYTES {
                return Err(StorageDeclarationError::ObjectByteLengthExceedsMaximum {
                    actual_bytes: rec.tarball_byte_length,
                    max_bytes: MAX_STORED_OBJECT_BYTES,
                });
            }
            if rec.integrity_digest == [0_u8; STORAGE_BYTES64_WIDTH] {
                return Err(StorageDeclarationError::AllZeroBytes64Value);
            }
            if rec.last_used_unix_millis < MIN_STORAGE_UNIX_MILLIS {
                return Err(StorageDeclarationError::ZeroUnixMillisTimestamp);
            }
            Ok(())
        }
        (StorageTableSchemaForm::Entitlements { .. }, StorageTableRecordView::Entitlement(rec)) => {
            rec.parameter_set_digest
                .decode_receipt(ParameterSetDigestReceiptParams {
                    accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                })
                .map_err(StorageDeclarationError::DeploymentIdentity)?;
            rec.interval_index
                .decode_receipt(IntervalIndexReceiptParams {
                    accepted_form: rec.interval_index.form_descriptor(),
                })
                .map_err(StorageDeclarationError::DeploymentIdentity)?;
            if rec.envelope_digest == [0_u8; STORAGE_BYTES64_WIDTH]
                || rec.custody_envelope_slot_digest == [0_u8; STORAGE_BYTES64_WIDTH]
            {
                return Err(StorageDeclarationError::AllZeroBytes64Value);
            }
            Ok(())
        }
        (
            StorageTableSchemaForm::Settings {
                schema_version,
                principal_id_form,
            }
            | StorageTableSchemaForm::ConsentTrace {
                schema_version,
                principal_id_form,
            },
            StorageTableRecordView::PrincipalScopedMetadata(rec),
        ) => {
            if rec.record_schema_version != schema_version {
                return Err(StorageDeclarationError::RecordDoesNotMatchTableSchema);
            }
            if let Some(ref principal) = rec.acting_principal {
                principal
                    .decode_receipt(PrincipalIdReceiptParams {
                        accepted_form: principal_id_form,
                    })
                    .map_err(StorageDeclarationError::DeploymentIdentity)?;
            }
            if rec.recorded_at_unix_millis < MIN_STORAGE_UNIX_MILLIS {
                return Err(StorageDeclarationError::ZeroUnixMillisTimestamp);
            }
            if rec.canonical_data_bytes.is_empty()
                || rec.canonical_data_bytes.len() > MAX_TABLE_RECORD_VALUE_BYTES
            {
                return Err(StorageDeclarationError::RecordPayloadLengthOutOfBounds {
                    actual_bytes: rec.canonical_data_bytes.len(),
                    max_bytes: MAX_TABLE_RECORD_VALUE_BYTES,
                });
            }
            Ok(())
        }
        (
            StorageTableSchemaForm::Jobs { schema_version }
            | StorageTableSchemaForm::Resolutions { schema_version }
            | StorageTableSchemaForm::Requests { schema_version }
            | StorageTableSchemaForm::Independence { schema_version }
            | StorageTableSchemaForm::StateViews { schema_version }
            | StorageTableSchemaForm::Health { schema_version },
            StorageTableRecordView::TransactionalMetadata(rec),
        ) => {
            let table_id = table_schema.table_id();
            if rec.record_schema_version != schema_version
                || rec.settlement_tier.is_some() != (table_id == StorageTableId::StateViews)
                || (table_id != StorageTableId::Jobs && rec.stage_idempotency_key.is_some())
            {
                return Err(StorageDeclarationError::RecordDoesNotMatchTableSchema);
            }
            if rec.updated_at_unix_millis < MIN_STORAGE_UNIX_MILLIS {
                return Err(StorageDeclarationError::ZeroUnixMillisTimestamp);
            }
            if rec.canonical_data_bytes.is_empty()
                || rec.canonical_data_bytes.len() > MAX_TABLE_RECORD_VALUE_BYTES
            {
                return Err(StorageDeclarationError::RecordPayloadLengthOutOfBounds {
                    actual_bytes: rec.canonical_data_bytes.len(),
                    max_bytes: MAX_TABLE_RECORD_VALUE_BYTES,
                });
            }
            Ok(())
        }
        (
            StorageTableSchemaForm::CiphertextIndex { .. },
            StorageTableRecordView::CasIndex(_)
            | StorageTableRecordView::Entitlement(_)
            | StorageTableRecordView::PrincipalScopedMetadata(_)
            | StorageTableRecordView::TransactionalMetadata(_),
        )
        | (
            StorageTableSchemaForm::CasIndex { .. },
            StorageTableRecordView::CiphertextHolding(_)
            | StorageTableRecordView::Entitlement(_)
            | StorageTableRecordView::PrincipalScopedMetadata(_)
            | StorageTableRecordView::TransactionalMetadata(_),
        )
        | (
            StorageTableSchemaForm::Entitlements { .. },
            StorageTableRecordView::CiphertextHolding(_)
            | StorageTableRecordView::CasIndex(_)
            | StorageTableRecordView::PrincipalScopedMetadata(_)
            | StorageTableRecordView::TransactionalMetadata(_),
        )
        | (
            StorageTableSchemaForm::Settings { .. } | StorageTableSchemaForm::ConsentTrace { .. },
            StorageTableRecordView::CiphertextHolding(_)
            | StorageTableRecordView::CasIndex(_)
            | StorageTableRecordView::Entitlement(_)
            | StorageTableRecordView::TransactionalMetadata(_),
        )
        | (
            StorageTableSchemaForm::Jobs { .. }
            | StorageTableSchemaForm::Resolutions { .. }
            | StorageTableSchemaForm::Requests { .. }
            | StorageTableSchemaForm::Independence { .. }
            | StorageTableSchemaForm::StateViews { .. }
            | StorageTableSchemaForm::Health { .. },
            StorageTableRecordView::CiphertextHolding(_)
            | StorageTableRecordView::CasIndex(_)
            | StorageTableRecordView::Entitlement(_)
            | StorageTableRecordView::PrincipalScopedMetadata(_),
        ) => Err(StorageDeclarationError::RecordDoesNotMatchTableSchema),
    }
}

pub(super) fn validate_fencing_matches_tx_form(
    form: StorageTransactionForm,
    fencing: &StorageTransactionFencingView,
) -> InternalUnitReturn {
    match (form, fencing) {
        (StorageTransactionForm::ReadSnapshot { .. }, StorageTransactionFencingView::ReadOnly)
        | (
            StorageTransactionForm::AtomicWrite { .. },
            StorageTransactionFencingView::StageIdempotent { .. },
        )
        | (
            StorageTransactionForm::LeaseFencedAtomicWrite { .. },
            StorageTransactionFencingView::LeaseFenced { .. },
        ) => Ok(()),
        (
            StorageTransactionForm::ReadSnapshot { .. },
            StorageTransactionFencingView::StageIdempotent { .. }
            | StorageTransactionFencingView::LeaseFenced { .. },
        )
        | (
            StorageTransactionForm::AtomicWrite { .. },
            StorageTransactionFencingView::ReadOnly
            | StorageTransactionFencingView::LeaseFenced { .. },
        )
        | (
            StorageTransactionForm::LeaseFencedAtomicWrite { .. },
            StorageTransactionFencingView::ReadOnly
            | StorageTransactionFencingView::StageIdempotent { .. },
        ) => Err(StorageDeclarationError::FencingModeMismatch),
    }
}

pub(super) fn validate_operation_for_tx_form(
    form: StorageTransactionForm,
    operation: &StorageTableOperationView,
) -> InternalUnitReturn {
    if !form.mode().mutates_state() && operation.operation_kind().is_mutation() {
        return Err(StorageDeclarationError::MutationInReadOnlySnapshot);
    }
    let table_schema = form.table_schema();
    match operation {
        StorageTableOperationView::GetByKey { key }
        | StorageTableOperationView::DeleteByKey { key } => {
            validate_key_for_table_schema(table_schema, key)
        }
        StorageTableOperationView::RangeScan {
            start_key_inclusive,
            end_key_inclusive,
            max_records,
        } => {
            validate_key_for_table_schema(table_schema, start_key_inclusive)?;
            validate_key_for_table_schema(table_schema, end_key_inclusive)?;
            if *max_records == 0 || usize::from(*max_records) > MAX_SNAPSHOT_RETURNED_RECORDS {
                return Err(StorageDeclarationError::InvalidRangeScanBounds);
            }
            let start_bytes = start_key_inclusive.canonical_sort_bytes()?;
            let end_bytes = end_key_inclusive.canonical_sort_bytes()?;
            if start_bytes > end_bytes {
                return Err(StorageDeclarationError::InvalidRangeScanBounds);
            }
            Ok(())
        }
        StorageTableOperationView::UpsertRecord { key, record } => {
            validate_key_for_table_schema(table_schema, key)?;
            validate_record_for_table_schema(table_schema, key, record)
        }
        StorageTableOperationView::CompareAndSwapRecord {
            key,
            expected_existing,
            replacement,
        } => {
            validate_key_for_table_schema(table_schema, key)?;
            if let Some(expected) = expected_existing {
                validate_record_for_table_schema(table_schema, key, expected)?;
            }
            validate_record_for_table_schema(table_schema, key, replacement)
        }
    }
}
