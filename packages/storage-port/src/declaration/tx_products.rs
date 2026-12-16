//! Form encoders (`try_new`), receipt decoders (`decode_receipt`), and `keyed_digest` implementations for
//! [`StorageTransactionRequestProduct`] and [`StorageTransactionResponseProduct`].

use super::interface::{
    MAX_SNAPSHOT_RETURNED_RECORDS, MAX_STORAGE_TRANSACTION_REQUEST_ENCODED_BYTES,
    MAX_STORAGE_TRANSACTION_RESPONSE_ENCODED_BYTES, MAX_TRANSACTION_OPERATIONS,
    MAX_TRANSACTION_OPERATIONS_U16, MIN_STORAGE_UNIX_MILLIS, StorageDeclarationError,
    StorageProductKind, StorageRecordOperationKind, StorageTableId,
};
use super::interface_forms::{StorageTransactionForm, StorageTransactionResultForm};
use super::interface_products::{
    DecodeStorageTransactionRequestParams, DecodeStorageTransactionRequestReturn,
    DecodeStorageTransactionRequestSuccessReturn, DecodeStorageTransactionResponseParams,
    DecodeStorageTransactionResponseReturn, DecodeStorageTransactionResponseSuccessReturn,
    InternalFencingViewReturn, InternalKeyedEntryViewReturn, InternalOperationViewReturn,
    StorageKeyedRecordEntryView, StorageProductKeyedDigestParams, StorageProductKeyedDigestReturn,
    StorageTableOperationView, StorageTransactionFencingView,
    StorageTransactionRequestConstructorParams, StorageTransactionRequestProduct,
    StorageTransactionRequestTryNewReturn, StorageTransactionRequestView,
    StorageTransactionResponseConstructorParams, StorageTransactionResponseProduct,
    StorageTransactionResponseTryNewReturn, StorageTransactionResponseView,
};
use super::tx_validation::{
    validate_fencing_matches_tx_form, validate_key_for_table_schema,
    validate_operation_for_tx_form, validate_record_for_table_schema,
};
use super::wire_codec::{
    FENCING_TAG_LEASE_FENCED, FENCING_TAG_READ_ONLY, FENCING_TAG_STAGE_IDEMPOTENT, FrameReader,
    FrameWriter, compute_storage_product_keyed_digest,
};

impl FrameReader<'_> {
    pub(super) fn read_table_operation(&mut self) -> InternalOperationViewReturn {
        let kind = StorageRecordOperationKind::try_from_wire_code(self.read_u8()?)?;
        match kind {
            StorageRecordOperationKind::GetByKey => Ok(StorageTableOperationView::GetByKey {
                key: self.read_table_key()?,
            }),
            StorageRecordOperationKind::RangeScan => {
                let start_key_inclusive = self.read_table_key()?;
                let end_key_inclusive = self.read_table_key()?;
                let max_records = self.read_u16_be()?;
                Ok(StorageTableOperationView::RangeScan {
                    start_key_inclusive,
                    end_key_inclusive,
                    max_records,
                })
            }
            StorageRecordOperationKind::UpsertRecord => {
                let key = self.read_table_key()?;
                let record = self.read_table_record()?;
                Ok(StorageTableOperationView::UpsertRecord { key, record })
            }
            StorageRecordOperationKind::CompareAndSwapRecord => {
                let key = self.read_table_key()?;
                let expected_existing = self.read_optional_table_record()?;
                let replacement = self.read_table_record()?;
                Ok(StorageTableOperationView::CompareAndSwapRecord {
                    key,
                    expected_existing,
                    replacement,
                })
            }
            StorageRecordOperationKind::DeleteByKey => Ok(StorageTableOperationView::DeleteByKey {
                key: self.read_table_key()?,
            }),
        }
    }

    pub(super) fn read_keyed_record_entry(&mut self) -> InternalKeyedEntryViewReturn {
        let key = self.read_table_key()?;
        let record = self.read_table_record()?;
        Ok(StorageKeyedRecordEntryView { key, record })
    }

    pub(super) fn read_fencing_view(&mut self) -> InternalFencingViewReturn {
        match self.read_u8()? {
            FENCING_TAG_READ_ONLY => Ok(StorageTransactionFencingView::ReadOnly),
            FENCING_TAG_STAGE_IDEMPOTENT => {
                let idempotency_key = self.read_stage_idempotency_key()?;
                let input_fingerprint = self.read_input_fingerprint()?;
                Ok(StorageTransactionFencingView::StageIdempotent {
                    idempotency_key,
                    input_fingerprint,
                })
            }
            FENCING_TAG_LEASE_FENCED => {
                let idempotency_key = self.read_stage_idempotency_key()?;
                let fencing_token = self.read_fencing_token()?;
                let input_fingerprint = self.read_input_fingerprint()?;
                Ok(StorageTransactionFencingView::LeaseFenced {
                    idempotency_key,
                    fencing_token,
                    input_fingerprint,
                })
            }
            0_u8 | 4_u8..=u8::MAX => Err(StorageDeclarationError::MalformedCanonicalFrame),
        }
    }
}

impl StorageTransactionRequestProduct {
    /// Validates fencing, batch, key, record, and `SW-05` invariants and serializes a `V1`-prefixed canonical byte frame.
    pub fn try_new(
        params: StorageTransactionRequestConstructorParams,
    ) -> StorageTransactionRequestTryNewReturn {
        validate_fencing_matches_tx_form(params.form, &params.view.fencing)?;
        if params.view.operations.is_empty() {
            return Err(StorageDeclarationError::EmptyTransactionOperations);
        }
        if params.view.operations.len() > MAX_TRANSACTION_OPERATIONS {
            return Err(
                StorageDeclarationError::TransactionOperationsExceedMaximum {
                    actual_count: params.view.operations.len(),
                    max_count: MAX_TRANSACTION_OPERATIONS,
                },
            );
        }
        for op in &params.view.operations {
            validate_operation_for_tx_form(params.form, op)?;
        }

        let mut writer = FrameWriter::with_v1_header(
            params.form.wire_code(),
            MAX_STORAGE_TRANSACTION_REQUEST_ENCODED_BYTES,
        );
        writer.write_fencing_view(&params.view.fencing)?;
        let op_count = u16::try_from(params.view.operations.len())
            .map_err(|_| StorageDeclarationError::MalformedCanonicalFrame)?;
        writer.write_u16_be(op_count)?;
        for op in &params.view.operations {
            writer.write_table_operation(op)?;
        }
        let canonical_bytes = writer.finish()?;
        Ok(Self {
            form: params.form,
            canonical_bytes,
        })
    }

    /// Reads the closed [`StorageTransactionForm`] by value.
    #[must_use]
    pub const fn form(&self) -> StorageTransactionForm {
        self.form
    }

    /// Receipt-decoder conformance check validating `accepted_form`, `V1` framing, transaction invariants, and canonical re-encoding.
    pub fn decode_receipt(
        &self,
        params: DecodeStorageTransactionRequestParams,
    ) -> DecodeStorageTransactionRequestReturn {
        if self.form != params.accepted_form {
            return Err(StorageDeclarationError::FormDescriptorMismatch);
        }
        let mut reader = FrameReader::open_versioned_body(
            &self.canonical_bytes,
            MAX_STORAGE_TRANSACTION_REQUEST_ENCODED_BYTES,
        )?;
        let wire_form = StorageTransactionForm::try_from_wire_code(reader.read_u8()?)?;
        if wire_form != params.accepted_form {
            return Err(StorageDeclarationError::MalformedCanonicalFrame);
        }
        let fencing = reader.read_fencing_view()?;
        let op_count = usize::from(reader.read_u16_be()?);
        if op_count == 0 {
            return Err(StorageDeclarationError::EmptyTransactionOperations);
        }
        if op_count > MAX_TRANSACTION_OPERATIONS {
            return Err(
                StorageDeclarationError::TransactionOperationsExceedMaximum {
                    actual_count: op_count,
                    max_count: MAX_TRANSACTION_OPERATIONS,
                },
            );
        }
        let mut operations = Vec::with_capacity(op_count);
        for _ in 0..op_count {
            operations.push(reader.read_table_operation()?);
        }
        reader.finish()?;

        let view = StorageTransactionRequestView {
            fencing,
            operations,
        };
        let reencoded = Self::try_new(StorageTransactionRequestConstructorParams {
            form: params.accepted_form,
            view: view.clone(),
        })?;
        if reencoded.canonical_bytes != self.canonical_bytes {
            return Err(StorageDeclarationError::NonCanonicalReencoding);
        }
        Ok(DecodeStorageTransactionRequestSuccessReturn { view })
    }

    /// Computes a domain-separated `64`-byte `NIST SP 800-185` `KMAC256` fingerprint without exposing private wire bytes.
    pub fn keyed_digest(
        &self,
        params: StorageProductKeyedDigestParams<'_>,
    ) -> StorageProductKeyedDigestReturn {
        compute_storage_product_keyed_digest(
            StorageProductKind::TransactionRequest,
            self.form.wire_code(),
            &self.canonical_bytes,
            params,
        )
    }
}

const RESPONSE_ARM_SNAPSHOT: u8 = 1_u8;
const RESPONSE_ARM_COMMITTED_WRITE: u8 = 2_u8;

impl StorageTransactionResponseProduct {
    /// Validates snapshot key ordering or write-commit receipt bounds and serializes a `V1`-prefixed canonical byte frame.
    pub fn try_new(
        params: StorageTransactionResponseConstructorParams,
    ) -> StorageTransactionResponseTryNewReturn {
        let mut writer = FrameWriter::with_v1_header(
            params.form.wire_code(),
            MAX_STORAGE_TRANSACTION_RESPONSE_ENCODED_BYTES,
        );
        match (params.form, &params.view) {
            (
                StorageTransactionResultForm::SnapshotRecords { table_schema },
                StorageTransactionResponseView::SnapshotRecords { records },
            ) => {
                if records.len() > MAX_SNAPSHOT_RETURNED_RECORDS {
                    return Err(StorageDeclarationError::SnapshotRecordCountExceedsMaximum {
                        actual_count: records.len(),
                        max_count: MAX_SNAPSHOT_RETURNED_RECORDS,
                    });
                }
                let mut prev_sort_bytes: Option<Vec<u8>> = None;
                for entry in records {
                    validate_key_for_table_schema(table_schema, &entry.key)?;
                    validate_record_for_table_schema(table_schema, &entry.key, &entry.record)?;
                    let sort_bytes = entry.key.canonical_sort_bytes()?;
                    if let Some(ref prev) = prev_sort_bytes
                        && prev >= &sort_bytes
                    {
                        return Err(StorageDeclarationError::NonAscendingSnapshotRecordKeys);
                    }
                    prev_sort_bytes = Some(sort_bytes);
                }
                writer.write_u8(RESPONSE_ARM_SNAPSHOT)?;
                let count_u16 = u16::try_from(records.len())
                    .map_err(|_| StorageDeclarationError::MalformedCanonicalFrame)?;
                writer.write_u16_be(count_u16)?;
                for entry in records {
                    writer.write_table_key(&entry.key)?;
                    writer.write_table_record(&entry.record)?;
                }
            }
            (
                StorageTransactionResultForm::CommittedWriteReceipt {
                    table_schema,
                    fenced,
                },
                StorageTransactionResponseView::CommittedWrite {
                    applied_operation_count,
                    committed_at_unix_millis,
                    authoritative_fencing_token,
                    retained_holding_kind,
                },
            ) => {
                if !(1_u16..=MAX_TRANSACTION_OPERATIONS_U16).contains(applied_operation_count) {
                    return Err(StorageDeclarationError::InvalidCommittedWriteReceipt);
                }
                if *committed_at_unix_millis < MIN_STORAGE_UNIX_MILLIS {
                    return Err(StorageDeclarationError::ZeroUnixMillisTimestamp);
                }
                if authoritative_fencing_token.is_some() != fenced {
                    return Err(StorageDeclarationError::InvalidCommittedWriteReceipt);
                }
                if retained_holding_kind.is_some()
                    && table_schema.table_id() != StorageTableId::CiphertextIndex
                {
                    return Err(StorageDeclarationError::InvalidCommittedWriteReceipt);
                }
                writer.write_u8(RESPONSE_ARM_COMMITTED_WRITE)?;
                writer.write_u16_be(*applied_operation_count)?;
                writer.write_u64_be(*committed_at_unix_millis)?;
                writer.write_optional_fencing_token(*authoritative_fencing_token)?;
                match retained_holding_kind {
                    None => writer.write_bool(false)?,
                    Some(kind) => {
                        writer.write_bool(true)?;
                        writer.write_u8(kind.wire_code())?;
                    }
                }
            }
            (
                StorageTransactionResultForm::SnapshotRecords { .. },
                StorageTransactionResponseView::CommittedWrite { .. },
            )
            | (
                StorageTransactionResultForm::CommittedWriteReceipt { .. },
                StorageTransactionResponseView::SnapshotRecords { .. },
            ) => {
                return Err(StorageDeclarationError::FormDescriptorMismatch);
            }
        }
        let canonical_bytes = writer.finish()?;
        Ok(Self {
            form: params.form,
            canonical_bytes,
        })
    }

    /// Reads the closed [`StorageTransactionResultForm`] by value.
    #[must_use]
    pub const fn form(&self) -> StorageTransactionResultForm {
        self.form
    }

    /// Receipt-decoder conformance check enforcing form equality, request-form inheritance, `V1` framing, and canonical re-encoding.
    pub fn decode_receipt(
        &self,
        params: DecodeStorageTransactionResponseParams,
    ) -> DecodeStorageTransactionResponseReturn {
        if self.form != params.accepted_form {
            return Err(StorageDeclarationError::FormDescriptorMismatch);
        }
        if let Some(request_form) = params.expected_request_form
            && StorageTransactionResultForm::from_request_form(request_form) != params.accepted_form
        {
            return Err(StorageDeclarationError::OutputFormInheritanceMismatch);
        }
        let mut reader = FrameReader::open_versioned_body(
            &self.canonical_bytes,
            MAX_STORAGE_TRANSACTION_RESPONSE_ENCODED_BYTES,
        )?;
        let wire_form = StorageTransactionResultForm::try_from_wire_code(reader.read_u8()?)?;
        if wire_form != params.accepted_form {
            return Err(StorageDeclarationError::MalformedCanonicalFrame);
        }
        let view = match reader.read_u8()? {
            RESPONSE_ARM_SNAPSHOT => {
                let count = usize::from(reader.read_u16_be()?);
                if count > MAX_SNAPSHOT_RETURNED_RECORDS {
                    return Err(StorageDeclarationError::SnapshotRecordCountExceedsMaximum {
                        actual_count: count,
                        max_count: MAX_SNAPSHOT_RETURNED_RECORDS,
                    });
                }
                let mut records = Vec::with_capacity(count);
                for _ in 0..count {
                    records.push(reader.read_keyed_record_entry()?);
                }
                StorageTransactionResponseView::SnapshotRecords { records }
            }
            RESPONSE_ARM_COMMITTED_WRITE => {
                let applied_operation_count = reader.read_u16_be()?;
                let committed_at_unix_millis = reader.read_u64_be()?;
                let authoritative_fencing_token = reader.read_optional_fencing_token()?;
                let retained_holding_kind = reader.read_optional_holding_kind()?;
                StorageTransactionResponseView::CommittedWrite {
                    applied_operation_count,
                    committed_at_unix_millis,
                    authoritative_fencing_token,
                    retained_holding_kind,
                }
            }
            0_u8 | 3_u8..=u8::MAX => return Err(StorageDeclarationError::MalformedCanonicalFrame),
        };
        reader.finish()?;

        let reencoded = Self::try_new(StorageTransactionResponseConstructorParams {
            form: params.accepted_form,
            view: view.clone(),
        })?;
        if reencoded.canonical_bytes != self.canonical_bytes {
            return Err(StorageDeclarationError::NonCanonicalReencoding);
        }
        Ok(DecodeStorageTransactionResponseSuccessReturn { view })
    }

    /// Computes a domain-separated `64`-byte `NIST SP 800-185` `KMAC256` fingerprint without exposing private wire bytes.
    pub fn keyed_digest(
        &self,
        params: StorageProductKeyedDigestParams<'_>,
    ) -> StorageProductKeyedDigestReturn {
        compute_storage_product_keyed_digest(
            StorageProductKind::TransactionResponse,
            self.form.wire_code(),
            &self.canonical_bytes,
            params,
        )
    }
}
