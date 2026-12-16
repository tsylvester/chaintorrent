//! Form encoders (`try_new`), receipt decoders (`decode_receipt`), `keyed_digest`, single-use `commit`,
//! move-only unconsumed recovery, and diagnostic implementations for [`SingleUseStorageCheckpointTicket`],
//! [`StorageCheckpointRequestProduct`], [`StorageCheckpointInvocationInputs`], and
//! [`StorageCheckpointResponseProduct`].

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::single_use_wrapper::{
    ReceiptInspectionParams, SingleUseCommitParams, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapper, SingleUseWrapperConstructorParams,
};

use super::interface::{
    MAX_CHECKPOINT_TABLE_SCHEMAS, MAX_STORAGE_CHECKPOINT_REQUEST_ENCODED_BYTES,
    MAX_STORAGE_CHECKPOINT_RESPONSE_ENCODED_BYTES, MIN_STORAGE_UNIX_MILLIS,
    SINGLE_USE_CHECKPOINT_TICKET_ENCODED_BYTES, STORAGE_BYTES64_WIDTH,
    STORAGE_PRESENCE_NONCE_BYTES, StorageDeclarationError, StorageEncodingVersion,
    StorageProductKind, StorageRootIdentifier, StorageSchemaVersion,
};
use super::interface_forms::{
    StorageCheckpointForm, StorageCheckpointResultForm, StorageTableSchemaForm,
};
use super::interface_products::{
    DecodeSingleUseStorageCheckpointTicketParams, DecodeSingleUseStorageCheckpointTicketReturn,
    DecodeStorageCheckpointRequestParams, DecodeStorageCheckpointRequestReturn,
    DecodeStorageCheckpointRequestSuccessReturn, DecodeStorageCheckpointResponseParams,
    DecodeStorageCheckpointResponseReturn, DecodeStorageCheckpointResponseSuccessReturn,
    SingleUseCheckpointTicketCommitErrorState, SingleUseCheckpointTicketView,
    SingleUseStorageCheckpointTicket, SingleUseStorageCheckpointTicketCommitError,
    SingleUseStorageCheckpointTicketCommitOutcome, SingleUseStorageCheckpointTicketCommitReturn,
    SingleUseStorageCheckpointTicketConstructorParams,
    SingleUseStorageCheckpointTicketTryNewReturn, StorageCheckpointInvocationInputs,
    StorageCheckpointRequestConstructorParams, StorageCheckpointRequestProduct,
    StorageCheckpointRequestTryNewReturn, StorageCheckpointRequestView,
    StorageCheckpointResponseConstructorParams, StorageCheckpointResponseProduct,
    StorageCheckpointResponseTryNewReturn, StorageCheckpointResponseView,
    StorageProductKeyedDigestParams, StorageProductKeyedDigestReturn,
    ValidateCheckpointInvocationReturn, ValidatedCheckpointInvocationView,
};
use super::wire_codec::{FrameReader, FrameWriter, compute_storage_product_keyed_digest};

impl SingleUseStorageCheckpointTicket {
    /// Validates and canonically encodes a `109`-byte `V1`-prefixed schema-migration ticket into move-only [`SingleUseWrapper`] custody.
    pub fn try_new(
        params: SingleUseStorageCheckpointTicketConstructorParams,
    ) -> SingleUseStorageCheckpointTicketTryNewReturn {
        let Some(single_use_form) = params.checkpoint_form.single_use_ticket_form() else {
            return Err(StorageDeclarationError::CheckpointFormDisallowsSingleUseTicket);
        };
        if params.view.presence_nonce == [0_u8; STORAGE_PRESENCE_NONCE_BYTES] {
            return Err(StorageDeclarationError::AllZeroPresenceNonce);
        }
        if params.view.migration_target_commitment == [0_u8; STORAGE_BYTES64_WIDTH] {
            return Err(StorageDeclarationError::AllZeroBytes64Value);
        }
        if params.view.issued_at_unix_millis < MIN_STORAGE_UNIX_MILLIS {
            return Err(StorageDeclarationError::ZeroUnixMillisTimestamp);
        }

        let mut payload = Vec::with_capacity(SINGLE_USE_CHECKPOINT_TICKET_ENCODED_BYTES);
        payload.push(StorageEncodingVersion::V1.wire_code());
        payload.push(params.checkpoint_form.wire_code());
        payload.push(params.checkpoint_form.store_root().wire_code());
        payload.push(
            params
                .checkpoint_form
                .source_or_active_version()
                .wire_code(),
        );
        payload.push(params.checkpoint_form.target_version().wire_code());
        payload.extend_from_slice(&params.view.presence_nonce);
        payload.extend_from_slice(&params.view.migration_target_commitment);
        payload.extend_from_slice(&params.view.issued_at_unix_millis.to_be_bytes());

        let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
            form_descriptor: single_use_form,
            material: SingleUseMaterial::Public(payload),
        })
        .map_err(StorageDeclarationError::SingleUseWrapper)?;

        Ok(Self {
            checkpoint_form: params.checkpoint_form,
            wrapper,
        })
    }

    /// Reads the closed [`StorageCheckpointForm`] without consuming `self` or reading wrapped bytes.
    #[must_use]
    pub const fn checkpoint_form(&self) -> StorageCheckpointForm {
        self.checkpoint_form
    }

    /// Reads the underlying [`SingleUseFormDescriptor`] without consuming `self` or reading wrapped bytes.
    #[must_use]
    pub const fn single_use_form_descriptor(&self) -> SingleUseFormDescriptor {
        self.wrapper.form_descriptor()
    }

    /// Borrow-only receipt-decoder conformance check returning [`SingleUseCheckpointTicketView`] without consuming `self`.
    pub fn decode_receipt(
        &self,
        params: DecodeSingleUseStorageCheckpointTicketParams,
    ) -> DecodeSingleUseStorageCheckpointTicketReturn {
        if self.checkpoint_form != params.accepted_form {
            return Err(StorageDeclarationError::FormDescriptorMismatch);
        }
        let Some(single_use_form) = params.accepted_form.single_use_ticket_form() else {
            return Err(StorageDeclarationError::CheckpointFormDisallowsSingleUseTicket);
        };
        let bytes = self
            .wrapper
            .inspect_for_receipt(ReceiptInspectionParams {
                accepted_form: single_use_form,
            })
            .map_err(StorageDeclarationError::SingleUseWrapper)?;
        if bytes.len() != SINGLE_USE_CHECKPOINT_TICKET_ENCODED_BYTES {
            return Err(StorageDeclarationError::MalformedCanonicalFrame);
        }
        let version_byte = *bytes
            .first()
            .ok_or(StorageDeclarationError::EmptyCanonicalEncoding)?;
        if StorageEncodingVersion::try_from_wire_code(version_byte).is_err() {
            return Err(StorageDeclarationError::UnsupportedEncodingVersion {
                wire_code: version_byte,
            });
        }
        let decoded_form = StorageCheckpointForm::try_from_wire_code(bytes[1])?;
        let decoded_root = StorageRootIdentifier::try_from_wire_code(bytes[2])?;
        let decoded_source_ver = StorageSchemaVersion::try_from_wire_code(bytes[3])?;
        let decoded_target_ver = StorageSchemaVersion::try_from_wire_code(bytes[4])?;
        if decoded_form != params.accepted_form
            || decoded_root != params.accepted_form.store_root()
            || decoded_source_ver != params.accepted_form.source_or_active_version()
            || decoded_target_ver != params.accepted_form.target_version()
        {
            return Err(StorageDeclarationError::MalformedCanonicalFrame);
        }

        let mut presence_nonce = [0_u8; STORAGE_PRESENCE_NONCE_BYTES];
        presence_nonce.copy_from_slice(
            bytes
                .get(5..37)
                .ok_or(StorageDeclarationError::MalformedCanonicalFrame)?,
        );
        if presence_nonce == [0_u8; STORAGE_PRESENCE_NONCE_BYTES] {
            return Err(StorageDeclarationError::AllZeroPresenceNonce);
        }

        let mut migration_target_commitment = [0_u8; STORAGE_BYTES64_WIDTH];
        migration_target_commitment.copy_from_slice(
            bytes
                .get(37..101)
                .ok_or(StorageDeclarationError::MalformedCanonicalFrame)?,
        );
        if migration_target_commitment == [0_u8; STORAGE_BYTES64_WIDTH] {
            return Err(StorageDeclarationError::AllZeroBytes64Value);
        }

        let mut ts_bytes = [0_u8; 8];
        ts_bytes.copy_from_slice(
            bytes
                .get(101..109)
                .ok_or(StorageDeclarationError::MalformedCanonicalFrame)?,
        );
        let issued_at_unix_millis = u64::from_be_bytes(ts_bytes);
        if issued_at_unix_millis < MIN_STORAGE_UNIX_MILLIS {
            return Err(StorageDeclarationError::ZeroUnixMillisTimestamp);
        }

        Ok(SingleUseCheckpointTicketView {
            presence_nonce,
            migration_target_commitment,
            issued_at_unix_millis,
        })
    }

    /// Borrow-only domain-separated `64`-byte `KMAC256` fingerprinter.
    pub fn keyed_digest(
        &self,
        params: StorageProductKeyedDigestParams<'_>,
    ) -> StorageProductKeyedDigestReturn {
        compute_storage_product_keyed_digest(
            StorageProductKind::SingleUseCheckpointTicket,
            self.checkpoint_form.wire_code(),
            self.wrapper.expose_secret_bytes(),
            params,
        )
    }

    /// Consumes `self` once under `params.mode`, returning [`SingleUseStorageCheckpointTicketCommitOutcome`] or preserving unconsumed `self` on refusal.
    pub fn commit(
        self,
        params: SingleUseCommitParams,
    ) -> SingleUseStorageCheckpointTicketCommitReturn {
        let ticket_view = match self.decode_receipt(DecodeSingleUseStorageCheckpointTicketParams {
            accepted_form: self.checkpoint_form,
        }) {
            Ok(view) => view,
            Err(reason) => {
                return Err(SingleUseStorageCheckpointTicketCommitError {
                    inner: Box::new(SingleUseCheckpointTicketCommitErrorState {
                        reason,
                        unconsumed: self,
                    }),
                });
            }
        };
        let Self {
            checkpoint_form,
            wrapper,
        } = self;
        match wrapper.commit(params) {
            Ok(commit_receipt) => Ok(SingleUseStorageCheckpointTicketCommitOutcome {
                commit_receipt,
                checkpoint_form,
                ticket_view,
            }),
            Err(commit_error) => {
                let reason = StorageDeclarationError::SingleUseWrapper(commit_error.reason);
                let unconsumed_wrapper = commit_error.into_unconsumed();
                Err(SingleUseStorageCheckpointTicketCommitError {
                    inner: Box::new(SingleUseCheckpointTicketCommitErrorState {
                        reason,
                        unconsumed: Self {
                            checkpoint_form,
                            wrapper: unconsumed_wrapper,
                        },
                    }),
                })
            }
        }
    }
}

impl Debug for SingleUseStorageCheckpointTicket {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SingleUseStorageCheckpointTicket")
            .field("checkpoint_form", &self.checkpoint_form)
            .field("wrapper", &self.wrapper)
            .finish()
    }
}

impl Display for SingleUseStorageCheckpointTicket {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SingleUseStorageCheckpointTicket(form={}, wrapper={})",
            self.checkpoint_form.name(),
            self.wrapper
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for SingleUseStorageCheckpointTicket {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.checkpoint_form
            .wire_code()
            .ct_eq(&other.checkpoint_form.wire_code())
            & self.wrapper.ct_eq(&other.wrapper)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SingleUseStorageCheckpointTicket {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SingleUseStorageCheckpointTicket {}

impl SingleUseStorageCheckpointTicketCommitError {
    /// Borrows the secret-free [`StorageDeclarationError`] explaining why consumption was refused.
    #[must_use]
    pub const fn reason(&self) -> &StorageDeclarationError {
        &self.inner.reason
    }

    /// Recovers the intact unconsumed move-only [`SingleUseStorageCheckpointTicket`] by move.
    #[must_use]
    pub fn into_unconsumed(self) -> SingleUseStorageCheckpointTicket {
        self.inner.unconsumed
    }
}

impl Debug for SingleUseStorageCheckpointTicketCommitError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SingleUseStorageCheckpointTicketCommitError")
            .field("reason", &self.inner.reason)
            .field("unconsumed", &self.inner.unconsumed)
            .finish()
    }
}

impl Display for SingleUseStorageCheckpointTicketCommitError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "single-use storage checkpoint ticket commit refused ({}): {}",
            self.inner.unconsumed, self.inner.reason
        )
    }
}

impl Error for SingleUseStorageCheckpointTicketCommitError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.inner.reason)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SingleUseStorageCheckpointTicketCommitError {
    fn eq(&self, other: &Self) -> bool {
        self.inner.reason == other.inner.reason && self.inner.unconsumed == other.inner.unconsumed
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SingleUseStorageCheckpointTicketCommitError {}

impl StorageCheckpointRequestProduct {
    /// Validates checkpoint digest, timestamp, and `BTreeSet` table-schema invariants and serializes a `V1`-prefixed canonical frame.
    pub fn try_new(
        params: StorageCheckpointRequestConstructorParams,
    ) -> StorageCheckpointRequestTryNewReturn {
        if params.view.checkpoint_id_bytes64 == [0_u8; STORAGE_BYTES64_WIDTH] {
            return Err(StorageDeclarationError::AllZeroBytes64Value);
        }
        if params.view.requested_at_unix_millis < MIN_STORAGE_UNIX_MILLIS {
            return Err(StorageDeclarationError::ZeroUnixMillisTimestamp);
        }
        let expected_ver = params.form.source_or_active_version();
        if params.view.table_schemas.is_empty()
            || params.view.table_schemas.len() > MAX_CHECKPOINT_TABLE_SCHEMAS
            || params
                .view
                .table_schemas
                .iter()
                .any(|schema| schema.schema_version() != expected_ver)
        {
            return Err(StorageDeclarationError::InvalidCheckpointTableSchemaList);
        }

        let mut writer = FrameWriter::with_v1_header(
            params.form.wire_code(),
            MAX_STORAGE_CHECKPOINT_REQUEST_ENCODED_BYTES,
        );
        writer.write_stage_idempotency_key(&params.view.idempotency_key)?;
        writer.write_optional_fencing_token(params.view.fencing_token)?;
        writer.write_input_fingerprint(&params.view.input_fingerprint)?;
        writer.write_raw_slice(&params.view.checkpoint_id_bytes64)?;
        writer.write_u64_be(params.view.requested_at_unix_millis)?;
        let table_count = u16::try_from(params.view.table_schemas.len())
            .map_err(|_| StorageDeclarationError::MalformedCanonicalFrame)?;
        writer.write_u16_be(table_count)?;
        for schema in &params.view.table_schemas {
            writer.write_u8(schema.wire_code())?;
        }
        let canonical_bytes = writer.finish()?;
        Ok(Self {
            form: params.form,
            canonical_bytes,
        })
    }

    /// Reads the closed [`StorageCheckpointForm`] by value.
    #[must_use]
    pub const fn form(&self) -> StorageCheckpointForm {
        self.form
    }

    /// Receipt-decoder conformance check validating `accepted_form`, `V1` framing, ascending unique `table_schemas`, and canonical re-encoding.
    pub fn decode_receipt(
        &self,
        params: DecodeStorageCheckpointRequestParams,
    ) -> DecodeStorageCheckpointRequestReturn {
        if self.form != params.accepted_form {
            return Err(StorageDeclarationError::FormDescriptorMismatch);
        }
        let mut reader = FrameReader::open_versioned_body(
            &self.canonical_bytes,
            MAX_STORAGE_CHECKPOINT_REQUEST_ENCODED_BYTES,
        )?;
        let wire_form = StorageCheckpointForm::try_from_wire_code(reader.read_u8()?)?;
        if wire_form != params.accepted_form {
            return Err(StorageDeclarationError::MalformedCanonicalFrame);
        }
        let idempotency_key = reader.read_stage_idempotency_key()?;
        let fencing_token = reader.read_optional_fencing_token()?;
        let input_fingerprint = reader.read_input_fingerprint()?;
        let checkpoint_id_bytes64 = reader.read_fixed::<STORAGE_BYTES64_WIDTH>()?;
        let requested_at_unix_millis = reader.read_u64_be()?;
        let table_count = usize::from(reader.read_u16_be()?);
        if table_count == 0 || table_count > MAX_CHECKPOINT_TABLE_SCHEMAS {
            return Err(StorageDeclarationError::InvalidCheckpointTableSchemaList);
        }
        let mut table_schemas = BTreeSet::new();
        let mut prev_code = 0_u8;
        for _ in 0..table_count {
            let code = reader.read_u8()?;
            let schema = StorageTableSchemaForm::try_from_wire_code(code)?;
            if code <= prev_code || !table_schemas.insert(schema) {
                return Err(StorageDeclarationError::InvalidCheckpointTableSchemaList);
            }
            prev_code = code;
        }
        reader.finish()?;

        let view = StorageCheckpointRequestView {
            idempotency_key,
            fencing_token,
            input_fingerprint,
            checkpoint_id_bytes64,
            requested_at_unix_millis,
            table_schemas,
        };
        let reencoded = Self::try_new(StorageCheckpointRequestConstructorParams {
            form: params.accepted_form,
            view: view.clone(),
        })?;
        if reencoded.canonical_bytes != self.canonical_bytes {
            return Err(StorageDeclarationError::NonCanonicalReencoding);
        }
        Ok(DecodeStorageCheckpointRequestSuccessReturn { view })
    }

    /// Computes a domain-separated `64`-byte `NIST SP 800-185` `KMAC256` fingerprint without exposing private wire bytes.
    pub fn keyed_digest(
        &self,
        params: StorageProductKeyedDigestParams<'_>,
    ) -> StorageProductKeyedDigestReturn {
        compute_storage_product_keyed_digest(
            StorageProductKind::CheckpointRequest,
            self.form.wire_code(),
            &self.canonical_bytes,
            params,
        )
    }
}

impl StorageCheckpointInvocationInputs {
    /// Borrow-only receipt conformance check over `request` and `migration_ticket` without consuming `self.migration_ticket`.
    pub fn validate_for_form(
        &self,
        accepted_form: StorageCheckpointForm,
    ) -> ValidateCheckpointInvocationReturn {
        let request_decoded = self
            .request
            .decode_receipt(DecodeStorageCheckpointRequestParams { accepted_form })?;
        let ticket_view = if accepted_form.requires_single_use_ticket() {
            let Some(ref ticket) = self.migration_ticket else {
                return Err(StorageDeclarationError::MissingRequiredMigrationTicket);
            };
            Some(
                ticket.decode_receipt(DecodeSingleUseStorageCheckpointTicketParams {
                    accepted_form,
                })?,
            )
        } else {
            if self.migration_ticket.is_some() {
                return Err(StorageDeclarationError::UnexpectedMigrationTicket);
            }
            None
        };
        Ok(ValidatedCheckpointInvocationView {
            request_view: request_decoded.view,
            ticket_view,
        })
    }
}

impl Debug for StorageCheckpointInvocationInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StorageCheckpointInvocationInputs")
            .field("request_form", &self.request.form())
            .field("migration_ticket", &self.migration_ticket)
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for StorageCheckpointInvocationInputs {
    fn eq(&self, other: &Self) -> bool {
        self.request == other.request && self.migration_ticket == other.migration_ticket
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for StorageCheckpointInvocationInputs {}

impl StorageCheckpointResponseProduct {
    /// Validates checkpoint/state digests, timestamp, and verified table counts (`1..=17`) and serializes a `V1`-prefixed canonical frame.
    pub fn try_new(
        params: StorageCheckpointResponseConstructorParams,
    ) -> StorageCheckpointResponseTryNewReturn {
        if params.view.checkpoint_id_bytes64 == [0_u8; STORAGE_BYTES64_WIDTH]
            || params.view.state_digest_bytes64 == [0_u8; STORAGE_BYTES64_WIDTH]
        {
            return Err(StorageDeclarationError::AllZeroBytes64Value);
        }
        if params.view.completed_at_unix_millis < MIN_STORAGE_UNIX_MILLIS {
            return Err(StorageDeclarationError::ZeroUnixMillisTimestamp);
        }
        if params.view.verified_table_count == 0
            || usize::from(params.view.verified_table_count) > MAX_CHECKPOINT_TABLE_SCHEMAS
        {
            return Err(StorageDeclarationError::InvalidCheckpointResponseReceipt);
        }

        let mut writer = FrameWriter::with_v1_header(
            params.form.wire_code(),
            MAX_STORAGE_CHECKPOINT_RESPONSE_ENCODED_BYTES,
        );
        writer.write_raw_slice(&params.view.checkpoint_id_bytes64)?;
        writer.write_u64_be(params.view.completed_at_unix_millis)?;
        writer.write_optional_fencing_token(params.view.authoritative_fencing_token)?;
        writer.write_u16_be(params.view.verified_table_count)?;
        writer.write_raw_slice(&params.view.state_digest_bytes64)?;
        let canonical_bytes = writer.finish()?;
        Ok(Self {
            form: params.form,
            canonical_bytes,
        })
    }

    /// Reads the closed [`StorageCheckpointResultForm`] by value.
    #[must_use]
    pub const fn form(&self) -> StorageCheckpointResultForm {
        self.form
    }

    /// Receipt-decoder conformance check enforcing form equality, request-form inheritance, `V1` framing, and canonical re-encoding.
    pub fn decode_receipt(
        &self,
        params: DecodeStorageCheckpointResponseParams,
    ) -> DecodeStorageCheckpointResponseReturn {
        if self.form != params.accepted_form {
            return Err(StorageDeclarationError::FormDescriptorMismatch);
        }
        if let Some(request_form) = params.expected_request_form
            && StorageCheckpointResultForm::from_request_form(request_form) != params.accepted_form
        {
            return Err(StorageDeclarationError::OutputFormInheritanceMismatch);
        }
        let mut reader = FrameReader::open_versioned_body(
            &self.canonical_bytes,
            MAX_STORAGE_CHECKPOINT_RESPONSE_ENCODED_BYTES,
        )?;
        let wire_form = StorageCheckpointResultForm::try_from_wire_code(reader.read_u8()?)?;
        if wire_form != params.accepted_form {
            return Err(StorageDeclarationError::MalformedCanonicalFrame);
        }
        let checkpoint_id_bytes64 = reader.read_fixed::<STORAGE_BYTES64_WIDTH>()?;
        let completed_at_unix_millis = reader.read_u64_be()?;
        let authoritative_fencing_token = reader.read_optional_fencing_token()?;
        let verified_table_count = reader.read_u16_be()?;
        let state_digest_bytes64 = reader.read_fixed::<STORAGE_BYTES64_WIDTH>()?;
        reader.finish()?;

        let view = StorageCheckpointResponseView {
            checkpoint_id_bytes64,
            completed_at_unix_millis,
            authoritative_fencing_token,
            verified_table_count,
            state_digest_bytes64,
        };
        let reencoded = Self::try_new(StorageCheckpointResponseConstructorParams {
            form: params.accepted_form,
            view,
        })?;
        if reencoded.canonical_bytes != self.canonical_bytes {
            return Err(StorageDeclarationError::NonCanonicalReencoding);
        }
        Ok(DecodeStorageCheckpointResponseSuccessReturn { view })
    }

    /// Computes a domain-separated `64`-byte `NIST SP 800-185` `KMAC256` fingerprint without exposing private wire bytes.
    pub fn keyed_digest(
        &self,
        params: StorageProductKeyedDigestParams<'_>,
    ) -> StorageProductKeyedDigestReturn {
        compute_storage_product_keyed_digest(
            StorageProductKind::CheckpointResponse,
            self.form.wire_code(),
            &self.canonical_bytes,
            params,
        )
    }
}
