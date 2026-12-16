//! Deterministic big-endian `StorageEncodingVersion::V1` wire frame writer (`FrameWriter`), embedded primitive/product
//! serializers, and domain-separated `NIST SP 800-185` `KMAC256` keyed-digest transcript computation for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::KeyedDigestParams;
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdReceiptParams, EntitlementId, EntitlementIdReceiptParams,
    EntitlementIdView, IntervalIndex, IntervalIndexReceiptParams, ParameterSetDigest,
    ParameterSetDigestReceiptParams, PrincipalId, PrincipalIdReceiptParams, PrincipalIdView,
};
use protocol_products::merkle_commitment::MerkleRoot;
use protocol_products::swarm_locators::{
    DecodeSwarmLocatorParams, SwarmLocatorPayloadView, SwarmLocatorProduct, SwarmLocatorTargetView,
};

use super::interface::{
    CheckedStorageTranscriptDimensions, InternalBytesReturn, InternalTranscriptDimensionsReturn,
    InternalUnitReturn, MAX_STORAGE_DIGEST_CONTEXT_BYTES,
    STORAGE_DECLARATION_KEYED_DIGEST_CUSTOMIZATION, STORAGE_PRODUCT_DIGEST_HEADER_BYTES,
    STORAGE_PRODUCT_DIGEST_LENGTH_PREFIX_BYTES, StorageDeclarationError, StorageEncodingVersion,
    StorageProductKind,
};
use super::interface_products::{
    StorageProductKeyedDigestParams, StorageProductKeyedDigestReturn, StorageTableKeyView,
    StorageTableOperationView, StorageTableRecordView, StorageTransactionFencingView,
};
pub(super) use super::wire_reader::FrameReader;

pub(super) const KEY_TAG_CIPHERTEXT_ROOT: u8 = 1_u8;
pub(super) const KEY_TAG_CAS_ASSET_ROOT: u8 = 2_u8;
pub(super) const KEY_TAG_ENTITLEMENT: u8 = 3_u8;
pub(super) const KEY_TAG_BYTES64: u8 = 4_u8;

pub(super) const RECORD_TAG_CIPHERTEXT_HOLDING: u8 = 1_u8;
pub(super) const RECORD_TAG_CAS_INDEX: u8 = 2_u8;
pub(super) const RECORD_TAG_ENTITLEMENT: u8 = 3_u8;
pub(super) const RECORD_TAG_PRINCIPAL_METADATA: u8 = 4_u8;
pub(super) const RECORD_TAG_TRANSACTIONAL_METADATA: u8 = 5_u8;

pub(super) const FENCING_TAG_READ_ONLY: u8 = 1_u8;
pub(super) const FENCING_TAG_STAGE_IDEMPOTENT: u8 = 2_u8;
pub(super) const FENCING_TAG_LEASE_FENCED: u8 = 3_u8;

pub(super) const PRINCIPAL_VIEW_TAG_EVM_BYTES20: u8 = 1_u8;
pub(super) const PRINCIPAL_VIEW_TAG_PROTOCOL_BYTES64: u8 = 2_u8;

pub(super) const ENTITLEMENT_VIEW_TAG_EVM_UINT256: u8 = 1_u8;
pub(super) const ENTITLEMENT_VIEW_TAG_PROTOCOL_BYTES64: u8 = 2_u8;

pub(super) fn compute_storage_transcript_dimensions(
    context_bytes: usize,
    encoding_bytes: usize,
) -> InternalTranscriptDimensionsReturn {
    let Ok(context_len_u32) = u32::try_from(context_bytes) else {
        return Err(StorageDeclarationError::DigestTranscriptLengthOverflow {
            context_bytes,
            encoding_bytes,
        });
    };
    let Ok(encoding_len_u32) = u32::try_from(encoding_bytes) else {
        return Err(StorageDeclarationError::DigestTranscriptLengthOverflow {
            context_bytes,
            encoding_bytes,
        });
    };
    let capacity = STORAGE_PRODUCT_DIGEST_HEADER_BYTES
        .checked_add(STORAGE_PRODUCT_DIGEST_LENGTH_PREFIX_BYTES)
        .and_then(|n| n.checked_add(context_bytes))
        .and_then(|n| n.checked_add(STORAGE_PRODUCT_DIGEST_LENGTH_PREFIX_BYTES))
        .and_then(|n| n.checked_add(encoding_bytes))
        .ok_or(StorageDeclarationError::DigestTranscriptLengthOverflow {
            context_bytes,
            encoding_bytes,
        })?;
    Ok(CheckedStorageTranscriptDimensions {
        context_len_u32,
        encoding_len_u32,
        capacity,
    })
}

pub(super) fn compute_storage_product_keyed_digest(
    product_kind: StorageProductKind,
    form_wire_code: u8,
    encoded_bytes: &[u8],
    params: StorageProductKeyedDigestParams<'_>,
) -> StorageProductKeyedDigestReturn {
    if params.context.len() > MAX_STORAGE_DIGEST_CONTEXT_BYTES {
        return Err(StorageDeclarationError::DigestContextExceedsMaximum {
            actual_bytes: params.context.len(),
            max_bytes: MAX_STORAGE_DIGEST_CONTEXT_BYTES,
        });
    }
    let dims = compute_storage_transcript_dimensions(params.context.len(), encoded_bytes.len())?;
    let mut transcript = Vec::with_capacity(dims.capacity);
    transcript.push(product_kind.wire_code());
    transcript.push(form_wire_code);
    transcript.extend_from_slice(&dims.context_len_u32.to_le_bytes());
    transcript.extend_from_slice(params.context);
    transcript.extend_from_slice(&dims.encoding_len_u32.to_le_bytes());
    transcript.extend_from_slice(encoded_bytes);
    params
        .secret
        .keyed_digest(KeyedDigestParams {
            digest_key: params.digest_key,
            customization: STORAGE_DECLARATION_KEYED_DIGEST_CUSTOMIZATION,
            context: &transcript,
        })
        .map_err(StorageDeclarationError::SecretWrapper)
}

pub(super) struct FrameWriter {
    buf: Vec<u8>,
    max_bytes: usize,
}

impl FrameWriter {
    pub(super) fn with_v1_header(form_wire_code: u8, max_bytes: usize) -> Self {
        let mut buf = Vec::with_capacity(64);
        buf.push(StorageEncodingVersion::V1.wire_code());
        buf.push(form_wire_code);
        Self { buf, max_bytes }
    }

    pub(super) fn write_raw_slice(&mut self, bytes: &[u8]) -> InternalUnitReturn {
        let _new_len = self
            .buf
            .len()
            .checked_add(bytes.len())
            .ok_or(StorageDeclarationError::MalformedCanonicalFrame)?;
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    pub(super) fn write_u8(&mut self, byte: u8) -> InternalUnitReturn {
        self.write_raw_slice(&[byte])
    }

    pub(super) fn write_bool(&mut self, flag: bool) -> InternalUnitReturn {
        self.write_u8(if flag { 1_u8 } else { 0_u8 })
    }

    pub(super) fn write_u16_be(&mut self, value: u16) -> InternalUnitReturn {
        self.write_raw_slice(&value.to_be_bytes())
    }

    pub(super) fn write_u32_be(&mut self, value: u32) -> InternalUnitReturn {
        self.write_raw_slice(&value.to_be_bytes())
    }

    pub(super) fn write_u64_be(&mut self, value: u64) -> InternalUnitReturn {
        self.write_raw_slice(&value.to_be_bytes())
    }

    pub(super) fn write_len_prefixed_bytes(&mut self, bytes: &[u8]) -> InternalUnitReturn {
        let len_u32 = u32::try_from(bytes.len())
            .map_err(|_| StorageDeclarationError::MalformedCanonicalFrame)?;
        self.write_u32_be(len_u32)?;
        self.write_raw_slice(bytes)
    }

    pub(super) fn finish(self) -> InternalBytesReturn {
        if self.buf.len() > self.max_bytes {
            return Err(StorageDeclarationError::EncodedPayloadExceedsMaximum {
                actual_bytes: self.buf.len(),
                max_bytes: self.max_bytes,
            });
        }
        Ok(self.buf)
    }
}

impl FrameWriter {
    pub(super) fn write_stage_idempotency_key(
        &mut self,
        key: &StageIdempotencyKey,
    ) -> InternalUnitReturn {
        self.write_u8(key.scope_kind().tag())?;
        self.write_raw_slice(key.correlation_id())?;
        self.write_raw_slice(key.stage_identity_digest())?;
        self.write_u64_be(key.issued_at_unix_millis())
    }

    pub(super) fn write_optional_stage_idempotency_key(
        &mut self,
        opt: Option<&StageIdempotencyKey>,
    ) -> InternalUnitReturn {
        match opt {
            None => self.write_bool(false),
            Some(key) => {
                self.write_bool(true)?;
                self.write_stage_idempotency_key(key)
            }
        }
    }

    pub(super) fn write_fencing_token(&mut self, token: FencingToken) -> InternalUnitReturn {
        self.write_u64_be(token.sequence())
    }

    pub(super) fn write_optional_fencing_token(
        &mut self,
        opt: Option<FencingToken>,
    ) -> InternalUnitReturn {
        match opt {
            None => self.write_bool(false),
            Some(token) => {
                self.write_bool(true)?;
                self.write_fencing_token(token)
            }
        }
    }

    pub(super) fn write_input_fingerprint(&mut self, fp: &InputFingerprint) -> InternalUnitReturn {
        self.write_raw_slice(fp.as_bytes())
    }

    pub(super) fn write_merkle_root(&mut self, root: &MerkleRoot) -> InternalUnitReturn {
        self.write_u8(root.scheme_id().wire_code())?;
        self.write_raw_slice(&root.to_bytes())
    }

    pub(super) fn write_deployment_id(&mut self, dep: &DeploymentId) -> InternalUnitReturn {
        let form_descriptor = dep.form_descriptor();
        let view = dep
            .decode_receipt(DeploymentIdReceiptParams {
                accepted_form: form_descriptor,
            })
            .map_err(StorageDeclarationError::DeploymentIdentity)?;
        self.write_u8(form_descriptor.wire_code())?;
        self.write_raw_slice(&view.bytes)
    }

    pub(super) fn write_optional_deployment_id(
        &mut self,
        opt: Option<&DeploymentId>,
    ) -> InternalUnitReturn {
        match opt {
            None => self.write_bool(false),
            Some(dep) => {
                self.write_bool(true)?;
                self.write_deployment_id(dep)
            }
        }
    }

    pub(super) fn write_parameter_set_digest(
        &mut self,
        psd: &ParameterSetDigest,
    ) -> InternalUnitReturn {
        let form_descriptor = psd.form_descriptor();
        let view = psd
            .decode_receipt(ParameterSetDigestReceiptParams {
                accepted_form: form_descriptor,
            })
            .map_err(StorageDeclarationError::DeploymentIdentity)?;
        self.write_u8(form_descriptor.wire_code())?;
        self.write_raw_slice(&view.bytes)
    }

    pub(super) fn write_principal_id(&mut self, pid: &PrincipalId) -> InternalUnitReturn {
        let form_descriptor = pid.form_descriptor();
        let view = pid
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: form_descriptor,
            })
            .map_err(StorageDeclarationError::DeploymentIdentity)?;
        self.write_u8(form_descriptor.wire_code())?;
        match view {
            PrincipalIdView::EvmBytes20(inner) => {
                self.write_u8(PRINCIPAL_VIEW_TAG_EVM_BYTES20)?;
                self.write_raw_slice(&inner.bytes)
            }
            PrincipalIdView::ProtocolBytes64(inner) => {
                self.write_u8(PRINCIPAL_VIEW_TAG_PROTOCOL_BYTES64)?;
                self.write_raw_slice(&inner.bytes)
            }
        }
    }

    pub(super) fn write_optional_principal_id(
        &mut self,
        opt: Option<&PrincipalId>,
    ) -> InternalUnitReturn {
        match opt {
            None => self.write_bool(false),
            Some(pid) => {
                self.write_bool(true)?;
                self.write_principal_id(pid)
            }
        }
    }

    pub(super) fn write_entitlement_id(&mut self, eid: &EntitlementId) -> InternalUnitReturn {
        let form_descriptor = eid.form_descriptor();
        let view = eid
            .decode_receipt(EntitlementIdReceiptParams {
                accepted_form: form_descriptor,
            })
            .map_err(StorageDeclarationError::DeploymentIdentity)?;
        self.write_u8(form_descriptor.wire_code())?;
        match view {
            EntitlementIdView::EvmUint256(inner) => {
                self.write_u8(ENTITLEMENT_VIEW_TAG_EVM_UINT256)?;
                self.write_raw_slice(&inner.bytes)
            }
            EntitlementIdView::ProtocolBytes64(inner) => {
                self.write_u8(ENTITLEMENT_VIEW_TAG_PROTOCOL_BYTES64)?;
                self.write_raw_slice(&inner.bytes)
            }
        }
    }

    pub(super) fn write_interval_index(&mut self, idx: &IntervalIndex) -> InternalUnitReturn {
        let form_descriptor = idx.form_descriptor();
        let view = idx
            .decode_receipt(IntervalIndexReceiptParams {
                accepted_form: form_descriptor,
            })
            .map_err(StorageDeclarationError::DeploymentIdentity)?;
        self.write_u8(form_descriptor.wire_code())?;
        self.write_u64_be(view.interval)
    }

    pub(super) fn write_swarm_locator(&mut self, loc: &SwarmLocatorProduct) -> InternalUnitReturn {
        let form = loc.form();
        let decoded = loc
            .decode_receipt(DecodeSwarmLocatorParams {
                accepted_form: form,
            })
            .map_err(StorageDeclarationError::SwarmLocators)?;
        self.write_u8(form.locator_kind().wire_code())?;
        self.write_u8(form.scope().wire_code())?;
        self.write_u8(form.scheme_id().wire_code())?;
        self.write_u8(form.codec_kind().wire_code())?;
        match &decoded.view.target {
            SwarmLocatorTargetView::RootOnly { object_root } => {
                self.write_merkle_root(object_root)?;
            }
            SwarmLocatorTargetView::DeploymentCiphertext {
                deployment_id,
                object_root,
            } => {
                self.write_deployment_id(deployment_id)?;
                self.write_merkle_root(object_root)?;
            }
            SwarmLocatorTargetView::DeploymentSidecar {
                deployment_id,
                parameter_set_digest,
                object_root,
            } => {
                self.write_deployment_id(deployment_id)?;
                self.write_parameter_set_digest(parameter_set_digest)?;
                self.write_merkle_root(object_root)?;
            }
        }
        match &decoded.view.addressing {
            SwarmLocatorPayloadView::BitTorrentV1(bt) => {
                self.write_raw_slice(&bt.btih)?;
                self.write_len_prefixed_bytes(bt.magnet_uri.as_bytes())
            }
            SwarmLocatorPayloadView::MerkleStreamNative(ms) => match &ms.relay_hint_uri {
                None => self.write_bool(false),
                Some(uri) => {
                    self.write_bool(true)?;
                    self.write_len_prefixed_bytes(uri.as_bytes())
                }
            },
        }
    }

    pub(super) fn write_table_key(&mut self, key: &StorageTableKeyView) -> InternalUnitReturn {
        match key {
            StorageTableKeyView::CiphertextRoot(root) => {
                self.write_u8(KEY_TAG_CIPHERTEXT_ROOT)?;
                self.write_merkle_root(root)
            }
            StorageTableKeyView::CasAssetRoot(root) => {
                self.write_u8(KEY_TAG_CAS_ASSET_ROOT)?;
                self.write_merkle_root(root)
            }
            StorageTableKeyView::Entitlement(eid) => {
                self.write_u8(KEY_TAG_ENTITLEMENT)?;
                self.write_entitlement_id(eid)
            }
            StorageTableKeyView::Bytes64Key(bytes) => {
                self.write_u8(KEY_TAG_BYTES64)?;
                self.write_raw_slice(bytes)
            }
        }
    }

    pub(super) fn write_table_record(
        &mut self,
        record: &StorageTableRecordView,
    ) -> InternalUnitReturn {
        match record {
            StorageTableRecordView::CiphertextHolding(rec) => {
                self.write_u8(RECORD_TAG_CIPHERTEXT_HOLDING)?;
                self.write_u8(rec.holding_kind.wire_code())?;
                self.write_u64_be(rec.ciphertext_byte_length)?;
                self.write_optional_deployment_id(rec.deployment_id.as_ref())?;
                let loc_count = u16::try_from(rec.locators.len())
                    .map_err(|_| StorageDeclarationError::MalformedCanonicalFrame)?;
                self.write_u16_be(loc_count)?;
                for loc in &rec.locators {
                    self.write_swarm_locator(loc)?;
                }
                let sc_count = u16::try_from(rec.held_sidecars.len())
                    .map_err(|_| StorageDeclarationError::MalformedCanonicalFrame)?;
                self.write_u16_be(sc_count)?;
                for sc in &rec.held_sidecars {
                    self.write_parameter_set_digest(&sc.parameter_set_digest)?;
                    self.write_merkle_root(&sc.sidecar_root)?;
                }
                Ok(())
            }
            StorageTableRecordView::CasIndex(rec) => {
                self.write_u8(RECORD_TAG_CAS_INDEX)?;
                self.write_u64_be(rec.tarball_byte_length)?;
                self.write_raw_slice(&rec.integrity_digest)?;
                self.write_u32_be(rec.resolving_project_count)?;
                self.write_bool(rec.pinned_by_live_project)?;
                self.write_u64_be(rec.last_used_unix_millis)
            }
            StorageTableRecordView::Entitlement(rec) => {
                self.write_u8(RECORD_TAG_ENTITLEMENT)?;
                self.write_merkle_root(&rec.asset_root)?;
                self.write_parameter_set_digest(&rec.parameter_set_digest)?;
                self.write_interval_index(&rec.interval_index)?;
                self.write_raw_slice(&rec.envelope_digest)?;
                self.write_raw_slice(&rec.custody_envelope_slot_digest)
            }
            StorageTableRecordView::PrincipalScopedMetadata(rec) => {
                self.write_u8(RECORD_TAG_PRINCIPAL_METADATA)?;
                self.write_u8(rec.record_schema_version.wire_code())?;
                self.write_optional_principal_id(rec.acting_principal.as_ref())?;
                self.write_u64_be(rec.recorded_at_unix_millis)?;
                self.write_len_prefixed_bytes(&rec.canonical_data_bytes)
            }
            StorageTableRecordView::TransactionalMetadata(rec) => {
                self.write_u8(RECORD_TAG_TRANSACTIONAL_METADATA)?;
                self.write_u8(rec.record_schema_version.wire_code())?;
                match rec.settlement_tier {
                    None => self.write_bool(false)?,
                    Some(tier) => {
                        self.write_bool(true)?;
                        self.write_u8(tier.wire_code())?;
                    }
                }
                self.write_optional_stage_idempotency_key(rec.stage_idempotency_key.as_ref())?;
                self.write_u64_be(rec.updated_at_unix_millis)?;
                self.write_len_prefixed_bytes(&rec.canonical_data_bytes)
            }
        }
    }

    pub(super) fn write_table_operation(
        &mut self,
        op: &StorageTableOperationView,
    ) -> InternalUnitReturn {
        self.write_u8(op.operation_kind().wire_code())?;
        match op {
            StorageTableOperationView::GetByKey { key }
            | StorageTableOperationView::DeleteByKey { key } => self.write_table_key(key),
            StorageTableOperationView::RangeScan {
                start_key_inclusive,
                end_key_inclusive,
                max_records,
            } => {
                self.write_table_key(start_key_inclusive)?;
                self.write_table_key(end_key_inclusive)?;
                self.write_u16_be(*max_records)
            }
            StorageTableOperationView::UpsertRecord { key, record } => {
                self.write_table_key(key)?;
                self.write_table_record(record)
            }
            StorageTableOperationView::CompareAndSwapRecord {
                key,
                expected_existing,
                replacement,
            } => {
                self.write_table_key(key)?;
                match expected_existing {
                    None => self.write_bool(false)?,
                    Some(expected) => {
                        self.write_bool(true)?;
                        self.write_table_record(expected)?;
                    }
                }
                self.write_table_record(replacement)
            }
        }
    }

    pub(super) fn write_fencing_view(
        &mut self,
        fencing: &StorageTransactionFencingView,
    ) -> InternalUnitReturn {
        match fencing {
            StorageTransactionFencingView::ReadOnly => self.write_u8(FENCING_TAG_READ_ONLY),
            StorageTransactionFencingView::StageIdempotent {
                idempotency_key,
                input_fingerprint,
            } => {
                self.write_u8(FENCING_TAG_STAGE_IDEMPOTENT)?;
                self.write_stage_idempotency_key(idempotency_key)?;
                self.write_input_fingerprint(input_fingerprint)
            }
            StorageTransactionFencingView::LeaseFenced {
                idempotency_key,
                fencing_token,
                input_fingerprint,
            } => {
                self.write_u8(FENCING_TAG_LEASE_FENCED)?;
                self.write_stage_idempotency_key(idempotency_key)?;
                self.write_fencing_token(*fencing_token)?;
                self.write_input_fingerprint(input_fingerprint)
            }
        }
    }
}
