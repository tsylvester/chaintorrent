//! Deterministic [`FieldFrameCodec`]-backed canonical row serialization and shared framing
//! constants for private `redb` tables partitioned by [`StorageTableSchemaForm`] (`XA-03@v2`).

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use canonical_codec::field_frame::{
    ByteLengthBounds, EncodeFrameParams, EncodeFramePayload, FieldDescriptor, FieldFrame,
    FieldFrameCodec, FieldFrameCodecConstructorParams, FieldFrameConstructorParams,
    FieldFrameSchema, FieldFrameSchemaConstructorParams, FieldValue, ICanonicalWordCodec,
};
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdReceiptParams, EntitlementId, EntitlementIdReceiptParams,
    EntitlementIdView, IntervalIndex, IntervalIndexReceiptParams, ParameterSetDigest,
    ParameterSetDigestReceiptParams, PrincipalId, PrincipalIdReceiptParams, PrincipalIdView,
};
use protocol_products::merkle_commitment::MerkleRoot;
use protocol_products::swarm_locators::{
    DecodeSwarmLocatorParams, SwarmLocatorPayloadView, SwarmLocatorProduct, SwarmLocatorTargetView,
};
use storage_port::declaration::{
    StorageEncodingVersion, StorageKeyedRecordEntryView, StorageTableId, StorageTableKeyView,
    StorageTableRecordView, StorageTableSchemaForm,
};

use crate::error::{RedbStorageError, RedbTableInvariantViolation};

const MAX_ROW_PAYLOAD_BYTES: usize = 65_536;
const MAX_ROW_FRAME_BYTES: usize = 65_600;

pub(super) const KEY_TAG_CIPHERTEXT_ROOT: u8 = 1_u8;
pub(super) const KEY_TAG_CAS_ASSET_ROOT: u8 = 2_u8;
pub(super) const KEY_TAG_ENTITLEMENT: u8 = 3_u8;
pub(super) const KEY_TAG_BYTES64: u8 = 4_u8;

pub(super) const RECORD_TAG_CIPHERTEXT_HOLDING: u8 = 1_u8;
pub(super) const RECORD_TAG_CAS_INDEX: u8 = 2_u8;
pub(super) const RECORD_TAG_ENTITLEMENT: u8 = 3_u8;
pub(super) const RECORD_TAG_PRINCIPAL_METADATA: u8 = 4_u8;
pub(super) const RECORD_TAG_TRANSACTIONAL_METADATA: u8 = 5_u8;

pub(super) const PRINCIPAL_TAG_EVM20: u8 = 1_u8;
pub(super) const PRINCIPAL_TAG_PROTO64: u8 = 2_u8;
pub(super) const ENTITLEMENT_TAG_EVM256: u8 = 1_u8;
pub(super) const ENTITLEMENT_TAG_PROTO64: u8 = 2_u8;
pub(super) const TARGET_TAG_ROOT_ONLY: u8 = 1_u8;
pub(super) const TARGET_TAG_DEPLOY_CT: u8 = 2_u8;
pub(super) const TARGET_TAG_DEPLOY_SIDECAR: u8 = 3_u8;
pub(super) const ADDR_TAG_BT_V1: u8 = 1_u8;
pub(super) const ADDR_TAG_MERKLE_STREAM: u8 = 2_u8;

pub(super) const fn value_malformed(table_id: StorageTableId) -> RedbStorageError {
    RedbStorageError::TableInvariant {
        table_id,
        violation: RedbTableInvariantViolation::ValueEncodingMalformed,
    }
}

pub(super) fn row_field_frame_schema(
    table_id: StorageTableId,
) -> Result<FieldFrameSchema, RedbStorageError> {
    FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
        descriptors: vec![
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: 1,
                max_bytes: MAX_ROW_PAYLOAD_BYTES,
            }),
        ],
        max_encoded_bytes: MAX_ROW_FRAME_BYTES,
    })
    .map_err(|_| value_malformed(table_id))
}

struct BufWriter {
    buf: Vec<u8>,
    table_id: StorageTableId,
}

impl BufWriter {
    fn new(table_id: StorageTableId) -> Self {
        Self {
            buf: Vec::with_capacity(128),
            table_id,
        }
    }

    fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    fn bool(&mut self, v: bool) {
        self.buf.push(if v { 1_u8 } else { 0_u8 });
    }

    fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn slice(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    fn len_bytes(&mut self, bytes: &[u8]) -> Result<(), RedbStorageError> {
        let len = u32::try_from(bytes.len()).map_err(|_| value_malformed(self.table_id))?;
        self.u32(len);
        self.slice(bytes);
        Ok(())
    }

    fn merkle_root(&mut self, root: &MerkleRoot) {
        self.u8(root.scheme_id().wire_code());
        self.slice(&root.to_bytes());
    }

    fn deployment_id(&mut self, dep: &DeploymentId) -> Result<(), RedbStorageError> {
        let form = dep.form_descriptor();
        let view = dep
            .decode_receipt(DeploymentIdReceiptParams {
                accepted_form: form,
            })
            .map_err(|_| value_malformed(self.table_id))?;
        self.u8(form.wire_code());
        self.slice(&view.bytes);
        Ok(())
    }

    fn parameter_set_digest(&mut self, psd: &ParameterSetDigest) -> Result<(), RedbStorageError> {
        let form = psd.form_descriptor();
        let view = psd
            .decode_receipt(ParameterSetDigestReceiptParams {
                accepted_form: form,
            })
            .map_err(|_| value_malformed(self.table_id))?;
        self.u8(form.wire_code());
        self.slice(&view.bytes);
        Ok(())
    }

    fn principal_id(&mut self, pid: &PrincipalId) -> Result<(), RedbStorageError> {
        let form = pid.form_descriptor();
        let view = pid
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: form,
            })
            .map_err(|_| value_malformed(self.table_id))?;
        self.u8(form.wire_code());
        match view {
            PrincipalIdView::EvmBytes20(inner) => {
                self.u8(PRINCIPAL_TAG_EVM20);
                self.slice(&inner.bytes);
            }
            PrincipalIdView::ProtocolBytes64(inner) => {
                self.u8(PRINCIPAL_TAG_PROTO64);
                self.slice(&inner.bytes);
            }
        }
        Ok(())
    }

    fn entitlement_id(&mut self, eid: &EntitlementId) -> Result<(), RedbStorageError> {
        let form = eid.form_descriptor();
        let view = eid
            .decode_receipt(EntitlementIdReceiptParams {
                accepted_form: form,
            })
            .map_err(|_| value_malformed(self.table_id))?;
        self.u8(form.wire_code());
        match view {
            EntitlementIdView::EvmUint256(inner) => {
                self.u8(ENTITLEMENT_TAG_EVM256);
                self.slice(&inner.bytes);
            }
            EntitlementIdView::ProtocolBytes64(inner) => {
                self.u8(ENTITLEMENT_TAG_PROTO64);
                self.slice(&inner.bytes);
            }
        }
        Ok(())
    }

    fn interval_index(&mut self, idx: &IntervalIndex) -> Result<(), RedbStorageError> {
        let form = idx.form_descriptor();
        let view = idx
            .decode_receipt(IntervalIndexReceiptParams {
                accepted_form: form,
            })
            .map_err(|_| value_malformed(self.table_id))?;
        self.u8(form.wire_code());
        self.u64(view.interval);
        Ok(())
    }

    fn swarm_locator(&mut self, loc: &SwarmLocatorProduct) -> Result<(), RedbStorageError> {
        let form = loc.form();
        let decoded = loc
            .decode_receipt(DecodeSwarmLocatorParams {
                accepted_form: form,
            })
            .map_err(|_| value_malformed(self.table_id))?;
        self.u8(form.locator_kind().wire_code());
        self.u8(form.scope().wire_code());
        self.u8(form.scheme_id().wire_code());
        self.u8(form.codec_kind().wire_code());
        match &decoded.view.target {
            SwarmLocatorTargetView::RootOnly { object_root } => {
                self.u8(TARGET_TAG_ROOT_ONLY);
                self.merkle_root(object_root);
            }
            SwarmLocatorTargetView::DeploymentCiphertext {
                deployment_id,
                object_root,
            } => {
                self.u8(TARGET_TAG_DEPLOY_CT);
                self.deployment_id(deployment_id)?;
                self.merkle_root(object_root);
            }
            SwarmLocatorTargetView::DeploymentSidecar {
                deployment_id,
                parameter_set_digest,
                object_root,
            } => {
                self.u8(TARGET_TAG_DEPLOY_SIDECAR);
                self.deployment_id(deployment_id)?;
                self.parameter_set_digest(parameter_set_digest)?;
                self.merkle_root(object_root);
            }
        }
        match &decoded.view.addressing {
            SwarmLocatorPayloadView::BitTorrentV1(bt) => {
                self.u8(ADDR_TAG_BT_V1);
                self.slice(&bt.btih);
                self.len_bytes(bt.magnet_uri.as_bytes())?;
            }
            SwarmLocatorPayloadView::MerkleStreamNative(ms) => {
                self.u8(ADDR_TAG_MERKLE_STREAM);
                match &ms.relay_hint_uri {
                    None => self.bool(false),
                    Some(uri) => {
                        self.bool(true);
                        self.len_bytes(uri.as_bytes())?;
                    }
                }
            }
        }
        Ok(())
    }

    fn stage_key(&mut self, key: &StageIdempotencyKey) {
        self.u8(key.scope_kind().tag());
        self.slice(key.correlation_id());
        self.slice(key.stage_identity_digest());
        self.u64(key.issued_at_unix_millis());
    }
}

pub(super) fn encode_row_frame(
    table_schema: StorageTableSchemaForm,
    entry: &StorageKeyedRecordEntryView,
) -> Result<Vec<u8>, RedbStorageError> {
    let table_id = table_schema.table_id();
    let mut w = BufWriter::new(table_id);
    match &entry.key {
        StorageTableKeyView::CiphertextRoot(root) => {
            w.u8(KEY_TAG_CIPHERTEXT_ROOT);
            w.merkle_root(root);
        }
        StorageTableKeyView::CasAssetRoot(root) => {
            w.u8(KEY_TAG_CAS_ASSET_ROOT);
            w.merkle_root(root);
        }
        StorageTableKeyView::Entitlement(eid) => {
            w.u8(KEY_TAG_ENTITLEMENT);
            w.entitlement_id(eid)?;
        }
        StorageTableKeyView::Bytes64Key(bytes) => {
            w.u8(KEY_TAG_BYTES64);
            w.slice(bytes);
        }
    }
    match &entry.record {
        StorageTableRecordView::CiphertextHolding(rec) => {
            w.u8(RECORD_TAG_CIPHERTEXT_HOLDING);
            w.u8(rec.holding_kind.wire_code());
            w.u64(rec.ciphertext_byte_length);
            match &rec.deployment_id {
                None => w.bool(false),
                Some(dep) => {
                    w.bool(true);
                    w.deployment_id(dep)?;
                }
            }
            w.u16(u16::try_from(rec.locators.len()).map_err(|_| value_malformed(table_id))?);
            for loc in &rec.locators {
                w.swarm_locator(loc)?;
            }
            w.u16(u16::try_from(rec.held_sidecars.len()).map_err(|_| value_malformed(table_id))?);
            for sc in &rec.held_sidecars {
                w.parameter_set_digest(&sc.parameter_set_digest)?;
                w.merkle_root(&sc.sidecar_root);
            }
        }
        StorageTableRecordView::CasIndex(rec) => {
            w.u8(RECORD_TAG_CAS_INDEX);
            w.u64(rec.tarball_byte_length);
            w.slice(&rec.integrity_digest);
            w.u32(rec.resolving_project_count);
            w.bool(rec.pinned_by_live_project);
            w.u64(rec.last_used_unix_millis);
        }
        StorageTableRecordView::Entitlement(rec) => {
            w.u8(RECORD_TAG_ENTITLEMENT);
            w.merkle_root(&rec.asset_root);
            w.parameter_set_digest(&rec.parameter_set_digest)?;
            w.interval_index(&rec.interval_index)?;
            w.slice(&rec.envelope_digest);
            w.slice(&rec.custody_envelope_slot_digest);
        }
        StorageTableRecordView::PrincipalScopedMetadata(rec) => {
            w.u8(RECORD_TAG_PRINCIPAL_METADATA);
            w.u8(rec.record_schema_version.wire_code());
            match &rec.acting_principal {
                None => w.bool(false),
                Some(pid) => {
                    w.bool(true);
                    w.principal_id(pid)?;
                }
            }
            w.u64(rec.recorded_at_unix_millis);
            w.len_bytes(&rec.canonical_data_bytes)?;
        }
        StorageTableRecordView::TransactionalMetadata(rec) => {
            w.u8(RECORD_TAG_TRANSACTIONAL_METADATA);
            w.u8(rec.record_schema_version.wire_code());
            match rec.settlement_tier {
                None => w.bool(false),
                Some(tier) => {
                    w.bool(true);
                    w.u8(tier.wire_code());
                }
            }
            match &rec.stage_idempotency_key {
                None => w.bool(false),
                Some(sk) => {
                    w.bool(true);
                    w.stage_key(sk);
                }
            }
            w.u64(rec.updated_at_unix_millis);
            w.len_bytes(&rec.canonical_data_bytes)?;
        }
    }

    let schema = row_field_frame_schema(table_id)?;
    let frame = FieldFrame::try_new(FieldFrameConstructorParams {
        fields: vec![
            FieldValue::Uint8(StorageEncodingVersion::V1.wire_code()),
            FieldValue::Uint8(table_schema.wire_code()),
            FieldValue::Bytes(w.buf),
        ],
    })
    .map_err(|_| value_malformed(table_id))?;
    let codec = FieldFrameCodec::new(FieldFrameCodecConstructorParams {});
    let encoded = codec
        .encode_frame(
            EncodeFrameParams { schema },
            EncodeFramePayload { frame: &frame },
        )
        .map_err(|_| value_malformed(table_id))?;
    Ok(encoded.bytes)
}
