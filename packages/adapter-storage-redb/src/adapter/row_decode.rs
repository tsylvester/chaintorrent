//! Deterministic [`FieldFrameCodec`]-backed canonical row deserialization for private `redb`
//! tables partitioned by [`StorageTableSchemaForm`] (`XA-03@v2`).

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use canonical_codec::field_frame::{
    DecodeFrameParams, DecodeFramePayload, FieldFrameCodec, FieldFrameCodecConstructorParams,
    FieldValue, ICanonicalWordCodec,
};
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdConstructorParams, DeploymentIdFormDescriptor, DeploymentIdView,
    EntitlementId, EntitlementIdConstructorParams, EntitlementIdFormDescriptor, EntitlementIdView,
    EvmBytes20PrincipalView, EvmUint256EntitlementView, IntervalIndex,
    IntervalIndexConstructorParams, IntervalIndexFormDescriptor, IntervalIndexView,
    ParameterSetDigest, ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor,
    ParameterSetDigestView, PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor,
    PrincipalIdView, ProtocolBytes64EntitlementView, ProtocolBytes64PrincipalView,
    SettlementTierIdentifier,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
};
use protocol_products::swarm_locators::{
    BitTorrentV1LocatorView, MerkleStreamLocatorView, SwarmCodecKind, SwarmLocatorForm,
    SwarmLocatorKind, SwarmLocatorPayloadView, SwarmLocatorProduct,
    SwarmLocatorProductConstructorParams, SwarmLocatorScope, SwarmLocatorTargetView,
    SwarmLocatorView,
};
use storage_port::declaration::{
    CasIndexRecordView, CiphertextHoldingRecordView, EntitlementStorageRecordView,
    HeldSidecarBindingView, PrincipalScopedMetadataRecordView, STORAGE_BYTES64_WIDTH,
    StorageEncodingVersion, StorageHoldingKind, StorageKeyedRecordEntryView, StorageSchemaVersion,
    StorageTableId, StorageTableKeyView, StorageTableRecordView, StorageTableSchemaForm,
    TransactionalMetadataRecordView,
};

use crate::error::RedbStorageError;

use super::row_codec::{
    ADDR_TAG_BT_V1, ADDR_TAG_MERKLE_STREAM, ENTITLEMENT_TAG_EVM256, ENTITLEMENT_TAG_PROTO64,
    KEY_TAG_BYTES64, KEY_TAG_CAS_ASSET_ROOT, KEY_TAG_CIPHERTEXT_ROOT, KEY_TAG_ENTITLEMENT,
    PRINCIPAL_TAG_EVM20, PRINCIPAL_TAG_PROTO64, RECORD_TAG_CAS_INDEX,
    RECORD_TAG_CIPHERTEXT_HOLDING, RECORD_TAG_ENTITLEMENT, RECORD_TAG_PRINCIPAL_METADATA,
    RECORD_TAG_TRANSACTIONAL_METADATA, TARGET_TAG_DEPLOY_CT, TARGET_TAG_DEPLOY_SIDECAR,
    TARGET_TAG_ROOT_ONLY, row_field_frame_schema, value_malformed,
};

struct BufReader<'a> {
    bytes: &'a [u8],
    pos: usize,
    table_id: StorageTableId,
}

impl<'a> BufReader<'a> {
    const fn new(bytes: &'a [u8], table_id: StorageTableId) -> Self {
        Self {
            bytes,
            pos: 0,
            table_id,
        }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], RedbStorageError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| value_malformed(self.table_id))?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| value_malformed(self.table_id))?;
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, RedbStorageError> {
        Ok(self.take(1)?[0])
    }

    fn bool(&mut self) -> Result<bool, RedbStorageError> {
        match self.u8()? {
            0_u8 => Ok(false),
            1_u8 => Ok(true),
            _ => Err(value_malformed(self.table_id)),
        }
    }

    fn u16(&mut self) -> Result<u16, RedbStorageError> {
        let s = self.take(2)?;
        Ok(u16::from_be_bytes([s[0], s[1]]))
    }

    fn u32(&mut self) -> Result<u32, RedbStorageError> {
        let s = self.take(4)?;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn u64(&mut self) -> Result<u64, RedbStorageError> {
        let s = self.take(8)?;
        Ok(u64::from_be_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn fixed<const N: usize>(&mut self) -> Result<[u8; N], RedbStorageError> {
        let s = self.take(N)?;
        let mut out = [0_u8; N];
        out.copy_from_slice(s);
        Ok(out)
    }

    fn len_bytes(&mut self) -> Result<Vec<u8>, RedbStorageError> {
        let len = usize::try_from(self.u32()?).map_err(|_| value_malformed(self.table_id))?;
        Ok(self.take(len)?.to_vec())
    }

    fn len_string(&mut self) -> Result<String, RedbStorageError> {
        String::from_utf8(self.len_bytes()?).map_err(|_| value_malformed(self.table_id))
    }

    fn merkle_root(&mut self) -> Result<MerkleRoot, RedbStorageError> {
        let scheme_id = CommitmentSchemeId::try_from_wire_code(self.u8()?)
            .map_err(|_| value_malformed(self.table_id))?;
        let bytes = self.fixed::<MERKLE_ROOT_BYTE_LENGTH>()?;
        MerkleRoot::try_new(MerkleRootConstructorParams { scheme_id, bytes })
            .map_err(|_| value_malformed(self.table_id))
    }

    fn deployment_id(&mut self) -> Result<DeploymentId, RedbStorageError> {
        let form = DeploymentIdFormDescriptor::try_from_wire_code(self.u8()?)
            .map_err(|_| value_malformed(self.table_id))?;
        let bytes = self.fixed::<64>()?;
        DeploymentId::try_new(DeploymentIdConstructorParams {
            form_descriptor: form,
            view: DeploymentIdView { bytes },
        })
        .map_err(|_| value_malformed(self.table_id))
    }

    fn parameter_set_digest(&mut self) -> Result<ParameterSetDigest, RedbStorageError> {
        let form = ParameterSetDigestFormDescriptor::try_from_wire_code(self.u8()?)
            .map_err(|_| value_malformed(self.table_id))?;
        let bytes = self.fixed::<64>()?;
        ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
            form_descriptor: form,
            view: ParameterSetDigestView { bytes },
        })
        .map_err(|_| value_malformed(self.table_id))
    }

    fn principal_id(&mut self) -> Result<PrincipalId, RedbStorageError> {
        let form = PrincipalIdFormDescriptor::try_from_wire_code(self.u8()?)
            .map_err(|_| value_malformed(self.table_id))?;
        let view = match self.u8()? {
            PRINCIPAL_TAG_EVM20 => PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                bytes: self.fixed::<20>()?,
            }),
            PRINCIPAL_TAG_PROTO64 => {
                PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                    bytes: self.fixed::<64>()?,
                })
            }
            _ => return Err(value_malformed(self.table_id)),
        };
        PrincipalId::try_new(PrincipalIdConstructorParams {
            form_descriptor: form,
            view,
        })
        .map_err(|_| value_malformed(self.table_id))
    }

    fn entitlement_id(&mut self) -> Result<EntitlementId, RedbStorageError> {
        let form = EntitlementIdFormDescriptor::try_from_wire_code(self.u8()?)
            .map_err(|_| value_malformed(self.table_id))?;
        let view = match self.u8()? {
            ENTITLEMENT_TAG_EVM256 => EntitlementIdView::EvmUint256(EvmUint256EntitlementView {
                bytes: self.fixed::<32>()?,
            }),
            ENTITLEMENT_TAG_PROTO64 => {
                EntitlementIdView::ProtocolBytes64(ProtocolBytes64EntitlementView {
                    bytes: self.fixed::<64>()?,
                })
            }
            _ => return Err(value_malformed(self.table_id)),
        };
        EntitlementId::try_new(EntitlementIdConstructorParams {
            form_descriptor: form,
            view,
        })
        .map_err(|_| value_malformed(self.table_id))
    }

    fn interval_index(&mut self) -> Result<IntervalIndex, RedbStorageError> {
        let form = IntervalIndexFormDescriptor::try_from_wire_code(self.u8()?)
            .map_err(|_| value_malformed(self.table_id))?;
        let interval = self.u64()?;
        IntervalIndex::try_new(IntervalIndexConstructorParams {
            form_descriptor: form,
            view: IntervalIndexView { interval },
        })
        .map_err(|_| value_malformed(self.table_id))
    }

    fn swarm_locator(&mut self) -> Result<SwarmLocatorProduct, RedbStorageError> {
        let locator_kind = SwarmLocatorKind::try_from_wire_code(self.u8()?)
            .map_err(|_| value_malformed(self.table_id))?;
        let scope = SwarmLocatorScope::try_from_wire_code(self.u8()?)
            .map_err(|_| value_malformed(self.table_id))?;
        let scheme_id = CommitmentSchemeId::try_from_wire_code(self.u8()?)
            .map_err(|_| value_malformed(self.table_id))?;
        let codec_kind = SwarmCodecKind::try_from_wire_code(self.u8()?)
            .map_err(|_| value_malformed(self.table_id))?;
        let form = match (locator_kind, scope) {
            (SwarmLocatorKind::BitTorrentV1, SwarmLocatorScope::RootOnly) => {
                SwarmLocatorForm::BitTorrentV1RootOnly {
                    scheme_id,
                    codec_kind,
                }
            }
            (SwarmLocatorKind::BitTorrentV1, SwarmLocatorScope::DeploymentCiphertext) => {
                SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                    scheme_id,
                    codec_kind,
                }
            }
            (SwarmLocatorKind::BitTorrentV1, SwarmLocatorScope::DeploymentSidecar) => {
                SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                    scheme_id,
                    codec_kind,
                }
            }
            (SwarmLocatorKind::MerkleStreamNative, SwarmLocatorScope::RootOnly) => {
                SwarmLocatorForm::MerkleStreamRootOnly {
                    scheme_id,
                    codec_kind,
                }
            }
            (SwarmLocatorKind::MerkleStreamNative, SwarmLocatorScope::DeploymentCiphertext) => {
                SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                    scheme_id,
                    codec_kind,
                }
            }
            (SwarmLocatorKind::MerkleStreamNative, SwarmLocatorScope::DeploymentSidecar) => {
                SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                    scheme_id,
                    codec_kind,
                }
            }
        };
        let target = match self.u8()? {
            TARGET_TAG_ROOT_ONLY => SwarmLocatorTargetView::RootOnly {
                object_root: self.merkle_root()?,
            },
            TARGET_TAG_DEPLOY_CT => SwarmLocatorTargetView::DeploymentCiphertext {
                deployment_id: self.deployment_id()?,
                object_root: self.merkle_root()?,
            },
            TARGET_TAG_DEPLOY_SIDECAR => SwarmLocatorTargetView::DeploymentSidecar {
                deployment_id: self.deployment_id()?,
                parameter_set_digest: self.parameter_set_digest()?,
                object_root: self.merkle_root()?,
            },
            _ => return Err(value_malformed(self.table_id)),
        };
        let addressing = match self.u8()? {
            ADDR_TAG_BT_V1 => SwarmLocatorPayloadView::BitTorrentV1(BitTorrentV1LocatorView {
                btih: self.fixed::<20>()?,
                magnet_uri: self.len_string()?,
            }),
            ADDR_TAG_MERKLE_STREAM => {
                let relay_hint_uri = if self.bool()? {
                    Some(self.len_string()?)
                } else {
                    None
                };
                SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView {
                    relay_hint_uri,
                })
            }
            _ => return Err(value_malformed(self.table_id)),
        };
        SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
            form,
            view: SwarmLocatorView { target, addressing },
        })
        .map_err(|_| value_malformed(self.table_id))
    }

    fn stage_key(&mut self) -> Result<StageIdempotencyKey, RedbStorageError> {
        let tag = self.u8()?;
        let scope_kind = IdempotencyScopeKind::ALL
            .into_iter()
            .find(|s| s.tag() == tag)
            .ok_or_else(|| value_malformed(self.table_id))?;
        let correlation_id = self.fixed::<CORRELATION_ID_BYTE_LENGTH>()?;
        let stage_identity_digest = self.fixed::<STAGE_IDENTITY_DIGEST_BYTE_LENGTH>()?;
        let issued_at_unix_millis = self.u64()?;
        StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
            scope_kind,
            correlation_id,
            stage_identity_digest,
            issued_at_unix_millis,
        })
        .map_err(|_| value_malformed(self.table_id))
    }
}

pub(super) fn decode_row_frame(
    table_schema: StorageTableSchemaForm,
    bytes: &[u8],
) -> Result<StorageKeyedRecordEntryView, RedbStorageError> {
    let table_id = table_schema.table_id();
    let schema = row_field_frame_schema(table_id)?;
    let codec = FieldFrameCodec::new(FieldFrameCodecConstructorParams {});
    let decoded = codec
        .decode_frame(DecodeFrameParams { schema }, DecodeFramePayload { bytes })
        .map_err(|_| value_malformed(table_id))?;
    let fields = decoded.frame.fields();
    let (FieldValue::Uint8(ver_code), FieldValue::Uint8(schema_code), FieldValue::Bytes(payload)) =
        (&fields[0], &fields[1], &fields[2])
    else {
        return Err(value_malformed(table_id));
    };
    if *ver_code != StorageEncodingVersion::V1.wire_code()
        || *schema_code != table_schema.wire_code()
    {
        return Err(value_malformed(table_id));
    }
    let mut r = BufReader::new(payload, table_id);
    let key = match r.u8()? {
        KEY_TAG_CIPHERTEXT_ROOT => StorageTableKeyView::CiphertextRoot(r.merkle_root()?),
        KEY_TAG_CAS_ASSET_ROOT => StorageTableKeyView::CasAssetRoot(r.merkle_root()?),
        KEY_TAG_ENTITLEMENT => StorageTableKeyView::Entitlement(r.entitlement_id()?),
        KEY_TAG_BYTES64 => StorageTableKeyView::Bytes64Key(r.fixed::<STORAGE_BYTES64_WIDTH>()?),
        _ => return Err(value_malformed(table_id)),
    };
    let record = match r.u8()? {
        RECORD_TAG_CIPHERTEXT_HOLDING => {
            let holding_kind = StorageHoldingKind::try_from_wire_code(r.u8()?)
                .map_err(|_| value_malformed(table_id))?;
            let ciphertext_byte_length = r.u64()?;
            let deployment_id = if r.bool()? {
                Some(r.deployment_id()?)
            } else {
                None
            };
            let loc_count = usize::from(r.u16()?);
            let mut locators = Vec::with_capacity(loc_count);
            for _ in 0..loc_count {
                locators.push(r.swarm_locator()?);
            }
            let sc_count = usize::from(r.u16()?);
            let mut held_sidecars = Vec::with_capacity(sc_count);
            for _ in 0..sc_count {
                held_sidecars.push(HeldSidecarBindingView {
                    parameter_set_digest: r.parameter_set_digest()?,
                    sidecar_root: r.merkle_root()?,
                });
            }
            StorageTableRecordView::CiphertextHolding(Box::new(CiphertextHoldingRecordView {
                holding_kind,
                ciphertext_byte_length,
                deployment_id,
                locators,
                held_sidecars,
            }))
        }
        RECORD_TAG_CAS_INDEX => StorageTableRecordView::CasIndex(Box::new(CasIndexRecordView {
            tarball_byte_length: r.u64()?,
            integrity_digest: r.fixed::<STORAGE_BYTES64_WIDTH>()?,
            resolving_project_count: r.u32()?,
            pinned_by_live_project: r.bool()?,
            last_used_unix_millis: r.u64()?,
        })),
        RECORD_TAG_ENTITLEMENT => {
            StorageTableRecordView::Entitlement(Box::new(EntitlementStorageRecordView {
                asset_root: r.merkle_root()?,
                parameter_set_digest: r.parameter_set_digest()?,
                interval_index: r.interval_index()?,
                envelope_digest: r.fixed::<STORAGE_BYTES64_WIDTH>()?,
                custody_envelope_slot_digest: r.fixed::<STORAGE_BYTES64_WIDTH>()?,
            }))
        }
        RECORD_TAG_PRINCIPAL_METADATA => {
            let record_schema_version = StorageSchemaVersion::try_from_wire_code(r.u8()?)
                .map_err(|_| value_malformed(table_id))?;
            let acting_principal = if r.bool()? {
                Some(r.principal_id()?)
            } else {
                None
            };
            let recorded_at_unix_millis = r.u64()?;
            let canonical_data_bytes = r.len_bytes()?;
            StorageTableRecordView::PrincipalScopedMetadata(Box::new(
                PrincipalScopedMetadataRecordView {
                    record_schema_version,
                    acting_principal,
                    recorded_at_unix_millis,
                    canonical_data_bytes,
                },
            ))
        }
        RECORD_TAG_TRANSACTIONAL_METADATA => {
            let record_schema_version = StorageSchemaVersion::try_from_wire_code(r.u8()?)
                .map_err(|_| value_malformed(table_id))?;
            let settlement_tier = if r.bool()? {
                Some(
                    SettlementTierIdentifier::try_from_wire_code(r.u8()?)
                        .map_err(|_| value_malformed(table_id))?,
                )
            } else {
                None
            };
            let stage_idempotency_key = if r.bool()? {
                Some(r.stage_key()?)
            } else {
                None
            };
            let updated_at_unix_millis = r.u64()?;
            let canonical_data_bytes = r.len_bytes()?;
            StorageTableRecordView::TransactionalMetadata(Box::new(
                TransactionalMetadataRecordView {
                    record_schema_version,
                    settlement_tier,
                    stage_idempotency_key,
                    updated_at_unix_millis,
                    canonical_data_bytes,
                },
            ))
        }
        _ => return Err(value_malformed(table_id)),
    };
    if r.pos != r.bytes.len() {
        return Err(value_malformed(table_id));
    }
    Ok(StorageKeyedRecordEntryView { key, record })
}
