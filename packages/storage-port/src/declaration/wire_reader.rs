//! Deterministic big-endian `StorageEncodingVersion::V1` frame reader (`FrameReader`) reconstructing embedded
//! `boundary_wrappers` and `protocol_products` objects through their `try_new` constructors.

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, FencingToken, FencingTokenConstructorParams, IdempotencyScopeKind,
    InputFingerprint, InputFingerprintConstructorParams, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::secret_wrapper::{KEYED_DIGEST_BYTE_LENGTH, KeyedDigest};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
    DeploymentIdFormDescriptor, DeploymentIdView, EVM_PRINCIPAL_ID_BYTES,
    EVM_UINT256_ENTITLEMENT_ID_BYTES, EntitlementId, EntitlementIdConstructorParams,
    EntitlementIdFormDescriptor, EntitlementIdView, EvmBytes20PrincipalView,
    EvmUint256EntitlementView, IntervalIndex, IntervalIndexConstructorParams,
    IntervalIndexFormDescriptor, IntervalIndexView, ParameterSetDigest,
    ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor, ParameterSetDigestView,
    PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64EntitlementView, ProtocolBytes64PrincipalView, SettlementTierIdentifier,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
};
use protocol_products::swarm_locators::{
    BTIH_V1_BYTE_LENGTH, BitTorrentV1LocatorView, MAX_MAGNET_URI_BYTES, MAX_RELAY_HINT_URI_BYTES,
    MerkleStreamLocatorView, SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind,
    SwarmLocatorPayloadView, SwarmLocatorProduct, SwarmLocatorProductConstructorParams,
    SwarmLocatorScope, SwarmLocatorTargetView, SwarmLocatorView,
};

use super::interface::{
    InternalAdmissionReturn, InternalBoolReturn, InternalOptionalAdmissionReturn, InternalU8Return,
    InternalU16Return, InternalU32Return, InternalU64Return, InternalUnitReturn,
    MAX_HELD_SIDECARS_PER_CIPHERTEXT, MAX_LOCATORS_PER_CIPHERTEXT, MAX_TABLE_RECORD_VALUE_BYTES,
    STORAGE_BYTES64_WIDTH, StorageDeclarationError, StorageEncodingVersion, StorageHoldingKind,
    StorageSchemaVersion,
};
use super::interface_products::{
    CasIndexRecordView, CiphertextHoldingRecordView, EntitlementStorageRecordView,
    HeldSidecarBindingView, InternalDeploymentIdReturn, InternalEntitlementIdReturn,
    InternalFencingTokenReturn, InternalFixedArrayReturn, InternalFrameReaderReturn,
    InternalInputFingerprintReturn, InternalIntervalIndexReturn, InternalKeyViewReturn,
    InternalMerkleRootReturn, InternalOptionalDeploymentIdReturn,
    InternalOptionalFencingTokenReturn, InternalOptionalHoldingKindReturn,
    InternalOptionalPrincipalIdReturn, InternalOptionalRecordViewReturn,
    InternalOptionalSettlementTierReturn, InternalOptionalStageKeyReturn,
    InternalOptionalStringReturn, InternalParameterSetDigestReturn, InternalPrincipalIdReturn,
    InternalRecordViewReturn, InternalSidecarBindingReturn, InternalSliceReturn,
    InternalStageKeyReturn, InternalStringReturn, InternalSwarmLocatorFormReturn,
    InternalSwarmLocatorReturn, InternalSwarmPayloadViewReturn, InternalSwarmTargetViewReturn,
    PrincipalScopedMetadataRecordView, StorageTableKeyView, StorageTableRecordView,
    TransactionalMetadataRecordView,
};
use super::wire_codec::{
    ENTITLEMENT_VIEW_TAG_EVM_UINT256, ENTITLEMENT_VIEW_TAG_PROTOCOL_BYTES64, KEY_TAG_BYTES64,
    KEY_TAG_CAS_ASSET_ROOT, KEY_TAG_CIPHERTEXT_ROOT, KEY_TAG_ENTITLEMENT,
    PRINCIPAL_VIEW_TAG_EVM_BYTES20, PRINCIPAL_VIEW_TAG_PROTOCOL_BYTES64, RECORD_TAG_CAS_INDEX,
    RECORD_TAG_CIPHERTEXT_HOLDING, RECORD_TAG_ENTITLEMENT, RECORD_TAG_PRINCIPAL_METADATA,
    RECORD_TAG_TRANSACTIONAL_METADATA,
};

pub(super) struct FrameReader<'a> {
    slice: &'a [u8],
    offset: usize,
}

impl<'a> FrameReader<'a> {
    pub(super) fn open_versioned_body(
        canonical_bytes: &'a [u8],
        max_bytes: usize,
    ) -> InternalFrameReaderReturn<'a> {
        let Some(&version_byte) = canonical_bytes.first() else {
            return Err(StorageDeclarationError::EmptyCanonicalEncoding);
        };
        if canonical_bytes.len() > max_bytes {
            return Err(StorageDeclarationError::EncodedPayloadExceedsMaximum {
                actual_bytes: canonical_bytes.len(),
                max_bytes,
            });
        }
        if StorageEncodingVersion::try_from_wire_code(version_byte).is_err() {
            return Err(StorageDeclarationError::UnsupportedEncodingVersion {
                wire_code: version_byte,
            });
        }
        let body = canonical_bytes
            .get(1..)
            .ok_or(StorageDeclarationError::MalformedCanonicalFrame)?;
        Ok(Self {
            slice: body,
            offset: 0,
        })
    }

    pub(super) fn read_slice(&mut self, len: usize) -> InternalSliceReturn<'a> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or(StorageDeclarationError::MalformedCanonicalFrame)?;
        let chunk = self
            .slice
            .get(self.offset..end)
            .ok_or(StorageDeclarationError::MalformedCanonicalFrame)?;
        self.offset = end;
        Ok(chunk)
    }

    pub(super) fn read_fixed<const N: usize>(&mut self) -> InternalFixedArrayReturn<N> {
        let chunk = self.read_slice(N)?;
        let mut out = [0_u8; N];
        out.copy_from_slice(chunk);
        Ok(out)
    }

    pub(super) fn read_u8(&mut self) -> InternalU8Return {
        Ok(self.read_fixed::<1>()?[0])
    }

    pub(super) fn read_bool(&mut self) -> InternalBoolReturn {
        match self.read_u8()? {
            0_u8 => Ok(false),
            1_u8 => Ok(true),
            2_u8..=u8::MAX => Err(StorageDeclarationError::MalformedCanonicalFrame),
        }
    }

    pub(super) fn read_u16_be(&mut self) -> InternalU16Return {
        Ok(u16::from_be_bytes(self.read_fixed::<2>()?))
    }

    pub(super) fn read_u32_be(&mut self) -> InternalU32Return {
        Ok(u32::from_be_bytes(self.read_fixed::<4>()?))
    }

    pub(super) fn read_u64_be(&mut self) -> InternalU64Return {
        Ok(u64::from_be_bytes(self.read_fixed::<8>()?))
    }

    pub(super) fn read_len_prefixed_slice(&mut self, max_len: usize) -> InternalSliceReturn<'a> {
        let len_u32 = self.read_u32_be()?;
        let len = usize::try_from(len_u32)
            .map_err(|_| StorageDeclarationError::MalformedCanonicalFrame)?;
        if len > max_len {
            return Err(StorageDeclarationError::MalformedCanonicalFrame);
        }
        self.read_slice(len)
    }

    pub(super) fn finish(&self) -> InternalUnitReturn {
        if self.offset != self.slice.len() {
            return Err(StorageDeclarationError::MalformedCanonicalFrame);
        }
        Ok(())
    }

    fn read_optional_with<T, F>(&mut self, read_one: F) -> InternalOptionalAdmissionReturn<T>
    where
        F: FnOnce(&mut Self) -> InternalAdmissionReturn<T>,
    {
        if self.read_bool()? {
            Ok(Some(read_one(self)?))
        } else {
            Ok(None)
        }
    }

    pub(super) fn read_stage_idempotency_key(&mut self) -> InternalStageKeyReturn {
        let scope_kind = IdempotencyScopeKind::from_tag(self.read_u8()?)
            .map_err(StorageDeclarationError::IdempotencyPrimitive)?;
        let correlation_id = self.read_fixed::<CORRELATION_ID_BYTE_LENGTH>()?;
        let stage_identity_digest = self.read_fixed::<STAGE_IDENTITY_DIGEST_BYTE_LENGTH>()?;
        let issued_at_unix_millis = self.read_u64_be()?;
        StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
            scope_kind,
            correlation_id,
            stage_identity_digest,
            issued_at_unix_millis,
        })
        .map_err(StorageDeclarationError::IdempotencyPrimitive)
    }

    pub(super) fn read_optional_stage_idempotency_key(&mut self) -> InternalOptionalStageKeyReturn {
        self.read_optional_with(Self::read_stage_idempotency_key)
    }

    pub(super) fn read_fencing_token(&mut self) -> InternalFencingTokenReturn {
        let sequence = self.read_u64_be()?;
        FencingToken::try_new(FencingTokenConstructorParams { sequence })
            .map_err(StorageDeclarationError::IdempotencyPrimitive)
    }

    pub(super) fn read_optional_fencing_token(&mut self) -> InternalOptionalFencingTokenReturn {
        self.read_optional_with(Self::read_fencing_token)
    }

    pub(super) fn read_input_fingerprint(&mut self) -> InternalInputFingerprintReturn {
        let bytes = self.read_fixed::<KEYED_DIGEST_BYTE_LENGTH>()?;
        InputFingerprint::try_new(InputFingerprintConstructorParams {
            digest: KeyedDigest { bytes },
        })
        .map_err(StorageDeclarationError::IdempotencyPrimitive)
    }

    pub(super) fn read_merkle_root(&mut self) -> InternalMerkleRootReturn {
        let scheme_id = CommitmentSchemeId::try_from_wire_code(self.read_u8()?)
            .map_err(StorageDeclarationError::MerkleCommitment)?;
        let bytes = self.read_fixed::<MERKLE_ROOT_BYTE_LENGTH>()?;
        MerkleRoot::try_new(MerkleRootConstructorParams { scheme_id, bytes })
            .map_err(StorageDeclarationError::MerkleCommitment)
    }

    pub(super) fn read_deployment_id(&mut self) -> InternalDeploymentIdReturn {
        let form_descriptor = DeploymentIdFormDescriptor::try_from_wire_code(self.read_u8()?)
            .map_err(StorageDeclarationError::DeploymentIdentity)?;
        let bytes = self.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
        DeploymentId::try_new(DeploymentIdConstructorParams {
            form_descriptor,
            view: DeploymentIdView { bytes },
        })
        .map_err(StorageDeclarationError::DeploymentIdentity)
    }

    pub(super) fn read_optional_deployment_id(&mut self) -> InternalOptionalDeploymentIdReturn {
        self.read_optional_with(Self::read_deployment_id)
    }

    pub(super) fn read_parameter_set_digest(&mut self) -> InternalParameterSetDigestReturn {
        let form_descriptor = ParameterSetDigestFormDescriptor::try_from_wire_code(self.read_u8()?)
            .map_err(StorageDeclarationError::DeploymentIdentity)?;
        let bytes = self.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
        ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
            form_descriptor,
            view: ParameterSetDigestView { bytes },
        })
        .map_err(StorageDeclarationError::DeploymentIdentity)
    }

    pub(super) fn read_principal_id(&mut self) -> InternalPrincipalIdReturn {
        let form_descriptor = PrincipalIdFormDescriptor::try_from_wire_code(self.read_u8()?)
            .map_err(StorageDeclarationError::DeploymentIdentity)?;
        let view = match self.read_u8()? {
            PRINCIPAL_VIEW_TAG_EVM_BYTES20 => {
                PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                    bytes: self.read_fixed::<EVM_PRINCIPAL_ID_BYTES>()?,
                })
            }
            PRINCIPAL_VIEW_TAG_PROTOCOL_BYTES64 => {
                PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                    bytes: self.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?,
                })
            }
            0_u8 | 3_u8..=u8::MAX => return Err(StorageDeclarationError::MalformedCanonicalFrame),
        };
        PrincipalId::try_new(PrincipalIdConstructorParams {
            form_descriptor,
            view,
        })
        .map_err(StorageDeclarationError::DeploymentIdentity)
    }

    pub(super) fn read_optional_principal_id(&mut self) -> InternalOptionalPrincipalIdReturn {
        self.read_optional_with(Self::read_principal_id)
    }

    pub(super) fn read_entitlement_id(&mut self) -> InternalEntitlementIdReturn {
        let form_descriptor = EntitlementIdFormDescriptor::try_from_wire_code(self.read_u8()?)
            .map_err(StorageDeclarationError::DeploymentIdentity)?;
        let view = match self.read_u8()? {
            ENTITLEMENT_VIEW_TAG_EVM_UINT256 => {
                EntitlementIdView::EvmUint256(EvmUint256EntitlementView {
                    bytes: self.read_fixed::<EVM_UINT256_ENTITLEMENT_ID_BYTES>()?,
                })
            }
            ENTITLEMENT_VIEW_TAG_PROTOCOL_BYTES64 => {
                EntitlementIdView::ProtocolBytes64(ProtocolBytes64EntitlementView {
                    bytes: self.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?,
                })
            }
            0_u8 | 3_u8..=u8::MAX => return Err(StorageDeclarationError::MalformedCanonicalFrame),
        };
        EntitlementId::try_new(EntitlementIdConstructorParams {
            form_descriptor,
            view,
        })
        .map_err(StorageDeclarationError::DeploymentIdentity)
    }

    pub(super) fn read_interval_index(&mut self) -> InternalIntervalIndexReturn {
        let form_descriptor = IntervalIndexFormDescriptor::try_from_wire_code(self.read_u8()?)
            .map_err(StorageDeclarationError::DeploymentIdentity)?;
        let interval = self.read_u64_be()?;
        IntervalIndex::try_new(IntervalIndexConstructorParams {
            form_descriptor,
            view: IntervalIndexView { interval },
        })
        .map_err(StorageDeclarationError::DeploymentIdentity)
    }

    fn read_utf8_string(&mut self, max_len: usize) -> InternalStringReturn {
        let bytes = self.read_len_prefixed_slice(max_len)?;
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| StorageDeclarationError::MalformedCanonicalFrame)
    }

    fn read_optional_utf8_string(&mut self, max_len: usize) -> InternalOptionalStringReturn {
        self.read_optional_with(|reader| reader.read_utf8_string(max_len))
    }

    fn read_swarm_locator_form(&mut self) -> InternalSwarmLocatorFormReturn {
        let locator_kind = SwarmLocatorKind::try_from_wire_code(self.read_u8()?)
            .map_err(StorageDeclarationError::SwarmLocators)?;
        let scope = SwarmLocatorScope::try_from_wire_code(self.read_u8()?)
            .map_err(StorageDeclarationError::SwarmLocators)?;
        let scheme_id = CommitmentSchemeId::try_from_wire_code(self.read_u8()?)
            .map_err(StorageDeclarationError::MerkleCommitment)?;
        let codec_kind = SwarmCodecKind::try_from_wire_code(self.read_u8()?)
            .map_err(StorageDeclarationError::SwarmLocators)?;
        Ok(match (locator_kind, scope) {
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
        })
    }

    fn read_swarm_target(&mut self, scope: SwarmLocatorScope) -> InternalSwarmTargetViewReturn {
        match scope {
            SwarmLocatorScope::RootOnly => Ok(SwarmLocatorTargetView::RootOnly {
                object_root: self.read_merkle_root()?,
            }),
            SwarmLocatorScope::DeploymentCiphertext => {
                let deployment_id = self.read_deployment_id()?;
                let object_root = self.read_merkle_root()?;
                Ok(SwarmLocatorTargetView::DeploymentCiphertext {
                    deployment_id,
                    object_root,
                })
            }
            SwarmLocatorScope::DeploymentSidecar => {
                let deployment_id = self.read_deployment_id()?;
                let parameter_set_digest = self.read_parameter_set_digest()?;
                let object_root = self.read_merkle_root()?;
                Ok(SwarmLocatorTargetView::DeploymentSidecar {
                    deployment_id,
                    parameter_set_digest,
                    object_root,
                })
            }
        }
    }

    fn read_swarm_payload(&mut self, kind: SwarmLocatorKind) -> InternalSwarmPayloadViewReturn {
        match kind {
            SwarmLocatorKind::BitTorrentV1 => {
                let btih = self.read_fixed::<BTIH_V1_BYTE_LENGTH>()?;
                let magnet_uri = self.read_utf8_string(MAX_MAGNET_URI_BYTES)?;
                Ok(SwarmLocatorPayloadView::BitTorrentV1(
                    BitTorrentV1LocatorView { btih, magnet_uri },
                ))
            }
            SwarmLocatorKind::MerkleStreamNative => {
                let relay_hint_uri = self.read_optional_utf8_string(MAX_RELAY_HINT_URI_BYTES)?;
                Ok(SwarmLocatorPayloadView::MerkleStreamNative(
                    MerkleStreamLocatorView { relay_hint_uri },
                ))
            }
        }
    }

    pub(super) fn read_swarm_locator(&mut self) -> InternalSwarmLocatorReturn {
        let form = self.read_swarm_locator_form()?;
        let target = self.read_swarm_target(form.scope())?;
        let addressing = self.read_swarm_payload(form.locator_kind())?;
        SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
            form,
            view: SwarmLocatorView { target, addressing },
        })
        .map_err(StorageDeclarationError::SwarmLocators)
    }

    pub(super) fn read_table_key(&mut self) -> InternalKeyViewReturn {
        match self.read_u8()? {
            KEY_TAG_CIPHERTEXT_ROOT => Ok(StorageTableKeyView::CiphertextRoot(
                self.read_merkle_root()?,
            )),
            KEY_TAG_CAS_ASSET_ROOT => {
                Ok(StorageTableKeyView::CasAssetRoot(self.read_merkle_root()?))
            }
            KEY_TAG_ENTITLEMENT => Ok(StorageTableKeyView::Entitlement(
                self.read_entitlement_id()?,
            )),
            KEY_TAG_BYTES64 => Ok(StorageTableKeyView::Bytes64Key(
                self.read_fixed::<STORAGE_BYTES64_WIDTH>()?,
            )),
            0_u8 | 5_u8..=u8::MAX => Err(StorageDeclarationError::MalformedCanonicalFrame),
        }
    }

    fn read_sidecar_binding(&mut self) -> InternalSidecarBindingReturn {
        let parameter_set_digest = self.read_parameter_set_digest()?;
        let sidecar_root = self.read_merkle_root()?;
        Ok(HeldSidecarBindingView {
            parameter_set_digest,
            sidecar_root,
        })
    }

    fn read_optional_settlement_tier(&mut self) -> InternalOptionalSettlementTierReturn {
        self.read_optional_with(|reader| {
            SettlementTierIdentifier::try_from_wire_code(reader.read_u8()?)
                .map_err(StorageDeclarationError::DeploymentIdentity)
        })
    }

    pub(super) fn read_optional_holding_kind(&mut self) -> InternalOptionalHoldingKindReturn {
        self.read_optional_with(|r| StorageHoldingKind::try_from_wire_code(r.read_u8()?))
    }

    pub(super) fn read_table_record(&mut self) -> InternalRecordViewReturn {
        match self.read_u8()? {
            RECORD_TAG_CIPHERTEXT_HOLDING => {
                let holding_kind = StorageHoldingKind::try_from_wire_code(self.read_u8()?)?;
                let ciphertext_byte_length = self.read_u64_be()?;
                let deployment_id = self.read_optional_deployment_id()?;
                let loc_count = usize::from(self.read_u16_be()?);
                if loc_count > MAX_LOCATORS_PER_CIPHERTEXT {
                    return Err(StorageDeclarationError::InvalidCiphertextLocatorCount {
                        actual_count: loc_count,
                        max_count: MAX_LOCATORS_PER_CIPHERTEXT,
                    });
                }
                let mut locators = Vec::with_capacity(loc_count);
                for _ in 0..loc_count {
                    locators.push(self.read_swarm_locator()?);
                }
                let sc_count = usize::from(self.read_u16_be()?);
                if sc_count > MAX_HELD_SIDECARS_PER_CIPHERTEXT {
                    return Err(StorageDeclarationError::HeldSidecarsExceedMaximum {
                        actual_count: sc_count,
                        max_count: MAX_HELD_SIDECARS_PER_CIPHERTEXT,
                    });
                }
                let mut held_sidecars = Vec::with_capacity(sc_count);
                for _ in 0..sc_count {
                    held_sidecars.push(self.read_sidecar_binding()?);
                }
                Ok(StorageTableRecordView::CiphertextHolding(Box::new(
                    CiphertextHoldingRecordView {
                        holding_kind,
                        ciphertext_byte_length,
                        deployment_id,
                        locators,
                        held_sidecars,
                    },
                )))
            }
            RECORD_TAG_CAS_INDEX => {
                let tarball_byte_length = self.read_u64_be()?;
                let integrity_digest = self.read_fixed::<STORAGE_BYTES64_WIDTH>()?;
                let resolving_project_count = self.read_u32_be()?;
                let pinned_by_live_project = self.read_bool()?;
                let last_used_unix_millis = self.read_u64_be()?;
                Ok(StorageTableRecordView::CasIndex(Box::new(
                    CasIndexRecordView {
                        tarball_byte_length,
                        integrity_digest,
                        resolving_project_count,
                        pinned_by_live_project,
                        last_used_unix_millis,
                    },
                )))
            }
            RECORD_TAG_ENTITLEMENT => {
                let asset_root = self.read_merkle_root()?;
                let parameter_set_digest = self.read_parameter_set_digest()?;
                let interval_index = self.read_interval_index()?;
                let envelope_digest = self.read_fixed::<STORAGE_BYTES64_WIDTH>()?;
                let custody_envelope_slot_digest = self.read_fixed::<STORAGE_BYTES64_WIDTH>()?;
                Ok(StorageTableRecordView::Entitlement(Box::new(
                    EntitlementStorageRecordView {
                        asset_root,
                        parameter_set_digest,
                        interval_index,
                        envelope_digest,
                        custody_envelope_slot_digest,
                    },
                )))
            }
            RECORD_TAG_PRINCIPAL_METADATA => {
                let record_schema_version =
                    StorageSchemaVersion::try_from_wire_code(self.read_u8()?)?;
                let acting_principal = self.read_optional_principal_id()?;
                let recorded_at_unix_millis = self.read_u64_be()?;
                let canonical_data_bytes = self
                    .read_len_prefixed_slice(MAX_TABLE_RECORD_VALUE_BYTES)?
                    .to_vec();
                Ok(StorageTableRecordView::PrincipalScopedMetadata(Box::new(
                    PrincipalScopedMetadataRecordView {
                        record_schema_version,
                        acting_principal,
                        recorded_at_unix_millis,
                        canonical_data_bytes,
                    },
                )))
            }
            RECORD_TAG_TRANSACTIONAL_METADATA => {
                let record_schema_version =
                    StorageSchemaVersion::try_from_wire_code(self.read_u8()?)?;
                let settlement_tier = self.read_optional_settlement_tier()?;
                let stage_idempotency_key = self.read_optional_stage_idempotency_key()?;
                let updated_at_unix_millis = self.read_u64_be()?;
                let canonical_data_bytes = self
                    .read_len_prefixed_slice(MAX_TABLE_RECORD_VALUE_BYTES)?
                    .to_vec();
                Ok(StorageTableRecordView::TransactionalMetadata(Box::new(
                    TransactionalMetadataRecordView {
                        record_schema_version,
                        settlement_tier,
                        stage_idempotency_key,
                        updated_at_unix_millis,
                        canonical_data_bytes,
                    },
                )))
            }
            0_u8 | 6_u8..=u8::MAX => Err(StorageDeclarationError::MalformedCanonicalFrame),
        }
    }

    pub(super) fn read_optional_table_record(&mut self) -> InternalOptionalRecordViewReturn {
        self.read_optional_with(Self::read_table_record)
    }
}
