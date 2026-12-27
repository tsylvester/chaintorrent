//! Shared `#[cfg(test)]` fixtures for `adapter-transport-rqbit/adapter` unit and contract tests.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use clock_port::call::{
    CallClockDeps, CallClockDepsOverrides, WiredClockMemberOverrides, build_call_clock_deps,
    build_wired_clock_member,
};
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclaration, ClockDeclarationConstructorParams, ClockIdentifier,
    ClockRequestForm, RetryBackoffBounds, RetryBackoffBoundsParams,
};
use clock_port::port_substitute::{
    ClockPortSubstitute, ClockPortSubstituteConstructorParamsOverrides, build_clock_port_substitute,
};
use concrete_hashing_blake3_bao::concrete::{
    ConstructBlake3BaoHashingDeps, ConstructBlake3BaoHashingParams,
    ConstructBlake3BaoHashingPayload, construct_blake3_bao_hashing,
};
use concrete_hashing_blake3_bao::settings::{
    AdmitBlake3BaoSettingsDeps, AdmitBlake3BaoSettingsParams, admit_blake3_bao_settings,
};
use concrete_hashing_ct_merkle::concrete::{
    CtMerkleHashingConcrete, CtMerkleHashingConcreteConstructorParams,
};
use concrete_hashing_ct_merkle::declaration::{
    CtMerkleDeclaration, CtMerkleDeclarationConstructorParams,
};
use concrete_hashing_ct_merkle::settings::{CtMerkleSettings, CtMerkleSettingsConstructorParams};
use hashing_port::call::{HashingCallDeps, HashingCallMember, HashingCallParams, call_hashing};
use hashing_port::declaration::{
    HashingByteInputForm, HashingByteInputProduct, HashingByteInputProductConstructorParams,
    HashingByteInputRole, HashingByteInputView, HashingIdentifier, HashingInput, HashingOutput,
    HashingSliceRangeForm, HashingSliceRangeProduct, HashingSliceRangeProductConstructorParams,
    HashingSliceRangeView, HashingStagePlanParams,
};
use hashing_port::port::{HashingInvocationEnvelope, HashingPortPayload};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, MerkleOutboardProduct, MerkleRootForm,
    MerkleRootProduct, MerkleVerifiedSliceProduct,
};
use protocol_products::piece_geometry::{
    AddressableExtent, AddressableExtentConstructorParams, CounterLayout,
    EncodePieceGeometryParams, ExtentWireWidth, MIN_PIECE_SIZE_BYTES, PieceGeometry,
    PieceGeometryConstructorParams, PieceGeometryForm, PieceGeometryProduct, PieceGeometryView,
    PieceGroupSize, PieceGroupSizeConstructorParams, PieceSize, PieceSizeConstructorParams,
};
use protocol_products::swarm_locators::SwarmLocatorKind;
use transport_port::declaration::{
    AdmittedTransportHolderScopeParams, SwarmObjectIdentity, SwarmObjectTarget,
    SwarmObjectTargetConstructorParams, TransportDialingOperationKind,
    TransportHolderOperationScope, TransportHolderScope, TransportObjectKind,
    TransportObjectTargetForm, TransportOperationKind, TransportPeerDialPolicy,
};

use crate::settings::{
    ListenInterfaceScope, ListenPortPolicy, RqbitTransportSettings,
    RqbitTransportSettingsOverrides, build_rqbit_transport_settings,
};

pub(super) fn build_loopback_settings(
    overrides: RqbitTransportSettingsOverrides,
) -> RqbitTransportSettings {
    let mut merged = overrides;
    if merged.listen_interface.is_none() {
        merged.listen_interface = Some(ListenInterfaceScope::LoopbackOnly);
    }
    if merged.listen_port.is_none() {
        merged.listen_port = Some(ListenPortPolicy::RandomEphemeral);
    }
    if merged.enable_upnp_port_mapping.is_none() {
        merged.enable_upnp_port_mapping = Some(false);
    }
    build_rqbit_transport_settings(merged)
}

pub(super) fn build_full_local_and_global_holder_scope() -> TransportHolderScope {
    TransportHolderScope::from_admitted(AdmittedTransportHolderScopeParams {
        operation_scope: TransportHolderOperationScope::Dialing {
            first_dialing_operation: TransportDialingOperationKind::AcquireVerifiedPieces,
            additional_operations: BTreeSet::from([
                TransportOperationKind::TranslateRootToLocator,
                TransportOperationKind::StageVerifiedObjectForSeeding,
            ]),
            first_peer_dial_policy: TransportPeerDialPolicy::LocalNetworkAdmitted,
            additional_peer_dial_policies: BTreeSet::from([
                TransportPeerDialPolicy::GlobalUnicastAdmitted,
            ]),
        },
        first_object_kind: TransportObjectKind::DeploymentCiphertext,
        additional_object_kinds: BTreeSet::from([
            TransportObjectKind::HeaderSidecar,
            TransportObjectKind::RootScopedCiphertext,
        ]),
        first_locator_kind: SwarmLocatorKind::BitTorrentV1,
        additional_locator_kinds: BTreeSet::new(),
    })
}

pub(super) fn build_real_hashing_deps() -> Result<HashingCallDeps, Box<dyn std::error::Error>> {
    let ct_settings = CtMerkleSettings::try_new(CtMerkleSettingsConstructorParams {
        raw_settings: serde_json::json!({}),
    })?;
    let ct_decl = CtMerkleDeclaration::try_new(CtMerkleDeclarationConstructorParams {
        member_declaration_params: CtMerkleDeclaration::canonical_member_declaration_params(),
        admitted_settings: Some(ct_settings),
    })?;
    let ct_member_decl = ct_decl.member_declaration().clone();
    let ct_port = CtMerkleHashingConcrete::new(CtMerkleHashingConcreteConstructorParams {
        settings: ct_settings,
        declaration: ct_decl,
    });

    let bao_settings = admit_blake3_bao_settings(
        &AdmitBlake3BaoSettingsDeps {},
        AdmitBlake3BaoSettingsParams {},
        serde_json::json!({}),
    )?
    .settings;
    let bao_member = construct_blake3_bao_hashing(
        &ConstructBlake3BaoHashingDeps {},
        ConstructBlake3BaoHashingParams {},
        ConstructBlake3BaoHashingPayload {
            settings: bao_settings,
        },
    )?
    .member;

    let mut members = BTreeMap::new();
    members.insert(
        HashingIdentifier::CtMerkle,
        HashingCallMember {
            declaration: ct_member_decl,
            port: Arc::new(ct_port),
        },
    );
    members.insert(HashingIdentifier::Blake3Bao, bao_member);
    Ok(HashingCallDeps { members })
}

pub(super) fn build_clock_deps_for_settings(
    settings: &RqbitTransportSettings,
    auto_step_millis: u64,
) -> Result<CallClockDeps, Box<dyn std::error::Error>> {
    let mut accepted_forms = BTreeSet::from([ClockRequestForm::MonotonicSample]);
    let granted_scope = if settings.max_retry_attempts() > 0 {
        let retry_bounds = RetryBackoffBounds::try_new(RetryBackoffBoundsParams {
            base_delay_millis: settings.retry_initial_backoff_millis(),
            max_ceiling_millis: settings.retry_backoff_ceiling_millis(),
            max_attempts: u32::from(settings.max_retry_attempts()),
        })?;
        accepted_forms.insert(ClockRequestForm::RetryBackoffWait(retry_bounds));
        ClockAuthorityScope::MonotonicReadAndWait
    } else {
        ClockAuthorityScope::MonotonicReadOnly
    };
    let clock_decl = ClockDeclaration::try_new(ClockDeclarationConstructorParams {
        identifier: ClockIdentifier::OsClock,
        granted_authority_scope: granted_scope,
        accepted_request_forms: accepted_forms,
        can_raise_post_admission_refusal_or_failure: true,
    })?;
    let sub: ClockPortSubstitute =
        build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
            declaration: Some(clock_decl.clone()),
            auto_step_millis: Some(auto_step_millis),
            ..Default::default()
        });
    Ok(build_call_clock_deps(
        BTreeMap::from([(
            ClockIdentifier::OsClock,
            build_wired_clock_member(
                Box::new(sub),
                WiredClockMemberOverrides {
                    declaration: Some(clock_decl),
                },
            ),
        )]),
        CallClockDepsOverrides::default(),
    ))
}

pub(super) fn default_key() -> StageIdempotencyKey {
    build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
}

pub(super) fn commit_object_and_extract_slices(
    hashing_deps: &HashingCallDeps,
    role: MerkleObjectRole,
    scheme_id: CommitmentSchemeId,
    codec_kind: MerkleCodecKind,
    object_bytes: &[u8],
    piece_size: u32,
) -> Result<
    (
        MerkleRootProduct,
        MerkleOutboardProduct,
        Vec<MerkleVerifiedSliceProduct>,
    ),
    Box<dyn std::error::Error>,
> {
    let key = default_key();
    let identifier = match scheme_id {
        CommitmentSchemeId::CtMerkle512_4kV1 => HashingIdentifier::CtMerkle,
        CommitmentSchemeId::Blake3Bao1k => HashingIdentifier::Blake3Bao,
    };
    let (input_role, root_form) = match role {
        MerkleObjectRole::Ciphertext => (
            HashingByteInputRole::EncryptedPayload,
            MerkleRootForm::Ciphertext {
                scheme_id,
                codec_kind,
            },
        ),
        MerkleObjectRole::Sidecar => (
            HashingByteInputRole::HeaderSidecar,
            MerkleRootForm::Sidecar {
                scheme_id,
                codec_kind,
            },
        ),
        MerkleObjectRole::Plaintext | MerkleObjectRole::ClaimSet => {
            return Err("unsupported test role".into());
        }
    };
    let max_payload_bytes = u32::try_from(object_bytes.len())?;
    let byte_input = HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
        form: HashingByteInputForm {
            input_role,
            max_payload_bytes,
        },
        view: HashingByteInputView {
            input_role,
            payload_bytes: object_bytes.to_vec(),
        },
    })?;
    let HashingOutput::CommitMerkle {
        root,
        outboard: Some(outboard),
    } = call_hashing(
        hashing_deps,
        HashingCallParams {
            identifier,
            plan_params: HashingStagePlanParams::CommitMerkle {
                target_root_form: root_form,
                emit_outboard: true,
            },
        },
        HashingPortPayload {
            idempotency_key: key,
            envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
                payload_bytes: byte_input.clone(),
                verification_secret: None,
            }),
        },
    )?
    else {
        return Err("expected CommitMerkle output with outboard".into());
    };

    let mut slices = Vec::new();
    if object_bytes.is_empty() {
        let slice_range =
            HashingSliceRangeProduct::try_new(HashingSliceRangeProductConstructorParams {
                form: HashingSliceRangeForm { max_slice_bytes: 0 },
                view: HashingSliceRangeView {
                    slice_start: 0,
                    slice_byte_length: 0,
                },
            })?;
        let HashingOutput::ExtractVerifiedSlice { verified_slice } = call_hashing(
            hashing_deps,
            HashingCallParams {
                identifier,
                plan_params: HashingStagePlanParams::ExtractVerifiedSlice { max_slice_bytes: 0 },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExtractVerifiedSlice {
                    object_bytes: byte_input,
                    outboard: outboard.clone(),
                    slice_range,
                    verification_secret: None,
                }),
            },
        )?
        else {
            return Err("expected ExtractVerifiedSlice".into());
        };
        slices.push(verified_slice);
    } else {
        let piece_len_usize = usize::try_from(piece_size)?;
        let mut offset = 0_usize;
        while offset < object_bytes.len() {
            let remaining = object_bytes.len().saturating_sub(offset);
            let len = remaining.min(piece_len_usize);
            let slice_start = u64::try_from(offset)?;
            let slice_byte_length = u32::try_from(len)?;
            let slice_range =
                HashingSliceRangeProduct::try_new(HashingSliceRangeProductConstructorParams {
                    form: HashingSliceRangeForm {
                        max_slice_bytes: slice_byte_length,
                    },
                    view: HashingSliceRangeView {
                        slice_start,
                        slice_byte_length,
                    },
                })?;
            let HashingOutput::ExtractVerifiedSlice { verified_slice } = call_hashing(
                hashing_deps,
                HashingCallParams {
                    identifier,
                    plan_params: HashingStagePlanParams::ExtractVerifiedSlice {
                        max_slice_bytes: slice_byte_length,
                    },
                },
                HashingPortPayload {
                    idempotency_key: key,
                    envelope: HashingInvocationEnvelope::Fresh(
                        HashingInput::ExtractVerifiedSlice {
                            object_bytes: byte_input.clone(),
                            outboard: outboard.clone(),
                            slice_range,
                            verification_secret: None,
                        },
                    ),
                },
            )?
            else {
                return Err("expected ExtractVerifiedSlice".into());
            };
            slices.push(verified_slice);
            offset = offset.saturating_add(len);
        }
    }
    Ok((root, outboard, slices))
}

pub(super) fn build_root_scoped_target(
    scheme_id: CommitmentSchemeId,
    codec_kind: MerkleCodecKind,
    object_root: MerkleRootProduct,
    total_bytes: u128,
) -> Result<(TransportObjectTargetForm, SwarmObjectTarget), Box<dyn std::error::Error>> {
    let geometry_form = PieceGeometryForm::FieldFrame {
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        extent_width: ExtentWireWidth::SixtyFour,
    };
    let target_form = TransportObjectTargetForm {
        object_kind: TransportObjectKind::RootScopedCiphertext,
        commitment_scheme_id: scheme_id,
        merkle_codec_kind: codec_kind,
        geometry_form,
    };
    let geometry = PieceGeometry::try_new(PieceGeometryConstructorParams {
        piece_size: PieceSize::try_new(PieceSizeConstructorParams {
            bytes: MIN_PIECE_SIZE_BYTES,
        })?,
        piece_group_size: PieceGroupSize::try_new(PieceGroupSizeConstructorParams {
            bytes: MIN_PIECE_SIZE_BYTES,
        })?,
        addressable_extent: AddressableExtent::try_new(AddressableExtentConstructorParams {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            total_bytes,
        })?,
    })?;
    let piece_geometry = PieceGeometryProduct::encode(EncodePieceGeometryParams {
        form: geometry_form,
        view: PieceGeometryView { geometry },
    })?;
    let target = SwarmObjectTarget::try_new(SwarmObjectTargetConstructorParams {
        form: target_form,
        identity: SwarmObjectIdentity::RootScopedCiphertext,
        object_root,
        piece_geometry,
    })?;
    Ok((target_form, target))
}
