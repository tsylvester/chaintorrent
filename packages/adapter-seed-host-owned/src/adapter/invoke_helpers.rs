//! Shared product-decoding, locator synthesis, ticket inspection, and `SeedHostError`
//! refusal helpers for [`super`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::secret_wrapper::{KeyedDigest, KeyedDigestParams, SecretWrapper};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use idempotency_store_port::declaration::{
    CustodyEligibleProtocolProduct, ProtocolProductCustodySlotParams, SingleUseCustodySlot,
    SingleUseCustodySlotConstructorParams, SingleUseCustodySlotForm, SingleUseCustodyValue,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdFormDescriptor, DeploymentIdView,
    ParameterSetDigest, SingleUseDeploymentId, SingleUseDeploymentIdConstructorParams,
    VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, DecodeMerkleRootParams, MerkleCodecKind, MerkleRoot, MerkleRootForm,
    MerkleRootProduct, MerkleRootProductConstructorParams, MerkleRootView,
};
use protocol_products::swarm_locators::{
    BTIH_V1_BYTE_LENGTH, BitTorrentV1LocatorView, DecodeSwarmLocatorParams, MAGNET_BTIH_PREFIX,
    MerkleStreamLocatorView, SwarmLocatorForm, SwarmLocatorKind, SwarmLocatorPayloadView,
    SwarmLocatorProduct, SwarmLocatorProductConstructorParams, SwarmLocatorScope,
    SwarmLocatorTargetView, SwarmLocatorView,
};
use seed_host_port::acceptance::SeedHostCompositionRefusal;
use seed_host_port::declaration::{
    MAX_OBJECT_SWARM_LOCATORS, SeedHostDeclarationError, SeedHostIdentifier, SeedHostInputSlot,
    SeedHostObjectRole, SeedHostOperationKind, SeedHostPlanParams, SeedHostSingleUseTicket,
    SeedHostTicketDigestParams,
};
use seed_host_port::error::{
    SeedHostAnyDispositionRefusal, SeedHostBoundaryError, SeedHostDispositionCustody,
    SeedHostError, SeedHostErrorParams, SeedHostInfallibleCause, SeedHostPreEffectDisposition,
    SeedHostRecoverableValueRefusal, SeedHostSlotBoundary,
};
use tracing::Span;

use crate::settings::OwnedSeedHostSettingsField;

use super::interface::{
    OWNED_SEED_HOST_FINGERPRINT_KEY_CUSTOMIZATION, OWNED_SEED_HOST_TICKET_SLOT_INDEX,
};
use super::telemetry::{emit_quota_or_eviction_event, encode_lower_hex};

pub(super) fn boundary_value_refusal(
    operation: SeedHostOperationKind,
    slot: Option<SeedHostInputSlot>,
    source: SeedHostBoundaryError,
    ticket: Option<SeedHostSingleUseTicket>,
) -> SeedHostError {
    SeedHostError::new(SeedHostErrorParams {
        operation: Some(operation),
        cause: SeedHostInfallibleCause::AnyDispositionRefusal {
            member_id: Some(SeedHostIdentifier::Owned),
            refusal: SeedHostAnyDispositionRefusal::BoundaryValidation {
                slot: slot.map(SeedHostSlotBoundary::Input),
                source: Box::new(source),
            },
            custody: SeedHostDispositionCustody::PreEffect {
                disposition: SeedHostPreEffectDisposition::ValueRefusal,
                unconsumed_single_use_ticket: ticket,
            },
        },
    })
}

pub(super) fn map_composition_refusal(
    invoke_span: &Span,
    plan_params: SeedHostPlanParams,
    refusal: SeedHostCompositionRefusal,
    ticket: Option<SeedHostSingleUseTicket>,
) -> SeedHostError {
    let operation = plan_params.operation();
    if matches!(
        refusal,
        SeedHostCompositionRefusal::CapacityQuotaExceedsAuthorityCeiling { .. }
    ) {
        emit_quota_or_eviction_event(invoke_span, OwnedSeedHostSettingsField::CapacityQuota, 0);
    }
    let cause = match refusal {
        SeedHostCompositionRefusal::OperationNotAdmittedByScope { .. }
        | SeedHostCompositionRefusal::ObjectRoleNotAdmittedByScope { .. }
        | SeedHostCompositionRefusal::HoldingKindNotAdmittedByScope { .. }
        | SeedHostCompositionRefusal::CommitmentSchemeNotAdmittedByScope { .. }
        | SeedHostCompositionRefusal::CapacityQuotaExceedsAuthorityCeiling { .. }
        | SeedHostCompositionRefusal::FinalityModeNotAdmitted { .. }
        | SeedHostCompositionRefusal::PostEffectRefusalRequiresCompensableFinality { .. }
        | SeedHostCompositionRefusal::SagaSettlementRequiresCompensableMember { .. }
        | SeedHostCompositionRefusal::CrashRepetitionNotAdmittedByPlan { .. } => {
            SeedHostInfallibleCause::RecoverableValueRefusal {
                member_id: Some(SeedHostIdentifier::Owned),
                refusal: SeedHostRecoverableValueRefusal::AuthorityScopeDenied {
                    operation,
                    object_role: plan_params.object_role(),
                    holding_kind: plan_params.holding_kind(),
                    scheme_id: plan_params.commitment_scheme_id(),
                },
                unconsumed_single_use_ticket: ticket,
            }
        }
        SeedHostCompositionRefusal::UnsupportedMerkleCodec { .. } => {
            SeedHostInfallibleCause::RecoverableValueRefusal {
                member_id: Some(SeedHostIdentifier::Owned),
                refusal: SeedHostRecoverableValueRefusal::InputReceiptForm {
                    slot: SeedHostInputSlot::TargetRoot,
                },
                unconsumed_single_use_ticket: ticket,
            }
        }
        SeedHostCompositionRefusal::UnsupportedSwarmCodec { .. }
        | SeedHostCompositionRefusal::UnsupportedSwarmLocatorKind { .. } => {
            SeedHostInfallibleCause::RecoverableValueRefusal {
                member_id: Some(SeedHostIdentifier::Owned),
                refusal: SeedHostRecoverableValueRefusal::InputReceiptForm {
                    slot: SeedHostInputSlot::Locator,
                },
                unconsumed_single_use_ticket: ticket,
            }
        }
        SeedHostCompositionRefusal::UnsupportedPieceGeometryForm { .. } => {
            SeedHostInfallibleCause::RecoverableValueRefusal {
                member_id: Some(SeedHostIdentifier::Owned),
                refusal: SeedHostRecoverableValueRefusal::InputReceiptForm {
                    slot: SeedHostInputSlot::PieceGeometry,
                },
                unconsumed_single_use_ticket: ticket,
            }
        }
        SeedHostCompositionRefusal::SingleUseTicketFormNotAdmitted { .. } => {
            SeedHostInfallibleCause::RecoverableValueRefusal {
                member_id: Some(SeedHostIdentifier::Owned),
                refusal: SeedHostRecoverableValueRefusal::InputReceiptForm {
                    slot: SeedHostInputSlot::SingleUseTicket,
                },
                unconsumed_single_use_ticket: ticket,
            }
        }
        SeedHostCompositionRefusal::Declaration(decl_err) => {
            SeedHostInfallibleCause::AnyDispositionRefusal {
                member_id: Some(SeedHostIdentifier::Owned),
                refusal: SeedHostAnyDispositionRefusal::BoundaryValidation {
                    slot: None,
                    source: Box::new(SeedHostBoundaryError::Declaration(decl_err)),
                },
                custody: SeedHostDispositionCustody::PreEffect {
                    disposition: SeedHostPreEffectDisposition::ValueRefusal,
                    unconsumed_single_use_ticket: ticket,
                },
            }
        }
    };
    SeedHostError::new(SeedHostErrorParams {
        operation: Some(operation),
        cause,
    })
}

pub(super) fn decode_merkle_root_product(
    product: &MerkleRootProduct,
) -> Result<MerkleRoot, SeedHostBoundaryError> {
    let decoded = product
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: product.form(),
        })
        .map_err(SeedHostBoundaryError::MerkleCommitment)?;
    match decoded.view {
        MerkleRootView::Ciphertext { root, .. }
        | MerkleRootView::Sidecar { root, .. }
        | MerkleRootView::PlaintextPublic { root }
        | MerkleRootView::PlaintextKeyed { root, .. }
        | MerkleRootView::ClaimSet { root } => Ok(root),
        MerkleRootView::PlaintextAbsent => Err(SeedHostBoundaryError::Declaration(
            SeedHostDeclarationError::ForbiddenMerkleObjectRole {
                role: product.form().role(),
            },
        )),
    }
}

pub(super) fn derive_fingerprint_key(
    digest_secret: &SecretWrapper,
) -> Result<KeyedDigest, SeedHostBoundaryError> {
    digest_secret
        .keyed_digest(KeyedDigestParams {
            digest_key: OWNED_SEED_HOST_FINGERPRINT_KEY_CUSTOMIZATION,
            customization: OWNED_SEED_HOST_FINGERPRINT_KEY_CUSTOMIZATION,
            context: b"adapter-seed-host-owned-fingerprint-key",
        })
        .map_err(SeedHostBoundaryError::SecretWrapper)
}

pub(super) fn encode_root_product(
    object_role: SeedHostObjectRole,
    scheme_id: CommitmentSchemeId,
    codec_kind: MerkleCodecKind,
    root: MerkleRoot,
) -> Result<MerkleRootProduct, SeedHostBoundaryError> {
    let (form, view) = match object_role {
        SeedHostObjectRole::Ciphertext => (
            MerkleRootForm::Ciphertext {
                scheme_id,
                codec_kind,
            },
            MerkleRootView::Ciphertext { scheme_id, root },
        ),
        SeedHostObjectRole::Sidecar => (
            MerkleRootForm::Sidecar {
                scheme_id,
                codec_kind,
            },
            MerkleRootView::Sidecar { scheme_id, root },
        ),
    };
    MerkleRootProduct::try_new(MerkleRootProductConstructorParams { form, view })
        .map_err(SeedHostBoundaryError::MerkleCommitment)
}

pub(super) fn synthesize_emitted_locator(
    digest_secret: &SecretWrapper,
    expected_form: SwarmLocatorForm,
    object_role: SeedHostObjectRole,
    root: MerkleRoot,
    deployment_id: Option<&DeploymentId>,
    parameter_set_digest: Option<&ParameterSetDigest>,
) -> Result<SwarmLocatorProduct, SeedHostBoundaryError> {
    let target = match expected_form.scope() {
        SwarmLocatorScope::RootOnly => SwarmLocatorTargetView::RootOnly { object_root: root },
        SwarmLocatorScope::DeploymentCiphertext => match deployment_id {
            Some(dep) => SwarmLocatorTargetView::DeploymentCiphertext {
                deployment_id: dep.clone(),
                object_root: root,
            },
            None => SwarmLocatorTargetView::RootOnly { object_root: root },
        },
        SwarmLocatorScope::DeploymentSidecar => match (deployment_id, parameter_set_digest) {
            (Some(dep), Some(psd)) => SwarmLocatorTargetView::DeploymentSidecar {
                deployment_id: dep.clone(),
                parameter_set_digest: psd.clone(),
                object_root: root,
            },
            _ => SwarmLocatorTargetView::RootOnly { object_root: root },
        },
    };
    let addressing = match expected_form.locator_kind() {
        SwarmLocatorKind::BitTorrentV1 => {
            let digest = digest_secret
                .keyed_digest(KeyedDigestParams {
                    digest_key: OWNED_SEED_HOST_FINGERPRINT_KEY_CUSTOMIZATION,
                    customization: OWNED_SEED_HOST_FINGERPRINT_KEY_CUSTOMIZATION,
                    context: root.as_bytes(),
                })
                .map_err(SeedHostBoundaryError::SecretWrapper)?;
            let mut info_hash = [0_u8; BTIH_V1_BYTE_LENGTH];
            info_hash.copy_from_slice(&digest.bytes[..BTIH_V1_BYTE_LENGTH]);
            if info_hash.iter().all(|&b| b == 0_u8) {
                info_hash[0] = 1_u8;
            }
            let magnet_uri = format!("{MAGNET_BTIH_PREFIX}{}", encode_lower_hex(&info_hash));
            SwarmLocatorPayloadView::BitTorrentV1(BitTorrentV1LocatorView {
                btih: info_hash,
                magnet_uri,
            })
        }
        SwarmLocatorKind::MerkleStreamNative => {
            let _ = object_role;
            SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView {
                relay_hint_uri: None,
            })
        }
    };
    SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
        form: expected_form,
        view: SwarmLocatorView { target, addressing },
    })
    .map_err(SeedHostBoundaryError::SwarmLocators)
}

pub(super) fn validate_optional_ticket(
    ticket: Option<&SeedHostSingleUseTicket>,
    digest_secret: &SecretWrapper,
    digest_key: &[u8],
    stage_key: &StageIdempotencyKey,
) -> Result<Option<KeyedDigest>, SeedHostBoundaryError> {
    let Some(t) = ticket else {
        return Ok(None);
    };
    let desc = t.single_use_form_descriptor();
    match desc.public_material_kind() {
        Some(PublicSingleUseMaterialKind::DeploymentId) => {
            if desc.declared_byte_length() != VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES {
                return Err(SeedHostBoundaryError::Declaration(
                    SeedHostDeclarationError::UnsupportedSingleUseTicketMaterial {
                        material_kind: PublicSingleUseMaterialKind::DeploymentId,
                    },
                ));
            }
        }
        Some(PublicSingleUseMaterialKind::PresenceConfirmationNonce) => {}
        Some(
            other @ (PublicSingleUseMaterialKind::PayloadCipherIv
            | PublicSingleUseMaterialKind::SignedIntent
            | PublicSingleUseMaterialKind::ClaimVoucher),
        ) => {
            return Err(SeedHostBoundaryError::Declaration(
                SeedHostDeclarationError::UnsupportedSingleUseTicketMaterial {
                    material_kind: other,
                },
            ));
        }
        None => {
            return Err(SeedHostBoundaryError::Declaration(
                SeedHostDeclarationError::SecretSingleUseTicketForbidden,
            ));
        }
    }
    let kd = t
        .keyed_digest(SeedHostTicketDigestParams {
            secret: digest_secret,
            digest_key,
            context: stage_key.stage_identity_digest(),
        })
        .map_err(SeedHostBoundaryError::Declaration)?;
    Ok(Some(kd))
}

pub(super) fn validate_locators_against_root(
    locators: &[SwarmLocatorProduct],
    expected_root: MerkleRoot,
) -> Result<(), SeedHostBoundaryError> {
    if locators.len() > MAX_OBJECT_SWARM_LOCATORS {
        return Err(SeedHostBoundaryError::Declaration(
            SeedHostDeclarationError::LocatorCountExceedsMaximum {
                actual_count: locators.len(),
                max_count: MAX_OBJECT_SWARM_LOCATORS,
            },
        ));
    }
    for loc in locators {
        let decoded = loc
            .decode_receipt(DecodeSwarmLocatorParams {
                accepted_form: loc.form(),
            })
            .map_err(SeedHostBoundaryError::SwarmLocators)?;
        let loc_root = match decoded.view.target {
            SwarmLocatorTargetView::RootOnly { object_root }
            | SwarmLocatorTargetView::DeploymentCiphertext { object_root, .. }
            | SwarmLocatorTargetView::DeploymentSidecar { object_root, .. } => object_root,
        };
        if loc_root != expected_root {
            return Err(SeedHostBoundaryError::Declaration(
                SeedHostDeclarationError::ZeroDeduplicationIdentity,
            ));
        }
    }
    Ok(())
}

pub(super) fn build_custodied_ticket_slot(
    tf: SingleUseFormDescriptor,
    td: KeyedDigest,
) -> Option<SingleUseCustodySlot> {
    match tf.public_material_kind() {
        Some(PublicSingleUseMaterialKind::DeploymentId) => {
            let mut bytes = [0_u8; BYTES64_IDENTIFIER_BYTES];
            bytes.copy_from_slice(&td.bytes[..BYTES64_IDENTIFIER_BYTES]);
            if bytes.iter().all(|&b| b == 0_u8) {
                bytes[0] = 1_u8;
            }
            let alloc = SingleUseDeploymentId::try_new(SingleUseDeploymentIdConstructorParams {
                form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
                view: DeploymentIdView { bytes },
            })
            .ok()?;
            Some(SingleUseCustodySlot::from_protocol_product(
                ProtocolProductCustodySlotParams {
                    slot_index: OWNED_SEED_HOST_TICKET_SLOT_INDEX,
                    product: CustodyEligibleProtocolProduct::DeploymentAllocation(alloc),
                },
            ))
        }
        Some(PublicSingleUseMaterialKind::PresenceConfirmationNonce) => {
            let len = tf.declared_byte_length().max(1);
            let mut raw = vec![0_u8; len];
            for (i, b) in raw.iter_mut().enumerate() {
                if let Some(&src) = td.bytes.get(i.checked_rem(td.bytes.len()).unwrap_or(0)) {
                    *b = src;
                }
            }
            if raw.iter().all(|&b| b == 0_u8) {
                raw[0] = 1_u8;
            }
            let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
                form_descriptor: tf,
                material: SingleUseMaterial::Public(raw),
            })
            .ok()?;
            SingleUseCustodySlot::try_new(SingleUseCustodySlotConstructorParams {
                slot_index: OWNED_SEED_HOST_TICKET_SLOT_INDEX,
                slot_form: SingleUseCustodySlotForm::RawWrapper(tf),
                value: SingleUseCustodyValue::RawWrapper(wrapper),
            })
            .ok()
        }
        _ => None,
    }
}
