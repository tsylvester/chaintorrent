//! Deterministic geometry, locator, and move-only single-use stage ticket reconstruction helpers for [`super::run_seed_host_producer_contract`] and [`super::run_seed_host_consumer_contract`].

#![allow(clippy::expect_used)]

use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, ReceiptInspectionParams, SingleUseFormDescriptor,
    SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdFormDescriptor, DeploymentIdView,
    ParameterSetDigest, SingleUseDeploymentId, SingleUseDeploymentIdConstructorParams,
};
use protocol_products::merkle_commitment::MerkleRoot;
use protocol_products::piece_geometry::{
    AddressableExtent, AddressableExtentConstructorParams, DecodePieceGeometryReceiptParams,
    EncodePieceGeometryParams, PieceGeometry, PieceGeometryConstructorParams, PieceGeometryForm,
    PieceGeometryProduct, PieceGeometryView, PieceGroupSize, PieceGroupSizeConstructorParams,
    PieceSize, PieceSizeConstructorParams,
};
use protocol_products::swarm_locators::{
    DecodeSwarmLocatorParams, SwarmCodecKind, SwarmLocatorKind, SwarmLocatorProduct,
    SwarmLocatorProductConstructorParams, SwarmLocatorTargetView, SwarmLocatorView,
};

use crate::declaration::{
    SeedHostDeclaration, SeedHostObjectRole, SeedHostSingleUseTicket,
    SeedHostSingleUseTicketConstructorParams, SeedHostSingleUseTicketPayload,
};

use super::interface::{
    ReconstructedTicketPair, ReconstructedTicketPairReturn, SeedHostContractError,
};
use super::mock_samples::select_swarm_locator_form;

pub(super) fn align_geometry_to_object_length(
    geom_form: PieceGeometryForm,
    template: Option<&PieceGeometryProduct>,
    total_byte_length: u64,
) -> Result<PieceGeometryProduct, SeedHostContractError> {
    let (piece_size, piece_group_size) = match template {
        Some(prod) if prod.form() == geom_form => {
            let decoded = prod
                .decode_receipt(DecodePieceGeometryReceiptParams {
                    accepted_form: geom_form,
                })
                .map_err(|e| {
                    SeedHostContractError::Boundary(
                        crate::error::SeedHostBoundaryError::PieceGeometry(e),
                    )
                })?;
            (
                decoded.geometry.piece_size(),
                decoded.geometry.piece_group_size(),
            )
        }
        Some(_) | None => {
            let ps =
                PieceSize::try_new(PieceSizeConstructorParams { bytes: 16_384 }).map_err(|e| {
                    SeedHostContractError::Boundary(
                        crate::error::SeedHostBoundaryError::PieceGeometry(e),
                    )
                })?;
            let gs = PieceGroupSize::try_new(PieceGroupSizeConstructorParams { bytes: 16_384 })
                .map_err(|e| {
                    SeedHostContractError::Boundary(
                        crate::error::SeedHostBoundaryError::PieceGeometry(e),
                    )
                })?;
            (ps, gs)
        }
    };
    let addressable_extent = AddressableExtent::try_new(AddressableExtentConstructorParams {
        counter_layout: geom_form.counter_layout(),
        total_bytes: u128::from(total_byte_length),
    })
    .map_err(|e| {
        SeedHostContractError::Boundary(crate::error::SeedHostBoundaryError::PieceGeometry(e))
    })?;
    let geometry = PieceGeometry::try_new(PieceGeometryConstructorParams {
        piece_size,
        piece_group_size,
        addressable_extent,
    })
    .map_err(|e| {
        SeedHostContractError::Boundary(crate::error::SeedHostBoundaryError::PieceGeometry(e))
    })?;
    PieceGeometryProduct::encode(EncodePieceGeometryParams {
        form: geom_form,
        view: PieceGeometryView { geometry },
    })
    .map_err(|e| {
        SeedHostContractError::Boundary(crate::error::SeedHostBoundaryError::PieceGeometry(e))
    })
}

pub(super) struct LocatorAlignmentParams<'a> {
    pub(super) locator_kind: SwarmLocatorKind,
    pub(super) swarm_codec: SwarmCodecKind,
    pub(super) object_role: SeedHostObjectRole,
    pub(super) object_root: MerkleRoot,
    pub(super) deployment_id: Option<&'a DeploymentId>,
    pub(super) parameter_set_digest: Option<&'a ParameterSetDigest>,
    pub(super) has_deployment_ticket: bool,
    pub(super) template: &'a SwarmLocatorProduct,
}

pub(super) fn align_locator_to_target(
    params: LocatorAlignmentParams<'_>,
) -> Option<SwarmLocatorProduct> {
    let scheme_id = params.object_root.scheme_id();
    let decoded = params
        .template
        .decode_receipt(DecodeSwarmLocatorParams {
            accepted_form: params.template.form(),
        })
        .ok()?;
    if decoded.view.addressing.locator_kind() != params.locator_kind {
        return None;
    }
    let target = match params.object_role {
        SeedHostObjectRole::Ciphertext => {
            if params.has_deployment_ticket {
                return None;
            }
            match params.deployment_id {
                Some(dep) => SwarmLocatorTargetView::DeploymentCiphertext {
                    deployment_id: dep.clone(),
                    object_root: params.object_root,
                },
                None => SwarmLocatorTargetView::RootOnly {
                    object_root: params.object_root,
                },
            }
        }
        SeedHostObjectRole::Sidecar => {
            if params.has_deployment_ticket {
                return None;
            }
            match (params.deployment_id, params.parameter_set_digest) {
                (Some(dep), Some(psd)) => SwarmLocatorTargetView::DeploymentSidecar {
                    deployment_id: dep.clone(),
                    parameter_set_digest: psd.clone(),
                    object_root: params.object_root,
                },
                (None, None) => SwarmLocatorTargetView::RootOnly {
                    object_root: params.object_root,
                },
                (Some(_), None) | (None, Some(_)) => return None,
            }
        }
    };
    let form = select_swarm_locator_form(
        params.locator_kind,
        target.scope(),
        scheme_id,
        params.swarm_codec,
    );
    SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
        form,
        view: SwarmLocatorView {
            target,
            addressing: decoded.view.addressing,
        },
    })
    .ok()
}

pub(super) fn reconstruct_ticket_from_form_and_seed(
    ticket_form: SingleUseFormDescriptor,
    seed: [u8; 32],
) -> Result<SeedHostSingleUseTicket, SeedHostContractError> {
    match ticket_form.public_material_kind() {
        Some(PublicSingleUseMaterialKind::DeploymentId) => {
            let mut bytes = [0_u8; BYTES64_IDENTIFIER_BYTES];
            bytes[..32].copy_from_slice(&seed);
            bytes[32..].copy_from_slice(&seed);
            if bytes == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                bytes[0] = 0x3A_u8;
            }
            let alloc = SingleUseDeploymentId::try_new(SingleUseDeploymentIdConstructorParams {
                form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
                view: DeploymentIdView { bytes },
            })
            .map_err(|e| {
                SeedHostContractError::Boundary(
                    crate::error::SeedHostBoundaryError::DeploymentIdentity(e),
                )
            })?;
            SeedHostSingleUseTicket::try_new(SeedHostSingleUseTicketConstructorParams {
                payload: SeedHostSingleUseTicketPayload::DeploymentAllocation(alloc),
            })
            .map_err(|e| SeedHostContractError::Declaration(e.reason().clone()))
        }
        Some(PublicSingleUseMaterialKind::PresenceConfirmationNonce) => {
            let len = ticket_form.declared_byte_length();
            let mut payload_bytes = Vec::with_capacity(len);
            for idx in 0..len {
                let seed_idx = idx.checked_rem(32).unwrap_or(0);
                let add_val = u8::try_from(idx.checked_rem(251).unwrap_or(1)).unwrap_or(1_u8);
                let b = seed[seed_idx].wrapping_add(add_val);
                payload_bytes.push(if b == 0 { 0x5A_u8 } else { b });
            }
            let wrapper =
                build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(ticket_form),
                    material: Some(SingleUseMaterial::Public(payload_bytes)),
                });
            let _ = wrapper
                .inspect_for_receipt(ReceiptInspectionParams {
                    accepted_form: ticket_form,
                })
                .map_err(|e| {
                    SeedHostContractError::Boundary(
                        crate::error::SeedHostBoundaryError::SingleUseWrapper(e),
                    )
                })?;
            SeedHostSingleUseTicket::try_new(SeedHostSingleUseTicketConstructorParams {
                payload: SeedHostSingleUseTicketPayload::PresenceConfirmation(wrapper),
            })
            .map_err(|e| SeedHostContractError::Declaration(e.reason().clone()))
        }
        Some(
            PublicSingleUseMaterialKind::PayloadCipherIv
            | PublicSingleUseMaterialKind::SignedIntent
            | PublicSingleUseMaterialKind::ClaimVoucher,
        )
        | None => Err(SeedHostContractError::Declaration(
            crate::declaration::SeedHostDeclarationError::SecretSingleUseTicketForbidden,
        )),
    }
}

pub(super) fn select_preferred_nonce_or_ticket_form(
    declaration: &SeedHostDeclaration,
    prefer_nonce: bool,
) -> Option<SingleUseFormDescriptor> {
    if prefer_nonce {
        for &form in declaration.admitted_single_use_ticket_forms() {
            if form.public_material_kind()
                == Some(PublicSingleUseMaterialKind::PresenceConfirmationNonce)
            {
                return Some(form);
            }
        }
    }
    declaration
        .admitted_single_use_ticket_forms()
        .iter()
        .next()
        .copied()
}

pub(super) fn reconstruct_optional_nonce_ticket_pair(
    nonce_form: Option<SingleUseFormDescriptor>,
    seed: [u8; 32],
) -> ReconstructedTicketPairReturn {
    match nonce_form {
        Some(tf)
            if tf.public_material_kind()
                == Some(PublicSingleUseMaterialKind::PresenceConfirmationNonce) =>
        {
            Ok(ReconstructedTicketPair {
                submitted: Some(reconstruct_ticket_from_form_and_seed(tf, seed)?),
                expected: Some(reconstruct_ticket_from_form_and_seed(tf, seed)?),
            })
        }
        Some(_) | None => Ok(ReconstructedTicketPair {
            submitted: None,
            expected: None,
        }),
    }
}
