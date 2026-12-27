//! Production inner-port payload builders for quorum-view, seed-host, and custody calls inside [`super`].

use boundary_wrappers::idempotency_primitives::{InputFingerprint, StageIdempotencyKey};
use chain_port::ledger_views::{
    ChainIdentifier, ChainPqMultiRootHeaderParams, ChainReadObservationContext,
    ChainReadObservationContextConstructorParams, SettlementHeaderRoots,
    SettlementHeaderRootsConstructorParams, SettlementReference,
    SettlementReferenceConstructorParams,
};
use chain_port::quorum_view::{
    QuorumReadQuery, QuorumReferenceSelection, ReadQuorumViewParams, ReadQuorumViewPayload,
};
use custody_port::call::CustodyCallPayload;
use custody_port::declaration::RecipientEnvelopeAlgebra;
use custody_port::port::{
    CustodyFamilyInput, CustodyInvocationEnvelope, CustodyReadQuery, ReadCustodiedMaterialRequest,
};
use protocol_products::deployment_identity::{
    DeploymentId, PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512Root, MERKLE_ROOT_BYTE_LENGTH, MerkleOutboardForm,
    MerkleOutboardProduct, MerkleOutboardProductConstructorParams, MerkleOutboardView, MerkleRoot,
    MerkleRootConstructorParams, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParams, MerkleRootView,
};
use protocol_products::piece_geometry::{
    AddressableExtent, AddressableExtentConstructorParams, CounterLayout,
    EncodePieceGeometryParams, ExtentWireWidth, PieceGeometry, PieceGeometryConstructorParams,
    PieceGeometryForm, PieceGeometryProduct, PieceGeometryView, PieceGroupSize,
    PieceGroupSizeConstructorParams, PieceSize, PieceSizeConstructorParams,
};
use protocol_products::swarm_locators::{SwarmLocatorProduct, SwarmLocatorScope};
use resolution_stage_port::declaration::ResolutionOperatingMode;
use seed_host_port::call::{SeedHostCallParams, SeedHostCallPayload};
use seed_host_port::declaration::{
    ObjectSeedingDirective, SeedHostHoldingKind, SeedHostInput, SeedHostInputConstructorParams,
    SeedHostInspectArchiveRequest, SeedHostInspectArchiveRequestConstructorParams,
    SeedHostInvocationEnvelope, SeedHostObjectRole, SeedHostOperationPayload,
    SeedHostPinCustodyRequest, SeedHostPinCustodyRequestConstructorParams,
};

use crate::error::HedgedResolutionError;

use super::payloads_local::mode_mismatch_err;

fn default_hedged_err() -> HedgedResolutionError {
    mode_mismatch_err(ResolutionOperatingMode::DefaultHedged)
}

/// Builds a `ReadQuorumViewPayload` aligned with `quorum_params`.
pub(super) fn build_quorum_view_payload(
    quorum_params: &ReadQuorumViewParams,
    idempotency_key: StageIdempotencyKey,
    input_fingerprint: InputFingerprint,
) -> Result<ReadQuorumViewPayload, HedgedResolutionError> {
    let header_roots = match quorum_params.chain_identifier {
        ChainIdentifier::Base => {
            SettlementHeaderRoots::try_new(SettlementHeaderRootsConstructorParams::BaseEvm {
                block_hash: [0x21_u8; 32],
                state_root: [0x22_u8; 32],
            })
            .map_err(|_| default_hedged_err())?
        }
        ChainIdentifier::ChainPq => SettlementHeaderRoots::try_new(
            SettlementHeaderRootsConstructorParams::ChainPqMultiRoot(Box::new(
                ChainPqMultiRootHeaderParams {
                    block_hash: [0x21_u8; 64],
                    state_root_64b: [0x22_u8; 64],
                    ancestry_mmr_root_64b: [0x23_u8; 64],
                    receipts_root_64b: [0x24_u8; 64],
                    tx_envelope_root_64b: [0x25_u8; 64],
                    witness_root_64b: [0x26_u8; 64],
                    validators_hash_64b: [0x27_u8; 64],
                    next_validators_hash_64b: [0x28_u8; 64],
                },
            )),
        )
        .map_err(|_| default_hedged_err())?,
    };
    let settlement_reference = SettlementReference::try_new(SettlementReferenceConstructorParams {
        chain_identifier: quorum_params.chain_identifier,
        chain_id_number: 8_453_u64,
        block_height: 1_000_u64,
        settlement_tier: SettlementTierIdentifier::Soft,
        block_timestamp_unix_seconds: 1_700_000_000_u64,
        header_roots,
    })
    .map_err(|_| default_hedged_err())?;
    let observation_context =
        ChainReadObservationContext::try_new(ChainReadObservationContextConstructorParams {
            settlement_reference,
            observed_at_unix_millis: 1_700_000_000_500_u64,
            stage_idempotency_key: Some(idempotency_key),
            fencing_token: None,
            input_fingerprint: Some(input_fingerprint),
        })
        .map_err(|_| default_hedged_err())?;
    Ok(ReadQuorumViewPayload {
        observation_context,
        reference_selection: QuorumReferenceSelection::DiscoverCommonHead {
            target_tier: SettlementTierIdentifier::Soft,
        },
        query: QuorumReadQuery::SettlementHead,
        chain_pq_proof_companion: None,
    })
}

/// Builds a `SeedHostCallPayload` for `PinCustody` with `Voluntary` holding and `Seed` directive.
pub(super) fn build_seed_host_pin_payload(
    target_root: CtMerkle512Root,
    deployment_id: DeploymentId,
    locators: Vec<SwarmLocatorProduct>,
    seed_host_pin_params: &SeedHostCallParams,
    idempotency_key: StageIdempotencyKey,
) -> Result<SeedHostCallPayload, HedgedResolutionError> {
    let scheme_id = seed_host_pin_params.plan_params.commitment_scheme_id();
    let codec_kind = seed_host_pin_params.plan_params.merkle_codec_kind();
    let root_bytes = target_root.to_bytes();
    let merkle_root = match scheme_id {
        CommitmentSchemeId::CtMerkle512_4kV1 => target_root.into_merkle_root(),
        CommitmentSchemeId::Blake3Bao1k => {
            let mut b = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
            b[..32].copy_from_slice(&root_bytes[..32]);
            MerkleRoot::try_new(MerkleRootConstructorParams {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                bytes: b,
            })
            .map_err(|_| default_hedged_err())?
        }
    };
    let root_product = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: MerkleRootForm::Ciphertext {
            scheme_id,
            codec_kind,
        },
        view: MerkleRootView::Ciphertext {
            scheme_id,
            root: merkle_root,
        },
    })
    .map_err(|_| default_hedged_err())?;
    let total_byte_length = 16_384_u64;
    let expected_outboard_bytes = scheme_id
        .expected_outboard_byte_length(total_byte_length)
        .ok_or_else(default_hedged_err)?;
    let mut outboard_bytes = vec![0xAA_u8; expected_outboard_bytes];
    if let Some(header) = outboard_bytes.get_mut(..8) {
        header.copy_from_slice(&total_byte_length.to_le_bytes());
    }
    let outboard = MerkleOutboardProduct::try_new(MerkleOutboardProductConstructorParams {
        form: MerkleOutboardForm::Ciphertext {
            scheme_id,
            codec_kind,
        },
        view: MerkleOutboardView {
            scheme_id,
            disclosure_mode: None,
            root: merkle_root,
            total_byte_length,
            outboard_bytes,
        },
    })
    .map_err(|_| default_hedged_err())?;
    let piece_size = PieceSize::try_new(PieceSizeConstructorParams { bytes: 16_384_u32 })
        .map_err(|_| default_hedged_err())?;
    let piece_group_size =
        PieceGroupSize::try_new(PieceGroupSizeConstructorParams { bytes: 16_384_u32 })
            .map_err(|_| default_hedged_err())?;
    let addressable_extent = AddressableExtent::try_new(AddressableExtentConstructorParams {
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        total_bytes: 16_384_u128,
    })
    .map_err(|_| default_hedged_err())?;
    let geometry = PieceGeometry::try_new(PieceGeometryConstructorParams {
        piece_size,
        piece_group_size,
        addressable_extent,
    })
    .map_err(|_| default_hedged_err())?;
    let piece_geometry = PieceGeometryProduct::encode(EncodePieceGeometryParams {
        form: PieceGeometryForm::FieldFrame {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            extent_width: ExtentWireWidth::SixtyFour,
        },
        view: PieceGeometryView { geometry },
    })
    .map_err(|_| default_hedged_err())?;
    let scoped_deployment_id = match locators.first().map(|loc| loc.form().scope()) {
        Some(SwarmLocatorScope::RootOnly) => None,
        Some(SwarmLocatorScope::DeploymentCiphertext | SwarmLocatorScope::DeploymentSidecar)
        | None => Some(deployment_id),
    };
    let pin_request =
        SeedHostPinCustodyRequest::try_new(SeedHostPinCustodyRequestConstructorParams {
            object_role: SeedHostObjectRole::Ciphertext,
            target_root: root_product,
            deployment_id: scoped_deployment_id,
            parameter_set_digest: None,
            piece_geometry: Some(piece_geometry),
            outboard: Some(outboard),
            verified_slices: Vec::new(),
            holding_kind: SeedHostHoldingKind::Voluntary,
            seeding_directive: ObjectSeedingDirective::Seed,
            locators,
            single_use_ticket: None,
        })
        .map_err(|_| default_hedged_err())?;
    let seed_input = SeedHostInput::try_new(SeedHostInputConstructorParams {
        payload: SeedHostOperationPayload::PinCustody(pin_request),
    })
    .map_err(|_| default_hedged_err())?;
    Ok(SeedHostCallPayload {
        idempotency_key,
        envelope: SeedHostInvocationEnvelope::Fresh(seed_input),
    })
}

/// Builds a `SeedHostCallPayload` for `InspectArchive`.
pub(super) fn build_seed_host_inspect_payload(
    idempotency_key: StageIdempotencyKey,
) -> Result<SeedHostCallPayload, HedgedResolutionError> {
    let inspect_req =
        SeedHostInspectArchiveRequest::try_new(SeedHostInspectArchiveRequestConstructorParams {
            object_role: None,
            target_root: None,
            deployment_id: None,
            holding_kind: None,
        })
        .map_err(|_| default_hedged_err())?;
    let seed_input = SeedHostInput::try_new(SeedHostInputConstructorParams {
        payload: SeedHostOperationPayload::InspectArchive(inspect_req),
    })
    .map_err(|_| default_hedged_err())?;
    Ok(SeedHostCallPayload {
        idempotency_key,
        envelope: SeedHostInvocationEnvelope::Fresh(seed_input),
    })
}

/// Builds a `CustodyCallPayload` for `ReadCustodiedMaterial`.
pub(super) fn build_custody_read_payload(
    principal_id_form: PrincipalIdFormDescriptor,
    idempotency_key: StageIdempotencyKey,
) -> CustodyCallPayload {
    CustodyCallPayload {
        idempotency_key,
        envelope: CustodyInvocationEnvelope::Fresh(Box::new(
            CustodyFamilyInput::ReadCustodiedMaterial(Box::new(ReadCustodiedMaterialRequest {
                principal_id_form,
                expected_blob_header: None,
                query: CustodyReadQuery::RecipientEnvelopeSecret {
                    recipient_algebra: RecipientEnvelopeAlgebra::ModuleLweCat5,
                },
            })),
        )),
    }
}
