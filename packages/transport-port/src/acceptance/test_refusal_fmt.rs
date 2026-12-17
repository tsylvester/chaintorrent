//! Unit tests for `transport-port::acceptance` secret-free [`TransportCompositionRefusal`] `Display` formatting and `std::error::Error::source` behavior.

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, MerkleOutboardForm, MerkleRootForm,
    MerkleVerifiedSliceForm,
};
use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};
use protocol_products::swarm_locators::{
    CandidatePeerForm, CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind,
    SwarmLocatorScope,
};

use crate::declaration::{
    TransportCapabilityField, TransportFinalityProfile, TransportIdentifier, TransportInputSlot,
    TransportObjectKind, TransportObjectTargetFormOverrides, TransportOperationKind,
    TransportSlotRelation, TransportTransferEnvelopeForm, build_transport_object_target_form,
};

use super::{TransportAcceptanceDomain, TransportCompositionRefusal, TransportPieceCoverageMode};

/// Covers: IC-05, SW-01, BRANCH-REFUSAL-DISPLAY-SECRET-FREE, BRANCH-REFUSAL-SOURCE-NONE
/// Contract: every TransportCompositionRefusal variant implements Send + Sync + 'static, formats non-empty secret-free Display text from canonical identifier spellings and closed form metadata, and returns None from std::error::Error::source.
/// Arrange: all thirty-four TransportCompositionRefusal variants paired with their expected canonical Display strings, including an unrecognized_name carrying a sentinel secret token that must not leak verbatim into Display output.
/// Act: verify TransportCompositionRefusal satisfies Send + Sync + 'static, format every variant via Display, and query std::error::Error::source on every variant.
/// Assert: TransportCompositionRefusal satisfies Send + Sync + 'static, every Display message equals its expected canonical secret-free text and contains zero raw sentinel secret text, and every Error::source call returns None.
#[test]
fn composition_refusal_formats_secret_free_diagnostics_and_exposes_no_nested_source() {
    // Arrange
    let secret_probe = "SECRET_PROBE_DO_NOT_ECHO_9911";
    let expected_target = build_transport_object_target_form(Default::default());
    let alt_geometry = PieceGeometryForm::EvmAbi {
        counter_layout: CounterLayout::NinetySixIvThirtyTwo,
        extent_width: ExtentWireWidth::TwoFiftySix,
    };
    let alt_target = build_transport_object_target_form(TransportObjectTargetFormOverrides {
        object_kind: Some(TransportObjectKind::HeaderSidecar),
        ..Default::default()
    });
    let expected_envelope = TransportTransferEnvelopeForm::TranslateRootToLocator {
        target_form: expected_target,
        emitted_locator_kind: SwarmLocatorKind::BitTorrentV1,
        emitted_swarm_codec_kind: SwarmCodecKind::FieldFrame,
    };
    let actual_envelope = TransportTransferEnvelopeForm::AcquireVerifiedPieces {
        target_form: alt_target,
        accepted_locator_kind: SwarmLocatorKind::MerkleStreamNative,
        swarm_codec_kind: SwarmCodecKind::EvmAbi,
        candidate_peer_policy: CandidatePeerPolicy::LocalNetworkAdmitted,
    };
    let refusals: [(TransportCompositionRefusal, &'static str); 34] = [
        (
            TransportCompositionRefusal::ZeroProvenanceLineageId,
            "pre-fold DAG provenance lineage_id must be nonzero",
        ),
        (
            TransportCompositionRefusal::UnknownIdentifierName {
                domain: TransportAcceptanceDomain::PieceCoverageMode,
                unrecognized_name: String::from(secret_probe),
            },
            "unrecognized piece_coverage_mode identifier spelling (29 bytes)",
        ),
        (
            TransportCompositionRefusal::UnknownWireCode {
                domain: TransportAcceptanceDomain::Domain,
                wire_code: 0_u8,
            },
            "unrecognized domain wire code 0",
        ),
        (
            TransportCompositionRefusal::UnsupportedExecutionScope {
                member: TransportIdentifier::Rqbit,
                execution_scope: IdempotencyScopeKind::SagaRun,
                finality_profile: TransportFinalityProfile::NonIrreversible,
            },
            "transport member rqbit (non_irreversible) refuses unsupported execution scope saga_run",
        ),
        (
            TransportCompositionRefusal::HolderScopeDisallowsOperation {
                member: TransportIdentifier::Rqbit,
                capability_field: TransportCapabilityField::AllowedOperations,
                operation_kind: TransportOperationKind::StageVerifiedObjectForSeeding,
            },
            "holder scope allowed_operations on member rqbit disallows operation stage_verified_object_for_seeding",
        ),
        (
            TransportCompositionRefusal::HolderScopeDisallowsObjectKind {
                member: TransportIdentifier::Rqbit,
                capability_field: TransportCapabilityField::AllowedObjectKinds,
                object_kind: TransportObjectKind::HeaderSidecar,
            },
            "holder scope allowed_object_kinds on member rqbit disallows object kind header_sidecar",
        ),
        (
            TransportCompositionRefusal::HolderScopeDisallowsLocatorKind {
                member: TransportIdentifier::Rqbit,
                capability_field: TransportCapabilityField::AllowedLocatorKinds,
                locator_kind: SwarmLocatorKind::MerkleStreamNative,
            },
            "holder scope allowed_locator_kinds on member rqbit disallows locator kind merkle_stream_native",
        ),
        (
            TransportCompositionRefusal::HolderScopeDisallowsPeerDialPolicy {
                member: TransportIdentifier::Rqbit,
                capability_field: TransportCapabilityField::AllowedPeerDialPolicies,
                peer_dial_policy: CandidatePeerPolicy::LocalNetworkAdmitted,
            },
            "holder scope allowed_peer_dial_policies on member rqbit disallows peer dial policy local_network_admitted",
        ),
        (
            TransportCompositionRefusal::ObjectKindNotAcceptedByMember {
                member: TransportIdentifier::Rqbit,
                capability_field: TransportCapabilityField::AcceptedObjectKinds,
                object_kind: TransportObjectKind::RootScopedCiphertext,
            },
            "member rqbit declaration accepted_object_kinds refuses object kind root_scoped_ciphertext",
        ),
        (
            TransportCompositionRefusal::CommitmentSchemeNotAcceptedByMember {
                member: TransportIdentifier::Rqbit,
                capability_field: TransportCapabilityField::AcceptedCommitmentSchemes,
                commitment_scheme_id: CommitmentSchemeId::Blake3Bao1k,
            },
            "member rqbit declaration accepted_commitment_schemes refuses commitment scheme blake3_bao_1k",
        ),
        (
            TransportCompositionRefusal::MerkleCodecNotAcceptedByMember {
                member: TransportIdentifier::Rqbit,
                capability_field: TransportCapabilityField::AcceptedMerkleCodecs,
                merkle_codec_kind: MerkleCodecKind::EvmAbi,
            },
            "member rqbit declaration accepted_merkle_codecs refuses Merkle codec evm_abi",
        ),
        (
            TransportCompositionRefusal::PieceGeometryFormNotAcceptedByMember {
                member: TransportIdentifier::Rqbit,
                capability_field: TransportCapabilityField::AcceptedGeometryForms,
                geometry_form: alt_geometry,
            },
            "member rqbit declaration accepted_geometry_forms refuses piece geometry form piece_geometry_evm_abi_aes_ctr_96_iv_32_block_uint256",
        ),
        (
            TransportCompositionRefusal::LocatorKindNotAcceptedByMember {
                member: TransportIdentifier::Rqbit,
                capability_field: TransportCapabilityField::AcceptedLocatorKinds,
                locator_kind: SwarmLocatorKind::MerkleStreamNative,
            },
            "member rqbit declaration accepted_locator_kinds refuses locator kind merkle_stream_native",
        ),
        (
            TransportCompositionRefusal::SwarmCodecNotAcceptedByMember {
                member: TransportIdentifier::Rqbit,
                capability_field: TransportCapabilityField::AcceptedSwarmCodecs,
                swarm_codec_kind: SwarmCodecKind::EvmAbi,
            },
            "member rqbit declaration accepted_swarm_codecs refuses swarm codec evm_abi",
        ),
        (
            TransportCompositionRefusal::PeerDialPolicyNotAcceptedByMember {
                member: TransportIdentifier::Rqbit,
                capability_field: TransportCapabilityField::AcceptedPeerDialPolicies,
                peer_dial_policy: CandidatePeerPolicy::LocalNetworkAdmitted,
            },
            "member rqbit declaration accepted_peer_dial_policies refuses peer dial policy local_network_admitted",
        ),
        (
            TransportCompositionRefusal::EnvelopeFormMismatch {
                member: TransportIdentifier::Rqbit,
                expected_form: expected_envelope,
                actual_form: actual_envelope,
            },
            "member rqbit envelope form mismatch (expected operation translate_root_to_locator, actual operation acquire_verified_pieces)",
        ),
        (
            TransportCompositionRefusal::ObjectTargetFormMismatch {
                member: TransportIdentifier::Rqbit,
                expected_form: expected_target,
                actual_form: alt_target,
            },
            "member rqbit object target form mismatch (expected deployment_ciphertext/ct_merkle_512_4k_v1/field_frame/piece_geometry_field_frame_aes_ctr_64_iv_64_block_uint64, actual header_sidecar/ct_merkle_512_4k_v1/field_frame/piece_geometry_field_frame_aes_ctr_64_iv_64_block_uint64)",
        ),
        (
            TransportCompositionRefusal::TargetDeploymentIdFormMismatch {
                member: TransportIdentifier::Rqbit,
                object_kind: TransportObjectKind::RootScopedCiphertext,
                expected_form: None,
                actual_form: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
            },
            "member rqbit target deployment_id form mismatch for root_scoped_ciphertext (expected none, actual deployment_id_bytes64)",
        ),
        (
            TransportCompositionRefusal::TargetParameterSetDigestFormMismatch {
                member: TransportIdentifier::Rqbit,
                object_kind: TransportObjectKind::HeaderSidecar,
                expected_form: Some(ParameterSetDigestFormDescriptor::CanonicalBytes64),
                actual_form: None,
            },
            "member rqbit target parameter_set_digest form mismatch for header_sidecar (expected parameter_set_digest_bytes64, actual none)",
        ),
        (
            TransportCompositionRefusal::TargetMerkleRootFormMismatch {
                member: TransportIdentifier::Rqbit,
                expected_role: MerkleObjectRole::Ciphertext,
                expected_form: MerkleRootForm::Ciphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
                actual_form: MerkleRootForm::PlaintextAbsent {
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
            },
            "member rqbit target Merkle root form mismatch for role ciphertext (expected ciphertext/ct_merkle_512_4k_v1/field_frame, actual plaintext/none/field_frame)",
        ),
        (
            TransportCompositionRefusal::TargetPieceGeometryFormMismatch {
                member: TransportIdentifier::Rqbit,
                expected_form: expected_target.geometry_form,
                actual_form: alt_geometry,
            },
            "member rqbit target piece geometry form mismatch (expected piece_geometry_field_frame_aes_ctr_64_iv_64_block_uint64, actual piece_geometry_evm_abi_aes_ctr_96_iv_32_block_uint256)",
        ),
        (
            TransportCompositionRefusal::MissingRequiredInputSlot {
                member: TransportIdentifier::Rqbit,
                operation_kind: TransportOperationKind::TranslateRootToLocator,
                slot: TransportInputSlot::Outboard,
            },
            "member rqbit operation translate_root_to_locator missing required input slot outboard",
        ),
        (
            TransportCompositionRefusal::UnexpectedInputSlotForOperation {
                member: TransportIdentifier::Rqbit,
                operation_kind: TransportOperationKind::AcquireVerifiedPieces,
                slot: TransportInputSlot::VerifiedPieces,
            },
            "member rqbit operation acquire_verified_pieces received unexpected input slot verified_pieces",
        ),
        (
            TransportCompositionRefusal::EmptySlotFormDescriptorSet {
                member: TransportIdentifier::Rqbit,
                slot: TransportInputSlot::CandidatePeers,
            },
            "member rqbit input slot candidate_peers carried an empty form-descriptor set",
        ),
        (
            TransportCompositionRefusal::OutboardFormMismatch {
                member: TransportIdentifier::Rqbit,
                relation: TransportSlotRelation::TargetAndOutboardShareSchemeAndRoot,
                expected_form: MerkleOutboardForm::Ciphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
                actual_form: MerkleOutboardForm::Sidecar {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
            },
            "member rqbit outboard form violated target_and_outboard_share_scheme_and_root (expected ciphertext/ct_merkle_512_4k_v1/field_frame, actual sidecar/ct_merkle_512_4k_v1/field_frame)",
        ),
        (
            TransportCompositionRefusal::VerifiedSliceFormMismatch {
                member: TransportIdentifier::Rqbit,
                relation:
                    TransportSlotRelation::TargetAndVerifiedSlicesShareRoleSchemeRootAndExtent,
                expected_form: MerkleVerifiedSliceForm::Ciphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
                actual_form: MerkleVerifiedSliceForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
            },
            "member rqbit verified slice form violated target_and_verified_slices_share_role_scheme_root_and_extent (expected ciphertext/ct_merkle_512_4k_v1/field_frame, actual plaintext/ct_merkle_512_4k_v1/field_frame)",
        ),
        (
            TransportCompositionRefusal::IncompletePieceCoverageForTranslation {
                member: TransportIdentifier::Rqbit,
                relation: TransportSlotRelation::VerifiedPiecesCoverRequestedGeometrySpans,
                actual_coverage: TransportPieceCoverageMode::IncrementalPieceWindow,
            },
            "member rqbit translation violated verified_pieces_cover_requested_geometry_spans with piece coverage incremental_piece_window",
        ),
        (
            TransportCompositionRefusal::SwarmLocatorFormMismatch {
                member: TransportIdentifier::Rqbit,
                relation: TransportSlotRelation::TargetAndLocatorsShareScopeIdentitiesAndRoot,
                expected_scope: SwarmLocatorScope::DeploymentCiphertext,
                expected_form: SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::FieldFrame,
                },
                actual_form: SwarmLocatorForm::BitTorrentV1RootOnly {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::FieldFrame,
                },
            },
            "member rqbit swarm locator form violated target_and_locators_share_scope_identities_and_root for scope deployment_ciphertext (expected bittorrent_v1/deployment_ciphertext/ct_merkle_512_4k_v1/field_frame, actual bittorrent_v1/root_only/ct_merkle_512_4k_v1/field_frame)",
        ),
        (
            TransportCompositionRefusal::UnfilteredCandidatePeerFormForbidden {
                member: TransportIdentifier::Rqbit,
                actual_form: CandidatePeerForm::ObservedUnfiltered {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::FieldFrame,
                },
            },
            "member rqbit forbids unfiltered candidate peer form observed_unfiltered/ct_merkle_512_4k_v1/field_frame",
        ),
        (
            TransportCompositionRefusal::CandidatePeerFormMismatch {
                member: TransportIdentifier::Rqbit,
                relation: TransportSlotRelation::TargetAndCandidatePeersShareSchemeAndRoot,
                expected_form: CandidatePeerForm::LocalNetworkAdmitted {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::FieldFrame,
                },
                actual_form: CandidatePeerForm::GlobalUnicastAdmitted {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::FieldFrame,
                },
            },
            "member rqbit candidate peer form violated target_and_candidate_peers_share_scheme_and_root (expected local_network_admitted/ct_merkle_512_4k_v1/field_frame, actual global_unicast_admitted/ct_merkle_512_4k_v1/field_frame)",
        ),
        (
            TransportCompositionRefusal::TargetIdentityProvenanceShapeMismatch {
                member: TransportIdentifier::Rqbit,
                object_kind: TransportObjectKind::HeaderSidecar,
            },
            "member rqbit pre-fold target identity provenance shape disagreed with header_sidecar",
        ),
        (
            TransportCompositionRefusal::MissingSlotProvenance {
                member: TransportIdentifier::Rqbit,
                slot: TransportInputSlot::SwarmLocators,
            },
            "member rqbit missing pre-fold DAG provenance for wired slot swarm_locators",
        ),
        (
            TransportCompositionRefusal::UnexpectedSlotProvenance {
                member: TransportIdentifier::Rqbit,
                operation_kind: TransportOperationKind::TranslateRootToLocator,
                slot: TransportInputSlot::CandidatePeers,
            },
            "member rqbit operation translate_root_to_locator received unexpected pre-fold DAG provenance for absent slot candidate_peers",
        ),
        (
            TransportCompositionRefusal::SlotProvenanceRelationViolation {
                member: TransportIdentifier::Rqbit,
                relation: TransportSlotRelation::TargetAndOutboardShareSchemeAndRoot,
                slot: TransportInputSlot::Outboard,
            },
            "member rqbit pre-fold DAG provenance for slot outboard violated target_and_outboard_share_scheme_and_root",
        ),
    ];

    // Act
    fn assert_send_sync_static<T: Send + Sync + 'static>() {}
    assert_send_sync_static::<TransportCompositionRefusal>();
    let rendered_and_sources: Vec<(String, &'static str, bool)> = refusals
        .iter()
        .map(|(refusal, expected_display)| {
            (
                refusal.to_string(),
                *expected_display,
                refusal.source().is_none(),
            )
        })
        .collect();

    // Assert
    assert_eq!(rendered_and_sources.len(), 34);
    for (rendered, expected_display, source_is_none) in rendered_and_sources {
        assert_eq!(rendered, expected_display);
        assert!(!rendered.contains(secret_probe));
        assert!(source_is_none);
    }
} // composition_refusal_formats_secret_free_diagnostics_and_exposes_no_nested_source
