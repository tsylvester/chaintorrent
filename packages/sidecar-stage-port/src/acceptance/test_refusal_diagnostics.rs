//! Unit tests for secret-free [`SidecarStageCompositionRefusal`] `Display` formatting and `std::error::Error::source` chaining across all twenty variants.

use std::error::Error;

use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, DeploymentHashCardFormDescriptor,
    MAX_HASH_CARD_LIVE_PARAMETER_SETS, ReleaseCompatibilitySetFormDescriptor, SuiteKdfIdentifier,
    SuiteKemConstructionIdentifier, SuitePayloadCipherIdentifier,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MAX_OUTBOARD_PAYLOAD_BYTES, MerkleCodecKind, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, PieceGeometryError, PieceGeometryWireEncoding,
};
use protocol_products::swarm_locators::SwarmLocatorKind;

use crate::declaration::{
    MAX_SIDECAR_SWARM_OBJECT_BYTES, SidecarCrossSlotRelation, SidecarRequiredInnerFamily,
    SidecarStageDeclarationError, SidecarStageIdentifier, SidecarStageOperationKind,
};

use super::{
    SidecarStageCompositionRefusal, SidecarUnmetDeclarationConstraint, SidecarUnmetInnerCapability,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: IC-05, CR-06, BRANCH-REFUSAL-DISPLAY-AND-ERROR-SOURCE
/// Contract: SidecarStageCompositionRefusal is Send + Sync + 'static, formats all twenty variants with secret-free canonical identifier spellings, and surfaces Error::source only on Declaration and PieceGeometry.
/// Arrange: all twenty SidecarStageCompositionRefusal variants plus all fourteen SidecarUnmetDeclarationConstraint and four SidecarUnmetInnerCapability sub-variants.
/// Act: assert Send + Sync + 'static, render each refusal via Display, and inspect Error::source().
/// Assert: every Display message is non-empty and cites canonical identifier spellings, Declaration and PieceGeometry return Some(source) with exact downcast, and all eighteen direct variants return None.
#[test]
fn refusal_display_and_error_source_cover_all_twenty_variants() {
    // Arrange
    assert_send_sync_static::<SidecarStageCompositionRefusal>();
    let decl_inner = SidecarStageDeclarationError::ZeroKeyedVerificationWrappedMask;
    let geom_inner = PieceGeometryError::PieceSizeNotPowerOfTwo {
        actual_bytes: 12_345,
    };
    let direct_refusals: Vec<(SidecarStageCompositionRefusal, &str)> = vec![
        (
            SidecarStageCompositionRefusal::UnacceptedMemberConstraint {
                member: SidecarStageIdentifier::SidecarStage,
                unmet: SidecarUnmetDeclarationConstraint::Operation(
                    SidecarStageOperationKind::BuildHeaderSidecar,
                ),
            },
            "build_header_sidecar",
        ),
        (
            SidecarStageCompositionRefusal::UnacceptedMemberConstraint {
                member: SidecarStageIdentifier::SidecarStage,
                unmet: SidecarUnmetDeclarationConstraint::CredentialForm(
                    CredentialForm::C12MpCat5Asset,
                ),
            },
            "c12_mp_cat5_asset",
        ),
        (
            SidecarStageCompositionRefusal::UnacceptedMemberConstraint {
                member: SidecarStageIdentifier::SidecarStage,
                unmet: SidecarUnmetDeclarationConstraint::WrapSuite(
                    SidecarWrapSuiteIdentifier::Kmac256OptionH1,
                ),
            },
            "kmac256_option_h1",
        ),
        (
            SidecarStageCompositionRefusal::UnacceptedMemberConstraint {
                member: SidecarStageIdentifier::SidecarStage,
                unmet: SidecarUnmetDeclarationConstraint::CounterLayout(
                    CounterLayout::SixtyFourIvSixtyFour,
                ),
            },
            "aes_ctr_64_iv_64_block",
        ),
        (
            SidecarStageCompositionRefusal::UnacceptedMemberConstraint {
                member: SidecarStageIdentifier::SidecarStage,
                unmet: SidecarUnmetDeclarationConstraint::CommitmentScheme(
                    CommitmentSchemeId::CtMerkle512_4kV1,
                ),
            },
            "ct_merkle_512_4k_v1",
        ),
        (
            SidecarStageCompositionRefusal::UnacceptedMemberConstraint {
                member: SidecarStageIdentifier::SidecarStage,
                unmet: SidecarUnmetDeclarationConstraint::PlaintextDisclosure(
                    PlaintextRootDisclosureMode::Keyed,
                ),
            },
            "keyed",
        ),
        (
            SidecarStageCompositionRefusal::UnacceptedMemberConstraint {
                member: SidecarStageIdentifier::SidecarStage,
                unmet: SidecarUnmetDeclarationConstraint::AuthorityPosture(
                    DeploymentAuthorityPosture::FirstFinderEscrow,
                ),
            },
            "first_finder_escrow",
        ),
        (
            SidecarStageCompositionRefusal::UnacceptedMemberConstraint {
                member: SidecarStageIdentifier::SidecarStage,
                unmet: SidecarUnmetDeclarationConstraint::HashCardForm(
                    DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                ),
            },
            "hash_card_first_finder_escrow_public",
        ),
        (
            SidecarStageCompositionRefusal::UnacceptedMemberConstraint {
                member: SidecarStageIdentifier::SidecarStage,
                unmet: SidecarUnmetDeclarationConstraint::ReleaseSetForm(
                    ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                ),
            },
            "release_compatibility_set_pq_only",
        ),
        (
            SidecarStageCompositionRefusal::UnacceptedMemberConstraint {
                member: SidecarStageIdentifier::SidecarStage,
                unmet: SidecarUnmetDeclarationConstraint::MerkleCodec(MerkleCodecKind::EvmAbi),
            },
            "evm_abi",
        ),
        (
            SidecarStageCompositionRefusal::UnacceptedMemberConstraint {
                member: SidecarStageIdentifier::SidecarStage,
                unmet: SidecarUnmetDeclarationConstraint::GeometryWireEncoding(
                    PieceGeometryWireEncoding::FieldFrame,
                ),
            },
            "field_frame",
        ),
        (
            SidecarStageCompositionRefusal::UnacceptedMemberConstraint {
                member: SidecarStageIdentifier::SidecarStage,
                unmet: SidecarUnmetDeclarationConstraint::ExtentWireWidth(
                    ExtentWireWidth::TwoFiftySix,
                ),
            },
            "uint256",
        ),
        (
            SidecarStageCompositionRefusal::UnacceptedMemberConstraint {
                member: SidecarStageIdentifier::SidecarStage,
                unmet: SidecarUnmetDeclarationConstraint::SwarmLocatorKind(
                    SwarmLocatorKind::MerkleStreamNative,
                ),
            },
            "merkle_stream_native",
        ),
        (
            SidecarStageCompositionRefusal::UnacceptedMemberConstraint {
                member: SidecarStageIdentifier::SidecarStage,
                unmet: SidecarUnmetDeclarationConstraint::CrossSlotRelation(
                    SidecarCrossSlotRelation::StrictPreDecapsulationPhaseOrder,
                ),
            },
            "strict_pre_decapsulation_phase_order",
        ),
        (
            SidecarStageCompositionRefusal::UnsupportedInnerCapability {
                member: SidecarStageIdentifier::SidecarStage,
                unmet: SidecarUnmetInnerCapability::RequiredFamily(
                    SidecarRequiredInnerFamily::Hashing,
                ),
            },
            "hashing",
        ),
        (
            SidecarStageCompositionRefusal::UnsupportedInnerCapability {
                member: SidecarStageIdentifier::SidecarStage,
                unmet: SidecarUnmetInnerCapability::KemConstruction(
                    SuiteKemConstructionIdentifier::C12Mp,
                ),
            },
            "c12_mp",
        ),
        (
            SidecarStageCompositionRefusal::UnsupportedInnerCapability {
                member: SidecarStageIdentifier::SidecarStage,
                unmet: SidecarUnmetInnerCapability::WrappingKdf(SuiteKdfIdentifier::Kmac256),
            },
            "kmac256",
        ),
        (
            SidecarStageCompositionRefusal::UnsupportedInnerCapability {
                member: SidecarStageIdentifier::SidecarStage,
                unmet: SidecarUnmetInnerCapability::PayloadCipher(
                    SuitePayloadCipherIdentifier::Aes256Ctr,
                ),
            },
            "aes_256_ctr",
        ),
        (
            SidecarStageCompositionRefusal::ParameterSetRosterCountOutOfBounds {
                actual_sets: 33,
                max_sets: MAX_HASH_CARD_LIVE_PARAMETER_SETS,
            },
            "33",
        ),
        (
            SidecarStageCompositionRefusal::ZeroLiveParameterSetsInRoster,
            "live",
        ),
        (
            SidecarStageCompositionRefusal::ParameterSetSlotOrdinalOutOfRange {
                slot_ordinal: 32,
                max_sets: MAX_HASH_CARD_LIVE_PARAMETER_SETS,
            },
            "32",
        ),
        (
            SidecarStageCompositionRefusal::DuplicateParameterSetSlotOrdinal { slot_ordinal: 2 },
            "2",
        ),
        (
            SidecarStageCompositionRefusal::UnregisteredParameterSetInRoster { slot_ordinal: 3 },
            "3",
        ),
        (
            SidecarStageCompositionRefusal::RetiredParameterSetRetainsLiveEntitlements {
                slot_ordinal: 4,
            },
            "4",
        ),
        (
            SidecarStageCompositionRefusal::DisallowedLiveSlotOptionH1Suite {
                slot_ordinal: 5,
                credential_form: CredentialForm::C12MpCat5Asset,
                wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
            },
            "blake3_keyed_classical",
        ),
        (
            SidecarStageCompositionRefusal::LiveSlotIncompatibleWithDeploymentCommitment {
                slot_ordinal: 6,
                credential_form: CredentialForm::C12MpCat5Asset,
                deployment_commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
            },
            "blake3_bao_1k",
        ),
        (
            SidecarStageCompositionRefusal::MissingLiveParameterSetSidecarCoverage {
                uncovered_live_slot_ordinal: 7,
            },
            "7",
        ),
        (
            SidecarStageCompositionRefusal::NonLiveOrUnknownCoveredParameterSetSlot {
                slot_ordinal: 8,
            },
            "8",
        ),
        (
            SidecarStageCompositionRefusal::TargetParameterSetNotLiveOrMismatched {
                target_slot_ordinal: 9,
            },
            "9",
        ),
        (
            SidecarStageCompositionRefusal::PlannedExtentExceedsUint64WireWidth {
                total_extent_bytes: u128::from(u64::MAX) + 1,
            },
            "uint64",
        ),
        (
            SidecarStageCompositionRefusal::TargetGroupIndexPresenceMismatch {
                operation: SidecarStageOperationKind::WrapPieceGroupKey,
                has_target_group_index: false,
            },
            "wrap_piece_group_key",
        ),
        (
            SidecarStageCompositionRefusal::PlannedGroupCountExceedsMemberCeiling {
                planned_groups: 20,
                member_max_groups: 16,
            },
            "20",
        ),
        (
            SidecarStageCompositionRefusal::PlannedSidecarObjectExceedsByteCeiling {
                planned_groups: 15_000,
                min_canonical_bytes: Some(70_000_000),
                max_object_bytes: MAX_SIDECAR_SWARM_OBJECT_BYTES,
            },
            "70000000",
        ),
        (
            SidecarStageCompositionRefusal::PlannedSidecarOutboardExceedsByteCeiling {
                planned_groups: 14_342,
                min_outboard_bytes: None,
                max_outboard_bytes: MAX_OUTBOARD_PAYLOAD_BYTES,
            },
            "overflow",
        ),
    ];

    // Act
    let wrapped_decl = SidecarStageCompositionRefusal::Declaration(decl_inner.clone());
    let wrapped_geom = SidecarStageCompositionRefusal::PieceGeometry(geom_inner.clone());
    let wrapped_decl_text = wrapped_decl.to_string();
    let wrapped_geom_text = wrapped_geom.to_string();
    let direct_results: Vec<(String, bool, &str)> = direct_refusals
        .into_iter()
        .map(|(refusal, expected_token)| {
            let rendered = refusal.to_string();
            let has_no_source = refusal.source().is_none();
            (rendered, has_no_source, expected_token)
        })
        .collect();

    // Assert
    assert!(wrapped_decl_text.contains(&decl_inner.to_string()));
    assert_eq!(
        wrapped_decl
            .source()
            .and_then(|err| err.downcast_ref::<SidecarStageDeclarationError>()),
        Some(&decl_inner)
    );
    assert!(wrapped_geom_text.contains(&geom_inner.to_string()));
    assert_eq!(
        wrapped_geom
            .source()
            .and_then(|err| err.downcast_ref::<PieceGeometryError>()),
        Some(&geom_inner)
    );
    for (rendered, has_no_source, expected_token) in direct_results {
        assert!(
            rendered.contains(expected_token),
            "expected `{rendered}` to contain `{expected_token}`"
        );
        assert!(has_no_source);
    }
} // refusal_display_and_error_source_cover_all_twenty_variants
