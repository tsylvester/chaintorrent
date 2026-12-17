//! Unit tests for `TransportDeclarationError` secret-free `Display` formatting, `Error::source` downcasting, and `Send + Sync + 'static` thread safety.

use std::error::Error;

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use protocol_products::deployment_identity::DeploymentIdentityError;
use protocol_products::merkle_commitment::MerkleCommitmentError;
use protocol_products::piece_geometry::PieceGeometryError;
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorKind, SwarmLocatorsError};

use super::{
    TransportCapabilityField, TransportDeclarationError, TransportDomain, TransportObjectKind,
    TransportOperationKind, TransportSlotRelation, TransportTransferEnvelopeForm,
    TransportVerifiedOutputForm, build_transport_locator_translation_form,
    build_transport_object_target_form,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: SW-01@v2, SW-06@v2, EC-02@v2, BRANCH-ERROR-DISPLAY-SECRET-FREE, BRANCH-ERROR-SOURCE-DELEGATE, BRANCH-ERROR-SOURCE-LOCAL
/// Contract: TransportDeclarationError is Send + Sync + 'static, formats non-empty secret-free Display diagnostics across every variant without exposing raw unrecognized strings, delegates Error::source across all six upstream error wrappers, and returns None on local variants.
/// Arrange: all six upstream error variants and representative local variants across identifier, target, piece, batch, translation, envelope, output, holder-scope, and declaration categories, including UnknownIdentifierName holding "RAW_SECRET_MATERIAL_DO_NOT_LEAK".
/// Act: format Display text and inspect std::error::Error::source with downcasting on every variant.
/// Assert: Display strings are non-empty and omit "RAW_SECRET_MATERIAL_DO_NOT_LEAK", upstream variants downcast to their exact inner error values, and local variants return None for Error::source.
#[test]
fn transport_declaration_error_formats_secret_free_diagnostics_and_exposes_delegated_sources() {
    // Arrange
    assert_send_sync_static::<TransportDeclarationError>();
    let target_form = build_transport_object_target_form(Default::default());
    let translation_form = build_transport_locator_translation_form(Default::default());
    let env_form = TransportTransferEnvelopeForm::TranslateRootToLocator {
        target_form,
        emitted_locator_kind: SwarmLocatorKind::BitTorrentV1,
        emitted_swarm_codec_kind: SwarmCodecKind::FieldFrame,
    };
    let out_form = TransportVerifiedOutputForm::LocatorTranslation(translation_form);

    let secret_inner = SecretWrapperError::EmptyDigestKey;
    let idem_inner = IdempotencyPrimitiveError::EmptyFingerprintDigestKey;
    let dep_inner = DeploymentIdentityError::EmptyProductEncoding;
    let geom_inner = PieceGeometryError::EmptyProductEncoding;
    let merkle_inner = MerkleCommitmentError::EmptyCanonicalEncoding;
    let swarm_inner = SwarmLocatorsError::EmptyCanonicalEncoding;

    let delegated = [
        TransportDeclarationError::SecretWrapper(secret_inner),
        TransportDeclarationError::IdempotencyPrimitives(idem_inner),
        TransportDeclarationError::DeploymentIdentity(dep_inner.clone()),
        TransportDeclarationError::PieceGeometry(geom_inner.clone()),
        TransportDeclarationError::MerkleCommitment(merkle_inner.clone()),
        TransportDeclarationError::SwarmLocators(swarm_inner.clone()),
    ];
    let local_variants = vec![
        TransportDeclarationError::UnknownIdentifierName {
            domain: TransportDomain::ObjectKind,
            unrecognized_name: String::from("RAW_SECRET_MATERIAL_DO_NOT_LEAK"),
        },
        TransportDeclarationError::UnknownWireCode {
            domain: TransportDomain::OperationKind,
            wire_code: 0,
        },
        TransportDeclarationError::CheckedArithmeticOverflow,
        TransportDeclarationError::TargetFormMismatch {
            expected_form: target_form,
            actual_form: target_form,
        },
        TransportDeclarationError::ObjectIdentityKindMismatch {
            expected_kind: TransportObjectKind::DeploymentCiphertext,
            actual_kind: TransportObjectKind::HeaderSidecar,
        },
        TransportDeclarationError::ExtentExceedsStreamingU64Ceiling {
            total_bytes: u128::MAX,
        },
        TransportDeclarationError::PieceSizeExceedsTransportCeiling {
            piece_size_bytes: 33_554_432,
            max_piece_payload_bytes: 16_777_216,
        },
        TransportDeclarationError::EmptyVerifiedSliceList,
        TransportDeclarationError::VerifiedSliceCountExceedsMaximum {
            actual_count: 17,
            max_count: 16,
        },
        TransportDeclarationError::VerifiedPiecePayloadExceedsMaximum {
            actual_bytes: 16_777_217,
            max_bytes: 16_777_216,
        },
        TransportDeclarationError::VerifiedSliceRootOrExtentDisagreement {
            expected_total_bytes: 32_768,
            actual_total_bytes: 16_384,
        },
        TransportDeclarationError::NonContiguousVerifiedSliceWindow {
            expected_slice_start: 0,
            actual_slice_start: 4_096,
        },
        TransportDeclarationError::IncompleteVerifiedPieceSpan {
            expected_piece_bytes: 16_384,
            actual_verified_bytes: 4_096,
        },
        TransportDeclarationError::EmptyObjectRequiresRootLeafPayload {
            actual_piece_count: 1,
        },
        TransportDeclarationError::NonEmptyObjectRequiresPieceBatch,
        TransportDeclarationError::NonZeroPayloadOnEmptyObjectRootLeaf { actual_bytes: 64 },
        TransportDeclarationError::EmptyPieceBatch,
        TransportDeclarationError::PieceBatchCountExceedsMaximum {
            actual_count: 1_025,
            max_count: 1_024,
        },
        TransportDeclarationError::NonAscendingPieceBatchOrder {
            previous_piece_index: 2,
            offending_piece_index: 2,
        },
        TransportDeclarationError::LocatorTranslationFormMismatch {
            expected_form: translation_form,
            actual_form: translation_form,
        },
        TransportDeclarationError::LocatorTargetBindingDisagreement,
        TransportDeclarationError::TransferEnvelopeFormMismatch {
            expected_form: env_form,
            actual_form: env_form,
        },
        TransportDeclarationError::OutboardRootOrExtentDisagreement {
            expected_total_bytes: 32_768,
            actual_total_bytes: 0,
        },
        TransportDeclarationError::TranslationRequiresCompleteObjectPieces {
            expected_piece_count: 2,
            actual_piece_count: 1,
        },
        TransportDeclarationError::RelayHintForbiddenOnBitTorrentLocator,
        TransportDeclarationError::EmptyLocatorSet,
        TransportDeclarationError::LocatorSetExceedsMaximum {
            actual_count: 9,
            max_count: 8,
        },
        TransportDeclarationError::DuplicateSwarmLocatorInSet,
        TransportDeclarationError::EmptyMissingPieceSelection,
        TransportDeclarationError::MissingPieceSelectionExceedsMaximum {
            actual_count: 1_025,
            max_count: 1_024,
        },
        TransportDeclarationError::NonAscendingMissingPieceSelection {
            previous_piece_index: 3,
            offending_piece_index: 1,
        },
        TransportDeclarationError::UnfilteredCandidatePeerPolicyForbidden,
        TransportDeclarationError::PeerDialPolicyForbiddenOnTranslation,
        TransportDeclarationError::MissingPeerDialPolicyForNetworkOperation {
            operation_kind: TransportOperationKind::AcquireVerifiedPieces,
        },
        TransportDeclarationError::CandidatePeerCountExceedsMaximum {
            actual_count: 257,
            max_count: 256,
        },
        TransportDeclarationError::CandidatePeerRootDisagreement,
        TransportDeclarationError::DuplicateCandidatePeerEndpoint,
        TransportDeclarationError::VerifiedOutputFormMismatch {
            expected_form: out_form,
            actual_form: out_form,
        },
        TransportDeclarationError::OutputTargetMismatch,
        TransportDeclarationError::ActiveLocatorAbsentFromRequest,
        TransportDeclarationError::DeliveredPiecesDoNotMatchRequestedSelection,
        TransportDeclarationError::RemainingUnfetchedPieceCountInvalid {
            piece_count: 2,
            delivered_count: 1,
            reported_remaining: 2,
        },
        TransportDeclarationError::RegisteredLocatorsMismatch,
        TransportDeclarationError::StagedPieceCountExceedsObjectPieceCount {
            piece_count: 2,
            staged_piece_count: 3,
        },
        TransportDeclarationError::CompleteObjectStagedFlagInconsistent {
            piece_count: 2,
            staged_piece_count: 1,
            complete_object_staged: true,
        },
        TransportDeclarationError::StagedPieceCountBelowDelivered {
            staged_piece_count: 0,
            delivered_piece_count: 1,
        },
        TransportDeclarationError::EmptyDeclaredCapabilitySet {
            field: TransportCapabilityField::SupportedOperations,
        },
        TransportDeclarationError::NonCohesiveOperationSet {
            missing_operation: TransportOperationKind::AcquireVerifiedPieces,
        },
        TransportDeclarationError::IncompleteDeclaredSlotRelations {
            missing_relation: TransportSlotRelation::TargetAndOutboardShareSchemeAndRoot,
        },
        TransportDeclarationError::PeerDialPoliciesRequiredWhenNetworkOperationsPermitted,
        TransportDeclarationError::PeerDialPoliciesForbiddenOnTranslationOnlyScope,
    ];

    // Act
    let secret_src = delegated[0]
        .source()
        .and_then(|s| s.downcast_ref::<SecretWrapperError>());
    let idem_src = delegated[1]
        .source()
        .and_then(|s| s.downcast_ref::<IdempotencyPrimitiveError>());
    let dep_src = delegated[2]
        .source()
        .and_then(|s| s.downcast_ref::<DeploymentIdentityError>());
    let geom_src = delegated[3]
        .source()
        .and_then(|s| s.downcast_ref::<PieceGeometryError>());
    let merkle_src = delegated[4]
        .source()
        .and_then(|s| s.downcast_ref::<MerkleCommitmentError>());
    let swarm_src = delegated[5]
        .source()
        .and_then(|s| s.downcast_ref::<SwarmLocatorsError>());

    // Assert
    assert_eq!(secret_src, Some(&secret_inner));
    assert_eq!(idem_src, Some(&idem_inner));
    assert_eq!(dep_src, Some(&dep_inner));
    assert_eq!(geom_src, Some(&geom_inner));
    assert_eq!(merkle_src, Some(&merkle_inner));
    assert_eq!(swarm_src, Some(&swarm_inner));
    for err in &delegated {
        assert!(!err.to_string().is_empty());
    }
    for err in &local_variants {
        let rendered = err.to_string();
        assert!(!rendered.is_empty());
        assert!(!rendered.contains("RAW_SECRET_MATERIAL_DO_NOT_LEAK"));
        assert!(err.source().is_none());
    }
} // transport_declaration_error_formats_secret_free_diagnostics_and_exposes_delegated_sources
