//! Unit tests for `transport-port::error` closed identifiers, disposition resumability, receipt-form mismatch projections, and object-scope projections.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use protocol_products::deployment_identity::{
    DeploymentIdConstructorParamsOverrides, DeploymentIdViewOverrides,
    ParameterSetDigestConstructorParamsOverrides, ParameterSetDigestViewOverrides,
    build_deployment_id, build_deployment_id_view, build_parameter_set_digest,
    build_parameter_set_digest_view,
};
use protocol_products::merkle_commitment::{
    MERKLE_ROOT_BYTE_LENGTH, MerkleRootConstructorParamsOverrides, build_merkle_root,
};
use protocol_products::swarm_locators::{
    CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorKind, SwarmLocatorScope,
};

use crate::declaration::{
    TransportCapabilityField, TransportInputSlot, TransportLocatorTranslationFormOverrides,
    TransportObjectKind, TransportObjectTargetFormOverrides, TransportOperationKind,
    TransportSlotRelation, TransportTransferEnvelopeForm, TransportVerifiedOutputForm,
    build_transport_locator_translation_form, build_transport_object_target_form,
};

use super::{
    TransportAlreadyClaimedDisposition, TransportDisposition, TransportErrorDomain,
    TransportErrorValidationError, TransportInterruptionReason, TransportLiveLeaseDisposition,
    TransportNetworkOperationKind, TransportObjectErrorScope, TransportOperationKindNarrowing,
    TransportPieceVerificationFailureReason, TransportReceiptBoundary,
    TransportReceiptFormMismatch, TransportReplayedFailureDisposition,
    TransportUnselectedIdentifierDisposition,
};

fn assert_closed_error_identifier_surface<T>(
    all: &[T],
    expected_names: &[&'static str],
    name_of: fn(T) -> &'static str,
    code_of: fn(T) -> u8,
    admit_name: fn(&str) -> Result<T, TransportErrorValidationError>,
    admit_code: fn(u8) -> Result<T, TransportErrorValidationError>,
) where
    T: Copy
        + Eq
        + Ord
        + std::fmt::Debug
        + TryFrom<&'static str, Error = TransportErrorValidationError>
        + TryFrom<u8, Error = TransportErrorValidationError>,
{
    assert_eq!(all.len(), expected_names.len());
    let mut seen_names = BTreeSet::new();
    let mut seen_codes = BTreeSet::new();
    for (idx, (&variant, &expected_name)) in all.iter().zip(expected_names.iter()).enumerate() {
        let next_idx = idx
            .checked_add(1)
            .expect("variant index plus one fits usize");
        let expected_code = u8::try_from(next_idx).expect("wire code fits u8");
        assert_eq!(name_of(variant), expected_name);
        assert_eq!(code_of(variant), expected_code);
        assert_ne!(expected_code, 0_u8);
        assert!(seen_names.insert(expected_name));
        assert!(seen_codes.insert(expected_code));
        assert_eq!(admit_name(expected_name), Ok(variant));
        assert_eq!(T::try_from(expected_name), Ok(variant));
        assert_eq!(admit_code(expected_code), Ok(variant));
        assert_eq!(T::try_from(expected_code), Ok(variant));
    }
}

/// Covers: SW-01@v2, SW-06@v4, BRANCH-IDENTIFIER-SPELLING@v3, BRANCH-IDENTIFIER-WIRE-CODE@v3, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME@v3, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE@v3
/// Contract: all ten closed error identifier and subset enums map ALL variants to distinct snake-case spellings and ascending nonzero wire codes that round-trip try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8>.
/// Arrange: ALL slices and canonical spellings across all ten closed identifier and subset enums.
/// Act: project name and wire_code and admit every canonical spelling and wire code across all ten identifier and subset types.
/// Assert: every variant matches its declared spelling and 1..=N wire code with 0_u8 unmapped and round-trips all admission entry points.
#[test]
fn closed_identifiers_project_distinct_spellings_and_nonzero_wire_codes_and_round_trip_admissions()
{
    // Arrange
    let domain_names = [
        "domain",
        "disposition",
        "receipt_boundary",
        "piece_verification_failure_reason",
        "interruption_reason",
        "unselected_identifier_disposition",
        "live_lease_disposition",
        "already_claimed_disposition",
        "replayed_failure_disposition",
        "network_operation_kind",
    ];
    let disposition_names = [
        "value_refusal",
        "pre_effect_failure",
        "settled_post_effect_failure",
        "ambiguous_in_flight_failure",
    ];
    let boundary_names = ["input_envelope", "input_slot", "emitted_output"];
    let piece_reason_names = [
        "streaming_merkle_path_mismatch",
        "final_leaf_byte_length_mismatch",
        "piece_span_coverage_mismatch",
        "object_root_or_extent_disagreement",
    ];
    let interruption_names = [
        "peer_disconnected",
        "call_deadline_elapsed",
        "no_reachable_candidate_peers",
    ];
    let unselected_disp_names = ["value_refusal", "pre_effect_failure"];
    let live_lease_disp_names = ["pre_effect_failure", "ambiguous_in_flight_failure"];
    let already_claimed_disp_names = ["value_refusal", "settled_post_effect_failure"];
    let replayed_failure_disp_names = ["value_refusal", "settled_post_effect_failure"];
    let network_op_names = [
        "acquire_verified_pieces",
        "stage_verified_object_for_seeding",
    ];

    // Act
    assert_closed_error_identifier_surface(
        &TransportErrorDomain::ALL,
        &domain_names,
        TransportErrorDomain::name,
        TransportErrorDomain::wire_code,
        TransportErrorDomain::try_from_name,
        TransportErrorDomain::try_from_wire_code,
    );
    assert_closed_error_identifier_surface(
        &TransportDisposition::ALL,
        &disposition_names,
        TransportDisposition::name,
        TransportDisposition::wire_code,
        TransportDisposition::try_from_name,
        TransportDisposition::try_from_wire_code,
    );
    assert_closed_error_identifier_surface(
        &TransportReceiptBoundary::ALL,
        &boundary_names,
        TransportReceiptBoundary::name,
        TransportReceiptBoundary::wire_code,
        TransportReceiptBoundary::try_from_name,
        TransportReceiptBoundary::try_from_wire_code,
    );
    assert_closed_error_identifier_surface(
        &TransportPieceVerificationFailureReason::ALL,
        &piece_reason_names,
        TransportPieceVerificationFailureReason::name,
        TransportPieceVerificationFailureReason::wire_code,
        TransportPieceVerificationFailureReason::try_from_name,
        TransportPieceVerificationFailureReason::try_from_wire_code,
    );
    assert_closed_error_identifier_surface(
        &TransportInterruptionReason::ALL,
        &interruption_names,
        TransportInterruptionReason::name,
        TransportInterruptionReason::wire_code,
        TransportInterruptionReason::try_from_name,
        TransportInterruptionReason::try_from_wire_code,
    );
    assert_closed_error_identifier_surface(
        &TransportUnselectedIdentifierDisposition::ALL,
        &unselected_disp_names,
        TransportUnselectedIdentifierDisposition::name,
        TransportUnselectedIdentifierDisposition::wire_code,
        TransportUnselectedIdentifierDisposition::try_from_name,
        TransportUnselectedIdentifierDisposition::try_from_wire_code,
    );
    assert_closed_error_identifier_surface(
        &TransportLiveLeaseDisposition::ALL,
        &live_lease_disp_names,
        TransportLiveLeaseDisposition::name,
        TransportLiveLeaseDisposition::wire_code,
        TransportLiveLeaseDisposition::try_from_name,
        TransportLiveLeaseDisposition::try_from_wire_code,
    );
    assert_closed_error_identifier_surface(
        &TransportAlreadyClaimedDisposition::ALL,
        &already_claimed_disp_names,
        TransportAlreadyClaimedDisposition::name,
        TransportAlreadyClaimedDisposition::wire_code,
        TransportAlreadyClaimedDisposition::try_from_name,
        TransportAlreadyClaimedDisposition::try_from_wire_code,
    );
    assert_closed_error_identifier_surface(
        &TransportReplayedFailureDisposition::ALL,
        &replayed_failure_disp_names,
        TransportReplayedFailureDisposition::name,
        TransportReplayedFailureDisposition::wire_code,
        TransportReplayedFailureDisposition::try_from_name,
        TransportReplayedFailureDisposition::try_from_wire_code,
    );
    assert_closed_error_identifier_surface(
        &TransportNetworkOperationKind::ALL,
        &network_op_names,
        TransportNetworkOperationKind::name,
        TransportNetworkOperationKind::wire_code,
        TransportNetworkOperationKind::try_from_name,
        TransportNetworkOperationKind::try_from_wire_code,
    );
    let zero_code_unmapped = [
        TransportErrorDomain::try_from_wire_code(0_u8).is_err(),
        TransportDisposition::try_from_wire_code(0_u8).is_err(),
        TransportReceiptBoundary::try_from_wire_code(0_u8).is_err(),
        TransportPieceVerificationFailureReason::try_from_wire_code(0_u8).is_err(),
        TransportInterruptionReason::try_from_wire_code(0_u8).is_err(),
        TransportUnselectedIdentifierDisposition::try_from_wire_code(0_u8).is_err(),
        TransportLiveLeaseDisposition::try_from_wire_code(0_u8).is_err(),
        TransportAlreadyClaimedDisposition::try_from_wire_code(0_u8).is_err(),
        TransportReplayedFailureDisposition::try_from_wire_code(0_u8).is_err(),
        TransportNetworkOperationKind::try_from_wire_code(0_u8).is_err(),
    ];

    // Assert
    assert_eq!(zero_code_unmapped, [true; 10]);
} // closed_identifiers_project_distinct_spellings_and_nonzero_wire_codes_and_round_trip_admissions

/// Covers: SW-01@v2, SW-06@v4, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME@v3, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE@v3
/// Contract: try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> fail closed on unrecognized spellings, 0_u8, and out-of-range wire codes with UnknownIdentifierName or UnknownWireCode naming the owning TransportErrorDomain across all ten identifier and subset enums.
/// Arrange: unrecognized boundary spelling "unknown_variant", reserved 0_u8, and out-of-range 99_u8 across all ten closed identifier and subset enums.
/// Act: invoke try_from_name, TryFrom<&str>, try_from_wire_code(0_u8), and TryFrom::<u8>::try_from(99_u8) on each enum.
/// Assert: every call returns the exact UnknownIdentifierName or UnknownWireCode variant with the owning TransportErrorDomain.
#[test]
fn closed_identifiers_refuse_unknown_spellings_and_wire_codes_with_owning_domain() {
    // Arrange
    let bad_name = "unknown_variant";

    // Act
    let name_refusals = [
        TransportErrorDomain::try_from_name(bad_name).err(),
        TransportErrorDomain::try_from(bad_name).err(),
        TransportDisposition::try_from_name(bad_name).err(),
        TransportDisposition::try_from(bad_name).err(),
        TransportReceiptBoundary::try_from_name(bad_name).err(),
        TransportReceiptBoundary::try_from(bad_name).err(),
        TransportPieceVerificationFailureReason::try_from_name(bad_name).err(),
        TransportPieceVerificationFailureReason::try_from(bad_name).err(),
        TransportInterruptionReason::try_from_name(bad_name).err(),
        TransportInterruptionReason::try_from(bad_name).err(),
        TransportUnselectedIdentifierDisposition::try_from_name(bad_name).err(),
        TransportUnselectedIdentifierDisposition::try_from(bad_name).err(),
        TransportLiveLeaseDisposition::try_from_name(bad_name).err(),
        TransportLiveLeaseDisposition::try_from(bad_name).err(),
        TransportAlreadyClaimedDisposition::try_from_name(bad_name).err(),
        TransportAlreadyClaimedDisposition::try_from(bad_name).err(),
        TransportReplayedFailureDisposition::try_from_name(bad_name).err(),
        TransportReplayedFailureDisposition::try_from(bad_name).err(),
        TransportNetworkOperationKind::try_from_name(bad_name).err(),
        TransportNetworkOperationKind::try_from(bad_name).err(),
    ];
    let code_refusals = [
        TransportErrorDomain::try_from_wire_code(0_u8).err(),
        TransportErrorDomain::try_from(99_u8).err(),
        TransportDisposition::try_from_wire_code(0_u8).err(),
        TransportDisposition::try_from(99_u8).err(),
        TransportReceiptBoundary::try_from_wire_code(0_u8).err(),
        TransportReceiptBoundary::try_from(99_u8).err(),
        TransportPieceVerificationFailureReason::try_from_wire_code(0_u8).err(),
        TransportPieceVerificationFailureReason::try_from(99_u8).err(),
        TransportInterruptionReason::try_from_wire_code(0_u8).err(),
        TransportInterruptionReason::try_from(99_u8).err(),
        TransportUnselectedIdentifierDisposition::try_from_wire_code(0_u8).err(),
        TransportUnselectedIdentifierDisposition::try_from(99_u8).err(),
        TransportLiveLeaseDisposition::try_from_wire_code(0_u8).err(),
        TransportLiveLeaseDisposition::try_from(99_u8).err(),
        TransportAlreadyClaimedDisposition::try_from_wire_code(0_u8).err(),
        TransportAlreadyClaimedDisposition::try_from(99_u8).err(),
        TransportReplayedFailureDisposition::try_from_wire_code(0_u8).err(),
        TransportReplayedFailureDisposition::try_from(99_u8).err(),
        TransportNetworkOperationKind::try_from_wire_code(0_u8).err(),
        TransportNetworkOperationKind::try_from(99_u8).err(),
    ];

    // Assert
    let expected_name_err = |domain: TransportErrorDomain| {
        Some(TransportErrorValidationError::UnknownIdentifierName {
            domain,
            unrecognized_name: String::from(bad_name),
        })
    };
    let expected_code_err = |domain: TransportErrorDomain, wire_code: u8| {
        Some(TransportErrorValidationError::UnknownWireCode { domain, wire_code })
    };
    let expected_names: [Option<TransportErrorValidationError>; 20] = [
        expected_name_err(TransportErrorDomain::Domain),
        expected_name_err(TransportErrorDomain::Domain),
        expected_name_err(TransportErrorDomain::Disposition),
        expected_name_err(TransportErrorDomain::Disposition),
        expected_name_err(TransportErrorDomain::ReceiptBoundary),
        expected_name_err(TransportErrorDomain::ReceiptBoundary),
        expected_name_err(TransportErrorDomain::PieceVerificationFailureReason),
        expected_name_err(TransportErrorDomain::PieceVerificationFailureReason),
        expected_name_err(TransportErrorDomain::InterruptionReason),
        expected_name_err(TransportErrorDomain::InterruptionReason),
        expected_name_err(TransportErrorDomain::UnselectedIdentifierDisposition),
        expected_name_err(TransportErrorDomain::UnselectedIdentifierDisposition),
        expected_name_err(TransportErrorDomain::LiveLeaseDisposition),
        expected_name_err(TransportErrorDomain::LiveLeaseDisposition),
        expected_name_err(TransportErrorDomain::AlreadyClaimedDisposition),
        expected_name_err(TransportErrorDomain::AlreadyClaimedDisposition),
        expected_name_err(TransportErrorDomain::ReplayedFailureDisposition),
        expected_name_err(TransportErrorDomain::ReplayedFailureDisposition),
        expected_name_err(TransportErrorDomain::NetworkOperationKind),
        expected_name_err(TransportErrorDomain::NetworkOperationKind),
    ];
    let expected_codes: [Option<TransportErrorValidationError>; 20] = [
        expected_code_err(TransportErrorDomain::Domain, 0_u8),
        expected_code_err(TransportErrorDomain::Domain, 99_u8),
        expected_code_err(TransportErrorDomain::Disposition, 0_u8),
        expected_code_err(TransportErrorDomain::Disposition, 99_u8),
        expected_code_err(TransportErrorDomain::ReceiptBoundary, 0_u8),
        expected_code_err(TransportErrorDomain::ReceiptBoundary, 99_u8),
        expected_code_err(TransportErrorDomain::PieceVerificationFailureReason, 0_u8),
        expected_code_err(TransportErrorDomain::PieceVerificationFailureReason, 99_u8),
        expected_code_err(TransportErrorDomain::InterruptionReason, 0_u8),
        expected_code_err(TransportErrorDomain::InterruptionReason, 99_u8),
        expected_code_err(TransportErrorDomain::UnselectedIdentifierDisposition, 0_u8),
        expected_code_err(TransportErrorDomain::UnselectedIdentifierDisposition, 99_u8),
        expected_code_err(TransportErrorDomain::LiveLeaseDisposition, 0_u8),
        expected_code_err(TransportErrorDomain::LiveLeaseDisposition, 99_u8),
        expected_code_err(TransportErrorDomain::AlreadyClaimedDisposition, 0_u8),
        expected_code_err(TransportErrorDomain::AlreadyClaimedDisposition, 99_u8),
        expected_code_err(TransportErrorDomain::ReplayedFailureDisposition, 0_u8),
        expected_code_err(TransportErrorDomain::ReplayedFailureDisposition, 99_u8),
        expected_code_err(TransportErrorDomain::NetworkOperationKind, 0_u8),
        expected_code_err(TransportErrorDomain::NetworkOperationKind, 99_u8),
    ];
    assert_eq!(name_refusals, expected_names);
    assert_eq!(code_refusals, expected_codes);
    assert_eq!(
        TransportInterruptionReason::try_from_name("transfer_cancelled"),
        Err(TransportErrorValidationError::UnknownIdentifierName {
            domain: TransportErrorDomain::InterruptionReason,
            unrecognized_name: String::from("transfer_cancelled"),
        })
    );
    assert_eq!(
        TransportInterruptionReason::try_from_wire_code(4_u8),
        Err(TransportErrorValidationError::UnknownWireCode {
            domain: TransportErrorDomain::InterruptionReason,
            wire_code: 4_u8,
        })
    );
} // closed_identifiers_refuse_unknown_spellings_and_wire_codes_with_owning_domain

/// Covers: SW-01@v2, SW-06@v4, BRANCH-DISPOSITION-RESUMABLE-PRE-EFFECT-STATE
/// Contract: TransportDisposition::preserves_resumable_pre_effect_state returns true on ValueRefusal and PreEffectFailure and false on SettledPostEffectFailure and AmbiguousInFlightFailure.
/// Arrange: all four closed TransportDisposition variants paired with their expected boolean verdicts.
/// Act: evaluate preserves_resumable_pre_effect_state on every variant.
/// Assert: ValueRefusal and PreEffectFailure yield true while SettledPostEffectFailure and AmbiguousInFlightFailure yield false.
#[test]
fn transport_disposition_classifies_resumable_pre_effect_state() {
    // Arrange
    let dispositions = TransportDisposition::ALL;
    let expected = [true, true, false, false];

    // Act
    let actual = dispositions.map(TransportDisposition::preserves_resumable_pre_effect_state);

    // Assert
    assert_eq!(actual, expected);
} // transport_disposition_classifies_resumable_pre_effect_state

/// Covers: SW-01@v2, SW-06@v4, BRANCH-RECEIPT-MISMATCH-PROJECTION
/// Contract: TransportReceiptFormMismatch projects boundary and implied_operation_kind across InputEnvelopeForm, InputSlotCapability, SlotRelation, and OutputEnvelopeForm.
/// Arrange: distinct input-envelope, input-slot capability, slot-relation, and output-envelope mismatch descriptors across TranslateRootToLocator, AcquireVerifiedPieces, and StageVerifiedObjectForSeeding.
/// Act: query boundary() and implied_operation_kind() on all four TransportReceiptFormMismatch variants.
/// Assert: InputEnvelopeForm yields (InputEnvelope, Some(expected_op)), InputSlotCapability and SlotRelation yield (InputSlot, None), and OutputEnvelopeForm yields (EmittedOutput, Some(expected_op)).
#[test]
fn receipt_form_mismatch_projects_boundary_and_implied_operation_kind() {
    // Arrange
    let target_form =
        build_transport_object_target_form(TransportObjectTargetFormOverrides::default());
    let input_mismatch = TransportReceiptFormMismatch::InputEnvelopeForm {
        expected_form: TransportTransferEnvelopeForm::AcquireVerifiedPieces {
            target_form,
            accepted_locator_kind: SwarmLocatorKind::BitTorrentV1,
            swarm_codec_kind: SwarmCodecKind::FieldFrame,
            candidate_peer_policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
        },
        actual_form: TransportTransferEnvelopeForm::TranslateRootToLocator {
            target_form,
            emitted_locator_kind: SwarmLocatorKind::BitTorrentV1,
            emitted_swarm_codec_kind: SwarmCodecKind::FieldFrame,
        },
    };
    let slot_mismatch = TransportReceiptFormMismatch::InputSlotCapability {
        slot: TransportInputSlot::ObjectTarget,
        capability_field: TransportCapabilityField::AcceptedObjectKinds,
    };
    let relation_mismatch = TransportReceiptFormMismatch::SlotRelation {
        violated_relation: TransportSlotRelation::TargetAndOutboardShareSchemeAndRoot,
    };
    let output_mismatch = TransportReceiptFormMismatch::OutputEnvelopeForm {
        expected_form: TransportVerifiedOutputForm::StagedSeedReceipt {
            target_form,
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            swarm_codec_kind: SwarmCodecKind::FieldFrame,
        },
        actual_form: TransportVerifiedOutputForm::LocatorTranslation(
            build_transport_locator_translation_form(
                TransportLocatorTranslationFormOverrides::default(),
            ),
        ),
    };
    let mismatches = [
        input_mismatch,
        slot_mismatch,
        relation_mismatch,
        output_mismatch,
    ];

    // Act
    let boundaries = mismatches.map(TransportReceiptFormMismatch::boundary);
    let implied_ops = mismatches.map(TransportReceiptFormMismatch::implied_operation_kind);

    // Assert
    assert_eq!(
        boundaries,
        [
            TransportReceiptBoundary::InputEnvelope,
            TransportReceiptBoundary::InputSlot,
            TransportReceiptBoundary::InputSlot,
            TransportReceiptBoundary::EmittedOutput,
        ]
    );
    assert_eq!(
        implied_ops,
        [
            Some(TransportOperationKind::AcquireVerifiedPieces),
            None,
            None,
            Some(TransportOperationKind::StageVerifiedObjectForSeeding),
        ]
    );
} // receipt_form_mismatch_projects_boundary_and_implied_operation_kind

/// Covers: SW-01@v2, BRANCH-OBJECT-SCOPE-PROJECTION
/// Contract: TransportObjectErrorScope isolates DeploymentCiphertext, HeaderSidecar, and RootScopedCiphertext targets across object_kind, locator_scope, object_root, deployment_id, and parameter_set_digest.
/// Arrange: distinct DeploymentId, ParameterSetDigest, and three distinct MerkleRoot values across all three TransportObjectErrorScope variants.
/// Act: project object_kind, locator_scope, object_root, deployment_id, and parameter_set_digest on each variant.
/// Assert: each variant projects its matching TransportObjectKind, SwarmLocatorScope, and exact MerkleRoot, while DeploymentCiphertext exposes Some(&deployment_id) and None digest, HeaderSidecar exposes both Some(&deployment_id) and Some(&parameter_set_digest), and RootScopedCiphertext exposes None for both identities.
#[test]
fn object_error_scope_projects_object_kind_locator_scope_root_and_optional_identities() {
    // Arrange
    let deployment_id = build_deployment_id(DeploymentIdConstructorParamsOverrides {
        view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
            bytes: Some([0x11_u8; 64]),
        })),
        ..Default::default()
    });
    let parameter_set_digest =
        build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides {
            view: Some(build_parameter_set_digest_view(
                ParameterSetDigestViewOverrides {
                    bytes: Some([0x22_u8; 64]),
                },
            )),
            ..Default::default()
        });
    let ct_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        bytes: Some([0x31_u8; MERKLE_ROOT_BYTE_LENGTH]),
        ..Default::default()
    });
    let sidecar_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        bytes: Some([0x32_u8; MERKLE_ROOT_BYTE_LENGTH]),
        ..Default::default()
    });
    let root_only_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        bytes: Some([0x33_u8; MERKLE_ROOT_BYTE_LENGTH]),
        ..Default::default()
    });

    let ciphertext_scope = TransportObjectErrorScope::DeploymentCiphertext {
        deployment_id: deployment_id.clone(),
        object_root: ct_root,
    };
    let sidecar_scope = TransportObjectErrorScope::HeaderSidecar {
        deployment_id: deployment_id.clone(),
        parameter_set_digest: parameter_set_digest.clone(),
        object_root: sidecar_root,
    };
    let root_scope = TransportObjectErrorScope::RootScopedCiphertext {
        object_root: root_only_root,
    };
    let scopes = [&ciphertext_scope, &sidecar_scope, &root_scope];

    // Act
    let object_kinds = scopes.map(TransportObjectErrorScope::object_kind);
    let locator_scopes = scopes.map(TransportObjectErrorScope::locator_scope);
    let object_roots = scopes.map(TransportObjectErrorScope::object_root);
    let deployment_ids = scopes.map(TransportObjectErrorScope::deployment_id);
    let parameter_set_digests = scopes.map(TransportObjectErrorScope::parameter_set_digest);

    // Assert
    assert_eq!(
        object_kinds,
        [
            TransportObjectKind::DeploymentCiphertext,
            TransportObjectKind::HeaderSidecar,
            TransportObjectKind::RootScopedCiphertext,
        ]
    );
    assert_eq!(
        locator_scopes,
        [
            SwarmLocatorScope::DeploymentCiphertext,
            SwarmLocatorScope::DeploymentSidecar,
            SwarmLocatorScope::RootOnly,
        ]
    );
    assert_eq!(object_roots, [ct_root, sidecar_root, root_only_root]);
    assert_eq!(
        deployment_ids,
        [Some(&deployment_id), Some(&deployment_id), None]
    );
    assert_eq!(
        parameter_set_digests,
        [None, Some(&parameter_set_digest), None]
    );
} // object_error_scope_projects_object_kind_locator_scope_root_and_optional_identities

/// Covers: SW-06@v4, BRANCH-NARROW-NETWORK-OPERATION-KIND
/// Contract: TransportNetworkOperationKind::narrow partitions TransportOperationKind::ALL into NonNetwork and Network without runtime checks, and into_operation_kind and into_disposition widen every subset variant back identically.
/// Arrange: TransportOperationKind::ALL, TransportNetworkOperationKind::ALL, and ALL slices of TransportUnselectedIdentifierDisposition, TransportLiveLeaseDisposition, TransportAlreadyClaimedDisposition, and TransportReplayedFailureDisposition.
/// Act: evaluate TransportNetworkOperationKind::narrow over TransportOperationKind::ALL, into_operation_kind over TransportNetworkOperationKind::ALL, and into_disposition over each disposition subset.
/// Assert: TranslateRootToLocator maps to NonNetwork(TranslateRootToLocator), AcquireVerifiedPieces and StageVerifiedObjectForSeeding map to Network and widen back identically, and each disposition subset maps onto its exact TransportDisposition variants.
#[test]
fn network_operation_kind_and_disposition_subsets_narrow_and_widen_infallibly() {
    // Arrange
    let ops = TransportOperationKind::ALL;

    // Act
    let narrowed_ops = ops.map(TransportNetworkOperationKind::narrow);
    let widened_network_ops =
        TransportNetworkOperationKind::ALL.map(TransportNetworkOperationKind::into_operation_kind);
    let widened_unselected = TransportUnselectedIdentifierDisposition::ALL
        .map(TransportUnselectedIdentifierDisposition::into_disposition);
    let widened_live_lease =
        TransportLiveLeaseDisposition::ALL.map(TransportLiveLeaseDisposition::into_disposition);
    let widened_already_claimed = TransportAlreadyClaimedDisposition::ALL
        .map(TransportAlreadyClaimedDisposition::into_disposition);
    let widened_replayed = TransportReplayedFailureDisposition::ALL
        .map(TransportReplayedFailureDisposition::into_disposition);

    // Assert
    assert_eq!(
        narrowed_ops,
        [
            TransportOperationKindNarrowing::NonNetwork(
                TransportOperationKind::TranslateRootToLocator
            ),
            TransportOperationKindNarrowing::Network(
                TransportNetworkOperationKind::AcquireVerifiedPieces
            ),
            TransportOperationKindNarrowing::Network(
                TransportNetworkOperationKind::StageVerifiedObjectForSeeding
            ),
        ]
    );
    assert_eq!(
        widened_network_ops,
        [
            TransportOperationKind::AcquireVerifiedPieces,
            TransportOperationKind::StageVerifiedObjectForSeeding,
        ]
    );
    assert_eq!(
        widened_unselected,
        [
            TransportDisposition::ValueRefusal,
            TransportDisposition::PreEffectFailure,
        ]
    );
    assert_eq!(
        widened_live_lease,
        [
            TransportDisposition::PreEffectFailure,
            TransportDisposition::AmbiguousInFlightFailure,
        ]
    );
    assert_eq!(
        widened_already_claimed,
        [
            TransportDisposition::ValueRefusal,
            TransportDisposition::SettledPostEffectFailure,
        ]
    );
    assert_eq!(
        widened_replayed,
        [
            TransportDisposition::ValueRefusal,
            TransportDisposition::SettledPostEffectFailure,
        ]
    );
} // network_operation_kind_and_disposition_subsets_narrow_and_widen_infallibly
