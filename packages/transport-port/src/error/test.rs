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
    TransportDisposition, TransportErrorDomain, TransportErrorValidationError,
    TransportInterruptionReason, TransportObjectErrorScope,
    TransportPieceVerificationFailureReason, TransportReceiptBoundary,
    TransportReceiptFormMismatch,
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

/// Covers: SW-01, SW-06, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// Contract: all five closed error identifier enums map ALL variants to distinct snake-case spellings and ascending nonzero wire codes that round-trip try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8>.
/// Arrange: ALL slices and canonical spellings across TransportErrorDomain, TransportDisposition, TransportReceiptBoundary, TransportPieceVerificationFailureReason, and TransportInterruptionReason.
/// Act: project name and wire_code and admit every canonical spelling and wire code across all five identifier types.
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
        "transfer_cancelled",
        "no_reachable_candidate_peers",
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
    let zero_code_unmapped = [
        TransportErrorDomain::try_from_wire_code(0_u8).is_err(),
        TransportDisposition::try_from_wire_code(0_u8).is_err(),
        TransportReceiptBoundary::try_from_wire_code(0_u8).is_err(),
        TransportPieceVerificationFailureReason::try_from_wire_code(0_u8).is_err(),
        TransportInterruptionReason::try_from_wire_code(0_u8).is_err(),
    ];

    // Assert
    assert_eq!(zero_code_unmapped, [true; 5]);
} // closed_identifiers_project_distinct_spellings_and_nonzero_wire_codes_and_round_trip_admissions

/// Covers: SW-01, SW-06, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> fail closed on unrecognized spellings, 0_u8, and out-of-range wire codes with UnknownIdentifierName or UnknownWireCode naming the owning TransportErrorDomain.
/// Arrange: unrecognized boundary spelling "unknown_variant", reserved 0_u8, and out-of-range 99_u8 across all five closed identifier enums.
/// Act: invoke try_from_name, TryFrom<&str>, try_from_wire_code(0_u8), and TryFrom::<u8>::try_from(99_u8) on each enum.
/// Assert: every call returns the exact UnknownIdentifierName or UnknownWireCode variant with the owning TransportErrorDomain.
#[test]
fn closed_identifiers_refuse_unknown_spellings_and_wire_codes_with_owning_domain() {
    // Arrange
    let bad_name = "unknown_variant";

    // Act
    let domain_name_refusals = [
        TransportErrorDomain::try_from_name(bad_name),
        TransportErrorDomain::try_from(bad_name),
    ];
    let domain_code_refusals = [
        TransportErrorDomain::try_from_wire_code(0_u8),
        TransportErrorDomain::try_from(99_u8),
    ];
    let disp_name_refusals = [
        TransportDisposition::try_from_name(bad_name),
        TransportDisposition::try_from(bad_name),
    ];
    let disp_code_refusals = [
        TransportDisposition::try_from_wire_code(0_u8),
        TransportDisposition::try_from(99_u8),
    ];
    let boundary_name_refusals = [
        TransportReceiptBoundary::try_from_name(bad_name),
        TransportReceiptBoundary::try_from(bad_name),
    ];
    let boundary_code_refusals = [
        TransportReceiptBoundary::try_from_wire_code(0_u8),
        TransportReceiptBoundary::try_from(99_u8),
    ];
    let piece_name_refusals = [
        TransportPieceVerificationFailureReason::try_from_name(bad_name),
        TransportPieceVerificationFailureReason::try_from(bad_name),
    ];
    let piece_code_refusals = [
        TransportPieceVerificationFailureReason::try_from_wire_code(0_u8),
        TransportPieceVerificationFailureReason::try_from(99_u8),
    ];
    let interrupt_name_refusals = [
        TransportInterruptionReason::try_from_name(bad_name),
        TransportInterruptionReason::try_from(bad_name),
    ];
    let interrupt_code_refusals = [
        TransportInterruptionReason::try_from_wire_code(0_u8),
        TransportInterruptionReason::try_from(99_u8),
    ];

    // Assert
    let expected_name_err =
        |domain: TransportErrorDomain| TransportErrorValidationError::UnknownIdentifierName {
            domain,
            unrecognized_name: String::from(bad_name),
        };
    let expected_code_err = |domain: TransportErrorDomain, wire_code: u8| {
        TransportErrorValidationError::UnknownWireCode { domain, wire_code }
    };
    assert_eq!(
        domain_name_refusals,
        [
            Err(expected_name_err(TransportErrorDomain::Domain)),
            Err(expected_name_err(TransportErrorDomain::Domain)),
        ]
    );
    assert_eq!(
        domain_code_refusals,
        [
            Err(expected_code_err(TransportErrorDomain::Domain, 0_u8)),
            Err(expected_code_err(TransportErrorDomain::Domain, 99_u8)),
        ]
    );
    assert_eq!(
        disp_name_refusals,
        [
            Err(expected_name_err(TransportErrorDomain::Disposition)),
            Err(expected_name_err(TransportErrorDomain::Disposition)),
        ]
    );
    assert_eq!(
        disp_code_refusals,
        [
            Err(expected_code_err(TransportErrorDomain::Disposition, 0_u8)),
            Err(expected_code_err(TransportErrorDomain::Disposition, 99_u8)),
        ]
    );
    assert_eq!(
        boundary_name_refusals,
        [
            Err(expected_name_err(TransportErrorDomain::ReceiptBoundary)),
            Err(expected_name_err(TransportErrorDomain::ReceiptBoundary)),
        ]
    );
    assert_eq!(
        boundary_code_refusals,
        [
            Err(expected_code_err(
                TransportErrorDomain::ReceiptBoundary,
                0_u8
            )),
            Err(expected_code_err(
                TransportErrorDomain::ReceiptBoundary,
                99_u8
            )),
        ]
    );
    assert_eq!(
        piece_name_refusals,
        [
            Err(expected_name_err(
                TransportErrorDomain::PieceVerificationFailureReason
            )),
            Err(expected_name_err(
                TransportErrorDomain::PieceVerificationFailureReason
            )),
        ]
    );
    assert_eq!(
        piece_code_refusals,
        [
            Err(expected_code_err(
                TransportErrorDomain::PieceVerificationFailureReason,
                0_u8
            )),
            Err(expected_code_err(
                TransportErrorDomain::PieceVerificationFailureReason,
                99_u8
            )),
        ]
    );
    assert_eq!(
        interrupt_name_refusals,
        [
            Err(expected_name_err(TransportErrorDomain::InterruptionReason)),
            Err(expected_name_err(TransportErrorDomain::InterruptionReason)),
        ]
    );
    assert_eq!(
        interrupt_code_refusals,
        [
            Err(expected_code_err(
                TransportErrorDomain::InterruptionReason,
                0_u8
            )),
            Err(expected_code_err(
                TransportErrorDomain::InterruptionReason,
                99_u8
            )),
        ]
    );
} // closed_identifiers_refuse_unknown_spellings_and_wire_codes_with_owning_domain

/// Covers: SW-01, SW-06, BRANCH-DISPOSITION-RESUMABLE-PRE-EFFECT-STATE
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

/// Covers: SW-01, SW-06, BRANCH-RECEIPT-MISMATCH-PROJECTION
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

/// Covers: SW-01, BRANCH-OBJECT-SCOPE-PROJECTION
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
