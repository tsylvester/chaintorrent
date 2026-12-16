//! Unit tests for codec, locator, piece-geometry, public single-use ticket, and input-slot form refusals in [`super::accept_seed_host`].

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};
use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind};

use crate::declaration::{
    SeedHostAuthorityScopeOverrides, SeedHostDeclarationError, SeedHostDeclarationOverrides,
    SeedHostIdentifier, SeedHostInputFormOverrides, SeedHostInputSlot, SeedHostObjectRole,
    SeedHostOperationKind, SeedHostPlanParamsOverrides, build_seed_host_authority_scope,
    build_seed_host_declaration, build_seed_host_input_form, build_seed_host_plan_params,
};

use super::{
    SeedHostAcceptanceDepsOverrides, SeedHostAcceptanceParamsOverrides,
    SeedHostAcceptancePayloadOverrides, SeedHostCompositionRefusal, accept_seed_host,
    build_seed_host_acceptance_deps, build_seed_host_acceptance_params,
    build_seed_host_acceptance_payload,
};

/// Covers: SW-03, SW-04, PR-05, BRANCH-REFUSE-UNSUPPORTED-MERKLE-CODEC, BRANCH-REFUSE-UNSUPPORTED-SWARM-CODEC, BRANCH-REFUSE-UNSUPPORTED-EMITTED-LOCATOR-KIND
/// Contract: accept_seed_host refuses stage Merkle codecs, swarm codecs, and emitted locator kinds absent from the member declaration.
/// Arrange: three table rows pairing FieldFrame-only or BitTorrentV1-only declarations with EvmAbi or MerkleStreamNative stage plans.
/// Act: evaluate accept_seed_host for each unsupported codec or emitted locator-kind case.
/// Assert: returns UnsupportedMerkleCodec, UnsupportedSwarmCodec, and UnsupportedSwarmLocatorKind respectively.
#[test]
fn accept_seed_host_refuses_unsupported_merkle_swarm_and_emitted_locator_descriptors() {
    // Arrange
    let deps = build_seed_host_acceptance_deps(SeedHostAcceptanceDepsOverrides);
    let cases = [
        (
            "BRANCH-REFUSE-UNSUPPORTED-MERKLE-CODEC: EvmAbi refused by FieldFrame-only member",
            build_seed_host_acceptance_params(SeedHostAcceptanceParamsOverrides {
                declaration: Some(build_seed_host_declaration(SeedHostDeclarationOverrides {
                    accepted_merkle_codecs: Some(BTreeSet::from([MerkleCodecKind::FieldFrame])),
                    ..SeedHostDeclarationOverrides::default()
                })),
                plan_params: Some(build_seed_host_plan_params(SeedHostPlanParamsOverrides {
                    merkle_codec_kind: Some(MerkleCodecKind::EvmAbi),
                    ..SeedHostPlanParamsOverrides::default()
                })),
            }),
            SeedHostCompositionRefusal::UnsupportedMerkleCodec {
                member_id: SeedHostIdentifier::Owned,
                merkle_codec_kind: MerkleCodecKind::EvmAbi,
            },
        ),
        (
            "BRANCH-REFUSE-UNSUPPORTED-SWARM-CODEC: EvmAbi refused by FieldFrame-only member",
            build_seed_host_acceptance_params(SeedHostAcceptanceParamsOverrides {
                declaration: Some(build_seed_host_declaration(SeedHostDeclarationOverrides {
                    accepted_swarm_codecs: Some(BTreeSet::from([SwarmCodecKind::FieldFrame])),
                    ..SeedHostDeclarationOverrides::default()
                })),
                plan_params: Some(build_seed_host_plan_params(SeedHostPlanParamsOverrides {
                    swarm_codec_kind: Some(SwarmCodecKind::EvmAbi),
                    ..SeedHostPlanParamsOverrides::default()
                })),
            }),
            SeedHostCompositionRefusal::UnsupportedSwarmCodec {
                member_id: SeedHostIdentifier::Owned,
                swarm_codec_kind: SwarmCodecKind::EvmAbi,
            },
        ),
        (
            "BRANCH-REFUSE-UNSUPPORTED-EMITTED-LOCATOR-KIND: MerkleStreamNative refused by BitTorrentV1-only member",
            build_seed_host_acceptance_params(SeedHostAcceptanceParamsOverrides {
                declaration: Some(build_seed_host_declaration(SeedHostDeclarationOverrides {
                    member_id: Some(SeedHostIdentifier::Rqbit),
                    accepted_locator_kinds: Some(BTreeSet::from([SwarmLocatorKind::BitTorrentV1])),
                    ..SeedHostDeclarationOverrides::default()
                })),
                plan_params: Some(build_seed_host_plan_params(SeedHostPlanParamsOverrides {
                    emitted_locator_kind: Some(SwarmLocatorKind::MerkleStreamNative),
                    ..SeedHostPlanParamsOverrides::default()
                })),
            }),
            SeedHostCompositionRefusal::UnsupportedSwarmLocatorKind {
                member_id: SeedHostIdentifier::Rqbit,
                locator_kind: SwarmLocatorKind::MerkleStreamNative,
            },
        ),
    ];

    for (case_name, params, expected_refusal) in cases {
        let payload =
            build_seed_host_acceptance_payload(SeedHostAcceptancePayloadOverrides::default());

        // Act
        let result = accept_seed_host(&deps, params, payload);

        // Assert
        assert_eq!(result, Err(expected_refusal), "{case_name}");
    }
} // accept_seed_host_refuses_unsupported_merkle_swarm_and_emitted_locator_descriptors

/// Covers: SW-03, SW-04, PR-05, BRANCH-REFUSE-INCOMPATIBLE-INPUT-SLOTS-OR-CROSS-SLOT-RELATIONS
/// Contract: accept_seed_host delegates slot-presence and cross-slot descriptor alignment checks to SeedHostInputForm::compute_output_form and carries SeedHostDeclarationError unchanged.
/// Arrange: a Ciphertext PinCustody input missing PieceGeometry, and a CtMerkle512_4kV1 PinCustody input carrying a Blake3Bao1k target_root_form.
/// Act: evaluate accept_seed_host for both malformed input-slot envelopes.
/// Assert: returns Err(SeedHostCompositionRefusal::Declaration) carrying MissingRequiredInputSlot and CommitmentSchemeMismatch unchanged.
#[test]
fn accept_seed_host_propagates_declaration_input_slot_and_cross_slot_errors_unchanged() {
    // Arrange
    let deps = build_seed_host_acceptance_deps(SeedHostAcceptanceDepsOverrides);
    let cases = [
        (
            "BRANCH-REFUSE-INCOMPATIBLE-INPUT-SLOTS-OR-CROSS-SLOT-RELATIONS: missing piece_geometry slot",
            build_seed_host_acceptance_payload(SeedHostAcceptancePayloadOverrides {
                input_form: Some(build_seed_host_input_form(SeedHostInputFormOverrides {
                    piece_geometry_form: Some(None),
                    ..SeedHostInputFormOverrides::default()
                })),
            }),
            SeedHostCompositionRefusal::Declaration(
                SeedHostDeclarationError::MissingRequiredInputSlot {
                    operation: SeedHostOperationKind::PinCustody,
                    slot: SeedHostInputSlot::PieceGeometry,
                },
            ),
        ),
        (
            "BRANCH-REFUSE-INCOMPATIBLE-INPUT-SLOTS-OR-CROSS-SLOT-RELATIONS: cross-slot scheme mismatch",
            build_seed_host_acceptance_payload(SeedHostAcceptancePayloadOverrides {
                input_form: Some(build_seed_host_input_form(SeedHostInputFormOverrides {
                    target_root_form: Some(Some(MerkleRootForm::Ciphertext {
                        scheme_id: CommitmentSchemeId::Blake3Bao1k,
                        codec_kind: MerkleCodecKind::FieldFrame,
                    })),
                    ..SeedHostInputFormOverrides::default()
                })),
            }),
            SeedHostCompositionRefusal::Declaration(
                SeedHostDeclarationError::CommitmentSchemeMismatch {
                    expected_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    actual_scheme_id: CommitmentSchemeId::Blake3Bao1k,
                },
            ),
        ),
    ];

    for (case_name, payload, expected_refusal) in cases {
        let params =
            build_seed_host_acceptance_params(SeedHostAcceptanceParamsOverrides::default());

        // Act
        let result = accept_seed_host(&deps, params, payload);

        // Assert
        assert_eq!(result, Err(expected_refusal), "{case_name}");
    }
} // accept_seed_host_propagates_declaration_input_slot_and_cross_slot_errors_unchanged

/// Covers: IC-05, SW-03, SW-05, BRANCH-REFUSE-INPUT-SLOT-OBJECT-ROLE-OUTSIDE-SCOPE
/// Contract: accept_seed_host refuses role-unfiltered EvictVoluntary and InspectArchive calls whose populated target_root_form targets an object role outside authority_scope.admitted_object_roles.
/// Arrange: an EvictVoluntary call with object_role None and a Sidecar target_root_form on a Ciphertext-only scope, plus an InspectArchive call with object_role None and a Ciphertext target_root_form on a Sidecar-only scope.
/// Act: evaluate accept_seed_host for both role-unfiltered stage calls.
/// Assert: returns Err(ObjectRoleNotAdmittedByScope) naming Sidecar and Ciphertext respectively.
#[test]
fn accept_seed_host_refuses_input_slot_object_role_outside_scope_on_role_unfiltered_operations() {
    // Arrange
    let deps = build_seed_host_acceptance_deps(SeedHostAcceptanceDepsOverrides);
    let cases = [
        (
            "BRANCH-REFUSE-INPUT-SLOT-OBJECT-ROLE-OUTSIDE-SCOPE: EvictVoluntary Sidecar root on Ciphertext-only scope",
            build_seed_host_acceptance_params(SeedHostAcceptanceParamsOverrides {
                declaration: Some(build_seed_host_declaration(SeedHostDeclarationOverrides {
                    authority_scope: Some(build_seed_host_authority_scope(
                        SeedHostAuthorityScopeOverrides {
                            admitted_object_roles: Some(BTreeSet::from([
                                SeedHostObjectRole::Ciphertext,
                            ])),
                            ..SeedHostAuthorityScopeOverrides::default()
                        },
                    )),
                    ..SeedHostDeclarationOverrides::default()
                })),
                plan_params: Some(build_seed_host_plan_params(SeedHostPlanParamsOverrides {
                    operation: Some(SeedHostOperationKind::EvictVoluntary),
                    object_role: Some(None),
                    ..SeedHostPlanParamsOverrides::default()
                })),
            }),
            build_seed_host_acceptance_payload(SeedHostAcceptancePayloadOverrides {
                input_form: Some(build_seed_host_input_form(SeedHostInputFormOverrides {
                    target_root_form: Some(Some(MerkleRootForm::Sidecar {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: MerkleCodecKind::FieldFrame,
                    })),
                    piece_geometry_form: Some(None),
                    outboard_form: Some(None),
                    locator_form: Some(None),
                    ..SeedHostInputFormOverrides::default()
                })),
            }),
            SeedHostCompositionRefusal::ObjectRoleNotAdmittedByScope {
                member_id: SeedHostIdentifier::Owned,
                object_role: SeedHostObjectRole::Sidecar,
            },
        ),
        (
            "BRANCH-REFUSE-INPUT-SLOT-OBJECT-ROLE-OUTSIDE-SCOPE: InspectArchive Ciphertext root on Sidecar-only scope",
            build_seed_host_acceptance_params(SeedHostAcceptanceParamsOverrides {
                declaration: Some(build_seed_host_declaration(SeedHostDeclarationOverrides {
                    member_id: Some(SeedHostIdentifier::Rqbit),
                    authority_scope: Some(build_seed_host_authority_scope(
                        SeedHostAuthorityScopeOverrides {
                            admitted_object_roles: Some(BTreeSet::from([
                                SeedHostObjectRole::Sidecar,
                            ])),
                            ..SeedHostAuthorityScopeOverrides::default()
                        },
                    )),
                    accepted_piece_geometry_forms: Some(BTreeSet::new()),
                    ..SeedHostDeclarationOverrides::default()
                })),
                plan_params: Some(build_seed_host_plan_params(SeedHostPlanParamsOverrides {
                    operation: Some(SeedHostOperationKind::InspectArchive),
                    object_role: Some(None),
                    ..SeedHostPlanParamsOverrides::default()
                })),
            }),
            build_seed_host_acceptance_payload(SeedHostAcceptancePayloadOverrides {
                input_form: Some(build_seed_host_input_form(SeedHostInputFormOverrides {
                    target_root_form: Some(Some(MerkleRootForm::Ciphertext {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: MerkleCodecKind::FieldFrame,
                    })),
                    piece_geometry_form: Some(None),
                    outboard_form: Some(None),
                    locator_form: Some(None),
                    ..SeedHostInputFormOverrides::default()
                })),
            }),
            SeedHostCompositionRefusal::ObjectRoleNotAdmittedByScope {
                member_id: SeedHostIdentifier::Rqbit,
                object_role: SeedHostObjectRole::Ciphertext,
            },
        ),
    ];

    for (case_name, params, payload, expected_refusal) in cases {
        // Act
        let result = accept_seed_host(&deps, params, payload);

        // Assert
        assert_eq!(result, Err(expected_refusal), "{case_name}");
    }
} // accept_seed_host_refuses_input_slot_object_role_outside_scope_on_role_unfiltered_operations

/// Covers: IC-05, SW-03, PR-05, BRANCH-REFUSE-UNSUPPORTED-INPUT-LOCATOR-KIND, BRANCH-REFUSE-UNSUPPORTED-PIECE-GEOMETRY-FORM, BRANCH-REFUSE-UNADMITTED-SINGLE-USE-TICKET-FORM
/// Contract: accept_seed_host refuses input locator kinds, piece-geometry forms, and public single-use ticket forms absent from the member declaration even when output computation succeeds.
/// Arrange: three table rows testing an unsupported MerkleStreamRootOnly input locator on a BitTorrentV1-emitting stage, an unaccepted EvmAbi PieceGeometryForm, and an unadmitted DeploymentId SingleUseFormDescriptor.
/// Act: evaluate accept_seed_host for each member-capability input-form mismatch.
/// Assert: returns UnsupportedSwarmLocatorKind, UnsupportedPieceGeometryForm, and SingleUseTicketFormNotAdmitted respectively.
#[test]
fn accept_seed_host_refuses_unsupported_input_locator_piece_geometry_and_single_use_ticket_forms() {
    // Arrange
    let deps = build_seed_host_acceptance_deps(SeedHostAcceptanceDepsOverrides);
    let unaccepted_geometry = PieceGeometryForm::EvmAbi {
        counter_layout: CounterLayout::NinetySixIvThirtyTwo,
        extent_width: ExtentWireWidth::TwoFiftySix,
    };
    let unadmitted_ticket = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::DeploymentId,
        declared_byte_length: VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
    };
    let cases = [
        (
            "BRANCH-REFUSE-UNSUPPORTED-INPUT-LOCATOR-KIND: MerkleStreamRootOnly input locator refused by BitTorrentV1-only member",
            build_seed_host_acceptance_params(SeedHostAcceptanceParamsOverrides {
                declaration: Some(build_seed_host_declaration(SeedHostDeclarationOverrides {
                    accepted_locator_kinds: Some(BTreeSet::from([SwarmLocatorKind::BitTorrentV1])),
                    ..SeedHostDeclarationOverrides::default()
                })),
                plan_params: None,
            }),
            build_seed_host_acceptance_payload(SeedHostAcceptancePayloadOverrides {
                input_form: Some(build_seed_host_input_form(SeedHostInputFormOverrides {
                    locator_form: Some(Some(SwarmLocatorForm::MerkleStreamRootOnly {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: SwarmCodecKind::FieldFrame,
                    })),
                    ..SeedHostInputFormOverrides::default()
                })),
            }),
            SeedHostCompositionRefusal::UnsupportedSwarmLocatorKind {
                member_id: SeedHostIdentifier::Owned,
                locator_kind: SwarmLocatorKind::MerkleStreamNative,
            },
        ),
        (
            "BRANCH-REFUSE-UNSUPPORTED-PIECE-GEOMETRY-FORM: EvmAbi geometry refused by single-form member",
            build_seed_host_acceptance_params(SeedHostAcceptanceParamsOverrides {
                declaration: Some(build_seed_host_declaration(SeedHostDeclarationOverrides {
                    accepted_piece_geometry_forms: Some(BTreeSet::from([
                        PieceGeometryForm::FieldFrame {
                            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                            extent_width: ExtentWireWidth::SixtyFour,
                        },
                    ])),
                    ..SeedHostDeclarationOverrides::default()
                })),
                plan_params: None,
            }),
            build_seed_host_acceptance_payload(SeedHostAcceptancePayloadOverrides {
                input_form: Some(build_seed_host_input_form(SeedHostInputFormOverrides {
                    piece_geometry_form: Some(Some(unaccepted_geometry)),
                    ..SeedHostInputFormOverrides::default()
                })),
            }),
            SeedHostCompositionRefusal::UnsupportedPieceGeometryForm {
                member_id: SeedHostIdentifier::Owned,
                piece_geometry_form: unaccepted_geometry,
            },
        ),
        (
            "BRANCH-REFUSE-UNADMITTED-SINGLE-USE-TICKET-FORM: DeploymentId ticket refused by nonce-only member",
            build_seed_host_acceptance_params(SeedHostAcceptanceParamsOverrides {
                declaration: Some(build_seed_host_declaration(SeedHostDeclarationOverrides {
                    admitted_single_use_ticket_forms: Some(BTreeSet::from([
                        SingleUseFormDescriptor::PublicUnscoped {
                            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                            declared_byte_length: 32,
                        },
                    ])),
                    ..SeedHostDeclarationOverrides::default()
                })),
                plan_params: None,
            }),
            build_seed_host_acceptance_payload(SeedHostAcceptancePayloadOverrides {
                input_form: Some(build_seed_host_input_form(SeedHostInputFormOverrides {
                    locator_form: Some(Some(SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: SwarmCodecKind::FieldFrame,
                    })),
                    single_use_ticket_form: Some(Some(unadmitted_ticket)),
                    ..SeedHostInputFormOverrides::default()
                })),
            }),
            SeedHostCompositionRefusal::SingleUseTicketFormNotAdmitted {
                member_id: SeedHostIdentifier::Owned,
                single_use_ticket_form: unadmitted_ticket,
            },
        ),
    ];

    for (case_name, params, payload, expected_refusal) in cases {
        // Act
        let result = accept_seed_host(&deps, params, payload);

        // Assert
        assert_eq!(result, Err(expected_refusal), "{case_name}");
    }
} // accept_seed_host_refuses_unsupported_input_locator_piece_geometry_and_single_use_ticket_forms
