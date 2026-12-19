//! Unit tests for `SeedHostInputForm`, `SeedHostInputForm::compute_output_form`, `SeedHostOutputForm`, `SeedHostFinalityDeclaration`, and `SeedHostDeclaration`.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
    VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleCustodyChallengeForm,
    MerkleObjectRole::{ClaimSet, Plaintext},
    MerkleOutboardForm, MerkleRootForm, MerkleVerifiedSliceForm,
};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm, SwarmLocatorScope};

use super::{
    SeedHostAuthorityScopeOverrides, SeedHostDeclaration,
    SeedHostDeclarationConstructorParamsOverrides, SeedHostDeclarationError,
    SeedHostFinalityDeclaration, SeedHostFinalityDeclarationConstructorParamsOverrides,
    SeedHostFinalityMode, SeedHostIdentifier, SeedHostInputForm,
    SeedHostInputFormConstructorParamsOverrides, SeedHostInputFormOverrides, SeedHostInputSlot,
    SeedHostObjectRole, SeedHostOperationKind, SeedHostOutputForm,
    SeedHostOutputFormConstructorParamsOverrides, SeedHostOutputSlot, SeedHostPlanParamsOverrides,
    SeedHostSlotInheritance, SeedHostSlotInheritanceOverrides, build_seed_host_authority_scope,
    build_seed_host_declaration_constructor_params,
    build_seed_host_finality_declaration_constructor_params, build_seed_host_input_form,
    build_seed_host_input_form_constructor_params, build_seed_host_output_form_constructor_params,
    build_seed_host_plan_params, build_seed_host_slot_inheritance,
};

/// Covers: SW-03@v2, SW-04@v2, BRANCH-INPUT-FORM-FORBIDDEN-MERKLE-ROLE-OR-AUDIT-SLOT
/// Contract: SeedHostInputForm::try_new refuses Plaintext or ClaimSet Merkle slot descriptors and AuditPacket descriptors in challenge_request_form.
/// Arrange: input-form constructor params carrying PlaintextPublic target_root_form, ClaimSet target_root_form, PlaintextKeyed outboard_form, PlaintextPublic verified_slice_form, and AuditPacket challenge_request_form.
/// Act: invoke SeedHostInputForm::try_new on each malformed descriptor configuration.
/// Assert: Merkle Plaintext/ClaimSet forms fail with ForbiddenMerkleObjectRole and AuditPacket in challenge_request_form fails with ChallengeRequestSlotCarriesAuditPacketForm.
#[test]
fn input_form_refuses_forbidden_merkle_roles_and_audit_packet_challenge_slot() {
    // Arrange
    let plaintext_root = build_seed_host_input_form_constructor_params(
        SeedHostInputFormConstructorParamsOverrides {
            target_root_form: Some(Some(MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            })),
            ..SeedHostInputFormConstructorParamsOverrides::default()
        },
    );
    let claim_set_root = build_seed_host_input_form_constructor_params(
        SeedHostInputFormConstructorParamsOverrides {
            target_root_form: Some(Some(MerkleRootForm::ClaimSet {
                codec_kind: MerkleCodecKind::FieldFrame,
            })),
            ..SeedHostInputFormConstructorParamsOverrides::default()
        },
    );
    let plaintext_outboard = build_seed_host_input_form_constructor_params(
        SeedHostInputFormConstructorParamsOverrides {
            outboard_form: Some(Some(MerkleOutboardForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            })),
            ..SeedHostInputFormConstructorParamsOverrides::default()
        },
    );
    let plaintext_slice = build_seed_host_input_form_constructor_params(
        SeedHostInputFormConstructorParamsOverrides {
            verified_slice_form: Some(Some(MerkleVerifiedSliceForm::PlaintextKeyed {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            })),
            ..SeedHostInputFormConstructorParamsOverrides::default()
        },
    );
    let audit_in_request_slot = build_seed_host_input_form_constructor_params(
        SeedHostInputFormConstructorParamsOverrides {
            challenge_request_form: Some(Some(MerkleCustodyChallengeForm::AuditPacket {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            })),
            ..SeedHostInputFormConstructorParamsOverrides::default()
        },
    );

    let role_cases = [
        ("plaintext_root", plaintext_root, Plaintext),
        ("claim_set_root", claim_set_root, ClaimSet),
        ("plaintext_outboard", plaintext_outboard, Plaintext),
        ("plaintext_slice", plaintext_slice, Plaintext),
    ];

    // Act
    let audit_result = SeedHostInputForm::try_new(audit_in_request_slot);

    // Assert
    for (case_name, params, role) in role_cases {
        assert_eq!(
            SeedHostInputForm::try_new(params),
            Err(SeedHostDeclarationError::ForbiddenMerkleObjectRole { role }),
            "{case_name}"
        );
    }
    assert_eq!(
        audit_result,
        Err(SeedHostDeclarationError::ChallengeRequestSlotCarriesAuditPacketForm)
    );
} // input_form_refuses_forbidden_merkle_roles_and_audit_packet_challenge_slot

/// Covers: SW-03@v2, SW-07, BRANCH-INPUT-FORM-INVALID-TICKET-OR-DUPLICATE-DEPLOYMENT, BRANCH-INPUT-FORM-TRY-NEW-VALID
/// Contract: SeedHostInputForm::try_new refuses secret-backed tickets, unsupported public ticket material kinds, and duplicate DeploymentId plus DeploymentId single-use ticket slots, while admitting valid public ticket descriptors.
/// Arrange: input-form constructor params with Secret single_use_ticket_form, SignedIntent public single_use_ticket_form, simultaneous deployment_id_form and DeploymentId ticket form, and valid PresenceConfirmationNonce ticket form.
/// Act: invoke SeedHostInputForm::try_new across all four configurations.
/// Assert: secret ticket returns SecretSingleUseTicketForbidden, SignedIntent returns UnsupportedSingleUseTicketMaterial, duplicate deployment slots return ConflictingDeploymentIdAndSingleUseAllocationSlots, and PresenceConfirmationNonce succeeds.
#[test]
fn input_form_validates_ticket_confidentiality_material_and_deployment_slot_exclusivity() {
    // Arrange
    let secret_ticket = build_seed_host_input_form_constructor_params(
        SeedHostInputFormConstructorParamsOverrides {
            single_use_ticket_form: Some(Some(SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::ProtocolWitness {
                    declared_byte_length: 32,
                },
            })),
            ..SeedHostInputFormConstructorParamsOverrides::default()
        },
    );
    let unsupported_public = build_seed_host_input_form_constructor_params(
        SeedHostInputFormConstructorParamsOverrides {
            single_use_ticket_form: Some(Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: 64,
            })),
            ..SeedHostInputFormConstructorParamsOverrides::default()
        },
    );
    let duplicate_dep = build_seed_host_input_form_constructor_params(
        SeedHostInputFormConstructorParamsOverrides {
            deployment_id_form: Some(Some(DeploymentIdFormDescriptor::CanonicalBytes64)),
            single_use_ticket_form: Some(Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::DeploymentId,
                declared_byte_length: VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
            })),
            ..SeedHostInputFormConstructorParamsOverrides::default()
        },
    );
    let valid_presence_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 32,
    };
    let valid_params = build_seed_host_input_form_constructor_params(
        SeedHostInputFormConstructorParamsOverrides {
            single_use_ticket_form: Some(Some(valid_presence_form)),
            ..SeedHostInputFormConstructorParamsOverrides::default()
        },
    );

    // Act
    let r_secret = SeedHostInputForm::try_new(secret_ticket);
    let r_unsupported = SeedHostInputForm::try_new(unsupported_public);
    let r_duplicate = SeedHostInputForm::try_new(duplicate_dep);
    let valid = SeedHostInputForm::try_new(valid_params).expect("valid input form succeeds");

    // Assert
    assert_eq!(
        r_secret,
        Err(SeedHostDeclarationError::SecretSingleUseTicketForbidden)
    );
    assert_eq!(
        r_unsupported,
        Err(
            SeedHostDeclarationError::UnsupportedSingleUseTicketMaterial {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
            }
        )
    );
    assert_eq!(
        r_duplicate,
        Err(SeedHostDeclarationError::ConflictingDeploymentIdAndSingleUseAllocationSlots)
    );
    assert_eq!(valid.single_use_ticket_form(), Some(valid_presence_form));
} // input_form_validates_ticket_confidentiality_material_and_deployment_slot_exclusivity

/// Covers: SW-03@v2, SW-04@v2, SW-07, BRANCH-COMPUTE-OUTPUT-FORM-SLOT-PRESENCE-REFUSED, BRANCH-COMPUTE-OUTPUT-FORM-DESCRIPTOR-MISMATCH, BRANCH-COMPUTE-OUTPUT-FORM-VALID
/// Contract: SeedHostInputForm::compute_output_form refuses missing required slots, unexpected slots, and role/scheme/codec/scope descriptor mismatches, and computes output forms with inherited_slots and provisional_on_return on valid plans.
/// Arrange: PinCustody plans missing TargetRoot, PieceGeometry, Outboard/VerifiedSlice, or Sidecar DeploymentId/ParameterSetDigest, unexpected ParameterSetDigest on Ciphertext, mismatched role/scheme/MerkleCodec/SwarmCodec/SwarmLocatorScope, and valid PinCustody (with SingleUseTicket DeploymentId) and ChallengeCustody forms.
/// Act: invoke compute_output_form across all cases.
/// Assert: each invalid slot or descriptor mismatch returns its exact typed SeedHostDeclarationError, and valid plans return coherent SeedHostOutputForm descriptors with exact provenance edges.
#[test]
fn compute_output_form_enforces_slot_presence_descriptor_alignment_and_inheritance() {
    // Arrange
    let ct_pin_plan = build_seed_host_plan_params(SeedHostPlanParamsOverrides::default());
    let sc_pin_plan = build_seed_host_plan_params(SeedHostPlanParamsOverrides {
        object_role: Some(Some(SeedHostObjectRole::Sidecar)),
        ..SeedHostPlanParamsOverrides::default()
    });
    let challenge_plan = build_seed_host_plan_params(SeedHostPlanParamsOverrides {
        operation: Some(SeedHostOperationKind::ChallengeCustody),
        ..SeedHostPlanParamsOverrides::default()
    });
    let missing_root = build_seed_host_input_form(SeedHostInputFormOverrides {
        target_root_form: Some(None),
        ..SeedHostInputFormOverrides::default()
    });
    let missing_geom = build_seed_host_input_form(SeedHostInputFormOverrides {
        piece_geometry_form: Some(None),
        ..SeedHostInputFormOverrides::default()
    });
    let missing_proof = build_seed_host_input_form(SeedHostInputFormOverrides {
        outboard_form: Some(None),
        verified_slice_form: Some(None),
        ..SeedHostInputFormOverrides::default()
    });
    let unexpected_psd_on_ct = build_seed_host_input_form(SeedHostInputFormOverrides {
        parameter_set_digest_form: Some(Some(ParameterSetDigestFormDescriptor::CanonicalBytes64)),
        ..SeedHostInputFormOverrides::default()
    });
    let missing_sc_dep = build_seed_host_input_form(SeedHostInputFormOverrides {
        target_root_form: Some(Some(MerkleRootForm::Sidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        })),
        piece_geometry_form: Some(None),
        outboard_form: Some(Some(MerkleOutboardForm::Sidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        })),
        locator_form: Some(None),
        ..SeedHostInputFormOverrides::default()
    });
    use SeedHostInputSlot::{DeploymentId, Outboard, PieceGeometry, TargetRoot};
    let missing_slot_cases = [
        ("no_root", &missing_root, &ct_pin_plan, TargetRoot),
        ("no_geom", &missing_geom, &ct_pin_plan, PieceGeometry),
        ("no_proof", &missing_proof, &ct_pin_plan, Outboard),
        ("no_sc_dep", &missing_sc_dep, &sc_pin_plan, DeploymentId),
    ];
    let role_mismatch = build_seed_host_input_form(SeedHostInputFormOverrides {
        target_root_form: Some(Some(MerkleRootForm::Sidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        })),
        ..SeedHostInputFormOverrides::default()
    });
    let scheme_mismatch = build_seed_host_input_form(SeedHostInputFormOverrides {
        target_root_form: Some(Some(MerkleRootForm::Ciphertext {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: MerkleCodecKind::FieldFrame,
        })),
        ..SeedHostInputFormOverrides::default()
    });
    let merkle_codec_mismatch = build_seed_host_input_form(SeedHostInputFormOverrides {
        target_root_form: Some(Some(MerkleRootForm::Ciphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::EvmAbi,
        })),
        ..SeedHostInputFormOverrides::default()
    });
    let swarm_codec_mismatch = build_seed_host_input_form(SeedHostInputFormOverrides {
        locator_form: Some(Some(SwarmLocatorForm::BitTorrentV1RootOnly {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
        })),
        ..SeedHostInputFormOverrides::default()
    });
    let scope_mismatch = build_seed_host_input_form(SeedHostInputFormOverrides {
        locator_form: Some(Some(SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        })),
        ..SeedHostInputFormOverrides::default()
    });
    let valid_alloc_pin = build_seed_host_input_form(SeedHostInputFormOverrides {
        locator_form: Some(Some(SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        })),
        single_use_ticket_form: Some(Some(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::DeploymentId,
            declared_byte_length: VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
        })),
        ..SeedHostInputFormOverrides::default()
    });
    let valid_challenge_input = build_seed_host_input_form(SeedHostInputFormOverrides {
        piece_geometry_form: Some(None),
        outboard_form: Some(None),
        challenge_request_form: Some(Some(MerkleCustodyChallengeForm::Request {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        })),
        ..SeedHostInputFormOverrides::default()
    });

    // Act
    let pin_out = valid_alloc_pin
        .compute_output_form(&ct_pin_plan)
        .expect("valid allocation pin computes output form");
    let challenge_out = valid_challenge_input
        .compute_output_form(&challenge_plan)
        .expect("valid challenge computes output form");

    // Assert
    for (case_name, form, plan, slot) in missing_slot_cases {
        assert_eq!(
            form.compute_output_form(plan),
            Err(SeedHostDeclarationError::MissingRequiredInputSlot {
                operation: SeedHostOperationKind::PinCustody,
                slot,
            }),
            "{case_name}"
        );
    }
    assert_eq!(
        unexpected_psd_on_ct.compute_output_form(&ct_pin_plan),
        Err(SeedHostDeclarationError::UnexpectedInputSlotForOperation {
            operation: SeedHostOperationKind::PinCustody,
            slot: SeedHostInputSlot::ParameterSetDigest,
        })
    );
    assert_eq!(
        role_mismatch.compute_output_form(&ct_pin_plan),
        Err(SeedHostDeclarationError::ObjectRoleMismatch {
            expected_role: SeedHostObjectRole::Ciphertext,
            actual_role: SeedHostObjectRole::Sidecar,
        })
    );
    assert_eq!(
        scheme_mismatch.compute_output_form(&ct_pin_plan),
        Err(SeedHostDeclarationError::CommitmentSchemeMismatch {
            expected_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            actual_scheme_id: CommitmentSchemeId::Blake3Bao1k,
        })
    );
    assert_eq!(
        merkle_codec_mismatch.compute_output_form(&ct_pin_plan),
        Err(SeedHostDeclarationError::MerkleCodecMismatch {
            expected_codec: MerkleCodecKind::FieldFrame,
            actual_codec: MerkleCodecKind::EvmAbi,
        })
    );
    assert_eq!(
        swarm_codec_mismatch.compute_output_form(&ct_pin_plan),
        Err(SeedHostDeclarationError::SwarmCodecMismatch {
            expected_codec: SwarmCodecKind::FieldFrame,
            actual_codec: SwarmCodecKind::EvmAbi,
        })
    );
    assert_eq!(
        scope_mismatch.compute_output_form(&ct_pin_plan),
        Err(SeedHostDeclarationError::LocatorScopeMismatch {
            expected_scope: SwarmLocatorScope::RootOnly,
            actual_scope: SwarmLocatorScope::DeploymentCiphertext,
        })
    );
    assert!(pin_out.provisional_on_return());
    assert_eq!(
        pin_out.emitted_deployment_id_form(),
        Some(DeploymentIdFormDescriptor::CanonicalBytes64)
    );
    assert!(
        pin_out
            .inherited_slots()
            .contains(&SeedHostSlotInheritance {
                output_slot: SeedHostOutputSlot::DeploymentId,
                inherited_from: SeedHostInputSlot::SingleUseTicket,
            })
    );
    assert!(!challenge_out.provisional_on_return());
    assert_eq!(
        challenge_out.emitted_audit_packet_form(),
        Some(MerkleCustodyChallengeForm::AuditPacket {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        })
    );
} // compute_output_form_enforces_slot_presence_descriptor_alignment_and_inheritance

/// Covers: SW-03@v2, SW-04@v2, SW-05, SW-07, BRANCH-OUTPUT-FORM-TRY-NEW, BRANCH-FINALITY-DECLARATION-TRY-NEW, BRANCH-DECLARATION-TRY-NEW
/// Contract: SeedHostOutputForm::try_new, SeedHostFinalityDeclaration::try_new, and SeedHostDeclaration::try_new refuse inconsistent audit-packet, provisional, inheritance, finality, codec/geometry, ticket, and delegation invariants while admitting valid declarations.
/// Arrange: output forms with Request in audit-packet slot, mismatched provisional flag, and unpopulated/duplicate inherited output slots; finality declarations with empty modes or post-effect refusal without admission/Compensable; member declarations with empty codecs, empty geometry on Ciphertext PinCustody, secret ticket form, and Rqbit without custody challenge; plus valid declarations.
/// Act: invoke try_new across all configurations.
/// Assert: each invalid configuration returns its exact SeedHostDeclarationError and valid Rqbit declaration exposes member_id, authority_scope, and finality.
#[test]
fn output_form_finality_declaration_and_member_declaration_enforce_invariants() {
    // Arrange
    let bad_audit_out = build_seed_host_output_form_constructor_params(
        SeedHostOutputFormConstructorParamsOverrides {
            emitted_audit_packet_form: Some(Some(MerkleCustodyChallengeForm::Request {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            })),
            ..SeedHostOutputFormConstructorParamsOverrides::default()
        },
    );
    let bad_provisional_out = build_seed_host_output_form_constructor_params(
        SeedHostOutputFormConstructorParamsOverrides {
            provisional_on_return: Some(false),
            ..SeedHostOutputFormConstructorParamsOverrides::default()
        },
    );
    let unpopulated_slot = build_seed_host_slot_inheritance(SeedHostSlotInheritanceOverrides {
        output_slot: Some(SeedHostOutputSlot::DeploymentId),
        inherited_from: Some(SeedHostInputSlot::DeploymentId),
    });
    let unpopulated_inheritance = build_seed_host_output_form_constructor_params(
        SeedHostOutputFormConstructorParamsOverrides {
            emitted_deployment_id_form: Some(None),
            inherited_slots: Some(BTreeSet::from([unpopulated_slot])),
            ..SeedHostOutputFormConstructorParamsOverrides::default()
        },
    );
    let root_from_target =
        build_seed_host_slot_inheritance(SeedHostSlotInheritanceOverrides::default());
    let root_from_outboard = build_seed_host_slot_inheritance(SeedHostSlotInheritanceOverrides {
        output_slot: Some(SeedHostOutputSlot::Root),
        inherited_from: Some(SeedHostInputSlot::Outboard),
    });
    let duplicate_output_inheritance = build_seed_host_output_form_constructor_params(
        SeedHostOutputFormConstructorParamsOverrides {
            inherited_slots: Some(BTreeSet::from([root_from_target, root_from_outboard])),
            ..SeedHostOutputFormConstructorParamsOverrides::default()
        },
    );
    let empty_finality = build_seed_host_finality_declaration_constructor_params(
        SeedHostFinalityDeclarationConstructorParamsOverrides {
            admitted_custody_finality_modes: Some(BTreeSet::new()),
            ..SeedHostFinalityDeclarationConstructorParamsOverrides::default()
        },
    );
    let post_effect_no_admission = build_seed_host_finality_declaration_constructor_params(
        SeedHostFinalityDeclarationConstructorParamsOverrides {
            can_refuse_after_admission: Some(false),
            can_refuse_after_own_effect: Some(true),
            ..SeedHostFinalityDeclarationConstructorParamsOverrides::default()
        },
    );
    let post_effect_no_compensable = build_seed_host_finality_declaration_constructor_params(
        SeedHostFinalityDeclarationConstructorParamsOverrides {
            admitted_custody_finality_modes: Some(BTreeSet::from([
                SeedHostFinalityMode::Resumable,
            ])),
            can_refuse_after_admission: Some(true),
            can_refuse_after_own_effect: Some(true),
            ..SeedHostFinalityDeclarationConstructorParamsOverrides::default()
        },
    );
    let sidecar_only_scope = build_seed_host_authority_scope(SeedHostAuthorityScopeOverrides {
        admitted_object_roles: Some(BTreeSet::from([SeedHostObjectRole::Sidecar])),
        ..SeedHostAuthorityScopeOverrides::default()
    });
    let valid_sidecar_no_geom = build_seed_host_declaration_constructor_params(
        SeedHostDeclarationConstructorParamsOverrides {
            authority_scope: Some(sidecar_only_scope),
            accepted_piece_geometry_forms: Some(BTreeSet::new()),
            ..SeedHostDeclarationConstructorParamsOverrides::default()
        },
    );
    let secret_ticket_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::ProtocolWitness {
            declared_byte_length: 32,
        },
    };
    use SeedHostDeclarationError::{
        CiphertextPinRequiresAcceptedPieceGeometryForms, DelegatedMemberRequiresCustodyChallenge,
        EmptyAcceptedLocatorKinds, EmptyAcceptedMerkleCodecs, EmptyAcceptedSwarmCodecs,
        SecretSingleUseTicketForbidden,
    };
    let empty_merkle_decl = build_seed_host_declaration_constructor_params(
        SeedHostDeclarationConstructorParamsOverrides {
            accepted_merkle_codecs: Some(BTreeSet::new()),
            ..SeedHostDeclarationConstructorParamsOverrides::default()
        },
    );
    let empty_swarm_decl = build_seed_host_declaration_constructor_params(
        SeedHostDeclarationConstructorParamsOverrides {
            accepted_swarm_codecs: Some(BTreeSet::new()),
            ..SeedHostDeclarationConstructorParamsOverrides::default()
        },
    );
    let empty_loc_decl = build_seed_host_declaration_constructor_params(
        SeedHostDeclarationConstructorParamsOverrides {
            accepted_locator_kinds: Some(BTreeSet::new()),
            ..SeedHostDeclarationConstructorParamsOverrides::default()
        },
    );
    let empty_geom_decl = build_seed_host_declaration_constructor_params(
        SeedHostDeclarationConstructorParamsOverrides {
            accepted_piece_geometry_forms: Some(BTreeSet::new()),
            ..SeedHostDeclarationConstructorParamsOverrides::default()
        },
    );
    let secret_decl = build_seed_host_declaration_constructor_params(
        SeedHostDeclarationConstructorParamsOverrides {
            admitted_single_use_ticket_forms: Some(BTreeSet::from([secret_ticket_form])),
            ..SeedHostDeclarationConstructorParamsOverrides::default()
        },
    );
    let rqbit_no_challenge_decl = build_seed_host_declaration_constructor_params(
        SeedHostDeclarationConstructorParamsOverrides {
            member_id: Some(SeedHostIdentifier::Rqbit),
            requires_delegated_custody_challenge: Some(false),
            ..SeedHostDeclarationConstructorParamsOverrides::default()
        },
    );
    let invalid_declarations = [
        ("merkle", empty_merkle_decl, EmptyAcceptedMerkleCodecs),
        ("swarm", empty_swarm_decl, EmptyAcceptedSwarmCodecs),
        ("locator", empty_loc_decl, EmptyAcceptedLocatorKinds),
        (
            "ct_pin_geom",
            empty_geom_decl,
            CiphertextPinRequiresAcceptedPieceGeometryForms,
        ),
        ("ticket", secret_decl, SecretSingleUseTicketForbidden),
        (
            "rqbit_challenge",
            rqbit_no_challenge_decl,
            DelegatedMemberRequiresCustodyChallenge {
                member_id: SeedHostIdentifier::Rqbit,
            },
        ),
    ];
    let valid_rqbit_params = build_seed_host_declaration_constructor_params(
        SeedHostDeclarationConstructorParamsOverrides {
            member_id: Some(SeedHostIdentifier::Rqbit),
            requires_delegated_custody_challenge: Some(true),
            ..SeedHostDeclarationConstructorParamsOverrides::default()
        },
    );

    // Act
    let sidecar_decl = SeedHostDeclaration::try_new(valid_sidecar_no_geom)
        .expect("Sidecar-only declaration admits empty piece-geometry set");
    let rqbit_decl = SeedHostDeclaration::try_new(valid_rqbit_params)
        .expect("Rqbit declaration with custody challenge succeeds");

    // Assert
    assert_eq!(
        SeedHostOutputForm::try_new(bad_audit_out),
        Err(SeedHostDeclarationError::AuditPacketOutputCarriesRequestForm)
    );
    assert_eq!(
        SeedHostOutputForm::try_new(bad_provisional_out),
        Err(SeedHostDeclarationError::ProvisionalFlagFinalityMismatch {
            operation: SeedHostOperationKind::PinCustody,
            effective_finality: Some(SeedHostFinalityMode::Compensable),
            provisional_on_return: false,
        })
    );
    assert_eq!(
        SeedHostOutputForm::try_new(unpopulated_inheritance),
        Err(SeedHostDeclarationError::InvalidOutputFormInheritance)
    );
    assert_eq!(
        SeedHostOutputForm::try_new(duplicate_output_inheritance),
        Err(SeedHostDeclarationError::InvalidOutputFormInheritance)
    );
    assert_eq!(
        SeedHostFinalityDeclaration::try_new(empty_finality),
        Err(SeedHostDeclarationError::EmptyAdmittedFinalityModes)
    );
    assert_eq!(
        SeedHostFinalityDeclaration::try_new(post_effect_no_admission),
        Err(SeedHostDeclarationError::RefusalAfterOwnEffectRequiresPostAdmissionRefusalFlag)
    );
    assert_eq!(
        SeedHostFinalityDeclaration::try_new(post_effect_no_compensable),
        Err(SeedHostDeclarationError::RefusalAfterOwnEffectRequiresCompensableFinality)
    );
    for (case_name, params, expected_err) in invalid_declarations {
        assert_eq!(
            SeedHostDeclaration::try_new(params),
            Err(expected_err),
            "{case_name}"
        );
    }
    assert_eq!(sidecar_decl.member_id(), SeedHostIdentifier::Owned);
    assert!(sidecar_decl.accepted_piece_geometry_forms().is_empty());
    assert_eq!(rqbit_decl.member_id(), SeedHostIdentifier::Rqbit);
    assert!(rqbit_decl.requires_delegated_custody_challenge());
    let rqbit_ops = rqbit_decl.authority_scope().admitted_operations();
    let rqbit_modes = rqbit_decl.finality().admitted_custody_finality_modes();
    assert!(!rqbit_ops.is_empty());
    assert!(!rqbit_modes.is_empty());
} // output_form_finality_declaration_and_member_declaration_enforce_invariants
