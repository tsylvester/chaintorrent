//! Unit tests for commitment-scheme root/outboard/slice alignment, provenance/deployment-id checks, and pin-form refusal rules in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleOutboardForm, MerkleRootForm,
    MerkleVerifiedSliceForm,
};

use crate::declaration::{
    CasCommitProvenanceForm, CasCommitProvenanceKind, CasFinalityMode, CasInputSlotFormsOverrides,
    CasMemberDeclarationConstructorParamsOverrides, CasOperationKind, CasPinFormDescriptor,
    CasRootFormDescriptor, CasStagePlanParamsOverrides, build_cas_input_slot_forms,
    build_cas_member_declaration, build_cas_stage_plan_params,
};

use super::accept_cas_forms;
use super::interface::CasCompositionRefusal;
use super::mock::{
    CasAcceptanceParamsOverrides, CasAcceptancePayloadOverrides, build_cas_acceptance_deps,
    build_cas_acceptance_params, build_cas_acceptance_payload,
};
use super::validation::validate_authorized_deployment_id_form;

/// Covers: IC-05, PR-04, PR-06, BRANCH-ACCEPT-REFUSE-NON-PLAINTEXT-PUBLIC-ROOT, BRANCH-ACCEPT-REFUSE-UNACCEPTED-ROOT-FORM
/// Contract: accept_cas_forms refuses non-PlaintextPublic MerkleRootForm values and PlaintextPublic root forms absent from declaration.accepted_root_forms().
/// Arrange: ServeHit with PlaintextKeyed and CompensateCommit with Ciphertext root forms, plus ServeHit with EvmAbi against a FieldFrame-only declaration.
/// Act: invoke accept_cas_forms on all three root-form violations.
/// Assert: non-PlaintextPublic forms yield NonPlaintextPublicCtMerkle512RootForm and unadmitted EvmAbi yields UnacceptedRootForm.
#[test]
fn accept_cas_forms_refuses_non_plaintext_public_and_unaccepted_root_forms() {
    // Arrange
    let deps = build_cas_acceptance_deps(Default::default());
    let keyed_root = MerkleRootForm::PlaintextKeyed {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let ciphertext_root = MerkleRootForm::Ciphertext {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let serve_params = build_cas_acceptance_params(CasAcceptanceParamsOverrides {
        declaration: Some(build_cas_member_declaration(
            CasMemberDeclarationConstructorParamsOverrides {
                accepted_root_forms: Some(BTreeSet::from([
                    CasRootFormDescriptor::CtMerkle512PlaintextPublic {
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                ])),
                ..Default::default()
            },
        )),
        plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
            operation: Some(CasOperationKind::ServeHit),
            requested_finality: Some(None),
            finalizer_wired: Some(false),
            compensation_wired: Some(false),
            ..Default::default()
        })),
    });
    let compensate_params = build_cas_acceptance_params(CasAcceptanceParamsOverrides {
        plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
            operation: Some(CasOperationKind::CompensateCommit),
            requested_finality: Some(Some(CasFinalityMode::Resumable)),
            finalizer_wired: Some(false),
            compensation_wired: Some(false),
            ..Default::default()
        })),
        ..Default::default()
    });

    // Act
    let keyed_outcome = accept_cas_forms(
        &deps,
        serve_params.clone(),
        build_cas_acceptance_payload(CasAcceptancePayloadOverrides {
            input_forms: Some(build_cas_input_slot_forms(CasInputSlotFormsOverrides {
                target_root_form: Some(Some(keyed_root)),
                tarball_outboard_form: Some(None),
                tarball_verified_slice_form: Some(None),
                commit_provenance_form: Some(None),
                project_pin_form: Some(None),
                ..Default::default()
            })),
            requested_execution_scope: Some(None),
        }),
    );
    let ciphertext_outcome = accept_cas_forms(
        &deps,
        compensate_params,
        build_cas_acceptance_payload(CasAcceptancePayloadOverrides {
            input_forms: Some(build_cas_input_slot_forms(CasInputSlotFormsOverrides {
                target_root_form: Some(Some(ciphertext_root)),
                tarball_outboard_form: Some(None),
                tarball_verified_slice_form: Some(None),
                commit_provenance_form: Some(None),
                project_pin_form: Some(None),
                ..Default::default()
            })),
            requested_execution_scope: Some(Some(IdempotencyScopeKind::SagaCompensation)),
        }),
    );
    let unaccepted_outcome = accept_cas_forms(
        &deps,
        serve_params,
        build_cas_acceptance_payload(CasAcceptancePayloadOverrides {
            input_forms: Some(build_cas_input_slot_forms(CasInputSlotFormsOverrides {
                target_root_form: Some(Some(MerkleRootForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::EvmAbi,
                })),
                tarball_outboard_form: Some(None),
                tarball_verified_slice_form: Some(None),
                commit_provenance_form: Some(None),
                project_pin_form: Some(None),
                ..Default::default()
            })),
            requested_execution_scope: Some(None),
        }),
    );

    // Assert
    assert_eq!(
        keyed_outcome,
        Err(
            CasCompositionRefusal::NonPlaintextPublicCtMerkle512RootForm {
                operation: CasOperationKind::ServeHit,
                actual_form: keyed_root,
            }
        )
    );
    assert_eq!(
        ciphertext_outcome,
        Err(
            CasCompositionRefusal::NonPlaintextPublicCtMerkle512RootForm {
                operation: CasOperationKind::CompensateCommit,
                actual_form: ciphertext_root,
            }
        )
    );
    assert_eq!(
        unaccepted_outcome,
        Err(CasCompositionRefusal::UnacceptedRootForm {
            operation: CasOperationKind::ServeHit,
            root_form: CasRootFormDescriptor::CtMerkle512PlaintextPublic {
                codec_kind: MerkleCodecKind::EvmAbi,
            },
        })
    );
} // accept_cas_forms_refuses_non_plaintext_public_and_unaccepted_root_forms

/// Covers: IC-05, PR-04, BRANCH-ACCEPT-REFUSE-COMMIT-SLOT-CODEC-OR-ROLE-MISMATCH, BRANCH-ACCEPT-REFUSE-UNACCEPTED-PROVENANCE-KIND
/// Contract: accept_cas_forms refuses outboard/slice codec or role disagreement and unadmitted commit provenance kinds on CommitArtifact.
/// Arrange: CommitArtifact requests with (1) EvmAbi outboard against FieldFrame root and (2) AuthorizedCiphertextDecryption against an upstream-only member declaration.
/// Act: invoke accept_cas_forms on codec mismatch and provenance mismatch.
/// Assert: returns Err(CommitArtifactSlotCodecOrRoleMismatch) and Err(UnacceptedCommitProvenanceKind).
#[test]
fn accept_cas_forms_refuses_commit_slot_mismatch_and_unaccepted_provenance() {
    // Arrange
    let deps = build_cas_acceptance_deps(Default::default());
    let root_form = CasRootFormDescriptor::CtMerkle512PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let bad_outboard = MerkleOutboardForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::EvmAbi,
    };
    let good_slice = MerkleVerifiedSliceForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let mismatch_params = build_cas_acceptance_params(Default::default());
    let mismatch_payload = build_cas_acceptance_payload(CasAcceptancePayloadOverrides {
        input_forms: Some(build_cas_input_slot_forms(CasInputSlotFormsOverrides {
            tarball_outboard_form: Some(Some(bad_outboard)),
            ..Default::default()
        })),
        ..Default::default()
    });

    let upstream_only_decl =
        build_cas_member_declaration(CasMemberDeclarationConstructorParamsOverrides {
            accepted_commit_provenance_kinds: Some(BTreeSet::from([
                CasCommitProvenanceKind::PublicUpstreamIngest,
            ])),
            accepted_deployment_id_forms: Some(BTreeSet::new()),
            ..Default::default()
        });
    let provenance_params = build_cas_acceptance_params(CasAcceptanceParamsOverrides {
        declaration: Some(upstream_only_decl),
        ..Default::default()
    });
    let provenance_payload = build_cas_acceptance_payload(CasAcceptancePayloadOverrides {
        input_forms: Some(build_cas_input_slot_forms(CasInputSlotFormsOverrides {
            commit_provenance_form: Some(Some(
                CasCommitProvenanceForm::AuthorizedCiphertextDecryption {
                    deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                    reauthorizable_after_eviction: true,
                },
            )),
            ..Default::default()
        })),
        ..Default::default()
    });

    // Act
    let mismatch_outcome = accept_cas_forms(&deps, mismatch_params, mismatch_payload);
    let provenance_outcome = accept_cas_forms(&deps, provenance_params, provenance_payload);

    // Assert
    assert_eq!(
        mismatch_outcome,
        Err(
            CasCompositionRefusal::CommitArtifactSlotCodecOrRoleMismatch {
                root_form,
                outboard_form: bad_outboard,
                verified_slice_form: good_slice,
            }
        )
    );
    assert_eq!(
        provenance_outcome,
        Err(CasCompositionRefusal::UnacceptedCommitProvenanceKind {
            provenance_kind: CasCommitProvenanceKind::AuthorizedCiphertextDecryption,
        })
    );
} // accept_cas_forms_refuses_commit_slot_mismatch_and_unaccepted_provenance

/// Covers: IC-05, PR-05, BRANCH-ACCEPT-REFUSE-INVALID-OPERATION-PIN-FORM, BRANCH-ACCEPT-REFUSE-UNACCEPTED-PIN-FORM
/// Contract: accept_cas_forms refuses invalid per-operation pin forms and operation-valid pin forms absent from declaration.accepted_pin_forms().
/// Arrange: (1) CommitArtifact with LiveProjectUnpin, (2) PinProject with Unpinned and LiveProjectUnpin, (3) UnpinProject with Unpinned and LiveProjectPinned, and (4) PinProject with LiveProjectPinned when declaration accepts only Unpinned.
/// Act: invoke accept_cas_forms on each pin violation.
/// Assert: invalid per-operation pins return Err(InvalidOperationPinForm) and unadmitted LiveProjectPinned returns Err(UnacceptedPinForm).
#[test]
fn accept_cas_forms_refuses_invalid_and_unaccepted_pin_forms() {
    // Arrange
    let deps = build_cas_acceptance_deps(Default::default());
    let invalid_cases = [
        (
            CasOperationKind::CommitArtifact,
            CasFinalityMode::Compensable,
            true,
            true,
            build_cas_input_slot_forms(CasInputSlotFormsOverrides {
                project_pin_form: Some(Some(CasPinFormDescriptor::LiveProjectUnpin)),
                ..Default::default()
            }),
            CasPinFormDescriptor::LiveProjectUnpin,
        ),
        (
            CasOperationKind::PinProject,
            CasFinalityMode::Resumable,
            false,
            false,
            build_cas_input_slot_forms(CasInputSlotFormsOverrides {
                tarball_outboard_form: Some(None),
                tarball_verified_slice_form: Some(None),
                commit_provenance_form: Some(None),
                project_pin_form: Some(Some(CasPinFormDescriptor::Unpinned)),
                ..Default::default()
            }),
            CasPinFormDescriptor::Unpinned,
        ),
        (
            CasOperationKind::PinProject,
            CasFinalityMode::Resumable,
            false,
            false,
            build_cas_input_slot_forms(CasInputSlotFormsOverrides {
                tarball_outboard_form: Some(None),
                tarball_verified_slice_form: Some(None),
                commit_provenance_form: Some(None),
                project_pin_form: Some(Some(CasPinFormDescriptor::LiveProjectUnpin)),
                ..Default::default()
            }),
            CasPinFormDescriptor::LiveProjectUnpin,
        ),
        (
            CasOperationKind::UnpinProject,
            CasFinalityMode::Resumable,
            false,
            false,
            build_cas_input_slot_forms(CasInputSlotFormsOverrides {
                tarball_outboard_form: Some(None),
                tarball_verified_slice_form: Some(None),
                commit_provenance_form: Some(None),
                project_pin_form: Some(Some(CasPinFormDescriptor::Unpinned)),
                ..Default::default()
            }),
            CasPinFormDescriptor::Unpinned,
        ),
        (
            CasOperationKind::UnpinProject,
            CasFinalityMode::Resumable,
            false,
            false,
            build_cas_input_slot_forms(CasInputSlotFormsOverrides {
                tarball_outboard_form: Some(None),
                tarball_verified_slice_form: Some(None),
                commit_provenance_form: Some(None),
                project_pin_form: Some(Some(CasPinFormDescriptor::LiveProjectPinned)),
                ..Default::default()
            }),
            CasPinFormDescriptor::LiveProjectPinned,
        ),
    ];

    // Act & Assert
    for (
        operation,
        finality,
        finalizer_wired,
        compensation_wired,
        input_forms,
        expected_pin_form,
    ) in invalid_cases
    {
        // Arrange
        let params = build_cas_acceptance_params(CasAcceptanceParamsOverrides {
            plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
                operation: Some(operation),
                requested_finality: Some(Some(finality)),
                finalizer_wired: Some(finalizer_wired),
                compensation_wired: Some(compensation_wired),
                ..Default::default()
            })),
            ..Default::default()
        });
        let payload = build_cas_acceptance_payload(CasAcceptancePayloadOverrides {
            input_forms: Some(input_forms),
            ..Default::default()
        });

        // Act
        let outcome = accept_cas_forms(&deps, params, payload);

        // Assert
        assert_eq!(
            outcome,
            Err(CasCompositionRefusal::InvalidOperationPinForm {
                operation,
                pin_form: expected_pin_form,
            }),
            "operation={} pin_form={}",
            operation.name(),
            expected_pin_form.name(),
        );
    }

    // Arrange (unaccepted pin form)
    let unpinned_only_decl =
        build_cas_member_declaration(CasMemberDeclarationConstructorParamsOverrides {
            accepted_pin_forms: Some(BTreeSet::from([CasPinFormDescriptor::Unpinned])),
            ..Default::default()
        });
    let unaccepted_params = build_cas_acceptance_params(CasAcceptanceParamsOverrides {
        declaration: Some(unpinned_only_decl),
        plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
            operation: Some(CasOperationKind::PinProject),
            requested_finality: Some(Some(CasFinalityMode::Resumable)),
            finalizer_wired: Some(false),
            compensation_wired: Some(false),
            ..Default::default()
        })),
    });
    let unaccepted_payload = build_cas_acceptance_payload(CasAcceptancePayloadOverrides {
        input_forms: Some(build_cas_input_slot_forms(CasInputSlotFormsOverrides {
            tarball_outboard_form: Some(None),
            tarball_verified_slice_form: Some(None),
            commit_provenance_form: Some(None),
            project_pin_form: Some(Some(CasPinFormDescriptor::LiveProjectPinned)),
            ..Default::default()
        })),
        ..Default::default()
    });

    // Act
    let unaccepted_outcome = accept_cas_forms(&deps, unaccepted_params, unaccepted_payload);

    // Assert
    assert_eq!(
        unaccepted_outcome,
        Err(CasCompositionRefusal::UnacceptedPinForm {
            operation: CasOperationKind::PinProject,
            pin_form: CasPinFormDescriptor::LiveProjectPinned,
        })
    );
} // accept_cas_forms_refuses_invalid_and_unaccepted_pin_forms

/// Covers: IC-05, BRANCH-ACCEPT-REFUSE-UNACCEPTED-DEPLOYMENT-ID-FORM
/// Contract: validate_authorized_deployment_id_form refuses a DeploymentIdFormDescriptor absent from the accepted set and admits one present in it.
/// Arrange: an empty accepted DeploymentIdFormDescriptor set and a set containing CanonicalBytes64.
/// Act: evaluate validate_authorized_deployment_id_form on CanonicalBytes64 against both sets.
/// Assert: empty set returns Err(UnacceptedAuthorizedDeploymentIdForm { deployment_id_form: CanonicalBytes64 }) and populated set returns Ok(()).
#[test]
fn validate_authorized_deployment_id_form_refuses_unadmitted_deployment_id_form() {
    // Arrange
    let empty_accepted: BTreeSet<DeploymentIdFormDescriptor> = BTreeSet::new();
    let populated_accepted = BTreeSet::from([DeploymentIdFormDescriptor::CanonicalBytes64]);

    // Act
    let refused = validate_authorized_deployment_id_form(
        &empty_accepted,
        DeploymentIdFormDescriptor::CanonicalBytes64,
    );
    let admitted = validate_authorized_deployment_id_form(
        &populated_accepted,
        DeploymentIdFormDescriptor::CanonicalBytes64,
    );

    // Assert
    assert_eq!(
        refused,
        Err(
            CasCompositionRefusal::UnacceptedAuthorizedDeploymentIdForm {
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            }
        )
    );
    assert_eq!(admitted, Ok(()));
} // validate_authorized_deployment_id_form_refuses_unadmitted_deployment_id_form
