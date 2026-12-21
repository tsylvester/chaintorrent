//! Unit tests for all eight admitted operation success paths in [`super`].

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::{
    MerkleCodecKind, MerkleOutboardForm, MerkleRootForm, MerkleVerifiedSliceForm,
};

use crate::declaration::{
    CasAdmittedOutputFormsParams, CasCommitOutputFormsParams, CasCommitProvenanceForm,
    CasEvictionFormDescriptor, CasFinalityMode, CasFinalizeOutputFormsParams,
    CasInputSlotFormsOverrides, CasOperationKind, CasOutputSlotForms, CasPinFormDescriptor,
    CasPinOperationKind, CasPinOutputFormsParams, CasPolicyOperationKind,
    CasPolicyOutputFormsParams, CasQuotaBytesConstructorParamsOverrides, CasQuotaFormDescriptor,
    CasQuotaMode, CasRootFormDescriptor, CasServeHitOutputFormsParams, CasStagePlanParamsOverrides,
    build_cas_input_slot_forms, build_cas_quota_bytes, build_cas_stage_plan_params,
};

use super::accept_cas_forms;
use super::mock::{
    CasAcceptanceParamsOverrides, CasAcceptancePayloadOverrides, build_cas_acceptance_deps,
    build_cas_acceptance_params, build_cas_acceptance_payload,
};

/// Covers: IC-05, PR-04, PR-05, BRANCH-ACCEPT-COMMIT-ARTIFACT
/// Contract: CommitArtifact computes exposes_eviction_warnings from both non-re-authorizable provenance and warning-capable LRU eviction, and admits bounded quota, optional pin, and bounded PublicUnscoped ticket.
/// Arrange: two CommitArtifact requests under RefuseOnQuotaExceeded: (1) non-re-authorizable AuthorizedCiphertextDecryption with LiveProjectPinned and a PublicUnscoped ticket; (2) re-authorizable AuthorizedCiphertextDecryption with project_pin_form = None under EvmAbi.
/// Act: invoke accept_cas_forms on both requests.
/// Assert: request (1) emits exposes_eviction_warnings = true under BoundedBytes; request (2) emits exposes_eviction_warnings = false under EvmAbi.
#[test]
fn accept_cas_forms_admits_commit_artifact_and_computes_eviction_warning_exposure() {
    // Arrange
    let deps = build_cas_acceptance_deps(Default::default());
    let quota_bytes = build_cas_quota_bytes(CasQuotaBytesConstructorParamsOverrides {
        max_retained_bytes: Some(134_217_728_u64),
    });
    let ticket = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::DeploymentId,
        declared_byte_length: 64,
    };

    let non_reauth_params = build_cas_acceptance_params(CasAcceptanceParamsOverrides {
        plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
            quota_form: Some(CasQuotaFormDescriptor::BoundedBytes {
                max_retained_bytes: quota_bytes,
            }),
            eviction_form: Some(CasEvictionFormDescriptor::RefuseOnQuotaExceeded),
            ..Default::default()
        })),
        ..Default::default()
    });
    let non_reauth_payload = build_cas_acceptance_payload(CasAcceptancePayloadOverrides {
        input_forms: Some(build_cas_input_slot_forms(CasInputSlotFormsOverrides {
            commit_provenance_form: Some(Some(
                CasCommitProvenanceForm::AuthorizedCiphertextDecryption {
                    deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                    reauthorizable_after_eviction: false,
                },
            )),
            project_pin_form: Some(Some(CasPinFormDescriptor::LiveProjectPinned)),
            single_use_ticket_form: Some(Some(ticket)),
            ..Default::default()
        })),
        requested_execution_scope: Some(Some(IdempotencyScopeKind::InnerFamilyCall)),
    });

    let reauth_params = build_cas_acceptance_params(CasAcceptanceParamsOverrides {
        plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
            requested_finality: Some(Some(CasFinalityMode::Resumable)),
            finalizer_wired: Some(false),
            compensation_wired: Some(false),
            eviction_form: Some(CasEvictionFormDescriptor::EvictReauthorizableUnpinnedOnly),
            ..Default::default()
        })),
        ..Default::default()
    });
    let reauth_payload = build_cas_acceptance_payload(CasAcceptancePayloadOverrides {
        input_forms: Some(build_cas_input_slot_forms(CasInputSlotFormsOverrides {
            target_root_form: Some(Some(MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::EvmAbi,
            })),
            tarball_outboard_form: Some(Some(MerkleOutboardForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::EvmAbi,
            })),
            tarball_verified_slice_form: Some(Some(MerkleVerifiedSliceForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::EvmAbi,
            })),
            commit_provenance_form: Some(Some(
                CasCommitProvenanceForm::AuthorizedCiphertextDecryption {
                    deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                    reauthorizable_after_eviction: true,
                },
            )),
            project_pin_form: Some(None),
            ..Default::default()
        })),
        requested_execution_scope: Some(None),
    });

    // Act
    let non_reauth_outcome = accept_cas_forms(&deps, non_reauth_params, non_reauth_payload);
    let reauth_outcome = accept_cas_forms(&deps, reauth_params, reauth_payload);

    // Assert
    assert_eq!(
        non_reauth_outcome,
        Ok(CasOutputSlotForms::from_admitted(
            CasAdmittedOutputFormsParams::Commit(CasCommitOutputFormsParams {
                root_form: CasRootFormDescriptor::CtMerkle512PlaintextPublic {
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
                quota_mode: CasQuotaMode::BoundedBytes,
                eviction_form: CasEvictionFormDescriptor::RefuseOnQuotaExceeded,
                exposes_eviction_warnings: true,
            })
        ))
    );
    assert_eq!(
        reauth_outcome,
        Ok(CasOutputSlotForms::from_admitted(
            CasAdmittedOutputFormsParams::Commit(CasCommitOutputFormsParams {
                root_form: CasRootFormDescriptor::CtMerkle512PlaintextPublic {
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
                quota_mode: CasQuotaMode::UnboundedRetention,
                eviction_form: CasEvictionFormDescriptor::EvictReauthorizableUnpinnedOnly,
                exposes_eviction_warnings: false,
            })
        ))
    );
} // accept_cas_forms_admits_commit_artifact_and_computes_eviction_warning_exposure

/// Covers: IC-05, PR-04, BRANCH-ACCEPT-FINALIZE-COMMIT, BRANCH-ACCEPT-COMPENSATE-COMMIT
/// Contract: FinalizeCommit emits committed_root_form under SagaFinalizer and CompensateCommit emits all-None slots with either None or Some admitted root under SagaCompensation.
/// Arrange: valid FinalizeCommit request and two valid CompensateCommit requests (one with target_root_form = None, one with Some(EvmAbi)).
/// Act: invoke accept_cas_forms on all three saga-completion requests.
/// Assert: FinalizeCommit returns Ok(Finalize) and both CompensateCommit calls return Ok(Compensate).
#[test]
fn accept_cas_forms_admits_finalize_commit_and_compensate_commit() {
    // Arrange
    let deps = build_cas_acceptance_deps(Default::default());
    let finalize_params = build_cas_acceptance_params(CasAcceptanceParamsOverrides {
        plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
            operation: Some(CasOperationKind::FinalizeCommit),
            requested_finality: Some(Some(CasFinalityMode::Resumable)),
            finalizer_wired: Some(false),
            compensation_wired: Some(false),
            ..Default::default()
        })),
        ..Default::default()
    });
    let finalize_payload = build_cas_acceptance_payload(CasAcceptancePayloadOverrides {
        input_forms: Some(build_cas_input_slot_forms(CasInputSlotFormsOverrides {
            tarball_outboard_form: Some(None),
            tarball_verified_slice_form: Some(None),
            commit_provenance_form: Some(None),
            project_pin_form: Some(None),
            ..Default::default()
        })),
        requested_execution_scope: Some(Some(IdempotencyScopeKind::SagaFinalizer)),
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
    let compensate_none_payload = build_cas_acceptance_payload(CasAcceptancePayloadOverrides {
        input_forms: Some(build_cas_input_slot_forms(CasInputSlotFormsOverrides {
            target_root_form: Some(None),
            tarball_outboard_form: Some(None),
            tarball_verified_slice_form: Some(None),
            commit_provenance_form: Some(None),
            project_pin_form: Some(None),
            ..Default::default()
        })),
        requested_execution_scope: Some(Some(IdempotencyScopeKind::SagaCompensation)),
    });
    let compensate_some_payload = build_cas_acceptance_payload(CasAcceptancePayloadOverrides {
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
        requested_execution_scope: Some(Some(IdempotencyScopeKind::SagaCompensation)),
    });

    // Act
    let finalize_outcome = accept_cas_forms(&deps, finalize_params, finalize_payload);
    let compensate_none_outcome =
        accept_cas_forms(&deps, compensate_params.clone(), compensate_none_payload);
    let compensate_some_outcome =
        accept_cas_forms(&deps, compensate_params, compensate_some_payload);

    // Assert
    assert_eq!(
        finalize_outcome,
        Ok(CasOutputSlotForms::from_admitted(
            CasAdmittedOutputFormsParams::Finalize(CasFinalizeOutputFormsParams {
                root_form: CasRootFormDescriptor::CtMerkle512PlaintextPublic {
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
            })
        ))
    );
    assert_eq!(
        compensate_none_outcome,
        Ok(CasOutputSlotForms::from_admitted(
            CasAdmittedOutputFormsParams::Compensate
        ))
    );
    assert_eq!(
        compensate_some_outcome,
        Ok(CasOutputSlotForms::from_admitted(
            CasAdmittedOutputFormsParams::Compensate
        ))
    );
} // accept_cas_forms_admits_finalize_commit_and_compensate_commit

/// Covers: IC-05, PR-04, PR-06, BRANCH-ACCEPT-SERVE-HIT
/// Contract: ServeHit admits zero-finality, zero-wiring local hit requests with target_root_form alone under StageExecution, InnerFamilyCall, or None scope.
/// Arrange: valid ServeHit stage plan and target_root_form payload tested under StageExecution, InnerFamilyCall, and None execution scopes.
/// Act: invoke accept_cas_forms on all three scope variants.
/// Assert: every call returns Ok(ServeHit) with LocalRetainedZeroRemoteZeroAuth and ZeroSymlinks.
#[test]
fn accept_cas_forms_admits_serve_hit_without_remote_or_auth() {
    // Arrange
    let deps = build_cas_acceptance_deps(Default::default());
    let params = build_cas_acceptance_params(CasAcceptanceParamsOverrides {
        plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
            operation: Some(CasOperationKind::ServeHit),
            requested_finality: Some(None),
            finalizer_wired: Some(false),
            compensation_wired: Some(false),
            ..Default::default()
        })),
        ..Default::default()
    });
    let expected = CasOutputSlotForms::from_admitted(CasAdmittedOutputFormsParams::ServeHit(
        CasServeHitOutputFormsParams {
            root_form: CasRootFormDescriptor::CtMerkle512PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        },
    ));
    let scopes = [
        None,
        Some(IdempotencyScopeKind::StageExecution),
        Some(IdempotencyScopeKind::InnerFamilyCall),
    ];

    // Act & Assert
    for scope in scopes {
        // Arrange
        let payload = build_cas_acceptance_payload(CasAcceptancePayloadOverrides {
            input_forms: Some(build_cas_input_slot_forms(CasInputSlotFormsOverrides {
                tarball_outboard_form: Some(None),
                tarball_verified_slice_form: Some(None),
                commit_provenance_form: Some(None),
                project_pin_form: Some(None),
                ..Default::default()
            })),
            requested_execution_scope: Some(scope),
        });

        // Act
        let outcome = accept_cas_forms(&deps, params.clone(), payload);

        // Assert
        assert_eq!(outcome, Ok(expected.clone()), "scope={scope:?}");
    }
} // accept_cas_forms_admits_serve_hit_without_remote_or_auth

/// Covers: IC-05, PR-05, BRANCH-ACCEPT-PIN-OR-UNPIN-PROJECT
/// Contract: PinProject admits LiveProjectPinned and UnpinProject admits LiveProjectUnpin, emitting pin_state_form with canonical TargetRoot and ProjectPin inheritance.
/// Arrange: valid Compensable PinProject request with FieldFrame root and valid Resumable UnpinProject request with EvmAbi root and bounded PublicUnscoped ticket.
/// Act: invoke accept_cas_forms on both requests.
/// Assert: PinProject returns Ok(PinOrUnpin(PinProject)) and UnpinProject returns Ok(PinOrUnpin(UnpinProject)).
#[test]
fn accept_cas_forms_admits_pin_and_unpin_project() {
    // Arrange
    let deps = build_cas_acceptance_deps(Default::default());
    let pin_params = build_cas_acceptance_params(CasAcceptanceParamsOverrides {
        plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
            operation: Some(CasOperationKind::PinProject),
            requested_finality: Some(Some(CasFinalityMode::Compensable)),
            finalizer_wired: Some(true),
            compensation_wired: Some(true),
            ..Default::default()
        })),
        ..Default::default()
    });
    let pin_payload = build_cas_acceptance_payload(CasAcceptancePayloadOverrides {
        input_forms: Some(build_cas_input_slot_forms(CasInputSlotFormsOverrides {
            tarball_outboard_form: Some(None),
            tarball_verified_slice_form: Some(None),
            commit_provenance_form: Some(None),
            project_pin_form: Some(Some(CasPinFormDescriptor::LiveProjectPinned)),
            ..Default::default()
        })),
        requested_execution_scope: Some(Some(IdempotencyScopeKind::StageExecution)),
    });

    let unpin_params = build_cas_acceptance_params(CasAcceptanceParamsOverrides {
        plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
            operation: Some(CasOperationKind::UnpinProject),
            requested_finality: Some(Some(CasFinalityMode::Resumable)),
            finalizer_wired: Some(false),
            compensation_wired: Some(false),
            ..Default::default()
        })),
        ..Default::default()
    });
    let unpin_payload = build_cas_acceptance_payload(CasAcceptancePayloadOverrides {
        input_forms: Some(build_cas_input_slot_forms(CasInputSlotFormsOverrides {
            target_root_form: Some(Some(MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::EvmAbi,
            })),
            tarball_outboard_form: Some(None),
            tarball_verified_slice_form: Some(None),
            commit_provenance_form: Some(None),
            project_pin_form: Some(Some(CasPinFormDescriptor::LiveProjectUnpin)),
            single_use_ticket_form: Some(Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: 32,
            })),
        })),
        requested_execution_scope: Some(Some(IdempotencyScopeKind::InnerFamilyCall)),
    });

    // Act
    let pin_outcome = accept_cas_forms(&deps, pin_params, pin_payload);
    let unpin_outcome = accept_cas_forms(&deps, unpin_params, unpin_payload);

    // Assert
    assert_eq!(
        pin_outcome,
        Ok(CasOutputSlotForms::from_admitted(
            CasAdmittedOutputFormsParams::PinOrUnpin(CasPinOutputFormsParams {
                operation: CasPinOperationKind::PinProject,
                root_form: CasRootFormDescriptor::CtMerkle512PlaintextPublic {
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
            })
        ))
    );
    assert_eq!(
        unpin_outcome,
        Ok(CasOutputSlotForms::from_admitted(
            CasAdmittedOutputFormsParams::PinOrUnpin(CasPinOutputFormsParams {
                operation: CasPinOperationKind::UnpinProject,
                root_form: CasRootFormDescriptor::CtMerkle512PlaintextPublic {
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
            })
        ))
    );
} // accept_cas_forms_admits_pin_and_unpin_project

/// Covers: IC-05, PR-05, BRANCH-ACCEPT-EVICT-OR-INSPECT-POLICY
/// Contract: EnforceQuotaEviction and InspectCachePolicy emit cache_policy_report_form computing exposes_eviction_warnings strictly from plan_params.eviction_form.
/// Arrange: EnforceQuotaEviction with EvictUnpinnedLeastRecentlyUsedWithWarning and PublicUnscoped ticket, and InspectCachePolicy with RefuseOnQuotaExceeded and empty slots.
/// Act: invoke accept_cas_forms on both requests.
/// Assert: EnforceQuotaEviction returns exposes_eviction_warnings = true and InspectCachePolicy returns exposes_eviction_warnings = false.
#[test]
fn accept_cas_forms_admits_enforce_quota_eviction_and_inspect_cache_policy() {
    // Arrange
    let deps = build_cas_acceptance_deps(Default::default());
    let evict_params = build_cas_acceptance_params(CasAcceptanceParamsOverrides {
        plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
            operation: Some(CasOperationKind::EnforceQuotaEviction),
            requested_finality: Some(Some(CasFinalityMode::Resumable)),
            finalizer_wired: Some(false),
            compensation_wired: Some(false),
            eviction_form: Some(
                CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
            ),
            ..Default::default()
        })),
        ..Default::default()
    });
    let evict_payload = build_cas_acceptance_payload(CasAcceptancePayloadOverrides {
        input_forms: Some(build_cas_input_slot_forms(CasInputSlotFormsOverrides {
            target_root_form: Some(None),
            tarball_outboard_form: Some(None),
            tarball_verified_slice_form: Some(None),
            commit_provenance_form: Some(None),
            project_pin_form: Some(None),
            single_use_ticket_form: Some(Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
                declared_byte_length: 16,
            })),
        })),
        requested_execution_scope: Some(Some(IdempotencyScopeKind::StageExecution)),
    });

    let inspect_params = build_cas_acceptance_params(CasAcceptanceParamsOverrides {
        plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
            operation: Some(CasOperationKind::InspectCachePolicy),
            requested_finality: Some(None),
            finalizer_wired: Some(false),
            compensation_wired: Some(false),
            eviction_form: Some(CasEvictionFormDescriptor::RefuseOnQuotaExceeded),
            ..Default::default()
        })),
        ..Default::default()
    });
    let inspect_payload = build_cas_acceptance_payload(CasAcceptancePayloadOverrides {
        input_forms: Some(build_cas_input_slot_forms(CasInputSlotFormsOverrides {
            target_root_form: Some(None),
            tarball_outboard_form: Some(None),
            tarball_verified_slice_form: Some(None),
            commit_provenance_form: Some(None),
            project_pin_form: Some(None),
            ..Default::default()
        })),
        requested_execution_scope: Some(Some(IdempotencyScopeKind::InnerFamilyCall)),
    });

    // Act
    let evict_outcome = accept_cas_forms(&deps, evict_params, evict_payload);
    let inspect_outcome = accept_cas_forms(&deps, inspect_params, inspect_payload);

    // Assert
    assert_eq!(
        evict_outcome,
        Ok(CasOutputSlotForms::from_admitted(
            CasAdmittedOutputFormsParams::EvictOrInspectPolicy(CasPolicyOutputFormsParams {
                operation: CasPolicyOperationKind::EnforceQuotaEviction,
                quota_mode: CasQuotaMode::UnboundedRetention,
                eviction_form: CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
                exposes_eviction_warnings: true,
            })
        ))
    );
    assert_eq!(
        inspect_outcome,
        Ok(CasOutputSlotForms::from_admitted(
            CasAdmittedOutputFormsParams::EvictOrInspectPolicy(CasPolicyOutputFormsParams {
                operation: CasPolicyOperationKind::InspectCachePolicy,
                quota_mode: CasQuotaMode::UnboundedRetention,
                eviction_form: CasEvictionFormDescriptor::RefuseOnQuotaExceeded,
                exposes_eviction_warnings: false,
            })
        ))
    );
} // accept_cas_forms_admits_enforce_quota_eviction_and_inspect_cache_policy
