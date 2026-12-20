//! Unit tests proving `accept_chain` common pre-operation validation, holder-scope containment, and borrowed single-use gating.

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{IdempotencyScopeKind, OutputSlotCustodyMode};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use chain_forms_port::declaration::ChainIntentTranscriptFormDescriptor;

use crate::declaration::{
    ChainAccessScopeOverrides, ChainInputForms, ChainMemberDeclarationOverrides,
    ChainNamespaceTargetScope, ChainOperation, ChainStagePlanParamsOverrides,
    CurrentSettlementReferenceInputFormsOverrides, EstimateFeeAndResourcesInputFormsOverrides,
    EvaluateAuthorizationInputFormsOverrides, ResourceEstimationInputForm,
    build_chain_access_scope, build_chain_member_declaration, build_chain_stage_plan_params,
    build_current_settlement_reference_input_forms, build_estimate_fee_and_resources_input_forms,
    build_evaluate_authorization_input_forms,
};
use crate::ledger_views::ChainIdentifier;

use super::{
    AcceptChainFn, ChainAcceptanceDepsOverrides, ChainAcceptanceParamsOverrides,
    ChainAcceptancePayloadOverrides, ChainAcceptanceSlot, ChainCompositionRefusal,
    ChainSingleUseInspection, accept_chain, build_chain_acceptance_deps,
    build_chain_acceptance_params, build_chain_acceptance_payload,
};

/// Covers: IC-05, BRANCH-ACCEPT-SELECTED-CHAIN-DISAGREEMENT, BRANCH-ACCEPT-INPUT-CHAIN-DISAGREEMENT, BRANCH-ACCEPT-OPERATION-SLOT-DISAGREEMENT
/// Contract: accept_chain refuses member-vs-plan chain disagreement, member-vs-input chain disagreement, and plan-vs-input operation disagreement before slot validation.
/// Arrange: Base declaration paired with ChainPq plan_params, Base params paired with ChainPq input forms, and Base EvaluateAuthorization plan paired with CurrentSettlementReference input forms.
/// Act: invoke accept_chain over each mismatched combination.
/// Assert: returns exact SelectedChainDisagreement, InputChainDisagreement, and OperationSlotDisagreement errors.
#[test]
fn accept_chain_refuses_selected_chain_input_chain_and_operation_disagreements() {
    // Arrange
    let accept_fn: AcceptChainFn = accept_chain;
    let deps = build_chain_acceptance_deps(ChainAcceptanceDepsOverrides);
    let base_decl = build_chain_member_declaration(ChainMemberDeclarationOverrides::default());
    let pq_plan = build_chain_stage_plan_params(ChainStagePlanParamsOverrides {
        expected_chain: Some(ChainIdentifier::ChainPq),
        ..ChainStagePlanParamsOverrides::default()
    });
    let base_params = build_chain_acceptance_params(ChainAcceptanceParamsOverrides::default());
    let base_payload = build_chain_acceptance_payload(ChainAcceptancePayloadOverrides::default());
    let pq_input_payload = build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
        input_forms: Some(ChainInputForms::EvaluateAuthorization(
            build_evaluate_authorization_input_forms(EvaluateAuthorizationInputFormsOverrides {
                chain_identifier: Some(ChainIdentifier::ChainPq),
                ..EvaluateAuthorizationInputFormsOverrides::default()
            }),
        )),
        ..ChainAcceptancePayloadOverrides::default()
    });
    let wrong_op_payload = build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
        input_forms: Some(ChainInputForms::CurrentSettlementReference(
            build_current_settlement_reference_input_forms(
                CurrentSettlementReferenceInputFormsOverrides::default(),
            ),
        )),
        ..ChainAcceptancePayloadOverrides::default()
    });

    // Act
    let selected_mismatch = accept_fn(
        &deps,
        build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
            declaration: Some(base_decl),
            plan_params: Some(pq_plan),
        }),
        base_payload,
    );
    let input_mismatch = accept_fn(&deps, base_params.clone(), pq_input_payload);
    let op_mismatch = accept_fn(&deps, base_params, wrong_op_payload);

    // Assert
    assert_eq!(
        selected_mismatch,
        Err(ChainCompositionRefusal::SelectedChainDisagreement {
            declared_chain: ChainIdentifier::Base,
            expected_chain: ChainIdentifier::ChainPq,
        })
    );
    assert_eq!(
        input_mismatch,
        Err(ChainCompositionRefusal::InputChainDisagreement {
            declared_chain: ChainIdentifier::Base,
            input_chain: ChainIdentifier::ChainPq,
        })
    );
    assert_eq!(
        op_mismatch,
        Err(ChainCompositionRefusal::OperationSlotDisagreement {
            plan_operation: ChainOperation::EvaluateAuthorization,
            input_operation: ChainOperation::CurrentSettlementReference,
        })
    );
} // accept_chain_refuses_selected_chain_input_chain_and_operation_disagreements

/// Covers: IC-05, BRANCH-ACCEPT-EXECUTION-SCOPE-OR-OUTPUT-CUSTODY-REFUSAL
/// Contract: accept_chain refuses IdempotencyScopeKind::SagaRun and every non-PublicMultiUse OutputSlotCustodyMode on read-only chain-port operations.
/// Arrange: valid Base EvaluateAuthorization params paired with SagaRun execution_scope and each non-PublicMultiUse OutputSlotCustodyMode variant.
/// Act: invoke accept_chain for SagaRun and each disallowed output custody mode.
/// Assert: returns DisallowedSagaRunExecutionScope and InadmissibleReadOnlyOutputCustody matching each attempted mode.
#[test]
fn accept_chain_refuses_saga_run_execution_scope_and_non_public_multi_use_custody() {
    // Arrange
    let deps = build_chain_acceptance_deps(ChainAcceptanceDepsOverrides);
    let params = build_chain_acceptance_params(ChainAcceptanceParamsOverrides::default());
    let disallowed_modes = [
        OutputSlotCustodyMode::EncryptedMultiUse,
        OutputSlotCustodyMode::PublicSingleUseClaimOnce,
        OutputSlotCustodyMode::EncryptedSingleUseClaimOnce,
    ];

    // Act
    let saga_run_result = accept_chain(
        &deps,
        params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            execution_scope: Some(IdempotencyScopeKind::SagaRun),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let custody_results: Vec<(OutputSlotCustodyMode, _)> = disallowed_modes
        .into_iter()
        .map(|mode| {
            (
                mode,
                accept_chain(
                    &deps,
                    params.clone(),
                    build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
                        output_custody_mode: Some(mode),
                        ..ChainAcceptancePayloadOverrides::default()
                    }),
                ),
            )
        })
        .collect();

    // Assert
    assert_eq!(
        saga_run_result,
        Err(ChainCompositionRefusal::DisallowedSagaRunExecutionScope {
            scope_kind: IdempotencyScopeKind::SagaRun,
        })
    );
    for (mode, custody_result) in custody_results {
        assert_eq!(
            custody_result,
            Err(ChainCompositionRefusal::InadmissibleReadOnlyOutputCustody { actual_mode: mode })
        );
    }
} // accept_chain_refuses_saga_run_execution_scope_and_non_public_multi_use_custody

/// Covers: IC-05, BRANCH-ACCEPT-HOLDER-SCOPE-REFUSAL
/// Contract: accept_chain refuses RecoverArchiveEnvelope when archive history reads are denied, refuses alias-namespace scope widening when member forbids alias reads, and refuses operation or subscope widening.
/// Arrange: member declarations narrowed to forbid archive reads, forbid alias reads, or omit EvaluateAuthorizationBatch while stage plans request those scopes.
/// Act: invoke accept_chain over archive denial, alias-namespace denial, and operation-set widening fixtures.
/// Assert: returns ArchiveReadPermissionDenied, AliasNamespaceScopeDenied, and HolderScopeWideningRefused on HolderAccessScope.
#[test]
fn accept_chain_refuses_holder_access_scope_widening_archive_and_alias_denials() {
    // Arrange
    let deps = build_chain_acceptance_deps(ChainAcceptanceDepsOverrides);
    let no_archive_decl = build_chain_member_declaration(ChainMemberDeclarationOverrides {
        access_scope: Some(build_chain_access_scope(ChainAccessScopeOverrides {
            permits_archive_history_reads: Some(false),
            ..ChainAccessScopeOverrides::default()
        })),
        ..ChainMemberDeclarationOverrides::default()
    });
    let archive_plan = build_chain_stage_plan_params(ChainStagePlanParamsOverrides {
        operation: Some(ChainOperation::RecoverArchiveEnvelope),
        ..ChainStagePlanParamsOverrides::default()
    });
    let archive_payload = build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
        input_forms: Some(ChainInputForms::RecoverArchiveEnvelope(
            crate::declaration::build_recover_archive_envelope_input_forms(
                crate::declaration::RecoverArchiveEnvelopeInputFormsOverrides::default(),
            ),
        )),
        ..ChainAcceptancePayloadOverrides::default()
    });

    let no_alias_decl = build_chain_member_declaration(ChainMemberDeclarationOverrides {
        access_scope: Some(build_chain_access_scope(ChainAccessScopeOverrides {
            namespace_scope: Some(ChainNamespaceTargetScope::NoAliasNamespaceReads),
            ..ChainAccessScopeOverrides::default()
        })),
        ..ChainMemberDeclarationOverrides::default()
    });
    let alias_plan = build_chain_stage_plan_params(ChainStagePlanParamsOverrides {
        operation: Some(ChainOperation::ReadAssetSupplyAndParameterSets),
        ..ChainStagePlanParamsOverrides::default()
    });
    let asset_payload = build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
        input_forms: Some(ChainInputForms::ReadAssetSupplyAndParameterSets(
            crate::declaration::build_read_asset_supply_and_parameter_sets_input_forms(
                crate::declaration::ReadAssetSupplyAndParameterSetsInputFormsOverrides::default(),
            ),
        )),
        ..ChainAcceptancePayloadOverrides::default()
    });

    let narrow_ops_decl = build_chain_member_declaration(ChainMemberDeclarationOverrides {
        access_scope: Some(build_chain_access_scope(ChainAccessScopeOverrides {
            allowed_operations: Some(BTreeSet::from([ChainOperation::EvaluateAuthorization])),
            namespace_scope: Some(ChainNamespaceTargetScope::NoAliasNamespaceReads),
            permits_archive_history_reads: Some(false),
            ..ChainAccessScopeOverrides::default()
        })),
        ..ChainMemberDeclarationOverrides::default()
    });
    let batch_plan = build_chain_stage_plan_params(ChainStagePlanParamsOverrides {
        operation: Some(ChainOperation::EvaluateAuthorizationBatch),
        required_access_scope: Some(build_chain_access_scope(ChainAccessScopeOverrides {
            allowed_operations: Some(BTreeSet::from([ChainOperation::EvaluateAuthorizationBatch])),
            namespace_scope: Some(ChainNamespaceTargetScope::NoAliasNamespaceReads),
            permits_archive_history_reads: Some(false),
            ..ChainAccessScopeOverrides::default()
        })),
        ..ChainStagePlanParamsOverrides::default()
    });
    let batch_payload = build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
        input_forms: Some(ChainInputForms::EvaluateAuthorizationBatch(
            crate::declaration::build_evaluate_authorization_batch_input_forms(
                crate::declaration::EvaluateAuthorizationBatchInputFormsOverrides::default(),
            ),
        )),
        ..ChainAcceptancePayloadOverrides::default()
    });

    // Act
    let archive_refusal = accept_chain(
        &deps,
        build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
            declaration: Some(no_archive_decl),
            plan_params: Some(archive_plan),
        }),
        archive_payload,
    );
    let alias_refusal = accept_chain(
        &deps,
        build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
            declaration: Some(no_alias_decl),
            plan_params: Some(alias_plan),
        }),
        asset_payload,
    );
    let widening_refusal = accept_chain(
        &deps,
        build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
            declaration: Some(narrow_ops_decl),
            plan_params: Some(batch_plan),
        }),
        batch_payload,
    );

    // Assert
    assert_eq!(
        archive_refusal,
        Err(ChainCompositionRefusal::ArchiveReadPermissionDenied {
            chain: ChainIdentifier::Base,
        })
    );
    assert_eq!(
        alias_refusal,
        Err(ChainCompositionRefusal::AliasNamespaceScopeDenied {
            chain: ChainIdentifier::Base,
        })
    );
    assert_eq!(
        widening_refusal,
        Err(ChainCompositionRefusal::HolderScopeWideningRefused {
            slot: ChainAcceptanceSlot::HolderAccessScope,
            operation: ChainOperation::EvaluateAuthorizationBatch,
        })
    );
} // accept_chain_refuses_holder_access_scope_widening_archive_and_alias_denials

/// Covers: IC-05, BRANCH-ACCEPT-UNEXPECTED-BORROWED-SINGLE-USE-WRAPPER
/// Contract: accept_chain refuses BorrowedReceiptWrapper on non-borrowing operations and on EstimateFeeAndResources targets that do not borrow a single-use product.
/// Arrange: EvaluateAuthorization and EstimateFeeAndResources(UnsignedIntentTranscript) payloads paired with BorrowedReceiptWrapper.
/// Act: invoke accept_chain over both non-borrowing cases.
/// Assert: both return UnexpectedSingleUseWrapper naming the operation and SingleUseCustody slot.
#[test]
fn accept_chain_refuses_unexpected_borrowed_single_use_wrapper_on_non_borrowing_slots() {
    // Arrange
    let deps = build_chain_acceptance_deps(ChainAcceptanceDepsOverrides);
    let borrowed =
        ChainSingleUseInspection::BorrowedReceiptWrapper(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: 128,
        });
    let auth_params = build_chain_acceptance_params(ChainAcceptanceParamsOverrides::default());
    let auth_payload = build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
        single_use_inspection: Some(borrowed),
        ..ChainAcceptancePayloadOverrides::default()
    });
    let est_params = build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
        declaration: None,
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::EstimateFeeAndResources),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
    });
    let est_payload = build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
        input_forms: Some(ChainInputForms::EstimateFeeAndResources(
            build_estimate_fee_and_resources_input_forms(
                EstimateFeeAndResourcesInputFormsOverrides {
                    target_form: Some(ResourceEstimationInputForm::UnsignedIntentTranscript(
                        ChainIntentTranscriptFormDescriptor::EvmEip712,
                    )),
                    ..EstimateFeeAndResourcesInputFormsOverrides::default()
                },
            ),
        )),
        single_use_inspection: Some(borrowed),
        ..ChainAcceptancePayloadOverrides::default()
    });

    // Act
    let auth_result = accept_chain(&deps, auth_params, auth_payload);
    let est_result = accept_chain(&deps, est_params, est_payload);

    // Assert
    assert_eq!(
        auth_result,
        Err(ChainCompositionRefusal::UnexpectedSingleUseWrapper {
            operation: ChainOperation::EvaluateAuthorization,
            slot: ChainAcceptanceSlot::SingleUseCustody,
        })
    );
    assert_eq!(
        est_result,
        Err(ChainCompositionRefusal::UnexpectedSingleUseWrapper {
            operation: ChainOperation::EstimateFeeAndResources,
            slot: ChainAcceptanceSlot::SingleUseCustody,
        })
    );
} // accept_chain_refuses_unexpected_borrowed_single_use_wrapper_on_non_borrowing_slots
