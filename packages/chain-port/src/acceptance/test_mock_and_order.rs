//! Unit tests proving `mock_accept_chain` across all thirteen operations on both chains and canonical closed-set ordering.

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};

use crate::declaration::{
    ChainInputForms, ChainMemberDeclarationOverrides, ChainStagePlanParamsOverrides,
    CurrentSettlementReferenceInputFormsOverrides, EstimateFeeAndResourcesInputFormsOverrides,
    EvaluateAuthorizationBatchInputFormsOverrides, EvaluateAuthorizationInputFormsOverrides,
    InspectReferenceTierInputFormsOverrides, ReadAccountAndEnvelopeKeysInputFormsOverrides,
    ReadAssetSupplyAndParameterSetsInputFormsOverrides,
    ReadDeploymentAndLocatorsInputFormsOverrides,
    ReadEntitlementTransitionsAndLocksInputFormsOverrides,
    ReadGrantRequestsBatchInputFormsOverrides, ReadServiceDeclarationInputFormsOverrides,
    RecoverArchiveEnvelopeInputFormsOverrides, VerifyStateAndEventProofsInputFormsOverrides,
    build_chain_member_declaration, build_chain_stage_plan_params,
    build_current_settlement_reference_input_forms, build_estimate_fee_and_resources_input_forms,
    build_evaluate_authorization_batch_input_forms, build_evaluate_authorization_input_forms,
    build_inspect_reference_tier_input_forms, build_read_account_and_envelope_keys_input_forms,
    build_read_asset_supply_and_parameter_sets_input_forms,
    build_read_deployment_and_locators_input_forms,
    build_read_entitlement_transitions_and_locks_input_forms,
    build_read_grant_requests_batch_input_forms, build_read_service_declaration_input_forms,
    build_recover_archive_envelope_input_forms, build_verify_state_and_event_proofs_input_forms,
};
use crate::ledger_views::ChainIdentifier;

use super::{
    AcceptChainFn, ChainAcceptanceDepsOverrides, ChainAcceptanceDomain,
    ChainAcceptanceParamsOverrides, ChainAcceptancePayloadOverrides, ChainAcceptanceSlot,
    ChainSingleUseInspection, build_chain_acceptance_deps, build_chain_acceptance_params,
    build_chain_acceptance_payload, mock_accept_chain,
};

/// Covers: IC-05, BRANCH-TEST-SUPPORT-MOCK-ACCEPT-CHAIN
/// Contract: mock_accept_chain satisfies AcceptChainFn and projects valid default ChainOutputForms matching (params.declaration.identifier(), payload.input_forms.operation()) across all 13 operations on both Base and ChainPq.
/// Arrange: AcceptChainFn pointer bound to mock_accept_chain and all 13 ChainInputForms variants across Base and ChainPq.
/// Act: invoke mock_accept_chain for every (chain, operation) pair.
/// Assert: every call returns Ok(output) whose operation() and chain_identifier() match the requested operation and member chain.
#[test]
fn mock_accept_chain_projects_valid_output_forms_for_all_operations_on_both_chains() {
    // Arrange
    let accept_fn: AcceptChainFn = mock_accept_chain;
    let deps = build_chain_acceptance_deps(ChainAcceptanceDepsOverrides);

    for chain in ChainIdentifier::ALL {
        let params = build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
            declaration: Some(build_chain_member_declaration(
                ChainMemberDeclarationOverrides {
                    identifier: Some(chain),
                    ..ChainMemberDeclarationOverrides::default()
                },
            )),
            plan_params: None,
        });
        let all_inputs = [
            ChainInputForms::ReadServiceDeclaration(build_read_service_declaration_input_forms(
                ReadServiceDeclarationInputFormsOverrides {
                    chain_identifier: Some(chain),
                    ..ReadServiceDeclarationInputFormsOverrides::default()
                },
            )),
            ChainInputForms::CurrentSettlementReference(
                build_current_settlement_reference_input_forms(
                    CurrentSettlementReferenceInputFormsOverrides {
                        chain_identifier: Some(chain),
                        ..CurrentSettlementReferenceInputFormsOverrides::default()
                    },
                ),
            ),
            ChainInputForms::InspectReferenceTier(build_inspect_reference_tier_input_forms(
                InspectReferenceTierInputFormsOverrides {
                    chain_identifier: Some(chain),
                    ..InspectReferenceTierInputFormsOverrides::default()
                },
            )),
            ChainInputForms::EvaluateAuthorization(build_evaluate_authorization_input_forms(
                EvaluateAuthorizationInputFormsOverrides {
                    chain_identifier: Some(chain),
                    ..EvaluateAuthorizationInputFormsOverrides::default()
                },
            )),
            ChainInputForms::EvaluateAuthorizationBatch(
                build_evaluate_authorization_batch_input_forms(
                    EvaluateAuthorizationBatchInputFormsOverrides {
                        chain_identifier: Some(chain),
                        ..EvaluateAuthorizationBatchInputFormsOverrides::default()
                    },
                ),
            ),
            ChainInputForms::ReadDeploymentAndLocators(
                build_read_deployment_and_locators_input_forms(
                    ReadDeploymentAndLocatorsInputFormsOverrides {
                        chain_identifier: Some(chain),
                        ..ReadDeploymentAndLocatorsInputFormsOverrides::default()
                    },
                ),
            ),
            ChainInputForms::ReadAssetSupplyAndParameterSets(
                build_read_asset_supply_and_parameter_sets_input_forms(
                    ReadAssetSupplyAndParameterSetsInputFormsOverrides {
                        chain_identifier: Some(chain),
                        ..ReadAssetSupplyAndParameterSetsInputFormsOverrides::default()
                    },
                ),
            ),
            ChainInputForms::ReadEntitlementTransitionsAndLocks(
                build_read_entitlement_transitions_and_locks_input_forms(
                    ReadEntitlementTransitionsAndLocksInputFormsOverrides {
                        chain_identifier: Some(chain),
                        ..ReadEntitlementTransitionsAndLocksInputFormsOverrides::default()
                    },
                ),
            ),
            ChainInputForms::ReadGrantRequestsBatch(build_read_grant_requests_batch_input_forms(
                ReadGrantRequestsBatchInputFormsOverrides {
                    chain_identifier: Some(chain),
                    ..ReadGrantRequestsBatchInputFormsOverrides::default()
                },
            )),
            ChainInputForms::ReadAccountAndEnvelopeKeys(
                build_read_account_and_envelope_keys_input_forms(
                    ReadAccountAndEnvelopeKeysInputFormsOverrides {
                        chain_identifier: Some(chain),
                        ..ReadAccountAndEnvelopeKeysInputFormsOverrides::default()
                    },
                ),
            ),
            ChainInputForms::VerifyStateAndEventProofs(
                build_verify_state_and_event_proofs_input_forms(
                    VerifyStateAndEventProofsInputFormsOverrides {
                        chain_identifier: Some(chain),
                        ..VerifyStateAndEventProofsInputFormsOverrides::default()
                    },
                ),
            ),
            ChainInputForms::RecoverArchiveEnvelope(build_recover_archive_envelope_input_forms(
                RecoverArchiveEnvelopeInputFormsOverrides {
                    chain_identifier: Some(chain),
                    ..RecoverArchiveEnvelopeInputFormsOverrides::default()
                },
            )),
            ChainInputForms::EstimateFeeAndResources(build_estimate_fee_and_resources_input_forms(
                EstimateFeeAndResourcesInputFormsOverrides {
                    chain_identifier: Some(chain),
                    ..EstimateFeeAndResourcesInputFormsOverrides::default()
                },
            )),
        ];

        for input_forms in all_inputs {
            let payload = build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
                input_forms: Some(input_forms),
                ..ChainAcceptancePayloadOverrides::default()
            });

            // Act
            let result = accept_fn(&deps, params.clone(), payload);

            // Assert
            let output = result.expect("mock_accept_chain returns valid output forms");
            assert_eq!(output.operation(), input_forms.operation());
            assert_eq!(output.chain_identifier(), chain);
        }
    }
} // mock_accept_chain_projects_valid_output_forms_for_all_operations_on_both_chains

/// Covers: IC-05, BRANCH-CLOSED-SET-ORDER
/// Contract: ChainAcceptanceDomain::ALL and ChainAcceptanceSlot::ALL are strictly ascending under Ord and wire_code with BTreeSet iteration reproducing ALL, and ChainSingleUseInspection plus acceptance params/payloads order deterministically.
/// Arrange: reversed slices of ChainAcceptanceDomain::ALL and ChainAcceptanceSlot::ALL, FoldDeclarationOnly vs BorrowedReceiptWrapper variants, and Base vs ChainPq ChainAcceptanceParams.
/// Act: collect into BTreeSet and compare consecutive elements and single-use/params pairs under Ord.
/// Assert: BTreeSet iteration reproduces ALL verbatim, wire codes increase strictly, FoldDeclarationOnly precedes BorrowedReceiptWrapper, smaller declared_byte_length precedes larger, and Base ChainAcceptanceParams precedes ChainPq ChainAcceptanceParams.
#[test]
fn closed_set_ordering_reproduces_all_and_orders_inspection_modes_deterministically() {
    // Arrange
    let mut rev_domains = ChainAcceptanceDomain::ALL;
    rev_domains.reverse();
    let mut rev_slots = ChainAcceptanceSlot::ALL;
    rev_slots.reverse();
    let fold = ChainSingleUseInspection::FoldDeclarationOnly;
    let borrow_small =
        ChainSingleUseInspection::BorrowedReceiptWrapper(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
            declared_byte_length: 32,
        });
    let borrow_large =
        ChainSingleUseInspection::BorrowedReceiptWrapper(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
            declared_byte_length: 64,
        });
    let base_params = build_chain_acceptance_params(ChainAcceptanceParamsOverrides::default());
    let pq_params = build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
        declaration: None,
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                expected_chain: Some(ChainIdentifier::ChainPq),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
    });

    // Act
    let domain_set: BTreeSet<ChainAcceptanceDomain> = rev_domains.into_iter().collect();
    let slot_set: BTreeSet<ChainAcceptanceSlot> = rev_slots.into_iter().collect();
    let ordered_domains: Vec<ChainAcceptanceDomain> = domain_set.into_iter().collect();
    let ordered_slots: Vec<ChainAcceptanceSlot> = slot_set.into_iter().collect();

    // Assert
    assert_eq!(ordered_domains.as_slice(), &ChainAcceptanceDomain::ALL);
    assert_eq!(ordered_slots.as_slice(), &ChainAcceptanceSlot::ALL);
    for pair in ChainAcceptanceDomain::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    for pair in ChainAcceptanceSlot::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    assert!(fold < borrow_small);
    assert!(fold.mode_wire_code() < borrow_small.mode_wire_code());
    assert!(borrow_small < borrow_large);
    assert!(base_params < pq_params);
} // closed_set_ordering_reproduces_all_and_orders_inspection_modes_deterministically
