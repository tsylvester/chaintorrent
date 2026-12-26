//! Unit tests for `call_chain` delivery-only entitlement transitions and locks, grant-request batches, and account and PoP envelope keys.

use protocol_products::deployment_identity::{
    EntitlementIdConstructorParamsOverrides, EvmBytes20PrincipalViewOverrides,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    build_entitlement_id, build_evm_bytes20_principal_view, build_principal_id,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRootConstructorParamsOverrides, build_merkle_root,
};

use crate::declaration::{ChainInputSlot, ChainOperation, ChainOutputSlot};
use crate::error::ChainReceiptSlot;
use crate::ledger_views::ChainIdentifier;

use super::interface::{ChainCallInput, ChainCallOutput};
use super::mock::{ChainEndpointOrdinalConstructorParamsOverrides, build_chain_endpoint_ordinal};
use super::test_core_ops::{
    draw_sample, expected_contract_scope_error, expected_receipt_error, invoke_input_err,
    invoke_sample_err, invoke_sample_ok,
};
use super::test_port_fixture::{TestPortMode, build_single_endpoint_deps};

/// Covers: LC-01, LC-02, LC-05, LC-10, LC-11, LC-13, XA-06@v3, BRANCH-CALL-TRANSITIONS-AND-LOCKS-SUCCESS, BRANCH-CALL-TRANSITIONS-AND-LOCKS-SCOPE-DECODE-OR-OUTPUT-REFUSAL
/// Contract: ReadEntitlementTransitionsAndLocks succeeds on in-scope single-asset entitlement queries, refuses out-of-scope contracts with AccessScopeViolation, and refuses discrepant outputs with ReceiptFormRefusal.
/// Arrange: compliant Base[0] deps, DiscrepantReference Base[0] deps, valid transition sample, and an out-of-scope contract PrincipalId.
/// Act: invoke call_chain on valid query, out-of-scope contract query, and faulted adapter output.
/// Assert: valid call returns ReadEntitlementTransitionsAndLocks with direct_transfer_and_approval_disabled() == true; out-of-scope returns AccessScopeViolation; faulted output returns ReceiptFormRefusal.
#[test]
fn transitions_and_locks_success_scope_and_output_refusals() {
    // Arrange
    let ord0 =
        build_chain_endpoint_ordinal(ChainEndpointOrdinalConstructorParamsOverrides::default());
    let base_ok = build_single_endpoint_deps(ChainIdentifier::Base, TestPortMode::Compliant);
    let base_bad = build_single_endpoint_deps(
        ChainIdentifier::Base,
        TestPortMode::ReturnDiscrepantReferenceOutput,
    );
    let sample = draw_sample(
        ChainIdentifier::Base,
        ChainOperation::ReadEntitlementTransitionsAndLocks,
        0x51,
    );
    let out_of_scope_contract = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([0xDD_u8; 20]),
            }),
        )),
    });

    // Act
    let ok_out = invoke_sample_ok(&base_ok, ord0, &sample);
    let scope_err = invoke_input_err(
        &base_ok,
        ord0,
        &sample,
        ChainCallInput::ReadEntitlementTransitionsAndLocks {
            reference: *sample.observation_context.settlement_reference(),
            entitlement_contract: out_of_scope_contract.clone(),
            entitlement_id: build_entitlement_id(EntitlementIdConstructorParamsOverrides::default()),
            target_interval: None,
        },
    );
    let post_err = invoke_sample_err(&base_bad, ord0, &sample);

    // Assert
    match ok_out {
        ChainCallOutput::ReadEntitlementTransitionsAndLocks(out) => {
            assert!(out.interval_state.direct_transfer_and_approval_disabled());
            assert!(
                out.transitions
                    .iter()
                    .all(|tx| tx.reentrancy_guard_post_final_state())
            );
        }
        other @ (ChainCallOutput::CurrentSettlementReference(_)
        | ChainCallOutput::InspectReferenceTier(_)
        | ChainCallOutput::EvaluateAuthorization(_)
        | ChainCallOutput::EvaluateAuthorizationBatch(_)
        | ChainCallOutput::ReadDeploymentAndLocators(_)
        | ChainCallOutput::ReadAssetSupplyAndParameterSets(_)
        | ChainCallOutput::ReadGrantRequestsBatch(_)
        | ChainCallOutput::ReadAccountAndEnvelopeKeys(_)
        | ChainCallOutput::VerifyStateAndEventProofs(_)
        | ChainCallOutput::RecoverArchiveEnvelope(_)
        | ChainCallOutput::EstimateFeeAndResources(_)) => {
            panic!("expected ReadEntitlementTransitionsAndLocks, got {other:?}");
        }
    }
    assert_eq!(
        scope_err,
        expected_contract_scope_error(
            &base_ok,
            ord0,
            ChainIdentifier::Base,
            ChainOperation::ReadEntitlementTransitionsAndLocks,
            out_of_scope_contract,
            sample.observation_context,
        )
    );
    assert_eq!(
        post_err,
        expected_receipt_error(
            ChainIdentifier::Base,
            ChainOperation::ReadEntitlementTransitionsAndLocks,
            ChainReceiptSlot::Output(ChainOutputSlot::EntitlementTransitionsAndLocksRecord),
            sample.observation_context,
        )
    );
} // transitions_and_locks_success_scope_and_output_refusals

/// Covers: LC-06, LC-12, XA-06@v3, BRANCH-CALL-GRANT-REQUESTS-BATCH-SUCCESS, BRANCH-CALL-GRANT-REQUESTS-BOUNDS-DECODE-OR-AUTHORITY-REFUSAL
/// Contract: ReadGrantRequestsBatch succeeds for 1..=256 max_page_items returning zero-authority GrantRequestRecordView pages, and refuses max_page_items 0 or 257 with ReceiptFormRefusal.
/// Arrange: compliant Base[0] deps, valid grant-request sample, and out-of-bounds max_page_items 0 and 257.
/// Act: invoke call_chain on valid sample and both out-of-bounds page ceilings.
/// Assert: valid call succeeds with confers_decryption_authority() == false; 0 and 257 return ValueRefusal ReceiptForm.
#[test]
fn grant_requests_batch_success_and_bounds_refusals() {
    // Arrange
    let ord0 =
        build_chain_endpoint_ordinal(ChainEndpointOrdinalConstructorParamsOverrides::default());
    let base_ok = build_single_endpoint_deps(ChainIdentifier::Base, TestPortMode::Compliant);
    let sample = draw_sample(
        ChainIdentifier::Base,
        ChainOperation::ReadGrantRequestsBatch,
        0x52,
    );
    let reference = *sample.observation_context.settlement_reference();
    let asset_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: None,
    });

    // Act
    let ok_out = invoke_sample_ok(&base_ok, ord0, &sample);
    let zero_err = invoke_input_err(
        &base_ok,
        ord0,
        &sample,
        ChainCallInput::ReadGrantRequestsBatch {
            include_closed_requests: false,
            reference,
            asset_root,
            requester_filter: None,
            page_offset: 0,
            max_page_items: 0,
        },
    );
    let over_err = invoke_input_err(
        &base_ok,
        ord0,
        &sample,
        ChainCallInput::ReadGrantRequestsBatch {
            include_closed_requests: false,
            reference,
            asset_root,
            requester_filter: None,
            page_offset: 0,
            max_page_items: 257,
        },
    );

    // Assert
    match ok_out {
        ChainCallOutput::ReadGrantRequestsBatch(out) => {
            assert!(
                out.page
                    .requests()
                    .iter()
                    .all(|r| !r.confers_decryption_authority())
            );
        }
        other @ (ChainCallOutput::CurrentSettlementReference(_)
        | ChainCallOutput::InspectReferenceTier(_)
        | ChainCallOutput::EvaluateAuthorization(_)
        | ChainCallOutput::EvaluateAuthorizationBatch(_)
        | ChainCallOutput::ReadDeploymentAndLocators(_)
        | ChainCallOutput::ReadAssetSupplyAndParameterSets(_)
        | ChainCallOutput::ReadEntitlementTransitionsAndLocks(_)
        | ChainCallOutput::ReadAccountAndEnvelopeKeys(_)
        | ChainCallOutput::VerifyStateAndEventProofs(_)
        | ChainCallOutput::RecoverArchiveEnvelope(_)
        | ChainCallOutput::EstimateFeeAndResources(_)) => {
            panic!("expected ReadGrantRequestsBatch, got {other:?}");
        }
    }
    let expected_bounds_err = expected_receipt_error(
        ChainIdentifier::Base,
        ChainOperation::ReadGrantRequestsBatch,
        ChainReceiptSlot::Input(ChainInputSlot::GrantRequestFilter),
        sample.observation_context,
    );
    assert_eq!(&zero_err, &expected_bounds_err);
    assert_eq!(over_err, expected_bounds_err);
} // grant_requests_batch_success_and_bounds_refusals

/// Covers: LC-01, LC-08, LC-13, XA-06@v3, BRANCH-CALL-ACCOUNT-AND-ENVELOPE-KEYS-SUCCESS, BRANCH-CALL-ACCOUNT-AND-ENVELOPE-KEYS-DECODE-OR-POP-REFUSAL
/// Contract: ReadAccountAndEnvelopeKeys succeeds on valid account and PoP-verified envelope-key views, and refuses wrong-reference or wrong-chain outputs with ReceiptFormRefusal.
/// Arrange: compliant ChainPq[0] deps and DiscrepantReference ChainPq[0] deps with a valid account sample.
/// Act: invoke call_chain on both deps.
/// Assert: compliant call succeeds with ReadAccountAndEnvelopeKeys; discrepant output returns ValueRefusal ReceiptForm.
#[test]
fn account_and_envelope_keys_success_and_output_refusal() {
    // Arrange
    let ord0 =
        build_chain_endpoint_ordinal(ChainEndpointOrdinalConstructorParamsOverrides::default());
    let pq_ok = build_single_endpoint_deps(ChainIdentifier::ChainPq, TestPortMode::Compliant);
    let pq_bad = build_single_endpoint_deps(
        ChainIdentifier::ChainPq,
        TestPortMode::ReturnDiscrepantReferenceOutput,
    );
    let sample = draw_sample(
        ChainIdentifier::ChainPq,
        ChainOperation::ReadAccountAndEnvelopeKeys,
        0x53,
    );

    // Act
    let ok_out = invoke_sample_ok(&pq_ok, ord0, &sample);
    let post_err = invoke_sample_err(&pq_bad, ord0, &sample);

    // Assert
    assert!(matches!(
        ok_out,
        ChainCallOutput::ReadAccountAndEnvelopeKeys(_)
    ));
    assert_eq!(
        post_err,
        expected_receipt_error(
            ChainIdentifier::ChainPq,
            ChainOperation::ReadAccountAndEnvelopeKeys,
            ChainReceiptSlot::Output(ChainOutputSlot::AccountAndEnvelopeKeysRecord),
            sample.observation_context,
        )
    );
} // account_and_envelope_keys_success_and_output_refusal
