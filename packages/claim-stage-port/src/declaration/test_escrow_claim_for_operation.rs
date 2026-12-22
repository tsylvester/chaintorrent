//! Unit tests for [`super::ClaimStageMemberDeclaration::escrow_claim_for_operation`] across every operation, `CAIP-2` chain namespace, and finality mode triple.

use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimVoucherFormDescriptor, IntentActionKind, SignedIntentFormDescriptor,
};

use super::interface::{
    ClaimStageCrashRepetitionPolicy, ClaimStageCrossSlotRelation, ClaimStageFinalityMode,
    ClaimStageIdentifier, ClaimStageInnerCapability, ClaimStageInputFormDescriptor,
    ClaimStageInputSlot, ClaimStageMemberDeclaration, ClaimStageOperation,
    ClaimStageOutputFormDescriptor, ClaimStageOutputSlot,
};
use super::mock::{
    EscrowClaimOperationDeclarationParamsOverrides, build_escrow_claim_operation_declaration_params,
};

/// Covers: PC-03, PC-04, PC-05, PC-06, PC-07, CD-06, LC-09, X33, BRANCH-ESCROW-CLAIM-DECLARATION-FOR-OPERATION, BRANCH-DECLARATION-VALID
/// Contract: ClaimStageMemberDeclaration::escrow_claim_for_operation returns a validated EscrowClaim declaration for every (operation, caip2_namespace, finality_mode) triple with exact Base vs Chain_PQ forms and finality posture.
/// Arrange: all 5 ClaimStageOperation variants crossed with Eip155 and ChainPq namespaces and all 3 ClaimStageFinalityMode variants (30 triples).
/// Act: invoke ClaimStageMemberDeclaration::escrow_claim_for_operation for every triple.
/// Assert: all 30 calls return Ok with exact Base (BaseDualSigned/EvmEip712/EvmBytes20) vs Chain_PQ (PqPureMlDsa87/PqNativeMlDsa87/ProtocolBytes64) forms, exact finality/crash posture, and mandatory relations and capabilities.
#[test]
fn escrow_claim_for_operation_succeeds_across_all_thirty_triples_with_exact_chain_forms() {
    // Arrange
    let namespaces = [Caip2ChainNamespace::Eip155, Caip2ChainNamespace::ChainPq];
    let mut fixtures = Vec::new();
    for operation in ClaimStageOperation::ALL {
        for caip2_namespace in namespaces {
            for finality_mode in ClaimStageFinalityMode::ALL {
                let params = build_escrow_claim_operation_declaration_params(
                    EscrowClaimOperationDeclarationParamsOverrides {
                        operation: Some(operation),
                        caip2_namespace: Some(caip2_namespace),
                        finality_mode: Some(finality_mode),
                    },
                );
                fixtures.push((operation, caip2_namespace, finality_mode, params));
            }
        }
    }

    // Act
    let outcomes: Vec<_> = fixtures
        .into_iter()
        .map(|(operation, caip2_namespace, finality_mode, params)| {
            (
                operation,
                caip2_namespace,
                finality_mode,
                ClaimStageMemberDeclaration::escrow_claim_for_operation(params),
            )
        })
        .collect();

    // Assert
    for (operation, caip2_namespace, finality_mode, result) in outcomes {
        let (expected_voucher_form, expected_intent_form, expected_principal_form) =
            match caip2_namespace {
                Caip2ChainNamespace::Eip155 => (
                    ClaimVoucherFormDescriptor::BaseDualSigned,
                    SignedIntentFormDescriptor::EvmEip712,
                    PrincipalIdFormDescriptor::EvmBytes20,
                ),
                Caip2ChainNamespace::ChainPq => (
                    ClaimVoucherFormDescriptor::PqPureMlDsa87,
                    SignedIntentFormDescriptor::PqNativeMlDsa87,
                    PrincipalIdFormDescriptor::ProtocolBytes64,
                ),
            };
        let (expected_post_effect_refusal, expected_finalizer_retry) = match finality_mode {
            ClaimStageFinalityMode::Compensable => (true, true),
            ClaimStageFinalityMode::Resumable | ClaimStageFinalityMode::Terminal => (false, false),
        };
        let expected_action_kind = match operation {
            ClaimStageOperation::ClaimEscrow => IntentActionKind::ClaimEscrow,
            ClaimStageOperation::AddSidecar => IntentActionKind::AddSidecar,
            ClaimStageOperation::PublishSuccessor => IntentActionKind::RegisterDeployment,
            ClaimStageOperation::ReplaceCredential => IntentActionKind::Replace,
            ClaimStageOperation::RetireParameterSet => IntentActionKind::RetireParameterSet,
        };
        let decl = result.expect("canonical triple must construct a valid declaration");

        assert_eq!(decl.member_id(), ClaimStageIdentifier::EscrowClaim);
        assert_eq!(decl.operation(), operation);
        assert!(decl.performs_irreversible_effect());
        assert!(decl.can_raise_post_admission_refusal());
        assert_eq!(
            decl.refusal_can_follow_own_effect(),
            expected_post_effect_refusal
        );
        assert!(decl.admitted_finality_modes().contains(&finality_mode));
        assert!(
            decl.admitted_crash_repetition_policies()
                .contains(&ClaimStageCrashRepetitionPolicy::KeyFencedCustodyReplay)
        );
        assert_eq!(
            decl.admitted_crash_repetition_policies()
                .contains(&ClaimStageCrashRepetitionPolicy::IdempotentFinalizerRetry),
            expected_finalizer_retry
        );
        assert!(
            decl.inner_capabilities()
                .contains(&ClaimStageInnerCapability::IdempotencyStore)
        );
        assert!(
            decl.required_relations()
                .contains(&ClaimStageCrossSlotRelation::ExplicitNonceAntiReplay)
        );

        let intent_forms = &decl.accepted_input_forms()[&ClaimStageInputSlot::Intent];
        assert!(intent_forms.iter().all(|form| match form {
            ClaimStageInputFormDescriptor::Intent {
                intent_form,
                caip2_namespace: ns,
                action_kind,
                ..
            } => {
                *intent_form == expected_intent_form
                    && *ns == caip2_namespace
                    && *action_kind == expected_action_kind
            }
            ClaimStageInputFormDescriptor::Voucher { .. }
            | ClaimStageInputFormDescriptor::ClaimantParameterSet { .. }
            | ClaimStageInputFormDescriptor::ClaimantPqAnchor { .. }
            | ClaimStageInputFormDescriptor::VerifierKey { .. }
            | ClaimStageInputFormDescriptor::EscrowHashCard { .. }
            | ClaimStageInputFormDescriptor::HandoverSecret { .. }
            | ClaimStageInputFormDescriptor::HandoverProof { .. }
            | ClaimStageInputFormDescriptor::SidecarBundle { .. }
            | ClaimStageInputFormDescriptor::SuccessorDeployment { .. }
            | ClaimStageInputFormDescriptor::ReplacementDelivery { .. } => false,
        }));

        if operation == ClaimStageOperation::ClaimEscrow {
            let voucher_forms = &decl.accepted_input_forms()[&ClaimStageInputSlot::Voucher];
            assert!(voucher_forms.iter().all(|form| match form {
                ClaimStageInputFormDescriptor::Voucher { voucher_form, .. } => {
                    *voucher_form == expected_voucher_form
                }
                ClaimStageInputFormDescriptor::Intent { .. }
                | ClaimStageInputFormDescriptor::ClaimantParameterSet { .. }
                | ClaimStageInputFormDescriptor::ClaimantPqAnchor { .. }
                | ClaimStageInputFormDescriptor::VerifierKey { .. }
                | ClaimStageInputFormDescriptor::EscrowHashCard { .. }
                | ClaimStageInputFormDescriptor::HandoverSecret { .. }
                | ClaimStageInputFormDescriptor::HandoverProof { .. }
                | ClaimStageInputFormDescriptor::SidecarBundle { .. }
                | ClaimStageInputFormDescriptor::SuccessorDeployment { .. }
                | ClaimStageInputFormDescriptor::ReplacementDelivery { .. } => false,
            }));
            let receipt_forms =
                &decl.emitted_output_forms()[&ClaimStageOutputSlot::AuthorityReceipt];
            assert!(receipt_forms.iter().all(|form| match form {
                ClaimStageOutputFormDescriptor::AuthorityReceipt {
                    voucher_form,
                    principal_form,
                    ..
                } => {
                    *voucher_form == expected_voucher_form
                        && *principal_form == expected_principal_form
                }
                ClaimStageOutputFormDescriptor::HandoverAcceptance { .. }
                | ClaimStageOutputFormDescriptor::AddedSidecar { .. }
                | ClaimStageOutputFormDescriptor::SuccessorHashCard { .. }
                | ClaimStageOutputFormDescriptor::MigratedCredential { .. }
                | ClaimStageOutputFormDescriptor::RetiredParameterSet { .. } => false,
            }));
        }
    }
} // escrow_claim_for_operation_succeeds_across_all_thirty_triples_with_exact_chain_forms
