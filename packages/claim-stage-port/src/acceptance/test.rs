//! Unit tests for canonical derived `Ord` ordering and admitted `ClaimEscrow` output-form computation in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseScope};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentAuthorityPosture,
    DeploymentHashCardFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
    SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::{
    IssuanceSecretFormDescriptor, ParameterSetFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor, VerifierForm,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, ParameterSetDigestFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopePublicKeyFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimProofClassIdentifier, ClaimVoucherFormDescriptor, IntentActionKind,
    SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;
use protocol_products::merkle_commitment::{
    MerkleCodecKind, MerkleRootForm, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};

use crate::declaration::{
    ClaimStageFinalityMode, ClaimStageInheritedProperty, ClaimStageInputFormDescriptor,
    ClaimStageInputSlot, ClaimStageMemberDeclaration, ClaimStageMemberDeclarationOverrides,
    ClaimStageOperation, ClaimStageOutputFormDescriptor, ClaimStageOutputInheritanceOverrides,
    ClaimStageOutputSlot, ClaimStagePlanParametersOverrides,
    EscrowClaimOperationDeclarationParamsOverrides, IssuanceHandoverPolicy,
    build_claim_stage_member_declaration, build_claim_stage_output_inheritance,
    build_claim_stage_plan_parameters, build_escrow_claim_operation_declaration_params,
};

use super::admit_claim_stage_composition;
use super::interface::{
    AdmitClaimStageCompositionFn, ClaimStageAcceptancePlanParams,
    ClaimStageFinalityOrderingContext, ClaimStageInputForms, ClaimStageOutputForms,
};
use super::mock::{
    ClaimStageAcceptancePlanParamsOverrides, ClaimStageFinalityOrderingContextOverrides,
    ClaimStageInputFormsOverrides, ClaimStageOutputFormsOverrides,
    build_claim_stage_acceptance_plan_params, build_claim_stage_finality_ordering_context,
    build_claim_stage_input_forms, build_claim_stage_output_forms,
    mock_admit_claim_stage_composition,
};

/// Covers: IC-05, PC-05, CD-06, LC-09, BRANCH-CLOSED-SET-ORDER
/// Contract: ClaimStageFinalityOrderingContext, ClaimStageAcceptancePlanParams, ClaimStageInputForms, and ClaimStageOutputForms derive total Ord ordered deterministically by declared field order and canonical ascending slot/capability order.
/// Arrange: pairs differing in single fields for each of the four owned structs.
/// Act: compare each pair and collect reversed elements into BTreeSet.
/// Assert: derived Ord matches expected ascending order and BTreeSet iteration reproduces canonical order.
#[test]
fn owned_structs_derive_canonical_total_ordering() {
    // Arrange
    let ctx_low =
        build_claim_stage_finality_ordering_context(ClaimStageFinalityOrderingContextOverrides {
            finalizer_wired_in_plan: Some(false),
            compensation_wired_in_plan: Some(false),
            ..Default::default()
        });
    let ctx_mid =
        build_claim_stage_finality_ordering_context(ClaimStageFinalityOrderingContextOverrides {
            finalizer_wired_in_plan: Some(true),
            compensation_wired_in_plan: Some(false),
            ..Default::default()
        });
    let ctx_high = build_claim_stage_finality_ordering_context(
        ClaimStageFinalityOrderingContextOverrides::default(),
    );
    let plan_dual =
        build_claim_stage_acceptance_plan_params(ClaimStageAcceptancePlanParamsOverrides {
            release_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
            ..Default::default()
        });
    let plan_pq = build_claim_stage_acceptance_plan_params(
        ClaimStageAcceptancePlanParamsOverrides::default(),
    );
    let input_empty = build_claim_stage_input_forms(ClaimStageInputFormsOverrides {
        slots: Some(BTreeMap::new()),
    });
    let input_default = build_claim_stage_input_forms(ClaimStageInputFormsOverrides::default());
    let out_dual = build_claim_stage_output_forms(ClaimStageOutputFormsOverrides {
        release_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
        ..Default::default()
    });
    let out_pq = build_claim_stage_output_forms(ClaimStageOutputFormsOverrides::default());

    // Act
    let ctx_ordered: Vec<ClaimStageFinalityOrderingContext> =
        BTreeSet::from([ctx_high, ctx_low, ctx_mid])
            .into_iter()
            .collect();
    let plan_ordered: Vec<ClaimStageAcceptancePlanParams> =
        BTreeSet::from([plan_pq.clone(), plan_dual.clone()])
            .into_iter()
            .collect();
    let input_ordered: Vec<ClaimStageInputForms> =
        BTreeSet::from([input_default.clone(), input_empty.clone()])
            .into_iter()
            .collect();
    let out_ordered: Vec<ClaimStageOutputForms> =
        BTreeSet::from([out_pq.clone(), out_dual.clone()])
            .into_iter()
            .collect();

    // Assert
    assert_eq!(ctx_ordered, vec![ctx_low, ctx_mid, ctx_high]);
    assert_eq!(plan_ordered, vec![plan_dual, plan_pq]);
    assert_eq!(input_ordered, vec![input_empty, input_default]);
    assert_eq!(out_ordered, vec![out_dual, out_pq]);
} // owned_structs_derive_canonical_total_ordering

/// Covers: IC-05, PC-03, PC-04, PC-05, PC-06, PC-07, CD-06, LC-09, X33, BRANCH-ADMIT-CLAIM-ESCROW
/// Contract: admit_claim_stage_composition computes AuthorityReceipt on ChainPq and Eip155 ClaimEscrow, adds HandoverAcceptance with EncryptedSingleUseClaimOnce strictly when EncryptedWithCompatibilityProof is active, filters inheritances to active slots, and matches AdmitClaimStageCompositionFn alongside mock_admit_claim_stage_composition.
/// Arrange: default ChainPq ClaimEscrow (handover None), ChainPq ClaimEscrow with handover EncryptedWithCompatibilityProof, and Eip155 DualStage ClaimEscrow.
/// Act: invoke admit_claim_stage_composition and mock_admit_claim_stage_composition through AdmitClaimStageCompositionFn.
/// Assert: outputs equal exact expected ClaimStageOutputForms including single-use sets, custody modes, and active inheritances.
#[test]
fn admits_claim_escrow_chain_pq_without_and_with_handover_and_base_eip155() {
    // Arrange
    let real_fn: AdmitClaimStageCompositionFn = admit_claim_stage_composition;
    let mock_fn: AdmitClaimStageCompositionFn = mock_admit_claim_stage_composition;

    let decl_pq =
        build_claim_stage_member_declaration(ClaimStageMemberDeclarationOverrides::default());
    let plan_pq = build_claim_stage_acceptance_plan_params(
        ClaimStageAcceptancePlanParamsOverrides::default(),
    );
    let inputs_pq = build_claim_stage_input_forms(ClaimStageInputFormsOverrides::default());
    let expected_pq = build_claim_stage_output_forms(ClaimStageOutputFormsOverrides::default());

    let plan_handover =
        build_claim_stage_acceptance_plan_params(ClaimStageAcceptancePlanParamsOverrides {
            plan_parameters: Some(build_claim_stage_plan_parameters(
                ClaimStagePlanParametersOverrides {
                    issuance_handover_policy: Some(
                        IssuanceHandoverPolicy::EncryptedWithCompatibilityProof,
                    ),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let mut handover_slots =
        build_claim_stage_input_forms(ClaimStageInputFormsOverrides::default()).slots;
    handover_slots.insert(
        ClaimStageInputSlot::HandoverSecret,
        ClaimStageInputFormDescriptor::HandoverSecret {
            issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
            secret_material_kind: SecretMaterialKind::IssuanceSecret,
            secret_custody_class: SecretCustodyClass::CustodyProtected,
            single_use_scope: SingleUseScope::AssetScope,
            handover_envelope_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
        },
    );
    handover_slots.insert(
        ClaimStageInputSlot::HandoverProof,
        ClaimStageInputFormDescriptor::HandoverProof {
            statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
            proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
            verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
        },
    );
    let inputs_handover = build_claim_stage_input_forms(ClaimStageInputFormsOverrides {
        slots: Some(handover_slots),
    });

    let decl_eip155 = ClaimStageMemberDeclaration::escrow_claim_for_operation(
        build_escrow_claim_operation_declaration_params(
            EscrowClaimOperationDeclarationParamsOverrides {
                operation: Some(ClaimStageOperation::ClaimEscrow),
                caip2_namespace: Some(Caip2ChainNamespace::Eip155),
                finality_mode: Some(ClaimStageFinalityMode::Compensable),
            },
        ),
    )
    .expect("canonical eip155 ClaimEscrow declaration builds");
    let plan_eip155 =
        build_claim_stage_acceptance_plan_params(ClaimStageAcceptancePlanParamsOverrides {
            plan_parameters: Some(build_claim_stage_plan_parameters(
                ClaimStagePlanParametersOverrides {
                    caip2_namespace: Some(Caip2ChainNamespace::Eip155),
                    ..Default::default()
                },
            )),
            release_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
            ..Default::default()
        });
    let mut eip155_slots =
        build_claim_stage_input_forms(ClaimStageInputFormsOverrides::default()).slots;
    eip155_slots.insert(
        ClaimStageInputSlot::Voucher,
        ClaimStageInputFormDescriptor::Voucher {
            voucher_form: ClaimVoucherFormDescriptor::BaseDualSigned,
            proof_class: ClaimProofClassIdentifier::MaintainerOauth,
            replay_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
            claim_set_root_form: MerkleRootForm::ClaimSet {
                codec_kind: MerkleCodecKind::EvmAbi,
            },
            single_use_material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
        },
    );
    eip155_slots.insert(
        ClaimStageInputSlot::Intent,
        ClaimStageInputFormDescriptor::Intent {
            intent_form: SignedIntentFormDescriptor::EvmEip712,
            caip2_namespace: Caip2ChainNamespace::Eip155,
            action_kind: IntentActionKind::ClaimEscrow,
            replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
            single_use_material_kind: PublicSingleUseMaterialKind::SignedIntent,
        },
    );
    eip155_slots.insert(
        ClaimStageInputSlot::EscrowHashCard,
        ClaimStageInputFormDescriptor::EscrowHashCard {
            hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
            statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            chain_forms: SuiteChainFormsIdentifier::Evm,
            authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
            geometry_form: PieceGeometryForm::EvmAbi {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                extent_width: ExtentWireWidth::TwoFiftySix,
            },
            plaintext_disclosure: PlaintextRootDisclosureMode::Public,
        },
    );
    let inputs_eip155 = build_claim_stage_input_forms(ClaimStageInputFormsOverrides {
        slots: Some(eip155_slots),
    });

    // Act
    let pq_result = real_fn(&decl_pq, &plan_pq, &inputs_pq);
    let mock_result = mock_fn(&decl_pq, &plan_pq, &inputs_pq);
    let handover_result = admit_claim_stage_composition(&decl_pq, &plan_handover, &inputs_handover);
    let eip155_result = admit_claim_stage_composition(&decl_eip155, &plan_eip155, &inputs_eip155);

    // Assert
    assert_eq!(pq_result, Ok(expected_pq.clone()));
    assert_eq!(mock_result, Ok(expected_pq));
    let expected_handover = build_claim_stage_output_forms(ClaimStageOutputFormsOverrides {
        consumed_single_use_input_slots: Some(BTreeSet::from([
            ClaimStageInputSlot::Voucher,
            ClaimStageInputSlot::Intent,
            ClaimStageInputSlot::HandoverSecret,
        ])),
        output_slots: Some(BTreeMap::from([
            (
                ClaimStageOutputSlot::AuthorityReceipt,
                ClaimStageOutputFormDescriptor::AuthorityReceipt {
                    voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
                    principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                    claimant_parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                    parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                    suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
                    execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
                    custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                    outcome_record_version: SettlementOutcomeRecordVersion::V1,
                },
            ),
            (
                ClaimStageOutputSlot::HandoverAcceptance,
                ClaimStageOutputFormDescriptor::HandoverAcceptance {
                    issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
                    handover_policy: IssuanceHandoverPolicy::EncryptedWithCompatibilityProof,
                    envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
                    custody_mode: OutputSlotCustodyMode::EncryptedSingleUseClaimOnce,
                },
            ),
        ])),
        output_custody_modes: Some(BTreeMap::from([
            (
                ClaimStageOutputSlot::AuthorityReceipt,
                OutputSlotCustodyMode::PublicMultiUse,
            ),
            (
                ClaimStageOutputSlot::HandoverAcceptance,
                OutputSlotCustodyMode::EncryptedSingleUseClaimOnce,
            ),
        ])),
        output_inheritances: Some(BTreeSet::from([
            build_claim_stage_output_inheritance(ClaimStageOutputInheritanceOverrides {
                output_slot: Some(ClaimStageOutputSlot::AuthorityReceipt),
                source_input_slot: Some(ClaimStageInputSlot::Voucher),
                preserved_property: Some(ClaimStageInheritedProperty::ChainAndPrincipalForm),
            }),
            build_claim_stage_output_inheritance(ClaimStageOutputInheritanceOverrides {
                output_slot: Some(ClaimStageOutputSlot::AuthorityReceipt),
                source_input_slot: Some(ClaimStageInputSlot::ClaimantParameterSet),
                preserved_property: Some(ClaimStageInheritedProperty::ClaimantParameterSetDigest),
            }),
            build_claim_stage_output_inheritance(ClaimStageOutputInheritanceOverrides {
                output_slot: Some(ClaimStageOutputSlot::AuthorityReceipt),
                source_input_slot: Some(ClaimStageInputSlot::EscrowHashCard),
                preserved_property: Some(ClaimStageInheritedProperty::EscrowCredentialContinuity),
            }),
            build_claim_stage_output_inheritance(ClaimStageOutputInheritanceOverrides {
                output_slot: Some(ClaimStageOutputSlot::HandoverAcceptance),
                source_input_slot: Some(ClaimStageInputSlot::HandoverSecret),
                preserved_property: Some(ClaimStageInheritedProperty::EscrowCredentialContinuity),
            }),
        ])),
        ..Default::default()
    });
    assert_eq!(handover_result, Ok(expected_handover));
    assert_eq!(
        eip155_result,
        Ok(build_claim_stage_output_forms(
            ClaimStageOutputFormsOverrides {
                caip2_namespace: Some(Caip2ChainNamespace::Eip155),
                release_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
                output_slots: Some(BTreeMap::from([(
                    ClaimStageOutputSlot::AuthorityReceipt,
                    ClaimStageOutputFormDescriptor::AuthorityReceipt {
                        voucher_form: ClaimVoucherFormDescriptor::BaseDualSigned,
                        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                        claimant_parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                        parameter_set_digest_form:
                            ParameterSetDigestFormDescriptor::CanonicalBytes64,
                        suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
                        execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
                        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                        outcome_record_version: SettlementOutcomeRecordVersion::V1,
                    },
                )])),
                ..Default::default()
            }
        ))
    );
} // admits_claim_escrow_chain_pq_without_and_with_handover_and_base_eip155
