//! Unit tests for closed-set canonical `Ord`/`wire_code` ordering and identifier spellings and boundary admissions/refusals.

use std::collections::BTreeSet;

use chain_forms_port::declaration::{
    ChainDeliveryTranscriptFormDescriptor, ChainIntentTranscriptFormDescriptor,
    ChainStatementTranscriptFormDescriptor,
};
use protocol_products::deployment_identity::{
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, PrincipalIdView, SettlementTierIdentifier, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};

use crate::ledger_views::ChainIdentifier;

use super::{
    BaseRecipientArchiveEnvelopeForm, BaseServiceCapabilitiesOverrides, BaseUnpricedHashCardForm,
    ChainAccessScopeOverrides, ChainContractTargetScope, ChainCrashRepetitionPolicy,
    ChainCrossSlotRelation, ChainDeclarationDomain, ChainDeclarationError, ChainDeclaredEffect,
    ChainEffectPosture, ChainFinalityMode, ChainInputForms, ChainInputSlot,
    ChainMemberDeclarationOverrides, ChainNamespaceTargetScope, ChainOperation,
    ChainOperationSlotDeclarationOverrides, ChainOutputForms, ChainOutputSlot,
    ChainOutputSlotInheritanceOverrides, ChainPqAdmittedVerifierForm,
    ChainPqBFreezeContinuitySummary, ChainPqPricedHashCardForm,
    ChainPqRecipientArchiveEnvelopeForm, ChainPqServiceCapabilitiesOverrides,
    ChainServiceCapabilities, ChainStagePlanParamsOverrides,
    CurrentSettlementReferenceInputFormsOverrides, CurrentSettlementReferenceOutputFormsOverrides,
    ImportedHardBFreezeSnapshotOverrides, NonArchiveChainOperation, PricedSettlementTier,
    PureLatticePqVerifierForm, ResourceEstimationInputForm, ValidatedBasePricingPolicySet,
    ValidatedStageSettlementTierPolicy, build_base_service_capabilities, build_chain_access_scope,
    build_chain_member_declaration, build_chain_operation_slot_declaration,
    build_chain_output_slot_inheritance, build_chain_pq_service_capabilities,
    build_chain_stage_plan_params, build_current_settlement_reference_input_forms,
    build_current_settlement_reference_output_forms, build_imported_hard_b_freeze_snapshot,
};

fn assert_wire_coded_set_strictly_ascending<T: Copy + Ord + std::fmt::Debug>(
    all: &[T],
    wire_code_fn: fn(T) -> u8,
) {
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(wire_code_fn(pair[0]) < wire_code_fn(pair[1]));
        assert_ne!(wire_code_fn(pair[0]), 0_u8);
    }
    if let Some(last) = all.last() {
        assert_ne!(wire_code_fn(*last), 0_u8);
    }
    let ordered: Vec<T> = all
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    assert_eq!(ordered.as_slice(), all);
}

fn assert_subset_strictly_ascending<T: Copy + Ord + std::fmt::Debug>(all: &[T]) {
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    let ordered: Vec<T> = all
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    assert_eq!(ordered.as_slice(), all);
}

/// Covers: LC-01, LC-04, LC04, BRANCH-CLOSED-SET-ORDER
/// Contract: every closed wire-coded identifier ALL slice, every narrowed subset ALL slice, ValidatedBasePricingPolicySet::ALL, and every composite declaration/scope/capability/plan/form type orders strictly ascending under derived Ord and BTreeSet insertion.
/// Arrange: ALL slices of all 9 wire-coded identifiers, all 7 narrowed subsets, and ValidatedBasePricingPolicySet, plus ordered composite pairs across scopes, capabilities, B_freeze snapshots, effects, member declarations, stage policies, stage plans, estimation forms, slot forms, inheritances, and operation slot declarations.
/// Act: check adjacent Ord and wire_code pairs on every ALL slice and collect reversed composite samples into BTreeSet collections.
/// Assert: every ALL slice matches BTreeSet iteration order with strictly ascending nonzero wire codes, and every composite BTreeSet iterates in canonical ascending field order.
#[test]
fn closed_sets_and_composite_records_obey_canonical_ord_and_wire_code_order() {
    // Arrange
    let p_low = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0x11_u8; EVM_PRINCIPAL_ID_BYTES],
        })),
    });
    let p_high = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0x22_u8; EVM_PRINCIPAL_ID_BYTES],
        })),
    });
    let contract_low = ChainContractTargetScope::RegistryBoundDefaultsOnly;
    let contract_mid = ChainContractTargetScope::AllowlistedPrincipals(BTreeSet::from([p_low]));
    let contract_high = ChainContractTargetScope::AllowlistedPrincipals(BTreeSet::from([p_high]));
    let ns_low = ChainNamespaceTargetScope::NoAliasNamespaceReads;
    let ns_mid =
        ChainNamespaceTargetScope::AllowlistedNamespaces(BTreeSet::from(["crates.io".to_owned()]));
    let ns_high =
        ChainNamespaceTargetScope::AllowlistedNamespaces(BTreeSet::from(["npmjs.org".to_owned()]));
    let scope_base = build_chain_access_scope(ChainAccessScopeOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        ..ChainAccessScopeOverrides::default()
    });
    let scope_pq = build_chain_access_scope(ChainAccessScopeOverrides {
        chain_identifier: Some(ChainIdentifier::ChainPq),
        ..ChainAccessScopeOverrides::default()
    });
    let base_caps_low = build_base_service_capabilities(BaseServiceCapabilitiesOverrides {
        quorum_endpoint_count: Some(3),
        ..BaseServiceCapabilitiesOverrides::default()
    });
    let base_caps_high = build_base_service_capabilities(BaseServiceCapabilitiesOverrides {
        quorum_endpoint_count: Some(5),
        ..BaseServiceCapabilitiesOverrides::default()
    });
    let snap_low = build_imported_hard_b_freeze_snapshot(ImportedHardBFreezeSnapshotOverrides {
        base_freeze_block_height: Some(100),
        ..ImportedHardBFreezeSnapshotOverrides::default()
    });
    let snap_high = build_imported_hard_b_freeze_snapshot(ImportedHardBFreezeSnapshotOverrides {
        base_freeze_block_height: Some(200),
        ..ImportedHardBFreezeSnapshotOverrides::default()
    });
    let pq_caps_low = build_chain_pq_service_capabilities(ChainPqServiceCapabilitiesOverrides {
        quorum_endpoint_count: Some(3),
        ..ChainPqServiceCapabilitiesOverrides::default()
    });
    let pq_caps_high = build_chain_pq_service_capabilities(ChainPqServiceCapabilitiesOverrides {
        quorum_endpoint_count: Some(5),
        ..ChainPqServiceCapabilitiesOverrides::default()
    });
    let decl_base = build_chain_member_declaration(ChainMemberDeclarationOverrides {
        identifier: Some(ChainIdentifier::Base),
        ..ChainMemberDeclarationOverrides::default()
    });
    let decl_pq = build_chain_member_declaration(ChainMemberDeclarationOverrides {
        identifier: Some(ChainIdentifier::ChainPq),
        ..ChainMemberDeclarationOverrides::default()
    });
    let plan_low = build_chain_stage_plan_params(ChainStagePlanParamsOverrides {
        operation: Some(ChainOperation::CurrentSettlementReference),
        ..ChainStagePlanParamsOverrides::default()
    });
    let plan_high = build_chain_stage_plan_params(ChainStagePlanParamsOverrides {
        operation: Some(ChainOperation::EvaluateAuthorization),
        ..ChainStagePlanParamsOverrides::default()
    });
    let in_low = ChainInputForms::CurrentSettlementReference(
        build_current_settlement_reference_input_forms(
            CurrentSettlementReferenceInputFormsOverrides {
                chain_identifier: Some(ChainIdentifier::Base),
                ..CurrentSettlementReferenceInputFormsOverrides::default()
            },
        ),
    );
    let in_high = ChainInputForms::CurrentSettlementReference(
        build_current_settlement_reference_input_forms(
            CurrentSettlementReferenceInputFormsOverrides {
                chain_identifier: Some(ChainIdentifier::ChainPq),
                ..CurrentSettlementReferenceInputFormsOverrides::default()
            },
        ),
    );
    let out_low = ChainOutputForms::CurrentSettlementReference(
        build_current_settlement_reference_output_forms(
            CurrentSettlementReferenceOutputFormsOverrides {
                chain_identifier: Some(ChainIdentifier::Base),
                ..CurrentSettlementReferenceOutputFormsOverrides::default()
            },
        ),
    );
    let out_high = ChainOutputForms::CurrentSettlementReference(
        build_current_settlement_reference_output_forms(
            CurrentSettlementReferenceOutputFormsOverrides {
                chain_identifier: Some(ChainIdentifier::ChainPq),
                ..CurrentSettlementReferenceOutputFormsOverrides::default()
            },
        ),
    );
    let inh_low = build_chain_output_slot_inheritance(ChainOutputSlotInheritanceOverrides {
        output_slot: Some(ChainOutputSlot::ServiceDeclarationCapabilities),
        ..ChainOutputSlotInheritanceOverrides::default()
    });
    let inh_high = build_chain_output_slot_inheritance(ChainOutputSlotInheritanceOverrides {
        output_slot: Some(ChainOutputSlot::CurrentReference),
        ..ChainOutputSlotInheritanceOverrides::default()
    });
    let op_decl_low =
        build_chain_operation_slot_declaration(ChainOperationSlotDeclarationOverrides {
            operation: Some(ChainOperation::ReadServiceDeclaration),
            ..ChainOperationSlotDeclarationOverrides::default()
        });
    let op_decl_high =
        build_chain_operation_slot_declaration(ChainOperationSlotDeclarationOverrides {
            operation: Some(ChainOperation::CurrentSettlementReference),
            ..ChainOperationSlotDeclarationOverrides::default()
        });

    // Act
    let ordered_scopes: Vec<_> = BTreeSet::from([scope_pq.clone(), scope_base.clone()])
        .into_iter()
        .collect();
    let ordered_decls: Vec<_> = BTreeSet::from([decl_pq.clone(), decl_base.clone()])
        .into_iter()
        .collect();
    let ordered_plans: Vec<_> = BTreeSet::from([plan_high.clone(), plan_low.clone()])
        .into_iter()
        .collect();

    // Assert
    assert_wire_coded_set_strictly_ascending(
        &ChainDeclarationDomain::ALL,
        ChainDeclarationDomain::wire_code,
    );
    assert_wire_coded_set_strictly_ascending(&ChainOperation::ALL, ChainOperation::wire_code);
    assert_wire_coded_set_strictly_ascending(&ChainInputSlot::ALL, ChainInputSlot::wire_code);
    assert_wire_coded_set_strictly_ascending(&ChainOutputSlot::ALL, ChainOutputSlot::wire_code);
    assert_wire_coded_set_strictly_ascending(
        &ChainCrossSlotRelation::ALL,
        ChainCrossSlotRelation::wire_code,
    );
    assert_wire_coded_set_strictly_ascending(
        &ChainEffectPosture::ALL,
        ChainEffectPosture::wire_code,
    );
    assert_wire_coded_set_strictly_ascending(&ChainFinalityMode::ALL, ChainFinalityMode::wire_code);
    assert_wire_coded_set_strictly_ascending(
        &ChainCrashRepetitionPolicy::ALL,
        ChainCrashRepetitionPolicy::wire_code,
    );
    assert_wire_coded_set_strictly_ascending(
        &PricedSettlementTier::ALL,
        PricedSettlementTier::wire_code,
    );
    assert_subset_strictly_ascending(&NonArchiveChainOperation::ALL);
    assert_subset_strictly_ascending(&BaseUnpricedHashCardForm::ALL);
    assert_subset_strictly_ascending(&ChainPqPricedHashCardForm::ALL);
    assert_subset_strictly_ascending(&PureLatticePqVerifierForm::ALL);
    assert_subset_strictly_ascending(&ChainPqAdmittedVerifierForm::ALL);
    assert_subset_strictly_ascending(&BaseRecipientArchiveEnvelopeForm::ALL);
    assert_subset_strictly_ascending(&ChainPqRecipientArchiveEnvelopeForm::ALL);
    assert_subset_strictly_ascending(&ValidatedBasePricingPolicySet::ALL);
    assert!(contract_low < contract_mid);
    assert!(contract_mid < contract_high);
    assert!(ns_low < ns_mid);
    assert!(ns_mid < ns_high);
    assert_eq!(ordered_scopes, vec![scope_base, scope_pq]);
    assert!(base_caps_low < base_caps_high);
    assert!(snap_low < snap_high);
    assert!(
        ChainPqBFreezeContinuitySummary::PreCutoverBaseLive
            < ChainPqBFreezeContinuitySummary::ImportedHardSnapshot(snap_low)
    );
    assert!(
        ChainPqBFreezeContinuitySummary::ImportedHardSnapshot(snap_low)
            < ChainPqBFreezeContinuitySummary::ImportedHardSnapshot(snap_high)
    );
    assert!(pq_caps_low < pq_caps_high);
    assert!(
        ChainServiceCapabilities::Base(base_caps_low)
            < ChainServiceCapabilities::Base(base_caps_high)
    );
    assert!(
        ChainServiceCapabilities::Base(build_base_service_capabilities(
            BaseServiceCapabilitiesOverrides::default()
        )) < ChainServiceCapabilities::ChainPq(pq_caps_low)
    );
    assert!(
        ChainDeclaredEffect::ReadOnlyExternalView
            < ChainDeclaredEffect::IrreversibleMutation {
                finality_mode: ChainFinalityMode::Compensable,
                refusal_can_follow_own_effect: false,
            }
    );
    assert!(
        ChainDeclaredEffect::IrreversibleMutation {
            finality_mode: ChainFinalityMode::Compensable,
            refusal_can_follow_own_effect: false,
        } < ChainDeclaredEffect::IrreversibleMutation {
            finality_mode: ChainFinalityMode::Compensable,
            refusal_can_follow_own_effect: true,
        }
    );
    assert_eq!(ordered_decls, vec![decl_base, decl_pq]);
    assert!(
        ValidatedStageSettlementTierPolicy::Unpriced {
            minimum_tier: SettlementTierIdentifier::Included,
        } < ValidatedStageSettlementTierPolicy::Unpriced {
            minimum_tier: SettlementTierIdentifier::Soft,
        }
    );
    assert!(
        ValidatedStageSettlementTierPolicy::Unpriced {
            minimum_tier: SettlementTierIdentifier::Settled,
        } < ValidatedStageSettlementTierPolicy::PricedSoftOrHigher(PricedSettlementTier::Soft)
    );
    assert!(
        ValidatedStageSettlementTierPolicy::PricedSoftOrHigher(PricedSettlementTier::Soft)
            < ValidatedStageSettlementTierPolicy::PricedSoftOrHigher(PricedSettlementTier::Hard)
    );
    let estimation_ordered = [
        ResourceEstimationInputForm::UnsignedIntentTranscript(
            ChainIntentTranscriptFormDescriptor::EvmEip712,
        ),
        ResourceEstimationInputForm::UnsignedIntentTranscript(
            ChainIntentTranscriptFormDescriptor::PqMlDsa87,
        ),
        ResourceEstimationInputForm::StatementTranscript(
            ChainStatementTranscriptFormDescriptor::Delivery(
                ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr,
            ),
        ),
        ResourceEstimationInputForm::BorrowedSignedIntent(SignedIntentFormDescriptor::EvmEip712),
        ResourceEstimationInputForm::BorrowedClaimVoucher(
            ClaimVoucherFormDescriptor::PqPureMlDsa87,
        ),
    ];
    for pair in estimation_ordered.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert_eq!(ordered_plans, vec![plan_low, plan_high]);
    assert!(in_low < in_high);
    assert!(out_low < out_high);
    assert!(inh_low < inh_high);
    assert!(op_decl_low < op_decl_high);
} // closed_sets_and_composite_records_obey_canonical_ord_and_wire_code_order

/// Covers: LC-01, LC-04, LC-05, LC-06, LC04, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE
/// Contract: every closed wire-coded identifier variant across all 9 owned enums projects its unique canonical snake-case spelling and distinct nonzero 1..=N u8 wire code.
/// Arrange: ALL slices of all 9 wire-coded closed identifier enums.
/// Act: map each ALL slice to (name(), wire_code()) tuples.
/// Assert: every enum's (name(), wire_code()) table matches its independent canonical spelling and 1..=N u8 wire-code literal table.
#[test]
fn closed_identifiers_project_exact_canonical_spellings_and_nonzero_wire_codes() {
    // Arrange
    let domains = ChainDeclarationDomain::ALL;
    let ops = ChainOperation::ALL;

    // Act
    let domain_table = domains.map(|v| (v.name(), v.wire_code()));
    let op_table = ops.map(|v| (v.name(), v.wire_code()));

    // Assert
    assert_eq!(
        domain_table,
        [
            ("domain", 1_u8),
            ("operation", 2_u8),
            ("input_slot", 3_u8),
            ("output_slot", 4_u8),
            ("cross_slot_relation", 5_u8),
            ("effect_posture", 6_u8),
            ("finality_mode", 7_u8),
            ("crash_repetition", 8_u8),
            ("priced_settlement_tier", 9_u8),
        ]
    );
    assert_eq!(
        op_table,
        [
            ("read_service_declaration", 1_u8),
            ("current_settlement_reference", 2_u8),
            ("inspect_reference_tier", 3_u8),
            ("evaluate_authorization", 4_u8),
            ("evaluate_authorization_batch", 5_u8),
            ("read_deployment_and_locators", 6_u8),
            ("read_asset_supply_and_parameter_sets", 7_u8),
            ("read_entitlement_transitions_and_locks", 8_u8),
            ("read_grant_requests_batch", 9_u8),
            ("read_account_and_envelope_keys", 10_u8),
            ("verify_state_and_event_proofs", 11_u8),
            ("recover_archive_envelope", 12_u8),
            ("estimate_fee_and_resources", 13_u8),
        ]
    );
    assert_eq!(
        ChainInputSlot::ALL.map(|v| (v.name(), v.wire_code())),
        [
            ("target_settlement_tier", 1_u8),
            ("reference_checkpoint", 2_u8),
            ("single_attempt_context", 3_u8),
            ("attempt_context_batch", 4_u8),
            ("asset_root_query", 5_u8),
            ("alias_lookup_query", 6_u8),
            ("deployment_lookup", 7_u8),
            ("entitlement_lookup", 8_u8),
            ("grant_request_filter", 9_u8),
            ("account_principal_query", 10_u8),
            ("state_and_event_proof_query", 11_u8),
            ("archive_envelope_query", 12_u8),
            ("resource_estimation_target", 13_u8),
        ]
    );
    assert_eq!(
        ChainOutputSlot::ALL.map(|v| (v.name(), v.wire_code())),
        [
            ("service_declaration_capabilities", 1_u8),
            ("current_reference", 2_u8),
            ("inspected_reference_status", 3_u8),
            ("single_authorization_evaluation", 4_u8),
            ("paginated_authorization_batch", 5_u8),
            ("deployment_and_locators_record", 6_u8),
            ("asset_supply_and_parameter_sets_record", 7_u8),
            ("entitlement_transitions_and_locks_record", 8_u8),
            ("paginated_grant_requests", 9_u8),
            ("account_and_envelope_keys_record", 10_u8),
            ("verified_state_and_event_proofs", 11_u8),
            ("recovered_envelope_record", 12_u8),
            ("resource_and_sponsorship_estimate", 13_u8),
        ]
    );
    assert_eq!(
        ChainCrossSlotRelation::ALL.map(|v| (v.name(), v.wire_code())),
        [
            ("holder_scope_contains_operation_and_targets", 1_u8),
            ("chain_forms_matches_principal_and_entitlement_width", 2_u8),
            ("priced_deployment_requires_soft_or_higher_tier", 3_u8),
            ("base_restricts_to_public_or_project_dogfood_policy", 4_u8),
            (
                "chain_pq_disables_standalone_classical_and_requires_proofs",
                5_u8
            ),
            ("authorization_preserves_complete_attempt_context", 6_u8),
            ("entitlement_remains_single_asset_bound", 7_u8),
            ("deployment_covers_every_live_parameter_set_sidecar", 8_u8),
            (
                "recovered_envelope_restricts_to_recipient_delivery_role",
                9_u8
            ),
        ]
    );
    assert_eq!(
        ChainEffectPosture::ALL.map(|v| (v.name(), v.wire_code())),
        [
            ("read_only_external_view", 1_u8),
            ("irreversible_mutation", 2_u8),
        ]
    );
    assert_eq!(
        ChainFinalityMode::ALL.map(|v| (v.name(), v.wire_code())),
        [
            ("compensable", 1_u8),
            ("resumable", 2_u8),
            ("terminal", 3_u8),
        ]
    );
    assert_eq!(
        ChainCrashRepetitionPolicy::ALL.map(|v| (v.name(), v.wire_code())),
        [
            ("idempotent_read_only_query", 1_u8),
            ("non_idempotent_write", 2_u8),
        ]
    );
    assert_eq!(
        PricedSettlementTier::ALL.map(|v| (v.name(), v.wire_code())),
        [("soft", 1_u8), ("hard", 2_u8), ("settled", 3_u8)]
    );
} // closed_identifiers_project_exact_canonical_spellings_and_nonzero_wire_codes

/// Covers: LC-01, LC-04, LC04, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// Contract: try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> admit every canonical spelling and nonzero wire code across all 9 wire-coded closed identifiers.
/// Arrange: ALL slices of all 9 wire-coded closed identifier enums.
/// Act: round-trip every variant's name() and wire_code() through try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8>.
/// Assert: every admission call returns Ok(variant).
#[test]
fn closed_identifiers_admit_every_known_name_and_wire_code() {
    // Arrange
    macro_rules! check_admissions {
        ($ty:ty) => {
            for item in <$ty>::ALL {
                assert_eq!(<$ty>::try_from_name(item.name()), Ok(item));
                assert_eq!(<$ty>::try_from(item.name()), Ok(item));
                assert_eq!(<$ty>::try_from_wire_code(item.wire_code()), Ok(item));
                assert_eq!(<$ty>::try_from(item.wire_code()), Ok(item));
            }
        };
    }

    // Act
    let admitted_op = ChainOperation::try_from_name("recover_archive_envelope");
    let admitted_tier = PricedSettlementTier::try_from_wire_code(2_u8);

    // Assert
    assert_eq!(admitted_op, Ok(ChainOperation::RecoverArchiveEnvelope));
    assert_eq!(admitted_tier, Ok(PricedSettlementTier::Hard));
    check_admissions!(ChainDeclarationDomain);
    check_admissions!(ChainOperation);
    check_admissions!(ChainInputSlot);
    check_admissions!(ChainOutputSlot);
    check_admissions!(ChainCrossSlotRelation);
    check_admissions!(ChainEffectPosture);
    check_admissions!(ChainFinalityMode);
    check_admissions!(ChainCrashRepetitionPolicy);
    check_admissions!(PricedSettlementTier);
} // closed_identifiers_admit_every_known_name_and_wire_code

/// Covers: LC-01, LC-04, LC04, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> refuse empty, uppercase, whitespace-padded, or unknown spellings and 0_u8 or out-of-range wire codes across all 9 closed identifiers.
/// Arrange: invalid candidate strings and [0_u8, N + 1, u8::MAX] wire codes across all 9 closed identifier domains.
/// Act: evaluate try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> on each invalid candidate.
/// Assert: every call returns Err(UnknownIdentifierName { domain, .. }) or Err(UnknownWireCode { domain, .. }) naming the exact target ChainDeclarationDomain.
#[test]
fn closed_identifiers_refuse_unknown_spellings_and_reserved_or_out_of_range_wire_codes() {
    // Arrange
    macro_rules! check_refusals {
        ($ty:ty, $domain:expr, $max_plus_one:expr) => {
            for bad in ["", "SOFT", " soft", "domain ", "included", "unrecognized"] {
                let expected = Err(ChainDeclarationError::UnknownIdentifierName {
                    domain: $domain,
                    unrecognized_name: bad.to_owned(),
                });
                assert_eq!(<$ty>::try_from_name(bad), expected);
                assert_eq!(<$ty>::try_from(bad), expected);
            }
            for bad_code in [0_u8, $max_plus_one, u8::MAX] {
                let expected = Err(ChainDeclarationError::UnknownWireCode {
                    domain: $domain,
                    wire_code: bad_code,
                });
                assert_eq!(<$ty>::try_from_wire_code(bad_code), expected);
                assert_eq!(<$ty>::try_from(bad_code), expected);
            }
        };
    }

    // Act
    let included_on_priced = PricedSettlementTier::try_from_name("included");

    // Assert
    assert_eq!(
        included_on_priced,
        Err(ChainDeclarationError::UnknownIdentifierName {
            domain: ChainDeclarationDomain::PricedSettlementTier,
            unrecognized_name: "included".to_owned(),
        })
    );
    check_refusals!(
        ChainDeclarationDomain,
        ChainDeclarationDomain::Domain,
        10_u8
    );
    check_refusals!(ChainOperation, ChainDeclarationDomain::Operation, 14_u8);
    check_refusals!(ChainInputSlot, ChainDeclarationDomain::InputSlot, 14_u8);
    check_refusals!(ChainOutputSlot, ChainDeclarationDomain::OutputSlot, 14_u8);
    check_refusals!(
        ChainCrossSlotRelation,
        ChainDeclarationDomain::CrossSlotRelation,
        10_u8
    );
    check_refusals!(
        ChainEffectPosture,
        ChainDeclarationDomain::EffectPosture,
        3_u8
    );
    check_refusals!(
        ChainFinalityMode,
        ChainDeclarationDomain::FinalityMode,
        4_u8
    );
    check_refusals!(
        ChainCrashRepetitionPolicy,
        ChainDeclarationDomain::CrashRepetition,
        3_u8
    );
    check_refusals!(
        PricedSettlementTier,
        ChainDeclarationDomain::PricedSettlementTier,
        4_u8
    );
} // closed_identifiers_refuse_unknown_spellings_and_reserved_or_out_of_range_wire_codes
