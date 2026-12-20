//! Unit tests for `BRANCH-CLOSED-SET-ORDER` single-field `Ord` proofs across slot-form bundles, inheritance rules, stage plan parameters, and member declarations in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUsePayloadKind,
};
use protocol_products::deployment_identity::{
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalViewOverrides,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    build_evm_bytes20_principal_view, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Eip155Caip2ChainIdConstructorParamsOverrides, IntentActionKind, SignedIntentFormDescriptor,
    build_eip155_caip2_chain_id,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use super::{
    Eip155Caip10AccountIdConstructorParamsOverrides, WalletAccessScopeConstructorParamsOverrides,
    WalletCallBoundsConstructorParamsOverrides, WalletCrossSlotRelation, WalletIdentifier,
    WalletInheritedProperty, WalletInnerFamilyKind, WalletInputFormsOverrides, WalletInputSlot,
    WalletMemberDeclarationConstructorParamsOverrides, WalletOperationKind,
    WalletOutputFormsOverrides, WalletOutputInheritanceRuleOverrides, WalletOutputSlot,
    WalletOutputSlotInheritance, WalletOutputSlotInheritanceOverrides, WalletPqAnchorRequirement,
    WalletPresenceTicketPolicy, WalletSessionAuthPolicy, WalletSessionFormDescriptor,
    WalletSigningRequestFormDescriptor, WalletStagePlanParamsConstructorParamsOverrides,
    build_eip155_caip10_account_id, build_wallet_access_scope, build_wallet_call_bounds,
    build_wallet_input_forms, build_wallet_member_declaration, build_wallet_output_forms,
    build_wallet_output_inheritance_rule, build_wallet_output_slot_inheritance,
    build_wallet_stage_plan_params,
};

/// Covers: IW-07, BS32, BRANCH-CLOSED-SET-ORDER
/// Contract: WalletInputForms, WalletOutputInheritanceRule, WalletOutputSlotInheritance, WalletOutputForms, WalletStagePlanParams, and WalletMemberDeclaration order strictly by every single-field difference.
/// Arrange: baseline instances and single-field-differing instances across all fields of WalletInputForms, WalletOutputInheritanceRule, WalletOutputSlotInheritance, WalletOutputForms, WalletStagePlanParams, and WalletMemberDeclaration.
/// Act: evaluate derived Ord comparisons across every single-field pair and minimal coupled pair.
/// Assert: every single-field pair orders strictly by that field in declared order.
#[test]
fn ordered_form_plan_and_declaration_records_order_by_single_field() {
    // Arrange
    let in_base = build_wallet_input_forms(WalletInputFormsOverrides {
        operation: Some(WalletOperationKind::InspectActiveSession),
        session_form: Some(WalletSessionFormDescriptor::Eip1193BaseEip712),
        signing_request_form: Some(None),
        signer_commitment_form: Some(None),
        pq_rotation_anchor_form: Some(None),
        presence_ticket_form: Some(None),
        session_auth_secret_form: Some(None),
    });
    let in_f1 = build_wallet_input_forms(WalletInputFormsOverrides {
        operation: Some(WalletOperationKind::SignExplicitNonceIntent),
        signing_request_form: Some(None),
        signer_commitment_form: Some(None),
        ..WalletInputFormsOverrides::default()
    });
    let in_f2 = build_wallet_input_forms(WalletInputFormsOverrides {
        operation: Some(WalletOperationKind::InspectActiveSession),
        session_form: Some(WalletSessionFormDescriptor::WalletConnectBaseEip712),
        signing_request_form: Some(None),
        signer_commitment_form: Some(None),
        ..WalletInputFormsOverrides::default()
    });
    let in_f3 = build_wallet_input_forms(WalletInputFormsOverrides {
        operation: Some(WalletOperationKind::InspectActiveSession),
        signing_request_form: Some(Some(WalletSigningRequestFormDescriptor::BaseEip712)),
        signer_commitment_form: Some(None),
        ..WalletInputFormsOverrides::default()
    });
    let in_f4 = build_wallet_input_forms(WalletInputFormsOverrides {
        operation: Some(WalletOperationKind::InspectActiveSession),
        signing_request_form: Some(None),
        signer_commitment_form: Some(Some(HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner)),
        ..WalletInputFormsOverrides::default()
    });
    let in_f5 = build_wallet_input_forms(WalletInputFormsOverrides {
        operation: Some(WalletOperationKind::InspectActiveSession),
        signing_request_form: Some(None),
        signer_commitment_form: Some(None),
        pq_rotation_anchor_form: Some(Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor)),
        ..WalletInputFormsOverrides::default()
    });
    let in_f6 = build_wallet_input_forms(WalletInputFormsOverrides {
        operation: Some(WalletOperationKind::InspectActiveSession),
        signing_request_form: Some(None),
        signer_commitment_form: Some(None),
        presence_ticket_form: Some(Some(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: 16,
        })),
        ..WalletInputFormsOverrides::default()
    });
    let in_f7 = build_wallet_input_forms(WalletInputFormsOverrides {
        operation: Some(WalletOperationKind::InspectActiveSession),
        signing_request_form: Some(None),
        signer_commitment_form: Some(None),
        session_auth_secret_form: Some(Some(SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 32,
        })),
        ..WalletInputFormsOverrides::default()
    });

    let rule_base =
        build_wallet_output_inheritance_rule(WalletOutputInheritanceRuleOverrides::default());
    let rule_f1 = build_wallet_output_inheritance_rule(WalletOutputInheritanceRuleOverrides {
        output_slot: Some(WalletOutputSlot::SignedIntent),
        ..WalletOutputInheritanceRuleOverrides::default()
    });
    let rule_f2 = build_wallet_output_inheritance_rule(WalletOutputInheritanceRuleOverrides {
        inherited_property: Some(WalletInheritedProperty::SigningProtocol),
        ..WalletOutputInheritanceRuleOverrides::default()
    });
    let rule_f3 = build_wallet_output_inheritance_rule(WalletOutputInheritanceRuleOverrides {
        source_input_slot: Some(WalletInputSlot::SigningRequest),
        ..WalletOutputInheritanceRuleOverrides::default()
    });

    let canonical_inh = WalletOutputSlotInheritance::canonical();
    let bump_signed = |prop: WalletInheritedProperty| {
        build_wallet_output_inheritance_rule(WalletOutputInheritanceRuleOverrides {
            output_slot: Some(WalletOutputSlot::SignedIntent),
            inherited_property: Some(prop),
            source_input_slot: Some(WalletInputSlot::SignerKeyCommitment),
        })
    };
    let inh_f1 = build_wallet_output_slot_inheritance(WalletOutputSlotInheritanceOverrides {
        verified_session_member: Some(rule_f1),
        ..WalletOutputSlotInheritanceOverrides::default()
    });
    let inh_f2 = build_wallet_output_slot_inheritance(WalletOutputSlotInheritanceOverrides {
        verified_session_namespace: Some(rule_f1),
        ..WalletOutputSlotInheritanceOverrides::default()
    });
    let inh_f3 = build_wallet_output_slot_inheritance(WalletOutputSlotInheritanceOverrides {
        verified_session_principal_form: Some(rule_f1),
        ..WalletOutputSlotInheritanceOverrides::default()
    });
    let inh_f4 = build_wallet_output_slot_inheritance(WalletOutputSlotInheritanceOverrides {
        verified_session_signing_protocol: Some(rule_f1),
        ..WalletOutputSlotInheritanceOverrides::default()
    });
    let inh_f5 = build_wallet_output_slot_inheritance(WalletOutputSlotInheritanceOverrides {
        signed_intent_namespace: Some(bump_signed(WalletInheritedProperty::Caip2Namespace)),
        ..WalletOutputSlotInheritanceOverrides::default()
    });
    let inh_f6 = build_wallet_output_slot_inheritance(WalletOutputSlotInheritanceOverrides {
        signed_intent_principal_form: Some(bump_signed(WalletInheritedProperty::PrincipalForm)),
        ..WalletOutputSlotInheritanceOverrides::default()
    });
    let inh_f7 = build_wallet_output_slot_inheritance(WalletOutputSlotInheritanceOverrides {
        signed_intent_signing_protocol: Some(bump_signed(WalletInheritedProperty::SigningProtocol)),
        ..WalletOutputSlotInheritanceOverrides::default()
    });
    let inh_f8 = build_wallet_output_slot_inheritance(WalletOutputSlotInheritanceOverrides {
        signed_intent_emitted_form: Some(bump_signed(
            WalletInheritedProperty::EmittedSignedIntentForm,
        )),
        ..WalletOutputSlotInheritanceOverrides::default()
    });

    let out_base = build_wallet_output_forms(WalletOutputFormsOverrides {
        operation: Some(WalletOperationKind::InspectActiveSession),
        verified_session_form: Some(WalletSessionFormDescriptor::Eip1193BaseEip712),
        emitted_signed_intent_form: Some(None),
        inheritance: Some(canonical_inh),
    });
    let out_f1 = build_wallet_output_forms(WalletOutputFormsOverrides {
        operation: Some(WalletOperationKind::SignExplicitNonceIntent),
        verified_session_form: Some(WalletSessionFormDescriptor::Eip1193BaseEip712),
        emitted_signed_intent_form: Some(None),
        inheritance: Some(canonical_inh),
    });
    let out_f2 = build_wallet_output_forms(WalletOutputFormsOverrides {
        operation: Some(WalletOperationKind::InspectActiveSession),
        verified_session_form: Some(WalletSessionFormDescriptor::WalletConnectBaseEip712),
        emitted_signed_intent_form: Some(None),
        inheritance: Some(canonical_inh),
    });
    let out_f3 = build_wallet_output_forms(WalletOutputFormsOverrides {
        operation: Some(WalletOperationKind::InspectActiveSession),
        verified_session_form: Some(WalletSessionFormDescriptor::Eip1193BaseEip712),
        emitted_signed_intent_form: Some(Some(SignedIntentFormDescriptor::EvmEip712)),
        inheritance: Some(canonical_inh),
    });
    let out_f4 = build_wallet_output_forms(WalletOutputFormsOverrides {
        operation: Some(WalletOperationKind::InspectActiveSession),
        verified_session_form: Some(WalletSessionFormDescriptor::Eip1193BaseEip712),
        emitted_signed_intent_form: Some(None),
        inheritance: Some(inh_f8),
    });

    let chain_1 = build_eip155_caip2_chain_id(Eip155Caip2ChainIdConstructorParamsOverrides {
        chain_id: Some(1),
    });
    let acct_1 = build_eip155_caip10_account_id(Eip155Caip10AccountIdConstructorParamsOverrides {
        chain_id: Some(chain_1.clone()),
        address_bytes: Some([0x11_u8; EVM_PRINCIPAL_ID_BYTES]),
    })
    .into_caip10_account_id();
    let acct_2 = build_eip155_caip10_account_id(Eip155Caip10AccountIdConstructorParamsOverrides {
        chain_id: Some(chain_1),
        address_bytes: Some([0x22_u8; EVM_PRINCIPAL_ID_BYTES]),
    })
    .into_caip10_account_id();
    let contract_1 = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([0x10_u8; EVM_PRINCIPAL_ID_BYTES]),
            }),
        )),
    });
    let contract_2 = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([0x20_u8; EVM_PRINCIPAL_ID_BYTES]),
            }),
        )),
    });
    let cb_low = build_wallet_call_bounds(WalletCallBoundsConstructorParamsOverrides {
        signing_deadline_millis: Some(5_000),
        ..WalletCallBoundsConstructorParamsOverrides::default()
    });
    let cb_high = build_wallet_call_bounds(WalletCallBoundsConstructorParamsOverrides {
        signing_deadline_millis: Some(10_000),
        ..WalletCallBoundsConstructorParamsOverrides::default()
    });
    let base_plan_overrides = WalletStagePlanParamsConstructorParamsOverrides {
        operation: Some(WalletOperationKind::SignExplicitNonceIntent),
        target_chain_id: Some(acct_1.chain_id().clone()),
        expected_signing_protocol: None,
        expected_session_form: Some(WalletSessionFormDescriptor::Eip1193BaseEip712),
        expected_signing_request_form: Some(Some(WalletSigningRequestFormDescriptor::BaseEip712)),
        expected_signer_account: Some(acct_1.clone()),
        allowed_target_contracts: Some(BTreeSet::from([contract_1.clone()])),
        allowed_actions: Some(BTreeSet::from([IntentActionKind::Mint])),
        allowed_signing_schemes: Some(BTreeSet::from([SignatureSchemeId::MlDsa87])),
        pq_anchor_requirement: Some(WalletPqAnchorRequirement::NotRequired),
        presence_ticket_policy: Some(WalletPresenceTicketPolicy::OptionalPublicPresenceNonce),
        session_auth_policy: Some(WalletSessionAuthPolicy::NoTransportAuthSecret),
        call_bounds: Some(cb_low),
    };
    let plan_base = build_wallet_stage_plan_params(base_plan_overrides.clone());
    let plan_inspect =
        build_wallet_stage_plan_params(WalletStagePlanParamsConstructorParamsOverrides {
            operation: Some(WalletOperationKind::InspectActiveSession),
            expected_signing_request_form: Some(None),
            ..base_plan_overrides.clone()
        });
    let plan_session =
        build_wallet_stage_plan_params(WalletStagePlanParamsConstructorParamsOverrides {
            expected_session_form: Some(WalletSessionFormDescriptor::WalletConnectBaseEip712),
            ..base_plan_overrides.clone()
        });
    let plan_acct =
        build_wallet_stage_plan_params(WalletStagePlanParamsConstructorParamsOverrides {
            expected_signer_account: Some(acct_2),
            ..base_plan_overrides.clone()
        });
    let plan_contracts =
        build_wallet_stage_plan_params(WalletStagePlanParamsConstructorParamsOverrides {
            allowed_target_contracts: Some(BTreeSet::from([contract_2])),
            ..base_plan_overrides.clone()
        });
    let plan_actions =
        build_wallet_stage_plan_params(WalletStagePlanParamsConstructorParamsOverrides {
            allowed_actions: Some(BTreeSet::from([IntentActionKind::Lock])),
            ..base_plan_overrides.clone()
        });
    let plan_schemes =
        build_wallet_stage_plan_params(WalletStagePlanParamsConstructorParamsOverrides {
            allowed_signing_schemes: Some(BTreeSet::from([SignatureSchemeId::Secp256k1])),
            ..base_plan_overrides.clone()
        });
    let plan_anchor =
        build_wallet_stage_plan_params(WalletStagePlanParamsConstructorParamsOverrides {
            pq_anchor_requirement: Some(WalletPqAnchorRequirement::InitialOrRotatedMlDsa87),
            ..base_plan_overrides.clone()
        });
    let plan_ticket =
        build_wallet_stage_plan_params(WalletStagePlanParamsConstructorParamsOverrides {
            presence_ticket_policy: Some(WalletPresenceTicketPolicy::MandatoryConfirmation),
            ..base_plan_overrides.clone()
        });
    let plan_auth =
        build_wallet_stage_plan_params(WalletStagePlanParamsConstructorParamsOverrides {
            session_auth_policy: Some(WalletSessionAuthPolicy::MemoryOnlyVerificationToken),
            ..base_plan_overrides.clone()
        });
    let plan_bounds =
        build_wallet_stage_plan_params(WalletStagePlanParamsConstructorParamsOverrides {
            call_bounds: Some(cb_high),
            ..base_plan_overrides
        });

    let scope_1 = build_wallet_access_scope(WalletAccessScopeConstructorParamsOverrides {
        wallet_identifier: Some(WalletIdentifier::Eip1193),
        allowed_chains: Some(BTreeSet::from([acct_1.chain_id().clone()])),
        allowed_accounts: Some(BTreeSet::from([acct_1.clone()])),
        allowed_contracts: Some(BTreeSet::from([contract_1.clone()])),
        allowed_actions: Some(BTreeSet::from([IntentActionKind::Mint])),
    });
    let scope_2 = build_wallet_access_scope(WalletAccessScopeConstructorParamsOverrides {
        wallet_identifier: Some(WalletIdentifier::Eip1193),
        allowed_chains: Some(BTreeSet::from([acct_1.chain_id().clone()])),
        allowed_accounts: Some(BTreeSet::from([acct_1])),
        allowed_contracts: Some(BTreeSet::from([contract_1])),
        allowed_actions: Some(BTreeSet::from([IntentActionKind::Lock])),
    });
    let decl_overrides = WalletMemberDeclarationConstructorParamsOverrides {
        member_id: Some(WalletIdentifier::Eip1193),
        access_scope: Some(scope_1),
        call_bounds: Some(cb_low),
        isolation_posture: None,
        accepted_operations: Some(BTreeSet::from([WalletOperationKind::InspectActiveSession])),
        accepted_session_forms: None,
        accepted_signing_request_forms: None,
        accepted_signer_commitment_forms: Some(BTreeSet::from([
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        ])),
        accepted_pq_anchor_forms: Some(BTreeSet::new()),
        accepted_presence_ticket_payload_kinds: Some(BTreeSet::new()),
        session_auth_policy: Some(WalletSessionAuthPolicy::NoTransportAuthSecret),
        supported_signing_schemes: Some(BTreeSet::from([SignatureSchemeId::MlDsa87])),
        emitted_signed_intent_forms: None,
        output_inheritance_rules: Some(BTreeSet::from([rule_base])),
        required_cross_slot_relations: Some(BTreeSet::from([
            WalletCrossSlotRelation::SessionAndRequestAgreeOnChainAndAccount,
        ])),
        declared_inner_families: Some(BTreeSet::new()),
        effect_posture: None,
        crash_repetition: None,
    };

    // Act
    let decl_base = build_wallet_member_declaration(decl_overrides.clone());
    let decl_scope =
        build_wallet_member_declaration(WalletMemberDeclarationConstructorParamsOverrides {
            access_scope: Some(scope_2),
            ..decl_overrides.clone()
        });
    let decl_bounds =
        build_wallet_member_declaration(WalletMemberDeclarationConstructorParamsOverrides {
            call_bounds: Some(cb_high),
            ..decl_overrides.clone()
        });
    let decl_ops =
        build_wallet_member_declaration(WalletMemberDeclarationConstructorParamsOverrides {
            accepted_operations: Some(BTreeSet::from([
                WalletOperationKind::SignExplicitNonceIntent,
            ])),
            ..decl_overrides.clone()
        });
    let decl_commit =
        build_wallet_member_declaration(WalletMemberDeclarationConstructorParamsOverrides {
            accepted_signer_commitment_forms: Some(BTreeSet::from([
                HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
            ])),
            ..decl_overrides.clone()
        });
    let decl_pq =
        build_wallet_member_declaration(WalletMemberDeclarationConstructorParamsOverrides {
            accepted_pq_anchor_forms: Some(BTreeSet::from([
                PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            ])),
            ..decl_overrides.clone()
        });
    let decl_ticket =
        build_wallet_member_declaration(WalletMemberDeclarationConstructorParamsOverrides {
            accepted_presence_ticket_payload_kinds: Some(BTreeSet::from([
                SingleUsePayloadKind::Public,
            ])),
            ..decl_overrides.clone()
        });
    let decl_auth =
        build_wallet_member_declaration(WalletMemberDeclarationConstructorParamsOverrides {
            session_auth_policy: Some(WalletSessionAuthPolicy::MemoryOnlyVerificationToken),
            ..decl_overrides.clone()
        });
    let decl_schemes =
        build_wallet_member_declaration(WalletMemberDeclarationConstructorParamsOverrides {
            supported_signing_schemes: Some(BTreeSet::from([SignatureSchemeId::Secp256k1])),
            ..decl_overrides.clone()
        });
    let decl_inh =
        build_wallet_member_declaration(WalletMemberDeclarationConstructorParamsOverrides {
            output_inheritance_rules: Some(BTreeSet::from([rule_f1])),
            ..decl_overrides.clone()
        });
    let decl_rel =
        build_wallet_member_declaration(WalletMemberDeclarationConstructorParamsOverrides {
            required_cross_slot_relations: Some(BTreeSet::from([
                WalletCrossSlotRelation::SignerCommitmentAdmitsExpectedScheme,
            ])),
            ..decl_overrides.clone()
        });
    let decl_inner =
        build_wallet_member_declaration(WalletMemberDeclarationConstructorParamsOverrides {
            declared_inner_families: Some(BTreeSet::from([WalletInnerFamilyKind::Signature])),
            ..decl_overrides
        });
    let decl_wc =
        build_wallet_member_declaration(WalletMemberDeclarationConstructorParamsOverrides {
            member_id: Some(WalletIdentifier::WalletConnect),
            ..WalletMemberDeclarationConstructorParamsOverrides::default()
        });

    // Assert
    for higher in [in_f1, in_f2, in_f3, in_f4, in_f5, in_f6, in_f7] {
        assert!(in_base < higher);
    }
    for higher in [rule_f1, rule_f2, rule_f3] {
        assert!(rule_base < higher);
    }
    for higher in [
        inh_f1, inh_f2, inh_f3, inh_f4, inh_f5, inh_f6, inh_f7, inh_f8,
    ] {
        assert!(canonical_inh < higher);
    }
    for higher in [out_f1, out_f2, out_f3, out_f4] {
        assert!(out_base < higher);
    }
    assert!(plan_inspect < plan_base);
    for higher in [
        plan_session,
        plan_acct,
        plan_contracts,
        plan_actions,
        plan_schemes,
        plan_anchor,
        plan_ticket,
        plan_auth,
        plan_bounds,
    ] {
        assert!(plan_base < higher);
    }
    for higher in [
        decl_scope,
        decl_bounds,
        decl_ops,
        decl_commit,
        decl_pq,
        decl_ticket,
        decl_auth,
        decl_schemes,
        decl_inh,
        decl_rel,
        decl_inner,
        decl_wc,
    ] {
        assert!(decl_base < higher);
    }
} // ordered_form_plan_and_declaration_records_order_by_single_field
