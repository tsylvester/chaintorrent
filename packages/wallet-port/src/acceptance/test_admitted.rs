//! Unit tests for admitted `InspectActiveSession` and `SignExplicitNonceIntent` acceptance paths across `Base` and `Chain_PQ`.

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, IntentActionKind,
    SignedIntentFormDescriptor, build_caip2_chain_id,
};
use protocol_products::key_commitment::{PqKeyCommitmentFormDescriptor, SignatureSchemeId};

use crate::declaration::{
    WalletAccessScopeConstructorParamsOverrides, WalletCrossSlotRelation, WalletIdentifier,
    WalletInputFormsOverrides, WalletMemberDeclarationConstructorParamsOverrides,
    WalletOperationKind, WalletOutputForms, WalletOutputSlotInheritance, WalletPqAnchorRequirement,
    WalletPresenceTicketPolicy, WalletSessionFormDescriptor, WalletSigningRequestFormDescriptor,
    WalletStagePlanParamsConstructorParamsOverrides, build_wallet_access_scope,
    build_wallet_input_forms, build_wallet_member_declaration, build_wallet_stage_plan_params,
};

use super::accept_wallet_forms;
use super::mock::{
    AcceptWalletFormsDepsOverrides, AcceptWalletFormsParamsOverrides,
    AcceptWalletFormsPayloadOverrides, build_accept_wallet_forms_deps,
    build_accept_wallet_forms_params, build_accept_wallet_forms_payload,
};

/// Covers: IC-05@v3, IW-07@v3, BS32@v3, BRANCH-ACCEPT-INSPECT-ACTIVE-SESSION@v3
/// Contract: accept_wallet_forms admits valid InspectActiveSession inputs across Base Eip1193 and Chain_PQ WalletConnect under both StageExecution and InnerFamilyCall scopes and returns WalletOutputForms with emitted_signed_intent_form: None matching plan_params.expected_output_forms().
/// Arrange: (1) Base Eip1193 InspectActiveSession under InnerFamilyCall with inspect-only declaration relations/rules and public presence ticket + VerificationSecret; (2) Chain_PQ WalletConnect InspectActiveSession under StageExecution.
/// Act: invoke accept_wallet_forms on both valid InspectActiveSession configurations.
/// Assert: both return Ok(WalletOutputForms) with emitted_signed_intent_form: None, matching verified_session_form, canonical inheritance, and exact parity with plan_params.expected_output_forms().
#[test]
fn admits_valid_inspect_active_session_across_base_and_chain_pq() {
    // Arrange
    let deps = build_accept_wallet_forms_deps(AcceptWalletFormsDepsOverrides);
    let base_inspect_decl =
        build_wallet_member_declaration(WalletMemberDeclarationConstructorParamsOverrides {
            output_inheritance_rules: Some(WalletOutputSlotInheritance::rules_for_operation(
                WalletOperationKind::InspectActiveSession,
            )),
            required_cross_slot_relations: Some(BTreeSet::from([
                WalletCrossSlotRelation::SingleUseAndSecretSlotsEnforceSigningOnlyIsolation,
            ])),
            ..WalletMemberDeclarationConstructorParamsOverrides::default()
        });
    let base_inspect_plan =
        build_wallet_stage_plan_params(WalletStagePlanParamsConstructorParamsOverrides {
            operation: Some(WalletOperationKind::InspectActiveSession),
            expected_signing_request_form: Some(None),
            presence_ticket_policy: Some(WalletPresenceTicketPolicy::MandatoryConfirmation),
            ..WalletStagePlanParamsConstructorParamsOverrides::default()
        });
    let base_inspect_payload =
        build_accept_wallet_forms_payload(AcceptWalletFormsPayloadOverrides {
            input_forms: Some(build_wallet_input_forms(WalletInputFormsOverrides {
                operation: Some(WalletOperationKind::InspectActiveSession),
                signing_request_form: Some(None),
                signer_commitment_form: Some(None),
                presence_ticket_form: Some(Some(SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                    declared_byte_length: 16,
                })),
                session_auth_secret_form: Some(Some(SecretFormDescriptor::VerificationSecret {
                    declared_byte_length: 32,
                })),
                ..WalletInputFormsOverrides::default()
            })),
        });
    let chain_pq = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::ChainPq),
        chain_id: Some(512_001),
    });
    let pq_scope = build_wallet_access_scope(WalletAccessScopeConstructorParamsOverrides {
        wallet_identifier: Some(WalletIdentifier::WalletConnect),
        allowed_chains: Some(BTreeSet::from([chain_pq.clone()])),
        ..WalletAccessScopeConstructorParamsOverrides::default()
    });
    let pq_inspect_params = build_accept_wallet_forms_params(AcceptWalletFormsParamsOverrides {
        declaration: Some(build_wallet_member_declaration(
            WalletMemberDeclarationConstructorParamsOverrides {
                member_id: Some(WalletIdentifier::WalletConnect),
                access_scope: Some(pq_scope),
                ..WalletMemberDeclarationConstructorParamsOverrides::default()
            },
        )),
        plan_params: Some(build_wallet_stage_plan_params(
            WalletStagePlanParamsConstructorParamsOverrides {
                operation: Some(WalletOperationKind::InspectActiveSession),
                target_chain_id: Some(chain_pq),
                ..WalletStagePlanParamsConstructorParamsOverrides::default()
            },
        )),
        ..AcceptWalletFormsParamsOverrides::default()
    });
    let pq_inspect_payload = build_accept_wallet_forms_payload(AcceptWalletFormsPayloadOverrides {
        input_forms: Some(build_wallet_input_forms(WalletInputFormsOverrides {
            operation: Some(WalletOperationKind::InspectActiveSession),
            session_form: Some(WalletSessionFormDescriptor::WalletConnectChainPqSignIntent),
            signing_request_form: Some(None),
            pq_rotation_anchor_form: Some(Some(
                PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            )),
            ..WalletInputFormsOverrides::default()
        })),
    });

    // Act
    let base_result = accept_wallet_forms(
        &deps,
        build_accept_wallet_forms_params(AcceptWalletFormsParamsOverrides {
            declaration: Some(base_inspect_decl),
            plan_params: Some(base_inspect_plan.clone()),
            execution_scope: Some(IdempotencyScopeKind::InnerFamilyCall),
        }),
        base_inspect_payload,
    );
    let pq_result = accept_wallet_forms(&deps, pq_inspect_params.clone(), pq_inspect_payload);

    // Assert
    assert_eq!(
        base_result,
        Ok(WalletOutputForms {
            operation: WalletOperationKind::InspectActiveSession,
            verified_session_form: WalletSessionFormDescriptor::Eip1193BaseEip712,
            emitted_signed_intent_form: None,
            inheritance: WalletOutputSlotInheritance::canonical(),
        })
    );
    assert_eq!(base_result, Ok(base_inspect_plan.expected_output_forms()));
    assert_eq!(
        pq_result,
        Ok(WalletOutputForms {
            operation: WalletOperationKind::InspectActiveSession,
            verified_session_form: WalletSessionFormDescriptor::WalletConnectChainPqSignIntent,
            emitted_signed_intent_form: None,
            inheritance: WalletOutputSlotInheritance::canonical(),
        })
    );
    assert_eq!(
        pq_result,
        Ok(pq_inspect_params.plan_params.expected_output_forms())
    );
} // admits_valid_inspect_active_session_across_base_and_chain_pq

/// Covers: IC-05@v3, IW-07@v3, BS32@v3, BRANCH-ACCEPT-SIGN-EXPLICIT-NONCE-INTENT@v3
/// Contract: accept_wallet_forms admits valid SignExplicitNonceIntent inputs across Eip1193 Base, WalletConnect Base, and WalletConnect Chain_PQ (including RotatePqKeyCommitment with RotationGuardedMlDsa87 and MandatoryConfirmation) and emits EvmEip712 on Base and PqNativeMlDsa87 on Chain_PQ.
/// Arrange: (1) WalletConnect Base SignExplicitNonceIntent; (2) WalletConnect Chain_PQ SignExplicitNonceIntent; (3) Base Eip1193 RotatePqKeyCommitment with MlDsa87 and RotationGuardedMlDsa87 anchor.
/// Act: invoke accept_wallet_forms across all three valid signing configurations.
/// Assert: Base configurations emit Some(EvmEip712) and Chain_PQ emits Some(PqNativeMlDsa87), each matching plan_params.expected_output_forms().
#[test]
fn admits_valid_sign_explicit_nonce_intent_across_base_and_chain_pq() {
    // Arrange
    let deps = build_accept_wallet_forms_deps(AcceptWalletFormsDepsOverrides);
    let wc_base_decl =
        build_wallet_member_declaration(WalletMemberDeclarationConstructorParamsOverrides {
            member_id: Some(WalletIdentifier::WalletConnect),
            ..WalletMemberDeclarationConstructorParamsOverrides::default()
        });
    let wc_base_plan =
        build_wallet_stage_plan_params(WalletStagePlanParamsConstructorParamsOverrides {
            expected_session_form: Some(WalletSessionFormDescriptor::WalletConnectBaseEip712),
            ..WalletStagePlanParamsConstructorParamsOverrides::default()
        });
    let wc_base_payload = build_accept_wallet_forms_payload(AcceptWalletFormsPayloadOverrides {
        input_forms: Some(build_wallet_input_forms(WalletInputFormsOverrides {
            session_form: Some(WalletSessionFormDescriptor::WalletConnectBaseEip712),
            ..WalletInputFormsOverrides::default()
        })),
    });

    let chain_pq = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::ChainPq),
        chain_id: Some(512_001),
    });
    let pq_scope = build_wallet_access_scope(WalletAccessScopeConstructorParamsOverrides {
        wallet_identifier: Some(WalletIdentifier::WalletConnect),
        allowed_chains: Some(BTreeSet::from([chain_pq.clone()])),
        ..WalletAccessScopeConstructorParamsOverrides::default()
    });
    let pq_params = build_accept_wallet_forms_params(AcceptWalletFormsParamsOverrides {
        declaration: Some(build_wallet_member_declaration(
            WalletMemberDeclarationConstructorParamsOverrides {
                member_id: Some(WalletIdentifier::WalletConnect),
                access_scope: Some(pq_scope),
                ..WalletMemberDeclarationConstructorParamsOverrides::default()
            },
        )),
        plan_params: Some(build_wallet_stage_plan_params(
            WalletStagePlanParamsConstructorParamsOverrides {
                target_chain_id: Some(chain_pq),
                ..WalletStagePlanParamsConstructorParamsOverrides::default()
            },
        )),
        ..AcceptWalletFormsParamsOverrides::default()
    });
    let pq_payload = build_accept_wallet_forms_payload(AcceptWalletFormsPayloadOverrides {
        input_forms: Some(build_wallet_input_forms(WalletInputFormsOverrides {
            session_form: Some(WalletSessionFormDescriptor::WalletConnectChainPqSignIntent),
            signing_request_form: Some(Some(WalletSigningRequestFormDescriptor::ChainPqSignIntent)),
            pq_rotation_anchor_form: Some(Some(
                PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            )),
            ..WalletInputFormsOverrides::default()
        })),
    });

    let rotation_scope = build_wallet_access_scope(WalletAccessScopeConstructorParamsOverrides {
        allowed_actions: Some(BTreeSet::from([IntentActionKind::RotatePqKeyCommitment])),
        ..WalletAccessScopeConstructorParamsOverrides::default()
    });
    let rotation_decl =
        build_wallet_member_declaration(WalletMemberDeclarationConstructorParamsOverrides {
            access_scope: Some(rotation_scope),
            supported_signing_schemes: Some(BTreeSet::from([SignatureSchemeId::MlDsa87])),
            accepted_pq_anchor_forms: Some(BTreeSet::from([
                PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
            ])),
            ..WalletMemberDeclarationConstructorParamsOverrides::default()
        });
    let rotation_plan =
        build_wallet_stage_plan_params(WalletStagePlanParamsConstructorParamsOverrides {
            allowed_actions: Some(BTreeSet::from([IntentActionKind::RotatePqKeyCommitment])),
            allowed_signing_schemes: Some(BTreeSet::from([SignatureSchemeId::MlDsa87])),
            pq_anchor_requirement: Some(WalletPqAnchorRequirement::RotationGuardedMlDsa87),
            presence_ticket_policy: Some(WalletPresenceTicketPolicy::MandatoryConfirmation),
            ..WalletStagePlanParamsConstructorParamsOverrides::default()
        });
    let rotation_payload = build_accept_wallet_forms_payload(AcceptWalletFormsPayloadOverrides {
        input_forms: Some(build_wallet_input_forms(WalletInputFormsOverrides {
            pq_rotation_anchor_form: Some(Some(
                PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
            )),
            presence_ticket_form: Some(Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: 16,
            })),
            ..WalletInputFormsOverrides::default()
        })),
    });

    // Act
    let wc_base_res = accept_wallet_forms(
        &deps,
        build_accept_wallet_forms_params(AcceptWalletFormsParamsOverrides {
            declaration: Some(wc_base_decl),
            plan_params: Some(wc_base_plan.clone()),
            execution_scope: Some(IdempotencyScopeKind::StageExecution),
        }),
        wc_base_payload,
    );
    let pq_res = accept_wallet_forms(&deps, pq_params.clone(), pq_payload);
    let rotation_res = accept_wallet_forms(
        &deps,
        build_accept_wallet_forms_params(AcceptWalletFormsParamsOverrides {
            declaration: Some(rotation_decl),
            plan_params: Some(rotation_plan.clone()),
            execution_scope: Some(IdempotencyScopeKind::InnerFamilyCall),
        }),
        rotation_payload,
    );

    // Assert
    assert_eq!(
        wc_base_res,
        Ok(WalletOutputForms {
            operation: WalletOperationKind::SignExplicitNonceIntent,
            verified_session_form: WalletSessionFormDescriptor::WalletConnectBaseEip712,
            emitted_signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
            inheritance: WalletOutputSlotInheritance::canonical(),
        })
    );
    assert_eq!(wc_base_res, Ok(wc_base_plan.expected_output_forms()));
    assert_eq!(
        pq_res,
        Ok(WalletOutputForms {
            operation: WalletOperationKind::SignExplicitNonceIntent,
            verified_session_form: WalletSessionFormDescriptor::WalletConnectChainPqSignIntent,
            emitted_signed_intent_form: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
            inheritance: WalletOutputSlotInheritance::canonical(),
        })
    );
    assert_eq!(pq_res, Ok(pq_params.plan_params.expected_output_forms()));
    assert_eq!(
        rotation_res,
        Ok(WalletOutputForms {
            operation: WalletOperationKind::SignExplicitNonceIntent,
            verified_session_form: WalletSessionFormDescriptor::Eip1193BaseEip712,
            emitted_signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
            inheritance: WalletOutputSlotInheritance::canonical(),
        })
    );
    assert_eq!(rotation_res, Ok(rotation_plan.expected_output_forms()));
} // admits_valid_sign_explicit_nonce_intent_across_base_and_chain_pq
