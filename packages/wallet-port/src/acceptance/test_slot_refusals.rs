//! Unit tests for `accept_wallet_forms` session-slot, signing-request-slot, signing-scheme/commitment-slot, and post-quantum anchor-slot refusal branches.

use std::collections::BTreeSet;

use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, IntentActionKind,
    build_caip2_chain_id,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use crate::declaration::{
    WalletAccessScopeConstructorParamsOverrides, WalletIdentifier, WalletInputFormsOverrides,
    WalletMemberDeclarationConstructorParamsOverrides, WalletOperationKind,
    WalletPqAnchorRequirement, WalletSessionFormDescriptor, WalletSigningRequestFormDescriptor,
    WalletStagePlanParamsConstructorParamsOverrides, build_wallet_access_scope,
    build_wallet_input_forms, build_wallet_member_declaration, build_wallet_stage_plan_params,
};

use super::accept_wallet_forms;
use super::interface::WalletCompositionRefusal;
use super::mock::{
    AcceptWalletFormsDepsOverrides, AcceptWalletFormsParamsOverrides,
    AcceptWalletFormsPayloadOverrides, build_accept_wallet_forms_deps,
    build_accept_wallet_forms_params, build_accept_wallet_forms_payload,
};

/// Covers: IC-05@v3, IW-07@v3, BS32@v3, BRANCH-SESSION-SLOT-FORM-REFUSED@v3
/// Contract: accept_wallet_forms refuses payload.input_forms.session_form when it disagrees with plan_params.expected_session_form() ahead of receipt decoding.
/// Arrange: valid Base Eip1193 declaration and stage plan paired with WalletConnectBaseEip712 and WalletConnectChainPqSignIntent session_form payloads.
/// Act: invoke accept_wallet_forms on both mismatched session-slot payloads.
/// Assert: each returns Err(WalletCompositionRefusal::SessionSlotFormMismatch { expected_form: Eip1193BaseEip712, actual_form }).
#[test]
fn refuses_mismatched_session_slot_form() {
    // Arrange
    let deps = build_accept_wallet_forms_deps(AcceptWalletFormsDepsOverrides);
    let params = build_accept_wallet_forms_params(AcceptWalletFormsParamsOverrides::default());
    let wrong_forms = [
        WalletSessionFormDescriptor::WalletConnectBaseEip712,
        WalletSessionFormDescriptor::WalletConnectChainPqSignIntent,
    ];

    // Act
    let results: Vec<_> = wrong_forms
        .into_iter()
        .map(|actual_form| {
            let payload = build_accept_wallet_forms_payload(AcceptWalletFormsPayloadOverrides {
                input_forms: Some(build_wallet_input_forms(WalletInputFormsOverrides {
                    session_form: Some(actual_form),
                    signing_request_form: Some(Some(
                        WalletSigningRequestFormDescriptor::BaseEip712,
                    )),
                    ..WalletInputFormsOverrides::default()
                })),
            });
            (
                actual_form,
                accept_wallet_forms(&deps, params.clone(), payload),
            )
        })
        .collect();

    // Assert
    for (actual_form, result) in results {
        assert_eq!(
            result,
            Err(WalletCompositionRefusal::SessionSlotFormMismatch {
                expected_form: WalletSessionFormDescriptor::Eip1193BaseEip712,
                actual_form,
            })
        );
    }
} // refuses_mismatched_session_slot_form

/// Covers: IC-05@v3, IW-07@v3, BS32@v3, BRANCH-SIGNING-REQUEST-SLOT-FORM-REFUSED@v3
/// Contract: accept_wallet_forms refuses an unexpected signing_request_form on InspectActiveSession, a missing signing_request_form on SignExplicitNonceIntent, and an incompatible signing_request_form on SignExplicitNonceIntent across Base and Chain_PQ.
/// Arrange: (1) InspectActiveSession with Some(BaseEip712); (2) SignExplicitNonceIntent with None; (3) Base SignExplicitNonceIntent with Some(ChainPqSignIntent); (4) Chain_PQ SignExplicitNonceIntent with Some(BaseEip712).
/// Act: invoke accept_wallet_forms across all four invalid request-slot configurations.
/// Assert: returns UnexpectedSigningRequestSlot, MissingSigningRequestSlot, and SigningRequestSlotFormMismatch for Base and Chain_PQ respectively.
#[test]
fn refuses_unexpected_missing_and_mismatched_signing_request_slot() {
    // Arrange
    let deps = build_accept_wallet_forms_deps(AcceptWalletFormsDepsOverrides);
    let inspect_params = build_accept_wallet_forms_params(AcceptWalletFormsParamsOverrides {
        plan_params: Some(build_wallet_stage_plan_params(
            WalletStagePlanParamsConstructorParamsOverrides {
                operation: Some(WalletOperationKind::InspectActiveSession),
                expected_signing_request_form: Some(None),
                ..WalletStagePlanParamsConstructorParamsOverrides::default()
            },
        )),
        ..AcceptWalletFormsParamsOverrides::default()
    });
    let inspect_unexpected_payload =
        build_accept_wallet_forms_payload(AcceptWalletFormsPayloadOverrides {
            input_forms: Some(build_wallet_input_forms(WalletInputFormsOverrides {
                operation: Some(WalletOperationKind::InspectActiveSession),
                signing_request_form: Some(Some(WalletSigningRequestFormDescriptor::BaseEip712)),
                ..WalletInputFormsOverrides::default()
            })),
        });

    let base_sign_params =
        build_accept_wallet_forms_params(AcceptWalletFormsParamsOverrides::default());
    let missing_req_payload =
        build_accept_wallet_forms_payload(AcceptWalletFormsPayloadOverrides {
            input_forms: Some(build_wallet_input_forms(WalletInputFormsOverrides {
                signing_request_form: Some(None),
                ..WalletInputFormsOverrides::default()
            })),
        });
    let base_wrong_req_payload =
        build_accept_wallet_forms_payload(AcceptWalletFormsPayloadOverrides {
            input_forms: Some(build_wallet_input_forms(WalletInputFormsOverrides {
                signing_request_form: Some(Some(
                    WalletSigningRequestFormDescriptor::ChainPqSignIntent,
                )),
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
            signing_request_form: Some(Some(WalletSigningRequestFormDescriptor::BaseEip712)),
            pq_rotation_anchor_form: Some(Some(
                PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            )),
            ..WalletInputFormsOverrides::default()
        })),
    });

    // Act
    let unexpected = accept_wallet_forms(&deps, inspect_params, inspect_unexpected_payload);
    let missing = accept_wallet_forms(&deps, base_sign_params.clone(), missing_req_payload);
    let base_wrong = accept_wallet_forms(&deps, base_sign_params, base_wrong_req_payload);
    let pq_wrong = accept_wallet_forms(&deps, pq_params, pq_payload);

    // Assert
    assert_eq!(
        unexpected,
        Err(WalletCompositionRefusal::UnexpectedSigningRequestSlot {
            actual_form: WalletSigningRequestFormDescriptor::BaseEip712,
        })
    );
    assert_eq!(
        missing,
        Err(WalletCompositionRefusal::MissingSigningRequestSlot {
            expected_form: WalletSigningRequestFormDescriptor::BaseEip712,
        })
    );
    assert_eq!(
        base_wrong,
        Err(WalletCompositionRefusal::SigningRequestSlotFormMismatch {
            expected_form: WalletSigningRequestFormDescriptor::BaseEip712,
            actual_form: WalletSigningRequestFormDescriptor::ChainPqSignIntent,
        })
    );
    assert_eq!(
        pq_wrong,
        Err(WalletCompositionRefusal::SigningRequestSlotFormMismatch {
            expected_form: WalletSigningRequestFormDescriptor::ChainPqSignIntent,
            actual_form: WalletSigningRequestFormDescriptor::BaseEip712,
        })
    );
} // refuses_unexpected_missing_and_mismatched_signing_request_slot

/// Covers: IC-05@v3, BS32@v3, BRANCH-SIGNING-SCHEME-OR-COMMITMENT-SLOT-REFUSED@v3
/// Contract: accept_wallet_forms refuses planned signature schemes absent from declaration.supported_signing_schemes(), unaccepted signer_commitment_form descriptors, and signer_commitment_form descriptors disjoint from plan allowed_signing_schemes().
/// Arrange: (1) Base plan requesting Ed25519 against Secp256k1-only declaration; (2) payload carrying PostQuantumOrHybridHandshake against AnySchemeSigner-only declaration; (3) declaration accepting PostQuantumOrHybridHandshake paired with Secp256k1-only plan and PostQuantumOrHybridHandshake commitment.
/// Act: invoke accept_wallet_forms across all three scheme/commitment failure configurations.
/// Assert: returns UnsupportedSigningScheme, SignerCommitmentFormNotAccepted, and SignerCommitmentDisjointFromPlanSchemes respectively.
#[test]
fn refuses_unsupported_signing_scheme_and_incompatible_signer_commitment() {
    // Arrange
    let deps = build_accept_wallet_forms_deps(AcceptWalletFormsDepsOverrides);
    let default_payload =
        build_accept_wallet_forms_payload(AcceptWalletFormsPayloadOverrides::default());

    let ed25519_plan =
        build_wallet_stage_plan_params(WalletStagePlanParamsConstructorParamsOverrides {
            allowed_signing_schemes: Some(BTreeSet::from([SignatureSchemeId::Ed25519])),
            ..WalletStagePlanParamsConstructorParamsOverrides::default()
        });

    let pq_handshake_payload =
        build_accept_wallet_forms_payload(AcceptWalletFormsPayloadOverrides {
            input_forms: Some(build_wallet_input_forms(WalletInputFormsOverrides {
                signer_commitment_form: Some(Some(
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                )),
                ..WalletInputFormsOverrides::default()
            })),
        });

    let decl_accepting_pq_handshake =
        build_wallet_member_declaration(WalletMemberDeclarationConstructorParamsOverrides {
            accepted_signer_commitment_forms: Some(BTreeSet::from([
                HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            ])),
            ..WalletMemberDeclarationConstructorParamsOverrides::default()
        });

    // Act
    let unsupported_scheme = accept_wallet_forms(
        &deps,
        build_accept_wallet_forms_params(AcceptWalletFormsParamsOverrides {
            plan_params: Some(ed25519_plan),
            ..AcceptWalletFormsParamsOverrides::default()
        }),
        default_payload,
    );
    let unaccepted_commitment = accept_wallet_forms(
        &deps,
        build_accept_wallet_forms_params(AcceptWalletFormsParamsOverrides::default()),
        pq_handshake_payload,
    );
    let disjoint_commitment = accept_wallet_forms(
        &deps,
        build_accept_wallet_forms_params(AcceptWalletFormsParamsOverrides {
            declaration: Some(decl_accepting_pq_handshake),
            ..AcceptWalletFormsParamsOverrides::default()
        }),
        pq_handshake_payload,
    );

    // Assert
    assert_eq!(
        unsupported_scheme,
        Err(WalletCompositionRefusal::UnsupportedSigningScheme {
            member_id: WalletIdentifier::Eip1193,
            scheme_id: SignatureSchemeId::Ed25519,
        })
    );
    assert_eq!(
        unaccepted_commitment,
        Err(WalletCompositionRefusal::SignerCommitmentFormNotAccepted {
            member_id: WalletIdentifier::Eip1193,
            actual_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        })
    );
    assert_eq!(
        disjoint_commitment,
        Err(
            WalletCompositionRefusal::SignerCommitmentDisjointFromPlanSchemes {
                actual_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            }
        )
    );
} // refuses_unsupported_signing_scheme_and_incompatible_signer_commitment

/// Covers: IC-05@v3, BS32@v3, BRANCH-PQ-ROTATION-ANCHOR-SLOT-REFUSED@v3
/// Contract: accept_wallet_forms enforces plan_params.pq_anchor_requirement() (InitialOrRotatedMlDsa87 on Chain_PQ and RotationGuardedMlDsa87 on RotatePqKeyCommitment) and refuses occupied pq_rotation_anchor_form descriptors absent from declaration.accepted_pq_anchor_forms().
/// Arrange: (1) Chain_PQ plan with pq_rotation_anchor_form: None; (2) RotatePqKeyCommitment plan with InitialMlDsa87Anchor; (3) Base plan with NotRequired policy and InitialMlDsa87Anchor against a declaration with empty accepted_pq_anchor_forms.
/// Act: invoke accept_wallet_forms across all three PQ-anchor failure cases.
/// Assert: returns PqAnchorPolicyUnsatisfied for the missing/initial anchor cases and PqAnchorFormNotAcceptedByMember when the member rejects the anchor form.
#[test]
fn refuses_unsatisfied_pq_anchor_policy_and_unaccepted_pq_anchor_form() {
    // Arrange
    let deps = build_accept_wallet_forms_deps(AcceptWalletFormsDepsOverrides);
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
    let pq_missing_payload = build_accept_wallet_forms_payload(AcceptWalletFormsPayloadOverrides {
        input_forms: Some(build_wallet_input_forms(WalletInputFormsOverrides {
            session_form: Some(WalletSessionFormDescriptor::WalletConnectChainPqSignIntent),
            signing_request_form: Some(Some(WalletSigningRequestFormDescriptor::ChainPqSignIntent)),
            pq_rotation_anchor_form: Some(None),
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
            ..WalletStagePlanParamsConstructorParamsOverrides::default()
        });
    let initial_anchor_payload =
        build_accept_wallet_forms_payload(AcceptWalletFormsPayloadOverrides {
            input_forms: Some(build_wallet_input_forms(WalletInputFormsOverrides {
                pq_rotation_anchor_form: Some(Some(
                    PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                )),
                ..WalletInputFormsOverrides::default()
            })),
        });

    // Act
    let missing_on_chain_pq = accept_wallet_forms(&deps, pq_params, pq_missing_payload);
    let initial_on_rotation = accept_wallet_forms(
        &deps,
        build_accept_wallet_forms_params(AcceptWalletFormsParamsOverrides {
            declaration: Some(rotation_decl),
            plan_params: Some(rotation_plan),
            ..AcceptWalletFormsParamsOverrides::default()
        }),
        initial_anchor_payload,
    );
    let unaccepted_by_base_member = accept_wallet_forms(
        &deps,
        build_accept_wallet_forms_params(AcceptWalletFormsParamsOverrides::default()),
        initial_anchor_payload,
    );

    // Assert
    assert_eq!(
        missing_on_chain_pq,
        Err(WalletCompositionRefusal::PqAnchorPolicyUnsatisfied {
            required_policy: WalletPqAnchorRequirement::InitialOrRotatedMlDsa87,
            actual_form: None,
        })
    );
    assert_eq!(
        initial_on_rotation,
        Err(WalletCompositionRefusal::PqAnchorPolicyUnsatisfied {
            required_policy: WalletPqAnchorRequirement::RotationGuardedMlDsa87,
            actual_form: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        })
    );
    assert_eq!(
        unaccepted_by_base_member,
        Err(WalletCompositionRefusal::PqAnchorFormNotAcceptedByMember {
            member_id: WalletIdentifier::Eip1193,
            actual_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        })
    );
} // refuses_unsatisfied_pq_anchor_policy_and_unaccepted_pq_anchor_form
