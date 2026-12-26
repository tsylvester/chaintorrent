//! Unit tests for `IW-07` presence-ticket and secret-isolation refusals and declaration relation/inheritance completeness refusals.

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUsePayloadKind, SingleUseScope,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, IntentActionKind,
    build_caip2_chain_id,
};
use protocol_products::key_commitment::{PqKeyCommitmentFormDescriptor, SignatureSchemeId};

use crate::declaration::{
    WalletAccessScopeConstructorParamsOverrides, WalletCrossSlotRelation, WalletIdentifier,
    WalletInputFormsOverrides, WalletMemberDeclarationConstructorParamsOverrides,
    WalletOperationKind, WalletOutputSlotInheritance, WalletPqAnchorRequirement,
    WalletPresenceTicketPolicy, WalletSessionAuthPolicy, WalletSessionFormDescriptor,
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

/// Covers: IC-05@v3, IW-07@v3, BRANCH-PRESENCE-TICKET-ISOLATION-OR-POLICY-REFUSED@v3
/// Contract: accept_wallet_forms refuses secret-backed SingleUseFormDescriptor tickets with SecretSingleUseTicketForbidden, refuses missing mandatory or non-PresenceConfirmationNonce/scoped public tickets with PresenceTicketPolicyUnsatisfied, and refuses public tickets rejected by a zero-ticket member declaration with PresenceTicketPayloadNotAcceptedByMember.
/// Arrange: (1) secret-backed Unscoped ticket; (2) MandatoryConfirmation plan with None; (3) PublicUnscoped SignedIntent ticket; (4) PublicUnscoped PresenceConfirmationNonce ticket against a declaration with empty accepted_presence_ticket_payload_kinds.
/// Act: invoke accept_wallet_forms across all four presence-ticket failure cases.
/// Assert: each returns its exact typed IW-07 presence-ticket refusal variant.
#[test]
fn refuses_secret_policy_violating_and_unaccepted_presence_tickets() {
    // Arrange
    let deps = build_accept_wallet_forms_deps(AcceptWalletFormsDepsOverrides);
    let secret_ticket_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 32,
        },
    };
    let secret_ticket_payload =
        build_accept_wallet_forms_payload(AcceptWalletFormsPayloadOverrides {
            input_forms: Some(build_wallet_input_forms(WalletInputFormsOverrides {
                presence_ticket_form: Some(Some(secret_ticket_form)),
                ..WalletInputFormsOverrides::default()
            })),
        });

    let mandatory_plan =
        build_wallet_stage_plan_params(WalletStagePlanParamsConstructorParamsOverrides {
            presence_ticket_policy: Some(WalletPresenceTicketPolicy::MandatoryConfirmation),
            ..WalletStagePlanParamsConstructorParamsOverrides::default()
        });
    let no_ticket_payload =
        build_accept_wallet_forms_payload(AcceptWalletFormsPayloadOverrides::default());

    let wrong_public_kind = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 64,
    };
    let wrong_public_payload =
        build_accept_wallet_forms_payload(AcceptWalletFormsPayloadOverrides {
            input_forms: Some(build_wallet_input_forms(WalletInputFormsOverrides {
                presence_ticket_form: Some(Some(wrong_public_kind)),
                ..WalletInputFormsOverrides::default()
            })),
        });

    let valid_presence_ticket = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 16,
    };
    let valid_ticket_payload =
        build_accept_wallet_forms_payload(AcceptWalletFormsPayloadOverrides {
            input_forms: Some(build_wallet_input_forms(WalletInputFormsOverrides {
                presence_ticket_form: Some(Some(valid_presence_ticket)),
                ..WalletInputFormsOverrides::default()
            })),
        });
    let zero_ticket_decl =
        build_wallet_member_declaration(WalletMemberDeclarationConstructorParamsOverrides {
            accepted_presence_ticket_payload_kinds: Some(BTreeSet::new()),
            ..WalletMemberDeclarationConstructorParamsOverrides::default()
        });

    // Act
    let secret_res = accept_wallet_forms(
        &deps,
        build_accept_wallet_forms_params(AcceptWalletFormsParamsOverrides::default()),
        secret_ticket_payload,
    );
    let missing_mandatory_res = accept_wallet_forms(
        &deps,
        build_accept_wallet_forms_params(AcceptWalletFormsParamsOverrides {
            plan_params: Some(mandatory_plan),
            ..AcceptWalletFormsParamsOverrides::default()
        }),
        no_ticket_payload,
    );
    let wrong_public_res = accept_wallet_forms(
        &deps,
        build_accept_wallet_forms_params(AcceptWalletFormsParamsOverrides::default()),
        wrong_public_payload,
    );
    let rejected_by_member_res = accept_wallet_forms(
        &deps,
        build_accept_wallet_forms_params(AcceptWalletFormsParamsOverrides {
            declaration: Some(zero_ticket_decl),
            ..AcceptWalletFormsParamsOverrides::default()
        }),
        valid_ticket_payload,
    );

    // Assert
    assert_eq!(
        secret_res,
        Err(WalletCompositionRefusal::SecretSingleUseTicketForbidden {
            actual_form: secret_ticket_form,
        })
    );
    assert_eq!(
        missing_mandatory_res,
        Err(WalletCompositionRefusal::PresenceTicketPolicyUnsatisfied {
            required_policy: WalletPresenceTicketPolicy::MandatoryConfirmation,
            actual_form: None,
        })
    );
    assert_eq!(
        wrong_public_res,
        Err(WalletCompositionRefusal::PresenceTicketPolicyUnsatisfied {
            required_policy: WalletPresenceTicketPolicy::OptionalPublicPresenceNonce,
            actual_form: Some(wrong_public_kind),
        })
    );
    assert_eq!(
        rejected_by_member_res,
        Err(
            WalletCompositionRefusal::PresenceTicketPayloadNotAcceptedByMember {
                member_id: WalletIdentifier::Eip1193,
                payload_kind: SingleUsePayloadKind::Public,
                scope: SingleUseScope::Unscoped,
                public_material_kind: Some(PublicSingleUseMaterialKind::PresenceConfirmationNonce),
            }
        )
    );
} // refuses_secret_policy_violating_and_unaccepted_presence_tickets

/// Covers: IC-05@v3, IW-07@v3, BRANCH-SESSION-AUTH-SECRET-ISOLATION-OR-POLICY-REFUSED@v3
/// Contract: accept_wallet_forms refuses every custody-protected secret and non-VerificationSecret runtime secret in session_auth_secret_form with ForbiddenSecretMaterialInWalletSlot, and refuses VerificationSecret when either member or plan sets NoTransportAuthSecret.
/// Arrange: custody-protected secrets (RecipientEnvelopeSecret, IssuanceSecret, HolderSeed, PublisherDerivationSeed, IdentitySigningKey, PostQuantumAnchorKey, WrappingKey), MemoryOnly cryptographic secrets (PieceGroupKey, DecryptedCredential), and VerificationSecret under member-disallowed and plan-disallowed policies.
/// Act: invoke accept_wallet_forms across each secret descriptor and policy combination.
/// Assert: forbidden secrets return ForbiddenSecretMaterialInWalletSlot with exact custody_class and material_kind, and policy-disallowed VerificationSecret returns SessionAuthSecretDisallowedByPolicy.
#[test]
fn refuses_forbidden_secret_material_and_disallowed_session_auth_secret() {
    // Arrange
    let deps = build_accept_wallet_forms_deps(AcceptWalletFormsDepsOverrides);
    let default_params =
        build_accept_wallet_forms_params(AcceptWalletFormsParamsOverrides::default());
    let forbidden_secrets = [
        (
            SecretFormDescriptor::RecipientEnvelopeSecret {
                declared_byte_length: 32,
            },
            SecretCustodyClass::CustodyProtected,
            SecretMaterialKind::RecipientEnvelopeSecret,
        ),
        (
            SecretFormDescriptor::IssuanceSecret {
                declared_byte_length: 32,
            },
            SecretCustodyClass::CustodyProtected,
            SecretMaterialKind::IssuanceSecret,
        ),
        (
            SecretFormDescriptor::HolderSeed {
                declared_byte_length: 32,
            },
            SecretCustodyClass::CustodyProtected,
            SecretMaterialKind::HolderSeed,
        ),
        (
            SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length: 32,
            },
            SecretCustodyClass::CustodyProtected,
            SecretMaterialKind::PublisherDerivationSeed,
        ),
        (
            SecretFormDescriptor::IdentitySigningKey {
                declared_byte_length: 32,
            },
            SecretCustodyClass::CustodyProtected,
            SecretMaterialKind::IdentitySigningKey,
        ),
        (
            SecretFormDescriptor::PostQuantumAnchorKey {
                declared_byte_length: 64,
            },
            SecretCustodyClass::CustodyProtected,
            SecretMaterialKind::PostQuantumAnchorKey,
        ),
        (
            SecretFormDescriptor::WrappingKey {
                declared_byte_length: 32,
            },
            SecretCustodyClass::CustodyProtected,
            SecretMaterialKind::WrappingKey,
        ),
        (
            SecretFormDescriptor::PieceGroupKey {
                declared_byte_length: 32,
            },
            SecretCustodyClass::MemoryOnly,
            SecretMaterialKind::PieceGroupKey,
        ),
        (
            SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: 64,
            },
            SecretCustodyClass::MemoryOnly,
            SecretMaterialKind::DecryptedCredential,
        ),
    ];

    let verification_secret = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 32,
    };
    let verification_payload =
        build_accept_wallet_forms_payload(AcceptWalletFormsPayloadOverrides {
            input_forms: Some(build_wallet_input_forms(WalletInputFormsOverrides {
                session_auth_secret_form: Some(Some(verification_secret)),
                ..WalletInputFormsOverrides::default()
            })),
        });
    let no_auth_decl =
        build_wallet_member_declaration(WalletMemberDeclarationConstructorParamsOverrides {
            session_auth_policy: Some(WalletSessionAuthPolicy::NoTransportAuthSecret),
            ..WalletMemberDeclarationConstructorParamsOverrides::default()
        });
    let no_auth_plan =
        build_wallet_stage_plan_params(WalletStagePlanParamsConstructorParamsOverrides {
            session_auth_policy: Some(WalletSessionAuthPolicy::NoTransportAuthSecret),
            ..WalletStagePlanParamsConstructorParamsOverrides::default()
        });

    // Act
    let forbidden_results: Vec<_> = forbidden_secrets
        .into_iter()
        .map(|(actual_form, custody_class, material_kind)| {
            let payload = build_accept_wallet_forms_payload(AcceptWalletFormsPayloadOverrides {
                input_forms: Some(build_wallet_input_forms(WalletInputFormsOverrides {
                    session_auth_secret_form: Some(Some(actual_form)),
                    ..WalletInputFormsOverrides::default()
                })),
            });
            (
                actual_form,
                custody_class,
                material_kind,
                accept_wallet_forms(&deps, default_params.clone(), payload),
            )
        })
        .collect();
    let member_disallowed = accept_wallet_forms(
        &deps,
        build_accept_wallet_forms_params(AcceptWalletFormsParamsOverrides {
            declaration: Some(no_auth_decl),
            ..AcceptWalletFormsParamsOverrides::default()
        }),
        verification_payload,
    );
    let plan_disallowed = accept_wallet_forms(
        &deps,
        build_accept_wallet_forms_params(AcceptWalletFormsParamsOverrides {
            plan_params: Some(no_auth_plan),
            ..AcceptWalletFormsParamsOverrides::default()
        }),
        verification_payload,
    );

    // Assert
    for (actual_form, custody_class, material_kind, res) in forbidden_results {
        assert_eq!(
            res,
            Err(
                WalletCompositionRefusal::ForbiddenSecretMaterialInWalletSlot {
                    custody_class,
                    material_kind,
                    actual_form,
                }
            )
        );
    }
    assert_eq!(
        member_disallowed,
        Err(
            WalletCompositionRefusal::SessionAuthSecretDisallowedByPolicy {
                member_policy: WalletSessionAuthPolicy::NoTransportAuthSecret,
                plan_policy: WalletSessionAuthPolicy::MemoryOnlyVerificationToken,
                actual_form: verification_secret,
            }
        )
    );
    assert_eq!(
        plan_disallowed,
        Err(
            WalletCompositionRefusal::SessionAuthSecretDisallowedByPolicy {
                member_policy: WalletSessionAuthPolicy::MemoryOnlyVerificationToken,
                plan_policy: WalletSessionAuthPolicy::NoTransportAuthSecret,
                actual_form: verification_secret,
            }
        )
    );
} // refuses_forbidden_secret_material_and_disallowed_session_auth_secret

/// Covers: IC-05@v3, IW-07@v3, BS32@v3, BRANCH-DECLARATION-RELATIONS-OR-INHERITANCE-INCOMPLETE@v3
/// Contract: accept_wallet_forms refuses member declarations omitting any mandatory WalletCrossSlotRelation or canonical WalletOutputInheritanceRule for the active operation and chain/action profile.
/// Arrange: declarations individually omitting each required WalletCrossSlotRelation on Base SignExplicitNonceIntent and Chain_PQ, plus declarations omitting a canonical WalletOutputInheritanceRule for SignExplicitNonceIntent and InspectActiveSession.
/// Act: invoke accept_wallet_forms for each incomplete declaration.
/// Assert: each returns MissingRequiredCrossSlotRelation or MissingOutputInheritanceRule identifying the exact missing item.
#[test]
fn refuses_incomplete_declaration_cross_slot_relations_and_inheritance_rules() {
    // Arrange
    let deps = build_accept_wallet_forms_deps(AcceptWalletFormsDepsOverrides);
    let payload = build_accept_wallet_forms_payload(AcceptWalletFormsPayloadOverrides::default());
    let base_required_relations = [
        WalletCrossSlotRelation::SessionAndRequestAgreeOnChainAndAccount,
        WalletCrossSlotRelation::SignerCommitmentAdmitsExpectedScheme,
        WalletCrossSlotRelation::TargetAndActionWithinHolderAccessScope,
        WalletCrossSlotRelation::SingleUseAndSecretSlotsEnforceSigningOnlyIsolation,
        WalletCrossSlotRelation::SignedIntentPreservesUnsignedFieldsUnchanged,
    ];
    let mut pq_relations: BTreeSet<WalletCrossSlotRelation> =
        WalletCrossSlotRelation::ALL.into_iter().collect();
    pq_relations.remove(&WalletCrossSlotRelation::ChainPqAndRotationEnforceMlDsa87Authority);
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
                required_cross_slot_relations: Some(pq_relations.clone()),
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
    let pq_payload = build_accept_wallet_forms_payload(AcceptWalletFormsPayloadOverrides {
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
    let rotation_scope = build_wallet_access_scope(WalletAccessScopeConstructorParamsOverrides {
        allowed_actions: Some(BTreeSet::from([IntentActionKind::RotatePqKeyCommitment])),
        ..WalletAccessScopeConstructorParamsOverrides::default()
    });
    let base_rotation_decl =
        build_wallet_member_declaration(WalletMemberDeclarationConstructorParamsOverrides {
            access_scope: Some(rotation_scope),
            supported_signing_schemes: Some(BTreeSet::from([SignatureSchemeId::MlDsa87])),
            accepted_pq_anchor_forms: Some(BTreeSet::from([
                PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
            ])),
            required_cross_slot_relations: Some(pq_relations),
            ..WalletMemberDeclarationConstructorParamsOverrides::default()
        });
    let base_rotation_plan =
        build_wallet_stage_plan_params(WalletStagePlanParamsConstructorParamsOverrides {
            allowed_actions: Some(BTreeSet::from([IntentActionKind::RotatePqKeyCommitment])),
            allowed_signing_schemes: Some(BTreeSet::from([SignatureSchemeId::MlDsa87])),
            pq_anchor_requirement: Some(WalletPqAnchorRequirement::RotationGuardedMlDsa87),
            ..WalletStagePlanParamsConstructorParamsOverrides::default()
        });
    let base_rotation_payload =
        build_accept_wallet_forms_payload(AcceptWalletFormsPayloadOverrides {
            input_forms: Some(build_wallet_input_forms(WalletInputFormsOverrides {
                pq_rotation_anchor_form: Some(Some(
                    PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                )),
                ..WalletInputFormsOverrides::default()
            })),
        });
    let inspect_only_rules =
        WalletOutputSlotInheritance::rules_for_operation(WalletOperationKind::InspectActiveSession);
    let incomplete_sign_decl =
        build_wallet_member_declaration(WalletMemberDeclarationConstructorParamsOverrides {
            output_inheritance_rules: Some(inspect_only_rules.clone()),
            ..WalletMemberDeclarationConstructorParamsOverrides::default()
        });
    let mut incomplete_inspect_rules = inspect_only_rules;
    let omitted_inspect_rule = WalletOutputSlotInheritance::canonical().verified_session_member;
    incomplete_inspect_rules.remove(&omitted_inspect_rule);
    let incomplete_inspect_decl =
        build_wallet_member_declaration(WalletMemberDeclarationConstructorParamsOverrides {
            output_inheritance_rules: Some(incomplete_inspect_rules),
            ..WalletMemberDeclarationConstructorParamsOverrides::default()
        });
    let inspect_plan =
        build_wallet_stage_plan_params(WalletStagePlanParamsConstructorParamsOverrides {
            operation: Some(WalletOperationKind::InspectActiveSession),
            expected_signing_request_form: Some(None),
            ..WalletStagePlanParamsConstructorParamsOverrides::default()
        });
    let inspect_payload = build_accept_wallet_forms_payload(AcceptWalletFormsPayloadOverrides {
        input_forms: Some(build_wallet_input_forms(WalletInputFormsOverrides {
            operation: Some(WalletOperationKind::InspectActiveSession),
            signing_request_form: Some(None),
            ..WalletInputFormsOverrides::default()
        })),
    });

    // Act
    let base_relation_results: Vec<_> = base_required_relations
        .into_iter()
        .map(|omitted| {
            let mut relations: BTreeSet<WalletCrossSlotRelation> =
                WalletCrossSlotRelation::ALL.into_iter().collect();
            relations.remove(&omitted);
            let decl = build_wallet_member_declaration(
                WalletMemberDeclarationConstructorParamsOverrides {
                    required_cross_slot_relations: Some(relations),
                    ..WalletMemberDeclarationConstructorParamsOverrides::default()
                },
            );
            let res = accept_wallet_forms(
                &deps,
                build_accept_wallet_forms_params(AcceptWalletFormsParamsOverrides {
                    declaration: Some(decl),
                    ..AcceptWalletFormsParamsOverrides::default()
                }),
                payload,
            );
            (omitted, res)
        })
        .collect();
    let pq_missing_rel = accept_wallet_forms(&deps, pq_params, pq_payload);
    let base_rotation_missing_rel = accept_wallet_forms(
        &deps,
        build_accept_wallet_forms_params(AcceptWalletFormsParamsOverrides {
            declaration: Some(base_rotation_decl),
            plan_params: Some(base_rotation_plan),
            ..AcceptWalletFormsParamsOverrides::default()
        }),
        base_rotation_payload,
    );
    let missing_sign_rule = accept_wallet_forms(
        &deps,
        build_accept_wallet_forms_params(AcceptWalletFormsParamsOverrides {
            declaration: Some(incomplete_sign_decl),
            ..AcceptWalletFormsParamsOverrides::default()
        }),
        payload,
    );
    let missing_inspect_rule = accept_wallet_forms(
        &deps,
        build_accept_wallet_forms_params(AcceptWalletFormsParamsOverrides {
            declaration: Some(incomplete_inspect_decl),
            plan_params: Some(inspect_plan),
            ..AcceptWalletFormsParamsOverrides::default()
        }),
        inspect_payload,
    );

    // Assert
    for (omitted, res) in base_relation_results {
        assert_eq!(
            res,
            Err(WalletCompositionRefusal::MissingRequiredCrossSlotRelation {
                operation: WalletOperationKind::SignExplicitNonceIntent,
                missing_relation: omitted,
            })
        );
    }
    assert_eq!(
        pq_missing_rel,
        Err(WalletCompositionRefusal::MissingRequiredCrossSlotRelation {
            operation: WalletOperationKind::InspectActiveSession,
            missing_relation: WalletCrossSlotRelation::ChainPqAndRotationEnforceMlDsa87Authority,
        })
    );
    assert_eq!(
        base_rotation_missing_rel,
        Err(WalletCompositionRefusal::MissingRequiredCrossSlotRelation {
            operation: WalletOperationKind::SignExplicitNonceIntent,
            missing_relation: WalletCrossSlotRelation::ChainPqAndRotationEnforceMlDsa87Authority,
        })
    );
    assert_eq!(
        missing_sign_rule,
        Err(WalletCompositionRefusal::MissingOutputInheritanceRule {
            operation: WalletOperationKind::SignExplicitNonceIntent,
            missing_rule: WalletOutputSlotInheritance::canonical().signed_intent_namespace,
        })
    );
    assert_eq!(
        missing_inspect_rule,
        Err(WalletCompositionRefusal::MissingOutputInheritanceRule {
            operation: WalletOperationKind::InspectActiveSession,
            missing_rule: omitted_inspect_rule,
        })
    );
} // refuses_incomplete_declaration_cross_slot_relations_and_inheritance_rules
