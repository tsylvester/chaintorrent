//! Unit tests covering every input-form and output-form invariant refusal in [`super::ClaimStageMemberDeclaration::try_new`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseScope,
};
use protocol_products::delivery_statements::DeliveryPurpose;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, IntervalIndexFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentActionKind, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};
use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleRootForm};

use super::interface::{
    ClaimStageDeclarationError, ClaimStageInputFormDescriptor, ClaimStageInputSlot,
    ClaimStageMemberDeclaration, ClaimStageOperation, ClaimStageOutputFormDescriptor,
    ClaimStageOutputSlot, IssuanceHandoverPolicy,
};
use super::mock::{
    ClaimStageMemberDeclarationConstructorParamsOverrides,
    build_claim_stage_member_declaration_constructor_params,
};

/// Covers: PC-03, PC-06, X33, BRANCH-DECLARATION-INPUT-FORM-INVARIANT-REFUSED
/// Contract: ClaimStageMemberDeclaration::try_new refuses non-ML-DSA-87 claimant anchors, wrong replay keying modes, wrong single-use material kinds, non-ClaimSet voucher roots, mismatched intent CAIP-2 namespaces, and mismatched intent action kinds.
/// Arrange: valid ClaimEscrow constructor params with each anchor, voucher, and intent invariant independently violated.
/// Act: invoke ClaimStageMemberDeclaration::try_new on each corrupted descriptor fixture.
/// Assert: every call fails with its exact anchor, voucher, or intent invariant ClaimStageDeclarationError variant.
#[test]
fn member_declaration_refuses_anchor_voucher_and_intent_form_invariant_violations() {
    // Arrange
    let default_inputs =
        build_claim_stage_member_declaration_constructor_params(Default::default())
            .accepted_input_forms;

    let ClaimStageInputFormDescriptor::ClaimantPqAnchor {
        pq_commitment_form, ..
    } = *default_inputs[&ClaimStageInputSlot::ClaimantPqAnchor]
        .iter()
        .next()
        .expect("canonical anchor form present")
    else {
        panic!("expected ClaimantPqAnchor variant");
    };
    let ClaimStageInputFormDescriptor::Voucher {
        voucher_form,
        proof_class,
        replay_mode,
        claim_set_root_form,
        single_use_material_kind,
    } = *default_inputs[&ClaimStageInputSlot::Voucher]
        .iter()
        .next()
        .expect("canonical voucher form present")
    else {
        panic!("expected Voucher variant");
    };
    let ClaimStageInputFormDescriptor::Intent {
        intent_form,
        caip2_namespace,
        action_kind,
        replay_mode: intent_replay,
        single_use_material_kind: intent_material,
    } = *default_inputs[&ClaimStageInputSlot::Intent]
        .iter()
        .next()
        .expect("canonical intent form present")
    else {
        panic!("expected Intent variant");
    };
    let bad_root = MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::EvmAbi,
    };
    let cases = [
        (
            "BRANCH-DECLARATION-INPUT-FORM-INVARIANT-REFUSED: non-ML-DSA-87 anchor",
            ClaimStageInputSlot::ClaimantPqAnchor,
            ClaimStageInputFormDescriptor::ClaimantPqAnchor {
                pq_commitment_form,
                signer_scheme: SignatureSchemeId::Ed25519,
            },
            ClaimStageDeclarationError::NonMlDsa87ClaimantAnchor {
                actual_scheme: SignatureSchemeId::Ed25519,
            },
        ),
        (
            "BRANCH-DECLARATION-INPUT-FORM-INVARIANT-REFUSED: voucher wrong replay mode",
            ClaimStageInputSlot::Voucher,
            ClaimStageInputFormDescriptor::Voucher {
                voucher_form,
                proof_class,
                replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
                claim_set_root_form,
                single_use_material_kind,
            },
            ClaimStageDeclarationError::InvalidReplayKeyingMode {
                slot: ClaimStageInputSlot::Voucher,
                actual_mode: ReplayKeyingModeIdentifier::IntentCounter,
            },
        ),
        (
            "BRANCH-DECLARATION-INPUT-FORM-INVARIANT-REFUSED: voucher wrong material kind",
            ClaimStageInputSlot::Voucher,
            ClaimStageInputFormDescriptor::Voucher {
                voucher_form,
                proof_class,
                replay_mode,
                claim_set_root_form,
                single_use_material_kind: PublicSingleUseMaterialKind::SignedIntent,
            },
            ClaimStageDeclarationError::InvalidSingleUseMaterialKind {
                slot: ClaimStageInputSlot::Voucher,
                actual_kind: PublicSingleUseMaterialKind::SignedIntent,
            },
        ),
        (
            "BRANCH-DECLARATION-INPUT-FORM-INVARIANT-REFUSED: voucher non-ClaimSet root",
            ClaimStageInputSlot::Voucher,
            ClaimStageInputFormDescriptor::Voucher {
                voucher_form,
                proof_class,
                replay_mode,
                claim_set_root_form: bad_root,
                single_use_material_kind,
            },
            ClaimStageDeclarationError::InvalidClaimSetRootForm {
                actual_form: bad_root,
            },
        ),
        (
            "BRANCH-DECLARATION-INPUT-FORM-INVARIANT-REFUSED: intent wrong replay mode",
            ClaimStageInputSlot::Intent,
            ClaimStageInputFormDescriptor::Intent {
                intent_form,
                caip2_namespace,
                action_kind,
                replay_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
                single_use_material_kind: intent_material,
            },
            ClaimStageDeclarationError::InvalidReplayKeyingMode {
                slot: ClaimStageInputSlot::Intent,
                actual_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
            },
        ),
        (
            "BRANCH-DECLARATION-INPUT-FORM-INVARIANT-REFUSED: intent wrong material kind",
            ClaimStageInputSlot::Intent,
            ClaimStageInputFormDescriptor::Intent {
                intent_form,
                caip2_namespace,
                action_kind,
                replay_mode: intent_replay,
                single_use_material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
            },
            ClaimStageDeclarationError::InvalidSingleUseMaterialKind {
                slot: ClaimStageInputSlot::Intent,
                actual_kind: PublicSingleUseMaterialKind::ClaimVoucher,
            },
        ),
        (
            "BRANCH-DECLARATION-INPUT-FORM-INVARIANT-REFUSED: intent namespace mismatch",
            ClaimStageInputSlot::Intent,
            ClaimStageInputFormDescriptor::Intent {
                intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
                caip2_namespace: Caip2ChainNamespace::Eip155,
                action_kind,
                replay_mode: intent_replay,
                single_use_material_kind: intent_material,
            },
            ClaimStageDeclarationError::IntentNamespaceMismatch {
                intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
                caip2_namespace: Caip2ChainNamespace::Eip155,
            },
        ),
        (
            "BRANCH-DECLARATION-INPUT-FORM-INVARIANT-REFUSED: intent action mismatch",
            ClaimStageInputSlot::Intent,
            ClaimStageInputFormDescriptor::Intent {
                intent_form,
                caip2_namespace,
                action_kind: IntentActionKind::AddSidecar,
                replay_mode: intent_replay,
                single_use_material_kind: intent_material,
            },
            ClaimStageDeclarationError::IntentActionMismatch {
                operation: ClaimStageOperation::ClaimEscrow,
                actual_action: IntentActionKind::AddSidecar,
            },
        ),
    ];

    let case_fixtures: Vec<_> = cases
        .into_iter()
        .map(|(case, slot, bad_form, expected)| {
            let mut mutated_inputs = default_inputs.clone();
            mutated_inputs.insert(slot, BTreeSet::from([bad_form]));
            let params = build_claim_stage_member_declaration_constructor_params(
                ClaimStageMemberDeclarationConstructorParamsOverrides {
                    accepted_input_forms: Some(mutated_inputs),
                    ..Default::default()
                },
            );
            (case, params, expected)
        })
        .collect();

    // Act
    let outcomes: Vec<_> = case_fixtures
        .into_iter()
        .map(|(case, params, expected)| {
            (case, ClaimStageMemberDeclaration::try_new(params), expected)
        })
        .collect();

    // Assert
    for (case, actual, expected) in outcomes {
        assert_eq!(actual, Err(expected), "{case}");
    }
} // member_declaration_refuses_anchor_voucher_and_intent_form_invariant_violations

/// Covers: CD-06, PC-05, LC-09, BRANCH-DECLARATION-INPUT-FORM-INVARIANT-REFUSED, BRANCH-DECLARATION-OUTPUT-FORM-INVARIANT-REFUSED
/// Contract: ClaimStageMemberDeclaration::try_new refuses invalid HandoverSecret custody/material/scope fields, mismatched SuccessorDeployment single-use form, invalid ReplacementDelivery purpose/interval, and invalid HandoverAcceptance policy or custody mode.
/// Arrange: valid ClaimEscrow, PublishSuccessor, and ReplaceCredential params with each handover, successor, replacement, and handover-acceptance invariant independently violated.
/// Act: invoke ClaimStageMemberDeclaration::try_new on each corrupted descriptor fixture.
/// Assert: every call fails with its exact ClaimStageDeclarationError variant.
#[test]
fn member_declaration_refuses_handover_successor_replacement_and_output_invariant_violations() {
    // Arrange
    let default_claim = build_claim_stage_member_declaration_constructor_params(Default::default());
    let default_claim_inputs = default_claim.accepted_input_forms;
    let default_claim_outputs = default_claim.emitted_output_forms;

    let ClaimStageInputFormDescriptor::HandoverSecret {
        issuance_secret_form,
        secret_material_kind,
        secret_custody_class,
        single_use_scope,
        handover_envelope_form,
    } = *default_claim_inputs[&ClaimStageInputSlot::HandoverSecret]
        .iter()
        .next()
        .expect("canonical handover secret form present")
    else {
        panic!("expected HandoverSecret variant");
    };

    let mut bad_secret_kind_inputs = default_claim_inputs.clone();
    bad_secret_kind_inputs.insert(
        ClaimStageInputSlot::HandoverSecret,
        BTreeSet::from([ClaimStageInputFormDescriptor::HandoverSecret {
            issuance_secret_form,
            secret_material_kind: SecretMaterialKind::PieceGroupKey,
            secret_custody_class,
            single_use_scope,
            handover_envelope_form,
        }]),
    );
    let bad_secret_kind = build_claim_stage_member_declaration_constructor_params(
        ClaimStageMemberDeclarationConstructorParamsOverrides {
            accepted_input_forms: Some(bad_secret_kind_inputs),
            ..Default::default()
        },
    );

    let mut bad_secret_custody_inputs = default_claim_inputs.clone();
    bad_secret_custody_inputs.insert(
        ClaimStageInputSlot::HandoverSecret,
        BTreeSet::from([ClaimStageInputFormDescriptor::HandoverSecret {
            issuance_secret_form,
            secret_material_kind,
            secret_custody_class: SecretCustodyClass::MemoryOnly,
            single_use_scope,
            handover_envelope_form,
        }]),
    );
    let bad_secret_custody = build_claim_stage_member_declaration_constructor_params(
        ClaimStageMemberDeclarationConstructorParamsOverrides {
            accepted_input_forms: Some(bad_secret_custody_inputs),
            ..Default::default()
        },
    );

    let mut bad_secret_scope_inputs = default_claim_inputs;
    bad_secret_scope_inputs.insert(
        ClaimStageInputSlot::HandoverSecret,
        BTreeSet::from([ClaimStageInputFormDescriptor::HandoverSecret {
            issuance_secret_form,
            secret_material_kind,
            secret_custody_class,
            single_use_scope: SingleUseScope::EntitlementScope,
            handover_envelope_form,
        }]),
    );
    let bad_secret_scope = build_claim_stage_member_declaration_constructor_params(
        ClaimStageMemberDeclarationConstructorParamsOverrides {
            accepted_input_forms: Some(bad_secret_scope_inputs),
            ..Default::default()
        },
    );

    let ClaimStageOutputFormDescriptor::HandoverAcceptance {
        issuance_secret_form: out_secret_form,
        handover_policy,
        envelope_algebra,
        custody_mode,
    } = *default_claim_outputs[&ClaimStageOutputSlot::HandoverAcceptance]
        .iter()
        .next()
        .expect("canonical handover acceptance present")
    else {
        panic!("expected HandoverAcceptance variant");
    };

    let mut bad_acceptance_policy_outputs = default_claim_outputs.clone();
    bad_acceptance_policy_outputs.insert(
        ClaimStageOutputSlot::HandoverAcceptance,
        BTreeSet::from([ClaimStageOutputFormDescriptor::HandoverAcceptance {
            issuance_secret_form: out_secret_form,
            handover_policy: IssuanceHandoverPolicy::None,
            envelope_algebra,
            custody_mode,
        }]),
    );
    let bad_acceptance_policy = build_claim_stage_member_declaration_constructor_params(
        ClaimStageMemberDeclarationConstructorParamsOverrides {
            emitted_output_forms: Some(bad_acceptance_policy_outputs),
            ..Default::default()
        },
    );

    let mut bad_acceptance_custody_outputs = default_claim_outputs;
    bad_acceptance_custody_outputs.insert(
        ClaimStageOutputSlot::HandoverAcceptance,
        BTreeSet::from([ClaimStageOutputFormDescriptor::HandoverAcceptance {
            issuance_secret_form: out_secret_form,
            handover_policy,
            envelope_algebra,
            custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        }]),
    );
    let bad_acceptance_custody = build_claim_stage_member_declaration_constructor_params(
        ClaimStageMemberDeclarationConstructorParamsOverrides {
            emitted_output_forms: Some(bad_acceptance_custody_outputs),
            ..Default::default()
        },
    );

    let mut bad_successor_inputs = build_claim_stage_member_declaration_constructor_params(
        ClaimStageMemberDeclarationConstructorParamsOverrides {
            operation: Some(ClaimStageOperation::PublishSuccessor),
            ..Default::default()
        },
    )
    .accepted_input_forms;
    let ClaimStageInputFormDescriptor::SuccessorDeployment {
        deployment_id_form,
        piece_geometry_form,
        piece_group_key_form,
        content_terms_form,
        ciphertext_locator_form,
        settlement_tier,
        ..
    } = *bad_successor_inputs[&ClaimStageInputSlot::SuccessorDeployment]
        .iter()
        .next()
        .expect("canonical successor deployment present")
    else {
        panic!("expected SuccessorDeployment variant");
    };
    let wrong_single_use = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::PieceGroupKey {
            declared_byte_length: 32,
        },
    };
    bad_successor_inputs.insert(
        ClaimStageInputSlot::SuccessorDeployment,
        BTreeSet::from([ClaimStageInputFormDescriptor::SuccessorDeployment {
            deployment_id_form,
            deployment_id_single_use: wrong_single_use,
            piece_geometry_form,
            piece_group_key_form,
            content_terms_form,
            ciphertext_locator_form,
            settlement_tier,
        }]),
    );
    let bad_successor = build_claim_stage_member_declaration_constructor_params(
        ClaimStageMemberDeclarationConstructorParamsOverrides {
            operation: Some(ClaimStageOperation::PublishSuccessor),
            accepted_input_forms: Some(bad_successor_inputs),
            ..Default::default()
        },
    );

    let default_replace_inputs = build_claim_stage_member_declaration_constructor_params(
        ClaimStageMemberDeclarationConstructorParamsOverrides {
            operation: Some(ClaimStageOperation::ReplaceCredential),
            ..Default::default()
        },
    )
    .accepted_input_forms;
    let ClaimStageInputFormDescriptor::ReplacementDelivery {
        statement_form,
        proof_form,
        envelope_form,
        wrap_coins_form,
        witness_form,
        credential_form,
        entitlement_form,
        interval_form,
        purpose,
    } = *default_replace_inputs[&ClaimStageInputSlot::ReplacementDelivery]
        .iter()
        .next()
        .expect("canonical replacement delivery present")
    else {
        panic!("expected ReplacementDelivery variant");
    };

    let mut bad_replace_purpose_inputs = default_replace_inputs.clone();
    bad_replace_purpose_inputs.insert(
        ClaimStageInputSlot::ReplacementDelivery,
        BTreeSet::from([ClaimStageInputFormDescriptor::ReplacementDelivery {
            statement_form,
            proof_form,
            envelope_form,
            wrap_coins_form,
            witness_form,
            credential_form,
            entitlement_form,
            interval_form,
            purpose: DeliveryPurpose::Mint,
        }]),
    );
    let bad_replace_purpose = build_claim_stage_member_declaration_constructor_params(
        ClaimStageMemberDeclarationConstructorParamsOverrides {
            operation: Some(ClaimStageOperation::ReplaceCredential),
            accepted_input_forms: Some(bad_replace_purpose_inputs),
            ..Default::default()
        },
    );

    let mut bad_replace_interval_inputs = default_replace_inputs;
    bad_replace_interval_inputs.insert(
        ClaimStageInputSlot::ReplacementDelivery,
        BTreeSet::from([ClaimStageInputFormDescriptor::ReplacementDelivery {
            statement_form,
            proof_form,
            envelope_form,
            wrap_coins_form,
            witness_form,
            credential_form,
            entitlement_form,
            interval_form: IntervalIndexFormDescriptor::GenesisZero,
            purpose,
        }]),
    );
    let bad_replace_interval = build_claim_stage_member_declaration_constructor_params(
        ClaimStageMemberDeclarationConstructorParamsOverrides {
            operation: Some(ClaimStageOperation::ReplaceCredential),
            accepted_input_forms: Some(bad_replace_interval_inputs),
            ..Default::default()
        },
    );

    // Act
    let bad_secret_kind_result = ClaimStageMemberDeclaration::try_new(bad_secret_kind);
    let bad_secret_custody_result = ClaimStageMemberDeclaration::try_new(bad_secret_custody);
    let bad_secret_scope_result = ClaimStageMemberDeclaration::try_new(bad_secret_scope);
    let bad_acceptance_policy_result = ClaimStageMemberDeclaration::try_new(bad_acceptance_policy);
    let bad_acceptance_custody_result =
        ClaimStageMemberDeclaration::try_new(bad_acceptance_custody);
    let bad_successor_result = ClaimStageMemberDeclaration::try_new(bad_successor);
    let bad_replace_purpose_result = ClaimStageMemberDeclaration::try_new(bad_replace_purpose);
    let bad_replace_interval_result = ClaimStageMemberDeclaration::try_new(bad_replace_interval);

    // Assert
    assert_eq!(
        bad_secret_kind_result,
        Err(
            ClaimStageDeclarationError::InvalidHandoverSecretMaterialKind {
                actual_kind: SecretMaterialKind::PieceGroupKey,
            }
        )
    );
    assert_eq!(
        bad_secret_custody_result,
        Err(
            ClaimStageDeclarationError::InvalidHandoverSecretCustodyClass {
                actual_class: SecretCustodyClass::MemoryOnly,
            }
        )
    );
    assert_eq!(
        bad_secret_scope_result,
        Err(ClaimStageDeclarationError::InvalidHandoverSingleUseScope {
            actual_scope: SingleUseScope::EntitlementScope,
        })
    );
    assert_eq!(
        bad_acceptance_policy_result,
        Err(
            ClaimStageDeclarationError::InvalidHandoverAcceptancePolicy {
                actual_policy: IssuanceHandoverPolicy::None,
            }
        )
    );
    assert_eq!(
        bad_acceptance_custody_result,
        Err(
            ClaimStageDeclarationError::InvalidHandoverAcceptanceCustodyMode {
                actual_mode: OutputSlotCustodyMode::PublicMultiUse,
            }
        )
    );
    assert_eq!(
        bad_successor_result,
        Err(
            ClaimStageDeclarationError::DeploymentIdSingleUseFormMismatch {
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                actual_form: wrong_single_use,
            }
        )
    );
    assert_eq!(
        bad_replace_purpose_result,
        Err(
            ClaimStageDeclarationError::InvalidReplacementDeliveryPurpose {
                actual_purpose: DeliveryPurpose::Mint,
            }
        )
    );
    assert_eq!(
        bad_replace_interval_result,
        Err(ClaimStageDeclarationError::InvalidReplacementIntervalForm {
            actual_form: IntervalIndexFormDescriptor::GenesisZero,
        })
    );
} // member_declaration_refuses_handover_successor_replacement_and_output_invariant_violations
