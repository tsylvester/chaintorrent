//! Unit tests for static side-effect classification and member declaration construction in [`super`].

use identity_stage_port::declaration::{
    CompensableRefusalProfile, IdentityCustodyCapability, IdentityDeviceRole,
    IdentitySigningOrigin, IdentityStageCrashRepetitionBehavior, IdentityStageCrossSlotRelation,
    IdentityStageDeclarationError, IdentityStageFinalityDeclaration,
    IdentityStageInnerFamilySelection, IdentityStageIrreversibleEffectDeclaration,
    IdentityStageOperationKind, IdentityStageSideEffectDeclaration, IdentitySubmissionMode,
};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor,
};

use super::{
    ACCOUNT_LIFECYCLE_ACCEPTED_HANDSHAKE_FORMS, ACCOUNT_LIFECYCLE_ACCEPTED_PAIRWISE_POP_FORMS,
    ACCOUNT_LIFECYCLE_ACCEPTED_PAIRWISE_PUBLIC_KEY_FORMS,
    ACCOUNT_LIFECYCLE_ACCEPTED_PAIRWISE_WRAP_COINS_FORMS,
    ACCOUNT_LIFECYCLE_ACCEPTED_RECIPIENT_POP_FORMS,
    ACCOUNT_LIFECYCLE_ACCEPTED_RECIPIENT_PUBLIC_KEY_FORMS, ACCOUNT_LIFECYCLE_CHAIN_FORM_COUNT,
    ACCOUNT_LIFECYCLE_CROSS_SLOT_RELATION_COUNT, ACCOUNT_LIFECYCLE_CUSTODY_CAPABILITY_COUNT,
    ACCOUNT_LIFECYCLE_DEVICE_ROLE_COUNT, ACCOUNT_LIFECYCLE_DID_ANCHOR_FORM_COUNT,
    ACCOUNT_LIFECYCLE_HANDSHAKE_FORM_COUNT, ACCOUNT_LIFECYCLE_IDENTIFIER,
    ACCOUNT_LIFECYCLE_INNER_FAMILY_COUNT, ACCOUNT_LIFECYCLE_INTENT_FORM_COUNT,
    ACCOUNT_LIFECYCLE_OPERATION_COUNT, ACCOUNT_LIFECYCLE_PAIRWISE_ENVELOPE_FORM_COUNT,
    ACCOUNT_LIFECYCLE_PQ_COMMITMENT_FORM_COUNT, ACCOUNT_LIFECYCLE_RECIPIENT_ENVELOPE_FORM_COUNT,
    ACCOUNT_LIFECYCLE_SIGNING_ORIGIN_COUNT, ACCOUNT_LIFECYCLE_SUBMISSION_MODE_COUNT,
    account_lifecycle_member_declaration, account_lifecycle_side_effect_for_operation,
};

/// Covers: IW-02, IW-04, BRANCH-SIDE-EFFECT-UPGRADE-CUSTODY-COMPENSABLE
/// Contract: account_lifecycle_side_effect_for_operation classifies UpgradeCustodyInPlace as Irreversible with Compensable(RefusesAfterOwnEffect) finality and DeduplicatedByServiceIdentity crash repetition.
/// Arrange: IdentityStageOperationKind::UpgradeCustodyInPlace.
/// Act: invoke account_lifecycle_side_effect_for_operation.
/// Assert: returned declaration equals Irreversible(Compensable(RefusesAfterOwnEffect), DeduplicatedByServiceIdentity) with finalizer and compensation required.
#[test]
fn side_effect_for_upgrade_custody_is_compensable_refuses_after_own_effect() {
    // Arrange
    let op = IdentityStageOperationKind::UpgradeCustodyInPlace;

    // Act
    let decl = account_lifecycle_side_effect_for_operation(op);

    // Assert
    assert_eq!(
        decl,
        IdentityStageSideEffectDeclaration::Irreversible(
            IdentityStageIrreversibleEffectDeclaration {
                finality: IdentityStageFinalityDeclaration::Compensable(
                    CompensableRefusalProfile::RefusesAfterOwnEffect,
                ),
                crash_repetition:
                    IdentityStageCrashRepetitionBehavior::DeduplicatedByServiceIdentity,
            }
        )
    );
    assert!(decl.performs_irreversible_effect());
    assert!(decl.can_refuse_after_admission());
    assert!(decl.can_refuse_after_own_effect());
} // side_effect_for_upgrade_custody_is_compensable_refuses_after_own_effect

/// Covers: IW-01, IW-03, IW-05, IW-06, IW-07, EC-04, LC-13, X33, BRANCH-SIDE-EFFECT-RESUMABLE-OPERATIONS
/// Contract: account_lifecycle_side_effect_for_operation classifies all 10 non-upgrade operations as Irreversible with Resumable { can_refuse_after_admission: true } and DeduplicatedByServiceIdentity.
/// Arrange: the 10 closed IdentityStageOperationKind variants other than UpgradeCustodyInPlace.
/// Act: invoke account_lifecycle_side_effect_for_operation on every variant in the slice.
/// Assert: all 10 variants equal Irreversible(Resumable { can_refuse_after_admission: true }, DeduplicatedByServiceIdentity) with zero post-own-effect refusal.
#[test]
fn side_effect_for_remaining_ten_operations_is_resumable_deduplicated() {
    // Arrange
    let ops = [
        IdentityStageOperationKind::BindIdentity,
        IdentityStageOperationKind::RegisterEnvelopeKeys,
        IdentityStageOperationKind::RotatePqKeyCommitment,
        IdentityStageOperationKind::CoordinateQ17gPairing,
        IdentityStageOperationKind::AdmitDevice,
        IdentityStageOperationKind::RescopeDevice,
        IdentityStageOperationKind::RevokeDevice,
        IdentityStageOperationKind::PurgeRevokedDeviceLocalState,
        IdentityStageOperationKind::RecoverIdentity,
        IdentityStageOperationKind::RotateAuthority,
    ];
    let expected = IdentityStageSideEffectDeclaration::Irreversible(
        IdentityStageIrreversibleEffectDeclaration {
            finality: IdentityStageFinalityDeclaration::Resumable {
                can_refuse_after_admission: true,
            },
            crash_repetition: IdentityStageCrashRepetitionBehavior::DeduplicatedByServiceIdentity,
        },
    );

    // Act
    let declarations: Vec<IdentityStageSideEffectDeclaration> = ops
        .into_iter()
        .map(account_lifecycle_side_effect_for_operation)
        .collect();

    // Assert
    assert_eq!(declarations.len(), 10);
    for decl in declarations {
        assert_eq!(decl, expected);
        assert!(decl.performs_irreversible_effect());
        assert!(decl.can_refuse_after_admission());
        assert!(!decl.can_refuse_after_own_effect());
    }
} // side_effect_for_remaining_ten_operations_is_resumable_deduplicated

/// Covers: IC-05, IW-01, IW-02, IW-03, IW-05, IW-07, LC-13, X33, BRANCH-ACCOUNT-LIFECYCLE-DECLARATION-CONSTRUCT
/// Contract: account_lifecycle_member_declaration seals all 17 non-empty BTreeSet fields matching declared constants, excludes AnySchemeSigner, segregates recipient and pairwise envelope slots, and maps all 11 operations to their static side-effect declarations.
/// Arrange: expected cardinality constants and member identifier ACCOUNT_LIFECYCLE_IDENTIFIER.
/// Act: call account_lifecycle_member_declaration().
/// Assert: returns Ok with exact identifier, all 17 set cardinalities and contents, AnySchemeSigner absent, recipient/pairwise disjointness, and exact operation_side_effects for all 11 operations.
#[test]
fn member_declaration_populates_all_seventeen_sets_and_side_effects()
-> Result<(), IdentityStageDeclarationError> {
    // Arrange
    let expected_identifier = ACCOUNT_LIFECYCLE_IDENTIFIER;

    // Act
    let decl = account_lifecycle_member_declaration()?;

    // Assert
    assert_eq!(decl.identifier(), expected_identifier);
    assert_eq!(
        decl.accepted_operations().len(),
        ACCOUNT_LIFECYCLE_OPERATION_COUNT
    );
    assert_eq!(
        decl.accepted_operations(),
        &IdentityStageOperationKind::ALL.into_iter().collect()
    );
    assert_eq!(
        decl.accepted_chain_forms().len(),
        ACCOUNT_LIFECYCLE_CHAIN_FORM_COUNT
    );
    assert_eq!(
        decl.accepted_chain_forms(),
        &SuiteChainFormsIdentifier::ALL.into_iter().collect()
    );
    assert_eq!(
        decl.accepted_intent_forms().len(),
        ACCOUNT_LIFECYCLE_INTENT_FORM_COUNT
    );
    assert_eq!(
        decl.accepted_intent_forms(),
        &SignedIntentFormDescriptor::ALL.into_iter().collect()
    );
    assert_eq!(
        decl.accepted_handshake_forms().len(),
        ACCOUNT_LIFECYCLE_HANDSHAKE_FORM_COUNT
    );
    assert_eq!(
        decl.accepted_handshake_forms(),
        &ACCOUNT_LIFECYCLE_ACCEPTED_HANDSHAKE_FORMS
            .into_iter()
            .collect()
    );
    assert!(
        !decl
            .accepted_handshake_forms()
            .contains(&HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner)
    );
    assert_eq!(
        decl.accepted_pq_commitment_forms().len(),
        ACCOUNT_LIFECYCLE_PQ_COMMITMENT_FORM_COUNT
    );
    assert_eq!(
        decl.accepted_pq_commitment_forms(),
        &PqKeyCommitmentFormDescriptor::ALL.into_iter().collect()
    );
    assert_eq!(
        decl.accepted_did_anchor_forms().len(),
        ACCOUNT_LIFECYCLE_DID_ANCHOR_FORM_COUNT
    );
    assert_eq!(
        decl.accepted_did_anchor_forms(),
        &DidDocumentAnchorFormDescriptor::ALL.into_iter().collect()
    );
    assert_eq!(
        decl.accepted_recipient_envelope_public_key_forms().len(),
        ACCOUNT_LIFECYCLE_RECIPIENT_ENVELOPE_FORM_COUNT
    );
    assert_eq!(
        decl.accepted_recipient_envelope_public_key_forms(),
        &ACCOUNT_LIFECYCLE_ACCEPTED_RECIPIENT_PUBLIC_KEY_FORMS
            .into_iter()
            .collect()
    );
    assert_eq!(
        decl.accepted_recipient_pop_forms().len(),
        ACCOUNT_LIFECYCLE_RECIPIENT_ENVELOPE_FORM_COUNT
    );
    assert_eq!(
        decl.accepted_recipient_pop_forms(),
        &ACCOUNT_LIFECYCLE_ACCEPTED_RECIPIENT_POP_FORMS
            .into_iter()
            .collect()
    );
    assert_eq!(
        decl.accepted_pairwise_public_key_forms().len(),
        ACCOUNT_LIFECYCLE_PAIRWISE_ENVELOPE_FORM_COUNT
    );
    assert_eq!(
        decl.accepted_pairwise_public_key_forms(),
        &ACCOUNT_LIFECYCLE_ACCEPTED_PAIRWISE_PUBLIC_KEY_FORMS
            .into_iter()
            .collect()
    );
    assert_eq!(
        decl.accepted_pairwise_pop_forms().len(),
        ACCOUNT_LIFECYCLE_PAIRWISE_ENVELOPE_FORM_COUNT
    );
    assert_eq!(
        decl.accepted_pairwise_pop_forms(),
        &ACCOUNT_LIFECYCLE_ACCEPTED_PAIRWISE_POP_FORMS
            .into_iter()
            .collect()
    );
    assert_eq!(
        decl.accepted_pairwise_wrap_coins_forms().len(),
        ACCOUNT_LIFECYCLE_PAIRWISE_ENVELOPE_FORM_COUNT
    );
    assert_eq!(
        decl.accepted_pairwise_wrap_coins_forms(),
        &ACCOUNT_LIFECYCLE_ACCEPTED_PAIRWISE_WRAP_COINS_FORMS
            .into_iter()
            .collect()
    );
    assert!(
        decl.accepted_recipient_envelope_public_key_forms()
            .is_disjoint(decl.accepted_pairwise_public_key_forms())
    );
    assert!(
        decl.accepted_recipient_pop_forms()
            .is_disjoint(decl.accepted_pairwise_pop_forms())
    );
    assert_eq!(
        decl.accepted_signing_origins().len(),
        ACCOUNT_LIFECYCLE_SIGNING_ORIGIN_COUNT
    );
    assert_eq!(
        decl.accepted_signing_origins(),
        &IdentitySigningOrigin::ALL.into_iter().collect()
    );
    assert_eq!(
        decl.accepted_device_roles().len(),
        ACCOUNT_LIFECYCLE_DEVICE_ROLE_COUNT
    );
    assert_eq!(
        decl.accepted_device_roles(),
        &IdentityDeviceRole::ALL.into_iter().collect()
    );
    assert_eq!(
        decl.accepted_custody_capabilities().len(),
        ACCOUNT_LIFECYCLE_CUSTODY_CAPABILITY_COUNT
    );
    assert_eq!(
        decl.accepted_custody_capabilities(),
        &IdentityCustodyCapability::ALL.into_iter().collect()
    );
    assert_eq!(
        decl.accepted_submission_modes().len(),
        ACCOUNT_LIFECYCLE_SUBMISSION_MODE_COUNT
    );
    assert_eq!(
        decl.accepted_submission_modes(),
        &IdentitySubmissionMode::ALL.into_iter().collect()
    );
    assert_eq!(
        decl.inner_family_selections().len(),
        ACCOUNT_LIFECYCLE_INNER_FAMILY_COUNT
    );
    assert_eq!(
        decl.inner_family_selections(),
        &IdentityStageInnerFamilySelection::ALL.into_iter().collect()
    );
    assert_eq!(
        decl.required_cross_slot_relations().len(),
        ACCOUNT_LIFECYCLE_CROSS_SLOT_RELATION_COUNT
    );
    assert_eq!(
        decl.required_cross_slot_relations(),
        &IdentityStageCrossSlotRelation::ALL.into_iter().collect()
    );
    assert_eq!(
        decl.operation_side_effects().len(),
        ACCOUNT_LIFECYCLE_OPERATION_COUNT
    );
    for op in IdentityStageOperationKind::ALL {
        assert_eq!(
            decl.side_effect_declaration_for(op),
            Some(account_lifecycle_side_effect_for_operation(op))
        );
    }
    Ok(())
} // member_declaration_populates_all_seventeen_sets_and_side_effects
