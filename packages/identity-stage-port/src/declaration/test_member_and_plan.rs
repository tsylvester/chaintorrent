//! Unit tests for [`IdentityStageMemberDeclaration`], [`IdentityStageInputFormBundle`], and [`IdentityStageOutputFormBundle`] in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
    WrapCoinsFormDescriptor,
};

use super::interface::{
    IdentityStageDeclarationError, IdentityStageDeclarationSetKind, IdentityStageIdentifier,
    IdentityStageInputFormBundle, IdentityStageMemberDeclaration, IdentityStageOperationKind,
    IdentityStageOutputFormBundle, IdentityStageOutputFormDescriptor,
    IdentityStageSideEffectDeclaration,
};
use super::mock::{
    BindIdentityInputFormsOverrides, CoordinateQ17gPairingInputFormsOverrides,
    DeviceMutationInputFormsOverrides, IdentityStageMemberDeclarationConstructorParamsOverrides,
    IdentityStageOutputFormBundleConstructorParamsOverrides, PurgeRevokedDeviceInputFormsOverrides,
    RecoverIdentityInputFormsOverrides, RegisterEnvelopeKeysInputFormsOverrides,
    RotateAuthorityInputFormsOverrides, RotatePqKeyCommitmentInputFormsOverrides,
    UpgradeCustodyInPlaceInputFormsOverrides, build_bind_identity_input_forms,
    build_coordinate_q17g_pairing_input_forms, build_device_mutation_input_forms,
    build_identity_stage_member_declaration_constructor_params,
    build_identity_stage_output_form_bundle_constructor_params,
    build_purge_revoked_device_input_forms, build_recover_identity_input_forms,
    build_register_envelope_keys_input_forms, build_rotate_authority_input_forms,
    build_rotate_pq_key_commitment_input_forms, build_upgrade_custody_in_place_input_forms,
};

/// Covers: IW-01, IW-02, IW-03, IW-05, LC-13, X33, BRANCH-MEMBER-DECLARATION-EMPTY-SET
/// Contract: IdentityStageMemberDeclaration::try_new refuses every empty BTreeSet field with the exact matching IdentityStageDeclarationSetKind.
/// Arrange: 17 member-declaration parameter variants, each emptying one distinct BTreeSet field.
/// Act: invoke IdentityStageMemberDeclaration::try_new on each variant.
/// Assert: each returns Err(EmptyDeclarationSet { set_kind }) matching the emptied field.
#[test]
fn member_declaration_try_new_refuses_every_empty_set_kind() {
    // Arrange
    let cases: Vec<(
        IdentityStageDeclarationSetKind,
        IdentityStageMemberDeclarationConstructorParamsOverrides,
    )> = vec![
        (
            IdentityStageDeclarationSetKind::AcceptedOperations,
            IdentityStageMemberDeclarationConstructorParamsOverrides {
                accepted_operations: Some(BTreeSet::new()),
                ..Default::default()
            },
        ),
        (
            IdentityStageDeclarationSetKind::AcceptedChainForms,
            IdentityStageMemberDeclarationConstructorParamsOverrides {
                accepted_chain_forms: Some(BTreeSet::new()),
                ..Default::default()
            },
        ),
        (
            IdentityStageDeclarationSetKind::AcceptedIntentForms,
            IdentityStageMemberDeclarationConstructorParamsOverrides {
                accepted_intent_forms: Some(BTreeSet::new()),
                ..Default::default()
            },
        ),
        (
            IdentityStageDeclarationSetKind::AcceptedHandshakeForms,
            IdentityStageMemberDeclarationConstructorParamsOverrides {
                accepted_handshake_forms: Some(BTreeSet::new()),
                ..Default::default()
            },
        ),
        (
            IdentityStageDeclarationSetKind::AcceptedPqCommitmentForms,
            IdentityStageMemberDeclarationConstructorParamsOverrides {
                accepted_pq_commitment_forms: Some(BTreeSet::new()),
                ..Default::default()
            },
        ),
        (
            IdentityStageDeclarationSetKind::AcceptedDidAnchorForms,
            IdentityStageMemberDeclarationConstructorParamsOverrides {
                accepted_did_anchor_forms: Some(BTreeSet::new()),
                ..Default::default()
            },
        ),
        (
            IdentityStageDeclarationSetKind::AcceptedRecipientEnvelopePublicKeyForms,
            IdentityStageMemberDeclarationConstructorParamsOverrides {
                accepted_recipient_envelope_public_key_forms: Some(BTreeSet::new()),
                ..Default::default()
            },
        ),
        (
            IdentityStageDeclarationSetKind::AcceptedRecipientPopForms,
            IdentityStageMemberDeclarationConstructorParamsOverrides {
                accepted_recipient_pop_forms: Some(BTreeSet::new()),
                ..Default::default()
            },
        ),
        (
            IdentityStageDeclarationSetKind::AcceptedPairwisePublicKeyForms,
            IdentityStageMemberDeclarationConstructorParamsOverrides {
                accepted_pairwise_public_key_forms: Some(BTreeSet::new()),
                ..Default::default()
            },
        ),
        (
            IdentityStageDeclarationSetKind::AcceptedPairwisePopForms,
            IdentityStageMemberDeclarationConstructorParamsOverrides {
                accepted_pairwise_pop_forms: Some(BTreeSet::new()),
                ..Default::default()
            },
        ),
        (
            IdentityStageDeclarationSetKind::AcceptedPairwiseWrapCoinsForms,
            IdentityStageMemberDeclarationConstructorParamsOverrides {
                accepted_pairwise_wrap_coins_forms: Some(BTreeSet::new()),
                ..Default::default()
            },
        ),
        (
            IdentityStageDeclarationSetKind::AcceptedSigningOrigins,
            IdentityStageMemberDeclarationConstructorParamsOverrides {
                accepted_signing_origins: Some(BTreeSet::new()),
                ..Default::default()
            },
        ),
        (
            IdentityStageDeclarationSetKind::AcceptedDeviceRoles,
            IdentityStageMemberDeclarationConstructorParamsOverrides {
                accepted_device_roles: Some(BTreeSet::new()),
                ..Default::default()
            },
        ),
        (
            IdentityStageDeclarationSetKind::AcceptedCustodyCapabilities,
            IdentityStageMemberDeclarationConstructorParamsOverrides {
                accepted_custody_capabilities: Some(BTreeSet::new()),
                ..Default::default()
            },
        ),
        (
            IdentityStageDeclarationSetKind::AcceptedSubmissionModes,
            IdentityStageMemberDeclarationConstructorParamsOverrides {
                accepted_submission_modes: Some(BTreeSet::new()),
                ..Default::default()
            },
        ),
        (
            IdentityStageDeclarationSetKind::InnerFamilySelections,
            IdentityStageMemberDeclarationConstructorParamsOverrides {
                inner_family_selections: Some(BTreeSet::new()),
                ..Default::default()
            },
        ),
        (
            IdentityStageDeclarationSetKind::RequiredCrossSlotRelations,
            IdentityStageMemberDeclarationConstructorParamsOverrides {
                required_cross_slot_relations: Some(BTreeSet::new()),
                ..Default::default()
            },
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(expected_kind, overrides)| {
            let params = build_identity_stage_member_declaration_constructor_params(overrides);
            (
                expected_kind,
                IdentityStageMemberDeclaration::try_new(params),
            )
        })
        .collect();

    // Assert
    assert_eq!(results.len(), IdentityStageDeclarationSetKind::ALL.len());
    for (expected_kind, actual) in results {
        assert_eq!(
            actual,
            Err(IdentityStageDeclarationError::EmptyDeclarationSet {
                set_kind: expected_kind,
            })
        );
    }
} // member_declaration_try_new_refuses_every_empty_set_kind

/// Covers: IW-03, IW-05, X33, BRANCH-MEMBER-DECLARATION-NON-RECIPIENT-ENVELOPE, BRANCH-MEMBER-DECLARATION-NON-PAIRWISE-ENVELOPE, BRANCH-MEMBER-DECLARATION-SIDE-EFFECT-KEY-MISMATCH, BRANCH-MEMBER-DECLARATION-VALID, BRANCH-MEMBER-DECLARATION-SIDE-EFFECT-LOOKUP
/// Contract: IdentityStageMemberDeclaration::try_new segregates recipient and pairwise envelope forms, enforces exact side-effect key-set equality with accepted_operations, admits valid declarations, and exposes accurate side_effect_declaration_for lookup.
/// Arrange: invalid recipient-set, pairwise-set, missing/extra side-effect key params, plus a valid subset member declaration.
/// Act: invoke try_new on all cases and inspect getters and side_effect_declaration_for on the valid declaration.
/// Assert: exact typed errors on each invalid case, Ok with matching getters on valid declaration, and Some/None on admitted vs unadmitted operations.
#[test]
fn member_declaration_segregates_envelope_algebras_and_side_effect_keys() {
    // Arrange
    let bad_recip_pk = build_identity_stage_member_declaration_constructor_params(
        IdentityStageMemberDeclarationConstructorParamsOverrides {
            accepted_recipient_envelope_public_key_forms: Some(BTreeSet::from([
                EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral,
            ])),
            ..Default::default()
        },
    );
    let bad_recip_pop = build_identity_stage_member_declaration_constructor_params(
        IdentityStageMemberDeclarationConstructorParamsOverrides {
            accepted_recipient_pop_forms: Some(BTreeSet::from([
                PopStatementFormDescriptor::MlKem1024P384PairwiseDeviceBinding,
            ])),
            ..Default::default()
        },
    );
    let bad_pair_pk = build_identity_stage_member_declaration_constructor_params(
        IdentityStageMemberDeclarationConstructorParamsOverrides {
            accepted_pairwise_public_key_forms: Some(BTreeSet::from([
                EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
            ])),
            ..Default::default()
        },
    );
    let bad_pair_pop = build_identity_stage_member_declaration_constructor_params(
        IdentityStageMemberDeclarationConstructorParamsOverrides {
            accepted_pairwise_pop_forms: Some(BTreeSet::from([
                PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
            ])),
            ..Default::default()
        },
    );
    let bad_pair_coins = build_identity_stage_member_declaration_constructor_params(
        IdentityStageMemberDeclarationConstructorParamsOverrides {
            accepted_pairwise_wrap_coins_forms: Some(BTreeSet::from([
                WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
            ])),
            ..Default::default()
        },
    );
    let mut missing_side_effect = build_identity_stage_member_declaration_constructor_params(
        IdentityStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    missing_side_effect
        .operation_side_effects
        .remove(&IdentityStageOperationKind::RotateAuthority);

    let mut extra_side_effect = build_identity_stage_member_declaration_constructor_params(
        IdentityStageMemberDeclarationConstructorParamsOverrides {
            accepted_operations: Some(BTreeSet::from([IdentityStageOperationKind::BindIdentity])),
            ..Default::default()
        },
    );
    extra_side_effect.operation_side_effects.insert(
        IdentityStageOperationKind::RecoverIdentity,
        IdentityStageSideEffectDeclaration::NonIrreversible {
            can_refuse_after_admission: false,
        },
    );

    let subset_params = build_identity_stage_member_declaration_constructor_params(
        IdentityStageMemberDeclarationConstructorParamsOverrides {
            accepted_operations: Some(BTreeSet::from([IdentityStageOperationKind::BindIdentity])),
            ..Default::default()
        },
    );

    // Act
    let res_recip_pk = IdentityStageMemberDeclaration::try_new(bad_recip_pk);
    let res_recip_pop = IdentityStageMemberDeclaration::try_new(bad_recip_pop);
    let res_pair_pk = IdentityStageMemberDeclaration::try_new(bad_pair_pk);
    let res_pair_pop = IdentityStageMemberDeclaration::try_new(bad_pair_pop);
    let res_pair_coins = IdentityStageMemberDeclaration::try_new(bad_pair_coins);
    let res_missing = IdentityStageMemberDeclaration::try_new(missing_side_effect);
    let res_extra = IdentityStageMemberDeclaration::try_new(extra_side_effect);
    let subset_decl = IdentityStageMemberDeclaration::try_new(subset_params)
        .expect("valid subset member declaration succeeds");
    let bind_side_effect =
        subset_decl.side_effect_declaration_for(IdentityStageOperationKind::BindIdentity);
    let recover_side_effect =
        subset_decl.side_effect_declaration_for(IdentityStageOperationKind::RecoverIdentity);

    // Assert
    assert_eq!(
        res_recip_pk,
        Err(
            IdentityStageDeclarationError::NonRecipientEnvelopeFormInRecipientSet {
                envelope_algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
            }
        )
    );
    assert_eq!(
        res_recip_pop,
        Err(
            IdentityStageDeclarationError::NonRecipientEnvelopeFormInRecipientSet {
                envelope_algebra: EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise,
            }
        )
    );
    assert_eq!(
        res_pair_pk,
        Err(
            IdentityStageDeclarationError::NonPairwiseEnvelopeFormInPairwiseSet {
                envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
            }
        )
    );
    assert_eq!(
        res_pair_pop,
        Err(
            IdentityStageDeclarationError::NonPairwiseEnvelopeFormInPairwiseSet {
                envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
            }
        )
    );
    assert_eq!(
        res_pair_coins,
        Err(
            IdentityStageDeclarationError::NonPairwiseEnvelopeFormInPairwiseSet {
                envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
            }
        )
    );
    assert_eq!(
        res_missing,
        Err(
            IdentityStageDeclarationError::OperationSideEffectKeySetMismatch {
                operation: IdentityStageOperationKind::RotateAuthority,
            }
        )
    );
    assert_eq!(
        res_extra,
        Err(
            IdentityStageDeclarationError::OperationSideEffectKeySetMismatch {
                operation: IdentityStageOperationKind::RecoverIdentity,
            }
        )
    );
    assert_eq!(
        subset_decl.identifier(),
        IdentityStageIdentifier::AccountLifecycle
    );
    assert_eq!(subset_decl.accepted_operations().len(), 1);
    assert!(!subset_decl.accepted_chain_forms().is_empty());
    assert!(!subset_decl.accepted_intent_forms().is_empty());
    assert!(!subset_decl.accepted_handshake_forms().is_empty());
    assert!(!subset_decl.accepted_pq_commitment_forms().is_empty());
    assert!(!subset_decl.accepted_did_anchor_forms().is_empty());
    assert!(
        !subset_decl
            .accepted_recipient_envelope_public_key_forms()
            .is_empty()
    );
    assert!(!subset_decl.accepted_recipient_pop_forms().is_empty());
    assert!(!subset_decl.accepted_pairwise_public_key_forms().is_empty());
    assert!(!subset_decl.accepted_pairwise_pop_forms().is_empty());
    assert!(!subset_decl.accepted_pairwise_wrap_coins_forms().is_empty());
    assert!(!subset_decl.accepted_signing_origins().is_empty());
    assert!(!subset_decl.accepted_device_roles().is_empty());
    assert!(!subset_decl.accepted_custody_capabilities().is_empty());
    assert!(!subset_decl.accepted_submission_modes().is_empty());
    assert!(!subset_decl.inner_family_selections().is_empty());
    assert!(!subset_decl.required_cross_slot_relations().is_empty());
    assert_eq!(subset_decl.operation_side_effects().len(), 1);
    assert!(bind_side_effect.is_some());
    assert_eq!(recover_side_effect, None);
} // member_declaration_segregates_envelope_algebras_and_side_effect_keys

/// Covers: IW-06, X33, BRANCH-CLOSED-SET-ORDER, BRANCH-INPUT-FORM-BUNDLE-OPERATION, BRANCH-OUTPUT-FORM-BUNDLE-OPERATION-MISMATCH, BRANCH-OUTPUT-FORM-BUNDLE-EMPTY-INHERITANCE, BRANCH-OUTPUT-FORM-BUNDLE-VALID
/// Contract: IdentityStageInputFormBundle::operation_kind maps all 11 variants to their exact IdentityStageOperationKind and derived Ord orders all 11 variants in declared order plus single differing fields; IdentityStageOutputFormBundle::try_new refuses mismatched output_form and empty inherited_fields and admits valid provenance bundles.
/// Arrange: all 11 IdentityStageInputFormBundle variants in declared order, two BindIdentity bundles differing only in principal_form, plus mismatched, empty-inheritance, and valid IdentityStageOutputFormBundleConstructorParams.
/// Act: evaluate operation_kind and derived Ord across all 11 bundles and the single-field pair, and invoke try_new on all 3 output-bundle cases.
/// Assert: exact operation kinds, strictly ascending 11-variant and single-field Ord, OutputFormOperationMismatch and EmptyOutputFieldInheritance on invalid bundles, and matching getters on valid bundle.
#[test]
fn input_and_output_form_bundles_enforce_operation_alignment_and_provenance() {
    // Arrange
    let bundles = [
        (
            IdentityStageInputFormBundle::BindIdentity(build_bind_identity_input_forms(
                BindIdentityInputFormsOverrides::default(),
            )),
            IdentityStageOperationKind::BindIdentity,
        ),
        (
            IdentityStageInputFormBundle::RegisterEnvelopeKeys(
                build_register_envelope_keys_input_forms(
                    RegisterEnvelopeKeysInputFormsOverrides::default(),
                ),
            ),
            IdentityStageOperationKind::RegisterEnvelopeKeys,
        ),
        (
            IdentityStageInputFormBundle::RotatePqKeyCommitment(
                build_rotate_pq_key_commitment_input_forms(
                    RotatePqKeyCommitmentInputFormsOverrides::default(),
                ),
            ),
            IdentityStageOperationKind::RotatePqKeyCommitment,
        ),
        (
            IdentityStageInputFormBundle::CoordinateQ17gPairing(
                build_coordinate_q17g_pairing_input_forms(
                    CoordinateQ17gPairingInputFormsOverrides::default(),
                ),
            ),
            IdentityStageOperationKind::CoordinateQ17gPairing,
        ),
        (
            IdentityStageInputFormBundle::AdmitDevice(build_device_mutation_input_forms(
                DeviceMutationInputFormsOverrides::default(),
            )),
            IdentityStageOperationKind::AdmitDevice,
        ),
        (
            IdentityStageInputFormBundle::RescopeDevice(build_device_mutation_input_forms(
                DeviceMutationInputFormsOverrides::default(),
            )),
            IdentityStageOperationKind::RescopeDevice,
        ),
        (
            IdentityStageInputFormBundle::RevokeDevice(build_device_mutation_input_forms(
                DeviceMutationInputFormsOverrides::default(),
            )),
            IdentityStageOperationKind::RevokeDevice,
        ),
        (
            IdentityStageInputFormBundle::PurgeRevokedDeviceLocalState(
                build_purge_revoked_device_input_forms(
                    PurgeRevokedDeviceInputFormsOverrides::default(),
                ),
            ),
            IdentityStageOperationKind::PurgeRevokedDeviceLocalState,
        ),
        (
            IdentityStageInputFormBundle::UpgradeCustodyInPlace(
                build_upgrade_custody_in_place_input_forms(
                    UpgradeCustodyInPlaceInputFormsOverrides::default(),
                ),
            ),
            IdentityStageOperationKind::UpgradeCustodyInPlace,
        ),
        (
            IdentityStageInputFormBundle::RecoverIdentity(build_recover_identity_input_forms(
                RecoverIdentityInputFormsOverrides::default(),
            )),
            IdentityStageOperationKind::RecoverIdentity,
        ),
        (
            IdentityStageInputFormBundle::RotateAuthority(build_rotate_authority_input_forms(
                RotateAuthorityInputFormsOverrides::default(),
            )),
            IdentityStageOperationKind::RotateAuthority,
        ),
    ];
    let bind_evm_bundle = IdentityStageInputFormBundle::BindIdentity(
        build_bind_identity_input_forms(BindIdentityInputFormsOverrides {
            principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
            ..Default::default()
        }),
    );
    let bind_pq_bundle = IdentityStageInputFormBundle::BindIdentity(
        build_bind_identity_input_forms(BindIdentityInputFormsOverrides {
            principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
            ..Default::default()
        }),
    );
    let mismatched_output = build_identity_stage_output_form_bundle_constructor_params(
        IdentityStageOutputFormBundleConstructorParamsOverrides {
            operation_kind: Some(IdentityStageOperationKind::BindIdentity),
            output_form: Some(IdentityStageOutputFormDescriptor::RotatedAuthority),
            ..Default::default()
        },
    );
    let empty_inheritance = build_identity_stage_output_form_bundle_constructor_params(
        IdentityStageOutputFormBundleConstructorParamsOverrides {
            inherited_fields: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let valid_output_params = build_identity_stage_output_form_bundle_constructor_params(
        IdentityStageOutputFormBundleConstructorParamsOverrides {
            operation_kind: Some(IdentityStageOperationKind::RotateAuthority),
            principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
            ..Default::default()
        },
    );

    // Act
    let projected_ops: Vec<_> = bundles
        .iter()
        .map(|(bundle, expected_op)| (bundle.operation_kind(), *expected_op))
        .collect();
    let variants_strictly_ascending = bundles.windows(2).all(|pair| pair[0].0 < pair[1].0);
    let single_field_ordered = bind_evm_bundle < bind_pq_bundle;
    let res_mismatched = IdentityStageOutputFormBundle::try_new(mismatched_output);
    let res_empty = IdentityStageOutputFormBundle::try_new(empty_inheritance);
    let res_valid = IdentityStageOutputFormBundle::try_new(valid_output_params);

    // Assert
    for (actual_op, expected_op) in projected_ops {
        assert_eq!(actual_op, expected_op);
    }
    assert!(variants_strictly_ascending);
    assert!(single_field_ordered);
    assert_eq!(
        res_mismatched,
        Err(IdentityStageDeclarationError::OutputFormOperationMismatch {
            expected_operation: IdentityStageOperationKind::BindIdentity,
            actual_output_form: IdentityStageOutputFormDescriptor::RotatedAuthority,
        })
    );
    assert_eq!(
        res_empty,
        Err(IdentityStageDeclarationError::EmptyOutputFieldInheritance)
    );
    let valid_bundle = res_valid.expect("aligned output form bundle with provenance succeeds");
    assert_eq!(
        valid_bundle.operation_kind(),
        IdentityStageOperationKind::RotateAuthority
    );
    assert_eq!(
        valid_bundle.output_form(),
        IdentityStageOutputFormDescriptor::RotatedAuthority
    );
    assert_eq!(
        valid_bundle.principal_form(),
        PrincipalIdFormDescriptor::ProtocolBytes64
    );
    assert_eq!(valid_bundle.inherited_fields().len(), 1);
} // input_and_output_form_bundles_enforce_operation_alignment_and_provenance
