//! Unit tests for operation-support and required slot-relation refusals in [`super`].

use std::collections::BTreeSet;

use crate::declaration::{
    CredentialStoreDeclarationConstructorParamsOverrides, CredentialStoreIdentifier,
    CredentialStoreOperationKind, CredentialStoreSlotRelation, CredentialStoreStagePlanParams,
    build_credential_store_declaration, build_slot_transition_stage_plan_params,
};

use super::{
    CredentialStoreAcceptanceParamsOverrides, CredentialStoreCompositionRefusal,
    accept_credential_store, build_credential_store_acceptance_deps,
    build_credential_store_acceptance_params, build_credential_store_acceptance_payload,
};

/// Covers: IC-05, IW-04, BRANCH-ACCEPT-UNSUPPORTED-OPERATION
/// Contract: accept_credential_store refuses a stage plan whose operation_kind is absent from declaration.supported_operations().
/// Arrange: a read-only LoadWrappingKey declaration for WindowsDpapi paired with a StoreWrappingKey stage plan and default input forms.
/// Act: invoke accept_credential_store.
/// Assert: returns Err(UnsupportedOperation) naming WindowsDpapi and StoreWrappingKey.
#[test]
fn unsupported_operation_refused_for_omitted_member_operation() {
    // Arrange
    let deps = build_credential_store_acceptance_deps(Default::default());
    let declaration =
        build_credential_store_declaration(CredentialStoreDeclarationConstructorParamsOverrides {
            identifier: Some(CredentialStoreIdentifier::WindowsDpapi),
            supported_operations: Some(BTreeSet::from([
                CredentialStoreOperationKind::LoadWrappingKey,
            ])),
            performs_irreversible_effect: Some(false),
            supported_finality_modes: Some(BTreeSet::new()),
            ..Default::default()
        });
    let params =
        build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
            declaration: Some(declaration),
            ..Default::default()
        });
    let payload = build_credential_store_acceptance_payload(Default::default());

    // Act
    let result = accept_credential_store(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(CredentialStoreCompositionRefusal::UnsupportedOperation {
            identifier: CredentialStoreIdentifier::WindowsDpapi,
            operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
        })
    );
} // unsupported_operation_refused_for_omitted_member_operation

/// Covers: IC-05, IW-04, BRANCH-ACCEPT-MISSING-REQUIRED-SLOT-RELATION
/// Contract: accept_credential_store refuses declarations omitting a required slot relation for the planned operation in ascending canonical CredentialStoreSlotRelation order.
/// Arrange: three weakened declarations for RotateWrappingKey omitting HolderPrincipalWithinDeclaredScope, SingleUseWrappingKeyMatchesExpectedWidth, and TransitionTargetSlotDistinctFromPriorOrReplacement in turn.
/// Act: invoke accept_credential_store for each weakened declaration.
/// Assert: each call returns Err(MissingRequiredSlotRelation) reporting the earliest omitted governing relation in canonical order.
#[test]
fn missing_required_slot_relation_refused_in_ascending_canonical_order() {
    // Arrange
    let deps = build_credential_store_acceptance_deps(Default::default());
    let cases = [
        (
            "omits_holder_principal_within_declared_scope",
            "BRANCH-ACCEPT-MISSING-REQUIRED-SLOT-RELATION",
            build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
                declaration: Some(build_credential_store_declaration(
                    CredentialStoreDeclarationConstructorParamsOverrides {
                        identifier: Some(CredentialStoreIdentifier::LinuxSecretService),
                        required_slot_relations: Some(BTreeSet::from([
                            CredentialStoreSlotRelation::TransitionTargetSlotDistinctFromPriorOrReplacement,
                        ])),
                        ..Default::default()
                    },
                )),
                plan_params: Some(CredentialStoreStagePlanParams::new_slot_transition(
                    build_slot_transition_stage_plan_params(Default::default()),
                )),
            }),
            build_credential_store_acceptance_payload(Default::default()),
            Err(
                CredentialStoreCompositionRefusal::MissingRequiredSlotRelation {
                    identifier: CredentialStoreIdentifier::LinuxSecretService,
                    operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
                    missing_relation:
                        CredentialStoreSlotRelation::HolderPrincipalWithinDeclaredScope,
                },
            ),
        ),
        (
            "omits_single_use_wrapping_key_matches_expected_width",
            "BRANCH-ACCEPT-MISSING-REQUIRED-SLOT-RELATION",
            build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
                declaration: Some(build_credential_store_declaration(
                    CredentialStoreDeclarationConstructorParamsOverrides {
                        identifier: Some(CredentialStoreIdentifier::LinuxSecretService),
                        required_slot_relations: Some(BTreeSet::from([
                            CredentialStoreSlotRelation::HolderPrincipalWithinDeclaredScope,
                        ])),
                        ..Default::default()
                    },
                )),
                plan_params: Some(CredentialStoreStagePlanParams::new_slot_transition(
                    build_slot_transition_stage_plan_params(Default::default()),
                )),
            }),
            build_credential_store_acceptance_payload(Default::default()),
            Err(
                CredentialStoreCompositionRefusal::MissingRequiredSlotRelation {
                    identifier: CredentialStoreIdentifier::LinuxSecretService,
                    operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
                    missing_relation:
                        CredentialStoreSlotRelation::SingleUseWrappingKeyMatchesExpectedWidth,
                },
            ),
        ),
        (
            "omits_transition_target_slot_distinct_from_prior_or_replacement",
            "BRANCH-ACCEPT-MISSING-REQUIRED-SLOT-RELATION",
            build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
                declaration: Some(build_credential_store_declaration(
                    CredentialStoreDeclarationConstructorParamsOverrides {
                        identifier: Some(CredentialStoreIdentifier::LinuxSecretService),
                        required_slot_relations: Some(BTreeSet::from([
                            CredentialStoreSlotRelation::HolderPrincipalWithinDeclaredScope,
                            CredentialStoreSlotRelation::SingleUseWrappingKeyMatchesExpectedWidth,
                        ])),
                        ..Default::default()
                    },
                )),
                plan_params: Some(CredentialStoreStagePlanParams::new_slot_transition(
                    build_slot_transition_stage_plan_params(Default::default()),
                )),
            }),
            build_credential_store_acceptance_payload(Default::default()),
            Err(
                CredentialStoreCompositionRefusal::MissingRequiredSlotRelation {
                    identifier: CredentialStoreIdentifier::LinuxSecretService,
                    operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
                    missing_relation:
                        CredentialStoreSlotRelation::TransitionTargetSlotDistinctFromPriorOrReplacement,
                },
            ),
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(case_name, branch_tag, params, payload, expected)| {
            (
                case_name,
                branch_tag,
                accept_credential_store(&deps, params, payload),
                expected,
            )
        })
        .collect();

    // Assert
    for (case_name, branch_tag, actual, expected) in outcomes {
        assert_eq!(actual, expected, "{case_name} ({branch_tag})");
    }
} // missing_required_slot_relation_refused_in_ascending_canonical_order
