//! Unit tests for `CredentialStoreDeclaration`, `CredentialStoreDeclarationError` formatting, and `test-support` builders in [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use boundary_wrappers::single_use_wrapper::SingleUseScope;

use super::{
    CohesiveCredentialStoreDeclarationParamsOverrides, CredentialStoreCrashRepetitionPolicy,
    CredentialStoreDeclaration, CredentialStoreDeclarationConstructorParamsOverrides,
    CredentialStoreDeclarationError, CredentialStoreFinalityMode, CredentialStoreIdentifier,
    CredentialStoreInnerSelectionPolicy, CredentialStoreOperationKind,
    CredentialStorePostEffectRefusalCapability, CredentialStoreSlotRelation,
    MAX_HOLDER_SCOPE_PRINCIPALS, MAX_KEYSTORE_NAMESPACE_LABEL_BYTES, WrappingKeyWidthClass,
    build_cohesive_credential_store_declaration_params, build_credential_store_declaration,
    build_credential_store_declaration_constructor_params, build_credential_store_input_slot_forms,
    build_credential_store_output_slot_forms, build_credential_store_stage_plan_params,
    build_distinct_wrapping_key_slot_pair, build_wrapping_key_slot_id,
};

fn assert_send_sync_static_error<E: Error + Send + Sync + 'static>() {}

/// Covers: IW-04, CR-07, BRANCH-DECLARATION-NEW-COHESIVE-ADAPTER
/// Contract: new_cohesive_adapter merges primary width and record version into additional sets and populates full cohesive operation, finality, relation, and refusal defaults.
/// Arrange: CohesiveCredentialStoreDeclarationParams for WindowsDpapi with Bits512 primary, Bits256 additional width, MayRepeatAfterCrash, and RefusalMayFollowProvisionalEffect.
/// Act: construct CredentialStoreDeclaration via new_cohesive_adapter and query all twelve accessors.
/// Assert: all twelve accessors reflect cohesive defaults with both Bits256 and Bits512 widths and V1 present.
#[test]
fn declaration_new_cohesive_adapter_populates_all_cohesive_fields() {
    // Arrange
    let params = build_cohesive_credential_store_declaration_params(
        CohesiveCredentialStoreDeclarationParamsOverrides {
            identifier: Some(CredentialStoreIdentifier::WindowsDpapi),
            primary_wrapping_key_width: Some(WrappingKeyWidthClass::Bits512),
            additional_wrapping_key_widths: Some(BTreeSet::from([WrappingKeyWidthClass::Bits256])),
            crash_repetition_policy: Some(
                CredentialStoreCrashRepetitionPolicy::MayRepeatAfterCrash,
            ),
            post_effect_refusal_capability: Some(
                CredentialStorePostEffectRefusalCapability::RefusalMayFollowProvisionalEffect,
            ),
            ..Default::default()
        },
    );
    let expected_scope = params.holder_scope.clone();

    // Act
    let decl = CredentialStoreDeclaration::new_cohesive_adapter(params);

    // Assert
    assert_eq!(decl.identifier(), CredentialStoreIdentifier::WindowsDpapi);
    assert_eq!(decl.holder_scope(), &expected_scope);
    assert_eq!(
        decl.accepted_wrapping_key_widths(),
        &BTreeSet::from([
            WrappingKeyWidthClass::Bits256,
            WrappingKeyWidthClass::Bits512,
        ])
    );
    assert_eq!(
        decl.supported_operations(),
        &CredentialStoreOperationKind::ALL.into_iter().collect()
    );
    assert_eq!(
        decl.required_slot_relations(),
        &CredentialStoreSlotRelation::ALL.into_iter().collect()
    );
    assert_eq!(
        decl.inner_selection_policy(),
        CredentialStoreInnerSelectionPolicy::ZeroInnerFamilySelections
    );
    assert!(decl.performs_irreversible_effect());
    assert_eq!(
        decl.supported_finality_modes(),
        &CredentialStoreFinalityMode::ALL.into_iter().collect()
    );
    assert_eq!(
        decl.crash_repetition_policy(),
        CredentialStoreCrashRepetitionPolicy::MayRepeatAfterCrash
    );
    assert!(decl.can_raise_post_admission_refusal_or_failure());
    assert_eq!(
        decl.post_effect_refusal_capability(),
        CredentialStorePostEffectRefusalCapability::RefusalMayFollowProvisionalEffect
    );
    assert_eq!(
        decl.supported_outcome_record_versions(),
        &BTreeSet::from([SettlementOutcomeRecordVersion::V1])
    );
} // declaration_new_cohesive_adapter_populates_all_cohesive_fields

/// Covers: IW-04, BRANCH-DECLARATION-TRY-NEW-EMPTY-WIDTHS, BRANCH-DECLARATION-TRY-NEW-EMPTY-OPERATIONS, BRANCH-DECLARATION-TRY-NEW-EMPTY-RELATIONS, BRANCH-DECLARATION-TRY-NEW-EMPTY-RECORD-VERSIONS
/// Contract: CredentialStoreDeclaration::try_new refuses empty widths, empty operations, empty slot relations, and empty outcome-record versions in declared precedence order.
/// Arrange: four constructor-params bundles each emptying one required set.
/// Act: invoke CredentialStoreDeclaration::try_new on each bundle.
/// Assert: returns EmptyAcceptedWrappingKeyWidths, EmptySupportedOperations, EmptyRequiredSlotRelations, and EmptySupportedOutcomeRecordVersions respectively.
#[test]
fn declaration_try_new_refuses_empty_required_sets() {
    // Arrange
    let empty_widths = build_credential_store_declaration_constructor_params(
        CredentialStoreDeclarationConstructorParamsOverrides {
            accepted_wrapping_key_widths: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let empty_ops = build_credential_store_declaration_constructor_params(
        CredentialStoreDeclarationConstructorParamsOverrides {
            supported_operations: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let empty_rels = build_credential_store_declaration_constructor_params(
        CredentialStoreDeclarationConstructorParamsOverrides {
            required_slot_relations: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let empty_versions = build_credential_store_declaration_constructor_params(
        CredentialStoreDeclarationConstructorParamsOverrides {
            supported_outcome_record_versions: Some(BTreeSet::new()),
            ..Default::default()
        },
    );

    // Act
    let widths_err = CredentialStoreDeclaration::try_new(empty_widths);
    let ops_err = CredentialStoreDeclaration::try_new(empty_ops);
    let rels_err = CredentialStoreDeclaration::try_new(empty_rels);
    let versions_err = CredentialStoreDeclaration::try_new(empty_versions);

    // Assert
    assert_eq!(
        widths_err,
        Err(CredentialStoreDeclarationError::EmptyAcceptedWrappingKeyWidths)
    );
    assert_eq!(
        ops_err,
        Err(CredentialStoreDeclarationError::EmptySupportedOperations)
    );
    assert_eq!(
        rels_err,
        Err(CredentialStoreDeclarationError::EmptyRequiredSlotRelations)
    );
    assert_eq!(
        versions_err,
        Err(CredentialStoreDeclarationError::EmptySupportedOutcomeRecordVersions)
    );
} // declaration_try_new_refuses_empty_required_sets

/// Covers: IW-04, BRANCH-DECLARATION-TRY-NEW-MISSING-SAGA-COUNTERPARTS
/// Contract: CredentialStoreDeclaration::try_new refuses StoreWrappingKey or RotateWrappingKey when either FinalizeWrappingKey or CompensateWrappingKey is omitted.
/// Arrange: four operation sets pairing StoreWrappingKey or RotateWrappingKey with only one of FinalizeWrappingKey or CompensateWrappingKey.
/// Act: invoke CredentialStoreDeclaration::try_new on each bundle.
/// Assert: each call returns Err(CompensableOperationMissingSagaCounterparts { operation }) naming the compensable operation.
#[test]
fn declaration_try_new_refuses_compensable_operations_without_both_saga_counterparts() {
    // Arrange
    let cases = [
        (
            BTreeSet::from([
                CredentialStoreOperationKind::StoreWrappingKey,
                CredentialStoreOperationKind::FinalizeWrappingKey,
            ]),
            CredentialStoreOperationKind::StoreWrappingKey,
        ),
        (
            BTreeSet::from([
                CredentialStoreOperationKind::StoreWrappingKey,
                CredentialStoreOperationKind::CompensateWrappingKey,
            ]),
            CredentialStoreOperationKind::StoreWrappingKey,
        ),
        (
            BTreeSet::from([
                CredentialStoreOperationKind::RotateWrappingKey,
                CredentialStoreOperationKind::FinalizeWrappingKey,
            ]),
            CredentialStoreOperationKind::RotateWrappingKey,
        ),
        (
            BTreeSet::from([
                CredentialStoreOperationKind::RotateWrappingKey,
                CredentialStoreOperationKind::CompensateWrappingKey,
            ]),
            CredentialStoreOperationKind::RotateWrappingKey,
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(ops, expected_operation)| {
            let params = build_credential_store_declaration_constructor_params(
                CredentialStoreDeclarationConstructorParamsOverrides {
                    supported_operations: Some(ops),
                    ..Default::default()
                },
            );
            (
                expected_operation,
                CredentialStoreDeclaration::try_new(params),
            )
        })
        .collect();

    // Assert
    for (expected_operation, outcome) in outcomes {
        assert_eq!(
            outcome,
            Err(
                CredentialStoreDeclarationError::CompensableOperationMissingSagaCounterparts {
                    operation: expected_operation,
                }
            )
        );
    }
} // declaration_try_new_refuses_compensable_operations_without_both_saga_counterparts

/// Covers: IW-04, BRANCH-DECLARATION-TRY-NEW-IRREVERSIBLE-FLAG-MISMATCH, BRANCH-DECLARATION-TRY-NEW-FINALITY-MODES-MISMATCH, BRANCH-DECLARATION-TRY-NEW-MISSING-REFUSAL-CAPABILITY, BRANCH-DECLARATION-TRY-NEW-POST-EFFECT-REFUSAL-WITHOUT-COMPENSABLE
/// Contract: CredentialStoreDeclaration::try_new rejects contradictory irreversible-effect flags, mismatched finality-mode projections, missing post-admission refusal capability, and post-effect refusal without Compensable finality.
/// Arrange: five constructor-params bundles triggering each refusal branch individually.
/// Act: invoke CredentialStoreDeclaration::try_new on each bundle.
/// Assert: returns exact whole errors IrreversibleEffectFlagMismatch (both directions), SupportedFinalityModesMismatch, PostAdmissionRefusalCapabilityRequired, and PostEffectRefusalRequiresCompensableFinality.
#[test]
fn declaration_try_new_refuses_flag_finality_and_refusal_contradictions() {
    // Arrange
    let false_when_irreversible = build_credential_store_declaration_constructor_params(
        CredentialStoreDeclarationConstructorParamsOverrides {
            performs_irreversible_effect: Some(false),
            ..Default::default()
        },
    );
    let true_when_read_only = build_credential_store_declaration_constructor_params(
        CredentialStoreDeclarationConstructorParamsOverrides {
            supported_operations: Some(BTreeSet::from([
                CredentialStoreOperationKind::LoadWrappingKey,
            ])),
            performs_irreversible_effect: Some(true),
            supported_finality_modes: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let finality_mismatch = build_credential_store_declaration_constructor_params(
        CredentialStoreDeclarationConstructorParamsOverrides {
            supported_finality_modes: Some(BTreeSet::from([
                CredentialStoreFinalityMode::Compensable,
            ])),
            ..Default::default()
        },
    );
    let no_refusal = build_credential_store_declaration_constructor_params(
        CredentialStoreDeclarationConstructorParamsOverrides {
            can_raise_post_admission_refusal_or_failure: Some(false),
            ..Default::default()
        },
    );
    let post_effect_without_compensable = build_credential_store_declaration_constructor_params(
        CredentialStoreDeclarationConstructorParamsOverrides {
            supported_operations: Some(BTreeSet::from([
                CredentialStoreOperationKind::RetireWrappingKey,
            ])),
            performs_irreversible_effect: Some(true),
            supported_finality_modes: Some(BTreeSet::from([
                CredentialStoreFinalityMode::Resumable,
            ])),
            post_effect_refusal_capability: Some(
                CredentialStorePostEffectRefusalCapability::RefusalMayFollowProvisionalEffect,
            ),
            ..Default::default()
        },
    );

    // Act
    let false_irreversible_err = CredentialStoreDeclaration::try_new(false_when_irreversible);
    let true_read_only_err = CredentialStoreDeclaration::try_new(true_when_read_only);
    let finality_mismatch_err = CredentialStoreDeclaration::try_new(finality_mismatch);
    let no_refusal_err = CredentialStoreDeclaration::try_new(no_refusal);
    let post_effect_err = CredentialStoreDeclaration::try_new(post_effect_without_compensable);

    // Assert
    assert_eq!(
        false_irreversible_err,
        Err(
            CredentialStoreDeclarationError::IrreversibleEffectFlagMismatch {
                declared: false,
                expected: true,
            }
        )
    );
    assert_eq!(
        true_read_only_err,
        Err(
            CredentialStoreDeclarationError::IrreversibleEffectFlagMismatch {
                declared: true,
                expected: false,
            }
        )
    );
    assert_eq!(
        finality_mismatch_err,
        Err(CredentialStoreDeclarationError::SupportedFinalityModesMismatch)
    );
    assert_eq!(
        no_refusal_err,
        Err(CredentialStoreDeclarationError::PostAdmissionRefusalCapabilityRequired)
    );
    assert_eq!(
        post_effect_err,
        Err(CredentialStoreDeclarationError::PostEffectRefusalRequiresCompensableFinality)
    );
} // declaration_try_new_refuses_flag_finality_and_refusal_contradictions

/// Covers: IW-04, CR-07, BRANCH-DECLARATION-TRY-NEW-VALID
/// Contract: CredentialStoreDeclaration::try_new admits valid cohesive, read-only, and resumable-only declarations and builders construct valid objects.
/// Arrange: default cohesive declaration, read-only LoadWrappingKey declaration, and Resumable-only RetireWrappingKey declaration plus mock builders.
/// Act: invoke CredentialStoreDeclaration::try_new on all three bundles and exercise the mock builders.
/// Assert: all three declarations succeed with exact projected flags and finality modes, and all mock builders return valid instances.
#[test]
fn declaration_try_new_admits_cohesive_read_only_and_resumable_configurations() {
    // Arrange
    let read_only_params = build_credential_store_declaration_constructor_params(
        CredentialStoreDeclarationConstructorParamsOverrides {
            supported_operations: Some(BTreeSet::from([
                CredentialStoreOperationKind::LoadWrappingKey,
            ])),
            performs_irreversible_effect: Some(false),
            supported_finality_modes: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let resumable_params = build_credential_store_declaration_constructor_params(
        CredentialStoreDeclarationConstructorParamsOverrides {
            supported_operations: Some(BTreeSet::from([
                CredentialStoreOperationKind::RetireWrappingKey,
            ])),
            performs_irreversible_effect: Some(true),
            supported_finality_modes: Some(BTreeSet::from([
                CredentialStoreFinalityMode::Resumable,
            ])),
            ..Default::default()
        },
    );

    // Act
    let cohesive = build_credential_store_declaration(Default::default());
    let read_only = CredentialStoreDeclaration::try_new(read_only_params)
        .expect("read-only declaration must succeed");
    let resumable = CredentialStoreDeclaration::try_new(resumable_params)
        .expect("resumable-only declaration must succeed");
    let input_forms = build_credential_store_input_slot_forms(Default::default());
    let output_forms = build_credential_store_output_slot_forms(Default::default());
    let stage_plan = build_credential_store_stage_plan_params(Default::default());
    let pair = build_distinct_wrapping_key_slot_pair(Default::default());

    // Assert
    assert!(cohesive.performs_irreversible_effect());
    assert!(!read_only.performs_irreversible_effect());
    assert!(read_only.supported_finality_modes().is_empty());
    assert!(resumable.performs_irreversible_effect());
    assert_eq!(
        resumable.supported_finality_modes(),
        &BTreeSet::from([CredentialStoreFinalityMode::Resumable])
    );
    assert!(input_forms.single_use_wrapping_key_form.is_some());
    assert_eq!(
        output_forms.wrapping_key_width,
        WrappingKeyWidthClass::Bits256
    );
    assert_eq!(
        stage_plan.operation_kind(),
        CredentialStoreOperationKind::StoreWrappingKey
    );
    assert_ne!(pair.origin_slot_id(), pair.target_slot_id());
} // declaration_try_new_admits_cohesive_read_only_and_resumable_configurations

/// Covers: IW-04, CR-07, BRANCH-DECLARATION-ERROR-DISPLAY-SECRET-FREE
/// Contract: every CredentialStoreDeclarationError variant formats a non-empty secret-free diagnostic via Display naming bounds or closed-set spellings and implements Send + Sync + 'static Error with source() == None.
/// Arrange: all twenty-one CredentialStoreDeclarationError variants.
/// Act: format each variant via Display and query std::error::Error::source().
/// Assert: every Display message is non-empty and includes its expected non-secret diagnostic marker, source() is None, and Send + Sync + 'static Error holds.
#[test]
fn declaration_error_display_is_secret_free_and_implements_std_error() {
    // Arrange
    assert_send_sync_static_error::<CredentialStoreDeclarationError>();
    let slot_id = build_wrapping_key_slot_id(Default::default());
    let cases: Vec<(CredentialStoreDeclarationError, &str)> = vec![
        (
            CredentialStoreDeclarationError::ZeroWrappingKeySlotId,
            "zero",
        ),
        (
            CredentialStoreDeclarationError::CoincidentTransitionSlotIds { slot_id },
            "coincident",
        ),
        (
            CredentialStoreDeclarationError::EmptyKeystoreNamespace,
            "empty",
        ),
        (
            CredentialStoreDeclarationError::KeystoreNamespaceExceedsMaximum {
                actual_byte_length: 129,
                max_byte_length: MAX_KEYSTORE_NAMESPACE_LABEL_BYTES,
            },
            "129",
        ),
        (
            CredentialStoreDeclarationError::InvalidKeystoreNamespaceByte {
                byte_offset: 4,
                offending_byte: 0x20,
            },
            "0x20",
        ),
        (
            CredentialStoreDeclarationError::EmptyAuthorizedPrincipals,
            "principal",
        ),
        (
            CredentialStoreDeclarationError::AuthorizedPrincipalsExceedMaximum {
                actual_count: 65,
                max_count: MAX_HOLDER_SCOPE_PRINCIPALS,
            },
            "65",
        ),
        (
            CredentialStoreDeclarationError::MemoryOnlySecretMaterialForbidden {
                material_kind: SecretMaterialKind::DecryptedCredential,
            },
            SecretMaterialKind::DecryptedCredential.name(),
        ),
        (
            CredentialStoreDeclarationError::NonWrappingKeyMaterial {
                material_kind: SecretMaterialKind::HolderSeed,
            },
            SecretMaterialKind::HolderSeed.name(),
        ),
        (
            CredentialStoreDeclarationError::UnsupportedWrappingKeyByteLength {
                declared_byte_length: 48,
            },
            "48",
        ),
        (
            CredentialStoreDeclarationError::PublicSingleUseMaterial,
            "public",
        ),
        (
            CredentialStoreDeclarationError::ScopedSingleUseMaterial {
                scope: SingleUseScope::AssetScope,
            },
            SingleUseScope::AssetScope.name(),
        ),
        (
            CredentialStoreDeclarationError::EmptyAcceptedWrappingKeyWidths,
            "width",
        ),
        (
            CredentialStoreDeclarationError::EmptySupportedOperations,
            "operation",
        ),
        (
            CredentialStoreDeclarationError::CompensableOperationMissingSagaCounterparts {
                operation: CredentialStoreOperationKind::RotateWrappingKey,
            },
            CredentialStoreOperationKind::RotateWrappingKey.name(),
        ),
        (
            CredentialStoreDeclarationError::EmptyRequiredSlotRelations,
            "relation",
        ),
        (
            CredentialStoreDeclarationError::EmptySupportedOutcomeRecordVersions,
            "version",
        ),
        (
            CredentialStoreDeclarationError::IrreversibleEffectFlagMismatch {
                declared: false,
                expected: true,
            },
            "irreversible",
        ),
        (
            CredentialStoreDeclarationError::SupportedFinalityModesMismatch,
            "finality",
        ),
        (
            CredentialStoreDeclarationError::PostAdmissionRefusalCapabilityRequired,
            "refusal",
        ),
        (
            CredentialStoreDeclarationError::PostEffectRefusalRequiresCompensableFinality,
            "compensable",
        ),
    ];

    // Act
    let rendered: Vec<(String, bool, &str)> = cases
        .into_iter()
        .map(|(err, expected_marker)| {
            let text = err.to_string();
            let has_source = err.source().is_some();
            (text, has_source, expected_marker)
        })
        .collect();

    // Assert
    assert_eq!(rendered.len(), 21);
    for (text, has_source, expected_marker) in rendered {
        assert!(!text.is_empty());
        assert!(
            text.to_ascii_lowercase()
                .contains(&expected_marker.to_ascii_lowercase()),
            "expected Display '{text}' to mention '{expected_marker}'"
        );
        assert!(!has_source);
    }
} // declaration_error_display_is_secret_free_and_implements_std_error
