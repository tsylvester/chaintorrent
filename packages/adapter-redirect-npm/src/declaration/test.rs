//! Unit tests covering the static `RedirectIdentifier::Npm` member declaration, settings projection, single-use presence-form admission, and execution-scope admission for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};
use redirect_port::declaration::{
    MAX_PRESENCE_CONFIRMATION_NONCE_BYTES, MIN_PRESENCE_CONFIRMATION_NONCE_BYTES,
    RedirectBackupPolicy, RedirectCrashRepetitionMode, RedirectCrossSlotRelation,
    RedirectDeclarationDomain, RedirectDeclarationError, RedirectFinalityMode, RedirectIdentifier,
    RedirectInnerSelectionPosture, RedirectOperationKind, RedirectScope, RedirectTargetBindingKind,
};

use crate::settings::{
    NpmBackupAndPassthroughBoundsOverrides, NpmRedirectSettingsOverrides,
    NpmrcTargetBoundsOverrides, build_npm_backup_and_passthrough_bounds,
    build_npm_redirect_settings, build_npmrc_target_bounds,
};

use super::{
    NPM_REDIRECT_CAN_RAISE_POST_ADMISSION_REFUSAL, NPM_REDIRECT_CRASH_REPETITION_MODE,
    NPM_REDIRECT_FINALITY_MODE, NPM_REDIRECT_IDENTIFIER, NPM_REDIRECT_INNER_SELECTION_POSTURE,
    NPM_REDIRECT_MAX_PRESENCE_NONCE_BYTES, NPM_REDIRECT_MIN_PRESENCE_NONCE_BYTES,
    NPM_REDIRECT_PERFORMS_IRREVERSIBLE_EFFECT, NPM_REDIRECT_POST_EFFECT_REFUSAL_POSSIBLE,
    npm_redirect_admits_execution_scope, npm_redirect_admits_single_use_presence_form,
    npm_redirect_member_declaration, npm_redirect_member_declaration_for_settings,
};

/// Covers: SI-07, IC-06, BRANCH-NPM-DECL-STATIC-VALID
/// Contract: npm_redirect_member_declaration constructs the full-capability Compensable RedirectMemberDeclaration for RedirectIdentifier::Npm with complete closed sets and 16..=128 byte presence-nonce bounds.
/// Arrange: protocol-fixed constants and full closed sets from redirect-port, deployment_identity, and merkle_commitment.
/// Act: call npm_redirect_member_declaration().
/// Assert: returns Ok(declaration) matching every protocol-fixed constant and complete closed set across Stage-1 Base and Stage-2 Chain_PQ.
#[test]
fn static_npm_member_declaration_exposes_full_protocol_capability_surface()
-> Result<(), RedirectDeclarationError> {
    // Arrange
    let expected_scopes: BTreeSet<_> = RedirectScope::ALL.into_iter().collect();
    let expected_bindings: BTreeSet<_> = RedirectTargetBindingKind::ALL.into_iter().collect();
    let expected_policies: BTreeSet<_> = RedirectBackupPolicy::ALL.into_iter().collect();
    let expected_principals: BTreeSet<_> = PrincipalIdFormDescriptor::ALL.into_iter().collect();
    let expected_schemes: BTreeSet<_> = CommitmentSchemeId::ALL.into_iter().collect();
    let expected_codecs: BTreeSet<_> = MerkleCodecKind::ALL.into_iter().collect();
    let expected_operations: BTreeSet<_> = RedirectOperationKind::ALL.into_iter().collect();
    let expected_relations: BTreeSet<_> = RedirectCrossSlotRelation::ALL.into_iter().collect();

    // Act
    let declaration = npm_redirect_member_declaration()?;

    // Assert
    assert_eq!(NPM_REDIRECT_IDENTIFIER, RedirectIdentifier::Npm);
    assert_eq!(
        NPM_REDIRECT_FINALITY_MODE,
        RedirectFinalityMode::Compensable
    );
    assert_eq!(
        NPM_REDIRECT_CRASH_REPETITION_MODE,
        RedirectCrashRepetitionMode::IdempotentByRecordedIdentity
    );
    assert_eq!(
        NPM_REDIRECT_INNER_SELECTION_POSTURE,
        RedirectInnerSelectionPosture::None
    );
    assert_eq!(
        NPM_REDIRECT_MIN_PRESENCE_NONCE_BYTES,
        MIN_PRESENCE_CONFIRMATION_NONCE_BYTES
    );
    assert_eq!(
        NPM_REDIRECT_MAX_PRESENCE_NONCE_BYTES,
        MAX_PRESENCE_CONFIRMATION_NONCE_BYTES
    );
    const {
        assert!(NPM_REDIRECT_PERFORMS_IRREVERSIBLE_EFFECT);
        assert!(NPM_REDIRECT_CAN_RAISE_POST_ADMISSION_REFUSAL);
        assert!(NPM_REDIRECT_POST_EFFECT_REFUSAL_POSSIBLE);
    }
    assert_eq!(declaration.identifier(), NPM_REDIRECT_IDENTIFIER);
    assert_eq!(declaration.finality_mode(), NPM_REDIRECT_FINALITY_MODE);
    assert_eq!(
        declaration.crash_repetition_mode(),
        NPM_REDIRECT_CRASH_REPETITION_MODE
    );
    assert_eq!(
        declaration.inner_selection_posture(),
        NPM_REDIRECT_INNER_SELECTION_POSTURE
    );
    assert_eq!(
        declaration.performs_irreversible_effect(),
        NPM_REDIRECT_PERFORMS_IRREVERSIBLE_EFFECT
    );
    assert_eq!(
        declaration.can_raise_post_admission_refusal(),
        NPM_REDIRECT_CAN_RAISE_POST_ADMISSION_REFUSAL
    );
    assert_eq!(
        declaration.post_effect_refusal_possible(),
        NPM_REDIRECT_POST_EFFECT_REFUSAL_POSSIBLE
    );
    assert_eq!(
        declaration.min_presence_nonce_bytes().get(),
        NPM_REDIRECT_MIN_PRESENCE_NONCE_BYTES
    );
    assert_eq!(
        declaration.max_presence_nonce_bytes().get(),
        NPM_REDIRECT_MAX_PRESENCE_NONCE_BYTES
    );
    assert_eq!(declaration.accepted_scopes(), &expected_scopes);
    assert_eq!(declaration.accepted_target_bindings(), &expected_bindings);
    assert_eq!(declaration.accepted_backup_policies(), &expected_policies);
    assert_eq!(declaration.accepted_principal_forms(), &expected_principals);
    assert_eq!(declaration.accepted_commitment_schemes(), &expected_schemes);
    assert_eq!(declaration.accepted_merkle_codecs(), &expected_codecs);
    assert_eq!(declaration.accepted_operations(), &expected_operations);
    assert_eq!(declaration.required_relations(), &expected_relations);
    Ok(())
}

/// Covers: SI-07, IC-06, BRANCH-NPM-DECL-FOR-SETTINGS-PROJECTS-BOUNDS
/// Contract: npm_redirect_member_declaration_for_settings restricts scopes, target bindings, and backup policies to validated NpmRedirectSettings subsets while keeping all protocol-fixed fields identical.
/// Arrange: a narrowed NpmRedirectSettings admitting Project/Workspace scopes, DirectoryRootCommitted binding, and FailClosedOnConfigDrift policy alongside the static full declaration.
/// Act: call npm_redirect_member_declaration_for_settings(&settings).
/// Assert: narrowed sets match settings subsets exactly and all protocol-fixed fields equal npm_redirect_member_declaration().
#[test]
fn declaration_for_settings_projects_narrowed_bounds_and_preserves_protocol_fields()
-> Result<(), RedirectDeclarationError> {
    // Arrange
    let narrowed_scopes = BTreeSet::from([RedirectScope::Project, RedirectScope::Workspace]);
    let narrowed_bindings = BTreeSet::from([RedirectTargetBindingKind::DirectoryRootCommitted]);
    let narrowed_policies = BTreeSet::from([RedirectBackupPolicy::FailClosedOnConfigDrift]);
    let settings = build_npm_redirect_settings(NpmRedirectSettingsOverrides {
        target_bounds: Some(build_npmrc_target_bounds(NpmrcTargetBoundsOverrides {
            allowed_scopes: Some(narrowed_scopes.clone()),
            allowed_target_bindings: Some(narrowed_bindings.clone()),
            user_npmrc_root_prefix: Some(None),
            ..Default::default()
        })),
        backup_and_passthrough: Some(build_npm_backup_and_passthrough_bounds(
            NpmBackupAndPassthroughBoundsOverrides {
                default_backup_policy: Some(RedirectBackupPolicy::FailClosedOnConfigDrift),
                allowed_backup_policies: Some(narrowed_policies.clone()),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let full = npm_redirect_member_declaration()?;

    // Act
    let projected = npm_redirect_member_declaration_for_settings(&settings)?;

    // Assert
    assert_eq!(projected.accepted_scopes(), &narrowed_scopes);
    assert_eq!(projected.accepted_target_bindings(), &narrowed_bindings);
    assert_eq!(projected.accepted_backup_policies(), &narrowed_policies);
    assert_eq!(projected.identifier(), full.identifier());
    assert_eq!(projected.finality_mode(), full.finality_mode());
    assert_eq!(
        projected.crash_repetition_mode(),
        full.crash_repetition_mode()
    );
    assert_eq!(
        projected.inner_selection_posture(),
        full.inner_selection_posture()
    );
    assert_eq!(
        projected.performs_irreversible_effect(),
        full.performs_irreversible_effect()
    );
    assert_eq!(
        projected.can_raise_post_admission_refusal(),
        full.can_raise_post_admission_refusal()
    );
    assert_eq!(
        projected.post_effect_refusal_possible(),
        full.post_effect_refusal_possible()
    );
    assert_eq!(
        projected.min_presence_nonce_bytes(),
        full.min_presence_nonce_bytes()
    );
    assert_eq!(
        projected.max_presence_nonce_bytes(),
        full.max_presence_nonce_bytes()
    );
    assert_eq!(
        projected.accepted_principal_forms(),
        full.accepted_principal_forms()
    );
    assert_eq!(
        projected.accepted_commitment_schemes(),
        full.accepted_commitment_schemes()
    );
    assert_eq!(
        projected.accepted_merkle_codecs(),
        full.accepted_merkle_codecs()
    );
    assert_eq!(projected.accepted_operations(), full.accepted_operations());
    assert_eq!(projected.required_relations(), full.required_relations());
    Ok(())
}

/// Covers: SI-07, IC-06, BRANCH-NPM-DECL-FOR-SETTINGS-PROJECTS-BOUNDS
/// Contract: npm_redirect_member_declaration_for_settings delegates invariant enforcement to RedirectMemberDeclaration::try_new and propagates RedirectDeclarationError unchanged.
/// Arrange: test-built NpmRedirectSettings carrying empty allowed_scopes and separately incompatible Project scope with UserConfig binding only.
/// Act: call npm_redirect_member_declaration_for_settings on each settings value.
/// Assert: returns exact Err(EmptyAcceptedSet { domain: RedirectScope }) and Err(IncompatibleAcceptedTargetBindings { scope: Project }).
#[test]
fn declaration_for_settings_propagates_redirect_declaration_invariant_refusals() {
    // Arrange
    let empty_scopes_settings = build_npm_redirect_settings(NpmRedirectSettingsOverrides {
        target_bounds: Some(build_npmrc_target_bounds(NpmrcTargetBoundsOverrides {
            allowed_scopes: Some(BTreeSet::new()),
            ..Default::default()
        })),
        ..Default::default()
    });
    let incompatible_settings = build_npm_redirect_settings(NpmRedirectSettingsOverrides {
        target_bounds: Some(build_npmrc_target_bounds(NpmrcTargetBoundsOverrides {
            allowed_scopes: Some(BTreeSet::from([RedirectScope::Project])),
            allowed_target_bindings: Some(BTreeSet::from([RedirectTargetBindingKind::UserConfig])),
            ..Default::default()
        })),
        ..Default::default()
    });

    // Act
    let empty_result = npm_redirect_member_declaration_for_settings(&empty_scopes_settings);
    let incompatible_result = npm_redirect_member_declaration_for_settings(&incompatible_settings);

    // Assert
    assert_eq!(
        empty_result,
        Err(RedirectDeclarationError::EmptyAcceptedSet {
            domain: RedirectDeclarationDomain::RedirectScope,
        })
    );
    assert_eq!(
        incompatible_result,
        Err(
            RedirectDeclarationError::IncompatibleAcceptedTargetBindings {
                scope: RedirectScope::Project,
            }
        )
    );
}

/// Covers: SI-07, IC-06, BRANCH-NPM-DECL-PRESENCE-FORM-ADMITTED
/// Contract: npm_redirect_admits_single_use_presence_form admits PublicUnscoped PresenceConfirmationNonce forms within 16..=128 bytes.
/// Arrange: PresenceConfirmationNonce SingleUseFormDescriptor values at lower bound 16, interior 32, and upper bound 128.
/// Act: evaluate npm_redirect_admits_single_use_presence_form across all three forms.
/// Assert: each returns Ok(RedirectPresenceNonceLength) whose get() equals declared_byte_length and projects back to the original form.
#[test]
fn admits_single_use_presence_confirmation_nonce_within_bounds()
-> Result<(), RedirectDeclarationError> {
    // Arrange
    let lengths = [
        NPM_REDIRECT_MIN_PRESENCE_NONCE_BYTES,
        32_usize,
        NPM_REDIRECT_MAX_PRESENCE_NONCE_BYTES,
    ];

    // Act & Assert
    for declared_byte_length in lengths {
        let form = SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length,
        };
        let admitted = npm_redirect_admits_single_use_presence_form(form)?;
        assert_eq!(admitted.get(), declared_byte_length);
        assert_eq!(admitted.into_single_use_form_descriptor(), form);
    }
    Ok(())
}

/// Covers: SI-07, IC-06, BRANCH-NPM-DECL-PRESENCE-FORM-REFUSED
/// Contract: npm_redirect_admits_single_use_presence_form refuses secret-backed forms, non-presence public forms, and out-of-bounds presence nonces fail-closed.
/// Arrange: Unscoped/AssetScoped/EntitlementScoped SecretFormDescriptor variants, all non-presence PublicSingleUseMaterialKind variants, and PresenceConfirmationNonce widths 0, 15, and 129.
/// Act: call npm_redirect_admits_single_use_presence_form on every disallowed descriptor.
/// Assert: wrong descriptor variants return exact InvalidPresenceNonceDescriptor and out-of-bounds lengths return exact PresenceNonceLengthOutOfBounds.
#[test]
fn refuses_secret_backed_non_presence_and_out_of_bounds_single_use_forms() {
    // Arrange
    let secret_form = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: 32,
    };
    let invalid_descriptors = [
        SingleUseFormDescriptor::Unscoped { secret_form },
        SingleUseFormDescriptor::AssetScoped { secret_form },
        SingleUseFormDescriptor::EntitlementScoped { secret_form },
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::DeploymentId,
            declared_byte_length: 32,
        },
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PayloadCipherIv,
            declared_byte_length: 32,
        },
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: 32,
        },
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
            declared_byte_length: 32,
        },
    ];
    let out_of_bounds_lengths = [
        0_usize,
        NPM_REDIRECT_MIN_PRESENCE_NONCE_BYTES.saturating_sub(1),
        NPM_REDIRECT_MAX_PRESENCE_NONCE_BYTES.saturating_add(1),
    ];

    // Act
    let descriptor_results: Vec<_> = invalid_descriptors
        .into_iter()
        .map(|form| (form, npm_redirect_admits_single_use_presence_form(form)))
        .collect();
    let length_results: Vec<_> = out_of_bounds_lengths
        .into_iter()
        .map(|declared_byte_length| {
            let form = SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length,
            };
            (
                declared_byte_length,
                npm_redirect_admits_single_use_presence_form(form),
            )
        })
        .collect();

    // Assert
    for (form, result) in descriptor_results {
        assert_eq!(
            result,
            Err(RedirectDeclarationError::InvalidPresenceNonceDescriptor {
                actual_descriptor: form,
            })
        );
    }
    for (declared_byte_length, result) in length_results {
        assert_eq!(
            result,
            Err(RedirectDeclarationError::PresenceNonceLengthOutOfBounds {
                declared_byte_length,
                min_bytes: NPM_REDIRECT_MIN_PRESENCE_NONCE_BYTES,
                max_bytes: NPM_REDIRECT_MAX_PRESENCE_NONCE_BYTES,
            })
        );
    }
}

/// Covers: SI-07, IC-06, BRANCH-NPM-DECL-EXECUTION-SCOPE-ADMITTED, BRANCH-NPM-DECL-EXECUTION-SCOPE-REFUSED
/// Contract: npm_redirect_admits_execution_scope admits exact compatible (RedirectOperationKind, ExecutionIdempotencyScopeKind) pairs and refuses incompatible pairs across the full 3x4 matrix.
/// Arrange: exhaustive 3x4 matrix over RedirectOperationKind::ALL and ExecutionIdempotencyScopeKind::ALL with expected admission booleans.
/// Act: evaluate npm_redirect_admits_execution_scope(operation, scope_kind) across all 12 pairs.
/// Assert: all 7 admitted pairs return true and all 5 refused pairs return false.
#[test]
fn execution_scope_admission_matches_redirect_operation_matrix() {
    // Arrange
    let expected_admitted = [
        (
            RedirectOperationKind::BackupAndApply,
            ExecutionIdempotencyScopeKind::StageExecution,
        ),
        (
            RedirectOperationKind::BackupAndApply,
            ExecutionIdempotencyScopeKind::InnerFamilyCall,
        ),
        (
            RedirectOperationKind::CompensateRestore,
            ExecutionIdempotencyScopeKind::SagaCompensation,
        ),
        (
            RedirectOperationKind::CompensateRestore,
            ExecutionIdempotencyScopeKind::StageExecution,
        ),
        (
            RedirectOperationKind::CompensateRestore,
            ExecutionIdempotencyScopeKind::InnerFamilyCall,
        ),
        (
            RedirectOperationKind::FinalizeRedirect,
            ExecutionIdempotencyScopeKind::SagaFinalizer,
        ),
        (
            RedirectOperationKind::FinalizeRedirect,
            ExecutionIdempotencyScopeKind::InnerFamilyCall,
        ),
    ];

    // Act
    let mut admitted_count = 0_usize;
    let mut refused_count = 0_usize;
    for operation in RedirectOperationKind::ALL {
        for scope_kind in ExecutionIdempotencyScopeKind::ALL {
            let actual = npm_redirect_admits_execution_scope(operation, scope_kind);
            let expected = expected_admitted.contains(&(operation, scope_kind));
            assert_eq!(actual, expected);
            if actual {
                admitted_count = admitted_count.saturating_add(1);
            } else {
                refused_count = refused_count.saturating_add(1);
            }
        }
    }

    // Assert
    assert_eq!(admitted_count, 7);
    assert_eq!(refused_count, 5);
}
