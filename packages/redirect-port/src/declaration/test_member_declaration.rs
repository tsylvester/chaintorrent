//! Unit tests covering `RedirectMemberDeclaration::try_new` invariants and getters.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use super::{
    RedirectCrossSlotRelation, RedirectDeclarationDomain, RedirectDeclarationError,
    RedirectFinalityMode, RedirectMemberDeclaration, RedirectMemberDeclarationParamsOverrides,
    RedirectOperationKind, RedirectPresenceNonceLengthParamsOverrides, RedirectScope,
    RedirectTargetBindingKind, build_redirect_member_declaration_params,
    build_redirect_presence_nonce_length,
};

/// Covers: SI-07, IC-06, BRANCH-MEMBER-DECLARATION-NON-IRREVERSIBLE-REFUSED, BRANCH-MEMBER-DECLARATION-UNSUPPORTED-FINALITY, BRANCH-MEMBER-DECLARATION-EMPTY-ACCEPTED-SET, BRANCH-MEMBER-DECLARATION-INCOMPLETE-OPERATIONS, BRANCH-MEMBER-DECLARATION-INCOMPLETE-RELATIONS, BRANCH-MEMBER-DECLARATION-INCOMPATIBLE-SCOPE-BINDINGS, BRANCH-MEMBER-DECLARATION-INVERTED-NONCE-BOUNDS, BRANCH-MEMBER-DECLARATION-POST-ADMISSION-REFUSAL-REQUIRED, BRANCH-MEMBER-DECLARATION-VALID
/// Contract: RedirectMemberDeclaration::try_new enforces every compensable, cohesive, cross-slot, scope-binding, nonce-bound, and refusal invariant and admits a fully compliant declaration with matching getters.
/// Arrange: default valid RedirectMemberDeclarationParams and one targeted invalid override per refusal branch.
/// Act: call RedirectMemberDeclaration::try_new on each invalid parameter set and on the valid parameter set.
/// Assert: every invalid set returns its exact typed RedirectDeclarationError variant and the valid set succeeds with all seventeen getters matching the inputs.
#[test]
fn member_declaration_enforces_all_invariants_and_exposes_getters() {
    // Arrange
    let empty_cases = [
        (
            RedirectMemberDeclarationParamsOverrides {
                accepted_scopes: Some(BTreeSet::new()),
                ..Default::default()
            },
            RedirectDeclarationDomain::RedirectScope,
        ),
        (
            RedirectMemberDeclarationParamsOverrides {
                accepted_target_bindings: Some(BTreeSet::new()),
                ..Default::default()
            },
            RedirectDeclarationDomain::TargetBindingKind,
        ),
        (
            RedirectMemberDeclarationParamsOverrides {
                accepted_backup_policies: Some(BTreeSet::new()),
                ..Default::default()
            },
            RedirectDeclarationDomain::BackupPolicy,
        ),
        (
            RedirectMemberDeclarationParamsOverrides {
                accepted_principal_forms: Some(BTreeSet::new()),
                ..Default::default()
            },
            RedirectDeclarationDomain::PrincipalForm,
        ),
        (
            RedirectMemberDeclarationParamsOverrides {
                accepted_commitment_schemes: Some(BTreeSet::new()),
                ..Default::default()
            },
            RedirectDeclarationDomain::CommitmentScheme,
        ),
        (
            RedirectMemberDeclarationParamsOverrides {
                accepted_merkle_codecs: Some(BTreeSet::new()),
                ..Default::default()
            },
            RedirectDeclarationDomain::MerkleCodec,
        ),
    ];
    let mut missing_finalize = RedirectOperationKind::ALL
        .into_iter()
        .collect::<BTreeSet<_>>();
    missing_finalize.remove(&RedirectOperationKind::FinalizeRedirect);
    let mut missing_relation = RedirectCrossSlotRelation::ALL
        .into_iter()
        .collect::<BTreeSet<_>>();
    missing_relation.remove(&RedirectCrossSlotRelation::PriorSnapshotMatchesScopeTarget);
    let valid_params = build_redirect_member_declaration_params(Default::default());

    // Act & Assert
    assert_eq!(
        RedirectMemberDeclaration::try_new(build_redirect_member_declaration_params(
            RedirectMemberDeclarationParamsOverrides {
                performs_irreversible_effect: Some(false),
                ..Default::default()
            }
        )),
        Err(RedirectDeclarationError::NonIrreversibleDeclaration)
    );
    for mode in [
        RedirectFinalityMode::Resumable,
        RedirectFinalityMode::Terminal,
    ] {
        assert_eq!(
            RedirectMemberDeclaration::try_new(build_redirect_member_declaration_params(
                RedirectMemberDeclarationParamsOverrides {
                    finality_mode: Some(mode),
                    ..Default::default()
                }
            )),
            Err(RedirectDeclarationError::UnsupportedFinalityMode {
                finality_mode: mode,
            })
        );
    }
    for (overrides, domain) in empty_cases {
        assert_eq!(
            RedirectMemberDeclaration::try_new(build_redirect_member_declaration_params(overrides)),
            Err(RedirectDeclarationError::EmptyAcceptedSet { domain })
        );
    }
    assert_eq!(
        RedirectMemberDeclaration::try_new(build_redirect_member_declaration_params(
            RedirectMemberDeclarationParamsOverrides {
                accepted_operations: Some(missing_finalize),
                ..Default::default()
            }
        )),
        Err(RedirectDeclarationError::IncompleteCohesiveOperationSet {
            missing_operation: RedirectOperationKind::FinalizeRedirect,
        })
    );
    assert_eq!(
        RedirectMemberDeclaration::try_new(build_redirect_member_declaration_params(
            RedirectMemberDeclarationParamsOverrides {
                required_relations: Some(missing_relation),
                ..Default::default()
            }
        )),
        Err(RedirectDeclarationError::IncompleteRequiredRelationSet {
            missing_relation: RedirectCrossSlotRelation::PriorSnapshotMatchesScopeTarget,
        })
    );
    assert_eq!(
        RedirectMemberDeclaration::try_new(build_redirect_member_declaration_params(
            RedirectMemberDeclarationParamsOverrides {
                accepted_scopes: Some(BTreeSet::from([RedirectScope::Project])),
                accepted_target_bindings: Some(BTreeSet::from([
                    RedirectTargetBindingKind::UserConfig,
                ])),
                ..Default::default()
            }
        )),
        Err(
            RedirectDeclarationError::IncompatibleAcceptedTargetBindings {
                scope: RedirectScope::Project,
            }
        )
    );
    assert_eq!(
        RedirectMemberDeclaration::try_new(build_redirect_member_declaration_params(
            RedirectMemberDeclarationParamsOverrides {
                min_presence_nonce_bytes: Some(build_redirect_presence_nonce_length(
                    RedirectPresenceNonceLengthParamsOverrides {
                        declared_byte_length: Some(64),
                    }
                )),
                max_presence_nonce_bytes: Some(build_redirect_presence_nonce_length(
                    RedirectPresenceNonceLengthParamsOverrides {
                        declared_byte_length: Some(32),
                    }
                )),
                ..Default::default()
            }
        )),
        Err(RedirectDeclarationError::InvertedPresenceNonceBounds {
            min_bytes: 64,
            max_bytes: 32,
        })
    );
    assert_eq!(
        RedirectMemberDeclaration::try_new(build_redirect_member_declaration_params(
            RedirectMemberDeclarationParamsOverrides {
                can_raise_post_admission_refusal: Some(false),
                ..Default::default()
            }
        )),
        Err(RedirectDeclarationError::PostAdmissionRefusalRequired)
    );

    let decl = RedirectMemberDeclaration::try_new(valid_params.clone())
        .expect("compliant member declaration succeeds");
    assert_eq!(decl.identifier(), valid_params.identifier);
    assert_eq!(decl.accepted_scopes(), &valid_params.accepted_scopes);
    assert_eq!(
        decl.accepted_target_bindings(),
        &valid_params.accepted_target_bindings
    );
    assert_eq!(
        decl.accepted_backup_policies(),
        &valid_params.accepted_backup_policies
    );
    assert_eq!(
        decl.accepted_principal_forms(),
        &valid_params.accepted_principal_forms
    );
    assert_eq!(
        decl.accepted_commitment_schemes(),
        &valid_params.accepted_commitment_schemes
    );
    assert_eq!(
        decl.accepted_merkle_codecs(),
        &valid_params.accepted_merkle_codecs
    );
    assert_eq!(
        decl.accepted_operations(),
        &valid_params.accepted_operations
    );
    assert_eq!(decl.required_relations(), &valid_params.required_relations);
    assert_eq!(
        decl.min_presence_nonce_bytes(),
        valid_params.min_presence_nonce_bytes
    );
    assert_eq!(
        decl.max_presence_nonce_bytes(),
        valid_params.max_presence_nonce_bytes
    );
    assert_eq!(
        decl.inner_selection_posture(),
        valid_params.inner_selection_posture
    );
    assert_eq!(
        decl.performs_irreversible_effect(),
        valid_params.performs_irreversible_effect
    );
    assert_eq!(decl.finality_mode(), valid_params.finality_mode);
    assert_eq!(
        decl.crash_repetition_mode(),
        valid_params.crash_repetition_mode
    );
    assert_eq!(
        decl.can_raise_post_admission_refusal(),
        valid_params.can_raise_post_admission_refusal
    );
    assert_eq!(
        decl.post_effect_refusal_possible(),
        valid_params.post_effect_refusal_possible
    );
} // member_declaration_enforces_all_invariants_and_exposes_getters
