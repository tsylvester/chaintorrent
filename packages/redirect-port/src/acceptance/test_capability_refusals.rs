//! Unit tests for target-binding, principal-form, commitment-scheme, and Merkle-codec refusal branches in `accept_redirect`.

use std::collections::BTreeSet;

use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};

use crate::declaration::{
    RedirectIdentifier, RedirectInputSlotFormsOverrides, RedirectMemberDeclarationParamsOverrides,
    RedirectPresentRootForm, RedirectScope, RedirectScopeFormOverrides, RedirectScopedBindingForm,
    RedirectStagePlanParamsOverrides, RedirectTargetBindingKind, build_redirect_input_slot_forms,
    build_redirect_member_declaration, build_redirect_scope_form, build_redirect_stage_plan_params,
};

use super::{
    RedirectAcceptanceDepsOverrides, RedirectAcceptanceParamsOverrides, RedirectCompositionRefusal,
    RedirectRootFormSlot, RedirectUnacceptedCommitmentScheme, RedirectUnacceptedMerkleCodec,
    RedirectUnacceptedPrincipalForm, RedirectUnacceptedTargetBinding, accept_redirect,
    build_redirect_acceptance_deps, build_redirect_acceptance_params,
};

/// Covers: IC-05, SI-07, IC-06, BRANCH-ACCEPT-UNACCEPTED-TARGET-BINDING
/// Contract: when payload.scope_target.scoped_binding.target_binding_kind() is absent from declaration.accepted_target_bindings, accept_redirect returns UnacceptedTargetBinding.
/// Arrange: UserConfig-only declaration accepting Proxy scope, plan params for Proxy, and ProxyDirectory input slot form.
/// Act: invoke accept_redirect.
/// Assert: returns Err(UnacceptedTargetBinding) carrying Npm, Proxy, DirectoryRootCommitted, and {UserConfig}.
#[test]
fn accept_redirect_refuses_unaccepted_target_binding() {
    // Arrange
    let deps = build_redirect_acceptance_deps(RedirectAcceptanceDepsOverrides::default());
    let accepted_scopes: BTreeSet<RedirectScope> = [RedirectScope::User, RedirectScope::Proxy]
        .into_iter()
        .collect();
    let accepted_target_bindings: BTreeSet<RedirectTargetBindingKind> =
        [RedirectTargetBindingKind::UserConfig]
            .into_iter()
            .collect();
    let declaration = build_redirect_member_declaration(RedirectMemberDeclarationParamsOverrides {
        accepted_scopes: Some(accepted_scopes),
        accepted_target_bindings: Some(accepted_target_bindings.clone()),
        ..Default::default()
    });
    let plan_params = build_redirect_stage_plan_params(RedirectStagePlanParamsOverrides {
        scope: Some(RedirectScope::Proxy),
        ..Default::default()
    });
    let params = build_redirect_acceptance_params(
        &declaration,
        RedirectAcceptanceParamsOverrides {
            plan_params: Some(plan_params),
            execution_scope: None,
        },
    );
    let payload = build_redirect_input_slot_forms(RedirectInputSlotFormsOverrides {
        scope_target: Some(build_redirect_scope_form(RedirectScopeFormOverrides {
            scoped_binding: Some(RedirectScopedBindingForm::ProxyDirectory {
                directory_root_form: RedirectPresentRootForm::PlaintextPublicCtMerkle512 {
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
            }),
            ..Default::default()
        })),
        ..Default::default()
    });

    // Act
    let result = accept_redirect(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(RedirectCompositionRefusal::UnacceptedTargetBinding(
            Box::new(RedirectUnacceptedTargetBinding {
                member: RedirectIdentifier::Npm,
                scope: RedirectScope::Proxy,
                requested_target_binding: RedirectTargetBindingKind::DirectoryRootCommitted,
                accepted_target_bindings,
            })
        ))
    );
} // accept_redirect_refuses_unaccepted_target_binding

/// Covers: IC-05, IC-06, BRANCH-ACCEPT-UNACCEPTED-PRINCIPAL-FORM
/// Contract: a control principal form absent from declaration.accepted_principal_forms returns UnacceptedPrincipalForm.
/// Arrange: declaration accepting only EvmBytes20 and payload.scope_target carrying ProtocolBytes64.
/// Act: invoke accept_redirect.
/// Assert: returns Err(UnacceptedPrincipalForm) carrying Npm, ProtocolBytes64, and {EvmBytes20}.
#[test]
fn accept_redirect_refuses_unaccepted_principal_form() {
    // Arrange
    let deps = build_redirect_acceptance_deps(RedirectAcceptanceDepsOverrides::default());
    let accepted_principal_forms: BTreeSet<PrincipalIdFormDescriptor> =
        [PrincipalIdFormDescriptor::EvmBytes20]
            .into_iter()
            .collect();
    let declaration = build_redirect_member_declaration(RedirectMemberDeclarationParamsOverrides {
        accepted_principal_forms: Some(accepted_principal_forms.clone()),
        ..Default::default()
    });
    let params = build_redirect_acceptance_params(
        &declaration,
        RedirectAcceptanceParamsOverrides::default(),
    );
    let payload = build_redirect_input_slot_forms(RedirectInputSlotFormsOverrides {
        scope_target: Some(build_redirect_scope_form(RedirectScopeFormOverrides {
            principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
            ..Default::default()
        })),
        ..Default::default()
    });

    // Act
    let result = accept_redirect(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(RedirectCompositionRefusal::UnacceptedPrincipalForm(
            Box::new(RedirectUnacceptedPrincipalForm {
                member: RedirectIdentifier::Npm,
                requested_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                accepted_principal_forms,
            })
        ))
    );
} // accept_redirect_refuses_unaccepted_principal_form

/// Covers: IC-05, IC-06, BRANCH-ACCEPT-UNACCEPTED-COMMITMENT-SCHEME
/// Contract: unaccepted commitment schemes are refused on AppliedConfig ahead of TargetDirectory and ahead of Merkle codec checks.
/// Arrange: declaration accepting only CtMerkle512_4kV1 and FieldFrame; case 1 violates AppliedConfig scheme and TargetDirectory codec; case 2 admits AppliedConfig scheme while violating TargetDirectory scheme and codec.
/// Act: invoke accept_redirect for both cases.
/// Assert: case 1 reports UnacceptedCommitmentScheme on AppliedConfig; case 2 reports UnacceptedCommitmentScheme on TargetDirectory.
#[test]
fn accept_redirect_refuses_unaccepted_commitment_scheme_in_slot_and_codec_precedence_order() {
    // Arrange
    let deps = build_redirect_acceptance_deps(RedirectAcceptanceDepsOverrides::default());
    let accepted_schemes: BTreeSet<CommitmentSchemeId> =
        [CommitmentSchemeId::CtMerkle512_4kV1].into_iter().collect();
    let accepted_codecs: BTreeSet<MerkleCodecKind> =
        [MerkleCodecKind::FieldFrame].into_iter().collect();
    let declaration = build_redirect_member_declaration(RedirectMemberDeclarationParamsOverrides {
        accepted_commitment_schemes: Some(accepted_schemes.clone()),
        accepted_merkle_codecs: Some(accepted_codecs),
        ..Default::default()
    });
    let params = build_redirect_acceptance_params(
        &declaration,
        RedirectAcceptanceParamsOverrides::default(),
    );
    let disallowed_root = RedirectPresentRootForm::PlaintextKeyed {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: MerkleCodecKind::EvmAbi,
    };
    let admitted_scheme_bad_codec = RedirectPresentRootForm::PlaintextPublicCtMerkle512 {
        codec_kind: MerkleCodecKind::EvmAbi,
    };
    let applied_bad_payload = build_redirect_input_slot_forms(RedirectInputSlotFormsOverrides {
        scope_target: Some(build_redirect_scope_form(RedirectScopeFormOverrides {
            scoped_binding: Some(RedirectScopedBindingForm::Project {
                directory_root_form: disallowed_root,
            }),
            applied_config_root_form: Some(disallowed_root),
            ..Default::default()
        })),
        ..Default::default()
    });
    let directory_bad_payload = build_redirect_input_slot_forms(RedirectInputSlotFormsOverrides {
        scope_target: Some(build_redirect_scope_form(RedirectScopeFormOverrides {
            scoped_binding: Some(RedirectScopedBindingForm::Project {
                directory_root_form: disallowed_root,
            }),
            applied_config_root_form: Some(admitted_scheme_bad_codec),
            ..Default::default()
        })),
        ..Default::default()
    });

    // Act
    let applied_result = accept_redirect(&deps, params, applied_bad_payload);
    let directory_result = accept_redirect(&deps, params, directory_bad_payload);

    // Assert
    assert_eq!(
        applied_result,
        Err(RedirectCompositionRefusal::UnacceptedCommitmentScheme(
            Box::new(RedirectUnacceptedCommitmentScheme {
                member: RedirectIdentifier::Npm,
                slot: RedirectRootFormSlot::AppliedConfig,
                requested_scheme: CommitmentSchemeId::Blake3Bao1k,
                accepted_schemes: accepted_schemes.clone(),
            })
        ))
    );
    assert_eq!(
        directory_result,
        Err(RedirectCompositionRefusal::UnacceptedCommitmentScheme(
            Box::new(RedirectUnacceptedCommitmentScheme {
                member: RedirectIdentifier::Npm,
                slot: RedirectRootFormSlot::TargetDirectory,
                requested_scheme: CommitmentSchemeId::Blake3Bao1k,
                accepted_schemes,
            })
        ))
    );
} // accept_redirect_refuses_unaccepted_commitment_scheme_in_slot_and_codec_precedence_order

/// Covers: IC-05, IC-06, BRANCH-ACCEPT-UNACCEPTED-MERKLE-CODEC
/// Contract: once commitment schemes pass, unaccepted Merkle codecs are refused on AppliedConfig ahead of TargetDirectory.
/// Arrange: declaration accepting only FieldFrame; case 1 puts EvmAbi on both slots; case 2 puts FieldFrame on AppliedConfig and EvmAbi on TargetDirectory.
/// Act: invoke accept_redirect for both cases.
/// Assert: case 1 reports UnacceptedMerkleCodec on AppliedConfig; case 2 reports UnacceptedMerkleCodec on TargetDirectory.
#[test]
fn accept_redirect_refuses_unaccepted_merkle_codec_with_applied_config_precedence() {
    // Arrange
    let deps = build_redirect_acceptance_deps(RedirectAcceptanceDepsOverrides::default());
    let accepted_codecs: BTreeSet<MerkleCodecKind> =
        [MerkleCodecKind::FieldFrame].into_iter().collect();
    let declaration = build_redirect_member_declaration(RedirectMemberDeclarationParamsOverrides {
        accepted_merkle_codecs: Some(accepted_codecs.clone()),
        ..Default::default()
    });
    let params = build_redirect_acceptance_params(
        &declaration,
        RedirectAcceptanceParamsOverrides::default(),
    );
    let bad_codec_root = RedirectPresentRootForm::PlaintextPublicCtMerkle512 {
        codec_kind: MerkleCodecKind::EvmAbi,
    };
    let good_codec_root = RedirectPresentRootForm::PlaintextPublicCtMerkle512 {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let applied_bad_payload = build_redirect_input_slot_forms(RedirectInputSlotFormsOverrides {
        scope_target: Some(build_redirect_scope_form(RedirectScopeFormOverrides {
            scoped_binding: Some(RedirectScopedBindingForm::Project {
                directory_root_form: bad_codec_root,
            }),
            applied_config_root_form: Some(bad_codec_root),
            ..Default::default()
        })),
        ..Default::default()
    });
    let directory_bad_payload = build_redirect_input_slot_forms(RedirectInputSlotFormsOverrides {
        scope_target: Some(build_redirect_scope_form(RedirectScopeFormOverrides {
            scoped_binding: Some(RedirectScopedBindingForm::Project {
                directory_root_form: bad_codec_root,
            }),
            applied_config_root_form: Some(good_codec_root),
            ..Default::default()
        })),
        ..Default::default()
    });

    // Act
    let applied_result = accept_redirect(&deps, params, applied_bad_payload);
    let directory_result = accept_redirect(&deps, params, directory_bad_payload);

    // Assert
    assert_eq!(
        applied_result,
        Err(RedirectCompositionRefusal::UnacceptedMerkleCodec(Box::new(
            RedirectUnacceptedMerkleCodec {
                member: RedirectIdentifier::Npm,
                slot: RedirectRootFormSlot::AppliedConfig,
                requested_codec: MerkleCodecKind::EvmAbi,
                accepted_codecs: accepted_codecs.clone(),
            }
        )))
    );
    assert_eq!(
        directory_result,
        Err(RedirectCompositionRefusal::UnacceptedMerkleCodec(Box::new(
            RedirectUnacceptedMerkleCodec {
                member: RedirectIdentifier::Npm,
                slot: RedirectRootFormSlot::TargetDirectory,
                requested_codec: MerkleCodecKind::EvmAbi,
                accepted_codecs,
            }
        )))
    );
} // accept_redirect_refuses_unaccepted_merkle_codec_with_applied_config_precedence
