//! Unit tests for `EnvelopeMemberDeclaration::try_new` accepted-form, suite-collaborator, per-operation slot, effect-posture, crash-repetition, and post-admission refusal branches.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use protocol_products::compatibility_suite::{
    SuiteChainFormsIdentifier, SuiteHashToScalarIdentifier, SuiteKdfIdentifier,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, WrapCoinsFormDescriptor,
};

use super::{
    EnvelopeCrashRepetitionPolicy, EnvelopeDeclarationError, EnvelopeDeclaredEffect,
    EnvelopeFinalityMode, EnvelopeIdentifier, EnvelopeMemberDeclaration,
    EnvelopeMemberDeclarationConstructorParamsOverrides, EnvelopeOperation,
    EnvelopeOperationSlotDeclarationOverrides,
    build_envelope_member_declaration_constructor_params,
    build_envelope_operation_slot_declaration,
};

/// Covers: CR-04, LC-08, IW-05, S32, BRANCH-DECLARATION-FORMS-SUITE-OR-SLOTS-MISMATCH@v2
/// Contract: EnvelopeMemberDeclaration::try_new refuses tampered accepted credential/envelope/wrap-coins/commit-mode sets, chain-forms/KDF/hash-to-scalar suite bindings, or per-operation slot declarations.
/// Arrange: ten overrides tampering each accepted-form slice, suite-collaborator slice, and operation_declarations (mutated entry, truncated vector, and extra trailing entry).
/// Act: evaluate EnvelopeMemberDeclaration::try_new on each tampered parameter set.
/// Assert: returns AcceptedFormsMismatch, AdmittedChainFormsMismatch, AdmittedSuiteKdfMismatch, AdmittedHashToScalarMismatch, or OperationSlotOrRelationMismatch naming the exact offending EnvelopeOperation.
#[test]
fn try_new_refuses_tampered_accepted_forms_suite_collaborators_and_operation_slots() {
    // Arrange
    let id = EnvelopeIdentifier::DualMlweElgamalBls12_381;
    let mut altered_ops = id.operation_declarations().to_vec();
    altered_ops[2] =
        build_envelope_operation_slot_declaration(EnvelopeOperationSlotDeclarationOverrides {
            operation: Some(EnvelopeOperation::Wrap),
            single_use_input_slots: Some(&[]),
            ..Default::default()
        });
    let truncated_ops = id.operation_declarations()[..3].to_vec();
    let mut extra_ops = id.operation_declarations().to_vec();
    extra_ops.push(build_envelope_operation_slot_declaration(
        EnvelopeOperationSlotDeclarationOverrides {
            operation: Some(EnvelopeOperation::VerifyPop),
            ..Default::default()
        },
    ));
    let forms_err = EnvelopeDeclarationError::AcceptedFormsMismatch { identifier: id };
    let cases = [
        (
            "BRANCH-DECLARATION-FORMS-SUITE-OR-SLOTS-MISMATCH: credential forms",
            build_envelope_member_declaration_constructor_params(
                EnvelopeMemberDeclarationConstructorParamsOverrides {
                    identifier: Some(id),
                    accepted_credential_forms: Some(BTreeSet::from([
                        CredentialForm::C12MpCat5Asset,
                    ])),
                    ..Default::default()
                },
            ),
            forms_err.clone(),
        ),
        (
            "BRANCH-DECLARATION-FORMS-SUITE-OR-SLOTS-MISMATCH: envelope forms",
            build_envelope_member_declaration_constructor_params(
                EnvelopeMemberDeclarationConstructorParamsOverrides {
                    identifier: Some(id),
                    accepted_envelope_forms: Some(BTreeSet::from([
                        EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
                    ])),
                    ..Default::default()
                },
            ),
            forms_err.clone(),
        ),
        (
            "BRANCH-DECLARATION-FORMS-SUITE-OR-SLOTS-MISMATCH: wrap-coins forms",
            build_envelope_member_declaration_constructor_params(
                EnvelopeMemberDeclarationConstructorParamsOverrides {
                    identifier: Some(id),
                    accepted_wrap_coins_forms: Some(BTreeSet::from([
                        WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
                    ])),
                    ..Default::default()
                },
            ),
            forms_err.clone(),
        ),
        (
            "BRANCH-DECLARATION-FORMS-SUITE-OR-SLOTS-MISMATCH: wrap commit modes",
            build_envelope_member_declaration_constructor_params(
                EnvelopeMemberDeclarationConstructorParamsOverrides {
                    identifier: Some(id),
                    accepted_wrap_commit_modes: Some(BTreeSet::from([
                        SingleUseCommitMode::OutputEmission,
                        SingleUseCommitMode::HolderAssistedGrantEmission,
                    ])),
                    ..Default::default()
                },
            ),
            forms_err,
        ),
        (
            "BRANCH-DECLARATION-FORMS-SUITE-OR-SLOTS-MISMATCH: admitted chain forms",
            build_envelope_member_declaration_constructor_params(
                EnvelopeMemberDeclarationConstructorParamsOverrides {
                    identifier: Some(EnvelopeIdentifier::ElgamalBn254Arkworks),
                    admitted_chain_forms: Some(BTreeSet::from([
                        SuiteChainFormsIdentifier::Evm,
                        SuiteChainFormsIdentifier::ChainPq,
                    ])),
                    ..Default::default()
                },
            ),
            EnvelopeDeclarationError::AdmittedChainFormsMismatch {
                identifier: EnvelopeIdentifier::ElgamalBn254Arkworks,
            },
        ),
        (
            "BRANCH-DECLARATION-FORMS-SUITE-OR-SLOTS-MISMATCH: admitted suite KDFs",
            build_envelope_member_declaration_constructor_params(
                EnvelopeMemberDeclarationConstructorParamsOverrides {
                    identifier: Some(id),
                    admitted_suite_kdfs: Some(BTreeSet::from([
                        SuiteKdfIdentifier::Kmac256,
                        SuiteKdfIdentifier::Blake3Keyed,
                    ])),
                    ..Default::default()
                },
            ),
            EnvelopeDeclarationError::AdmittedSuiteKdfMismatch { identifier: id },
        ),
        (
            "BRANCH-DECLARATION-FORMS-SUITE-OR-SLOTS-MISMATCH: admitted hash-to-scalars",
            build_envelope_member_declaration_constructor_params(
                EnvelopeMemberDeclarationConstructorParamsOverrides {
                    identifier: Some(id),
                    admitted_hash_to_scalars: Some(BTreeSet::from([
                        SuiteHashToScalarIdentifier::Keccak256,
                    ])),
                    ..Default::default()
                },
            ),
            EnvelopeDeclarationError::AdmittedHashToScalarMismatch { identifier: id },
        ),
        (
            "BRANCH-DECLARATION-FORMS-SUITE-OR-SLOTS-MISMATCH: mutated Wrap operation",
            build_envelope_member_declaration_constructor_params(
                EnvelopeMemberDeclarationConstructorParamsOverrides {
                    identifier: Some(id),
                    operation_declarations: Some(altered_ops),
                    ..Default::default()
                },
            ),
            EnvelopeDeclarationError::OperationSlotOrRelationMismatch {
                identifier: id,
                operation: EnvelopeOperation::Wrap,
            },
        ),
        (
            "BRANCH-DECLARATION-FORMS-SUITE-OR-SLOTS-MISMATCH: truncated Unwrap operation",
            build_envelope_member_declaration_constructor_params(
                EnvelopeMemberDeclarationConstructorParamsOverrides {
                    identifier: Some(id),
                    operation_declarations: Some(truncated_ops),
                    ..Default::default()
                },
            ),
            EnvelopeDeclarationError::OperationSlotOrRelationMismatch {
                identifier: id,
                operation: EnvelopeOperation::Unwrap,
            },
        ),
        (
            "BRANCH-DECLARATION-FORMS-SUITE-OR-SLOTS-MISMATCH: extra VerifyPop operation",
            build_envelope_member_declaration_constructor_params(
                EnvelopeMemberDeclarationConstructorParamsOverrides {
                    identifier: Some(id),
                    operation_declarations: Some(extra_ops),
                    ..Default::default()
                },
            ),
            EnvelopeDeclarationError::OperationSlotOrRelationMismatch {
                identifier: id,
                operation: EnvelopeOperation::VerifyPop,
            },
        ),
    ];

    for (case_name, params, expected_error) in cases {
        // Act
        let actual = EnvelopeMemberDeclaration::try_new(params);

        // Assert
        assert_eq!(actual, Err(expected_error), "{case_name}");
    }
} // try_new_refuses_tampered_accepted_forms_suite_collaborators_and_operation_slots

/// Covers: CR-04, IW-05, BRANCH-DECLARATION-EFFECT-OR-REFUSAL-POSTURE-MISMATCH
/// Contract: EnvelopeMemberDeclaration::try_new refuses Irreversible effect postures, DeterministicReplaySafe crash-repetition policies, and false post-admission refusal flags.
/// Arrange: three single-field overrides setting Irreversible { Resumable, true }, DeterministicReplaySafe, and can_raise_post_admission_refusal = false on MlweCat5.
/// Act: evaluate EnvelopeMemberDeclaration::try_new on each parameter set.
/// Assert: returns IrreversibleEffectDisallowedForEnvelopeFamily, CrashRepetitionPolicyMismatch, and PostAdmissionRefusalMustBeDeclared.
#[test]
fn try_new_refuses_irreversible_effect_wrong_crash_policy_and_disabled_refusal_flag() {
    // Arrange
    let cases = [
        (
            "BRANCH-DECLARATION-EFFECT-OR-REFUSAL-POSTURE-MISMATCH: irreversible effect",
            build_envelope_member_declaration_constructor_params(
                EnvelopeMemberDeclarationConstructorParamsOverrides {
                    identifier: Some(EnvelopeIdentifier::MlweCat5),
                    declared_effect: Some(EnvelopeDeclaredEffect::Irreversible {
                        finality_mode: EnvelopeFinalityMode::Resumable,
                        refusal_can_follow_own_effect: true,
                    }),
                    ..Default::default()
                },
            ),
            EnvelopeDeclarationError::IrreversibleEffectDisallowedForEnvelopeFamily {
                identifier: EnvelopeIdentifier::MlweCat5,
                finality_mode: EnvelopeFinalityMode::Resumable,
            },
        ),
        (
            "BRANCH-DECLARATION-EFFECT-OR-REFUSAL-POSTURE-MISMATCH: crash repetition policy",
            build_envelope_member_declaration_constructor_params(
                EnvelopeMemberDeclarationConstructorParamsOverrides {
                    identifier: Some(EnvelopeIdentifier::MlweCat5),
                    crash_repetition_policy: Some(
                        EnvelopeCrashRepetitionPolicy::DeterministicReplaySafe,
                    ),
                    ..Default::default()
                },
            ),
            EnvelopeDeclarationError::CrashRepetitionPolicyMismatch {
                identifier: EnvelopeIdentifier::MlweCat5,
                expected_policy: EnvelopeCrashRepetitionPolicy::SingleUseWrapCoinsGuarded,
                actual_policy: EnvelopeCrashRepetitionPolicy::DeterministicReplaySafe,
            },
        ),
        (
            "BRANCH-DECLARATION-EFFECT-OR-REFUSAL-POSTURE-MISMATCH: post-admission refusal flag",
            build_envelope_member_declaration_constructor_params(
                EnvelopeMemberDeclarationConstructorParamsOverrides {
                    identifier: Some(EnvelopeIdentifier::MlweCat5),
                    can_raise_post_admission_refusal: Some(false),
                    ..Default::default()
                },
            ),
            EnvelopeDeclarationError::PostAdmissionRefusalMustBeDeclared {
                identifier: EnvelopeIdentifier::MlweCat5,
            },
        ),
    ];

    for (case_name, params, expected_error) in cases {
        // Act
        let actual = EnvelopeMemberDeclaration::try_new(params);

        // Assert
        assert_eq!(actual, Err(expected_error), "{case_name}");
    }
} // try_new_refuses_irreversible_effect_wrong_crash_policy_and_disabled_refusal_flag
