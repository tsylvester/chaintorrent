//! Unit tests for `run_redirect_producer_contract` and `run_redirect_consumer_contract` success and violation paths in [`super`].

use std::collections::BTreeSet;
use std::sync::Arc;

use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};

use crate::declaration::{
    RedirectBackupPolicy, RedirectIdentifier, RedirectMemberDeclarationParamsOverrides,
    RedirectPresenceNonceLengthParamsOverrides, RedirectScope, RedirectTargetBindingKind,
    build_redirect_member_declaration, build_redirect_presence_nonce_length,
};

use super::interface_contract::{RedirectContractCheck, RedirectMemberFactory};
use super::mock::{
    RedirectContractRegressionCaseOverrides, RedirectContractRunnerDepsOverrides,
    RedirectContractRunnerParamsOverrides, RedirectContractRunnerPayloadOverrides,
    RedirectContractViolationOverrides, build_redirect_contract_regression_case,
    build_redirect_contract_runner_deps, build_redirect_contract_runner_params,
    build_redirect_contract_runner_payload, build_redirect_contract_violation,
};
use super::test_harness::{TestPortBehavior, TestRedirectPort, poll_ready};
use super::{run_redirect_consumer_contract, run_redirect_producer_contract};

fn factory_for(
    declaration: crate::declaration::RedirectMemberDeclaration,
    behavior: TestPortBehavior,
) -> RedirectMemberFactory {
    Arc::new(move || TestRedirectPort::new_handle(declaration.clone(), behavior.clone()))
}

/// Covers: SI-07@v3, IC-06@v3, BRANCH-PRODUCER-CONTRACT-SUCCESS
/// Contract: run_redirect_producer_contract passes across replayed regression cases, every accepted form combination, exact bounds, lifecycle transitions, and ResumeByKey replay against a conformant port.
/// Arrange: a full conformant TestRedirectPort factory, a persisted regression case, and deterministic seed/sample_count.
/// Act: run run_redirect_producer_contract twice with identical seed and payload.
/// Assert: both runs return Ok with identical cases_verified > 0.
#[test]
fn producer_contract_succeeds_deterministically_against_conformant_port() -> Result<(), String> {
    // Arrange
    let declaration =
        build_redirect_member_declaration(RedirectMemberDeclarationParamsOverrides::default());
    let deps = build_redirect_contract_runner_deps(
        factory_for(declaration.clone(), TestPortBehavior::Conformant),
        RedirectContractRunnerDepsOverrides::default(),
    );
    let params = build_redirect_contract_runner_params(
        &declaration,
        RedirectContractRunnerParamsOverrides {
            seed: Some([0x19_u8; 32]),
            sample_count: Some(2),
        },
    );
    let regression =
        build_redirect_contract_regression_case(RedirectContractRegressionCaseOverrides {
            check: Some(RedirectContractCheck::FinalizerAndRevertEmission),
            case_label: Some("finalize_revert_seed".to_owned()),
            seed: Some([0x77_u8; 32]),
        });
    let payload = build_redirect_contract_runner_payload(RedirectContractRunnerPayloadOverrides {
        regression_cases: Some(vec![regression]),
    });

    // Act
    let first = poll_ready(run_redirect_producer_contract(
        &deps,
        params,
        payload.clone(),
    ))?
    .map_err(|err| format!("first producer contract run failed: {err}"))?;
    let second = poll_ready(run_redirect_producer_contract(&deps, params, payload))?
        .map_err(|err| format!("second producer contract run failed: {err}"))?;

    // Assert
    assert!(first.cases_verified > 0);
    assert_eq!(first, second);
    Ok(())
} // producer_contract_succeeds_deterministically_against_conformant_port

/// Covers: SI-07@v3, IC-06@v3, BRANCH-PRODUCER-CONTRACT-VIOLATION
/// Contract: run_redirect_producer_contract halts with RedirectContractViolation naming the exact failing RedirectContractCheck and member when forward apply, provisional compensate, finalizer/revert, or ResumeByKey replay violates the contract.
/// Arrange: four faulty TestRedirectPort behaviors targeting ForwardApplyEmission, ProvisionalCompensateEmission, FinalizerAndRevertEmission, and ResumeByKeyReplay paired with whole expected RedirectContractViolation errors.
/// Act: execute run_redirect_producer_contract against each faulty factory.
/// Assert: each run returns Err(RedirectContractViolation) whole-equal to its expected RedirectContractViolation.
#[test]
fn producer_contract_detects_each_lifecycle_and_replay_violation() -> Result<(), String> {
    // Arrange
    let declaration = build_redirect_member_declaration(RedirectMemberDeclarationParamsOverrides {
        accepted_scopes: Some(BTreeSet::from([
            RedirectScope::User,
            RedirectScope::Project,
        ])),
        accepted_backup_policies: Some(BTreeSet::from([
            RedirectBackupPolicy::FailClosedOnConfigDrift,
        ])),
        accepted_principal_forms: Some(BTreeSet::from([PrincipalIdFormDescriptor::EvmBytes20])),
        accepted_commitment_schemes: Some(BTreeSet::from([CommitmentSchemeId::CtMerkle512_4kV1])),
        accepted_merkle_codecs: Some(BTreeSet::from([MerkleCodecKind::FieldFrame])),
        ..Default::default()
    });
    let params = build_redirect_contract_runner_params(
        &declaration,
        RedirectContractRunnerParamsOverrides {
            seed: Some([0x21_u8; 32]),
            sample_count: Some(1),
        },
    );
    let cases = [
        (
            "fail_forward_apply",
            TestPortBehavior::FailForwardApply,
            build_redirect_contract_violation(RedirectContractViolationOverrides {
                check: Some(RedirectContractCheck::ForwardApplyEmission),
                member: Some(RedirectIdentifier::Npm),
                detail: Some(
                    "BackupAndApply call failed: redirect_port error [disposition=pre_effect_failure, cause_kind=refusal_detail, unconsumed_single_use=unscoped:public:presence_confirmation_nonce:16B]: refusal_detail: unselected_identifier(identifier=npm)".to_owned(),
                ),
            }),
        ),
        (
            "fail_provisional_compensate",
            TestPortBehavior::FailProvisionalCompensate,
            build_redirect_contract_violation(RedirectContractViolationOverrides {
                check: Some(RedirectContractCheck::ProvisionalCompensateEmission),
                member: Some(RedirectIdentifier::Npm),
                detail: Some(
                    "SagaGoverned CompensateRestore call failed: redirect_port error [disposition=pre_effect_failure, cause_kind=refusal_detail, unconsumed_single_use=none]: refusal_detail: unselected_identifier(identifier=npm)".to_owned(),
                ),
            }),
        ),
        (
            "fail_finalizer_transition",
            TestPortBehavior::FailFinalizerTransition,
            build_redirect_contract_violation(RedirectContractViolationOverrides {
                check: Some(RedirectContractCheck::FinalizerAndRevertEmission),
                member: Some(RedirectIdentifier::Npm),
                detail: Some(
                    "FinalizeRedirect call failed: redirect_port error [disposition=pre_effect_failure, cause_kind=refusal_detail, unconsumed_single_use=none]: refusal_detail: unselected_identifier(identifier=npm)".to_owned(),
                ),
            }),
        ),
        (
            "fail_resume_by_key_replay",
            TestPortBehavior::FailResumeByKeyReplay,
            build_redirect_contract_violation(RedirectContractViolationOverrides {
                check: Some(RedirectContractCheck::ResumeByKeyReplay),
                member: Some(RedirectIdentifier::Npm),
                detail: Some(
                    "ResumeByKey replay failed: redirect_port error [disposition=pre_effect_failure, cause_kind=refusal_detail, unconsumed_single_use=none]: refusal_detail: live_lease_conflict".to_owned(),
                ),
            }),
        ),
    ];
    let mut rows = Vec::with_capacity(cases.len());
    for (label, behavior, expected_violation) in cases {
        let deps = build_redirect_contract_runner_deps(
            factory_for(declaration.clone(), behavior),
            RedirectContractRunnerDepsOverrides::default(),
        );
        let payload = build_redirect_contract_runner_payload(
            RedirectContractRunnerPayloadOverrides::default(),
        );
        rows.push((label, deps, payload, expected_violation));
    }

    for (label, deps, payload, expected_violation) in rows {
        // Act
        let violation = match poll_ready(run_redirect_producer_contract(&deps, params, payload))? {
            Ok(ok) => {
                return Err(format!(
                    "expected producer violation for {label}, got {ok:?}"
                ));
            }
            Err(violation) => violation,
        };

        // Assert
        assert_eq!(violation, expected_violation, "{label}");
    }
    Ok(())
} // producer_contract_detects_each_lifecycle_and_replay_violation

/// Covers: SI-07@v3, IC-06@v3, BRANCH-CONSUMER-CONTRACT-SUCCESS
/// Contract: run_redirect_consumer_contract passes across replayed regression cases, exact bounds, unaccepted closed descriptor variants, out-of-bounds nonces, cross-slot/scope refusals, shrinking malformed PrincipalId and MerkleRootProduct encodings, and single-use pre-effect recovery against a conformant port.
/// Arrange: a narrowed declaration exercising both accepted and unaccepted variants of every closed descriptor plus tightened presence-nonce bounds (24..=48) and a persisted regression case.
/// Act: run run_redirect_consumer_contract twice with identical seed and payload.
/// Assert: both runs return Ok with identical cases_verified > 0.
#[test]
fn consumer_contract_succeeds_deterministically_against_conformant_port() -> Result<(), String> {
    // Arrange
    let declaration = build_redirect_member_declaration(RedirectMemberDeclarationParamsOverrides {
        accepted_scopes: Some(BTreeSet::from([
            RedirectScope::Project,
            RedirectScope::Proxy,
        ])),
        accepted_target_bindings: Some(BTreeSet::from([
            RedirectTargetBindingKind::DirectoryRootCommitted,
        ])),
        accepted_backup_policies: Some(BTreeSet::from([
            RedirectBackupPolicy::FailClosedOnConfigDrift,
        ])),
        accepted_principal_forms: Some(BTreeSet::from([PrincipalIdFormDescriptor::EvmBytes20])),
        accepted_commitment_schemes: Some(BTreeSet::from([CommitmentSchemeId::CtMerkle512_4kV1])),
        accepted_merkle_codecs: Some(BTreeSet::from([MerkleCodecKind::FieldFrame])),
        min_presence_nonce_bytes: Some(build_redirect_presence_nonce_length(
            RedirectPresenceNonceLengthParamsOverrides {
                declared_byte_length: Some(24),
            },
        )),
        max_presence_nonce_bytes: Some(build_redirect_presence_nonce_length(
            RedirectPresenceNonceLengthParamsOverrides {
                declared_byte_length: Some(48),
            },
        )),
        ..Default::default()
    });
    let deps = build_redirect_contract_runner_deps(
        factory_for(declaration.clone(), TestPortBehavior::Conformant),
        RedirectContractRunnerDepsOverrides::default(),
    );
    let params = build_redirect_contract_runner_params(
        &declaration,
        RedirectContractRunnerParamsOverrides {
            seed: Some([0x33_u8; 32]),
            sample_count: Some(2),
        },
    );
    let regression =
        build_redirect_contract_regression_case(RedirectContractRegressionCaseOverrides {
            check: Some(RedirectContractCheck::MalformedProductValueRefusal),
            case_label: Some("malformed_principal_seed".to_owned()),
            seed: Some([0x88_u8; 32]),
        });
    let payload = build_redirect_contract_runner_payload(RedirectContractRunnerPayloadOverrides {
        regression_cases: Some(vec![regression]),
    });

    // Act
    let first = poll_ready(run_redirect_consumer_contract(
        &deps,
        params,
        payload.clone(),
    ))?
    .map_err(|err| format!("first consumer contract run failed: {err}"))?;
    let second = poll_ready(run_redirect_consumer_contract(&deps, params, payload))?
        .map_err(|err| format!("second consumer contract run failed: {err}"))?;

    // Assert
    assert!(first.cases_verified > 0);
    assert_eq!(first, second);
    Ok(())
} // consumer_contract_succeeds_deterministically_against_conformant_port

/// Covers: SI-07@v3, IC-06@v3, BRANCH-CONSUMER-CONTRACT-VIOLATION
/// Contract: run_redirect_consumer_contract halts with RedirectContractViolation naming the exact failing RedirectContractCheck and member when exact nonce bounds fail, unaccepted descriptors/out-of-bounds nonces/cross-slot mismatches/malformed products fail to refuse, or pre-effect refusals drop SingleUseWrapper recovery.
/// Arrange: six faulty TestRedirectPort behaviors targeting PresenceNonceExactBounds, UnacceptedDescriptorRefusal, PresenceNonceOutOfBoundsRefusal, CrossSlotAndScopeRefusal, MalformedProductValueRefusal, and SingleUsePreEffectRecovery paired with whole expected RedirectContractViolation errors.
/// Act: execute run_redirect_consumer_contract against each faulty factory.
/// Assert: each run returns Err(RedirectContractViolation) whole-equal to its expected RedirectContractViolation.
#[test]
fn consumer_contract_detects_every_boundary_refusal_and_recovery_violation() -> Result<(), String> {
    // Arrange
    let declaration = build_redirect_member_declaration(RedirectMemberDeclarationParamsOverrides {
        accepted_scopes: Some(BTreeSet::from([RedirectScope::Project])),
        accepted_target_bindings: Some(BTreeSet::from([
            RedirectTargetBindingKind::DirectoryRootCommitted,
        ])),
        accepted_backup_policies: Some(BTreeSet::from([
            RedirectBackupPolicy::FailClosedOnConfigDrift,
        ])),
        accepted_principal_forms: Some(BTreeSet::from([PrincipalIdFormDescriptor::EvmBytes20])),
        accepted_commitment_schemes: Some(BTreeSet::from([CommitmentSchemeId::CtMerkle512_4kV1])),
        accepted_merkle_codecs: Some(BTreeSet::from([MerkleCodecKind::FieldFrame])),
        min_presence_nonce_bytes: Some(build_redirect_presence_nonce_length(
            RedirectPresenceNonceLengthParamsOverrides {
                declared_byte_length: Some(20),
            },
        )),
        max_presence_nonce_bytes: Some(build_redirect_presence_nonce_length(
            RedirectPresenceNonceLengthParamsOverrides {
                declared_byte_length: Some(40),
            },
        )),
        ..Default::default()
    });
    let params = build_redirect_contract_runner_params(
        &declaration,
        RedirectContractRunnerParamsOverrides {
            seed: Some([0x44_u8; 32]),
            sample_count: Some(2),
        },
    );
    let cases = [
        (
            "fail_exact_min_nonce_bound",
            TestPortBehavior::FailExactMinNonceBound,
            build_redirect_contract_violation(RedirectContractViolationOverrides {
                check: Some(RedirectContractCheck::PresenceNonceExactBounds),
                member: Some(RedirectIdentifier::Npm),
                detail: Some(
                    "accepted bound case (port=4873, nonce_bytes=20) failed: redirect_port error [disposition=value_refusal, cause_kind=refusal_detail, unconsumed_single_use=unscoped:public:presence_confirmation_nonce:20B]: refusal_detail: receipt_form_refusal(expected_slot=input_consent_nonce)".to_owned(),
                ),
            }),
        ),
        (
            "accept_unaccepted_scope",
            TestPortBehavior::AcceptUnacceptedScope,
            build_redirect_contract_violation(RedirectContractViolationOverrides {
                check: Some(RedirectContractCheck::UnacceptedDescriptorRefusal),
                member: Some(RedirectIdentifier::Npm),
                detail: Some(
                    "unaccepted_scope: expected ValueRefusal(ReceiptFormRefusal), observed Ok(\"backup_and_apply\")".to_owned(),
                ),
            }),
        ),
        (
            "accept_out_of_bounds_nonce",
            TestPortBehavior::AcceptOutOfBoundsNonce,
            build_redirect_contract_violation(RedirectContractViolationOverrides {
                check: Some(RedirectContractCheck::PresenceNonceOutOfBoundsRefusal),
                member: Some(RedirectIdentifier::Npm),
                detail: Some(
                    "nonce_below_min: expected ValueRefusal(ReceiptFormRefusal), observed Ok(\"backup_and_apply\")".to_owned(),
                ),
            }),
        ),
        (
            "accept_disallowed_consent",
            TestPortBehavior::AcceptDisallowedConsent,
            build_redirect_contract_violation(RedirectContractViolationOverrides {
                check: Some(RedirectContractCheck::CrossSlotAndScopeRefusal),
                member: Some(RedirectIdentifier::Npm),
                detail: Some(
                    "apply_with_saga_governed_consent: expected ValueRefusal(ReceiptFormRefusal), observed Ok(\"backup_and_apply\")".to_owned(),
                ),
            }),
        ),
        (
            "accept_malformed_principal",
            TestPortBehavior::AcceptMalformedPrincipal,
            build_redirect_contract_violation(RedirectContractViolationOverrides {
                check: Some(RedirectContractCheck::MalformedProductValueRefusal),
                member: Some(RedirectIdentifier::Npm),
                detail: Some(
                    "malformed_principal_id: expected ValueRefusal(ReceiptFormRefusal), observed Ok(\"backup_and_apply\")".to_owned(),
                ),
            }),
        ),
        (
            "drop_single_use_on_refusal",
            TestPortBehavior::DropSingleUseOnRefusal,
            build_redirect_contract_violation(RedirectContractViolationOverrides {
                check: Some(RedirectContractCheck::SingleUsePreEffectRecovery),
                member: Some(RedirectIdentifier::Npm),
                detail: Some(
                    "unaccepted_scope: pre-effect refusal failed to return intact SingleUseWrapper"
                        .to_owned(),
                ),
            }),
        ),
    ];
    let mut rows = Vec::with_capacity(cases.len());
    for (label, behavior, expected_violation) in cases {
        let deps = build_redirect_contract_runner_deps(
            factory_for(declaration.clone(), behavior),
            RedirectContractRunnerDepsOverrides::default(),
        );
        let payload = build_redirect_contract_runner_payload(
            RedirectContractRunnerPayloadOverrides::default(),
        );
        rows.push((label, deps, payload, expected_violation));
    }

    for (label, deps, payload, expected_violation) in rows {
        // Act
        let violation = match poll_ready(run_redirect_consumer_contract(&deps, params, payload))? {
            Ok(ok) => {
                return Err(format!(
                    "expected consumer violation for {label}, got {ok:?}"
                ));
            }
            Err(violation) => violation,
        };

        // Assert
        assert_eq!(violation, expected_violation, "{label}");
    }
    Ok(())
} // consumer_contract_detects_every_boundary_refusal_and_recovery_violation
