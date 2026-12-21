//! Unit tests for move-only [`FirewallInput`], [`FirewallInputCommitError`], [`FirewallInvocationEnvelope`], [`FirewallPortPayload`], [`FirewallAdmittedInvocation`], descriptor-only formatting, and test equality.

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, SecretWrapperConstructorParamsOverrides, SecretWrapperError,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParamsOverrides, SingleUseCommitReceipt, SingleUseScope,
    SingleUseWrapperError, build_single_use_commit_params,
};

use crate::declaration::{
    FIREWALL_INPUT_FINGERPRINT_CUSTOMIZATION, FIREWALL_PRESENCE_NONCE_BYTES, FirewallConsentPolicy,
    FirewallDeclarationError, FirewallInputForms, FirewallOperationKind,
    FirewallPresenceNonceConstructorParamsOverrides, FirewallPresenceSlotFormDescriptor,
    FirewallRuleBaseFormOverrides, FirewallRuleFormDescriptor,
    FirewallRuleSpecConstructorParamsOverrides, build_firewall_presence_nonce,
    build_firewall_rule_base_form, build_firewall_rule_spec,
};

use super::interface::{
    FirewallAdmittedInvocation, FirewallCommittedInput, FirewallInput, FirewallInputCommitError,
    FirewallInvocationEnvelope, FirewallInvocationEnvelopeKind, FirewallPortPayload,
};
use super::mock::{
    FirewallAdmittedInvocationOverrides, FirewallCommittedInputOverrides,
    FirewallInputCommitErrorOverrides, FirewallInputPartsOverrides,
    FirewallPortInputFingerprintParamsOverrides, FirewallPortPayloadOverrides,
    build_firewall_admitted_invocation, build_firewall_committed_input, build_firewall_input,
    build_firewall_input_commit_error, build_firewall_port_input_fingerprint_params,
    build_firewall_port_payload,
};

const TEST_DIGEST_KEY: &[u8] = b"firewall-port-input-fingerprint-key-01";
const NONCE_CANARY_BYTES: &[u8; FIREWALL_PRESENCE_NONCE_BYTES] =
    b"PRESENCE_NONCE_MUST_NOT_APPEAR!!";

/// Covers: SI-19, BRANCH-INPUT-PROJECTIONS-WITH-PRESENCE, BRANCH-INPUT-PROJECTIONS-WITHOUT-PRESENCE, BRANCH-INPUT-MANDATORY-PRESENCE-RELATION-SATISFIED, BRANCH-INPUT-MANDATORY-PRESENCE-RELATION-VIOLATED
/// Contract: FirewallInput projects rule_spec, presence_authorization, slot form, single-use descriptor, input_forms, and cross-slot relation accurately for present and absent nonces, and moves out parts/nonce by value.
/// Arrange: valid mutating input with nonce, valid read-only input without nonce, mutating input missing nonce, and read-only input carrying extraneous nonce.
/// Act: inspect projections and satisfies_mandatory_presence_relation on all four inputs, then move out parts and unconsumed nonce.
/// Assert: projections match exact forms, mandatory presence relation returns true only for aligned pairs, and into_parts/into_unconsumed_presence_nonce move the nonce intact.
#[test]
fn firewall_input_projections_presence_relation_and_by_value_extraction_hold() {
    // Arrange
    let nonce_bytes = NONCE_CANARY_BYTES.to_vec();
    let expected_nonce =
        build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
            nonce_bytes: Some(nonce_bytes.clone()),
            ..Default::default()
        });
    let with_presence = build_firewall_input(FirewallInputPartsOverrides {
        presence_authorization: Some(Some(build_firewall_presence_nonce(
            FirewallPresenceNonceConstructorParamsOverrides {
                nonce_bytes: Some(nonce_bytes),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let query_spec = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides {
        rule_form: Some(FirewallRuleFormDescriptor::QueryRuleState {
            base: build_firewall_rule_base_form(FirewallRuleBaseFormOverrides::default()),
            consent_policy: FirewallConsentPolicy::Prompt,
        }),
        ..Default::default()
    });
    let without_presence = build_firewall_input(FirewallInputPartsOverrides {
        rule_spec: Some(query_spec.clone()),
        presence_authorization: Some(None),
    });
    let mutating_missing_presence = build_firewall_input(FirewallInputPartsOverrides {
        presence_authorization: Some(None),
        ..Default::default()
    });
    let extra_nonce_bytes = vec![0x5A_u8; FIREWALL_PRESENCE_NONCE_BYTES];
    let expected_extra_nonce =
        build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
            nonce_bytes: Some(extra_nonce_bytes.clone()),
            ..Default::default()
        });
    let query_with_extraneous_presence = build_firewall_input(FirewallInputPartsOverrides {
        rule_spec: Some(query_spec.clone()),
        presence_authorization: Some(Some(build_firewall_presence_nonce(
            FirewallPresenceNonceConstructorParamsOverrides {
                nonce_bytes: Some(extra_nonce_bytes),
                ..Default::default()
            },
        ))),
    });

    // Act
    let present_slot_form = with_presence.presence_slot_form();
    let present_su_desc = with_presence.presence_single_use_form_descriptor();
    let present_forms = with_presence.input_forms();
    let present_satisfied = with_presence.satisfies_mandatory_presence_relation();
    let present_has_borrow = with_presence.presence_authorization().is_some();
    let present_rule = with_presence.rule_spec().clone();
    let extracted_parts = with_presence.into_parts();

    let absent_slot_form = without_presence.presence_slot_form();
    let absent_su_desc = without_presence.presence_single_use_form_descriptor();
    let absent_forms = without_presence.input_forms();
    let absent_satisfied = without_presence.satisfies_mandatory_presence_relation();
    let absent_borrow_none = without_presence.presence_authorization().is_none();
    let absent_extracted = without_presence.into_unconsumed_presence_nonce();

    let missing_satisfied = mutating_missing_presence.satisfies_mandatory_presence_relation();
    let extra_satisfied = query_with_extraneous_presence.satisfies_mandatory_presence_relation();
    let recovered_extra = query_with_extraneous_presence.into_unconsumed_presence_nonce();

    // Assert
    assert!(present_has_borrow);
    assert_eq!(
        present_slot_form,
        FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32
    );
    assert_eq!(
        present_su_desc,
        FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32.single_use_form_descriptor()
    );
    assert_eq!(
        present_forms,
        FirewallInputForms {
            rule_spec: present_rule.rule_form(),
            presence_authorization: FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32,
        }
    );
    assert!(present_satisfied);
    assert_eq!(extracted_parts.rule_spec, present_rule);
    assert_eq!(extracted_parts.presence_authorization, Some(expected_nonce));

    assert!(absent_borrow_none);
    assert_eq!(
        absent_slot_form,
        FirewallPresenceSlotFormDescriptor::AbsentForReadOnlyQuery
    );
    assert_eq!(absent_su_desc, None);
    assert_eq!(
        absent_forms,
        FirewallInputForms {
            rule_spec: query_spec.rule_form(),
            presence_authorization: FirewallPresenceSlotFormDescriptor::AbsentForReadOnlyQuery,
        }
    );
    assert!(absent_satisfied);
    assert_eq!(absent_extracted, None);

    assert!(!missing_satisfied);
    assert!(!extra_satisfied);
    assert_eq!(recovered_extra, Some(expected_extra_nonce));
} // firewall_input_projections_presence_relation_and_by_value_extraction_hold

/// Covers: SI-19, BRANCH-INPUT-FINGERPRINT-REFUSAL, BRANCH-INPUT-FINGERPRINT-VALID
/// Contract: FirewallInput::input_fingerprint computes a deterministic InputFingerprint without consuming self on valid inputs and surfaces FirewallDeclarationError unchanged while preserving self on invalid scope, presence, or digest key.
/// Arrange: valid mutating FirewallInput, SecretWrapper, compatible StageExecution key, and incompatible SagaCompensation key.
/// Act: invoke input_fingerprint with an empty digest_key, an incompatible execution scope, and valid parameters twice.
/// Assert: empty key returns SecretWrapper(EmptyDigestKey), incompatible scope returns IncompatibleExecutionScope, valid calls return identical non-zero InputFingerprint, and self retains its presence nonce unconsumed.
#[test]
fn firewall_input_fingerprint_succeeds_non_consumingly_and_surfaces_refusals() {
    // Arrange
    let expected_nonce =
        build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
            nonce_bytes: Some(NONCE_CANARY_BYTES.to_vec()),
            ..Default::default()
        });
    let input = build_firewall_input(FirewallInputPartsOverrides {
        presence_authorization: Some(Some(build_firewall_presence_nonce(
            FirewallPresenceNonceConstructorParamsOverrides {
                nonce_bytes: Some(NONCE_CANARY_BYTES.to_vec()),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default());
    let valid_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            ..Default::default()
        },
    );
    let wrong_scope_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::SagaCompensation),
            ..Default::default()
        },
    );

    // Act
    let empty_key_err = input.input_fingerprint(build_firewall_port_input_fingerprint_params(
        &secret,
        &[],
        FIREWALL_INPUT_FINGERPRINT_CUSTOMIZATION,
        &valid_key,
        FirewallPortInputFingerprintParamsOverrides,
    ));
    let scope_err = input.input_fingerprint(build_firewall_port_input_fingerprint_params(
        &secret,
        TEST_DIGEST_KEY,
        FIREWALL_INPUT_FINGERPRINT_CUSTOMIZATION,
        &wrong_scope_key,
        FirewallPortInputFingerprintParamsOverrides,
    ));
    let fp_first = input.input_fingerprint(build_firewall_port_input_fingerprint_params(
        &secret,
        TEST_DIGEST_KEY,
        FIREWALL_INPUT_FINGERPRINT_CUSTOMIZATION,
        &valid_key,
        FirewallPortInputFingerprintParamsOverrides,
    ));
    let fp_second = input.input_fingerprint(build_firewall_port_input_fingerprint_params(
        &secret,
        TEST_DIGEST_KEY,
        FIREWALL_INPUT_FINGERPRINT_CUSTOMIZATION,
        &valid_key,
        FirewallPortInputFingerprintParamsOverrides,
    ));

    // Assert
    assert_eq!(
        empty_key_err,
        Err(FirewallDeclarationError::SecretWrapper(
            SecretWrapperError::EmptyDigestKey
        ))
    );
    assert_eq!(
        scope_err,
        Err(FirewallDeclarationError::IncompatibleExecutionScope {
            operation: FirewallOperationKind::ApplyRule,
            scope: ExecutionIdempotencyScopeKind::SagaCompensation,
        })
    );
    let first = fp_first.expect("valid input_fingerprint must succeed");
    let second = fp_second.expect("repeated non-consuming input_fingerprint must succeed");
    assert_eq!(first, second);
    assert_ne!(first.as_bytes(), &[0_u8; KEYED_DIGEST_BYTE_LENGTH]);
    assert_eq!(input.presence_authorization(), Some(&expected_nonce));
} // firewall_input_fingerprint_succeeds_non_consumingly_and_surfaces_refusals

/// Covers: SI-19, BRANCH-INPUT-COMMIT-PRESENCE-ABSENT, BRANCH-INPUT-COMMIT-PRESENCE-REFUSAL, BRANCH-INPUT-COMMIT-PRESENCE-VALID, BRANCH-INPUT-COMMIT-ERROR-ACCESSORS-AND-RECOVERY
/// Contract: commit_presence emits commit_receipt None when absent, returns FirewallInputCommitError preserving unconsumed FirewallInput on HolderAssistedGrantEmission with reason/source/into_unconsumed/into_unconsumed_presence_nonce accessors, and consumes the nonce once under DurableStoreCustody or OutputEmission.
/// Arrange: absent-presence input, mutating input with presence nonce, and a second mutating input for OutputEmission.
/// Act: commit absent input, refuse HolderAssistedGrantEmission, inspect error accessors and recover unconsumed input, then commit under DurableStoreCustody and OutputEmission.
/// Assert: absent commit returns commit_receipt None, refused commit equals expected FirewallInputCommitError, exposes SingleUseWrapper(HolderAssistedGrantRefusedForScope) via reason() and Error::source(), and recovers the exact input/nonce, and valid commits return exact SingleUseCommitReceipt values.
#[test]
fn firewall_input_commit_presence_handles_absent_refusal_recovery_and_valid_modes() {
    // Arrange
    let query_spec = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides {
        rule_form: Some(FirewallRuleFormDescriptor::QueryRuleState {
            base: build_firewall_rule_base_form(FirewallRuleBaseFormOverrides::default()),
            consent_policy: FirewallConsentPolicy::Prompt,
        }),
        ..Default::default()
    });
    let absent_input = build_firewall_input(FirewallInputPartsOverrides {
        rule_spec: Some(query_spec.clone()),
        presence_authorization: Some(None),
    });
    let mutating_input = build_firewall_input(FirewallInputPartsOverrides {
        presence_authorization: Some(Some(build_firewall_presence_nonce(
            FirewallPresenceNonceConstructorParamsOverrides {
                nonce_bytes: Some(NONCE_CANARY_BYTES.to_vec()),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let expected_unconsumed_input = build_firewall_input(FirewallInputPartsOverrides {
        presence_authorization: Some(Some(build_firewall_presence_nonce(
            FirewallPresenceNonceConstructorParamsOverrides {
                nonce_bytes: Some(NONCE_CANARY_BYTES.to_vec()),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let expected_spec = mutating_input.rule_spec().clone();
    let expected_form = mutating_input
        .presence_single_use_form_descriptor()
        .expect("mutating input holds presence nonce");
    let expected_reason = FirewallDeclarationError::SingleUseWrapper(
        SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
            scope: SingleUseScope::Unscoped,
        },
    );
    let expected_commit_err =
        build_firewall_input_commit_error(FirewallInputCommitErrorOverrides {
            reason: Some(expected_reason.clone()),
            unconsumed: Some(expected_unconsumed_input),
        });
    let output_emission_input = build_firewall_input(FirewallInputPartsOverrides::default());
    let built_nonce_bytes = vec![0x4B_u8; FIREWALL_PRESENCE_NONCE_BYTES];
    let expected_built_nonce =
        build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
            nonce_bytes: Some(built_nonce_bytes.clone()),
            ..Default::default()
        });
    let built_err = build_firewall_input_commit_error(FirewallInputCommitErrorOverrides {
        unconsumed: Some(build_firewall_input(FirewallInputPartsOverrides {
            presence_authorization: Some(Some(build_firewall_presence_nonce(
                FirewallPresenceNonceConstructorParamsOverrides {
                    nonce_bytes: Some(built_nonce_bytes),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        })),
        ..Default::default()
    });

    // Act
    let absent_committed = absent_input.commit_presence(build_single_use_commit_params(
        SingleUseCommitParamsOverrides {
            mode: Some(SingleUseCommitMode::DurableStoreCustody),
        },
    ));
    let refused_commit = mutating_input.commit_presence(build_single_use_commit_params(
        SingleUseCommitParamsOverrides {
            mode: Some(SingleUseCommitMode::HolderAssistedGrantEmission),
        },
    ));
    let err = refused_commit.expect_err("HolderAssistedGrantEmission must refuse Unscoped nonce");
    let whole_error_matches = err == expected_commit_err;
    let reason_matches = err.reason() == &expected_reason;
    let source_downcast_matches = err
        .source()
        .and_then(|src| src.downcast_ref::<FirewallDeclarationError>())
        == Some(&expected_reason);
    let recovered_input = err.into_unconsumed();
    let committed_custody = recovered_input.commit_presence(build_single_use_commit_params(
        SingleUseCommitParamsOverrides {
            mode: Some(SingleUseCommitMode::DurableStoreCustody),
        },
    ));
    let committed_output = output_emission_input.commit_presence(build_single_use_commit_params(
        SingleUseCommitParamsOverrides {
            mode: Some(SingleUseCommitMode::OutputEmission),
        },
    ));
    let recovered_nonce_from_built = built_err.into_unconsumed_presence_nonce();

    // Assert
    assert_eq!(
        absent_committed,
        Ok(build_firewall_committed_input(
            FirewallCommittedInputOverrides {
                rule_spec: Some(query_spec),
                commit_receipt: Some(None),
            }
        ))
    );
    assert!(whole_error_matches);
    assert!(reason_matches);
    assert!(source_downcast_matches);
    assert_eq!(
        committed_custody,
        Ok(FirewallCommittedInput {
            rule_spec: expected_spec.clone(),
            commit_receipt: Some(SingleUseCommitReceipt {
                form_descriptor: expected_form,
                commit_mode: SingleUseCommitMode::DurableStoreCustody,
            }),
        })
    );
    assert_eq!(
        committed_output,
        Ok(FirewallCommittedInput {
            rule_spec: expected_spec,
            commit_receipt: Some(SingleUseCommitReceipt {
                form_descriptor: expected_form,
                commit_mode: SingleUseCommitMode::OutputEmission,
            }),
        })
    );
    assert_eq!(recovered_nonce_from_built, Some(expected_built_nonce));
} // firewall_input_commit_presence_handles_absent_refusal_recovery_and_valid_modes

/// Covers: SI-19, BRANCH-ENVELOPE-FRESH-PROJECTION-AND-RECOVERY, BRANCH-ENVELOPE-RESUME-BY-KEY-PROJECTION-AND-RECOVERY, BRANCH-INPUT-AND-ENVELOPE-DESCRIPTOR-ONLY-FORMAT-AND-TEST-EQ
/// Contract: Fresh and ResumeByKey envelopes project kind/fresh_input/input_forms and move out unconsumed presence nonces accurately; Debug and Display across move-only input/envelope/payload/admitted/commit-error types never leak raw nonce bytes; test PartialEq distinguishes equal and unequal values in constant time.
/// Arrange: Fresh and ResumeByKey envelopes, payloads, admitted invocations, and commit error built around a canary ASCII presence nonce.
/// Act: inspect envelope projections, format every move-only type with Debug and Display, compare equal and differing instances via PartialEq, and extract unconsumed nonces.
/// Assert: projections match variant semantics, no Debug or Display string contains the canary bytes, PartialEq returns true for identical instances and false when nonce bytes differ, and recovery returns Some for Fresh and None for ResumeByKey.
#[test]
fn envelopes_projections_descriptor_only_formatting_and_test_eq_hold() {
    // Arrange
    fn assert_send_sync_static<T: Send + Sync + 'static>() {}
    assert_send_sync_static::<FirewallInput>();
    assert_send_sync_static::<FirewallInputCommitError>();
    assert_send_sync_static::<FirewallInvocationEnvelope>();
    assert_send_sync_static::<FirewallPortPayload>();
    assert_send_sync_static::<FirewallAdmittedInvocation>();

    let canary_str = std::str::from_utf8(NONCE_CANARY_BYTES).expect("ASCII canary");
    let expected_canary_nonce =
        build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
            nonce_bytes: Some(NONCE_CANARY_BYTES.to_vec()),
            ..Default::default()
        });
    let direct_input = build_firewall_input(FirewallInputPartsOverrides {
        presence_authorization: Some(Some(build_firewall_presence_nonce(
            FirewallPresenceNonceConstructorParamsOverrides {
                nonce_bytes: Some(NONCE_CANARY_BYTES.to_vec()),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let fresh_input_a = build_firewall_input(FirewallInputPartsOverrides {
        presence_authorization: Some(Some(build_firewall_presence_nonce(
            FirewallPresenceNonceConstructorParamsOverrides {
                nonce_bytes: Some(NONCE_CANARY_BYTES.to_vec()),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let fresh_input_b = build_firewall_input(FirewallInputPartsOverrides {
        presence_authorization: Some(Some(build_firewall_presence_nonce(
            FirewallPresenceNonceConstructorParamsOverrides {
                nonce_bytes: Some(NONCE_CANARY_BYTES.to_vec()),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let fresh_input_diff = build_firewall_input(FirewallInputPartsOverrides {
        presence_authorization: Some(Some(build_firewall_presence_nonce(
            FirewallPresenceNonceConstructorParamsOverrides {
                nonce_bytes: Some(vec![0x77_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let commit_err = build_firewall_input_commit_error(FirewallInputCommitErrorOverrides {
        unconsumed: Some(build_firewall_input(FirewallInputPartsOverrides {
            presence_authorization: Some(Some(build_firewall_presence_nonce(
                FirewallPresenceNonceConstructorParamsOverrides {
                    nonce_bytes: Some(NONCE_CANARY_BYTES.to_vec()),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        })),
        ..Default::default()
    });
    let commit_err_same = build_firewall_input_commit_error(FirewallInputCommitErrorOverrides {
        unconsumed: Some(build_firewall_input(FirewallInputPartsOverrides {
            presence_authorization: Some(Some(build_firewall_presence_nonce(
                FirewallPresenceNonceConstructorParamsOverrides {
                    nonce_bytes: Some(NONCE_CANARY_BYTES.to_vec()),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        })),
        ..Default::default()
    });
    let commit_err_diff = build_firewall_input_commit_error(FirewallInputCommitErrorOverrides {
        reason: Some(FirewallDeclarationError::EmptyRuleLabel),
        ..Default::default()
    });
    let env_fresh_a = FirewallInvocationEnvelope::Fresh(fresh_input_a);
    let env_fresh_b = FirewallInvocationEnvelope::Fresh(fresh_input_b);
    let env_fresh_diff = FirewallInvocationEnvelope::Fresh(fresh_input_diff);
    let env_resume = FirewallInvocationEnvelope::ResumeByKey;
    let payload_fresh = build_firewall_port_payload(FirewallPortPayloadOverrides {
        envelope: Some(env_fresh_a),
        ..Default::default()
    });
    let payload_fresh_same = build_firewall_port_payload(FirewallPortPayloadOverrides {
        envelope: Some(env_fresh_b),
        ..Default::default()
    });
    let payload_resume = build_firewall_port_payload(FirewallPortPayloadOverrides {
        envelope: Some(FirewallInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });
    let admitted = build_firewall_admitted_invocation(FirewallAdmittedInvocationOverrides {
        envelope: Some(FirewallInvocationEnvelope::Fresh(build_firewall_input(
            FirewallInputPartsOverrides {
                presence_authorization: Some(Some(build_firewall_presence_nonce(
                    FirewallPresenceNonceConstructorParamsOverrides {
                        nonce_bytes: Some(NONCE_CANARY_BYTES.to_vec()),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let admitted_same = build_firewall_admitted_invocation(FirewallAdmittedInvocationOverrides {
        envelope: Some(FirewallInvocationEnvelope::Fresh(build_firewall_input(
            FirewallInputPartsOverrides {
                presence_authorization: Some(Some(build_firewall_presence_nonce(
                    FirewallPresenceNonceConstructorParamsOverrides {
                        nonce_bytes: Some(NONCE_CANARY_BYTES.to_vec()),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let admitted_diff = build_firewall_admitted_invocation(FirewallAdmittedInvocationOverrides {
        envelope: Some(FirewallInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });

    // Act
    let formatted_outputs = [
        format!("{direct_input:?}"),
        format!("{direct_input}"),
        format!("{:?}", payload_fresh.envelope),
        format!("{}", payload_fresh.envelope),
        format!("{payload_fresh:?}"),
        format!("{payload_fresh}"),
        format!("{env_resume:?}"),
        format!("{env_resume}"),
        format!("{commit_err:?}"),
        format!("{commit_err}"),
        format!("{admitted:?}"),
        format!("{admitted}"),
    ];
    let fresh_kind = payload_fresh.envelope.kind();
    let fresh_forms = payload_fresh.envelope.input_forms();
    let fresh_has_input = payload_fresh.envelope.fresh_input().is_some();
    let eq_same = payload_fresh == payload_fresh_same;
    let eq_diff = payload_fresh.envelope == env_fresh_diff;
    let eq_resume_vs_fresh = payload_fresh == payload_resume;
    let eq_commit_err_same = commit_err == commit_err_same;
    let eq_commit_err_diff = commit_err == commit_err_diff;
    let eq_admitted_same = admitted == admitted_same;
    let eq_admitted_diff = admitted == admitted_diff;
    let recovered_from_fresh_payload = payload_fresh.into_unconsumed_presence_nonce();
    let recovered_from_resume_payload = payload_resume.into_unconsumed_presence_nonce();

    // Assert
    for rendered in &formatted_outputs {
        assert!(
            !rendered.contains(canary_str),
            "formatted output leaked raw presence nonce bytes: {rendered}"
        );
    }
    assert_eq!(fresh_kind, FirewallInvocationEnvelopeKind::Fresh);
    assert!(fresh_has_input);
    assert!(fresh_forms.is_some());
    assert_eq!(
        env_resume.kind(),
        FirewallInvocationEnvelopeKind::ResumeByKey
    );
    assert!(env_resume.fresh_input().is_none());
    assert_eq!(env_resume.input_forms(), None);
    assert_eq!(env_resume.into_unconsumed_presence_nonce(), None);
    assert!(eq_same);
    assert!(!eq_diff);
    assert!(!eq_resume_vs_fresh);
    assert!(eq_commit_err_same);
    assert!(!eq_commit_err_diff);
    assert!(eq_admitted_same);
    assert!(!eq_admitted_diff);
    assert_eq!(recovered_from_fresh_payload, Some(expected_canary_nonce));
    assert_eq!(recovered_from_resume_payload, None);
} // envelopes_projections_descriptor_only_formatting_and_test_eq_hold
