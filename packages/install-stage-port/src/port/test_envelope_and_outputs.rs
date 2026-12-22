//! Unit tests proving `InstallStageInvocationEnvelope`, `InstallStagePortPayload`, and `InstallStageOutput` projections, by-move single-use recovery, secret-free `Debug`, test equality, and active-probe readiness gating for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, FencingTokenConstructorParamsOverrides,
    build_execution_stage_idempotency_key, build_fencing_token,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};

use crate::declaration::{
    HealthReportFormDescriptorOverrides, InstallControlSurface, InstallHealthState,
    InstallStageInputSlot, InstallStageOutputSlot, build_health_report_form_descriptor,
};

use super::interface::{InstallStageInvocationEnvelope, InstallStageInvocationKind};
use super::mock::{
    HealthReportOutputOverrides, InstallStageInputOverrides, InstallStageOutputOverrides,
    InstallStagePortPayloadOverrides, OnboardingSecretInputOverrides, build_health_report_output,
    build_install_stage_input, build_install_stage_output, build_install_stage_port_payload,
    build_onboarding_secret_input,
};

const ENVELOPE_SENTINEL_ALPHA: &[u8] =
    b"ENVELOPE_ONBOARDING_SECRET_SENTINEL_ALPHA_0000000000000000000001";
const ENVELOPE_SENTINEL_BRAVO: &[u8] =
    b"ENVELOPE_ONBOARDING_SECRET_SENTINEL_BRAVO_0000000000000000000002";
const ENVELOPE_SECRET_FORM: SecretFormDescriptor = SecretFormDescriptor::IdentitySigningKey {
    declared_byte_length: ENVELOPE_SENTINEL_ALPHA.len(),
};
const ENVELOPE_SINGLE_USE_FORM: SingleUseFormDescriptor = SingleUseFormDescriptor::Unscoped {
    secret_form: ENVELOPE_SECRET_FORM,
};

/// Covers: SI-11, SI-15, IC-04, IC-07, BRANCH-ENVELOPE-FRESH
/// Contract: `InstallStageInvocationEnvelope::Fresh(input)` classifies as `InstallStageInvocationKind::Fresh` and delegates single-use presence and by-move recovery to `InstallStageInput`.
/// Arrange: a `Fresh` envelope holding sentinel secret bytes and a `Fresh` envelope with `onboarding_secret: None`.
/// Act: inspect `kind()`, `has_unconsumed_inputs()`, and call `into_unconsumed_inputs()` on both envelopes.
/// Assert: both report `Fresh`, the secret-bearing envelope returns `true` and recovers the exact wrapper, and the secret-free envelope returns `false` and empty recovery.
#[test]
fn invocation_envelope_fresh_delegates_presence_and_recovery() {
    // Arrange
    let with_secret = InstallStageInvocationEnvelope::Fresh(Box::new(build_install_stage_input(
        InstallStageInputOverrides {
            onboarding_secret: Some(Some(build_onboarding_secret_input(
                OnboardingSecretInputOverrides {
                    secret_material: Some(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(ENVELOPE_SINGLE_USE_FORM),
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(ENVELOPE_SECRET_FORM),
                                    secret_bytes: Some(ENVELOPE_SENTINEL_ALPHA.to_vec()),
                                },
                            ))),
                        },
                    )),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        },
    )));
    let without_secret = InstallStageInvocationEnvelope::Fresh(Box::new(
        build_install_stage_input(InstallStageInputOverrides {
            onboarding_secret: Some(None),
            ..Default::default()
        }),
    ));
    let expected_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(ENVELOPE_SINGLE_USE_FORM),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(ENVELOPE_SECRET_FORM),
                secret_bytes: Some(ENVELOPE_SENTINEL_ALPHA.to_vec()),
            },
        ))),
    });

    // Act
    let with_kind = with_secret.kind();
    let with_has_inputs = with_secret.has_unconsumed_inputs();
    let mut with_entries = with_secret.into_unconsumed_inputs().into_entries();
    let without_kind = without_secret.kind();
    let without_has_inputs = without_secret.has_unconsumed_inputs();
    let without_recovered = without_secret.into_unconsumed_inputs();

    // Assert
    assert_eq!(with_kind, InstallStageInvocationKind::Fresh);
    assert!(with_has_inputs);
    assert_eq!(
        with_entries.remove(&InstallStageInputSlot::OnboardingSecret),
        Some(expected_wrapper)
    );
    assert!(with_entries.is_empty());
    assert_eq!(without_kind, InstallStageInvocationKind::Fresh);
    assert!(!without_has_inputs);
    assert!(without_recovered.is_empty());
} // invocation_envelope_fresh_delegates_presence_and_recovery

/// Covers: SI-15, IC-07, BRANCH-ENVELOPE-RESUME-BY-KEY
/// Contract: `InstallStageInvocationEnvelope::ResumeByKey` classifies as `InstallStageInvocationKind::ResumeByKey`, reports zero unconsumed inputs, and yields empty `UnconsumedInstallStageInputs`.
/// Arrange: `InstallStageInvocationEnvelope::ResumeByKey`.
/// Act: invoke `kind()`, `has_unconsumed_inputs()`, and `into_unconsumed_inputs()`.
/// Assert: `kind()` equals `ResumeByKey`, `has_unconsumed_inputs()` is `false`, and `into_unconsumed_inputs().is_empty()` is `true`.
#[test]
fn invocation_envelope_resume_by_key_has_zero_unconsumed_inputs() {
    // Arrange
    let envelope = InstallStageInvocationEnvelope::ResumeByKey;

    // Act
    let kind = envelope.kind();
    let has_inputs = envelope.has_unconsumed_inputs();
    let recovered = envelope.into_unconsumed_inputs();

    // Assert
    assert_eq!(kind, InstallStageInvocationKind::ResumeByKey);
    assert!(!has_inputs);
    assert!(recovered.is_empty());
} // invocation_envelope_resume_by_key_has_zero_unconsumed_inputs

/// Covers: SI-11, SI-15, IC-04, BRANCH-ENVELOPE-DEBUG-SECRET-FREE
/// Contract: `InstallStageInvocationEnvelope`'s `Debug` renders both `Fresh` and `ResumeByKey` without exposing raw onboarding secret bytes.
/// Arrange: a `Fresh` envelope holding `ENVELOPE_SENTINEL_ALPHA` and a `ResumeByKey` envelope.
/// Act: format both envelopes via `Debug`.
/// Assert: `Fresh` includes `"Fresh"` and `"IdentitySigningKey"` while excluding raw sentinel bytes, and `ResumeByKey` formats as `"ResumeByKey"`.
#[test]
fn invocation_envelope_debug_is_secret_free_across_both_arms() {
    // Arrange
    let fresh = InstallStageInvocationEnvelope::Fresh(Box::new(build_install_stage_input(
        InstallStageInputOverrides {
            onboarding_secret: Some(Some(build_onboarding_secret_input(
                OnboardingSecretInputOverrides {
                    secret_material: Some(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(ENVELOPE_SINGLE_USE_FORM),
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(ENVELOPE_SECRET_FORM),
                                    secret_bytes: Some(ENVELOPE_SENTINEL_ALPHA.to_vec()),
                                },
                            ))),
                        },
                    )),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        },
    )));
    let resume = InstallStageInvocationEnvelope::ResumeByKey;
    let sentinel_text = std::str::from_utf8(ENVELOPE_SENTINEL_ALPHA).expect("ASCII sentinel");

    // Act
    let fresh_rendered = format!("{fresh:?}");
    let resume_rendered = format!("{resume:?}");

    // Assert
    assert!(fresh_rendered.contains("Fresh"));
    assert!(fresh_rendered.contains("IdentitySigningKey"));
    assert!(!fresh_rendered.contains(sentinel_text));
    assert!(!fresh_rendered.contains("SENTINEL_ALPHA"));
    assert_eq!(resume_rendered, "ResumeByKey");
} // invocation_envelope_debug_is_secret_free_across_both_arms

/// Covers: SI-11, SI-15, IC-04, IC-07, BRANCH-ENVELOPE-TEST-EQUALITY
/// Contract: under test configuration, `InstallStageInvocationEnvelope::eq` equates matching `Fresh` arms via `InstallStageInput::eq`, equates `ResumeByKey` with `ResumeByKey`, and returns `false` across mismatched arms.
/// Arrange: matching `Fresh` envelopes, a divergent `Fresh` envelope, and two `ResumeByKey` envelopes.
/// Act: compare same-arm and cross-arm pairs via `PartialEq::eq`.
/// Assert: matching `Fresh` and `ResumeByKey` pairs compare equal while divergent `Fresh` and cross-arm pairs compare unequal.
#[test]
fn invocation_envelope_test_equality_matches_arms_and_payloads() {
    // Arrange
    let fresh_alpha_a = InstallStageInvocationEnvelope::Fresh(Box::new(build_install_stage_input(
        Default::default(),
    )));
    let fresh_alpha_b = InstallStageInvocationEnvelope::Fresh(Box::new(build_install_stage_input(
        Default::default(),
    )));
    let fresh_bravo = InstallStageInvocationEnvelope::Fresh(Box::new(build_install_stage_input(
        InstallStageInputOverrides {
            onboarding_secret: Some(Some(build_onboarding_secret_input(
                OnboardingSecretInputOverrides {
                    secret_material: Some(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(ENVELOPE_SINGLE_USE_FORM),
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(ENVELOPE_SECRET_FORM),
                                    secret_bytes: Some(ENVELOPE_SENTINEL_BRAVO.to_vec()),
                                },
                            ))),
                        },
                    )),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        },
    )));
    let resume_a = InstallStageInvocationEnvelope::ResumeByKey;
    let resume_b = InstallStageInvocationEnvelope::ResumeByKey;

    // Act
    let fresh_same = fresh_alpha_a == fresh_alpha_b;
    let fresh_diff = fresh_alpha_a == fresh_bravo;
    let resume_same = resume_a == resume_b;
    let cross_fresh_resume = fresh_alpha_a == resume_a;
    let cross_resume_fresh = resume_a == fresh_alpha_a;

    // Assert
    assert!(fresh_same);
    assert!(!fresh_diff);
    assert!(resume_same);
    assert!(!cross_fresh_resume);
    assert!(!cross_resume_fresh);
} // invocation_envelope_test_equality_matches_arms_and_payloads

/// Covers: SI-11, SI-15, IC-04, IC-07, BRANCH-PAYLOAD-PROJECTIONS-AND-RECOVERY
/// Contract: `InstallStagePortPayload` delegates `invocation_kind`, `has_unconsumed_inputs`, and `into_unconsumed_inputs` directly to its `envelope`.
/// Arrange: a `Fresh` payload carrying sentinel onboarding secret bytes and a `ResumeByKey` payload carrying a reclaimed fencing token.
/// Act: inspect `invocation_kind()`, `has_unconsumed_inputs()`, and call `into_unconsumed_inputs()` on both payloads.
/// Assert: `Fresh` yields `Fresh`, `true`, and the intact `OnboardingSecret` wrapper; `ResumeByKey` yields `ResumeByKey`, `false`, and empty recovery.
#[test]
fn port_payload_delegates_projections_and_single_use_recovery() {
    // Arrange
    let fresh_payload = build_install_stage_port_payload(InstallStagePortPayloadOverrides {
        envelope: Some(InstallStageInvocationEnvelope::Fresh(Box::new(
            build_install_stage_input(InstallStageInputOverrides {
                onboarding_secret: Some(Some(build_onboarding_secret_input(
                    OnboardingSecretInputOverrides {
                        secret_material: Some(build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(ENVELOPE_SINGLE_USE_FORM),
                                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(ENVELOPE_SECRET_FORM),
                                        secret_bytes: Some(ENVELOPE_SENTINEL_ALPHA.to_vec()),
                                    },
                                ))),
                            },
                        )),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            }),
        ))),
        ..Default::default()
    });
    let resume_payload = build_install_stage_port_payload(InstallStagePortPayloadOverrides {
        reclaimed_fencing_token: Some(Some(build_fencing_token(
            FencingTokenConstructorParamsOverrides {
                sequence: Some(11_u64),
            },
        ))),
        envelope: Some(InstallStageInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });
    let expected_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(ENVELOPE_SINGLE_USE_FORM),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(ENVELOPE_SECRET_FORM),
                secret_bytes: Some(ENVELOPE_SENTINEL_ALPHA.to_vec()),
            },
        ))),
    });

    // Act
    let fresh_kind = fresh_payload.invocation_kind();
    let fresh_has = fresh_payload.has_unconsumed_inputs();
    let mut fresh_entries = fresh_payload.into_unconsumed_inputs().into_entries();
    let resume_kind = resume_payload.invocation_kind();
    let resume_has = resume_payload.has_unconsumed_inputs();
    let resume_recovered = resume_payload.into_unconsumed_inputs();

    // Assert
    assert_eq!(fresh_kind, InstallStageInvocationKind::Fresh);
    assert!(fresh_has);
    assert_eq!(
        fresh_entries.remove(&InstallStageInputSlot::OnboardingSecret),
        Some(expected_wrapper)
    );
    assert!(fresh_entries.is_empty());
    assert_eq!(resume_kind, InstallStageInvocationKind::ResumeByKey);
    assert!(!resume_has);
    assert!(resume_recovered.is_empty());
} // port_payload_delegates_projections_and_single_use_recovery

/// Covers: SI-11, IC-04, BRANCH-PAYLOAD-DEBUG-SECRET-FREE
/// Contract: `InstallStagePortPayload`'s `Debug` emits `idempotency_key`, `reclaimed_fencing_token`, and secret-free `envelope` diagnostics without exposing raw secret bytes.
/// Arrange: an `InstallStagePortPayload` holding `ENVELOPE_SENTINEL_ALPHA` and a reclaimed fencing token.
/// Act: format the payload via `Debug`.
/// Assert: the rendered string includes `"InstallStagePortPayload"`, `"idempotency_key"`, `"reclaimed_fencing_token"`, and `"envelope"`, and omits raw sentinel secret bytes.
#[test]
fn port_payload_debug_omits_raw_secret_bytes() {
    // Arrange
    let payload = build_install_stage_port_payload(InstallStagePortPayloadOverrides {
        reclaimed_fencing_token: Some(Some(build_fencing_token(
            FencingTokenConstructorParamsOverrides {
                sequence: Some(5_u64),
            },
        ))),
        envelope: Some(InstallStageInvocationEnvelope::Fresh(Box::new(
            build_install_stage_input(InstallStageInputOverrides {
                onboarding_secret: Some(Some(build_onboarding_secret_input(
                    OnboardingSecretInputOverrides {
                        secret_material: Some(build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(ENVELOPE_SINGLE_USE_FORM),
                                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(ENVELOPE_SECRET_FORM),
                                        secret_bytes: Some(ENVELOPE_SENTINEL_ALPHA.to_vec()),
                                    },
                                ))),
                            },
                        )),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            }),
        ))),
        ..Default::default()
    });
    let sentinel_text = std::str::from_utf8(ENVELOPE_SENTINEL_ALPHA).expect("ASCII sentinel");

    // Act
    let rendered = format!("{payload:?}");

    // Assert
    assert!(rendered.contains("InstallStagePortPayload"));
    assert!(rendered.contains("idempotency_key"));
    assert!(rendered.contains("reclaimed_fencing_token"));
    assert!(rendered.contains("envelope"));
    assert!(!rendered.contains(sentinel_text));
    assert!(!rendered.contains("SENTINEL_ALPHA"));
} // port_payload_debug_omits_raw_secret_bytes

/// Covers: SI-11, SI-15, IC-04, IC-07, BRANCH-PAYLOAD-TEST-EQUALITY
/// Contract: under test configuration, `InstallStagePortPayload::eq` compares `idempotency_key`, `reclaimed_fencing_token`, and `envelope`.
/// Arrange: two identical payloads plus single-field differences in `idempotency_key`, `reclaimed_fencing_token`, and `envelope`.
/// Act: compare the identical pair and each single-field difference via `PartialEq::eq`.
/// Assert: identical payloads compare equal while every single-field difference compares unequal.
#[test]
fn port_payload_test_equality_compares_key_token_and_envelope() {
    // Arrange
    let baseline = build_install_stage_port_payload(Default::default());
    let identical = build_install_stage_port_payload(Default::default());
    let different_key = build_install_stage_port_payload(InstallStagePortPayloadOverrides {
        idempotency_key: Some(build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                issued_at_unix_millis: Some(9_999_u64),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let different_token = build_install_stage_port_payload(InstallStagePortPayloadOverrides {
        reclaimed_fencing_token: Some(Some(build_fencing_token(
            FencingTokenConstructorParamsOverrides {
                sequence: Some(9_u64),
            },
        ))),
        ..Default::default()
    });
    let different_envelope = build_install_stage_port_payload(InstallStagePortPayloadOverrides {
        envelope: Some(InstallStageInvocationEnvelope::Fresh(Box::new(
            build_install_stage_input(InstallStageInputOverrides {
                onboarding_secret: Some(Some(build_onboarding_secret_input(
                    OnboardingSecretInputOverrides {
                        secret_material: Some(build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(ENVELOPE_SINGLE_USE_FORM),
                                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(ENVELOPE_SECRET_FORM),
                                        secret_bytes: Some(ENVELOPE_SENTINEL_BRAVO.to_vec()),
                                    },
                                ))),
                            },
                        )),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            }),
        ))),
        ..Default::default()
    });

    // Act
    let same_eq = baseline == identical;
    let key_diff_eq = baseline == different_key;
    let token_diff_eq = baseline == different_token;
    let env_diff_eq = baseline == different_envelope;

    // Assert
    assert!(same_eq);
    assert!(!key_diff_eq);
    assert!(!token_diff_eq);
    assert!(!env_diff_eq);
} // port_payload_test_equality_compares_key_token_and_envelope

/// Covers: SI-01, SI-05, SI-07, SI-08, SI-09, SI-10, SI-13, SI-14, SI-15, SI-16, SI-17, SI-18, IC-05, IC-06, IC-07, IC-08, BRANCH-OUTPUT-PRESENT-SLOTS
/// Contract: `InstallStageOutput::present_slots` inserts mandatory `InstallReceipt` and `CheckpointLedgerReceipt` plus every populated optional output slot into a canonical `BTreeSet<InstallStageOutputSlot>`.
/// Arrange: a minimal `InstallStageOutput` (optional slots `None`), four single-cleared outputs each omitting one optional slot, and a full output carrying all six slots.
/// Act: call `present_slots()` on minimal, each single-cleared case, and the full output.
/// Assert: minimal yields `{InstallReceipt, CheckpointLedgerReceipt}`, each single-cleared output omits solely that slot from all six slots, and full equals all six variants in `InstallStageOutputSlot::ALL`.
#[test]
fn install_stage_output_present_slots_projects_exact_populated_slots() {
    // Arrange
    let minimal = build_install_stage_output(InstallStageOutputOverrides {
        store_migration_receipt: Some(None),
        redirect_backup_receipt: Some(None),
        composition_statement_receipt: Some(None),
        health_report: Some(None),
        ..Default::default()
    });
    let cleared_cases = [
        (
            InstallStageOutputSlot::StoreMigrationReceipt,
            build_install_stage_output(InstallStageOutputOverrides {
                store_migration_receipt: Some(None),
                ..Default::default()
            }),
        ),
        (
            InstallStageOutputSlot::RedirectBackupReceipt,
            build_install_stage_output(InstallStageOutputOverrides {
                redirect_backup_receipt: Some(None),
                ..Default::default()
            }),
        ),
        (
            InstallStageOutputSlot::CompositionStatementReceipt,
            build_install_stage_output(InstallStageOutputOverrides {
                composition_statement_receipt: Some(None),
                ..Default::default()
            }),
        ),
        (
            InstallStageOutputSlot::HealthReport,
            build_install_stage_output(InstallStageOutputOverrides {
                health_report: Some(None),
                ..Default::default()
            }),
        ),
    ];
    let full = build_install_stage_output(Default::default());
    let expected_all: BTreeSet<InstallStageOutputSlot> =
        InstallStageOutputSlot::ALL.into_iter().collect();

    // Act
    let minimal_slots = minimal.present_slots();
    let cleared_results: Vec<(InstallStageOutputSlot, BTreeSet<InstallStageOutputSlot>)> =
        cleared_cases
            .iter()
            .map(|(slot, output)| (*slot, output.present_slots()))
            .collect();
    let full_slots = full.present_slots();

    // Assert
    assert_eq!(
        minimal_slots,
        BTreeSet::from([
            InstallStageOutputSlot::InstallReceipt,
            InstallStageOutputSlot::CheckpointLedgerReceipt,
        ])
    );
    for (cleared_slot, slots) in cleared_results {
        let mut expected = expected_all.clone();
        let _ = expected.remove(&cleared_slot);
        assert_eq!(
            slots, expected,
            "single-slot omission projection failed for {cleared_slot:?}"
        );
    }
    assert_eq!(full_slots, expected_all);
} // install_stage_output_present_slots_projects_exact_populated_slots

/// Covers: SI-13, IC-08, BRANCH-OUTPUT-ADMITS-PROTECTED-READY
/// Contract: `InstallStageOutput::admits_protected_operations` returns `true` when `health_report` is `Some` with `InstallHealthState::Ready` (`HealthProbeBasis::ActiveEndToEndProbe`) across every control surface.
/// Arrange: four `InstallStageOutput` values with `InstallHealthState::Ready`, one per `InstallControlSurface::ALL` variant.
/// Act: invoke `admits_protected_operations()` on each output.
/// Assert: every control surface returns `true`.
#[test]
fn install_stage_output_admits_protected_operations_when_ready_across_all_surfaces() {
    // Arrange
    let outputs: Vec<_> = InstallControlSurface::ALL
        .into_iter()
        .map(|surface| {
            build_install_stage_output(InstallStageOutputOverrides {
                health_report: Some(Some(build_health_report_output(
                    HealthReportOutputOverrides {
                        form: Some(build_health_report_form_descriptor(
                            HealthReportFormDescriptorOverrides {
                                health_state: Some(InstallHealthState::Ready),
                                control_surface: Some(surface),
                                ..Default::default()
                            },
                        )),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            })
        })
        .collect();

    // Act
    let decisions: Vec<bool> = outputs
        .iter()
        .map(|output| output.admits_protected_operations())
        .collect();

    // Assert
    assert_eq!(decisions, vec![true, true, true, true]);
} // install_stage_output_admits_protected_operations_when_ready_across_all_surfaces

/// Covers: SI-13, SI-18, IC-08, BRANCH-OUTPUT-REFUSES-PROTECTED-NON-READY-OR-ABSENT
/// Contract: `InstallStageOutput::admits_protected_operations` fails closed (`false`) when `health_report` is `None` or reports `Installed`, `Configured`, `Degraded`, or `Incompatible`.
/// Arrange: one `InstallStageOutput` with `health_report: None` and four outputs covering `Installed`, `Configured`, `Degraded`, and `Incompatible`.
/// Act: invoke `admits_protected_operations()` on each output.
/// Assert: all five outputs return `false`.
#[test]
fn install_stage_output_refuses_protected_operations_when_non_ready_or_absent() {
    // Arrange
    let absent_health = build_install_stage_output(InstallStageOutputOverrides {
        health_report: Some(None),
        ..Default::default()
    });
    let non_ready_states = [
        InstallHealthState::Installed,
        InstallHealthState::Configured,
        InstallHealthState::Degraded,
        InstallHealthState::Incompatible,
    ];
    let non_ready_outputs: Vec<_> = non_ready_states
        .into_iter()
        .map(|state| {
            build_install_stage_output(InstallStageOutputOverrides {
                health_report: Some(Some(build_health_report_output(
                    HealthReportOutputOverrides {
                        form: Some(build_health_report_form_descriptor(
                            HealthReportFormDescriptorOverrides {
                                health_state: Some(state),
                                ..Default::default()
                            },
                        )),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            })
        })
        .collect();

    // Act
    let absent_admits = absent_health.admits_protected_operations();
    let non_ready_decisions: Vec<bool> = non_ready_outputs
        .iter()
        .map(|output| output.admits_protected_operations())
        .collect();

    // Assert
    assert!(!absent_admits);
    assert_eq!(non_ready_decisions, vec![false, false, false, false]);
} // install_stage_output_refuses_protected_operations_when_non_ready_or_absent
