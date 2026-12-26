//! Unit tests for `CredentialStoreCallDeps`, `CredentialStoreCallParams`, `CredentialStoreCallPayload`, and `CredentialStoreCallOutputMismatchError` in [`super`].

use std::collections::BTreeMap;
use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    OutputSlotCustodyMode, build_execution_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use protocol_products::deployment_identity::{
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, build_principal_id,
};

use crate::declaration::{
    CredentialStoreIdentifier, CredentialStoreInputSlot, CredentialStoreOperationKind,
    CredentialStoreOperationPlanInput, CredentialStoreOutputSlotForms,
    CredentialStoreStagePlanParamsConstructorParamsOverrides, WRAPPING_KEY_SLOT_ID_BYTE_LENGTH,
    WrappingKeySlotIdConstructorParamsOverrides, WrappingKeySlotLifecycleState,
    WrappingKeyWidthClass, WrappingKeyWidthProvenance, build_credential_store_declaration,
    build_credential_store_stage_plan_params, build_wrapping_key_slot_id,
};
use crate::port::{
    CredentialStoreInputParamsOverrides, CredentialStoreInvocationEnvelope,
    build_credential_store_input,
};

use super::test_support_port::{TestKeystoreFault, TestKeystorePort};
use super::{
    CredentialStoreCallDeps, CredentialStoreCallDepsOverrides,
    CredentialStoreCallOutputMismatchError, CredentialStoreCallParamsOverrides,
    CredentialStoreCallPayload, CredentialStoreCallPayloadOverrides, CredentialStoreMemberHandle,
    CredentialStoreMemberMap, build_credential_store_call_deps, build_credential_store_call_params,
    build_credential_store_call_payload,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: IW-04@v2, CR-07@v2, BRANCH-CALL-DEPS-DEBUG-REGISTERED-IDENTIFIERS
/// Contract: CredentialStoreCallDeps formats empty and populated CredentialStoreMemberMap keys in ascending CredentialStoreIdentifier order via CredentialStoreIdentifier::name without requiring Debug on dyn ICredentialStorePort.
/// Arrange: an empty CredentialStoreCallDeps and one populated with LinuxSecretService, MacosKeychain, and WindowsDpapi handles.
/// Act: format both values via std::fmt::Debug and verify Send + Sync + 'static bounds.
/// Assert: empty deps renders an empty list, and populated deps renders macos_keychain, windows_dpapi, and linux_secret_service in strictly ascending order with zero Debug variant names.
#[test]
fn call_deps_debug_renders_registered_identifiers_in_canonical_order() {
    // Arrange
    assert_send_sync_static::<CredentialStoreCallDeps>();
    let decl = build_credential_store_declaration(Default::default());
    let port: CredentialStoreMemberHandle = Arc::new(TestKeystorePort::from_declaration(
        &decl,
        TestKeystoreFault::None,
    ));
    let empty = build_credential_store_call_deps(
        CredentialStoreMemberMap::new(),
        CredentialStoreCallDepsOverrides {},
    );
    let populated = build_credential_store_call_deps(
        BTreeMap::from([
            (
                CredentialStoreIdentifier::LinuxSecretService,
                Arc::clone(&port),
            ),
            (CredentialStoreIdentifier::WindowsDpapi, Arc::clone(&port)),
            (CredentialStoreIdentifier::MacosKeychain, port),
        ]),
        CredentialStoreCallDepsOverrides {},
    );

    // Act
    let empty_debug = format!("{empty:?}");
    let populated_debug = format!("{populated:?}");

    // Assert
    assert!(empty_debug.contains("CredentialStoreCallDeps"));
    assert!(empty_debug.contains("[]"));
    let idx_macos = populated_debug.find("\"macos_keychain\"");
    let idx_windows = populated_debug.find("\"windows_dpapi\"");
    let idx_linux = populated_debug.find("\"linux_secret_service\"");
    assert!(idx_macos.is_some());
    assert!(idx_windows.is_some());
    assert!(idx_linux.is_some());
    assert!(idx_macos < idx_windows);
    assert!(idx_windows < idx_linux);
    assert!(!populated_debug.contains("MacosKeychain"));
} // call_deps_debug_renders_registered_identifiers_in_canonical_order

/// Covers: IW-04@v2, CR-07@v2, BRANCH-CALL-PARAMS-EXPECTED-FORMS-AND-SLOTS
/// Contract: CredentialStoreCallParams projects expected_output_slot_forms, expected_single_use_wrapping_key_form, and expected_related_slot_id across SingleSlot, RotateWrappingKey, and RetireWrappingKey plans.
/// Arrange: stage plans for StoreWrappingKey (Bits256), LoadWrappingKey (Bits512), RotateWrappingKey (Bits512), and RetireWrappingKey (Bits256) over distinct origin and target slots with independent expected output form bundles.
/// Act: evaluate all three projection methods on each CredentialStoreCallParams value.
/// Assert: expected_output_slot_forms equals each independent expected bundle, single-use form is Some only for Store/Rotate, and related slot is None on SingleSlot, Some(origin) on Rotate, and Some(target) on Retire.
#[test]
fn call_params_projects_expected_forms_and_related_slots_across_plan_variants() {
    // Arrange
    let origin = build_wrapping_key_slot_id(WrappingKeySlotIdConstructorParamsOverrides {
        bytes: Some([0x11_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH]),
    });
    let target = build_wrapping_key_slot_id(WrappingKeySlotIdConstructorParamsOverrides {
        bytes: Some([0x22_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH]),
    });
    let cases = [
        (
            "store_bits256_single_slot",
            build_credential_store_call_params(CredentialStoreCallParamsOverrides {
                identifier: None,
                plan_params: Some(build_credential_store_stage_plan_params(
                    CredentialStoreStagePlanParamsConstructorParamsOverrides {
                        operation_input: Some(
                            CredentialStoreOperationPlanInput::StoreWrappingKey {
                                target_slot_id: target,
                                expected_width: WrappingKeyWidthClass::Bits256,
                                saga_wiring_present: true,
                            },
                        ),
                        ..Default::default()
                    },
                )),
            }),
            CredentialStoreOutputSlotForms {
                holder_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                holder_principal_inherited_from: CredentialStoreInputSlot::HolderPrincipal,
                wrapping_key_width: WrappingKeyWidthClass::Bits256,
                wrapping_key_width_provenance: WrappingKeyWidthProvenance::InheritedFromInputSlot(
                    CredentialStoreInputSlot::SingleUseWrappingKey,
                ),
                resulting_slot_state: WrappingKeySlotLifecycleState::Provisional,
                loaded_wrapping_key_secret_form: None,
                outcome_custody_mode: OutputSlotCustodyMode::PublicMultiUse,
            },
            Some(WrappingKeyWidthClass::Bits256.single_use_form_descriptor()),
            None,
        ),
        (
            "load_bits512_single_slot",
            build_credential_store_call_params(CredentialStoreCallParamsOverrides {
                identifier: None,
                plan_params: Some(build_credential_store_stage_plan_params(
                    CredentialStoreStagePlanParamsConstructorParamsOverrides {
                        operation_input: Some(CredentialStoreOperationPlanInput::LoadWrappingKey {
                            target_slot_id: target,
                            expected_width: WrappingKeyWidthClass::Bits512,
                        }),
                        ..Default::default()
                    },
                )),
            }),
            CredentialStoreOutputSlotForms {
                holder_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                holder_principal_inherited_from: CredentialStoreInputSlot::HolderPrincipal,
                wrapping_key_width: WrappingKeyWidthClass::Bits512,
                wrapping_key_width_provenance: WrappingKeyWidthProvenance::FixedByStagePlanParams,
                resulting_slot_state: WrappingKeySlotLifecycleState::Active,
                loaded_wrapping_key_secret_form: Some(
                    WrappingKeyWidthClass::Bits512.secret_form_descriptor(),
                ),
                outcome_custody_mode: OutputSlotCustodyMode::EncryptedMultiUse,
            },
            None,
            None,
        ),
        (
            "rotate_bits512_slot_transition",
            build_credential_store_call_params(CredentialStoreCallParamsOverrides {
                identifier: None,
                plan_params: Some(build_credential_store_stage_plan_params(
                    CredentialStoreStagePlanParamsConstructorParamsOverrides {
                        operation_input: Some(
                            CredentialStoreOperationPlanInput::RotateWrappingKey {
                                prior_active_slot_id: origin,
                                target_slot_id: target,
                                expected_width: WrappingKeyWidthClass::Bits512,
                                saga_wiring_present: true,
                            },
                        ),
                        ..Default::default()
                    },
                )),
            }),
            CredentialStoreOutputSlotForms {
                holder_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                holder_principal_inherited_from: CredentialStoreInputSlot::HolderPrincipal,
                wrapping_key_width: WrappingKeyWidthClass::Bits512,
                wrapping_key_width_provenance: WrappingKeyWidthProvenance::InheritedFromInputSlot(
                    CredentialStoreInputSlot::SingleUseWrappingKey,
                ),
                resulting_slot_state: WrappingKeySlotLifecycleState::Provisional,
                loaded_wrapping_key_secret_form: None,
                outcome_custody_mode: OutputSlotCustodyMode::PublicMultiUse,
            },
            Some(WrappingKeyWidthClass::Bits512.single_use_form_descriptor()),
            Some(origin),
        ),
        (
            "retire_bits256_slot_transition",
            build_credential_store_call_params(CredentialStoreCallParamsOverrides {
                identifier: None,
                plan_params: Some(build_credential_store_stage_plan_params(
                    CredentialStoreStagePlanParamsConstructorParamsOverrides {
                        operation_input: Some(
                            CredentialStoreOperationPlanInput::RetireWrappingKey {
                                retired_slot_id: origin,
                                active_replacement_slot_id: target,
                                expected_width: WrappingKeyWidthClass::Bits256,
                            },
                        ),
                        ..Default::default()
                    },
                )),
            }),
            CredentialStoreOutputSlotForms {
                holder_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                holder_principal_inherited_from: CredentialStoreInputSlot::HolderPrincipal,
                wrapping_key_width: WrappingKeyWidthClass::Bits256,
                wrapping_key_width_provenance: WrappingKeyWidthProvenance::FixedByStagePlanParams,
                resulting_slot_state: WrappingKeySlotLifecycleState::Retired,
                loaded_wrapping_key_secret_form: None,
                outcome_custody_mode: OutputSlotCustodyMode::PublicMultiUse,
            },
            None,
            Some(target),
        ),
    ];

    // Act
    let actual: Vec<_> = cases
        .iter()
        .map(|(_, call_params, _, _, _)| {
            (
                call_params.expected_output_slot_forms(),
                call_params.expected_single_use_wrapping_key_form(),
                call_params.expected_related_slot_id(),
            )
        })
        .collect();

    // Assert
    for (
        (case_name, _, expected_output, expected_su, expected_related),
        (out_forms, su_form, related_slot),
    ) in cases.into_iter().zip(actual)
    {
        assert_eq!(out_forms, expected_output, "{case_name}");
        assert_eq!(su_form, expected_su, "{case_name}");
        assert_eq!(related_slot, expected_related, "{case_name}");
    }
} // call_params_projects_expected_forms_and_related_slots_across_plan_variants

/// Covers: IW-04@v2, CR-07@v2, BRANCH-CALL-PAYLOAD-RECOVERY-AND-SECRET-SAFE-LIFECYCLE
/// Contract: CredentialStoreCallPayload formats secret-free Debug/Display output, moves any Fresh SingleUseWrapper into CredentialStoreUnconsumedInputs via into_unconsumed_inputs, and returns empty recovery for ResumeByKey.
/// Arrange: a Fresh CredentialStoreCallPayload carrying a tagged 32-byte secret key, a Fresh payload with None key, a ResumeByKey payload, and a fourth Fresh payload for drop scrubbing.
/// Act: format the first three payloads via Debug and Display, consume them via into_unconsumed_inputs(), and drop the fourth Fresh payload.
/// Assert: Debug and Display omit the secret marker bytes while retaining scope and form metadata across all three formatted payloads, Fresh(Some) recovers identical secret bytes, and Fresh(None)/ResumeByKey recover empty unconsumed inputs.
#[test]
fn call_payload_formats_secret_free_and_recovers_unconsumed_inputs() {
    // Arrange
    assert_send_sync_static::<CredentialStoreCallPayload>();
    let marker_secret = b"CALL_PAYLOAD_SECRET_MARKER_00001";
    let key = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(WrappingKeyWidthClass::Bits256.single_use_form_descriptor()),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(WrappingKeyWidthClass::Bits256.secret_form_descriptor()),
                secret_bytes: Some(marker_secret.to_vec()),
            },
        ))),
    });
    let fresh_with_key = build_credential_store_call_payload(CredentialStoreCallPayloadOverrides {
        idempotency_key: None,
        envelope: Some(CredentialStoreInvocationEnvelope::Fresh(
            build_credential_store_input(CredentialStoreInputParamsOverrides {
                holder_principal: None,
                single_use_wrapping_key: Some(Some(key)),
            }),
        )),
    });
    let fresh_without_key =
        build_credential_store_call_payload(CredentialStoreCallPayloadOverrides {
            idempotency_key: None,
            envelope: Some(CredentialStoreInvocationEnvelope::Fresh(
                build_credential_store_input(CredentialStoreInputParamsOverrides {
                    holder_principal: None,
                    single_use_wrapping_key: Some(None),
                }),
            )),
        });
    let resume_payload = build_credential_store_call_payload(CredentialStoreCallPayloadOverrides {
        idempotency_key: None,
        envelope: Some(CredentialStoreInvocationEnvelope::ResumeByKey),
    });
    let fourth_fresh_to_drop = build_credential_store_call_payload(Default::default());

    // Act
    let debug_key = format!("{fresh_with_key:?}");
    let display_key = format!("{fresh_with_key}");
    let debug_without_key = format!("{fresh_without_key:?}");
    let display_without_key = format!("{fresh_without_key}");
    let debug_resume = format!("{resume_payload:?}");
    let display_resume = format!("{resume_payload}");
    let recovered_with_key = fresh_with_key.into_unconsumed_inputs();
    let recovered_without_key = fresh_without_key.into_unconsumed_inputs();
    let recovered_resume = resume_payload.into_unconsumed_inputs();
    drop(fourth_fresh_to_drop);

    // Assert
    assert!(!debug_key.contains("CALL_PAYLOAD_SECRET_MARKER_00001"));
    assert!(!display_key.contains("CALL_PAYLOAD_SECRET_MARKER_00001"));
    assert!(debug_key.contains("stage_execution"));
    assert!(display_key.contains("fresh"));
    assert!(debug_without_key.contains("stage_execution"));
    assert!(display_without_key.contains("fresh"));
    assert!(debug_resume.contains("stage_execution"));
    assert!(display_resume.contains("resume_by_key"));
    assert_eq!(
        recovered_with_key
            .single_use_wrapping_key
            .as_ref()
            .map(SingleUseWrapper::expose_secret_bytes),
        Some(marker_secret.as_slice())
    );
    assert!(recovered_with_key.secret_material.is_none());
    assert!(recovered_without_key.is_empty());
    assert!(recovered_resume.is_empty());
} // call_payload_formats_secret_free_and_recovers_unconsumed_inputs

/// Covers: IW-04@v2, CR-07@v2, BRANCH-CALL-PAYLOAD-TEST-EQ-MATCH, BRANCH-CALL-PAYLOAD-TEST-EQ-MISMATCH
/// Contract: CredentialStoreCallPayload PartialEq/Eq under test-support compares idempotency_key structurally and envelope in constant time, returning true for identical payloads and false on any field or secret-byte difference.
/// Arrange: twin default Fresh payloads, twin ResumeByKey payloads, and six isolated single-field Fresh divergences across idempotency_key, envelope arm, PrincipalId, key presence, key form descriptor, and secret byte content.
/// Act: compare equal pairs via == and divergent pairs via !=.
/// Assert: identical Fresh and identical ResumeByKey payloads compare equal, while every isolated single-field or secret-byte divergence compares unequal.
#[test]
fn call_payload_test_eq_matches_identical_and_rejects_every_divergence() {
    // Arrange
    let lhs = build_credential_store_call_payload(Default::default());
    let rhs_same = build_credential_store_call_payload(Default::default());
    let rhs_resume_a = build_credential_store_call_payload(CredentialStoreCallPayloadOverrides {
        idempotency_key: None,
        envelope: Some(CredentialStoreInvocationEnvelope::ResumeByKey),
    });
    let rhs_resume_b = build_credential_store_call_payload(CredentialStoreCallPayloadOverrides {
        idempotency_key: None,
        envelope: Some(CredentialStoreInvocationEnvelope::ResumeByKey),
    });
    let divergences = [
        (
            "diff_idempotency_key",
            build_credential_store_call_payload(CredentialStoreCallPayloadOverrides {
                idempotency_key: Some(build_execution_stage_idempotency_key(
                    ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                        scope_kind: Some(ExecutionIdempotencyScopeKind::InnerFamilyCall),
                        ..Default::default()
                    },
                )),
                envelope: None,
            }),
        ),
        (
            "diff_envelope_arm",
            build_credential_store_call_payload(CredentialStoreCallPayloadOverrides {
                idempotency_key: None,
                envelope: Some(CredentialStoreInvocationEnvelope::ResumeByKey),
            }),
        ),
        (
            "diff_holder_principal",
            build_credential_store_call_payload(CredentialStoreCallPayloadOverrides {
                idempotency_key: None,
                envelope: Some(CredentialStoreInvocationEnvelope::Fresh(
                    build_credential_store_input(CredentialStoreInputParamsOverrides {
                        holder_principal: Some(build_principal_id(
                            PrincipalIdConstructorParamsOverrides {
                                form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                                view: None,
                            },
                        )),
                        single_use_wrapping_key: None,
                    }),
                )),
            }),
        ),
        (
            "diff_single_use_key_presence",
            build_credential_store_call_payload(CredentialStoreCallPayloadOverrides {
                idempotency_key: None,
                envelope: Some(CredentialStoreInvocationEnvelope::Fresh(
                    build_credential_store_input(CredentialStoreInputParamsOverrides {
                        holder_principal: None,
                        single_use_wrapping_key: Some(None),
                    }),
                )),
            }),
        ),
        (
            "diff_single_use_key_form_descriptor",
            build_credential_store_call_payload(CredentialStoreCallPayloadOverrides {
                idempotency_key: None,
                envelope: Some(CredentialStoreInvocationEnvelope::Fresh(
                    build_credential_store_input(CredentialStoreInputParamsOverrides {
                        holder_principal: None,
                        single_use_wrapping_key: Some(Some(build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(
                                    WrappingKeyWidthClass::Bits512.single_use_form_descriptor(),
                                ),
                                material: None,
                            },
                        ))),
                    }),
                )),
            }),
        ),
        (
            "diff_single_use_key_secret_bytes",
            build_credential_store_call_payload(CredentialStoreCallPayloadOverrides {
                idempotency_key: None,
                envelope: Some(CredentialStoreInvocationEnvelope::Fresh(
                    build_credential_store_input(CredentialStoreInputParamsOverrides {
                        holder_principal: None,
                        single_use_wrapping_key: Some(Some(build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(
                                    WrappingKeyWidthClass::Bits256.single_use_form_descriptor(),
                                ),
                                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(
                                            WrappingKeyWidthClass::Bits256.secret_form_descriptor(),
                                        ),
                                        secret_bytes: Some(vec![0xFE_u8; 32]),
                                    },
                                ))),
                            },
                        ))),
                    }),
                )),
            }),
        ),
    ];

    // Act
    let same_fresh_eq = lhs == rhs_same;
    let same_resume_eq = rhs_resume_a == rhs_resume_b;
    let divergence_outcomes: Vec<_> = divergences
        .into_iter()
        .map(|(case_name, candidate)| (case_name, lhs != candidate))
        .collect();

    // Assert
    assert!(same_fresh_eq);
    assert!(same_resume_eq);
    for (case_name, is_unequal) in divergence_outcomes {
        assert!(is_unequal, "{case_name}");
    }
} // call_payload_test_eq_matches_identical_and_rejects_every_divergence

/// Covers: IW-04@v2, CR-07@v2, BRANCH-CALL-OUTPUT-MISMATCH-ERROR-DISPLAY-AND-SOURCE
/// Contract: CredentialStoreCallOutputMismatchError formats every variant via canonical names or non-secret slot hex and returns None from Error::source.
/// Arrange: all five variants of CredentialStoreCallOutputMismatchError.
/// Act: format each variant via Display and inspect std::error::Error::source().
/// Assert: each Display string contains canonical non-secret descriptors and zero Debug variant names, and every source() returns None.
#[test]
fn output_mismatch_error_formats_all_variants_secret_free_with_no_source() {
    // Arrange
    assert_send_sync_static::<CredentialStoreCallOutputMismatchError>();
    let principal_a = build_principal_id(Default::default());
    let principal_b = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: None,
    });
    let slot_a = build_wrapping_key_slot_id(Default::default());
    let slot_b = build_wrapping_key_slot_id(WrappingKeySlotIdConstructorParamsOverrides {
        bytes: Some([0xBB_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH]),
    });
    let cases = [
        (
            CredentialStoreCallOutputMismatchError::MemberIdentifier {
                expected_identifier: CredentialStoreIdentifier::MacosKeychain,
                actual_identifier: CredentialStoreIdentifier::LinuxSecretService,
            },
            "macos_keychain",
            "linux_secret_service",
        ),
        (
            CredentialStoreCallOutputMismatchError::OperationKind {
                expected_operation: CredentialStoreOperationKind::StoreWrappingKey,
                actual_operation: CredentialStoreOperationKind::RotateWrappingKey,
            },
            "store_wrapping_key",
            "rotate_wrapping_key",
        ),
        (
            CredentialStoreCallOutputMismatchError::HolderPrincipal {
                expected_principal: principal_a,
                actual_principal: principal_b,
            },
            "principal_id_evm_bytes20",
            "principal_id_protocol_bytes64",
        ),
        (
            CredentialStoreCallOutputMismatchError::PrimaryTargetSlot {
                expected_slot_id: slot_a,
                actual_slot_id: slot_b,
            },
            "primary_target_slot",
            "0xbb",
        ),
        (
            CredentialStoreCallOutputMismatchError::RelatedSlot {
                expected_related_slot_id: Some(slot_a),
                actual_related_slot_id: None,
            },
            "related_slot",
            "none",
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(err, expected_a, expected_b)| {
            (
                err.to_string(),
                err.source().is_none(),
                expected_a,
                expected_b,
            )
        })
        .collect();

    // Assert
    for (rendered, source_is_none, expected_a, expected_b) in outcomes {
        assert!(rendered.contains(expected_a));
        assert!(rendered.contains(expected_b));
        assert!(!rendered.contains("MacosKeychain"));
        assert!(source_is_none);
    }
} // output_mismatch_error_formats_all_variants_secret_free_with_no_source
