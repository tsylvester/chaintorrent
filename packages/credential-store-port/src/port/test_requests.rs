//! Unit tests proving [`CredentialStoreInput`], [`CredentialStoreInvocationEnvelope`], [`CredentialStorePortParams`], and [`CredentialStorePortPayload`] construction, projections, recovery, secret-safe formatting, drop zeroization, and `test-support` constant-time equality for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, FencingTokenConstructorParamsOverrides,
    OutputSlotCustodyMode, build_execution_stage_idempotency_key, build_fencing_token,
};
use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
    PrincipalIdView, ProtocolBytes64PrincipalViewOverrides, build_principal_id,
    build_protocol_bytes64_principal_view,
};

use crate::declaration::{
    CredentialStoreInputSlot, CredentialStoreInputSlotForms, CredentialStoreOperationPlanInput,
    CredentialStoreOutputSlotForms, CredentialStoreStagePlanParamsConstructorParamsOverrides,
    WrappingKeySlotLifecycleState, WrappingKeyWidthClass, WrappingKeyWidthProvenance,
    build_credential_store_stage_plan_params, build_wrapping_key_slot_id,
};
use crate::error::CredentialStoreUnconsumedInputs;

use super::{
    CredentialStoreInput, CredentialStoreInputParams, CredentialStoreInputParamsOverrides,
    CredentialStoreInputParts, CredentialStoreInputPartsOverrides,
    CredentialStoreInvocationEnvelope, CredentialStoreInvocationEnvelopeKind,
    CredentialStoreLeaseAuthority, CredentialStorePortParamsOverrides, CredentialStorePortPayload,
    CredentialStorePortPayloadOverrides, build_credential_store_input,
    build_credential_store_input_params, build_credential_store_input_parts,
    build_credential_store_port_params, build_credential_store_port_payload,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: IW-04, CR-07, BRANCH-INPUT-NEW-AND-SLOT-FORMS
/// Contract: CredentialStoreInput::new admits both Some(SingleUseWrapper) and None, borrows holder_principal and single_use_wrapping_key, and projects exact CredentialStoreInputSlotForms.
/// Arrange: one CredentialStoreInput carrying a ProtocolBytes64 principal and 512-bit SingleUseWrapper, and one carrying an EvmBytes20 principal and None.
/// Act: inspect holder_principal(), single_use_wrapping_key(), holder_principal_form(), single_use_wrapping_key_form(), and input_slot_forms() on both inputs.
/// Assert: borrowed fields and projected slot forms match the independent expected values for both populated and key-less inputs.
#[test]
fn input_new_projects_borrowed_fields_and_input_slot_forms() {
    // Arrange
    let protocol_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: Some(PrincipalIdView::ProtocolBytes64(
            build_protocol_bytes64_principal_view(ProtocolBytes64PrincipalViewOverrides {
                bytes: Some([0x66_u8; BYTES64_IDENTIFIER_BYTES]),
            }),
        )),
    });
    let su_512 = WrappingKeyWidthClass::Bits512.single_use_form_descriptor();
    let with_key = build_credential_store_input(CredentialStoreInputParamsOverrides {
        holder_principal: Some(protocol_principal.clone()),
        single_use_wrapping_key: Some(Some(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(su_512),
                material: None,
            },
        ))),
    });
    let without_key = build_credential_store_input(CredentialStoreInputParamsOverrides {
        single_use_wrapping_key: Some(None),
        ..Default::default()
    });

    // Act
    let with_key_forms = with_key.input_slot_forms();
    let without_key_forms = without_key.input_slot_forms();

    // Assert
    assert_eq!(with_key.holder_principal(), &protocol_principal);
    assert!(with_key.single_use_wrapping_key().is_some());
    assert_eq!(
        with_key.holder_principal_form(),
        PrincipalIdFormDescriptor::ProtocolBytes64
    );
    assert_eq!(with_key.single_use_wrapping_key_form(), Some(su_512));
    assert_eq!(
        with_key_forms,
        CredentialStoreInputSlotForms {
            holder_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            single_use_wrapping_key_form: Some(su_512),
        }
    );
    assert!(without_key.single_use_wrapping_key().is_none());
    assert_eq!(without_key.single_use_wrapping_key_form(), None);
    assert_eq!(
        without_key_forms,
        CredentialStoreInputSlotForms {
            holder_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            single_use_wrapping_key_form: None,
        }
    );
} // input_new_projects_borrowed_fields_and_input_slot_forms

/// Covers: IW-04, CR-07, BRANCH-INPUT-INTO-PARTS-AND-UNCONSUMED-RECOVERY
/// Contract: CredentialStoreInput::into_parts moves holder_principal and single_use_wrapping_key intact, and into_unconsumed_inputs moves single_use_wrapping_key into CredentialStoreUnconsumedInputs with secret_material: None.
/// Arrange: two CredentialStoreInput values carrying distinctive 32-byte single-use wrapping-key bytes, plus one carrying None.
/// Act: consume the first via into_parts() and the other two via into_unconsumed_inputs().
/// Assert: into_parts preserves principal and exact key bytes; into_unconsumed_inputs preserves exact key bytes (or None) with secret_material == None.
#[test]
fn input_into_parts_and_into_unconsumed_inputs_move_wrappers_intact() {
    // Arrange
    let principal = build_principal_id(Default::default());
    let su_form = WrappingKeyWidthClass::Bits256.single_use_form_descriptor();
    let sec_form = WrappingKeyWidthClass::Bits256.secret_form_descriptor();
    let parts_key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(sec_form),
        secret_bytes: Some(vec![0xA1_u8; 32]),
    });
    let recover_key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(sec_form),
        secret_bytes: Some(vec![0xB2_u8; 32]),
    });
    let parts_input = build_credential_store_input(CredentialStoreInputParamsOverrides {
        holder_principal: Some(principal.clone()),
        single_use_wrapping_key: Some(Some(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(su_form),
                material: Some(SingleUseMaterial::Secret(parts_key)),
            },
        ))),
    });
    let recover_input = build_credential_store_input(CredentialStoreInputParamsOverrides {
        single_use_wrapping_key: Some(Some(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(su_form),
                material: Some(SingleUseMaterial::Secret(recover_key)),
            },
        ))),
        ..Default::default()
    });
    let empty_input = build_credential_store_input(CredentialStoreInputParamsOverrides {
        single_use_wrapping_key: Some(None),
        ..Default::default()
    });

    // Act
    let parts = parts_input.into_parts();
    let recovered = recover_input.into_unconsumed_inputs();
    let empty_recovered = empty_input.into_unconsumed_inputs();

    // Assert
    assert_eq!(parts.holder_principal, principal);
    assert_eq!(
        parts
            .single_use_wrapping_key
            .as_ref()
            .map(SingleUseWrapper::expose_secret_bytes),
        Some([0xA1_u8; 32].as_slice())
    );
    assert_eq!(
        recovered
            .single_use_wrapping_key
            .as_ref()
            .map(SingleUseWrapper::expose_secret_bytes),
        Some([0xB2_u8; 32].as_slice())
    );
    assert!(recovered.secret_material.is_none());
    assert_eq!(empty_recovered, CredentialStoreUnconsumedInputs::empty());
} // input_into_parts_and_into_unconsumed_inputs_move_wrappers_intact

/// Covers: IW-04, CR-07, BRANCH-ENVELOPE-FRESH-PROJECTIONS-AND-RECOVERY
/// Contract: CredentialStoreInvocationEnvelope::Fresh projects Fresh kind, Some(&CredentialStoreInput), Some(input_slot_forms), and moves any SingleUseWrapper out via into_unconsumed_inputs directly and through CredentialStorePortPayload::into_unconsumed_inputs.
/// Arrange: a Fresh envelope and a CredentialStorePortPayload wrapping a Fresh envelope carrying distinctive 32-byte key bytes.
/// Act: inspect kind(), fresh_input(), and input_slot_forms() on the envelope, then consume both envelope and payload via into_unconsumed_inputs().
/// Assert: projections match Fresh and Bits256 slot forms, and both recovery calls return the exact single-use wrapping-key bytes with secret_material: None.
#[test]
fn fresh_envelope_and_payload_project_forms_and_recover_unconsumed_key() {
    // Arrange
    let su_form = WrappingKeyWidthClass::Bits256.single_use_form_descriptor();
    let sec_form = WrappingKeyWidthClass::Bits256.secret_form_descriptor();
    let env_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(sec_form),
        secret_bytes: Some(vec![0xC3_u8; 32]),
    });
    let payload_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(sec_form),
        secret_bytes: Some(vec![0xD4_u8; 32]),
    });
    let envelope = CredentialStoreInvocationEnvelope::Fresh(build_credential_store_input(
        CredentialStoreInputParamsOverrides {
            single_use_wrapping_key: Some(Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(su_form),
                    material: Some(SingleUseMaterial::Secret(env_secret)),
                },
            ))),
            ..Default::default()
        },
    ));
    let payload = build_credential_store_port_payload(CredentialStorePortPayloadOverrides {
        envelope: Some(CredentialStoreInvocationEnvelope::Fresh(
            build_credential_store_input(CredentialStoreInputParamsOverrides {
                single_use_wrapping_key: Some(Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(su_form),
                        material: Some(SingleUseMaterial::Secret(payload_secret)),
                    },
                ))),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });

    // Act
    let kind = envelope.kind();
    let has_fresh = envelope.fresh_input().is_some();
    let slot_forms = envelope.input_slot_forms();
    let envelope_recovered = envelope.into_unconsumed_inputs();
    let payload_recovered = payload.into_unconsumed_inputs();

    // Assert
    assert_eq!(kind, CredentialStoreInvocationEnvelopeKind::Fresh);
    assert!(has_fresh);
    assert_eq!(
        slot_forms,
        Some(CredentialStoreInputSlotForms {
            holder_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            single_use_wrapping_key_form: Some(
                WrappingKeyWidthClass::Bits256.single_use_form_descriptor()
            ),
        })
    );
    assert_eq!(
        envelope_recovered
            .single_use_wrapping_key
            .as_ref()
            .map(SingleUseWrapper::expose_secret_bytes),
        Some([0xC3_u8; 32].as_slice())
    );
    assert!(envelope_recovered.secret_material.is_none());
    assert_eq!(
        payload_recovered
            .single_use_wrapping_key
            .as_ref()
            .map(SingleUseWrapper::expose_secret_bytes),
        Some([0xD4_u8; 32].as_slice())
    );
    assert!(payload_recovered.secret_material.is_none());
} // fresh_envelope_and_payload_project_forms_and_recover_unconsumed_key

/// Covers: IW-04, CR-07, BRANCH-ENVELOPE-RESUME-BY-KEY-PROJECTIONS-AND-RECOVERY
/// Contract: CredentialStoreInvocationEnvelope::ResumeByKey projects ResumeByKey, None fresh_input, None input_slot_forms, and empty CredentialStoreUnconsumedInputs directly and through CredentialStorePortPayload::into_unconsumed_inputs.
/// Arrange: a ResumeByKey envelope and a CredentialStorePortPayload carrying ResumeByKey.
/// Act: inspect kind(), fresh_input(), and input_slot_forms(), then consume both via into_unconsumed_inputs().
/// Assert: projections equal (ResumeByKey, None, None) and both recovery calls return CredentialStoreUnconsumedInputs::empty().
#[test]
fn resume_by_key_envelope_and_payload_project_none_and_recover_empty() {
    // Arrange
    let envelope = CredentialStoreInvocationEnvelope::ResumeByKey;
    let payload = build_credential_store_port_payload(CredentialStorePortPayloadOverrides {
        envelope: Some(CredentialStoreInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });

    // Act
    let kind = envelope.kind();
    let fresh_input_is_none = envelope.fresh_input().is_none();
    let slot_forms = envelope.input_slot_forms();
    let envelope_recovered = envelope.into_unconsumed_inputs();
    let payload_recovered = payload.into_unconsumed_inputs();

    // Assert
    assert_eq!(kind, CredentialStoreInvocationEnvelopeKind::ResumeByKey);
    assert!(fresh_input_is_none);
    assert_eq!(slot_forms, None);
    assert_eq!(envelope_recovered, CredentialStoreUnconsumedInputs::empty());
    assert_eq!(payload_recovered, CredentialStoreUnconsumedInputs::empty());
} // resume_by_key_envelope_and_payload_project_none_and_recover_empty

/// Covers: IW-04, CR-07, BRANCH-PORT-PARAMS-EXPECTED-OUTPUT-FORMS
/// Contract: CredentialStorePortParams::expected_output_slot_forms derives the static CredentialStoreOutputSlotForms from the stage plan's holder principal form, operation kind, and expected width.
/// Arrange: CredentialStorePortParams for StoreWrappingKey (Bits256, EvmBytes20) and LoadWrappingKey (Bits512, ProtocolBytes64).
/// Act: compute expected_output_slot_forms() on both port params.
/// Assert: StoreWrappingKey produces Provisional/PublicMultiUse/None forms inheriting SingleUseWrappingKey width, and LoadWrappingKey produces Active/EncryptedMultiUse/Some(Bits512 secret form) forms fixed by stage plan params.
#[test]
fn port_params_expected_output_slot_forms_matches_admitted_stage_derivation() {
    // Arrange
    let store_params = build_credential_store_port_params(Default::default());
    let protocol_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: Some(PrincipalIdView::ProtocolBytes64(
            build_protocol_bytes64_principal_view(ProtocolBytes64PrincipalViewOverrides {
                bytes: Some([0x77_u8; BYTES64_IDENTIFIER_BYTES]),
            }),
        )),
    });
    let load_params = build_credential_store_port_params(CredentialStorePortParamsOverrides {
        stage_plan_params: Some(build_credential_store_stage_plan_params(
            CredentialStoreStagePlanParamsConstructorParamsOverrides {
                holder_principal: Some(protocol_principal),
                operation_input: Some(CredentialStoreOperationPlanInput::LoadWrappingKey {
                    target_slot_id: build_wrapping_key_slot_id(Default::default()),
                    expected_width: WrappingKeyWidthClass::Bits512,
                }),
                ..Default::default()
            },
        )),
    });

    // Act
    let store_forms = store_params.expected_output_slot_forms();
    let load_forms = load_params.expected_output_slot_forms();

    // Assert
    assert_eq!(
        store_forms,
        CredentialStoreOutputSlotForms {
            holder_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            holder_principal_inherited_from: CredentialStoreInputSlot::HolderPrincipal,
            wrapping_key_width: WrappingKeyWidthClass::Bits256,
            wrapping_key_width_provenance: WrappingKeyWidthProvenance::InheritedFromInputSlot(
                CredentialStoreInputSlot::SingleUseWrappingKey
            ),
            resulting_slot_state: WrappingKeySlotLifecycleState::Provisional,
            loaded_wrapping_key_secret_form: None,
            outcome_custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        }
    );
    assert_eq!(
        load_forms,
        CredentialStoreOutputSlotForms {
            holder_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            holder_principal_inherited_from: CredentialStoreInputSlot::HolderPrincipal,
            wrapping_key_width: WrappingKeyWidthClass::Bits512,
            wrapping_key_width_provenance: WrappingKeyWidthProvenance::FixedByStagePlanParams,
            resulting_slot_state: WrappingKeySlotLifecycleState::Active,
            loaded_wrapping_key_secret_form: Some(
                WrappingKeyWidthClass::Bits512.secret_form_descriptor()
            ),
            outcome_custody_mode: OutputSlotCustodyMode::EncryptedMultiUse,
        }
    );
} // port_params_expected_output_slot_forms_matches_admitted_stage_derivation

/// Covers: CR-07, BRANCH-REQUEST-DEBUG-DISPLAY-AND-DROP-SECRET-SAFE
/// Contract: Debug and Display across CredentialStoreInputParams, CredentialStoreInputParts, CredentialStoreInput, CredentialStoreInvocationEnvelope, and CredentialStorePortPayload format only non-secret descriptors/metadata without emitting wrapped secret bytes, and drop runs SingleUseWrapper zeroizing cleanup.
/// Arrange: request types carrying distinctive ASCII sentinel bytes in SingleUseWrapper, plus key-less and ResumeByKey variants and an unwind-drop payload.
/// Act: format all values via Debug and Display (where implemented), verify Send + Sync + 'static and needs_drop, and drop both normally and across panic unwind.
/// Assert: formatted outputs contain descriptor and metadata spellings, never expose sentinel bytes, needs_drop is true for all wrapper-bearing request types, and unwind drops cleanly.
#[test]
fn request_types_debug_display_and_drop_are_secret_safe() {
    // Arrange
    assert_send_sync_static::<CredentialStoreInputParams>();
    assert_send_sync_static::<CredentialStoreInputParts>();
    assert_send_sync_static::<CredentialStoreInput>();
    assert_send_sync_static::<CredentialStoreInvocationEnvelope>();
    assert_send_sync_static::<CredentialStorePortPayload>();

    let sentinel = b"PORT_REQ_SECRET_SENTINEL_BYTES01";
    let su_form = WrappingKeyWidthClass::Bits256.single_use_form_descriptor();
    let sentinel_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(WrappingKeyWidthClass::Bits256.secret_form_descriptor()),
        secret_bytes: Some(sentinel.to_vec()),
    });
    let [params_key, parts_key, input_key, payload_key] = std::array::from_fn(|_| {
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(su_form),
            material: Some(SingleUseMaterial::Secret(sentinel_secret.clone())),
        })
    });
    let params = build_credential_store_input_params(CredentialStoreInputParamsOverrides {
        single_use_wrapping_key: Some(Some(params_key)),
        ..Default::default()
    });
    let parts = build_credential_store_input_parts(CredentialStoreInputPartsOverrides {
        single_use_wrapping_key: Some(Some(parts_key)),
        ..Default::default()
    });
    let input = build_credential_store_input(CredentialStoreInputParamsOverrides {
        single_use_wrapping_key: Some(Some(input_key)),
        ..Default::default()
    });
    let keyless_input = build_credential_store_input(CredentialStoreInputParamsOverrides {
        single_use_wrapping_key: Some(None),
        ..Default::default()
    });
    let payload_fresh = build_credential_store_port_payload(CredentialStorePortPayloadOverrides {
        lease_authority: Some(CredentialStoreLeaseAuthority::CallerFencedLease {
            fencing_token: build_fencing_token(FencingTokenConstructorParamsOverrides {
                sequence: Some(9),
            }),
        }),
        envelope: Some(CredentialStoreInvocationEnvelope::Fresh(
            build_credential_store_input(CredentialStoreInputParamsOverrides {
                single_use_wrapping_key: Some(Some(payload_key)),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });
    let payload_resume = build_credential_store_port_payload(CredentialStorePortPayloadOverrides {
        envelope: Some(CredentialStoreInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });

    // Act
    let rendered_checks = [
        (format!("{params:?}"), "principal_id_evm_bytes20"),
        (format!("{parts:?}"), "principal_id_evm_bytes20"),
        (format!("{input:?}"), "principal_id_evm_bytes20"),
        (format!("{input}"), "principal_id_evm_bytes20"),
        (format!("{input}"), "wrapping_key:custody_protected:32B"),
        (format!("{keyless_input:?}"), "None"),
        (format!("{keyless_input}"), "single_use_wrapping_key=none"),
        (
            format!("{:?}", payload_fresh.envelope),
            "CredentialStoreInvocationEnvelope",
        ),
        (format!("{}", payload_fresh.envelope), "fresh("),
        (format!("{:?}", payload_resume.envelope), "resume_by_key"),
        (format!("{}", payload_resume.envelope), "resume_by_key"),
        (format!("{payload_fresh:?}"), "caller_fenced_lease"),
        (format!("{payload_fresh}"), "caller_fenced_lease"),
        (format!("{payload_fresh}"), "FencingToken(9)"),
        (format!("{payload_fresh}"), "fresh"),
        (format!("{payload_resume:?}"), "adapter_managed_lease"),
        (format!("{payload_resume}"), "resume_by_key"),
    ];
    let drop_flags = [
        std::mem::needs_drop::<CredentialStoreInputParams>(),
        std::mem::needs_drop::<CredentialStoreInputParts>(),
        std::mem::needs_drop::<CredentialStoreInput>(),
        std::mem::needs_drop::<CredentialStoreInvocationEnvelope>(),
        std::mem::needs_drop::<CredentialStorePortPayload>(),
    ];
    drop(params);
    drop(parts);
    drop(input);
    drop(keyless_input);
    drop(payload_resume);
    let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _held = payload_fresh;
        panic!("simulated unwind dropping request payload");
    }));

    // Assert
    for (text, expected_token) in &rendered_checks {
        assert!(
            text.contains(expected_token),
            "expected '{expected_token}' in '{text}'"
        );
        assert!(!text.contains("PORT_REQ_SECRET_SENTINEL_BYTES01"));
    }
    assert_eq!(drop_flags, [true; 5]);
    assert!(unwind.is_err());
} // request_types_debug_display_and_drop_are_secret_safe

/// Covers: IW-04, CR-07, BRANCH-REQUEST-TEST-EQ-MATCH
/// Contract: under test-support, PartialEq and Eq return true when non-secret fields and constant-time-compared Option<SingleUseWrapper> match across CredentialStoreInputParts, CredentialStoreInput, CredentialStoreInvocationEnvelope, and CredentialStorePortPayload.
/// Arrange: pairs of independently built CredentialStoreInputParts, CredentialStoreInput, Fresh and ResumeByKey envelopes, and CredentialStorePortPayload values.
/// Act: compare each matching pair with ==.
/// Assert: every pair compares equal.
#[test]
fn request_types_test_equality_matches_identical_values() {
    // Arrange
    let parts_a = build_credential_store_input_parts(Default::default());
    let parts_b = build_credential_store_input_parts(Default::default());
    let input_a = build_credential_store_input(Default::default());
    let input_b = build_credential_store_input(Default::default());
    let fresh_a =
        CredentialStoreInvocationEnvelope::Fresh(build_credential_store_input(Default::default()));
    let fresh_b =
        CredentialStoreInvocationEnvelope::Fresh(build_credential_store_input(Default::default()));
    let resume_a = CredentialStoreInvocationEnvelope::ResumeByKey;
    let resume_b = CredentialStoreInvocationEnvelope::ResumeByKey;
    let payload_a = build_credential_store_port_payload(Default::default());
    let payload_b = build_credential_store_port_payload(Default::default());

    // Act
    let results = [
        parts_a == parts_b,
        input_a == input_b,
        fresh_a == fresh_b,
        resume_a == resume_b,
        payload_a == payload_b,
    ];

    // Assert
    assert_eq!(results, [true; 5]);
} // request_types_test_equality_matches_identical_values

/// Covers: IW-04, CR-07, BRANCH-REQUEST-TEST-EQ-MISMATCH
/// Contract: under test-support, PartialEq returns false whenever principal, idempotency key, lease authority, envelope arm, or SingleUseWrapper presence, descriptor, or secret bytes differ.
/// Arrange: baseline CredentialStoreInputParts, CredentialStoreInput, CredentialStoreInvocationEnvelope, and CredentialStorePortPayload alongside variants differing in each field.
/// Act: compare each baseline against its divergent variants using ==.
/// Assert: every comparison returns false.
#[test]
fn request_types_test_equality_rejects_divergent_values() {
    // Arrange
    let protocol_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: Some(PrincipalIdView::ProtocolBytes64(
            build_protocol_bytes64_principal_view(ProtocolBytes64PrincipalViewOverrides {
                bytes: Some([0x88_u8; BYTES64_IDENTIFIER_BYTES]),
            }),
        )),
    });
    let parts_base = build_credential_store_input_parts(Default::default());
    let parts_diff_principal =
        build_credential_store_input_parts(CredentialStoreInputPartsOverrides {
            holder_principal: Some(protocol_principal.clone()),
            ..Default::default()
        });
    let parts_diff_none = build_credential_store_input_parts(CredentialStoreInputPartsOverrides {
        single_use_wrapping_key: Some(None),
        ..Default::default()
    });

    let input_base = build_credential_store_input(Default::default());
    let input_diff_width = build_credential_store_input(CredentialStoreInputParamsOverrides {
        single_use_wrapping_key: Some(Some(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(WrappingKeyWidthClass::Bits512.single_use_form_descriptor()),
                material: None,
            },
        ))),
        ..Default::default()
    });
    let diff_bytes_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(WrappingKeyWidthClass::Bits256.secret_form_descriptor()),
        secret_bytes: Some(vec![0xEF_u8; 32]),
    });
    let input_diff_bytes = build_credential_store_input(CredentialStoreInputParamsOverrides {
        single_use_wrapping_key: Some(Some(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(WrappingKeyWidthClass::Bits256.single_use_form_descriptor()),
                material: Some(SingleUseMaterial::Secret(diff_bytes_secret)),
            },
        ))),
        ..Default::default()
    });

    let env_fresh =
        CredentialStoreInvocationEnvelope::Fresh(build_credential_store_input(Default::default()));
    let env_resume = CredentialStoreInvocationEnvelope::ResumeByKey;

    let payload_base = build_credential_store_port_payload(Default::default());
    let payload_diff_key =
        build_credential_store_port_payload(CredentialStorePortPayloadOverrides {
            idempotency_key: Some(build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                    issued_at_unix_millis: Some(1_700_000_099_999),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let payload_diff_lease =
        build_credential_store_port_payload(CredentialStorePortPayloadOverrides {
            lease_authority: Some(CredentialStoreLeaseAuthority::CallerFencedLease {
                fencing_token: build_fencing_token(Default::default()),
            }),
            ..Default::default()
        });
    let payload_diff_env =
        build_credential_store_port_payload(CredentialStorePortPayloadOverrides {
            envelope: Some(CredentialStoreInvocationEnvelope::ResumeByKey),
            ..Default::default()
        });
    let payload_diff_principal =
        build_credential_store_port_payload(CredentialStorePortPayloadOverrides {
            envelope: Some(CredentialStoreInvocationEnvelope::Fresh(
                build_credential_store_input(CredentialStoreInputParamsOverrides {
                    holder_principal: Some(protocol_principal),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        });

    // Act
    let results = [
        parts_base == parts_diff_principal,
        parts_base == parts_diff_none,
        input_base == input_diff_width,
        input_base == input_diff_bytes,
        env_fresh == env_resume,
        payload_base == payload_diff_key,
        payload_base == payload_diff_lease,
        payload_base == payload_diff_env,
        payload_base == payload_diff_principal,
    ];

    // Assert
    assert_eq!(results, [false; 9]);
} // request_types_test_equality_rejects_divergent_values
