//! Unit tests proving [`CredentialStoreOutput`] constructors, `verify_output_slot_forms`, secret-safe diagnostics, drop zeroization, and `test-support` constant-time equality for [`super`].

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    CredentialStoreOperationKind, CredentialStoreOutputSlotFormsOverrides,
    WrappingKeySlotLifecycleState, WrappingKeyWidthClass, build_credential_store_output_slot_forms,
};

use super::{
    CredentialStoreOutput, CredentialStoreOutputConstructorParams,
    CredentialStoreOutputConstructorParamsOverrides, CredentialStoreOutputParts,
    CredentialStoreOutputPartsOverrides, CredentialStorePortValidationError,
    CredentialStoreSlotReceipt, CredentialStoreSlotReceiptConstructorParamsOverrides,
    LoadWrappingKeyReceiptParamsOverrides, LoadedWrappingKeyOutputParams,
    LoadedWrappingKeyOutputParamsOverrides, VerifyOutputSlotFormsParamsOverrides,
    build_credential_store_output, build_credential_store_output_constructor_params,
    build_credential_store_output_parts, build_credential_store_slot_receipt,
    build_load_wrapping_key_receipt_params, build_loaded_wrapping_key_output_params,
    build_single_slot_irreversible_receipt_params, build_slot_transition_receipt_params,
    build_verify_output_slot_forms_params,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: IW-04, CR-07, BRANCH-OUTPUT-NEW-IRREVERSIBLE
/// Contract: CredentialStoreOutput::new_single_slot_irreversible and new_slot_transition infallibly construct outputs carrying None loaded_wrapping_key and matching receipts.
/// Arrange: default SingleSlotIrreversibleReceiptParams and SlotTransitionReceiptParams.
/// Act: construct both outputs via new_single_slot_irreversible and new_slot_transition.
/// Assert: both carry loaded_wrapping_key() == None and loaded_wrapping_key_form() == None with exact matching slot receipts.
#[test]
fn output_infallible_irreversible_constructors_carry_no_secret_key() {
    // Arrange
    let single_params = build_single_slot_irreversible_receipt_params(Default::default());
    let transition_params = build_slot_transition_receipt_params(Default::default());

    // Act
    let single_output = CredentialStoreOutput::new_single_slot_irreversible(single_params.clone());
    let transition_output = CredentialStoreOutput::new_slot_transition(transition_params.clone());

    // Assert
    assert!(single_output.loaded_wrapping_key().is_none());
    assert_eq!(single_output.loaded_wrapping_key_form(), None);
    assert_eq!(
        single_output.slot_receipt(),
        &CredentialStoreSlotReceipt::new_single_slot_irreversible(single_params)
    );
    assert!(transition_output.loaded_wrapping_key().is_none());
    assert_eq!(transition_output.loaded_wrapping_key_form(), None);
    assert_eq!(
        transition_output.slot_receipt(),
        &CredentialStoreSlotReceipt::new_slot_transition(transition_params)
    );
} // output_infallible_irreversible_constructors_carry_no_secret_key

/// Covers: IW-04, CR-07, BRANCH-OUTPUT-TRY-NEW-LOAD-FORM-MISMATCH
/// Contract: CredentialStoreOutput::try_new_load and try_new reject mismatched, MemoryOnly, missing-on-load, or unexpected-on-non-load SecretWrapper forms with LoadedWrappingKeyFormMismatch and drop any rejected SecretWrapper in place.
/// Arrange: table covering try_new_load with MemoryOnly DecryptedCredential, try_new_load with 64-byte width on 32-byte receipt, try_new on LoadWrappingKey with None, and try_new on StoreWrappingKey with Some(SecretWrapper).
/// Act: call try_new_load or try_new on each mismatch case.
/// Assert: every case returns the exact expected Err(LoadedWrappingKeyFormMismatch { expected_form, received_form }).
#[test]
fn output_try_new_and_try_new_load_reject_mismatched_secret_forms() {
    // Arrange
    let memory_only_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 32,
    };
    let load_memory_only_params =
        build_loaded_wrapping_key_output_params(LoadedWrappingKeyOutputParamsOverrides {
            loaded_wrapping_key: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(memory_only_form),
                    secret_bytes: Some(vec![0x55_u8; 32]),
                },
            )),
            ..Default::default()
        });
    let load_wrong_width_params =
        build_loaded_wrapping_key_output_params(LoadedWrappingKeyOutputParamsOverrides {
            loaded_wrapping_key: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(WrappingKeyWidthClass::Bits512.secret_form_descriptor()),
                    secret_bytes: None,
                },
            )),
            ..Default::default()
        });
    let load_receipt = CredentialStoreSlotReceipt::new_load(
        build_load_wrapping_key_receipt_params(Default::default()),
    );
    let missing_key_on_load = build_credential_store_output_constructor_params(
        CredentialStoreOutputConstructorParamsOverrides {
            slot_receipt: Some(load_receipt),
            loaded_wrapping_key: Some(None),
        },
    );
    let unexpected_key_on_store = build_credential_store_output_constructor_params(
        CredentialStoreOutputConstructorParamsOverrides {
            loaded_wrapping_key: Some(Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(WrappingKeyWidthClass::Bits256.secret_form_descriptor()),
                    secret_bytes: None,
                },
            ))),
            ..Default::default()
        },
    );

    // Act
    let r_memory_only = CredentialStoreOutput::try_new_load(load_memory_only_params);
    let r_wrong_width = CredentialStoreOutput::try_new_load(load_wrong_width_params);
    let r_missing_on_load = CredentialStoreOutput::try_new(missing_key_on_load);
    let r_unexpected_on_store = CredentialStoreOutput::try_new(unexpected_key_on_store);

    // Assert
    assert_eq!(
        r_memory_only,
        Err(
            CredentialStorePortValidationError::LoadedWrappingKeyFormMismatch {
                expected_form: Some(WrappingKeyWidthClass::Bits256.secret_form_descriptor()),
                received_form: Some(memory_only_form),
            }
        )
    );
    assert_eq!(
        r_wrong_width,
        Err(
            CredentialStorePortValidationError::LoadedWrappingKeyFormMismatch {
                expected_form: Some(WrappingKeyWidthClass::Bits256.secret_form_descriptor()),
                received_form: Some(WrappingKeyWidthClass::Bits512.secret_form_descriptor()),
            }
        )
    );
    assert_eq!(
        r_missing_on_load,
        Err(
            CredentialStorePortValidationError::LoadedWrappingKeyFormMismatch {
                expected_form: Some(WrappingKeyWidthClass::Bits256.secret_form_descriptor()),
                received_form: None,
            }
        )
    );
    assert_eq!(
        r_unexpected_on_store,
        Err(
            CredentialStorePortValidationError::LoadedWrappingKeyFormMismatch {
                expected_form: None,
                received_form: Some(WrappingKeyWidthClass::Bits256.secret_form_descriptor()),
            }
        )
    );
} // output_try_new_and_try_new_load_reject_mismatched_secret_forms

/// Covers: IW-04, CR-07, BRANCH-OUTPUT-TRY-NEW-VALID
/// Contract: CredentialStoreOutput::try_new_load and try_new admit valid load and non-load outputs, exposing slot_receipt, loaded_wrapping_key, loaded_wrapping_key_form, and into_parts.
/// Arrange: matching Bits512 LoadedWrappingKeyOutputParams, matching LoadWrappingKey CredentialStoreOutputConstructorParams, and StoreWrappingKey CredentialStoreOutputConstructorParams with None.
/// Act: construct all three outputs and decompose the first via into_parts().
/// Assert: all three return Ok with exact form descriptors and into_parts preserves the receipt and secret bytes intact.
#[test]
fn output_try_new_and_try_new_load_admit_valid_outputs_and_decompose_into_parts() {
    // Arrange
    let load_512_params =
        build_loaded_wrapping_key_output_params(LoadedWrappingKeyOutputParamsOverrides {
            receipt_params: Some(build_load_wrapping_key_receipt_params(
                LoadWrappingKeyReceiptParamsOverrides {
                    wrapping_key_width: Some(WrappingKeyWidthClass::Bits512),
                    ..Default::default()
                },
            )),
            loaded_wrapping_key: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(WrappingKeyWidthClass::Bits512.secret_form_descriptor()),
                    secret_bytes: Some(vec![0x3A_u8; 64]),
                },
            )),
        });
    let load_256_receipt = CredentialStoreSlotReceipt::new_load(
        build_load_wrapping_key_receipt_params(Default::default()),
    );
    let load_256_params = build_credential_store_output_constructor_params(
        CredentialStoreOutputConstructorParamsOverrides {
            slot_receipt: Some(load_256_receipt),
            loaded_wrapping_key: Some(Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(WrappingKeyWidthClass::Bits256.secret_form_descriptor()),
                    secret_bytes: None,
                },
            ))),
        },
    );
    let store_params = build_credential_store_output_constructor_params(Default::default());

    // Act
    let out_512 = CredentialStoreOutput::try_new_load(load_512_params)
        .expect("matching 512-bit loaded key succeeds");
    let out_256 =
        CredentialStoreOutput::try_new(load_256_params).expect("matching 256-bit try_new succeeds");
    let out_store =
        CredentialStoreOutput::try_new(store_params).expect("store receipt with None succeeds");
    let form_512 = out_512.loaded_wrapping_key_form();
    let parts_512 = out_512.into_parts();

    // Assert
    assert_eq!(
        form_512,
        Some(WrappingKeyWidthClass::Bits512.secret_form_descriptor())
    );
    assert_eq!(
        parts_512.slot_receipt.operation_kind(),
        CredentialStoreOperationKind::LoadWrappingKey
    );
    assert_eq!(
        parts_512
            .loaded_wrapping_key
            .as_ref()
            .map(SecretWrapper::expose_secret_bytes),
        Some([0x3A_u8; 64].as_slice())
    );
    assert_eq!(
        out_256.loaded_wrapping_key_form(),
        Some(WrappingKeyWidthClass::Bits256.secret_form_descriptor())
    );
    assert!(out_store.loaded_wrapping_key().is_none());
} // output_try_new_and_try_new_load_admit_valid_outputs_and_decompose_into_parts

/// Covers: IW-04, CR-07, BRANCH-OUTPUT-VERIFY-FORMS-PRINCIPAL-MISMATCH, BRANCH-OUTPUT-VERIFY-FORMS-CUSTODY-MODE-MISMATCH, BRANCH-OUTPUT-VERIFY-FORMS-LOADED-KEY-MISMATCH, BRANCH-OUTPUT-VERIFY-FORMS-WIDTH-MISMATCH, BRANCH-OUTPUT-VERIFY-FORMS-STATE-MISMATCH, BRANCH-OUTPUT-VERIFY-FORMS-VALID
/// Contract: CredentialStoreOutput::verify_output_slot_forms enforces holder principal form, custody mode, loaded key form, wrapping-key width, and resulting slot state in order and returns Ok(expected_forms) when all five match.
/// Arrange: table of six cases pairing built StoreWrappingKey and LoadWrappingKey outputs with expected CredentialStoreOutputSlotForms exercising all five refusal variants and the valid pass path.
/// Act: invoke verify_output_slot_forms for each row.
/// Assert: each row returns its exact expected Ok(expected_forms) or Err(CredentialStorePortValidationError).
#[test]
fn output_verify_output_slot_forms_covers_all_five_mismatches_and_valid_pass() {
    // Arrange
    let store_output = build_credential_store_output(Default::default());
    let load_output = CredentialStoreOutput::try_new_load(build_loaded_wrapping_key_output_params(
        Default::default(),
    ))
    .expect("valid default load output");
    let valid_store_forms = build_credential_store_output_slot_forms(Default::default());

    let cases = [
        (
            "BRANCH-OUTPUT-VERIFY-FORMS-PRINCIPAL-MISMATCH",
            store_output.clone(),
            build_verify_output_slot_forms_params(VerifyOutputSlotFormsParamsOverrides {
                expected_forms: Some(build_credential_store_output_slot_forms(
                    CredentialStoreOutputSlotFormsOverrides {
                        holder_principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                        ..Default::default()
                    },
                )),
            }),
            Err(
                CredentialStorePortValidationError::OutputHolderPrincipalFormMismatch {
                    expected_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                    received_form: PrincipalIdFormDescriptor::EvmBytes20,
                },
            ),
        ),
        (
            "BRANCH-OUTPUT-VERIFY-FORMS-CUSTODY-MODE-MISMATCH",
            store_output.clone(),
            build_verify_output_slot_forms_params(VerifyOutputSlotFormsParamsOverrides {
                expected_forms: Some(build_credential_store_output_slot_forms(
                    CredentialStoreOutputSlotFormsOverrides {
                        outcome_custody_mode: Some(OutputSlotCustodyMode::EncryptedMultiUse),
                        ..Default::default()
                    },
                )),
            }),
            Err(
                CredentialStorePortValidationError::OutputSlotReceiptCustodyModeMismatch {
                    expected_custody_mode: OutputSlotCustodyMode::EncryptedMultiUse,
                    received_custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                },
            ),
        ),
        (
            "BRANCH-OUTPUT-VERIFY-FORMS-LOADED-KEY-MISMATCH",
            load_output,
            build_verify_output_slot_forms_params(VerifyOutputSlotFormsParamsOverrides {
                expected_forms: Some(build_credential_store_output_slot_forms(
                    CredentialStoreOutputSlotFormsOverrides {
                        outcome_custody_mode: Some(OutputSlotCustodyMode::EncryptedMultiUse),
                        loaded_wrapping_key_secret_form: Some(Some(
                            WrappingKeyWidthClass::Bits512.secret_form_descriptor(),
                        )),
                        wrapping_key_width: Some(WrappingKeyWidthClass::Bits512),
                        resulting_slot_state: Some(WrappingKeySlotLifecycleState::Active),
                        ..Default::default()
                    },
                )),
            }),
            Err(
                CredentialStorePortValidationError::LoadedWrappingKeyFormMismatch {
                    expected_form: Some(WrappingKeyWidthClass::Bits512.secret_form_descriptor()),
                    received_form: Some(WrappingKeyWidthClass::Bits256.secret_form_descriptor()),
                },
            ),
        ),
        (
            "BRANCH-OUTPUT-VERIFY-FORMS-WIDTH-MISMATCH",
            store_output.clone(),
            build_verify_output_slot_forms_params(VerifyOutputSlotFormsParamsOverrides {
                expected_forms: Some(build_credential_store_output_slot_forms(
                    CredentialStoreOutputSlotFormsOverrides {
                        wrapping_key_width: Some(WrappingKeyWidthClass::Bits512),
                        ..Default::default()
                    },
                )),
            }),
            Err(
                CredentialStorePortValidationError::OutputWrappingKeyWidthMismatch {
                    expected_width: WrappingKeyWidthClass::Bits512,
                    actual_width: WrappingKeyWidthClass::Bits256,
                },
            ),
        ),
        (
            "BRANCH-OUTPUT-VERIFY-FORMS-STATE-MISMATCH",
            store_output.clone(),
            build_verify_output_slot_forms_params(VerifyOutputSlotFormsParamsOverrides {
                expected_forms: Some(build_credential_store_output_slot_forms(
                    CredentialStoreOutputSlotFormsOverrides {
                        resulting_slot_state: Some(WrappingKeySlotLifecycleState::Active),
                        ..Default::default()
                    },
                )),
            }),
            Err(
                CredentialStorePortValidationError::OutputResultingSlotStateMismatch {
                    expected_state: WrappingKeySlotLifecycleState::Active,
                    actual_state: WrappingKeySlotLifecycleState::Provisional,
                },
            ),
        ),
        (
            "BRANCH-OUTPUT-VERIFY-FORMS-VALID",
            store_output,
            build_verify_output_slot_forms_params(VerifyOutputSlotFormsParamsOverrides {
                expected_forms: Some(valid_store_forms),
            }),
            Ok(valid_store_forms),
        ),
    ];

    for (case_name, output, verify_params, expected) in cases {
        // Act
        let actual = output.verify_output_slot_forms(verify_params);

        // Assert
        assert_eq!(actual, expected, "case {case_name}");
    }
} // output_verify_output_slot_forms_covers_all_five_mismatches_and_valid_pass

/// Covers: CR-07, BRANCH-OUTPUT-DEBUG-DISPLAY-AND-DROP-SECRET-SAFE
/// Contract: Debug and Display on CredentialStoreOutput and CredentialStoreOutputParts delegate solely to SecretWrapper's form-descriptor-only formatting without emitting secret bytes, and drop delegates zeroizing cleanup.
/// Arrange: a LoadWrappingKey CredentialStoreOutput and CredentialStoreOutputParts carrying distinctive ASCII sentinel secret bytes, plus a key-less StoreWrappingKey output.
/// Act: format via Debug and Display, check Send + Sync + 'static and needs_drop, and drop both normally and across panic unwind.
/// Assert: formatted text contains receipt and descriptor summaries, never exposes sentinel bytes, needs_drop is true, and unwind completes cleanly.
#[test]
fn output_and_parts_debug_display_and_drop_are_secret_safe() {
    // Arrange
    assert_send_sync_static::<LoadedWrappingKeyOutputParams>();
    assert_send_sync_static::<CredentialStoreOutputConstructorParams>();
    assert_send_sync_static::<CredentialStoreOutputParts>();
    assert_send_sync_static::<CredentialStoreOutput>();

    let sentinel = b"PORT_OUT_SECRET_SENTINEL_BYTES02";
    let loaded_params =
        build_loaded_wrapping_key_output_params(LoadedWrappingKeyOutputParamsOverrides {
            loaded_wrapping_key: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(WrappingKeyWidthClass::Bits256.secret_form_descriptor()),
                    secret_bytes: Some(sentinel.to_vec()),
                },
            )),
            ..Default::default()
        });
    let loaded_output =
        CredentialStoreOutput::try_new_load(loaded_params.clone()).expect("valid loaded output");
    let loaded_parts = loaded_output.clone().into_parts();
    let store_output = build_credential_store_output(Default::default());
    let store_parts = build_credential_store_output_parts(Default::default());

    // Act
    let texts = [
        format!("{loaded_params:?}"),
        format!("{loaded_output:?}"),
        format!("{loaded_output}"),
        format!("{loaded_parts:?}"),
        format!("{loaded_parts}"),
        format!("{store_output:?}"),
        format!("{store_output}"),
        format!("{store_parts:?}"),
        format!("{store_parts}"),
    ];
    let drop_flags = [
        std::mem::needs_drop::<CredentialStoreOutput>(),
        std::mem::needs_drop::<CredentialStoreOutputParts>(),
    ];
    drop(loaded_parts);
    drop(store_output);
    drop(store_parts);
    let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _held = loaded_output;
        panic!("simulated unwind dropping output secret");
    }));

    // Assert
    assert!(texts[1].contains("CredentialStoreOutput"));
    assert!(texts[2].contains("wrapping_key:custody_protected:32B"));
    assert!(texts[3].contains("CredentialStoreOutputParts"));
    assert!(texts[4].contains("wrapping_key:custody_protected:32B"));
    assert!(texts[6].contains("none"));
    assert!(texts[8].contains("none"));
    for text in &texts {
        assert!(!text.contains("PORT_OUT_SECRET_SENTINEL_BYTES02"));
    }
    assert_eq!(drop_flags, [true, true]);
    assert!(unwind.is_err());
} // output_and_parts_debug_display_and_drop_are_secret_safe

/// Covers: IW-04, CR-07, BRANCH-OUTPUT-TEST-EQ-MATCH
/// Contract: under test-support, PartialEq and Eq match equal slot_receipt and constant-time-equal Option<SecretWrapper> across CredentialStoreOutput and CredentialStoreOutputParts.
/// Arrange: pairs of matching LoadWrappingKey and StoreWrappingKey outputs and parts.
/// Act: compare each matching pair using ==.
/// Assert: every pair compares equal.
#[test]
fn output_and_parts_test_equality_matches_identical_values() {
    // Arrange
    let store_a = build_credential_store_output(Default::default());
    let store_b = build_credential_store_output(Default::default());
    let load_a = CredentialStoreOutput::try_new_load(build_loaded_wrapping_key_output_params(
        Default::default(),
    ))
    .expect("valid load output a");
    let load_b = CredentialStoreOutput::try_new_load(build_loaded_wrapping_key_output_params(
        Default::default(),
    ))
    .expect("valid load output b");
    let parts_a = load_a.clone().into_parts();
    let parts_b = load_b.clone().into_parts();

    // Act
    let results = [store_a == store_b, load_a == load_b, parts_a == parts_b];

    // Assert
    assert_eq!(results, [true; 3]);
} // output_and_parts_test_equality_matches_identical_values

/// Covers: IW-04, CR-07, BRANCH-OUTPUT-TEST-EQ-MISMATCH
/// Contract: under test-support, PartialEq returns false whenever slot_receipt or Option<SecretWrapper> presence, form descriptor, or secret byte content differs.
/// Arrange: baseline LoadWrappingKey output and parts alongside variants differing in receipt, key presence, key width/descriptor, and secret byte content.
/// Act: compare baseline against each divergent variant using ==.
/// Assert: every comparison returns false.
#[test]
fn output_and_parts_test_equality_rejects_divergent_values() {
    // Arrange
    let load_base = CredentialStoreOutput::try_new_load(build_loaded_wrapping_key_output_params(
        Default::default(),
    ))
    .expect("valid load baseline");
    let load_diff_bytes = CredentialStoreOutput::try_new_load(
        build_loaded_wrapping_key_output_params(LoadedWrappingKeyOutputParamsOverrides {
            loaded_wrapping_key: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(WrappingKeyWidthClass::Bits256.secret_form_descriptor()),
                    secret_bytes: Some(vec![0xFE_u8; 32]),
                },
            )),
            ..Default::default()
        }),
    )
    .expect("valid load diff bytes");
    let load_diff_width = CredentialStoreOutput::try_new_load(
        build_loaded_wrapping_key_output_params(LoadedWrappingKeyOutputParamsOverrides {
            receipt_params: Some(build_load_wrapping_key_receipt_params(
                LoadWrappingKeyReceiptParamsOverrides {
                    wrapping_key_width: Some(WrappingKeyWidthClass::Bits512),
                    ..Default::default()
                },
            )),
            loaded_wrapping_key: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(WrappingKeyWidthClass::Bits512.secret_form_descriptor()),
                    secret_bytes: None,
                },
            )),
        }),
    )
    .expect("valid load diff width");
    let store_other = build_credential_store_output(Default::default());
    let parts_base = load_base.clone().into_parts();
    let parts_diff_presence =
        build_credential_store_output_parts(CredentialStoreOutputPartsOverrides {
            slot_receipt: Some(parts_base.slot_receipt.clone()),
            loaded_wrapping_key: Some(None),
        });
    let parts_diff_receipt =
        build_credential_store_output_parts(CredentialStoreOutputPartsOverrides {
            slot_receipt: Some(build_credential_store_slot_receipt(
                CredentialStoreSlotReceiptConstructorParamsOverrides {
                    wrapping_key_width: Some(WrappingKeyWidthClass::Bits512),
                    ..Default::default()
                },
            )),
            loaded_wrapping_key: Some(None),
        });
    let parts_store = build_credential_store_output_parts(Default::default());

    // Act
    let results = [
        load_base == load_diff_bytes,
        load_base == load_diff_width,
        load_base == store_other,
        parts_base == parts_diff_presence,
        parts_store == parts_diff_receipt,
    ];

    // Assert
    assert_eq!(results, [false; 5]);
} // output_and_parts_test_equality_rejects_divergent_values
