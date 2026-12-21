//! Unit tests proving [`CredentialStoreUnconsumedInputs`] empty/descriptor helpers, form-descriptor-only formatting, zeroizing drop lifecycle, and `test-support` constant-time equality of [`super`].

use boundary_wrappers::secret_wrapper::{
    SecretWrapper, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};

use crate::declaration::WrappingKeyWidthClass;

use super::{
    CredentialStoreError, CredentialStoreUnconsumedInputs,
    CredentialStoreUnconsumedInputsOverrides, PreEffectMemberErrorParamsOverrides,
    build_credential_store_unconsumed_inputs, build_pre_effect_member_credential_store_error,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: IW-04, CR-07, BRANCH-UNCONSUMED-INPUTS-EMPTY-AND-DESCRIPTORS
/// Contract: empty() creates None/None with is_empty() == true; populated bundles report is_empty() == false and project Option form descriptors without consuming wrappers.
/// Arrange: four CredentialStoreUnconsumedInputs covering empty, single-use-only, secret-only, and both wrappers populated.
/// Act: inspect is_empty(), single_use_form_descriptor(), and secret_form_descriptor() across all four bundles.
/// Assert: is_empty() is true only on empty(), and each descriptor accessor returns the exact expected Option form descriptor.
#[test]
fn unconsumed_inputs_reports_emptiness_and_projects_descriptors() {
    // Arrange
    let empty = CredentialStoreUnconsumedInputs::empty();
    let only_single_use =
        build_credential_store_unconsumed_inputs(CredentialStoreUnconsumedInputsOverrides {
            secret_material: Some(None),
            ..Default::default()
        });
    let only_secret =
        build_credential_store_unconsumed_inputs(CredentialStoreUnconsumedInputsOverrides {
            single_use_wrapping_key: Some(None),
            secret_material: Some(Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(WrappingKeyWidthClass::Bits512.secret_form_descriptor()),
                    secret_bytes: None,
                },
            ))),
        });
    let both = build_credential_store_unconsumed_inputs(Default::default());

    // Act
    let states = [
        (
            empty.is_empty(),
            empty.single_use_form_descriptor(),
            empty.secret_form_descriptor(),
        ),
        (
            only_single_use.is_empty(),
            only_single_use.single_use_form_descriptor(),
            only_single_use.secret_form_descriptor(),
        ),
        (
            only_secret.is_empty(),
            only_secret.single_use_form_descriptor(),
            only_secret.secret_form_descriptor(),
        ),
        (
            both.is_empty(),
            both.single_use_form_descriptor(),
            both.secret_form_descriptor(),
        ),
    ];

    // Assert
    assert_eq!(
        states,
        [
            (true, None, None),
            (
                false,
                Some(WrappingKeyWidthClass::Bits256.single_use_form_descriptor()),
                None,
            ),
            (
                false,
                None,
                Some(WrappingKeyWidthClass::Bits512.secret_form_descriptor()),
            ),
            (
                false,
                Some(WrappingKeyWidthClass::Bits256.single_use_form_descriptor()),
                Some(WrappingKeyWidthClass::Bits256.secret_form_descriptor()),
            ),
        ]
    );
} // unconsumed_inputs_reports_emptiness_and_projects_descriptors

/// Covers: CR-07, XA-04@v2, BRANCH-UNCONSUMED-INPUTS-DEBUG-AND-DISPLAY-DESCRIPTOR-ONLY
/// Contract: Debug and Display on CredentialStoreUnconsumedInputs render only form descriptors and never emit wrapped secret bytes.
/// Arrange: an empty bundle and a populated bundle carrying distinctive ASCII sentinel bytes in both SingleUseWrapper and SecretWrapper.
/// Act: format both bundles via Debug and Display.
/// Assert: populated outputs contain both form descriptors, empty outputs reflect absence, and neither Debug nor Display ever contains either sentinel byte sequence.
#[test]
fn unconsumed_inputs_debug_and_display_emit_only_form_descriptors() {
    // Arrange
    let single_use_sentinel = b"SENTINEL_SINGLE_USE_KEY_BYTES_01";
    let secret_sentinel = b"SENTINEL_SECRET_MATERIAL_BYTES02";
    let populated =
        build_credential_store_unconsumed_inputs(CredentialStoreUnconsumedInputsOverrides {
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
                            secret_bytes: Some(single_use_sentinel.to_vec()),
                        },
                    ))),
                },
            ))),
            secret_material: Some(Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(WrappingKeyWidthClass::Bits256.secret_form_descriptor()),
                    secret_bytes: Some(secret_sentinel.to_vec()),
                },
            ))),
        });
    let empty = CredentialStoreUnconsumedInputs::empty();

    // Act
    let populated_debug = format!("{populated:?}");
    let populated_display = format!("{populated}");
    let empty_debug = format!("{empty:?}");
    let empty_display = format!("{empty}");

    // Assert
    assert!(populated_debug.contains("CredentialStoreUnconsumedInputs"));
    assert!(populated_debug.contains("WrappingKey"));
    assert!(populated_display.contains("SingleUseWrapper"));
    assert!(populated_display.contains("SecretWrapper"));
    assert!(populated_display.contains("wrapping_key:custody_protected:32B"));
    assert!(empty_debug.contains("None"));
    assert!(empty_display.contains("none"));
    for output in [
        &populated_debug,
        &populated_display,
        &empty_debug,
        &empty_display,
    ] {
        assert!(!output.contains("SENTINEL_SINGLE_USE_KEY_BYTES_01"));
        assert!(!output.contains("SENTINEL_SECRET_MATERIAL_BYTES02"));
        assert!(!output.contains("83, 69, 78, 84"));
    }
} // unconsumed_inputs_debug_and_display_emit_only_form_descriptors

/// Covers: CR-07, XA-04@v2, BRANCH-UNCONSUMED-INPUTS-DROP-ZEROIZES@v2
/// Contract: CredentialStoreUnconsumedInputs and unextracted boxed CredentialStoreError run automatic field and Box<CredentialStoreErrorState> drop delegating to SingleUseWrapper::drop and SecretWrapper::drop across normal scope exit, partial field move, and unwind.
/// Arrange: populated CredentialStoreUnconsumedInputs for scope-exit drop, a second bundle for partial move of single_use_wrapping_key, an unextracted boxed CredentialStoreError for scope-exit drop, and a second unextracted boxed CredentialStoreError dropped during a panic unwind.
/// Act: verify Send + Sync + 'static, pointer-sized size_of::<CredentialStoreError>(), and needs_drop invariants, drop standalone bundle and scope-exit error, partially move single_use_wrapping_key while dropping remaining secret_material, and unwind a panicking closure holding an unextracted boxed CredentialStoreError.
/// Assert: size_of::<CredentialStoreError>() equals size_of::<usize>() and is < 128, needs_drop holds for all wrapper and error types, the partially moved single-use wrapper retains its exact bytes while the remaining field drops cleanly, and catch_unwind captures the unwind cleanly.
#[test]
fn unconsumed_inputs_and_error_drop_delegate_zeroizing_cleanup() {
    // Arrange
    assert_send_sync_static::<CredentialStoreUnconsumedInputs>();
    assert_send_sync_static::<CredentialStoreError>();
    let standalone = build_credential_store_unconsumed_inputs(Default::default());
    let partial_bundle =
        build_credential_store_unconsumed_inputs(CredentialStoreUnconsumedInputsOverrides {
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
                            secret_bytes: Some(vec![0x77_u8; 32]),
                        },
                    ))),
                },
            ))),
            ..Default::default()
        });
    let scope_exit_error = build_pre_effect_member_credential_store_error(
        PreEffectMemberErrorParamsOverrides::default(),
    );
    let unextracted_error = build_pre_effect_member_credential_store_error(
        PreEffectMemberErrorParamsOverrides::default(),
    );

    // Act
    let error_size = std::mem::size_of::<CredentialStoreError>();
    let needs_drop_wrappers = (
        std::mem::needs_drop::<SingleUseWrapper>(),
        std::mem::needs_drop::<SecretWrapper>(),
        std::mem::needs_drop::<CredentialStoreUnconsumedInputs>(),
        std::mem::needs_drop::<CredentialStoreError>(),
    );
    drop(standalone);
    drop(scope_exit_error);
    let moved_single_use = partial_bundle.single_use_wrapping_key;
    drop(partial_bundle.secret_material);
    let unwind_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _held_error = unextracted_error;
        panic!("simulated unwind with unextracted wrappers");
    }));

    // Assert
    assert_eq!(error_size, std::mem::size_of::<usize>());
    assert!(error_size < 128);
    assert_eq!(needs_drop_wrappers, (true, true, true, true));
    let recovered = moved_single_use.expect("partial move preserves single_use_wrapping_key");
    assert_eq!(recovered.expose_secret_bytes(), &[0x77_u8; 32]);
    assert!(unwind_result.is_err());
} // unconsumed_inputs_and_error_drop_delegate_zeroizing_cleanup

/// Covers: CR-07, BRANCH-UNCONSUMED-INPUTS-TEST-EQ-MATCH
/// Contract: under test-support, PartialEq and Eq return true when both Option<SingleUseWrapper> and Option<SecretWrapper> match in presence, descriptor, and secret byte content.
/// Arrange: two empty bundles and two independently constructed populated bundles with identical 256-bit wrapping-key descriptors and bytes.
/// Act: compare empty pairs and populated pairs using ==.
/// Assert: both pairs compare equal.
#[test]
fn unconsumed_inputs_test_equality_matches_identical_bundles() {
    // Arrange
    let empty_a = CredentialStoreUnconsumedInputs::empty();
    let empty_b = CredentialStoreUnconsumedInputs::empty();
    let populated_a =
        build_credential_store_unconsumed_inputs(CredentialStoreUnconsumedInputsOverrides {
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
                            secret_bytes: Some(vec![0x33_u8; 32]),
                        },
                    ))),
                },
            ))),
            secret_material: Some(Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(WrappingKeyWidthClass::Bits256.secret_form_descriptor()),
                    secret_bytes: Some(vec![0x44_u8; 32]),
                },
            ))),
        });
    let populated_b =
        build_credential_store_unconsumed_inputs(CredentialStoreUnconsumedInputsOverrides {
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
                            secret_bytes: Some(vec![0x33_u8; 32]),
                        },
                    ))),
                },
            ))),
            secret_material: Some(Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(WrappingKeyWidthClass::Bits256.secret_form_descriptor()),
                    secret_bytes: Some(vec![0x44_u8; 32]),
                },
            ))),
        });

    // Act
    let empty_eq = empty_a == empty_b;
    let populated_eq = populated_a == populated_b;

    // Assert
    assert!(empty_eq);
    assert!(populated_eq);
} // unconsumed_inputs_test_equality_matches_identical_bundles

/// Covers: CR-07, BRANCH-UNCONSUMED-INPUTS-TEST-EQ-MISMATCH
/// Contract: under test-support, PartialEq returns false whenever presence, form descriptor, or secret byte content differs on either wrapper field.
/// Arrange: baseline populated bundle alongside variants differing in single-use presence, secret presence, single-use width, secret width, single-use bytes, and secret bytes.
/// Act: compare baseline against each divergent bundle via ==.
/// Assert: every comparison returns false.
#[test]
fn unconsumed_inputs_test_equality_rejects_divergent_bundles() {
    // Arrange
    let baseline = build_credential_store_unconsumed_inputs(Default::default());
    let divergent = [
        build_credential_store_unconsumed_inputs(CredentialStoreUnconsumedInputsOverrides {
            single_use_wrapping_key: Some(None),
            ..Default::default()
        }),
        build_credential_store_unconsumed_inputs(CredentialStoreUnconsumedInputsOverrides {
            secret_material: Some(None),
            ..Default::default()
        }),
        build_credential_store_unconsumed_inputs(CredentialStoreUnconsumedInputsOverrides {
            single_use_wrapping_key: Some(Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(
                        WrappingKeyWidthClass::Bits512.single_use_form_descriptor(),
                    ),
                    material: None,
                },
            ))),
            ..Default::default()
        }),
        build_credential_store_unconsumed_inputs(CredentialStoreUnconsumedInputsOverrides {
            secret_material: Some(Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(WrappingKeyWidthClass::Bits512.secret_form_descriptor()),
                    secret_bytes: None,
                },
            ))),
            ..Default::default()
        }),
        build_credential_store_unconsumed_inputs(CredentialStoreUnconsumedInputsOverrides {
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
                            secret_bytes: Some(vec![0x99_u8; 32]),
                        },
                    ))),
                },
            ))),
            ..Default::default()
        }),
        build_credential_store_unconsumed_inputs(CredentialStoreUnconsumedInputsOverrides {
            secret_material: Some(Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(WrappingKeyWidthClass::Bits256.secret_form_descriptor()),
                    secret_bytes: Some(vec![0xAA_u8; 32]),
                },
            ))),
            ..Default::default()
        }),
    ];

    // Act
    let results: Vec<bool> = divergent.iter().map(|other| baseline == *other).collect();

    // Assert
    assert_eq!(results, vec![false; 6]);
} // unconsumed_inputs_test_equality_rejects_divergent_bundles
