//! Unit tests for `SingleUseLifecycleAuthorizationProduct` and `LifecycleOutcomeProduct`.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, OutputSlotCustodyMode,
    SettledOutputSlotConstructorParamsOverrides, build_fencing_token, build_settled_output_slot,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParamsOverrides, SingleUseScope, SingleUseWrapperError,
    build_single_use_commit_params,
};
use protocol_products::merkle_commitment::{
    MerkleRootProductConstructorParamsOverrides, build_merkle_root_product,
};
use subtle::ConstantTimeEq;

use super::interface::{
    LIFECYCLE_CONFIRMATION_NONCE_BYTES, LifecycleAuthorizationKind,
    LifecycleServiceRegistrationState, MAX_LIFECYCLE_OUTCOME_ENCODED_BYTES,
};
use super::interface_error::LifecycleDeclarationError;
use super::interface_products::{
    LifecycleOutcomeProduct, LifecycleOutcomeView, SingleUseLifecycleAuthorizationProduct,
};
use super::mock::{
    LifecycleAuthorizationFormDescriptorOverrides, LifecycleUnitNameConstructorParamsOverrides,
    build_lifecycle_authorization_form_descriptor, build_lifecycle_unit_name,
};
use super::mock_outcomes::{
    LifecycleLockOutcomeViewOverrides, LifecycleOutcomeDecodeFromSlotParamsOverrides,
    LifecycleOutcomeProductConstructorParamsOverrides,
    LifecycleOutcomeProductReceiptParamsOverrides, LifecycleOutcomeToSettledSlotParamsOverrides,
    LifecycleServiceOutcomeViewOverrides, build_lifecycle_lock_outcome_view,
    build_lifecycle_outcome_decode_from_slot_params,
    build_lifecycle_outcome_product_constructor_params,
    build_lifecycle_outcome_product_receipt_params, build_lifecycle_outcome_to_settled_slot_params,
    build_lifecycle_service_outcome_view,
};
use super::mock_products::{
    LifecycleAuthorizationReceiptParamsOverrides, LifecycleAuthorizationViewOverrides,
    LifecycleCommandProductConstructorParamsOverrides, LifecycleExpectedCommandRelationOverrides,
    LifecycleServiceCommandViewOverrides, SingleUseLifecycleAuthorizationCommitErrorOverrides,
    SingleUseLifecycleAuthorizationConstructorParamsOverrides,
    build_lifecycle_authorization_receipt_params, build_lifecycle_authorization_view,
    build_lifecycle_command_product, build_lifecycle_expected_command_relation,
    build_lifecycle_service_command_view, build_single_use_lifecycle_authorization_commit_error,
    build_single_use_lifecycle_authorization_constructor_params,
    build_single_use_lifecycle_authorization_product, wrap_untrusted_lifecycle_outcome_bytes,
    wrap_untrusted_single_use_lifecycle_authorization_bytes,
};

/// Covers: SI-06@v2, IC-03@v2, BRANCH-AUTHORIZATION-ENCODE-REFUSAL, BRANCH-AUTHORIZATION-ENCODE-VALID
/// Contract: SingleUseLifecycleAuthorizationProduct::try_new rejects descriptor mismatch, zero nonce, and zero timestamp, and encodes valid views into PublicUnscoped SingleUseWrapper custody.
/// Arrange: mismatched descriptor, zero confirmation_nonce, zero issued_at_unix_millis, and valid authorization view.
/// Act: call SingleUseLifecycleAuthorizationProduct::try_new across all cases.
/// Assert: invalid cases return AuthorizationFormMismatch, ZeroConfirmationNonce, and ZeroTimestamp; valid case exposes matching descriptors.
#[test]
fn authorization_try_new_validates_descriptor_nonce_and_timestamp() {
    // Arrange
    let view = build_lifecycle_authorization_view(LifecycleAuthorizationViewOverrides::default());
    let wrong_form = build_lifecycle_authorization_form_descriptor(
        LifecycleAuthorizationFormDescriptorOverrides {
            authorization_kind: Some(LifecycleAuthorizationKind::LockLeaseRelease),
            ..Default::default()
        },
    );
    let zero_nonce_view = build_lifecycle_authorization_view(LifecycleAuthorizationViewOverrides {
        confirmation_nonce: Some([0_u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES]),
        ..Default::default()
    });
    let zero_ts_view = build_lifecycle_authorization_view(LifecycleAuthorizationViewOverrides {
        issued_at_unix_millis: Some(0),
        ..Default::default()
    });

    // Act
    let mismatch = SingleUseLifecycleAuthorizationProduct::try_new(
        build_single_use_lifecycle_authorization_constructor_params(
            SingleUseLifecycleAuthorizationConstructorParamsOverrides {
                form_descriptor: Some(wrong_form),
                view: Some(view.clone()),
            },
        ),
    );
    let zero_nonce = SingleUseLifecycleAuthorizationProduct::try_new(
        build_single_use_lifecycle_authorization_constructor_params(
            SingleUseLifecycleAuthorizationConstructorParamsOverrides {
                view: Some(zero_nonce_view),
                ..Default::default()
            },
        ),
    );
    let zero_ts = SingleUseLifecycleAuthorizationProduct::try_new(
        build_single_use_lifecycle_authorization_constructor_params(
            SingleUseLifecycleAuthorizationConstructorParamsOverrides {
                view: Some(zero_ts_view),
                ..Default::default()
            },
        ),
    );
    let valid = SingleUseLifecycleAuthorizationProduct::try_new(
        build_single_use_lifecycle_authorization_constructor_params(
            SingleUseLifecycleAuthorizationConstructorParamsOverrides {
                view: Some(view.clone()),
                ..Default::default()
            },
        ),
    )
    .expect("valid authorization must encode");

    // Assert
    assert_eq!(
        mismatch,
        Err(LifecycleDeclarationError::AuthorizationFormMismatch {
            expected_form: wrong_form,
            actual_form: view.form_descriptor(),
        })
    );
    assert_eq!(
        zero_nonce,
        Err(LifecycleDeclarationError::ZeroConfirmationNonce)
    );
    assert_eq!(zero_ts, Err(LifecycleDeclarationError::ZeroTimestamp));
    assert_eq!(valid.form_descriptor(), view.form_descriptor());
    assert_eq!(
        valid.single_use_form_descriptor(),
        view.form_descriptor().single_use_form_descriptor()
    );
} // authorization_try_new_validates_descriptor_nonce_and_timestamp

/// Covers: SI-06@v2, IC-03@v2, BRANCH-AUTHORIZATION-DECODE-WRAPPER-OR-VERSION-REFUSAL, BRANCH-AUTHORIZATION-DECODE-DOMAIN-OR-RELATION-REFUSAL, BRANCH-AUTHORIZATION-DECODE-VALID
/// Contract: SingleUseLifecycleAuthorizationProduct::decode_receipt validates standalone and relational rules without consuming self, rejecting mismatched descriptors, wrapper/version/domain corruptions, and cross-slot disagreements.
/// Arrange: valid authorization + matching command, mismatched authorization descriptor, superseded-token and mismatched-unit authorizations, and malformed wrapper/version/zero-nonce authorization wrappers.
/// Act: invoke decode_receipt with standalone and relational parameters.
/// Assert: matching standalone and relational calls return Ok(view); descriptor, wrapper, version, domain, and relation violations return exact typed errors.
#[test]
fn authorization_decode_receipt_validates_standalone_and_relational_rules() {
    // Arrange
    let cmd = build_lifecycle_command_product(LifecycleCommandProductConstructorParamsOverrides {
        view: Some(
            super::interface_products::LifecycleCommandView::DaemonService(
                build_lifecycle_service_command_view(LifecycleServiceCommandViewOverrides {
                    fencing_token: Some(build_fencing_token(
                        FencingTokenConstructorParamsOverrides { sequence: Some(5) },
                    )),
                    ..Default::default()
                }),
            ),
        ),
        ..Default::default()
    });
    let auth_view = build_lifecycle_authorization_view(LifecycleAuthorizationViewOverrides {
        minimum_fencing_token: Some(build_fencing_token(
            FencingTokenConstructorParamsOverrides { sequence: Some(5) },
        )),
        ..Default::default()
    });
    let auth = build_single_use_lifecycle_authorization_product(
        SingleUseLifecycleAuthorizationConstructorParamsOverrides {
            view: Some(auth_view.clone()),
            ..Default::default()
        },
    );
    let auth_form = auth.form_descriptor();
    let higher_floor_auth = build_single_use_lifecycle_authorization_product(
        SingleUseLifecycleAuthorizationConstructorParamsOverrides {
            view: Some(build_lifecycle_authorization_view(
                LifecycleAuthorizationViewOverrides {
                    minimum_fencing_token: Some(build_fencing_token(
                        FencingTokenConstructorParamsOverrides { sequence: Some(6) },
                    )),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let other_unit_auth = build_single_use_lifecycle_authorization_product(
        SingleUseLifecycleAuthorizationConstructorParamsOverrides {
            view: Some(build_lifecycle_authorization_view(
                LifecycleAuthorizationViewOverrides {
                    service_unit_id: Some(build_lifecycle_unit_name(
                        LifecycleUnitNameConstructorParamsOverrides {
                            name: Some("other.daemon-v1".to_owned()),
                        },
                    )),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let mut bad_ver_bytes = auth.wrapper.expose_secret_bytes().to_vec();
    bad_ver_bytes[0] = 7_u8;
    let bad_ver = wrap_untrusted_single_use_lifecycle_authorization_bytes(auth_form, bad_ver_bytes);
    let mut zero_nonce_bytes = auth.wrapper.expose_secret_bytes().to_vec();
    zero_nonce_bytes[90..90 + LIFECYCLE_CONFIRMATION_NONCE_BYTES].fill(0_u8);
    let zero_nonce_auth =
        wrap_untrusted_single_use_lifecycle_authorization_bytes(auth_form, zero_nonce_bytes);
    let bad_wrapper =
        wrap_untrusted_single_use_lifecycle_authorization_bytes(auth_form, Vec::new());
    let wrong_form = build_lifecycle_authorization_form_descriptor(
        LifecycleAuthorizationFormDescriptorOverrides {
            authorization_kind: Some(LifecycleAuthorizationKind::LockLeaseRelease),
            ..Default::default()
        },
    );
    let standalone_params = build_lifecycle_authorization_receipt_params(
        LifecycleAuthorizationReceiptParamsOverrides {
            accepted_form: Some(auth_form),
            expected_command: Some(None),
        },
    );
    let relational_params = build_lifecycle_authorization_receipt_params(
        LifecycleAuthorizationReceiptParamsOverrides {
            accepted_form: Some(auth_form),
            expected_command: Some(Some(build_lifecycle_expected_command_relation(
                &cmd,
                LifecycleExpectedCommandRelationOverrides::default(),
            ))),
        },
    );

    // Act
    let standalone = auth.decode_receipt(standalone_params);
    let relational = auth.decode_receipt(relational_params);
    let form_mismatch_err = auth.decode_receipt(build_lifecycle_authorization_receipt_params(
        LifecycleAuthorizationReceiptParamsOverrides {
            accepted_form: Some(wrong_form),
            expected_command: Some(None),
        },
    ));
    let superseded_err = higher_floor_auth.decode_receipt(relational_params);
    let unit_mismatch_err = other_unit_auth.decode_receipt(relational_params);
    let version_err = bad_ver.decode_receipt(standalone_params);
    let zero_nonce_err = zero_nonce_auth.decode_receipt(standalone_params);
    let wrapper_err = bad_wrapper.decode_receipt(standalone_params);

    // Assert
    assert_eq!(standalone, Ok(auth_view.clone()));
    assert_eq!(relational, Ok(auth_view));
    assert_eq!(
        form_mismatch_err,
        Err(LifecycleDeclarationError::AuthorizationFormMismatch {
            expected_form: wrong_form,
            actual_form: auth_form,
        })
    );
    assert_eq!(
        superseded_err,
        Err(LifecycleDeclarationError::AuthorizationCommandRelationMismatch)
    );
    assert_eq!(
        unit_mismatch_err,
        Err(LifecycleDeclarationError::AuthorizationCommandRelationMismatch)
    );
    assert_eq!(
        version_err,
        Err(LifecycleDeclarationError::UnsupportedEncodingVersion { wire_code: 7_u8 })
    );
    assert_eq!(
        zero_nonce_err,
        Err(LifecycleDeclarationError::ZeroConfirmationNonce)
    );
    assert_eq!(
        wrapper_err,
        Err(LifecycleDeclarationError::SingleUseWrapper(
            SingleUseWrapperError::ReceiptFormMismatch {
                expected_form: auth_form.single_use_form_descriptor(),
                actual_form: bad_wrapper.single_use_form_descriptor(),
            }
        ))
    );
} // authorization_decode_receipt_validates_standalone_and_relational_rules

/// Covers: SI-06@v2, IC-03@v2, BRANCH-AUTHORIZATION-COMMIT-RECEIPT-OR-MODE-REFUSAL, BRANCH-AUTHORIZATION-COMMIT-SUCCESS, BRANCH-AUTHORIZATION-DIAGNOSTIC-CT-EQ-AND-COMMIT-ERROR
/// Contract: commit refuses malformed receipt bytes ahead of consumption and HolderAssistedGrantEmission while returning whole SingleUseLifecycleAuthorizationCommitError with intact unconsumed authorization via into_unconsumed, succeeds on DurableStoreCustody, renders descriptor-only Debug/Display, and supports test constant-time equality and inequality.
/// Arrange: equal and distinct single-use authorizations carrying ASCII marker bytes in confirmation_nonce plus a bad-version untrusted authorization wrapper.
/// Act: inspect Debug/Display/ct_eq/PartialEq across equal and distinct values, attempt pre-consumption receipt-refused and mode-refused commits, assert whole commit errors and Error::source, recover via into_unconsumed, and commit under DurableStoreCustody.
/// Assert: diagnostics omit raw nonce ASCII, ct_eq and PartialEq distinguish equal from distinct products and commit errors, refused commits return exact expected SingleUseLifecycleAuthorizationCommitError values preserving Error::source and intact authorizations, and recovered valid commit succeeds.
#[test]
fn authorization_commit_recovers_on_refusal_succeeds_on_custody_and_renders_descriptor_only() {
    // Arrange
    let marker = *b"SECRET_NONCE_MARKER_32_BYTES_XYZ";
    let view = build_lifecycle_authorization_view(LifecycleAuthorizationViewOverrides {
        confirmation_nonce: Some(marker),
        ..Default::default()
    });
    let auth_a = build_single_use_lifecycle_authorization_product(
        SingleUseLifecycleAuthorizationConstructorParamsOverrides {
            view: Some(view.clone()),
            ..Default::default()
        },
    );
    let auth_b = build_single_use_lifecycle_authorization_product(
        SingleUseLifecycleAuthorizationConstructorParamsOverrides {
            view: Some(view.clone()),
            ..Default::default()
        },
    );
    let distinct_auth = build_single_use_lifecycle_authorization_product(
        SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
    );
    let auth_expected_unconsumed = build_single_use_lifecycle_authorization_product(
        SingleUseLifecycleAuthorizationConstructorParamsOverrides {
            view: Some(view.clone()),
            ..Default::default()
        },
    );
    let mut bad_ver_bytes = auth_a.encoded_bytes().to_vec();
    bad_ver_bytes[0] = 9_u8;
    let bad_ver_auth = wrap_untrusted_single_use_lifecycle_authorization_bytes(
        view.form_descriptor(),
        bad_ver_bytes.clone(),
    );
    let bad_ver_expected = wrap_untrusted_single_use_lifecycle_authorization_bytes(
        view.form_descriptor(),
        bad_ver_bytes.clone(),
    );
    let bad_ver_recovered_expected = wrap_untrusted_single_use_lifecycle_authorization_bytes(
        view.form_descriptor(),
        bad_ver_bytes,
    );
    let custody_commit_params = build_single_use_commit_params(SingleUseCommitParamsOverrides {
        mode: Some(SingleUseCommitMode::DurableStoreCustody),
    });

    // Act
    let debug_text = format!("{auth_a:?}");
    let display_text = format!("{auth_a}");
    let ct_equal = bool::from(auth_a.ct_eq(&auth_b));
    let ct_distinct = bool::from(auth_a.ct_eq(&distinct_auth));
    let eq_equal = auth_a == auth_b;
    let eq_distinct = auth_a != distinct_auth;
    let receipt_commit_err = bad_ver_auth
        .commit(custody_commit_params)
        .expect_err("malformed authorization must fail decode_receipt before consumption");
    let commit_err = auth_a
        .commit(build_single_use_commit_params(
            SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::HolderAssistedGrantEmission),
            },
        ))
        .expect_err("Unscoped authorization must refuse HolderAssistedGrantEmission");
    let expected_reason = LifecycleDeclarationError::SingleUseWrapper(
        SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
            scope: SingleUseScope::Unscoped,
        },
    );
    let expected_commit_err = build_single_use_lifecycle_authorization_commit_error(
        SingleUseLifecycleAuthorizationCommitErrorOverrides {
            reason: Some(expected_reason.clone()),
            unconsumed: Some(auth_expected_unconsumed),
        },
    );
    let expected_receipt_commit_err = build_single_use_lifecycle_authorization_commit_error(
        SingleUseLifecycleAuthorizationCommitErrorOverrides {
            reason: Some(LifecycleDeclarationError::UnsupportedEncodingVersion { wire_code: 9_u8 }),
            unconsumed: Some(bad_ver_expected),
        },
    );
    let commit_err_matches_whole = commit_err == expected_commit_err;
    let commit_err_distinguishes_other = commit_err != expected_receipt_commit_err;
    let receipt_err_matches_whole = receipt_commit_err == expected_receipt_commit_err;
    let receipt_recovered = receipt_commit_err.into_unconsumed();
    let downcast_source = commit_err
        .source()
        .and_then(|source| source.downcast_ref::<LifecycleDeclarationError>())
        .cloned();
    let err_debug = format!("{commit_err:?}");
    let err_display = format!("{commit_err}");
    let err_reason = commit_err.reason().clone();
    let recovered = commit_err.into_unconsumed();
    let recovered_matches_original = recovered == auth_b;
    let committed = recovered
        .commit(custody_commit_params)
        .expect("recovered authorization must commit under DurableStoreCustody");

    // Assert
    assert!(!debug_text.contains("SECRET_NONCE_MARKER"));
    assert!(!display_text.contains("SECRET_NONCE_MARKER"));
    assert!(!err_debug.contains("SECRET_NONCE_MARKER"));
    assert!(!err_display.contains("SECRET_NONCE_MARKER"));
    assert!(ct_equal);
    assert!(!ct_distinct);
    assert!(eq_equal);
    assert!(eq_distinct);
    assert!(receipt_err_matches_whole);
    assert_eq!(receipt_recovered, bad_ver_recovered_expected);
    assert!(commit_err_matches_whole);
    assert!(commit_err_distinguishes_other);
    assert_eq!(downcast_source, Some(expected_reason.clone()));
    assert_eq!(err_reason, expected_reason);
    assert!(recovered_matches_original);
    assert_eq!(
        committed.commit_receipt.commit_mode,
        SingleUseCommitMode::DurableStoreCustody
    );
    assert_eq!(committed.authorization_view, view);
} // authorization_commit_recovers_on_refusal_succeeds_on_custody_and_renders_descriptor_only

/// Covers: SI-06@v2, IC-03@v2, BRANCH-OUTCOME-PRODUCT-ENCODE-REFUSAL, BRANCH-OUTCOME-PRODUCT-ENCODE-VALID, BRANCH-OUTCOME-PRODUCT-DECODE-FRAMING-OR-DOMAIN-REFUSAL, BRANCH-OUTCOME-PRODUCT-DECODE-VALID, BRANCH-OUTCOME-SETTLED-SLOT-ROUND-TRIP-AND-REFUSAL
/// Contract: LifecycleOutcomeProduct enforces timestamp and installed/uninstalled binary-commitment rules on encode/decode and round-trips PublicMultiUse SettledOutputSlot while refusing other custody modes.
/// Arrange: valid lock/service outcomes (both installed and NotInstalled), invalid encode views, malformed frames, and an EncryptedMultiUse SettledOutputSlot.
/// Act: exercise try_new, decode_receipt, to_settled_output_slot, and decode_from_outcome_slot.
/// Assert: valid outcomes round-trip both decode_receipt and SettledOutputSlot identically; every invalid encode, decode, or slot custody mode returns its exact typed error.
#[test]
fn outcome_product_enforces_binary_commitment_rules_and_settled_slot_round_trip() {
    // Arrange
    let lock_view = LifecycleOutcomeView::LockOutcome(build_lifecycle_lock_outcome_view(
        LifecycleLockOutcomeViewOverrides::default(),
    ));
    let installed_view = LifecycleOutcomeView::ServiceOutcome(
        build_lifecycle_service_outcome_view(LifecycleServiceOutcomeViewOverrides::default()),
    );
    let uninstalled_view = LifecycleOutcomeView::ServiceOutcome(
        build_lifecycle_service_outcome_view(LifecycleServiceOutcomeViewOverrides {
            registration_state: Some(LifecycleServiceRegistrationState::NotInstalled),
            active_binary_commitment: Some(None),
            ..Default::default()
        }),
    );
    let missing_binary_view = LifecycleOutcomeView::ServiceOutcome(
        build_lifecycle_service_outcome_view(LifecycleServiceOutcomeViewOverrides {
            registration_state: Some(LifecycleServiceRegistrationState::InstalledEnabled),
            active_binary_commitment: Some(None),
            ..Default::default()
        }),
    );
    let unexpected_binary_view = LifecycleOutcomeView::ServiceOutcome(
        build_lifecycle_service_outcome_view(LifecycleServiceOutcomeViewOverrides {
            registration_state: Some(LifecycleServiceRegistrationState::NotInstalled),
            active_binary_commitment: Some(Some(build_merkle_root_product(
                MerkleRootProductConstructorParamsOverrides::default(),
            ))),
            ..Default::default()
        }),
    );
    let zero_ts_view = LifecycleOutcomeView::LockOutcome(build_lifecycle_lock_outcome_view(
        LifecycleLockOutcomeViewOverrides {
            observed_at_unix_millis: Some(0),
            ..Default::default()
        },
    ));

    // Act
    let lock_prod =
        LifecycleOutcomeProduct::try_new(build_lifecycle_outcome_product_constructor_params(
            LifecycleOutcomeProductConstructorParamsOverrides {
                view: Some(lock_view.clone()),
                ..Default::default()
            },
        ))
        .expect("lock outcome must encode");
    let installed_prod =
        LifecycleOutcomeProduct::try_new(build_lifecycle_outcome_product_constructor_params(
            LifecycleOutcomeProductConstructorParamsOverrides {
                view: Some(installed_view.clone()),
                ..Default::default()
            },
        ))
        .expect("installed outcome must encode");
    let uninstalled_prod =
        LifecycleOutcomeProduct::try_new(build_lifecycle_outcome_product_constructor_params(
            LifecycleOutcomeProductConstructorParamsOverrides {
                view: Some(uninstalled_view.clone()),
                ..Default::default()
            },
        ))
        .expect("uninstalled outcome must encode");
    let slot = installed_prod
        .to_settled_output_slot(build_lifecycle_outcome_to_settled_slot_params(
            LifecycleOutcomeToSettledSlotParamsOverrides {
                slot_index: Some(2),
            },
        ))
        .expect("PublicMultiUse slot must package");
    let restored = LifecycleOutcomeProduct::decode_from_outcome_slot(
        build_lifecycle_outcome_decode_from_slot_params(
            &slot,
            LifecycleOutcomeDecodeFromSlotParamsOverrides {
                accepted_form: Some(installed_prod.form_descriptor()),
            },
        ),
    );
    let encrypted_slot = build_settled_output_slot(SettledOutputSlotConstructorParamsOverrides {
        slot_index: Some(0),
        custody_mode: Some(OutputSlotCustodyMode::EncryptedMultiUse),
        encoded_bytes: Some(installed_prod.encoding.clone()),
    });
    let bad_custody = LifecycleOutcomeProduct::decode_from_outcome_slot(
        build_lifecycle_outcome_decode_from_slot_params(
            &encrypted_slot,
            LifecycleOutcomeDecodeFromSlotParamsOverrides {
                accepted_form: Some(installed_prod.form_descriptor()),
            },
        ),
    );
    let lock_receipt = build_lifecycle_outcome_product_receipt_params(
        LifecycleOutcomeProductReceiptParamsOverrides {
            accepted_form: Some(lock_prod.form_descriptor()),
        },
    );
    let over_max = wrap_untrusted_lifecycle_outcome_bytes(
        lock_prod.form_descriptor(),
        vec![1_u8; MAX_LIFECYCLE_OUTCOME_ENCODED_BYTES + 1],
    )
    .decode_receipt(lock_receipt);

    // Assert
    assert_eq!(lock_prod.decode_receipt(lock_receipt), Ok(lock_view));
    assert_eq!(
        installed_prod.decode_receipt(build_lifecycle_outcome_product_receipt_params(
            LifecycleOutcomeProductReceiptParamsOverrides {
                accepted_form: Some(installed_prod.form_descriptor()),
            },
        )),
        Ok(installed_view)
    );
    assert_eq!(
        uninstalled_prod.decode_receipt(build_lifecycle_outcome_product_receipt_params(
            LifecycleOutcomeProductReceiptParamsOverrides {
                accepted_form: Some(uninstalled_prod.form_descriptor()),
            },
        )),
        Ok(uninstalled_view)
    );
    assert_eq!(restored, Ok(installed_prod));
    assert_eq!(
        bad_custody,
        Err(
            LifecycleDeclarationError::UnexpectedOutcomeSlotCustodyMode {
                actual_mode: OutputSlotCustodyMode::EncryptedMultiUse,
            }
        )
    );
    assert_eq!(
        over_max,
        Err(LifecycleDeclarationError::EncodedFrameExceedsMaximum {
            actual_bytes: MAX_LIFECYCLE_OUTCOME_ENCODED_BYTES + 1,
            max_bytes: MAX_LIFECYCLE_OUTCOME_ENCODED_BYTES,
        })
    );
    assert_eq!(
        LifecycleOutcomeProduct::try_new(build_lifecycle_outcome_product_constructor_params(
            LifecycleOutcomeProductConstructorParamsOverrides {
                view: Some(missing_binary_view),
                ..Default::default()
            },
        )),
        Err(
            LifecycleDeclarationError::InstalledServiceMissingBinaryCommitment {
                registration_state: LifecycleServiceRegistrationState::InstalledEnabled,
            }
        )
    );
    assert_eq!(
        LifecycleOutcomeProduct::try_new(build_lifecycle_outcome_product_constructor_params(
            LifecycleOutcomeProductConstructorParamsOverrides {
                view: Some(unexpected_binary_view),
                ..Default::default()
            },
        )),
        Err(LifecycleDeclarationError::NotInstalledServiceCarriesBinaryCommitment)
    );
    assert_eq!(
        LifecycleOutcomeProduct::try_new(build_lifecycle_outcome_product_constructor_params(
            LifecycleOutcomeProductConstructorParamsOverrides {
                view: Some(zero_ts_view),
                ..Default::default()
            },
        )),
        Err(LifecycleDeclarationError::ZeroTimestamp)
    );
} // outcome_product_enforces_binary_commitment_rules_and_settled_slot_round_trip
