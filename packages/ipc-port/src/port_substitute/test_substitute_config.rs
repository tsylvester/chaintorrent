//! Unit tests covering [`super::IpcPortSubstitute::try_new`], configuration validation, secret-free `Debug`, and [`super::IpcPortSubstitute::ledger_snapshot`].

use std::collections::{BTreeMap, BTreeSet};
use std::panic::{AssertUnwindSafe, catch_unwind};

use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestOverrides, SecretFormDescriptor, SecretMaterialKind,
    SecretWrapperConstructorParamsOverrides, build_keyed_digest, build_secret_wrapper,
};

use crate::declaration::{
    MAX_CONTROL_AUTH_TOKEN_BYTES, MAX_IPC_PAYLOAD_BODY_BYTES, MIN_CONTROL_AUTH_TOKEN_BYTES,
};

use super::{
    IpcPortSubstitute, IpcPortSubstituteConstructorParamsOverrides, IpcSubstituteConfigError,
    IpcSubstituteLedgerSnapshotOverrides, IpcSubstituteServiceState, build_ipc_port_substitute,
    build_ipc_port_substitute_constructor_params, build_ipc_substitute_ledger_snapshot,
};

/// Covers: XA-01@v2, BRANCH-SUBSTITUTE-TRY-NEW-INVALID-DIGEST-KEY
/// Contract: IpcPortSubstitute::try_new refuses non-VerificationSecret fingerprint_digest_key fail-closed.
/// Arrange: constructor params with a CipherState fingerprint_digest_key.
/// Act: invoke IpcPortSubstitute::try_new.
/// Assert: returns Err(InvalidFingerprintDigestKeyMaterial { actual_kind: CipherState }).
#[test]
fn try_new_refuses_non_verification_secret_digest_key() {
    // Arrange
    let bad_key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::CipherState {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(vec![0x42_u8; 32]),
    });
    let params =
        build_ipc_port_substitute_constructor_params(IpcPortSubstituteConstructorParamsOverrides {
            fingerprint_digest_key: Some(bad_key),
            ..IpcPortSubstituteConstructorParamsOverrides::default()
        });

    // Act
    let result = IpcPortSubstitute::try_new(params);

    // Assert
    assert_eq!(
        result.err(),
        Some(
            IpcSubstituteConfigError::InvalidFingerprintDigestKeyMaterial {
                actual_kind: SecretMaterialKind::CipherState,
            }
        )
    );
} // try_new_refuses_non_verification_secret_digest_key

/// Covers: XA-01@v2, XA-02@v2, BRANCH-SUBSTITUTE-TRY-NEW-INVALID-CONTROL-TOKEN
/// Contract: IpcPortSubstitute::try_new refuses malformed control_auth_tokens entries (wrong material kind, too short, too long, or wrapper form mismatch) in deterministic ascending BTreeMap order.
/// Arrange: five constructor params violating material kind, min token length, max token length, map-key vs wrapper form equality, and two invalid entries ordered by SecretFormDescriptor.
/// Act: call IpcPortSubstitute::try_new on each case.
/// Assert: each case returns the exact InvalidControlAuthTokenForm or ControlAuthTokenFormMismatch variant at the lowest-ordered offending BTreeMap key.
#[test]
fn try_new_refuses_invalid_or_mismatched_control_auth_tokens() {
    // Arrange
    let wrong_kind_form = SecretFormDescriptor::CipherState {
        declared_byte_length: MIN_CONTROL_AUTH_TOKEN_BYTES,
    };
    let too_short_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: MIN_CONTROL_AUTH_TOKEN_BYTES
            .checked_sub(1)
            .expect("min > 0"),
    };
    let too_long_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: MAX_CONTROL_AUTH_TOKEN_BYTES
            .checked_add(1)
            .expect("no overflow"),
    };
    let key_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: MIN_CONTROL_AUTH_TOKEN_BYTES,
    };
    let other_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 48,
    };
    assert!(too_short_form < too_long_form);
    let cases = [
        (
            BTreeMap::from([(
                wrong_kind_form,
                build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(wrong_kind_form),
                    secret_bytes: Some(vec![0x11_u8; MIN_CONTROL_AUTH_TOKEN_BYTES]),
                }),
            )]),
            IpcSubstituteConfigError::InvalidControlAuthTokenForm {
                form: wrong_kind_form,
            },
        ),
        (
            BTreeMap::from([(
                too_short_form,
                build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(too_short_form),
                    secret_bytes: Some(vec![0x12_u8; too_short_form.declared_byte_length()]),
                }),
            )]),
            IpcSubstituteConfigError::InvalidControlAuthTokenForm {
                form: too_short_form,
            },
        ),
        (
            BTreeMap::from([(
                too_long_form,
                build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(too_long_form),
                    secret_bytes: Some(vec![0x13_u8; too_long_form.declared_byte_length()]),
                }),
            )]),
            IpcSubstituteConfigError::InvalidControlAuthTokenForm {
                form: too_long_form,
            },
        ),
        (
            BTreeMap::from([(
                key_form,
                build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(other_form),
                    secret_bytes: Some(vec![0x14_u8; 48]),
                }),
            )]),
            IpcSubstituteConfigError::ControlAuthTokenFormMismatch {
                key_form,
                wrapper_form: other_form,
            },
        ),
        (
            BTreeMap::from([
                (
                    too_long_form,
                    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(too_long_form),
                        secret_bytes: Some(vec![0x13_u8; too_long_form.declared_byte_length()]),
                    }),
                ),
                (
                    too_short_form,
                    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(too_short_form),
                        secret_bytes: Some(vec![0x12_u8; too_short_form.declared_byte_length()]),
                    }),
                ),
            ]),
            IpcSubstituteConfigError::InvalidControlAuthTokenForm {
                form: too_short_form,
            },
        ),
    ];

    // Act
    let outcomes: Vec<(Option<IpcSubstituteConfigError>, IpcSubstituteConfigError)> = cases
        .into_iter()
        .map(|(tokens, expected_error)| {
            let params = build_ipc_port_substitute_constructor_params(
                IpcPortSubstituteConstructorParamsOverrides {
                    control_auth_tokens: Some(tokens),
                    ..IpcPortSubstituteConstructorParamsOverrides::default()
                },
            );
            (IpcPortSubstitute::try_new(params).err(), expected_error)
        })
        .collect();

    // Assert
    for (actual_err, expected_error) in outcomes {
        assert_eq!(actual_err, Some(expected_error));
    }
} // try_new_refuses_invalid_or_mismatched_control_auth_tokens

/// Covers: XA-02@v2, BRANCH-SUBSTITUTE-TRY-NEW-MISSING-DECLARED-TOKEN
/// Contract: IpcPortSubstitute::try_new refuses declarations declaring ControlPrincipalTokenFile forms absent from control_auth_tokens.
/// Arrange: default constructor params with control_auth_tokens cleared to empty BTreeMap.
/// Act: invoke IpcPortSubstitute::try_new.
/// Assert: returns Err(MissingDeclaredControlAuthToken { expected_form }) naming the declared 32-byte VerificationSecret form.
#[test]
fn try_new_refuses_missing_declared_control_auth_token() {
    // Arrange
    let params =
        build_ipc_port_substitute_constructor_params(IpcPortSubstituteConstructorParamsOverrides {
            control_auth_tokens: Some(BTreeMap::new()),
            ..IpcPortSubstituteConstructorParamsOverrides::default()
        });

    // Act
    let result = IpcPortSubstitute::try_new(params);

    // Assert
    assert_eq!(
        result.err(),
        Some(IpcSubstituteConfigError::MissingDeclaredControlAuthToken {
            expected_form: SecretFormDescriptor::VerificationSecret {
                declared_byte_length: MIN_CONTROL_AUTH_TOKEN_BYTES,
            },
        })
    );
} // try_new_refuses_missing_declared_control_auth_token

/// Covers: XA-01@v2, BRANCH-SUBSTITUTE-TRY-NEW-RESPONSE-BODY-TOO-LARGE
/// Contract: IpcPortSubstitute::try_new refuses response_payload_body exceeding MAX_IPC_PAYLOAD_BODY_BYTES.
/// Arrange: default constructor params with response_payload_body of MAX_IPC_PAYLOAD_BODY_BYTES + 1 bytes.
/// Act: invoke IpcPortSubstitute::try_new.
/// Assert: returns Err(ResponsePayloadExceedsCeiling { actual_bytes, max_bytes }).
#[test]
fn try_new_refuses_oversized_response_payload_body() {
    // Arrange
    let oversized_len = MAX_IPC_PAYLOAD_BODY_BYTES
        .checked_add(1)
        .expect("no overflow");
    let params =
        build_ipc_port_substitute_constructor_params(IpcPortSubstituteConstructorParamsOverrides {
            response_payload_body: Some(vec![0x55_u8; oversized_len]),
            ..IpcPortSubstituteConstructorParamsOverrides::default()
        });

    // Act
    let result = IpcPortSubstitute::try_new(params);

    // Assert
    assert_eq!(
        result.err(),
        Some(IpcSubstituteConfigError::ResponsePayloadExceedsCeiling {
            actual_bytes: oversized_len,
            max_bytes: MAX_IPC_PAYLOAD_BODY_BYTES,
        })
    );
} // try_new_refuses_oversized_response_payload_body

/// Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-SUBSTITUTE-TRY-NEW-VALID-AND-DEBUG, BRANCH-SUBSTITUTE-LEDGER-SNAPSHOT-VALID
/// Contract: valid constructor params build IpcPortSubstitute exposing declaration, service_state, seeded ledger_snapshot, and secret-free Debug metadata.
/// Arrange: constructor params with distinct ASCII token and digest key secrets and one pre-seeded consumed nonce digest.
/// Act: construct IpcPortSubstitute, read declaration(), service_state(), ledger_snapshot(), and Debug strings of both params and substitute.
/// Assert: state and initial ledger match inputs and Debug text on both structs omits raw secret bytes.
#[test]
fn try_new_valid_exposes_accessors_snapshot_and_secret_free_debug() {
    // Arrange
    let token_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: MIN_CONTROL_AUTH_TOKEN_BYTES,
    };
    let token_bytes = b"SUBSTITUTE_RAW_TOKEN_32_BYTES!!!".to_vec();
    let digest_key_bytes = b"SUBSTITUTE_RAW_DIGEST_KEY_32_B!!".to_vec();
    let seeded_digest = build_keyed_digest(KeyedDigestOverrides {
        bytes: Some([0x6D_u8; KEYED_DIGEST_BYTE_LENGTH]),
    });
    let expected_snapshot =
        build_ipc_substitute_ledger_snapshot(IpcSubstituteLedgerSnapshotOverrides {
            consumed_presence_nonce_digests: Some(BTreeSet::from([seeded_digest])),
            ..IpcSubstituteLedgerSnapshotOverrides::default()
        });
    let params =
        build_ipc_port_substitute_constructor_params(IpcPortSubstituteConstructorParamsOverrides {
            service_state: Some(IpcSubstituteServiceState::DeadlineExceeded),
            control_auth_tokens: Some(BTreeMap::from([(
                token_form,
                build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(token_form),
                    secret_bytes: Some(token_bytes),
                }),
            )])),
            fingerprint_digest_key: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
                        declared_byte_length: digest_key_bytes.len(),
                    }),
                    secret_bytes: Some(digest_key_bytes),
                },
            )),
            response_payload_body: Some(b"ok-body".to_vec()),
            initial_consumed_nonce_digests: Some(BTreeSet::from([seeded_digest])),
            ..IpcPortSubstituteConstructorParamsOverrides::default()
        });
    let expected_declaration = params.declaration.clone();

    // Act
    let params_debug = format!("{params:?}");
    let substitute = IpcPortSubstitute::try_new(params).expect("valid substitute");
    let sub_debug = format!("{substitute:?}");
    let snapshot = substitute.ledger_snapshot().expect("unpoisoned snapshot");

    // Assert
    assert_eq!(substitute.declaration(), &expected_declaration);
    assert_eq!(
        substitute.service_state(),
        IpcSubstituteServiceState::DeadlineExceeded
    );
    assert_eq!(snapshot, expected_snapshot);
    assert!(!params_debug.contains("SUBSTITUTE_RAW_TOKEN"));
    assert!(!params_debug.contains("SUBSTITUTE_RAW_DIGEST_KEY"));
    assert!(!sub_debug.contains("SUBSTITUTE_RAW_TOKEN"));
    assert!(!sub_debug.contains("SUBSTITUTE_RAW_DIGEST_KEY"));
    assert!(sub_debug.contains("response_payload_body_len: 7"));
} // try_new_valid_exposes_accessors_snapshot_and_secret_free_debug

/// Covers: XA-01@v2, BRANCH-SUBSTITUTE-LEDGER-SNAPSHOT-POISONED
/// Contract: ledger_snapshot refuses a poisoned internal Mutex fail-closed without panicking.
/// Arrange: a valid IpcPortSubstitute whose internal ledger Mutex is poisoned via catch_unwind.
/// Act: invoke substitute.ledger_snapshot().
/// Assert: returns Err(IpcSubstituteConfigError::LedgerLockPoisoned).
#[test]
fn ledger_snapshot_refuses_poisoned_mutex_fail_closed() {
    // Arrange
    let substitute =
        build_ipc_port_substitute(IpcPortSubstituteConstructorParamsOverrides::default());
    let poison_result = catch_unwind(AssertUnwindSafe(|| {
        let _guard = substitute.ledger.lock().expect("initial lock succeeds");
        panic!("intentional test poison");
    }));
    assert!(poison_result.is_err());

    // Act
    let snapshot_result = substitute.ledger_snapshot();

    // Assert
    assert_eq!(
        snapshot_result,
        Err(IpcSubstituteConfigError::LedgerLockPoisoned)
    );
} // ledger_snapshot_refuses_poisoned_mutex_fail_closed
