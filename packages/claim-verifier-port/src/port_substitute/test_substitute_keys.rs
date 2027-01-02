//! Unit tests covering stateful key-registry transitions (`register_verifier_key`, `rotate_verifier_key`, `revoke_verifier_key`) on [`super::ClaimVerifierPortSubstitute`].

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::{ED25519_PUBLIC_KEY_BYTES, SignatureSchemeId};

use crate::declaration::{
    CalldataVerifierPublicKeyConstructorParamsOverrides, VerifierKeyFormDescriptor,
    VerifierKeyRecordConstructorParamsOverrides, VerifierKeyStatus,
    build_calldata_verifier_public_key, build_verifier_key_record,
};

use super::interface::{ClaimVerifierSubstituteConfigError, ClaimVerifierSubstituteServiceMode};
use super::mock::{
    ClaimVerifierPortSubstituteOverrides, DEFAULT_ALT_KEY_ID, DEFAULT_CLASSICAL_KEY_ID,
    DEFAULT_PQ_KEY_ID, DEFAULT_REPLACEMENT_KEY_ID, SubstituteRegisterKeyParamsOverrides,
    SubstituteRegisteredKeyOverrides, SubstituteRevokeKeyParamsOverrides,
    SubstituteRotateKeyParamsOverrides, build_claim_verifier_port_substitute,
    build_substitute_register_key_params, build_substitute_registered_key,
    build_substitute_revoke_key_params, build_substitute_rotate_key_params,
};
use super::test_harness::{chain_pq_id, chain_pq_registered_key, chain_pq_registry};

/// Covers: PC-07@v2, BRANCH-SUBSTITUTE-REGISTER-KEY-REFUSED, BRANCH-SUBSTITUTE-REGISTER-KEY-ADMITTED
/// Contract: register_verifier_key refuses duplicate or invalid key registrations without mutating state and admits valid new keys including BoundSchemeAlternate and ChainPq registrations.
/// Arrange: a default Healthy substitute plus a duplicate key, an invalid-secret key, and valid replacement and ChainPq keys.
/// Act: attempt both refused registrations, then register both valid keys.
/// Assert: duplicate returns DuplicateRegisteredKey, bad secret returns InvalidSigningSecretForm, and valid registrations succeed with Ok(()).
#[test]
fn register_verifier_key_refuses_invalid_and_admits_valid_keys() -> Result<(), Box<dyn Error>> {
    // Arrange
    let sub = build_claim_verifier_port_substitute(ClaimVerifierPortSubstituteOverrides::default());
    let dup_params = build_substitute_register_key_params(SubstituteRegisterKeyParamsOverrides {
        key: Some(build_substitute_registered_key(
            SubstituteRegisteredKeyOverrides::default(),
        )),
    });
    let bad_secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: 16,
    };
    let bad_secret_params =
        build_substitute_register_key_params(SubstituteRegisterKeyParamsOverrides {
            key: Some(build_substitute_registered_key(
                SubstituteRegisteredKeyOverrides {
                    record: Some(build_verifier_key_record(
                        VerifierKeyRecordConstructorParamsOverrides {
                            verifier_key_id: Some(DEFAULT_REPLACEMENT_KEY_ID),
                            ..Default::default()
                        },
                    )),
                    calldata_public_key: Some(build_calldata_verifier_public_key(
                        CalldataVerifierPublicKeyConstructorParamsOverrides {
                            verifier_key_id: Some(DEFAULT_REPLACEMENT_KEY_ID),
                            ..Default::default()
                        },
                    )),
                    signing_secret: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(bad_secret_form),
                            secret_bytes: Some(vec![0x77_u8; 16]),
                        },
                    )),
                    ..Default::default()
                },
            )),
        });
    let valid_replacement =
        build_substitute_register_key_params(SubstituteRegisterKeyParamsOverrides::default());
    let valid_pq_chain =
        build_substitute_register_key_params(SubstituteRegisterKeyParamsOverrides {
            key: Some(chain_pq_registered_key()),
        });

    // Act
    let r_dup = sub.register_verifier_key(dup_params);
    let r_secret = sub.register_verifier_key(bad_secret_params);
    let r_valid = sub.register_verifier_key(valid_replacement);
    let r_pq = sub.register_verifier_key(valid_pq_chain);

    // Assert
    assert_eq!(
        r_dup.unwrap_err(),
        ClaimVerifierSubstituteConfigError::DuplicateRegisteredKey {
            verifier_key_id: DEFAULT_PQ_KEY_ID,
        }
    );
    assert_eq!(
        r_secret.unwrap_err(),
        ClaimVerifierSubstituteConfigError::InvalidSigningSecretForm {
            form_descriptor: bad_secret_form,
        }
    );
    r_valid?;
    r_pq?;
    assert_eq!(
        sub.service_mode(),
        ClaimVerifierSubstituteServiceMode::Healthy
    );
    Ok(())
} // register_verifier_key_refuses_invalid_and_admits_valid_keys

/// Covers: PC-07@v2, BRANCH-SUBSTITUTE-ROTATE-KEY-REFUSED, BRANCH-SUBSTITUTE-ROTATE-KEY-ADMITTED, BRANCH-SUBSTITUTE-REVOKE-KEY-REFUSED, BRANCH-SUBSTITUTE-REVOKE-KEY-ADMITTED
/// Contract: rotate_verifier_key refuses missing/non-active predecessors, scope/status/form/duplicate replacement violations atomically and transitions Active predecessor to Rotated while inserting Active replacement; revoke_verifier_key refuses unknown targets and transitions Active, Rotated, and Revoked keys to Revoked.
/// Arrange: a default Healthy substitute and rotation/revocation parameter variations covering every error arm and valid transitions.
/// Act: execute refused rotations/revocations, rotate the default PQ key, verify rotating it again is refused as Rotated, and revoke both the rotated predecessor and an active key.
/// Assert: every refused transition returns its exact ClaimVerifierSubstituteConfigError variant with zero partial mutation, and valid rotate/revoke transitions return Ok(()).
#[test]
fn rotate_and_revoke_verifier_key_enforce_lifecycle_invariants() -> Result<(), Box<dyn Error>> {
    // Arrange
    let sub = build_claim_verifier_port_substitute(ClaimVerifierPortSubstituteOverrides::default());
    let missing_id = [0xEE_u8; BYTES64_IDENTIFIER_BYTES];
    let scope_mismatch_replacement = chain_pq_registered_key();
    let rotated_replacement = build_substitute_registered_key(SubstituteRegisteredKeyOverrides {
        record: Some(build_verifier_key_record(
            VerifierKeyRecordConstructorParamsOverrides {
                verifier_key_id: Some(DEFAULT_REPLACEMENT_KEY_ID),
                status: Some(VerifierKeyStatus::Rotated),
                ..Default::default()
            },
        )),
        calldata_public_key: Some(build_calldata_verifier_public_key(
            CalldataVerifierPublicKeyConstructorParamsOverrides {
                verifier_key_id: Some(DEFAULT_REPLACEMENT_KEY_ID),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let wrong_form_replacement =
        build_substitute_registered_key(SubstituteRegisteredKeyOverrides {
            record: Some(build_verifier_key_record(
                VerifierKeyRecordConstructorParamsOverrides {
                    verifier_key_id: Some(DEFAULT_REPLACEMENT_KEY_ID),
                    key_form: Some(VerifierKeyFormDescriptor::BaseDualClassical),
                    scheme_id: Some(SignatureSchemeId::Ed25519),
                    ..Default::default()
                },
            )),
            calldata_public_key: Some(build_calldata_verifier_public_key(
                CalldataVerifierPublicKeyConstructorParamsOverrides {
                    verifier_key_id: Some(DEFAULT_REPLACEMENT_KEY_ID),
                    scheme_id: Some(SignatureSchemeId::Ed25519),
                    public_key_bytes: Some(vec![0x6D_u8; ED25519_PUBLIC_KEY_BYTES]),
                },
            )),
            ..Default::default()
        });
    let dup_replacement =
        build_substitute_registered_key(SubstituteRegisteredKeyOverrides::default());

    // Act
    let r_missing_rot = sub.rotate_verifier_key(build_substitute_rotate_key_params(
        SubstituteRotateKeyParamsOverrides {
            predecessor_verifier_key_id: Some(missing_id),
            ..Default::default()
        },
    ));
    let r_scope = sub.rotate_verifier_key(build_substitute_rotate_key_params(
        SubstituteRotateKeyParamsOverrides {
            replacement_key: Some(scope_mismatch_replacement),
            ..Default::default()
        },
    ));
    let r_rep_status = sub.rotate_verifier_key(build_substitute_rotate_key_params(
        SubstituteRotateKeyParamsOverrides {
            replacement_key: Some(rotated_replacement),
            ..Default::default()
        },
    ));
    let r_rep_form = sub.rotate_verifier_key(build_substitute_rotate_key_params(
        SubstituteRotateKeyParamsOverrides {
            replacement_key: Some(wrong_form_replacement),
            ..Default::default()
        },
    ));
    let r_rep_dup = sub.rotate_verifier_key(build_substitute_rotate_key_params(
        SubstituteRotateKeyParamsOverrides {
            replacement_key: Some(dup_replacement),
            ..Default::default()
        },
    ));
    let r_missing_rev = sub.revoke_verifier_key(build_substitute_revoke_key_params(
        SubstituteRevokeKeyParamsOverrides {
            verifier_key_id: Some(missing_id),
            ..Default::default()
        },
    ));

    let r_rot_ok = sub.rotate_verifier_key(build_substitute_rotate_key_params(Default::default()));
    let r_pred_not_active = sub.rotate_verifier_key(build_substitute_rotate_key_params(
        SubstituteRotateKeyParamsOverrides {
            predecessor_verifier_key_id: Some(DEFAULT_PQ_KEY_ID),
            replacement_key: Some(build_substitute_registered_key(
                SubstituteRegisteredKeyOverrides {
                    record: Some(build_verifier_key_record(
                        VerifierKeyRecordConstructorParamsOverrides {
                            verifier_key_id: Some([0x15_u8; BYTES64_IDENTIFIER_BYTES]),
                            ..Default::default()
                        },
                    )),
                    calldata_public_key: Some(build_calldata_verifier_public_key(
                        CalldataVerifierPublicKeyConstructorParamsOverrides {
                            verifier_key_id: Some([0x15_u8; BYTES64_IDENTIFIER_BYTES]),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    ));
    let r_rev_rotated = sub.revoke_verifier_key(build_substitute_revoke_key_params(
        SubstituteRevokeKeyParamsOverrides {
            verifier_key_id: Some(DEFAULT_PQ_KEY_ID),
            ..Default::default()
        },
    ));
    let r_rev_already = sub.revoke_verifier_key(build_substitute_revoke_key_params(
        SubstituteRevokeKeyParamsOverrides {
            verifier_key_id: Some(DEFAULT_PQ_KEY_ID),
            ..Default::default()
        },
    ));
    let r_rev_active = sub.revoke_verifier_key(build_substitute_revoke_key_params(
        SubstituteRevokeKeyParamsOverrides {
            verifier_key_id: Some(DEFAULT_CLASSICAL_KEY_ID),
            ..Default::default()
        },
    ));
    let r_rev_alt = sub.revoke_verifier_key(build_substitute_revoke_key_params(
        SubstituteRevokeKeyParamsOverrides {
            verifier_key_id: Some(DEFAULT_ALT_KEY_ID),
            ..Default::default()
        },
    ));
    let r_cross_scope = sub.rotate_verifier_key(build_substitute_rotate_key_params(
        SubstituteRotateKeyParamsOverrides {
            chain_id: Some(chain_pq_id()),
            registry_contract: Some(chain_pq_registry()),
            predecessor_verifier_key_id: Some(DEFAULT_PQ_KEY_ID),
            ..Default::default()
        },
    ));

    // Assert
    assert_eq!(
        r_missing_rot.unwrap_err(),
        ClaimVerifierSubstituteConfigError::UnregisteredKeyTarget {
            verifier_key_id: missing_id,
        }
    );
    assert_eq!(
        r_scope.unwrap_err(),
        ClaimVerifierSubstituteConfigError::ReplacementKeyScopeMismatch
    );
    assert_eq!(
        r_rep_status.unwrap_err(),
        ClaimVerifierSubstituteConfigError::ReplacementKeyNotActive {
            status: VerifierKeyStatus::Rotated,
        }
    );
    assert_eq!(
        r_rep_form.unwrap_err(),
        ClaimVerifierSubstituteConfigError::ReplacementKeyFormMismatch {
            expected_form: VerifierKeyFormDescriptor::MlDsa87Primary,
            actual_form: VerifierKeyFormDescriptor::BaseDualClassical,
        }
    );
    assert_eq!(
        r_rep_dup.unwrap_err(),
        ClaimVerifierSubstituteConfigError::DuplicateRegisteredKey {
            verifier_key_id: DEFAULT_PQ_KEY_ID,
        }
    );
    assert_eq!(
        r_missing_rev.unwrap_err(),
        ClaimVerifierSubstituteConfigError::UnregisteredKeyTarget {
            verifier_key_id: missing_id,
        }
    );
    r_rot_ok?;
    assert_eq!(
        r_pred_not_active.unwrap_err(),
        ClaimVerifierSubstituteConfigError::PredecessorKeyNotActive {
            status: VerifierKeyStatus::Rotated,
        }
    );
    r_rev_rotated?;
    r_rev_already?;
    r_rev_active?;
    r_rev_alt?;
    assert_eq!(
        r_cross_scope,
        Err(ClaimVerifierSubstituteConfigError::ReplacementKeyScopeMismatch)
    );
    Ok(())
} // rotate_and_revoke_verifier_key_enforce_lifecycle_invariants
