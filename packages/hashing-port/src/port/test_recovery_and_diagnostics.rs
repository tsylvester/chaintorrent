//! Unit tests proving consuming move-only `SingleUseWrapper` recovery, secret-free `Debug`/`Display` diagnostics, and
//! constant-time `PartialEq`/`Eq` across [`super::HashingInvocationEnvelope`] and [`super::HashingPortPayload`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitParams,
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_public_single_use_wrapper, build_single_use_wrapper,
};

use crate::declaration::{
    HashingDigestSourceInput, HashingInput, HashingSecretInputForm,
    HashingSecretInputProductConstructorParamsOverrides, HashingSecretInputView,
    HashingSingleUseInputForm, HashingSingleUseInputProductConstructorParamsOverrides,
    HashingSingleUseInputView, build_hashing_byte_input_product,
    build_hashing_secret_input_product, build_hashing_single_use_input_product,
};

use super::{HashingInvocationEnvelope, HashingPortPayloadOverrides, build_hashing_port_payload};

/// Covers: CR-02, BRANCH-RECOVER-SINGLE-USE-FRESH, BRANCH-RECOVER-SINGLE-USE-RESUME-EMPTY
/// Contract: into_unconsumed_single_use_wrappers on HashingInvocationEnvelope and HashingPortPayload extracts unconsumed SingleUseWrapper inputs by move on Fresh single-use DigestBytes64 and ExpandXof payloads without committing custody, and returns an empty vector on non-single-use Fresh and ResumeByKey payloads.
/// Arrange: Fresh DigestBytes64 single-use HashingInvocationEnvelope, Fresh ExpandXof public-single-use HashingPortPayload, Fresh CommitMerkle and SecretMaterial payloads, and ResumeByKey envelope and payload, plus independent expected SingleUseWrapper fixtures.
/// Act: consume every envelope and payload via into_unconsumed_single_use_wrappers.
/// Assert: single-use Fresh envelope and payload each yield a 1-element Vec equal to the independent expected wrapper and still committable via SingleUseWrapper::commit, while non-single-use Fresh and ResumeByKey yield empty vectors.
#[test]
fn into_unconsumed_single_use_wrappers_recovers_single_use_custody_by_move_on_fresh_and_returns_empty_on_non_single_use_or_resume()
 {
    // Arrange
    let secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: 12,
    };
    let secret_su_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let secret_su_bytes = b"RECOVER_SEC!".to_vec();
    let public_su_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 14,
    };
    let public_su_bytes = b"RECOVER_PUB_14".to_vec();

    let fresh_su_envelope = HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
        public_prefix: None,
        source: HashingDigestSourceInput::SingleUseMaterial(
            build_hashing_single_use_input_product(
                HashingSingleUseInputProductConstructorParamsOverrides {
                    form: Some(HashingSingleUseInputForm {
                        single_use_form: secret_su_form,
                    }),
                    view: Some(HashingSingleUseInputView {
                        single_use_input: build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_su_form),
                                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(secret_form),
                                        secret_bytes: Some(secret_su_bytes.clone()),
                                    },
                                ))),
                            },
                        ),
                    }),
                },
            ),
        ),
    });
    let fresh_su_payload = build_hashing_port_payload(HashingPortPayloadOverrides {
        idempotency_key: None,
        envelope: Some(HashingInvocationEnvelope::Fresh(HashingInput::ExpandXof {
            public_prefix: None,
            source: HashingDigestSourceInput::SingleUseMaterial(
                build_hashing_single_use_input_product(
                    HashingSingleUseInputProductConstructorParamsOverrides {
                        form: Some(HashingSingleUseInputForm {
                            single_use_form: public_su_form,
                        }),
                        view: Some(HashingSingleUseInputView {
                            single_use_input: build_public_single_use_wrapper(
                                SingleUseWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(public_su_form),
                                    material: Some(SingleUseMaterial::Public(
                                        public_su_bytes.clone(),
                                    )),
                                },
                            ),
                        }),
                    },
                ),
            ),
        })),
    });
    let fresh_commit_envelope = HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
        payload_bytes: build_hashing_byte_input_product(Default::default()),
        verification_secret: None,
    });
    let fresh_secret_payload = build_hashing_port_payload(HashingPortPayloadOverrides {
        idempotency_key: None,
        envelope: Some(HashingInvocationEnvelope::Fresh(
            HashingInput::DigestBytes64 {
                public_prefix: None,
                source: HashingDigestSourceInput::SecretMaterial(
                    build_hashing_secret_input_product(Default::default()),
                ),
            },
        )),
    });
    let resume_envelope = HashingInvocationEnvelope::ResumeByKey;
    let resume_payload = build_hashing_port_payload(HashingPortPayloadOverrides {
        idempotency_key: None,
        envelope: Some(HashingInvocationEnvelope::ResumeByKey),
    });

    let expected_secret_wrapper =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(secret_su_form),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(secret_su_bytes),
                },
            ))),
        });
    let expected_public_wrapper =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(public_su_form),
            material: Some(SingleUseMaterial::Public(public_su_bytes)),
        });

    // Act
    let mut recovered_from_envelope = fresh_su_envelope.into_unconsumed_single_use_wrappers();
    let mut recovered_from_payload = fresh_su_payload.into_unconsumed_single_use_wrappers();
    let recovered_commit = fresh_commit_envelope.into_unconsumed_single_use_wrappers();
    let recovered_secret = fresh_secret_payload.into_unconsumed_single_use_wrappers();
    let recovered_resume_envelope = resume_envelope.into_unconsumed_single_use_wrappers();
    let recovered_resume_payload = resume_payload.into_unconsumed_single_use_wrappers();

    // Assert
    assert_eq!(recovered_from_envelope.len(), 1);
    let env_wrapper = recovered_from_envelope
        .pop()
        .expect("Fresh single-use envelope yields one wrapper");
    assert_eq!(env_wrapper, expected_secret_wrapper);
    assert_eq!(
        env_wrapper
            .commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::OutputEmission,
            })
            .expect("recovered envelope wrapper remains committable")
            .form_descriptor,
        secret_su_form
    );

    assert_eq!(recovered_from_payload.len(), 1);
    let payload_wrapper = recovered_from_payload
        .pop()
        .expect("Fresh single-use payload yields one wrapper");
    assert_eq!(payload_wrapper, expected_public_wrapper);
    assert_eq!(
        payload_wrapper
            .commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::OutputEmission,
            })
            .expect("recovered payload wrapper remains committable")
            .form_descriptor,
        public_su_form
    );

    assert!(recovered_commit.is_empty());
    assert!(recovered_secret.is_empty());
    assert!(recovered_resume_envelope.is_empty());
    assert!(recovered_resume_payload.is_empty());
} // into_unconsumed_single_use_wrappers_recovers_single_use_custody_by_move_on_fresh_and_returns_empty_on_non_single_use_or_resume

/// Covers: CR-02, BRANCH-DIAGNOSTICS-AND-TEST-EQ-SECRET-FREE
/// Contract: Debug and Display on HashingInvocationEnvelope and HashingPortPayload render canonical scope and operation identifiers without emitting raw secret or single-use payload bytes, and PartialEq/Eq under test-support compares StageIdempotencyKey and HashingInvocationEnvelope using constant-time wrapper equality.
/// Arrange: recognizable ASCII secret and single-use byte markers wrapped inside SecretMaterial and SingleUseMaterial payloads across InnerFamilyCall and SagaFinalizer keys, plus matching and mismatching payload and envelope counterparts.
/// Act: format Debug and Display across all secret-bearing and ResumeByKey envelopes and payloads, and evaluate == and != across matching and mismatching pairs.
/// Assert: Display matches "fresh:<operation_kind>", "resume_by_key", and "HashingPortPayload(scope=<scope_kind>, envelope=<envelope>)", zero secret or single-use marker bytes appear in any Debug or Display output, matching pairs compare equal, and every mismatching pair compares unequal.
#[test]
fn debug_display_and_test_equality_render_secret_free_diagnostics_and_compare_constant_time_custody()
 {
    // Arrange
    let secret_marker = *b"SECRET_HASHING_INPUT_32B_MARKER!";
    let su_secret_marker = *b"SINGLE_USE_SECRET_32B_MARKER_01!";
    let su_public_marker = *b"SINGLE_USE_PUBLIC_32B_MARKER_02!";

    let inner_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::InnerFamilyCall),
        issued_at_unix_millis: Some(1_700_000_111_000),
        ..Default::default()
    });
    let finalizer_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::SagaFinalizer),
            issued_at_unix_millis: Some(1_700_000_222_000),
            ..Default::default()
        });

    let secret_form = SecretFormDescriptor::PublisherDerivationSeed {
        declared_byte_length: secret_marker.len(),
    };
    let su_secret_form = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::EntropyDraw {
            declared_byte_length: su_secret_marker.len(),
        },
    };
    let su_public_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: su_public_marker.len(),
    };

    let secret_payload_left = build_hashing_port_payload(HashingPortPayloadOverrides {
        idempotency_key: Some(inner_key),
        envelope: Some(HashingInvocationEnvelope::Fresh(
            HashingInput::DigestBytes64 {
                public_prefix: None,
                source: HashingDigestSourceInput::SecretMaterial(
                    build_hashing_secret_input_product(
                        HashingSecretInputProductConstructorParamsOverrides {
                            form: Some(HashingSecretInputForm { secret_form }),
                            view: Some(HashingSecretInputView {
                                secret_bytes: build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(secret_form),
                                        secret_bytes: Some(secret_marker.to_vec()),
                                    },
                                ),
                            }),
                        },
                    ),
                ),
            },
        )),
    });
    let secret_payload_right = build_hashing_port_payload(HashingPortPayloadOverrides {
        idempotency_key: Some(inner_key),
        envelope: Some(HashingInvocationEnvelope::Fresh(
            HashingInput::DigestBytes64 {
                public_prefix: None,
                source: HashingDigestSourceInput::SecretMaterial(
                    build_hashing_secret_input_product(
                        HashingSecretInputProductConstructorParamsOverrides {
                            form: Some(HashingSecretInputForm { secret_form }),
                            view: Some(HashingSecretInputView {
                                secret_bytes: build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(secret_form),
                                        secret_bytes: Some(secret_marker.to_vec()),
                                    },
                                ),
                            }),
                        },
                    ),
                ),
            },
        )),
    });
    let secret_payload_diff_bytes = build_hashing_port_payload(HashingPortPayloadOverrides {
        idempotency_key: Some(inner_key),
        envelope: Some(HashingInvocationEnvelope::Fresh(
            HashingInput::DigestBytes64 {
                public_prefix: None,
                source: HashingDigestSourceInput::SecretMaterial(
                    build_hashing_secret_input_product(
                        HashingSecretInputProductConstructorParamsOverrides {
                            form: Some(HashingSecretInputForm { secret_form }),
                            view: Some(HashingSecretInputView {
                                secret_bytes: build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(secret_form),
                                        secret_bytes: Some(vec![0xEF_u8; secret_marker.len()]),
                                    },
                                ),
                            }),
                        },
                    ),
                ),
            },
        )),
    });

    let su_payload_left = build_hashing_port_payload(HashingPortPayloadOverrides {
        idempotency_key: Some(inner_key),
        envelope: Some(HashingInvocationEnvelope::Fresh(HashingInput::ExpandXof {
            public_prefix: None,
            source: HashingDigestSourceInput::SingleUseMaterial(
                build_hashing_single_use_input_product(
                    HashingSingleUseInputProductConstructorParamsOverrides {
                        form: Some(HashingSingleUseInputForm {
                            single_use_form: su_secret_form,
                        }),
                        view: Some(HashingSingleUseInputView {
                            single_use_input: build_single_use_wrapper(
                                SingleUseWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(su_secret_form),
                                    material: Some(SingleUseMaterial::Secret(
                                        build_secret_wrapper(
                                            SecretWrapperConstructorParamsOverrides {
                                                form_descriptor: Some(
                                                    SecretFormDescriptor::EntropyDraw {
                                                        declared_byte_length: su_secret_marker
                                                            .len(),
                                                    },
                                                ),
                                                secret_bytes: Some(su_secret_marker.to_vec()),
                                            },
                                        ),
                                    )),
                                },
                            ),
                        }),
                    },
                ),
            ),
        })),
    });
    let su_payload_right = build_hashing_port_payload(HashingPortPayloadOverrides {
        idempotency_key: Some(inner_key),
        envelope: Some(HashingInvocationEnvelope::Fresh(HashingInput::ExpandXof {
            public_prefix: None,
            source: HashingDigestSourceInput::SingleUseMaterial(
                build_hashing_single_use_input_product(
                    HashingSingleUseInputProductConstructorParamsOverrides {
                        form: Some(HashingSingleUseInputForm {
                            single_use_form: su_secret_form,
                        }),
                        view: Some(HashingSingleUseInputView {
                            single_use_input: build_single_use_wrapper(
                                SingleUseWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(su_secret_form),
                                    material: Some(SingleUseMaterial::Secret(
                                        build_secret_wrapper(
                                            SecretWrapperConstructorParamsOverrides {
                                                form_descriptor: Some(
                                                    SecretFormDescriptor::EntropyDraw {
                                                        declared_byte_length: su_secret_marker
                                                            .len(),
                                                    },
                                                ),
                                                secret_bytes: Some(su_secret_marker.to_vec()),
                                            },
                                        ),
                                    )),
                                },
                            ),
                        }),
                    },
                ),
            ),
        })),
    });
    let su_public_envelope = HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
        public_prefix: None,
        source: HashingDigestSourceInput::SingleUseMaterial(
            build_hashing_single_use_input_product(
                HashingSingleUseInputProductConstructorParamsOverrides {
                    form: Some(HashingSingleUseInputForm {
                        single_use_form: su_public_form,
                    }),
                    view: Some(HashingSingleUseInputView {
                        single_use_input: build_public_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(su_public_form),
                                material: Some(SingleUseMaterial::Public(
                                    su_public_marker.to_vec(),
                                )),
                            },
                        ),
                    }),
                },
            ),
        ),
    });
    let resume_payload_left = build_hashing_port_payload(HashingPortPayloadOverrides {
        idempotency_key: Some(finalizer_key),
        envelope: Some(HashingInvocationEnvelope::ResumeByKey),
    });
    let resume_payload_right = build_hashing_port_payload(HashingPortPayloadOverrides {
        idempotency_key: Some(finalizer_key),
        envelope: Some(HashingInvocationEnvelope::ResumeByKey),
    });
    let resume_payload_diff_key = build_hashing_port_payload(HashingPortPayloadOverrides {
        idempotency_key: Some(inner_key),
        envelope: Some(HashingInvocationEnvelope::ResumeByKey),
    });

    // Act
    let secret_env_display = format!("{}", secret_payload_left.envelope);
    let secret_payload_display = format!("{secret_payload_left}");
    let secret_payload_debug = format!("{secret_payload_left:?}");
    let su_env_display = format!("{}", su_payload_left.envelope);
    let su_payload_display = format!("{su_payload_left}");
    let su_payload_debug = format!("{su_payload_left:?}");
    let su_public_env_display = format!("{su_public_envelope}");
    let su_public_env_debug = format!("{su_public_envelope:?}");
    let resume_env_display = format!("{}", resume_payload_left.envelope);
    let resume_payload_display = format!("{resume_payload_left}");
    let resume_payload_debug = format!("{resume_payload_left:?}");

    // Assert
    assert_eq!(secret_env_display, "fresh:digest_bytes64");
    assert_eq!(
        secret_payload_display,
        "HashingPortPayload(scope=inner_family_call, envelope=fresh:digest_bytes64)"
    );
    assert_eq!(su_env_display, "fresh:expand_xof");
    assert_eq!(
        su_payload_display,
        "HashingPortPayload(scope=inner_family_call, envelope=fresh:expand_xof)"
    );
    assert_eq!(su_public_env_display, "fresh:digest_bytes64");
    assert_eq!(resume_env_display, "resume_by_key");
    assert_eq!(
        resume_payload_display,
        "HashingPortPayload(scope=saga_finalizer, envelope=resume_by_key)"
    );

    for text in [
        &secret_env_display,
        &secret_payload_display,
        &secret_payload_debug,
        &su_env_display,
        &su_payload_display,
        &su_payload_debug,
        &su_public_env_display,
        &su_public_env_debug,
        &resume_env_display,
        &resume_payload_display,
        &resume_payload_debug,
    ] {
        assert!(!text.contains("SECRET_HASHING_INPUT"));
        assert!(!text.contains("SINGLE_USE_SECRET"));
        assert!(!text.contains("SINGLE_USE_PUBLIC"));
    }

    assert_eq!(secret_payload_left, secret_payload_right);
    assert_eq!(su_payload_left, su_payload_right);
    assert_eq!(resume_payload_left, resume_payload_right);
    assert_ne!(secret_payload_left, secret_payload_diff_bytes);
    assert_ne!(secret_payload_left, su_payload_left);
    assert_ne!(secret_payload_left, resume_payload_diff_key);
    assert_ne!(resume_payload_diff_key, secret_payload_left);
    assert_ne!(resume_payload_left, resume_payload_diff_key);
    assert_ne!(su_public_envelope, HashingInvocationEnvelope::ResumeByKey);
} // debug_display_and_test_equality_render_secret_free_diagnostics_and_compare_constant_time_custody
