//! Unit tests proving `RedbIdempotencyStoreCause` and `RedbIdempotencyStoreErrorRejectedError` behavior for [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;

use at_rest_cipher_port::error::{
    AtRestCipherError, AtRestCipherErrorConstructorParamsOverrides, build_at_rest_cipher_error,
};
use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, SecretWrapperError,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides, SingleUseWrapperError,
    build_single_use_wrapper,
};
use clock_port::error::{ClockError, ClockErrorConstructorParamsOverrides, build_clock_error};
use filesystem_port::error::{FilesystemError, FilesystemErrorOverrides, build_filesystem_error};
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclarationError, SingleUseCustodySlot, SingleUseCustodySlotOverrides,
    SingleUseCustodyValue, build_single_use_custody_slot,
};
use idempotency_store_port::error::IdempotencyStoreDisposition;

use crate::declaration::{RedbDeclarationError, RedbInnerFamilyKind};

use super::interface::{
    RedbErrorBuildReason, RedbErrorCauseKind, RedbIdempotencyStoreCause,
    RedbIdempotencyStoreErrorRejectedError,
};
use super::mock::{
    RedbIdempotencyStoreCauseOverrides, RedbIdempotencyStoreErrorRejectedErrorOverrides,
    RedbIdempotencyStoreErrorRejectedParamsOverrides, build_redb_idempotency_store_cause,
    build_redb_idempotency_store_error_rejected_error,
    build_redb_idempotency_store_error_rejected_params, build_redb_storage_failure_detail,
};

/// Covers: XA-03@v2, CR-07@v3, BRANCH-CAUSE-CLASSIFICATION-AND-ACCESSORS, BRANCH-CAUSE-SOURCE-DELEGATE, BRANCH-CAUSE-SOURCE-STORAGE-NONE, BRANCH-CAUSE-DISPLAY-SECRET-FREE
/// Contract: every one of the nine RedbIdempotencyStoreCause variants classifies accurately via kind() and inner_family_kind(), exposes only its matching typed accessor, delegates source_error() for all eight wrapped errors while returning None on Storage, and renders secret-free Display text containing kind().name().
/// Arrange: one built RedbIdempotencyStoreCause per variant in RedbErrorCauseKind::ALL plus independent expected inner errors.
/// Act: inspect kind(), inner_family_kind(), all nine typed accessors, source_error() downcasts, and Display formatting for each variant.
/// Assert: only the active variant's accessor is Some and matches its independent expected value, source_error() is None exclusively on Storage and downcasts to the exact expected inner error on all other eight arms, and Display contains kind().name().
#[test]
fn cause_classification_accessors_source_error_and_display_cover_all_nine_variants() {
    // Arrange
    let expected_storage = build_redb_storage_failure_detail(Default::default());
    let expected_clock = build_clock_error(ClockErrorConstructorParamsOverrides::default());
    let expected_fs = build_filesystem_error(FilesystemErrorOverrides::default());
    let expected_cipher =
        build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides::default());
    let causes: Vec<(RedbErrorCauseKind, RedbIdempotencyStoreCause)> = RedbErrorCauseKind::ALL
        .into_iter()
        .map(|kind| {
            (
                kind,
                build_redb_idempotency_store_cause(RedbIdempotencyStoreCauseOverrides {
                    cause: None,
                    cause_kind: Some(kind),
                }),
            )
        })
        .collect();

    // Act
    let rendered_outputs: Vec<String> = causes.iter().map(|(_, cause)| cause.to_string()).collect();

    // Assert
    for ((expected_kind, cause), rendered) in causes.iter().zip(rendered_outputs.iter()) {
        assert_eq!(cause.kind(), *expected_kind);
        assert_eq!(cause.inner_family_kind(), expected_kind.inner_family_kind());
        assert_eq!(
            cause.storage_failure().is_some(),
            *expected_kind == RedbErrorCauseKind::Storage
        );
        assert_eq!(
            cause.clock_error().is_some(),
            *expected_kind == RedbErrorCauseKind::Clock
        );
        assert_eq!(
            cause.filesystem_error().is_some(),
            *expected_kind == RedbErrorCauseKind::Filesystem
        );
        assert_eq!(
            cause.at_rest_cipher_error().is_some(),
            *expected_kind == RedbErrorCauseKind::AtRestCipher
        );
        assert_eq!(
            cause.declaration_error().is_some(),
            *expected_kind == RedbErrorCauseKind::Declaration
        );
        assert_eq!(
            cause.port_declaration_error().is_some(),
            *expected_kind == RedbErrorCauseKind::PortDeclaration
        );
        assert_eq!(
            cause.primitive_error().is_some(),
            *expected_kind == RedbErrorCauseKind::Primitive
        );
        assert_eq!(
            cause.single_use_wrapper_error().is_some(),
            *expected_kind == RedbErrorCauseKind::SingleUseWrapper
        );
        assert_eq!(
            cause.secret_wrapper_error().is_some(),
            *expected_kind == RedbErrorCauseKind::SecretWrapper
        );
        assert!(rendered.contains(expected_kind.name()));

        match expected_kind {
            RedbErrorCauseKind::Storage => {
                assert_eq!(cause.storage_failure(), Some(expected_storage));
                assert!(cause.source_error().is_none());
                assert_eq!(cause.inner_family_kind(), None);
            }
            RedbErrorCauseKind::Clock => {
                assert_eq!(cause.inner_family_kind(), Some(RedbInnerFamilyKind::Clock));
                assert_eq!(cause.clock_error(), Some(&expected_clock));
                assert_eq!(
                    cause
                        .source_error()
                        .and_then(|src| src.downcast_ref::<ClockError>()),
                    Some(&expected_clock)
                );
            }
            RedbErrorCauseKind::Filesystem => {
                assert_eq!(
                    cause.inner_family_kind(),
                    Some(RedbInnerFamilyKind::Filesystem)
                );
                assert_eq!(cause.filesystem_error(), Some(&expected_fs));
                assert_eq!(
                    cause
                        .source_error()
                        .and_then(|src| src.downcast_ref::<FilesystemError>()),
                    Some(&expected_fs)
                );
            }
            RedbErrorCauseKind::AtRestCipher => {
                assert_eq!(
                    cause.inner_family_kind(),
                    Some(RedbInnerFamilyKind::AtRestCipher)
                );
                assert_eq!(cause.at_rest_cipher_error(), Some(&expected_cipher));
                assert_eq!(
                    cause
                        .source_error()
                        .and_then(|src| src.downcast_ref::<AtRestCipherError>()),
                    Some(&expected_cipher)
                );
            }
            RedbErrorCauseKind::Declaration => {
                assert_eq!(
                    cause.declaration_error(),
                    Some(&RedbDeclarationError::NamespaceNarrowingMismatch)
                );
                assert_eq!(
                    cause
                        .source_error()
                        .and_then(|src| src.downcast_ref::<RedbDeclarationError>()),
                    Some(&RedbDeclarationError::NamespaceNarrowingMismatch)
                );
            }
            RedbErrorCauseKind::PortDeclaration => {
                assert_eq!(
                    cause.port_declaration_error(),
                    Some(&IdempotencyStoreDeclarationError::InvalidNamespaceSyntax)
                );
                assert_eq!(
                    cause
                        .source_error()
                        .and_then(|src| src.downcast_ref::<IdempotencyStoreDeclarationError>()),
                    Some(&IdempotencyStoreDeclarationError::InvalidNamespaceSyntax)
                );
            }
            RedbErrorCauseKind::Primitive => {
                assert_eq!(
                    cause.primitive_error(),
                    Some(IdempotencyPrimitiveError::ZeroFencingToken)
                );
                assert_eq!(
                    cause
                        .source_error()
                        .and_then(|src| src.downcast_ref::<IdempotencyPrimitiveError>())
                        .copied(),
                    Some(IdempotencyPrimitiveError::ZeroFencingToken)
                );
            }
            RedbErrorCauseKind::SingleUseWrapper => {
                assert_eq!(
                    cause.single_use_wrapper_error(),
                    Some(SingleUseWrapperError::ZeroDeclaredByteLength)
                );
                assert_eq!(
                    cause
                        .source_error()
                        .and_then(|src| src.downcast_ref::<SingleUseWrapperError>())
                        .copied(),
                    Some(SingleUseWrapperError::ZeroDeclaredByteLength)
                );
            }
            RedbErrorCauseKind::SecretWrapper => {
                assert_eq!(
                    cause.secret_wrapper_error(),
                    Some(SecretWrapperError::ZeroDeclaredByteLength)
                );
                assert_eq!(
                    cause
                        .source_error()
                        .and_then(|src| src.downcast_ref::<SecretWrapperError>())
                        .copied(),
                    Some(SecretWrapperError::ZeroDeclaredByteLength)
                );
            }
        }
    }
} // cause_classification_accessors_source_error_and_display_cover_all_nine_variants

/// Covers: XA-03@v2, CR-07@v3, BRANCH-REJECTED-ERROR-CONSTRUCT-AND-RECOVER, BRANCH-REJECTED-ERROR-TRAITS
/// Contract: RedbIdempotencyStoreErrorRejectedError preserves reason and encounter-ordered SingleUseCustodySlot inputs by move, renders form-descriptor-only Debug and Display without leaking secret bytes, exposes reason via Error::source, and compares slots via constant-time equality under test/test-support.
/// Arrange: two secret-bearing custody slots holding ASCII sentinel "REDB_REJECTED_SECRET" in non-ascending slot indices (5, 1) plus a matching and a differing rejected error built via mock builders.
/// Act: construct via from_parts, inspect reason() and unconsumed_single_use_slots(), format Debug and Display, query Error::source, compare equality, and extract slots via into_unconsumed_single_use_slots.
/// Assert: reason() returns the exact reason, Error::source downcasts to reason, Debug and Display omit the secret sentinel while including reason and slot_index summaries, equality distinguishes differing secret bytes, and recovery preserves encounter order [5, 1] and exact secret bytes.
#[test]
fn rejected_error_preserves_move_only_slots_and_hides_secret_bytes() {
    // Arrange
    let sentinel = b"REDB_REJECTED_SECRET";
    let different_secret = b"REDB_DIFFERENT_VALUE";
    let secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: sentinel.len(),
    };
    let reason = RedbErrorBuildReason::SingleUseRecoveryForbiddenForDisposition {
        disposition: IdempotencyStoreDisposition::SettledPostEffectFailure,
        slot_count: 2,
    };
    let params = build_redb_idempotency_store_error_rejected_params(
        RedbIdempotencyStoreErrorRejectedParamsOverrides {
            reason: Some(reason.clone()),
            unconsumed_single_use_slots: Some(vec![
                build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                    slot_index: Some(5),
                    slot_form: None,
                    value: Some(SingleUseCustodyValue::RawWrapper(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: None,
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(secret_form),
                                    secret_bytes: Some(sentinel.to_vec()),
                                },
                            ))),
                        },
                    ))),
                }),
                build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                    slot_index: Some(1),
                    slot_form: None,
                    value: Some(SingleUseCustodyValue::RawWrapper(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: None,
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(secret_form),
                                    secret_bytes: Some(sentinel.to_vec()),
                                },
                            ))),
                        },
                    ))),
                }),
            ]),
        },
    );
    let matching = build_redb_idempotency_store_error_rejected_error(
        RedbIdempotencyStoreErrorRejectedErrorOverrides {
            reason: Some(reason.clone()),
            unconsumed_single_use_slots: Some(vec![
                build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                    slot_index: Some(5),
                    slot_form: None,
                    value: Some(SingleUseCustodyValue::RawWrapper(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: None,
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(secret_form),
                                    secret_bytes: Some(sentinel.to_vec()),
                                },
                            ))),
                        },
                    ))),
                }),
                build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                    slot_index: Some(1),
                    slot_form: None,
                    value: Some(SingleUseCustodyValue::RawWrapper(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: None,
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(secret_form),
                                    secret_bytes: Some(sentinel.to_vec()),
                                },
                            ))),
                        },
                    ))),
                }),
            ]),
        },
    );
    let differing_secret = build_redb_idempotency_store_error_rejected_error(
        RedbIdempotencyStoreErrorRejectedErrorOverrides {
            reason: Some(reason.clone()),
            unconsumed_single_use_slots: Some(vec![
                build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                    slot_index: Some(5),
                    slot_form: None,
                    value: Some(SingleUseCustodyValue::RawWrapper(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: None,
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(secret_form),
                                    secret_bytes: Some(different_secret.to_vec()),
                                },
                            ))),
                        },
                    ))),
                }),
                build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                    slot_index: Some(1),
                    slot_form: None,
                    value: Some(SingleUseCustodyValue::RawWrapper(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: None,
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(secret_form),
                                    secret_bytes: Some(sentinel.to_vec()),
                                },
                            ))),
                        },
                    ))),
                }),
            ]),
        },
    );

    // Act
    let rejected = RedbIdempotencyStoreErrorRejectedError::from_parts(params);
    let debug_text = format!("{rejected:?}");
    let display_text = format!("{rejected}");
    let inspected_reason = rejected.reason().clone();
    let source = rejected
        .source()
        .and_then(|err| err.downcast_ref::<RedbErrorBuildReason>())
        .cloned();
    let borrowed_indices: Vec<u16> = rejected
        .unconsumed_single_use_slots()
        .iter()
        .map(SingleUseCustodySlot::slot_index)
        .collect();
    let is_equal_matching = rejected == matching;
    let is_equal_differing = rejected == differing_secret;
    let recovered = rejected.into_unconsumed_single_use_slots();

    // Assert
    assert_eq!(inspected_reason, reason);
    assert_eq!(source, Some(reason));
    assert_eq!(borrowed_indices, vec![5, 1]);
    assert!(is_equal_matching);
    assert!(!is_equal_differing);
    assert!(!debug_text.contains("REDB_REJECTED_SECRET"));
    assert!(!display_text.contains("REDB_REJECTED_SECRET"));
    assert!(debug_text.contains("SingleUseRecoveryForbiddenForDisposition"));
    assert!(display_text.contains("settled_post_effect_failure"));
    assert!(display_text.contains("slot_index=5"));
    assert!(display_text.contains("slot_index=1"));
    assert_eq!(
        recovered
            .iter()
            .map(SingleUseCustodySlot::slot_index)
            .collect::<Vec<_>>(),
        vec![5, 1]
    );
    assert_eq!(
        recovered,
        vec![
            build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                slot_index: Some(5),
                slot_form: None,
                value: Some(SingleUseCustodyValue::RawWrapper(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: None,
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(sentinel.to_vec()),
                            },
                        ))),
                    },
                ))),
            }),
            build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                slot_index: Some(1),
                slot_form: None,
                value: Some(SingleUseCustodyValue::RawWrapper(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: None,
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(sentinel.to_vec()),
                            },
                        ))),
                    },
                ))),
            }),
        ]
    );
} // rejected_error_preserves_move_only_slots_and_hides_secret_bytes
