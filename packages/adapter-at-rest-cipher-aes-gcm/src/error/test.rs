//! Unit tests for [`super::Aes256GcmAtRestErrorKind`], [`super::Aes256GcmAtRestErrorCause`], and `test-support` builders (`CR-07`, `IW-05`).

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt::{Display, Formatter};

use at_rest_cipher_port::declaration::{
    AtRestCipherDeclarationError, AtRestCipherOperation, AtRestContextFormDescriptor,
};
use boundary_wrappers::secret_wrapper::{SecretMaterialKind, SecretWrapperError};
use boundary_wrappers::single_use_wrapper::{SingleUsePayloadKind, SingleUseWrapperError};
use clock_port::declaration::{ClockDeclarationError, ClockOperationKind};
use clock_port::error::{
    ClockDisposition, ClockErrorCause, ClockErrorConstructorParamsOverrides,
    SyntheticClockMemberError, SyntheticClockMemberErrorOverrides, build_clock_error,
    build_synthetic_clock_member_error,
};
use entropy_port::declaration::EntropyDeclarationError;
use entropy_port::error::{
    EntropyDisposition, EntropyErrorCause, EntropyErrorConstructorParamsOverrides,
    build_entropy_error,
};

use crate::declaration::Aes256GcmAtRestDeclarationError;

use super::{
    Aes256GcmAtRestError, Aes256GcmAtRestErrorCause, Aes256GcmAtRestErrorKind,
    Aes256GcmAtRestErrorNewParams, Aes256GcmAtRestErrorNewParamsOverrides,
    Aes256GcmAtRestErrorSplit, Aes256GcmAtRestErrorSplitOverrides, Aes256GcmAtRestFailure,
    build_aes_256_gcm_at_rest_error, build_aes_256_gcm_at_rest_error_new_params,
    build_aes_256_gcm_at_rest_error_split,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SyntheticEntropyMemberFault {
    pub(super) label: &'static str,
}

impl Display for SyntheticEntropyMemberFault {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "synthetic entropy fault: {}", self.label)
    }
}

impl Error for SyntheticEntropyMemberFault {}

pub(super) fn assert_send_sync_static<T: Send + Sync + 'static>() {}

pub(super) fn build_all_nineteen_causes()
-> Vec<(Aes256GcmAtRestErrorKind, Aes256GcmAtRestErrorCause)> {
    vec![
        (
            Aes256GcmAtRestErrorKind::Entropy,
            Aes256GcmAtRestErrorCause::Entropy(build_entropy_error(
                EntropyErrorConstructorParamsOverrides {
                    disposition: Some(EntropyDisposition::PreEffectFailure),
                    cause: Some(EntropyErrorCause::member_source(
                        SyntheticEntropyMemberFault {
                            label: "os_getrandom_unavailable",
                        },
                    )),
                },
            )),
        ),
        (
            Aes256GcmAtRestErrorKind::Clock,
            Aes256GcmAtRestErrorCause::Clock(build_clock_error(
                ClockErrorConstructorParamsOverrides {
                    disposition: Some(ClockDisposition::PreEffectFailure),
                    cause: Some(ClockErrorCause::from_member_error(
                        build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides {
                            operation: Some(ClockOperationKind::MonotonicSample),
                            diagnostic_code: Some(404_u32),
                        }),
                    )),
                },
            )),
        ),
        (
            Aes256GcmAtRestErrorKind::EntropyDeclaration,
            Aes256GcmAtRestErrorCause::EntropyDeclaration(
                EntropyDeclarationError::ZeroMinDrawByteLength,
            ),
        ),
        (
            Aes256GcmAtRestErrorKind::ClockDeclaration,
            Aes256GcmAtRestErrorCause::ClockDeclaration(
                ClockDeclarationError::ZeroWallClockTimestamp,
            ),
        ),
        (
            Aes256GcmAtRestErrorKind::AdapterDeclaration,
            Aes256GcmAtRestErrorCause::AdapterDeclaration(
                Aes256GcmAtRestDeclarationError::OperationNotAdmittedByHolderScope {
                    operation: AtRestCipherOperation::Erase,
                },
            ),
        ),
        (
            Aes256GcmAtRestErrorKind::PortDeclaration,
            Aes256GcmAtRestErrorCause::PortDeclaration(
                AtRestCipherDeclarationError::EmptyAcceptedContextForms,
            ),
        ),
        (
            Aes256GcmAtRestErrorKind::SecretCustody,
            Aes256GcmAtRestErrorCause::SecretCustody(
                SecretWrapperError::MemoryOnlySecretPersistenceRefused {
                    material_kind: SecretMaterialKind::DecryptedCredential,
                },
            ),
        ),
        (
            Aes256GcmAtRestErrorKind::SingleUseCustody,
            Aes256GcmAtRestErrorCause::SingleUseCustody(
                SingleUseWrapperError::PayloadKindMismatch {
                    expected_kind: SingleUsePayloadKind::Secret,
                    actual_kind: SingleUsePayloadKind::Public,
                },
            ),
        ),
        (
            Aes256GcmAtRestErrorKind::AeadEncryptionRejected,
            Aes256GcmAtRestErrorCause::AeadEncryptionRejected {
                context_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
                plaintext_byte_length: 32,
            },
        ),
        (
            Aes256GcmAtRestErrorKind::AeadAuthenticationFailed,
            Aes256GcmAtRestErrorCause::AeadAuthenticationFailed {
                context_form: AtRestContextFormDescriptor::HolderKeyringReaderEvm,
                ciphertext_and_tag_byte_length: 48,
            },
        ),
        (
            Aes256GcmAtRestErrorKind::ManagedKeySlotCapacityExhausted,
            Aes256GcmAtRestErrorCause::ManagedKeySlotCapacityExhausted {
                active_slots: 16,
                max_managed_key_slots: 16,
            },
        ),
        (
            Aes256GcmAtRestErrorKind::ManagedKeySlotUnavailable,
            Aes256GcmAtRestErrorCause::ManagedKeySlotUnavailable {
                context_form: AtRestContextFormDescriptor::InFlightLeaseEvm,
            },
        ),
        (
            Aes256GcmAtRestErrorKind::KeySlotBindingMismatch,
            Aes256GcmAtRestErrorCause::KeySlotBindingMismatch {
                expected_context_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
                actual_context_form: AtRestContextFormDescriptor::HolderKeyringReaderEvm,
            },
        ),
        (
            Aes256GcmAtRestErrorKind::CiphertextPayloadSizeMismatch,
            Aes256GcmAtRestErrorCause::CiphertextPayloadSizeMismatch {
                expected_plaintext_bytes: 32,
                decrypted_plaintext_bytes: 64,
            },
        ),
        (
            Aes256GcmAtRestErrorKind::CallDeadlineExceeded,
            Aes256GcmAtRestErrorCause::CallDeadlineExceeded {
                call_deadline_millis: 5_000,
                elapsed_millis: 5_001,
            },
        ),
        (
            Aes256GcmAtRestErrorKind::BlockingCryptoTaskAborted,
            Aes256GcmAtRestErrorCause::BlockingCryptoTaskAborted,
        ),
        (
            Aes256GcmAtRestErrorKind::UnexpectedEntropyDrawLength,
            Aes256GcmAtRestErrorCause::UnexpectedEntropyDrawLength {
                expected_bytes: 32,
                actual_bytes: 12,
            },
        ),
        (
            Aes256GcmAtRestErrorKind::AllZeroEntropyOutput,
            Aes256GcmAtRestErrorCause::AllZeroEntropyOutput { draw_bytes: 32 },
        ),
        (
            Aes256GcmAtRestErrorKind::NonMonotonicClockSample,
            Aes256GcmAtRestErrorCause::NonMonotonicClockSample {
                started_monotonic_millis: 9_000,
                observed_monotonic_millis: 8_999,
            },
        ),
    ]
}

/// Covers: CR-07@v3, IW-05@v3, BRANCH-CLOSED-SET-ORDER
/// Contract: Aes256GcmAtRestErrorKind::ALL lists all 19 variants in strictly ascending Ord order and collecting reversed ALL into a BTreeSet reproduces ALL.
/// Arrange: Aes256GcmAtRestErrorKind::ALL in declared order and reversed order.
/// Act: compare every adjacent pair under PartialOrd/Ord and collect reversed ALL into a BTreeSet.
/// Assert: every adjacent pair satisfies left < right and BTreeSet iteration equals Aes256GcmAtRestErrorKind::ALL.
#[test]
fn error_kind_all_is_strictly_ascending_and_reconstructible_via_btree_set() {
    // Arrange
    let all = Aes256GcmAtRestErrorKind::ALL;

    // Act
    let strictly_ascending = all.windows(2).all(|pair| pair[0] < pair[1]);
    let reconstructed: Vec<Aes256GcmAtRestErrorKind> = all
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(all.len(), 19);
    assert!(strictly_ascending);
    assert_eq!(reconstructed, all.to_vec());
} // error_kind_all_is_strictly_ascending_and_reconstructible_via_btree_set

/// Covers: CR-07@v3, IW-05@v3, BRANCH-ERROR-KIND-SPELLING
/// Contract: Aes256GcmAtRestErrorKind::name maps each of the 19 closed variants to its exact distinct lowercase snake-case spelling.
/// Arrange: expected canonical table pairing all 19 Aes256GcmAtRestErrorKind variants with their documented spellings.
/// Act: map Aes256GcmAtRestErrorKind::ALL through name() and collect spellings into a BTreeSet.
/// Assert: every variant matches its exact documented spelling and all 19 spellings are unique.
#[test]
fn error_kind_name_maps_all_nineteen_variants_to_distinct_snake_case_spellings() {
    // Arrange
    let expected: [(Aes256GcmAtRestErrorKind, &str); 19] = [
        (Aes256GcmAtRestErrorKind::Entropy, "entropy"),
        (Aes256GcmAtRestErrorKind::Clock, "clock"),
        (
            Aes256GcmAtRestErrorKind::EntropyDeclaration,
            "entropy_declaration",
        ),
        (
            Aes256GcmAtRestErrorKind::ClockDeclaration,
            "clock_declaration",
        ),
        (
            Aes256GcmAtRestErrorKind::AdapterDeclaration,
            "adapter_declaration",
        ),
        (
            Aes256GcmAtRestErrorKind::PortDeclaration,
            "port_declaration",
        ),
        (Aes256GcmAtRestErrorKind::SecretCustody, "secret_custody"),
        (
            Aes256GcmAtRestErrorKind::SingleUseCustody,
            "single_use_custody",
        ),
        (
            Aes256GcmAtRestErrorKind::AeadEncryptionRejected,
            "aead_encryption_rejected",
        ),
        (
            Aes256GcmAtRestErrorKind::AeadAuthenticationFailed,
            "aead_authentication_failed",
        ),
        (
            Aes256GcmAtRestErrorKind::ManagedKeySlotCapacityExhausted,
            "managed_key_slot_capacity_exhausted",
        ),
        (
            Aes256GcmAtRestErrorKind::ManagedKeySlotUnavailable,
            "managed_key_slot_unavailable",
        ),
        (
            Aes256GcmAtRestErrorKind::KeySlotBindingMismatch,
            "key_slot_binding_mismatch",
        ),
        (
            Aes256GcmAtRestErrorKind::CiphertextPayloadSizeMismatch,
            "ciphertext_payload_size_mismatch",
        ),
        (
            Aes256GcmAtRestErrorKind::CallDeadlineExceeded,
            "call_deadline_exceeded",
        ),
        (
            Aes256GcmAtRestErrorKind::BlockingCryptoTaskAborted,
            "blocking_crypto_task_aborted",
        ),
        (
            Aes256GcmAtRestErrorKind::UnexpectedEntropyDrawLength,
            "unexpected_entropy_draw_length",
        ),
        (
            Aes256GcmAtRestErrorKind::AllZeroEntropyOutput,
            "all_zero_entropy_output",
        ),
        (
            Aes256GcmAtRestErrorKind::NonMonotonicClockSample,
            "non_monotonic_clock_sample",
        ),
    ];

    // Act
    let actual: Vec<(Aes256GcmAtRestErrorKind, &str)> = Aes256GcmAtRestErrorKind::ALL
        .into_iter()
        .map(|kind| (kind, kind.name()))
        .collect();
    let unique_spellings: BTreeSet<&str> = actual.iter().map(|(_, spelling)| *spelling).collect();

    // Assert
    assert_eq!(actual, expected.to_vec());
    assert_eq!(unique_spellings.len(), 19);
} // error_kind_name_maps_all_nineteen_variants_to_distinct_snake_case_spellings

/// Covers: CR-07@v3, IW-05@v3, BRANCH-CAUSE-KIND-PROJECTION
/// Contract: Aes256GcmAtRestErrorCause::kind projects all 19 variants onto their matching Aes256GcmAtRestErrorKind, all owned error types satisfy Send + Sync + 'static, and test-support builders construct valid defaults and honor overrides.
/// Arrange: all 19 cause variants, thread-safety static checks across owned error types, and default + overridden test-support builder inputs.
/// Act: evaluate kind() over all 19 causes and construct default and overridden instances via test-support builders.
/// Assert: every cause projects its exact kind in ALL order, Send + Sync + 'static holds for every owned type, and builders return coherent default and overridden instances.
#[test]
fn error_cause_kind_projects_all_nineteen_variants_and_builders_honor_overrides() {
    // Arrange
    assert_send_sync_static::<Aes256GcmAtRestErrorKind>();
    assert_send_sync_static::<Aes256GcmAtRestErrorCause>();
    assert_send_sync_static::<Aes256GcmAtRestFailure>();
    assert_send_sync_static::<Aes256GcmAtRestErrorNewParams>();
    assert_send_sync_static::<Aes256GcmAtRestError>();
    assert_send_sync_static::<Aes256GcmAtRestErrorSplit>();
    let causes = build_all_nineteen_causes();

    // Act
    let projected: Vec<Aes256GcmAtRestErrorKind> =
        causes.iter().map(|(_, cause)| cause.kind()).collect();
    let expected_kinds: Vec<Aes256GcmAtRestErrorKind> =
        causes.iter().map(|(kind, _)| *kind).collect();
    let default_params = build_aes_256_gcm_at_rest_error_new_params(
        Aes256GcmAtRestErrorNewParamsOverrides::default(),
    );
    let default_err =
        build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides::default());
    let overridden_err = build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides {
        operation: Some(AtRestCipherOperation::Open),
        ..Default::default()
    });
    let default_split =
        build_aes_256_gcm_at_rest_error_split(Aes256GcmAtRestErrorSplitOverrides::default());
    let empty_split = build_aes_256_gcm_at_rest_error_split(Aes256GcmAtRestErrorSplitOverrides {
        error: Some(build_aes_256_gcm_at_rest_error(
            Aes256GcmAtRestErrorNewParamsOverrides {
                operation: Some(AtRestCipherOperation::Erase),
                ..Default::default()
            },
        )),
        unconsumed_input: Some(None),
    });

    // Assert
    assert_eq!(projected, expected_kinds);
    assert_eq!(projected, Aes256GcmAtRestErrorKind::ALL.to_vec());
    assert_eq!(default_params.operation, AtRestCipherOperation::Seal);
    assert_eq!(default_err.operation(), AtRestCipherOperation::Seal);
    assert_eq!(
        default_err.cause_kind(),
        Aes256GcmAtRestErrorKind::ManagedKeySlotUnavailable
    );
    assert_eq!(overridden_err.operation(), AtRestCipherOperation::Open);
    assert_eq!(default_split.error, default_err);
    assert!(default_split.unconsumed_input.is_some());
    assert_eq!(empty_split.error.operation(), AtRestCipherOperation::Erase);
    assert!(empty_split.unconsumed_input.is_none());
} // error_cause_kind_projects_all_nineteen_variants_and_builders_honor_overrides

/// Covers: CR-07@v3, IW-05@v3, BRANCH-CAUSE-INNER-ENTROPY-SOME
/// Contract: Aes256GcmAtRestErrorCause::Entropy borrows the preserved inner EntropyError unchanged (including nested opaque member-source downcasting) and returns None for inner_clock_error.
/// Arrange: Aes256GcmAtRestErrorCause::Entropy wrapping an EntropyError carrying SyntheticEntropyMemberFault.
/// Act: query inner_entropy_error() and inner_clock_error() and downcast the inner EntropyError member source.
/// Assert: inner_entropy_error matches the expected outer EntropyError, nested downcast recovers SyntheticEntropyMemberFault, and inner_clock_error is None.
#[test]
fn error_cause_borrows_inner_entropy_error_unchanged() {
    // Arrange
    let expected_inner_member = SyntheticEntropyMemberFault {
        label: "entropy_source_stalled",
    };
    let expected_outer_entropy = build_entropy_error(EntropyErrorConstructorParamsOverrides {
        disposition: Some(EntropyDisposition::PreEffectFailure),
        cause: Some(EntropyErrorCause::member_source(expected_inner_member)),
    });
    let cause = Aes256GcmAtRestErrorCause::Entropy(build_entropy_error(
        EntropyErrorConstructorParamsOverrides {
            disposition: Some(EntropyDisposition::PreEffectFailure),
            cause: Some(EntropyErrorCause::member_source(expected_inner_member)),
        },
    ));

    // Act
    let inner_entropy = cause.inner_entropy_error();
    let inner_clock = cause.inner_clock_error();
    let nested_member =
        inner_entropy.and_then(|err| err.downcast_member_source::<SyntheticEntropyMemberFault>());

    // Assert
    assert_eq!(inner_entropy, Some(&expected_outer_entropy));
    assert_eq!(nested_member, Some(&expected_inner_member));
    assert_eq!(inner_clock, None);
} // error_cause_borrows_inner_entropy_error_unchanged

/// Covers: CR-07@v3, IW-05@v3, BRANCH-CAUSE-INNER-CLOCK-SOME
/// Contract: Aes256GcmAtRestErrorCause::Clock borrows the preserved inner ClockError unchanged (including nested opaque member-source downcasting) and returns None for inner_entropy_error.
/// Arrange: Aes256GcmAtRestErrorCause::Clock wrapping a ClockError carrying SyntheticClockMemberError.
/// Act: query inner_clock_error() and inner_entropy_error() and downcast the inner ClockError member source.
/// Assert: inner_clock_error matches the expected outer ClockError, nested downcast recovers SyntheticClockMemberError, and inner_entropy_error is None.
#[test]
fn error_cause_borrows_inner_clock_error_unchanged() {
    // Arrange
    let expected_inner_member =
        build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides {
            operation: Some(ClockOperationKind::MonotonicSample),
            diagnostic_code: Some(503_u32),
        });
    let expected_outer_clock = build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::PreEffectFailure),
        cause: Some(ClockErrorCause::from_member_error(expected_inner_member)),
    });
    let cause =
        Aes256GcmAtRestErrorCause::Clock(build_clock_error(ClockErrorConstructorParamsOverrides {
            disposition: Some(ClockDisposition::PreEffectFailure),
            cause: Some(ClockErrorCause::from_member_error(expected_inner_member)),
        }));

    // Act
    let inner_clock = cause.inner_clock_error();
    let inner_entropy = cause.inner_entropy_error();
    let nested_member =
        inner_clock.and_then(|err| err.downcast_member_source::<SyntheticClockMemberError>());

    // Assert
    assert_eq!(inner_clock, Some(&expected_outer_clock));
    assert_eq!(nested_member, Some(&expected_inner_member));
    assert_eq!(inner_entropy, None);
} // error_cause_borrows_inner_clock_error_unchanged

/// Covers: CR-07@v3, IW-05@v3, BRANCH-CAUSE-INNER-FAMILY-NONE
/// Contract: all 17 Aes256GcmAtRestErrorCause variants other than Entropy and Clock return None for both inner_entropy_error and inner_clock_error.
/// Arrange: all 17 non-Entropy, non-Clock variants built from build_all_nineteen_causes.
/// Act: evaluate inner_entropy_error() and inner_clock_error() across all 17 causes.
/// Assert: every one of the 17 causes returns None for both inner_entropy_error and inner_clock_error.
#[test]
fn error_cause_returns_none_for_inner_family_errors_on_other_seventeen_variants() {
    // Arrange
    let non_family_causes: Vec<(Aes256GcmAtRestErrorKind, Aes256GcmAtRestErrorCause)> =
        build_all_nineteen_causes()
            .into_iter()
            .filter(|(kind, _)| {
                !matches!(
                    kind,
                    Aes256GcmAtRestErrorKind::Entropy | Aes256GcmAtRestErrorKind::Clock
                )
            })
            .collect();

    // Act
    let results: Vec<(Aes256GcmAtRestErrorKind, bool, bool)> = non_family_causes
        .iter()
        .map(|(kind, cause)| {
            (
                *kind,
                cause.inner_entropy_error().is_none(),
                cause.inner_clock_error().is_none(),
            )
        })
        .collect();

    // Assert
    assert_eq!(results.len(), 17);
    assert!(
        results
            .iter()
            .all(|(_, no_entropy, no_clock)| *no_entropy && *no_clock)
    );
} // error_cause_returns_none_for_inner_family_errors_on_other_seventeen_variants
