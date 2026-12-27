//! Unit tests covering closed-set identifiers, cause error-kind projections, disposition mapping, infallible constructors, and `try_new` boundary validation for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, build_fencing_token,
};
use credential_store_port::declaration::{
    CredentialStoreOperationKind, WRAPPING_KEY_SLOT_ID_BYTE_LENGTH,
    WrappingKeySlotIdConstructorParamsOverrides, WrappingKeySlotLifecycleState,
    WrappingKeyWidthClass, build_wrapping_key_slot_id,
};
use credential_store_port::error::{
    CredentialStoreDisposition, CredentialStoreUnconsumedInputs,
    PostCustodyCredentialStoreDisposition, PreEffectCredentialStoreDisposition,
    build_credential_store_unconsumed_inputs,
};
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreErrorConstructorParamsOverrides,
    build_idempotency_store_error,
};

use super::{
    LinuxSecretServiceBackendFailureDetail, LinuxSecretServiceBackendFailureDetailOverrides,
    LinuxSecretServiceBackendFailureKind, LinuxSecretServiceCauseInput, LinuxSecretServiceError,
    LinuxSecretServiceErrorConstructorParamsOverrides, LinuxSecretServiceErrorKind,
    LinuxSecretServiceErrorSplit, LinuxSecretServiceErrorValidationError,
    LinuxSecretServicePreEffectCause, PostCustodyBackendFailureParamsOverrides,
    PostCustodyInnerIdempotencyParamsOverrides, PreEffectBackendFailureParamsOverrides,
    PreEffectCauseErrorParamsOverrides, PreEffectInnerIdempotencyParamsOverrides,
    build_linux_secret_service_backend_failure_detail,
    build_linux_secret_service_error_constructor_params,
    build_post_custody_backend_failure_linux_secret_service_error,
    build_post_custody_inner_idempotency_linux_secret_service_error,
    build_pre_effect_backend_failure_linux_secret_service_error,
    build_pre_effect_cause_linux_secret_service_error,
    build_pre_effect_inner_idempotency_linux_secret_service_error,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: IW-04, XA-04@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: ALL on LinuxSecretServiceErrorKind and LinuxSecretServiceBackendFailureKind plus parameterized cause and backend-detail types order identically in ALL and BTreeSet with strictly ascending tags.
/// Arrange: all variants of LinuxSecretServiceErrorKind and LinuxSecretServiceBackendFailureKind, three LinuxSecretServicePreEffectCause variants, and two LinuxSecretServiceBackendFailureDetail values.
/// Act: insert each set into a BTreeSet, collect back to vectors, and check adjacent Ord comparisons and tags.
/// Assert: BTreeSet iteration matches ALL for both unit enums with strictly ascending tags 1..=N, and parameterized cause and detail values order deterministically by variant and field order.
#[test]
fn closed_set_types_match_all_and_btreeset_order() {
    // Arrange
    let slot_a = build_wrapping_key_slot_id(WrappingKeySlotIdConstructorParamsOverrides {
        bytes: Some([0x11_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH]),
    });
    let slot_b = build_wrapping_key_slot_id(WrappingKeySlotIdConstructorParamsOverrides {
        bytes: Some([0x22_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH]),
    });
    let causes = [
        LinuxSecretServicePreEffectCause::HolderPrincipalUnauthorized,
        LinuxSecretServicePreEffectCause::WrappingKeyWidthRejected {
            width_class: Some(WrappingKeyWidthClass::Bits256),
        },
        LinuxSecretServicePreEffectCause::SlotLifecycleViolation {
            slot_id: slot_a,
            expected_state: Some(WrappingKeySlotLifecycleState::Provisional),
            observed_state: Some(WrappingKeySlotLifecycleState::Active),
            fencing_token: Some(build_fencing_token(Default::default())),
        },
    ];
    let details = [
        build_linux_secret_service_backend_failure_detail(
            LinuxSecretServiceBackendFailureDetailOverrides {
                failure_kind: Some(LinuxSecretServiceBackendFailureKind::SessionBusUnavailable),
                slot_id: Some(Some(slot_a)),
                fencing_token: Some(None),
            },
        ),
        build_linux_secret_service_backend_failure_detail(
            LinuxSecretServiceBackendFailureDetailOverrides {
                failure_kind: Some(LinuxSecretServiceBackendFailureKind::ProtocolTransportError),
                slot_id: Some(Some(slot_b)),
                fencing_token: Some(Some(build_fencing_token(
                    FencingTokenConstructorParamsOverrides { sequence: Some(2) },
                ))),
            },
        ),
    ];

    // Act
    let kind_set: Vec<LinuxSecretServiceErrorKind> = LinuxSecretServiceErrorKind::ALL
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let backend_set: Vec<LinuxSecretServiceBackendFailureKind> =
        LinuxSecretServiceBackendFailureKind::ALL
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
    let cause_set: Vec<LinuxSecretServicePreEffectCause> = causes
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let detail_set: Vec<LinuxSecretServiceBackendFailureDetail> = details
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(kind_set, LinuxSecretServiceErrorKind::ALL);
    assert_eq!(
        LinuxSecretServiceErrorKind::ALL.map(LinuxSecretServiceErrorKind::tag),
        [1_u8, 2_u8, 3_u8, 4_u8, 5_u8]
    );
    assert!(
        LinuxSecretServiceErrorKind::ALL
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    );
    assert_eq!(backend_set, LinuxSecretServiceBackendFailureKind::ALL);
    assert_eq!(
        LinuxSecretServiceBackendFailureKind::ALL.map(LinuxSecretServiceBackendFailureKind::tag),
        [1_u8, 2_u8, 3_u8, 4_u8, 5_u8, 6_u8, 7_u8, 8_u8]
    );
    assert!(
        LinuxSecretServiceBackendFailureKind::ALL
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    );
    assert_eq!(cause_set, causes);
    assert_eq!(detail_set, details);
} // closed_set_types_match_all_and_btreeset_order

/// Covers: XA-04@v2, BRANCH-IDENTIFIER-SPELLING-AND-TAG
/// Contract: every closed variant of LinuxSecretServiceErrorKind and LinuxSecretServiceBackendFailureKind maps to a distinct lowercase snake-case spelling and distinct nonzero u8 tag.
/// Arrange: ALL arrays for LinuxSecretServiceErrorKind and LinuxSecretServiceBackendFailureKind.
/// Act: collect canonical names and nonzero tags for both closed sets.
/// Assert: exact expected spelling lists match, every tag is nonzero, and all spellings and tags within each enum are unique.
#[test]
fn closed_identifiers_expose_distinct_spellings_and_nonzero_tags() {
    // Arrange
    let expected_error_names = [
        "holder_principal_unauthorized",
        "wrapping_key_width_rejected",
        "slot_lifecycle_violation",
        "backend_failure",
        "inner_idempotency_store",
    ];
    let expected_backend_names = [
        "session_bus_unavailable",
        "collection_locked",
        "permission_denied",
        "slot_not_found",
        "slot_state_conflict",
        "corrupted_stored_material",
        "deadline_exceeded",
        "protocol_transport_error",
    ];

    // Act
    let actual_error_names =
        LinuxSecretServiceErrorKind::ALL.map(LinuxSecretServiceErrorKind::name);
    let actual_error_tags = LinuxSecretServiceErrorKind::ALL.map(LinuxSecretServiceErrorKind::tag);
    let actual_backend_names =
        LinuxSecretServiceBackendFailureKind::ALL.map(LinuxSecretServiceBackendFailureKind::name);
    let actual_backend_tags =
        LinuxSecretServiceBackendFailureKind::ALL.map(LinuxSecretServiceBackendFailureKind::tag);

    // Assert
    assert_eq!(actual_error_names, expected_error_names);
    assert_eq!(actual_backend_names, expected_backend_names);
    assert!(actual_error_tags.iter().all(|tag| *tag != 0_u8));
    assert!(actual_backend_tags.iter().all(|tag| *tag != 0_u8));
    assert_eq!(
        actual_error_names
            .into_iter()
            .collect::<BTreeSet<_>>()
            .len(),
        LinuxSecretServiceErrorKind::ALL.len()
    );
    assert_eq!(
        actual_backend_names
            .into_iter()
            .collect::<BTreeSet<_>>()
            .len(),
        LinuxSecretServiceBackendFailureKind::ALL.len()
    );
    assert_eq!(
        actual_error_tags.into_iter().collect::<BTreeSet<_>>().len(),
        LinuxSecretServiceErrorKind::ALL.len()
    );
    assert_eq!(
        actual_backend_tags
            .into_iter()
            .collect::<BTreeSet<_>>()
            .len(),
        LinuxSecretServiceBackendFailureKind::ALL.len()
    );
} // closed_identifiers_expose_distinct_spellings_and_nonzero_tags

/// Covers: IW-04, CR-07, XA-04@v2, BRANCH-PRE-EFFECT-CAUSE-ERROR-KIND
/// Contract: LinuxSecretServicePreEffectCause::error_kind and LinuxSecretServiceCauseInput::error_kind map every cause variant to its exact LinuxSecretServiceErrorKind.
/// Arrange: all three LinuxSecretServicePreEffectCause variants and all three LinuxSecretServiceCauseInput variants.
/// Act: project error_kind() on each pre-effect cause and each cause input.
/// Assert: every variant returns its matching LinuxSecretServiceErrorKind.
#[test]
fn cause_variants_map_to_expected_error_kinds() {
    // Arrange
    let unauthorized = LinuxSecretServicePreEffectCause::HolderPrincipalUnauthorized;
    let width_rejected = LinuxSecretServicePreEffectCause::WrappingKeyWidthRejected {
        width_class: Some(WrappingKeyWidthClass::Bits512),
    };
    let lifecycle = LinuxSecretServicePreEffectCause::SlotLifecycleViolation {
        slot_id: build_wrapping_key_slot_id(Default::default()),
        expected_state: Some(WrappingKeySlotLifecycleState::Active),
        observed_state: None,
        fencing_token: None,
    };
    let input_pre = LinuxSecretServiceCauseInput::PreEffect(width_rejected);
    let input_backend = LinuxSecretServiceCauseInput::Backend(
        build_linux_secret_service_backend_failure_detail(Default::default()),
    );
    let input_inner = LinuxSecretServiceCauseInput::InnerIdempotencyStore(Box::new(
        build_idempotency_store_error(Default::default()),
    ));

    // Act
    let k_unauth = unauthorized.error_kind();
    let k_width = width_rejected.error_kind();
    let k_lifecycle = lifecycle.error_kind();
    let k_input_pre = input_pre.error_kind();
    let k_input_backend = input_backend.error_kind();
    let k_input_inner = input_inner.error_kind();

    // Assert
    assert_eq!(
        k_unauth,
        LinuxSecretServiceErrorKind::HolderPrincipalUnauthorized
    );
    assert_eq!(
        k_width,
        LinuxSecretServiceErrorKind::WrappingKeyWidthRejected
    );
    assert_eq!(
        k_lifecycle,
        LinuxSecretServiceErrorKind::SlotLifecycleViolation
    );
    assert_eq!(
        k_input_pre,
        LinuxSecretServiceErrorKind::WrappingKeyWidthRejected
    );
    assert_eq!(k_input_backend, LinuxSecretServiceErrorKind::BackendFailure);
    assert_eq!(
        k_input_inner,
        LinuxSecretServiceErrorKind::InnerIdempotencyStore
    );
} // cause_variants_map_to_expected_error_kinds

/// Covers: XA-04@v2, BRANCH-MAP-IDEMPOTENCY-DISPOSITION
/// Contract: map_idempotency_disposition maps all four IdempotencyStoreDisposition variants onto their exact CredentialStoreDisposition counterparts.
/// Arrange: all four IdempotencyStoreDisposition variants.
/// Act: invoke LinuxSecretServiceError::map_idempotency_disposition on each variant.
/// Assert: ValueRefusal, PreEffectFailure, SettledPostEffectFailure, and AmbiguousInFlightFailure map to their exact CredentialStoreDisposition counterparts.
#[test]
fn map_idempotency_disposition_preserves_every_variant() {
    // Arrange
    let inputs = [
        IdempotencyStoreDisposition::ValueRefusal,
        IdempotencyStoreDisposition::PreEffectFailure,
        IdempotencyStoreDisposition::SettledPostEffectFailure,
        IdempotencyStoreDisposition::AmbiguousInFlightFailure,
    ];

    // Act
    let mapped = inputs.map(LinuxSecretServiceError::map_idempotency_disposition);

    // Assert
    assert_eq!(
        mapped,
        [
            CredentialStoreDisposition::ValueRefusal,
            CredentialStoreDisposition::PreEffectFailure,
            CredentialStoreDisposition::SettledPostEffectFailure,
            CredentialStoreDisposition::AmbiguousInFlightFailure,
        ]
    );
} // map_idempotency_disposition_preserves_every_variant

/// Covers: IW-04, CR-07, XA-04@v2, BRANCH-ERROR-NEW-PRE-EFFECT-CAUSE, BRANCH-ERROR-NEW-PRE-EFFECT-BACKEND, BRANCH-ERROR-NEW-POST-CUSTODY-BACKEND, BRANCH-ERROR-NEW-PRE-EFFECT-INNER-IDEMPOTENCY, BRANCH-ERROR-NEW-POST-CUSTODY-INNER-IDEMPOTENCY
/// Contract: all five infallible constructors produce pointer-sized (< 128 bytes) Send + Sync + 'static LinuxSecretServiceError values with exact pre-effect vs post-custody unconsumed-input invariants.
/// Arrange: one built error from each of the five infallible constructor builders.
/// Act: check Send + Sync + 'static bounds, measure size_of::<LinuxSecretServiceError>(), and query disposition(), error_kind(), and has_unconsumed_inputs() across all five arms.
/// Assert: size_of equals size_of::<usize>() (< 128), pre-effect arms report has_unconsumed_inputs() == true, post-custody arms report has_unconsumed_inputs() == false, and dispositions and error kinds match each arm.
#[test]
fn infallible_constructors_build_pointer_sized_errors_across_all_five_arms() {
    // Arrange
    assert_send_sync_static::<LinuxSecretServiceError>();
    assert_send_sync_static::<LinuxSecretServiceErrorSplit>();
    assert_send_sync_static::<LinuxSecretServiceCauseInput>();
    assert_send_sync_static::<LinuxSecretServiceErrorValidationError>();

    let pre_cause = build_pre_effect_cause_linux_secret_service_error(Default::default());
    let pre_backend =
        build_pre_effect_backend_failure_linux_secret_service_error(Default::default());
    let post_backend =
        build_post_custody_backend_failure_linux_secret_service_error(Default::default());
    let pre_inner =
        build_pre_effect_inner_idempotency_linux_secret_service_error(Default::default());
    let post_inner =
        build_post_custody_inner_idempotency_linux_secret_service_error(Default::default());

    // Act
    let size = std::mem::size_of::<LinuxSecretServiceError>();
    let pre_cause_summary = (
        pre_cause.disposition(),
        pre_cause.error_kind(),
        pre_cause.has_unconsumed_inputs(),
    );
    let pre_backend_summary = (
        pre_backend.disposition(),
        pre_backend.error_kind(),
        pre_backend.has_unconsumed_inputs(),
    );
    let post_backend_summary = (
        post_backend.disposition(),
        post_backend.error_kind(),
        post_backend.has_unconsumed_inputs(),
    );
    let pre_inner_summary = (
        pre_inner.disposition(),
        pre_inner.error_kind(),
        pre_inner.has_unconsumed_inputs(),
    );
    let post_inner_summary = (
        post_inner.disposition(),
        post_inner.error_kind(),
        post_inner.has_unconsumed_inputs(),
    );

    // Assert
    assert_eq!(size, std::mem::size_of::<usize>());
    assert!(size < 128);
    assert_eq!(
        pre_cause_summary,
        (
            CredentialStoreDisposition::ValueRefusal,
            LinuxSecretServiceErrorKind::HolderPrincipalUnauthorized,
            true,
        )
    );
    assert_eq!(
        pre_backend_summary,
        (
            CredentialStoreDisposition::PreEffectFailure,
            LinuxSecretServiceErrorKind::BackendFailure,
            true,
        )
    );
    assert_eq!(
        post_backend_summary,
        (
            CredentialStoreDisposition::SettledPostEffectFailure,
            LinuxSecretServiceErrorKind::BackendFailure,
            false,
        )
    );
    assert_eq!(
        pre_inner_summary,
        (
            CredentialStoreDisposition::PreEffectFailure,
            LinuxSecretServiceErrorKind::InnerIdempotencyStore,
            true,
        )
    );
    assert_eq!(
        post_inner_summary,
        (
            CredentialStoreDisposition::AmbiguousInFlightFailure,
            LinuxSecretServiceErrorKind::InnerIdempotencyStore,
            false,
        )
    );
} // infallible_constructors_build_pointer_sized_errors_across_all_five_arms

/// Covers: CR-07, BRANCH-ERROR-TRY-NEW-POST-CUSTODY-WITH-UNCONSUMED-REFUSED
/// Contract: try_new refuses non-empty unconsumed_inputs paired with a post-custody disposition and returns UnconsumedInputsOnPostCustodyDisposition.
/// Arrange: LinuxSecretServiceErrorConstructorParams with SettledPostEffectFailure and non-empty CredentialStoreUnconsumedInputs.
/// Act: invoke LinuxSecretServiceError::try_new.
/// Assert: returns Err(LinuxSecretServiceErrorValidationError::UnconsumedInputsOnPostCustodyDisposition { disposition: SettledPostEffectFailure }).
#[test]
fn try_new_refuses_unconsumed_inputs_on_post_custody_disposition() {
    // Arrange
    let params = build_linux_secret_service_error_constructor_params(
        LinuxSecretServiceErrorConstructorParamsOverrides {
            disposition: Some(CredentialStoreDisposition::SettledPostEffectFailure),
            unconsumed_inputs: Some(build_credential_store_unconsumed_inputs(Default::default())),
            ..Default::default()
        },
    );

    // Act
    let result = LinuxSecretServiceError::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(
            LinuxSecretServiceErrorValidationError::UnconsumedInputsOnPostCustodyDisposition {
                disposition: CredentialStoreDisposition::SettledPostEffectFailure,
            }
        )
    );
} // try_new_refuses_unconsumed_inputs_on_post_custody_disposition

/// Covers: IW-04, BRANCH-ERROR-TRY-NEW-PRE-EFFECT-CAUSE-POST-CUSTODY-REFUSED
/// Contract: try_new refuses pairing a pre-effect-only adapter cause with a post-custody disposition when unconsumed_inputs is empty.
/// Arrange: LinuxSecretServiceErrorConstructorParams with AmbiguousInFlightFailure, empty unconsumed_inputs, and WrappingKeyWidthRejected pre-effect cause.
/// Act: invoke LinuxSecretServiceError::try_new.
/// Assert: returns Err(LinuxSecretServiceErrorValidationError::PostCustodyDispositionOnPreEffectCause { disposition: AmbiguousInFlightFailure, error_kind: WrappingKeyWidthRejected }).
#[test]
fn try_new_refuses_pre_effect_cause_on_post_custody_disposition() {
    // Arrange
    let params = build_linux_secret_service_error_constructor_params(
        LinuxSecretServiceErrorConstructorParamsOverrides {
            disposition: Some(CredentialStoreDisposition::AmbiguousInFlightFailure),
            cause: Some(LinuxSecretServiceCauseInput::PreEffect(
                LinuxSecretServicePreEffectCause::WrappingKeyWidthRejected {
                    width_class: Some(WrappingKeyWidthClass::Bits256),
                },
            )),
            unconsumed_inputs: Some(CredentialStoreUnconsumedInputs::empty()),
            ..Default::default()
        },
    );

    // Act
    let result = LinuxSecretServiceError::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(
            LinuxSecretServiceErrorValidationError::PostCustodyDispositionOnPreEffectCause {
                disposition: CredentialStoreDisposition::AmbiguousInFlightFailure,
                error_kind: LinuxSecretServiceErrorKind::WrappingKeyWidthRejected,
            }
        )
    );
} // try_new_refuses_pre_effect_cause_on_post_custody_disposition

/// Covers: IW-04, CR-07, XA-04@v2, BRANCH-ERROR-TRY-NEW-VALID
/// Contract: try_new admits all five valid (disposition, cause, unconsumed_inputs) combinations and delegates to the matching infallible constructor.
/// Arrange: five valid LinuxSecretServiceErrorConstructorParams covering pre-effect cause, pre-effect backend, post-custody backend, pre-effect inner idempotency, and post-custody inner idempotency.
/// Act: invoke LinuxSecretServiceError::try_new on each params bundle.
/// Assert: every call returns Ok equal to the error produced by the corresponding infallible constructor builder.
#[test]
fn try_new_admits_all_five_valid_arms() {
    // Arrange
    let pre_cause_params = build_linux_secret_service_error_constructor_params(
        LinuxSecretServiceErrorConstructorParamsOverrides {
            disposition: Some(CredentialStoreDisposition::ValueRefusal),
            operation_kind: Some(CredentialStoreOperationKind::StoreWrappingKey),
            cause: Some(LinuxSecretServiceCauseInput::PreEffect(
                LinuxSecretServicePreEffectCause::HolderPrincipalUnauthorized,
            )),
            unconsumed_inputs: Some(build_credential_store_unconsumed_inputs(Default::default())),
        },
    );
    let pre_backend_params = build_linux_secret_service_error_constructor_params(
        LinuxSecretServiceErrorConstructorParamsOverrides {
            disposition: Some(CredentialStoreDisposition::PreEffectFailure),
            operation_kind: Some(CredentialStoreOperationKind::StoreWrappingKey),
            cause: Some(LinuxSecretServiceCauseInput::Backend(
                build_linux_secret_service_backend_failure_detail(Default::default()),
            )),
            unconsumed_inputs: Some(build_credential_store_unconsumed_inputs(Default::default())),
        },
    );
    let post_backend_params = build_linux_secret_service_error_constructor_params(
        LinuxSecretServiceErrorConstructorParamsOverrides {
            disposition: Some(CredentialStoreDisposition::SettledPostEffectFailure),
            operation_kind: Some(CredentialStoreOperationKind::RotateWrappingKey),
            cause: Some(LinuxSecretServiceCauseInput::Backend(
                build_linux_secret_service_backend_failure_detail(Default::default()),
            )),
            unconsumed_inputs: Some(CredentialStoreUnconsumedInputs::empty()),
        },
    );
    let pre_inner_params = build_linux_secret_service_error_constructor_params(
        LinuxSecretServiceErrorConstructorParamsOverrides {
            disposition: Some(CredentialStoreDisposition::PreEffectFailure),
            operation_kind: Some(CredentialStoreOperationKind::StoreWrappingKey),
            cause: Some(LinuxSecretServiceCauseInput::InnerIdempotencyStore(
                Box::new(build_idempotency_store_error(
                    IdempotencyStoreErrorConstructorParamsOverrides {
                        disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
                        ..Default::default()
                    },
                )),
            )),
            unconsumed_inputs: Some(build_credential_store_unconsumed_inputs(Default::default())),
        },
    );
    let post_inner_params = build_linux_secret_service_error_constructor_params(
        LinuxSecretServiceErrorConstructorParamsOverrides {
            disposition: Some(CredentialStoreDisposition::AmbiguousInFlightFailure),
            operation_kind: Some(CredentialStoreOperationKind::FinalizeWrappingKey),
            cause: Some(LinuxSecretServiceCauseInput::InnerIdempotencyStore(
                Box::new(build_idempotency_store_error(
                    IdempotencyStoreErrorConstructorParamsOverrides {
                        disposition: Some(IdempotencyStoreDisposition::AmbiguousInFlightFailure),
                        ..Default::default()
                    },
                )),
            )),
            unconsumed_inputs: Some(CredentialStoreUnconsumedInputs::empty()),
        },
    );

    // Act
    let r_pre_cause = LinuxSecretServiceError::try_new(pre_cause_params);
    let r_pre_backend = LinuxSecretServiceError::try_new(pre_backend_params);
    let r_post_backend = LinuxSecretServiceError::try_new(post_backend_params);
    let r_pre_inner = LinuxSecretServiceError::try_new(pre_inner_params);
    let r_post_inner = LinuxSecretServiceError::try_new(post_inner_params);

    // Assert
    assert_eq!(
        r_pre_cause,
        Ok(build_pre_effect_cause_linux_secret_service_error(
            PreEffectCauseErrorParamsOverrides {
                disposition: Some(PreEffectCredentialStoreDisposition::ValueRefusal),
                ..Default::default()
            }
        ))
    );
    assert_eq!(
        r_pre_backend,
        Ok(build_pre_effect_backend_failure_linux_secret_service_error(
            PreEffectBackendFailureParamsOverrides {
                disposition: Some(PreEffectCredentialStoreDisposition::PreEffectFailure),
                ..Default::default()
            }
        ))
    );
    assert_eq!(
        r_post_backend,
        Ok(
            build_post_custody_backend_failure_linux_secret_service_error(
                PostCustodyBackendFailureParamsOverrides {
                    disposition: Some(
                        PostCustodyCredentialStoreDisposition::SettledPostEffectFailure
                    ),
                    ..Default::default()
                }
            )
        )
    );
    assert_eq!(
        r_pre_inner,
        Ok(
            build_pre_effect_inner_idempotency_linux_secret_service_error(
                PreEffectInnerIdempotencyParamsOverrides::default()
            )
        )
    );
    assert_eq!(
        r_post_inner,
        Ok(
            build_post_custody_inner_idempotency_linux_secret_service_error(
                PostCustodyInnerIdempotencyParamsOverrides::default()
            )
        )
    );
} // try_new_admits_all_five_valid_arms
