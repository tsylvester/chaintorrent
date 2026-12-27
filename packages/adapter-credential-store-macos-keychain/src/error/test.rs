//! Unit tests for closed-set identifiers, cause projections, post-custody widening, and `MacosKeychainError` construction.

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use credential_store_port::declaration::{
    CredentialStoreOperationKind, WrappingKeySlotIdConstructorParamsOverrides,
    build_wrapping_key_slot_id,
};
use credential_store_port::error::{
    CredentialStoreDisposition, CredentialStoreUnconsumedInputs,
    CredentialStoreUnconsumedInputsOverrides, PostCustodyCredentialStoreDisposition,
    PreEffectCredentialStoreDisposition, build_credential_store_unconsumed_inputs,
};
use idempotency_store_port::error::{
    IdempotencyStoreErrorOverrides, build_idempotency_store_error,
};

use super::{
    MacosKeychainCause, MacosKeychainCauseKind, MacosKeychainError,
    MacosKeychainErrorConstructorParams, MacosKeychainErrorConstructorParamsOverrides,
    MacosKeychainErrorValidationError, MacosKeychainOsFailureKind,
    MacosKeychainSlotPreconditionKind, PostCustodyMacosKeychainCause,
    PostCustodyMacosKeychainErrorParamsOverrides, PreEffectMacosKeychainErrorParamsOverrides,
    build_macos_keychain_error, build_macos_keychain_error_constructor_params,
    build_post_custody_macos_keychain_error, build_post_custody_macos_keychain_error_params,
    build_pre_effect_macos_keychain_error, build_pre_effect_macos_keychain_error_params,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: IW-04, CR-07, XA-04@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: ALL across MacosKeychainOsFailureKind, MacosKeychainSlotPreconditionKind, and MacosKeychainCauseKind matches BTreeSet iteration order with strictly ascending Ord and tag values.
/// Arrange: ALL slices for all three closed-set identifier enums.
/// Act: collect each ALL slice into a BTreeSet and inspect adjacent Ord and tag comparisons.
/// Assert: each BTreeSet collects to the exact ALL slice and every adjacent pair has strictly ascending Ord and tag values.
#[test]
fn closed_set_identifiers_order_and_btreeset_match_all_and_tags() {
    // Arrange
    let os_all = MacosKeychainOsFailureKind::ALL;
    let slot_all = MacosKeychainSlotPreconditionKind::ALL;
    let cause_all = MacosKeychainCauseKind::ALL;

    // Act
    let os_set: Vec<_> = os_all
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let slot_set: Vec<_> = slot_all
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let cause_set: Vec<_> = cause_all
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(os_set.as_slice(), &os_all);
    assert_eq!(slot_set.as_slice(), &slot_all);
    assert_eq!(cause_set.as_slice(), &cause_all);
    for pair in os_all.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].tag() < pair[1].tag());
    }
    for pair in slot_all.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].tag() < pair[1].tag());
    }
    for pair in cause_all.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].tag() < pair[1].tag());
    }
} // closed_set_identifiers_order_and_btreeset_match_all_and_tags

/// Covers: IW-04, CR-07, XA-04@v2, BRANCH-IDENTIFIER-SPELLING-AND-TAG
/// Contract: every closed variant of MacosKeychainOsFailureKind, MacosKeychainSlotPreconditionKind, and MacosKeychainCauseKind maps to its distinct canonical snake-case name and nonzero tag 1..=N.
/// Arrange: ALL slices for MacosKeychainOsFailureKind, MacosKeychainSlotPreconditionKind, and MacosKeychainCauseKind.
/// Act: project name() and tag() over each ALL slice.
/// Assert: mapped names and tags match the exact canonical spellings and 1..=N ranges for all three enums.
#[test]
fn closed_set_identifiers_map_canonical_names_and_nonzero_tags() {
    // Arrange
    let os_all = MacosKeychainOsFailureKind::ALL;
    let slot_all = MacosKeychainSlotPreconditionKind::ALL;
    let cause_all = MacosKeychainCauseKind::ALL;

    // Act
    let os_names = os_all.map(MacosKeychainOsFailureKind::name);
    let os_tags = os_all.map(MacosKeychainOsFailureKind::tag);
    let slot_names = slot_all.map(MacosKeychainSlotPreconditionKind::name);
    let slot_tags = slot_all.map(MacosKeychainSlotPreconditionKind::tag);
    let cause_names = cause_all.map(MacosKeychainCauseKind::name);
    let cause_tags = cause_all.map(MacosKeychainCauseKind::tag);

    // Assert
    assert_eq!(
        os_names,
        [
            "keychain_locked",
            "access_denied",
            "slot_not_found",
            "duplicate_slot",
            "corrupt_item",
            "deadline_exceeded",
            "backend_unavailable",
            "system_call_failed",
        ]
    );
    assert_eq!(os_tags, [1_u8, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(
        slot_names,
        [
            "unexpected_slot_state",
            "missing_prior_active_slot",
            "missing_active_replacement_slot",
            "wrapping_key_width_mismatch",
            "missing_single_use_wrapping_key",
            "unexpected_single_use_wrapping_key",
        ]
    );
    assert_eq!(slot_tags, [1_u8, 2, 3, 4, 5, 6]);
    assert_eq!(
        cause_names,
        [
            "os_keychain",
            "holder_scope_refused",
            "slot_precondition",
            "idempotency_store",
            "idempotency_primitive",
            "secret_boundary",
            "single_use_boundary",
        ]
    );
    assert_eq!(cause_tags, [1_u8, 2, 3, 4, 5, 6, 7]);
} // closed_set_identifiers_map_canonical_names_and_nonzero_tags

/// Covers: IW-04, CR-07, XA-04@v2, BRANCH-CAUSE-PROJECTIONS
/// Contract: MacosKeychainCause projects exact cause_kind, is_admitted_post_custody, os_failure_kind, os_status_code, target_slot_id, and inner error references across all seven arms.
/// Arrange: one representative MacosKeychainCause for each of the seven arms.
/// Act: invoke all nine projection methods on each arm.
/// Assert: OsKeychain and IdempotencyStore are admitted post-custody while the five local arms are not, and every arm projects its own fields and None for unrelated projections.
#[test]
fn cause_projections_classify_every_arm_without_secret_exposure() {
    // Arrange
    assert_send_sync_static::<MacosKeychainCause>();
    let slot_id =
        build_wrapping_key_slot_id(WrappingKeySlotIdConstructorParamsOverrides::default());
    let os_cause = MacosKeychainCause::OsKeychain {
        kind: MacosKeychainOsFailureKind::AccessDenied,
        os_status_code: Some(-25293),
        target_slot_id: Some(slot_id),
    };
    let holder_cause = MacosKeychainCause::HolderScopeRefused;
    let slot_cause = MacosKeychainCause::SlotPrecondition {
        kind: MacosKeychainSlotPreconditionKind::MissingPriorActiveSlot,
        target_slot_id: slot_id,
    };
    let idem_store_cause = MacosKeychainCause::IdempotencyStore(Box::new(
        build_idempotency_store_error(IdempotencyStoreErrorOverrides::default()),
    ));
    let idem_prim_cause =
        MacosKeychainCause::IdempotencyPrimitive(IdempotencyPrimitiveError::ZeroFencingToken);
    let secret_cause =
        MacosKeychainCause::SecretBoundary(SecretWrapperError::ZeroDeclaredByteLength);
    let single_use_cause =
        MacosKeychainCause::SingleUseBoundary(SingleUseWrapperError::ZeroDeclaredByteLength);

    // Act
    let os_admitted = os_cause.is_admitted_post_custody();
    let holder_admitted = holder_cause.is_admitted_post_custody();
    let slot_admitted = slot_cause.is_admitted_post_custody();
    let idem_store_admitted = idem_store_cause.is_admitted_post_custody();
    let idem_prim_admitted = idem_prim_cause.is_admitted_post_custody();
    let secret_admitted = secret_cause.is_admitted_post_custody();
    let single_use_admitted = single_use_cause.is_admitted_post_custody();

    // Assert
    assert!(os_admitted);
    assert!(!holder_admitted);
    assert!(!slot_admitted);
    assert!(idem_store_admitted);
    assert!(!idem_prim_admitted);
    assert!(!secret_admitted);
    assert!(!single_use_admitted);

    assert_eq!(os_cause.cause_kind(), MacosKeychainCauseKind::OsKeychain);
    assert_eq!(
        os_cause.os_failure_kind(),
        Some(MacosKeychainOsFailureKind::AccessDenied)
    );
    assert_eq!(os_cause.os_status_code(), Some(-25293));
    assert_eq!(os_cause.target_slot_id(), Some(slot_id));
    assert!(os_cause.idempotency_source().is_none());
    assert!(os_cause.idempotency_primitive_source().is_none());
    assert!(os_cause.secret_boundary_source().is_none());
    assert!(os_cause.single_use_boundary_source().is_none());

    assert_eq!(
        holder_cause.cause_kind(),
        MacosKeychainCauseKind::HolderScopeRefused
    );
    assert_eq!(holder_cause.os_failure_kind(), None);
    assert_eq!(holder_cause.os_status_code(), None);
    assert_eq!(holder_cause.target_slot_id(), None);

    assert_eq!(
        slot_cause.cause_kind(),
        MacosKeychainCauseKind::SlotPrecondition
    );
    assert_eq!(slot_cause.os_failure_kind(), None);
    assert_eq!(slot_cause.os_status_code(), None);
    assert_eq!(slot_cause.target_slot_id(), Some(slot_id));

    assert_eq!(
        idem_store_cause.cause_kind(),
        MacosKeychainCauseKind::IdempotencyStore
    );
    assert!(idem_store_cause.idempotency_source().is_some());
    assert_eq!(idem_store_cause.target_slot_id(), None);

    assert_eq!(
        idem_prim_cause.cause_kind(),
        MacosKeychainCauseKind::IdempotencyPrimitive
    );
    assert_eq!(
        idem_prim_cause.idempotency_primitive_source(),
        Some(&IdempotencyPrimitiveError::ZeroFencingToken)
    );

    assert_eq!(
        secret_cause.cause_kind(),
        MacosKeychainCauseKind::SecretBoundary
    );
    assert_eq!(
        secret_cause.secret_boundary_source(),
        Some(&SecretWrapperError::ZeroDeclaredByteLength)
    );

    assert_eq!(
        single_use_cause.cause_kind(),
        MacosKeychainCauseKind::SingleUseBoundary
    );
    assert_eq!(
        single_use_cause.single_use_boundary_source(),
        Some(&SingleUseWrapperError::ZeroDeclaredByteLength)
    );
} // cause_projections_classify_every_arm_without_secret_exposure

/// Covers: IW-04, XA-04@v2, BRANCH-POST-CUSTODY-CAUSE-WIDENING
/// Contract: PostCustodyMacosKeychainCause::into_cause widens both OsKeychain and IdempotencyStore arms losslessly into post-custody-admitted MacosKeychainCause values.
/// Arrange: one PostCustodyMacosKeychainCause::OsKeychain and one PostCustodyMacosKeychainCause::IdempotencyStore.
/// Act: widen both values via into_cause().
/// Assert: both widened causes report is_admitted_post_custody() == true and preserve their exact kind, status code, slot id, or inner IdempotencyStoreError.
#[test]
fn post_custody_cause_widens_losslessly_into_admitted_cause() {
    // Arrange
    assert_send_sync_static::<PostCustodyMacosKeychainCause>();
    let slot_id =
        build_wrapping_key_slot_id(WrappingKeySlotIdConstructorParamsOverrides::default());
    let os_post = PostCustodyMacosKeychainCause::OsKeychain {
        kind: MacosKeychainOsFailureKind::DeadlineExceeded,
        os_status_code: Some(-60005),
        target_slot_id: Some(slot_id),
    };
    let idem_post = PostCustodyMacosKeychainCause::IdempotencyStore(Box::new(
        build_idempotency_store_error(IdempotencyStoreErrorOverrides::default()),
    ));

    // Act
    let widened_os = os_post.into_cause();
    let widened_idem = idem_post.into_cause();

    // Assert
    assert!(widened_os.is_admitted_post_custody());
    assert_eq!(widened_os.cause_kind(), MacosKeychainCauseKind::OsKeychain);
    assert_eq!(
        widened_os.os_failure_kind(),
        Some(MacosKeychainOsFailureKind::DeadlineExceeded)
    );
    assert_eq!(widened_os.os_status_code(), Some(-60005));
    assert_eq!(widened_os.target_slot_id(), Some(slot_id));
    assert!(widened_idem.is_admitted_post_custody());
    assert_eq!(
        widened_idem.cause_kind(),
        MacosKeychainCauseKind::IdempotencyStore
    );
    assert!(widened_idem.idempotency_source().is_some());
} // post_custody_cause_widens_losslessly_into_admitted_cause

/// Covers: IW-04, CR-07, XA-04@v2, BRANCH-ERROR-NEW-PRE-EFFECT
/// Contract: MacosKeychainError::new_pre_effect returns a pointer-sized (< 128 bytes) Send + Sync + 'static error preserving disposition, operation_kind, cause, and unconsumed inputs.
/// Arrange: PreEffectMacosKeychainErrorParams built via test-support builder.
/// Act: construct MacosKeychainError via new_pre_effect and measure size_of::<MacosKeychainError>().
/// Assert: size_of equals size_of::<usize>() and is < 128, disposition is PreEffectFailure, operation_kind is StoreWrappingKey, cause_kind is OsKeychain, and has_unconsumed_inputs is true.
#[test]
fn new_pre_effect_seals_pointer_sized_error_preserving_unconsumed_inputs() {
    // Arrange
    assert_send_sync_static::<MacosKeychainError>();
    let params = build_pre_effect_macos_keychain_error_params(
        PreEffectMacosKeychainErrorParamsOverrides::default(),
    );

    // Act
    let err = MacosKeychainError::new_pre_effect(params);
    let size = std::mem::size_of::<MacosKeychainError>();

    // Assert
    assert_eq!(size, std::mem::size_of::<usize>());
    assert!(size < 128);
    assert_eq!(
        err.disposition(),
        CredentialStoreDisposition::PreEffectFailure
    );
    assert_eq!(
        err.operation_kind(),
        CredentialStoreOperationKind::StoreWrappingKey
    );
    assert_eq!(err.cause_kind(), MacosKeychainCauseKind::OsKeychain);
    assert!(err.has_unconsumed_inputs());
} // new_pre_effect_seals_pointer_sized_error_preserving_unconsumed_inputs

/// Covers: IW-04, XA-04@v2, BRANCH-ERROR-NEW-POST-CUSTODY
/// Contract: MacosKeychainError::new_post_custody widens PostCustodyMacosKeychainCause into a pointer-sized error carrying zero unconsumed-input storage.
/// Arrange: PostCustodyMacosKeychainErrorParams built via test-support builder.
/// Act: construct MacosKeychainError via new_post_custody.
/// Assert: disposition is SettledPostEffectFailure, operation_kind is RotateWrappingKey, cause_kind is OsKeychain, has_unconsumed_inputs is false, and both unconsumed form projections are None.
#[test]
fn new_post_custody_seals_pointer_sized_error_without_unconsumed_storage() {
    // Arrange
    let params = build_post_custody_macos_keychain_error_params(
        PostCustodyMacosKeychainErrorParamsOverrides::default(),
    );

    // Act
    let err = MacosKeychainError::new_post_custody(params);

    // Assert
    assert_eq!(
        err.disposition(),
        CredentialStoreDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        err.operation_kind(),
        CredentialStoreOperationKind::RotateWrappingKey
    );
    assert_eq!(err.cause_kind(), MacosKeychainCauseKind::OsKeychain);
    assert!(!err.has_unconsumed_inputs());
    assert_eq!(err.unconsumed_single_use_form(), None);
    assert_eq!(err.unconsumed_secret_form(), None);
} // new_post_custody_seals_pointer_sized_error_without_unconsumed_storage

/// Covers: IW-04, CR-07, BRANCH-ERROR-TRY-NEW-POST-CUSTODY-WITH-UNCONSUMED-REFUSED
/// Contract: MacosKeychainError::try_new rejects non-empty unconsumed inputs on SettledPostEffectFailure and AmbiguousInFlightFailure with UnconsumedInputsOnPostCustody.
/// Arrange: two MacosKeychainErrorConstructorParams with post-custody dispositions and populated unconsumed inputs.
/// Act: invoke MacosKeychainError::try_new on both parameter sets.
/// Assert: both calls return Err(UnconsumedInputsOnPostCustody { disposition }) matching their respective post-custody dispositions.
#[test]
fn try_new_refuses_unconsumed_inputs_on_post_custody_dispositions() {
    // Arrange
    let settled_params = build_macos_keychain_error_constructor_params(
        MacosKeychainErrorConstructorParamsOverrides {
            disposition: Some(CredentialStoreDisposition::SettledPostEffectFailure),
            unconsumed_inputs: Some(build_credential_store_unconsumed_inputs(
                CredentialStoreUnconsumedInputsOverrides::default(),
            )),
            ..Default::default()
        },
    );
    let ambiguous_params = build_macos_keychain_error_constructor_params(
        MacosKeychainErrorConstructorParamsOverrides {
            disposition: Some(CredentialStoreDisposition::AmbiguousInFlightFailure),
            unconsumed_inputs: Some(build_credential_store_unconsumed_inputs(
                CredentialStoreUnconsumedInputsOverrides::default(),
            )),
            ..Default::default()
        },
    );

    // Act
    let settled_result = MacosKeychainError::try_new(settled_params);
    let ambiguous_result = MacosKeychainError::try_new(ambiguous_params);

    // Assert
    assert_eq!(
        settled_result,
        Err(
            MacosKeychainErrorValidationError::UnconsumedInputsOnPostCustody {
                disposition: CredentialStoreDisposition::SettledPostEffectFailure,
            }
        )
    );
    assert_eq!(
        ambiguous_result,
        Err(
            MacosKeychainErrorValidationError::UnconsumedInputsOnPostCustody {
                disposition: CredentialStoreDisposition::AmbiguousInFlightFailure,
            }
        )
    );
} // try_new_refuses_unconsumed_inputs_on_post_custody_dispositions

/// Covers: IW-04, XA-04@v2, BRANCH-ERROR-TRY-NEW-POST-CUSTODY-LOCAL-PRECONDITION-REFUSED
/// Contract: MacosKeychainError::try_new rejects pairing any post-custody disposition with any of the five local pre-effect causes even when unconsumed_inputs is empty.
/// Arrange: five constructor parameter sets pairing AmbiguousInFlightFailure and empty unconsumed_inputs with HolderScopeRefused, SlotPrecondition, IdempotencyPrimitive, SecretBoundary, and SingleUseBoundary.
/// Act: invoke MacosKeychainError::try_new for each local pre-effect cause.
/// Assert: every call returns Err(PostCustodyDispositionOnLocalPrecondition { disposition: AmbiguousInFlightFailure, cause_kind }) with the exact rejected cause kind.
#[test]
fn try_new_refuses_local_precondition_causes_on_post_custody_dispositions() {
    // Arrange
    let slot_id =
        build_wrapping_key_slot_id(WrappingKeySlotIdConstructorParamsOverrides::default());
    let local_causes = [
        (
            MacosKeychainCause::HolderScopeRefused,
            MacosKeychainCauseKind::HolderScopeRefused,
        ),
        (
            MacosKeychainCause::SlotPrecondition {
                kind: MacosKeychainSlotPreconditionKind::UnexpectedSlotState,
                target_slot_id: slot_id,
            },
            MacosKeychainCauseKind::SlotPrecondition,
        ),
        (
            MacosKeychainCause::IdempotencyPrimitive(IdempotencyPrimitiveError::ZeroFencingToken),
            MacosKeychainCauseKind::IdempotencyPrimitive,
        ),
        (
            MacosKeychainCause::SecretBoundary(SecretWrapperError::ZeroDeclaredByteLength),
            MacosKeychainCauseKind::SecretBoundary,
        ),
        (
            MacosKeychainCause::SingleUseBoundary(SingleUseWrapperError::ZeroDeclaredByteLength),
            MacosKeychainCauseKind::SingleUseBoundary,
        ),
    ];

    // Act
    let results: Vec<_> = local_causes
        .into_iter()
        .map(|(cause, expected_kind)| {
            let outcome = MacosKeychainError::try_new(MacosKeychainErrorConstructorParams {
                disposition: CredentialStoreDisposition::AmbiguousInFlightFailure,
                operation_kind: CredentialStoreOperationKind::FinalizeWrappingKey,
                cause,
                unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
            });
            (outcome, expected_kind)
        })
        .collect();

    // Assert
    for (outcome, expected_kind) in results {
        assert_eq!(
            outcome,
            Err(
                MacosKeychainErrorValidationError::PostCustodyDispositionOnLocalPrecondition {
                    disposition: CredentialStoreDisposition::AmbiguousInFlightFailure,
                    cause_kind: expected_kind,
                }
            )
        );
    }
} // try_new_refuses_local_precondition_causes_on_post_custody_dispositions

/// Covers: IW-04, CR-07, XA-04@v2, BRANCH-ERROR-TRY-NEW-VALID
/// Contract: MacosKeychainError::try_new admits valid pre-effect errors with unconsumed inputs and valid post-custody errors with empty unconsumed inputs and admitted causes, matching the infallible builders.
/// Arrange: valid ValueRefusal pre-effect params with unconsumed inputs and valid SettledPostEffectFailure post-custody params with IdempotencyStore cause and empty unconsumed inputs.
/// Act: construct both errors via MacosKeychainError::try_new and also exercise build_macos_keychain_error fallback on invalid overrides.
/// Assert: both try_new calls succeed with expected disposition, cause_kind, and has_unconsumed_inputs matching their infallible counterparts, and build_macos_keychain_error returns a valid pre-effect fallback on invalid overrides.
#[test]
fn try_new_admits_valid_pre_effect_and_post_custody_combinations() {
    // Arrange
    let pre_params = build_macos_keychain_error_constructor_params(
        MacosKeychainErrorConstructorParamsOverrides {
            disposition: Some(CredentialStoreDisposition::ValueRefusal),
            cause: Some(MacosKeychainCause::HolderScopeRefused),
            unconsumed_inputs: Some(build_credential_store_unconsumed_inputs(
                CredentialStoreUnconsumedInputsOverrides::default(),
            )),
            ..Default::default()
        },
    );
    let post_params = build_macos_keychain_error_constructor_params(
        MacosKeychainErrorConstructorParamsOverrides {
            disposition: Some(CredentialStoreDisposition::SettledPostEffectFailure),
            operation_kind: Some(CredentialStoreOperationKind::RetireWrappingKey),
            cause: Some(MacosKeychainCause::IdempotencyStore(Box::new(
                build_idempotency_store_error(IdempotencyStoreErrorOverrides::default()),
            ))),
            unconsumed_inputs: Some(CredentialStoreUnconsumedInputs::empty()),
        },
    );

    // Act
    let pre_res = MacosKeychainError::try_new(pre_params);
    let post_res = MacosKeychainError::try_new(post_params);
    let fallback_err = build_macos_keychain_error(MacosKeychainErrorConstructorParamsOverrides {
        disposition: Some(CredentialStoreDisposition::AmbiguousInFlightFailure),
        cause: Some(MacosKeychainCause::HolderScopeRefused),
        ..Default::default()
    });
    let expected_pre =
        build_pre_effect_macos_keychain_error(PreEffectMacosKeychainErrorParamsOverrides {
            disposition: Some(PreEffectCredentialStoreDisposition::ValueRefusal),
            cause: Some(MacosKeychainCause::HolderScopeRefused),
            ..Default::default()
        });
    let expected_post =
        build_post_custody_macos_keychain_error(PostCustodyMacosKeychainErrorParamsOverrides {
            disposition: Some(PostCustodyCredentialStoreDisposition::SettledPostEffectFailure),
            operation_kind: Some(CredentialStoreOperationKind::RetireWrappingKey),
            cause: Some(PostCustodyMacosKeychainCause::IdempotencyStore(Box::new(
                build_idempotency_store_error(IdempotencyStoreErrorOverrides::default()),
            ))),
        });

    // Assert
    assert_eq!(pre_res, Ok(expected_pre));
    assert_eq!(post_res, Ok(expected_post));
    assert_eq!(
        fallback_err.disposition(),
        CredentialStoreDisposition::PreEffectFailure
    );
    assert!(!fallback_err.has_unconsumed_inputs());
} // try_new_admits_valid_pre_effect_and_post_custody_combinations
