//! Unit tests covering [`LaunchdLifecycleError`] verified construction, boundary validation, and inner-error lifts in [`super`].

use filesystem_port::error::{
    FilesystemDisposition, FilesystemErrorOverrides, build_filesystem_error,
};
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreErrorOverrides, build_idempotency_store_error,
};
use lifecycle_port::declaration::{
    SingleUseLifecycleAuthorizationConstructorParamsOverrides,
    build_single_use_lifecycle_authorization_product,
};
use lifecycle_port::error::{LifecycleDisposition, LifecyclePostCustodyDisposition};

use super::{
    FromFilesystemErrorParamsOverrides, FromIdempotencyStoreErrorParamsOverrides,
    LaunchdErrorConstructionError, LaunchdErrorConstructionErrorOverrides,
    LaunchdErrorConstructionReason, LaunchdErrorContextOverrides, LaunchdFailureKind,
    LaunchdLifecycleError, LaunchdLifecycleErrorCause,
    LaunchdLifecycleErrorConstructorParamsOverrides, LaunchdLifecycleErrorSpec,
    LaunchdLifecycleErrorVerifiedParams, LaunchdLifecycleErrorVerifiedParamsOverrides,
    LaunchdLocalFailureDetailOverrides, build_from_filesystem_error_params,
    build_from_idempotency_store_error_params, build_launchd_error_construction_error,
    build_launchd_error_context, build_launchd_lifecycle_error_constructor_params,
    build_launchd_lifecycle_error_verified_params, build_launchd_local_failure_detail,
};

/// Covers: SI-06@v2, IC-03@v2, BRANCH-ERROR-NEW-VERIFIED
/// Contract: LaunchdLifecycleError::new widens PreCustody and PostCustody specs infallibly, preserving unconsumed authorization on PreCustody and omitting it on PostCustody.
/// Arrange: PreCustody verified params with authorization and PostCustody verified params.
/// Act: call LaunchdLifecycleError::new on both specs.
/// Assert: PreCustody preserves disposition and unconsumed authorization; PostCustody widens disposition and has_unconsumed_authorization is false.
#[test]
fn error_new_verified_handles_pre_and_post_custody_specs() {
    // Arrange
    let pre_params = build_launchd_lifecycle_error_verified_params(
        LaunchdLifecycleErrorVerifiedParamsOverrides::default(),
    );
    let post_params = LaunchdLifecycleErrorVerifiedParams {
        spec: LaunchdLifecycleErrorSpec::PostCustody {
            disposition: LifecyclePostCustodyDisposition::SettledPostEffect,
            context: build_launchd_error_context(LaunchdErrorContextOverrides::default()),
            cause: LaunchdLifecycleErrorCause::Local(build_launchd_local_failure_detail(
                LaunchdLocalFailureDetailOverrides::default(),
            )),
        },
    };

    // Act
    let pre_err = LaunchdLifecycleError::new(pre_params);
    let post_err = LaunchdLifecycleError::new(post_params);

    // Assert
    assert_eq!(
        pre_err.disposition(),
        LifecycleDisposition::PreEffectFailure
    );
    assert!(pre_err.has_unconsumed_authorization());
    assert_eq!(
        post_err.disposition(),
        LifecycleDisposition::SettledPostEffectFailure
    );
    assert!(!post_err.has_unconsumed_authorization());
    assert_eq!(post_err.unconsumed_authorization_form(), None);
}

/// Covers: SI-06@v2, IC-03@v2, BRANCH-ERROR-TRY-NEW-POST-CUSTODY-AUTHORIZATION-REFUSED
/// Contract: LaunchdLifecycleError::try_new refuses unconsumed authorization on post-custody dispositions and returns the authorization intact inside LaunchdErrorConstructionError.
/// Arrange: SettledPostEffectFailure and AmbiguousInFlightFailure params each carrying Some(authorization).
/// Act: call LaunchdLifecycleError::try_new on both and extract unconsumed authorizations from the returned errors.
/// Assert: both return Err matching whole expected LaunchdErrorConstructionError and into_unconsumed_authorization recovers the intact product.
#[test]
fn error_try_new_refuses_post_custody_authorization_and_recovers_it() {
    // Arrange
    let settled_params = build_launchd_lifecycle_error_constructor_params(
        LaunchdLifecycleErrorConstructorParamsOverrides {
            disposition: Some(LifecycleDisposition::SettledPostEffectFailure),
            unconsumed_authorization: Some(Some(build_single_use_lifecycle_authorization_product(
                SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
            ))),
            ..Default::default()
        },
    );
    let ambiguous_params = build_launchd_lifecycle_error_constructor_params(
        LaunchdLifecycleErrorConstructorParamsOverrides {
            disposition: Some(LifecycleDisposition::AmbiguousInFlightFailure),
            unconsumed_authorization: Some(Some(build_single_use_lifecycle_authorization_product(
                SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
            ))),
            ..Default::default()
        },
    );
    let expected_settled =
        build_launchd_error_construction_error(LaunchdErrorConstructionErrorOverrides {
            reason: Some(
                LaunchdErrorConstructionReason::PostCustodyAuthorizationForbidden {
                    disposition: LifecyclePostCustodyDisposition::SettledPostEffect,
                },
            ),
            ..Default::default()
        });
    let expected_ambiguous =
        build_launchd_error_construction_error(LaunchdErrorConstructionErrorOverrides {
            reason: Some(
                LaunchdErrorConstructionReason::PostCustodyAuthorizationForbidden {
                    disposition: LifecyclePostCustodyDisposition::AmbiguousInFlight,
                },
            ),
            ..Default::default()
        });
    let expected_auth = build_single_use_lifecycle_authorization_product(
        SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
    );

    // Act
    let settled_result = LaunchdLifecycleError::try_new(settled_params);
    let ambiguous_result = LaunchdLifecycleError::try_new(ambiguous_params);

    // Assert
    assert_eq!(settled_result, Err(expected_settled));
    assert_eq!(ambiguous_result, Err(expected_ambiguous));
    let recovered = settled_result
        .err()
        .and_then(LaunchdErrorConstructionError::into_unconsumed_authorization);
    assert_eq!(recovered, Some(expected_auth));
}

/// Covers: SI-06@v2, IC-03@v2, BRANCH-ERROR-TRY-NEW-VALID
/// Contract: LaunchdLifecycleError::try_new admits pre-custody errors with or without authorization and post-custody errors without authorization.
/// Arrange: ValueRefusal with authorization, PreEffectFailure without authorization, and AmbiguousInFlightFailure without authorization.
/// Act: call LaunchdLifecycleError::try_new on all three.
/// Assert: all three return Ok with exact disposition and authorization presence.
#[test]
fn error_try_new_admits_valid_pre_and_post_custody_combinations()
-> Result<(), LaunchdErrorConstructionError> {
    // Arrange
    let pre_with_auth = build_launchd_lifecycle_error_constructor_params(
        LaunchdLifecycleErrorConstructorParamsOverrides {
            disposition: Some(LifecycleDisposition::ValueRefusal),
            ..Default::default()
        },
    );
    let pre_without_auth = build_launchd_lifecycle_error_constructor_params(
        LaunchdLifecycleErrorConstructorParamsOverrides {
            disposition: Some(LifecycleDisposition::PreEffectFailure),
            unconsumed_authorization: Some(None),
            ..Default::default()
        },
    );
    let post_without_auth = build_launchd_lifecycle_error_constructor_params(
        LaunchdLifecycleErrorConstructorParamsOverrides {
            disposition: Some(LifecycleDisposition::AmbiguousInFlightFailure),
            unconsumed_authorization: Some(None),
            ..Default::default()
        },
    );

    // Act
    let err1 = LaunchdLifecycleError::try_new(pre_with_auth)?;
    let err2 = LaunchdLifecycleError::try_new(pre_without_auth)?;
    let err3 = LaunchdLifecycleError::try_new(post_without_auth)?;

    // Assert
    assert_eq!(err1.disposition(), LifecycleDisposition::ValueRefusal);
    assert!(err1.has_unconsumed_authorization());
    assert_eq!(err2.disposition(), LifecycleDisposition::PreEffectFailure);
    assert!(!err2.has_unconsumed_authorization());
    assert_eq!(
        err3.disposition(),
        LifecycleDisposition::AmbiguousInFlightFailure
    );
    assert!(!err3.has_unconsumed_authorization());
    Ok(())
}

/// Covers: SI-06@v2, IC-03@v2, BRANCH-ERROR-TRY-FROM-FILESYSTEM-ERROR
/// Contract: try_from_filesystem_error maps FilesystemDisposition, preserves inner FilesystemError unchanged, and refuses post-custody authorization while recovering it by move.
/// Arrange: pre-custody FilesystemError with authorization and post-custody FilesystemError with authorization.
/// Act: call LaunchdLifecycleError::try_from_filesystem_error on both.
/// Assert: pre-custody returns Ok preserving FilesystemError unchanged; post-custody returns Err matching whole expected LaunchdErrorConstructionError.
#[test]
fn error_try_from_filesystem_error_preserves_inner_and_enforces_custody()
-> Result<(), LaunchdErrorConstructionError> {
    // Arrange
    let pre_params = build_from_filesystem_error_params(FromFilesystemErrorParamsOverrides {
        error: Some(build_filesystem_error(FilesystemErrorOverrides {
            disposition: Some(FilesystemDisposition::PreEffectFailure),
            ..Default::default()
        })),
        ..Default::default()
    });
    let expected_inner = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::PreEffectFailure),
        ..Default::default()
    });
    let post_params = build_from_filesystem_error_params(FromFilesystemErrorParamsOverrides {
        error: Some(build_filesystem_error(FilesystemErrorOverrides {
            disposition: Some(FilesystemDisposition::AmbiguousInFlightFailure),
            ..Default::default()
        })),
        unconsumed_authorization: Some(Some(build_single_use_lifecycle_authorization_product(
            SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
        ))),
        ..Default::default()
    });
    let expected_refusal =
        build_launchd_error_construction_error(LaunchdErrorConstructionErrorOverrides {
            reason: Some(
                LaunchdErrorConstructionReason::PostCustodyAuthorizationForbidden {
                    disposition: LifecyclePostCustodyDisposition::AmbiguousInFlight,
                },
            ),
            ..Default::default()
        });

    // Act
    let ok_err = LaunchdLifecycleError::try_from_filesystem_error(pre_params)?;
    let refused = LaunchdLifecycleError::try_from_filesystem_error(post_params);

    // Assert
    assert_eq!(ok_err.disposition(), LifecycleDisposition::PreEffectFailure);
    assert_eq!(ok_err.failure_kind(), LaunchdFailureKind::FilesystemInner);
    assert_eq!(ok_err.filesystem_error(), Some(&expected_inner));
    assert!(ok_err.has_unconsumed_authorization());
    assert_eq!(refused, Err(expected_refusal));
    Ok(())
}

/// Covers: SI-06@v2, IC-03@v2, BRANCH-ERROR-TRY-FROM-IDEMPOTENCY-STORE-ERROR
/// Contract: try_from_idempotency_store_error maps IdempotencyStoreDisposition, preserves inner IdempotencyStoreError unchanged, and refuses post-custody authorization while recovering it by move.
/// Arrange: pre-custody IdempotencyStoreError with authorization and post-custody IdempotencyStoreError with authorization.
/// Act: call LaunchdLifecycleError::try_from_idempotency_store_error on both.
/// Assert: pre-custody returns Ok preserving IdempotencyStoreError unchanged; post-custody returns Err matching whole expected LaunchdErrorConstructionError.
#[test]
fn error_try_from_idempotency_store_error_preserves_inner_and_enforces_custody()
-> Result<(), LaunchdErrorConstructionError> {
    // Arrange
    let pre_params =
        build_from_idempotency_store_error_params(FromIdempotencyStoreErrorParamsOverrides {
            error: Some(build_idempotency_store_error(
                IdempotencyStoreErrorOverrides {
                    disposition: Some(IdempotencyStoreDisposition::ValueRefusal),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let expected_inner = build_idempotency_store_error(IdempotencyStoreErrorOverrides {
        disposition: Some(IdempotencyStoreDisposition::ValueRefusal),
        ..Default::default()
    });
    let post_params =
        build_from_idempotency_store_error_params(FromIdempotencyStoreErrorParamsOverrides {
            error: Some(build_idempotency_store_error(
                IdempotencyStoreErrorOverrides {
                    disposition: Some(IdempotencyStoreDisposition::SettledPostEffectFailure),
                    ..Default::default()
                },
            )),
            unconsumed_authorization: Some(Some(build_single_use_lifecycle_authorization_product(
                SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
            ))),
            ..Default::default()
        });
    let expected_refusal =
        build_launchd_error_construction_error(LaunchdErrorConstructionErrorOverrides {
            reason: Some(
                LaunchdErrorConstructionReason::PostCustodyAuthorizationForbidden {
                    disposition: LifecyclePostCustodyDisposition::SettledPostEffect,
                },
            ),
            ..Default::default()
        });

    // Act
    let ok_err = LaunchdLifecycleError::try_from_idempotency_store_error(pre_params)?;
    let refused = LaunchdLifecycleError::try_from_idempotency_store_error(post_params);

    // Assert
    assert_eq!(ok_err.disposition(), LifecycleDisposition::ValueRefusal);
    assert_eq!(
        ok_err.failure_kind(),
        LaunchdFailureKind::IdempotencyStoreInner
    );
    assert_eq!(ok_err.idempotency_store_error(), Some(&expected_inner));
    assert!(ok_err.has_unconsumed_authorization());
    assert_eq!(refused, Err(expected_refusal));
    Ok(())
}
