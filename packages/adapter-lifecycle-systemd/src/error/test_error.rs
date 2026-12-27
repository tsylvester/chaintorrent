//! Unit tests for `SystemdLifecycleError` construction, refusal recovery, projections, inner-source downcasting, single-use extraction, `LifecycleError` conversion, outer equality, secret-free diagnostics, and `Error::source` in [`super`].

use std::error::Error;

use filesystem_port::error::{
    FilesystemError, FilesystemErrorNewParams, FilesystemPreCustodyDisposition,
    FilesystemStageErrorContextOverrides, FilesystemTypedFailure, SyntheticFilesystemMemberError,
    SyntheticFilesystemMemberErrorOverrides, build_filesystem_stage_error_context,
    build_synthetic_filesystem_member_error,
};
use idempotency_store_port::declaration::IdempotencyStoreOperationKind;
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition, PreCustodyMemberErrorParams,
    SampleIdempotencyMemberError, SampleIdempotencyMemberErrorOverrides,
    build_sample_idempotency_member_error,
};
use lifecycle_port::declaration::{
    LIFECYCLE_CONFIRMATION_NONCE_BYTES, LifecycleAuthorizationViewOverrides,
    LifecycleDeclarationError, LifecycleHostPlatform, LifecycleIdentifier, LifecycleOperationKind,
    SingleUseLifecycleAuthorizationConstructorParamsOverrides,
    SingleUseLifecycleAuthorizationProduct, build_lifecycle_authorization_view,
    build_single_use_lifecycle_authorization_product,
};
use lifecycle_port::error::{
    LifecycleDisposition, LifecyclePostCustodyDisposition, LifecyclePreCustodyDisposition,
};

use super::{
    SystemdLifecycleCauseKind, SystemdLifecycleError, SystemdLifecycleErrorCause,
    SystemdLifecycleErrorCauseRef, SystemdLifecycleErrorConstructionError,
    SystemdLifecycleErrorConstructorParams, SystemdLifecycleErrorConstructorParamsOverrides,
    SystemdLifecycleErrorContextParamsOverrides, SystemdLifecycleErrorIdentifierError,
    SystemdLifecycleErrorSpec, SystemdLifecycleErrorSplit, SystemdLifecycleErrorVerifiedParams,
    SystemdSupervisorFailureParamsOverrides, build_systemd_lifecycle_error,
    build_systemd_lifecycle_error_constructor_params, build_systemd_lifecycle_error_context,
    build_systemd_supervisor_failure,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

fn build_auth_with_nonce(
    nonce: [u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES],
) -> SingleUseLifecycleAuthorizationProduct {
    build_single_use_lifecycle_authorization_product(
        SingleUseLifecycleAuthorizationConstructorParamsOverrides {
            view: Some(build_lifecycle_authorization_view(
                LifecycleAuthorizationViewOverrides {
                    confirmation_nonce: Some(nonce),
                    ..LifecycleAuthorizationViewOverrides::default()
                },
            )),
            ..SingleUseLifecycleAuthorizationConstructorParamsOverrides::default()
        },
    )
}

/// Covers: SI-06@v2, IC-03@v2, BRANCH-ERROR-NEW-PRE-CUSTODY, BRANCH-ERROR-NEW-POST-CUSTODY
/// Contract: SystemdLifecycleError::new widens PreCustody and PostCustody specs into sealed Send + Sync + 'static errors preserving optional pre-custody authorization and clearing post-custody authorization.
/// Arrange: default single-use authorization, context, and supervisor failure for PreCustody(ValueRefusal) and PostCustody(AmbiguousInFlight).
/// Act: construct both errors via SystemdLifecycleError::new and verify Send + Sync + 'static bounds.
/// Assert: PreCustody retains ValueRefusal and authorization form; PostCustody holds AmbiguousInFlightFailure with no authorization.
#[test]
fn new_pre_custody_and_post_custody_construction() {
    // Arrange
    let auth = build_single_use_lifecycle_authorization_product(
        SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
    );
    let expected_form = auth.form_descriptor();

    // Act
    assert_send_sync_static::<SystemdLifecycleError>();
    assert_send_sync_static::<SystemdLifecycleErrorIdentifierError>();
    assert_send_sync_static::<SystemdLifecycleErrorCause>();
    assert_send_sync_static::<SystemdLifecycleErrorConstructionError>();

    let pre = SystemdLifecycleError::new(SystemdLifecycleErrorVerifiedParams {
        spec: SystemdLifecycleErrorSpec::PreCustody {
            disposition: LifecyclePreCustodyDisposition::ValueRefusal,
            context: build_systemd_lifecycle_error_context(
                SystemdLifecycleErrorContextParamsOverrides::default(),
            ),
            cause: SystemdLifecycleErrorCause::Supervisor(build_systemd_supervisor_failure(
                SystemdSupervisorFailureParamsOverrides::default(),
            )),
            unconsumed_authorization: Some(auth),
        },
    });
    let post = SystemdLifecycleError::new(SystemdLifecycleErrorVerifiedParams {
        spec: SystemdLifecycleErrorSpec::PostCustody {
            disposition: LifecyclePostCustodyDisposition::AmbiguousInFlight,
            context: build_systemd_lifecycle_error_context(
                SystemdLifecycleErrorContextParamsOverrides::default(),
            ),
            cause: SystemdLifecycleErrorCause::Supervisor(build_systemd_supervisor_failure(
                SystemdSupervisorFailureParamsOverrides::default(),
            )),
        },
    });

    // Assert
    assert_eq!(pre.disposition(), LifecycleDisposition::ValueRefusal);
    assert!(pre.has_unconsumed_authorization());
    assert_eq!(pre.unconsumed_authorization_form(), Some(expected_form));
    assert_eq!(
        post.disposition(),
        LifecycleDisposition::AmbiguousInFlightFailure
    );
    assert!(!post.has_unconsumed_authorization());
    assert_eq!(post.unconsumed_authorization_form(), None);
} // new_pre_custody_and_post_custody_construction

/// Covers: SI-06@v2, IC-03@v2, XA-04, BRANCH-ERROR-TRY-NEW-POST-CUSTODY-AUTHORIZATION-REFUSED, BRANCH-ERROR-TRY-NEW-VALID, BRANCH-CONSTRUCTION-ERROR-RECOVERY-AND-DIAGNOSTICS
/// Contract: SystemdLifecycleError::try_new refuses post-custody authorization attachment with secret-free SystemdLifecycleErrorConstructionError returning the authorization by move, and admits valid pre-custody and unattached post-custody params.
/// Arrange: single-use authorization with sentinel nonce bytes, post-custody and pre-custody constructor params.
/// Act: invoke try_new on refused post-custody params, inspect diagnostics and equality, recover authorization via into_unconsumed_authorization, and invoke try_new on valid pre-custody and post-custody params.
/// Assert: refusal reports SettledPostEffect, exact form descriptor, None source, secret-free Debug/Display, whole-error equality, intact recovered authorization, and valid calls return Ok with expected authorization presence.
#[test]
fn try_new_refuses_post_custody_with_authorization_and_preserves_move_custody() {
    // Arrange
    let sentinel_nonce = [0xD7_u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES];
    let auth = build_auth_with_nonce(sentinel_nonce);
    let expected_auth = build_auth_with_nonce(sentinel_nonce);
    let expected_form = auth.form_descriptor();

    // Act
    let rejected = SystemdLifecycleError::try_new(SystemdLifecycleErrorConstructorParams {
        disposition: LifecycleDisposition::SettledPostEffectFailure,
        context: build_systemd_lifecycle_error_context(
            SystemdLifecycleErrorContextParamsOverrides::default(),
        ),
        cause: SystemdLifecycleErrorCause::Supervisor(build_systemd_supervisor_failure(
            SystemdSupervisorFailureParamsOverrides::default(),
        )),
        unconsumed_authorization: Some(auth),
    })
    .expect_err("post-custody disposition carrying authorization must be refused");

    let equal_rejected = SystemdLifecycleError::try_new(SystemdLifecycleErrorConstructorParams {
        disposition: LifecycleDisposition::SettledPostEffectFailure,
        context: build_systemd_lifecycle_error_context(
            SystemdLifecycleErrorContextParamsOverrides::default(),
        ),
        cause: SystemdLifecycleErrorCause::Supervisor(build_systemd_supervisor_failure(
            SystemdSupervisorFailureParamsOverrides::default(),
        )),
        unconsumed_authorization: Some(build_auth_with_nonce(sentinel_nonce)),
    })
    .expect_err("second post-custody refusal must fail identically");

    // Assert
    assert_eq!(
        rejected.disposition(),
        LifecyclePostCustodyDisposition::SettledPostEffect
    );
    assert_eq!(rejected.unconsumed_authorization_form(), expected_form);
    assert!(rejected.source().is_none());

    let debug_text = format!("{rejected:?}");
    let display_text = rejected.to_string();
    assert!(display_text.contains("settled_post_effect_failure"));
    assert!(display_text.contains(expected_form.authorization_kind.name()));
    assert!(!debug_text.contains("215, 215, 215"));
    assert!(!display_text.contains("d7d7d7"));
    assert_eq!(rejected, equal_rejected);

    let recovered = rejected.into_unconsumed_authorization();
    assert_eq!(recovered, expected_auth);

    let valid_pre = SystemdLifecycleError::try_new(SystemdLifecycleErrorConstructorParams {
        disposition: LifecycleDisposition::PreEffectFailure,
        context: build_systemd_lifecycle_error_context(
            SystemdLifecycleErrorContextParamsOverrides::default(),
        ),
        cause: SystemdLifecycleErrorCause::Supervisor(build_systemd_supervisor_failure(
            SystemdSupervisorFailureParamsOverrides::default(),
        )),
        unconsumed_authorization: Some(recovered),
    })
    .expect("pre-custody disposition with authorization must succeed");
    assert!(valid_pre.has_unconsumed_authorization());

    let valid_post_none = SystemdLifecycleError::try_new(SystemdLifecycleErrorConstructorParams {
        disposition: LifecycleDisposition::AmbiguousInFlightFailure,
        context: build_systemd_lifecycle_error_context(
            SystemdLifecycleErrorContextParamsOverrides::default(),
        ),
        cause: SystemdLifecycleErrorCause::Supervisor(build_systemd_supervisor_failure(
            SystemdSupervisorFailureParamsOverrides::default(),
        )),
        unconsumed_authorization: None,
    })
    .expect("post-custody disposition without authorization must succeed");
    assert!(!valid_post_none.has_unconsumed_authorization());
} // try_new_refuses_post_custody_with_authorization_and_preserves_move_custody

/// Covers: XA-04, BRANCH-ERROR-PROJECTIONS, BRANCH-ERROR-DOWNCAST-INNER-FILESYSTEM-MATCH, BRANCH-ERROR-DOWNCAST-INNER-FILESYSTEM-NONE, BRANCH-ERROR-DOWNCAST-INNER-IDEMPOTENCY-STORE-MATCH, BRANCH-ERROR-DOWNCAST-INNER-IDEMPOTENCY-STORE-NONE, BRANCH-ERROR-STD-SOURCE-SUPERVISOR-NONE, BRANCH-ERROR-STD-SOURCE-INNER-DELEGATE
/// Contract: non-consuming projections expose sealed identity/context/cause/authorization metadata, inner-source downcasting matches concrete inner errors and returns None on mismatch/other causes, and Error::source returns None for Supervisor and delegates unchanged for inner errors.
/// Arrange: four SystemdLifecycleError instances covering Supervisor, Filesystem (with SyntheticFilesystemMemberError), IdempotencyStore (with SampleIdempotencyMemberError), and Declaration causes.
/// Act: query all projections, downcast inner filesystem and idempotency-store member sources for matching and mismatched types, and inspect Error::source.
/// Assert: all projections match exact values, matching inner downcasts equal the whole expected member errors, mismatched/non-matching downcasts return None, Supervisor source is None, and inner sources downcast to FilesystemError, IdempotencyStoreError, and LifecycleDeclarationError.
#[test]
fn projections_inner_source_downcasting_and_std_source() {
    // Arrange
    let sup_err =
        build_systemd_lifecycle_error(SystemdLifecycleErrorConstructorParamsOverrides::default());
    let synthetic_fs =
        build_synthetic_filesystem_member_error(SyntheticFilesystemMemberErrorOverrides {
            code: Some(42),
            ..SyntheticFilesystemMemberErrorOverrides::default()
        });
    let fs_error = FilesystemError::new(FilesystemErrorNewParams {
        stage_context: build_filesystem_stage_error_context(
            FilesystemStageErrorContextOverrides::default(),
        ),
        failure: FilesystemTypedFailure::PreCustodyMember {
            disposition: FilesystemPreCustodyDisposition::PreEffectFailure,
            source: Box::new(synthetic_fs.clone()),
            optional_recovered_inputs: None,
        },
    });
    let systemd_fs_err =
        build_systemd_lifecycle_error(SystemdLifecycleErrorConstructorParamsOverrides {
            cause: Some(SystemdLifecycleErrorCause::Filesystem(Box::new(fs_error))),
            ..SystemdLifecycleErrorConstructorParamsOverrides::default()
        });
    let sample_store =
        build_sample_idempotency_member_error(SampleIdempotencyMemberErrorOverrides::default());
    let store_error = IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
        disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
        operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
        member_identifier: None,
        source: Box::new(sample_store.clone()),
        unconsumed_single_use_slots: Vec::new(),
    });
    let systemd_store_err =
        build_systemd_lifecycle_error(SystemdLifecycleErrorConstructorParamsOverrides {
            cause: Some(SystemdLifecycleErrorCause::IdempotencyStore(Box::new(
                store_error,
            ))),
            ..SystemdLifecycleErrorConstructorParamsOverrides::default()
        });
    let systemd_decl_err =
        build_systemd_lifecycle_error(SystemdLifecycleErrorConstructorParamsOverrides {
            cause: Some(SystemdLifecycleErrorCause::Declaration(Box::new(
                LifecycleDeclarationError::EmptyProductEncoding,
            ))),
            ..SystemdLifecycleErrorConstructorParamsOverrides::default()
        });

    // Act
    let fs_match =
        systemd_fs_err.downcast_inner_filesystem_member_source::<SyntheticFilesystemMemberError>();
    let fs_mismatch =
        systemd_fs_err.downcast_inner_filesystem_member_source::<SampleIdempotencyMemberError>();
    let store_match = systemd_store_err
        .downcast_inner_idempotency_store_member_source::<SampleIdempotencyMemberError>();
    let store_mismatch = systemd_store_err
        .downcast_inner_idempotency_store_member_source::<SyntheticFilesystemMemberError>();

    // Assert
    assert_eq!(sup_err.member_identifier(), LifecycleIdentifier::Systemd);
    assert_eq!(sup_err.host_platform(), LifecycleHostPlatform::Linux);
    assert_eq!(sup_err.operation(), LifecycleOperationKind::StartService);
    assert_eq!(sup_err.cause_kind(), SystemdLifecycleCauseKind::Supervisor);
    assert!(matches!(
        sup_err.cause(),
        SystemdLifecycleErrorCauseRef::Supervisor(_)
    ));
    assert!(sup_err.supervisor_failure().is_some());
    assert!(sup_err.filesystem_error().is_none());
    assert!(sup_err.idempotency_store_error().is_none());
    assert!(sup_err.declaration_error().is_none());
    assert!(sup_err.unconsumed_authorization().is_some());
    assert_eq!(
        sup_err.context().member_identifier(),
        LifecycleIdentifier::Systemd
    );
    assert!(sup_err.source().is_none());
    assert!(
        sup_err
            .downcast_inner_filesystem_member_source::<SyntheticFilesystemMemberError>()
            .is_none()
    );
    assert!(
        sup_err
            .downcast_inner_idempotency_store_member_source::<SampleIdempotencyMemberError>()
            .is_none()
    );

    assert!(systemd_fs_err.filesystem_error().is_some());
    assert_eq!(fs_match, Some(&synthetic_fs));
    assert!(fs_mismatch.is_none());
    assert!(
        systemd_fs_err
            .source()
            .and_then(|src| src.downcast_ref::<FilesystemError>())
            .is_some()
    );

    assert!(systemd_store_err.idempotency_store_error().is_some());
    assert_eq!(store_match, Some(&sample_store));
    assert!(store_mismatch.is_none());
    assert!(
        systemd_store_err
            .source()
            .and_then(|src| src.downcast_ref::<IdempotencyStoreError>())
            .is_some()
    );

    assert_eq!(
        systemd_decl_err.declaration_error(),
        Some(&LifecycleDeclarationError::EmptyProductEncoding)
    );
    assert!(
        systemd_decl_err
            .source()
            .and_then(|src| src.downcast_ref::<LifecycleDeclarationError>())
            .is_some()
    );
} // projections_inner_source_downcasting_and_std_source

/// Covers: SI-06@v2, IC-03@v2, XA-04, BRANCH-ERROR-EXTRACT-UNCONSUMED-AUTHORIZATION, BRANCH-ERROR-SPLIT-UNCONSUMED-AUTHORIZATION, BRANCH-ERROR-INTO-LIFECYCLE-ERROR-PRE-CUSTODY, BRANCH-ERROR-INTO-LIFECYCLE-ERROR-POST-CUSTODY
/// Contract: into_unconsumed_authorization moves out Some or None authorization, split_unconsumed_authorization separates authorization from the retained error, and into_lifecycle_error hoists pre-custody authorization onto LifecycleError while keeping SystemdLifecycleError downcastable on both pre-custody and post-custody errors.
/// Arrange: pre-custody SystemdLifecycleError instances with a known nonce authorization and a post-custody AmbiguousInFlightFailure instance.
/// Act: invoke into_unconsumed_authorization, split_unconsumed_authorization, and into_lifecycle_error on pre-custody and post-custody errors.
/// Assert: extracted authorizations match the expected product, empty extraction returns None, split clears the retained error's authorization, pre-custody LifecycleError hoists authorization and downcasts to cleared SystemdLifecycleError, and post-custody LifecycleError has no authorization and downcasts to SystemdLifecycleError.
#[test]
fn extract_split_and_into_lifecycle_error() {
    // Arrange
    let nonce = [0x5A_u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES];
    let expected_auth = build_auth_with_nonce(nonce);
    let err_for_extract =
        build_systemd_lifecycle_error(SystemdLifecycleErrorConstructorParamsOverrides {
            unconsumed_authorization: Some(Some(build_auth_with_nonce(nonce))),
            ..SystemdLifecycleErrorConstructorParamsOverrides::default()
        });
    let err_for_split =
        build_systemd_lifecycle_error(SystemdLifecycleErrorConstructorParamsOverrides {
            unconsumed_authorization: Some(Some(build_auth_with_nonce(nonce))),
            ..SystemdLifecycleErrorConstructorParamsOverrides::default()
        });
    let pre_for_lifecycle =
        build_systemd_lifecycle_error(SystemdLifecycleErrorConstructorParamsOverrides {
            disposition: Some(LifecycleDisposition::PreEffectFailure),
            unconsumed_authorization: Some(Some(build_auth_with_nonce(nonce))),
            ..SystemdLifecycleErrorConstructorParamsOverrides::default()
        });
    let post_for_lifecycle =
        build_systemd_lifecycle_error(SystemdLifecycleErrorConstructorParamsOverrides {
            disposition: Some(LifecycleDisposition::AmbiguousInFlightFailure),
            ..SystemdLifecycleErrorConstructorParamsOverrides::default()
        });

    // Act
    let extracted_some = err_for_extract.into_unconsumed_authorization();
    let SystemdLifecycleErrorSplit {
        error_without_authorization,
        unconsumed_authorization,
    } = err_for_split.split_unconsumed_authorization();
    let lifecycle_pre = pre_for_lifecycle.into_lifecycle_error();
    let lifecycle_post = post_for_lifecycle.into_lifecycle_error();

    // Assert
    assert_eq!(extracted_some, Some(expected_auth));
    assert!(!error_without_authorization.has_unconsumed_authorization());
    assert!(unconsumed_authorization.is_some());
    assert!(
        error_without_authorization
            .into_unconsumed_authorization()
            .is_none()
    );

    assert_eq!(
        lifecycle_pre.disposition(),
        LifecycleDisposition::PreEffectFailure
    );
    assert!(lifecycle_pre.has_unconsumed_authorization());
    let inner_pre = lifecycle_pre
        .downcast_member_source::<SystemdLifecycleError>()
        .expect("LifecycleError must downcast to SystemdLifecycleError");
    assert!(!inner_pre.has_unconsumed_authorization());
    let extracted_from_lifecycle = lifecycle_pre
        .into_unconsumed_authorization()
        .expect("pre-custody LifecycleError must return unconsumed authorization");
    assert_eq!(extracted_from_lifecycle, build_auth_with_nonce(nonce));

    assert_eq!(
        lifecycle_post.disposition(),
        LifecycleDisposition::AmbiguousInFlightFailure
    );
    assert!(!lifecycle_post.has_unconsumed_authorization());
    assert!(
        lifecycle_post
            .downcast_member_source::<SystemdLifecycleError>()
            .is_some()
    );
} // extract_split_and_into_lifecycle_error

/// Covers: XA-04, BRANCH-ERROR-OUTER-EQUALITY, BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE
/// Contract: PartialEq compares disposition, context, cause, and authorization equality on SystemdLifecycleError, SystemdLifecycleErrorConstructorParams, and SystemdLifecycleErrorSplit, while Debug and Display emit canonical form descriptors with zero raw nonce bytes.
/// Arrange: matching and distinct-nonce SystemdLifecycleError values, matching constructor params, and split outputs.
/// Act: compare values via PartialEq and format Debug and Display outputs.
/// Assert: matching values compare equal, distinct nonces compare unequal, Debug exposes only unconsumed_authorization_form, Display contains canonical member/platform/disposition/authorization fields (both Some and none) and excludes raw nonce bytes.
#[test]
fn outer_equality_and_secret_free_debug_display() {
    // Arrange
    let nonce_a = [0xA1_u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES];
    let nonce_b = [0xB2_u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES];
    let err_a1 = build_systemd_lifecycle_error(SystemdLifecycleErrorConstructorParamsOverrides {
        unconsumed_authorization: Some(Some(build_auth_with_nonce(nonce_a))),
        ..SystemdLifecycleErrorConstructorParamsOverrides::default()
    });
    let err_a2 = build_systemd_lifecycle_error(SystemdLifecycleErrorConstructorParamsOverrides {
        unconsumed_authorization: Some(Some(build_auth_with_nonce(nonce_a))),
        ..SystemdLifecycleErrorConstructorParamsOverrides::default()
    });
    let err_b = build_systemd_lifecycle_error(SystemdLifecycleErrorConstructorParamsOverrides {
        unconsumed_authorization: Some(Some(build_auth_with_nonce(nonce_b))),
        ..SystemdLifecycleErrorConstructorParamsOverrides::default()
    });
    let params_1 = build_systemd_lifecycle_error_constructor_params(
        SystemdLifecycleErrorConstructorParamsOverrides::default(),
    );
    let params_2 = build_systemd_lifecycle_error_constructor_params(
        SystemdLifecycleErrorConstructorParamsOverrides::default(),
    );

    // Act
    let eq_a = err_a1 == err_a2;
    let ne_ab = err_a1 != err_b;
    let params_debug = format!("{params_1:?}");
    let split_1 = err_a1.split_unconsumed_authorization();
    let split_2 = err_a2.split_unconsumed_authorization();
    let split_debug = format!("{split_1:?}");
    let debug_text = format!("{err_b:?}");
    let display_text = err_b.to_string();
    let display_none_text = split_1.error_without_authorization.to_string();

    // Assert
    assert!(eq_a);
    assert!(ne_ab);
    assert_eq!(params_1, params_2);
    assert!(params_debug.contains("unconsumed_authorization_form"));
    assert_eq!(split_1, split_2);
    assert!(split_debug.contains("unconsumed_authorization_form"));
    assert!(debug_text.contains("unconsumed_authorization_form"));
    assert!(display_text.contains("member=systemd"));
    assert!(display_text.contains("platform=linux"));
    assert!(display_text.contains("disposition=pre_effect_failure"));
    assert!(display_text.contains("unconsumed_authorization="));
    assert!(display_none_text.contains("unconsumed_authorization=none"));
    assert!(!debug_text.contains("178, 178, 178"));
    assert!(!display_text.contains("b2b2b2"));
} // outer_equality_and_secret_free_debug_display
