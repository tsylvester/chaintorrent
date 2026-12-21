//! Unit tests covering transient retry exhaustion/unpermitted class, repointed overrides, and healthy/recovered six-root synthesis with bounded call history on `PlatformPathsPortSubstitute::discover` for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU8;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, build_execution_stage_idempotency_key,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
    PrincipalIdView, ProtocolBytes64PrincipalViewOverrides, build_principal_id,
    build_protocol_bytes64_principal_view,
};

use crate::declaration::{
    HostTargetFormDescriptor, HostTargetSpecOverrides, MIN_STORE_ROOT_PATH_BYTES, PathSyntaxKind,
    PlatformPathsCallBoundsConstructorParamsOverrides, PlatformPathsIdentifier,
    PlatformPathsMemberDeclarationConstructorParamsOverrides,
    PlatformPathsPlanParametersConstructorParamsOverrides, PlatformPathsTransientFailureClass,
    PrincipalPermissionScope, ST02_STORE_ROOT_COUNT, StoreRootKind, build_host_target_spec,
    build_platform_paths_call_bounds, build_platform_paths_member_declaration,
    build_platform_paths_plan_parameters,
};
use crate::error::{
    PlatformPathsDisposition, PlatformPathsErrorCause,
    PlatformPathsErrorConstructorParamsOverrides, PlatformPathsFailedCapability,
    PlatformPathsFailureContextOverrides, PlatformPathsRecoveryAction, build_platform_paths_error,
    build_platform_paths_failure_context,
};
use crate::port::{
    DiscoveredPlatformPathsReceiptParamsOverrides, HostTargetProductConstructorParamsOverrides,
    IPlatformPathsPort, PlatformPathsDiscoveryInputOverrides, PlatformPathsInvocationEnvelope,
    PlatformPathsPortParamsOverrides, PlatformPathsPortPayloadOverrides,
    PlatformPathsPortProductError, build_discovered_platform_paths_receipt_params,
    build_host_target_product, build_platform_paths_discovery_input,
    build_platform_paths_port_params, build_platform_paths_port_payload,
};

use super::interface::{
    MAX_SUBSTITUTE_RECORDED_CALLS, PlatformPathsSubstituteLayoutProfile,
    PlatformPathsSubstituteMemberError, PlatformPathsSubstituteServiceState,
};
use super::mock::{
    PlatformPathsPortSubstituteConstructorParamsOverrides, SetRepointedStoreRootsParamsOverrides,
    build_platform_paths_port_substitute, build_set_repointed_store_roots_params,
};
use super::test_harness::poll_ready;

/// Covers: SI-03, BRANCH-DISCOVER-TRANSIENT-RETRY-EXHAUSTED-OR-UNPERMITTED
/// Contract: discover exhausts permitted retries when remaining_failures >= 1 + max_retry_attempts (decrementing quota to Healthy or reduced NonZeroU8) and restricts attempts to 1 when failure_class is absent from retryable_transient_failures.
/// Arrange: (a) substitute with max_retry_attempts == 1 and remaining_failures == 3 (retains 1 remaining after 2 attempts), and (b) substitute whose call_bounds omit PlatformDirectoryApiTemporarilyUnavailable failing in 1 attempt and transitioning remaining_failures 1 -> Healthy.
/// Act: poll IPlatformPathsPort::discover across both scenarios.
/// Assert: exhausted call equals the expected PreEffectFailure outer error downcasting to TransientDiscoveryExhausted { attempts_made: 2 } with empty single-use recovery, reduces quota to 1, and records 2 lookup attempts; unpermitted-class call equals the expected PreEffectFailure outer error downcasting to TransientDiscoveryExhausted { attempts_made: 1 } with empty single-use recovery, transitions remaining_failures 1 -> Healthy, and records 1 lookup attempt.
#[test]
fn discover_handles_transient_retry_exhaustion_quota_decrement_and_unpermitted_class() {
    // Arrange
    let bounds =
        build_platform_paths_call_bounds(PlatformPathsCallBoundsConstructorParamsOverrides {
            max_retry_attempts: Some(1_u8),
            retry_base_backoff_millis: Some(50_u64),
            retryable_transient_failures: Some(BTreeSet::from([
                PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy,
            ])),
            ..Default::default()
        });
    let sub_exhausted = build_platform_paths_port_substitute(
        PlatformPathsPortSubstituteConstructorParamsOverrides {
            call_bounds: Some(bounds.clone()),
            initial_service_state: Some(PlatformPathsSubstituteServiceState::TransientFailures {
                failure_class: PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy,
                remaining_failures: NonZeroU8::new(3_u8).unwrap(),
            }),
            ..Default::default()
        },
    );
    let sub_unpermitted = build_platform_paths_port_substitute(
        PlatformPathsPortSubstituteConstructorParamsOverrides {
            call_bounds: Some(bounds),
            initial_service_state: Some(PlatformPathsSubstituteServiceState::TransientFailures {
                failure_class:
                    PlatformPathsTransientFailureClass::PlatformDirectoryApiTemporarilyUnavailable,
                remaining_failures: NonZeroU8::MIN,
            }),
            ..Default::default()
        },
    );
    let params = build_platform_paths_port_params(Default::default());
    let payload = build_platform_paths_port_payload(Default::default());
    let expected_exhausted_member =
        PlatformPathsSubstituteMemberError::TransientDiscoveryExhausted {
            member: PlatformPathsIdentifier::Linux,
            failure_class: PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy,
            attempts_made: 2_u8,
        };
    let expected_unpermitted_member =
        PlatformPathsSubstituteMemberError::TransientDiscoveryExhausted {
            member: PlatformPathsIdentifier::Linux,
            failure_class:
                PlatformPathsTransientFailureClass::PlatformDirectoryApiTemporarilyUnavailable,
            attempts_made: 1_u8,
        };
    let expected_context =
        build_platform_paths_failure_context(PlatformPathsFailureContextOverrides {
            execution_key: Some(Some(payload.execution_key)),
            member: Some(Some(PlatformPathsIdentifier::Linux)),
            principal_form: Some(Some(payload.input_forms().holder_principal)),
            store_root: Some(None),
            failed_capability: Some(PlatformPathsFailedCapability::OsDirectoryDiscoveryBoundary),
            recovery_action: Some(PlatformPathsRecoveryAction::RetryDiscoveryOrRunRepair),
        });
    let expected_exhausted_outer =
        build_platform_paths_error(PlatformPathsErrorConstructorParamsOverrides {
            disposition: Some(PlatformPathsDisposition::PreEffectFailure),
            context: Some(expected_context),
            cause: Some(PlatformPathsErrorCause::MemberSource(Box::new(
                expected_exhausted_member,
            ))),
            unconsumed_single_use_inputs: Some(Vec::new()),
        });
    let expected_unpermitted_outer =
        build_platform_paths_error(PlatformPathsErrorConstructorParamsOverrides {
            disposition: Some(PlatformPathsDisposition::PreEffectFailure),
            context: Some(expected_context),
            cause: Some(PlatformPathsErrorCause::MemberSource(Box::new(
                expected_unpermitted_member,
            ))),
            unconsumed_single_use_inputs: Some(Vec::new()),
        });

    // Act
    let exhausted_err = poll_ready(sub_exhausted.discover(params, payload.clone()))
        .unwrap()
        .unwrap_err();
    let snap_after_exhausted = sub_exhausted.snapshot();
    let unpermitted_err = poll_ready(sub_unpermitted.discover(params, payload))
        .unwrap()
        .unwrap_err();
    let snap_after_unpermitted = sub_unpermitted.snapshot();

    // Assert
    assert_eq!(exhausted_err, expected_exhausted_outer);
    assert_eq!(
        exhausted_err.downcast_member_source::<PlatformPathsSubstituteMemberError>(),
        Some(&expected_exhausted_member)
    );
    assert!(exhausted_err.into_unconsumed_single_use_inputs().is_empty());
    assert_eq!(
        snap_after_exhausted.service_state,
        PlatformPathsSubstituteServiceState::TransientFailures {
            failure_class: PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy,
            remaining_failures: NonZeroU8::MIN,
        }
    );
    assert_eq!(snap_after_exhausted.total_host_lookup_attempts, 2_u64);

    assert_eq!(unpermitted_err, expected_unpermitted_outer);
    assert_eq!(
        unpermitted_err.downcast_member_source::<PlatformPathsSubstituteMemberError>(),
        Some(&expected_unpermitted_member)
    );
    assert!(
        unpermitted_err
            .into_unconsumed_single_use_inputs()
            .is_empty()
    );
    assert_eq!(
        snap_after_unpermitted.service_state,
        PlatformPathsSubstituteServiceState::Healthy
    );
    assert_eq!(snap_after_unpermitted.total_host_lookup_attempts, 1_u64);
} // discover_handles_transient_retry_exhaustion_quota_decrement_and_unpermitted_class

/// Covers: ST-02, BRANCH-DISCOVER-REPOINTED-ROOT-LAYOUT-OR-COINCIDENCE-REFUSAL
/// Contract: repointed_store_roots overrides that exceed path_byte_limit or cause pairwise store-root coincidence fail closed with ValueRefusal carrying opaque PlatformPathsPortProductError.
/// Arrange: a Healthy Linux substitute with (a) a 5_000-byte override exceeding 512-byte plan limit, and (b) nested overrides on Config and PlaintextCas.
/// Act: poll IPlatformPathsPort::discover for both override maps and downcast the opaque PlatformPathsPortProductError.
/// Assert: case (a) equals the expected ValueRefusal outer error with store_root Temporary and downcasts to StoreRootPathExceedsByteLimit, and case (b) equals the expected ValueRefusal outer error with store_root Config and downcasts to CoincidingStoreRootDirectories { left_root: Config, right_root: PlaintextCas }, both with empty single-use recovery.
#[test]
fn discover_refuses_over_ceiling_and_coinciding_repointed_store_root_overrides() {
    // Arrange
    let over_limit_path = format!("/{}", "p".repeat(4_999));
    let substitute = build_platform_paths_port_substitute(
        PlatformPathsPortSubstituteConstructorParamsOverrides {
            initial_repointed_store_roots: Some(BTreeMap::from([(
                StoreRootKind::Temporary,
                over_limit_path,
            )])),
            ..Default::default()
        },
    );
    let params = build_platform_paths_port_params(Default::default());
    let payload = build_platform_paths_port_payload(Default::default());
    let expected_over_limit_member = PlatformPathsPortProductError::StoreRootPathExceedsByteLimit {
        store_root_kind: StoreRootKind::Temporary,
        actual_bytes: 5_000_usize,
        max_path_bytes: 512_u16,
    };
    let expected_coinciding_member =
        PlatformPathsPortProductError::CoincidingStoreRootDirectories {
            left_root: StoreRootKind::Config,
            right_root: StoreRootKind::PlaintextCas,
        };
    let expected_over_limit_outer =
        build_platform_paths_error(PlatformPathsErrorConstructorParamsOverrides {
            disposition: Some(PlatformPathsDisposition::ValueRefusal),
            context: Some(build_platform_paths_failure_context(
                PlatformPathsFailureContextOverrides {
                    execution_key: Some(Some(payload.execution_key)),
                    member: Some(Some(PlatformPathsIdentifier::Linux)),
                    principal_form: Some(Some(payload.input_forms().holder_principal)),
                    store_root: Some(Some(StoreRootKind::Temporary)),
                    failed_capability: Some(
                        PlatformPathsFailedCapability::StoreRootDirectoryLayout,
                    ),
                    recovery_action: Some(
                        PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots,
                    ),
                },
            )),
            cause: Some(PlatformPathsErrorCause::MemberSource(Box::new(
                expected_over_limit_member.clone(),
            ))),
            unconsumed_single_use_inputs: Some(Vec::new()),
        });
    let expected_coinciding_outer =
        build_platform_paths_error(PlatformPathsErrorConstructorParamsOverrides {
            disposition: Some(PlatformPathsDisposition::ValueRefusal),
            context: Some(build_platform_paths_failure_context(
                PlatformPathsFailureContextOverrides {
                    execution_key: Some(Some(payload.execution_key)),
                    member: Some(Some(PlatformPathsIdentifier::Linux)),
                    principal_form: Some(Some(payload.input_forms().holder_principal)),
                    store_root: Some(Some(StoreRootKind::Config)),
                    failed_capability: Some(
                        PlatformPathsFailedCapability::StoreRootDirectoryLayout,
                    ),
                    recovery_action: Some(
                        PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots,
                    ),
                },
            )),
            cause: Some(PlatformPathsErrorCause::MemberSource(Box::new(
                expected_coinciding_member.clone(),
            ))),
            unconsumed_single_use_inputs: Some(Vec::new()),
        });

    // Act
    let over_limit_err = poll_ready(substitute.discover(params, payload.clone()))
        .unwrap()
        .unwrap_err();
    let _ = substitute
        .set_repointed_store_roots(build_set_repointed_store_roots_params(
            SetRepointedStoreRootsParamsOverrides {
                repointed_store_roots: Some(BTreeMap::from([
                    (
                        StoreRootKind::Config,
                        "/var/lib/chaintorrent/shared".to_owned(),
                    ),
                    (
                        StoreRootKind::PlaintextCas,
                        "/var/lib/chaintorrent/shared/cas".to_owned(),
                    ),
                ])),
            },
        ))
        .unwrap();
    let coinciding_err = poll_ready(substitute.discover(params, payload))
        .unwrap()
        .unwrap_err();

    // Assert
    assert_eq!(over_limit_err, expected_over_limit_outer);
    assert_eq!(
        over_limit_err.downcast_member_source::<PlatformPathsPortProductError>(),
        Some(&expected_over_limit_member)
    );
    assert!(
        over_limit_err
            .into_unconsumed_single_use_inputs()
            .is_empty()
    );

    assert_eq!(coinciding_err, expected_coinciding_outer);
    assert_eq!(
        coinciding_err.downcast_member_source::<PlatformPathsPortProductError>(),
        Some(&expected_coinciding_member)
    );
    assert!(
        coinciding_err
            .into_unconsumed_single_use_inputs()
            .is_empty()
    );
} // discover_refuses_over_ceiling_and_coinciding_repointed_store_root_overrides

/// Covers: SI-03, SI-05, ST-02, BRANCH-DISCOVER-SIX-STORE-ROOTS-HEALTHY-OR-RECOVERED-SUCCESS
/// Contract: healthy and transient-recovered discovery synthesizes valid six-root holder-scoped directory trees across all four layout profiles, both permission scopes, both full OS-idiomatic and compact <=16-byte limits, and caps recorded_calls at MAX_SUBSTITUTE_RECORDED_CALLS evicting the oldest entries.
/// Arrange: substitutes across all four PlatformPathsSubstituteLayoutProfile values (starting with 1 retryable transient failure) tested at both 512-byte and MIN_STORE_ROOT_PATH_BYTES (16) ceilings, plus a bounded-history substitute driven across MAX_SUBSTITUTE_RECORDED_CALLS + 4 calls.
/// Act: poll IPlatformPathsPort::discover across all profiles/scopes/ceilings and the 68-call eviction sequence, decode every returned bundle via decode_receipt, and invoke clear_recorded_calls.
/// Assert: all 16 layout/scope/ceiling combinations produce 6 conformant pairwise non-coincident roots within max_path_bytes, transient recovery succeeds on attempt 2 transitioning to Healthy with Some emitted_paths, recorded_calls stays capped at 64 with correlation byte 5 oldest while total_discover_invocations and total_host_lookup_attempts reach 68, and clear_recorded_calls returns 64 and empties recorded_calls and both counters.
#[test]
fn discover_synthesizes_all_layouts_compact_paths_transient_recovery_and_bounded_history() {
    // Arrange
    let pq_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: Some(PrincipalIdView::ProtocolBytes64(
            build_protocol_bytes64_principal_view(ProtocolBytes64PrincipalViewOverrides {
                bytes: Some([0x9A_u8; BYTES64_IDENTIFIER_BYTES]),
            }),
        )),
    });
    let profile_substitutes = PlatformPathsSubstituteLayoutProfile::ALL.map(|profile| {
        let path_syntax = profile.path_syntax();
        build_platform_paths_port_substitute(
            PlatformPathsPortSubstituteConstructorParamsOverrides {
                declaration: Some(build_platform_paths_member_declaration(
                    PlatformPathsMemberDeclarationConstructorParamsOverrides {
                        path_syntax: Some(path_syntax),
                        ..Default::default()
                    },
                )),
                layout_profile: Some(profile),
                initial_service_state: Some(
                    PlatformPathsSubstituteServiceState::TransientFailures {
                        failure_class: PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy,
                        remaining_failures: NonZeroU8::MIN,
                    },
                ),
                ..Default::default()
            },
        )
    });
    let bounded_sub = build_platform_paths_port_substitute(Default::default());
    let default_port_params = build_platform_paths_port_params(Default::default());
    let total_calls = MAX_SUBSTITUTE_RECORDED_CALLS.saturating_add(4_usize);

    // Act
    let mut decoded_views = Vec::new();
    let mut post_profile_snapshots = Vec::new();
    for substitute in &profile_substitutes {
        let path_syntax = substitute.layout_profile().path_syntax();
        for permission_scope in PrincipalPermissionScope::ALL {
            for max_path_bytes in [512_u16, MIN_STORE_ROOT_PATH_BYTES] {
                let plan_parameters = build_platform_paths_plan_parameters(
                    PlatformPathsPlanParametersConstructorParamsOverrides {
                        target_path_syntax: Some(path_syntax),
                        permission_scope: Some(permission_scope),
                        max_path_bytes: Some(max_path_bytes),
                        ..Default::default()
                    },
                );
                let host_spec = build_host_target_spec(HostTargetSpecOverrides {
                    permission_scope: Some(permission_scope),
                    ..Default::default()
                });
                let host_form = match path_syntax {
                    PathSyntaxKind::PosixAbsolute => {
                        HostTargetFormDescriptor::PosixAbsolute(host_spec)
                    }
                    PathSyntaxKind::WindowsAbsolute => {
                        HostTargetFormDescriptor::WindowsAbsolute(host_spec)
                    }
                };
                let input =
                    build_platform_paths_discovery_input(PlatformPathsDiscoveryInputOverrides {
                        holder_principal: Some(pq_principal.clone()),
                        host_target: Some(build_host_target_product(
                            HostTargetProductConstructorParamsOverrides {
                                form_descriptor: Some(host_form),
                                view: None,
                            },
                        )),
                    });
                let discovered = poll_ready(substitute.discover(
                    build_platform_paths_port_params(PlatformPathsPortParamsOverrides {
                        plan_parameters: Some(plan_parameters),
                    }),
                    build_platform_paths_port_payload(PlatformPathsPortPayloadOverrides {
                        execution_key: None,
                        envelope: Some(PlatformPathsInvocationEnvelope::Fresh(input)),
                    }),
                ))
                .unwrap()
                .unwrap();

                let view = discovered
                    .decode_receipt(build_discovered_platform_paths_receipt_params(
                        DiscoveredPlatformPathsReceiptParamsOverrides {
                            expected_output_forms: Some(discovered.output_forms().clone()),
                        },
                    ))
                    .unwrap();
                decoded_views.push((max_path_bytes, view));
            }
        }
        post_profile_snapshots.push(substitute.snapshot());
    }

    for idx in 0_usize..total_calls {
        let mut correlation_id = [0x10_u8; 32];
        correlation_id[0] = u8::try_from(idx.saturating_add(1_usize)).unwrap();
        let key = build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                correlation_id: Some(correlation_id),
                ..Default::default()
            },
        );
        let _ = poll_ready(bounded_sub.discover(
            default_port_params,
            build_platform_paths_port_payload(PlatformPathsPortPayloadOverrides {
                execution_key: Some(key),
                envelope: None,
            }),
        ))
        .unwrap()
        .unwrap();
    }
    let snap = bounded_sub.snapshot();
    let cleared = bounded_sub.clear_recorded_calls();
    let cleared_snap = bounded_sub.snapshot();

    // Assert
    assert_eq!(decoded_views.len(), 16_usize);
    for (max_path_bytes, view) in decoded_views {
        assert_eq!(view.store_roots().len(), ST02_STORE_ROOT_COUNT);
        for kind in StoreRootKind::ALL {
            assert!(view.store_root(kind).directory_path.len() <= usize::from(max_path_bytes));
        }
    }
    for profile_snap in post_profile_snapshots {
        assert_eq!(
            profile_snap.service_state,
            PlatformPathsSubstituteServiceState::Healthy
        );
        assert_eq!(profile_snap.recorded_calls[0].host_lookup_attempts, 2_u8);
        assert!(profile_snap.recorded_calls[0].emitted_paths.is_some());
    }
    assert_eq!(
        snap.total_discover_invocations,
        u64::try_from(total_calls).unwrap()
    );
    assert_eq!(
        snap.total_host_lookup_attempts,
        u64::try_from(total_calls).unwrap()
    );
    assert_eq!(snap.recorded_calls.len(), MAX_SUBSTITUTE_RECORDED_CALLS);
    assert_eq!(
        snap.recorded_calls[0].execution_key.correlation_id()[0],
        5_u8
    );
    assert_eq!(cleared, MAX_SUBSTITUTE_RECORDED_CALLS);
    assert!(cleared_snap.recorded_calls.is_empty());
    assert_eq!(cleared_snap.total_discover_invocations, 0_u64);
    assert_eq!(cleared_snap.total_host_lookup_attempts, 0_u64);
} // discover_synthesizes_all_layouts_compact_paths_transient_recovery_and_bounded_history
