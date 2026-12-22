//! Unit tests proving bound constants, closed-set `ALL` and totally-ordered struct `Ord` invariants, `InstallStageInvocationKind::name`, `Send + Sync + 'static` thread-safety bounds, and `dyn`-compatibility of [`super::IInstallStagePort`].

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, build_fencing_token,
};
use protocol_products::merkle_commitment::{
    MERKLE_ROOT_BYTE_LENGTH, MerkleRootConstructorParamsOverrides, build_merkle_root,
};

use crate::declaration::{
    HealthReportFormDescriptorOverrides, InstallCheckpointKind, InstallHealthState,
    InstallStagePlanParamsOverrides, RedirectFormDescriptor, RedirectScopeKind,
    RepairComponentKind, RepairFormDescriptorOverrides, SupportedPackageManager,
    UninstallPreservationPolicy, build_health_report_form_descriptor,
    build_install_stage_plan_params, build_repair_form_descriptor,
};
use crate::error::{InstallStageError, build_install_stage_context_params};

use super::interface::{
    IInstallStagePort, InstallStageCallFuture, InstallStageInput, InstallStageInvocationEnvelope,
    InstallStageInvocationKind, InstallStageOutput, InstallStagePortParams,
    InstallStagePortPayload, MAX_COMPLETED_CHECKPOINTS_PER_RUN, MAX_CONSENT_INTERACTION_TRACE_LEN,
    MAX_INSTALL_ARTIFACT_BYTES, MAX_SERVICE_ACTIONS_PER_RUN, MIN_RELEASE_SEQUENCE,
    OnboardingSecretInput,
};
use super::mock::{
    ConsentRecordInputOverrides, HealthReportOutputOverrides, InstallStagePortParamsOverrides,
    InstallStagePortPayloadOverrides, PlatformContextInputOverrides,
    RedirectBackupReceiptOutputOverrides, RedirectConfigInputOverrides,
    RepairRequestInputOverrides, StoreMigrationReceiptOutputOverrides,
    StoreRootLayoutInputOverrides, UninstallRequestInputOverrides, build_consent_record_input,
    build_health_report_output, build_install_stage_output, build_install_stage_port_params,
    build_install_stage_port_payload, build_platform_context_input,
    build_redirect_backup_receipt_output, build_redirect_config_input, build_repair_request_input,
    build_store_migration_receipt_output, build_store_root_layout_input,
    build_uninstall_request_input,
};

fn assert_strictly_ascending_all<T: Copy + Ord + std::fmt::Debug>(all: &[T]) {
    assert!(!all.is_empty());
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1], "expected {:?} < {:?}", pair[0], pair[1]);
    }
    let ordered: Vec<T> = all
        .iter()
        .copied()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    assert_eq!(ordered.as_slice(), all);
}

fn assert_distinct_snake_case(names: &[&'static str]) {
    let mut seen = BTreeSet::new();
    for &spelling in names {
        assert!(!spelling.is_empty());
        assert!(
            spelling
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'),
            "spelling must be lowercase snake_case: {spelling}"
        );
        assert!(seen.insert(spelling), "duplicate spelling: {spelling}");
    }
}

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

fn poll_ready_once<F: Future + ?Sized>(mut future: Pin<Box<F>>) -> F::Output {
    let waker = Waker::noop();
    let mut context = Context::from_waker(waker);
    match future.as_mut().poll(&mut context) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("local test port future must resolve immediately"),
    }
}

struct LocalStubInstallStagePort;

impl IInstallStagePort for LocalStubInstallStagePort {
    fn invoke<'a>(
        &'a self,
        _params: InstallStagePortParams,
        payload: InstallStagePortPayload,
    ) -> InstallStageCallFuture<'a> {
        Box::pin(async move {
            match payload.envelope {
                InstallStageInvocationEnvelope::Fresh(_input) => {
                    Ok(build_install_stage_output(Default::default()))
                }
                InstallStageInvocationEnvelope::ResumeByKey => {
                    Err(InstallStageError::live_lease_conflict_in_flight(
                        build_install_stage_context_params(Default::default()),
                    ))
                }
            }
        })
    }
}

/// Covers: SI-04, SI-06, SI-08, SI-15, SI-17, SI-19, IC-02, IC-03, IC-07
/// Contract: the five port bound constants match their exact specification values and `MAX_COMPLETED_CHECKPOINTS_PER_RUN` equals `InstallCheckpointKind::ALL.len()`.
/// Arrange: the five exported bound constants alongside `InstallCheckpointKind::ALL`.
/// Act: inspect each bound constant value and compare `MAX_COMPLETED_CHECKPOINTS_PER_RUN` against `InstallCheckpointKind::ALL.len()`.
/// Assert: all five constants equal `1`, `536_870_912`, `32`, `16`, and `9 == InstallCheckpointKind::ALL.len()`.
#[test]
fn bound_constants_match_exact_specification_values() {
    // Arrange
    let checkpoint_count = InstallCheckpointKind::ALL.len();

    // Act
    let bounds = (
        MIN_RELEASE_SEQUENCE,
        MAX_INSTALL_ARTIFACT_BYTES,
        MAX_CONSENT_INTERACTION_TRACE_LEN,
        MAX_SERVICE_ACTIONS_PER_RUN,
        MAX_COMPLETED_CHECKPOINTS_PER_RUN,
    );

    // Assert
    assert_eq!(
        bounds,
        (1_u64, 536_870_912_u64, 32_usize, 16_usize, 9_usize)
    );
    assert_eq!(MAX_COMPLETED_CHECKPOINTS_PER_RUN, checkpoint_count);
} // bound_constants_match_exact_specification_values

/// Covers: SI-01, SI-02, SI-03, SI-05, SI-06, SI-07, SI-08, SI-13, SI-14, SI-15, SI-16, SI-18, SI-19, SI-20, IC-01, IC-02, IC-03, IC-06, IC-07, IC-08, BRANCH-CLOSED-SET-ORDER
/// Contract: `InstallStageInvocationKind::ALL` is strictly ascending under derived `Ord` matching `BTreeSet` iteration order, and all ten totally ordered port structs compare deterministically across single-field differences.
/// Arrange: `InstallStageInvocationKind::ALL` and ordered `(lesser, greater)` pairs differing in one field for each of the ten totally ordered port structs.
/// Act: verify `ALL` ordering and compare each `(lesser, greater)` pair via `Ord::cmp`.
/// Assert: `InstallStageInvocationKind::ALL` equals `[Fresh, ResumeByKey]` in ascending `BTreeSet` order and every `(lesser, greater)` struct pair satisfies `lesser < greater`.
#[test]
fn closed_set_and_ordered_port_structs_order_deterministically() {
    // Arrange
    let invocation_kinds = &InstallStageInvocationKind::ALL;

    let params_lo = build_install_stage_port_params(InstallStagePortParamsOverrides {
        plan_params: Some(build_install_stage_plan_params(
            InstallStagePlanParamsOverrides {
                active_probe_timeout_millis: Some(5_000_u64),
                ..Default::default()
            },
        )),
    });
    let params_hi = build_install_stage_port_params(InstallStagePortParamsOverrides {
        plan_params: Some(build_install_stage_plan_params(
            InstallStagePlanParamsOverrides {
                active_probe_timeout_millis: Some(10_000_u64),
                ..Default::default()
            },
        )),
    });

    let platform_lo = build_platform_context_input(PlatformContextInputOverrides {
        elevation_available: Some(false),
        ..Default::default()
    });
    let platform_hi = build_platform_context_input(PlatformContextInputOverrides {
        elevation_available: Some(true),
        ..Default::default()
    });

    let store_lo = build_store_root_layout_input(StoreRootLayoutInputOverrides {
        ipc_isolated_from_store_roots: Some(false),
        ..Default::default()
    });
    let store_hi = build_store_root_layout_input(StoreRootLayoutInputOverrides {
        ipc_isolated_from_store_roots: Some(true),
        ..Default::default()
    });

    let consent_lo = build_consent_record_input(ConsentRecordInputOverrides {
        recorded_at_unix_millis: Some(1_000_u64),
        ..Default::default()
    });
    let consent_hi = build_consent_record_input(ConsentRecordInputOverrides {
        recorded_at_unix_millis: Some(2_000_u64),
        ..Default::default()
    });

    let redirect_lo = build_redirect_config_input(RedirectConfigInputOverrides {
        form: Some(RedirectFormDescriptor::DeclinedNoMutation),
        ..Default::default()
    });
    let redirect_hi = build_redirect_config_input(RedirectConfigInputOverrides {
        form: Some(RedirectFormDescriptor::AcceptedWithBackup {
            package_manager: SupportedPackageManager::Npm,
            scope: RedirectScopeKind::User,
        }),
        ..Default::default()
    });

    let mut binaries_only = BTreeSet::new();
    binaries_only.insert(RepairComponentKind::Binaries);
    let mut service_only = BTreeSet::new();
    service_only.insert(RepairComponentKind::ServiceRegistration);
    let repair_lo = build_repair_request_input(RepairRequestInputOverrides {
        form: Some(build_repair_form_descriptor(
            RepairFormDescriptorOverrides {
                target_components: Some(binaries_only),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let repair_hi = build_repair_request_input(RepairRequestInputOverrides {
        form: Some(build_repair_form_descriptor(
            RepairFormDescriptorOverrides {
                target_components: Some(service_only),
                ..Default::default()
            },
        )),
        ..Default::default()
    });

    let uninstall_lo = build_uninstall_request_input(UninstallRequestInputOverrides {
        preservation_policy: Some(UninstallPreservationPolicy::PreserveUserStateDefault),
        ..Default::default()
    });
    let uninstall_hi = build_uninstall_request_input(UninstallRequestInputOverrides {
        preservation_policy: Some(UninstallPreservationPolicy::ExplicitRemoveAllUserState),
        ..Default::default()
    });

    let store_receipt_lo =
        build_store_migration_receipt_output(StoreMigrationReceiptOutputOverrides {
            existing_user_data_preserved: Some(false),
            ..Default::default()
        });
    let store_receipt_hi =
        build_store_migration_receipt_output(StoreMigrationReceiptOutputOverrides {
            existing_user_data_preserved: Some(true),
            ..Default::default()
        });

    let root_lo = build_merkle_root(MerkleRootConstructorParamsOverrides {
        bytes: Some([0x11_u8; MERKLE_ROOT_BYTE_LENGTH]),
        ..Default::default()
    });
    let root_hi = build_merkle_root(MerkleRootConstructorParamsOverrides {
        bytes: Some([0x22_u8; MERKLE_ROOT_BYTE_LENGTH]),
        ..Default::default()
    });
    let redirect_receipt_lo =
        build_redirect_backup_receipt_output(RedirectBackupReceiptOutputOverrides {
            backup_snapshot_root: Some(root_lo),
            ..Default::default()
        });
    let redirect_receipt_hi =
        build_redirect_backup_receipt_output(RedirectBackupReceiptOutputOverrides {
            backup_snapshot_root: Some(root_hi),
            ..Default::default()
        });

    let health_lo = build_health_report_output(HealthReportOutputOverrides {
        form: Some(build_health_report_form_descriptor(
            HealthReportFormDescriptorOverrides {
                health_state: Some(InstallHealthState::Installed),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let health_hi = build_health_report_output(HealthReportOutputOverrides {
        form: Some(build_health_report_form_descriptor(
            HealthReportFormDescriptorOverrides {
                health_state: Some(InstallHealthState::Ready),
                ..Default::default()
            },
        )),
        ..Default::default()
    });

    // Act
    let pair_orderings = [
        ("InstallStagePortParams", params_lo.cmp(&params_hi)),
        ("PlatformContextInput", platform_lo.cmp(&platform_hi)),
        ("StoreRootLayoutInput", store_lo.cmp(&store_hi)),
        ("ConsentRecordInput", consent_lo.cmp(&consent_hi)),
        ("RedirectConfigInput", redirect_lo.cmp(&redirect_hi)),
        ("RepairRequestInput", repair_lo.cmp(&repair_hi)),
        ("UninstallRequestInput", uninstall_lo.cmp(&uninstall_hi)),
        (
            "StoreMigrationReceiptOutput",
            store_receipt_lo.cmp(&store_receipt_hi),
        ),
        (
            "RedirectBackupReceiptOutput",
            redirect_receipt_lo.cmp(&redirect_receipt_hi),
        ),
        ("HealthReportOutput", health_lo.cmp(&health_hi)),
    ];

    // Assert
    assert_eq!(
        invocation_kinds,
        &[
            InstallStageInvocationKind::Fresh,
            InstallStageInvocationKind::ResumeByKey
        ]
    );
    assert_strictly_ascending_all(invocation_kinds);
    for (type_name, ordering) in pair_orderings {
        assert_eq!(
            ordering,
            Ordering::Less,
            "expected {type_name} lesser < greater"
        );
    }
} // closed_set_and_ordered_port_structs_order_deterministically

/// Covers: SI-15, IC-07, BRANCH-INVOCATION-KIND-NAME
/// Contract: `InstallStageInvocationKind::name` maps `Fresh` to `"fresh"` and `ResumeByKey` to `"resume_by_key"`.
/// Arrange: all variants in `InstallStageInvocationKind::ALL`.
/// Act: invoke `InstallStageInvocationKind::name` on every variant.
/// Assert: the returned names equal `["fresh", "resume_by_key"]` and are distinct lowercase snake-case strings.
#[test]
fn invocation_kind_names_are_distinct_canonical_snake_case() {
    // Arrange
    let all = InstallStageInvocationKind::ALL;

    // Act
    let names: Vec<&'static str> = all
        .into_iter()
        .map(InstallStageInvocationKind::name)
        .collect();

    // Assert
    assert_eq!(names, vec!["fresh", "resume_by_key"]);
    assert_distinct_snake_case(&names);
} // invocation_kind_names_are_distinct_canonical_snake_case

/// Covers: SI-01, SI-02, SI-09, SI-10, SI-11, SI-12, SI-15, SI-16, SI-17, SI-18, IC-01, IC-04, IC-05, IC-07, IC-08
/// Contract: `IInstallStagePort` is dynamically dispatchable (`&dyn IInstallStagePort` and `Box<dyn IInstallStagePort>`), requires `Send + Sync`, and executes both `Fresh` and `ResumeByKey` payloads returning `InstallStagePortResult` directly inside `InstallStageCallFuture`.
/// Arrange: a `Box<dyn IInstallStagePort>` stub alongside a `Fresh` payload and a `ResumeByKey` payload carrying a reclaimed fencing token.
/// Act: invoke `port.invoke(params, payload)` through `&dyn IInstallStagePort` for both payloads and poll each returned `InstallStageCallFuture`.
/// Assert: all move-only payloads and `InstallStageOutput` satisfy `Send + Sync + 'static`, `Fresh` returns `Ok(InstallStageOutput)` admitting protected operations, and `ResumeByKey` returns the exact expected `InstallStageError::live_lease_conflict_in_flight` with empty recovered single-use inputs.
#[test]
fn port_trait_is_dyn_compatible_and_returns_direct_send_future_results() {
    // Arrange
    assert_send_sync_static::<OnboardingSecretInput>();
    assert_send_sync_static::<InstallStageInput>();
    assert_send_sync_static::<InstallStageInvocationEnvelope>();
    assert_send_sync_static::<InstallStagePortPayload>();
    assert_send_sync_static::<InstallStageOutput>();

    let boxed_port: Box<dyn IInstallStagePort> = Box::new(LocalStubInstallStagePort);
    let port: &dyn IInstallStagePort = boxed_port.as_ref();
    let params = build_install_stage_port_params(Default::default());
    let fresh_payload = build_install_stage_port_payload(Default::default());
    let reclaimed_token = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(4_u64),
    });
    let resume_payload = build_install_stage_port_payload(InstallStagePortPayloadOverrides {
        reclaimed_fencing_token: Some(Some(reclaimed_token)),
        envelope: Some(InstallStageInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });
    let expected_error = InstallStageError::live_lease_conflict_in_flight(
        build_install_stage_context_params(Default::default()),
    );

    // Act
    let fresh_result = poll_ready_once(port.invoke(params, fresh_payload));
    let resume_result = poll_ready_once(port.invoke(params, resume_payload));

    // Assert
    let output = fresh_result.expect("Fresh stub call returns Ok(InstallStageOutput)");
    assert!(output.admits_protected_operations());
    let error = resume_result.expect_err("ResumeByKey stub call returns Err(InstallStageError)");
    assert_eq!(error, expected_error);
    assert!(error.into_unconsumed_inputs().is_empty());
} // port_trait_is_dyn_compatible_and_returns_direct_send_future_results
