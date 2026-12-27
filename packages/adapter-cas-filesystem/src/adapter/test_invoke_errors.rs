//! Unit tests covering pre-effect refusals, product decode refusals, deadline expiry, and inner-port error preservation for [`super`].

use std::collections::BTreeSet;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use cas_port::declaration::{
    CasCiphertextIsolationForm, CasEvictionFormDescriptor, CasFinalityMode,
    CasHitAccessBoundaryForm, CasOperationKind, CasPinFormDescriptor, CasProjectPinId,
    CasProjectPinIdConstructorParams, CasQuotaFormDescriptor, CasStagePlanParams,
    CasSymlinkPolicyForm,
};
use cas_port::error::{CasDisposition, CasRefusalDetail};
use cas_port::port::{
    CasCallPayload, CasCommitVisibility, CasInput, CasInspectCachePolicyInput,
    CasInvocationEnvelope, CasOperationInput, CasPinProjectInput, CasPortParams, CasProjectPinSlot,
    CasServeHitInput, ICasPort,
};
use filesystem_port::port::{
    FilesystemPortCallFuture, FilesystemPortCallParams, FilesystemPortCallPayload, IFilesystemPort,
};
use filesystem_port::port_substitute::FilesystemSubstituteState;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512Root, CtMerkle512RootConstructorParams, MERKLE_ROOT_BYTE_LENGTH,
    MerkleCodecKind, MerkleRoot, MerkleRootConstructorParams, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParams, MerkleRootView,
};
use storage_port::error::StoragePreCustodyDisposition;
use storage_port::port_substitute::{
    StorageOuterEdgePreCustodyFault, StorageSubstituteServiceState,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::error::{
    FilesystemCasBoundaryFailureKind, FilesystemCasError, FilesystemCasErrorCauseKind,
};
use crate::settings::{
    FilesystemCasCallDeadline, FilesystemCasCallDeadlineParams, FilesystemCasConcurrencyLimit,
    FilesystemCasPinCardinalityLimit, FilesystemCasRootPath, FilesystemCasRootPathParams,
    FilesystemCasSettings, FilesystemCasSettingsParams, FilesystemCasStagingSubdir,
};

use super::interface::TrackedArtifactRecord;
use super::ops_read_policy::lock_accounting;
use super::test::{make_public_ticket, make_stage_key, make_wired_deps};
use super::{
    FILESYSTEM_CAS_SPAN_INNER_CALL, FILESYSTEM_CAS_SPAN_INVOKE, FILESYSTEM_CAS_TRACING_TARGET,
    FilesystemCasAdapterConstructorParamsOverrides, build_default_cas_settings,
    build_filesystem_cas_adapter,
};

struct PendingFilesystemPort;

impl IFilesystemPort for PendingFilesystemPort {
    fn invoke<'a>(
        &'a self,
        _params: FilesystemPortCallParams,
        _payload: FilesystemPortCallPayload,
    ) -> FilesystemPortCallFuture<'a> {
        Box::pin(std::future::pending())
    }
}

fn build_test_runtime(start_paused: bool) -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(start_paused)
        .build()
        .expect("tokio current_thread runtime must build")
}

/// Covers: PR-04, PR-05, PR-06, XA-04, RO-04, RO-05@v2, BRANCH-INVOKE-PRE-DECODE-CONTEXT-OR-ACCEPTANCE-REFUSAL
/// Contract: ICasPort::invoke refuses read-only ResumeByKey and non-compliant symlink policy pre-effect, recovers SingleUseWrapper by move, and emits secret-free telemetry.
/// Arrange: healthy FilesystemCasAdapter, armed telemetry capture, and a public SingleUseWrapper ticket carrying a sentinel marker.
/// Act: invoke InspectCachePolicy with ResumeByKey and with SymlinksPermitted.
/// Assert: both return ValueRefusal with expected detail, ticket is recovered intact, invoke span is captured, and raw ticket bytes are absent from events.
#[test]
fn invoke_refuses_pre_decode_context_and_acceptance_with_ticket_recovery_and_telemetry() {
    // Arrange
    let rt = build_test_runtime(false);
    let adapter = build_filesystem_cas_adapter(
        make_wired_deps(
            FilesystemSubstituteState::Healthy,
            StorageSubstituteServiceState::Operational {
                initial_fencing_floor: None,
            },
        ),
        Default::default(),
    );
    let guard = arm(ArmCaptureParams {
        targets: vec![FILESYSTEM_CAS_TRACING_TARGET.to_owned()],
        max_records: 64,
    });
    let ticket_bytes = b"SECRET_TICKET_MARKER_01";
    let expected_ticket = make_public_ticket(ticket_bytes);

    // Act
    let ro_resume_err = rt
        .block_on(adapter.invoke(
            CasPortParams {
                plan_params: CasStagePlanParams {
                    operation: CasOperationKind::InspectCachePolicy,
                    requested_finality: None,
                    finalizer_wired: false,
                    compensation_wired: false,
                    admit_crash_repetition: false,
                    quota_form: CasQuotaFormDescriptor::UnboundedRetention,
                    eviction_form:
                        CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
                    symlink_policy: CasSymlinkPolicyForm::ZeroSymlinks,
                    ciphertext_isolation:
                        CasCiphertextIsolationForm::IndependentFromSeedHostObligations,
                    hit_access_boundary: CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth,
                    declared_tarball_byte_ceiling: None,
                },
            },
            CasCallPayload {
                idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 1),
                recovery_fencing_token: None,
                envelope: CasInvocationEnvelope::ResumeByKey,
            },
        ))
        .expect_err("read-only ResumeByKey must be refused");

    let policy_err = rt
        .block_on(adapter.invoke(
            CasPortParams {
                plan_params: CasStagePlanParams {
                    operation: CasOperationKind::InspectCachePolicy,
                    requested_finality: None,
                    finalizer_wired: false,
                    compensation_wired: false,
                    admit_crash_repetition: false,
                    quota_form: CasQuotaFormDescriptor::UnboundedRetention,
                    eviction_form:
                        CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
                    symlink_policy: CasSymlinkPolicyForm::SymlinksPermitted,
                    ciphertext_isolation:
                        CasCiphertextIsolationForm::IndependentFromSeedHostObligations,
                    hit_access_boundary: CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth,
                    declared_tarball_byte_ceiling: None,
                },
            },
            CasCallPayload {
                idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 2),
                recovery_fencing_token: None,
                envelope: CasInvocationEnvelope::Fresh(Box::new(CasInput {
                    operation_input: CasOperationInput::InspectCachePolicy(
                        CasInspectCachePolicyInput {},
                    ),
                    single_use_ticket: Some(make_public_ticket(ticket_bytes)),
                })),
            },
        ))
        .expect_err("SymlinksPermitted must be refused");
    let captured = guard.finish();

    // Assert
    assert_eq!(ro_resume_err.disposition(), CasDisposition::ValueRefusal);
    assert_eq!(
        ro_resume_err.refusal_detail(),
        Some(&CasRefusalDetail::ResumeByKeyRefusedOnReadOnlyOperation)
    );
    assert_eq!(policy_err.disposition(), CasDisposition::ValueRefusal);
    assert!(matches!(
        policy_err.refusal_detail(),
        Some(CasRefusalDetail::PolicyViolation { .. })
    ));
    assert_eq!(
        policy_err
            .into_recovery_split()
            .unconsumed_single_use_ticket,
        Some(expected_ticket)
    );
    assert!(
        captured
            .spans
            .iter()
            .any(|s| s.name == FILESYSTEM_CAS_SPAN_INVOKE)
    );
    assert!(
        captured
            .events
            .iter()
            .all(|e| !format!("{:?}", e.fields).contains("SECRET_TICKET_MARKER_01"))
    );
} // invoke_refuses_pre_decode_context_and_acceptance_with_ticket_recovery_and_telemetry

/// Covers: PR-04, PR-06, XA-04, RO-04, RO-05@v2, BRANCH-INVOKE-PRODUCT-DECODE-OR-FINGERPRINT-REFUSAL
/// Contract: ICasPort::invoke refuses non-PlaintextPublic MerkleRootProduct forms ahead of execution while recovering SingleUseWrapper by move.
/// Arrange: healthy FilesystemCasAdapter, a Ciphertext MerkleRootProduct, and a public SingleUseWrapper ticket.
/// Act: invoke PinProject with the ciphertext root product and an admitted public SingleUseWrapper ticket.
/// Assert: returns ValueRefusal with NonPlaintextPublicRootRejected and recovers the SingleUseWrapper by move.
#[test]
fn invoke_refuses_non_plaintext_public_root_with_ticket_recovery() {
    // Arrange
    let rt = build_test_runtime(false);
    let adapter = build_filesystem_cas_adapter(
        make_wired_deps(
            FilesystemSubstituteState::Healthy,
            StorageSubstituteServiceState::Operational {
                initial_fencing_floor: None,
            },
        ),
        Default::default(),
    );
    let ct_root = MerkleRoot::try_new(MerkleRootConstructorParams {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        bytes: [0x22_u8; MERKLE_ROOT_BYTE_LENGTH],
    })
    .expect("valid root");
    let ciphertext_root = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: MerkleRootForm::Ciphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        view: MerkleRootView::Ciphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            root: ct_root,
        },
    })
    .expect("valid ciphertext root product");
    let pin_id = CasProjectPinId::try_new(CasProjectPinIdConstructorParams {
        bytes: [0x33_u8; 64],
    })
    .expect("valid project pin id");
    let expected_ticket = make_public_ticket(b"decode-refusal-ticket");

    // Act
    let err = rt
        .block_on(adapter.invoke(
            CasPortParams {
                plan_params: CasStagePlanParams {
                    operation: CasOperationKind::PinProject,
                    requested_finality: Some(CasFinalityMode::Resumable),
                    finalizer_wired: false,
                    compensation_wired: false,
                    admit_crash_repetition: true,
                    quota_form: CasQuotaFormDescriptor::UnboundedRetention,
                    eviction_form:
                        CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
                    symlink_policy: CasSymlinkPolicyForm::ZeroSymlinks,
                    ciphertext_isolation:
                        CasCiphertextIsolationForm::IndependentFromSeedHostObligations,
                    hit_access_boundary: CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth,
                    declared_tarball_byte_ceiling: None,
                },
            },
            CasCallPayload {
                idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 3),
                recovery_fencing_token: None,
                envelope: CasInvocationEnvelope::Fresh(Box::new(CasInput {
                    operation_input: CasOperationInput::PinProject(CasPinProjectInput {
                        target_root: ciphertext_root,
                        pin_slot: CasProjectPinSlot {
                            pin_form: CasPinFormDescriptor::LiveProjectPinned,
                            project_pin_id: Some(pin_id),
                        },
                    }),
                    single_use_ticket: Some(make_public_ticket(b"decode-refusal-ticket")),
                })),
            },
        ))
        .expect_err("ciphertext root must be refused on plaintext CAS");

    // Assert
    assert_eq!(err.disposition(), CasDisposition::ValueRefusal);
    assert!(matches!(
        err.refusal_detail(),
        Some(CasRefusalDetail::NonPlaintextPublicRootRejected { .. })
    ));
    assert_eq!(
        err.into_recovery_split().unconsumed_single_use_ticket,
        Some(expected_ticket)
    );
} // invoke_refuses_non_plaintext_public_root_with_ticket_recovery

/// Covers: XA-03@v3, XA-04, RO-04, RO-05@v2, BRANCH-INVOKE-CALL-DEADLINE-EXPIRED
/// Contract: tokio::time::timeout enforces call_deadline_millis, lifts CallDeadlineExpired inside FilesystemCasError, and emits a bound event naming call_deadline_millis with zero measured duration.
/// Arrange: FilesystemCasAdapter wired with a permanently pending IFilesystemPort, 100ms call_deadline_millis, a tracked artifact, and armed telemetry capture under paused Tokio time.
/// Act: invoke ServeHit and await deadline expiry.
/// Assert: returns PreEffectFailure downcastable to FilesystemCasError(CallDeadlineExpired) with inner_call span and call_deadline_millis event.
#[test]
fn invoke_deadline_expiry_lifts_call_deadline_expired_and_emits_telemetry() {
    // Arrange
    let rt = build_test_runtime(true);
    let mut deps = make_wired_deps(
        FilesystemSubstituteState::Healthy,
        StorageSubstituteServiceState::Operational {
            initial_fencing_floor: None,
        },
    );
    deps.filesystem_port = Arc::new(PendingFilesystemPort);
    let root_path = FilesystemCasRootPath::try_new(FilesystemCasRootPathParams {
        raw: "/var/lib/chaintorrent/deadline-cas".to_owned(),
    })
    .expect("valid root");
    let settings = FilesystemCasSettings::try_new(FilesystemCasSettingsParams {
        cas_root_path: root_path,
        staging_subdir: FilesystemCasStagingSubdir::default_staging(),
        quota_form: CasQuotaFormDescriptor::UnboundedRetention,
        eviction_form: CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
        max_tarball_byte_limit: build_default_cas_settings().max_tarball_byte_limit(),
        call_deadline: FilesystemCasCallDeadline::try_new(FilesystemCasCallDeadlineParams {
            millis: 100,
        })
        .expect("100ms deadline valid"),
        concurrency_limit: FilesystemCasConcurrencyLimit::default_limit(),
        pin_cardinality_limit: FilesystemCasPinCardinalityLimit::default_limit(),
    })
    .expect("valid settings");
    let adapter = build_filesystem_cas_adapter(
        deps,
        FilesystemCasAdapterConstructorParamsOverrides {
            settings: Some(settings),
            ..FilesystemCasAdapterConstructorParamsOverrides::default()
        },
    );
    let ct_root = CtMerkle512Root::try_new(CtMerkle512RootConstructorParams {
        bytes: [0x55_u8; MERKLE_ROOT_BYTE_LENGTH],
    })
    .expect("valid ct root");
    {
        let mut state = lock_accounting(&adapter);
        state.artifacts.insert(
            ct_root,
            TrackedArtifactRecord {
                verified_root: ct_root,
                tarball_byte_length: 4,
                visibility: CasCommitVisibility::ServeableFinalized,
                requires_non_reauthorizable_warning: false,
                resolving_projects: BTreeSet::new(),
                historical_projects: BTreeSet::new(),
                last_used_sequence: 1,
                provisional_staging_key: None,
                slice_boundaries: vec![(0, 4)],
            },
        );
    }
    let root_prod = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        view: MerkleRootView::PlaintextPublic {
            root: ct_root.into_merkle_root(),
        },
    })
    .expect("valid root product");
    let guard = arm(ArmCaptureParams {
        targets: vec![FILESYSTEM_CAS_TRACING_TARGET.to_owned()],
        max_records: 64,
    });

    // Act
    let err = rt
        .block_on(adapter.invoke(
            CasPortParams {
                plan_params: CasStagePlanParams {
                    operation: CasOperationKind::ServeHit,
                    requested_finality: None,
                    finalizer_wired: false,
                    compensation_wired: false,
                    admit_crash_repetition: false,
                    quota_form: CasQuotaFormDescriptor::UnboundedRetention,
                    eviction_form:
                        CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
                    symlink_policy: CasSymlinkPolicyForm::ZeroSymlinks,
                    ciphertext_isolation:
                        CasCiphertextIsolationForm::IndependentFromSeedHostObligations,
                    hit_access_boundary: CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth,
                    declared_tarball_byte_ceiling: None,
                },
            },
            CasCallPayload {
                idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 4),
                recovery_fencing_token: None,
                envelope: CasInvocationEnvelope::Fresh(Box::new(CasInput {
                    operation_input: CasOperationInput::ServeHit(CasServeHitInput {
                        target_root: root_prod,
                    }),
                    single_use_ticket: None,
                })),
            },
        ))
        .expect_err("pending filesystem port must hit call_deadline_millis");
    let captured = guard.finish();

    // Assert
    assert_eq!(err.disposition(), CasDisposition::PreEffectFailure);
    let member_err = err
        .downcast_member_source::<FilesystemCasError>()
        .expect("CasError must downcast to FilesystemCasError");
    assert_eq!(
        member_err.boundary_failure_kind(),
        Some(FilesystemCasBoundaryFailureKind::CallDeadlineExpired)
    );
    assert!(
        captured
            .spans
            .iter()
            .any(|s| s.name == FILESYSTEM_CAS_SPAN_INNER_CALL)
    );
    assert!(
        captured
            .events
            .iter()
            .any(|e| e.field("setting") == Some("call_deadline_millis"))
    );
} // invoke_deadline_expiry_lifts_call_deadline_expired_and_emits_telemetry

/// Covers: XA-04, RO-04, RO-05@v2, BRANCH-INVOKE-INNER-PORT-ERROR-PRESERVED-AND-LIFTED
/// Contract: Inner StorageError is preserved unchanged inside FilesystemCasError and downcastable from CasError with structured error telemetry.
/// Arrange: FilesystemCasAdapter wired with StoreUnavailable InMemoryStoragePort and armed telemetry capture.
/// Act: invoke ServeHit against the unavailable storage port.
/// Assert: returns PreEffectFailure downcastable to FilesystemCasError carrying the inner StorageError and emits cause_kind == "storage".
#[test]
fn invoke_preserves_inner_storage_error_unchanged_and_lifts_into_cas_error() {
    // Arrange
    let rt = build_test_runtime(false);
    let adapter = build_filesystem_cas_adapter(
        make_wired_deps(
            FilesystemSubstituteState::Healthy,
            StorageSubstituteServiceState::OuterEdgePreCustodyFailure {
                disposition: StoragePreCustodyDisposition::PreEffectFailure,
                fault: StorageOuterEdgePreCustodyFault::StoreUnavailable,
            },
        ),
        Default::default(),
    );
    let ct_root = MerkleRoot::try_new(MerkleRootConstructorParams {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        bytes: [0x66_u8; MERKLE_ROOT_BYTE_LENGTH],
    })
    .expect("valid root");
    let root_prod = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        view: MerkleRootView::PlaintextPublic { root: ct_root },
    })
    .expect("valid root product");
    let guard = arm(ArmCaptureParams {
        targets: vec![FILESYSTEM_CAS_TRACING_TARGET.to_owned()],
        max_records: 64,
    });

    // Act
    let err = rt
        .block_on(adapter.invoke(
            CasPortParams {
                plan_params: CasStagePlanParams {
                    operation: CasOperationKind::ServeHit,
                    requested_finality: None,
                    finalizer_wired: false,
                    compensation_wired: false,
                    admit_crash_repetition: false,
                    quota_form: CasQuotaFormDescriptor::UnboundedRetention,
                    eviction_form:
                        CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
                    symlink_policy: CasSymlinkPolicyForm::ZeroSymlinks,
                    ciphertext_isolation:
                        CasCiphertextIsolationForm::IndependentFromSeedHostObligations,
                    hit_access_boundary: CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth,
                    declared_tarball_byte_ceiling: None,
                },
            },
            CasCallPayload {
                idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 5),
                recovery_fencing_token: None,
                envelope: CasInvocationEnvelope::Fresh(Box::new(CasInput {
                    operation_input: CasOperationInput::ServeHit(CasServeHitInput {
                        target_root: root_prod,
                    }),
                    single_use_ticket: None,
                })),
            },
        ))
        .expect_err("outer-edge storage failure must be lifted");
    let captured = guard.finish();

    // Assert
    assert_eq!(err.disposition(), CasDisposition::PreEffectFailure);
    let member_err = err
        .downcast_member_source::<FilesystemCasError>()
        .expect("CasError must downcast to FilesystemCasError");
    assert_eq!(
        member_err.cause_kind(),
        FilesystemCasErrorCauseKind::Storage
    );
    assert!(member_err.storage_error().is_some());
    assert!(
        captured
            .events
            .iter()
            .any(|e| e.field("cause_kind") == Some("storage"))
    );
} // invoke_preserves_inner_storage_error_unchanged_and_lifts_into_cas_error
