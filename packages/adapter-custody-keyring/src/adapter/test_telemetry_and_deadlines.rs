//! Direct `tracing` instrumentation and deterministic deadline/ceiling/lapsed-lease telemetry tests verified exclusively via `telemetry-capture/capture` for [`super`] (`RO-04`, `RO-05`).

use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, IdempotencyScopeKind,
    MIN_ISSUED_AT_UNIX_MILLIS, STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use custody_port::declaration::{
    CustodyBlobVersion, CustodyKdfProfile, CustodyStagePlanParams,
    CustodyStagePlanParamsInfallibleParams, CustodyUserPresenceMode, DeviceRole,
    RoleAndFinalityScopedOperationPlan, RootOnlyCompensableOperation, WrappingKeyProtectionKind,
};
use custody_port::error::CustodyDisposition;
use custody_port::port::{
    CustodyFamilyInput, CustodyInvocationEnvelope, CustodyPortParams, CustodyPortPayload,
    CustodyReadQuery, ICustodyPort, ProvisionRootAuthorityRequestOverrides,
    ReadCustodiedMaterialRequest, build_provision_root_authority_request,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::error::{KeyringBackupExportPresenceReason, KeyringCustodyCause, KeyringCustodyError};
use crate::settings::{
    KeyringCustodySettingsField, KeyringCustodySettingsOverrides, build_keyring_custody_settings,
};

use super::telemetry::ADAPTER_TRACING_TARGET;
use super::test::build_wired_test_deps;
use super::{
    KeyringCustodyAdapter, KeyringCustodyAdapterParamsOverrides, StubBackupExportPresenceMode,
    StubBackupExportPresenceVerifier, build_keyring_custody_adapter_params,
};

fn make_key(tag: u8) -> StageIdempotencyKey {
    match StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind: IdempotencyScopeKind::StageExecution,
        correlation_id: [tag; CORRELATION_ID_BYTE_LENGTH],
        stage_identity_digest: [tag.wrapping_add(3); STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        issued_at_unix_millis: MIN_ISSUED_AT_UNIX_MILLIS,
    }) {
        Ok(k) => k,
        Err(e) => panic!("valid StageIdempotencyKey: {e}"),
    }
}

// Covers: RO-04, RO-05, IW-02@v4, IW-05@v4, CR-07@v4, BRANCH-INVOKE-PROVISION-ROOT-AUTHORITY, BRANCH-INVOKE-LEASE-CONFLICT-KEY-MISMATCH-OR-REPLAY, BRANCH-INVOKE-READ-BACKUP-EXPORT-PRESENCE-E-UX-05-REFUSED, BRANCH-INVOKE-INNER-PORT-ERROR-OR-DEADLINE-EXPIRED
// Contract: ICustodyPort::invoke emits secret-free custody_keyring_invoke and custody_keyring_inner_port spans, outcome events, lapsed-lease events naming lease_ttl_millis, and deadline-expired events naming user_presence_prompt_deadline_millis with zero duration fields and zero raw secret bytes.
#[test]
fn telemetry_spans_secret_free_and_deadline_events_verified_via_telemetry_capture() {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
    {
        Ok(rt) => rt,
        Err(e) => panic!("tokio runtime: {e}"),
    };
    rt.block_on(async {
        // Arrange
        let presence = Arc::new(StubBackupExportPresenceVerifier::new(
            StubBackupExportPresenceMode::Approve,
        ));
        let (deps, _) = build_wired_test_deps(presence.clone());
        let settings = build_keyring_custody_settings(KeyringCustodySettingsOverrides {
            user_presence_prompt_deadline_millis: Some(1_000),
            ..Default::default()
        });
        let adapter = match KeyringCustodyAdapter::try_new(
            deps,
            build_keyring_custody_adapter_params(KeyringCustodyAdapterParamsOverrides {
                settings: Some(settings),
                ..Default::default()
            }),
        ) {
            Ok(a) => a,
            Err(e) => panic!("valid adapter: {e}"),
        };
        let secret_marker = b"TELEMETRY_SECRET_SEED_DO_NOT_LOG";
        let holder_seed = match SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: SecretFormDescriptor::HolderSeed {
                declared_byte_length: 32,
            },
            secret_bytes: secret_marker.to_vec(),
        }) {
            Ok(s) => s,
            Err(e) => panic!("valid holder seed: {e}"),
        };
        let root_plan = CustodyStagePlanParams::new(CustodyStagePlanParamsInfallibleParams {
            operation_plan: RoleAndFinalityScopedOperationPlan::RootCompensable {
                operation: RootOnlyCompensableOperation::ProvisionRootAuthority,
                execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
            },
            expected_blob_version: CustodyBlobVersion::V1,
            wrapping_key_protection: WrappingKeyProtectionKind::OsNativeKeystore,
            kdf_profile: CustodyKdfProfile::Kmac256Sp800_185,
            user_presence_mode: CustodyUserPresenceMode::InteractiveDaemonConfirmation,
            admits_crash_repetition: false,
        });
        let read_plan = CustodyStagePlanParams::new(CustodyStagePlanParamsInfallibleParams {
            operation_plan: RoleAndFinalityScopedOperationPlan::ReadOnly {
                device_role: DeviceRole::Root,
            },
            expected_blob_version: CustodyBlobVersion::V1,
            wrapping_key_protection: WrappingKeyProtectionKind::OsNativeKeystore,
            kdf_profile: CustodyKdfProfile::Kmac256Sp800_185,
            user_presence_mode: CustodyUserPresenceMode::InteractiveDaemonConfirmation,
            admits_crash_repetition: false,
        });
        let guard = arm(ArmCaptureParams {
            targets: vec![ADAPTER_TRACING_TARGET.to_owned()],
            max_records: 128,
        });

        // Act
        let prov_key = make_key(0x51);
        let prov_res = adapter
            .invoke(
                CustodyPortParams {
                    plan_params: root_plan,
                },
                CustodyPortPayload {
                    idempotency_key: prov_key,
                    envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                        CustodyFamilyInput::ProvisionRootAuthority(Box::new(
                            build_provision_root_authority_request(
                                ProvisionRootAuthorityRequestOverrides {
                                    holder_seed: Some(holder_seed),
                                    ..Default::default()
                                },
                            ),
                        )),
                    )),
                },
            )
            .await;
        let resume_res = adapter
            .invoke(
                CustodyPortParams {
                    plan_params: root_plan,
                },
                CustodyPortPayload {
                    idempotency_key: prov_key,
                    envelope: CustodyInvocationEnvelope::ResumeByKey,
                },
            )
            .await;

        let _ = presence.set_mode(StubBackupExportPresenceMode::PendingForever);
        let timeout_res = adapter
            .invoke(
                CustodyPortParams {
                    plan_params: read_plan,
                },
                CustodyPortPayload {
                    idempotency_key: make_key(0x52),
                    envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                        CustodyFamilyInput::ReadCustodiedMaterial(Box::new(
                            ReadCustodiedMaterialRequest {
                                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                                expected_blob_header: None,
                                query: CustodyReadQuery::HolderSeed,
                            },
                        )),
                    )),
                },
            )
            .await;
        let captured = guard.finish();

        // Assert
        assert!(prov_res.is_ok());
        assert!(resume_res.is_ok());
        let err = match timeout_res {
            Err(e) => e,
            Ok(_) => panic!("expected presence prompt timeout"),
        };
        assert_eq!(err.disposition(), CustodyDisposition::PreEffectFailure);
        assert!(matches!(
            err.downcast_member_source::<KeyringCustodyError>()
                .map(KeyringCustodyError::cause),
            Some(KeyringCustodyCause::BackupExportPresence {
                reason: KeyringBackupExportPresenceReason::PromptTimedOut,
                ..
            })
        ));

        assert!(
            captured
                .spans
                .iter()
                .any(|s| s.name == "custody_keyring_invoke")
        );
        assert!(
            captured
                .spans
                .iter()
                .any(|s| s.name == "custody_keyring_inner_port")
        );
        assert!(captured.events.iter().any(|e| {
            e.field("setting_name")
                == Some(KeyringCustodySettingsField::UserPresencePromptDeadlineMillis.name())
                && e.field("configured_limit") == Some("1000")
        }));
        assert!(captured.events.iter().any(|e| {
            e.field("setting_name") == Some(KeyringCustodySettingsField::LeaseTtlMillis.name())
        }));

        for span in &captured.spans {
            for (k, v) in &span.fields {
                assert!(!k.contains("duration"));
                assert!(!k.contains("elapsed"));
                assert!(!v.contains("TELEMETRY_SECRET_SEED"));
            }
        }
        for event in &captured.events {
            for (k, v) in &event.fields {
                assert!(!k.contains("duration"));
                assert!(!k.contains("elapsed"));
                assert!(!v.contains("TELEMETRY_SECRET_SEED"));
            }
        }
    });
}
