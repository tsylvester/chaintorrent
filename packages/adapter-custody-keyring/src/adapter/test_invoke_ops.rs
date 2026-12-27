//! Unit tests for `ICustodyPort::invoke` across `E-UX-05` backup-export presence enforcement, operational ceilings, `ExplicitRotation` guards, unstaged upgrade finalization, and key-scope / replay semantics for [`super`].

use std::collections::BTreeSet;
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
    CustodyBlobVersion, CustodyKdfProfile, CustodyRecoveryMode, CustodyStagePlanParams,
    CustodyStagePlanParamsInfallibleParams, CustodyUserPresenceMode, DeviceRole,
    RoleAndFinalityScopedOperationPlan, RootOnlyCompensableOperation, SharedCompensableOperation,
    SharedResumableOperation, WrappingKeyProtectionKind,
};
use custody_port::error::{CustodyDisposition, CustodyRefusalDetailKind};
use custody_port::port::{
    CustodiedMaterialView, CustodyFamilyInput, CustodyFamilyOutput, CustodyInvocationEnvelope,
    CustodyPortParams, CustodyPortPayload, CustodyReadQuery, FinalizeVerifiedUpgradeRequest,
    ICustodyPort, PersistEntitlementEnvelopeRequestOverrides,
    ProvisionRootAuthorityRequestOverrides, ReadCustodiedMaterialRequest,
    RecoverRootFromHolderSeedRequestOverrides, build_persist_entitlement_envelope_request,
    build_provision_root_authority_request, build_recover_root_from_holder_seed_request,
};
use protocol_products::deployment_identity::{
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
    PrincipalIdFormDescriptor, PrincipalIdView,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentConstructorParamsOverrides, SignatureSchemeId, build_pq_key_commitment,
};

use crate::error::{
    KeyringBackupExportPresenceReason, KeyringCustodyCause, KeyringCustodyError,
    KeyringCustodyFailureCategory, KeyringUpgradeVerificationReason,
};
use crate::settings::{KeyringCustodySettingsOverrides, build_keyring_custody_settings};

use super::test::build_wired_test_deps;
use super::{
    KeyringCustodyAdapter, KeyringCustodyAdapterParamsOverrides, StubBackupExportPresenceMode,
    StubBackupExportPresenceVerifier, build_keyring_custody_adapter_params,
};

fn make_key(scope: IdempotencyScopeKind, tag: u8) -> StageIdempotencyKey {
    match StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind: scope,
        correlation_id: [tag; CORRELATION_ID_BYTE_LENGTH],
        stage_identity_digest: [tag.wrapping_add(1); STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        issued_at_unix_millis: MIN_ISSUED_AT_UNIX_MILLIS,
    }) {
        Ok(k) => k,
        Err(e) => panic!("valid StageIdempotencyKey: {e}"),
    }
}

fn root_plan(op: RootOnlyCompensableOperation) -> CustodyStagePlanParams {
    CustodyStagePlanParams::new(CustodyStagePlanParamsInfallibleParams {
        operation_plan: RoleAndFinalityScopedOperationPlan::RootCompensable {
            operation: op,
            execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
        },
        expected_blob_version: CustodyBlobVersion::V1,
        wrapping_key_protection: WrappingKeyProtectionKind::OsNativeKeystore,
        kdf_profile: CustodyKdfProfile::Kmac256Sp800_185,
        user_presence_mode: CustodyUserPresenceMode::InteractiveDaemonConfirmation,
        admits_crash_repetition: false,
    })
}

fn read_plan(role: DeviceRole) -> CustodyStagePlanParams {
    CustodyStagePlanParams::new(CustodyStagePlanParamsInfallibleParams {
        operation_plan: RoleAndFinalityScopedOperationPlan::ReadOnly { device_role: role },
        expected_blob_version: CustodyBlobVersion::V1,
        wrapping_key_protection: WrappingKeyProtectionKind::OsNativeKeystore,
        kdf_profile: CustodyKdfProfile::Kmac256Sp800_185,
        user_presence_mode: CustodyUserPresenceMode::InteractiveDaemonConfirmation,
        admits_crash_repetition: false,
    })
}

fn build_adapter(
    presence: Arc<StubBackupExportPresenceVerifier>,
    settings_overrides: KeyringCustodySettingsOverrides,
) -> KeyringCustodyAdapter {
    let (deps, _) = build_wired_test_deps(presence);
    let params = build_keyring_custody_adapter_params(KeyringCustodyAdapterParamsOverrides {
        settings: Some(build_keyring_custody_settings(settings_overrides)),
        ..Default::default()
    });
    match KeyringCustodyAdapter::try_new(deps, params) {
        Ok(a) => a,
        Err(e) => panic!("valid KeyringCustodyAdapter: {e}"),
    }
}

// Covers: IW-05@v4, CR-07@v4, XA-04, BRANCH-INVOKE-PROVISION-ROOT-AUTHORITY, BRANCH-INVOKE-READ-BACKUP-EXPORT-PRESENCE-E-UX-05-REFUSED, BRANCH-INVOKE-READ-CUSTODIED-MATERIAL-SUCCESS-OR-MISSING
// Contract: ReadCustodiedMaterial on HolderSeed and PublisherDerivationSeed enforces E-UX-05 XA-02 local presence via IBackupExportPresenceVerifier and returns CustodiedMaterialView only when approved.
#[test]
fn read_backup_export_enforces_e_ux_05_presence_verifier() {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_time()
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
        let adapter = build_adapter(
            presence.clone(),
            KeyringCustodySettingsOverrides {
                allow_root_publisher_seed: Some(true),
                ..Default::default()
            },
        );
        let pub_seed = match SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length: 32,
            },
            secret_bytes: b"PUB_SEED_SECRET_BYTES_DO_NOT_LEK".to_vec(),
        }) {
            Ok(s) => s,
            Err(e) => panic!("valid publisher seed: {e}"),
        };
        let root_req =
            build_provision_root_authority_request(ProvisionRootAuthorityRequestOverrides {
                publisher_derivation_seed: Some(Some(pub_seed)),
                ..Default::default()
            });

        // Act
        let prov = adapter
            .invoke(
                CustodyPortParams {
                    plan_params: root_plan(RootOnlyCompensableOperation::ProvisionRootAuthority),
                },
                CustodyPortPayload {
                    idempotency_key: make_key(IdempotencyScopeKind::StageExecution, 0x11),
                    envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                        CustodyFamilyInput::ProvisionRootAuthority(Box::new(root_req)),
                    )),
                },
            )
            .await;
        assert!(prov.is_ok(), "prov failed: {prov:?}");

        let approved_holder = adapter
            .invoke(
                CustodyPortParams {
                    plan_params: read_plan(DeviceRole::Root),
                },
                CustodyPortPayload {
                    idempotency_key: make_key(IdempotencyScopeKind::StageExecution, 0x12),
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

        let _ = presence.set_mode(StubBackupExportPresenceMode::Refuse(
            KeyringBackupExportPresenceReason::ApprovalDenied,
        ));
        let denied_pub = adapter
            .invoke(
                CustodyPortParams {
                    plan_params: read_plan(DeviceRole::Root),
                },
                CustodyPortPayload {
                    idempotency_key: make_key(IdempotencyScopeKind::StageExecution, 0x13),
                    envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                        CustodyFamilyInput::ReadCustodiedMaterial(Box::new(
                            ReadCustodiedMaterialRequest {
                                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                                expected_blob_header: None,
                                query: CustodyReadQuery::PublisherDerivationSeed,
                            },
                        )),
                    )),
                },
            )
            .await;

        // Assert
        match approved_holder {
            Ok(CustodyFamilyOutput::ReadCustodiedMaterial(resp)) => {
                assert!(matches!(
                    resp.material,
                    CustodiedMaterialView::HolderSeed { .. }
                ));
            }
            other => panic!("expected HolderSeed read Ok, got {other:?}"),
        }
        let err = match denied_pub {
            Err(e) => e,
            Ok(_) => panic!("expected E-UX-05 presence denial"),
        };
        assert_eq!(err.disposition(), CustodyDisposition::PreEffectFailure);
        let downcast = err.downcast_member_source::<KeyringCustodyError>();
        assert_eq!(
            downcast.map(KeyringCustodyError::category),
            Some(KeyringCustodyFailureCategory::BackupExportPresence)
        );
        assert!(matches!(
            downcast.map(KeyringCustodyError::cause),
            Some(KeyringCustodyCause::BackupExportPresence {
                device_role: DeviceRole::Root,
                reason: KeyringBackupExportPresenceReason::ApprovalDenied,
                ..
            })
        ));
    });
}

// Covers: IW-04@v4, CR-07@v4, XA-03@v3, BRANCH-INVOKE-PERSIST-ENTITLEMENT-ENVELOPE-OR-CEILING, BRANCH-INVOKE-FINALIZE-VERIFIED-UPGRADE-UNVERIFIED-OR-SUCCESS, BRANCH-INVOKE-RECOVER-ROOT-VERIFICATION-REFUSED, BRANCH-INVOKE-REFUSE-KEY-SCOPE-OR-READ-ONLY-RESUME
// Contract: Adapter enforces max_entitlement_envelopes_per_holder, ExplicitRotation MlDsa87 guard, unstaged FinalizeVerifiedUpgrade refusal, and SagaRun / ReadOnly resume refusals.
#[test]
fn ceilings_explicit_rotation_unstaged_finalize_and_key_scope_refusals() {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_time()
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
    let adapter = build_adapter(
        presence,
        KeyringCustodySettingsOverrides {
            max_entitlement_envelopes_per_holder: Some(1),
            ..Default::default()
        },
    );
    let persist_plan = CustodyStagePlanParams::new(CustodyStagePlanParamsInfallibleParams {
        operation_plan: RoleAndFinalityScopedOperationPlan::SharedCompensable {
            device_role: DeviceRole::Root,
            operation: SharedCompensableOperation::PersistEntitlementEnvelope,
            execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
        },
        expected_blob_version: CustodyBlobVersion::V1,
        wrapping_key_protection: WrappingKeyProtectionKind::OsNativeKeystore,
        kdf_profile: CustodyKdfProfile::Kmac256Sp800_185,
        user_presence_mode: CustodyUserPresenceMode::InteractiveDaemonConfirmation,
        admits_crash_repetition: false,
    });
    let finalize_plan = CustodyStagePlanParams::new(CustodyStagePlanParamsInfallibleParams {
        operation_plan: RoleAndFinalityScopedOperationPlan::SharedResumable {
            device_role: DeviceRole::Root,
            operation: SharedResumableOperation::FinalizeVerifiedUpgrade,
            execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
        },
        expected_blob_version: CustodyBlobVersion::V1,
        wrapping_key_protection: WrappingKeyProtectionKind::OsNativeKeystore,
        kdf_profile: CustodyKdfProfile::Kmac256Sp800_185,
        user_presence_mode: CustodyUserPresenceMode::InteractiveDaemonConfirmation,
        admits_crash_repetition: false,
    });

    let env1 = build_persist_entitlement_envelope_request(
        PersistEntitlementEnvelopeRequestOverrides::default(),
    );
    let mut env2 = build_persist_entitlement_envelope_request(
        PersistEntitlementEnvelopeRequestOverrides::default(),
    );
    env2.interval_index = match protocol_products::deployment_identity::IntervalIndex::try_new(
        protocol_products::deployment_identity::IntervalIndexConstructorParams {
            form_descriptor:
                protocol_products::deployment_identity::IntervalIndexFormDescriptor::UnconstrainedU64,
            view: protocol_products::deployment_identity::IntervalIndexView { interval: 99_u64 },
        },
    ) {
        Ok(i) => i,
        Err(e) => panic!("valid interval: {e}"),
    };

    // Act
    let first_ok = adapter
        .invoke(
            CustodyPortParams {
                plan_params: persist_plan,
            },
            CustodyPortPayload {
                idempotency_key: make_key(IdempotencyScopeKind::StageExecution, 0x21),
                envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                    CustodyFamilyInput::PersistEntitlementEnvelope(Box::new(env1)),
                )),
            },
        )
        .await;
    let second_ceiling = adapter
        .invoke(
            CustodyPortParams {
                plan_params: persist_plan,
            },
            CustodyPortPayload {
                idempotency_key: make_key(IdempotencyScopeKind::StageExecution, 0x22),
                envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                    CustodyFamilyInput::PersistEntitlementEnvelope(Box::new(env2)),
                )),
            },
        )
        .await;

    let bad_rot_req = build_recover_root_from_holder_seed_request(
        RecoverRootFromHolderSeedRequestOverrides {
            recovery_mode: Some(CustodyRecoveryMode::ExplicitRotation),
            signing_scheme: Some(SignatureSchemeId::MlDsa87),
            expected_pq_anchor_commitment: Some(build_pq_key_commitment(
                PqKeyCommitmentConstructorParamsOverrides::default(),
            )),
            ..Default::default()
        },
    );
    let rot_refused = adapter
        .invoke(
            CustodyPortParams {
                plan_params: root_plan(RootOnlyCompensableOperation::RecoverRootFromHolderSeed),
            },
            CustodyPortPayload {
                idempotency_key: make_key(IdempotencyScopeKind::StageExecution, 0x23),
                envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                    CustodyFamilyInput::RecoverRootFromHolderSeed(Box::new(bad_rot_req)),
                )),
            },
        )
        .await;

    let hdr = custody_port::declaration::build_custody_blob_header(
        custody_port::declaration::CustodyBlobHeaderOverrides::default(),
    );
    let principal_id = match PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0x22_u8; EVM_PRINCIPAL_ID_BYTES],
        }),
    }) {
        Ok(p) => p,
        Err(e) => panic!("valid principal: {e}"),
    };
    let unstaged_finalize = adapter
        .invoke(
            CustodyPortParams {
                plan_params: finalize_plan,
            },
            CustodyPortPayload {
                idempotency_key: make_key(IdempotencyScopeKind::StageExecution, 0x24),
                envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                    CustodyFamilyInput::FinalizeVerifiedUpgrade(FinalizeVerifiedUpgradeRequest {
                        source_blob_version: CustodyBlobVersion::V1,
                        target_blob_version: CustodyBlobVersion::V1,
                        principal_id,
                        staged_blob_headers: BTreeSet::from([hdr]),
                        superseded_blob_headers: BTreeSet::from([hdr]),
                        presence_confirmation_nonce: None,
                    }),
                )),
            },
        )
        .await;

    let saga_scope_refused = adapter
        .invoke(
            CustodyPortParams {
                plan_params: read_plan(DeviceRole::Root),
            },
            CustodyPortPayload {
                idempotency_key: make_key(IdempotencyScopeKind::SagaRun, 0x25),
                envelope: CustodyInvocationEnvelope::ResumeByKey,
            },
        )
        .await;

    let readonly_resume_refused = adapter
        .invoke(
            CustodyPortParams {
                plan_params: read_plan(DeviceRole::Root),
            },
            CustodyPortPayload {
                idempotency_key: make_key(IdempotencyScopeKind::StageExecution, 0x26),
                envelope: CustodyInvocationEnvelope::ResumeByKey,
            },
        )
        .await;

    // Assert
    assert!(first_ok.is_ok());
    let ceiling_err = match second_ceiling {
        Err(e) => e,
        Ok(_) => panic!("expected max_entitlement_envelopes_per_holder refusal"),
    };
    assert_eq!(ceiling_err.disposition(), CustodyDisposition::ValueRefusal);

    let rot_err = match rot_refused {
        Err(e) => e,
        Ok(_) => panic!("expected ExplicitRotation guard refusal"),
    };
    assert_eq!(rot_err.disposition(), CustodyDisposition::ValueRefusal);
    assert_eq!(rot_err.into_unconsumed_inputs().secrets().len(), 1);

    let fin_err = match unstaged_finalize {
        Err(e) => e,
        Ok(_) => panic!("expected StagedBlobUnverified refusal"),
    };
    assert_eq!(fin_err.disposition(), CustodyDisposition::ValueRefusal);
    assert!(matches!(
        fin_err
            .downcast_member_source::<KeyringCustodyError>()
            .map(KeyringCustodyError::cause),
        Some(KeyringCustodyCause::UpgradeVerification {
            reason: KeyringUpgradeVerificationReason::StagedBlobUnverified,
            ..
        })
    ));

    let saga_err = match saga_scope_refused {
        Err(e) => e,
        Ok(_) => panic!("expected SagaRun scope refusal"),
    };
    assert_eq!(
        saga_err.refusal_detail().map(|d| d.kind()),
        Some(CustodyRefusalDetailKind::InvalidExecutionIdempotencyKey)
    );

    let ro_err = match readonly_resume_refused {
        Err(e) => e,
        Ok(_) => panic!("expected ReadOnly ResumeByKey refusal"),
    };
    assert_eq!(
        ro_err.refusal_detail().map(|d| d.kind()),
        Some(CustodyRefusalDetailKind::MissingInFlightResumeRecord)
    );
    });
}
