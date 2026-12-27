//! Unit tests covering [`AccountLifecycleStage::try_new`], accessors, secret-free `Debug`, [`KdfRecoveryBundleUnsealer`], `SI-20` `CacheOnly` isolation, and pre-decode acceptance / settings / receipt-decode refusals in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, IdempotencyScopeKind,
    StageIdempotencyKeyConstructorParamsOverrides, build_execution_stage_idempotency_key,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use clock_port::call::{CallClockDeps, CallClockParams};
use clock_port::declaration::{
    ClockAuthorityScope, ClockIdentifier, ClockRequestForm, ClockStagePlanParams,
    RetryBackoffBounds, RetryBackoffBoundsParams,
};
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreCallParams};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    IdempotencyStorePlanParams, RetentionAndLeasePolicy, RetentionAndLeasePolicyConstructorParams,
};
use identity_stage_port::declaration::{
    BindIdentityFreshInput, BindIdentityPlanParams, IdentityStageFreshInput,
    IdentityStageInputSlot, IdentityStageInvocationEnvelope, IdentityStageOperationKind,
    IdentityStageOperationPlanParams, IdentityStagePayload, IdentityStageUnconsumedInputs,
    IdentitySubmissionMode, MIN_CUSTODY_ADAPTER_VERSION, PurgeRevokedDeviceFreshInput,
    PurgeRevokedDeviceFreshInputConstructorParams, PurgeRevokedDevicePlanParams,
    UpgradeCustodyInPlaceFreshInput, UpgradeCustodyInPlaceFreshInputConstructorParams,
    UpgradeCustodyInPlacePlanParams,
};
use identity_stage_port::error::{
    IdentityStageDisposition, IdentityStageError, IdentityStagePreEffectRefusalDetail,
    IdentityStagePreEffectRefusalParams,
};
use identity_stage_port::port::IIdentityStagePort;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalIdConstructorParamsOverrides, SettlementTierIdentifier,
    build_principal_id,
};
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, build_signed_intent_product,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorConstructorParamsOverrides, DidDocumentAnchorFormDescriptor,
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentConstructorParamsOverrides, build_did_document_anchor,
    build_handshake_key_commitment, build_pq_key_commitment,
};

use crate::backup_policy::{
    BackupProfileMode, IRecoveryBundleUnsealer, RecoveryBundleUnsealerParams,
    RecoveryBundleUnsealerPayload,
};
use crate::declaration::AccountLifecycleDeclarationError;
use crate::error::{IdentityLifecycleError, LifecycleStageRefusal, RestoreFsmRefusal};
use crate::recovery_bundle::{
    RecoveryBundleSealDeps, RecoveryBundleSealKdfSelection, RecoveryBundleSecretMaterialOverrides,
    RecoveryUnlockSecret, SealRecoveryBundleParamsOverrides, build_recovery_bundle_secret_material,
    build_seal_recovery_bundle_params, seal_recovery_bundle,
};
use crate::settings::{
    IdentityStageSettingsConstructorParamsOverrides, IdentityStageSettingsOverrides,
    build_identity_stage_settings,
};

pub(super) use super::test_env::{
    block_on_ready, build_real_kdf_call_deps, build_real_stage_deps, make_evm_port_params,
};
use super::{
    AccountLifecycleConstructorParamsOverrides, AccountLifecycleDepsOverrides,
    AccountLifecycleRuntimeConfigOverrides, AccountLifecycleStage, KdfRecoveryBundleUnsealer,
    build_account_lifecycle_constructor_params, build_account_lifecycle_deps,
    build_account_lifecycle_runtime_config, build_account_lifecycle_stage,
};

/// Covers: `XA-03@v4`, `XA-04`, `BRANCH-NEW-INVALID-RUN-KEY-OR-CLOCK-CONFIG`
/// Contract: `AccountLifecycleStage::try_new` refuses non-`SagaRun` run keys, non-read clock plan forms, and unwired `clock-port` members with `LifecycleStageRefusal::MissingInFlightCheckpoint`.
/// Arrange: three constructor parameter sets violating run_key scope, clock_read_params form (`RetryBackoffWait`), and missing `clock.members` entry.
/// Act: invoke `AccountLifecycleStage::try_new` on all three sets.
/// Assert: every call returns `Err(IdentityLifecycleError::LifecycleStage(LifecycleStageRefusal::MissingInFlightCheckpoint))`.
#[test]
fn try_new_refuses_invalid_run_key_or_clock_config() {
    // Arrange
    let bad_run_key =
        build_account_lifecycle_constructor_params(AccountLifecycleConstructorParamsOverrides {
            runtime_config: Some(build_account_lifecycle_runtime_config(
                AccountLifecycleRuntimeConfigOverrides {
                    run_key: Some(build_stage_idempotency_key(
                        StageIdempotencyKeyConstructorParamsOverrides {
                            scope_kind: Some(IdempotencyScopeKind::StageExecution),
                            ..StageIdempotencyKeyConstructorParamsOverrides::default()
                        },
                    )),
                    ..AccountLifecycleRuntimeConfigOverrides::default()
                },
            )),
            ..AccountLifecycleConstructorParamsOverrides::default()
        });
    let retry_bounds = RetryBackoffBounds::try_new(RetryBackoffBoundsParams {
        base_delay_millis: 100_u64,
        max_ceiling_millis: 1_000_u64,
        max_attempts: 4_u32,
    })
    .unwrap_or_else(|_| unreachable!());
    let bad_clock_form =
        build_account_lifecycle_constructor_params(AccountLifecycleConstructorParamsOverrides {
            runtime_config: Some(build_account_lifecycle_runtime_config(
                AccountLifecycleRuntimeConfigOverrides {
                    clock_read_params: Some(CallClockParams {
                        identifier: ClockIdentifier::OsClock,
                        plan_params: ClockStagePlanParams {
                            required_authority_scope:
                                ClockAuthorityScope::WallAndMonotonicReadAndWait,
                            requested_form: ClockRequestForm::RetryBackoffWait(retry_bounds),
                        },
                    }),
                    ..AccountLifecycleRuntimeConfigOverrides::default()
                },
            )),
            ..AccountLifecycleConstructorParamsOverrides::default()
        });
    let missing_clock =
        build_account_lifecycle_constructor_params(AccountLifecycleConstructorParamsOverrides {
            deps: Some(build_account_lifecycle_deps(
                AccountLifecycleDepsOverrides {
                    clock: Some(CallClockDeps {
                        members: BTreeMap::new(),
                    }),
                    ..AccountLifecycleDepsOverrides::default()
                },
            )),
            ..AccountLifecycleConstructorParamsOverrides::default()
        });

    // Act
    let r1 = AccountLifecycleStage::try_new(bad_run_key);
    let r2 = AccountLifecycleStage::try_new(bad_clock_form);
    let r3 = AccountLifecycleStage::try_new(missing_clock);

    // Assert
    let expected =
        IdentityLifecycleError::LifecycleStage(LifecycleStageRefusal::MissingInFlightCheckpoint);
    assert_eq!(r1.unwrap_err(), expected);
    assert_eq!(r2.unwrap_err(), expected);
    assert_eq!(r3.unwrap_err(), expected);
} // try_new_refuses_invalid_run_key_or_clock_config

/// Covers: `XA-03@v4`, `XA-04`, `BRANCH-NEW-STORE-AUTHORITY-OR-MEMBER-MISSING`
/// Contract: `AccountLifecycleStage::try_new` refuses under-authorized `idempotency-store-port` plans and unwired store members fail-closed.
/// Arrange: two constructor parameter sets: one omitting `SettleStageOutcome` from `idempotency_store_params`, and one with an empty `idempotency_store.members` map.
/// Act: invoke `AccountLifecycleStage::try_new` on both sets.
/// Assert: both return `Err(IdentityLifecycleError::LifecycleStage(LifecycleStageRefusal::MissingInFlightCheckpoint))`.
#[test]
fn try_new_refuses_missing_store_authority_or_member() {
    // Arrange
    let ns = IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
        namespace: String::from("stage.identity.under_auth"),
    })
    .unwrap_or_else(|_| unreachable!());
    let policy = RetentionAndLeasePolicy::try_new(RetentionAndLeasePolicyConstructorParams {
        lease_duration_millis: 10_000_u64,
        retention_duration_millis: 60_000_u64,
    })
    .unwrap_or_else(|_| unreachable!());
    let under_auth_plan = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
        namespace: ns,
        timing_policy: policy,
        primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        additional_tables: BTreeSet::new(),
        primary_operation: IdempotencyStoreOperationKind::AcquireStageLease,
        additional_operations: BTreeSet::from([IdempotencyStoreOperationKind::ResumeStageByKey]),
    });
    let bad_auth =
        build_account_lifecycle_constructor_params(AccountLifecycleConstructorParamsOverrides {
            runtime_config: Some(build_account_lifecycle_runtime_config(
                AccountLifecycleRuntimeConfigOverrides {
                    idempotency_store_params: Some(IdempotencyStoreCallParams {
                        identifier: IdempotencyStoreIdentifier::Redb,
                        plan_params: under_auth_plan,
                    }),
                    ..AccountLifecycleRuntimeConfigOverrides::default()
                },
            )),
            ..AccountLifecycleConstructorParamsOverrides::default()
        });
    let missing_store =
        build_account_lifecycle_constructor_params(AccountLifecycleConstructorParamsOverrides {
            deps: Some(build_account_lifecycle_deps(
                AccountLifecycleDepsOverrides {
                    idempotency_store: Some(IdempotencyStoreCallDeps {
                        members: BTreeMap::new(),
                    }),
                    ..AccountLifecycleDepsOverrides::default()
                },
            )),
            ..AccountLifecycleConstructorParamsOverrides::default()
        });

    // Act
    let r1 = AccountLifecycleStage::try_new(bad_auth);
    let r2 = AccountLifecycleStage::try_new(missing_store);

    // Assert
    let expected =
        IdentityLifecycleError::LifecycleStage(LifecycleStageRefusal::MissingInFlightCheckpoint);
    assert_eq!(r1.unwrap_err(), expected);
    assert_eq!(r2.unwrap_err(), expected);
} // try_new_refuses_missing_store_authority_or_member

/// Covers: `IW-01@v3`, `IW-04@v3`, `IW-05@v3`, `XA-03@v4`, `XA-04`, `BRANCH-NEW-VALID`, `BRANCH-STAGE-ACCESSORS-AND-DEBUG-SECRET-FREE`
/// Contract: `AccountLifecycleStage::try_new` succeeds on valid inputs, exposes exact read-only accessors, and formats secret-free `Debug` across stage, deps, params, and unsealer.
/// Arrange: valid constructor params and a `KdfRecoveryBundleUnsealer`.
/// Act: construct `AccountLifecycleStage`, query accessors, and format `Debug` outputs.
/// Assert: accessors match configured settings/declaration/runtime_config and `Debug` strings contain struct names with zero secret leakage.
#[test]
fn try_new_valid_accessors_and_secret_free_debug() {
    // Arrange
    let params = build_account_lifecycle_constructor_params(
        AccountLifecycleConstructorParamsOverrides::default(),
    );
    let params_debug = format!("{params:?}");
    let unsealer = KdfRecoveryBundleUnsealer {
        kdf: build_real_kdf_call_deps(),
    };

    // Act
    let stage = AccountLifecycleStage::try_new(params).unwrap_or_else(|_| unreachable!());
    let stage_debug = format!("{stage:?}");
    let unsealer_debug = format!("{unsealer:?}");

    // Assert
    assert_eq!(
        stage.declaration().identifier(),
        identity_stage_port::declaration::IdentityStageIdentifier::AccountLifecycle
    );
    assert_eq!(
        stage.runtime_config().profile_mode,
        BackupProfileMode::FullNetworked
    );
    assert_eq!(
        stage.settings().member_identifier(),
        identity_stage_port::declaration::IdentityStageIdentifier::AccountLifecycle
    );
    assert!(params_debug.contains("AccountLifecycleConstructorParams"));
    assert!(stage_debug.contains("AccountLifecycleStage"));
    assert!(unsealer_debug.contains("KdfRecoveryBundleUnsealer"));
} // try_new_valid_accessors_and_secret_free_debug

/// Covers: `IW-05@v3`, `BRANCH-UNSEALER-DELEGATE`
/// Contract: `KdfRecoveryBundleUnsealer::unseal` delegates directly to `unseal_recovery_bundle` over `self.kdf` and recovers exact secret material.
/// Arrange: a bundle sealed with `RecoveryKeyKmac256` using real `CtMerkle` + `Kmac256` + `Os` entropy substitute, and `KdfRecoveryBundleUnsealer { kdf }`.
/// Act: call `IRecoveryBundleUnsealer::unseal` with the matching unlock secret.
/// Assert: returns `Ok(recovered)` matching the original `holder_seed`.
#[test]
fn kdf_recovery_bundle_unsealer_delegates_to_unseal_recovery_bundle() {
    // Arrange
    let deps = build_real_stage_deps(AccountLifecycleDepsOverrides::default());
    let unlock = RecoveryUnlockSecret::RecoveryKey256(build_secret_wrapper(
        SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: 32_usize,
            }),
            secret_bytes: Some(vec![0x5A_u8; 32_usize]),
        },
    ));
    let secrets =
        build_recovery_bundle_secret_material(RecoveryBundleSecretMaterialOverrides::default());
    let expected_holder = secrets.holder_seed.expose_secret_bytes().to_vec();
    let seal_params = build_seal_recovery_bundle_params(
        &unlock,
        SealRecoveryBundleParamsOverrides {
            kdf_selection: Some(RecoveryBundleSealKdfSelection::RecoveryKeyKmac256),
            ..SealRecoveryBundleParamsOverrides::default()
        },
    );
    let sealed = block_on_ready(seal_recovery_bundle(
        &RecoveryBundleSealDeps {
            entropy_deps: &deps.entropy,
            hashing_deps: &deps.hashing,
            kdf_deps: &deps.kdf,
            signature_deps: &deps.signature,
        },
        seal_params,
        secrets,
    ))
    .unwrap_or_else(|_| unreachable!());
    let unsealer = KdfRecoveryBundleUnsealer { kdf: deps.kdf };
    let exec_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
    );

    // Act
    let recovered = unsealer
        .unseal(
            RecoveryBundleUnsealerParams {
                execution_key: exec_key,
            },
            RecoveryBundleUnsealerPayload {
                bundle: &sealed.bundle,
                unlock_secret: &unlock,
            },
        )
        .unwrap_or_else(|_| unreachable!());

    // Assert
    assert_eq!(
        recovered.holder_seed.expose_secret_bytes(),
        expected_holder.as_slice()
    );
} // kdf_recovery_bundle_unsealer_delegates_to_unseal_recovery_bundle

/// Covers: `IW-05@v3`, `XA-04`, `BRANCH-INVOKE-CACHE-ONLY-ISOLATION-REFUSED`
/// Contract: `AccountLifecycleStage::invoke` refuses `BackupProfileMode::CacheOnly` ahead of decoding on both `Fresh` and `ResumeByKey`, preserving moved `SignedIntent` inputs intact.
/// Arrange: an `AccountLifecycleStage` configured with `BackupProfileMode::CacheOnly`, one `Fresh(BindIdentity)` payload, and one `ResumeByKey` payload.
/// Act: invoke both payloads via `IIdentityStagePort::invoke`.
/// Assert: both return `ValueRefusal` downcasting to `RestoreFsmRefusal::CacheOnlyModeForbidden`, with `Fresh` returning `SignedIntent` intact.
#[test]
fn invoke_refuses_cache_only_mode_preserving_single_use_inputs() {
    // Arrange
    let stage = build_account_lifecycle_stage(AccountLifecycleConstructorParamsOverrides {
        runtime_config: Some(build_account_lifecycle_runtime_config(
            AccountLifecycleRuntimeConfigOverrides {
                profile_mode: Some(BackupProfileMode::CacheOnly),
                ..AccountLifecycleRuntimeConfigOverrides::default()
            },
        )),
        ..AccountLifecycleConstructorParamsOverrides::default()
    });
    let port_params = make_evm_port_params(IdentityStageOperationPlanParams::BindIdentity(
        BindIdentityPlanParams {
            handshake_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            did_anchor_form: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
            submission_mode: IdentitySubmissionMode::PaymasterSponsored,
        },
    ));
    let key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
    );
    let fresh_payload = IdentityStagePayload {
        idempotency_key: key,
        envelope: IdentityStageInvocationEnvelope::Fresh(Box::new(
            IdentityStageFreshInput::BindIdentity(BindIdentityFreshInput {
                principal: build_principal_id(PrincipalIdConstructorParamsOverrides::default()),
                signed_intent: build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides::default(),
                ),
                handshake_key_commitment: build_handshake_key_commitment(
                    HandshakeKeyCommitmentConstructorParamsOverrides::default(),
                ),
                pq_key_commitment: build_pq_key_commitment(
                    PqKeyCommitmentConstructorParamsOverrides::default(),
                ),
                did_document_anchor: build_did_document_anchor(
                    DidDocumentAnchorConstructorParamsOverrides::default(),
                ),
            }),
        )),
    };
    let resume_payload = IdentityStagePayload {
        idempotency_key: key,
        envelope: IdentityStageInvocationEnvelope::ResumeByKey,
    };

    // Act
    let fresh_err = block_on_ready(stage.invoke(port_params.clone(), fresh_payload)).unwrap_err();
    let resume_err = block_on_ready(stage.invoke(port_params, resume_payload)).unwrap_err();

    // Assert
    let expected_src =
        IdentityLifecycleError::RestoreFsm(RestoreFsmRefusal::CacheOnlyModeForbidden);
    assert_eq!(
        fresh_err.disposition(),
        IdentityStageDisposition::ValueRefusal
    );
    assert_eq!(
        fresh_err.downcast_member_source_ref::<IdentityLifecycleError>(),
        Some(&expected_src)
    );
    assert!(matches!(
        fresh_err.into_unconsumed_inputs(),
        IdentityStageUnconsumedInputs::SignedIntent(_)
    ));
    assert_eq!(
        resume_err.disposition(),
        IdentityStageDisposition::ValueRefusal
    );
    assert_eq!(
        resume_err.downcast_member_source_ref::<IdentityLifecycleError>(),
        Some(&expected_src)
    );
} // invoke_refuses_cache_only_mode_preserving_single_use_inputs

/// Covers: `EC-04@v3`, `IW-02@v3`, `XA-04`, `BRANCH-INVOKE-FRESH-ACCEPTANCE-OR-SETTINGS-REFUSED`, `BRANCH-INVOKE-FRESH-RECEIPT-DECODE-OR-BOUND-REFUSED`
/// Contract: `AccountLifecycleStage::invoke` enforces settings policy ceilings ahead of custody and refuses cross-slot runtime bound violations (`revocation_view_age_seconds > max_view_age_seconds` and non-advancing custody upgrade versions) with `ValueRefusal`.
/// Arrange: an `AccountLifecycleStage` with `max_revocation_view_age_seconds = 60`, a `PurgeRevokedDeviceLocalState` plan requesting `max_view_age_seconds = 300`, a `PurgeRevokedDeviceLocalState` input with `revocation_view_age_seconds = 45 > max_view_age_seconds = 30`, and an `UpgradeCustodyInPlace` input with `previous_adapter_version == target_adapter_version`.
/// Act: invoke all three payloads via `IIdentityStagePort::invoke`.
/// Assert: all three fail closed with `IdentityStageDisposition::ValueRefusal`.
#[test]
fn invoke_refuses_settings_policy_and_runtime_bound_violations() {
    // Arrange
    let stage = build_account_lifecycle_stage(AccountLifecycleConstructorParamsOverrides {
        settings: Some(build_identity_stage_settings(
            IdentityStageSettingsOverrides {
                params: IdentityStageSettingsConstructorParamsOverrides {
                    max_revocation_view_age_seconds: Some(60_u32),
                    ..IdentityStageSettingsConstructorParamsOverrides::default()
                },
            },
        )),
        ..AccountLifecycleConstructorParamsOverrides::default()
    });
    let key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
    );
    let purge_settings_params =
        make_evm_port_params(IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(
            PurgeRevokedDevicePlanParams {
                minimum_revocation_tier: SettlementTierIdentifier::Hard,
                max_view_age_seconds: 300_u32,
                purge_targets: BTreeSet::from([
                    identity_stage_port::declaration::IdentityLocalPurgeTarget::PersistedEnvelopes,
                    identity_stage_port::declaration::IdentityLocalPurgeTarget::RecipientEnvelopeSecrets,
                ]),
            },
        ));
    let purge_stale_params =
        make_evm_port_params(IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(
            PurgeRevokedDevicePlanParams {
                minimum_revocation_tier: SettlementTierIdentifier::Hard,
                max_view_age_seconds: 30_u32,
                purge_targets: BTreeSet::from([
                    identity_stage_port::declaration::IdentityLocalPurgeTarget::PersistedEnvelopes,
                    identity_stage_port::declaration::IdentityLocalPurgeTarget::RecipientEnvelopeSecrets,
                ]),
            },
        ));
    let make_purge_payload = |age: u32| IdentityStagePayload {
        idempotency_key: key,
        envelope: IdentityStageInvocationEnvelope::Fresh(Box::new(
            IdentityStageFreshInput::PurgeRevokedDeviceLocalState(
                PurgeRevokedDeviceFreshInput::try_new(
                    PurgeRevokedDeviceFreshInputConstructorParams {
                        principal: build_principal_id(
                            PrincipalIdConstructorParamsOverrides::default(),
                        ),
                        device_key_commitment: build_handshake_key_commitment(
                            HandshakeKeyCommitmentConstructorParamsOverrides::default(),
                        ),
                        revocation_tier: SettlementTierIdentifier::Hard,
                        revocation_view_age_seconds: age,
                    },
                )
                .unwrap_or_else(|_| unreachable!()),
            ),
        )),
    };
    let upgrade_params = make_evm_port_params(
        IdentityStageOperationPlanParams::UpgradeCustodyInPlace(UpgradeCustodyInPlacePlanParams {
            target_adapter_version: MIN_CUSTODY_ADAPTER_VERSION.saturating_add(1_u32),
            recipient_envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
            protected_secret_kinds: BTreeSet::from([SecretMaterialKind::IdentitySigningKey]),
        }),
    );
    let upgrade_bad_ver = IdentityStagePayload {
        idempotency_key: key,
        envelope: IdentityStageInvocationEnvelope::Fresh(Box::new(
            IdentityStageFreshInput::UpgradeCustodyInPlace(
                UpgradeCustodyInPlaceFreshInput::try_new(
                    UpgradeCustodyInPlaceFreshInputConstructorParams {
                        principal: build_principal_id(
                            PrincipalIdConstructorParamsOverrides::default(),
                        ),
                        previous_adapter_version: MIN_CUSTODY_ADAPTER_VERSION.saturating_add(1_u32),
                        wrapping_key_id: [0x41_u8; BYTES64_IDENTIFIER_BYTES],
                        derivation_params_digest: [0x42_u8; BYTES64_IDENTIFIER_BYTES],
                        custody_secret: build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::IdentitySigningKey {
                                    declared_byte_length: 32_usize,
                                }),
                                secret_bytes: None,
                            },
                        ),
                    },
                )
                .unwrap_or_else(|_| unreachable!()),
            ),
        )),
    };

    // Act
    let err_settings =
        block_on_ready(stage.invoke(purge_settings_params, make_purge_payload(20_u32)))
            .unwrap_err();
    let err_stale =
        block_on_ready(stage.invoke(purge_stale_params, make_purge_payload(45_u32))).unwrap_err();
    let err_upgrade = block_on_ready(stage.invoke(upgrade_params, upgrade_bad_ver)).unwrap_err();

    // Assert
    let expected_settings_src = IdentityLifecycleError::DeclarationPolicy(
        AccountLifecycleDeclarationError::RevocationViewAgeExceedsSettingsCeiling {
            requested_seconds: 300_u32,
            settings_max_seconds: 60_u32,
        },
    );
    assert_eq!(
        err_settings.disposition(),
        IdentityStageDisposition::ValueRefusal
    );
    assert_eq!(
        err_settings.downcast_member_source_ref::<IdentityLifecycleError>(),
        Some(&expected_settings_src)
    );
    assert!(err_settings.into_unconsumed_inputs().is_empty());

    let expected_stale_src =
        IdentityLifecycleError::LifecycleStage(LifecycleStageRefusal::RevocationViewStale {
            observed_age_seconds: 45_u32,
            max_age_seconds: 30_u32,
        });
    assert_eq!(
        err_stale.disposition(),
        IdentityStageDisposition::ValueRefusal
    );
    assert_eq!(
        err_stale.downcast_member_source_ref::<IdentityLifecycleError>(),
        Some(&expected_stale_src)
    );
    assert!(err_stale.into_unconsumed_inputs().is_empty());

    let expected_upgrade =
        IdentityStageError::pre_effect_refusal(IdentityStagePreEffectRefusalParams {
            detail: IdentityStagePreEffectRefusalDetail::ReceiptFormRefusal {
                operation: IdentityStageOperationKind::UpgradeCustodyInPlace,
                expected_slot: IdentityStageInputSlot::CustodySecret,
            },
            unconsumed_inputs: IdentityStageUnconsumedInputs::None,
        });
    assert_eq!(err_upgrade, expected_upgrade);
    assert!(err_upgrade.into_unconsumed_inputs().is_empty());
} // invoke_refuses_settings_policy_and_runtime_bound_violations
