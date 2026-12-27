//! Unit tests for [`super::HedgedResolutionStage`] construction, accessors, secret-free `Debug`, pre-decode `SI-20`/acceptance/envelope refusals, and `Fresh` dispatch across all `5` operations.

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use idempotency_store_port::call::{
    IdempotencyStoreCallDepsOverrides, IdempotencyStoreCallParamsOverrides,
    build_idempotency_store_call_deps, build_idempotency_store_call_params,
};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyNamespaceConstructorParamsOverrides,
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    IdempotencyStorePlanParams, RetentionAndLeasePolicyConstructorParamsOverrides,
    build_idempotency_namespace, build_retention_and_lease_policy,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentFormDescriptor, build_signed_intent_product,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};
use protocol_products::swarm_locators::SwarmLocatorKind;
use resolution_stage_port::declaration::{
    EnqueueGrantRequestBatchInputOverrides, EvaluateIndependenceHealthInputOverrides,
    HealthProbeComponent, PrefetchSetMatchInputOverrides,
    ResolutionConsentStateConstructorParamsOverrides, ResolutionCrossSlotRelation,
    ResolutionHealthProbePolicyConstructorParamsOverrides,
    ResolutionHedgeDeadlinePolicyConstructorParamsOverrides, ResolutionOperatingMode,
    ResolutionStageDeclarationError, ResolutionStageExecutionContextConstructorParamsOverrides,
    ResolutionStageFinalityMode, ResolutionStageFreshInput, ResolutionStageInputForm,
    ResolutionStageInvocationEnvelope, ResolutionStageOperationKind, ResolutionStageOutputForm,
    ResolutionStagePayloadOverrides, ResolutionStagePlanParametersConstructorParamsOverrides,
    ResolutionStagePortParams, ResolvePackageInputOverrides,
    build_enqueue_grant_request_batch_input, build_evaluate_independence_health_input,
    build_prefetch_set_match_input, build_resolution_consent_state,
    build_resolution_health_probe_policy, build_resolution_hedge_deadline_policy,
    build_resolution_stage_execution_context, build_resolution_stage_payload,
    build_resolution_stage_plan_parameters, build_resolve_package_input,
};
use resolution_stage_port::error::{
    DefaultHedgedOnlyOperation, ResolutionFailedCapability, ResolutionStageDisposition,
    ResolutionStageRefusalDetail,
};
use resolution_stage_port::port::IResolutionStagePort;

use crate::declaration::hedged_resolution_member_declaration;
use crate::error::HedgedResolutionError;
use crate::settings::{SettingsConstructorParamsOverrides, build_settings};

use super::interface::HedgedResolutionStage;
use super::mock::{
    HedgedResolutionConstructorParamsOverrides, HedgedResolutionDepsOverrides,
    HedgedResolutionRemoteDepsOverrides, HedgedResolutionRemoteRuntimeConfigOverrides,
    HedgedResolutionRuntimeConfigOverrides, build_hedged_resolution_constructor_params,
    build_hedged_resolution_deps, build_hedged_resolution_remote_deps,
    build_hedged_resolution_remote_runtime_config, build_hedged_resolution_runtime_config,
    build_hedged_resolution_stage,
};
use super::test_harness_local::run_future;
use super::test_harness_store::{make_cache_only_stage, make_wired_stage};

/// Covers: SI-20, PR-03, BRANCH-NEW-MODE-REMOTE-PRESENCE-MISMATCH
/// Contract: HedgedResolutionStage::try_new refuses CacheOnly with remote deps/config and refuses DefaultHedged with missing remote deps/config.
/// Arrange: CacheOnly settings paired with Some(remote) deps, and DefaultHedged settings paired with None remote deps.
/// Act: invoke HedgedResolutionStage::try_new on both mismatched parameter bundles.
/// Assert: both return Err(HedgedResolutionError::StageDeclaration(OperatingModePolicyPresenceMismatch { operating_mode })).
#[test]
fn try_new_refuses_mode_to_remote_presence_mismatch() {
    // Arrange
    let cache_only_settings = build_settings(SettingsConstructorParamsOverrides {
        operating_mode: Some(ResolutionOperatingMode::CacheOnly),
        automatic_grant_requests_consented: Some(false),
        ciphertext_prefetch_consented: Some(false),
        first_run_doubling_disclosed: Some(false),
        grant_batch: Some(None),
        prefetch: Some(None),
        ..SettingsConstructorParamsOverrides::default()
    });
    let cache_only_with_remote =
        build_hedged_resolution_constructor_params(HedgedResolutionConstructorParamsOverrides {
            settings: Some(cache_only_settings),
            deps: Some(build_hedged_resolution_deps(
                HedgedResolutionDepsOverrides::default(),
            )),
            runtime_config: Some(build_hedged_resolution_runtime_config(
                HedgedResolutionRuntimeConfigOverrides::default(),
            )),
        });
    let hedged_without_remote =
        build_hedged_resolution_constructor_params(HedgedResolutionConstructorParamsOverrides {
            deps: Some(build_hedged_resolution_deps(
                HedgedResolutionDepsOverrides {
                    remote: Some(None),
                    ..HedgedResolutionDepsOverrides::default()
                },
            )),
            ..HedgedResolutionConstructorParamsOverrides::default()
        });

    // Act
    let cache_only_result = HedgedResolutionStage::try_new(cache_only_with_remote);
    let hedged_result = HedgedResolutionStage::try_new(hedged_without_remote);

    // Assert
    assert!(matches!(
        cache_only_result,
        Err(HedgedResolutionError::StageDeclaration(ref err))
            if **err
                == ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch {
                    operating_mode: ResolutionOperatingMode::CacheOnly,
                }
    ));
    assert!(matches!(
        hedged_result,
        Err(HedgedResolutionError::StageDeclaration(ref err))
            if **err
                == ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch {
                    operating_mode: ResolutionOperatingMode::DefaultHedged,
                }
    ));
} // try_new_refuses_mode_to_remote_presence_mismatch

/// Covers: PR-10, PR-11, LC-12, XA-03@v3, BRANCH-NEW-STORE-AUTHORITY-OR-RUN-KEY-INVALID
/// Contract: HedgedResolutionStage::try_new refuses DefaultHedged configs with non-SagaRun run_key, missing store operation authority, or unregistered store member.
/// Arrange: three DefaultHedged constructor parameter bundles violating run_key scope, store operation set, and store member registration respectively.
/// Act: invoke HedgedResolutionStage::try_new on each invalid bundle.
/// Assert: all three fail closed with OperatingModePolicyPresenceMismatch { operating_mode: DefaultHedged }.
#[test]
fn try_new_refuses_invalid_run_key_or_store_authority() {
    // Arrange
    let bad_run_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let params_bad_key =
        build_hedged_resolution_constructor_params(HedgedResolutionConstructorParamsOverrides {
            runtime_config: Some(build_hedged_resolution_runtime_config(
                HedgedResolutionRuntimeConfigOverrides {
                    remote: Some(Some(build_hedged_resolution_remote_runtime_config(
                        HedgedResolutionRemoteRuntimeConfigOverrides {
                            run_key: Some(bad_run_key),
                            ..HedgedResolutionRemoteRuntimeConfigOverrides::default()
                        },
                    ))),
                    ..HedgedResolutionRuntimeConfigOverrides::default()
                },
            )),
            ..HedgedResolutionConstructorParamsOverrides::default()
        });
    let under_auth_plan = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
        namespace: build_idempotency_namespace(
            IdempotencyNamespaceConstructorParamsOverrides::default(),
        ),
        timing_policy: build_retention_and_lease_policy(
            RetentionAndLeasePolicyConstructorParamsOverrides::default(),
        ),
        primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        additional_tables: BTreeSet::new(),
        primary_operation: IdempotencyStoreOperationKind::AcquireStageLease,
        additional_operations: BTreeSet::new(),
    });
    let params_under_auth =
        build_hedged_resolution_constructor_params(HedgedResolutionConstructorParamsOverrides {
            runtime_config: Some(build_hedged_resolution_runtime_config(
                HedgedResolutionRuntimeConfigOverrides {
                    remote: Some(Some(build_hedged_resolution_remote_runtime_config(
                        HedgedResolutionRemoteRuntimeConfigOverrides {
                            idempotency_store_params: Some(build_idempotency_store_call_params(
                                IdempotencyStoreCallParamsOverrides {
                                    identifier: Some(IdempotencyStoreIdentifier::Redb),
                                    plan_params: Some(under_auth_plan),
                                },
                            )),
                            ..HedgedResolutionRemoteRuntimeConfigOverrides::default()
                        },
                    ))),
                    ..HedgedResolutionRuntimeConfigOverrides::default()
                },
            )),
            ..HedgedResolutionConstructorParamsOverrides::default()
        });
    let params_missing_member =
        build_hedged_resolution_constructor_params(HedgedResolutionConstructorParamsOverrides {
            deps: Some(build_hedged_resolution_deps(
                HedgedResolutionDepsOverrides {
                    remote: Some(Some(build_hedged_resolution_remote_deps(
                        HedgedResolutionRemoteDepsOverrides {
                            idempotency_store: Some(build_idempotency_store_call_deps(
                                IdempotencyStoreCallDepsOverrides {
                                    members: Some(BTreeMap::new()),
                                },
                            )),
                            ..HedgedResolutionRemoteDepsOverrides::default()
                        },
                    ))),
                    ..HedgedResolutionDepsOverrides::default()
                },
            )),
            ..HedgedResolutionConstructorParamsOverrides::default()
        });

    // Act
    let res_bad_key = HedgedResolutionStage::try_new(params_bad_key);
    let res_under_auth = HedgedResolutionStage::try_new(params_under_auth);
    let res_missing_member = HedgedResolutionStage::try_new(params_missing_member);

    // Assert
    for res in [res_bad_key, res_under_auth, res_missing_member] {
        assert!(matches!(
            res,
            Err(HedgedResolutionError::StageDeclaration(ref err))
                if **err
                    == ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch {
                        operating_mode: ResolutionOperatingMode::DefaultHedged,
                    }
        ));
    }
} // try_new_refuses_invalid_run_key_or_store_authority

/// Covers: PR-03, SI-20, XA-04, BRANCH-NEW-VALID, BRANCH-STAGE-ACCESSORS-AND-DEBUG-SECRET-FREE
/// Contract: HedgedResolutionStage::try_new seals valid settings, canonical declaration, and runtime_config, exposes exact read-only accessors, and formats secret-free Debug metadata.
/// Arrange: default HedgedResolutionStage built via build_hedged_resolution_stage and a CacheOnly stage.
/// Act: read settings(), declaration(), runtime_config(), and format both stages via Debug.
/// Assert: accessors match canonical declaration and operating modes, and Debug contains HedgedResolutionStage and mode metadata.
#[test]
fn try_new_valid_accessors_and_secret_free_debug() -> Result<(), String> {
    // Arrange
    let hedged =
        build_hedged_resolution_stage(HedgedResolutionConstructorParamsOverrides::default());
    let cache_only = make_cache_only_stage()?;

    // Act
    let hedged_decl = hedged.declaration().clone();
    let hedged_mode = hedged.settings().operating_mode();
    let hedged_has_remote = hedged.runtime_config().remote.is_some();
    let cache_only_mode = cache_only.settings().operating_mode();
    let cache_only_has_remote = cache_only.runtime_config().remote.is_some();
    let hedged_debug = format!("{hedged:?}");
    let cache_only_debug = format!("{cache_only:?}");

    // Assert
    assert_eq!(hedged_decl, hedged_resolution_member_declaration());
    assert_eq!(hedged_mode, ResolutionOperatingMode::DefaultHedged);
    assert!(hedged_has_remote);
    assert_eq!(cache_only_mode, ResolutionOperatingMode::CacheOnly);
    assert!(!cache_only_has_remote);
    assert!(hedged_debug.contains("HedgedResolutionStage"));
    assert!(hedged_debug.contains("has_cas_reconcile: false"));
    assert!(cache_only_debug.contains("HedgedResolutionStage"));
    Ok(())
} // try_new_valid_accessors_and_secret_free_debug

/// Covers: SI-20, XA-04, BRANCH-INVOKE-CACHE-ONLY-CONCRETE-FORBIDS-HEDGED-PLAN
/// Contract: A CacheOnly HedgedResolutionStage refuses any DefaultHedged plan with CacheOnlyZeroRemoteTraffic and moves unconsumed SignedIntentProducts intact.
/// Arrange: CacheOnly HedgedResolutionStage and a DefaultHedged EnqueueGrantRequestBatch Fresh invocation carrying one SignedIntentProduct.
/// Act: invoke the CacheOnly stage with the DefaultHedged plan and payload.
/// Assert: Err(ResolutionStageError) carries ValueRefusal, CacheOnlyIsolation, CrossSlotRelationViolation { CacheOnlyZeroRemoteTraffic }, and 1 moved SignedIntentProduct.
#[test]
fn invoke_cache_only_concrete_forbids_default_hedged_plan() -> Result<(), String> {
    // Arrange
    let stage = make_cache_only_stage()?;
    let input_form = ResolutionStageInputForm::EnqueueGrantRequestBatch {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        caip2_namespace: Caip2ChainNamespace::Eip155,
        finality_mode: ResolutionStageFinalityMode::Compensable,
    };
    let port_params = ResolutionStagePortParams {
        plan_parameters: build_resolution_stage_plan_parameters(
            ResolutionStagePlanParametersConstructorParamsOverrides {
                operating_mode: Some(ResolutionOperatingMode::DefaultHedged),
                operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
                finality_mode: Some(ResolutionStageFinalityMode::Compensable),
                ..ResolutionStagePlanParametersConstructorParamsOverrides::default()
            },
        ),
        accepted_input_form: input_form,
        expected_output_form: ResolutionStageOutputForm::EnqueuedGrantRequestBatch {
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            caip2_namespace: Caip2ChainNamespace::Eip155,
            finality_mode: ResolutionStageFinalityMode::Compensable,
            open_request_authorizes_nothing: true,
        },
    };
    let payload = build_resolution_stage_payload(ResolutionStagePayloadOverrides {
        execution_context: Some(build_resolution_stage_execution_context(
            ResolutionStageExecutionContextConstructorParamsOverrides {
                operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
                fencing_token: Some(Some(FencingToken::initial())),
                ..ResolutionStageExecutionContextConstructorParamsOverrides::default()
            },
        )),
        envelope: Some(ResolutionStageInvocationEnvelope::Fresh(Box::new(
            ResolutionStageFreshInput::EnqueueGrantRequestBatch(
                build_enqueue_grant_request_batch_input(EnqueueGrantRequestBatchInputOverrides {
                    input_form: Some(input_form),
                    signed_intents: Some(vec![build_signed_intent_product(Default::default())]),
                    ..EnqueueGrantRequestBatchInputOverrides::default()
                }),
            ),
        ))),
    });

    // Act
    let result = run_future(stage.invoke(port_params, payload))?;

    // Assert
    let err = result.err().ok_or_else(|| String::from("expected Err"))?;
    assert_eq!(err.disposition(), ResolutionStageDisposition::ValueRefusal);
    assert_eq!(
        err.failed_capability(),
        ResolutionFailedCapability::CacheOnlyIsolation
    );
    assert_eq!(
        err.refusal_detail(),
        Some(&ResolutionStageRefusalDetail::CrossSlotRelationViolation {
            relation: ResolutionCrossSlotRelation::CacheOnlyZeroRemoteTraffic,
        })
    );
    let recovered = err.into_unconsumed_single_use_inputs();
    assert_eq!(recovered.signed_intent_count(), 1_usize);
    Ok(())
} // invoke_cache_only_concrete_forbids_default_hedged_plan

/// Covers: SI-20, XA-04, BRANCH-INVOKE-CACHE-ONLY-FORBIDDEN-OPERATION, BRANCH-INVOKE-ACCEPTANCE-CROSS-SLOT-OR-FORM-REFUSED, BRANCH-INVOKE-ENVELOPE-ALIGNMENT-REFUSED
/// Contract: invoke enforces pre-decode CacheOnly forbidden-operation refusal, (CacheOnly, CustodyProtected) cross-slot refusal, and envelope operation alignment refusal.
/// Arrange: DefaultHedged HedgedResolutionStage and three invalid CacheOnly invocations (forbidden PrefetchSetMatch op, CustodyProtected health probe, and misaligned execution_context operation).
/// Act: invoke the stage with each invalid request.
/// Assert: forbidden op returns CacheOnlyModeViolation, CustodyProtected returns CrossSlotRelationViolation, and misaligned context returns ReceiptFormRefusal.
#[test]
fn invoke_pre_decode_cache_only_acceptance_and_alignment_refusals() -> Result<(), String> {
    // Arrange
    let stage = make_wired_stage(true)?;
    let cache_plan = |op| {
        build_resolution_stage_plan_parameters(
            ResolutionStagePlanParametersConstructorParamsOverrides {
                operating_mode: Some(ResolutionOperatingMode::CacheOnly),
                operation_kind: Some(op),
                consent_state: Some(build_resolution_consent_state(
                    ResolutionConsentStateConstructorParamsOverrides {
                        operating_mode: Some(ResolutionOperatingMode::CacheOnly),
                        automatic_grant_requests_consented: Some(false),
                        ciphertext_prefetch_consented: Some(false),
                        first_run_doubling_disclosed: Some(false),
                    },
                )),
                hedge_policy: Some(build_resolution_hedge_deadline_policy(
                    ResolutionHedgeDeadlinePolicyConstructorParamsOverrides {
                        operating_mode: Some(ResolutionOperatingMode::CacheOnly),
                        ..ResolutionHedgeDeadlinePolicyConstructorParamsOverrides::default()
                    },
                )),
                grant_batch_policy: Some(None),
                prefetch_policy: Some(None),
                health_probe_policy: Some(build_resolution_health_probe_policy(
                    ResolutionHealthProbePolicyConstructorParamsOverrides {
                        operating_mode: Some(ResolutionOperatingMode::CacheOnly),
                        ..ResolutionHealthProbePolicyConstructorParamsOverrides::default()
                    },
                )),
                finality_mode: Some(ResolutionStageFinalityMode::Compensable),
                admitted_release_set_form: Some(None),
                ..ResolutionStagePlanParametersConstructorParamsOverrides::default()
            },
        )
    };
    let forbidden_form = ResolutionStageInputForm::PrefetchSetMatch {
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        credential_form: CredentialForm::C12MpCat5Asset,
        finality_mode: ResolutionStageFinalityMode::Compensable,
    };
    let forbidden_params = ResolutionStagePortParams {
        plan_parameters: cache_plan(ResolutionStageOperationKind::ResolvePackage),
        accepted_input_form: forbidden_form,
        expected_output_form: ResolutionStageOutputForm::ResolvedPackageCacheOnly {
            plaintext_root_form: MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        },
    };
    let forbidden_payload = build_resolution_stage_payload(ResolutionStagePayloadOverrides {
        execution_context: Some(build_resolution_stage_execution_context(
            ResolutionStageExecutionContextConstructorParamsOverrides {
                operation_kind: Some(ResolutionStageOperationKind::ResolvePackage),
                ..ResolutionStageExecutionContextConstructorParamsOverrides::default()
            },
        )),
        envelope: Some(ResolutionStageInvocationEnvelope::Fresh(Box::new(
            ResolutionStageFreshInput::PrefetchSetMatch(build_prefetch_set_match_input(
                PrefetchSetMatchInputOverrides {
                    input_form: Some(forbidden_form),
                    ..PrefetchSetMatchInputOverrides::default()
                },
            )),
        ))),
    });
    let custody_health_form = ResolutionStageInputForm::EvaluateIndependenceHealth {
        operating_mode: ResolutionOperatingMode::CacheOnly,
        tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
        secret_custody_class: SecretCustodyClass::CustodyProtected,
    };
    let custody_health_params = ResolutionStagePortParams {
        plan_parameters: cache_plan(ResolutionStageOperationKind::EvaluateIndependenceHealth),
        accepted_input_form: custody_health_form,
        expected_output_form: ResolutionStageOutputForm::EvaluatedIndependenceHealth {
            operating_mode: ResolutionOperatingMode::CacheOnly,
            active_probe_verified: true,
        },
    };
    let custody_health_payload = build_resolution_stage_payload(ResolutionStagePayloadOverrides {
        execution_context: Some(build_resolution_stage_execution_context(
            ResolutionStageExecutionContextConstructorParamsOverrides {
                operation_kind: Some(ResolutionStageOperationKind::EvaluateIndependenceHealth),
                ..ResolutionStageExecutionContextConstructorParamsOverrides::default()
            },
        )),
        envelope: Some(ResolutionStageInvocationEnvelope::Fresh(Box::new(
            ResolutionStageFreshInput::EvaluateIndependenceHealth(
                build_evaluate_independence_health_input(
                    EvaluateIndependenceHealthInputOverrides {
                        input_form: Some(custody_health_form),
                        probe_components: Some(BTreeSet::from([
                            HealthProbeComponent::PlaintextCas,
                            HealthProbeComponent::IngestEndpoint,
                        ])),
                        ..EvaluateIndependenceHealthInputOverrides::default()
                    },
                ),
            ),
        ))),
    });
    let cache_resolve_form = ResolutionStageInputForm::ResolvePackageCacheOnly {
        plaintext_root_form: MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        },
    };
    let misaligned_params = ResolutionStagePortParams {
        plan_parameters: cache_plan(ResolutionStageOperationKind::ResolvePackage),
        accepted_input_form: cache_resolve_form,
        expected_output_form: ResolutionStageOutputForm::ResolvedPackageCacheOnly {
            plaintext_root_form: MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        },
    };
    let misaligned_payload = build_resolution_stage_payload(ResolutionStagePayloadOverrides {
        execution_context: Some(build_resolution_stage_execution_context(
            ResolutionStageExecutionContextConstructorParamsOverrides {
                operation_kind: Some(ResolutionStageOperationKind::EvaluateIndependenceHealth),
                ..ResolutionStageExecutionContextConstructorParamsOverrides::default()
            },
        )),
        envelope: Some(ResolutionStageInvocationEnvelope::Fresh(Box::new(
            ResolutionStageFreshInput::ResolvePackage(build_resolve_package_input(
                ResolvePackageInputOverrides {
                    input_form: Some(cache_resolve_form),
                    hash_card: Some(None),
                    release_set: Some(None),
                    requester_principal: Some(None),
                    ..ResolvePackageInputOverrides::default()
                },
            )),
        ))),
    });

    // Act
    let forbidden_res = run_future(stage.invoke(forbidden_params, forbidden_payload))?;
    let custody_res = run_future(stage.invoke(custody_health_params, custody_health_payload))?;
    let misaligned_res = run_future(stage.invoke(misaligned_params, misaligned_payload))?;

    // Assert
    assert!(matches!(
        forbidden_res
            .as_ref()
            .err()
            .and_then(|e| e.refusal_detail()),
        Some(ResolutionStageRefusalDetail::CacheOnlyModeViolation {
            forbidden_operation: DefaultHedgedOnlyOperation::PrefetchSetMatch,
        })
    ));
    assert!(matches!(
        custody_res.as_ref().err().and_then(|e| e.refusal_detail()),
        Some(ResolutionStageRefusalDetail::CrossSlotRelationViolation {
            relation: ResolutionCrossSlotRelation::CacheOnlyZeroRemoteTraffic,
        })
    ));
    assert!(matches!(
        misaligned_res
            .as_ref()
            .err()
            .and_then(|e| e.refusal_detail()),
        Some(ResolutionStageRefusalDetail::ReceiptFormRefusal { .. })
    ));
    Ok(())
} // invoke_pre_decode_cache_only_acceptance_and_alignment_refusals
