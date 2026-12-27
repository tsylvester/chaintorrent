//! Reusable producer, consumer, and full port-contract verification of [`NpmRedirectAdapter`] over `filesystem_port::port_substitute` and `idempotency_store_port::port_substitute`.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParams, FencingToken, FencingTokenConstructorParams,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
};
use filesystem_port::port_substitute::{
    FilesystemPortSubstituteConstructorParamsOverrides, build_filesystem_port_substitute,
};
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreRegisteredMember};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, build_idempotency_store_declaration,
};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParams, AdvanceSubstituteClockPayload, IdempotencyStorePortSubstitute,
    IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_idempotency_store_port_substitute,
};
use redirect_port::call::{
    RedirectContractRunnerDeps, RedirectContractRunnerParams, RedirectContractRunnerPayload,
    RedirectPortHandle, run_redirect_consumer_contract, run_redirect_producer_contract,
};
use redirect_port::declaration::{RedirectOperationKind, RedirectPriorConfigBaseline};
use redirect_port::error::RedirectPreEffectDisposition;
use redirect_port::port_substitute::{
    AdvanceRedirectContractClockParams, AdvanceRedirectContractClockPayload,
    AdvanceRedirectContractClockReturn, IRedirectPortContractDriver,
    IRedirectPortContractSubjectFactory, InjectRedirectHostDriftParams,
    InjectRedirectHostDriftPayload, InjectRedirectHostDriftReturn,
    PrepareRedirectPortContractSubjectParams, PrepareRedirectPortContractSubjectPayload,
    PrepareRedirectPortContractSubjectReturn, PreparedRedirectPortContractSubject,
    RedirectPortContractRunnerDeps, RedirectPortContractRunnerParams,
    RedirectPortContractRunnerPayload, run_redirect_port_contract,
};

use crate::declaration::npm_redirect_member_declaration;
use crate::error::{NpmRedirectError, NpmRedirectLocalDetail, NpmRedirectLocalPreEffectParams};

use super::fs_ops::{FsCallContext, fs_atomic_write_npmrc};
use super::interface::{NpmRedirectAdapter, ZeroizingBytes};
use super::mock::{
    NpmRedirectAdapterParamsOverrides, NpmRedirectFilesystemCollaboratorOverrides,
    build_default_package_manager_fs_declaration, build_default_store_plan_params,
    build_npm_redirect_adapter, build_npm_redirect_filesystem_collaborator,
};
use super::npmrc::compute_npmrc_config_root;
use super::store_ops::binding_parts_from_form_and_root;

fn poll_ready_sync<F: Future>(fut: F) -> Result<F::Output, &'static str> {
    let mut pinned = Box::pin(fut);
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(out) => Ok(out),
        Poll::Pending => Err("in-memory substitute future unexpectedly yielded Pending"),
    }
}

struct NpmRedirectContractDriver {
    adapter: NpmRedirectAdapter,
    store_substitute: IdempotencyStorePortSubstitute,
    write_counter: AtomicU64,
}

impl IRedirectPortContractDriver for NpmRedirectContractDriver {
    fn advance_subject_clock(
        &self,
        params: AdvanceRedirectContractClockParams,
        _payload: AdvanceRedirectContractClockPayload,
    ) -> AdvanceRedirectContractClockReturn {
        let advanced = self
            .store_substitute
            .advance_virtual_clock(
                AdvanceSubstituteClockParams {
                    delta_millis: params.delta_millis,
                },
                AdvanceSubstituteClockPayload,
            )
            .map_err(|_| {
                Box::new(
                    NpmRedirectError::from_local_pre_effect(NpmRedirectLocalPreEffectParams {
                        operation: RedirectOperationKind::BackupAndApply,
                        scope: None,
                        execution_scope: None,
                        disposition: RedirectPreEffectDisposition::PreEffectFailure,
                        detail: NpmRedirectLocalDetail::BackupSnapshotUnavailable {
                            operation: RedirectOperationKind::BackupAndApply,
                        },
                        unconsumed_presence_nonce: None,
                    })
                    .into_redirect_error(),
                )
            })?;
        let next_ts = self
            .adapter
            .advance_observed_unix_millis(advanced.current_unix_millis);
        Ok(next_ts)
    }

    fn inject_host_config_drift(
        &self,
        params: InjectRedirectHostDriftParams,
        payload: InjectRedirectHostDriftPayload,
    ) -> InjectRedirectHostDriftReturn {
        let dir_root = payload
            .scoped_binding
            .verify_receipt(params.scoped_binding_form)
            .map_err(|decl_err| {
                Box::new(
                    NpmRedirectError::from_local_pre_effect(NpmRedirectLocalPreEffectParams {
                        operation: RedirectOperationKind::CompensateRestore,
                        scope: Some(params.scope),
                        execution_scope: None,
                        disposition: RedirectPreEffectDisposition::ValueRefusal,
                        detail: NpmRedirectLocalDetail::RedirectDeclaration(decl_err),
                        unconsumed_presence_nonce: None,
                    })
                    .into_redirect_error(),
                )
            })?;
        let binding = binding_parts_from_form_and_root(params.scoped_binding_form, dir_root)
            .map_err(|decl_err| {
                Box::new(
                    NpmRedirectError::from_local_pre_effect(NpmRedirectLocalPreEffectParams {
                        operation: RedirectOperationKind::CompensateRestore,
                        scope: Some(params.scope),
                        execution_scope: None,
                        disposition: RedirectPreEffectDisposition::ValueRefusal,
                        detail: NpmRedirectLocalDetail::RedirectDeclaration(decl_err),
                        unconsumed_presence_nonce: None,
                    })
                    .into_redirect_error(),
                )
            })?;

        let seq = self
            .write_counter
            .fetch_add(1_u64, Ordering::AcqRel)
            .saturating_add(1_u64);
        let mut seed_hex = String::with_capacity(16_usize);
        for b in params.drift_seed.iter().take(8_usize) {
            let _ = std::fmt::Write::write_fmt(&mut seed_hex, format_args!("{b:02x}"));
        }
        let drifted_text =
            format!("# external drift {seq}\nregistry=https://drifted-{seed_hex}.example/\n");
        let drifted_bytes = ZeroizingBytes::new(drifted_text.into_bytes());
        let key =
            ExecutionStageIdempotencyKey::try_new(ExecutionStageIdempotencyKeyConstructorParams {
                scope_kind: ExecutionIdempotencyScopeKind::InnerFamilyCall,
                correlation_id: params.drift_seed,
                stage_identity_digest: [0x6D_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
                issued_at_unix_millis: self.adapter.current_observed_unix_millis(),
            })
            .map_err(|prim_err| {
                Box::new(
                NpmRedirectError::from_local_pre_effect(NpmRedirectLocalPreEffectParams {
                    operation: RedirectOperationKind::CompensateRestore,
                    scope: Some(params.scope),
                    execution_scope: None,
                    disposition: RedirectPreEffectDisposition::PreEffectFailure,
                    detail: NpmRedirectLocalDetail::RedirectDeclaration(
                        redirect_port::declaration::RedirectDeclarationError::IdempotencyPrimitive(
                            prim_err,
                        ),
                    ),
                    unconsumed_presence_nonce: None,
                })
                .into_redirect_error(),
            )
            })?;
        let token = FencingToken::try_new(FencingTokenConstructorParams { sequence: seq })
            .map_err(|prim_err| {
                Box::new(
                    NpmRedirectError::from_local_pre_effect(NpmRedirectLocalPreEffectParams {
                        operation: RedirectOperationKind::CompensateRestore,
                        scope: Some(params.scope),
                        execution_scope: None,
                        disposition: RedirectPreEffectDisposition::PreEffectFailure,
                        detail: NpmRedirectLocalDetail::RedirectDeclaration(
                            redirect_port::declaration::RedirectDeclarationError::IdempotencyPrimitive(
                                prim_err,
                            ),
                        ),
                        unconsumed_presence_nonce: None,
                    })
                    .into_redirect_error(),
                )
            })?;
        let fs_ctx = FsCallContext {
            operation: RedirectOperationKind::BackupAndApply,
            scope: params.scope,
            execution_scope: Some(ExecutionIdempotencyScopeKind::InnerFamilyCall),
            binding,
            idempotency_key: key,
            deadline_millis: 5_000_u64,
        };
        let write_outcome = poll_ready_sync(fs_atomic_write_npmrc(
            &self.adapter,
            fs_ctx,
            token,
            &drifted_bytes,
        ))
        .map_err(|_| {
            Box::new(
                NpmRedirectError::from_local_pre_effect(NpmRedirectLocalPreEffectParams {
                    operation: RedirectOperationKind::CompensateRestore,
                    scope: Some(params.scope),
                    execution_scope: None,
                    disposition: RedirectPreEffectDisposition::PreEffectFailure,
                    detail: NpmRedirectLocalDetail::BackupSnapshotUnavailable {
                        operation: RedirectOperationKind::CompensateRestore,
                    },
                    unconsumed_presence_nonce: None,
                })
                .into_redirect_error(),
            )
        })?;
        let _ = write_outcome?;

        let (_, product) = compute_npmrc_config_root(
            drifted_bytes.as_slice(),
            &self.adapter.digest_key,
            params.drifted_root_form,
        )
        .map_err(|decl_err| {
            Box::new(
                NpmRedirectError::from_local_pre_effect(NpmRedirectLocalPreEffectParams {
                    operation: RedirectOperationKind::CompensateRestore,
                    scope: Some(params.scope),
                    execution_scope: None,
                    disposition: RedirectPreEffectDisposition::PreEffectFailure,
                    detail: NpmRedirectLocalDetail::RedirectDeclaration(decl_err),
                    unconsumed_presence_nonce: None,
                })
                .into_redirect_error(),
            )
        })?;
        Ok(product)
    }
}

struct NpmRedirectContractSubjectFactory;

impl IRedirectPortContractSubjectFactory for NpmRedirectContractSubjectFactory {
    fn prepare_port_contract_subject(
        &self,
        params: PrepareRedirectPortContractSubjectParams,
        payload: PrepareRedirectPortContractSubjectPayload,
    ) -> PrepareRedirectPortContractSubjectReturn {
        let fs_decl = build_default_package_manager_fs_declaration();
        let fs_sub =
            build_filesystem_port_substitute(FilesystemPortSubstituteConstructorParamsOverrides {
                declaration: Some(fs_decl.clone()),
                ..Default::default()
            });
        let fs_collab = build_npm_redirect_filesystem_collaborator(
            Arc::new(fs_sub),
            NpmRedirectFilesystemCollaboratorOverrides {
                declaration: Some(fs_decl),
            },
        );
        let store_decl = build_idempotency_store_declaration(Default::default());
        let store_sub = build_idempotency_store_port_substitute(
            IdempotencyStorePortSubstituteConstructorParamsOverrides {
                declaration: Some(store_decl.clone()),
                initial_unix_millis: Some(params.initial_unix_millis),
                ..Default::default()
            },
        );
        let store_deps = IdempotencyStoreCallDeps {
            members: BTreeMap::from([(
                IdempotencyStoreIdentifier::Redb,
                IdempotencyStoreRegisteredMember {
                    declaration: store_decl,
                    port: Arc::new(store_sub.clone()),
                },
            )]),
        };
        let store_plan_params = build_default_store_plan_params();
        let adapter = build_npm_redirect_adapter(
            fs_collab,
            store_deps.clone(),
            NpmRedirectAdapterParamsOverrides {
                store_plan_params: Some(store_plan_params.clone()),
                initial_unix_millis: Some(params.initial_unix_millis),
                ..Default::default()
            },
        );

        for (idx, cfg) in payload.initial_host_configs.iter().enumerate() {
            let RedirectPriorConfigBaseline::PriorPresent {
                preserved_passthrough_count,
                ..
            } = &cfg.prior_baseline
            else {
                continue;
            };
            let dir_root = cfg
                .scoped_binding
                .verify_receipt(cfg.scoped_binding_form)
                .map_err(|decl_err| {
                    Box::new(
                        NpmRedirectError::from_local_pre_effect(NpmRedirectLocalPreEffectParams {
                            operation: RedirectOperationKind::BackupAndApply,
                            scope: Some(cfg.scope),
                            execution_scope: None,
                            disposition: RedirectPreEffectDisposition::ValueRefusal,
                            detail: NpmRedirectLocalDetail::RedirectDeclaration(decl_err),
                            unconsumed_presence_nonce: None,
                        })
                        .into_redirect_error(),
                    )
                })?;
            let binding = binding_parts_from_form_and_root(cfg.scoped_binding_form, dir_root)
                .map_err(|decl_err| {
                    Box::new(
                        NpmRedirectError::from_local_pre_effect(NpmRedirectLocalPreEffectParams {
                            operation: RedirectOperationKind::BackupAndApply,
                            scope: Some(cfg.scope),
                            execution_scope: None,
                            disposition: RedirectPreEffectDisposition::ValueRefusal,
                            detail: NpmRedirectLocalDetail::RedirectDeclaration(decl_err),
                            unconsumed_presence_nonce: None,
                        })
                        .into_redirect_error(),
                    )
                })?;
            let mut content = String::from("# seeded pre-existing .npmrc\n");
            for scope_idx in 0..preserved_passthrough_count.get() {
                let _ = std::fmt::Write::write_fmt(
                    &mut content,
                    format_args!(
                        "@scope{scope_idx}:registry=https://registry.example/s{scope_idx}/\n"
                    ),
                );
            }
            content.push_str("//registry.example/:_authToken=SEEDED_PRIVATE_TOKEN\n");
            let seed_bytes = ZeroizingBytes::new(content.into_bytes());
            let idx_byte = u8::try_from(idx.saturating_add(1)).unwrap_or(1_u8);
            let key = ExecutionStageIdempotencyKey::try_new(
                ExecutionStageIdempotencyKeyConstructorParams {
                    scope_kind: ExecutionIdempotencyScopeKind::InnerFamilyCall,
                    correlation_id: [idx_byte; CORRELATION_ID_BYTE_LENGTH],
                    stage_identity_digest: [0x5E_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
                    issued_at_unix_millis: params.initial_unix_millis,
                },
            )
            .map_err(|prim_err| {
                Box::new(
                    NpmRedirectError::from_local_pre_effect(NpmRedirectLocalPreEffectParams {
                        operation: RedirectOperationKind::BackupAndApply,
                        scope: Some(cfg.scope),
                        execution_scope: None,
                        disposition: RedirectPreEffectDisposition::PreEffectFailure,
                        detail: NpmRedirectLocalDetail::RedirectDeclaration(
                            redirect_port::declaration::RedirectDeclarationError::IdempotencyPrimitive(
                                prim_err,
                            ),
                        ),
                        unconsumed_presence_nonce: None,
                    })
                    .into_redirect_error(),
                )
            })?;
            let token = FencingToken::initial();
            let fs_ctx = FsCallContext {
                operation: RedirectOperationKind::BackupAndApply,
                scope: cfg.scope,
                execution_scope: Some(ExecutionIdempotencyScopeKind::InnerFamilyCall),
                binding,
                idempotency_key: key,
                deadline_millis: 5_000_u64,
            };
            let seed_res =
                poll_ready_sync(fs_atomic_write_npmrc(&adapter, fs_ctx, token, &seed_bytes))
                    .map_err(|_| {
                        Box::new(
                            NpmRedirectError::from_local_pre_effect(
                                NpmRedirectLocalPreEffectParams {
                                    operation: RedirectOperationKind::BackupAndApply,
                                    scope: Some(cfg.scope),
                                    execution_scope: None,
                                    disposition: RedirectPreEffectDisposition::PreEffectFailure,
                                    detail: NpmRedirectLocalDetail::BackupSnapshotUnavailable {
                                        operation: RedirectOperationKind::BackupAndApply,
                                    },
                                    unconsumed_presence_nonce: None,
                                },
                            )
                            .into_redirect_error(),
                        )
                    })?;
            let _ = seed_res?;
        }

        let driver = Arc::new(NpmRedirectContractDriver {
            adapter: adapter.clone(),
            store_substitute: store_sub,
            write_counter: AtomicU64::new(10_u64),
        });
        let declaration = adapter.declaration().clone();
        let port: RedirectPortHandle = Arc::new(adapter);

        Ok(PreparedRedirectPortContractSubject {
            declaration,
            port,
            idempotency_store: store_deps,
            store_member: IdempotencyStoreIdentifier::Redb,
            store_plan_params,
            current_unix_millis: params.initial_unix_millis,
            driver,
        })
    }
}

fn build_fresh_isolated_npm_adapter() -> RedirectPortHandle {
    let fs_decl = build_default_package_manager_fs_declaration();
    let fs_sub =
        build_filesystem_port_substitute(FilesystemPortSubstituteConstructorParamsOverrides {
            declaration: Some(fs_decl.clone()),
            ..Default::default()
        });
    let fs_collab = build_npm_redirect_filesystem_collaborator(
        Arc::new(fs_sub),
        NpmRedirectFilesystemCollaboratorOverrides {
            declaration: Some(fs_decl),
        },
    );
    let store_decl = build_idempotency_store_declaration(Default::default());
    let store_sub = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            declaration: Some(store_decl.clone()),
            initial_unix_millis: Some(1_700_000_000_000),
            ..Default::default()
        },
    );
    let store_deps = IdempotencyStoreCallDeps {
        members: BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            IdempotencyStoreRegisteredMember {
                declaration: store_decl,
                port: Arc::new(store_sub),
            },
        )]),
    };
    Arc::new(build_npm_redirect_adapter(
        fs_collab,
        store_deps,
        NpmRedirectAdapterParamsOverrides::default(),
    ))
}

/// Covers: SI-07@v3, IC-06@v4, XA-03@v4, BRANCH-INVOKE-PRE-CUSTODY-PORT-ACCEPTANCE-OR-SETTINGS-REFUSED, BRANCH-INVOKE-FRESH-BACKUP-AND-APPLY-SUCCESS-OR-FAILURE, BRANCH-INVOKE-FRESH-COMPENSATE-RESTORE-SUCCESS-OR-FAILURE, BRANCH-INVOKE-FRESH-FINALIZE-REDIRECT-SUCCESS-OR-FAILURE, BRANCH-INVOKE-RESUME-BY-KEY-REPLAY-OR-FENCED-EXECUTE
/// Contract: NpmRedirectAdapter passes run_redirect_producer_contract and run_redirect_consumer_contract from redirect_port::call.
/// Arrange: full-capability npm_redirect_member_declaration and an isolated NpmRedirectAdapter member factory backed by FilesystemPortSubstitute and IdempotencyStorePortSubstitute.
/// Act: execute run_redirect_producer_contract and run_redirect_consumer_contract over seeded samples.
/// Assert: both contract runners succeed with cases_verified > 0.
#[test]
fn npm_redirect_adapter_satisfies_producer_and_consumer_contracts()
-> Result<(), Box<dyn std::error::Error>> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    rt.block_on(async {
        // Arrange
        let declaration = npm_redirect_member_declaration()?;
        let deps = RedirectContractRunnerDeps {
            build_member: Arc::new(build_fresh_isolated_npm_adapter),
        };
        let params = RedirectContractRunnerParams {
            declaration: &declaration,
            seed: [0xA5_u8; 32],
            sample_count: 2,
        };

        // Act
        let producer = run_redirect_producer_contract(
            &deps,
            params,
            RedirectContractRunnerPayload {
                regression_cases: Vec::new(),
            },
        )
        .await?;
        let consumer = run_redirect_consumer_contract(
            &deps,
            params,
            RedirectContractRunnerPayload {
                regression_cases: Vec::new(),
            },
        )
        .await?;

        // Assert
        assert!(producer.cases_verified > 0);
        assert!(consumer.cases_verified > 0);
        Ok(())
    })
} // npm_redirect_adapter_satisfies_producer_and_consumer_contracts

/// Covers: SI-07@v3, IC-06@v4, XA-03@v4, BRANCH-INVOKE-FRESH-LEASE-ACQUIRE-REPLAY-OR-REFUSED, BRANCH-INVOKE-FRESH-BACKUP-AND-APPLY-SUCCESS-OR-FAILURE, BRANCH-INVOKE-FRESH-COMPENSATE-RESTORE-SUCCESS-OR-FAILURE, BRANCH-INVOKE-FRESH-FINALIZE-REDIRECT-SUCCESS-OR-FAILURE, BRANCH-INVOKE-RESUME-BY-KEY-REPLAY-OR-FENCED-EXECUTE, BRANCH-OBSERVE-HOST-SETTLEMENT-CLASSIFIED
/// Contract: NpmRedirectAdapter passes all 10 checks of run_redirect_port_contract from redirect_port::port_substitute over filesystem_port::port_substitute and idempotency_store_port::port_substitute.
/// Arrange: NpmRedirectContractSubjectFactory wired to run_redirect_port_contract with deterministic seed and initial Unix timestamp.
/// Act: execute run_redirect_port_contract across all 10 RedirectPortContractCheck checks.
/// Assert: report names RedirectIdentifier::Npm with verified_check_count == 10 and verified_case_count >= 10.
#[test]
fn npm_redirect_adapter_satisfies_full_port_contract() -> Result<(), Box<dyn std::error::Error>> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    rt.block_on(async {
        // Arrange
        let deps = RedirectPortContractRunnerDeps {
            subject_factory: Arc::new(NpmRedirectContractSubjectFactory),
        };
        let params = RedirectPortContractRunnerParams {
            seed: [0x5A_u8; 32],
            sample_count: 1,
            initial_unix_millis: 1_700_000_000_000,
        };
        let payload = RedirectPortContractRunnerPayload {
            regression_cases: Vec::new(),
        };

        // Act
        let report = run_redirect_port_contract(&deps, params, payload).await?;

        // Assert
        assert_eq!(
            report.member_identifier,
            redirect_port::declaration::RedirectIdentifier::Npm
        );
        assert_eq!(report.verified_check_count, 10_u16);
        assert!(report.verified_case_count >= 10_u32);
        Ok(())
    })
} // npm_redirect_adapter_satisfies_full_port_contract
