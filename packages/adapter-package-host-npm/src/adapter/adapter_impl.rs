//! [`NpmPackageHostAdapter`] construction, secret-free `Debug`, wiring helpers, and `IPackageHostPort::invoke` entry gating for [`super`].

use std::collections::BTreeMap;
use std::fmt::{Debug, Formatter};
use std::sync::Arc;
use std::time::Duration;

use cas_port::declaration::CasOperationKind;
use cas_port::error::{CasError, CasPreEffectDisposition, CasUnselectedMemberErrorParams};
use hashing_port::error::{
    HashingError, HashingErrorConstructorParams, HashingErrorOrigin, HashingRecoverableDisposition,
    HashingRecoverableRefusalDetail,
};
use package_host_port::acceptance::{
    PackageHostAcceptanceDeps, PackageHostAcceptanceParams, PackageHostAcceptancePayload,
    accept_package_host,
};
use package_host_port::call::{
    PackageHostCallDeps, PackageHostRegisteredMember, SharedPackageHostPort,
    SinglePackageHostMemberDepsParams, ValidatedPackageHostRegisteredMemberParams,
};
use package_host_port::declaration::{PackageHostMemberDeclaration, PackageHostOutputSlot};
use package_host_port::error::{
    PackageHostAuthorityViolation, PackageHostDisposition, PackageHostError, PackageHostSlot,
    PreEffectPackageHostRefusalDetail, PreEffectRefusalErrorParams,
};
use package_host_port::port::{
    IPackageHostPort, PackageHostCallFuture, PackageHostPortParams, PackageHostPortPayload,
    PackageHostPortReturn,
};
use protocol_products::merkle_commitment::PlaintextRootDisclosureMode;
use storage_port::error::{
    EmptyStorageUnconsumedInputsParams, PreCustodyRefusalStorageErrorParams, StorageError,
    StoragePreCustodyDisposition, StorageRecoverableRefusalDetail, StorageUnconsumedInputs,
};
use tokio::sync::Semaphore;
use tracing::Instrument as _;

use crate::declaration::{
    NPM_PACKAGE_HOST_AUTHORITY_SCOPE, NPM_PACKAGE_HOST_MEMBER_IDENTIFIER,
    NpmPackageHostDeclarationBundle, NpmPackageHostInnerDeclarationsPayload,
    VerifyNpmPackageHostInnerDeclarationsDeps, VerifyNpmPackageHostInnerDeclarationsParams,
    verify_npm_package_host_inner_declarations,
};
use crate::error::{
    LocalNpmPackageHostErrorParams, MisroutedSingleUseErrorParams, NpmPackageHostError,
    NpmPackageHostLocalCause,
};
use crate::settings::NpmPackageHostSettings;

use super::interface::{
    NPM_PACKAGE_HOST_TRACE_TARGET, NpmPackageHostAdapter, NpmPackageHostAdapterConstructorParams,
    NpmPackageHostAdapterReturn, NpmPackageHostBoundSettingKind, NpmPackageHostOutcomeKind,
};

pub(super) fn emit_invoke_succeeded(output_slot: PackageHostOutputSlot) {
    tracing::info!(
        target: NPM_PACKAGE_HOST_TRACE_TARGET,
        outcome = NpmPackageHostOutcomeKind::Succeeded.name(),
        output_slot = output_slot.name(),
        "package_host_invoke_outcome",
    );
}

pub(super) fn emit_invoke_refused(disposition: PackageHostDisposition, detail: &'static str) {
    tracing::warn!(
        target: NPM_PACKAGE_HOST_TRACE_TARGET,
        outcome = NpmPackageHostOutcomeKind::Refused.name(),
        disposition = disposition.name(),
        detail,
        "package_host_invoke_outcome",
    );
}

pub(super) fn local_err(cause: NpmPackageHostLocalCause) -> NpmPackageHostError {
    NpmPackageHostError::from_local(LocalNpmPackageHostErrorParams {
        cause,
        misrouted_single_use_inputs: BTreeMap::new(),
    })
}

impl Debug for NpmPackageHostAdapter {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        let settings = self.declaration_bundle.admitted_settings();
        formatter
            .debug_struct("NpmPackageHostAdapter")
            .field("member", &NPM_PACKAGE_HOST_MEMBER_IDENTIFIER.name())
            .field("loopback_bind_port", &settings.loopback_bind_port())
            .field("call_deadline_millis", &settings.call_deadline_millis())
            .field(
                "max_concurrent_loopback_requests",
                &settings.max_concurrent_loopback_requests(),
            )
            .field(
                "hashing_identifier",
                &self.inner_deps.hashing_identifier.name(),
            )
            .field(
                "storage_identifier",
                &self.inner_deps.storage_identifier.name(),
            )
            .field("cas_identifier", &self.inner_deps.cas_identifier.name())
            .finish()
    }
}

impl NpmPackageHostAdapter {
    /// Constructs a validated [`NpmPackageHostAdapter`] verifying inner member registration and compatibility ahead of runtime wiring (`XA-01`, `XA-02`, `PR-01`, `PR-02`, `PR-09`).
    pub fn try_new(params: NpmPackageHostAdapterConstructorParams) -> NpmPackageHostAdapterReturn {
        let Some(hashing_member) = params
            .inner_deps
            .hashing_deps
            .members
            .get(&params.inner_deps.hashing_identifier)
        else {
            let err = HashingError::new(HashingErrorConstructorParams {
                origin: HashingErrorOrigin::PreEffectRefusal {
                    disposition: HashingRecoverableDisposition::ValueRefusal,
                    detail: HashingRecoverableRefusalDetail::UnselectedIdentifier {
                        identifier: params.inner_deps.hashing_identifier,
                    },
                    unconsumed_single_use_inputs: Vec::new(),
                },
            });
            return Err(NpmPackageHostError::from_hashing_error(err));
        };

        let Some(storage_member) = params
            .inner_deps
            .storage_deps
            .member(params.inner_deps.storage_identifier)
        else {
            let err = StorageError::from_pre_custody_refusal(PreCustodyRefusalStorageErrorParams {
                disposition: StoragePreCustodyDisposition::ValueRefusal,
                detail: StorageRecoverableRefusalDetail::UnselectedIdentifier {
                    identifier: params.inner_deps.storage_identifier,
                },
                context: None,
                unconsumed_single_use_inputs: StorageUnconsumedInputs::from_empty(
                    EmptyStorageUnconsumedInputsParams,
                ),
            });
            return Err(NpmPackageHostError::from_storage_error(err));
        };

        let Some(cas_member) = params
            .inner_deps
            .cas_deps
            .members
            .get(&params.inner_deps.cas_identifier)
        else {
            let err = CasError::from_unselected_member(CasUnselectedMemberErrorParams {
                disposition: CasPreEffectDisposition::ValueRefusal,
                operation: CasOperationKind::ServeHit,
                identifier: params.inner_deps.cas_identifier,
                unconsumed_single_use_ticket: None,
            });
            return Err(NpmPackageHostError::from_cas_error(err));
        };

        verify_npm_package_host_inner_declarations(
            &VerifyNpmPackageHostInnerDeclarationsDeps {},
            VerifyNpmPackageHostInnerDeclarationsParams {},
            NpmPackageHostInnerDeclarationsPayload {
                hashing: &hashing_member.declaration,
                storage: &storage_member.declaration,
                cas: &cas_member.declaration,
            },
        )
        .map_err(|decl_err| local_err(NpmPackageHostLocalCause::AdapterDeclaration(decl_err)))?;

        let max_concurrent = usize::from(
            params
                .declaration_bundle
                .admitted_settings()
                .max_concurrent_loopback_requests(),
        );
        Ok(Self {
            declaration_bundle: params.declaration_bundle,
            inner_deps: params.inner_deps,
            concurrency_limiter: Arc::new(Semaphore::new(max_concurrent)),
        })
    }

    /// Borrows the sealed pre-fold [`NpmPackageHostDeclarationBundle`].
    #[must_use]
    pub const fn declaration_bundle(&self) -> &NpmPackageHostDeclarationBundle {
        &self.declaration_bundle
    }

    /// Borrows the admitted [`NpmPackageHostSettings`].
    #[must_use]
    pub fn settings(&self) -> &NpmPackageHostSettings {
        self.declaration_bundle.admitted_settings()
    }

    /// Borrows the static [`PackageHostMemberDeclaration`].
    #[must_use]
    pub fn member_declaration(&self) -> &PackageHostMemberDeclaration {
        self.declaration_bundle.member_declaration()
    }

    /// Wraps `self` into a dynamically dispatchable [`SharedPackageHostPort`].
    #[must_use]
    pub fn into_shared_port(self) -> SharedPackageHostPort {
        Arc::new(self)
    }

    /// Registers `self` into a single-member [`PackageHostCallDeps`] table for `call_package_host`.
    #[must_use]
    pub fn into_call_deps(self) -> PackageHostCallDeps {
        let declaration = self.member_declaration().clone();
        let port = self.into_shared_port();
        let member = PackageHostRegisteredMember::from_validated(
            ValidatedPackageHostRegisteredMemberParams { declaration, port },
        );
        PackageHostCallDeps::from_single_member(SinglePackageHostMemberDepsParams { member })
    }

    async fn invoke_inner(
        &self,
        params: PackageHostPortParams,
        payload: PackageHostPortPayload,
    ) -> PackageHostPortReturn {
        let max_concurrent = self.settings().max_concurrent_loopback_requests();
        let Ok(_permit) = Arc::clone(&self.concurrency_limiter).try_acquire_owned() else {
            tracing::warn!(
                target: NPM_PACKAGE_HOST_TRACE_TARGET,
                bound_setting = NpmPackageHostBoundSettingKind::MaxConcurrentLoopbackRequests.name(),
                limit = max_concurrent,
                "package_host_bound_or_deadline",
            );
            emit_invoke_refused(
                PackageHostDisposition::PreEffectFailure,
                "concurrency_limit_reached",
            );
            let err = NpmPackageHostError::from_local(LocalNpmPackageHostErrorParams {
                cause: NpmPackageHostLocalCause::ConcurrencyLimitReached {
                    operation: params.plan_params.operation_kind,
                    max_concurrent_requests: max_concurrent,
                },
                misrouted_single_use_inputs: payload.single_use_inputs,
            });
            return Err(err.into_package_host_error());
        };

        if !payload.single_use_inputs.is_empty() {
            emit_invoke_refused(
                PackageHostDisposition::ValueRefusal,
                "least_authority_refusal",
            );
            let mut misrouted = payload.single_use_inputs;
            let err = if misrouted.len() == 1 {
                if let Some((slot, wrapper)) = misrouted.pop_first() {
                    NpmPackageHostError::from_misrouted_single_use(MisroutedSingleUseErrorParams {
                        slot,
                        wrapper,
                    })
                } else {
                    local_err(NpmPackageHostLocalCause::LeastAuthorityViolation {
                        scope: NPM_PACKAGE_HOST_AUTHORITY_SCOPE,
                        violation: PackageHostAuthorityViolation::WriteVerbOnReadOnlyEndpoint,
                    })
                }
            } else if let Some((&slot, first_wrapper)) = misrouted.iter().next() {
                let single_use_form = first_wrapper.form_descriptor();
                NpmPackageHostError::from_local(LocalNpmPackageHostErrorParams {
                    cause: NpmPackageHostLocalCause::LeastAuthorityViolation {
                        scope: NPM_PACKAGE_HOST_AUTHORITY_SCOPE,
                        violation: PackageHostAuthorityViolation::SingleUseInputOnReadOnlySlot {
                            slot,
                            single_use_form,
                        },
                    },
                    misrouted_single_use_inputs: misrouted,
                })
            } else {
                local_err(NpmPackageHostLocalCause::LeastAuthorityViolation {
                    scope: NPM_PACKAGE_HOST_AUTHORITY_SCOPE,
                    violation: PackageHostAuthorityViolation::WriteVerbOnReadOnlyEndpoint,
                })
            };
            return Err(err.into_package_host_error());
        }

        let admitted = match payload.admit_for_invocation(params) {
            Ok(admitted) => admitted,
            Err(err) => {
                emit_invoke_refused(err.disposition(), "pre_decode_admission");
                return Err(err);
            }
        };

        if !self
            .member_declaration()
            .admits_execution_key(&admitted.execution_key)
        {
            emit_invoke_refused(
                PackageHostDisposition::ValueRefusal,
                "least_authority_refusal",
            );
            let scope_kind = admitted
                .execution_key
                .into_stage_idempotency_key()
                .scope_kind();
            let err = local_err(NpmPackageHostLocalCause::LeastAuthorityViolation {
                scope: NPM_PACKAGE_HOST_AUTHORITY_SCOPE,
                violation: PackageHostAuthorityViolation::NonExecutionIdempotencyScope {
                    scope_kind,
                },
            });
            return Err(err.into_package_host_error());
        }

        let stage_key = admitted.execution_key.into_stage_idempotency_key();
        if accept_package_host(
            &PackageHostAcceptanceDeps,
            PackageHostAcceptanceParams {
                plan_params: params.plan_params,
                expected_namespace_id: params.plan_params.namespace.namespace_id_bytes32(),
                plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
                expected_inner_selections: self
                    .member_declaration()
                    .fixed_inner_selections()
                    .clone(),
            },
            PackageHostAcceptancePayload {
                declaration: self.member_declaration(),
                input_forms: admitted.input_forms,
                offered_single_use_forms: BTreeMap::new(),
                stage_idempotency_key: Some(stage_key),
            },
        )
        .is_err()
        {
            emit_invoke_refused(PackageHostDisposition::ValueRefusal, "receipt_form_refusal");
            return Err(PackageHostError::from_pre_effect_refusal(
                PreEffectRefusalErrorParams {
                    detail: PreEffectPackageHostRefusalDetail::ReceiptFormRefusal {
                        expected_slot: PackageHostSlot::Input(params.expected_input_slot()),
                    },
                    unconsumed_single_use_inputs: BTreeMap::new(),
                },
            ));
        }

        let deadline_millis = self.settings().call_deadline_millis();
        match tokio::time::timeout(
            Duration::from_millis(u64::from(deadline_millis)),
            self.execute_admitted(params, admitted),
        )
        .await
        {
            Ok(outcome) => outcome,
            Err(_elapsed) => {
                tracing::warn!(
                    target: NPM_PACKAGE_HOST_TRACE_TARGET,
                    bound_setting = NpmPackageHostBoundSettingKind::CallDeadlineMillis.name(),
                    limit = deadline_millis,
                    "package_host_bound_or_deadline",
                );
                emit_invoke_refused(
                    PackageHostDisposition::PreEffectFailure,
                    "call_deadline_exceeded",
                );
                let err = local_err(NpmPackageHostLocalCause::CallDeadlineExceeded {
                    operation: params.plan_params.operation_kind,
                    deadline_millis,
                });
                Err(err.into_package_host_error())
            }
        }
    }
}

impl IPackageHostPort for NpmPackageHostAdapter {
    fn invoke<'a>(
        &'a self,
        params: PackageHostPortParams,
        payload: PackageHostPortPayload,
    ) -> PackageHostCallFuture<'a> {
        let span = tracing::info_span!(
            target: NPM_PACKAGE_HOST_TRACE_TARGET,
            "package_host.invoke",
            member = NPM_PACKAGE_HOST_MEMBER_IDENTIFIER.name(),
            operation = params.plan_params.operation_kind.name(),
            scope = params.plan_params.authority_scope.name(),
        );
        Box::pin(self.invoke_inner(params, payload).instrument(span))
    }
}
