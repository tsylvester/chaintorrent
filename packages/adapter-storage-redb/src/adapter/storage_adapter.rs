//! Single-class boundary adapter [`RedbStorageAdapter`] implementing [`IStoragePort`] over
//! private `redb` tables and injected `filesystem-port/call` handles, hosting zero standalone
//! exported functions beside the struct (`XA-03@v2`, `XA-04@v4`, `SW-05@v2`, `ST-02`, `RO-04`, `RO-05@v2`).

use std::collections::BTreeMap;
use std::fmt::{self, Debug, Formatter};
use std::sync::{Mutex, MutexGuard, PoisonError};

use storage_port::declaration::{StorageIdentifier, StorageRootIdentifier};
use storage_port::port::{IStoragePort, StorageCallFuture, StoragePayload, StoragePortParams};
use tracing::Instrument;

use crate::declaration::{
    RedbStorageDeclaration, RedbStorageDeclarationError, RedbStorageDeclarationScopeKind,
};
use crate::error::RedbStorageError;

use super::engine_backend::RedbEngineState;
use super::interface::{
    REDB_STORAGE_TRACING_TARGET, RedbFilesystemBackingBinding, RedbStorageAdapterConstructorParams,
    RedbStorageAdapterTryNewReturn, map_store_root_to_filesystem_scope,
};
use super::invoke_events::project_span_meta;
use super::invoke_validate::validate_invoke_intake;

/// `Send`-future [`IStoragePort`] adapter over private `redb` (`4.3.0`) B-tree tables and injected
/// `filesystem-port/call` handles across admitted `ST-02` store roots with zero `redb` vendor
/// types exposed on the public surface.
pub struct RedbStorageAdapter {
    pub(super) declaration: RedbStorageDeclaration,
    pub(super) filesystem_bindings: BTreeMap<StorageRootIdentifier, RedbFilesystemBackingBinding>,
    pub(super) engine: Mutex<RedbEngineState>,
}

impl RedbStorageAdapter {
    fn try_new_internal(
        params: RedbStorageAdapterConstructorParams,
        fail_io_on_open: bool,
    ) -> RedbStorageAdapterTryNewReturn {
        if params.declaration.scope_kind() != RedbStorageDeclarationScopeKind::HolderScoped
            || params.declaration.database_path().is_none()
        {
            return Err(RedbStorageError::Declaration(Box::new(
                RedbStorageDeclarationError::ScopeSettingsMismatch {
                    scope_kind: params.declaration.scope_kind(),
                },
            )));
        }

        let admitted_roots = params.declaration.member_declaration().scoped_store_roots();
        let mut first_root = StorageRootIdentifier::JobStore;
        for (idx, &store_root) in admitted_roots.iter().enumerate() {
            if idx == 0 {
                first_root = store_root;
            }
            let Some(binding) = params.filesystem_bindings.get(&store_root) else {
                return Err(RedbStorageError::StoreRootOutOfScope { store_root });
            };
            if binding.declaration.identifier() != binding.filesystem_identifier
                || binding.declaration.holder_scope()
                    != map_store_root_to_filesystem_scope(store_root)
            {
                return Err(RedbStorageError::StoreRootOutOfScope { store_root });
            }
        }

        let engine_state = RedbEngineState::try_open(
            params.declaration.cache_size_bytes(),
            first_root,
            fail_io_on_open,
        )?;

        Ok(Self {
            declaration: params.declaration,
            filesystem_bindings: params.filesystem_bindings,
            engine: Mutex::new(engine_state),
        })
    }

    /// Constructs a live [`RedbStorageAdapter`] from an admitted `HolderScoped`
    /// [`RedbStorageDeclaration`] and least-authority [`RedbFilesystemBackingBinding`] entries (`ST-02`).
    pub fn try_new(params: RedbStorageAdapterConstructorParams) -> RedbStorageAdapterTryNewReturn {
        Self::try_new_internal(params, false)
    }

    #[cfg(test)]
    pub(super) fn try_new_with_failing_open_for_test(
        params: RedbStorageAdapterConstructorParams,
    ) -> RedbStorageAdapterTryNewReturn {
        Self::try_new_internal(params, true)
    }

    #[cfg(test)]
    pub(super) fn arm_engine_io_failure_for_test(&self) {
        let engine_guard = self.lock_engine();
        let mut buf_guard = match engine_guard.backing.lock() {
            Ok(guard) => guard,
            Err(poisoned) => PoisonError::into_inner(poisoned),
        };
        buf_guard.fail_io = true;
    }

    /// Borrows the admitted `HolderScoped` [`RedbStorageDeclaration`] governing this adapter.
    #[must_use]
    pub const fn declaration(&self) -> &RedbStorageDeclaration {
        &self.declaration
    }

    pub(super) fn lock_engine(&self) -> MutexGuard<'_, RedbEngineState> {
        match self.engine.lock() {
            Ok(guard) => guard,
            Err(poisoned) => PoisonError::into_inner(poisoned),
        }
    }
}

impl Debug for RedbStorageAdapter {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let bound_roots: Vec<&'static str> = self
            .filesystem_bindings
            .keys()
            .map(|root| root.name())
            .collect();
        let guard = self.lock_engine();
        f.debug_struct("RedbStorageAdapter")
            .field("scope_kind", &self.declaration.scope_kind())
            .field("member_declaration", self.declaration.member_declaration())
            .field("cache_size_bytes", &self.declaration.cache_size_bytes())
            .field(
                "call_deadline_millis",
                &self.declaration.call_deadline_millis(),
            )
            .field("bound_store_roots", &bound_roots)
            .field("tracked_table_count", &guard.table_domain_bytes.len())
            .field("checkpoint_count", &guard.checkpoints.len())
            .field("idempotency_record_count", &guard.idempotency_records.len())
            .finish()
    }
}

impl IStoragePort for RedbStorageAdapter {
    fn invoke<'a>(
        &'a self,
        params: StoragePortParams,
        payload: StoragePayload,
    ) -> StorageCallFuture<'a> {
        let span_meta = project_span_meta(params, &payload);
        let invoke_span = tracing::info_span!(
            target: REDB_STORAGE_TRACING_TARGET,
            "redb_storage_invoke",
            member_id = StorageIdentifier::Redb.name(),
            operation_domain = span_meta.operation_domain,
            store_root = span_meta.store_root.name(),
            operation_form = span_meta.operation_form,
            idempotency_scope = span_meta.idempotency_scope.name(),
            envelope_kind = span_meta.envelope_kind,
        );

        let idempotency_key = payload.idempotency_key;
        let fencing_token = payload.fencing_token;
        let input_fingerprint = payload.input_fingerprint;

        Box::pin(
            async move {
                let intake =
                    validate_invoke_intake(self.declaration.member_declaration(), params, payload)
                        .map_err(|boxed| *boxed)?;
                self.execute_validated_invoke(
                    idempotency_key,
                    fencing_token,
                    input_fingerprint,
                    intake,
                )
                .await
                .map_err(|boxed| *boxed)
            }
            .instrument(invoke_span),
        )
    }
}
