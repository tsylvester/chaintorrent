//! Setup validation, [`WindowsFirewallAdapterSetupError`] formatting, accessors, and metadata-only `Debug` implementations for [`super`].

use std::error::Error;
use std::fmt;
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;
use firewall_port::declaration::{FirewallIdentifier, FirewallMemberDeclaration};
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    IdempotencyStorePlanParams,
};

use crate::declaration::{
    WINDOWS_FIREWALL_IDENTIFIER, WindowsFirewallDeclarationDeps, WindowsFirewallDeclarationParams,
    WindowsFirewallDeclarationPayload, windows_firewall_declaration,
};
use crate::settings::WindowsFirewallSettings;

use super::backend::{LiveWindowsFirewallBackend, WindowsFirewallOsBackend};
use super::interface::{
    WindowsFirewallAdapter, WindowsFirewallAdapterDeps, WindowsFirewallAdapterParams,
    WindowsFirewallAdapterPayload, WindowsFirewallAdapterReturn, WindowsFirewallAdapterSetupError,
    WindowsFirewallAdapterState,
};

const REQUIRED_STORE_TABLE: IdempotencyRecordTableKind =
    IdempotencyRecordTableKind::StageLeasesAndOutcomes;

const REQUIRED_STORE_OPERATIONS: [IdempotencyStoreOperationKind; 4] = [
    IdempotencyStoreOperationKind::AcquireStageLease,
    IdempotencyStoreOperationKind::ResumeStageByKey,
    IdempotencyStoreOperationKind::RenewStageLease,
    IdempotencyStoreOperationKind::SettleStageOutcome,
];

impl fmt::Display for WindowsFirewallAdapterSetupError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Declaration(inner) => {
                write!(formatter, "windows firewall declaration failed: {inner}")
            }
            Self::ZeroInitialTimestamp => write!(
                formatter,
                "windows firewall adapter initial_unix_millis must be >= {MIN_ISSUED_AT_UNIX_MILLIS}"
            ),
            Self::EmptyIdempotencyStoreMembers => {
                write!(
                    formatter,
                    "windows firewall adapter idempotency_store member registry must not be empty"
                )
            }
            Self::UnregisteredIdempotencyStoreMember { identifier } => write!(
                formatter,
                "windows firewall adapter store_identifier '{}' is not registered or mismatched",
                identifier.name()
            ),
            Self::MissingRequiredStoreTable { required_table } => write!(
                formatter,
                "windows firewall adapter requires idempotency store table '{}'",
                required_table.name()
            ),
            Self::MissingRequiredStoreOperation { required_operation } => write!(
                formatter,
                "windows firewall adapter requires idempotency store operation '{}'",
                required_operation.name()
            ),
        }
    }
}

impl Error for WindowsFirewallAdapterSetupError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration(inner) => Some(inner),
            Self::ZeroInitialTimestamp
            | Self::EmptyIdempotencyStoreMembers
            | Self::UnregisteredIdempotencyStoreMember { .. }
            | Self::MissingRequiredStoreTable { .. }
            | Self::MissingRequiredStoreOperation { .. } => None,
        }
    }
}

impl fmt::Debug for WindowsFirewallAdapterDeps {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let registered_store_members: Vec<&'static str> = self
            .idempotency_store
            .members
            .keys()
            .map(|id| id.name())
            .collect();
        formatter
            .debug_struct("WindowsFirewallAdapterDeps")
            .field("registered_store_members", &registered_store_members)
            .finish()
    }
}

impl fmt::Debug for WindowsFirewallAdapterPayload {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WindowsFirewallAdapterPayload")
            .field("fingerprint_context", &self.fingerprint_context)
            .finish()
    }
}

impl fmt::Debug for WindowsFirewallAdapter {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WindowsFirewallAdapter")
            .field("identifier", &WINDOWS_FIREWALL_IDENTIFIER.name())
            .field("settings", &self.settings)
            .field("store_identifier", &self.store_identifier.name())
            .field("store_plan_params", &self.store_plan_params)
            .field("fingerprint_context", &self.fingerprint_context)
            .finish()
    }
}

pub(super) fn build_adapter_with_backend(
    deps: &WindowsFirewallAdapterDeps,
    params: WindowsFirewallAdapterParams,
    payload: WindowsFirewallAdapterPayload,
    backend: Arc<dyn WindowsFirewallOsBackend>,
) -> WindowsFirewallAdapterReturn {
    if params.initial_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
        return Err(WindowsFirewallAdapterSetupError::ZeroInitialTimestamp);
    }
    if deps.idempotency_store.members.is_empty() {
        return Err(WindowsFirewallAdapterSetupError::EmptyIdempotencyStoreMembers);
    }
    let Some(store_member) = deps.idempotency_store.members.get(&params.store_identifier) else {
        return Err(
            WindowsFirewallAdapterSetupError::UnregisteredIdempotencyStoreMember {
                identifier: params.store_identifier,
            },
        );
    };
    if store_member.declaration.identifier() != params.store_identifier {
        return Err(
            WindowsFirewallAdapterSetupError::UnregisteredIdempotencyStoreMember {
                identifier: params.store_identifier,
            },
        );
    }
    if !params
        .store_plan_params
        .admitted_tables()
        .contains(&REQUIRED_STORE_TABLE)
        || !store_member
            .declaration
            .supported_tables()
            .contains(&REQUIRED_STORE_TABLE)
    {
        return Err(
            WindowsFirewallAdapterSetupError::MissingRequiredStoreTable {
                required_table: REQUIRED_STORE_TABLE,
            },
        );
    }
    for required_operation in REQUIRED_STORE_OPERATIONS {
        if !params
            .store_plan_params
            .admitted_operations()
            .contains(&required_operation)
            || !store_member
                .declaration
                .supported_operations()
                .contains(&required_operation)
        {
            return Err(
                WindowsFirewallAdapterSetupError::MissingRequiredStoreOperation {
                    required_operation,
                },
            );
        }
    }
    let declaration = windows_firewall_declaration(
        &WindowsFirewallDeclarationDeps {},
        WindowsFirewallDeclarationParams {},
        WindowsFirewallDeclarationPayload {
            settings: params.settings.clone(),
        },
    )
    .map_err(WindowsFirewallAdapterSetupError::Declaration)?;

    Ok(WindowsFirewallAdapter {
        settings: params.settings,
        declaration,
        idempotency_store: deps.idempotency_store.clone(),
        store_identifier: params.store_identifier,
        store_plan_params: params.store_plan_params,
        fingerprint_context: payload.fingerprint_context,
        backend,
        state: Arc::new(Mutex::new(WindowsFirewallAdapterState::new(
            params.initial_unix_millis,
        ))),
    })
}

/// Validates timestamp, store registry/permissions, and static member declaration, returning a constructed [`WindowsFirewallAdapter`].
pub fn build_windows_firewall_adapter(
    deps: &WindowsFirewallAdapterDeps,
    params: WindowsFirewallAdapterParams,
    payload: WindowsFirewallAdapterPayload,
) -> WindowsFirewallAdapterReturn {
    build_adapter_with_backend(
        deps,
        params,
        payload,
        Arc::new(LiveWindowsFirewallBackend::new()),
    )
}

impl WindowsFirewallAdapter {
    /// Validates construction inputs and builds [`WindowsFirewallAdapter`], delegating to [`build_windows_firewall_adapter`].
    pub fn try_new(
        deps: &WindowsFirewallAdapterDeps,
        params: WindowsFirewallAdapterParams,
        payload: WindowsFirewallAdapterPayload,
    ) -> WindowsFirewallAdapterReturn {
        build_windows_firewall_adapter(deps, params, payload)
    }

    /// Borrows the sealed [`WindowsFirewallSettings`].
    #[must_use]
    pub fn settings(&self) -> &WindowsFirewallSettings {
        &self.settings
    }

    /// Borrows the static [`FirewallMemberDeclaration`] derived from [`Self::settings`].
    #[must_use]
    pub fn declaration(&self) -> &FirewallMemberDeclaration {
        &self.declaration
    }

    /// Returns the compile-time fixed [`FirewallIdentifier::Windows`] member identifier.
    #[must_use]
    pub const fn identifier(&self) -> FirewallIdentifier {
        WINDOWS_FIREWALL_IDENTIFIER
    }

    /// Returns the registered `idempotency-store-port` member identifier.
    #[must_use]
    pub const fn store_identifier(&self) -> IdempotencyStoreIdentifier {
        self.store_identifier
    }

    /// Borrows the holder-scoped [`IdempotencyStorePlanParams`].
    #[must_use]
    pub fn store_plan_params(&self) -> &IdempotencyStorePlanParams {
        &self.store_plan_params
    }
}
