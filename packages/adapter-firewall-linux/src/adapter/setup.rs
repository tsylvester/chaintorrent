//! Construction, store-registry/permission validation, non-consuming `const fn` accessors, and standalone [`construct_linux_firewall_adapter`] entrypoint for [`super`].

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;
use firewall_port::declaration::{FirewallIdentifier, FirewallMemberDeclaration};
use firewall_port::reconcile::FirewallReconcileFingerprintContext;
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    IdempotencyStorePlanParams,
};

use crate::declaration::{
    LINUX_FIREWALL_IDENTIFIER, LinuxFirewallDeclaration, LinuxFirewallDeclarationConstructorParams,
};
use crate::error::LinuxFirewallBackendKind;
use crate::settings::{LinuxFirewallBackend, LinuxFirewallSettings};

use super::backend::{LinuxFirewallBackendDriver, SystemLinuxFirewallDriver, backend_to_kind};
use super::interface::{
    AdapterSharedState, LinuxFirewallAdapter, LinuxFirewallAdapterConstructDeps,
    LinuxFirewallAdapterConstructParams, LinuxFirewallAdapterConstructPayload,
    LinuxFirewallAdapterConstructorParams, LinuxFirewallAdapterReturn,
    LinuxFirewallAdapterSetupError,
};

const REQUIRED_STORE_OPERATIONS: [IdempotencyStoreOperationKind; 4] = [
    IdempotencyStoreOperationKind::AcquireStageLease,
    IdempotencyStoreOperationKind::ResumeStageByKey,
    IdempotencyStoreOperationKind::RenewStageLease,
    IdempotencyStoreOperationKind::SettleStageOutcome,
];

fn validate_store_registry_and_permissions(
    idempotency_store: &IdempotencyStoreCallDeps,
    store_identifier: IdempotencyStoreIdentifier,
    store_plan_params: &IdempotencyStorePlanParams,
) -> Result<(), LinuxFirewallAdapterSetupError> {
    if idempotency_store.members.is_empty() {
        return Err(LinuxFirewallAdapterSetupError::EmptyIdempotencyStoreMembers);
    }
    let Some(registered) = idempotency_store.members.get(&store_identifier) else {
        return Err(
            LinuxFirewallAdapterSetupError::UnregisteredIdempotencyStoreMember {
                identifier: store_identifier,
            },
        );
    };
    if registered.declaration.identifier() != store_identifier {
        return Err(
            LinuxFirewallAdapterSetupError::UnregisteredIdempotencyStoreMember {
                identifier: store_identifier,
            },
        );
    }
    let required_table = IdempotencyRecordTableKind::StageLeasesAndOutcomes;
    if !store_plan_params
        .admitted_tables()
        .contains(&required_table)
        || !registered
            .declaration
            .supported_tables()
            .contains(&required_table)
    {
        return Err(LinuxFirewallAdapterSetupError::MissingRequiredStoreTable { required_table });
    }
    for required_operation in REQUIRED_STORE_OPERATIONS {
        if !store_plan_params
            .admitted_operations()
            .contains(&required_operation)
            || !registered
                .declaration
                .supported_operations()
                .contains(&required_operation)
        {
            return Err(
                LinuxFirewallAdapterSetupError::MissingRequiredStoreOperation {
                    required_operation,
                },
            );
        }
    }
    Ok(())
}

impl LinuxFirewallAdapter {
    pub(super) fn try_new_with_driver(
        params: LinuxFirewallAdapterConstructorParams,
        backend_driver: Arc<dyn LinuxFirewallBackendDriver>,
    ) -> LinuxFirewallAdapterReturn {
        if params.initial_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
            return Err(LinuxFirewallAdapterSetupError::ZeroInitialTimestamp);
        }
        validate_store_registry_and_permissions(
            &params.idempotency_store,
            params.store_identifier,
            &params.store_plan_params,
        )?;
        Ok(Self {
            declaration: params.declaration,
            idempotency_store: params.idempotency_store,
            store_identifier: params.store_identifier,
            store_plan_params: params.store_plan_params,
            fingerprint_context: params.fingerprint_context,
            backend_driver,
            shared_state: Arc::new(Mutex::new(AdapterSharedState {
                staged_specs: BTreeMap::new(),
                staged_presence_forms: BTreeMap::new(),
                current_unix_millis: params.initial_unix_millis,
            })),
        })
    }

    /// Validates initial timestamp and `idempotency-store-port` permissions and constructs a [`LinuxFirewallAdapter`].
    pub fn try_new(params: LinuxFirewallAdapterConstructorParams) -> LinuxFirewallAdapterReturn {
        let driver = Arc::new(SystemLinuxFirewallDriver::new(
            params.declaration.backend(),
            params.declaration.settings().chain_name().clone(),
            params.declaration.settings().rule_label_prefix().clone(),
        ));
        Self::try_new_with_driver(params, driver)
    }

    /// Borrows the validated [`LinuxFirewallDeclaration`].
    #[must_use]
    pub const fn declaration(&self) -> &LinuxFirewallDeclaration {
        &self.declaration
    }

    /// Borrows the validated [`LinuxFirewallSettings`].
    #[must_use]
    pub const fn settings(&self) -> &LinuxFirewallSettings {
        self.declaration.settings()
    }

    /// Borrows the validated upstream [`FirewallMemberDeclaration`].
    #[must_use]
    pub const fn member_declaration(&self) -> &FirewallMemberDeclaration {
        self.declaration.member_declaration()
    }

    /// Returns the fixed Linux host firewall identifier ([`LINUX_FIREWALL_IDENTIFIER`]).
    #[must_use]
    pub const fn identifier(&self) -> FirewallIdentifier {
        LINUX_FIREWALL_IDENTIFIER
    }

    /// Returns the configured [`LinuxFirewallBackend`] (`Nftables` or `Ufw`).
    #[must_use]
    pub const fn backend(&self) -> LinuxFirewallBackend {
        self.declaration.backend()
    }

    /// Returns the confined [`LinuxFirewallBackendKind`] diagnostic identifier.
    #[must_use]
    pub const fn backend_kind(&self) -> LinuxFirewallBackendKind {
        backend_to_kind(self.declaration.backend())
    }

    /// Borrows the injected [`IdempotencyStoreCallDeps`] collaborator map.
    #[must_use]
    pub const fn idempotency_store(&self) -> &IdempotencyStoreCallDeps {
        &self.idempotency_store
    }

    /// Returns the registered [`IdempotencyStoreIdentifier`].
    #[must_use]
    pub const fn store_identifier(&self) -> IdempotencyStoreIdentifier {
        self.store_identifier
    }

    /// Borrows the holder-scoped [`IdempotencyStorePlanParams`].
    #[must_use]
    pub const fn store_plan_params(&self) -> &IdempotencyStorePlanParams {
        &self.store_plan_params
    }

    /// Borrows the validated [`FirewallReconcileFingerprintContext`].
    #[must_use]
    pub const fn fingerprint_context(&self) -> &FirewallReconcileFingerprintContext {
        &self.fingerprint_context
    }
}

/// Standalone four-slot entrypoint constructing [`LinuxFirewallAdapter`] from validated [`LinuxFirewallSettings`], [`IdempotencyStoreCallDeps`], and [`FirewallReconcileFingerprintContext`].
///
/// # Examples
///
/// ```
/// // Covers: SI-19, ST-06, XA-03@v2, BRANCH-ADAPTER-SETUP-ZERO-TIMESTAMP, BRANCH-ADAPTER-SETUP-STORE-REGISTRY-OR-PERMISSIONS-REFUSED
/// // Contract: construct_linux_firewall_adapter refuses zero timestamps and empty store registries before initializing any Linux backend.
/// // Arrange: default LinuxFirewallSettings, empty IdempotencyStoreCallDeps, and a valid FirewallReconcileFingerprintContext.
/// // Act: invoke construct_linux_firewall_adapter with initial_unix_millis 0 and then with initial_unix_millis 1_700_000_000_000.
/// // Assert: returns Err(ZeroInitialTimestamp) for 0 and Err(EmptyIdempotencyStoreMembers) for an empty store map.
/// use std::collections::{BTreeMap, BTreeSet};
/// use adapter_firewall_linux::adapter::{
///     ConstructLinuxFirewallAdapterFn, LinuxFirewallAdapterConstructDeps,
///     LinuxFirewallAdapterConstructParams, LinuxFirewallAdapterConstructPayload,
///     LinuxFirewallAdapterSetupError, construct_linux_firewall_adapter,
/// };
/// use adapter_firewall_linux::settings::LinuxFirewallSettings;
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use firewall_port::reconcile::{
///     FirewallReconcileFingerprintContext, FirewallReconcileFingerprintContextConstructorParams,
/// };
/// use idempotency_store_port::call::IdempotencyStoreCallDeps;
/// use idempotency_store_port::declaration::{
///     DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
///     IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
///     IdempotencyStorePlanParams, RetentionAndLeasePolicy,
///     RetentionAndLeasePolicyConstructorParams,
/// };
///
/// // Arrange
/// let deps = LinuxFirewallAdapterConstructDeps {
///     idempotency_store: IdempotencyStoreCallDeps {
///         members: BTreeMap::new(),
///     },
/// };
/// let store_plan_params = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
///     namespace: IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
///         namespace: "linux.firewall.doc".to_owned(),
///     })?,
///     timing_policy: RetentionAndLeasePolicy::try_new(RetentionAndLeasePolicyConstructorParams {
///         lease_duration_millis: 5_000,
///         retention_duration_millis: 60_000,
///     })?,
///     primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
///     additional_tables: BTreeSet::new(),
///     primary_operation: IdempotencyStoreOperationKind::AcquireStageLease,
///     additional_operations: BTreeSet::from([
///         IdempotencyStoreOperationKind::ResumeStageByKey,
///         IdempotencyStoreOperationKind::RenewStageLease,
///         IdempotencyStoreOperationKind::SettleStageOutcome,
///     ]),
/// });
/// let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::WrappingKey {
///         declared_byte_length: 32,
///     },
///     secret_bytes: vec![0x3C_u8; 32],
/// })?;
/// let fp_ctx = FirewallReconcileFingerprintContext::try_new(
///     FirewallReconcileFingerprintContextConstructorParams {
///         secret,
///         digest_key: vec![0x4B_u8; 32],
///         customization: b"adapter-firewall-linux.doc.v1".to_vec(),
///     },
/// )?;
/// let entrypoint: ConstructLinuxFirewallAdapterFn = construct_linux_firewall_adapter;
///
/// // Act
/// let zero_ts = entrypoint(
///     &deps,
///     LinuxFirewallAdapterConstructParams {
///         store_identifier: IdempotencyStoreIdentifier::Redb,
///         store_plan_params: store_plan_params.clone(),
///         initial_unix_millis: 0,
///     },
///     LinuxFirewallAdapterConstructPayload {
///         settings: LinuxFirewallSettings::default_settings(),
///         fingerprint_context: fp_ctx.clone(),
///     },
/// );
/// let empty_store = entrypoint(
///     &deps,
///     LinuxFirewallAdapterConstructParams {
///         store_identifier: IdempotencyStoreIdentifier::Redb,
///         store_plan_params,
///         initial_unix_millis: 1_700_000_000_000,
///     },
///     LinuxFirewallAdapterConstructPayload {
///         settings: LinuxFirewallSettings::default_settings(),
///         fingerprint_context: fp_ctx,
///     },
/// );
///
/// // Assert
/// assert_eq!(
///     zero_ts.err(),
///     Some(LinuxFirewallAdapterSetupError::ZeroInitialTimestamp)
/// );
/// assert_eq!(
///     empty_store.err(),
///     Some(LinuxFirewallAdapterSetupError::EmptyIdempotencyStoreMembers)
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn construct_linux_firewall_adapter(
    deps: &LinuxFirewallAdapterConstructDeps,
    params: LinuxFirewallAdapterConstructParams,
    payload: LinuxFirewallAdapterConstructPayload,
) -> LinuxFirewallAdapterReturn {
    let declaration =
        LinuxFirewallDeclaration::try_new(LinuxFirewallDeclarationConstructorParams {
            settings: payload.settings,
        })
        .map_err(LinuxFirewallAdapterSetupError::Declaration)?;
    LinuxFirewallAdapter::try_new(LinuxFirewallAdapterConstructorParams {
        declaration,
        idempotency_store: deps.idempotency_store.clone(),
        store_identifier: params.store_identifier,
        store_plan_params: params.store_plan_params,
        fingerprint_context: payload.fingerprint_context,
        initial_unix_millis: params.initial_unix_millis,
    })
}
