//! Construction validation and accessors for [`MacosKeychainAdapter`].

use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, SettlementOutcomeRecordVersion,
};
use credential_store_port::declaration::{CredentialStoreDeclaration, WrappingKeyWidthClass};
use idempotency_store_port::acceptance::{
    IdempotencyStoreAcceptanceDeps, IdempotencyStoreAcceptanceParams,
    IdempotencyStoreAcceptancePayload, IdempotencyStoreOperationSlotForms,
    accept_idempotency_store_forms,
};
use idempotency_store_port::call::IdempotencyStoreCallParams;
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreOperationKind, SingleUseCustodySlotForm,
};
use subtle::ConstantTimeEq;

use crate::settings::{
    MACOS_KEYCHAIN_MEMBER_IDENTIFIER, MACOS_KEYCHAIN_SYNCHRONIZABLE, MacosKeychainSettings,
};

use super::backend::PlatformMacosKeychainBackend;
#[cfg(any(test, feature = "test-support"))]
use super::backend_in_memory::InMemoryMacosKeychainBackend;
#[cfg(any(test, feature = "test-support"))]
use super::interface::MacosKeychainSimulatedFault;
use super::interface::{
    IMacosKeychainBackend, MacosKeychainAdapter, MacosKeychainAdapterConstructorParams,
    MacosKeychainAdapterSetupError, MacosKeychainAdapterTryNewReturn,
};
use super::invoke_store::expected_public_outcome_form;

const REQUIRED_STORE_OPERATIONS: [IdempotencyStoreOperationKind; 3] = [
    IdempotencyStoreOperationKind::AcquireStageLease,
    IdempotencyStoreOperationKind::ResumeStageByKey,
    IdempotencyStoreOperationKind::SettleStageOutcome,
];

fn validate_constructor_params(
    params: &MacosKeychainAdapterConstructorParams,
) -> Result<(), MacosKeychainAdapterSetupError> {
    let actual_identifier = params.params.declaration.identifier();
    if actual_identifier != MACOS_KEYCHAIN_MEMBER_IDENTIFIER {
        return Err(MacosKeychainAdapterSetupError::UnexpectedMemberIdentifier {
            actual_identifier,
        });
    }

    let declared_ns = params
        .params
        .declaration
        .holder_scope()
        .keystore_namespace()
        .as_bytes();
    let settings_ns = params.params.settings.keystore_namespace().as_bytes();
    if !bool::from(declared_ns.ct_eq(settings_ns)) {
        return Err(MacosKeychainAdapterSetupError::KeystoreNamespaceMismatch);
    }

    let actual_count = params
        .params
        .declaration
        .holder_scope()
        .authorized_principals()
        .len();
    let configured_max_count = params.params.settings.max_authorized_principals();
    if actual_count > configured_max_count {
        return Err(
            MacosKeychainAdapterSetupError::AuthorizedPrincipalsExceedSettingsMaximum {
                actual_count,
                configured_max_count,
            },
        );
    }

    let record_version = params.params.outcome_record_version;
    if !params
        .params
        .declaration
        .supported_outcome_record_versions()
        .contains(&record_version)
    {
        return Err(
            MacosKeychainAdapterSetupError::UnsupportedOutcomeRecordVersion { record_version },
        );
    }

    let requested_store_id = params.params.idempotency_store_params.identifier;
    let Some(registered) = params
        .deps
        .idempotency_store_deps
        .members
        .get(&requested_store_id)
    else {
        return Err(
            MacosKeychainAdapterSetupError::MissingIdempotencyStoreMember {
                identifier: requested_store_id,
            },
        );
    };
    let declared_store_id = registered.declaration.identifier();
    if declared_store_id != requested_store_id {
        return Err(
            MacosKeychainAdapterSetupError::IdempotencyStoreIdentifierMismatch {
                requested_identifier: requested_store_id,
                declared_identifier: declared_store_id,
            },
        );
    }

    let store_plan = &params.params.idempotency_store_params.plan_params;
    if !store_plan
        .admitted_tables()
        .contains(&IdempotencyRecordTableKind::StageLeasesAndOutcomes)
    {
        return Err(
            MacosKeychainAdapterSetupError::MissingRequiredIdempotencyStoreTable {
                missing_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            },
        );
    }

    for required_op in REQUIRED_STORE_OPERATIONS {
        if !store_plan.admitted_operations().contains(&required_op) {
            return Err(
                MacosKeychainAdapterSetupError::MissingRequiredIdempotencyStoreOperation {
                    missing_operation: required_op,
                },
            );
        }
    }

    let expected_outcome = expected_public_outcome_form(record_version);
    let probe_slots = IdempotencyStoreOperationSlotForms::ResumeStageByKey {
        scope_kind: IdempotencyScopeKind::StageExecution,
        custodied_input_slots: vec![SingleUseCustodySlotForm::RawWrapper(
            WrappingKeyWidthClass::Bits256.single_use_form_descriptor(),
        )],
        expected_outcome_form: expected_outcome.outcome_form,
    };
    let probe_input_form = probe_slots.to_input_form();
    accept_idempotency_store_forms(
        &IdempotencyStoreAcceptanceDeps,
        IdempotencyStoreAcceptanceParams {
            declaration: registered.declaration.clone(),
            plan_params: store_plan.clone(),
        },
        IdempotencyStoreAcceptancePayload {
            input_form: probe_input_form,
            operation_slots: probe_slots,
        },
    )
    .map_err(|refusal| {
        MacosKeychainAdapterSetupError::IdempotencyStoreAcceptance(Box::new(refusal))
    })?;

    Ok(())
}

impl MacosKeychainAdapter {
    /// Fallibly validates composition-root wiring and constructs a [`MacosKeychainAdapter`] bound to the private platform Keychain backend.
    pub fn try_new(
        params: MacosKeychainAdapterConstructorParams,
    ) -> MacosKeychainAdapterTryNewReturn {
        validate_constructor_params(&params)?;
        let backend: Arc<dyn IMacosKeychainBackend> = Arc::new(PlatformMacosKeychainBackend::new(
            params.params.settings.keystore_namespace().to_owned(),
            params.params.settings.keychain_accessibility(),
            params
                .params
                .settings
                .require_user_presence_for_sensitive_access(),
            MACOS_KEYCHAIN_SYNCHRONIZABLE,
        ));
        Ok(Self {
            settings: params.params.settings,
            declaration: params.params.declaration,
            idempotency_store_deps: params.deps.idempotency_store_deps,
            idempotency_store_params: params.params.idempotency_store_params,
            outcome_record_version: params.params.outcome_record_version,
            backend,
        })
    }

    /// Fallibly validates composition-root wiring and constructs a deterministic cross-OS in-memory [`MacosKeychainAdapter`] with fault injection.
    #[cfg(any(test, feature = "test-support"))]
    pub fn try_new_in_memory(
        params: MacosKeychainAdapterConstructorParams,
        fault: MacosKeychainSimulatedFault,
    ) -> MacosKeychainAdapterTryNewReturn {
        validate_constructor_params(&params)?;
        let backend: Arc<dyn IMacosKeychainBackend> = Arc::new(InMemoryMacosKeychainBackend::new(
            params.params.settings.keystore_namespace().to_owned(),
            fault,
        ));
        Ok(Self {
            settings: params.params.settings,
            declaration: params.params.declaration,
            idempotency_store_deps: params.deps.idempotency_store_deps,
            idempotency_store_params: params.params.idempotency_store_params,
            outcome_record_version: params.params.outcome_record_version,
            backend,
        })
    }

    /// Updates the deterministic fault injection mode on an in-memory adapter instance.
    #[cfg(any(test, feature = "test-support"))]
    pub fn set_simulated_fault(&self, fault: MacosKeychainSimulatedFault) {
        self.backend.set_simulated_fault(fault);
    }

    /// Borrows the admitted [`MacosKeychainSettings`].
    #[must_use]
    pub fn settings(&self) -> &MacosKeychainSettings {
        &self.settings
    }

    /// Borrows the validated static [`CredentialStoreDeclaration`].
    #[must_use]
    pub fn declaration(&self) -> &CredentialStoreDeclaration {
        &self.declaration
    }

    /// Borrows the wired [`IdempotencyStoreCallParams`].
    #[must_use]
    pub fn idempotency_store_params(&self) -> &IdempotencyStoreCallParams {
        &self.idempotency_store_params
    }

    /// Returns the admitted [`SettlementOutcomeRecordVersion`].
    #[must_use]
    pub const fn outcome_record_version(&self) -> SettlementOutcomeRecordVersion {
        self.outcome_record_version
    }
}
