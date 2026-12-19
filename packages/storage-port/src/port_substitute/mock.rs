//! Reusable `test-support` `Overrides` structs, `build_*` builders, and `mock_run_storage_port_contract` for [`super`].

use std::sync::Arc;

use crate::call::{
    StorageCallDeps, StorageCallDepsConstructorParamsOverrides, StorageRegisteredMemberOverrides,
    build_storage_call_deps, build_storage_registered_member,
};
use crate::declaration::{
    StorageDeclaration, StorageDeclarationConstructorParamsOverrides, StorageIdentifier,
    StorageSchemaVersion, StorageTableSchemaForm, build_storage_declaration,
};

use super::InMemoryStoragePort;
use super::interface::{
    InMemoryStoragePortConstructorParams, StoragePortContractCheck, StoragePortContractDeps,
    StoragePortContractFuture, StoragePortContractParams, StoragePortContractPayload,
    StoragePortContractRegressionCase, StoragePortContractSubject,
    StoragePortContractSuccessReturn, StorageSubstituteServiceState,
};

const DEFAULT_PORT_CONTRACT_SEED: u64 = 0x570A_9EC0_u64;
const DEFAULT_PORT_CONTRACT_TABLE_SCHEMA: StorageTableSchemaForm = StorageTableSchemaForm::Jobs {
    schema_version: StorageSchemaVersion::V1,
};

/// Optional field overrides for [`build_in_memory_storage_port_constructor_params`] and [`build_in_memory_storage_port`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InMemoryStoragePortConstructorParamsOverrides {
    /// Optional replacement [`StorageDeclaration`].
    pub declaration: Option<StorageDeclaration>,
    /// Optional replacement initial [`StorageSubstituteServiceState`].
    pub initial_state: Option<StorageSubstituteServiceState>,
}

/// Builds valid [`InMemoryStoragePortConstructorParams`] defaulting `declaration` via [`build_storage_declaration`] and
/// `initial_state` to `StorageSubstituteServiceState::Operational { initial_fencing_floor: None }`.
#[must_use]
pub fn build_in_memory_storage_port_constructor_params(
    overrides: InMemoryStoragePortConstructorParamsOverrides,
) -> InMemoryStoragePortConstructorParams {
    InMemoryStoragePortConstructorParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_storage_declaration(StorageDeclarationConstructorParamsOverrides::default())
        }),
        initial_state: overrides.initial_state.unwrap_or(
            StorageSubstituteServiceState::Operational {
                initial_fencing_floor: None,
            },
        ),
    }
}

/// Builds a real stateful [`InMemoryStoragePort`] via [`InMemoryStoragePort::new`].
#[must_use]
pub fn build_in_memory_storage_port(
    overrides: InMemoryStoragePortConstructorParamsOverrides,
) -> InMemoryStoragePort {
    InMemoryStoragePort::new(build_in_memory_storage_port_constructor_params(overrides))
}

/// Optional field overrides for [`build_storage_port_contract_deps`].
#[derive(Clone, Debug, Default)]
pub struct StoragePortContractDepsOverrides {
    /// Optional replacement [`StorageCallDeps`].
    pub call_deps: Option<StorageCallDeps>,
}

/// Builds valid [`StoragePortContractDeps`] wiring an operational [`InMemoryStoragePort`] into [`StorageCallDeps`] via
/// [`build_storage_registered_member`] and [`build_storage_call_deps`].
#[must_use]
pub fn build_storage_port_contract_deps(
    overrides: StoragePortContractDepsOverrides,
) -> StoragePortContractDeps {
    StoragePortContractDeps {
        call_deps: overrides.call_deps.unwrap_or_else(|| {
            let declaration =
                build_storage_declaration(StorageDeclarationConstructorParamsOverrides::default());
            let port = Arc::new(build_in_memory_storage_port(
                InMemoryStoragePortConstructorParamsOverrides {
                    declaration: Some(declaration.clone()),
                    initial_state: None,
                },
            ));
            let member = build_storage_registered_member(
                port,
                StorageRegisteredMemberOverrides {
                    declaration: Some(declaration),
                },
            );
            build_storage_call_deps(StorageCallDepsConstructorParamsOverrides {
                members: Some(vec![member]),
            })
        }),
    }
}

/// Optional field overrides for [`build_storage_port_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StoragePortContractParamsOverrides {
    /// Optional replacement target [`StorageIdentifier`].
    pub identifier: Option<StorageIdentifier>,
    /// Optional replacement deterministic `seed`.
    pub seed: Option<u64>,
    /// Optional replacement `cases_per_form` (`1..=MAX_PORT_CONTRACT_CASES_PER_FORM`).
    pub cases_per_form: Option<u32>,
}

/// Builds valid [`StoragePortContractParams`] defaulting to `(Redb, DEFAULT_PORT_CONTRACT_SEED, 1)`.
#[must_use]
pub fn build_storage_port_contract_params(
    overrides: StoragePortContractParamsOverrides,
) -> StoragePortContractParams {
    StoragePortContractParams {
        identifier: overrides.identifier.unwrap_or(StorageIdentifier::Redb),
        seed: overrides.seed.unwrap_or(DEFAULT_PORT_CONTRACT_SEED),
        cases_per_form: overrides.cases_per_form.unwrap_or(1),
    }
}

/// Optional field overrides for [`build_storage_port_contract_regression_case`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StoragePortContractRegressionCaseOverrides {
    /// Optional replacement [`StoragePortContractCheck`].
    pub check: Option<StoragePortContractCheck>,
    /// Optional replacement [`StoragePortContractSubject`].
    pub subject: Option<StoragePortContractSubject>,
    /// Optional replacement `sample_seed`.
    pub sample_seed: Option<u64>,
    /// Optional replacement `case_index`.
    pub case_index: Option<u32>,
}

/// Builds a valid [`StoragePortContractRegressionCase`].
#[must_use]
pub fn build_storage_port_contract_regression_case(
    overrides: StoragePortContractRegressionCaseOverrides,
) -> StoragePortContractRegressionCase {
    StoragePortContractRegressionCase {
        check: overrides
            .check
            .unwrap_or(StoragePortContractCheck::SnapshotReadWriteAndCanonicalOrdering),
        subject: overrides
            .subject
            .unwrap_or(StoragePortContractSubject::TableSchema(
                DEFAULT_PORT_CONTRACT_TABLE_SCHEMA,
            )),
        sample_seed: overrides.sample_seed.unwrap_or(DEFAULT_PORT_CONTRACT_SEED),
        case_index: overrides.case_index.unwrap_or(0),
    }
}

/// Optional field overrides for [`build_storage_port_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StoragePortContractPayloadOverrides {
    /// Optional replacement `regression_cases`.
    pub regression_cases: Option<Vec<StoragePortContractRegressionCase>>,
}

/// Builds [`StoragePortContractPayload`] defaulting `regression_cases` to `Vec::new()`.
#[must_use]
pub fn build_storage_port_contract_payload(
    overrides: StoragePortContractPayloadOverrides,
) -> StoragePortContractPayload {
    StoragePortContractPayload {
        regression_cases: overrides.regression_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_storage_port_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StoragePortContractSuccessReturnOverrides {
    /// Optional replacement `cases_verified`.
    pub cases_verified: Option<usize>,
}

/// Builds [`StoragePortContractSuccessReturn`] defaulting `cases_verified` to `1`.
#[must_use]
pub fn build_storage_port_contract_success_return(
    overrides: StoragePortContractSuccessReturnOverrides,
) -> StoragePortContractSuccessReturn {
    StoragePortContractSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(1),
    }
}

/// Production-typed function mock matching [`super::StoragePortContractFn`].
#[must_use]
pub fn mock_run_storage_port_contract<'a>(
    _deps: &'a StoragePortContractDeps,
    _params: StoragePortContractParams,
    _payload: StoragePortContractPayload,
) -> StoragePortContractFuture<'a> {
    Box::pin(async move {
        Ok(build_storage_port_contract_success_return(
            StoragePortContractSuccessReturnOverrides::default(),
        ))
    })
}
