//! Reusable `test-support` `Overrides` structs, `build_*` builders, and function mocks for
//! [`super::run_storage_producer_contract`] and [`super::run_storage_consumer_contract`].

use crate::declaration::{
    StorageIdentifier, StorageSchemaVersion, StorageTableSchemaForm, StorageTransactionForm,
};

use super::interface::StorageCallDeps;
use super::interface_contract::{
    StorageConsumerContractCheck, StorageConsumerContractDeps, StorageConsumerContractError,
    StorageConsumerContractFuture, StorageConsumerContractParams, StorageConsumerContractPayload,
    StorageConsumerContractRegressionCase, StorageConsumerContractSubject,
    StorageConsumerContractSuccessReturn, StorageProducerContractCheck,
    StorageProducerContractDeps, StorageProducerContractError, StorageProducerContractFuture,
    StorageProducerContractParams, StorageProducerContractPayload,
    StorageProducerContractRegressionCase, StorageProducerContractSubject,
    StorageProducerContractSuccessReturn,
};
use super::mock::{StorageCallDepsConstructorParamsOverrides, build_storage_call_deps};

const DEFAULT_CONTRACT_SEED: u64 = 0x51A7_C0DE_u64;
const DEFAULT_TABLE_SCHEMA: StorageTableSchemaForm = StorageTableSchemaForm::Jobs {
    schema_version: StorageSchemaVersion::V1,
};
const DEFAULT_TX_FORM: StorageTransactionForm = StorageTransactionForm::AtomicWrite {
    table_schema: DEFAULT_TABLE_SCHEMA,
};

/// Optional variant override for [`build_storage_producer_contract_subject`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageProducerContractSubjectOverrides {
    /// Optional replacement [`StorageProducerContractSubject`].
    pub subject: Option<StorageProducerContractSubject>,
}

/// Builds a valid [`StorageProducerContractSubject`] defaulting to `Transaction(AtomicWrite { Jobs V1 })`.
#[must_use]
pub fn build_storage_producer_contract_subject(
    overrides: StorageProducerContractSubjectOverrides,
) -> StorageProducerContractSubject {
    overrides
        .subject
        .unwrap_or(StorageProducerContractSubject::Transaction(DEFAULT_TX_FORM))
}

/// Optional field overrides for [`build_storage_producer_contract_deps`].
#[derive(Clone, Debug, Default)]
pub struct StorageProducerContractDepsOverrides {
    /// Optional replacement [`StorageCallDeps`].
    pub call_deps: Option<StorageCallDeps>,
}

/// Builds a valid [`StorageProducerContractDeps`] composing [`build_storage_call_deps`].
#[must_use]
pub fn build_storage_producer_contract_deps(
    overrides: StorageProducerContractDepsOverrides,
) -> StorageProducerContractDeps {
    StorageProducerContractDeps {
        call_deps: overrides.call_deps.unwrap_or_else(|| {
            build_storage_call_deps(StorageCallDepsConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_storage_producer_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageProducerContractParamsOverrides {
    /// Optional replacement target [`StorageIdentifier`].
    pub identifier: Option<StorageIdentifier>,
    /// Optional replacement deterministic `seed`.
    pub seed: Option<u64>,
    /// Optional replacement `cases_per_form` (`1..=MAX_CONTRACT_CASES_PER_FORM`).
    pub cases_per_form: Option<u32>,
}

/// Builds valid [`StorageProducerContractParams`] defaulting to `(Redb, DEFAULT_CONTRACT_SEED, 1)`.
#[must_use]
pub fn build_storage_producer_contract_params(
    overrides: StorageProducerContractParamsOverrides,
) -> StorageProducerContractParams {
    StorageProducerContractParams {
        identifier: overrides.identifier.unwrap_or(StorageIdentifier::Redb),
        seed: overrides.seed.unwrap_or(DEFAULT_CONTRACT_SEED),
        cases_per_form: overrides.cases_per_form.unwrap_or(1),
    }
}

/// Optional field overrides for [`build_storage_producer_contract_regression_case`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageProducerContractRegressionCaseOverrides {
    /// Optional replacement [`StorageProducerContractCheck`].
    pub check: Option<StorageProducerContractCheck>,
    /// Optional replacement [`StorageProducerContractSubject`].
    pub subject: Option<StorageProducerContractSubject>,
    /// Optional replacement `sample_seed`.
    pub sample_seed: Option<u64>,
    /// Optional replacement `case_index`.
    pub case_index: Option<u32>,
}

/// Builds a valid [`StorageProducerContractRegressionCase`].
#[must_use]
pub fn build_storage_producer_contract_regression_case(
    overrides: StorageProducerContractRegressionCaseOverrides,
) -> StorageProducerContractRegressionCase {
    StorageProducerContractRegressionCase {
        check: overrides
            .check
            .unwrap_or(StorageProducerContractCheck::AcceptedTransactionForm),
        subject: overrides.subject.unwrap_or_else(|| {
            build_storage_producer_contract_subject(
                StorageProducerContractSubjectOverrides::default(),
            )
        }),
        sample_seed: overrides.sample_seed.unwrap_or(DEFAULT_CONTRACT_SEED),
        case_index: overrides.case_index.unwrap_or(0),
    }
}

/// Optional field overrides for [`build_storage_producer_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StorageProducerContractPayloadOverrides {
    /// Optional replacement `regression_cases`.
    pub regression_cases: Option<Vec<StorageProducerContractRegressionCase>>,
}

/// Builds [`StorageProducerContractPayload`] defaulting `regression_cases` to `Vec::new()`.
#[must_use]
pub fn build_storage_producer_contract_payload(
    overrides: StorageProducerContractPayloadOverrides,
) -> StorageProducerContractPayload {
    StorageProducerContractPayload {
        regression_cases: overrides.regression_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_storage_producer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageProducerContractSuccessReturnOverrides {
    /// Optional replacement `cases_verified`.
    pub cases_verified: Option<usize>,
}

/// Builds [`StorageProducerContractSuccessReturn`] defaulting `cases_verified` to `1`.
#[must_use]
pub fn build_storage_producer_contract_success_return(
    overrides: StorageProducerContractSuccessReturnOverrides,
) -> StorageProducerContractSuccessReturn {
    StorageProducerContractSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(1),
    }
}

/// Optional variant override for [`build_storage_producer_contract_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StorageProducerContractErrorOverrides {
    /// Optional replacement [`StorageProducerContractError`].
    pub error: Option<StorageProducerContractError>,
}

/// Builds a valid [`StorageProducerContractError`] defaulting to `UnselectedMember { Redb }`.
#[must_use]
pub fn build_storage_producer_contract_error(
    overrides: StorageProducerContractErrorOverrides,
) -> StorageProducerContractError {
    overrides
        .error
        .unwrap_or(StorageProducerContractError::UnselectedMember {
            identifier: StorageIdentifier::Redb,
        })
}

/// Production-typed function mock matching [`super::StorageProducerContractFn`].
#[must_use]
pub fn mock_run_storage_producer_contract<'a>(
    _deps: &'a StorageProducerContractDeps,
    _params: StorageProducerContractParams,
    _payload: StorageProducerContractPayload,
) -> StorageProducerContractFuture<'a> {
    Box::pin(async move {
        Ok(build_storage_producer_contract_success_return(
            StorageProducerContractSuccessReturnOverrides::default(),
        ))
    })
}

/// Optional variant override for [`build_storage_consumer_contract_subject`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageConsumerContractSubjectOverrides {
    /// Optional replacement [`StorageConsumerContractSubject`].
    pub subject: Option<StorageConsumerContractSubject>,
}

/// Builds a valid [`StorageConsumerContractSubject`] defaulting to `Transaction(AtomicWrite { Jobs V1 })`.
#[must_use]
pub fn build_storage_consumer_contract_subject(
    overrides: StorageConsumerContractSubjectOverrides,
) -> StorageConsumerContractSubject {
    overrides
        .subject
        .unwrap_or(StorageConsumerContractSubject::Transaction(DEFAULT_TX_FORM))
}

/// Optional field overrides for [`build_storage_consumer_contract_deps`].
#[derive(Clone, Debug, Default)]
pub struct StorageConsumerContractDepsOverrides {
    /// Optional replacement [`StorageCallDeps`].
    pub call_deps: Option<StorageCallDeps>,
}

/// Builds a valid [`StorageConsumerContractDeps`] composing [`build_storage_call_deps`].
#[must_use]
pub fn build_storage_consumer_contract_deps(
    overrides: StorageConsumerContractDepsOverrides,
) -> StorageConsumerContractDeps {
    StorageConsumerContractDeps {
        call_deps: overrides.call_deps.unwrap_or_else(|| {
            build_storage_call_deps(StorageCallDepsConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_storage_consumer_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageConsumerContractParamsOverrides {
    /// Optional replacement target [`StorageIdentifier`].
    pub identifier: Option<StorageIdentifier>,
    /// Optional replacement deterministic `seed`.
    pub seed: Option<u64>,
    /// Optional replacement `cases_per_form` (`1..=MAX_CONTRACT_CASES_PER_FORM`).
    pub cases_per_form: Option<u32>,
}

/// Builds valid [`StorageConsumerContractParams`] defaulting to `(Redb, DEFAULT_CONTRACT_SEED, 1)`.
#[must_use]
pub fn build_storage_consumer_contract_params(
    overrides: StorageConsumerContractParamsOverrides,
) -> StorageConsumerContractParams {
    StorageConsumerContractParams {
        identifier: overrides.identifier.unwrap_or(StorageIdentifier::Redb),
        seed: overrides.seed.unwrap_or(DEFAULT_CONTRACT_SEED),
        cases_per_form: overrides.cases_per_form.unwrap_or(1),
    }
}

/// Optional field overrides for [`build_storage_consumer_contract_regression_case`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageConsumerContractRegressionCaseOverrides {
    /// Optional replacement [`StorageConsumerContractCheck`].
    pub check: Option<StorageConsumerContractCheck>,
    /// Optional replacement [`StorageConsumerContractSubject`].
    pub subject: Option<StorageConsumerContractSubject>,
    /// Optional replacement `sample_seed`.
    pub sample_seed: Option<u64>,
    /// Optional replacement `case_index`.
    pub case_index: Option<u32>,
}

/// Builds a valid [`StorageConsumerContractRegressionCase`].
#[must_use]
pub fn build_storage_consumer_contract_regression_case(
    overrides: StorageConsumerContractRegressionCaseOverrides,
) -> StorageConsumerContractRegressionCase {
    StorageConsumerContractRegressionCase {
        check: overrides
            .check
            .unwrap_or(StorageConsumerContractCheck::AcceptedFormsAndMultiInputCombinationsSucceed),
        subject: overrides.subject.unwrap_or_else(|| {
            build_storage_consumer_contract_subject(
                StorageConsumerContractSubjectOverrides::default(),
            )
        }),
        sample_seed: overrides.sample_seed.unwrap_or(DEFAULT_CONTRACT_SEED),
        case_index: overrides.case_index.unwrap_or(0),
    }
}

/// Optional field overrides for [`build_storage_consumer_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StorageConsumerContractPayloadOverrides {
    /// Optional replacement `regression_cases`.
    pub regression_cases: Option<Vec<StorageConsumerContractRegressionCase>>,
}

/// Builds [`StorageConsumerContractPayload`] defaulting `regression_cases` to `Vec::new()`.
#[must_use]
pub fn build_storage_consumer_contract_payload(
    overrides: StorageConsumerContractPayloadOverrides,
) -> StorageConsumerContractPayload {
    StorageConsumerContractPayload {
        regression_cases: overrides.regression_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_storage_consumer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageConsumerContractSuccessReturnOverrides {
    /// Optional replacement `cases_verified`.
    pub cases_verified: Option<usize>,
}

/// Builds [`StorageConsumerContractSuccessReturn`] defaulting `cases_verified` to `1`.
#[must_use]
pub fn build_storage_consumer_contract_success_return(
    overrides: StorageConsumerContractSuccessReturnOverrides,
) -> StorageConsumerContractSuccessReturn {
    StorageConsumerContractSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(1),
    }
}

/// Optional variant override for [`build_storage_consumer_contract_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StorageConsumerContractErrorOverrides {
    /// Optional replacement [`StorageConsumerContractError`].
    pub error: Option<StorageConsumerContractError>,
}

/// Builds a valid [`StorageConsumerContractError`] defaulting to `UnselectedMember { Redb }`.
#[must_use]
pub fn build_storage_consumer_contract_error(
    overrides: StorageConsumerContractErrorOverrides,
) -> StorageConsumerContractError {
    overrides
        .error
        .unwrap_or(StorageConsumerContractError::UnselectedMember {
            identifier: StorageIdentifier::Redb,
        })
}

/// Production-typed function mock matching [`super::StorageConsumerContractFn`].
#[must_use]
pub fn mock_run_storage_consumer_contract<'a>(
    _deps: &'a StorageConsumerContractDeps,
    _params: StorageConsumerContractParams,
    _payload: StorageConsumerContractPayload,
) -> StorageConsumerContractFuture<'a> {
    Box::pin(async move {
        Ok(build_storage_consumer_contract_success_return(
            StorageConsumerContractSuccessReturnOverrides::default(),
        ))
    })
}
