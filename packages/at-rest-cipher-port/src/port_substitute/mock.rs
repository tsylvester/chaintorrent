//! Reusable `test-support` builders and production-typed function mock [`mock_run_at_rest_cipher_port_contract`] for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::future::ready;
use std::sync::Arc;

use crate::call::{
    AtRestCipherCallDeps, AtRestCipherCallDepsOverrides, AtRestCipherPortBindings,
    AtRestConsumerRegressionCase, build_at_rest_cipher_call_deps,
};
use crate::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestCanonicalDeclarationParams, AtRestCipherDeclaration,
    AtRestCipherIdentifier,
};
use crate::port::IAtRestCipherPort;

use super::interface::{
    AtRestCiphertextLifecycleMap, AtRestKeySlotLifecycleMap, AtRestPortContractCheck,
    AtRestPortContractDeps, AtRestPortContractFuture, AtRestPortContractParams,
    AtRestPortContractPayload, AtRestPortContractSuccessReturn, AtRestSubstituteLedgerQueryParams,
    AtRestSubstituteLedgerQueryPayload, AtRestSubstituteLedgerSnapshot,
    AtRestSubstituteServiceState, AtRestSubstituteStateTransition,
    AtRestSubstituteStateUpdateParams, AtRestSubstituteStateUpdatePayload,
    DEFAULT_SUBSTITUTE_TRACKED_CIPHERTEXTS, InMemoryAtRestCipherPortConstructorParams,
};
use super::substitute::InMemoryAtRestCipherPort;

const DEFAULT_SUBSTITUTE_SEED: [u8; AT_REST_AES_256_KEY_BYTES] =
    [0x5A_u8; AT_REST_AES_256_KEY_BYTES];
const DEFAULT_PORT_CONTRACT_SEED: [u8; AT_REST_AES_256_KEY_BYTES] =
    [0x6B_u8; AT_REST_AES_256_KEY_BYTES];

/// Optional field overrides for [`build_in_memory_at_rest_cipher_port_constructor_params`] and [`build_in_memory_at_rest_cipher_port`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InMemoryAtRestCipherPortConstructorParamsOverrides {
    /// Optional replacement [`AtRestCipherDeclaration`].
    pub declaration: Option<AtRestCipherDeclaration>,
    /// Optional replacement initial [`AtRestSubstituteServiceState`].
    pub initial_state: Option<AtRestSubstituteServiceState>,
    /// Optional replacement deterministic `32`-byte seed.
    pub deterministic_seed: Option<[u8; AT_REST_AES_256_KEY_BYTES]>,
    /// Optional replacement `max_tracked_ciphertexts` bound.
    pub max_tracked_ciphertexts: Option<usize>,
}

/// Builds valid [`InMemoryAtRestCipherPortConstructorParams`] defaulting `declaration` via infallible [`AtRestCipherDeclaration::canonical_for_member`].
#[must_use]
pub fn build_in_memory_at_rest_cipher_port_constructor_params(
    overrides: InMemoryAtRestCipherPortConstructorParamsOverrides,
) -> InMemoryAtRestCipherPortConstructorParams {
    InMemoryAtRestCipherPortConstructorParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            AtRestCipherDeclaration::canonical_for_member(AtRestCanonicalDeclarationParams {
                identifier: AtRestCipherIdentifier::Aes256Gcm,
            })
        }),
        initial_state: overrides
            .initial_state
            .unwrap_or(AtRestSubstituteServiceState::Operational),
        deterministic_seed: overrides
            .deterministic_seed
            .unwrap_or(DEFAULT_SUBSTITUTE_SEED),
        max_tracked_ciphertexts: overrides
            .max_tracked_ciphertexts
            .unwrap_or(DEFAULT_SUBSTITUTE_TRACKED_CIPHERTEXTS),
    }
}

/// Builds a stateful [`InMemoryAtRestCipherPort`] from valid overrides via [`InMemoryAtRestCipherPort::try_new`].
#[must_use]
pub fn build_in_memory_at_rest_cipher_port(
    overrides: InMemoryAtRestCipherPortConstructorParamsOverrides,
) -> InMemoryAtRestCipherPort {
    InMemoryAtRestCipherPort::try_new(build_in_memory_at_rest_cipher_port_constructor_params(
        overrides,
    ))
    .expect(
        "built InMemoryAtRestCipherPortConstructorParams satisfy non-zero seed and capacity bounds",
    )
}

/// Fieldless overrides struct for [`build_at_rest_substitute_state_update_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtRestSubstituteStateUpdateParamsOverrides;

/// Builds [`AtRestSubstituteStateUpdateParams`].
#[must_use]
pub const fn build_at_rest_substitute_state_update_params(
    _overrides: AtRestSubstituteStateUpdateParamsOverrides,
) -> AtRestSubstituteStateUpdateParams {
    AtRestSubstituteStateUpdateParams
}

/// Optional field overrides for [`build_at_rest_substitute_state_update_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtRestSubstituteStateUpdatePayloadOverrides {
    /// Optional replacement next [`AtRestSubstituteServiceState`].
    pub next_state: Option<AtRestSubstituteServiceState>,
}

/// Builds [`AtRestSubstituteStateUpdatePayload`] defaulting `next_state` to [`AtRestSubstituteServiceState::Operational`].
#[must_use]
pub fn build_at_rest_substitute_state_update_payload(
    overrides: AtRestSubstituteStateUpdatePayloadOverrides,
) -> AtRestSubstituteStateUpdatePayload {
    AtRestSubstituteStateUpdatePayload {
        next_state: overrides
            .next_state
            .unwrap_or(AtRestSubstituteServiceState::Operational),
    }
}

/// Optional field overrides for [`build_at_rest_substitute_state_transition`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtRestSubstituteStateTransitionOverrides {
    /// Optional replacement `previous_state`.
    pub previous_state: Option<AtRestSubstituteServiceState>,
    /// Optional replacement `current_state`.
    pub current_state: Option<AtRestSubstituteServiceState>,
}

/// Builds [`AtRestSubstituteStateTransition`] defaulting both states to [`AtRestSubstituteServiceState::Operational`].
#[must_use]
pub fn build_at_rest_substitute_state_transition(
    overrides: AtRestSubstituteStateTransitionOverrides,
) -> AtRestSubstituteStateTransition {
    AtRestSubstituteStateTransition {
        previous_state: overrides
            .previous_state
            .unwrap_or(AtRestSubstituteServiceState::Operational),
        current_state: overrides
            .current_state
            .unwrap_or(AtRestSubstituteServiceState::Operational),
    }
}

/// Fieldless overrides struct for [`build_at_rest_substitute_ledger_query_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtRestSubstituteLedgerQueryParamsOverrides;

/// Builds [`AtRestSubstituteLedgerQueryParams`].
#[must_use]
pub const fn build_at_rest_substitute_ledger_query_params(
    _overrides: AtRestSubstituteLedgerQueryParamsOverrides,
) -> AtRestSubstituteLedgerQueryParams {
    AtRestSubstituteLedgerQueryParams
}

/// Fieldless overrides struct for [`build_at_rest_substitute_ledger_query_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtRestSubstituteLedgerQueryPayloadOverrides;

/// Builds [`AtRestSubstituteLedgerQueryPayload`].
#[must_use]
pub const fn build_at_rest_substitute_ledger_query_payload(
    _overrides: AtRestSubstituteLedgerQueryPayloadOverrides,
) -> AtRestSubstituteLedgerQueryPayload {
    AtRestSubstituteLedgerQueryPayload
}

/// Optional field overrides for [`build_at_rest_substitute_ledger_snapshot`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtRestSubstituteLedgerSnapshotOverrides {
    /// Optional replacement `service_state`.
    pub service_state: Option<AtRestSubstituteServiceState>,
    /// Optional replacement `max_tracked_ciphertexts`.
    pub max_tracked_ciphertexts: Option<usize>,
    /// Optional replacement `sealed_nonce_counter`.
    pub sealed_nonce_counter: Option<u64>,
    /// Optional replacement ordered ciphertext lifecycle map.
    pub ciphertexts: Option<AtRestCiphertextLifecycleMap>,
    /// Optional replacement ordered key-slot lifecycle map.
    pub key_slots: Option<AtRestKeySlotLifecycleMap>,
}

/// Builds a valid empty secret-free [`AtRestSubstituteLedgerSnapshot`].
#[must_use]
pub fn build_at_rest_substitute_ledger_snapshot(
    overrides: AtRestSubstituteLedgerSnapshotOverrides,
) -> AtRestSubstituteLedgerSnapshot {
    AtRestSubstituteLedgerSnapshot {
        service_state: overrides
            .service_state
            .unwrap_or(AtRestSubstituteServiceState::Operational),
        max_tracked_ciphertexts: overrides
            .max_tracked_ciphertexts
            .unwrap_or(DEFAULT_SUBSTITUTE_TRACKED_CIPHERTEXTS),
        sealed_nonce_counter: overrides.sealed_nonce_counter.unwrap_or(0),
        ciphertexts: overrides.ciphertexts.unwrap_or_default(),
        key_slots: overrides.key_slots.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_at_rest_port_contract_deps`].
#[derive(Clone, Debug, Default)]
pub struct AtRestPortContractDepsOverrides {
    /// Optional replacement [`AtRestCipherCallDeps`].
    pub call_deps: Option<AtRestCipherCallDeps>,
}

/// Builds valid [`AtRestPortContractDeps`] defaulting `call_deps` to an `Operational` [`InMemoryAtRestCipherPort`] bound under [`AtRestCipherIdentifier::Aes256Gcm`].
#[must_use]
pub fn build_at_rest_port_contract_deps(
    overrides: AtRestPortContractDepsOverrides,
) -> AtRestPortContractDeps {
    AtRestPortContractDeps {
        call_deps: overrides.call_deps.unwrap_or_else(|| {
            let declaration =
                AtRestCipherDeclaration::canonical_for_member(AtRestCanonicalDeclarationParams {
                    identifier: AtRestCipherIdentifier::Aes256Gcm,
                });
            let port: Arc<dyn IAtRestCipherPort> = Arc::new(build_in_memory_at_rest_cipher_port(
                InMemoryAtRestCipherPortConstructorParamsOverrides {
                    declaration: Some(declaration),
                    initial_state: Some(AtRestSubstituteServiceState::Operational),
                    deterministic_seed: None,
                    max_tracked_ciphertexts: None,
                },
            ));
            let mut members: AtRestCipherPortBindings = BTreeMap::new();
            let _ = members.insert(AtRestCipherIdentifier::Aes256Gcm, port);
            build_at_rest_cipher_call_deps(members, AtRestCipherCallDepsOverrides)
        }),
    }
}

/// Optional field overrides for [`build_at_rest_port_contract_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtRestPortContractParamsOverrides {
    /// Optional replacement [`AtRestCipherIdentifier`].
    pub identifier: Option<AtRestCipherIdentifier>,
    /// Optional replacement [`AtRestCipherDeclaration`].
    pub declaration: Option<AtRestCipherDeclaration>,
    /// Optional replacement positive `cases_per_form`.
    pub cases_per_form: Option<u32>,
}

/// Builds valid [`AtRestPortContractParams`] defaulting `declaration` via infallible [`AtRestCipherDeclaration::canonical_for_member`] matching `identifier`.
#[must_use]
pub fn build_at_rest_port_contract_params(
    overrides: AtRestPortContractParamsOverrides,
) -> AtRestPortContractParams {
    let identifier = overrides
        .identifier
        .unwrap_or(AtRestCipherIdentifier::Aes256Gcm);
    let declaration = overrides.declaration.unwrap_or_else(|| {
        AtRestCipherDeclaration::canonical_for_member(AtRestCanonicalDeclarationParams {
            identifier,
        })
    });
    AtRestPortContractParams {
        identifier,
        declaration,
        cases_per_form: overrides.cases_per_form.unwrap_or(1),
    }
}

/// Optional field overrides for [`build_at_rest_port_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AtRestPortContractPayloadOverrides {
    /// Optional replacement deterministic `32`-byte seed.
    pub seed: Option<[u8; AT_REST_AES_256_KEY_BYTES]>,
    /// Optional replacement ordered persisted consumer regression fixtures.
    pub consumer_regressions: Option<Vec<AtRestConsumerRegressionCase>>,
}

/// Builds valid [`AtRestPortContractPayload`] with a deterministic non-zero seed and empty regression list.
#[must_use]
pub fn build_at_rest_port_contract_payload(
    overrides: AtRestPortContractPayloadOverrides,
) -> AtRestPortContractPayload {
    AtRestPortContractPayload {
        seed: overrides.seed.unwrap_or(DEFAULT_PORT_CONTRACT_SEED),
        consumer_regressions: overrides.consumer_regressions.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_at_rest_port_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtRestPortContractSuccessReturnOverrides {
    /// Optional replacement `checks_verified` count.
    pub checks_verified: Option<usize>,
    /// Optional replacement `cases_verified` count.
    pub cases_verified: Option<usize>,
}

/// Builds valid [`AtRestPortContractSuccessReturn`] defaulting to all seven checks and `7` cases verified.
#[must_use]
pub fn build_at_rest_port_contract_success_return(
    overrides: AtRestPortContractSuccessReturnOverrides,
) -> AtRestPortContractSuccessReturn {
    AtRestPortContractSuccessReturn {
        checks_verified: overrides
            .checks_verified
            .unwrap_or(AtRestPortContractCheck::ALL.len()),
        cases_verified: overrides
            .cases_verified
            .unwrap_or(AtRestPortContractCheck::ALL.len()),
    }
}

/// Production-typed function mock matching [`super::AtRestPortContractFn`] with zero extra parameters.
pub fn mock_run_at_rest_cipher_port_contract<'a>(
    _deps: &'a AtRestPortContractDeps,
    _params: AtRestPortContractParams,
    _payload: AtRestPortContractPayload,
) -> AtRestPortContractFuture<'a> {
    Box::pin(ready(Ok(build_at_rest_port_contract_success_return(
        AtRestPortContractSuccessReturnOverrides::default(),
    ))))
}
