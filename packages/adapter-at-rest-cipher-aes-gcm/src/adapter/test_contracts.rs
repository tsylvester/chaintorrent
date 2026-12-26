//! Upstream producer, consumer, deterministic port-contract, and `#[ignore]` out-of-band live port-contract verification suites against real [`Aes256GcmAtRestCipherAdapter`] (`CR-07`, `IW-05`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use at_rest_cipher_port::call::{
    AtRestCipherCallDeps, AtRestCipherPortBindings, AtRestConsumerContractDeps,
    AtRestConsumerContractParams, AtRestConsumerContractPayload, AtRestProducerContractDeps,
    AtRestProducerContractParams, AtRestProducerContractPayload,
    run_at_rest_cipher_consumer_contract, run_at_rest_cipher_producer_contract,
};
use at_rest_cipher_port::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestCipherIdentifier, AtRestCipherOperation,
};
use at_rest_cipher_port::port::IAtRestCipherPort;
use at_rest_cipher_port::port_substitute::{
    AtRestPortContractDeps, AtRestPortContractParams, AtRestPortContractPayload,
    run_at_rest_cipher_port_contract,
};

use super::test_fixtures::{make_full_scope_declaration, run_current_thread_async};
use super::{
    Aes256GcmAtRestCipherAdapterConstructorParamsOverrides,
    build_aes_256_gcm_at_rest_cipher_adapter,
};

fn build_contract_adapter_and_deps() -> (
    at_rest_cipher_port::declaration::AtRestCipherDeclaration,
    AtRestCipherCallDeps,
) {
    let adapter_decl = make_full_scope_declaration(
        4_096,
        5_000,
        BTreeSet::from([
            AtRestCipherOperation::Seal,
            AtRestCipherOperation::Open,
            AtRestCipherOperation::Erase,
        ]),
    );
    let port_decl = adapter_decl.member_declaration().clone();
    let adapter = build_aes_256_gcm_at_rest_cipher_adapter(
        Aes256GcmAtRestCipherAdapterConstructorParamsOverrides {
            declaration: Some(adapter_decl),
            ..Aes256GcmAtRestCipherAdapterConstructorParamsOverrides::default()
        },
    );
    let mut members: AtRestCipherPortBindings = BTreeMap::new();
    let shared: Arc<dyn IAtRestCipherPort> = Arc::new(adapter);
    let _ = members.insert(AtRestCipherIdentifier::Aes256Gcm, shared);
    (port_decl, AtRestCipherCallDeps { members })
}

/// Covers: CR-07@v4, IW-05@v3, XA-10@v3, BRANCH-INVOKE-SEAL-SUCCESS@v2, BRANCH-INVOKE-OPEN-SUCCESS@v2, BRANCH-INVOKE-ERASE-IDEMPOTENT-SUCCESS@v2
/// Contract: real Aes256GcmAtRestCipherAdapter wired over EntropyPortSubstitute and ClockPortSubstitute passes the reusable upstream run_at_rest_cipher_producer_contract suite across all admitted context forms.
/// Arrange: full-scope Aes256GcmAtRestCipherAdapter bound under AtRestCipherIdentifier::Aes256Gcm in AtRestCipherCallDeps and deterministic seed [0x31; 32].
/// Act: execute run_at_rest_cipher_producer_contract on a current-thread Tokio runtime.
/// Assert: returns Ok with cases_verified > 0.
#[test]
fn producer_contract_passes_against_real_aes_256_gcm_adapter() {
    // Arrange
    let (declaration, call_deps) = build_contract_adapter_and_deps();
    let deps = AtRestProducerContractDeps { call_deps };
    let params = AtRestProducerContractParams {
        identifier: AtRestCipherIdentifier::Aes256Gcm,
        declaration,
        cases_per_form: 2,
    };
    let payload = AtRestProducerContractPayload {
        seed: [0x31_u8; AT_REST_AES_256_KEY_BYTES],
    };

    // Act
    let report =
        run_current_thread_async(run_at_rest_cipher_producer_contract(&deps, params, payload))
            .expect("producer contract must pass on Aes256GcmAtRestCipherAdapter");

    // Assert
    assert!(report.cases_verified > 0);
} // producer_contract_passes_against_real_aes_256_gcm_adapter

/// Covers: CR-07@v4, IW-05@v3, BRANCH-INVOKE-ACCEPTANCE-OR-RECEIPT-SLOT-REFUSAL@v2, BRANCH-INVOKE-SEAL-INPUT-VALIDATION-REFUSAL@v2, BRANCH-INVOKE-OPEN-VALIDATION-KEY-SLOT-OR-AUTH-REFUSAL
/// Contract: real Aes256GcmAtRestCipherAdapter wired over EntropyPortSubstitute and ClockPortSubstitute passes the reusable upstream run_at_rest_cipher_consumer_contract suite including unaccepted variant refusals, boundary extremes, and malformed encoding recovery.
/// Arrange: full-scope Aes256GcmAtRestCipherAdapter bound under AtRestCipherIdentifier::Aes256Gcm in AtRestCipherCallDeps and deterministic seed [0x42; 32].
/// Act: execute run_at_rest_cipher_consumer_contract on a current-thread Tokio runtime.
/// Assert: returns Ok with cases_verified > 0.
#[test]
fn consumer_contract_passes_against_real_aes_256_gcm_adapter() {
    // Arrange
    let (declaration, call_deps) = build_contract_adapter_and_deps();
    let deps = AtRestConsumerContractDeps { call_deps };
    let params = AtRestConsumerContractParams {
        identifier: AtRestCipherIdentifier::Aes256Gcm,
        declaration,
        cases_per_form: 2,
    };
    let payload = AtRestConsumerContractPayload {
        seed: [0x42_u8; AT_REST_AES_256_KEY_BYTES],
        regressions: Vec::new(),
    };

    // Act
    let report =
        run_current_thread_async(run_at_rest_cipher_consumer_contract(&deps, params, payload))
            .expect("consumer contract must pass on Aes256GcmAtRestCipherAdapter");

    // Assert
    assert!(report.cases_verified > 0);
} // consumer_contract_passes_against_real_aes_256_gcm_adapter

/// Covers: CR-07@v4, IW-05@v3, XA-10@v3, BRANCH-INVOKE-ZERO-START-TIMESTAMP-REFUSAL@v2, BRANCH-INVOKE-RESUME-BY-KEY-REFUSAL@v2, BRANCH-INVOKE-SEAL-SUCCESS@v2, BRANCH-INVOKE-OPEN-ALREADY-CLAIMED-SINGLE-USE@v2, BRANCH-INVOKE-OPEN-SUCCESS@v2, BRANCH-INVOKE-ERASE-IDEMPOTENT-SUCCESS@v2
/// Contract: real Aes256GcmAtRestCipherAdapter wired over deterministic EntropyPortSubstitute and ClockPortSubstitute passes all 7 checks of run_at_rest_cipher_port_contract.
/// Arrange: full-scope Aes256GcmAtRestCipherAdapter bound under AtRestCipherIdentifier::Aes256Gcm and deterministic seed [0x53; 32].
/// Act: execute run_at_rest_cipher_port_contract on a current-thread Tokio runtime.
/// Assert: returns Ok with checks_verified == 7 and cases_verified > 0.
#[test]
fn deterministic_port_contract_passes_against_real_aes_256_gcm_adapter() {
    // Arrange
    let (declaration, call_deps) = build_contract_adapter_and_deps();
    let deps = AtRestPortContractDeps { call_deps };
    let params = AtRestPortContractParams {
        identifier: AtRestCipherIdentifier::Aes256Gcm,
        declaration,
        cases_per_form: 2,
    };
    let payload = AtRestPortContractPayload {
        seed: [0x53_u8; AT_REST_AES_256_KEY_BYTES],
        consumer_regressions: Vec::new(),
    };

    // Act
    let report = run_current_thread_async(run_at_rest_cipher_port_contract(&deps, params, payload))
        .expect("port contract must pass on Aes256GcmAtRestCipherAdapter");

    // Assert
    assert_eq!(report.checks_verified, 7);
    assert!(report.cases_verified > 0);
} // deterministic_port_contract_passes_against_real_aes_256_gcm_adapter

/// Covers: CR-07@v4, IW-05@v3, XA-10@v3, BRANCH-INVOKE-SEAL-SUCCESS@v2, BRANCH-INVOKE-OPEN-SUCCESS@v2, BRANCH-INVOKE-ERASE-IDEMPOTENT-SUCCESS@v2
/// Contract: out-of-band live port-contract verification executes run_at_rest_cipher_port_contract over real Aes256GcmAtRestCipherAdapter under unpaused tokio scheduling, spawn_blocking, and live tokio::time::timeout deadlines wired over EntropyPortSubstitute and ClockPortSubstitute with zero sibling adapter dependency.
/// Arrange: unpaused Tokio runtime with live time driver and full-scope Aes256GcmAtRestCipherAdapter wired over EntropyPortSubstitute and ClockPortSubstitute.
/// Act: execute run_at_rest_cipher_port_contract under unpaused live scheduling and live tokio::time::timeout deadlines.
/// Assert: returns Ok with checks_verified == 7 and cases_verified > 0.
#[test]
#[ignore = "out-of-band live port-contract verification exercising unpaused tokio scheduling, spawn_blocking, and live tokio::time::timeout deadlines"]
fn live_port_contract_verification_under_unpaused_tokio_scheduling_and_live_deadlines() {
    // Arrange
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("unpaused tokio runtime builds");
    let (declaration, call_deps) = build_contract_adapter_and_deps();
    let deps = AtRestPortContractDeps { call_deps };
    let params = AtRestPortContractParams {
        identifier: AtRestCipherIdentifier::Aes256Gcm,
        declaration,
        cases_per_form: 2,
    };
    let payload = AtRestPortContractPayload {
        seed: [0x64_u8; AT_REST_AES_256_KEY_BYTES],
        consumer_regressions: Vec::new(),
    };

    // Act
    let report = runtime
        .block_on(run_at_rest_cipher_port_contract(&deps, params, payload))
        .expect("live port contract must pass on Aes256GcmAtRestCipherAdapter");

    // Assert
    assert_eq!(report.checks_verified, 7);
    assert!(report.cases_verified > 0);
} // live_port_contract_verification_under_unpaused_tokio_scheduling_and_live_deadlines
