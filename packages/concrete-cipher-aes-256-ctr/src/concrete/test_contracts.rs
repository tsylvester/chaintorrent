//! Contract-runner verification (`run_cipher_producer_contract`, `run_cipher_consumer_contract`)
//! for [`super`] (`CR-01`, `CR-07`).

use cipher_port::call::{
    CipherConsumerContractDepsOverrides, CipherConsumerContractParamsOverrides,
    CipherConsumerContractPayloadOverrides, CipherProducerContractDepsOverrides,
    CipherProducerContractParamsOverrides, CipherProducerContractPayloadOverrides,
    build_cipher_consumer_contract_deps, build_cipher_consumer_contract_params,
    build_cipher_consumer_contract_payload, build_cipher_producer_contract_deps,
    build_cipher_producer_contract_params, build_cipher_producer_contract_payload,
    run_cipher_consumer_contract, run_cipher_producer_contract,
};

use super::{Aes256CtrConcreteOverrides, build_aes_256_ctr_port_handle};

/// Covers: CR-01, CR-07@v3, BRANCH-CONCRETE-CONSTRUCT, BRANCH-CONCRETE-ACCESSORS-AND-HANDLE, BRANCH-INVOKE-TRANSFORM-ENCRYPT-OR-DECRYPT-SUCCESS@v2
/// Contract: build_aes_256_ctr_port_handle passes cipher_port::call::run_cipher_producer_contract across every admitted custody mode, round-trip, boundary extreme, and seekable interior sub-slice check.
/// Arrange: CipherPortHandle from build_aes_256_ctr_port_handle and CipherProducerContractParams for CipherIdentifier::Aes256Ctr.
/// Act: run run_cipher_producer_contract(&deps, params, payload).
/// Assert: returns Ok with non-zero verified cases covering all producer contract checks.
#[test]
fn concrete_passes_cipher_port_producer_contract_runner() -> Result<(), Box<dyn std::error::Error>>
{
    // Arrange
    let deps = build_cipher_producer_contract_deps(
        build_aes_256_ctr_port_handle(Aes256CtrConcreteOverrides::default()),
        CipherProducerContractDepsOverrides::default(),
    );
    let params =
        build_cipher_producer_contract_params(CipherProducerContractParamsOverrides::default());
    let payload =
        build_cipher_producer_contract_payload(CipherProducerContractPayloadOverrides::default());

    // Act
    let summary = run_cipher_producer_contract(&deps, params, payload)?;

    // Assert
    assert!(summary.cases_verified >= 10);
    Ok(())
} // concrete_passes_cipher_port_producer_contract_runner

/// Covers: CR-01, CR-07@v3, BRANCH-INVOKE-RESUME-BY-KEY-REFUSED@v2, BRANCH-INVOKE-PRE-DECODE-ACCEPTANCE-REFUSED@v2, BRANCH-INVOKE-RECEIPT-DECODE-REFUSED@v2, BRANCH-INVOKE-CROSS-SLOT-IDENTITY-OR-GROUP-MISMATCH@v2, BRANCH-INVOKE-WINDOW-ALIGNMENT-OR-COUNTER-OVERFLOW-REFUSED@v2
/// Contract: build_aes_256_ctr_port_handle passes cipher_port::call::run_cipher_consumer_contract across accepted forms, exact bounds, unaccepted 96/32 and custody mismatches, cross-slot mismatches, alignment/overflow refusals, malformed encodings, and constant-time single-use recovery.
/// Arrange: CipherPortHandle from build_aes_256_ctr_port_handle and CipherConsumerContractParams for CipherIdentifier::Aes256Ctr.
/// Act: run run_cipher_consumer_contract(&deps, params, payload).
/// Assert: returns Ok with non-zero verified cases covering all consumer contract checks.
#[test]
fn concrete_passes_cipher_port_consumer_contract_runner() -> Result<(), Box<dyn std::error::Error>>
{
    // Arrange
    let deps = build_cipher_consumer_contract_deps(
        build_aes_256_ctr_port_handle(Aes256CtrConcreteOverrides::default()),
        CipherConsumerContractDepsOverrides::default(),
    );
    let params =
        build_cipher_consumer_contract_params(CipherConsumerContractParamsOverrides::default());
    let payload =
        build_cipher_consumer_contract_payload(CipherConsumerContractPayloadOverrides::default());

    // Act
    let summary = run_cipher_consumer_contract(&deps, params, payload)?;

    // Assert
    assert!(summary.cases_verified >= 10);
    Ok(())
} // concrete_passes_cipher_port_consumer_contract_runner
