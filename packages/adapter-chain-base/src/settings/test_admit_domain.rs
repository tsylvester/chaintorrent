//! Unit tests for `admit_base_chain_settings` endpoints, `XA-11@v2` TLS profile, `XA-10@v3` retry/deadline, gas-oracle, shipped defaults, full pinned `ML-DSA-87` overrides, and function-mock contract.

use std::error::Error;

use chain_port::declaration::ValidatedBasePricingPolicySet;
use protocol_products::key_commitment::{KeyCommitmentError, TlsProfileDescriptorFormDescriptor};
use serde_json::json;

use super::mock_proptest::base_valid_settings_json_value;
use super::{
    AdmitBaseChainSettingsFn, BASE_MAINNET_CHAIN_ID, BASE_SEPOLIA_CHAIN_ID, BaseEndpointRole,
    BaseNumericBoundField, BaseSettingsAdmissionDepsOverrides, BaseSettingsAdmissionParams,
    BaseSettingsAdmissionPayload, BaseSettingsRefusal, BaseSettingsSchemaVersion,
    DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_FEE_HISTORY_BLOCKS, DEFAULT_GAS_FEE_MULTIPLIER_BPS,
    DEFAULT_L1_DATA_FEE_BUFFER_BPS, DEFAULT_MAX_FEE_PER_GAS_WEI, DEFAULT_MAX_RETRY_ATTEMPTS,
    DEFAULT_PRIORITY_FEE_WEI, DEFAULT_RETRY_BASE_BACKOFF_MILLIS, DEFAULT_RETRY_MAX_BACKOFF_MILLIS,
    admit_base_chain_settings, build_base_settings_admission_deps, mock_admit_base_chain_settings,
};

/// Covers: XA-11@v2, XA-10@v3, BRANCH-ADMIT-ENDPOINTS-OR-TLS-REFUSAL, BRANCH-ADMIT-RETRY-OR-GAS-ORACLE-REFUSAL
/// Contract: admit_base_chain_settings refuses non-HTTPS endpoints, 0-RTT-enabled or classical TLS profiles, out-of-range retry/deadline settings, and invalid gas-oracle parameters.
/// Arrange: valid JSON mutated for non-HTTPS archive endpoint, 0-RTT TLS, classical ECDHE TLS, KyberDraft TLS, out-of-range deadline, and inverted gas fees.
/// Act: invoke admit_base_chain_settings on each document.
/// Assert: each returns the exact refusal with KeyCommitmentError preserved on TLS refusals.
#[test]
fn admit_refuses_bad_endpoints_tls_retry_and_gas_oracle() {
    // Arrange
    let deps = build_base_settings_admission_deps(BaseSettingsAdmissionDepsOverrides::default());
    let params = BaseSettingsAdmissionParams::standard_ceilings();

    let mut bad_arch = base_valid_settings_json_value();
    bad_arch["archive_endpoints"] = json!(["http://archive.base.invalid"]);

    let mut zero_rtt_tls = base_valid_settings_json_value();
    zero_rtt_tls["tls_profile"]["zero_rtt_early_data_enabled"] = json!(true);

    let mut classical_tls = base_valid_settings_json_value();
    classical_tls["tls_profile"]["classical_only_ecdhe_enabled"] = json!(true);

    let mut kyber_tls = base_valid_settings_json_value();
    kyber_tls["tls_profile"]["kyber_draft_enabled"] = json!(true);

    let mut bad_retry = base_valid_settings_json_value();
    bad_retry["call_deadline_millis"] = json!(50);

    let mut bad_gas = base_valid_settings_json_value();
    bad_gas["gas_oracle"] = json!({
        "max_priority_fee_per_gas_wei": 200_000_000_u64,
        "max_fee_per_gas_wei": 100_000_000_u64
    });

    // Act
    let r_arch = admit_base_chain_settings(
        &deps,
        params,
        BaseSettingsAdmissionPayload::JsonValue(bad_arch),
    );
    let r_0rtt = admit_base_chain_settings(
        &deps,
        params,
        BaseSettingsAdmissionPayload::JsonValue(zero_rtt_tls),
    );
    let r_classical = admit_base_chain_settings(
        &deps,
        params,
        BaseSettingsAdmissionPayload::JsonValue(classical_tls),
    );
    let r_kyber = admit_base_chain_settings(
        &deps,
        params,
        BaseSettingsAdmissionPayload::JsonValue(kyber_tls),
    );
    let r_retry = admit_base_chain_settings(
        &deps,
        params,
        BaseSettingsAdmissionPayload::JsonValue(bad_retry),
    );
    let r_gas = admit_base_chain_settings(
        &deps,
        params,
        BaseSettingsAdmissionPayload::JsonValue(bad_gas),
    );

    // Assert
    assert_eq!(
        r_arch,
        Err(BaseSettingsRefusal::NonHttpsEndpointScheme {
            role: BaseEndpointRole::ArchiveHistory,
        })
    );
    let err_0rtt = r_0rtt.expect_err("0-RTT TLS must be refused");
    assert!(matches!(
        err_0rtt,
        BaseSettingsRefusal::InvalidTlsProfile(_)
    ));
    assert!(
        err_0rtt
            .source()
            .and_then(|s| s.downcast_ref::<KeyCommitmentError>())
            .is_some()
    );
    let err_classical = r_classical.expect_err("classical ECDHE TLS must be refused");
    assert!(matches!(
        err_classical,
        BaseSettingsRefusal::InvalidTlsProfile(_)
    ));
    assert!(
        err_classical
            .source()
            .and_then(|s| s.downcast_ref::<KeyCommitmentError>())
            .is_some()
    );
    let err_kyber = r_kyber.expect_err("KyberDraft TLS must be refused");
    assert!(matches!(
        err_kyber,
        BaseSettingsRefusal::InvalidTlsProfile(_)
    ));
    assert!(
        err_kyber
            .source()
            .and_then(|s| s.downcast_ref::<KeyCommitmentError>())
            .is_some()
    );
    assert_eq!(
        r_retry,
        Err(BaseSettingsRefusal::NumericBoundBelowMinimum {
            field: BaseNumericBoundField::CallDeadlineMillis,
            actual: 50,
            min_allowed: 100,
        })
    );
    assert_eq!(
        r_gas,
        Err(BaseSettingsRefusal::PriorityFeeExceedsMaxFee {
            max_priority_fee_per_gas_wei: 200_000_000,
            max_fee_per_gas_wei: 100_000_000,
        })
    );
} // admit_refuses_bad_endpoints_tls_retry_and_gas_oracle

/// Covers: XA-01@v2, LC-03, XA-10@v3, XA-11@v2, R-14, BRANCH-ADMIT-SUCCESS
/// Contract: admit_base_chain_settings admits minimal required JSON applying shipped defaults, admits full JSON with pinned ML-DSA-87 TLS and dogfood pricing, and matches AdmitBaseChainSettingsFn alongside mock_admit_base_chain_settings.
/// Arrange: minimal required raw JSON bytes and full JSON value with pinned ML-DSA-87 TLS, Sepolia chain ID, dogfood pricing, custom retry, and custom gas oracle.
/// Act: call admit_base_chain_settings on both payloads and assign both real and mock functions to AdmitBaseChainSettingsFn.
/// Assert: both return Ok with exact defaulted and overridden fields, and the mock matches AdmitBaseChainSettingsFn.
#[test]
fn admit_succeeds_with_shipped_defaults_and_full_pinned_mldsa87_overrides() {
    // Arrange
    let deps = build_base_settings_admission_deps(BaseSettingsAdmissionDepsOverrides::default());
    let params = BaseSettingsAdmissionParams::standard_ceilings();
    let minimal_json = json!({
        "schema_version": "v1",
        "chain_id": BASE_MAINNET_CHAIN_ID,
        "rpc_endpoints": [
            "https://rpc-1.base.invalid",
            "https://rpc-2.base.invalid",
            "https://rpc-3.base.invalid"
        ],
        "archive_endpoints": ["https://archive-1.base.invalid"],
        "registry_contract": "0x1111111111111111111111111111111111111111",
        "adapter_registry_contract": "0x2222222222222222222222222222222222222222",
        "tls_profile": {
            "form": "tls_profile_webpki_browser_endpoint",
            "primary_group": "secp384r1_mlkem1024",
            "fallback_floor_group": "x25519_mlkem768",
            "cipher_suite": "tls_aes_256_gcm_sha384",
            "peer_authentication_mode": "webpki_hybrid_chain",
            "classical_only_ecdhe_enabled": false,
            "kyber_draft_enabled": false,
            "fips203_ek_validation_required": true,
            "hedged_encapsulation_rng_required": true,
            "zero_rtt_early_data_enabled": false
        }
    });
    let minimal_bytes = serde_json::to_vec(&minimal_json).expect("serialize minimal json");
    let full_json = json!({
        "schema_version": "v1",
        "chain_id": BASE_SEPOLIA_CHAIN_ID,
        "rpc_endpoints": [
            "https://sepolia-1.base.invalid",
            "https://sepolia-2.base.invalid",
            "https://sepolia-3.base.invalid",
            "https://sepolia-4.base.invalid"
        ],
        "archive_endpoints": [
            "https://sepolia-arch-1.base.invalid",
            "https://sepolia-arch-2.base.invalid"
        ],
        "registry_contract": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "adapter_registry_contract": "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "pricing_policy_set": "with_project_dogfood_flow_proof",
        "tls_profile": {
            "form": "tls_profile_pinned_ml_dsa_87_channel",
            "primary_group": "secp384r1_mlkem1024",
            "fallback_floor_group": "secp384r1_mlkem1024",
            "cipher_suite": "tls_aes_256_gcm_sha384",
            "peer_authentication_mode": "pinned_pure_ml_dsa_87",
            "classical_only_ecdhe_enabled": false,
            "kyber_draft_enabled": false,
            "fips203_ek_validation_required": true,
            "hedged_encapsulation_rng_required": true,
            "zero_rtt_early_data_enabled": false,
            "pinned_peer_scheme": "ml_dsa_87",
            "pinned_mldsa87_key_commitment": format!("0x{}", "cd".repeat(64))
        },
        "call_deadline_millis": 15_000,
        "max_retry_attempts": 4,
        "retry_base_backoff_millis": 500,
        "retry_max_backoff_millis": 8_000,
        "gas_oracle": {
            "gas_fee_multiplier_bps": 15_000,
            "max_priority_fee_per_gas_wei": 250_000_000_u64,
            "max_fee_per_gas_wei": 75_000_000_000_u64,
            "l1_data_fee_buffer_bps": 12_500,
            "fee_history_blocks": 16
        },
        "prefer_own_node": true
    });
    let real_fn: AdmitBaseChainSettingsFn = admit_base_chain_settings;
    let mock_fn: AdmitBaseChainSettingsFn = mock_admit_base_chain_settings;

    // Act
    let defaulted = real_fn(
        &deps,
        params,
        BaseSettingsAdmissionPayload::RawJsonBytes(minimal_bytes),
    )
    .expect("minimal settings must admit");
    let full = real_fn(
        &deps,
        params,
        BaseSettingsAdmissionPayload::JsonValue(full_json),
    )
    .expect("full pinned settings must admit");
    let mocked = mock_fn(
        &deps,
        params,
        BaseSettingsAdmissionPayload::RawJsonBytes(vec![]),
    )
    .expect("mock must succeed");

    // Assert
    assert_eq!(defaulted.schema_version(), BaseSettingsSchemaVersion::V1);
    assert_eq!(defaulted.caip2_chain_id().chain_id(), BASE_MAINNET_CHAIN_ID);
    assert_eq!(
        defaulted.pricing_policy_set(),
        ValidatedBasePricingPolicySet::ZeroPricePublicOnly
    );
    assert_eq!(
        defaulted.retry_and_deadline().call_deadline_millis(),
        DEFAULT_CALL_DEADLINE_MILLIS
    );
    assert_eq!(
        defaulted.retry_and_deadline().max_retry_attempts(),
        DEFAULT_MAX_RETRY_ATTEMPTS
    );
    assert_eq!(
        defaulted.retry_and_deadline().retry_base_backoff_millis(),
        DEFAULT_RETRY_BASE_BACKOFF_MILLIS
    );
    assert_eq!(
        defaulted.retry_and_deadline().retry_max_backoff_millis(),
        DEFAULT_RETRY_MAX_BACKOFF_MILLIS
    );
    assert_eq!(
        defaulted.gas_oracle().gas_fee_multiplier_bps(),
        DEFAULT_GAS_FEE_MULTIPLIER_BPS
    );
    assert_eq!(
        defaulted.gas_oracle().max_priority_fee_per_gas_wei(),
        DEFAULT_PRIORITY_FEE_WEI
    );
    assert_eq!(
        defaulted.gas_oracle().max_fee_per_gas_wei(),
        DEFAULT_MAX_FEE_PER_GAS_WEI
    );
    assert_eq!(
        defaulted.gas_oracle().l1_data_fee_buffer_bps(),
        DEFAULT_L1_DATA_FEE_BUFFER_BPS
    );
    assert_eq!(
        defaulted.gas_oracle().fee_history_blocks(),
        DEFAULT_FEE_HISTORY_BLOCKS
    );
    assert!(!defaulted.prefer_own_node());

    assert_eq!(full.caip2_chain_id().chain_id(), BASE_SEPOLIA_CHAIN_ID);
    assert_eq!(
        full.pricing_policy_set(),
        ValidatedBasePricingPolicySet::WithProjectDogfoodFlowProof
    );
    assert_eq!(
        full.tls_profile_form(),
        TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel
    );
    assert_eq!(full.quorum_endpoint_count().endpoint_count(), 4);
    assert_eq!(full.archive_endpoints().endpoints().len(), 2);
    assert_eq!(full.retry_and_deadline().call_deadline_millis(), 15_000);
    assert_eq!(full.gas_oracle().fee_history_blocks(), 16);
    assert!(full.prefer_own_node());
    assert_eq!(mocked.caip2_chain_id().chain_id(), BASE_MAINNET_CHAIN_ID);
} // admit_succeeds_with_shipped_defaults_and_full_pinned_mldsa87_overrides
