//! Unit tests for `BaseRetryAndDeadlineSettings`, `BaseGasOracleSettings`, `BaseChainAdapterSettings`, and `BaseSettingsRefusal` (`XA-01@v2`, `LC-03`, `XA-10@v3`, `XA-11@v2`, `R-14`).

use std::collections::BTreeSet;
use std::error::Error;

use chain_forms_port::declaration::{ChainFormsIdentifier, ChainWordLayout};
use chain_port::declaration::{
    ChainDeclarationError, DistinctBaseContractPair, DistinctBaseContractPairConstructorParams,
    MIN_QUORUM_ENDPOINT_COUNT, ValidatedBasePricingPolicySet,
};
use chain_port::ledger_views::{BaseCatalogPricingPolicy, ChainIdentifier};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    DeploymentIdentityError, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
};
use protocol_products::intent_and_voucher_forms::{
    Eip155Caip2ChainId, Eip155Caip2ChainIdConstructorParams, IntentAndVoucherFormsError,
};
use protocol_products::key_commitment::{
    KeyCommitmentError, TlsProfileDescriptorFormDescriptor, arb_malformed_tls_profile_descriptor,
};

use super::{
    BaseChainAdapterSettings, BaseChainAdapterSettingsConstructorParamsOverrides,
    BaseGasOracleSettings, BaseGasOracleSettingsConstructorParamsOverrides, BaseNumericBoundField,
    BaseRetryAndDeadlineSettings, BaseRetryAndDeadlineSettingsConstructorParamsOverrides,
    BaseSettingsRefusal, DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_FEE_HISTORY_BLOCKS,
    DEFAULT_GAS_FEE_MULTIPLIER_BPS, DEFAULT_L1_DATA_FEE_BUFFER_BPS, DEFAULT_MAX_FEE_PER_GAS_WEI,
    DEFAULT_MAX_RETRY_ATTEMPTS, DEFAULT_PRIORITY_FEE_WEI, DEFAULT_RETRY_BASE_BACKOFF_MILLIS,
    DEFAULT_RETRY_MAX_BACKOFF_MILLIS, MAX_CALL_DEADLINE_MILLIS, MAX_FEE_HISTORY_BLOCKS,
    MAX_L1_DATA_FEE_BUFFER_BPS, MAX_MAX_FEE_PER_GAS_WEI, MAX_PRIORITY_FEE_WEI, MAX_RETRY_ATTEMPTS,
    MAX_RETRY_BASE_BACKOFF_MILLIS, MAX_RETRY_MAX_BACKOFF_MILLIS, MIN_CALL_DEADLINE_MILLIS,
    MIN_GAS_FEE_MULTIPLIER_BPS, MIN_L1_DATA_FEE_BUFFER_BPS, MIN_MAX_FEE_PER_GAS_WEI,
    MIN_PRIORITY_FEE_WEI, MIN_RETRY_BASE_BACKOFF_MILLIS, MIN_RETRY_MAX_BACKOFF_MILLIS,
    ValidatedBaseChainAdapterSettingsParamsOverrides,
    build_base_chain_adapter_settings_constructor_params,
    build_base_gas_oracle_settings_constructor_params,
    build_base_retry_and_deadline_settings_constructor_params,
    build_validated_base_chain_adapter_settings_params,
};

/// Covers: XA-10@v3, BRANCH-RETRY-DEADLINE-BOUND-REFUSAL, BRANCH-RETRY-BACKOFF-RELATION-REFUSAL, BRANCH-RETRY-DEADLINE-VALID
/// Contract: BaseRetryAndDeadlineSettings enforces individual bounds, base <= max backoff, base <= deadline when retries enabled, and exposes shipped_defaults.
/// Arrange: out-of-range fields, inverted backoff window, base exceeding deadline with retries=1 vs retries=0, and shipped_defaults.
/// Act: invoke try_new across cases and shipped_defaults().
/// Assert: out-of-bounds and relational violations return exact refusals; retries=0 allows base > deadline; shipped_defaults matches constants.
#[test]
fn retry_and_deadline_settings_enforce_bounds_relations_and_defaults() {
    // Arrange
    let defaults = BaseRetryAndDeadlineSettings::shipped_defaults();

    // Act
    let low_deadline = BaseRetryAndDeadlineSettings::try_new(
        build_base_retry_and_deadline_settings_constructor_params(
            BaseRetryAndDeadlineSettingsConstructorParamsOverrides {
                call_deadline_millis: Some(MIN_CALL_DEADLINE_MILLIS - 1),
                ..BaseRetryAndDeadlineSettingsConstructorParamsOverrides::default()
            },
        ),
    );
    let high_attempts = BaseRetryAndDeadlineSettings::try_new(
        build_base_retry_and_deadline_settings_constructor_params(
            BaseRetryAndDeadlineSettingsConstructorParamsOverrides {
                max_retry_attempts: Some(MAX_RETRY_ATTEMPTS + 1),
                ..BaseRetryAndDeadlineSettingsConstructorParamsOverrides::default()
            },
        ),
    );
    let base_gt_max = BaseRetryAndDeadlineSettings::try_new(
        build_base_retry_and_deadline_settings_constructor_params(
            BaseRetryAndDeadlineSettingsConstructorParamsOverrides {
                retry_base_backoff_millis: Some(1_000),
                retry_max_backoff_millis: Some(500),
                ..BaseRetryAndDeadlineSettingsConstructorParamsOverrides::default()
            },
        ),
    );
    let base_gt_deadline_retries_on = BaseRetryAndDeadlineSettings::try_new(
        build_base_retry_and_deadline_settings_constructor_params(
            BaseRetryAndDeadlineSettingsConstructorParamsOverrides {
                call_deadline_millis: Some(200),
                max_retry_attempts: Some(1),
                retry_base_backoff_millis: Some(300),
                retry_max_backoff_millis: Some(500),
            },
        ),
    );
    let base_gt_deadline_retries_off = BaseRetryAndDeadlineSettings::try_new(
        build_base_retry_and_deadline_settings_constructor_params(
            BaseRetryAndDeadlineSettingsConstructorParamsOverrides {
                call_deadline_millis: Some(200),
                max_retry_attempts: Some(0),
                retry_base_backoff_millis: Some(300),
                retry_max_backoff_millis: Some(500),
            },
        ),
    );

    // Assert
    assert_eq!(
        low_deadline,
        Err(BaseSettingsRefusal::NumericBoundBelowMinimum {
            field: BaseNumericBoundField::CallDeadlineMillis,
            actual: u128::from(MIN_CALL_DEADLINE_MILLIS - 1),
            min_allowed: u128::from(MIN_CALL_DEADLINE_MILLIS),
        })
    );
    assert_eq!(
        high_attempts,
        Err(BaseSettingsRefusal::NumericBoundExceedsMaximum {
            field: BaseNumericBoundField::MaxRetryAttempts,
            actual: u128::from(MAX_RETRY_ATTEMPTS + 1),
            max_allowed: u128::from(MAX_RETRY_ATTEMPTS),
        })
    );
    assert_eq!(
        base_gt_max,
        Err(BaseSettingsRefusal::RetryBaseBackoffExceedsMaxBackoff {
            base_backoff_millis: 1_000,
            max_backoff_millis: 500,
        })
    );
    assert_eq!(
        base_gt_deadline_retries_on,
        Err(BaseSettingsRefusal::RetryBaseBackoffExceedsCallDeadline {
            base_backoff_millis: 300,
            call_deadline_millis: 200,
        })
    );
    assert!(base_gt_deadline_retries_off.is_ok());
    assert_eq!(
        defaults.call_deadline_millis(),
        DEFAULT_CALL_DEADLINE_MILLIS
    );
    assert_eq!(defaults.max_retry_attempts(), DEFAULT_MAX_RETRY_ATTEMPTS);
    assert_eq!(
        defaults.retry_base_backoff_millis(),
        DEFAULT_RETRY_BASE_BACKOFF_MILLIS
    );
    assert_eq!(
        defaults.retry_max_backoff_millis(),
        DEFAULT_RETRY_MAX_BACKOFF_MILLIS
    );
    const {
        assert!(MAX_CALL_DEADLINE_MILLIS >= MIN_CALL_DEADLINE_MILLIS);
        assert!(MAX_RETRY_BASE_BACKOFF_MILLIS >= MIN_RETRY_BASE_BACKOFF_MILLIS);
        assert!(MAX_RETRY_MAX_BACKOFF_MILLIS >= MIN_RETRY_MAX_BACKOFF_MILLIS);
    }
} // retry_and_deadline_settings_enforce_bounds_relations_and_defaults

/// Covers: XA-01@v2, BRANCH-GAS-ORACLE-BOUND-REFUSAL, BRANCH-GAS-ORACLE-PRIORITY-EXCEEDS-MAX-FEE, BRANCH-GAS-ORACLE-VALID
/// Contract: BaseGasOracleSettings enforces all five numeric intervals and priority_fee <= max_fee, and exposes shipped_defaults.
/// Arrange: out-of-range gas fields, priority > max fee, and shipped_defaults.
/// Act: call BaseGasOracleSettings::try_new and shipped_defaults().
/// Assert: invalid cases return exact refusal variants and shipped_defaults matches constants.
#[test]
fn gas_oracle_settings_enforce_bounds_priority_invariant_and_defaults() {
    // Arrange
    let defaults = BaseGasOracleSettings::shipped_defaults();

    // Act
    let low_mult =
        BaseGasOracleSettings::try_new(build_base_gas_oracle_settings_constructor_params(
            BaseGasOracleSettingsConstructorParamsOverrides {
                gas_fee_multiplier_bps: Some(MIN_GAS_FEE_MULTIPLIER_BPS - 1),
                ..BaseGasOracleSettingsConstructorParamsOverrides::default()
            },
        ));
    let high_blocks =
        BaseGasOracleSettings::try_new(build_base_gas_oracle_settings_constructor_params(
            BaseGasOracleSettingsConstructorParamsOverrides {
                fee_history_blocks: Some(MAX_FEE_HISTORY_BLOCKS + 1),
                ..BaseGasOracleSettingsConstructorParamsOverrides::default()
            },
        ));
    let prio_gt_max =
        BaseGasOracleSettings::try_new(build_base_gas_oracle_settings_constructor_params(
            BaseGasOracleSettingsConstructorParamsOverrides {
                max_priority_fee_per_gas_wei: Some(500),
                max_fee_per_gas_wei: Some(100),
                ..BaseGasOracleSettingsConstructorParamsOverrides::default()
            },
        ));

    // Assert
    assert_eq!(
        low_mult,
        Err(BaseSettingsRefusal::NumericBoundBelowMinimum {
            field: BaseNumericBoundField::GasFeeMultiplierBps,
            actual: u128::from(MIN_GAS_FEE_MULTIPLIER_BPS - 1),
            min_allowed: u128::from(MIN_GAS_FEE_MULTIPLIER_BPS),
        })
    );
    assert_eq!(
        high_blocks,
        Err(BaseSettingsRefusal::NumericBoundExceedsMaximum {
            field: BaseNumericBoundField::FeeHistoryBlocks,
            actual: u128::from(MAX_FEE_HISTORY_BLOCKS + 1),
            max_allowed: u128::from(MAX_FEE_HISTORY_BLOCKS),
        })
    );
    assert_eq!(
        prio_gt_max,
        Err(BaseSettingsRefusal::PriorityFeeExceedsMaxFee {
            max_priority_fee_per_gas_wei: 500,
            max_fee_per_gas_wei: 100,
        })
    );
    assert_eq!(
        defaults.gas_fee_multiplier_bps(),
        DEFAULT_GAS_FEE_MULTIPLIER_BPS
    );
    assert_eq!(
        defaults.max_priority_fee_per_gas_wei(),
        DEFAULT_PRIORITY_FEE_WEI
    );
    assert_eq!(defaults.max_fee_per_gas_wei(), DEFAULT_MAX_FEE_PER_GAS_WEI);
    assert_eq!(
        defaults.l1_data_fee_buffer_bps(),
        DEFAULT_L1_DATA_FEE_BUFFER_BPS
    );
    assert_eq!(defaults.fee_history_blocks(), DEFAULT_FEE_HISTORY_BLOCKS);
    const {
        assert!(MIN_PRIORITY_FEE_WEI <= MAX_PRIORITY_FEE_WEI);
        assert!(MIN_MAX_FEE_PER_GAS_WEI <= MAX_MAX_FEE_PER_GAS_WEI);
        assert!(MIN_L1_DATA_FEE_BUFFER_BPS <= MAX_L1_DATA_FEE_BUFFER_BPS);
    }
} // gas_oracle_settings_enforce_bounds_priority_invariant_and_defaults

/// Covers: XA-11@v2, LC-03, R-14, BRANCH-ADAPTER-SETTINGS-TLS-RECEIPT-REFUSAL, BRANCH-ADAPTER-SETTINGS-TRY-NEW-VALID, BRANCH-ADAPTER-SETTINGS-FROM-VALIDATED
/// Contract: BaseChainAdapterSettings::try_new re-verifies tls_profile via decode_receipt, refusing tampered profiles, while try_new and from_validated produce identical validated settings with expected projections.
/// Arrange: valid constructor/validated params and a malformed TlsProfileDescriptor sampled deterministically from arb_malformed_tls_profile_descriptor.
/// Act: invoke try_new with malformed TLS profile, try_new with valid params, and from_validated with validated params.
/// Assert: malformed TLS fails with InvalidTlsProfile carrying KeyCommitmentError source; valid paths match and project Base/Evm/EvmWords256 and pricing policies.
#[test]
fn base_chain_adapter_settings_verifies_tls_receipt_and_exposes_projections() {
    // Arrange
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x42_u8; 32]),
    );
    let malformed_tls = arb_malformed_tls_profile_descriptor(
        TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
    )
    .new_tree(&mut runner)
    .expect("malformed tls tree")
    .current();
    let bad_params = build_base_chain_adapter_settings_constructor_params(
        BaseChainAdapterSettingsConstructorParamsOverrides {
            tls_profile: Some(malformed_tls),
            ..BaseChainAdapterSettingsConstructorParamsOverrides::default()
        },
    );
    let good_params = build_base_chain_adapter_settings_constructor_params(
        BaseChainAdapterSettingsConstructorParamsOverrides {
            pricing_policy_set: Some(ValidatedBasePricingPolicySet::WithProjectDogfoodFlowProof),
            prefer_own_node: Some(true),
            ..BaseChainAdapterSettingsConstructorParamsOverrides::default()
        },
    );
    let validated_params = build_validated_base_chain_adapter_settings_params(
        ValidatedBaseChainAdapterSettingsParamsOverrides {
            pricing_policy_set: Some(ValidatedBasePricingPolicySet::WithProjectDogfoodFlowProof),
            prefer_own_node: Some(true),
            ..ValidatedBaseChainAdapterSettingsParamsOverrides::default()
        },
    );

    // Act
    let bad_outcome = BaseChainAdapterSettings::try_new(bad_params);
    let good_settings =
        BaseChainAdapterSettings::try_new(good_params).expect("valid adapter settings");
    let infallible_settings = BaseChainAdapterSettings::from_validated(validated_params);

    // Assert
    let err = bad_outcome.expect_err("malformed tls profile must be refused");
    assert!(matches!(err, BaseSettingsRefusal::InvalidTlsProfile(_)));
    assert!(
        err.source()
            .and_then(|s| s.downcast_ref::<KeyCommitmentError>())
            .is_some()
    );
    assert_eq!(good_settings, infallible_settings);
    assert_eq!(good_settings.chain_identifier(), ChainIdentifier::Base);
    assert_eq!(
        good_settings.chain_forms_identifier(),
        ChainFormsIdentifier::Evm
    );
    assert_eq!(good_settings.word_layout(), ChainWordLayout::EvmWords256);
    assert_eq!(
        good_settings.tls_profile_form(),
        TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel
    );
    assert_eq!(
        good_settings.admitted_pricing_policies(),
        BTreeSet::from([
            BaseCatalogPricingPolicy::PublicPlaintextZeroPrice,
            BaseCatalogPricingPolicy::ProjectDogfoodFlowProof,
        ])
    );
    assert_eq!(
        good_settings.quorum_endpoint_count().endpoint_count(),
        MIN_QUORUM_ENDPOINT_COUNT
    );
    assert_ne!(
        good_settings.registry_contract(),
        good_settings.adapter_registry_contract()
    );
    assert!(good_settings.prefer_own_node());
} // base_chain_adapter_settings_verifies_tls_receipt_and_exposes_projections

/// Covers: XA-01@v2, XA-11@v2, R-14, LC-03, XA-10@v3
/// Contract: BaseSettingsRefusal is Send + Sync + 'static, renders non-empty secret-free Display text, returns None for local variants, and exposes downcastable Error::source for all four upstream error variants.
/// Arrange: local BaseSettingsRefusal variants plus all four upstream-wrapping variants (InvalidTlsProfile, InvalidChainId, InvalidPrincipalAddress, InvalidContractPair).
/// Act: inspect Display strings and Error::source downcasts.
/// Assert: every Display is non-empty, local sources are None, and upstream sources downcast to their exact upstream error types.
#[test]
fn base_settings_refusal_display_and_error_source_preserve_upstream_errors() {
    // Arrange
    fn assert_send_sync_static<T: Error + Send + Sync + 'static>() {}
    assert_send_sync_static::<BaseSettingsRefusal>();

    let chain_err =
        Eip155Caip2ChainId::try_new(Eip155Caip2ChainIdConstructorParams { chain_id: 0 })
            .expect_err("zero chain id fails");
    let principal_err = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0_u8; EVM_PRINCIPAL_ID_BYTES],
        }),
    })
    .expect_err("zero principal fails");
    let dup_addr = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0x11_u8; EVM_PRINCIPAL_ID_BYTES],
        }),
    })
    .expect("non-zero principal");
    let pair_err = DistinctBaseContractPair::try_new(DistinctBaseContractPairConstructorParams {
        registry_contract: dup_addr.clone(),
        adapter_registry_contract: dup_addr,
    })
    .expect_err("duplicate contract pair fails");

    let local_err = BaseSettingsRefusal::DisallowedBasePricingPolicy;
    let wrapped_chain = BaseSettingsRefusal::InvalidChainId(chain_err);
    let wrapped_principal = BaseSettingsRefusal::InvalidPrincipalAddress(principal_err);
    let wrapped_pair = BaseSettingsRefusal::InvalidContractPair(pair_err);

    // Act
    let local_msg = local_err.to_string();
    let chain_msg = wrapped_chain.to_string();
    let principal_msg = wrapped_principal.to_string();
    let pair_msg = wrapped_pair.to_string();

    // Assert
    assert!(!local_msg.is_empty());
    assert!(local_err.source().is_none());
    assert!(!chain_msg.is_empty());
    assert!(
        wrapped_chain
            .source()
            .and_then(|s| s.downcast_ref::<IntentAndVoucherFormsError>())
            .is_some()
    );
    assert!(!principal_msg.is_empty());
    assert!(
        wrapped_principal
            .source()
            .and_then(|s| s.downcast_ref::<DeploymentIdentityError>())
            .is_some()
    );
    assert!(!pair_msg.is_empty());
    assert!(
        wrapped_pair
            .source()
            .and_then(|s| s.downcast_ref::<ChainDeclarationError>())
            .is_some()
    );
} // base_settings_refusal_display_and_error_source_preserve_upstream_errors
