//! Unit tests covering substitute setup, factory setup, subject preparation, and contract driver methods in [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalIdFormDescriptor, SettlementTierIdentifier,
    arb_malformed_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, Eip155Caip2ChainIdConstructorParamsOverrides, build_eip155_caip2_chain_id,
};

use crate::declaration::{
    PaymentDeclarationError, PaymentIdentifier, PaymentMemberDeclarationOverrides,
    build_payment_member_declaration,
};
use crate::error::{PaymentDisposition, PaymentRefusalDetail};

use super::test::{
    TEST_BASE_UNIX_SECONDS, assert_payment_member_error, assert_payment_refusal_error, test_amount,
    test_balances_map, test_evm_principal,
};
use super::{
    AdvancePortContractClockParams, AdvancePortContractClockPayload,
    ConfigurePortContractBalanceParams, ConfigurePortContractBalancePayload,
    IPaymentPortContractSubjectFactory, InspectPaymentSubstituteParams,
    InspectPaymentSubstitutePayload, PaymentAccountAssetKey, PaymentPortSubstitute,
    PaymentPortSubstituteConstructorParamsOverrides, PaymentSubstituteMemberError,
    PaymentSubstituteServiceState, PaymentSubstituteSetupError, PaymentSubstituteSubjectFactory,
    PaymentSubstituteSubjectFactoryConstructorParamsOverrides,
    PreparePaymentPortContractSubjectParams, PreparePaymentPortContractSubjectPayload,
    QueryPortContractBalanceParams, QueryPortContractBalancePayload,
    SUBSTITUTE_SETTLEMENT_DIGEST_KEY_BYTES, build_payment_port_substitute_constructor_params,
    build_payment_substitute_subject_factory,
    build_payment_substitute_subject_factory_constructor_params,
};

fn malformed_evm_principal() -> protocol_products::deployment_identity::PrincipalId {
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &[0x2A_u8; 32]);
    let mut runner = TestRunner::new_with_rng(Config::default(), rng);
    arb_malformed_principal_id(PrincipalIdFormDescriptor::EvmBytes20)
        .new_tree(&mut runner)
        .expect("malformed principal strategy produces sample")
        .current()
}

/// Covers: LC-05@v2, LC-10@v2, RO-02@v2, XA-03@v2, BS28@v2, BRANCH-SETUP-INVALID-DECLARATION, BRANCH-SETUP-ZERO-TIMESTAMP, BRANCH-SETUP-INVALID-DIGEST-KEY, BRANCH-SETUP-INVALID-INITIAL-BALANCE, BRANCH-SETUP-SUBSTITUTE-CREATED
/// Contract: PaymentPortSubstitute::try_new refuses invalid declarations, zero initial timestamp, wrong-form or all-zero digest keys, unadmitted initial balance assets, and malformed initial principals, and constructs cleanly on valid inputs.
/// Arrange: six PaymentPortSubstituteConstructorParams variations covering each setup failure plus valid initial balances.
/// Act: invoke PaymentPortSubstitute::try_new across all variations and inspect the valid substitute's snapshot.
/// Assert: every invalid input yields its exact PaymentSubstituteSetupError variant and the valid substitute records initial balances, clock, state, and tier accurately.
#[test]
fn substitute_try_new_enforces_setup_invariants_and_creates_valid_instance() {
    // Arrange
    let bad_decl = build_payment_member_declaration(PaymentMemberDeclarationOverrides {
        performs_irreversible_effect: Some(false),
        ..Default::default()
    });
    let wrong_form_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::HolderSeed {
            declared_byte_length: SUBSTITUTE_SETTLEMENT_DIGEST_KEY_BYTES,
        },
        secret_bytes: vec![0x33_u8; SUBSTITUTE_SETTLEMENT_DIGEST_KEY_BYTES],
    })
    .expect("valid holder seed wrapper");
    let all_zero_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::WrappingKey {
            declared_byte_length: SUBSTITUTE_SETTLEMENT_DIGEST_KEY_BYTES,
        },
        secret_bytes: vec![0_u8; SUBSTITUTE_SETTLEMENT_DIGEST_KEY_BYTES],
    })
    .expect("valid 32-byte all-zero wrapping key wrapper");
    let unadmitted_asset_key = [0x99_u8; BYTES64_IDENTIFIER_BYTES];
    let bad_principal = malformed_evm_principal();
    let valid_key = PaymentAccountAssetKey {
        principal: test_evm_principal(0x11),
        asset_key: [0x71_u8; BYTES64_IDENTIFIER_BYTES],
    };

    // Act
    let err_decl =
        PaymentPortSubstitute::try_new(build_payment_port_substitute_constructor_params(
            PaymentPortSubstituteConstructorParamsOverrides {
                declaration: Some(bad_decl),
                ..Default::default()
            },
        ));
    let err_zero_ts =
        PaymentPortSubstitute::try_new(build_payment_port_substitute_constructor_params(
            PaymentPortSubstituteConstructorParamsOverrides {
                initial_unix_seconds: Some(0),
                ..Default::default()
            },
        ));
    let err_form =
        PaymentPortSubstitute::try_new(build_payment_port_substitute_constructor_params(
            PaymentPortSubstituteConstructorParamsOverrides {
                digest_key: Some(wrong_form_key),
                ..Default::default()
            },
        ));
    let err_zero_key =
        PaymentPortSubstitute::try_new(build_payment_port_substitute_constructor_params(
            PaymentPortSubstituteConstructorParamsOverrides {
                digest_key: Some(all_zero_key),
                ..Default::default()
            },
        ));
    let err_asset =
        PaymentPortSubstitute::try_new(build_payment_port_substitute_constructor_params(
            PaymentPortSubstituteConstructorParamsOverrides {
                initial_balances: Some(test_balances_map([(
                    PaymentAccountAssetKey {
                        principal: test_evm_principal(0x11),
                        asset_key: unadmitted_asset_key,
                    },
                    500,
                )])),
                ..Default::default()
            },
        ));
    let err_principal =
        PaymentPortSubstitute::try_new(build_payment_port_substitute_constructor_params(
            PaymentPortSubstituteConstructorParamsOverrides {
                initial_balances: Some(test_balances_map([(
                    PaymentAccountAssetKey {
                        principal: bad_principal,
                        asset_key: [0x71_u8; BYTES64_IDENTIFIER_BYTES],
                    },
                    500,
                )])),
                ..Default::default()
            },
        ));
    let ok_sub = PaymentPortSubstitute::try_new(build_payment_port_substitute_constructor_params(
        PaymentPortSubstituteConstructorParamsOverrides {
            initial_balances: Some(test_balances_map([(valid_key.clone(), 42_000)])),
            ..Default::default()
        },
    ))
    .expect("valid substitute constructs cleanly");
    let snap = ok_sub.inspect_substitute_snapshot(
        InspectPaymentSubstituteParams {
            account_filter: Some(valid_key),
            lock_filter: None,
        },
        InspectPaymentSubstitutePayload {},
    );

    // Assert
    assert_eq!(
        err_decl.err(),
        Some(PaymentSubstituteSetupError::Declaration(
            PaymentDeclarationError::NonIrreversiblePaymentMemberRefused,
        ))
    );
    assert_eq!(
        err_zero_ts.err(),
        Some(PaymentSubstituteSetupError::ZeroInitialTimestamp)
    );
    assert_eq!(
        err_form.err(),
        Some(PaymentSubstituteSetupError::InvalidDigestKeyForm {
            actual_form: SecretFormDescriptor::HolderSeed {
                declared_byte_length: SUBSTITUTE_SETTLEMENT_DIGEST_KEY_BYTES,
            },
        })
    );
    assert_eq!(
        err_zero_key.err(),
        Some(PaymentSubstituteSetupError::AllZeroDigestKeyMaterial)
    );
    assert_eq!(
        err_asset.err(),
        Some(PaymentSubstituteSetupError::UnadmittedInitialBalanceAsset {
            asset_key: unadmitted_asset_key,
        })
    );
    assert!(matches!(
        err_principal.err(),
        Some(PaymentSubstituteSetupError::InvalidInitialBalancePrincipal(
            _
        ))
    ));
    assert_eq!(snap.tracked_account_count, 1);
    assert_eq!(snap.queried_account_balance, Some(42_000));
    assert_eq!(snap.current_unix_seconds, TEST_BASE_UNIX_SECONDS);
    assert_eq!(snap.active_state, PaymentSubstituteServiceState::Healthy);
    assert_eq!(
        snap.observed_settlement_tier,
        SettlementTierIdentifier::Settled
    );
} // substitute_try_new_enforces_setup_invariants_and_creates_valid_instance

/// Covers: LC-05@v2, LC-10@v2, RO-02@v2, BS28@v2, BRANCH-FACTORY-SETUP-INVALID, BRANCH-FACTORY-SETUP-VALID
/// Contract: PaymentSubstituteSubjectFactory::try_new refuses invalid declarations, bad digest keys, inverted amount bounds, missing namespaces, and mismatched chain namespaces, and admits valid configurations.
/// Arrange: invalid variations covering each factory setup refusal plus a valid default configuration.
/// Act: invoke PaymentSubstituteSubjectFactory::try_new across all variations.
/// Assert: every invalid input fails with its exact PaymentSubstituteSetupError variant and the valid input succeeds.
#[test]
fn subject_factory_try_new_enforces_all_validation_rules() {
    // Arrange
    let bad_decl = build_payment_member_declaration(PaymentMemberDeclarationOverrides {
        performs_irreversible_effect: Some(false),
        ..Default::default()
    });
    let all_zero_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::WrappingKey {
            declared_byte_length: SUBSTITUTE_SETTLEMENT_DIGEST_KEY_BYTES,
        },
        secret_bytes: vec![0_u8; SUBSTITUTE_SETTLEMENT_DIGEST_KEY_BYTES],
    })
    .expect("all-zero key");
    let eip155 =
        build_eip155_caip2_chain_id(Eip155Caip2ChainIdConstructorParamsOverrides::default())
            .into_caip2_chain_id();
    let missing_pq = BTreeMap::from([(Caip2ChainNamespace::Eip155, eip155.clone())]);
    let mismatch_pq = BTreeMap::from([
        (Caip2ChainNamespace::Eip155, eip155.clone()),
        (Caip2ChainNamespace::ChainPq, eip155),
    ]);

    // Act
    let err_decl = PaymentSubstituteSubjectFactory::try_new(
        build_payment_substitute_subject_factory_constructor_params(
            PaymentSubstituteSubjectFactoryConstructorParamsOverrides {
                declaration: Some(bad_decl),
                ..Default::default()
            },
        ),
    );
    let err_key = PaymentSubstituteSubjectFactory::try_new(
        build_payment_substitute_subject_factory_constructor_params(
            PaymentSubstituteSubjectFactoryConstructorParamsOverrides {
                digest_key: Some(all_zero_key),
                ..Default::default()
            },
        ),
    );
    let err_bounds = PaymentSubstituteSubjectFactory::try_new(
        build_payment_substitute_subject_factory_constructor_params(
            PaymentSubstituteSubjectFactoryConstructorParamsOverrides {
                min_payment_amount: Some(test_amount(5_000)),
                max_payment_amount: Some(test_amount(1_000)),
                ..Default::default()
            },
        ),
    );
    let err_missing = PaymentSubstituteSubjectFactory::try_new(
        build_payment_substitute_subject_factory_constructor_params(
            PaymentSubstituteSubjectFactoryConstructorParamsOverrides {
                chain_ids_by_namespace: Some(missing_pq),
                ..Default::default()
            },
        ),
    );
    let err_mismatch = PaymentSubstituteSubjectFactory::try_new(
        build_payment_substitute_subject_factory_constructor_params(
            PaymentSubstituteSubjectFactoryConstructorParamsOverrides {
                chain_ids_by_namespace: Some(mismatch_pq),
                ..Default::default()
            },
        ),
    );
    let ok_factory = PaymentSubstituteSubjectFactory::try_new(
        build_payment_substitute_subject_factory_constructor_params(Default::default()),
    );

    // Assert
    assert_eq!(
        err_decl,
        Err(PaymentSubstituteSetupError::Declaration(
            PaymentDeclarationError::NonIrreversiblePaymentMemberRefused,
        ))
    );
    assert_eq!(
        err_key,
        Err(PaymentSubstituteSetupError::AllZeroDigestKeyMaterial)
    );
    assert_eq!(
        err_bounds,
        Err(PaymentSubstituteSetupError::InvertedAmountBounds {
            min_payment_amount: test_amount(5_000),
            max_payment_amount: test_amount(1_000),
        })
    );
    assert_eq!(
        err_missing,
        Err(PaymentSubstituteSetupError::MissingChainIdForNamespace {
            chain_namespace: Caip2ChainNamespace::ChainPq,
        })
    );
    assert_eq!(
        err_mismatch,
        Err(PaymentSubstituteSetupError::ChainIdNamespaceMismatch {
            map_namespace: Caip2ChainNamespace::ChainPq,
            chain_namespace: Caip2ChainNamespace::Eip155,
        })
    );
    assert!(ok_factory.is_ok());
} // subject_factory_try_new_enforces_all_validation_rules

/// Covers: LC-10@v2, RO-02@v2, BS28@v2, BRANCH-FACTORY-PREPARE-ZERO-TIMESTAMP, BRANCH-FACTORY-PREPARE-SUBJECT-READY, BRANCH-DRIVER-ADVANCE-CLOCK, BRANCH-DRIVER-CONFIGURE-AND-QUERY-BALANCE
/// Contract: PaymentSubstituteSubjectFactory refuses zero initial timestamps with PreEffectFailure ZeroExpiryTimestamp, prepares isolated Healthy subjects on valid timestamps, and its driver delegates clock advances (mapping overflow to PreEffectFailure) and balance configure/query calls.
/// Arrange: validated PaymentSubstituteSubjectFactory and valid/invalid driver parameters.
/// Act: call prepare_port_contract_subject with timestamp 0 and valid timestamp, then exercise advance_settlement_clock (valid + overflow), configure_buyer_balance (valid + unadmitted), and query_account_balance.
/// Assert: zero timestamp fails closed with ZeroExpiryTimestamp, valid subject is isolated and ready, driver clock/balance calls succeed and map overflow/unadmitted errors into typed PaymentError values.
#[test]
fn subject_factory_prepare_and_contract_driver_enforce_invariants() {
    // Arrange
    let factory = build_payment_substitute_subject_factory(Default::default());
    let account = PaymentAccountAssetKey {
        principal: test_evm_principal(0x11),
        asset_key: [0x71_u8; BYTES64_IDENTIFIER_BYTES],
    };
    let bad_account = PaymentAccountAssetKey {
        principal: test_evm_principal(0x11),
        asset_key: [0xEE_u8; BYTES64_IDENTIFIER_BYTES],
    };

    // Act
    let zero_err = factory
        .prepare_port_contract_subject(
            PreparePaymentPortContractSubjectParams {
                initial_unix_seconds: 0,
                default_unseeded_buyer_balance: 10_000,
            },
            PreparePaymentPortContractSubjectPayload {},
        )
        .expect_err("zero initial timestamp must fail");
    let prepared = factory
        .prepare_port_contract_subject(
            PreparePaymentPortContractSubjectParams {
                initial_unix_seconds: TEST_BASE_UNIX_SECONDS,
                default_unseeded_buyer_balance: 50_000,
            },
            PreparePaymentPortContractSubjectPayload {},
        )
        .expect("valid subject preparation succeeds");
    let initial_bal = prepared
        .driver
        .query_account_balance(
            QueryPortContractBalanceParams {
                account_key: account.clone(),
            },
            QueryPortContractBalancePayload {},
        )
        .expect("query default balance succeeds");
    let updated_bal = prepared
        .driver
        .configure_buyer_balance(
            ConfigurePortContractBalanceParams {
                account_key: account.clone(),
                minor_units: 12_345,
            },
            ConfigurePortContractBalancePayload {},
        )
        .expect("configure valid balance succeeds");
    let queried_bal = prepared
        .driver
        .query_account_balance(
            QueryPortContractBalanceParams {
                account_key: account,
            },
            QueryPortContractBalancePayload {},
        )
        .expect("query configured balance succeeds");
    let bad_bal_err = prepared
        .driver
        .configure_buyer_balance(
            ConfigurePortContractBalanceParams {
                account_key: bad_account,
                minor_units: 100,
            },
            ConfigurePortContractBalancePayload {},
        )
        .expect_err("unadmitted asset configure must fail");
    let advanced = prepared
        .driver
        .advance_settlement_clock(
            AdvancePortContractClockParams { delta_seconds: 300 },
            AdvancePortContractClockPayload {},
        )
        .expect("clock advance succeeds");
    let overflow_err = prepared
        .driver
        .advance_settlement_clock(
            AdvancePortContractClockParams {
                delta_seconds: u64::MAX,
            },
            AdvancePortContractClockPayload {},
        )
        .expect_err("clock overflow must fail");

    // Assert
    assert_payment_refusal_error(
        zero_err,
        PaymentDisposition::PreEffectFailure,
        Some(PaymentIdentifier::Native),
        None,
        None,
        PaymentRefusalDetail::Declaration(PaymentDeclarationError::ZeroExpiryTimestamp),
        None,
    );
    assert_eq!(prepared.current_unix_seconds, TEST_BASE_UNIX_SECONDS);
    assert_eq!(initial_bal, 50_000);
    assert_eq!(updated_bal, 12_345);
    assert_eq!(queried_bal, 12_345);
    assert_payment_member_error(
        bad_bal_err,
        PaymentDisposition::ValueRefusal,
        Some(PaymentIdentifier::Native),
        None,
        None,
        PaymentSubstituteMemberError::UnboundPaymentAsset {
            member_id: PaymentIdentifier::Native,
        },
        None,
    );
    assert_eq!(advanced, TEST_BASE_UNIX_SECONDS + 300);
    assert_payment_member_error(
        overflow_err,
        PaymentDisposition::PreEffectFailure,
        Some(PaymentIdentifier::Native),
        None,
        None,
        super::PaymentSubstituteControlError::VirtualClockOverflow {
            current_unix_seconds: TEST_BASE_UNIX_SECONDS + 300,
            delta_seconds: u64::MAX,
        },
        None,
    );
} // subject_factory_prepare_and_contract_driver_enforce_invariants
