//! Unit tests for `Caip10AccountId` and `WalletCallBounds`.

#![allow(clippy::expect_used)]

use std::error::Error;

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdentityError, EVM_PRINCIPAL_ID_BYTES,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, arb_malformed_principal_id,
    build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace,
    ChainPqCaip2ChainIdConstructorParamsOverrides, Eip155Caip2ChainIdConstructorParamsOverrides,
    IntentAndVoucherFormsError, build_caip2_chain_id, build_chain_pq_caip2_chain_id,
    build_eip155_caip2_chain_id,
};

use super::{
    Caip10AccountId, Caip10AccountIdConstructorParamsOverrides, Caip10AccountIdNarrowing,
    ChainPqCaip10AccountId, ChainPqCaip10AccountIdConstructorParamsOverrides,
    Eip155Caip10AccountId, Eip155Caip10AccountIdConstructorParamsOverrides,
    MAX_CAIP10_ACCOUNT_ID_BYTES, MAX_WALLET_RETRY_BACKOFF_MILLIS,
    MAX_WALLET_RPC_RESPONSE_CEILING_BYTES, MAX_WALLET_SIGNING_DEADLINE_MILLIS,
    MAX_WALLET_TRANSIENT_RETRY_ATTEMPTS, MIN_CAIP10_ACCOUNT_ID_BYTES,
    MIN_CHAIN_PQ_RPC_RESPONSE_CEILING_BYTES, MIN_WALLET_RETRY_BACKOFF_MILLIS,
    MIN_WALLET_RPC_RESPONSE_CEILING_BYTES, MIN_WALLET_SIGNING_DEADLINE_MILLIS, WalletCallBounds,
    WalletCallBoundsConstructorParamsOverrides, WalletDeclarationError,
    build_caip10_account_id_constructor_params, build_chain_pq_caip10_account_id,
    build_chain_pq_caip10_account_id_constructor_params, build_eip155_caip10_account_id,
    build_eip155_caip10_account_id_constructor_params, build_wallet_call_bounds,
    build_wallet_call_bounds_constructor_params,
};

/// Covers: BS32, BRANCH-CAIP10-TRY-NEW-PRINCIPAL-FORM-MISMATCH, BRANCH-CAIP10-TRY-NEW-INVALID-PRINCIPAL-RECEIPT, BRANCH-CAIP10-TRY-NEW-VALID
/// Contract: Caip10AccountId::try_new refuses cross-width principals and corrupt PrincipalId receipts while formatting valid Base and Chain_PQ accounts into canonical lowercase CAIP-10 text.
/// Arrange: mismatched Eip155+ProtocolBytes64 params, malformed PrincipalId from upstream arb_malformed_principal_id, and valid Base/Chain_PQ constructors.
/// Act: invoke Caip10AccountId::try_new, Eip155Caip10AccountId::try_new, and ChainPqCaip10AccountId::try_new.
/// Assert: mismatched form returns Caip10PrincipalNamespaceMismatch, corrupt receipt propagates DeploymentIdentityError, and valid constructions produce exact lowercase CAIP-10 strings.
#[test]
fn caip10_try_new_enforces_width_receipt_and_formats_canonical_lowercase() {
    // Arrange
    let base_chain = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::Eip155),
        chain_id: Some(8_453),
    });
    let pq_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: None,
    });
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x11_u8; 32]),
    );
    let mut malformed_tree = arb_malformed_principal_id(PrincipalIdFormDescriptor::EvmBytes20)
        .new_tree(&mut runner)
        .expect("malformed EvmBytes20 principal strategy produces a sample");
    while malformed_tree.simplify() {}
    let malformed_evm_principal = malformed_tree.current();
    let mismatch_params =
        build_caip10_account_id_constructor_params(Caip10AccountIdConstructorParamsOverrides {
            chain_id: Some(base_chain.clone()),
            principal: Some(pq_principal),
        });
    let corrupt_params =
        build_caip10_account_id_constructor_params(Caip10AccountIdConstructorParamsOverrides {
            chain_id: Some(base_chain),
            principal: Some(malformed_evm_principal),
        });
    let zero_evm_params = build_eip155_caip10_account_id_constructor_params(
        Eip155Caip10AccountIdConstructorParamsOverrides {
            chain_id: Some(build_eip155_caip2_chain_id(
                Eip155Caip2ChainIdConstructorParamsOverrides::default(),
            )),
            address_bytes: Some([0_u8; EVM_PRINCIPAL_ID_BYTES]),
        },
    );
    let zero_pq_params = build_chain_pq_caip10_account_id_constructor_params(
        ChainPqCaip10AccountIdConstructorParamsOverrides {
            chain_id: Some(build_chain_pq_caip2_chain_id(
                ChainPqCaip2ChainIdConstructorParamsOverrides::default(),
            )),
            address_bytes: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
        },
    );

    // Act
    let mismatch = Caip10AccountId::try_new(mismatch_params);
    let corrupt_receipt = Caip10AccountId::try_new(corrupt_params);
    let zero_evm = Eip155Caip10AccountId::try_new(zero_evm_params);
    let zero_pq = ChainPqCaip10AccountId::try_new(zero_pq_params);
    let valid_evm =
        build_eip155_caip10_account_id(Eip155Caip10AccountIdConstructorParamsOverrides::default());
    let valid_pq = build_chain_pq_caip10_account_id(
        ChainPqCaip10AccountIdConstructorParamsOverrides::default(),
    );

    // Assert
    assert_eq!(
        mismatch,
        Err(WalletDeclarationError::Caip10PrincipalNamespaceMismatch {
            namespace: Caip2ChainNamespace::Eip155,
            actual_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        })
    );
    let receipt_err = corrupt_receipt.expect_err("malformed PrincipalId receipt must fail");
    assert_eq!(
        receipt_err,
        WalletDeclarationError::DeploymentIdentity(DeploymentIdentityError::EmptyProductEncoding)
    );
    assert_eq!(
        receipt_err
            .source()
            .and_then(|s| s.downcast_ref::<DeploymentIdentityError>()),
        Some(&DeploymentIdentityError::EmptyProductEncoding)
    );
    assert_eq!(
        zero_evm,
        Err(WalletDeclarationError::DeploymentIdentity(
            DeploymentIdentityError::ZeroPrincipalId {
                form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
            }
        ))
    );
    assert_eq!(
        zero_pq,
        Err(WalletDeclarationError::DeploymentIdentity(
            DeploymentIdentityError::ZeroPrincipalId {
                form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
            }
        ))
    );
    assert_eq!(
        valid_evm.as_caip10_text(),
        format!("eip155:8453:0x{}", "24".repeat(20))
    );
    assert_eq!(
        valid_pq.as_caip10_text(),
        format!("chainpq:512001:0x{}", "42".repeat(64))
    );
} // caip10_try_new_enforces_width_receipt_and_formats_canonical_lowercase

/// Covers: BS32, BRANCH-CAIP10-PARSE-LENGTH-OUT-OF-BOUNDS, BRANCH-CAIP10-PARSE-SYNTAX-OR-CHAIN-REFUSED, BRANCH-CAIP10-PARSE-HEX-WIDTH-OR-ZERO-PRINCIPAL-REFUSED, BRANCH-CAIP10-PARSE-VALID-AND-NARROWING, BRANCH-CLOSED-SET-ORDER
/// Contract: Caip10AccountId::try_from_caip10_text refuses out-of-bounds, malformed syntax, invalid chain, uppercase/non-hex, wrong hex width, and all-zero principals; valid accounts narrow and order deterministically.
/// Arrange: out-of-bounds, bad-syntax, bad-chain, uppercase/non-hex/wrong-width/zero-principal, and valid Base/Chain_PQ CAIP-10 strings.
/// Act: parse each string via try_from_caip10_text / TryFrom<&str>, narrow valid accounts via into_narrowing, widen via from_narrowed, and compare Ord.
/// Assert: every malformed class returns its exact typed error and valid accounts round-trip through narrowing and deterministic Ord.
#[test]
fn caip10_parse_refuses_malformed_inputs_and_narrows_valid_accounts() {
    // Arrange
    let too_short = "eip155:1:0x1234";
    let too_long = format!("chainpq:1:0x{}", "a".repeat(150));
    let missing_0x = format!("eip155:8453:{}", "24".repeat(20));
    let extra_colon = format!("eip155:8453:0x{}:1", "24".repeat(20));
    let zero_chain = format!("eip155:0:0x{}", "24".repeat(20));
    let uppercase_hex = format!("eip155:8453:0x{}", "AB".repeat(20));
    let non_hex = format!("eip155:8453:0x{}", "gg".repeat(20));
    let wrong_width = format!("eip155:8453:0x{}", "24".repeat(64));
    let zero_evm = format!("eip155:8453:0x{}", "00".repeat(20));
    let valid_base_text = format!("eip155:8453:0x{}", "24".repeat(20));
    let valid_pq_text = format!("chainpq:512001:0x{}", "42".repeat(64));

    // Act
    let short_res = Caip10AccountId::try_from_caip10_text(too_short);
    let long_res = Caip10AccountId::try_from_caip10_text(&too_long);
    let missing_0x_res = Caip10AccountId::try_from_caip10_text(&missing_0x);
    let extra_colon_res = Caip10AccountId::try_from_caip10_text(&extra_colon);
    let zero_chain_res = Caip10AccountId::try_from_caip10_text(&zero_chain);
    let uppercase_res = Caip10AccountId::try_from_caip10_text(&uppercase_hex);
    let non_hex_res = Caip10AccountId::try_from_caip10_text(&non_hex);
    let wrong_width_res = Caip10AccountId::try_from_caip10_text(&wrong_width);
    let zero_evm_res = Caip10AccountId::try_from_caip10_text(&zero_evm);
    let base_account =
        Caip10AccountId::try_from(valid_base_text.as_str()).expect("valid Base CAIP-10");
    let pq_account =
        Caip10AccountId::try_from(valid_pq_text.as_str()).expect("valid Chain_PQ CAIP-10");

    // Assert
    assert_eq!(
        short_res,
        Err(WalletDeclarationError::Caip10LengthOutOfBounds {
            min_bytes: MIN_CAIP10_ACCOUNT_ID_BYTES,
            max_bytes: MAX_CAIP10_ACCOUNT_ID_BYTES,
            actual_bytes: too_short.len(),
        })
    );
    assert_eq!(
        long_res,
        Err(WalletDeclarationError::Caip10LengthOutOfBounds {
            min_bytes: MIN_CAIP10_ACCOUNT_ID_BYTES,
            max_bytes: MAX_CAIP10_ACCOUNT_ID_BYTES,
            actual_bytes: too_long.len(),
        })
    );
    assert_eq!(
        missing_0x_res,
        Err(WalletDeclarationError::InvalidCaip10AccountSyntax {
            byte_length: missing_0x.len(),
        })
    );
    assert_eq!(
        extra_colon_res,
        Err(WalletDeclarationError::InvalidCaip10AccountSyntax {
            byte_length: extra_colon.len(),
        })
    );
    assert_eq!(
        zero_chain_res,
        Err(WalletDeclarationError::IntentAndVoucherForms(
            IntentAndVoucherFormsError::ZeroChainId
        ))
    );
    assert_eq!(
        uppercase_res,
        Err(WalletDeclarationError::InvalidCaip10AccountSyntax {
            byte_length: uppercase_hex.len(),
        })
    );
    assert_eq!(
        non_hex_res,
        Err(WalletDeclarationError::InvalidCaip10AccountSyntax {
            byte_length: non_hex.len(),
        })
    );
    assert_eq!(
        wrong_width_res,
        Err(WalletDeclarationError::InvalidCaip10AccountSyntax {
            byte_length: wrong_width.len(),
        })
    );
    assert_eq!(
        zero_evm_res,
        Err(WalletDeclarationError::DeploymentIdentity(
            DeploymentIdentityError::ZeroPrincipalId {
                form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
            }
        ))
    );
    assert_eq!(base_account.to_string(), valid_base_text);
    assert_eq!(
        base_account.principal_form(),
        PrincipalIdFormDescriptor::EvmBytes20
    );
    assert_eq!(
        pq_account.principal_form(),
        PrincipalIdFormDescriptor::ProtocolBytes64
    );
    assert!(base_account < pq_account);
    let expected_narrowed_base = Caip10AccountIdNarrowing::Eip155(build_eip155_caip10_account_id(
        Eip155Caip10AccountIdConstructorParamsOverrides::default(),
    ));
    let expected_narrowed_pq = Caip10AccountIdNarrowing::ChainPq(build_chain_pq_caip10_account_id(
        ChainPqCaip10AccountIdConstructorParamsOverrides::default(),
    ));
    let narrowed_base = base_account.clone().into_narrowing();
    let narrowed_pq = pq_account.clone().into_narrowing();
    assert!(narrowed_base < narrowed_pq);
    assert_eq!(narrowed_base, expected_narrowed_base);
    assert_eq!(narrowed_pq, expected_narrowed_pq);
    assert_eq!(Caip10AccountId::from_narrowed(narrowed_base), base_account);
    assert_eq!(Caip10AccountId::from_narrowed(narrowed_pq), pq_account);
} // caip10_parse_refuses_malformed_inputs_and_narrows_valid_accounts

/// Covers: IW-07, BS32, BRANCH-CALL-BOUNDS-DEADLINE-OR-CEILING-REFUSED, BRANCH-CALL-BOUNDS-RETRY-OR-BACKOFF-REFUSED, BRANCH-CALL-BOUNDS-VALID-AND-NAMESPACE-FLOOR, BRANCH-RAW-RPC-BYTES-EMPTY-OR-OVERSIZED-REFUSED, BRANCH-RAW-RPC-BYTES-ADMITTED
/// Contract: WalletCallBounds enforces deadline, RPC response ceiling, retry count, and ordered backoff bounds, enforces the 12 KiB Chain_PQ floor, and admits bounded non-empty RPC slices in place.
/// Arrange: out-of-range deadline/ceiling/retry/backoff constructor params plus valid Base-only and Chain_PQ-capable WalletCallBounds.
/// Act: invoke WalletCallBounds::try_new, admits_namespace_response_floor, and admit_raw_rpc_response_bytes.
/// Assert: invalid configs return exact typed errors, namespace floor distinguishes 256 vs 12_288 on ChainPq, and raw RPC bytes accept 1..=ceiling while refusing empty and ceiling+1.
#[test]
fn call_bounds_enforces_limits_namespace_floor_and_raw_rpc_admission() {
    // Arrange
    let bad_deadline =
        build_wallet_call_bounds_constructor_params(WalletCallBoundsConstructorParamsOverrides {
            signing_deadline_millis: Some(MIN_WALLET_SIGNING_DEADLINE_MILLIS - 1),
            ..WalletCallBoundsConstructorParamsOverrides::default()
        });
    let bad_ceiling =
        build_wallet_call_bounds_constructor_params(WalletCallBoundsConstructorParamsOverrides {
            max_rpc_response_bytes: Some(MAX_WALLET_RPC_RESPONSE_CEILING_BYTES + 1),
            ..WalletCallBoundsConstructorParamsOverrides::default()
        });
    let bad_retries =
        build_wallet_call_bounds_constructor_params(WalletCallBoundsConstructorParamsOverrides {
            max_transient_retries: Some(MAX_WALLET_TRANSIENT_RETRY_ATTEMPTS + 1),
            ..WalletCallBoundsConstructorParamsOverrides::default()
        });
    let unexpected_backoff =
        build_wallet_call_bounds_constructor_params(WalletCallBoundsConstructorParamsOverrides {
            signing_deadline_millis: Some(5_000),
            max_rpc_response_bytes: Some(512),
            max_transient_retries: Some(0),
            initial_backoff_millis: Some(Some(200)),
            max_backoff_millis: Some(None),
        });
    let missing_backoff =
        build_wallet_call_bounds_constructor_params(WalletCallBoundsConstructorParamsOverrides {
            signing_deadline_millis: Some(5_000),
            max_rpc_response_bytes: Some(512),
            max_transient_retries: Some(1),
            initial_backoff_millis: Some(None),
            max_backoff_millis: Some(None),
        });
    let bad_backoff_order =
        build_wallet_call_bounds_constructor_params(WalletCallBoundsConstructorParamsOverrides {
            signing_deadline_millis: Some(1_500),
            max_rpc_response_bytes: Some(512),
            max_transient_retries: Some(1),
            initial_backoff_millis: Some(Some(1_000)),
            max_backoff_millis: Some(Some(2_000)),
        });
    let small_bounds = build_wallet_call_bounds(WalletCallBoundsConstructorParamsOverrides {
        max_rpc_response_bytes: Some(MIN_WALLET_RPC_RESPONSE_CEILING_BYTES),
        max_transient_retries: Some(0),
        ..WalletCallBoundsConstructorParamsOverrides::default()
    });
    let pq_bounds = build_wallet_call_bounds(WalletCallBoundsConstructorParamsOverrides {
        max_rpc_response_bytes: Some(MIN_CHAIN_PQ_RPC_RESPONSE_CEILING_BYTES),
        ..WalletCallBoundsConstructorParamsOverrides::default()
    });
    let oversized_rpc =
        vec![
            0x7B_u8;
            usize::try_from(MIN_WALLET_RPC_RESPONSE_CEILING_BYTES).expect("u32 fits") + 1
        ];
    let ok_rpc = b"{\"result\":\"0x1234\"}";

    // Act
    let bad_deadline_res = WalletCallBounds::try_new(bad_deadline);
    let bad_ceiling_res = WalletCallBounds::try_new(bad_ceiling);
    let bad_retries_res = WalletCallBounds::try_new(bad_retries);
    let unexpected_backoff_res = WalletCallBounds::try_new(unexpected_backoff);
    let missing_backoff_res = WalletCallBounds::try_new(missing_backoff);
    let bad_backoff_order_res = WalletCallBounds::try_new(bad_backoff_order);
    let empty_rpc_res = small_bounds.admit_raw_rpc_response_bytes(&[]);
    let oversized_rpc_res = small_bounds.admit_raw_rpc_response_bytes(&oversized_rpc);
    let ok_rpc_res = small_bounds.admit_raw_rpc_response_bytes(ok_rpc);

    // Assert
    assert_eq!(
        bad_deadline_res,
        Err(WalletDeclarationError::SigningDeadlineOutOfBounds {
            min_millis: MIN_WALLET_SIGNING_DEADLINE_MILLIS,
            max_millis: MAX_WALLET_SIGNING_DEADLINE_MILLIS,
            actual_millis: MIN_WALLET_SIGNING_DEADLINE_MILLIS - 1,
        })
    );
    assert_eq!(
        bad_ceiling_res,
        Err(WalletDeclarationError::RpcResponseCeilingOutOfBounds {
            min_bytes: MIN_WALLET_RPC_RESPONSE_CEILING_BYTES,
            max_bytes: MAX_WALLET_RPC_RESPONSE_CEILING_BYTES,
            actual_bytes: MAX_WALLET_RPC_RESPONSE_CEILING_BYTES + 1,
        })
    );
    assert_eq!(
        bad_retries_res,
        Err(
            WalletDeclarationError::TransientRetryAttemptsExceedMaximum {
                max_attempts: MAX_WALLET_TRANSIENT_RETRY_ATTEMPTS,
                actual_attempts: MAX_WALLET_TRANSIENT_RETRY_ATTEMPTS + 1,
            }
        )
    );
    assert_eq!(
        unexpected_backoff_res,
        Err(WalletDeclarationError::UnexpectedBackoffWithoutRetries)
    );
    assert_eq!(
        missing_backoff_res,
        Err(WalletDeclarationError::MissingBackoffForRetries)
    );
    assert_eq!(
        bad_backoff_order_res,
        Err(WalletDeclarationError::RetryBackoffOutOfBounds {
            min_millis: MIN_WALLET_RETRY_BACKOFF_MILLIS,
            max_millis: MAX_WALLET_RETRY_BACKOFF_MILLIS,
            initial_millis: 1_000,
            max_backoff_millis: 2_000,
            deadline_millis: 1_500,
        })
    );
    assert!(small_bounds.admits_namespace_response_floor(Caip2ChainNamespace::Eip155));
    assert!(!small_bounds.admits_namespace_response_floor(Caip2ChainNamespace::ChainPq));
    assert!(pq_bounds.admits_namespace_response_floor(Caip2ChainNamespace::ChainPq));
    assert_eq!(
        empty_rpc_res,
        Err(WalletDeclarationError::EmptyWalletRpcResponse)
    );
    assert_eq!(
        oversized_rpc_res,
        Err(WalletDeclarationError::WalletRpcResponseExceedsCeiling {
            ceiling_bytes: MIN_WALLET_RPC_RESPONSE_CEILING_BYTES,
            actual_bytes: oversized_rpc.len(),
        })
    );
    assert_eq!(ok_rpc_res, Ok(ok_rpc.as_slice()));
} // call_bounds_enforces_limits_namespace_floor_and_raw_rpc_admission
