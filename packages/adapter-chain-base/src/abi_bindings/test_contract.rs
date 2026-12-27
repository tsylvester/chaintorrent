//! Unit tests covering `encode_base_contract_call` and `decode_base_contract_return` branches and requirements.

use std::error::Error;

use canonical_codec::evm_abi::EVM_ABI_WORD_BYTES;
use canonical_codec::field_frame::CanonicalCodecError;
use protocol_products::compatibility_suite::MAX_LOCATORS_PER_SWARM_OBJECT;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdConstructorParamsOverrides,
    EntitlementIdConstructorParamsOverrides, PrincipalId, PrincipalIdConstructorParams,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64PrincipalView, build_deployment_id, build_entitlement_id, build_principal_id,
};
use protocol_products::swarm_locators::{
    SwarmLocatorProductConstructorParamsOverrides, build_swarm_locator_product,
};

use super::mock_proptest::encode_decoded_contract_return_for_fixture;
use super::{
    BaseAbiBindingError, BaseAbiDecodeDepsOverrides, BaseAbiDecodeParamsOverrides,
    BaseAbiDecodePayloadOverrides, BaseAbiEncodeDepsOverrides, BaseAbiEncodeParamsOverrides,
    BaseAbiEncodePayload, BaseAbiFunctionKind, BaseAbiProductErrorKind,
    BaseAuthorizationBatchItemOverrides, BaseAuthorizationBatchPageOverrides,
    BaseDeploymentViewOverrides, BaseEntitlementStateViewOverrides, DecodedBaseContractReturn,
    EVM_FUNCTION_SELECTOR_BYTES, MAX_ABI_CALLDATA_BYTES, MAX_ABI_RETURN_BYTES,
    MAX_AUTHORIZATION_BATCH_PAGE_SIZE, build_base_abi_decode_deps, build_base_abi_decode_params,
    build_base_abi_decode_payload, build_base_abi_encode_deps, build_base_abi_encode_params,
    build_base_abi_encode_payload_for_function, build_base_authorization_batch_item,
    build_base_authorization_batch_page, build_base_deployment_view,
    build_base_entitlement_state_view, decode_base_contract_return, encode_base_contract_call,
};

/// Covers: XA-01@v2, CR-09@v4, LC-01, LC-03, FF-04, R10, LC-11, CD-03, LI-01, LC08, R-14, S23, BS20, BS36, BRANCH-ENCODE-CALL-SUCCESS
/// Contract: encode_base_contract_call encodes all 16 BaseAbiFunctionKind entrypoints with 4-byte selector prefix and 32-byte word-aligned canonical ABI arguments within max_calldata_bytes.
/// Arrange: encode deps, standard max_calldata_bytes params, and valid payloads for every variant in BaseAbiFunctionKind::ALL.
/// Act: invoke encode_base_contract_call for each of the 16 functions.
/// Assert: every call returns Ok with matching contract, function, selector prefix, and 32-byte-aligned argument body.
#[test]
fn encode_contract_call_succeeds_for_all_sixteen_functions() {
    // Arrange
    let deps = build_base_abi_encode_deps(BaseAbiEncodeDepsOverrides::default());
    let functions = BaseAbiFunctionKind::ALL;

    // Act
    let mut encoded_calls = Vec::new();
    for function in functions {
        let params = build_base_abi_encode_params(BaseAbiEncodeParamsOverrides {
            function: Some(function),
            max_calldata_bytes: Some(MAX_ABI_CALLDATA_BYTES),
        });
        let payload = build_base_abi_encode_payload_for_function(function);
        encoded_calls.push((function, encode_base_contract_call(&deps, params, payload)));
    }

    // Assert
    for (function, outcome) in encoded_calls {
        let Ok(call) = outcome else {
            panic!("expected Ok for {}", function.name());
        };
        assert_eq!(call.contract, function.contract());
        assert_eq!(call.function, function);
        assert_eq!(call.selector, function.selector());
        assert!(call.calldata.starts_with(&function.selector()));
        let arg_len = call
            .calldata
            .len()
            .saturating_sub(EVM_FUNCTION_SELECTOR_BYTES);
        assert!(arg_len >= EVM_ABI_WORD_BYTES);
        assert_eq!(arg_len.checked_rem(EVM_ABI_WORD_BYTES), Some(0));
    }
}

/// Covers: XA-01@v2, BRANCH-ENCODE-CALL-INVALID-CEILING-OR-VARIANT-MISMATCH
/// Contract: encode_base_contract_call refuses max_calldata_bytes outside 4..=MAX_ABI_CALLDATA_BYTES and refuses function/payload variant mismatches.
/// Arrange: encode deps, out-of-range ceilings (3 and MAX_ABI_CALLDATA_BYTES + 1), and a mismatched function/payload pair.
/// Act: invoke encode_base_contract_call on each invalid input.
/// Assert: returns exact whole-error InvalidCeilingParam or SelectorOrVariantMismatch.
#[test]
fn encode_contract_call_refuses_invalid_ceiling_and_variant_mismatch() {
    // Arrange
    let deps = build_base_abi_encode_deps(BaseAbiEncodeDepsOverrides::default());
    let low_ceiling = build_base_abi_encode_params(BaseAbiEncodeParamsOverrides {
        function: Some(BaseAbiFunctionKind::ReadDeploymentView),
        max_calldata_bytes: Some(3),
    });
    let high_ceiling = build_base_abi_encode_params(BaseAbiEncodeParamsOverrides {
        function: Some(BaseAbiFunctionKind::ReadDeploymentView),
        max_calldata_bytes: Some(MAX_ABI_CALLDATA_BYTES.saturating_add(1)),
    });
    let valid_params = build_base_abi_encode_params(BaseAbiEncodeParamsOverrides {
        function: Some(BaseAbiFunctionKind::ReadDeploymentView),
        max_calldata_bytes: None,
    });
    let valid_payload =
        build_base_abi_encode_payload_for_function(BaseAbiFunctionKind::ReadDeploymentView);
    let mismatched_payload =
        build_base_abi_encode_payload_for_function(BaseAbiFunctionKind::VerifyP256Attestation);

    // Act
    let low_err = encode_base_contract_call(&deps, low_ceiling, valid_payload.clone());
    let high_err = encode_base_contract_call(&deps, high_ceiling, valid_payload);
    let mismatch_err = encode_base_contract_call(&deps, valid_params, mismatched_payload);

    // Assert
    assert_eq!(
        low_err,
        Err(BaseAbiBindingError::InvalidCeilingParam {
            actual: 3,
            max_allowed: MAX_ABI_CALLDATA_BYTES,
        })
    );
    assert_eq!(
        high_err,
        Err(BaseAbiBindingError::InvalidCeilingParam {
            actual: MAX_ABI_CALLDATA_BYTES.saturating_add(1),
            max_allowed: MAX_ABI_CALLDATA_BYTES,
        })
    );
    assert_eq!(
        mismatch_err,
        Err(BaseAbiBindingError::SelectorOrVariantMismatch {
            expected_function: BaseAbiFunctionKind::ReadDeploymentView,
            payload_byte_length: 0,
        })
    );
}

/// Covers: LC-11, BRANCH-ENCODE-CALL-DIRECT-TRANSFER-REFUSAL
/// Contract: encode_base_contract_call refuses direct entitlement transfer requests before ABI framing.
/// Arrange: ReadEntitlementState payload with direct_transfer_requested == true.
/// Act: call encode_base_contract_call.
/// Assert: returns Err(BaseAbiBindingError::DirectEntitlementTransferDisabled { payload_byte_length: 0 }).
#[test]
fn encode_contract_call_refuses_direct_entitlement_transfer() {
    // Arrange
    let deps = build_base_abi_encode_deps(BaseAbiEncodeDepsOverrides::default());
    let params = build_base_abi_encode_params(BaseAbiEncodeParamsOverrides {
        function: Some(BaseAbiFunctionKind::ReadEntitlementState),
        max_calldata_bytes: None,
    });
    let payload = BaseAbiEncodePayload::ReadEntitlementState {
        entitlement_id: build_entitlement_id(EntitlementIdConstructorParamsOverrides::default()),
        direct_transfer_requested: true,
    };

    // Act
    let outcome = encode_base_contract_call(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(BaseAbiBindingError::DirectEntitlementTransferDisabled {
            payload_byte_length: 0,
        })
    );
}

/// Covers: BS36, LI-01, BS20, R-14, BRANCH-ENCODE-CALL-PAGINATION-OR-PRODUCT-INVARIANT-REFUSAL
/// Contract: encode_base_contract_call refuses zero or oversized BS36 page sizes, empty or oversized BS20 locator lists, and non-EvmBytes20 principals on R-14 calls.
/// Arrange: EvaluateAuthorizationBatch with page_size 0 and 129, RegisterDeployment with empty locators and 9 locators, and ResolveAdapterBinding with ProtocolBytes64 principal.
/// Act: invoke encode_base_contract_call on each invalid payload.
/// Assert: returns exact OutOfRangePaginationOrWord, MissingMandatoryContentTermsOrLocator, or ProductReceipt.
#[test]
fn encode_contract_call_refuses_pagination_locator_and_principal_violations() {
    // Arrange
    let deps = build_base_abi_encode_deps(BaseAbiEncodeDepsOverrides::default());
    let batch_params = build_base_abi_encode_params(BaseAbiEncodeParamsOverrides {
        function: Some(BaseAbiFunctionKind::EvaluateAuthorizationBatch),
        max_calldata_bytes: None,
    });
    let holder = build_principal_id(PrincipalIdConstructorParamsOverrides::default());
    let zero_page = BaseAbiEncodePayload::EvaluateAuthorizationBatch {
        holder: holder.clone(),
        start_cursor: 0,
        page_size: 0,
    };
    let over_page = BaseAbiEncodePayload::EvaluateAuthorizationBatch {
        holder,
        start_cursor: 0,
        page_size: 129,
    };
    let reg_params = build_base_abi_encode_params(BaseAbiEncodeParamsOverrides {
        function: Some(BaseAbiFunctionKind::RegisterDeployment),
        max_calldata_bytes: None,
    });
    let base_view = build_base_deployment_view(BaseDeploymentViewOverrides::default());
    let publisher = build_principal_id(PrincipalIdConstructorParamsOverrides::default());
    let loc = build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides::default());
    let empty_locators = BaseAbiEncodePayload::RegisterDeployment {
        deployment_id: base_view.deployment_id.clone(),
        publisher: publisher.clone(),
        pricing_code: base_view.pricing_code,
        content_terms: base_view.content_terms.clone(),
        piece_geometry: base_view.piece_geometry.clone(),
        ciphertext_root: base_view.ciphertext_root,
        locators: Vec::new(),
        compatibility_statement: base_view.compatibility_statement.clone(),
    };
    let too_many_locators = BaseAbiEncodePayload::RegisterDeployment {
        deployment_id: base_view.deployment_id,
        publisher,
        pricing_code: base_view.pricing_code,
        content_terms: base_view.content_terms,
        piece_geometry: base_view.piece_geometry,
        ciphertext_root: base_view.ciphertext_root,
        locators: vec![loc; MAX_LOCATORS_PER_SWARM_OBJECT.saturating_add(1)],
        compatibility_statement: base_view.compatibility_statement,
    };
    let pq_principal = match PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
        view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
            bytes: [0x22_u8; BYTES64_IDENTIFIER_BYTES],
        }),
    }) {
        Ok(p) => p,
        Err(_) => unreachable!(),
    };
    let resolve_params = build_base_abi_encode_params(BaseAbiEncodeParamsOverrides {
        function: Some(BaseAbiFunctionKind::ResolveAdapterBinding),
        max_calldata_bytes: None,
    });
    let bad_resolve = BaseAbiEncodePayload::ResolveAdapterBinding {
        adapter_registry: pq_principal,
        deployment_id: build_deployment_id(DeploymentIdConstructorParamsOverrides::default()),
    };

    // Act
    let zero_err = encode_base_contract_call(&deps, batch_params, zero_page);
    let over_err = encode_base_contract_call(&deps, batch_params, over_page);
    let empty_loc_err = encode_base_contract_call(&deps, reg_params, empty_locators);
    let over_loc_err = encode_base_contract_call(&deps, reg_params, too_many_locators);
    let bad_principal_err = encode_base_contract_call(&deps, resolve_params, bad_resolve);

    // Assert
    assert_eq!(
        zero_err,
        Err(BaseAbiBindingError::OutOfRangePaginationOrWord {
            actual_value: 0,
            max_allowed: u64::try_from(MAX_AUTHORIZATION_BATCH_PAGE_SIZE).unwrap_or(128),
            payload_byte_length: 0,
        })
    );
    assert_eq!(
        over_err,
        Err(BaseAbiBindingError::OutOfRangePaginationOrWord {
            actual_value: 129,
            max_allowed: u64::try_from(MAX_AUTHORIZATION_BATCH_PAGE_SIZE).unwrap_or(128),
            payload_byte_length: 0,
        })
    );
    assert_eq!(
        empty_loc_err,
        Err(BaseAbiBindingError::MissingMandatoryContentTermsOrLocator {
            payload_byte_length: 0,
        })
    );
    assert_eq!(
        over_loc_err,
        Err(BaseAbiBindingError::MissingMandatoryContentTermsOrLocator {
            payload_byte_length: 0,
        })
    );
    assert_eq!(
        bad_principal_err,
        Err(BaseAbiBindingError::ProductReceipt {
            payload_byte_length: 0,
            kind: BaseAbiProductErrorKind::DeploymentIdentity,
        })
    );
}

/// Covers: XA-01@v2, BRANCH-ENCODE-CALL-CODEC-OR-CEILING-REFUSAL
/// Contract: encode_base_contract_call refuses encoded calldata exceeding the caller's max_calldata_bytes ceiling.
/// Arrange: ReadDeploymentView payload (requires 68 bytes = 4 + 64) with max_calldata_bytes == 36.
/// Act: invoke encode_base_contract_call.
/// Assert: returns Err(BaseAbiBindingError::PayloadExceedsCeiling { actual_bytes: 68, max_bytes: 36 }).
#[test]
fn encode_contract_call_refuses_calldata_exceeding_caller_ceiling() {
    // Arrange
    let deps = build_base_abi_encode_deps(BaseAbiEncodeDepsOverrides::default());
    let params = build_base_abi_encode_params(BaseAbiEncodeParamsOverrides {
        function: Some(BaseAbiFunctionKind::ReadDeploymentView),
        max_calldata_bytes: Some(36),
    });
    let payload =
        build_base_abi_encode_payload_for_function(BaseAbiFunctionKind::ReadDeploymentView);

    // Act
    let outcome = encode_base_contract_call(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(BaseAbiBindingError::PayloadExceedsCeiling {
            actual_bytes: 68,
            max_bytes: 36,
        })
    );
}

/// Covers: XA-01@v2, BRANCH-DECODE-RETURN-INVALID-CEILING-OR-OVERSIZED, BRANCH-DECODE-RETURN-TRUNCATED-OR-NON-CANONICAL-ABI
/// Contract: decode_base_contract_return enforces pre-parse ceiling bounds, refuses empty/misaligned payloads, and propagates CanonicalCodecError with lossless Error::source.
/// Arrange: decode deps, out-of-range ceilings (16 and MAX_ABI_RETURN_BYTES + 1), oversized payload, empty payload, misaligned 31-byte payload, and non-canonical bool word.
/// Act: invoke decode_base_contract_return on each invalid input.
/// Assert: returns exact InvalidCeilingParam, PayloadExceedsCeiling, TruncatedOrMisalignedPayload, or CanonicalCodec with downcastable CanonicalCodecError source.
#[test]
fn decode_contract_return_refuses_ceilings_misalignment_and_non_canonical_abi() {
    // Arrange
    let deps = build_base_abi_decode_deps(BaseAbiDecodeDepsOverrides::default());
    let low_params = build_base_abi_decode_params(BaseAbiDecodeParamsOverrides {
        function: Some(BaseAbiFunctionKind::VerifyP256Attestation),
        max_return_bytes: Some(16),
    });
    let high_params = build_base_abi_decode_params(BaseAbiDecodeParamsOverrides {
        function: Some(BaseAbiFunctionKind::VerifyP256Attestation),
        max_return_bytes: Some(MAX_ABI_RETURN_BYTES.saturating_add(1)),
    });
    let tight_params = build_base_abi_decode_params(BaseAbiDecodeParamsOverrides {
        function: Some(BaseAbiFunctionKind::VerifyP256Attestation),
        max_return_bytes: Some(32),
    });
    let valid_payload = build_base_abi_decode_payload(BaseAbiDecodePayloadOverrides::default());
    let oversized_payload = build_base_abi_decode_payload(BaseAbiDecodePayloadOverrides {
        raw_return_bytes: Some(vec![0_u8; 64]),
    });
    let empty_payload = build_base_abi_decode_payload(BaseAbiDecodePayloadOverrides {
        raw_return_bytes: Some(Vec::new()),
    });
    let misaligned_payload = build_base_abi_decode_payload(BaseAbiDecodePayloadOverrides {
        raw_return_bytes: Some(vec![0_u8; 31]),
    });
    let mut bad_bool = vec![0_u8; 32];
    bad_bool[31] = 2_u8;
    let non_canonical_payload = build_base_abi_decode_payload(BaseAbiDecodePayloadOverrides {
        raw_return_bytes: Some(bad_bool),
    });

    // Act
    let low_err = decode_base_contract_return(&deps, low_params, valid_payload.clone());
    let high_err = decode_base_contract_return(&deps, high_params, valid_payload);
    let oversized_err = decode_base_contract_return(&deps, tight_params, oversized_payload);
    let empty_err = decode_base_contract_return(&deps, tight_params, empty_payload);
    let misaligned_err = decode_base_contract_return(&deps, tight_params, misaligned_payload);
    let non_canon_err = decode_base_contract_return(&deps, tight_params, non_canonical_payload);

    // Assert
    assert_eq!(
        low_err,
        Err(BaseAbiBindingError::InvalidCeilingParam {
            actual: 16,
            max_allowed: MAX_ABI_RETURN_BYTES,
        })
    );
    assert_eq!(
        high_err,
        Err(BaseAbiBindingError::InvalidCeilingParam {
            actual: MAX_ABI_RETURN_BYTES.saturating_add(1),
            max_allowed: MAX_ABI_RETURN_BYTES,
        })
    );
    assert_eq!(
        oversized_err,
        Err(BaseAbiBindingError::PayloadExceedsCeiling {
            actual_bytes: 64,
            max_bytes: 32,
        })
    );
    assert_eq!(
        empty_err,
        Err(BaseAbiBindingError::TruncatedOrMisalignedPayload {
            needed_bytes: EVM_ABI_WORD_BYTES,
            actual_bytes: 0,
        })
    );
    assert_eq!(
        misaligned_err,
        Err(BaseAbiBindingError::TruncatedOrMisalignedPayload {
            needed_bytes: EVM_ABI_WORD_BYTES,
            actual_bytes: 31,
        })
    );
    let Err(ref codec_err) = non_canon_err else {
        panic!("expected CanonicalCodec error");
    };
    assert!(matches!(
        codec_err,
        BaseAbiBindingError::CanonicalCodec {
            payload_byte_length: 32,
            ..
        }
    ));
    assert!(
        codec_err
            .source()
            .and_then(|s| s.downcast_ref::<CanonicalCodecError>())
            .is_some()
    );
}

/// Covers: LC-03, S23, BS36, LC-11, FF-04, R-14, LC-01, LI-01, BS20, BRANCH-DECODE-RETURN-PRICING-OR-PAGINATION-OUT-OF-RANGE, BRANCH-DECODE-RETURN-PRODUCT-RECEIPT-OR-INVARIANT-REFUSAL
/// Contract: decode_base_contract_return refuses disallowed Stage-1 pricing codes, oversized BS36 pages, enabled direct transfers on LC-11, and zero DeploymentId/PrincipalId/pq_key_commitment receipts.
/// Arrange: encoded ReadDeploymentView with pricing_code 3, EvaluateAuthorizationBatch with 129 items, ReadEntitlementState with direct_transfer_disabled == false, and ReadDeploymentView with all-zero DeploymentId.
/// Act: invoke decode_base_contract_return on each tampered return payload.
/// Assert: returns exact DisallowedStageOnePricingPolicy, OutOfRangePaginationOrWord, DirectEntitlementTransferDisabled, and ProductReceipt.
#[test]
fn decode_contract_return_refuses_pricing_pagination_lc11_and_product_receipt_violations() {
    // Arrange
    let deps = build_base_abi_decode_deps(BaseAbiDecodeDepsOverrides::default());
    let mut bad_pricing_bytes =
        encode_decoded_contract_return_for_fixture(&DecodedBaseContractReturn::DeploymentView(
            build_base_deployment_view(BaseDeploymentViewOverrides::default()),
        ));
    let pricing_len = bad_pricing_bytes.len();
    bad_pricing_bytes[95] = 3_u8;

    let mut zero_deploy_bytes =
        encode_decoded_contract_return_for_fixture(&DecodedBaseContractReturn::DeploymentView(
            build_base_deployment_view(BaseDeploymentViewOverrides::default()),
        ));
    let zero_deploy_len = zero_deploy_bytes.len();
    zero_deploy_bytes[0..64].fill(0_u8);

    let bad_entitlement_bytes = encode_decoded_contract_return_for_fixture(
        &DecodedBaseContractReturn::EntitlementStateView(build_base_entitlement_state_view(
            BaseEntitlementStateViewOverrides {
                direct_transfer_disabled: Some(false),
                ..BaseEntitlementStateViewOverrides::default()
            },
        )),
    );
    let bad_entitlement_len = bad_entitlement_bytes.len();

    let item = build_base_authorization_batch_item(BaseAuthorizationBatchItemOverrides::default());
    let oversized_page_bytes = encode_decoded_contract_return_for_fixture(
        &DecodedBaseContractReturn::AuthorizationBatchPage(build_base_authorization_batch_page(
            BaseAuthorizationBatchPageOverrides {
                items: Some(vec![
                    item;
                    MAX_AUTHORIZATION_BATCH_PAGE_SIZE.saturating_add(1)
                ]),
                next_cursor: Some(None),
            },
        )),
    );
    let oversized_page_len = oversized_page_bytes.len();

    // Act
    let pricing_err = decode_base_contract_return(
        &deps,
        build_base_abi_decode_params(BaseAbiDecodeParamsOverrides {
            function: Some(BaseAbiFunctionKind::ReadDeploymentView),
            max_return_bytes: None,
        }),
        build_base_abi_decode_payload(BaseAbiDecodePayloadOverrides {
            raw_return_bytes: Some(bad_pricing_bytes),
        }),
    );
    let zero_deploy_err = decode_base_contract_return(
        &deps,
        build_base_abi_decode_params(BaseAbiDecodeParamsOverrides {
            function: Some(BaseAbiFunctionKind::ReadDeploymentView),
            max_return_bytes: None,
        }),
        build_base_abi_decode_payload(BaseAbiDecodePayloadOverrides {
            raw_return_bytes: Some(zero_deploy_bytes),
        }),
    );
    let lc11_err = decode_base_contract_return(
        &deps,
        build_base_abi_decode_params(BaseAbiDecodeParamsOverrides {
            function: Some(BaseAbiFunctionKind::ReadEntitlementState),
            max_return_bytes: None,
        }),
        build_base_abi_decode_payload(BaseAbiDecodePayloadOverrides {
            raw_return_bytes: Some(bad_entitlement_bytes),
        }),
    );
    let page_err = decode_base_contract_return(
        &deps,
        build_base_abi_decode_params(BaseAbiDecodeParamsOverrides {
            function: Some(BaseAbiFunctionKind::EvaluateAuthorizationBatch),
            max_return_bytes: None,
        }),
        build_base_abi_decode_payload(BaseAbiDecodePayloadOverrides {
            raw_return_bytes: Some(oversized_page_bytes),
        }),
    );

    // Assert
    assert_eq!(
        pricing_err,
        Err(BaseAbiBindingError::DisallowedStageOnePricingPolicy {
            raw_code: 3,
            payload_byte_length: pricing_len,
        })
    );
    assert_eq!(
        zero_deploy_err,
        Err(BaseAbiBindingError::ProductReceipt {
            payload_byte_length: zero_deploy_len,
            kind: BaseAbiProductErrorKind::DeploymentIdentity,
        })
    );
    assert_eq!(
        lc11_err,
        Err(BaseAbiBindingError::DirectEntitlementTransferDisabled {
            payload_byte_length: bad_entitlement_len,
        })
    );
    assert_eq!(
        page_err,
        Err(BaseAbiBindingError::OutOfRangePaginationOrWord {
            actual_value: 129,
            max_allowed: 128,
            payload_byte_length: oversized_page_len,
        })
    );
}
