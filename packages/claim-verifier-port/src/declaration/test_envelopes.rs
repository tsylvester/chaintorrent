//! Unit tests for execution context and request/query input envelopes with pre-effect single-use move recovery.

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
    PrincipalIdView, ProtocolBytes64PrincipalViewOverrides, build_principal_id,
    build_protocol_bytes64_principal_view,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, ClaimProofClassIdentifier,
    ClaimVoucherFormDescriptor, build_caip2_chain_id,
};
use protocol_products::key_commitment::{
    TlsProfileDescriptorConstructorParamsOverrides, TlsProfileDescriptorFormDescriptor,
    build_tls_profile_descriptor,
};

use super::interface::{
    MAX_COVERED_ESCROW_RECORDS, MAX_VERIFIER_KEYS_PER_QUERY, MIN_COVERED_ESCROW_RECORDS,
    MIN_VERIFIER_KEYS_PER_QUERY,
};
use super::interface_envelopes::{
    ClaimVerifierCallContext, ClaimVoucherRequestInput, VerifierKeyQueryInput,
};
use super::interface_error::ClaimVerifierDeclarationError;
use super::mock::{
    ClaimVerifierUpstreamTargetConstructorParamsOverrides,
    build_claim_verifier_upstream_target_descriptor, default_proof_material_form,
};
use super::mock_envelopes::{
    ClaimVerifierCallContextConstructorParamsOverrides,
    ClaimVoucherRequestInputConstructorParamsOverrides, ClaimVoucherRequestInputErrorOverrides,
    VerifierKeyQueryInputConstructorParamsOverrides,
    build_claim_verifier_call_context_constructor_params,
    build_claim_voucher_request_input_constructor_params, build_claim_voucher_request_input_error,
    build_verifier_key_query_input_constructor_params,
};
use super::mock_forms::{
    VerifierKeyQueryInputFormOverrides, VoucherRequestInputFormOverrides,
    build_verifier_key_query_input_form, build_voucher_request_input_form,
};

/// Covers: PC-03, BRANCH-CALL-CONTEXT-ZERO-TIMESTAMP, BRANCH-CALL-CONTEXT-VALID
/// Contract: ClaimVerifierCallContext refuses zero call_timestamp_unix_seconds and admits positive timestamps alongside ExecutionStageIdempotencyKey.
/// Arrange: zero-timestamp and positive-timestamp ClaimVerifierCallContextConstructorParams.
/// Act: invoke ClaimVerifierCallContext::try_new on both parameter values.
/// Assert: zero returns ZeroCallTimestamp; positive succeeds and preserves idempotency_key and timestamp.
#[test]
fn call_context_refuses_zero_timestamp_and_admits_positive_timestamp() {
    // Arrange
    let zero_params = build_claim_verifier_call_context_constructor_params(
        ClaimVerifierCallContextConstructorParamsOverrides {
            call_timestamp_unix_seconds: Some(0),
            ..Default::default()
        },
    );
    let valid_params = build_claim_verifier_call_context_constructor_params(
        ClaimVerifierCallContextConstructorParamsOverrides {
            call_timestamp_unix_seconds: Some(1_700_000_042),
            ..Default::default()
        },
    );

    // Act
    let zero_res = ClaimVerifierCallContext::try_new(zero_params);
    let valid = ClaimVerifierCallContext::try_new(valid_params).expect("positive timestamp");

    // Assert
    assert_eq!(
        zero_res,
        Err(ClaimVerifierDeclarationError::ZeroCallTimestamp)
    );
    assert_eq!(valid.call_timestamp_unix_seconds(), 1_700_000_042);
    assert_eq!(valid.idempotency_key(), valid_params.idempotency_key);
} // call_context_refuses_zero_timestamp_and_admits_positive_timestamp

/// Covers: PC-04, PC-06, XA-11, BRANCH-REQUEST-INPUT-FORM-OR-IDENTITY-REFUSAL, BRANCH-REQUEST-INPUT-VALID
/// Contract: ClaimVoucherRequestInput refuses form/identity/TLS/proof/record violations while returning unconsumed SingleUseWrapper by move, and admits valid requests.
/// Arrange: table of request-input refusals covering form coherence, bounds, namespace, principal, identity, commitment, proof class, TLS, proof material, and record ceiling plus valid request params.
/// Act: invoke ClaimVoucherRequestInput::try_new on every refusal and construct a valid request.
/// Assert: every refusal matches whole-error equality and recovers the exact intact SingleUseWrapper by constant-time equality; valid request exposes accessors and into_parts.
#[test]
fn voucher_request_input_refuses_violations_with_move_recovery_and_admits_valid() {
    // Arrange
    let webpki_tls = build_tls_profile_descriptor(TlsProfileDescriptorConstructorParamsOverrides {
        form_descriptor: Some(TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint),
        view: None,
    });
    let pq_chain = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::ChainPq),
        chain_id: Some(512_001),
    });
    let pq_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: Some(PrincipalIdView::ProtocolBytes64(
            build_protocol_bytes64_principal_view(ProtocolBytes64PrincipalViewOverrides::default()),
        )),
    });
    let scoped_proof_form = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 32,
        },
    };
    let other_proof_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 16,
        },
    };
    let default_params = build_claim_voucher_request_input_constructor_params(
        ClaimVoucherRequestInputConstructorParamsOverrides::default(),
    );
    let same_principal = default_params.registry_contract.clone();
    let refusal_cases = [
        (
            "voucher_ns_mismatch",
            build_claim_voucher_request_input_constructor_params(
                ClaimVoucherRequestInputConstructorParamsOverrides {
                    input_form: Some(build_voucher_request_input_form(
                        VoucherRequestInputFormOverrides {
                            caip2_namespace: Some(Caip2ChainNamespace::ChainPq),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::VoucherFormNamespaceMismatch {
                voucher_form: ClaimVoucherFormDescriptor::BaseDualSigned,
                namespace: Caip2ChainNamespace::ChainPq,
            },
        ),
        (
            "voucher_principal_mismatch",
            build_claim_voucher_request_input_constructor_params(
                ClaimVoucherRequestInputConstructorParamsOverrides {
                    input_form: Some(build_voucher_request_input_form(
                        VoucherRequestInputFormOverrides {
                            principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::VoucherFormPrincipalMismatch {
                voucher_form: ClaimVoucherFormDescriptor::BaseDualSigned,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
        ),
        (
            "form_max_records_zero",
            build_claim_voucher_request_input_constructor_params(
                ClaimVoucherRequestInputConstructorParamsOverrides {
                    input_form: Some(build_voucher_request_input_form(
                        VoucherRequestInputFormOverrides {
                            max_covered_records: Some(0),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::CoveredRecordCountOutOfBounds {
                actual_count: 0,
                min_count: MIN_COVERED_ESCROW_RECORDS,
                max_count: MAX_COVERED_ESCROW_RECORDS,
            },
        ),
        (
            "invalid_scoped_proof_form",
            build_claim_voucher_request_input_constructor_params(
                ClaimVoucherRequestInputConstructorParamsOverrides {
                    input_form: Some(build_voucher_request_input_form(
                        VoucherRequestInputFormOverrides {
                            proof_material_form: Some(scoped_proof_form),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::InvalidProofMaterialForm {
                form_descriptor: scoped_proof_form,
            },
        ),
        (
            "chain_ns_mismatch",
            build_claim_voucher_request_input_constructor_params(
                ClaimVoucherRequestInputConstructorParamsOverrides {
                    chain_id: Some(pq_chain),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::Caip2NamespaceMismatch {
                expected_namespace: Caip2ChainNamespace::Eip155,
                actual_namespace: Caip2ChainNamespace::ChainPq,
            },
        ),
        (
            "registry_principal_mismatch",
            build_claim_voucher_request_input_constructor_params(
                ClaimVoucherRequestInputConstructorParamsOverrides {
                    registry_contract: Some(pq_principal),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::PrincipalFormMismatch {
                expected_form: PrincipalIdFormDescriptor::EvmBytes20,
                actual_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
        ),
        (
            "claimant_matches_registry",
            build_claim_voucher_request_input_constructor_params(
                ClaimVoucherRequestInputConstructorParamsOverrides {
                    claimant_identity: Some(same_principal),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::ClaimantMatchesRegistryContract,
        ),
        (
            "zero_claimant_pq_commitment",
            build_claim_voucher_request_input_constructor_params(
                ClaimVoucherRequestInputConstructorParamsOverrides {
                    claimant_pq_commitment: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::ZeroClaimantPqCommitment,
        ),
        (
            "proof_class_mismatch",
            build_claim_voucher_request_input_constructor_params(
                ClaimVoucherRequestInputConstructorParamsOverrides {
                    proof_class: Some(ClaimProofClassIdentifier::MaintainerOauth),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::ProofClassMismatch {
                expected_class: ClaimProofClassIdentifier::Provenance,
                actual_class: ClaimProofClassIdentifier::MaintainerOauth,
            },
        ),
        (
            "tls_profile_mismatch",
            build_claim_voucher_request_input_constructor_params(
                ClaimVoucherRequestInputConstructorParamsOverrides {
                    tls_profile: Some(webpki_tls),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::TlsProfileFormMismatch {
                expected_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
                actual_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
            },
        ),
        (
            "proof_material_form_mismatch",
            build_claim_voucher_request_input_constructor_params(
                ClaimVoucherRequestInputConstructorParamsOverrides {
                    input_form: Some(build_voucher_request_input_form(
                        VoucherRequestInputFormOverrides {
                            proof_material_form: Some(other_proof_form),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::ProofMaterialFormMismatch {
                expected_form: other_proof_form,
                actual_form: default_proof_material_form(),
            },
        ),
        (
            "upstream_exceeds_form_max",
            build_claim_voucher_request_input_constructor_params(
                ClaimVoucherRequestInputConstructorParamsOverrides {
                    upstream_target: Some(build_claim_verifier_upstream_target_descriptor(
                        ClaimVerifierUpstreamTargetConstructorParamsOverrides {
                            requested_max_covered_records: Some(100),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::CoveredRecordCountOutOfBounds {
                actual_count: 100,
                min_count: MIN_COVERED_ESCROW_RECORDS,
                max_count: 64,
            },
        ),
    ];

    // Act
    let refusal_outcomes: Vec<_> = refusal_cases
        .into_iter()
        .map(|(case_name, params, expected)| {
            (
                case_name,
                ClaimVoucherRequestInput::try_new(params),
                expected,
            )
        })
        .collect();
    let valid = ClaimVoucherRequestInput::try_new(default_params).expect("valid request input");

    // Assert
    for (case_name, actual, expected) in refusal_outcomes {
        let err = actual.expect_err("request refusal must fail");
        let expected_err =
            build_claim_voucher_request_input_error(ClaimVoucherRequestInputErrorOverrides {
                reason: Some(expected),
                unconsumed: None,
            });
        assert_eq!(err, expected_err, "whole error mismatch for {case_name}");
        let recovered = err.into_unconsumed();
        let expected_wrapper =
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(default_proof_material_form()),
                material: None,
            });
        assert_eq!(
            recovered, expected_wrapper,
            "recovered proof wrapper mismatch for {case_name}"
        );
    }
    assert_eq!(valid.proof_class(), ClaimProofClassIdentifier::Provenance);
    let parts = valid.into_parts();
    assert_eq!(parts.proof_class, ClaimProofClassIdentifier::Provenance);
} // voucher_request_input_refuses_violations_with_move_recovery_and_admits_valid

/// Covers: PC-07, XA-11, BRANCH-KEY-QUERY-INPUT-REFUSAL, BRANCH-KEY-QUERY-INPUT-VALID
/// Contract: VerifierKeyQueryInput refuses namespace/principal/TLS/limit/filter violations and admits valid query envelopes.
/// Arrange: table of key-query refusals plus valid query with non-zero filter.
/// Act: invoke VerifierKeyQueryInput::try_new on each case.
/// Assert: each refusal matches its exact error and valid query preserves filter and form.
#[test]
fn verifier_key_query_input_validates_form_tls_and_filter() {
    // Arrange
    let webpki_tls = build_tls_profile_descriptor(TlsProfileDescriptorConstructorParamsOverrides {
        form_descriptor: Some(TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint),
        view: None,
    });
    let pq_chain = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::ChainPq),
        chain_id: Some(512_001),
    });
    let pq_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: Some(PrincipalIdView::ProtocolBytes64(
            build_protocol_bytes64_principal_view(ProtocolBytes64PrincipalViewOverrides::default()),
        )),
    });
    let refusal_cases = [
        (
            "form_ns_principal_mismatch",
            build_verifier_key_query_input_constructor_params(
                VerifierKeyQueryInputConstructorParamsOverrides {
                    input_form: Some(build_verifier_key_query_input_form(
                        VerifierKeyQueryInputFormOverrides {
                            principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::NamespacePrincipalFormMismatch {
                namespace: Caip2ChainNamespace::Eip155,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
        ),
        (
            "limit_out_of_bounds",
            build_verifier_key_query_input_constructor_params(
                VerifierKeyQueryInputConstructorParamsOverrides {
                    input_form: Some(build_verifier_key_query_input_form(
                        VerifierKeyQueryInputFormOverrides {
                            max_keys_returned: Some(0),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::VerifierKeyQueryLimitOutOfBounds {
                actual_limit: 0,
                min_limit: MIN_VERIFIER_KEYS_PER_QUERY,
                max_limit: MAX_VERIFIER_KEYS_PER_QUERY,
            },
        ),
        (
            "chain_ns_mismatch",
            build_verifier_key_query_input_constructor_params(
                VerifierKeyQueryInputConstructorParamsOverrides {
                    chain_id: Some(pq_chain),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::Caip2NamespaceMismatch {
                expected_namespace: Caip2ChainNamespace::Eip155,
                actual_namespace: Caip2ChainNamespace::ChainPq,
            },
        ),
        (
            "registry_principal_mismatch",
            build_verifier_key_query_input_constructor_params(
                VerifierKeyQueryInputConstructorParamsOverrides {
                    registry_contract: Some(pq_principal),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::PrincipalFormMismatch {
                expected_form: PrincipalIdFormDescriptor::EvmBytes20,
                actual_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
        ),
        (
            "tls_mismatch",
            build_verifier_key_query_input_constructor_params(
                VerifierKeyQueryInputConstructorParamsOverrides {
                    tls_profile: Some(webpki_tls),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::TlsProfileFormMismatch {
                expected_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
                actual_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
            },
        ),
        (
            "zero_filter",
            build_verifier_key_query_input_constructor_params(
                VerifierKeyQueryInputConstructorParamsOverrides {
                    filter_verifier_key_id: Some(Some([0_u8; BYTES64_IDENTIFIER_BYTES])),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::ZeroFilterVerifierKeyId,
        ),
    ];
    let filter = [0x99_u8; BYTES64_IDENTIFIER_BYTES];

    // Act
    let refusal_outcomes: Vec<_> = refusal_cases
        .into_iter()
        .map(|(case_name, params, expected)| {
            (case_name, VerifierKeyQueryInput::try_new(params), expected)
        })
        .collect();
    let valid = VerifierKeyQueryInput::try_new(build_verifier_key_query_input_constructor_params(
        VerifierKeyQueryInputConstructorParamsOverrides {
            filter_verifier_key_id: Some(Some(filter)),
            ..Default::default()
        },
    ))
    .expect("valid key query input");

    // Assert
    for (case_name, actual, expected) in refusal_outcomes {
        assert_eq!(actual, Err(expected), "key query refusal {case_name}");
    }
    assert_eq!(valid.filter_verifier_key_id(), Some(&filter));
} // verifier_key_query_input_validates_form_tls_and_filter
