//! Unit tests covering `ClaimVerifierConsumerContractSection`, contract-deps `Debug`, and contract error `Display`/`Error::source` in [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::intent_and_voucher_forms::IntentAndVoucherFormsError;

use crate::acceptance::ClaimVerifierCompositionRefusal;
use crate::declaration::{
    ClaimVerifierIdentifier, ClaimVerifierInputFormDescriptor, ClaimVerifierOperationKind,
    ClaimVerifierOutputFormDescriptor, VoucherRequestInputFormOverrides,
    build_issued_voucher_output_form, build_voucher_request_input_form,
};
use crate::error::{
    ClaimVerifierDisposition, ClaimVerifierError, ClaimVerifierMemberErrorConstructorParams,
    ClaimVerifierUnconsumedInput,
};

use super::interface_contract::{
    ClaimVerifierConsumerContractDeps, ClaimVerifierConsumerContractError,
    ClaimVerifierConsumerContractSection, ClaimVerifierProducerContractDeps,
    ClaimVerifierProducerContractError,
};
use super::mock::{
    ClaimVerifierCallDepsOverrides, ClaimVerifierConsumerContractParamsOverrides,
    build_claim_verifier_call_deps, build_claim_verifier_consumer_contract_params,
};
use super::test_conforming_port::ConformingTestPort;
use super::test_harness::OpaqueTestMemberError;

/// Covers: PC-03, PC-06@v2, PC-07, XA-11, X33, BRANCH-CONTRACT-SECTION-ORDER-AND-SPELLING, BRANCH-CONTRACT-DEPS-DEBUG-KEYS-ONLY
/// Contract: ClaimVerifierConsumerContractSection::ALL is strictly ascending with exact snake-case spellings, and both contract deps Debug formatters render sorted member keys only.
/// Arrange: ClaimVerifierConsumerContractSection::ALL and both contract deps structs populated with Attestor.
/// Act: collect ALL into a BTreeSet, map name(), and format both deps structs via Debug.
/// Assert: BTreeSet order equals ALL, names equal ["accepted", "refused_form", "value_refusal"], and both Debug strings contain strictly the Attestor key list.
#[test]
fn contract_section_order_spelling_and_deps_debug_keys_only() {
    // Arrange
    let all = ClaimVerifierConsumerContractSection::ALL;
    let params = build_claim_verifier_consumer_contract_params(
        ClaimVerifierConsumerContractParamsOverrides::default(),
    );
    let call_deps = build_claim_verifier_call_deps(ClaimVerifierCallDepsOverrides {
        members: Some(BTreeMap::from([(
            ClaimVerifierIdentifier::Attestor,
            ConformingTestPort::shared(params.declaration),
        )])),
    });
    let producer_deps = ClaimVerifierProducerContractDeps {
        call_deps: call_deps.clone(),
    };
    let consumer_deps = ClaimVerifierConsumerContractDeps { call_deps };

    // Act
    let ordered: Vec<ClaimVerifierConsumerContractSection> = all
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let names = all.map(ClaimVerifierConsumerContractSection::name);
    let prod_debug = format!("{producer_deps:?}");
    let cons_debug = format!("{consumer_deps:?}");

    // Assert
    assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(ordered.as_slice(), all.as_slice());
    assert_eq!(names, ["accepted", "refused_form", "value_refusal"]);
    assert_eq!(
        prod_debug,
        "ClaimVerifierProducerContractDeps { call_deps: ClaimVerifierCallDeps { members: [Attestor] } }"
    );
    assert_eq!(
        cons_debug,
        "ClaimVerifierConsumerContractDeps { call_deps: ClaimVerifierCallDeps { members: [Attestor] } }"
    );
} // contract_section_order_spelling_and_deps_debug_keys_only

/// Covers: PC-06@v2, BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE
/// Contract: Display on both contract error enums renders secret-free diagnostics omitting opaque member error text, and Error::source returns Some strictly on wrapped variants and None on all leaf variants.
/// Arrange: every variant of ClaimVerifierProducerContractError and ClaimVerifierConsumerContractError, embedding an OpaqueTestMemberError with a private sentinel string inside ClaimVerifier and UnexpectedErrorDisposition.
/// Act: render Display and inspect Error::source() on every variant.
/// Assert: wrapped variants return Some(source), leaf variants return None, and no Display string leaks the private sentinel text.
#[test]
fn contract_errors_format_secret_free_and_delegate_source_on_wrapped_variants_only() {
    // Arrange
    let private_sentinel = "CONTRACT_ERROR_OPAQUE_SECRET_LEAK";
    let opaque_err_a =
        ClaimVerifierError::pre_effect_failure(ClaimVerifierMemberErrorConstructorParams {
            member_id: ClaimVerifierIdentifier::Attestor,
            unconsumed: ClaimVerifierUnconsumedInput::KeyQuery,
            source: Box::new(OpaqueTestMemberError {
                code: 500,
                private_detail: String::from(private_sentinel),
            }),
        });
    let opaque_err_b =
        ClaimVerifierError::pre_effect_failure(ClaimVerifierMemberErrorConstructorParams {
            member_id: ClaimVerifierIdentifier::Attestor,
            unconsumed: ClaimVerifierUnconsumedInput::KeyQuery,
            source: Box::new(OpaqueTestMemberError {
                code: 504,
                private_detail: String::from(private_sentinel),
            }),
        });
    let form_out = ClaimVerifierOutputFormDescriptor::IssuedVoucher(
        build_issued_voucher_output_form(Default::default()),
    );
    let form_in = ClaimVerifierInputFormDescriptor::VoucherRequest(
        build_voucher_request_input_form(VoucherRequestInputFormOverrides::default()),
    );
    let proof_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 32,
        },
    };
    let producer_variants: Vec<(ClaimVerifierProducerContractError, bool)> = vec![
        (ClaimVerifierProducerContractError::EmptyCases, false),
        (
            ClaimVerifierProducerContractError::PlanMemberMismatch {
                case_index: 0,
                expected_member: ClaimVerifierIdentifier::Attestor,
                actual_member: ClaimVerifierIdentifier::Attestor,
            },
            false,
        ),
        (
            ClaimVerifierProducerContractError::AcceptanceRefused {
                case_index: 1,
                refusal: ClaimVerifierCompositionRefusal::UnsupportedOperation {
                    operation_kind: ClaimVerifierOperationKind::QueryKeys,
                },
            },
            true,
        ),
        (
            ClaimVerifierProducerContractError::ClaimVerifier {
                case_index: 2,
                error: opaque_err_a,
            },
            true,
        ),
        (
            ClaimVerifierProducerContractError::OutputFormMismatch {
                case_index: 3,
                expected_form: form_out,
                actual_form: form_out,
            },
            false,
        ),
        (
            ClaimVerifierProducerContractError::VoucherDecodeFailed {
                case_index: 4,
                operation_kind: ClaimVerifierOperationKind::VerifyVoucher,
                reason: IntentAndVoucherFormsError::ZeroChainId,
            },
            true,
        ),
        (
            ClaimVerifierProducerContractError::ProofMaterialCommitReceiptMismatch {
                case_index: 5,
                expected_form: proof_form,
                actual_form: proof_form,
            },
            false,
        ),
        (
            ClaimVerifierProducerContractError::VoucherMetadataMismatch {
                case_index: 6,
                operation_kind: ClaimVerifierOperationKind::RequestVoucher,
            },
            false,
        ),
        (
            ClaimVerifierProducerContractError::QueriedKeysFilterMismatch { case_index: 7 },
            false,
        ),
    ];
    let consumer_variants: Vec<(ClaimVerifierConsumerContractError, bool)> = vec![
        (
            ClaimVerifierConsumerContractError::EmptySection {
                section: ClaimVerifierConsumerContractSection::Accepted,
            },
            false,
        ),
        (
            ClaimVerifierConsumerContractError::PlanMemberMismatch {
                section: ClaimVerifierConsumerContractSection::RefusedForm,
                case_index: 0,
                expected_member: ClaimVerifierIdentifier::Attestor,
                actual_member: ClaimVerifierIdentifier::Attestor,
            },
            false,
        ),
        (
            ClaimVerifierConsumerContractError::ProducerContractFailure(
                ClaimVerifierProducerContractError::EmptyCases,
            ),
            true,
        ),
        (
            ClaimVerifierConsumerContractError::RefusedFormUnexpectedlyAdmitted {
                case_index: 1,
                computed_output_form: form_out,
            },
            false,
        ),
        (
            ClaimVerifierConsumerContractError::RefusedFormRuntimePayloadFormMismatch {
                case_index: 2,
                expected_input_form: form_in,
                actual_input_form: form_in,
            },
            false,
        ),
        (
            ClaimVerifierConsumerContractError::RefusedFormUnexpectedSuccess {
                case_index: 3,
                output_form: form_out,
            },
            false,
        ),
        (
            ClaimVerifierConsumerContractError::ValueRefusalAcceptanceRefused {
                case_index: 4,
                refusal: ClaimVerifierCompositionRefusal::UnsupportedOperation {
                    operation_kind: ClaimVerifierOperationKind::VerifyVoucher,
                },
            },
            true,
        ),
        (
            ClaimVerifierConsumerContractError::ValueRefusalUnexpectedSuccess {
                case_index: 5,
                output_form: form_out,
            },
            false,
        ),
        (
            ClaimVerifierConsumerContractError::UnexpectedErrorDisposition {
                section: ClaimVerifierConsumerContractSection::ValueRefusal,
                case_index: 6,
                expected_disposition: ClaimVerifierDisposition::ValueRefusal,
                error: opaque_err_b,
            },
            true,
        ),
        (
            ClaimVerifierConsumerContractError::UnconsumedInputNotRecovered {
                section: ClaimVerifierConsumerContractSection::ValueRefusal,
                case_index: 7,
                operation_kind: ClaimVerifierOperationKind::VerifyVoucher,
            },
            false,
        ),
    ];

    // Act
    let producer_checks: Vec<(String, bool, bool)> = producer_variants
        .into_iter()
        .map(|(err, expect_source)| (err.to_string(), err.source().is_some(), expect_source))
        .collect();
    let consumer_checks: Vec<(String, bool, bool)> = consumer_variants
        .into_iter()
        .map(|(err, expect_source)| (err.to_string(), err.source().is_some(), expect_source))
        .collect();

    // Assert
    for (rendered, has_source, expect_source) in producer_checks {
        assert!(!rendered.is_empty());
        assert!(!rendered.contains(private_sentinel));
        assert_eq!(has_source, expect_source);
    }
    for (rendered, has_source, expect_source) in consumer_checks {
        assert!(!rendered.is_empty());
        assert!(!rendered.contains(private_sentinel));
        assert_eq!(has_source, expect_source);
    }
} // contract_errors_format_secret_free_and_delegate_source_on_wrapped_variants_only
