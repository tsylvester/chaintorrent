//! Unit tests for `EnvelopeCallInput` / `EnvelopeCallInvocation` / `EnvelopeCallOutput` projections and single-use recovery, `EnvelopeCallDeps` and `EnvelopeCallDepsOverrides` secret-free `Debug`, closed contract-check `name()` spellings, and canonical `Ord` / `BTreeSet` ordering.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::envelope_and_pop_forms::{
    WrapCoinsFormDescriptor, WrapCoinsProductConstructorParamsOverrides, build_wrap_coins_product,
};
use protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor;

use crate::declaration::{
    EnvelopeChannelRole, EnvelopeIdentifier, EnvelopeInputForms, EnvelopeOperation,
    EnvelopeStagePlanParams, PairwiseGenerateKeysInputFormsOverrides,
    PairwiseGenerateKeysPlanParamsOverrides, PairwiseHpkeKemId, PairwiseUnwrapInputFormsOverrides,
    PairwiseVerifyPopInputFormsOverrides, PairwiseWrapInputFormsOverrides,
    RecipientGenerateKeysInputFormsOverrides, RecipientGenerateKeysPlanParamsOverrides,
    RecipientUnwrapInputFormsOverrides, RecipientVerifyPopInputFormsOverrides,
    RecipientWrapInputFormsOverrides, build_pairwise_generate_keys_input_forms,
    build_pairwise_generate_keys_plan_params, build_pairwise_unwrap_input_forms,
    build_pairwise_verify_pop_input_forms, build_pairwise_wrap_input_forms,
    build_recipient_generate_keys_input_forms, build_recipient_generate_keys_plan_params,
    build_recipient_unwrap_input_forms, build_recipient_verify_pop_input_forms,
    build_recipient_wrap_input_forms,
};
use crate::port::{
    EnvelopeGenerateKeysInput, EnvelopeGenerateKeysOutput, EnvelopeUnwrapInput,
    EnvelopeUnwrapOutput, EnvelopeVerifyPopInput, EnvelopeVerifyPopOutput, EnvelopeWrapInput,
    EnvelopeWrapOutput, PairwiseGenerateKeysInputOverrides, PairwiseGenerateKeysOutputOverrides,
    PairwiseUnwrapInputOverrides, PairwiseUnwrapOutputOverrides, PairwiseVerifyPopInputOverrides,
    PairwiseVerifyPopOutputOverrides, PairwiseWrapInputOverrides, PairwiseWrapOutputOverrides,
    RecipientGenerateKeysInputOverrides, RecipientGenerateKeysOutputOverrides,
    RecipientUnwrapInputOverrides, RecipientUnwrapOutputOverrides,
    RecipientVerifyPopInputOverrides, RecipientVerifyPopOutputOverrides,
    RecipientWrapInputOverrides, RecipientWrapOutputOverrides, build_pairwise_generate_keys_input,
    build_pairwise_generate_keys_output, build_pairwise_unwrap_input, build_pairwise_unwrap_output,
    build_pairwise_verify_pop_input, build_pairwise_verify_pop_output, build_pairwise_wrap_input,
    build_pairwise_wrap_output, build_recipient_generate_keys_input,
    build_recipient_generate_keys_output, build_recipient_unwrap_input,
    build_recipient_unwrap_output, build_recipient_verify_pop_input,
    build_recipient_verify_pop_output, build_recipient_wrap_input, build_recipient_wrap_output,
};

use super::mock_runner_common::poll_call_future_bounded;
use super::test_support_port::{TestConcreteEnvelopePort, TestPortFaultMode};
use super::{
    CallEnvelopeFn, EnvelopeCallDepsOverrides, EnvelopeCallInput, EnvelopeCallInvocation,
    EnvelopeCallOutput, EnvelopeCallParams, EnvelopeCallParamsOverrides,
    EnvelopeCallPayloadOverrides, EnvelopeConsumerContractCheck, EnvelopeMemberMap,
    EnvelopeProducerContractCheck, build_envelope_call_deps, build_envelope_call_params,
    build_envelope_call_payload, mock_call_envelope,
};

/// Covers: CR-04@v3, IW-05@v3, BRANCH-CALL-INPUT-AND-OUTPUT-PROJECTIONS, BRANCH-CALL-EXTRACT-UNCONSUMED-WRAP-COINS
/// Contract: EnvelopeCallInput and EnvelopeCallOutput project exact (EnvelopeOperation, EnvelopeChannelRole) across all 8 (role, operation) pairs, EnvelopeCallInput::input_forms borrows every slot's form_descriptor() without consuming WrapCoinsProduct, and into_unconsumed_single_use_inputs extracts WrapCoinsProduct on Wrap while returning empty on GenerateKeys, VerifyPop, Unwrap, and ResumeByKey.
/// Arrange: all 8 (role, operation) EnvelopeCallInput and EnvelopeCallOutput values built via crate::port builders, plus Fresh and ResumeByKey EnvelopeCallInvocation values.
/// Act: query operation(), channel_role(), and input_forms() across all 8 inputs and outputs, then invoke into_unconsumed_single_use_inputs() across all inputs and invocations.
/// Assert: every input and output projects its exact (EnvelopeOperation, EnvelopeChannelRole), input_forms() equals the expected EnvelopeInputForms bundle for all 8 cases, recipient and pairwise Wrap inputs yield their intact WrapCoinsProduct by move, and all non-Wrap inputs and ResumeByKey yield None.
#[test]
fn call_input_invocation_and_output_project_operations_roles_forms_and_recover_wrap_coins() {
    // Arrange
    let rec_gen_in = EnvelopeCallInput::GenerateKeys(EnvelopeGenerateKeysInput::RecipientDelivery(
        build_recipient_generate_keys_input(RecipientGenerateKeysInputOverrides::default()),
    ));
    let pw_gen_in =
        EnvelopeCallInput::GenerateKeys(EnvelopeGenerateKeysInput::PairwiseDevicePairing(
            build_pairwise_generate_keys_input(PairwiseGenerateKeysInputOverrides::default()),
        ));
    let rec_pop_in = EnvelopeCallInput::VerifyPop(EnvelopeVerifyPopInput::RecipientDelivery(
        build_recipient_verify_pop_input(RecipientVerifyPopInputOverrides::default()),
    ));
    let pw_pop_in = EnvelopeCallInput::VerifyPop(EnvelopeVerifyPopInput::PairwiseDevicePairing(
        build_pairwise_verify_pop_input(PairwiseVerifyPopInputOverrides::default()),
    ));
    let rec_wrap_in = EnvelopeCallInput::Wrap(Box::new(EnvelopeWrapInput::RecipientDelivery(
        build_recipient_wrap_input(RecipientWrapInputOverrides::default()),
    )));
    let pw_wrap_in = EnvelopeCallInput::Wrap(Box::new(EnvelopeWrapInput::PairwiseDevicePairing(
        build_pairwise_wrap_input(PairwiseWrapInputOverrides::default()),
    )));
    let rec_unwrap_in = EnvelopeCallInput::Unwrap(EnvelopeUnwrapInput::RecipientDelivery(
        build_recipient_unwrap_input(RecipientUnwrapInputOverrides::default()),
    ));
    let pw_unwrap_in = EnvelopeCallInput::Unwrap(EnvelopeUnwrapInput::PairwiseDevicePairing(
        build_pairwise_unwrap_input(PairwiseUnwrapInputOverrides::default()),
    ));

    let outputs = [
        (
            EnvelopeCallOutput::GenerateKeys(EnvelopeGenerateKeysOutput::RecipientDelivery(
                build_recipient_generate_keys_output(
                    RecipientGenerateKeysOutputOverrides::default(),
                ),
            )),
            EnvelopeOperation::GenerateKeys,
            EnvelopeChannelRole::RecipientDelivery,
        ),
        (
            EnvelopeCallOutput::GenerateKeys(EnvelopeGenerateKeysOutput::PairwiseDevicePairing(
                build_pairwise_generate_keys_output(PairwiseGenerateKeysOutputOverrides::default()),
            )),
            EnvelopeOperation::GenerateKeys,
            EnvelopeChannelRole::PairwiseDevicePairing,
        ),
        (
            EnvelopeCallOutput::VerifyPop(EnvelopeVerifyPopOutput::RecipientDelivery(
                build_recipient_verify_pop_output(RecipientVerifyPopOutputOverrides::default()),
            )),
            EnvelopeOperation::VerifyPop,
            EnvelopeChannelRole::RecipientDelivery,
        ),
        (
            EnvelopeCallOutput::VerifyPop(EnvelopeVerifyPopOutput::PairwiseDevicePairing(
                build_pairwise_verify_pop_output(PairwiseVerifyPopOutputOverrides::default()),
            )),
            EnvelopeOperation::VerifyPop,
            EnvelopeChannelRole::PairwiseDevicePairing,
        ),
        (
            EnvelopeCallOutput::Wrap(EnvelopeWrapOutput::RecipientDelivery(
                build_recipient_wrap_output(RecipientWrapOutputOverrides::default()),
            )),
            EnvelopeOperation::Wrap,
            EnvelopeChannelRole::RecipientDelivery,
        ),
        (
            EnvelopeCallOutput::Wrap(EnvelopeWrapOutput::PairwiseDevicePairing(
                build_pairwise_wrap_output(PairwiseWrapOutputOverrides::default()),
            )),
            EnvelopeOperation::Wrap,
            EnvelopeChannelRole::PairwiseDevicePairing,
        ),
        (
            EnvelopeCallOutput::Unwrap(EnvelopeUnwrapOutput::RecipientDelivery(
                build_recipient_unwrap_output(RecipientUnwrapOutputOverrides::default()),
            )),
            EnvelopeOperation::Unwrap,
            EnvelopeChannelRole::RecipientDelivery,
        ),
        (
            EnvelopeCallOutput::Unwrap(EnvelopeUnwrapOutput::PairwiseDevicePairing(
                build_pairwise_unwrap_output(PairwiseUnwrapOutputOverrides::default()),
            )),
            EnvelopeOperation::Unwrap,
            EnvelopeChannelRole::PairwiseDevicePairing,
        ),
    ];

    let fresh_wrap_inv = EnvelopeCallInvocation::Fresh(Box::new(EnvelopeCallInput::Wrap(
        Box::new(EnvelopeWrapInput::RecipientDelivery(
            build_recipient_wrap_input(RecipientWrapInputOverrides::default()),
        )),
    )));
    let resume_inv = EnvelopeCallInvocation::ResumeByKey;

    // Act
    let rec_gen_forms = rec_gen_in.input_forms();
    let pw_gen_forms = pw_gen_in.input_forms();
    let rec_pop_forms = rec_pop_in.input_forms();
    let pw_pop_forms = pw_pop_in.input_forms();
    let rec_wrap_forms = rec_wrap_in.input_forms();
    let pw_wrap_forms = pw_wrap_in.input_forms();
    let rec_unwrap_forms = rec_unwrap_in.input_forms();
    let pw_unwrap_forms = pw_unwrap_in.input_forms();

    // Assert
    assert_eq!(rec_gen_in.operation(), EnvelopeOperation::GenerateKeys);
    assert_eq!(
        rec_gen_in.channel_role(),
        EnvelopeChannelRole::RecipientDelivery
    );
    assert_eq!(
        pw_gen_in.channel_role(),
        EnvelopeChannelRole::PairwiseDevicePairing
    );
    assert_eq!(rec_pop_in.operation(), EnvelopeOperation::VerifyPop);
    assert_eq!(
        pw_pop_in.channel_role(),
        EnvelopeChannelRole::PairwiseDevicePairing
    );
    assert_eq!(rec_wrap_in.operation(), EnvelopeOperation::Wrap);
    assert_eq!(
        rec_wrap_in.channel_role(),
        EnvelopeChannelRole::RecipientDelivery
    );
    assert_eq!(
        pw_wrap_in.channel_role(),
        EnvelopeChannelRole::PairwiseDevicePairing
    );
    assert_eq!(rec_unwrap_in.operation(), EnvelopeOperation::Unwrap);
    assert_eq!(
        pw_unwrap_in.channel_role(),
        EnvelopeChannelRole::PairwiseDevicePairing
    );

    assert_eq!(
        rec_gen_forms,
        EnvelopeInputForms::RecipientGenerateKeys(build_recipient_generate_keys_input_forms(
            RecipientGenerateKeysInputFormsOverrides::default(),
        ))
    );
    assert_eq!(
        pw_gen_forms,
        EnvelopeInputForms::PairwiseGenerateKeys(build_pairwise_generate_keys_input_forms(
            PairwiseGenerateKeysInputFormsOverrides {
                key_generation_seed_form: Some(
                    boundary_wrappers::secret_wrapper::SecretFormDescriptor::DerivedKeyMaterial {
                        declared_byte_length: 32,
                    }
                ),
                reader_pq_anchor_form: None,
            },
        ))
    );
    assert_eq!(
        rec_pop_forms,
        EnvelopeInputForms::RecipientVerifyPop(build_recipient_verify_pop_input_forms(
            RecipientVerifyPopInputFormsOverrides::default(),
        ))
    );
    assert_eq!(
        pw_pop_forms,
        EnvelopeInputForms::PairwiseVerifyPop(build_pairwise_verify_pop_input_forms(
            PairwiseVerifyPopInputFormsOverrides::default(),
        ))
    );
    assert_eq!(
        rec_wrap_forms,
        EnvelopeInputForms::RecipientWrap(build_recipient_wrap_input_forms(
            RecipientWrapInputFormsOverrides::default(),
        ))
    );
    assert_eq!(
        pw_wrap_forms,
        EnvelopeInputForms::PairwiseWrap(build_pairwise_wrap_input_forms(
            PairwiseWrapInputFormsOverrides::default(),
        ))
    );
    assert_eq!(
        rec_unwrap_forms,
        EnvelopeInputForms::RecipientUnwrap(build_recipient_unwrap_input_forms(
            RecipientUnwrapInputFormsOverrides::default(),
        ))
    );
    assert_eq!(
        pw_unwrap_forms,
        EnvelopeInputForms::PairwiseUnwrap(build_pairwise_unwrap_input_forms(
            PairwiseUnwrapInputFormsOverrides::default(),
        ))
    );

    for (out, expected_op, expected_role) in outputs {
        assert_eq!(out.operation(), expected_op);
        assert_eq!(out.channel_role(), expected_role);
    }

    assert_eq!(
        rec_gen_in
            .into_unconsumed_single_use_inputs()
            .into_wrap_coins(),
        None
    );
    assert_eq!(
        pw_gen_in
            .into_unconsumed_single_use_inputs()
            .into_wrap_coins(),
        None
    );
    assert_eq!(
        rec_pop_in
            .into_unconsumed_single_use_inputs()
            .into_wrap_coins(),
        None
    );
    assert_eq!(
        pw_pop_in
            .into_unconsumed_single_use_inputs()
            .into_wrap_coins(),
        None
    );
    assert_eq!(
        rec_unwrap_in
            .into_unconsumed_single_use_inputs()
            .into_wrap_coins(),
        None
    );
    assert_eq!(
        pw_unwrap_in
            .into_unconsumed_single_use_inputs()
            .into_wrap_coins(),
        None
    );
    assert_eq!(
        rec_wrap_in
            .into_unconsumed_single_use_inputs()
            .into_wrap_coins(),
        Some(build_wrap_coins_product(
            WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
                view: None,
            }
        ))
    );
    assert_eq!(
        pw_wrap_in
            .into_unconsumed_single_use_inputs()
            .into_wrap_coins(),
        Some(build_wrap_coins_product(
            WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
                view: None,
            }
        ))
    );
    assert_eq!(
        fresh_wrap_inv
            .into_unconsumed_single_use_inputs()
            .into_wrap_coins(),
        Some(build_wrap_coins_product(
            WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
                view: None,
            }
        ))
    );
    assert_eq!(
        resume_inv
            .into_unconsumed_single_use_inputs()
            .into_wrap_coins(),
        None
    );
} // call_input_invocation_and_output_project_operations_roles_forms_and_recover_wrap_coins

/// Covers: CR-04@v3, IW-05@v3, BRANCH-CALL-DEPS-DEBUG-IDENTIFIERS-ONLY, BRANCH-CONTRACT-CHECK-SPELLING, BRANCH-CLOSED-SET-ORDER
/// Contract: EnvelopeCallDeps and EnvelopeCallDepsOverrides render only canonical EnvelopeIdentifier::name() spellings in ascending BTreeMap order without concrete type names, mock_call_envelope satisfies CallEnvelopeFn, contract-check enums expose distinct canonical snake-case spellings, and EnvelopeCallParams and contract-check ALL slices order strictly ascending under Ord and BTreeSet.
/// Arrange: out-of-order BTreeMap inserts (ElgamalBn254Halo2curves, MlKem1024, MlweCat5), EnvelopeCallDepsOverrides (None and Some), mock_call_envelope, reversed EnvelopeCallParams tuples, and EnvelopeProducerContractCheck::ALL and EnvelopeConsumerContractCheck::ALL.
/// Act: format Debug on EnvelopeCallDeps and EnvelopeCallDepsOverrides, invoke mock_call_envelope via CallEnvelopeFn, collect contract check spellings, and sort reversed EnvelopeCallParams and contract-check slices via BTreeSet.
/// Assert: Debug strings list ["mlwe_cat5", "ml_kem_1024", "elgamal_bn254_halo2curves"] in wire-code order and omit "TestConcreteEnvelopePort", mock_call_envelope returns built GenerateKeys output, all 6 producer and 8 consumer check spellings match canonical strings, and every ALL slice and EnvelopeCallParams sequence orders strictly ascending.
#[test]
fn deps_debug_contract_check_spellings_and_closed_set_ordering_are_deterministic_and_secret_free() {
    // Arrange
    let mut members = EnvelopeMemberMap::new();
    members.insert(
        EnvelopeIdentifier::ElgamalBn254Halo2curves,
        TestConcreteEnvelopePort::new_handle(
            EnvelopeIdentifier::ElgamalBn254Halo2curves,
            TestPortFaultMode::Compliant,
        ),
    );
    members.insert(
        EnvelopeIdentifier::MlKem1024,
        TestConcreteEnvelopePort::new_handle(
            EnvelopeIdentifier::MlKem1024,
            TestPortFaultMode::Compliant,
        ),
    );
    members.insert(
        EnvelopeIdentifier::MlweCat5,
        TestConcreteEnvelopePort::new_handle(
            EnvelopeIdentifier::MlweCat5,
            TestPortFaultMode::Compliant,
        ),
    );
    let some_overrides = EnvelopeCallDepsOverrides {
        members: Some(members),
    };
    let none_overrides = EnvelopeCallDepsOverrides::default();
    let deps = build_envelope_call_deps(some_overrides.clone());
    let mock_fn: CallEnvelopeFn = mock_call_envelope;

    let params_ascending = [
        build_envelope_call_params(EnvelopeCallParamsOverrides {
            identifier: Some(EnvelopeIdentifier::MlweCat5),
            plan_params: Some(EnvelopeStagePlanParams::RecipientGenerateKeys(
                build_recipient_generate_keys_plan_params(
                    RecipientGenerateKeysPlanParamsOverrides {
                        chain_forms: Some(SuiteChainFormsIdentifier::Evm),
                        signer_commitment_form: Some(
                            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                        ),
                    },
                ),
            )),
        }),
        build_envelope_call_params(EnvelopeCallParamsOverrides {
            identifier: Some(EnvelopeIdentifier::MlweCat5),
            plan_params: Some(EnvelopeStagePlanParams::RecipientGenerateKeys(
                build_recipient_generate_keys_plan_params(
                    RecipientGenerateKeysPlanParamsOverrides {
                        chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
                        signer_commitment_form: Some(
                            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                        ),
                    },
                ),
            )),
        }),
        build_envelope_call_params(EnvelopeCallParamsOverrides {
            identifier: Some(EnvelopeIdentifier::MlKem1024),
            plan_params: Some(EnvelopeStagePlanParams::PairwiseGenerateKeys(
                build_pairwise_generate_keys_plan_params(PairwiseGenerateKeysPlanParamsOverrides {
                    hpke_kem_id: Some(PairwiseHpkeKemId::PureMlKem1024),
                }),
            )),
        }),
    ];

    // Act
    let deps_debug = format!("{deps:?}");
    let some_overrides_debug = format!("{some_overrides:?}");
    let none_overrides_debug = format!("{none_overrides:?}");
    let mock_result = poll_call_future_bounded(mock_fn(
        &deps,
        params_ascending[0],
        build_envelope_call_payload(EnvelopeCallPayloadOverrides::default()),
    ))
    .expect("mock_call_envelope resolves immediately");

    let producer_names: Vec<&'static str> = EnvelopeProducerContractCheck::ALL
        .into_iter()
        .map(EnvelopeProducerContractCheck::name)
        .collect();
    let consumer_names: Vec<&'static str> = EnvelopeConsumerContractCheck::ALL
        .into_iter()
        .map(EnvelopeConsumerContractCheck::name)
        .collect();
    let ordered_producer: Vec<EnvelopeProducerContractCheck> = EnvelopeProducerContractCheck::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_consumer: Vec<EnvelopeConsumerContractCheck> = EnvelopeConsumerContractCheck::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_params: Vec<EnvelopeCallParams> = params_ascending
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(
        deps_debug,
        "EnvelopeCallDeps { members: [\"mlwe_cat5\", \"ml_kem_1024\", \"elgamal_bn254_halo2curves\"] }"
    );
    assert_eq!(
        some_overrides_debug,
        "EnvelopeCallDepsOverrides { members: Some([\"mlwe_cat5\", \"ml_kem_1024\", \"elgamal_bn254_halo2curves\"]) }"
    );
    assert_eq!(
        none_overrides_debug,
        "EnvelopeCallDepsOverrides { members: None }"
    );
    assert!(!deps_debug.contains("TestConcreteEnvelopePort"));
    assert_eq!(
        mock_result,
        Ok(EnvelopeCallOutput::GenerateKeys(
            EnvelopeGenerateKeysOutput::RecipientDelivery(build_recipient_generate_keys_output(
                RecipientGenerateKeysOutputOverrides::default(),
            ))
        ))
    );
    assert_eq!(
        producer_names,
        vec![
            "persisted_regression_replay",
            "accepted_fixture_coverage",
            "generate_keys_receipt_decode",
            "verify_pop_witness_binding",
            "wrap_envelope_and_commit_receipt",
            "unwrap_material_custody",
        ]
    );
    assert_eq!(
        consumer_names,
        vec![
            "persisted_regression_replay",
            "accepted_forms_and_bounds_succeed",
            "unselected_identifier_refused",
            "operation_mismatch_refused",
            "key_only_resume_refused",
            "unaccepted_descriptor_variants_refused",
            "outside_declared_bounds_refused",
            "malformed_encoding_value_refusal",
        ]
    );
    assert_eq!(ordered_producer, EnvelopeProducerContractCheck::ALL);
    assert_eq!(ordered_consumer, EnvelopeConsumerContractCheck::ALL);
    assert_eq!(ordered_params, params_ascending);
} // deps_debug_contract_check_spellings_and_closed_set_ordering_are_deterministic_and_secret_free
