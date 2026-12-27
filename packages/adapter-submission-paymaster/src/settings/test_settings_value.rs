//! Unit tests for `PaymasterSubmissionSettings::try_new` cross-field invariants and projections.

use std::collections::BTreeSet;
use std::num::NonZeroU64;

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainNamespace, IntentActionKind, MAX_INTENT_CALL_PAYLOAD_BYTES,
    MIN_INTENT_CALL_PAYLOAD_BYTES, SignedIntentFormDescriptor, ValidatedCaip2ChainIdParams,
};
use protocol_products::key_commitment::{
    ReplayKeyingModeIdentifier, TlsProfileDescriptorFormDescriptor,
    TlsProfileDescriptorReceiptParams, arb_malformed_tls_profile_descriptor,
};
use submission_port::declaration::{
    QuotaAllowanceFormDescriptor, SponsorshipEnvelopeFormDescriptor, SubmissionFundingMode,
    SubmissionIdentifier, SubmissionPaymentClassForm,
};

use super::interface::{
    MAX_ADMITTED_CHAIN_IDS, MAX_WIRE_RESPONSE_BYTES, MIN_WIRE_RESPONSE_BYTES,
    PaymasterSettingsConfigurationRefusal, PaymasterSubmissionSettings,
};
use super::mock::{
    PaymasterSubmissionSettingsConstructorParamsOverrides,
    build_paymaster_submission_settings_constructor_params, default_base_chain_id,
    default_chain_pq_chain_id,
};

/// Covers: XA-11, LC-13, LC07, RO-01, RO-02, X33, XA-01, BRANCH-SETTINGS-TLS-PROFILE-REFUSAL, BRANCH-SETTINGS-CHAIN-SET-REFUSAL, BRANCH-SETTINGS-QUOTA-FORMS-NAMESPACE-REFUSAL, BRANCH-SETTINGS-ACTIONS-REFUSAL, BRANCH-SETTINGS-PAYLOAD-OR-RESPONSE-BOUND-REFUSAL, BRANCH-SETTINGS-VALID
/// Contract: PaymasterSubmissionSettings::try_new enforces TLS receipt verification, chain-set bounds, ChainPq quota-form alignment, free-path action policy, payload/response bounds, and deterministic namespace/form projection.
/// Arrange: malformed TLS profile, empty/oversized chain sets, missing/unexpected quota forms, empty/Lock/oversized action sets, out-of-bounds payload/response ceilings, and valid dual-chain params.
/// Act: invoke PaymasterSubmissionSettings::try_new on each case.
/// Assert: every violation returns its exact typed refusal and valid dual-chain params project both namespaces, signed-intent forms, sponsorship forms, and fixed Paymaster/Sponsored/ZeroPricedFreePath/IntentCounter metadata.
#[test]
fn submission_settings_try_new_enforces_all_cross_field_invariants_and_projections() {
    // Arrange
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x5A_u8; 32]),
    );
    let malformed_tls = match arb_malformed_tls_profile_descriptor(
        TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
    )
    .new_tree(&mut runner)
    {
        Ok(tree) => tree.current(),
        Err(err) => {
            assert_eq!(format!("{err}"), "expected malformed TLS tree");
            return;
        }
    };
    let expected_tls_err = match malformed_tls.decode_receipt(TlsProfileDescriptorReceiptParams {
        accepted_form: malformed_tls.form_descriptor(),
    }) {
        Err(err) => err,
        Ok(_) => {
            assert_eq!("decoded malformed TLS", "expected Err");
            return;
        }
    };
    let bad_tls_params = build_paymaster_submission_settings_constructor_params(
        PaymasterSubmissionSettingsConstructorParamsOverrides {
            tls_profile: Some(malformed_tls),
            ..Default::default()
        },
    );

    let empty_chains = build_paymaster_submission_settings_constructor_params(
        PaymasterSubmissionSettingsConstructorParamsOverrides {
            admitted_chain_ids: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let mut too_many_chain_set = BTreeSet::new();
    for raw_id in 1_u64..=17_u64 {
        let nz = NonZeroU64::new(raw_id).unwrap_or(NonZeroU64::MIN);
        too_many_chain_set.insert(Caip2ChainId::from_validated(ValidatedCaip2ChainIdParams {
            namespace: Caip2ChainNamespace::Eip155,
            chain_id: nz,
        }));
    }
    let too_many_chains = build_paymaster_submission_settings_constructor_params(
        PaymasterSubmissionSettingsConstructorParamsOverrides {
            admitted_chain_ids: Some(too_many_chain_set),
            ..Default::default()
        },
    );
    let missing_quota = build_paymaster_submission_settings_constructor_params(
        PaymasterSubmissionSettingsConstructorParamsOverrides {
            admitted_chain_ids: Some(BTreeSet::from([default_chain_pq_chain_id()])),
            accepted_quota_allowance_forms: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let unexpected_quota = build_paymaster_submission_settings_constructor_params(
        PaymasterSubmissionSettingsConstructorParamsOverrides {
            admitted_chain_ids: Some(BTreeSet::from([default_base_chain_id()])),
            accepted_quota_allowance_forms: Some(BTreeSet::from([
                QuotaAllowanceFormDescriptor::PeriodicWindow,
            ])),
            ..Default::default()
        },
    );
    let empty_actions = build_paymaster_submission_settings_constructor_params(
        PaymasterSubmissionSettingsConstructorParamsOverrides {
            accepted_actions: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let all_26_actions = build_paymaster_submission_settings_constructor_params(
        PaymasterSubmissionSettingsConstructorParamsOverrides {
            accepted_actions: Some(IntentActionKind::ALL.into_iter().collect()),
            ..Default::default()
        },
    );
    let lock_action = build_paymaster_submission_settings_constructor_params(
        PaymasterSubmissionSettingsConstructorParamsOverrides {
            accepted_actions: Some(BTreeSet::from([IntentActionKind::Lock])),
            ..Default::default()
        },
    );
    let bad_payload = build_paymaster_submission_settings_constructor_params(
        PaymasterSubmissionSettingsConstructorParamsOverrides {
            max_call_payload_bytes: Some(0),
            ..Default::default()
        },
    );
    let bad_response = build_paymaster_submission_settings_constructor_params(
        PaymasterSubmissionSettingsConstructorParamsOverrides {
            max_wire_response_bytes: Some(512),
            ..Default::default()
        },
    );
    let valid_params = build_paymaster_submission_settings_constructor_params(
        PaymasterSubmissionSettingsConstructorParamsOverrides::default(),
    );

    // Act
    let bad_tls_res = PaymasterSubmissionSettings::try_new(bad_tls_params);
    let valid_res = PaymasterSubmissionSettings::try_new(valid_params);

    // Assert
    assert_eq!(
        bad_tls_res,
        Err(PaymasterSettingsConfigurationRefusal::KeyCommitment(
            expected_tls_err
        ))
    );
    assert_eq!(
        PaymasterSubmissionSettings::try_new(empty_chains),
        Err(PaymasterSettingsConfigurationRefusal::EmptyAdmittedChainIds)
    );
    assert_eq!(
        PaymasterSubmissionSettings::try_new(too_many_chains),
        Err(
            PaymasterSettingsConfigurationRefusal::AdmittedChainIdsExceedMaximum {
                actual_count: 17,
                max_count: MAX_ADMITTED_CHAIN_IDS,
            }
        )
    );
    assert_eq!(
        PaymasterSubmissionSettings::try_new(missing_quota),
        Err(PaymasterSettingsConfigurationRefusal::MissingQuotaFormsForChainPq)
    );
    assert_eq!(
        PaymasterSubmissionSettings::try_new(unexpected_quota),
        Err(PaymasterSettingsConfigurationRefusal::UnexpectedQuotaFormsWithoutChainPq)
    );
    assert_eq!(
        PaymasterSubmissionSettings::try_new(empty_actions),
        Err(PaymasterSettingsConfigurationRefusal::EmptyAcceptedActions)
    );
    assert_eq!(
        PaymasterSubmissionSettings::try_new(all_26_actions),
        Err(
            PaymasterSettingsConfigurationRefusal::AcceptedActionsExceedMaximum {
                actual_count: 26,
                max_count: 25,
            }
        )
    );
    assert_eq!(
        PaymasterSubmissionSettings::try_new(lock_action),
        Err(
            PaymasterSettingsConfigurationRefusal::UnsponsorableActionRefused {
                action_kind: IntentActionKind::Lock,
            }
        )
    );
    assert_eq!(
        PaymasterSubmissionSettings::try_new(bad_payload),
        Err(
            PaymasterSettingsConfigurationRefusal::CallPayloadBoundOutOfBounds {
                actual_bytes: 0,
                min_bytes: MIN_INTENT_CALL_PAYLOAD_BYTES,
                max_bytes: MAX_INTENT_CALL_PAYLOAD_BYTES,
            }
        )
    );
    assert_eq!(
        PaymasterSubmissionSettings::try_new(bad_response),
        Err(
            PaymasterSettingsConfigurationRefusal::WireResponseBoundOutOfBounds {
                actual_bytes: 512,
                min_bytes: MIN_WIRE_RESPONSE_BYTES,
                max_bytes: MAX_WIRE_RESPONSE_BYTES,
            }
        )
    );
    match valid_res {
        Ok(settings) => {
            assert_eq!(settings.identifier(), SubmissionIdentifier::Paymaster);
            assert_eq!(settings.funding_mode(), SubmissionFundingMode::Sponsored);
            assert_eq!(
                settings.payment_class(),
                SubmissionPaymentClassForm::ZeroPricedFreePath
            );
            assert_eq!(
                settings.replay_keying_mode(),
                ReplayKeyingModeIdentifier::IntentCounter
            );
            assert_eq!(
                settings.accepted_chain_namespaces(),
                &BTreeSet::from([Caip2ChainNamespace::Eip155, Caip2ChainNamespace::ChainPq])
            );
            assert_eq!(
                settings.accepted_signed_intent_forms(),
                &BTreeSet::from([
                    SignedIntentFormDescriptor::EvmEip712,
                    SignedIntentFormDescriptor::PqNativeMlDsa87,
                ])
            );
            assert_eq!(
                settings.accepted_sponsorship_envelope_forms(),
                &BTreeSet::from([
                    SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
                    SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87,
                ])
            );
            assert_eq!(
                settings.tls_profile().form_descriptor(),
                TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel
            );
        }
        Err(err) => assert_eq!(format!("{err}"), "expected valid settings"),
    }
} // submission_settings_try_new_enforces_all_cross_field_invariants_and_projections
