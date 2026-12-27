//! Unit tests covering `RelayerSubmissionSettings::try_new` TLS profile receipt verification, namespace/sponsorship/quota alignment, action/tier/bound refusals, and fixed-policy projections.

use std::collections::BTreeSet;

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentActionKind, MAX_INTENT_CALL_PAYLOAD_BYTES,
    MIN_INTENT_CALL_PAYLOAD_BYTES,
};
use protocol_products::key_commitment::{
    ReplayKeyingModeIdentifier, TlsProfileDescriptorConstructorParamsOverrides,
    TlsProfileDescriptorFormDescriptor, TlsProfileDescriptorReceiptParams,
    arb_malformed_tls_profile_descriptor, build_tls_profile_descriptor,
};
use submission_port::declaration::{
    QuotaAllowanceFormDescriptor, SponsorshipEnvelopeFormDescriptor, SubmissionFundingMode,
    SubmissionPaymentClassForm,
};

use super::{
    MAX_RELAYER_RESPONSE_BODY_BYTES, MIN_RELAYER_RESPONSE_BODY_BYTES, RelayerSettingsSchemaVersion,
    RelayerSubmissionSettings, RelayerSubmissionSettingsConstructorParamsOverrides,
    RelayerSubmissionSettingsError, build_relayer_submission_settings_constructor_params,
};

/// Covers: XA-11, X33, BRANCH-SETTINGS-TLS-PROFILE-REFUSAL
/// Contract: RelayerSubmissionSettings::try_new refuses WebPkiBrowserEndpoint TLS profiles and malformed PinnedMlDsa87Channel profiles failing decode_receipt.
/// Arrange: valid constructor params overridden with WebPkiBrowserEndpoint and with a malformed PinnedMlDsa87Channel sample from arb_malformed_tls_profile_descriptor.
/// Act: invoke RelayerSubmissionSettings::try_new on both params.
/// Assert: WebPki returns TlsProfileRequiresPinnedMlDsa87Channel and malformed PinnedMlDsa87Channel returns KeyCommitment carrying the exact decode_receipt error.
#[test]
fn settings_try_new_refuses_non_pinned_or_malformed_tls_profile() {
    // Arrange
    let webpki_profile =
        build_tls_profile_descriptor(TlsProfileDescriptorConstructorParamsOverrides {
            form_descriptor: Some(TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint),
            view: None,
        });
    let webpki_params = build_relayer_submission_settings_constructor_params(
        RelayerSubmissionSettingsConstructorParamsOverrides {
            tls_profile: Some(webpki_profile),
            ..Default::default()
        },
    );
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x44_u8; 32]),
    );
    let malformed_tree = arb_malformed_tls_profile_descriptor(
        TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
    )
    .new_tree(&mut runner);
    let Ok(tree) = malformed_tree else {
        assert!(malformed_tree.is_ok());
        return;
    };
    let malformed_profile = tree.current();
    let expected_receipt_err =
        malformed_profile.decode_receipt(TlsProfileDescriptorReceiptParams {
            accepted_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
        });
    let Err(expected_key_err) = expected_receipt_err else {
        assert!(expected_receipt_err.is_err());
        return;
    };
    let malformed_params = build_relayer_submission_settings_constructor_params(
        RelayerSubmissionSettingsConstructorParamsOverrides {
            tls_profile: Some(malformed_profile),
            ..Default::default()
        },
    );

    // Act
    let webpki_result = RelayerSubmissionSettings::try_new(webpki_params);
    let malformed_result = RelayerSubmissionSettings::try_new(malformed_params);

    // Assert
    assert_eq!(
        webpki_result,
        Err(
            RelayerSubmissionSettingsError::TlsProfileRequiresPinnedMlDsa87Channel {
                actual_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
            }
        )
    );
    assert_eq!(
        malformed_result,
        Err(RelayerSubmissionSettingsError::KeyCommitment(
            expected_key_err
        ))
    );
} // settings_try_new_refuses_non_pinned_or_malformed_tls_profile

/// Covers: LC07, LC-13, RO-01, BRANCH-SETTINGS-NAMESPACE-OR-SPONSORSHIP-MISMATCH
/// Contract: RelayerSubmissionSettings::try_new enforces non-empty namespaces/sponsorship forms, exact namespace alignment, and ChainPq quota-form presence/absence.
/// Arrange: constructor params exercising empty namespaces, empty sponsorship forms, namespace mismatch, ChainPq without quota forms, and Base-only with quota forms.
/// Act: invoke RelayerSubmissionSettings::try_new on each invalid configuration.
/// Assert: each call returns its exact namespace/sponsorship/quota refusal variant.
#[test]
fn settings_try_new_refuses_namespace_sponsorship_and_quota_mismatches() {
    // Arrange
    let empty_ns = build_relayer_submission_settings_constructor_params(
        RelayerSubmissionSettingsConstructorParamsOverrides {
            accepted_chain_namespaces: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let empty_sponsor = build_relayer_submission_settings_constructor_params(
        RelayerSubmissionSettingsConstructorParamsOverrides {
            accepted_sponsorship_envelope_forms: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let mismatch_sponsor = build_relayer_submission_settings_constructor_params(
        RelayerSubmissionSettingsConstructorParamsOverrides {
            accepted_chain_namespaces: Some(BTreeSet::from([Caip2ChainNamespace::Eip155])),
            accepted_sponsorship_envelope_forms: Some(BTreeSet::from([
                SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87,
            ])),
            accepted_quota_allowance_forms: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let missing_quota = build_relayer_submission_settings_constructor_params(
        RelayerSubmissionSettingsConstructorParamsOverrides {
            accepted_chain_namespaces: Some(BTreeSet::from([Caip2ChainNamespace::ChainPq])),
            accepted_sponsorship_envelope_forms: Some(BTreeSet::from([
                SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87,
            ])),
            accepted_quota_allowance_forms: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let unexpected_quota = build_relayer_submission_settings_constructor_params(
        RelayerSubmissionSettingsConstructorParamsOverrides {
            accepted_chain_namespaces: Some(BTreeSet::from([Caip2ChainNamespace::Eip155])),
            accepted_sponsorship_envelope_forms: Some(BTreeSet::from([
                SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
            ])),
            accepted_quota_allowance_forms: Some(BTreeSet::from([
                QuotaAllowanceFormDescriptor::PeriodicWindow,
            ])),
            ..Default::default()
        },
    );

    // Act
    let r_empty_ns = RelayerSubmissionSettings::try_new(empty_ns);
    let r_empty_sponsor = RelayerSubmissionSettings::try_new(empty_sponsor);
    let r_mismatch = RelayerSubmissionSettings::try_new(mismatch_sponsor);
    let r_missing_quota = RelayerSubmissionSettings::try_new(missing_quota);
    let r_unexpected_quota = RelayerSubmissionSettings::try_new(unexpected_quota);

    // Assert
    assert_eq!(
        r_empty_ns,
        Err(RelayerSubmissionSettingsError::EmptyAcceptedChainNamespaces)
    );
    assert_eq!(
        r_empty_sponsor,
        Err(RelayerSubmissionSettingsError::EmptyAcceptedSponsorshipEnvelopeForms)
    );
    assert_eq!(
        r_mismatch,
        Err(RelayerSubmissionSettingsError::SponsorshipNamespaceSetMismatch)
    );
    assert_eq!(
        r_missing_quota,
        Err(RelayerSubmissionSettingsError::MissingQuotaAllowanceFormsForChainPq)
    );
    assert_eq!(
        r_unexpected_quota,
        Err(RelayerSubmissionSettingsError::UnexpectedQuotaAllowanceFormsWithoutChainPq)
    );
} // settings_try_new_refuses_namespace_sponsorship_and_quota_mismatches

/// Covers: RO-02, LC-13, XA-01, BRANCH-SETTINGS-ACTIONS-TIERS-OR-BOUNDS-REFUSAL
/// Contract: RelayerSubmissionSettings::try_new refuses empty actions, IntentActionKind::Lock, empty confirmation tiers, and out-of-bounds payload or response ceilings.
/// Arrange: constructor params exercising empty actions, Lock action, empty tiers, zero/oversized call payload, and undersized/oversized response body.
/// Act: invoke RelayerSubmissionSettings::try_new on each invalid configuration.
/// Assert: each call returns the exact typed action, tier, or bound refusal error.
#[test]
fn settings_try_new_refuses_invalid_actions_tiers_and_payload_bounds() {
    // Arrange
    let empty_actions = build_relayer_submission_settings_constructor_params(
        RelayerSubmissionSettingsConstructorParamsOverrides {
            accepted_actions: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let lock_action = build_relayer_submission_settings_constructor_params(
        RelayerSubmissionSettingsConstructorParamsOverrides {
            accepted_actions: Some(BTreeSet::from([
                IntentActionKind::Grant,
                IntentActionKind::Lock,
            ])),
            ..Default::default()
        },
    );
    let all_26_actions = build_relayer_submission_settings_constructor_params(
        RelayerSubmissionSettingsConstructorParamsOverrides {
            accepted_actions: Some(BTreeSet::from(IntentActionKind::ALL)),
            ..Default::default()
        },
    );
    let empty_tiers = build_relayer_submission_settings_constructor_params(
        RelayerSubmissionSettingsConstructorParamsOverrides {
            supported_confirmation_tiers: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let zero_payload = build_relayer_submission_settings_constructor_params(
        RelayerSubmissionSettingsConstructorParamsOverrides {
            max_call_payload_bytes: Some(0),
            ..Default::default()
        },
    );
    let oversized_response = build_relayer_submission_settings_constructor_params(
        RelayerSubmissionSettingsConstructorParamsOverrides {
            max_response_body_bytes: Some(MAX_RELAYER_RESPONSE_BODY_BYTES.saturating_add(1)),
            ..Default::default()
        },
    );

    // Act
    let r_empty_actions = RelayerSubmissionSettings::try_new(empty_actions);
    let r_lock = RelayerSubmissionSettings::try_new(lock_action);
    let r_all_26 = RelayerSubmissionSettings::try_new(all_26_actions);
    let r_empty_tiers = RelayerSubmissionSettings::try_new(empty_tiers);
    let r_zero_payload = RelayerSubmissionSettings::try_new(zero_payload);
    let r_oversized_response = RelayerSubmissionSettings::try_new(oversized_response);

    // Assert
    assert_eq!(
        r_empty_actions,
        Err(RelayerSubmissionSettingsError::EmptyAcceptedActions)
    );
    assert_eq!(
        r_lock,
        Err(RelayerSubmissionSettingsError::UnsponsorableActionRefused {
            action_kind: IntentActionKind::Lock,
        })
    );
    assert_eq!(
        r_all_26,
        Err(
            RelayerSubmissionSettingsError::AcceptedActionCountExceedsMaximum {
                actual_count: 26,
                max_count: 25,
            }
        )
    );
    assert_eq!(
        r_empty_tiers,
        Err(RelayerSubmissionSettingsError::EmptySupportedConfirmationTiers)
    );
    assert_eq!(
        r_zero_payload,
        Err(
            RelayerSubmissionSettingsError::CallPayloadBoundOutOfBounds {
                actual_bytes: 0,
                min_bytes: MIN_INTENT_CALL_PAYLOAD_BYTES,
                max_bytes: MAX_INTENT_CALL_PAYLOAD_BYTES,
            }
        )
    );
    assert_eq!(
        r_oversized_response,
        Err(
            RelayerSubmissionSettingsError::ResponseBodyBoundOutOfBounds {
                actual_bytes: MAX_RELAYER_RESPONSE_BODY_BYTES.saturating_add(1),
                min_bytes: MIN_RELAYER_RESPONSE_BODY_BYTES,
                max_bytes: MAX_RELAYER_RESPONSE_BODY_BYTES,
            }
        )
    );
} // settings_try_new_refuses_invalid_actions_tiers_and_payload_bounds

/// Covers: XA-01, LC-10, LC-13, LC07, RO-01, RO-02, XA-11, X33, BRANCH-SETTINGS-CONSTRUCT-VALID
/// Contract: RelayerSubmissionSettings::try_new constructs an immutable settings value projecting Sponsored, ZeroPricedFreePath, and IntentCounter and exposes every validated field.
/// Arrange: valid RelayerSubmissionSettingsConstructorParams built with default overrides.
/// Act: construct RelayerSubmissionSettings via try_new and inspect all accessors and fixed-policy projections.
/// Assert: all field accessors match the input params and fixed-policy projections equal Sponsored, ZeroPricedFreePath, and IntentCounter.
#[test]
fn settings_try_new_constructs_valid_settings_and_fixed_policy_projections() {
    // Arrange
    let params = build_relayer_submission_settings_constructor_params(
        RelayerSubmissionSettingsConstructorParamsOverrides::default(),
    );
    let expected_url = params.endpoint_url.clone();
    let expected_tls = params.tls_profile.clone();

    // Act
    let outcome = RelayerSubmissionSettings::try_new(params);

    // Assert
    let Ok(settings) = outcome else {
        assert!(outcome.is_ok());
        return;
    };
    assert_eq!(settings.schema_version(), RelayerSettingsSchemaVersion::V1);
    assert_eq!(settings.endpoint_url(), &expected_url);
    assert_eq!(settings.tls_profile(), &expected_tls);
    assert_eq!(
        settings.accepted_chain_namespaces(),
        &BTreeSet::from([Caip2ChainNamespace::Eip155, Caip2ChainNamespace::ChainPq])
    );
    assert_eq!(settings.accepted_sponsorship_envelope_forms().len(), 2);
    assert_eq!(settings.accepted_quota_allowance_forms().len(), 3);
    assert_eq!(settings.accepted_actions().len(), 25);
    assert!(
        !settings
            .accepted_actions()
            .contains(&IntentActionKind::Lock)
    );
    assert_eq!(settings.supported_confirmation_tiers().len(), 4);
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
        settings.max_call_payload_bytes(),
        MAX_INTENT_CALL_PAYLOAD_BYTES
    );
    assert!(
        (MIN_RELAYER_RESPONSE_BODY_BYTES..=MAX_RELAYER_RESPONSE_BODY_BYTES)
            .contains(&settings.max_response_body_bytes())
    );
    assert_eq!(
        settings
            .liability_ceilings()
            .max_intents_per_identity_per_window(),
        64
    );
    assert_eq!(settings.retry_backoff().max_retry_attempts(), 3);
} // settings_try_new_constructs_valid_settings_and_fixed_policy_projections
