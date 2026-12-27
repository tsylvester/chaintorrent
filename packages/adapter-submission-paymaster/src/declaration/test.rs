//! Unit tests covering `declare_paymaster_submission_member`, fixed paymaster member-policy constants, `PaymasterDeclarationError` `Display`/`Error::source`, and `test-support` builders/mocks.

use std::collections::BTreeSet;
use std::error::Error;
use std::num::NonZeroU64;

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainNamespace, IntentActionKind, MAX_EVM_SIGNED_INTENT_ENCODED_BYTES,
    MAX_PQ_SIGNED_INTENT_ENCODED_BYTES, SignedIntentFormDescriptor, ValidatedCaip2ChainIdParams,
};
use protocol_products::key_commitment::{
    ReplayKeyingModeIdentifier, TlsProfileDescriptorConstructorParamsOverrides,
    TlsProfileDescriptorFormDescriptor, build_tls_profile_descriptor,
};
use submission_port::declaration::{
    QuotaAllowanceFormDescriptor, SUBMISSION_RECEIPT_FIELD_INHERITANCE,
    SponsorshipEnvelopeFormDescriptor, SubmissionCrashRepetitionPolicy, SubmissionDeclarationError,
    SubmissionFinalityMode, SubmissionFundingMode, SubmissionIdentifier, SubmissionOperationKind,
    SubmissionPaymentClassForm, signed_intent_single_use_form_descriptor,
};

use crate::settings::{PaymasterSubmissionSettingsOverrides, build_paymaster_submission_settings};

use super::{
    DeclarePaymasterSubmissionMemberFn, PAYMASTER_COMPENSABLE_OPERATIONS,
    PAYMASTER_EMITTED_OUTCOME_RECORD_VERSION, PAYMASTER_FUNDING_MODE,
    PAYMASTER_HAS_FIXED_INNER_FAMILY_SELECTIONS, PAYMASTER_PAYMENT_CLASS,
    PAYMASTER_REPLAY_KEYING_MODE, PAYMASTER_REQUIRES_ZERO_RTT_DISABLED,
    PAYMASTER_RESUMABLE_OPERATIONS, PAYMASTER_SUBMISSION_IDENTIFIER,
    PAYMASTER_SUPPORTED_CONFIRMATION_TIERS, PAYMASTER_SUPPORTED_FINALITY_MODES,
    PAYMASTER_SUPPORTED_TLS_PROFILE_FORMS, PaymasterDeclarationDepsOverrides,
    PaymasterDeclarationError, PaymasterDeclarationParamsOverrides,
    PaymasterDeclarationPayloadOverrides, build_paymaster_declaration_deps,
    build_paymaster_declaration_params, build_paymaster_declaration_payload,
    build_paymaster_submission_member_declaration, declare_paymaster_submission_member,
    mock_declare_paymaster_submission_member,
};

fn assert_error_is_send_sync_static<T: Error + Send + Sync + 'static>() {}

fn base_chain_id() -> Caip2ChainId {
    Caip2ChainId::from_validated(ValidatedCaip2ChainIdParams {
        namespace: Caip2ChainNamespace::Eip155,
        chain_id: NonZeroU64::new(8_453).unwrap_or(NonZeroU64::MIN),
    })
}

fn chain_pq_chain_id() -> Caip2ChainId {
    Caip2ChainId::from_validated(ValidatedCaip2ChainIdParams {
        namespace: Caip2ChainNamespace::ChainPq,
        chain_id: NonZeroU64::new(512_001).unwrap_or(NonZeroU64::MIN),
    })
}

/// Covers: RO-01, LC-13, BRANCH-PAYMASTER-DECLARATION-UNSUPPORTED-FINALITY
/// Contract: declare_paymaster_submission_member refuses SubmissionFinalityMode::Terminal with PaymasterDeclarationError::UnsupportedFinalityMode.
/// Arrange: valid dual-namespace PaymasterSubmissionSettings and PaymasterDeclarationParams selecting SubmissionFinalityMode::Terminal.
/// Act: invoke declare_paymaster_submission_member.
/// Assert: returns exact Err(PaymasterDeclarationError::UnsupportedFinalityMode { finality_mode: SubmissionFinalityMode::Terminal }) and PAYMASTER_SUPPORTED_FINALITY_MODES excludes Terminal.
#[test]
fn declare_refuses_terminal_finality_mode() {
    // Arrange
    let settings =
        build_paymaster_submission_settings(PaymasterSubmissionSettingsOverrides::default());
    let deps = build_paymaster_declaration_deps(PaymasterDeclarationDepsOverrides {});
    let params = build_paymaster_declaration_params(PaymasterDeclarationParamsOverrides {
        finality_mode: Some(SubmissionFinalityMode::Terminal),
    });
    let payload = build_paymaster_declaration_payload(
        &settings,
        PaymasterDeclarationPayloadOverrides::default(),
    );

    // Act
    let result = declare_paymaster_submission_member(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(PaymasterDeclarationError::UnsupportedFinalityMode {
            finality_mode: SubmissionFinalityMode::Terminal,
        })
    );
    assert_eq!(
        PAYMASTER_SUPPORTED_FINALITY_MODES,
        [
            SubmissionFinalityMode::Compensable,
            SubmissionFinalityMode::Resumable,
        ]
    );
} // declare_refuses_terminal_finality_mode

/// Covers: LC-13, LC07, RO-01, RO-02, XA-11, X33, BRANCH-PAYMASTER-DECLARATION-COMPENSABLE-VALID
/// Contract: declare_paymaster_submission_member projects admitted dual-namespace PaymasterSubmissionSettings into a validated Compensable SubmissionMemberDeclaration with exact policy bindings, singleton TLS profile form binding, all confirmation tiers, single-use SignedIntent slot compatibility, and XA-11 TLS profile verification.
/// Arrange: valid dual-namespace PaymasterSubmissionSettings and Compensable PaymasterDeclarationParams.
/// Act: invoke declare_paymaster_submission_member and verify single-use SignedIntent slot descriptors and TLS profile admission.
/// Assert: returns Ok(declaration) matching every fixed constant, settings projection, Compensable finality/hook flags, singleton TLS profile form, and single-use SignedIntent bounds.
#[test]
fn declare_compensable_dual_namespace_projects_exact_member_declaration() {
    // Arrange
    let settings =
        build_paymaster_submission_settings(PaymasterSubmissionSettingsOverrides::default());
    let deps = build_paymaster_declaration_deps(PaymasterDeclarationDepsOverrides {});
    let params = build_paymaster_declaration_params(PaymasterDeclarationParamsOverrides {
        finality_mode: Some(SubmissionFinalityMode::Compensable),
    });
    let payload = build_paymaster_declaration_payload(
        &settings,
        PaymasterDeclarationPayloadOverrides::default(),
    );
    let expected_signed_intent_forms = BTreeSet::from([
        SignedIntentFormDescriptor::EvmEip712,
        SignedIntentFormDescriptor::PqNativeMlDsa87,
    ]);

    // Act
    let result = declare_paymaster_submission_member(&deps, params, payload);

    // Assert
    let Ok(declaration) = result else {
        assert!(result.is_ok(), "expected Ok(declaration), got {result:?}");
        return;
    };
    assert_eq!(declaration.identifier(), PAYMASTER_SUBMISSION_IDENTIFIER);
    assert_eq!(declaration.identifier(), SubmissionIdentifier::Paymaster);
    assert_eq!(declaration.funding_mode(), PAYMASTER_FUNDING_MODE);
    assert_eq!(declaration.funding_mode(), SubmissionFundingMode::Sponsored);
    assert_eq!(
        declaration.accepted_chain_namespaces(),
        settings.accepted_chain_namespaces()
    );
    assert_eq!(
        declaration.accepted_signed_intent_forms(),
        &expected_signed_intent_forms
    );
    assert_eq!(
        declaration.accepted_tls_profile_forms(),
        &BTreeSet::from([settings.tls_profile().form_descriptor()])
    );
    assert_eq!(
        PAYMASTER_SUPPORTED_TLS_PROFILE_FORMS,
        [
            TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
            TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
        ]
    );
    assert!(PAYMASTER_SUPPORTED_TLS_PROFILE_FORMS[0] < PAYMASTER_SUPPORTED_TLS_PROFILE_FORMS[1]);
    assert!(
        PAYMASTER_SUPPORTED_TLS_PROFILE_FORMS[0].wire_code()
            < PAYMASTER_SUPPORTED_TLS_PROFILE_FORMS[1].wire_code()
    );
    assert_eq!(
        declaration.accepted_sponsorship_envelope_forms(),
        settings.accepted_sponsorship_envelope_forms()
    );
    assert_eq!(
        declaration.accepted_quota_allowance_forms(),
        settings.accepted_quota_allowance_forms()
    );
    assert_eq!(
        declaration.accepted_payment_classes(),
        &BTreeSet::from([PAYMASTER_PAYMENT_CLASS])
    );
    assert_eq!(declaration.accepted_actions(), settings.accepted_actions());
    assert!(
        !declaration
            .accepted_actions()
            .contains(&IntentActionKind::Lock)
    );
    assert_eq!(
        declaration.supported_operations(),
        &BTreeSet::from(PAYMASTER_COMPENSABLE_OPERATIONS)
    );
    assert_eq!(
        declaration.supported_confirmation_tiers(),
        &BTreeSet::from(PAYMASTER_SUPPORTED_CONFIRMATION_TIERS)
    );
    assert_eq!(
        PAYMASTER_SUPPORTED_CONFIRMATION_TIERS,
        SettlementTierIdentifier::ALL
    );
    assert_eq!(
        declaration.emitted_outcome_record_versions(),
        &BTreeSet::from([PAYMASTER_EMITTED_OUTCOME_RECORD_VERSION])
    );
    assert_eq!(
        declaration.emitted_outcome_record_versions(),
        &BTreeSet::from([SettlementOutcomeRecordVersion::V1])
    );
    assert_eq!(
        declaration.output_field_inheritance(),
        &BTreeSet::from(SUBMISSION_RECEIPT_FIELD_INHERITANCE)
    );
    assert_eq!(
        declaration.replay_keying_mode(),
        PAYMASTER_REPLAY_KEYING_MODE
    );
    assert_eq!(
        declaration.replay_keying_mode(),
        ReplayKeyingModeIdentifier::IntentCounter
    );
    assert_eq!(
        declaration.requires_zero_rtt_disabled(),
        PAYMASTER_REQUIRES_ZERO_RTT_DISABLED
    );
    assert!(declaration.requires_zero_rtt_disabled());
    assert_eq!(
        declaration.max_call_payload_bytes(),
        settings.max_call_payload_bytes()
    );
    assert_eq!(
        declaration.max_sponsor_units(),
        settings.liability_bounds().max_sponsor_units_per_intent()
    );
    assert_eq!(
        declaration.has_fixed_inner_family_selections(),
        PAYMASTER_HAS_FIXED_INNER_FAMILY_SELECTIONS
    );
    assert!(!declaration.has_fixed_inner_family_selections());
    assert!(declaration.performs_irreversible_effect());
    assert_eq!(
        declaration.finality_mode(),
        SubmissionFinalityMode::Compensable
    );
    assert!(declaration.supports_idempotent_finalizer());
    assert!(declaration.supports_idempotent_compensation());
    assert_eq!(
        declaration.crash_repetition_policy(),
        SubmissionCrashRepetitionPolicy::KeyedLeaseReconciliation
    );
    assert!(declaration.can_raise_post_admission_refusal());
    assert!(declaration.refusal_can_follow_own_effect());
    assert!(
        declaration
            .admits_tls_profile(settings.tls_profile())
            .is_ok()
    );
    assert_eq!(
        signed_intent_single_use_form_descriptor(SignedIntentFormDescriptor::EvmEip712),
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: MAX_EVM_SIGNED_INTENT_ENCODED_BYTES,
        }
    );
    assert_eq!(
        signed_intent_single_use_form_descriptor(SignedIntentFormDescriptor::PqNativeMlDsa87),
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: MAX_PQ_SIGNED_INTENT_ENCODED_BYTES,
        }
    );
} // declare_compensable_dual_namespace_projects_exact_member_declaration

/// Covers: LC-13, LC07, RO-01, RO-02, XA-11, X33, BRANCH-PAYMASTER-DECLARATION-RESUMABLE-VALID
/// Contract: declare_paymaster_submission_member projects admitted PaymasterSubmissionSettings into a validated Resumable SubmissionMemberDeclaration limited to QueryReceipt with DirectIdempotentRetry and no irreversible effects or provisional hooks.
/// Arrange: valid dual-namespace PaymasterSubmissionSettings and Resumable PaymasterDeclarationParams.
/// Act: invoke declare_paymaster_submission_member.
/// Assert: returns Ok(declaration) with Resumable finality, QueryReceipt-only operations, performs_irreversible_effect == false, no finalizer/compensation hooks, DirectIdempotentRetry, and refusal_can_follow_own_effect == false.
#[test]
fn declare_resumable_projects_read_only_query_receipt_declaration() {
    // Arrange
    let settings =
        build_paymaster_submission_settings(PaymasterSubmissionSettingsOverrides::default());
    let deps = build_paymaster_declaration_deps(PaymasterDeclarationDepsOverrides {});
    let params = build_paymaster_declaration_params(PaymasterDeclarationParamsOverrides {
        finality_mode: Some(SubmissionFinalityMode::Resumable),
    });
    let payload = build_paymaster_declaration_payload(
        &settings,
        PaymasterDeclarationPayloadOverrides::default(),
    );

    // Act
    let result = declare_paymaster_submission_member(&deps, params, payload);

    // Assert
    let Ok(declaration) = result else {
        assert!(result.is_ok(), "expected Ok(declaration), got {result:?}");
        return;
    };
    assert_eq!(declaration.identifier(), SubmissionIdentifier::Paymaster);
    assert_eq!(declaration.funding_mode(), SubmissionFundingMode::Sponsored);
    assert_eq!(
        declaration.finality_mode(),
        SubmissionFinalityMode::Resumable
    );
    assert!(!declaration.performs_irreversible_effect());
    assert_eq!(
        declaration.supported_operations(),
        &BTreeSet::from(PAYMASTER_RESUMABLE_OPERATIONS)
    );
    assert_eq!(
        declaration.supported_operations(),
        &BTreeSet::from([SubmissionOperationKind::QueryReceipt])
    );
    assert!(!declaration.supports_idempotent_finalizer());
    assert!(!declaration.supports_idempotent_compensation());
    assert_eq!(
        declaration.crash_repetition_policy(),
        SubmissionCrashRepetitionPolicy::DirectIdempotentRetry
    );
    assert!(declaration.can_raise_post_admission_refusal());
    assert!(!declaration.refusal_can_follow_own_effect());
    assert_eq!(
        declaration.accepted_payment_classes(),
        &BTreeSet::from([SubmissionPaymentClassForm::ZeroPricedFreePath])
    );
    assert_eq!(
        declaration.accepted_tls_profile_forms(),
        &BTreeSet::from([settings.tls_profile().form_descriptor()])
    );
    assert_eq!(
        declaration.supported_confirmation_tiers(),
        &BTreeSet::from(SettlementTierIdentifier::ALL)
    );
} // declare_resumable_projects_read_only_query_receipt_declaration

/// Covers: XA-11, RO-01, BRANCH-PAYMASTER-DECLARATION-COMPENSABLE-VALID, BRANCH-PAYMASTER-DECLARATION-RESUMABLE-VALID
/// Contract: accepted_tls_profile_forms binds strictly to the configured settings.tls_profile().form_descriptor() singleton so WebPkiBrowserEndpoint and PinnedMlDsa87Channel instances admit only their own TLS profile form.
/// Arrange: one PaymasterSubmissionSettings configured with WebPkiBrowserEndpoint and one configured with PinnedMlDsa87Channel.
/// Act: build declarations for both and check admits_tls_profile against both matching and mismatched TlsProfileDescriptors.
/// Assert: each declaration exposes only its configured form_descriptor(), admits its own profile, and rejects the opposite profile form.
#[test]
fn declare_binds_tls_profile_form_to_configured_singleton() {
    // Arrange
    let webpki_profile =
        build_tls_profile_descriptor(TlsProfileDescriptorConstructorParamsOverrides {
            form_descriptor: Some(TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint),
            ..TlsProfileDescriptorConstructorParamsOverrides::default()
        });
    let pinned_profile =
        build_tls_profile_descriptor(TlsProfileDescriptorConstructorParamsOverrides {
            form_descriptor: Some(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
            ..TlsProfileDescriptorConstructorParamsOverrides::default()
        });
    let webpki_settings =
        build_paymaster_submission_settings(PaymasterSubmissionSettingsOverrides {
            tls_profile: Some(webpki_profile.clone()),
            ..PaymasterSubmissionSettingsOverrides::default()
        });
    let pinned_settings =
        build_paymaster_submission_settings(PaymasterSubmissionSettingsOverrides {
            tls_profile: Some(pinned_profile.clone()),
            ..PaymasterSubmissionSettingsOverrides::default()
        });
    let deps = build_paymaster_declaration_deps(PaymasterDeclarationDepsOverrides {});

    // Act
    let webpki_decl = declare_paymaster_submission_member(
        &deps,
        build_paymaster_declaration_params(PaymasterDeclarationParamsOverrides {
            finality_mode: Some(SubmissionFinalityMode::Compensable),
        }),
        build_paymaster_declaration_payload(
            &webpki_settings,
            PaymasterDeclarationPayloadOverrides::default(),
        ),
    );
    let pinned_decl = declare_paymaster_submission_member(
        &deps,
        build_paymaster_declaration_params(PaymasterDeclarationParamsOverrides {
            finality_mode: Some(SubmissionFinalityMode::Resumable),
        }),
        build_paymaster_declaration_payload(
            &pinned_settings,
            PaymasterDeclarationPayloadOverrides::default(),
        ),
    );

    // Assert
    let Ok(webpki_decl) = webpki_decl else {
        assert!(webpki_decl.is_ok(), "expected Ok, got {webpki_decl:?}");
        return;
    };
    let Ok(pinned_decl) = pinned_decl else {
        assert!(pinned_decl.is_ok(), "expected Ok, got {pinned_decl:?}");
        return;
    };
    assert_eq!(
        webpki_decl.accepted_tls_profile_forms(),
        &BTreeSet::from([TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint])
    );
    assert!(webpki_decl.admits_tls_profile(&webpki_profile).is_ok());
    assert_eq!(
        webpki_decl.admits_tls_profile(&pinned_profile),
        Err(SubmissionDeclarationError::TlsProfileFormNotAccepted {
            actual_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
        })
    );

    assert_eq!(
        pinned_decl.accepted_tls_profile_forms(),
        &BTreeSet::from([TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel])
    );
    assert!(pinned_decl.admits_tls_profile(&pinned_profile).is_ok());
    assert_eq!(
        pinned_decl.admits_tls_profile(&webpki_profile),
        Err(SubmissionDeclarationError::TlsProfileFormNotAccepted {
            actual_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
        })
    );
} // declare_binds_tls_profile_form_to_configured_singleton

/// Covers: LC-13, LC07, RO-01, BRANCH-PAYMASTER-DECLARATION-COMPENSABLE-VALID, BRANCH-PAYMASTER-DECLARATION-RESUMABLE-VALID
/// Contract: single-namespace Eip155-only and ChainPq-only PaymasterSubmissionSettings project deterministically onto the matching single SignedIntentFormDescriptor, SponsorshipEnvelopeFormDescriptor, and QuotaAllowanceFormDescriptor sets.
/// Arrange: Eip155-only settings (empty quota forms) and ChainPq-only settings (all three quota forms).
/// Act: invoke declare_paymaster_submission_member for Eip155-only (Compensable) and ChainPq-only (Resumable).
/// Assert: Eip155-only projects {EvmEip712}, {BaseErc4337Paymaster}, and empty quota forms; ChainPq-only projects {PqNativeMlDsa87}, {ChainPqNativeMlDsa87}, and all QuotaAllowanceFormDescriptor variants.
#[test]
fn declare_single_namespace_settings_projects_exact_signed_intent_and_quota_sets() {
    // Arrange
    let eip155_settings =
        build_paymaster_submission_settings(PaymasterSubmissionSettingsOverrides {
            admitted_chain_ids: Some(BTreeSet::from([base_chain_id()])),
            ..PaymasterSubmissionSettingsOverrides::default()
        });
    let chain_pq_settings =
        build_paymaster_submission_settings(PaymasterSubmissionSettingsOverrides {
            admitted_chain_ids: Some(BTreeSet::from([chain_pq_chain_id()])),
            ..PaymasterSubmissionSettingsOverrides::default()
        });
    let deps = build_paymaster_declaration_deps(PaymasterDeclarationDepsOverrides {});

    // Act
    let eip155_decl = declare_paymaster_submission_member(
        &deps,
        build_paymaster_declaration_params(PaymasterDeclarationParamsOverrides {
            finality_mode: Some(SubmissionFinalityMode::Compensable),
        }),
        build_paymaster_declaration_payload(
            &eip155_settings,
            PaymasterDeclarationPayloadOverrides::default(),
        ),
    );
    let chain_pq_decl = declare_paymaster_submission_member(
        &deps,
        build_paymaster_declaration_params(PaymasterDeclarationParamsOverrides {
            finality_mode: Some(SubmissionFinalityMode::Resumable),
        }),
        build_paymaster_declaration_payload(
            &chain_pq_settings,
            PaymasterDeclarationPayloadOverrides::default(),
        ),
    );

    // Assert
    let Ok(eip155_decl) = eip155_decl else {
        assert!(eip155_decl.is_ok(), "expected Ok, got {eip155_decl:?}");
        return;
    };
    let Ok(chain_pq_decl) = chain_pq_decl else {
        assert!(chain_pq_decl.is_ok(), "expected Ok, got {chain_pq_decl:?}");
        return;
    };
    assert_eq!(
        eip155_decl.accepted_signed_intent_forms(),
        &BTreeSet::from([SignedIntentFormDescriptor::EvmEip712])
    );
    assert_eq!(
        eip155_decl.accepted_sponsorship_envelope_forms(),
        &BTreeSet::from([SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster])
    );
    assert!(eip155_decl.accepted_quota_allowance_forms().is_empty());

    assert_eq!(
        chain_pq_decl.accepted_signed_intent_forms(),
        &BTreeSet::from([SignedIntentFormDescriptor::PqNativeMlDsa87])
    );
    assert_eq!(
        chain_pq_decl.accepted_sponsorship_envelope_forms(),
        &BTreeSet::from([SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87])
    );
    assert_eq!(
        chain_pq_decl.accepted_quota_allowance_forms(),
        &BTreeSet::from(QuotaAllowanceFormDescriptor::ALL)
    );
} // declare_single_namespace_settings_projects_exact_signed_intent_and_quota_sets

/// Covers: RO-01, XA-11, BRANCH-PAYMASTER-DECLARATION-ERROR-DISPLAY-AND-SOURCE
/// Contract: PaymasterDeclarationError is Send+Sync+'static, formats secret-free diagnostics via Display, delegates Error::source solely to SubmissionDeclaration(error), and test-support builders/mocks match their declared signatures.
/// Arrange: UnsupportedFinalityMode and SubmissionDeclaration error variants, plus test-support builder and function mock.
/// Act: evaluate Display, Error::source, downcast_ref::<SubmissionDeclarationError>, build_paymaster_submission_member_declaration, and mock_declare_paymaster_submission_member.
/// Assert: UnsupportedFinalityMode mentions "terminal" and has source() == None; SubmissionDeclaration formats upstream error and downcasts source() to SubmissionDeclarationError; builder and mock produce valid declarations.
#[test]
fn error_display_source_and_test_support_builders_and_mock_hold() {
    // Arrange
    assert_error_is_send_sync_static::<PaymasterDeclarationError>();
    let unsupported_err = PaymasterDeclarationError::UnsupportedFinalityMode {
        finality_mode: SubmissionFinalityMode::Terminal,
    };
    let inner_err = SubmissionDeclarationError::ZeroRttMustBeDisabled;
    let wrapped_err = PaymasterDeclarationError::SubmissionDeclaration(inner_err.clone());
    let mock_fn: DeclarePaymasterSubmissionMemberFn = mock_declare_paymaster_submission_member;
    let settings =
        build_paymaster_submission_settings(PaymasterSubmissionSettingsOverrides::default());
    let deps = build_paymaster_declaration_deps(PaymasterDeclarationDepsOverrides {});
    let params = build_paymaster_declaration_params(PaymasterDeclarationParamsOverrides::default());
    let payload = build_paymaster_declaration_payload(
        &settings,
        PaymasterDeclarationPayloadOverrides::default(),
    );

    // Act
    let unsupported_text = unsupported_err.to_string();
    let wrapped_text = wrapped_err.to_string();
    let unsupported_source = unsupported_err.source();
    let wrapped_source = wrapped_err
        .source()
        .and_then(|src| src.downcast_ref::<SubmissionDeclarationError>());
    let built_decl = build_paymaster_submission_member_declaration(
        PaymasterDeclarationParamsOverrides::default(),
    );
    let built_resumable =
        build_paymaster_submission_member_declaration(PaymasterDeclarationParamsOverrides {
            finality_mode: Some(SubmissionFinalityMode::Resumable),
        });
    let mock_result = mock_fn(&deps, params, payload);

    // Assert
    assert!(unsupported_text.contains(SubmissionFinalityMode::Terminal.name()));
    assert!(unsupported_source.is_none());
    assert!(wrapped_text.contains(&inner_err.to_string()));
    assert_eq!(wrapped_source, Some(&inner_err));
    assert_eq!(
        built_decl.finality_mode(),
        SubmissionFinalityMode::Compensable
    );
    assert_eq!(
        built_resumable.finality_mode(),
        SubmissionFinalityMode::Resumable
    );
    assert_eq!(mock_result, Ok(built_decl));
} // error_display_source_and_test_support_builders_and_mock_hold
