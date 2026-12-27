//! Unit tests covering `declare_relayer_submission_member`, fixed relayer member-policy constants, `RelayerDeclarationError` `Display`/`Error::source`, and `test-support` builders/mocks.

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentActionKind, MAX_EVM_SIGNED_INTENT_ENCODED_BYTES,
    MAX_PQ_SIGNED_INTENT_ENCODED_BYTES, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    ReplayKeyingModeIdentifier, TlsProfileDescriptorFormDescriptor,
};
use submission_port::declaration::{
    QuotaAllowanceFormDescriptor, SUBMISSION_RECEIPT_FIELD_INHERITANCE,
    SponsorshipEnvelopeFormDescriptor, SubmissionCrashRepetitionPolicy, SubmissionDeclarationError,
    SubmissionFinalityMode, SubmissionFundingMode, SubmissionIdentifier, SubmissionOperationKind,
    SubmissionPaymentClassForm, signed_intent_single_use_form_descriptor,
};

use crate::settings::{
    RelayerSubmissionSettingsConstructorParamsOverrides, build_relayer_submission_settings,
};

use super::{
    DeclareRelayerSubmissionMemberFn, RELAYER_COMPENSABLE_OPERATIONS,
    RELAYER_EMITTED_OUTCOME_RECORD_VERSION, RELAYER_FUNDING_MODE,
    RELAYER_HAS_FIXED_INNER_FAMILY_SELECTIONS, RELAYER_PAYMENT_CLASS, RELAYER_REPLAY_KEYING_MODE,
    RELAYER_REQUIRES_ZERO_RTT_DISABLED, RELAYER_RESUMABLE_OPERATIONS,
    RELAYER_SUBMISSION_IDENTIFIER, RELAYER_SUPPORTED_FINALITY_MODES, RELAYER_TLS_PROFILE_FORM,
    RelayerDeclarationDepsOverrides, RelayerDeclarationError, RelayerDeclarationParamsOverrides,
    RelayerDeclarationPayloadOverrides, build_relayer_declaration_deps,
    build_relayer_declaration_params, build_relayer_declaration_payload,
    build_relayer_submission_member_declaration, declare_relayer_submission_member,
    mock_declare_relayer_submission_member,
};

fn assert_error_is_send_sync_static<T: Error + Send + Sync + 'static>() {}

/// Covers: RO-01, LC-13, BRANCH-RELAYER-DECLARATION-UNSUPPORTED-FINALITY
/// Contract: declare_relayer_submission_member refuses SubmissionFinalityMode::Terminal with RelayerDeclarationError::UnsupportedFinalityMode.
/// Arrange: valid dual-namespace RelayerSubmissionSettings and RelayerDeclarationParams selecting SubmissionFinalityMode::Terminal.
/// Act: invoke declare_relayer_submission_member.
/// Assert: returns exact Err(RelayerDeclarationError::UnsupportedFinalityMode { finality_mode: SubmissionFinalityMode::Terminal }).
#[test]
fn declare_refuses_terminal_finality_mode() {
    // Arrange
    let settings = build_relayer_submission_settings(
        RelayerSubmissionSettingsConstructorParamsOverrides::default(),
    );
    let deps = build_relayer_declaration_deps(RelayerDeclarationDepsOverrides {});
    let params = build_relayer_declaration_params(RelayerDeclarationParamsOverrides {
        finality_mode: Some(SubmissionFinalityMode::Terminal),
    });
    let payload =
        build_relayer_declaration_payload(&settings, RelayerDeclarationPayloadOverrides::default());

    // Act
    let result = declare_relayer_submission_member(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(RelayerDeclarationError::UnsupportedFinalityMode {
            finality_mode: SubmissionFinalityMode::Terminal,
        })
    );
    assert_eq!(
        RELAYER_SUPPORTED_FINALITY_MODES,
        [
            SubmissionFinalityMode::Compensable,
            SubmissionFinalityMode::Resumable,
        ]
    );
} // declare_refuses_terminal_finality_mode

/// Covers: LC-13, LC07, RO-01, RO-02, XA-11, X33, BRANCH-RELAYER-DECLARATION-COMPENSABLE-VALID
/// Contract: declare_relayer_submission_member projects admitted dual-namespace RelayerSubmissionSettings into a validated Compensable SubmissionMemberDeclaration with exact policy bindings, single-use SignedIntent slot compatibility, and XA-11 TLS profile verification.
/// Arrange: valid dual-namespace RelayerSubmissionSettings and Compensable RelayerDeclarationParams.
/// Act: call declare_relayer_submission_member and verify single-use SignedIntent slot descriptors and TLS profile admission.
/// Assert: returns Ok(declaration) matching every fixed constant, settings projection, Compensable finality/hook flags, and single-use SignedIntent bounds.
#[test]
fn declare_compensable_dual_namespace_projects_exact_member_declaration() {
    // Arrange
    let settings = build_relayer_submission_settings(
        RelayerSubmissionSettingsConstructorParamsOverrides::default(),
    );
    let deps = build_relayer_declaration_deps(RelayerDeclarationDepsOverrides {});
    let params = build_relayer_declaration_params(RelayerDeclarationParamsOverrides {
        finality_mode: Some(SubmissionFinalityMode::Compensable),
    });
    let payload =
        build_relayer_declaration_payload(&settings, RelayerDeclarationPayloadOverrides::default());
    let expected_signed_intent_forms = BTreeSet::from([
        SignedIntentFormDescriptor::EvmEip712,
        SignedIntentFormDescriptor::PqNativeMlDsa87,
    ]);

    // Act
    let result = declare_relayer_submission_member(&deps, params, payload);

    // Assert
    let Ok(declaration) = result else {
        assert!(result.is_ok(), "expected Ok(declaration), got {result:?}");
        return;
    };
    assert_eq!(declaration.identifier(), RELAYER_SUBMISSION_IDENTIFIER);
    assert_eq!(declaration.identifier(), SubmissionIdentifier::Relayer);
    assert_eq!(declaration.funding_mode(), RELAYER_FUNDING_MODE);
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
        &BTreeSet::from([RELAYER_TLS_PROFILE_FORM])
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
        &BTreeSet::from([RELAYER_PAYMENT_CLASS])
    );
    assert_eq!(declaration.accepted_actions(), settings.accepted_actions());
    assert!(
        !declaration
            .accepted_actions()
            .contains(&IntentActionKind::Lock)
    );
    assert_eq!(
        declaration.supported_operations(),
        &BTreeSet::from(RELAYER_COMPENSABLE_OPERATIONS)
    );
    assert_eq!(
        declaration.supported_confirmation_tiers(),
        settings.supported_confirmation_tiers()
    );
    assert_eq!(
        declaration.emitted_outcome_record_versions(),
        &BTreeSet::from([RELAYER_EMITTED_OUTCOME_RECORD_VERSION])
    );
    assert_eq!(
        declaration.emitted_outcome_record_versions(),
        &BTreeSet::from([SettlementOutcomeRecordVersion::V1])
    );
    assert_eq!(
        declaration.output_field_inheritance(),
        &BTreeSet::from(SUBMISSION_RECEIPT_FIELD_INHERITANCE)
    );
    assert_eq!(declaration.replay_keying_mode(), RELAYER_REPLAY_KEYING_MODE);
    assert_eq!(
        declaration.replay_keying_mode(),
        ReplayKeyingModeIdentifier::IntentCounter
    );
    assert_eq!(
        declaration.requires_zero_rtt_disabled(),
        RELAYER_REQUIRES_ZERO_RTT_DISABLED
    );
    assert!(declaration.requires_zero_rtt_disabled());
    assert_eq!(
        declaration.max_call_payload_bytes(),
        settings.max_call_payload_bytes()
    );
    assert_eq!(
        declaration.max_sponsor_units(),
        settings.liability_ceilings().max_per_intent_sponsor_units()
    );
    assert_eq!(
        declaration.has_fixed_inner_family_selections(),
        RELAYER_HAS_FIXED_INNER_FAMILY_SELECTIONS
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

/// Covers: LC-13, LC07, RO-01, RO-02, XA-11, X33, BRANCH-RELAYER-DECLARATION-RESUMABLE-VALID
/// Contract: declare_relayer_submission_member projects admitted RelayerSubmissionSettings into a validated Resumable SubmissionMemberDeclaration limited to QueryReceipt with DirectIdempotentRetry and no irreversible effects or provisional hooks.
/// Arrange: valid dual-namespace RelayerSubmissionSettings and Resumable RelayerDeclarationParams.
/// Act: invoke declare_relayer_submission_member.
/// Assert: returns Ok(declaration) with Resumable finality, QueryReceipt-only operations, performs_irreversible_effect == false, no finalizer/compensation hooks, DirectIdempotentRetry, and refusal_can_follow_own_effect == false.
#[test]
fn declare_resumable_projects_read_only_query_receipt_declaration() {
    // Arrange
    let settings = build_relayer_submission_settings(
        RelayerSubmissionSettingsConstructorParamsOverrides::default(),
    );
    let deps = build_relayer_declaration_deps(RelayerDeclarationDepsOverrides {});
    let params = build_relayer_declaration_params(RelayerDeclarationParamsOverrides {
        finality_mode: Some(SubmissionFinalityMode::Resumable),
    });
    let payload =
        build_relayer_declaration_payload(&settings, RelayerDeclarationPayloadOverrides::default());

    // Act
    let result = declare_relayer_submission_member(&deps, params, payload);

    // Assert
    let Ok(declaration) = result else {
        assert!(result.is_ok(), "expected Ok(declaration), got {result:?}");
        return;
    };
    assert_eq!(declaration.identifier(), SubmissionIdentifier::Relayer);
    assert_eq!(declaration.funding_mode(), SubmissionFundingMode::Sponsored);
    assert_eq!(
        declaration.finality_mode(),
        SubmissionFinalityMode::Resumable
    );
    assert!(!declaration.performs_irreversible_effect());
    assert_eq!(
        declaration.supported_operations(),
        &BTreeSet::from(RELAYER_RESUMABLE_OPERATIONS)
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
        &BTreeSet::from([TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel])
    );
} // declare_resumable_projects_read_only_query_receipt_declaration

/// Covers: LC-13, LC07, RO-01, BRANCH-RELAYER-DECLARATION-COMPENSABLE-VALID, BRANCH-RELAYER-DECLARATION-RESUMABLE-VALID
/// Contract: single-namespace Eip155-only and ChainPq-only RelayerSubmissionSettings project deterministically onto the matching single SignedIntentFormDescriptor, SponsorshipEnvelopeFormDescriptor, and QuotaAllowanceFormDescriptor sets.
/// Arrange: Eip155-only settings (empty quota forms) and ChainPq-only settings (all three quota forms).
/// Act: invoke declare_relayer_submission_member for Eip155-only (Compensable) and ChainPq-only (Resumable).
/// Assert: Eip155-only projects {EvmEip712} and empty quota forms; ChainPq-only projects {PqNativeMlDsa87} and all QuotaAllowanceFormDescriptor variants.
#[test]
fn declare_single_namespace_settings_projects_exact_signed_intent_and_quota_sets() {
    // Arrange
    let eip155_settings =
        build_relayer_submission_settings(RelayerSubmissionSettingsConstructorParamsOverrides {
            accepted_chain_namespaces: Some(BTreeSet::from([Caip2ChainNamespace::Eip155])),
            ..RelayerSubmissionSettingsConstructorParamsOverrides::default()
        });
    let chain_pq_settings =
        build_relayer_submission_settings(RelayerSubmissionSettingsConstructorParamsOverrides {
            accepted_chain_namespaces: Some(BTreeSet::from([Caip2ChainNamespace::ChainPq])),
            ..RelayerSubmissionSettingsConstructorParamsOverrides::default()
        });
    let deps = build_relayer_declaration_deps(RelayerDeclarationDepsOverrides {});

    // Act
    let eip155_decl = declare_relayer_submission_member(
        &deps,
        build_relayer_declaration_params(RelayerDeclarationParamsOverrides {
            finality_mode: Some(SubmissionFinalityMode::Compensable),
        }),
        build_relayer_declaration_payload(
            &eip155_settings,
            RelayerDeclarationPayloadOverrides::default(),
        ),
    );
    let chain_pq_decl = declare_relayer_submission_member(
        &deps,
        build_relayer_declaration_params(RelayerDeclarationParamsOverrides {
            finality_mode: Some(SubmissionFinalityMode::Resumable),
        }),
        build_relayer_declaration_payload(
            &chain_pq_settings,
            RelayerDeclarationPayloadOverrides::default(),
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

/// Covers: RO-01, XA-11, BRANCH-RELAYER-DECLARATION-ERROR-DISPLAY-AND-SOURCE
/// Contract: RelayerDeclarationError is Send+Sync+'static, formats secret-free diagnostics via Display, delegates Error::source solely to SubmissionDeclaration(error), and test-support builders/mocks match their declared signatures.
/// Arrange: UnsupportedFinalityMode and SubmissionDeclaration error variants, plus test-support builder and function mock.
/// Act: evaluate Display, Error::source, downcast_ref::<SubmissionDeclarationError>, build_relayer_submission_member_declaration, and mock_declare_relayer_submission_member.
/// Assert: UnsupportedFinalityMode mentions "terminal" and has source() == None; SubmissionDeclaration formats upstream error and downcasts source() to SubmissionDeclarationError; builder and mock produce valid declarations.
#[test]
fn error_display_source_and_test_support_builders_and_mock_hold() {
    // Arrange
    assert_error_is_send_sync_static::<RelayerDeclarationError>();
    let unsupported_err = RelayerDeclarationError::UnsupportedFinalityMode {
        finality_mode: SubmissionFinalityMode::Terminal,
    };
    let inner_err = SubmissionDeclarationError::ZeroRttMustBeDisabled;
    let wrapped_err = RelayerDeclarationError::SubmissionDeclaration(inner_err.clone());
    let mock_fn: DeclareRelayerSubmissionMemberFn = mock_declare_relayer_submission_member;
    let settings = build_relayer_submission_settings(
        RelayerSubmissionSettingsConstructorParamsOverrides::default(),
    );
    let deps = build_relayer_declaration_deps(RelayerDeclarationDepsOverrides {});
    let params = build_relayer_declaration_params(RelayerDeclarationParamsOverrides::default());
    let payload =
        build_relayer_declaration_payload(&settings, RelayerDeclarationPayloadOverrides::default());

    // Act
    let unsupported_text = unsupported_err.to_string();
    let wrapped_text = wrapped_err.to_string();
    let unsupported_source = unsupported_err.source();
    let wrapped_source = wrapped_err
        .source()
        .and_then(|src| src.downcast_ref::<SubmissionDeclarationError>());
    let built_decl =
        build_relayer_submission_member_declaration(RelayerDeclarationParamsOverrides::default());
    let built_resumable =
        build_relayer_submission_member_declaration(RelayerDeclarationParamsOverrides {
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
