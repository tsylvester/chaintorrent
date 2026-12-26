//! Unit tests covering all 29 [`super::FirewallReconcileError`] variants for `< 128` byte footprint, `Display`, `Error::source`, escalation classification, inspectors, and single-use recovery.

use std::error::Error;
use std::mem::size_of;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, FencingToken, FencingTokenConstructorParams,
    build_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::{SingleUseScope, SingleUseWrapperError};
use idempotency_store_port::declaration::{
    IdempotencyNamespace, IdempotencyNamespaceConstructorParams, IdempotencyStoreOperationKind,
    SingleUseCustodySlotForm,
};
use protocol_products::deployment_identity::DeploymentIdentityError;

use crate::acceptance::FirewallCompositionRefusal;
use crate::declaration::{
    FirewallActivePresenceForm, FirewallDeclarationError, FirewallIdentifier,
    FirewallOperationKind, FirewallRuleFormDescriptor, FirewallRuleLabel,
    FirewallRuleLabelConstructorParams, FirewallRuleSpecConstructorParamsOverrides,
    build_firewall_rule_spec,
};
use crate::error::{FirewallError, FirewallErrorConstructorParamsOverrides, build_firewall_error};
use crate::port::{
    FirewallOutputConstructorParamsOverrides, FirewallPortConstructionError, build_firewall_output,
};

use super::super::{
    FirewallEscalationDisposition, FirewallOutcomeCodecError, FirewallReconcileConstructionError,
    FirewallReconcileError, FirewallReconcileFingerprintContext, FirewallReconcileMember,
    FirewallSettledPortFailure, FirewallUnsettledPortFailure, ReconcileFirewallDeps,
    ReconcileFirewallPayload, build_firewall_contradictory_state_detail,
    build_firewall_fingerprint_mismatch_detail, build_firewall_rule_spec_mismatch_detail,
    build_firewall_settled_port_failure, build_firewall_unsettled_port_failure,
};

/// Covers: XA-03@v2, SI-19@v2, BRANCH-RECONCILE-ERROR-ESCALATION-AND-INSPECTORS, BRANCH-RECONCILE-ERROR-SINGLE-USE-RECOVERY, BRANCH-RECONCILE-ERROR-DISPLAY-AND-SOURCE
/// Contract: FirewallReconcileError stays < 128 bytes and Send + Sync + 'static, formats secret-free Display across all 29 variants, delegates Error::source on all 13 wrapped variants and returns None on all 16 local variants, and classifies escalation_disposition, firewall_error, idempotency_store_error, replayed_failure_outcome, and into_unconsumed_presence_nonce accurately.
/// Arrange: one constructed instance for each of the 13 source-delegating and 16 local FirewallReconcileError variants paired with expected escalation and inspector flags.
/// Act: verify size_of, Send + Sync + 'static bounds, Display, Error::source, escalation_disposition, firewall_error, idempotency_store_error, replayed_failure_outcome, and into_unconsumed_presence_nonce across every variant.
/// Assert: size < 128 bytes, every Display string is non-empty, source() matches the 13 vs 16 split, every variant matches its exact escalation_disposition and inspector presence flags, and all 16 local variants return None from into_unconsumed_presence_nonce.
#[test]
fn reconcile_error_covers_all_29_variants_display_source_inspectors_and_footprint() {
    // Arrange
    fn assert_send_sync_static<T: Send + Sync + 'static>() {}
    let decl_err: FirewallDeclarationError =
        FirewallRuleLabel::try_new(FirewallRuleLabelConstructorParams {
            label: String::new(),
        })
        .expect_err("empty label fails");
    let port_err = FirewallPortConstructionError::MissingSettledFencingToken {
        output_form: build_firewall_output(FirewallOutputConstructorParamsOverrides::default())
            .output_form(),
    };
    let comp_err = FirewallCompositionRefusal::PlatformMismatch {
        declared_identifier: FirewallIdentifier::Linux,
        actual_platform: FirewallIdentifier::Macos,
    };
    let id_err = DeploymentIdentityError::UnsupportedEncodingVersion { wire_code: 9 };
    let prim_err = FencingToken::try_new(FencingTokenConstructorParams { sequence: 0 })
        .expect_err("zero token fails");
    let store_decl_err = IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
        namespace: String::new(),
    })
    .expect_err("empty ns fails");
    let store_err =
        idempotency_store_port::error::build_idempotency_store_error(Default::default());
    let su_err = SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
        scope: SingleUseScope::EntitlementScope,
    };
    let codec_err = FirewallOutcomeCodecError::InvalidUtf8RuleLabel;
    let fw_err: FirewallError =
        build_firewall_error(FirewallErrorConstructorParamsOverrides::default());

    let delegating: Vec<(
        FirewallReconcileError,
        FirewallEscalationDisposition,
        bool,
        bool,
    )> = vec![
        (
            FirewallReconcileError::Declaration(Box::new(decl_err)),
            FirewallEscalationDisposition::Clear,
            false,
            false,
        ),
        (
            FirewallReconcileError::PortConstruction(Box::new(port_err)),
            FirewallEscalationDisposition::EscalateToOperator,
            false,
            false,
        ),
        (
            FirewallReconcileError::FirewallComposition(Box::new(comp_err)),
            FirewallEscalationDisposition::Clear,
            false,
            false,
        ),
        (
            FirewallReconcileError::DeploymentIdentity(Box::new(id_err)),
            FirewallEscalationDisposition::Clear,
            false,
            false,
        ),
        (
            FirewallReconcileError::IdempotencyPrimitive(prim_err),
            FirewallEscalationDisposition::Clear,
            false,
            false,
        ),
        (
            FirewallReconcileError::IdempotencyStoreDeclaration(Box::new(store_decl_err)),
            FirewallEscalationDisposition::Clear,
            false,
            false,
        ),
        (
            FirewallReconcileError::IdempotencyStore(Box::new(store_err)),
            FirewallEscalationDisposition::RetryAfterLapse,
            false,
            true,
        ),
        (
            FirewallReconcileError::SingleUseWrapper(su_err),
            FirewallEscalationDisposition::EscalateToOperator,
            false,
            false,
        ),
        (
            FirewallReconcileError::OutcomeCodec(codec_err),
            FirewallEscalationDisposition::EscalateToOperator,
            false,
            false,
        ),
        (
            FirewallReconcileError::FirewallQuery(fw_err),
            FirewallEscalationDisposition::RetryAfterLapse,
            true,
            false,
        ),
        (
            FirewallReconcileError::DefinitiveRefusalSettled(Box::new(
                build_firewall_settled_port_failure(Default::default()),
            )),
            FirewallEscalationDisposition::Clear,
            true,
            false,
        ),
        (
            FirewallReconcileError::PostEffectFailureSettled(Box::new(
                build_firewall_settled_port_failure(Default::default()),
            )),
            FirewallEscalationDisposition::EscalateToOperator,
            true,
            false,
        ),
        (
            FirewallReconcileError::UnsettledPortFailure(Box::new(
                build_firewall_unsettled_port_failure(Default::default()),
            )),
            FirewallEscalationDisposition::RetryAfterLapse,
            true,
            false,
        ),
    ];
    let stage_key = build_stage_idempotency_key(Default::default());
    let spec = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides::default());
    let local: Vec<(FirewallReconcileError, FirewallEscalationDisposition)> = vec![
        (
            FirewallReconcileError::UnregisteredFirewallMember {
                identifier: FirewallIdentifier::Windows,
            },
            FirewallEscalationDisposition::Clear,
        ),
        (
            FirewallReconcileError::ReadOnlyStageCannotReconcile {
                operation: FirewallOperationKind::QueryRule,
            },
            FirewallEscalationDisposition::Clear,
        ),
        (
            FirewallReconcileError::ZeroCallStartTimestamp,
            FirewallEscalationDisposition::Clear,
        ),
        (
            FirewallReconcileError::SagaRunKeyNotStageExecution { stage_key },
            FirewallEscalationDisposition::Clear,
        ),
        (
            FirewallReconcileError::IncompatibleExecutionScope {
                operation: FirewallOperationKind::ApplyRule,
                scope: ExecutionIdempotencyScopeKind::SagaCompensation,
            },
            FirewallEscalationDisposition::Clear,
        ),
        (
            FirewallReconcileError::RuleSpecPlanMismatch(Box::new(
                build_firewall_rule_spec_mismatch_detail(Default::default()),
            )),
            FirewallEscalationDisposition::Clear,
        ),
        (
            FirewallReconcileError::QueryFormUnsupportedByMember {
                identifier: FirewallIdentifier::Linux,
                required_query_form: FirewallRuleFormDescriptor::QueryRuleState {
                    base: spec.rule_form().base(),
                    consent_policy: spec.rule_form().consent_policy(),
                },
            },
            FirewallEscalationDisposition::Clear,
        ),
        (
            FirewallReconcileError::UnexpectedStoreOutput {
                expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
                actual_operation: IdempotencyStoreOperationKind::RenewStageLease,
            },
            FirewallEscalationDisposition::EscalateToOperator,
        ),
        (
            FirewallReconcileError::NonMonotonicReclaimedToken {
                previous_lapsed_token: FencingToken::initial(),
                active_fencing_token: FencingToken::initial(),
            },
            FirewallEscalationDisposition::EscalateToOperator,
        ),
        (
            FirewallReconcileError::RecordedDeduplicationMismatch {
                expected_rule_label: spec.rule_label().clone(),
            },
            FirewallEscalationDisposition::EscalateToOperator,
        ),
        (
            FirewallReconcileError::InvalidCustodiedPresenceSlots {
                actual_slot_count: 0,
            },
            FirewallEscalationDisposition::EscalateToOperator,
        ),
        (
            FirewallReconcileError::CustodiedSlotIndexMismatch {
                actual_slot_index: 2,
            },
            FirewallEscalationDisposition::EscalateToOperator,
        ),
        (
            FirewallReconcileError::CustodiedSlotFormMismatch {
                expected_form: SingleUseCustodySlotForm::RawWrapper(
                    FirewallActivePresenceForm::SingleUsePresenceNonce32
                        .single_use_form_descriptor(),
                ),
                actual_form: SingleUseCustodySlotForm::RawWrapper(
                    FirewallActivePresenceForm::SingleUsePresenceNonce64
                        .single_use_form_descriptor(),
                ),
            },
            FirewallEscalationDisposition::EscalateToOperator,
        ),
        (
            FirewallReconcileError::RecordedFingerprintMismatch(Box::new(
                build_firewall_fingerprint_mismatch_detail(Default::default()),
            )),
            FirewallEscalationDisposition::EscalateToOperator,
        ),
        (
            FirewallReconcileError::SettledFencingTokenMismatch {
                expected_token: FencingToken::initial(),
                actual_token: None,
            },
            FirewallEscalationDisposition::EscalateToOperator,
        ),
        (
            FirewallReconcileError::ContradictoryObservedRuleState(Box::new(
                build_firewall_contradictory_state_detail(Default::default()),
            )),
            FirewallEscalationDisposition::EscalateToOperator,
        ),
    ];

    // Act
    assert_send_sync_static::<FirewallOutcomeCodecError>();
    assert_send_sync_static::<FirewallReconcileConstructionError>();
    assert_send_sync_static::<FirewallReconcileError>();
    assert_send_sync_static::<FirewallSettledPortFailure>();
    assert_send_sync_static::<FirewallUnsettledPortFailure>();
    assert_send_sync_static::<FirewallReconcileMember>();
    assert_send_sync_static::<ReconcileFirewallDeps>();
    assert_send_sync_static::<FirewallReconcileFingerprintContext>();
    assert_send_sync_static::<ReconcileFirewallPayload>();
    let err_size = size_of::<FirewallReconcileError>();

    // Assert
    assert!(err_size < 128);
    assert_eq!(delegating.len(), 13);
    for (err, expected_escalation, expect_fw, expect_store) in delegating {
        assert!(!err.to_string().is_empty());
        assert!(err.source().is_some());
        assert_eq!(err.escalation_disposition(), expected_escalation);
        assert_eq!(err.firewall_error().is_some(), expect_fw);
        assert_eq!(err.idempotency_store_error().is_some(), expect_store);
        assert!(err.replayed_failure_outcome().is_none());
    }
    assert_eq!(local.len(), 16);
    for (err, expected_escalation) in local {
        assert!(!err.to_string().is_empty());
        assert!(err.source().is_none());
        assert_eq!(err.escalation_disposition(), expected_escalation);
        assert!(err.firewall_error().is_none());
        assert!(err.idempotency_store_error().is_none());
        assert!(err.replayed_failure_outcome().is_none());
        assert!(err.into_unconsumed_presence_nonce().is_none());
    }
} // reconcile_error_covers_all_29_variants_display_source_inspectors_and_footprint
