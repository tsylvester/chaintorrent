//! Unit tests covering secret-free `Debug`/`Display`, error stack footprints, and `std::error::Error::source` delegation for [`super`].

use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, build_execution_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
};
use idempotency_store_port::error::build_idempotency_store_error;
use protocol_products::deployment_identity::DeploymentIdentityError;

use crate::call::{
    FirewallConsumerContractError, FirewallProducerContractError,
    FirewallRegisteredMemberParamsOverrides, build_firewall_registered_member,
};
use crate::declaration::{
    FirewallDeclarationError, FirewallIdentifier, FirewallOperationKind, FirewallPrivilegeScope,
    FirewallRuleAppliedStatus, build_firewall_port_range, build_firewall_rule_label,
};
use crate::port::FirewallPortConstructionError;
use crate::reconcile::{
    FirewallOutcomeCodecError, FirewallReconcileFingerprintContext,
    FirewallReconcileFingerprintContextConstructorParams,
};

use super::super::{
    FIREWALL_SUBSTITUTE_STORE_WRAPPING_KEY_BYTES, FirewallPortContractDepsOverrides,
    FirewallPortContractError, FirewallPortSubstitute,
    FirewallPortSubstituteConstructorParamsOverrides, FirewallSubstituteControlError,
    FirewallSubstituteDomain, FirewallSubstituteFromFactoryParamsOverrides,
    FirewallSubstituteIdentifierError, FirewallSubstituteMemberError, FirewallSubstituteSetupError,
    FirewallSubstituteSubjectFactory, FirewallSubstituteSubjectFactoryConstructorParamsOverrides,
    PreparedFirewallContractSubjectOverrides, build_firewall_clock_failure_detail,
    build_firewall_port_contract_deps, build_firewall_port_contract_failure_detail,
    build_firewall_port_substitute, build_firewall_port_substitute_constructor_params,
    build_firewall_subject_failure_detail, build_firewall_substitute_from_factory_params,
    build_firewall_substitute_subject_factory_constructor_params,
    build_firewall_unexpected_call_error_detail, build_firewall_unexpected_reconcile_error_detail,
    build_prepared_firewall_contract_subject,
};
use super::test_harness::build_wired_store_substitute;

/// Covers: SI-19@v2, ST-06@v2, XA-03@v2, BRANCH-DEBUG-AND-DISPLAY-SECRET-FREE
/// Contract: Debug and Display across all substitute, factory, harness, and error types render metadata and descriptors alone while never emitting raw secret wrapping-key or digest-key bytes.
/// Arrange: sentinel secret bytes 0xD7 repeated in SecretWrapper wrapping key and fingerprint context digest key across all substitute, factory, harness, and error types.
/// Act: format each value via Debug and Display.
/// Assert: every formatted output is non-empty and contains neither the sentinel decimal byte "215" nor hex "d7".
#[test]
fn debug_and_display_emit_metadata_only_and_omit_raw_secret_bytes() {
    // Arrange
    let sentinel_byte = 0xD7_u8;
    let wrapping_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::WrappingKey {
            declared_byte_length: FIREWALL_SUBSTITUTE_STORE_WRAPPING_KEY_BYTES,
        },
        secret_bytes: vec![sentinel_byte; FIREWALL_SUBSTITUTE_STORE_WRAPPING_KEY_BYTES],
    })
    .expect("sentinel wrapping key builds");
    let fp_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 32,
        },
        secret_bytes: vec![sentinel_byte; 32],
    })
    .expect("sentinel verification secret builds");
    let fp_ctx = FirewallReconcileFingerprintContext::try_new(
        FirewallReconcileFingerprintContextConstructorParams {
            secret: fp_secret,
            digest_key: vec![sentinel_byte; 32],
            customization: b"chaintorrent.firewall-port.input.v1".to_vec(),
        },
    )
    .expect("fingerprint context builds");
    let wired = build_wired_store_substitute(1_700_000_000_000);
    let sub_params = build_firewall_port_substitute_constructor_params(
        wired.store_deps.clone(),
        FirewallPortSubstituteConstructorParamsOverrides {
            store_plan_params: Some(wired.store_plan_params.clone()),
            fingerprint_context: Some(fp_ctx.clone()),
            ..Default::default()
        },
    );
    let sub = build_firewall_port_substitute(
        wired.store_deps.clone(),
        FirewallPortSubstituteConstructorParamsOverrides {
            store_plan_params: Some(wired.store_plan_params.clone()),
            fingerprint_context: Some(fp_ctx.clone()),
            ..Default::default()
        },
    );
    let factory_params = build_firewall_substitute_subject_factory_constructor_params(
        FirewallSubstituteSubjectFactoryConstructorParamsOverrides {
            fingerprint_context: Some(fp_ctx.clone()),
            store_wrapping_key: Some(wrapping_key),
            ..Default::default()
        },
    );
    let factory =
        FirewallSubstituteSubjectFactory::try_new(factory_params.clone()).expect("factory builds");
    let from_factory_params = build_firewall_substitute_from_factory_params(
        FirewallSubstituteFromFactoryParamsOverrides {
            factory: Some(factory.clone()),
            ..Default::default()
        },
    );
    let member = build_firewall_registered_member(
        Arc::new(sub.clone()),
        FirewallRegisteredMemberParamsOverrides::default(),
    );
    let prepared = build_prepared_firewall_contract_subject(
        member.clone(),
        member,
        wired.store_deps,
        Arc::new(wired.store_substitute),
        PreparedFirewallContractSubjectOverrides {
            fingerprint_context: Some(fp_ctx),
            ..Default::default()
        },
    );
    let contract_deps = build_firewall_port_contract_deps(
        Arc::new(factory.clone()),
        FirewallPortContractDepsOverrides,
    );
    let id_err = FirewallSubstituteIdentifierError::UnknownIdentifierName {
        domain: FirewallSubstituteDomain::ServiceState,
        unrecognized_name: "bad".to_owned(),
    };
    let setup_err = FirewallSubstituteSetupError::AllZeroStoreWrappingKey;
    let ctrl_err = FirewallSubstituteControlError::VirtualClockOverflow {
        current_unix_millis: u64::MAX,
        delta_millis: 1,
    };
    let mem_err = FirewallSubstituteMemberError::PrivilegeRefused {
        identifier: FirewallIdentifier::Linux,
        operation: FirewallOperationKind::ApplyRule,
        privilege_scope: FirewallPrivilegeScope::ElevatedSystemRule,
    };
    let contract_err = FirewallPortContractError::ZeroInitialTimestamp;

    // Act
    let rendered = [
        format!("{sub:?}"),
        format!("{sub_params:?}"),
        format!("{from_factory_params:?}"),
        format!("{factory:?}"),
        format!("{factory_params:?}"),
        format!("{prepared:?}"),
        format!("{contract_deps:?}"),
        format!("{id_err:?} | {id_err}"),
        format!("{setup_err:?} | {setup_err}"),
        format!("{ctrl_err:?} | {ctrl_err}"),
        format!("{mem_err:?} | {mem_err}"),
        format!("{contract_err:?} | {contract_err}"),
    ];

    // Assert
    for text in &rendered {
        assert!(!text.is_empty());
        assert!(!text.contains("215"), "leaked raw decimal byte in: {text}");
        assert!(
            !text.to_ascii_lowercase().contains("d7"),
            "leaked raw hex byte in: {text}"
        );
    }
} // debug_and_display_emit_metadata_only_and_omit_raw_secret_bytes

/// Covers: SI-19@v2, ST-06@v2, XA-03@v2, BRANCH-ERROR-SOURCE-DELEGATION
/// Contract: Error::source() delegates to Some(inner) on every wrapped callee/inner-family variant and returns None on every local variant across all five error enums, all Send + Sync + 'static and < 128 bytes.
/// Arrange: representative variants for all five error enums (delegating and local).
/// Act: inspect std::error::Error::source() and stack sizes across every enum.
/// Assert: delegating variants return Some, local variants return None, all Display texts are non-empty, and every error enum is < 128 bytes and Send + Sync + 'static.
#[test]
fn error_source_delegation_and_footprints_hold_across_all_five_error_types() {
    fn assert_send_sync_static<T: Send + Sync + 'static>() {}

    // Arrange
    let id_err = FirewallSubstituteIdentifierError::UnknownIdentifierName {
        domain: FirewallSubstituteDomain::Domain,
        unrecognized_name: "nope".to_owned(),
    };
    let setup_variants = [
        FirewallSubstituteSetupError::ZeroInitialTimestamp,
        FirewallSubstituteSetupError::EmptyIdempotencyStoreMembers,
        FirewallSubstituteSetupError::UnregisteredIdempotencyStoreMember {
            identifier: IdempotencyStoreIdentifier::Redb,
        },
        FirewallSubstituteSetupError::MissingRequiredStoreTable {
            required_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        },
        FirewallSubstituteSetupError::MissingRequiredStoreOperation {
            required_operation: IdempotencyStoreOperationKind::AcquireStageLease,
        },
        FirewallSubstituteSetupError::InvalidStoreWrappingKeyForm {
            actual_form: SecretFormDescriptor::VerificationSecret {
                declared_byte_length: 32,
            },
        },
        FirewallSubstituteSetupError::AllZeroStoreWrappingKey,
    ];
    let ctrl_local = [
        FirewallSubstituteControlError::VirtualClockOverflow {
            current_unix_millis: u64::MAX,
            delta_millis: 1,
        },
        FirewallSubstituteControlError::PlatformMismatch {
            declared_identifier: FirewallIdentifier::Linux,
            actual_platform: FirewallIdentifier::Macos,
        },
    ];
    let ctrl_delegating = [
        FirewallSubstituteControlError::InvalidPrincipalReceipt(Box::new(
            DeploymentIdentityError::EmptyProductEncoding,
        )),
        FirewallSubstituteControlError::InvalidRuleProjection(Box::new(
            FirewallPortConstructionError::UnexpectedFencingTokenOnReadOnlyOutput {
                fencing_token: FencingToken::initial(),
            },
        )),
    ];
    let mem_delegating = [
        FirewallSubstituteMemberError::InvalidPrincipalReceipt(Box::new(
            DeploymentIdentityError::EmptyProductEncoding,
        )),
        FirewallSubstituteMemberError::InvalidPresenceReceipt(Box::new(
            FirewallDeclarationError::AbsentPresenceFormCarriesNoNonce,
        )),
        FirewallSubstituteMemberError::OutcomeCodec(Box::new(
            FirewallOutcomeCodecError::InvalidUtf8RuleLabel,
        )),
        FirewallSubstituteMemberError::OutputConstruction(Box::new(
            FirewallPortConstructionError::UnexpectedFencingTokenOnReadOnlyOutput {
                fencing_token: FencingToken::initial(),
            },
        )),
        FirewallSubstituteMemberError::IdempotencyStore(Box::new(build_idempotency_store_error(
            Default::default(),
        ))),
    ];
    let mem_local = [
        FirewallSubstituteMemberError::PrivilegeRefused {
            identifier: FirewallIdentifier::Linux,
            operation: FirewallOperationKind::ApplyRule,
            privilege_scope: FirewallPrivilegeScope::ElevatedSystemRule,
        },
        FirewallSubstituteMemberError::InteractiveConsentDeclined {
            identifier: FirewallIdentifier::Linux,
            operation: FirewallOperationKind::ApplyRule,
        },
        FirewallSubstituteMemberError::FirewallDaemonUnavailable {
            identifier: FirewallIdentifier::Linux,
            operation: FirewallOperationKind::QueryRule,
        },
        FirewallSubstituteMemberError::InterruptedBeforeHostMutation {
            identifier: FirewallIdentifier::Linux,
            operation: FirewallOperationKind::ApplyRule,
        },
        FirewallSubstituteMemberError::InterruptedAfterHostMutation {
            identifier: FirewallIdentifier::Linux,
            operation: FirewallOperationKind::ApplyRule,
        },
        FirewallSubstituteMemberError::PostEffectVerificationFailed {
            identifier: FirewallIdentifier::Linux,
            operation: FirewallOperationKind::ApplyRule,
        },
        FirewallSubstituteMemberError::MissingProvisionalRuleForFinalize {
            rule_label: build_firewall_rule_label(Default::default()),
            observed_status: FirewallRuleAppliedStatus::Absent,
        },
        FirewallSubstituteMemberError::ConflictingActiveRuleForLabel {
            rule_label: build_firewall_rule_label(Default::default()),
            observed_status: FirewallRuleAppliedStatus::CommittedActive,
        },
        FirewallSubstituteMemberError::NoAvailablePortInRequestedRange {
            requested_range: build_firewall_port_range(Default::default()),
        },
        FirewallSubstituteMemberError::MissingStagedRuleSpecForResume(Box::new(
            build_execution_stage_idempotency_key(Default::default()),
        )),
    ];
    let contract_delegating = [
        FirewallPortContractError::ProducerBaseline(Box::new(
            FirewallProducerContractError::UnregisteredTargetIdentifier {
                identifier: FirewallIdentifier::Linux,
            },
        )),
        FirewallPortContractError::ConsumerBaseline(Box::new(
            FirewallConsumerContractError::UnregisteredTargetIdentifier {
                identifier: FirewallIdentifier::Linux,
            },
        )),
        FirewallPortContractError::SubjectPreparation(Box::new(
            build_firewall_subject_failure_detail(Default::default()),
        )),
        FirewallPortContractError::ClockAdvancement(Box::new(build_firewall_clock_failure_detail(
            Default::default(),
        ))),
        FirewallPortContractError::UnexpectedFirewallError(Box::new(
            build_firewall_unexpected_call_error_detail(Default::default()),
        )),
        FirewallPortContractError::UnexpectedReconcileError(Box::new(
            build_firewall_unexpected_reconcile_error_detail(Default::default()),
        )),
    ];
    let contract_local = [
        FirewallPortContractError::SampleCountOutOfBounds {
            actual: 0,
            min: 1,
            max: 64,
        },
        FirewallPortContractError::ZeroInitialTimestamp,
        FirewallPortContractError::CheckFailed(Box::new(
            build_firewall_port_contract_failure_detail(Default::default()),
        )),
    ];

    // Act
    let id_size = std::mem::size_of::<FirewallSubstituteIdentifierError>();
    let setup_size = std::mem::size_of::<FirewallSubstituteSetupError>();
    let ctrl_size = std::mem::size_of::<FirewallSubstituteControlError>();
    let mem_size = std::mem::size_of::<FirewallSubstituteMemberError>();
    let contract_size = std::mem::size_of::<FirewallPortContractError>();

    // Assert
    assert_send_sync_static::<FirewallPortSubstitute>();
    assert_send_sync_static::<FirewallSubstituteSubjectFactory>();
    assert_send_sync_static::<FirewallSubstituteIdentifierError>();
    assert_send_sync_static::<FirewallSubstituteSetupError>();
    assert_send_sync_static::<FirewallSubstituteControlError>();
    assert_send_sync_static::<FirewallSubstituteMemberError>();
    assert_send_sync_static::<FirewallPortContractError>();

    assert!(id_size < 128);
    assert!(setup_size < 128);
    assert!(ctrl_size < 128);
    assert!(mem_size < 128);
    assert!(contract_size < 128);

    assert!(id_err.source().is_none());
    assert!(!id_err.to_string().is_empty());
    for err in &setup_variants {
        assert!(err.source().is_none());
        assert!(!err.to_string().is_empty());
    }
    for err in &ctrl_local {
        assert!(err.source().is_none());
        assert!(!err.to_string().is_empty());
    }
    for err in &ctrl_delegating {
        assert!(err.source().is_some());
        assert!(!err.to_string().is_empty());
    }
    for err in &mem_delegating {
        assert!(err.source().is_some());
        assert!(!err.to_string().is_empty());
    }
    for err in &mem_local {
        assert!(err.source().is_none());
        assert!(!err.to_string().is_empty());
    }
    for err in &contract_delegating {
        assert!(err.source().is_some());
        assert!(!err.to_string().is_empty());
    }
    for err in &contract_local {
        assert!(err.source().is_none());
        assert!(!err.to_string().is_empty());
    }
} // error_source_delegation_and_footprints_hold_across_all_five_error_types
