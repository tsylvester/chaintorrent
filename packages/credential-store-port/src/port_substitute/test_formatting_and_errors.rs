//! Unit tests verifying secret-free `Debug`/`Display` formatting, constant-time `PartialEq`, and `std::error::Error::source` delegation for [`super`].

use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParams, IdempotencyPrimitiveError,
    SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams, SecretWrapperError,
};
use boundary_wrappers::single_use_wrapper::{SingleUsePayloadKind, SingleUseWrapperError};
use idempotency_store_port::acceptance::IdempotencyStoreCompositionRefusal;
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclarationError, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
};
use idempotency_store_port::port_substitute::IdempotencyStoreSubstituteControlError;
use protocol_products::deployment_identity::{DeploymentIdentityError, PrincipalIdFormDescriptor};

use crate::acceptance::CredentialStoreCompositionRefusal;
use crate::call::{CredentialStoreConsumerContractError, CredentialStoreProducerContractError};
use crate::declaration::{
    CredentialStoreIdentifier, CredentialStoreOperationKind, WrappingKeySlotLifecycleState,
    WrappingKeyWidthClass,
};
use crate::error::CredentialStoreDisposition;
use crate::reconcile::{
    CredentialStoreReconcileError, CredentialStoreReconcileRecoveryClassification,
    CredentialStoreReconcileResolution,
};

use super::interface::{
    CredentialStorePortContractCheck, CredentialStorePortContractError,
    CredentialStoreSubstituteControlError, CredentialStoreSubstituteMemberError,
    CredentialStoreSubstituteSetupError, CredentialStoreSubstituteSubjectFactory,
    SUBSTITUTE_KEYSTORE_MASTER_SEAL_KEY_BYTES,
};
use super::interface_contract::SubstituteUnitTestReturn;
use super::mock::{
    CredentialStorePortSubstituteConstructorParamsOverrides,
    CredentialStoreSubstituteFromFactoryParamsOverrides,
    CredentialStoreSubstituteSubjectFactoryConstructorParamsOverrides,
    build_credential_store_port_contract_runner_deps, build_credential_store_port_substitute,
    build_credential_store_port_substitute_constructor_params,
    build_credential_store_substitute_from_factory_params,
    build_credential_store_substitute_subject_factory,
    build_credential_store_substitute_subject_factory_constructor_params,
    build_prepared_credential_store_contract_subject,
};
use super::test::{make_dummy_cred_error, make_dummy_idempotency_error, make_slot_id};

/// Covers: IW-04@v2, CR-07@v2, XA-03@v2, BRANCH-DEBUG-DISPLAY-AND-EQ-SECRET-FREE
/// Contract: Debug, Display, and PartialEq on substitute, factory, params, harness, and error types omit raw secret bytes and compare master seal keys in constant time.
/// Arrange: marker master seal keys (32 bytes) installed into constructor params, substitute, factory, from_factory params, prepared subject, runner deps, and errors.
/// Act: format Debug/Display strings and compare PartialEq across matching and distinct seal keys.
/// Assert: zero formatted strings contain marker ASCII bytes, expected type and operation labels render, and PartialEq distinguishes different seal keys.
#[test]
fn debug_display_and_eq_never_leak_secret_bytes() -> SubstituteUnitTestReturn {
    // Arrange
    let marker_a = b"SUPER_SECRET_SEAL_KEY_MARKER_AAA";
    let marker_b = b"SUPER_SECRET_SEAL_KEY_MARKER_BBB";
    let key_a = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::WrappingKey {
            declared_byte_length: SUBSTITUTE_KEYSTORE_MASTER_SEAL_KEY_BYTES,
        },
        secret_bytes: marker_a.to_vec(),
    })?;
    let key_b = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::WrappingKey {
            declared_byte_length: SUBSTITUTE_KEYSTORE_MASTER_SEAL_KEY_BYTES,
        },
        secret_bytes: marker_b.to_vec(),
    })?;
    let sub_params = build_credential_store_port_substitute_constructor_params(
        CredentialStorePortSubstituteConstructorParamsOverrides {
            keystore_master_seal_key: Some(key_a.clone()),
            ..Default::default()
        },
    );
    let sub = build_credential_store_port_substitute(
        CredentialStorePortSubstituteConstructorParamsOverrides {
            keystore_master_seal_key: Some(key_a.clone()),
            ..Default::default()
        },
    );
    let factory_params_a = build_credential_store_substitute_subject_factory_constructor_params(
        CredentialStoreSubstituteSubjectFactoryConstructorParamsOverrides {
            keystore_master_seal_key: Some(key_a.clone()),
            ..Default::default()
        },
    );
    let factory_params_b = build_credential_store_substitute_subject_factory_constructor_params(
        CredentialStoreSubstituteSubjectFactoryConstructorParamsOverrides {
            keystore_master_seal_key: Some(key_b),
            ..Default::default()
        },
    );
    let factory_a = build_credential_store_substitute_subject_factory(
        CredentialStoreSubstituteSubjectFactoryConstructorParamsOverrides {
            keystore_master_seal_key: Some(key_a),
            ..Default::default()
        },
    );
    let factory_a_clone = factory_a.clone();
    let factory_b = CredentialStoreSubstituteSubjectFactory::try_new(factory_params_b.clone())?;
    let from_factory_a = build_credential_store_substitute_from_factory_params(
        CredentialStoreSubstituteFromFactoryParamsOverrides {
            factory: Some(factory_a.clone()),
            ..Default::default()
        },
    );
    let from_factory_b = build_credential_store_substitute_from_factory_params(
        CredentialStoreSubstituteFromFactoryParamsOverrides {
            factory: Some(factory_b.clone()),
            ..Default::default()
        },
    );
    let prepared = build_prepared_credential_store_contract_subject(
        Arc::new(sub.clone()),
        Arc::new(sub.clone()),
        Default::default(),
    );
    let runner_deps = build_credential_store_port_contract_runner_deps(
        Arc::new(factory_a.clone()),
        Default::default(),
    );
    let setup_err = CredentialStoreSubstituteSetupError::ZeroInitialTimestamp;
    let control_err = CredentialStoreSubstituteControlError::VirtualClockOverflow {
        current_unix_millis: 10,
        delta_millis: u64::MAX,
    };
    let member_err = CredentialStoreSubstituteMemberError::KeychainLocked {
        operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
    };
    let contract_err = CredentialStorePortContractError::ZeroInitialTimestamp;

    // Act
    let rendered = [
        format!("{sub_params:?}"),
        format!("{sub:?}"),
        format!("{factory_params_a:?}"),
        format!("{factory_a:?}"),
        format!("{from_factory_a:?}"),
        format!("{prepared:?}"),
        format!("{runner_deps:?}"),
        format!("{setup_err:?} | {setup_err}"),
        format!("{control_err:?} | {control_err}"),
        format!("{member_err:?} | {member_err}"),
        format!("{contract_err:?} | {contract_err}"),
    ];

    // Assert
    for text in &rendered {
        assert!(!text.contains("SUPER_SECRET_SEAL_KEY_MARKER_AAA"));
        assert!(!text.contains("SUPER_SECRET_SEAL_KEY_MARKER_BBB"));
    }
    assert!(rendered[1].contains("CredentialStorePortSubstitute"));
    assert!(rendered[5].contains("PreparedCredentialStoreContractSubject"));
    assert!(rendered[6].contains("CredentialStorePortContractRunnerDeps"));
    assert!(rendered[9].contains("load_wrapping_key"));
    assert_eq!(factory_a, factory_a_clone);
    assert_ne!(factory_a, factory_b);
    assert_ne!(factory_params_a, factory_params_b);
    assert_ne!(from_factory_a, from_factory_b);
    Ok(())
} // debug_display_and_eq_never_leak_secret_bytes

/// Covers: IW-04@v2, CR-07@v2, XA-03@v2, BRANCH-ERROR-SOURCE-DELEGATION
/// Contract: std::error::Error::source returns Some on every wrapped upstream error variant across all four error enums and None on every local variant.
/// Arrange: representative wrapped and local variants across Setup, Control, Member, and PortContract error enums.
/// Act: inspect Error::source() presence and Display formatting across every variant.
/// Assert: wrapped variants expose Some(source) with non-empty Display text and local variants return None with non-empty Display text.
#[test]
fn error_source_delegates_strictly_on_wrapped_upstream_variants() -> SubstituteUnitTestReturn {
    // Arrange
    let slot = make_slot_id(0x33)?;
    let slot2 = make_slot_id(0x44)?;
    let token = FencingToken::initial();
    let token2 = FencingToken::try_new(FencingTokenConstructorParams { sequence: 2 })?;

    let setup_with_source =
        CredentialStoreSubstituteSetupError::IdempotencyStoreAcceptance(Box::new(
            IdempotencyStoreCompositionRefusal::UnsupportedOperationForHolder {
                member: IdempotencyStoreIdentifier::Redb,
                operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
            },
        ));
    let setup_local = [
        CredentialStoreSubstituteSetupError::ZeroInitialTimestamp,
        CredentialStoreSubstituteSetupError::InvalidMasterSealKeyForm {
            actual_form: SecretFormDescriptor::HolderSeed {
                declared_byte_length: 16,
            },
        },
        CredentialStoreSubstituteSetupError::AllZeroMasterSealKeyMaterial,
        CredentialStoreSubstituteSetupError::UnsupportedOutcomeRecordVersion {
            identifier: CredentialStoreIdentifier::MacosKeychain,
            record_version: SettlementOutcomeRecordVersion::V1,
        },
        CredentialStoreSubstituteSetupError::ConfinedScopeExceedsDeclaration {
            declared_namespace: "ns.a".to_owned(),
            confined_namespace: "ns.b".to_owned(),
            unauthorized_principal_count: 1,
        },
        CredentialStoreSubstituteSetupError::IdempotencyStoreIdentifierDisagreement {
            requested_identifier: IdempotencyStoreIdentifier::Redb,
            declared_identifier: IdempotencyStoreIdentifier::Redb,
        },
        CredentialStoreSubstituteSetupError::MissingRequiredIdempotencyStoreOperation {
            missing_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
        },
    ];

    let control_with_source = CredentialStoreSubstituteControlError::BackingStoreClock(
        IdempotencyStoreSubstituteControlError::VirtualClockOverflow {
            current_unix_millis: u64::MAX,
            delta_millis: 1,
        },
    );
    let control_local = [
        CredentialStoreSubstituteControlError::HolderScopeWideningForbidden {
            active_namespace: "ns.a".to_owned(),
            requested_namespace: "ns.b".to_owned(),
            unauthorized_principal_count: 1,
        },
        CredentialStoreSubstituteControlError::VirtualClockOverflow {
            current_unix_millis: u64::MAX,
            delta_millis: 1,
        },
    ];

    let member_with_source: Vec<CredentialStoreSubstituteMemberError> = vec![
        CredentialStoreSubstituteMemberError::CompositionAcceptance(Box::new(
            CredentialStoreCompositionRefusal::UnsupportedOperation {
                identifier: CredentialStoreIdentifier::MacosKeychain,
                operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
            },
        )),
        CredentialStoreSubstituteMemberError::PrincipalReceiptDecode(Box::new(
            DeploymentIdentityError::EmptyProductEncoding,
        )),
        CredentialStoreSubstituteMemberError::WrappingKeyCustodyInspection(
            SingleUseWrapperError::PayloadKindMismatch {
                expected_kind: SingleUsePayloadKind::Secret,
                actual_kind: SingleUsePayloadKind::Public,
            },
        ),
        CredentialStoreSubstituteMemberError::WrappingKeyCommit(
            SingleUseWrapperError::PayloadKindMismatch {
                expected_kind: SingleUsePayloadKind::Secret,
                actual_kind: SingleUsePayloadKind::Public,
            },
        ),
        CredentialStoreSubstituteMemberError::LoadedSecretConstruction(
            SecretWrapperError::ZeroDeclaredByteLength,
        ),
        CredentialStoreSubstituteMemberError::OutcomeRecordAssembly(Box::new(
            IdempotencyStoreDeclarationError::ZeroGrantOrSettlementTimestamp,
        )),
        CredentialStoreSubstituteMemberError::IdempotencyPrimitive(
            IdempotencyPrimitiveError::EmptyFingerprintInput,
        ),
        CredentialStoreSubstituteMemberError::IdempotencyStore(Box::new(
            make_dummy_idempotency_error(),
        )),
    ];
    let member_local: Vec<CredentialStoreSubstituteMemberError> = vec![
        CredentialStoreSubstituteMemberError::KeychainLocked {
            operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
        },
        CredentialStoreSubstituteMemberError::BackendUnavailable {
            operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
        },
        CredentialStoreSubstituteMemberError::AccessControlRefused {
            operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
        },
        CredentialStoreSubstituteMemberError::InFlightMutationInterrupted {
            operation_kind: CredentialStoreOperationKind::FinalizeWrappingKey,
        },
        CredentialStoreSubstituteMemberError::PostCommitResponseDropped {
            operation_kind: CredentialStoreOperationKind::RetireWrappingKey,
        },
        CredentialStoreSubstituteMemberError::HolderPrincipalValueDisagreement {
            expected_form: PrincipalIdFormDescriptor::EvmBytes20,
            received_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        },
        CredentialStoreSubstituteMemberError::KeystoreCipherIntegrityFailed {
            slot_id: Box::new(slot),
        },
        CredentialStoreSubstituteMemberError::SlotNotFound {
            operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
            slot_id: Box::new(slot),
        },
        CredentialStoreSubstituteMemberError::SlotAlreadyOccupied {
            operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
            slot_id: Box::new(slot),
            existing_state: WrappingKeySlotLifecycleState::Active,
        },
        CredentialStoreSubstituteMemberError::IncompatibleSlotLifecycleState {
            operation_kind: CredentialStoreOperationKind::FinalizeWrappingKey,
            slot_id: Box::new(slot),
            actual_state: WrappingKeySlotLifecycleState::Retired,
        },
        CredentialStoreSubstituteMemberError::SlotWrappingKeyWidthMismatch {
            operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
            slot_id: Box::new(slot),
            expected_width: WrappingKeyWidthClass::Bits256,
            actual_width: WrappingKeyWidthClass::Bits512,
        },
        CredentialStoreSubstituteMemberError::ReplacementSlotNotActive {
            retired_slot_id: Box::new(slot),
            replacement_slot_id: Box::new(slot2),
            replacement_state: Some(WrappingKeySlotLifecycleState::Provisional),
        },
        CredentialStoreSubstituteMemberError::SupersededSlotFencingToken {
            operation_kind: CredentialStoreOperationKind::FinalizeWrappingKey,
            slot_id: Box::new(slot),
            presented_token: token,
            recorded_token: token2,
        },
        CredentialStoreSubstituteMemberError::IncompatibleRetainedOutcomeRecord {
            record_version: SettlementOutcomeRecordVersion::V1,
            settled_fencing_token: token,
        },
        CredentialStoreSubstituteMemberError::UnexpectedIdempotencyStoreResponse {
            expected_operation: IdempotencyStoreOperationKind::AcquireStageLease,
            actual_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
        },
    ];

    let check = CredentialStorePortContractCheck::ProducerAndConsumerBaselineConformance;
    let contract_with_source: Vec<CredentialStorePortContractError> = vec![
        CredentialStorePortContractError::SubjectPreparation {
            check,
            source: Box::new(make_dummy_cred_error()),
        },
        CredentialStorePortContractError::ClockAdvancement {
            check,
            source: Box::new(make_dummy_cred_error()),
        },
        CredentialStorePortContractError::ProducerBaseline(Box::new(
            CredentialStoreProducerContractError::SampleCountOutOfBounds {
                sample_count_per_form: 0,
                min_samples: 1,
                max_samples: 64,
            },
        )),
        CredentialStorePortContractError::ConsumerBaseline(Box::new(
            CredentialStoreConsumerContractError::SampleCountOutOfBounds {
                sample_count_per_form: 0,
                min_samples: 1,
                max_samples: 64,
            },
        )),
        CredentialStorePortContractError::UnexpectedCallFailure {
            check,
            operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
            source: Box::new(make_dummy_cred_error()),
        },
        CredentialStorePortContractError::UnexpectedReconcileFailure {
            check,
            operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
            source: Box::new(CredentialStoreReconcileError::ZeroCallStartTimestamp),
        },
        CredentialStorePortContractError::UnexpectedIdempotencyStoreFailure {
            check,
            store_operation: IdempotencyStoreOperationKind::AcquireStageLease,
            source: Box::new(make_dummy_idempotency_error()),
        },
    ];
    let contract_local: Vec<CredentialStorePortContractError> = vec![
        CredentialStorePortContractError::SampleCountOutOfBounds {
            sample_count_per_form: 0,
            min_samples: 1,
            max_samples: 64,
        },
        CredentialStorePortContractError::ZeroInitialTimestamp,
        CredentialStorePortContractError::ExpectedRefusalMissing {
            check,
            operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
        },
        CredentialStorePortContractError::ErrorDispositionMismatch {
            check,
            operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
            expected_disposition: CredentialStoreDisposition::ValueRefusal,
            actual_disposition: CredentialStoreDisposition::PreEffectFailure,
        },
        CredentialStorePortContractError::UnconsumedInputRecoveryMismatch {
            check,
            operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
        },
        CredentialStorePortContractError::ReconcileResolutionMismatch {
            check,
            expected_resolution: CredentialStoreReconcileResolution::ReexecutedOnKeystore,
            actual_resolution: CredentialStoreReconcileResolution::AlreadySettledReplay,
        },
        CredentialStorePortContractError::ReconcileRecoveryClassificationMismatch {
            check,
            expected_classification:
                CredentialStoreReconcileRecoveryClassification::EscalateToOperator,
            actual_classification:
                CredentialStoreReconcileRecoveryClassification::InspectCallerPreconditions,
        },
        CredentialStorePortContractError::SlotStateInvariantViolation {
            check,
            identifier: CredentialStoreIdentifier::MacosKeychain,
            operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
        },
    ];

    // Act
    let setup_with_src = (
        setup_with_source.source().is_some(),
        !setup_with_source.to_string().is_empty(),
    );
    let setup_local_results: Vec<(bool, bool)> = setup_local
        .iter()
        .map(|err| (err.source().is_none(), !err.to_string().is_empty()))
        .collect();
    let control_with_src = (
        control_with_source.source().is_some(),
        !control_with_source.to_string().is_empty(),
    );
    let control_local_results: Vec<(bool, bool)> = control_local
        .iter()
        .map(|err| (err.source().is_none(), !err.to_string().is_empty()))
        .collect();
    let member_with_src_results: Vec<(bool, bool)> = member_with_source
        .iter()
        .map(|err| (err.source().is_some(), !err.to_string().is_empty()))
        .collect();
    let member_local_results: Vec<(bool, bool)> = member_local
        .iter()
        .map(|err| (err.source().is_none(), !err.to_string().is_empty()))
        .collect();
    let contract_with_src_results: Vec<(bool, bool)> = contract_with_source
        .iter()
        .map(|err| (err.source().is_some(), !err.to_string().is_empty()))
        .collect();
    let contract_local_results: Vec<(bool, bool)> = contract_local
        .iter()
        .map(|err| (err.source().is_none(), !err.to_string().is_empty()))
        .collect();

    // Assert
    assert_eq!(setup_with_src, (true, true));
    assert!(
        setup_local_results
            .into_iter()
            .all(|pair| pair == (true, true))
    );
    assert_eq!(control_with_src, (true, true));
    assert!(
        control_local_results
            .into_iter()
            .all(|pair| pair == (true, true))
    );
    assert!(
        member_with_src_results
            .into_iter()
            .all(|pair| pair == (true, true))
    );
    assert!(
        member_local_results
            .into_iter()
            .all(|pair| pair == (true, true))
    );
    assert!(
        contract_with_src_results
            .into_iter()
            .all(|pair| pair == (true, true))
    );
    assert!(
        contract_local_results
            .into_iter()
            .all(|pair| pair == (true, true))
    );
    Ok(())
} // error_source_delegates_strictly_on_wrapped_upstream_variants
