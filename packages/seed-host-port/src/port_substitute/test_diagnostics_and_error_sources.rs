//! Unit tests for secret-free `Debug`/`Display` formatting and `std::error::Error::source` reference downcasting across [`super`].

use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::FencingToken;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use idempotency_store_port::declaration::IdempotencyStoreDeclarationError;
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition,
    IdempotencyStoreUniversalSlotKind, OperationScopedReceiptSlot,
    PreCustodyReceiptRefusalErrorParams, ReceiptFormRefusalContext, ScopedReceiptFormRefusalParams,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStoreSubstituteControlError, IdempotencyStoreSubstituteSetupError,
};

use crate::acceptance::SeedHostCompositionRefusal;
use crate::call::{SeedHostContractError, SeedHostMemberHandle};
use crate::declaration::{
    SeedHostDeclarationError, SeedHostIdentifier, SeedHostObjectRole, SeedHostOperationKind,
};
use crate::error::{SeedHostBoundaryError, SeedHostError, build_seed_host_error};
use crate::reconcile::SeedHostReconcileError;

use super::interface::{
    SeedHostChallengeSimulationMode, SeedHostPortContractCheck, SeedHostPortContractError,
    SeedHostSubstituteControlError, SeedHostSubstituteMemberError, SeedHostSubstituteSetupError,
};
use super::mock::{
    PreparedSeedHostContractSubjectOverrides, SeedHostPortContractRunnerDepsOverrides,
    SeedHostPortSubstituteConstructorParamsOverrides, SeedHostSubstituteFromHarnessParamsOverrides,
    SeedHostSubstituteHarnessConstructorParamsOverrides, build_prepared_seed_host_contract_subject,
    build_seed_host_port_contract_runner_deps, build_seed_host_port_substitute,
    build_seed_host_port_substitute_constructor_params,
    build_seed_host_substitute_from_harness_params, build_seed_host_substitute_harness,
    build_seed_host_substitute_harness_constructor_params, build_substitute_reconcile_deps_params,
    build_substitute_reconcile_deps_payload,
};

/// Covers: SW-04@v3, SW-05@v3, BRANCH-DEBUG-AND-DISPLAY-SECRET-FREE, BRANCH-ERROR-SOURCE-DELEGATION
/// Contract: Debug and Display omit raw secret bytes across substitute, harness, subject, deps, and error types, while Error::source delegates unchanged only on wrapping variants.
/// Arrange: a WrappingKey SecretWrapper carrying sentinel secret bytes inside constructor params, harness, substitute, prepared subject, runner deps, and local plus upstream-wrapping error instances across all four owned error enums.
/// Act: format Debug and Display outputs across every type and downcast Error::source references across local and upstream-wrapping variants.
/// Assert: zero formatted output contains sentinel bytes, every local variant returns None from Error::source, and every upstream-wrapping variant downcasts by reference to the exact expected inner error.
#[test]
fn debug_display_are_secret_free_and_error_source_delegates_accurately() {
    // Arrange
    let sentinel = b"SECRET_SENTINEL_BYTES_32_BYTES!!".to_vec();
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(sentinel),
    });
    let ctor_params = build_seed_host_port_substitute_constructor_params(
        SeedHostPortSubstituteConstructorParamsOverrides {
            digest_secret: Some(secret.clone()),
            ..Default::default()
        },
    );
    let harness_params = build_seed_host_substitute_harness_constructor_params(
        SeedHostSubstituteHarnessConstructorParamsOverrides {
            digest_secret: Some(secret.clone()),
            ..Default::default()
        },
    );
    let harness =
        build_seed_host_substitute_harness(SeedHostSubstituteHarnessConstructorParamsOverrides {
            digest_secret: Some(secret),
            ..Default::default()
        });
    let from_harness_params = build_seed_host_substitute_from_harness_params(
        SeedHostSubstituteFromHarnessParamsOverrides {
            harness: Some(harness.clone()),
            ..Default::default()
        },
    );
    let sub = build_seed_host_port_substitute(Default::default());
    let reconcile_deps = sub.reconcile_dependencies(
        build_substitute_reconcile_deps_params(Default::default()),
        build_substitute_reconcile_deps_payload(Default::default()),
    );
    let member_handle: SeedHostMemberHandle = Arc::new(sub.clone());
    let prepared = build_prepared_seed_host_contract_subject(
        member_handle,
        reconcile_deps,
        Arc::new(sub.clone()),
        PreparedSeedHostContractSubjectOverrides::default(),
    );
    let runner_deps = build_seed_host_port_contract_runner_deps(
        Arc::new(harness),
        SeedHostPortContractRunnerDepsOverrides,
    );
    let setup_local = SeedHostSubstituteSetupError::ZeroInitialTimestamp;
    let setup_wrap = SeedHostSubstituteSetupError::IdempotencyStoreSetup(
        IdempotencyStoreSubstituteSetupError::ZeroInitialTimestamp,
    );
    let setup_ctrl = SeedHostSubstituteSetupError::IdempotencyStoreControl(
        IdempotencyStoreSubstituteControlError::VirtualClockOverflow {
            current_unix_millis: u64::MAX,
            delta_millis: 1,
        },
    );
    let setup_decl = SeedHostSubstituteSetupError::IdempotencyDeclaration(
        IdempotencyStoreDeclarationError::InvalidNamespaceSyntax,
    );
    let ctrl_local = SeedHostSubstituteControlError::ObjectRoleOutsideAuthorityScope {
        object_role: SeedHostObjectRole::Ciphertext,
    };
    let ctrl_store = SeedHostSubstituteControlError::IdempotencyStoreControl(
        IdempotencyStoreSubstituteControlError::VirtualClockOverflow {
            current_unix_millis: 100,
            delta_millis: u64::MAX,
        },
    );
    let ctrl_decl = SeedHostSubstituteControlError::Declaration(
        SeedHostDeclarationError::ObligatedHoldingEvictionForbidden,
    );
    let member_local = SeedHostSubstituteMemberError::ServiceBackendOffline {
        operation: SeedHostOperationKind::PinCustody,
    };
    let expected_store_err = IdempotencyStoreError::from_pre_custody_receipt_refusal(
        PreCustodyReceiptRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            member_identifier: None,
            receipt_refusal: ReceiptFormRefusalContext::from_scoped_slot(
                ScopedReceiptFormRefusalParams {
                    target: OperationScopedReceiptSlot::Universal {
                        operation_kind:
                            idempotency_store_port::declaration::IdempotencyStoreOperationKind::AcquireStageLease,
                        rejected_slot: IdempotencyStoreUniversalSlotKind::OperationInputForm,
                    },
                    declaration_error: None,
                },
            ),
            unconsumed_single_use_slots: Vec::new(),
        },
    );
    let store_err = IdempotencyStoreError::from_pre_custody_receipt_refusal(
        PreCustodyReceiptRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            member_identifier: None,
            receipt_refusal: ReceiptFormRefusalContext::from_scoped_slot(
                ScopedReceiptFormRefusalParams {
                    target: OperationScopedReceiptSlot::Universal {
                        operation_kind:
                            idempotency_store_port::declaration::IdempotencyStoreOperationKind::AcquireStageLease,
                        rejected_slot: IdempotencyStoreUniversalSlotKind::OperationInputForm,
                    },
                    declaration_error: None,
                },
            ),
            unconsumed_single_use_slots: Vec::new(),
        },
    );
    let member_store = SeedHostSubstituteMemberError::IdempotencyStore(Box::new(store_err));
    let interrupted_member = SeedHostSubstituteMemberError::InFlightMutationInterrupted {
        operation: SeedHostOperationKind::PinCustody,
        stage_key: boundary_wrappers::idempotency_primitives::build_stage_idempotency_key(
            Default::default(),
        ),
        fencing_token: FencingToken::initial(),
    };
    let expected_seed_err = build_seed_host_error(Default::default());
    let contract_decl = SeedHostPortContractError::Declaration(
        SeedHostDeclarationError::ObligatedHoldingEvictionForbidden,
    );
    let contract_comp =
        SeedHostPortContractError::Composition(SeedHostCompositionRefusal::Declaration(
            SeedHostDeclarationError::ObligatedHoldingEvictionForbidden,
        ));
    let contract_bound = SeedHostPortContractError::Boundary(SeedHostBoundaryError::Declaration(
        SeedHostDeclarationError::ObligatedHoldingEvictionForbidden,
    ));
    let contract_base =
        SeedHostPortContractError::BaselineContract(SeedHostContractError::EmptyEntryModes);
    let contract_prep = SeedHostPortContractError::SubjectPreparation {
        check: SeedHostPortContractCheck::OptionC1StreamingMerkleCustodyChallenges,
        source: Box::new(build_seed_host_error(Default::default())),
    };
    let contract_fix = SeedHostPortContractError::MerkleFixture {
        check: SeedHostPortContractCheck::OptionC1StreamingMerkleCustodyChallenges,
        source: Box::new(SeedHostContractError::ZeroProptestCases),
    };
    let contract_clk = SeedHostPortContractError::ClockAdvancement {
        check: SeedHostPortContractCheck::LapsedLeaseReconciliationAndCrashContinuity,
        source: Box::new(build_seed_host_error(Default::default())),
    };
    let contract_fault = SeedHostPortContractError::ChallengeFaultInjection {
        check: SeedHostPortContractCheck::OptionC1StreamingMerkleCustodyChallenges,
        mode: SeedHostChallengeSimulationMode::CorruptedMerklePathOrLeaf,
        source: Box::new(build_seed_host_error(Default::default())),
    };
    let contract_int = SeedHostPortContractError::StageInterruption {
        check: SeedHostPortContractCheck::LapsedLeaseReconciliationAndCrashContinuity,
        source: Box::new(build_seed_host_error(Default::default())),
    };
    let contract_port = SeedHostPortContractError::UnexpectedPortFailure {
        check: SeedHostPortContractCheck::VoluntaryLruEvictionAndOverQuotaRefusal,
        operation: SeedHostOperationKind::PinCustody,
        source: Box::new(build_seed_host_error(Default::default())),
    };
    let contract_rec = SeedHostPortContractError::ReconciliationFailure {
        check: SeedHostPortContractCheck::LapsedLeaseReconciliationAndCrashContinuity,
        source: Box::new(SeedHostReconcileError::UnselectedMember {
            identifier: SeedHostIdentifier::Owned,
            declared_member_id: None,
        }),
    };

    // Act
    let formatted_all = [
        format!("{ctor_params:?}"),
        format!("{harness_params:?}"),
        format!("{from_harness_params:?}"),
        format!("{sub:?}"),
        format!("{prepared:?}"),
        format!("{runner_deps:?}"),
        setup_local.to_string(),
        ctrl_local.to_string(),
        member_local.to_string(),
        interrupted_member.to_string(),
        contract_port.to_string(),
    ];

    // Assert
    for text in &formatted_all {
        assert!(!text.is_empty());
        assert!(!text.contains("SECRET_SENTINEL"));
        assert!(!text.contains("83, 69, 67"));
    }
    assert!(setup_local.source().is_none());
    assert_eq!(
        setup_wrap
            .source()
            .and_then(|s| s.downcast_ref::<IdempotencyStoreSubstituteSetupError>()),
        Some(&IdempotencyStoreSubstituteSetupError::ZeroInitialTimestamp)
    );
    assert_eq!(
        setup_ctrl
            .source()
            .and_then(|s| s.downcast_ref::<IdempotencyStoreSubstituteControlError>()),
        Some(
            &IdempotencyStoreSubstituteControlError::VirtualClockOverflow {
                current_unix_millis: u64::MAX,
                delta_millis: 1,
            }
        )
    );
    assert_eq!(
        setup_decl
            .source()
            .and_then(|s| s.downcast_ref::<IdempotencyStoreDeclarationError>()),
        Some(&IdempotencyStoreDeclarationError::InvalidNamespaceSyntax)
    );
    assert!(ctrl_local.source().is_none());
    assert_eq!(
        ctrl_store
            .source()
            .and_then(|s| s.downcast_ref::<IdempotencyStoreSubstituteControlError>()),
        Some(
            &IdempotencyStoreSubstituteControlError::VirtualClockOverflow {
                current_unix_millis: 100,
                delta_millis: u64::MAX,
            }
        )
    );
    assert_eq!(
        ctrl_decl
            .source()
            .and_then(|s| s.downcast_ref::<SeedHostDeclarationError>()),
        Some(&SeedHostDeclarationError::ObligatedHoldingEvictionForbidden)
    );
    assert!(member_local.source().is_none());
    assert_eq!(
        member_store
            .source()
            .and_then(|s| s.downcast_ref::<IdempotencyStoreError>()),
        Some(&expected_store_err)
    );
    assert!(
        SeedHostPortContractError::EmptyEntryModes
            .source()
            .is_none()
    );
    assert_eq!(
        contract_decl
            .source()
            .and_then(|s| s.downcast_ref::<SeedHostDeclarationError>()),
        Some(&SeedHostDeclarationError::ObligatedHoldingEvictionForbidden)
    );
    assert_eq!(
        contract_comp
            .source()
            .and_then(|s| s.downcast_ref::<SeedHostCompositionRefusal>()),
        Some(&SeedHostCompositionRefusal::Declaration(
            SeedHostDeclarationError::ObligatedHoldingEvictionForbidden,
        ))
    );
    assert_eq!(
        contract_bound
            .source()
            .and_then(|s| s.downcast_ref::<SeedHostBoundaryError>()),
        Some(&SeedHostBoundaryError::Declaration(
            SeedHostDeclarationError::ObligatedHoldingEvictionForbidden,
        ))
    );
    assert_eq!(
        contract_base
            .source()
            .and_then(|s| s.downcast_ref::<SeedHostContractError>()),
        Some(&SeedHostContractError::EmptyEntryModes)
    );
    assert_eq!(
        contract_prep
            .source()
            .and_then(|s| s.downcast_ref::<SeedHostError>()),
        Some(&expected_seed_err)
    );
    assert_eq!(
        contract_fix
            .source()
            .and_then(|s| s.downcast_ref::<SeedHostContractError>()),
        Some(&SeedHostContractError::ZeroProptestCases)
    );
    assert_eq!(
        contract_clk
            .source()
            .and_then(|s| s.downcast_ref::<SeedHostError>()),
        Some(&expected_seed_err)
    );
    assert_eq!(
        contract_fault
            .source()
            .and_then(|s| s.downcast_ref::<SeedHostError>()),
        Some(&expected_seed_err)
    );
    assert_eq!(
        contract_int
            .source()
            .and_then(|s| s.downcast_ref::<SeedHostError>()),
        Some(&expected_seed_err)
    );
    assert_eq!(
        contract_port
            .source()
            .and_then(|s| s.downcast_ref::<SeedHostError>()),
        Some(&expected_seed_err)
    );
    assert_eq!(
        contract_rec
            .source()
            .and_then(|s| s.downcast_ref::<SeedHostReconcileError>()),
        Some(&SeedHostReconcileError::UnselectedMember {
            identifier: SeedHostIdentifier::Owned,
            declared_member_id: None,
        })
    );
} // debug_display_are_secret_free_and_error_source_delegates_accurately
