//! Unit tests covering `CredentialStoreSubstituteSubjectFactory`, `ICredentialStorePortContractClock`, and `run_credential_store_port_contract` for [`super`].

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::declaration::{
    CredentialStoreDeclaration, CredentialStoreDeclarationConstructorParams,
    CredentialStoreDeclarationConstructorParamsOverrides, CredentialStoreHolderScope,
    CredentialStoreHolderScopeConstructorParams, CredentialStoreIdentifier,
    CredentialStoreOperationKind, CredentialStorePostEffectRefusalCapability,
    CredentialStoreSlotRelation, WrappingKeyWidthClass, build_credential_store_declaration,
    build_credential_store_declaration_constructor_params,
};
use crate::error::{
    CredentialStoreDisposition, CredentialStoreError, CredentialStoreUnconsumedInputs,
    PreEffectCredentialStoreDisposition, PreEffectCredentialStoreRefusalDetail,
    PreEffectRefusalErrorParams,
};
use crate::port::{
    CredentialStoreCallFuture, CredentialStorePortParams, CredentialStorePortPayload,
    CredentialStoreSlotInspectFuture, CredentialStoreSlotInspectParams,
    CredentialStoreSlotInspectPayload, ICredentialStorePort,
};

use super::interface::{
    AdvanceCredentialStoreContractClockParams, AdvanceCredentialStoreContractClockPayload,
    CredentialStorePortContractCheck, CredentialStorePortContractError,
    CredentialStorePortContractFn, CredentialStorePortContractRunnerDeps,
    CredentialStorePortContractRunnerParams, CredentialStorePortContractRunnerPayload,
    CredentialStoreSubstituteControlError, CredentialStoreSubstituteSetupError,
    ICredentialStorePortContractSubjectFactory, MAX_PORT_CONTRACT_SAMPLE_COUNT,
    MIN_PORT_CONTRACT_SAMPLE_COUNT, PrepareCredentialStoreContractSubjectParams,
    PrepareCredentialStoreContractSubjectPayload, PrepareCredentialStoreContractSubjectReturn,
};
use super::interface_contract::SubstituteUnitTestReturn;
use super::mock::{
    AdvanceCredentialStoreContractClockParamsOverrides,
    AdvanceCredentialStoreContractClockPayloadOverrides,
    CredentialStorePortContractReportOverrides, CredentialStorePortContractRunnerDepsOverrides,
    CredentialStorePortContractRunnerParamsOverrides,
    CredentialStorePortContractRunnerPayloadOverrides,
    CredentialStoreSubstituteSubjectFactoryConstructorParamsOverrides,
    PrepareCredentialStoreContractSubjectParamsOverrides,
    PrepareCredentialStoreContractSubjectPayloadOverrides,
    build_advance_credential_store_contract_clock_params,
    build_advance_credential_store_contract_clock_payload,
    build_credential_store_port_contract_report, build_credential_store_port_contract_runner_deps,
    build_credential_store_port_contract_runner_params,
    build_credential_store_port_contract_runner_payload,
    build_credential_store_substitute_subject_factory,
    build_prepare_credential_store_contract_subject_params,
    build_prepare_credential_store_contract_subject_payload,
    mock_run_credential_store_port_contract,
};
use super::run_credential_store_port_contract;
use super::test::{make_principal, poll_ready};

struct FailingSubjectFactory;

impl ICredentialStorePortContractSubjectFactory for FailingSubjectFactory {
    fn prepare_port_contract_subject(
        &self,
        _params: PrepareCredentialStoreContractSubjectParams,
        _payload: PrepareCredentialStoreContractSubjectPayload,
    ) -> PrepareCredentialStoreContractSubjectReturn {
        Err(CredentialStoreError::new_pre_effect_refusal(
            PreEffectRefusalErrorParams {
                disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
                detail: PreEffectCredentialStoreRefusalDetail::LiveLeaseConflict,
                unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
            },
        ))
    }
}

struct AlwaysFailPort;

impl ICredentialStorePort for AlwaysFailPort {
    fn invoke<'a>(
        &'a self,
        params: CredentialStorePortParams,
        payload: CredentialStorePortPayload,
    ) -> CredentialStoreCallFuture<'a> {
        Box::pin(std::future::ready(Err(
            CredentialStoreError::new_pre_effect_refusal(PreEffectRefusalErrorParams {
                disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
                operation_kind: params.stage_plan_params.operation_kind(),
                detail: PreEffectCredentialStoreRefusalDetail::LiveLeaseConflict,
                unconsumed_inputs: payload.into_unconsumed_inputs(),
            }),
        )))
    }

    fn inspect_slot<'a>(
        &'a self,
        _params: CredentialStoreSlotInspectParams,
        _payload: CredentialStoreSlotInspectPayload,
    ) -> CredentialStoreSlotInspectFuture<'a> {
        Box::pin(std::future::ready(Err(
            CredentialStoreError::new_pre_effect_refusal(PreEffectRefusalErrorParams {
                disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
                operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
                detail: PreEffectCredentialStoreRefusalDetail::LiveLeaseConflict,
                unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
            }),
        )))
    }
}

struct BrokenPortSubjectFactory {
    inner: super::interface::CredentialStoreSubstituteSubjectFactory,
}

impl ICredentialStorePortContractSubjectFactory for BrokenPortSubjectFactory {
    fn prepare_port_contract_subject(
        &self,
        params: PrepareCredentialStoreContractSubjectParams,
        payload: PrepareCredentialStoreContractSubjectPayload,
    ) -> PrepareCredentialStoreContractSubjectReturn {
        let mut prepared = self.inner.prepare_port_contract_subject(params, payload)?;
        prepared.port = Arc::new(AlwaysFailPort);
        Ok(prepared)
    }
}

struct AfterBaselineBrokenPortFactory {
    inner: super::interface::CredentialStoreSubstituteSubjectFactory,
    calls: AtomicUsize,
}

impl ICredentialStorePortContractSubjectFactory for AfterBaselineBrokenPortFactory {
    fn prepare_port_contract_subject(
        &self,
        params: PrepareCredentialStoreContractSubjectParams,
        payload: PrepareCredentialStoreContractSubjectPayload,
    ) -> PrepareCredentialStoreContractSubjectReturn {
        let call_index = self.calls.fetch_add(1_usize, Ordering::SeqCst);
        let mut prepared = self.inner.prepare_port_contract_subject(params, payload)?;
        if call_index >= 2_usize {
            prepared.port = Arc::new(AlwaysFailPort);
        }
        Ok(prepared)
    }
}

/// Covers: IW-04@v2, CR-07@v2, XA-03@v2, BRANCH-FACTORY-PREPARE-ZERO-TIMESTAMP-OR-INVALID-SCOPE, BRANCH-FACTORY-PREPARE-SUBJECT-SUCCESS, BRANCH-CONTRACT-CLOCK-ADVANCE-OVERFLOW, BRANCH-CONTRACT-CLOCK-ADVANCE-SUCCESS
/// Contract: SubjectFactory rejects zero timestamp and invalid confined scope with downcastable Setup/Control member sources, prepares fresh subjects (seeding read-only LoadWrappingKey slots when applicable), and clock_driver advances or rejects overflow.
/// Arrange: a full-capability factory and a read-only LoadWrappingKey-only factory.
/// Act: probe zero timestamp, invalid confined scope, valid preparation on both factories, valid clock advance, and overflow clock advance.
/// Assert: error dispositions and downcasts match, read-only subject populates pre_seeded_active_slots, and clock advances/overflows cleanly.
#[test]
fn subject_factory_and_clock_driver_cover_errors_readonly_seeding_and_advancement()
-> SubstituteUnitTestReturn {
    // Arrange
    let p1 = make_principal(0x11)?;
    let p_unauth = make_principal(0x99)?;
    let factory = build_credential_store_substitute_subject_factory(Default::default());
    let bad_scope =
        CredentialStoreHolderScope::try_new(CredentialStoreHolderScopeConstructorParams {
            keystore_namespace: "ns.invalid".to_owned(),
            authorized_principals: BTreeSet::from([p_unauth]),
        })?;

    let ro_scope =
        CredentialStoreHolderScope::try_new(CredentialStoreHolderScopeConstructorParams {
            keystore_namespace: "ns.readonly".to_owned(),
            authorized_principals: BTreeSet::from([p1]),
        })?;
    let ro_base = build_credential_store_declaration_constructor_params(
        CredentialStoreDeclarationConstructorParamsOverrides {
            holder_scope: Some(ro_scope),
            ..Default::default()
        },
    );
    let ro_decl =
        CredentialStoreDeclaration::try_new(CredentialStoreDeclarationConstructorParams {
            supported_operations: BTreeSet::from([CredentialStoreOperationKind::LoadWrappingKey]),
            required_slot_relations: BTreeSet::from([
                CredentialStoreSlotRelation::HolderPrincipalWithinDeclaredScope,
            ]),
            performs_irreversible_effect: false,
            supported_finality_modes: BTreeSet::new(),
            post_effect_refusal_capability:
                CredentialStorePostEffectRefusalCapability::RefusalPrecedesOrAmbiguatesEffectOnly,
            ..ro_base
        })?;
    let ro_factory = build_credential_store_substitute_subject_factory(
        CredentialStoreSubstituteSubjectFactoryConstructorParamsOverrides {
            declaration: Some(ro_decl),
            ..Default::default()
        },
    );

    // Act
    let zero_err = factory
        .prepare_port_contract_subject(
            build_prepare_credential_store_contract_subject_params(
                PrepareCredentialStoreContractSubjectParamsOverrides {
                    initial_unix_millis: Some(0),
                    ..Default::default()
                },
            ),
            build_prepare_credential_store_contract_subject_payload(
                PrepareCredentialStoreContractSubjectPayloadOverrides {},
            ),
        )
        .err()
        .ok_or("expected zero ts err")?;
    let bad_scope_err = factory
        .prepare_port_contract_subject(
            PrepareCredentialStoreContractSubjectParams {
                initial_unix_millis: 1_700_000_000_000,
                confined_holder_scope: Some(bad_scope),
            },
            PrepareCredentialStoreContractSubjectPayload {},
        )
        .err()
        .ok_or("expected bad scope err")?;
    let full_subject = factory.prepare_port_contract_subject(
        PrepareCredentialStoreContractSubjectParams {
            initial_unix_millis: 1_700_000_000_000,
            confined_holder_scope: None,
        },
        PrepareCredentialStoreContractSubjectPayload {},
    )?;
    let ro_subject = ro_factory.prepare_port_contract_subject(
        PrepareCredentialStoreContractSubjectParams {
            initial_unix_millis: 1_700_000_000_000,
            confined_holder_scope: None,
        },
        PrepareCredentialStoreContractSubjectPayload {},
    )?;
    let advanced_ts = full_subject.clock_driver.advance_subject_clock(
        build_advance_credential_store_contract_clock_params(
            AdvanceCredentialStoreContractClockParamsOverrides {
                delta_millis: Some(1_234),
            },
        ),
        build_advance_credential_store_contract_clock_payload(
            AdvanceCredentialStoreContractClockPayloadOverrides {},
        ),
    )?;
    let overflow_err = full_subject
        .clock_driver
        .advance_subject_clock(
            AdvanceCredentialStoreContractClockParams {
                delta_millis: u64::MAX,
            },
            AdvanceCredentialStoreContractClockPayload {},
        )
        .err()
        .ok_or("expected clock overflow")?;

    // Assert
    assert_eq!(
        zero_err.disposition(),
        CredentialStoreDisposition::ValueRefusal
    );
    assert_eq!(
        zero_err.member_source_as::<CredentialStoreSubstituteSetupError>(),
        Some(&CredentialStoreSubstituteSetupError::ZeroInitialTimestamp)
    );
    assert_eq!(
        bad_scope_err.disposition(),
        CredentialStoreDisposition::ValueRefusal
    );
    assert!(matches!(
        bad_scope_err.member_source_as::<CredentialStoreSubstituteControlError>(),
        Some(CredentialStoreSubstituteControlError::HolderScopeWideningForbidden { .. })
    ));
    assert!(full_subject.pre_seeded_active_slots.is_empty());
    assert!(
        ro_subject
            .pre_seeded_active_slots
            .contains_key(&WrappingKeyWidthClass::Bits256)
    );
    assert_eq!(advanced_ts, 1_700_000_001_234);
    assert_eq!(
        overflow_err.disposition(),
        CredentialStoreDisposition::PreEffectFailure
    );
    assert!(matches!(
        overflow_err.member_source_as::<CredentialStoreSubstituteControlError>(),
        Some(CredentialStoreSubstituteControlError::VirtualClockOverflow { .. })
    ));
    Ok(())
} // subject_factory_and_clock_driver_cover_errors_readonly_seeding_and_advancement

/// Covers: IW-04@v2, CR-07@v2, XA-03@v2, BRANCH-PORT-CONTRACT-INVALID-PARAMS, BRANCH-PORT-CONTRACT-SUBJECT-OR-CLOCK-FAILURE, BRANCH-PORT-CONTRACT-BASELINE-CALL-VIOLATION, BRANCH-PORT-CONTRACT-STATEFUL-CHECK-VIOLATION, BRANCH-PORT-CONTRACT-ALL-CHECKS-PASS
/// Contract: run_credential_store_port_contract refuses out-of-bounds params, wraps subject/baseline/stateful check failures unchanged, verifies all eight checks cleanly against a two-principal CredentialStoreSubstituteSubjectFactory, and mock_run_credential_store_port_contract conforms to CredentialStorePortContractFn.
/// Arrange: two-principal substitute subject factory, failing subject factory, broken-port subject factory, and after-baseline broken-port subject factory.
/// Act: run port contract across invalid params, failing factory, broken baseline port, broken stateful check port, and valid two-principal factory; also invoke mock_run_credential_store_port_contract.
/// Assert: invalid params and failure cases return exact error variants naming the failing check, and the valid run reports verified_check_count == 8 with cases_verified >= 8.
#[test]
fn port_contract_runner_validates_params_surfaces_violations_and_passes_all_eight_checks()
-> SubstituteUnitTestReturn {
    // Arrange
    let p1 = make_principal(0x11)?;
    let p2 = make_principal(0x22)?;
    let two_principal_scope =
        CredentialStoreHolderScope::try_new(CredentialStoreHolderScopeConstructorParams {
            keystore_namespace: "ns.contract".to_owned(),
            authorized_principals: BTreeSet::from([p1, p2]),
        })?;
    let decl =
        build_credential_store_declaration(CredentialStoreDeclarationConstructorParamsOverrides {
            holder_scope: Some(two_principal_scope),
            ..Default::default()
        });
    let factory = build_credential_store_substitute_subject_factory(
        CredentialStoreSubstituteSubjectFactoryConstructorParamsOverrides {
            declaration: Some(decl),
            ..Default::default()
        },
    );
    let deps = build_credential_store_port_contract_runner_deps(
        Arc::new(factory.clone()),
        CredentialStorePortContractRunnerDepsOverrides {},
    );
    let payload = build_credential_store_port_contract_runner_payload(
        CredentialStorePortContractRunnerPayloadOverrides::default(),
    );

    // Act 1: invalid params
    let zero_samples = poll_ready(run_credential_store_port_contract(
        &deps,
        CredentialStorePortContractRunnerParams {
            sample_count_per_form: 0,
            initial_unix_millis: 1_700_000_000_000,
        },
        payload,
    ))?;
    let too_many_samples = poll_ready(run_credential_store_port_contract(
        &deps,
        CredentialStorePortContractRunnerParams {
            sample_count_per_form: MAX_PORT_CONTRACT_SAMPLE_COUNT.saturating_add(1),
            initial_unix_millis: 1_700_000_000_000,
        },
        payload,
    ))?;
    let zero_ts = poll_ready(run_credential_store_port_contract(
        &deps,
        CredentialStorePortContractRunnerParams {
            sample_count_per_form: 1,
            initial_unix_millis: 0,
        },
        payload,
    ))?;

    // Act 2: subject preparation failure
    let fail_deps = CredentialStorePortContractRunnerDeps {
        subject_factory: Arc::new(FailingSubjectFactory),
    };
    let prep_fail = poll_ready(run_credential_store_port_contract(
        &fail_deps,
        build_credential_store_port_contract_runner_params(
            CredentialStorePortContractRunnerParamsOverrides {
                sample_count_per_form: Some(1),
                ..Default::default()
            },
        ),
        payload,
    ))?;

    // Act 3: baseline producer violation on broken port
    let broken_deps = CredentialStorePortContractRunnerDeps {
        subject_factory: Arc::new(BrokenPortSubjectFactory {
            inner: factory.clone(),
        }),
    };
    let baseline_fail = poll_ready(run_credential_store_port_contract(
        &broken_deps,
        CredentialStorePortContractRunnerParams {
            sample_count_per_form: 1,
            initial_unix_millis: 1_700_000_000_000,
        },
        payload,
    ))?;

    // Act 3b: stateful check violation after baseline checks pass
    let stateful_fail_deps = CredentialStorePortContractRunnerDeps {
        subject_factory: Arc::new(AfterBaselineBrokenPortFactory {
            inner: factory,
            calls: AtomicUsize::new(0_usize),
        }),
    };
    let stateful_fail = poll_ready(run_credential_store_port_contract(
        &stateful_fail_deps,
        CredentialStorePortContractRunnerParams {
            sample_count_per_form: 1,
            initial_unix_millis: 1_700_000_000_000,
        },
        payload,
    ))?;

    // Act 4: full pass across all 8 checks
    let report = poll_ready(run_credential_store_port_contract(
        &deps,
        CredentialStorePortContractRunnerParams {
            sample_count_per_form: 1,
            initial_unix_millis: 1_700_000_000_000,
        },
        CredentialStorePortContractRunnerPayload {
            deterministic_seed: [0x5E; 32],
        },
    ))??;

    // Act 5: production-typed function mock conformance
    let fn_ptr: CredentialStorePortContractFn = mock_run_credential_store_port_contract;
    let mock_report = poll_ready(fn_ptr(
        &deps,
        build_credential_store_port_contract_runner_params(Default::default()),
        payload,
    ))??;
    let _built_report = build_credential_store_port_contract_report(
        CredentialStorePortContractReportOverrides::default(),
    );

    // Assert
    assert_eq!(
        zero_samples,
        Err(CredentialStorePortContractError::SampleCountOutOfBounds {
            sample_count_per_form: 0,
            min_samples: MIN_PORT_CONTRACT_SAMPLE_COUNT,
            max_samples: MAX_PORT_CONTRACT_SAMPLE_COUNT,
        })
    );
    assert_eq!(
        too_many_samples,
        Err(CredentialStorePortContractError::SampleCountOutOfBounds {
            sample_count_per_form: 65,
            min_samples: MIN_PORT_CONTRACT_SAMPLE_COUNT,
            max_samples: MAX_PORT_CONTRACT_SAMPLE_COUNT,
        })
    );
    assert_eq!(
        zero_ts,
        Err(CredentialStorePortContractError::ZeroInitialTimestamp)
    );
    assert!(matches!(
        prep_fail,
        Err(CredentialStorePortContractError::SubjectPreparation {
            check: CredentialStorePortContractCheck::ProducerAndConsumerBaselineConformance,
            ..
        })
    ));
    assert!(matches!(
        baseline_fail,
        Err(CredentialStorePortContractError::ProducerBaseline(_))
    ));
    assert!(matches!(
        stateful_fail,
        Err(CredentialStorePortContractError::ErrorDispositionMismatch {
            check: CredentialStorePortContractCheck::HolderScopeConfinementAndPrincipalIsolation,
            ..
        })
    ));
    assert_eq!(
        report.member_identifier,
        CredentialStoreIdentifier::MacosKeychain
    );
    assert_eq!(report.verified_check_count, 8);
    assert!(report.cases_verified >= 8);
    assert_eq!(mock_report.verified_check_count, 8);
    Ok(())
} // port_contract_runner_validates_params_surfaces_violations_and_passes_all_eight_checks
