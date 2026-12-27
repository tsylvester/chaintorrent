//! Reusable `firewall-port` producer, consumer, and full port-contract verification tests over [`LinuxFirewallAdapter`] and [`LinuxFirewallContractSubjectFactory`].

use std::collections::BTreeMap;
use std::future::ready;
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use firewall_port::call::{
    FIREWALL_CONTRACT_DEFAULT_SEED, FirewallCallDeps, FirewallCallDepsConstructorParams,
    FirewallConsumerContractDeps, FirewallConsumerContractParams, FirewallConsumerContractPayload,
    FirewallProducerContractDeps, FirewallProducerContractParams, FirewallProducerContractPayload,
    FirewallRegisteredMember, FirewallRegisteredMemberParams, run_firewall_consumer_contract,
    run_firewall_producer_contract,
};
use firewall_port::error::{
    FirewallError, FirewallPreEffectDisposition, FirewallPreEffectRefusalDetail,
    FirewallPreEffectRefusalParams, FirewallReceiptSlot,
};
use firewall_port::port_substitute::{
    FIREWALL_SUBSTITUTE_STORE_WRAPPING_KEY_BYTES, FirewallPortContractDeps,
    FirewallPortContractParams, FirewallPortContractPayload, FirewallSubstituteState,
    IFirewallPortContractSubjectFactory, PrepareFirewallContractSubjectFuture,
    PrepareFirewallContractSubjectParams, PrepareFirewallContractSubjectPayload,
    PreparedFirewallContractSubject, run_firewall_port_contract,
};
use firewall_port::reconcile::{
    FirewallReconcileFingerprintContext,
    FirewallReconcileFingerprintContextConstructorParamsOverrides,
    build_firewall_reconcile_fingerprint_context,
};
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreRegisteredMember};
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclaration, IdempotencyStoreDeclarationConstructorParamsOverrides,
    IdempotencyStorePlanParams, build_idempotency_store_declaration,
};
use idempotency_store_port::port_substitute::{
    AdvancePortContractClockParams, AdvancePortContractClockPayload,
    AdvancePortContractClockReturn, IIdempotencyStorePortContractClock,
    IdempotencyStorePortSubstitute, IdempotencyStoreSubstituteState,
    IdempotencyStoreSubstituteSubjectFactory,
    IdempotencyStoreSubstituteSubjectFactoryConstructorParams, SubstituteFromFactoryParams,
};

use crate::declaration::{
    LinuxFirewallDeclaration, LinuxFirewallDeclarationOverrides, build_linux_firewall_declaration,
};

use super::backend::backend_to_kind;
use super::backend_in_memory::{InMemoryDriverMode, InMemoryLinuxFirewallDriver};
use super::interface::{AdapterSharedState, LinuxFirewallAdapter, lock_adapter_state};
use super::test_helpers::{TEST_INITIAL_TS, make_store_plan_params, run_async};

struct LockstepLinuxContractClock {
    store_substitute: IdempotencyStorePortSubstitute,
    adapter_state: Arc<Mutex<AdapterSharedState>>,
}

impl IIdempotencyStorePortContractClock for LockstepLinuxContractClock {
    fn advance_subject_clock(
        &self,
        params: AdvancePortContractClockParams,
        payload: AdvancePortContractClockPayload,
    ) -> AdvancePortContractClockReturn {
        let updated_unix_millis = self
            .store_substitute
            .advance_subject_clock(params, payload)?;
        let mut guard = lock_adapter_state(&self.adapter_state);
        guard.current_unix_millis = updated_unix_millis;
        Ok(updated_unix_millis)
    }
}

struct LinuxFirewallContractSubjectFactory {
    declaration: LinuxFirewallDeclaration,
    store_declaration: IdempotencyStoreDeclaration,
    store_plan_params: IdempotencyStorePlanParams,
    fingerprint_context: FirewallReconcileFingerprintContext,
    store_factory: IdempotencyStoreSubstituteSubjectFactory,
}

impl LinuxFirewallContractSubjectFactory {
    fn new_default() -> Self {
        let declaration =
            build_linux_firewall_declaration(LinuxFirewallDeclarationOverrides::default());
        let store_declaration = build_idempotency_store_declaration(
            IdempotencyStoreDeclarationConstructorParamsOverrides::default(),
        );
        let store_plan_params = make_store_plan_params();
        let fingerprint_context = build_firewall_reconcile_fingerprint_context(
            FirewallReconcileFingerprintContextConstructorParamsOverrides::default(),
        );
        let wrapping_key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                declared_byte_length: FIREWALL_SUBSTITUTE_STORE_WRAPPING_KEY_BYTES,
            }),
            secret_bytes: Some(vec![0x5C_u8; FIREWALL_SUBSTITUTE_STORE_WRAPPING_KEY_BYTES]),
        });
        let store_factory = IdempotencyStoreSubstituteSubjectFactory::try_new(
            IdempotencyStoreSubstituteSubjectFactoryConstructorParams {
                declaration: store_declaration.clone(),
                default_initial_unix_millis: TEST_INITIAL_TS,
                wrapping_key,
            },
        )
        .ok()
        .unwrap_or_else(|| unreachable!("valid store factory"));
        Self {
            declaration,
            store_declaration,
            store_plan_params,
            fingerprint_context,
            store_factory,
        }
    }
}

impl IFirewallPortContractSubjectFactory for LinuxFirewallContractSubjectFactory {
    fn prepare_firewall_contract_subject<'a>(
        &'a self,
        params: PrepareFirewallContractSubjectParams,
        _payload: PrepareFirewallContractSubjectPayload,
    ) -> PrepareFirewallContractSubjectFuture<'a> {
        let Some(nonzero_ts) = NonZeroU64::new(params.initial_unix_millis) else {
            return Box::pin(ready(Err(FirewallError::from_pre_effect_refusal(
                FirewallPreEffectRefusalParams {
                    disposition: FirewallPreEffectDisposition::ValueRefusal,
                    detail: FirewallPreEffectRefusalDetail::ReceiptFormRefusal {
                        slot: FirewallReceiptSlot::StagePlanParameters,
                    },
                    unconsumed_presence_nonce: None,
                },
            ))));
        };
        let store_identifier = self.store_declaration.identifier();
        let store_substitute =
            IdempotencyStorePortSubstitute::from_subject_factory(SubstituteFromFactoryParams {
                factory: self.store_factory.clone(),
                initial_state: IdempotencyStoreSubstituteState::Healthy,
                initial_unix_millis: nonzero_ts,
                confined_namespace: Some(self.store_plan_params.namespace().clone()),
            });
        let idempotency_store = IdempotencyStoreCallDeps {
            members: BTreeMap::from([(
                store_identifier,
                IdempotencyStoreRegisteredMember {
                    declaration: self.store_declaration.clone(),
                    port: Arc::new(store_substitute.clone()),
                },
            )]),
        };
        let shared_state = Arc::new(Mutex::new(AdapterSharedState {
            staged_specs: BTreeMap::new(),
            staged_presence_forms: BTreeMap::new(),
            current_unix_millis: nonzero_ts.get(),
        }));
        let recovery_driver = InMemoryLinuxFirewallDriver::new(
            backend_to_kind(self.declaration.backend()),
            InMemoryDriverMode::Substitute(FirewallSubstituteState::Healthy),
        );
        let primary_driver = recovery_driver
            .with_mode_override(Some(InMemoryDriverMode::Substitute(params.initial_state)));
        let recovery_adapter = LinuxFirewallAdapter {
            declaration: self.declaration.clone(),
            idempotency_store: idempotency_store.clone(),
            store_identifier,
            store_plan_params: self.store_plan_params.clone(),
            fingerprint_context: self.fingerprint_context.clone(),
            backend_driver: Arc::new(recovery_driver),
            shared_state: Arc::clone(&shared_state),
        };
        let primary_adapter = LinuxFirewallAdapter {
            declaration: self.declaration.clone(),
            idempotency_store: idempotency_store.clone(),
            store_identifier,
            store_plan_params: self.store_plan_params.clone(),
            fingerprint_context: self.fingerprint_context.clone(),
            backend_driver: Arc::new(primary_driver),
            shared_state: Arc::clone(&shared_state),
        };
        let clock_driver = Arc::new(LockstepLinuxContractClock {
            store_substitute,
            adapter_state: shared_state,
        });
        let registered_member = FirewallRegisteredMember::new(FirewallRegisteredMemberParams {
            declaration: self.declaration.member_declaration().clone(),
            port: Arc::new(primary_adapter),
        });
        let recovery_member = FirewallRegisteredMember::new(FirewallRegisteredMemberParams {
            declaration: self.declaration.member_declaration().clone(),
            port: Arc::new(recovery_adapter),
        });
        Box::pin(ready(Ok(PreparedFirewallContractSubject {
            registered_member,
            recovery_member,
            idempotency_store,
            store_identifier,
            store_plan_params: self.store_plan_params.clone(),
            fingerprint_context: self.fingerprint_context.clone(),
            current_unix_millis: nonzero_ts.get(),
            clock_driver,
        })))
    }
}

/// Covers: SI-19, ST-06, XA-03@v2, BRANCH-ADAPTER-INVOKE-MUTATION-COMMIT-AND-SETTLE-SUCCESS, BRANCH-ADAPTER-INVOKE-READ-ONLY-QUERY, BRANCH-ADAPTER-INVOKE-STANDARD-STORE-REPLAY-OR-PRE-EFFECT-ERROR
/// Contract: LinuxFirewallAdapter satisfies run_firewall_producer_contract across all accepted Linux rule forms, principal forms, presence forms, and settled ResumeByKey replays.
/// Arrange: A healthy LinuxFirewallAdapter prepared by LinuxFirewallContractSubjectFactory and registered in FirewallCallDeps.
/// Act: Execute run_firewall_producer_contract with verify_settled_resume_by_key enabled.
/// Assert: Producer contract returns Ok with matching Linux identifier and positive fresh invocation and resume-replay counts.
#[test]
fn linux_firewall_adapter_passes_producer_contract() {
    run_async(false, async {
        // Arrange
        let factory = LinuxFirewallContractSubjectFactory::new_default();
        let subject = factory
            .prepare_firewall_contract_subject(
                PrepareFirewallContractSubjectParams {
                    initial_state: FirewallSubstituteState::Healthy,
                    initial_unix_millis: TEST_INITIAL_TS,
                },
                PrepareFirewallContractSubjectPayload,
            )
            .await
            .ok()
            .unwrap_or_else(|| unreachable!("healthy subject preparation"));
        let identifier = subject.registered_member.identifier();
        let call_deps = FirewallCallDeps::try_new(FirewallCallDepsConstructorParams {
            members: BTreeMap::from([(identifier, subject.registered_member)]),
        })
        .ok()
        .unwrap_or_else(|| unreachable!("valid call deps"));

        // Act
        let report_res = run_firewall_producer_contract(
            &FirewallProducerContractDeps { call_deps },
            FirewallProducerContractParams {
                identifier,
                samples_per_form: 1,
                rng_seed: FIREWALL_CONTRACT_DEFAULT_SEED,
                verify_settled_resume_by_key: true,
            },
            FirewallProducerContractPayload {
                regression_cases: Vec::new(),
            },
        )
        .await;
        assert!(
            report_res.is_ok(),
            "producer contract failed: {:?}",
            report_res.as_ref().err()
        );
        let Ok(report) = report_res else {
            unreachable!("asserted Ok above")
        };

        // Assert
        assert_eq!(report.identifier, identifier);
        assert!(report.verified_fresh_invocations > 0);
        assert!(report.verified_resume_replays > 0);
    });
} // linux_firewall_adapter_passes_producer_contract

/// Covers: SI-19, ST-06, BRANCH-ADAPTER-INVOKE-PAYLOAD-OR-COMPOSITION-REFUSED, BRANCH-ADAPTER-INVOKE-RECEIPT-DECODE-REFUSED
/// Contract: LinuxFirewallAdapter satisfies run_firewall_consumer_contract across accepted combinations, unselected identifiers, unaccepted forms, cross-slot violations, declared bounds, malformed principals, and invalid keys/envelopes.
/// Arrange: A healthy LinuxFirewallAdapter prepared by LinuxFirewallContractSubjectFactory and registered in FirewallCallDeps.
/// Act: Execute run_firewall_consumer_contract across all accepted, refusal, boundary, and malformed-value probes.
/// Assert: Consumer contract returns Ok with matching Linux identifier and positive accepted, unaccepted-descriptor, boundary-probe, and malformed-value counts.
#[test]
fn linux_firewall_adapter_passes_consumer_contract() {
    run_async(false, async {
        // Arrange
        let factory = LinuxFirewallContractSubjectFactory::new_default();
        let subject = factory
            .prepare_firewall_contract_subject(
                PrepareFirewallContractSubjectParams {
                    initial_state: FirewallSubstituteState::Healthy,
                    initial_unix_millis: TEST_INITIAL_TS,
                },
                PrepareFirewallContractSubjectPayload,
            )
            .await
            .ok()
            .unwrap_or_else(|| unreachable!("healthy subject preparation"));
        let identifier = subject.registered_member.identifier();
        let call_deps = FirewallCallDeps::try_new(FirewallCallDepsConstructorParams {
            members: BTreeMap::from([(identifier, subject.registered_member)]),
        })
        .ok()
        .unwrap_or_else(|| unreachable!("valid call deps"));

        // Act
        let report_res = run_firewall_consumer_contract(
            &FirewallConsumerContractDeps { call_deps },
            FirewallConsumerContractParams {
                identifier,
                samples_per_form: 1,
                rng_seed: FIREWALL_CONTRACT_DEFAULT_SEED,
            },
            FirewallConsumerContractPayload {
                regression_cases: Vec::new(),
            },
        )
        .await;
        assert!(
            report_res.is_ok(),
            "consumer contract failed: {:?}",
            report_res.as_ref().err()
        );
        let Ok(report) = report_res else {
            unreachable!("asserted Ok above")
        };

        // Assert
        assert_eq!(report.identifier, identifier);
        assert!(report.verified_accepted_cases > 0);
        assert!(report.verified_unaccepted_descriptor_refusals > 0);
        assert!(report.verified_boundary_probes > 0);
        assert!(report.verified_malformed_value_refusals > 0);
    });
} // linux_firewall_adapter_passes_consumer_contract

/// Covers: SI-19, ST-06, XA-03@v2, XA-04@v2, BRANCH-ADAPTER-INVOKE-MUTATION-COMMIT-AND-SETTLE-SUCCESS, BRANCH-ADAPTER-INVOKE-DEFINITIVE-PRE-EFFECT-OS-REFUSAL, BRANCH-ADAPTER-INVOKE-POST-CUSTODY-OS-OR-SETTLEMENT-FAILURE, BRANCH-ADAPTER-INVOKE-RECLAIMED-LEASE-FENCE-OR-MISSING-STAGED-SPEC
/// Contract: LinuxFirewallAdapter satisfies all six FirewallPortContractCheck checks in run_firewall_port_contract including compensable lifecycle, resumable port-mapping fallback, privilege/consent single-use recovery, monotonic fencing, and lapsed-lease reconciliation.
/// Arrange: FirewallPortContractDeps backed by Arc<LinuxFirewallContractSubjectFactory> with lockstep virtual clock.
/// Act: Execute run_firewall_port_contract across all six stateful and baseline checks.
/// Assert: Full port contract returns Ok with verified_check_count == 6 and positive producer, consumer, and stateful transition counts.
#[test]
fn linux_firewall_adapter_passes_full_port_contract() {
    run_async(false, async {
        // Arrange
        let deps = FirewallPortContractDeps {
            subject_factory: Arc::new(LinuxFirewallContractSubjectFactory::new_default()),
        };

        // Act
        let report_res = run_firewall_port_contract(
            &deps,
            FirewallPortContractParams {
                samples_per_form: 1,
                rng_seed: FIREWALL_CONTRACT_DEFAULT_SEED,
                initial_unix_millis: TEST_INITIAL_TS,
            },
            FirewallPortContractPayload {
                producer_regressions: Vec::new(),
                consumer_regressions: Vec::new(),
            },
        )
        .await;
        assert!(
            report_res.is_ok(),
            "full port contract failed: {:?}",
            report_res.as_ref().err()
        );
        let Ok(report) = report_res else {
            unreachable!("asserted Ok above")
        };

        // Assert
        assert_eq!(report.verified_check_count, 6);
        assert!(report.verified_producer_invocations > 0);
        assert!(report.verified_consumer_cases > 0);
        assert!(report.verified_stateful_transitions > 0);
    });
} // linux_firewall_adapter_passes_full_port_contract
