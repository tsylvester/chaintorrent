//! Unit tests covering [`super::run_at_rest_cipher_port_contract`], defective-port violation detection, and [`super::mock_run_at_rest_cipher_port_contract`].

use std::collections::{BTreeMap, BTreeSet};
use std::future::ready;
use std::sync::{Arc, Mutex};

use crate::call::{
    AtRestCipherCallDepsOverrides, AtRestConsumerRegressionCaseOverrides,
    AtRestProducerContractCheck, AtRestProducerContractError, build_at_rest_cipher_call_deps,
    build_at_rest_consumer_regression_case,
};
use crate::declaration::{
    AtRestCipherDeclaration, AtRestCipherDeclarationConstructorParamsOverrides,
    AtRestCipherIdentifier, AtRestCipherOperation, AtRestCiphertextConstructorParams,
    AtRestCiphertextProduct, AtRestCiphertextReceiptParams, AtRestContextFormDescriptor,
    AtRestPlaintextTargetKind, build_at_rest_cipher_declaration,
};
use crate::error::{
    AtRestCipherError, AtRestCipherErrorNewParams, AtRestCipherTypedFailure,
    AtRestPreEffectDisposition,
};
use crate::port::{
    AtRestCipherCallFuture, AtRestCipherInput, AtRestCipherInvocationEnvelope, AtRestCipherOutput,
    AtRestCipherPayload, AtRestCipherPortParams, AtRestSealOutputOverrides, IAtRestCipherPort,
    build_at_rest_seal_output,
};

use super::interface::{
    AtRestPortContractCheck, AtRestPortContractError, AtRestPortContractFn,
    AtRestSubstituteMemberError, AtRestSubstituteServiceState,
};
use super::mock::{
    AtRestPortContractDepsOverrides, AtRestPortContractParamsOverrides,
    AtRestPortContractPayloadOverrides, AtRestPortContractSuccessReturnOverrides,
    InMemoryAtRestCipherPortConstructorParamsOverrides, build_at_rest_port_contract_deps,
    build_at_rest_port_contract_params, build_at_rest_port_contract_payload,
    build_at_rest_port_contract_success_return, build_in_memory_at_rest_cipher_port,
    mock_run_at_rest_cipher_port_contract,
};
use super::port_contract::run_at_rest_cipher_port_contract;
use super::port_contract_helpers::checked_increment;
use super::substitute::InMemoryAtRestCipherPort;
use super::test::poll_ready;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum DefectMode {
    ReplayNonceAfterProducerAndConsumer,
    AdmitResumeByKey,
}

struct DefectiveWrapperPort {
    inner: InMemoryAtRestCipherPort,
    mode: DefectMode,
    cached_nonce: Mutex<Option<[u8; 12]>>,
}

impl DefectiveWrapperPort {
    fn new(declaration: AtRestCipherDeclaration, mode: DefectMode) -> Arc<Self> {
        Arc::new(Self {
            inner: build_in_memory_at_rest_cipher_port(
                InMemoryAtRestCipherPortConstructorParamsOverrides {
                    declaration: Some(declaration),
                    ..Default::default()
                },
            ),
            mode,
            cached_nonce: Mutex::new(None),
        })
    }
}

impl IAtRestCipherPort for DefectiveWrapperPort {
    fn invoke<'a>(
        &'a self,
        params: AtRestCipherPortParams,
        payload: AtRestCipherPayload,
    ) -> AtRestCipherCallFuture<'a> {
        match self.mode {
            DefectMode::AdmitResumeByKey => match payload.envelope {
                AtRestCipherInvocationEnvelope::ResumeByKey => {
                    return Box::pin(ready(Ok(AtRestCipherOutput::SealedCiphertext(
                        build_at_rest_seal_output(AtRestSealOutputOverrides {
                            single_use_commit_receipt: Some(None),
                            completed_at_unix_millis: Some(
                                payload.call_started_at_unix_millis.max(1),
                            ),
                            ..Default::default()
                        }),
                    ))));
                }
                AtRestCipherInvocationEnvelope::Fresh(_) => {}
            },
            DefectMode::ReplayNonceAfterProducerAndConsumer => {}
        }

        let is_seal = match &payload.envelope {
            AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Seal(_)) => true,
            AtRestCipherInvocationEnvelope::Fresh(
                AtRestCipherInput::Open(_) | AtRestCipherInput::Erase(_),
            )
            | AtRestCipherInvocationEnvelope::ResumeByKey => false,
        };
        let started_at = payload.call_started_at_unix_millis;
        let result = poll_ready(self.inner.invoke(params, payload));
        match self.mode {
            DefectMode::ReplayNonceAfterProducerAndConsumer
                if is_seal && started_at >= 1_700_000_010_000_u64 =>
            {
                if let Ok(AtRestCipherOutput::SealedCiphertext(mut sealed)) = result {
                    let ct_form = sealed.ciphertext.form_descriptor();
                    let mut view = sealed
                        .ciphertext
                        .decode_receipt(AtRestCiphertextReceiptParams {
                            accepted_form: ct_form,
                        })
                        .expect("ct decodes");
                    let mut cached = self.cached_nonce.lock().expect("nonce lock");
                    if let Some(prev) = *cached {
                        view.nonce = prev;
                        sealed.ciphertext =
                            AtRestCiphertextProduct::try_new(AtRestCiphertextConstructorParams {
                                form_descriptor: ct_form,
                                view,
                            })
                            .expect("rebuilt ct valid");
                    } else {
                        *cached = Some(view.nonce);
                    }
                    return Box::pin(ready(Ok(AtRestCipherOutput::SealedCiphertext(sealed))));
                }
                Box::pin(ready(result))
            }
            DefectMode::ReplayNonceAfterProducerAndConsumer | DefectMode::AdmitResumeByKey => {
                Box::pin(ready(result))
            }
        }
    }
}

/// Covers: CR-07@v3, BRANCH-PORT-CONTRACT-INVALID-PARAMS-OR-UNBOUND-MEMBER
/// Contract: run_at_rest_cipher_port_contract refuses cases_per_form == 0 with InvalidCaseCount, unbound identifier with UnboundPortMember, and checked_increment overflow with CounterOverflow.
/// Arrange: valid deps with cases_per_form == 0, empty deps with cases_per_form == 1, and a usize::MAX counter for checked_increment.
/// Act: poll run_at_rest_cipher_port_contract on both invalid inputs and invoke checked_increment(&mut usize::MAX, 1).
/// Assert: returns Err(InvalidCaseCount), Err(UnboundPortMember { identifier: Aes256Gcm }), and Err(CounterOverflow).
#[test]
fn port_contract_refuses_invalid_params_unbound_member_and_counter_overflow() {
    // Arrange
    let deps = build_at_rest_port_contract_deps(AtRestPortContractDepsOverrides::default());
    let zero_params = build_at_rest_port_contract_params(AtRestPortContractParamsOverrides {
        cases_per_form: Some(0),
        ..Default::default()
    });
    let empty_deps = build_at_rest_port_contract_deps(AtRestPortContractDepsOverrides {
        call_deps: Some(build_at_rest_cipher_call_deps(
            BTreeMap::new(),
            AtRestCipherCallDepsOverrides,
        )),
    });
    let valid_params = build_at_rest_port_contract_params(Default::default());
    let payload = build_at_rest_port_contract_payload(Default::default());

    // Act
    let zero_res = poll_ready(run_at_rest_cipher_port_contract(
        &deps,
        zero_params,
        payload.clone(),
    ));
    let unbound_res = poll_ready(run_at_rest_cipher_port_contract(
        &empty_deps,
        valid_params,
        payload,
    ));
    let mut max_counter = usize::MAX;
    let overflow_res = checked_increment(&mut max_counter, 1);

    // Assert
    assert_eq!(zero_res, Err(AtRestPortContractError::InvalidCaseCount));
    assert_eq!(
        unbound_res,
        Err(AtRestPortContractError::UnboundPortMember {
            identifier: AtRestCipherIdentifier::Aes256Gcm,
        })
    );
    assert_eq!(overflow_res, Err(AtRestPortContractError::CounterOverflow));
} // port_contract_refuses_invalid_params_unbound_member_and_counter_overflow

/// Covers: CR-07@v3, BRANCH-PORT-CONTRACT-PRODUCER-OR-CONSUMER-FAILURE
/// Contract: run_at_rest_cipher_port_contract halts at ProducerAndConsumerConformance and surfaces ProducerContract unchanged when the bound port fails producer checks.
/// Arrange: an InMemoryAtRestCipherPort initialized in KeySlotBackendOffline bound under Aes256Gcm.
/// Act: poll run_at_rest_cipher_port_contract against the offline substitute.
/// Assert: returns whole expected AtRestPortContractError::ProducerContract(FamilyCall { SealedCiphertextConformance, .. }) with downcast OuterEdgeState { KeySlotBackendOffline } and preserved unconsumed input.
#[test]
fn port_contract_surfaces_producer_contract_failure_from_offline_substitute() {
    // Arrange
    let decl =
        build_at_rest_cipher_declaration(AtRestCipherDeclarationConstructorParamsOverrides {
            accepted_context_forms: Some(BTreeSet::from([
                AtRestContextFormDescriptor::HolderKeyringRootEvm,
            ])),
            accepted_plaintext_target_kinds: Some(BTreeSet::from([
                AtRestPlaintextTargetKind::SecretBuffer,
            ])),
            max_plaintext_bytes: Some(262_128),
            ..Default::default()
        });
    let offline_port: Arc<dyn IAtRestCipherPort> = Arc::new(build_in_memory_at_rest_cipher_port(
        InMemoryAtRestCipherPortConstructorParamsOverrides {
            declaration: Some(decl.clone()),
            initial_state: Some(AtRestSubstituteServiceState::KeySlotBackendOffline),
            ..Default::default()
        },
    ));
    let deps = build_at_rest_port_contract_deps(AtRestPortContractDepsOverrides {
        call_deps: Some(build_at_rest_cipher_call_deps(
            BTreeMap::from([(AtRestCipherIdentifier::Aes256Gcm, offline_port)]),
            AtRestCipherCallDepsOverrides,
        )),
    });
    let params = build_at_rest_port_contract_params(AtRestPortContractParamsOverrides {
        declaration: Some(decl),
        cases_per_form: Some(1),
        ..Default::default()
    });
    let payload = build_at_rest_port_contract_payload(Default::default());

    // Act
    let err = poll_ready(run_at_rest_cipher_port_contract(&deps, params, payload))
        .expect_err("offline substitute fails producer conformance");

    // Assert
    let AtRestPortContractError::ProducerContract(AtRestProducerContractError::FamilyCall {
        check,
        source,
    }) = err
    else {
        panic!("expected ProducerContract(FamilyCall), got {err:?}");
    };
    let split = source.split_unconsumed_input();
    assert!(split.unconsumed_input.is_some());
    assert_eq!(
        split
            .error
            .downcast_member_source::<AtRestSubstituteMemberError>(),
        Some(&AtRestSubstituteMemberError::OuterEdgeState {
            state: AtRestSubstituteServiceState::KeySlotBackendOffline,
        })
    );
    let stripped =
        AtRestPortContractError::ProducerContract(AtRestProducerContractError::FamilyCall {
            check,
            source: Box::new(split.error),
        });
    let expected_stripped =
        AtRestPortContractError::ProducerContract(AtRestProducerContractError::FamilyCall {
            check: AtRestProducerContractCheck::SealedCiphertextConformance,
            source: Box::new(AtRestCipherError::new(AtRestCipherErrorNewParams {
                operation: AtRestCipherOperation::Seal,
                failure: AtRestCipherTypedFailure::PreEffectMember {
                    disposition: AtRestPreEffectDisposition::PreEffectFailure,
                    member_identifier: AtRestCipherIdentifier::Aes256Gcm,
                    source: Box::new(AtRestSubstituteMemberError::OuterEdgeState {
                        state: AtRestSubstituteServiceState::KeySlotBackendOffline,
                    }),
                    recoverable_input: None,
                },
            })),
        });
    assert_eq!(stripped, expected_stripped);
} // port_contract_surfaces_producer_contract_failure_from_offline_substitute

/// Covers: CR-07@v3, BRANCH-PORT-CONTRACT-LIFECYCLE-OR-AUTH-VIOLATION
/// Contract: run_at_rest_cipher_port_contract detects defective port implementations violating FreshNonceDistinctness or DirectPortGuardAndResumeRejection and halts with ViolationDetected.
/// Arrange: two defective wrapper ports around InMemoryAtRestCipherPort: one replaying nonces during FreshNonceDistinctness and one admitting ResumeByKey.
/// Act: poll run_at_rest_cipher_port_contract against both defective ports.
/// Assert: returns ViolationDetected on FreshNonceDistinctness (Seal) and ViolationDetected on DirectPortGuardAndResumeRejection (Seal).
#[test]
fn port_contract_detects_nonce_replay_and_resume_admission_violations() {
    // Arrange
    let decl =
        build_at_rest_cipher_declaration(AtRestCipherDeclarationConstructorParamsOverrides {
            accepted_context_forms: Some(BTreeSet::from([
                AtRestContextFormDescriptor::HolderKeyringRootEvm,
                AtRestContextFormDescriptor::InFlightLeaseEvm,
                AtRestContextFormDescriptor::SettledOutcomeMultiUseEvm,
                AtRestContextFormDescriptor::SettledOutcomeSingleUseEvm,
                AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm,
            ])),
            accepted_plaintext_target_kinds: Some(BTreeSet::from([
                AtRestPlaintextTargetKind::SecretBuffer,
                AtRestPlaintextTargetKind::SingleUseBuffer,
            ])),
            max_plaintext_bytes: Some(262_128),
            ..Default::default()
        });
    let nonce_defect: Arc<dyn IAtRestCipherPort> = DefectiveWrapperPort::new(
        decl.clone(),
        DefectMode::ReplayNonceAfterProducerAndConsumer,
    );
    let resume_defect: Arc<dyn IAtRestCipherPort> =
        DefectiveWrapperPort::new(decl.clone(), DefectMode::AdmitResumeByKey);

    let params = build_at_rest_port_contract_params(AtRestPortContractParamsOverrides {
        declaration: Some(decl),
        cases_per_form: Some(1),
        ..Default::default()
    });
    let payload = build_at_rest_port_contract_payload(Default::default());

    // Act
    let nonce_res = poll_ready(run_at_rest_cipher_port_contract(
        &build_at_rest_port_contract_deps(AtRestPortContractDepsOverrides {
            call_deps: Some(build_at_rest_cipher_call_deps(
                BTreeMap::from([(AtRestCipherIdentifier::Aes256Gcm, nonce_defect)]),
                AtRestCipherCallDepsOverrides,
            )),
        }),
        params.clone(),
        payload.clone(),
    ));
    let resume_res = poll_ready(run_at_rest_cipher_port_contract(
        &build_at_rest_port_contract_deps(AtRestPortContractDepsOverrides {
            call_deps: Some(build_at_rest_cipher_call_deps(
                BTreeMap::from([(AtRestCipherIdentifier::Aes256Gcm, resume_defect)]),
                AtRestCipherCallDepsOverrides,
            )),
        }),
        params,
        payload,
    ));

    // Assert
    assert_eq!(
        nonce_res,
        Err(AtRestPortContractError::ViolationDetected {
            check: AtRestPortContractCheck::FreshNonceDistinctness,
            operation: AtRestCipherOperation::Seal,
        })
    );
    assert_eq!(
        resume_res,
        Err(AtRestPortContractError::ViolationDetected {
            check: AtRestPortContractCheck::DirectPortGuardAndResumeRejection,
            operation: AtRestCipherOperation::Seal,
        })
    );
} // port_contract_detects_nonce_replay_and_resume_admission_violations

/// Covers: CR-07@v3, BRANCH-PORT-CONTRACT-SUCCESS
/// Contract: run_at_rest_cipher_port_contract verifies all 7 AtRestPortContractCheck suites against Operational InMemoryAtRestCipherPort over both the full canonical declaration and a persisted regression fixture, and mock_run_at_rest_cipher_port_contract conforms to AtRestPortContractFn.
/// Arrange: default AtRestPortContractDeps binding canonical Operational InMemoryAtRestCipherPort, default canonical params with cases_per_form == 1, and payload carrying one persisted consumer regression case.
/// Act: poll run_at_rest_cipher_port_contract and mock_run_at_rest_cipher_port_contract via AtRestPortContractFn.
/// Assert: checks_verified == 7, cases_verified > 50, and mock_run_at_rest_cipher_port_contract returns Ok matching build_at_rest_port_contract_success_return.
#[test]
fn port_contract_succeeds_across_all_seven_suites_on_canonical_substitute() {
    // Arrange
    let deps = build_at_rest_port_contract_deps(AtRestPortContractDepsOverrides::default());
    let params = build_at_rest_port_contract_params(AtRestPortContractParamsOverrides {
        cases_per_form: Some(1),
        ..Default::default()
    });
    let payload = build_at_rest_port_contract_payload(AtRestPortContractPayloadOverrides {
        consumer_regressions: Some(vec![build_at_rest_consumer_regression_case(
            AtRestConsumerRegressionCaseOverrides::default(),
        )]),
        ..Default::default()
    });
    let mock_fn: AtRestPortContractFn = mock_run_at_rest_cipher_port_contract;
    let real_fn: AtRestPortContractFn = run_at_rest_cipher_port_contract;

    // Act
    let summary = poll_ready(real_fn(&deps, params.clone(), payload.clone()))
        .expect("canonical InMemoryAtRestCipherPort satisfies all 7 port-contract suites");
    let mock_summary = poll_ready(mock_fn(&deps, params, payload)).expect("mock succeeds");

    // Assert
    assert_eq!(summary.checks_verified, AtRestPortContractCheck::ALL.len());
    assert!(summary.cases_verified > 50);
    assert_eq!(
        mock_summary,
        build_at_rest_port_contract_success_return(
            AtRestPortContractSuccessReturnOverrides::default(),
        )
    );
} // port_contract_succeeds_across_all_seven_suites_on_canonical_substitute
