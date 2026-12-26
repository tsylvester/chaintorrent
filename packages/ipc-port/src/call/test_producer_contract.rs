//! Unit tests for [`super::run_ipc_producer_contract`] covering invalid fixtures and full multi-tier conformance.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    IpcCallerAuthorityTier, IpcControlPrincipalFormDescriptor, IpcDeclarationError,
    IpcFrameBoundFormDescriptor, IpcFrameDirection, IpcFrameEnvelopeFormDescriptor, IpcIdentifier,
    IpcMemberDeclarationConstructorParamsOverrides, IpcPresenceConfirmationSurface,
    IpcPresenceNonceFormDescriptor, IpcPresenceReceiptFormDescriptor, MIN_CONTROL_AUTH_TOKEN_BYTES,
    MIN_PRESENCE_NONCE_BYTES, build_ipc_member_declaration,
};

use super::interface::{
    IpcCallDeps, IpcContractFixturePayload, IpcContractRunnerParams, IpcContractViolation,
    IpcProducerContractReport, IpcProducerContractReturn, SharedIpcPort,
};
use super::mock::{
    IpcCallDepsOverrides, IpcContractFixturePayloadOverrides, IpcContractRunnerParamsOverrides,
    build_ipc_call_deps, build_ipc_contract_fixture_payload, build_ipc_contract_runner_params,
};
use super::run_ipc_producer_contract;
use super::test_harness::{ConformingTestPort, HarnessFault, poll_ready};

pub(super) struct ProducerViolationCase {
    pub(super) name: &'static str,
    pub(super) deps: IpcCallDeps,
    pub(super) params: IpcContractRunnerParams,
    pub(super) fixture: IpcContractFixturePayload,
    pub(super) expected: IpcContractViolation,
}

pub(super) struct EvaluatedProducerViolationCase {
    pub(super) name: &'static str,
    pub(super) actual: IpcProducerContractReturn,
    pub(super) expected: IpcContractViolation,
}

pub(super) fn evaluate_producer_violation_cases<I>(
    cases: I,
) -> Result<Vec<EvaluatedProducerViolationCase>, String>
where
    I: IntoIterator<Item = ProducerViolationCase>,
{
    let mut evaluated = Vec::new();
    for case in cases {
        let actual = poll_ready(run_ipc_producer_contract(
            &case.deps,
            case.params,
            case.fixture,
        ))?;
        evaluated.push(EvaluatedProducerViolationCase {
            name: case.name,
            actual,
            expected: case.expected,
        });
    }
    Ok(evaluated)
}

/// Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-PRODUCER-CONTRACT-INVALID-FIXTURE
/// Contract: run_ipc_producer_contract refuses invalid runner parameters, mismatched installing principals, wrong digest key material, missing control auth tokens, unregistered members, empty combination declarations, and sample-encoding timestamp overflow fail-closed.
/// Arrange: valid declaration and conforming port paired with each invalid fixture or wiring variation in turn.
/// Act: poll run_ipc_producer_contract for each invalid case.
/// Assert: each invocation returns the exact expected IpcContractViolation variant.
#[test]
fn producer_contract_refuses_every_invalid_fixture_and_wiring_precondition() -> Result<(), String> {
    // Arrange
    let declaration =
        build_ipc_member_declaration(IpcMemberDeclarationConstructorParamsOverrides::default());
    let valid_fixture =
        build_ipc_contract_fixture_payload(IpcContractFixturePayloadOverrides::default());
    let port: SharedIpcPort = Arc::new(ConformingTestPort::new(
        declaration.clone(),
        &valid_fixture,
        HarnessFault::None,
    ));
    let wired_deps = build_ipc_call_deps(IpcCallDepsOverrides {
        members: Some(BTreeMap::from([(IpcIdentifier::UnixSocket, port)])),
    });
    let base_params = build_ipc_contract_runner_params(IpcContractRunnerParamsOverrides {
        declaration: Some(declaration.clone()),
        sample_count_per_form: Some(2),
        ..Default::default()
    });
    let expected_token_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: MIN_CONTROL_AUTH_TOKEN_BYTES,
    };
    let wrong_digest_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 32,
    };
    let no_combo_decl =
        build_ipc_member_declaration(IpcMemberDeclarationConstructorParamsOverrides {
            member_id: Some(IpcIdentifier::UnixSocket),
            accepted_principal_forms: Some(BTreeSet::from([
                IpcControlPrincipalFormDescriptor::PackageCallerOnly,
            ])),
            emitted_outbound_frame_forms: Some(BTreeSet::from([
                IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
                    direction: IpcFrameDirection::Outbound,
                    frame_bound: IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
                        max_inbound_frame_bytes: 65_536,
                        max_outbound_frame_bytes: 65_536,
                        max_inbound_queue_depth: 64,
                    },
                    authority_tier: IpcCallerAuthorityTier::ControlPrincipal,
                    requires_idempotency_key: false,
                },
            ])),
            ..Default::default()
        });

    let cases = [
        ProducerViolationCase {
            name: "zero_sample_count",
            deps: wired_deps.clone(),
            params: build_ipc_contract_runner_params(IpcContractRunnerParamsOverrides {
                declaration: Some(declaration),
                sample_count_per_form: Some(0),
                ..Default::default()
            }),
            fixture: valid_fixture.clone(),
            expected: IpcContractViolation::ZeroSampleCount,
        },
        ProducerViolationCase {
            name: "zero_observed_timestamp",
            deps: wired_deps.clone(),
            params: base_params.clone(),
            fixture: build_ipc_contract_fixture_payload(IpcContractFixturePayloadOverrides {
                observed_at_unix_millis: Some(0),
                ..Default::default()
            }),
            expected: IpcContractViolation::ZeroObservedTimestamp,
        },
        ProducerViolationCase {
            name: "mismatched_evm_principal_form",
            deps: wired_deps.clone(),
            params: base_params.clone(),
            fixture: build_ipc_contract_fixture_payload(IpcContractFixturePayloadOverrides {
                installing_evm_principal: Some(valid_fixture.installing_pq_principal.clone()),
                ..Default::default()
            }),
            expected: IpcContractViolation::InstallingPrincipalForm {
                expected_form: PrincipalIdFormDescriptor::EvmBytes20,
                actual_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
        },
        ProducerViolationCase {
            name: "mismatched_pq_principal_form",
            deps: wired_deps.clone(),
            params: base_params.clone(),
            fixture: build_ipc_contract_fixture_payload(IpcContractFixturePayloadOverrides {
                installing_pq_principal: Some(valid_fixture.installing_evm_principal.clone()),
                ..Default::default()
            }),
            expected: IpcContractViolation::InstallingPrincipalForm {
                expected_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                actual_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
        },
        ProducerViolationCase {
            name: "non_verification_digest_key",
            deps: wired_deps.clone(),
            params: base_params.clone(),
            fixture: build_ipc_contract_fixture_payload(IpcContractFixturePayloadOverrides {
                fingerprint_digest_key: Some(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(wrong_digest_form),
                        secret_bytes: Some(vec![0x11_u8; 32]),
                    },
                )),
                ..Default::default()
            }),
            expected: IpcContractViolation::FingerprintDigestKeyForm {
                actual_form: wrong_digest_form,
            },
        },
        ProducerViolationCase {
            name: "missing_control_auth_token",
            deps: wired_deps.clone(),
            params: base_params.clone(),
            fixture: build_ipc_contract_fixture_payload(IpcContractFixturePayloadOverrides {
                control_auth_tokens: Some(BTreeMap::new()),
                ..Default::default()
            }),
            expected: IpcContractViolation::MissingControlAuthToken {
                expected_form: expected_token_form,
            },
        },
        ProducerViolationCase {
            name: "unregistered_member",
            deps: build_ipc_call_deps(IpcCallDepsOverrides::default()),
            params: base_params.clone(),
            fixture: valid_fixture.clone(),
            expected: IpcContractViolation::UnregisteredMember {
                member_id: IpcIdentifier::UnixSocket,
            },
        },
        ProducerViolationCase {
            name: "no_accepted_form_combinations",
            deps: wired_deps.clone(),
            params: build_ipc_contract_runner_params(IpcContractRunnerParamsOverrides {
                declaration: Some(no_combo_decl),
                sample_count_per_form: Some(1),
                ..Default::default()
            }),
            fixture: valid_fixture,
            expected: IpcContractViolation::NoAcceptedFormCombinations {
                member_id: IpcIdentifier::UnixSocket,
            },
        },
        ProducerViolationCase {
            name: "observed_timestamp_overflow",
            deps: wired_deps,
            params: base_params,
            fixture: build_ipc_contract_fixture_payload(IpcContractFixturePayloadOverrides {
                observed_at_unix_millis: Some(u64::MAX),
                ..Default::default()
            }),
            expected: IpcContractViolation::SampleEncoding {
                member_id: IpcIdentifier::UnixSocket,
                source: IpcDeclarationError::ArithmeticOverflow,
            },
        },
    ];

    // Act
    let evaluated = evaluate_producer_violation_cases(cases)?;

    // Assert
    for row in evaluated {
        assert_eq!(row.actual, Err(row.expected), "case: {}", row.name);
    }
    Ok(())
} // producer_contract_refuses_every_invalid_fixture_and_wiring_precondition

/// Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-PRODUCER-CONTRACT-ALL-ACCEPTED-FORMS-CONFORM
/// Contract: run_ipc_producer_contract verifies multi-sample conformance deterministically across AnyLocalCaller, ControlPrincipal (OsPeerCredentials and UserOnlyTokenFile), and ControlPrincipalWithLocalPresence (Base EvmBytes20 and Chain_PQ ProtocolBytes64 across declared surfaces).
/// Arrange: full multi-tier NamedPipe declaration constructed directly via build_ipc_member_declaration and wired via build_ipc_call_deps to fresh ConformingTestPort instances for two identical seeded runs with sample_count_per_form == 2.
/// Act: poll run_ipc_producer_contract twice with identical seed and fixture payload.
/// Assert: both runs succeed with identical reports carrying member_id NamedPipe, verified_combinations == 7, and verified_samples == 14.
#[test]
fn producer_contract_verifies_all_accepted_multi_tier_forms_deterministically() -> Result<(), String>
{
    // Arrange
    let bound = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: 512,
        max_outbound_frame_bytes: 512,
        max_inbound_queue_depth: 16,
    };
    let token_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: MIN_CONTROL_AUTH_TOKEN_BYTES,
    };
    let declaration =
        build_ipc_member_declaration(IpcMemberDeclarationConstructorParamsOverrides {
            member_id: Some(IpcIdentifier::NamedPipe),
            accepted_frame_bounds: Some(BTreeSet::from([bound])),
            accepted_principal_forms: Some(BTreeSet::from([
                IpcControlPrincipalFormDescriptor::PackageCallerOnly,
                IpcControlPrincipalFormDescriptor::ControlPrincipalPeerCreds {
                    principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                    allows_local_presence_escalation: true,
                },
                IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
                    principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                    token_secret_form: token_form,
                    allows_local_presence_escalation: true,
                },
            ])),
            accepted_presence_nonce_forms: Some(BTreeSet::from([
                IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
                    nonce_byte_length: MIN_PRESENCE_NONCE_BYTES,
                    max_ttl_millis: 30_000,
                    principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                    allowed_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
                },
                IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
                    nonce_byte_length: MIN_PRESENCE_NONCE_BYTES,
                    max_ttl_millis: 30_000,
                    principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                    allowed_surface: IpcPresenceConfirmationSurface::PlatformNativePrompt,
                },
            ])),
            accepted_presence_receipt_forms: Some(BTreeSet::from([
                IpcPresenceReceiptFormDescriptor::DaemonConfirmedPresenceReceipt {
                    principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                    confirmation_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
                },
                IpcPresenceReceiptFormDescriptor::DaemonConfirmedPresenceReceipt {
                    principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                    confirmation_surface: IpcPresenceConfirmationSurface::PlatformNativePrompt,
                },
            ])),
            emitted_outbound_frame_forms: Some(BTreeSet::from([
                IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
                    direction: IpcFrameDirection::Outbound,
                    frame_bound: bound,
                    authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
                    requires_idempotency_key: false,
                },
                IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
                    direction: IpcFrameDirection::Outbound,
                    frame_bound: bound,
                    authority_tier: IpcCallerAuthorityTier::ControlPrincipal,
                    requires_idempotency_key: false,
                },
                IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
                    direction: IpcFrameDirection::Outbound,
                    frame_bound: bound,
                    authority_tier: IpcCallerAuthorityTier::ControlPrincipal,
                    requires_idempotency_key: true,
                },
                IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
                    direction: IpcFrameDirection::Outbound,
                    frame_bound: bound,
                    authority_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
                    requires_idempotency_key: true,
                },
            ])),
            ..Default::default()
        });
    let fixture = build_ipc_contract_fixture_payload(IpcContractFixturePayloadOverrides::default());
    let params = build_ipc_contract_runner_params(IpcContractRunnerParamsOverrides {
        declaration: Some(declaration.clone()),
        seed: Some(0xABCD_1234),
        sample_count_per_form: Some(2),
    });
    let deps_a = build_ipc_call_deps(IpcCallDepsOverrides {
        members: Some(BTreeMap::from([(
            IpcIdentifier::NamedPipe,
            ConformingTestPort::new_shared(declaration.clone(), &fixture, HarnessFault::None),
        )])),
    });
    let deps_b = build_ipc_call_deps(IpcCallDepsOverrides {
        members: Some(BTreeMap::from([(
            IpcIdentifier::NamedPipe,
            ConformingTestPort::new_shared(declaration, &fixture, HarnessFault::None),
        )])),
    });

    // Act
    let report_a = poll_ready(run_ipc_producer_contract(
        &deps_a,
        params.clone(),
        fixture.clone(),
    ))?;
    let report_b = poll_ready(run_ipc_producer_contract(&deps_b, params, fixture))?;

    // Assert
    let expected = IpcProducerContractReport {
        member_id: IpcIdentifier::NamedPipe,
        verified_combinations: 7,
        verified_samples: 14,
    };
    assert_eq!(report_a, Ok(expected));
    assert_eq!(report_b, Ok(expected));
    Ok(())
} // producer_contract_verifies_all_accepted_multi_tier_forms_deterministically
