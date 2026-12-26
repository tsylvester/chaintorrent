//! Unit tests covering empty/unregistered refusals and every call-failure, output-form, attestation-decode, attestation-view, single-use commit, and overflow violation of [`super::run_artifact_verifier_producer_contract`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitReceiptOverrides,
    SingleUseFormDescriptor, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_commit_receipt, build_single_use_wrapper,
};

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteIdConstructorParamsOverrides,
    CompatibilitySuiteIdViewOverrides, build_compatibility_suite_id,
    build_compatibility_suite_id_view,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentViewOverrides,
    build_handshake_key_commitment, build_handshake_key_commitment_view,
};

use crate::declaration::{
    ArtifactVerifierIdentifier, ArtifactVerifierInputOverrides,
    ArtifactVerifierOutputFormsOverrides, ArtifactVerifierPlanParamsConstructorParamsOverrides,
    SingleUseTicketRequirement, VerifiedArtifactAttestationFormDescriptor,
    VerifiedArtifactAttestationReceiptParamsOverrides, arb_malformed_verified_artifact_attestation,
    build_artifact_verifier_input, build_artifact_verifier_output_forms,
    build_artifact_verifier_plan_params, build_verified_artifact_attestation_receipt_params,
};
use crate::error::{
    ArtifactVerifierDisposition, ArtifactVerifierError, ArtifactVerifierErrorCause,
    ArtifactVerifierErrorConstructorParamsOverrides, build_artifact_verifier_error,
};
use crate::port::IArtifactVerifierPort;

use super::contract_runners::checked_add_producer_count;
use super::test_harness::{
    ACTIVE_SIGNER_BYTE, ConfigurableTestPort, EXPECTED_SUITE_DIGEST_BYTE, TestPortError,
    TestPortFault, poll_send_future, sample_from_strategy,
};
use super::{
    ArtifactVerifierAcceptedContractCaseOverrides, ArtifactVerifierAttestationViolation,
    ArtifactVerifierCallDepsConstructorParamsOverrides,
    ArtifactVerifierProducerContractDepsOverrides, ArtifactVerifierProducerContractError,
    ArtifactVerifierProducerContractParamsOverrides,
    ArtifactVerifierProducerContractPayloadOverrides, RegisteredArtifactVerifierMemberOverrides,
    RunArtifactVerifierProducerContractFn, build_artifact_verifier_accepted_contract_case,
    build_artifact_verifier_call_deps, build_artifact_verifier_producer_contract_deps,
    build_artifact_verifier_producer_contract_params,
    build_artifact_verifier_producer_contract_payload, build_registered_artifact_verifier_member,
    run_artifact_verifier_producer_contract,
};

/// Covers: SI-04@v3, IC-02@v3, XA-08@v3, S30@v3, BRANCH-PRODUCER-CONTRACT-EMPTY-OR-UNREGISTERED-REFUSED
/// Contract: `run_artifact_verifier_producer_contract` refuses empty case lists with `EmptyCaseList` and missing verifiers with `UnregisteredVerifier`.
/// Arrange: an empty case payload against registered `Sigstore` deps, and a default non-empty payload against empty deps selecting `AppleNotarization`.
/// Act: invoke `run_artifact_verifier_producer_contract` via `RunArtifactVerifierProducerContractFn` for both arrangements.
/// Assert: the first returns `Err(EmptyCaseList)` with zero port invocations, and the second returns `Err(UnregisteredVerifier { verifier: AppleNotarization })`.
#[test]
fn producer_contract_refuses_empty_case_list_and_unregistered_verifier() {
    // Arrange
    let runner_fn: RunArtifactVerifierProducerContractFn = run_artifact_verifier_producer_contract;
    let port = Arc::new(ConfigurableTestPort::new(
        ArtifactVerifierIdentifier::Sigstore,
        TestPortFault::None,
    ));
    let port_dyn: Arc<dyn IArtifactVerifierPort> = Arc::<ConfigurableTestPort>::clone(&port);
    let sig_deps = build_artifact_verifier_producer_contract_deps(
        ArtifactVerifierProducerContractDepsOverrides {
            call_deps: Some(build_artifact_verifier_call_deps(
                ArtifactVerifierCallDepsConstructorParamsOverrides {
                    members: Some(BTreeMap::from([(
                        ArtifactVerifierIdentifier::Sigstore,
                        build_registered_artifact_verifier_member(
                            port_dyn,
                            RegisteredArtifactVerifierMemberOverrides::default(),
                        ),
                    )])),
                },
            )),
        },
    );
    let empty_deps = build_artifact_verifier_producer_contract_deps(
        ArtifactVerifierProducerContractDepsOverrides::default(),
    );

    // Act
    let empty_err = poll_send_future(runner_fn(
        &sig_deps,
        build_artifact_verifier_producer_contract_params(
            ArtifactVerifierProducerContractParamsOverrides::default(),
        ),
        build_artifact_verifier_producer_contract_payload(
            ArtifactVerifierProducerContractPayloadOverrides {
                cases: Some(Vec::new()),
            },
        ),
    ))
    .expect_err("empty cases must be refused");
    let missing_err = poll_send_future(runner_fn(
        &empty_deps,
        build_artifact_verifier_producer_contract_params(
            ArtifactVerifierProducerContractParamsOverrides {
                verifier: Some(ArtifactVerifierIdentifier::AppleNotarization),
            },
        ),
        build_artifact_verifier_producer_contract_payload(
            ArtifactVerifierProducerContractPayloadOverrides::default(),
        ),
    ))
    .expect_err("unregistered verifier must be refused");

    // Assert
    assert_eq!(port.call_count(), 0);
    assert_eq!(
        empty_err,
        ArtifactVerifierProducerContractError::EmptyCaseList
    );
    assert_eq!(
        missing_err,
        ArtifactVerifierProducerContractError::UnregisteredVerifier {
            verifier: ArtifactVerifierIdentifier::AppleNotarization,
        }
    );
} // producer_contract_refuses_empty_case_list_and_unregistered_verifier

/// Covers: SI-04@v3, IC-02@v3, XA-08@v3, S30@v3, BRANCH-PRODUCER-CONTRACT-CALL-OR-OUTPUT-VIOLATION
/// Contract: `run_artifact_verifier_producer_contract` rejects unexpected call failures, output form mismatches, corrupt attestations, all seven `ArtifactVerifierAttestationViolation` variants, single-use commit mismatches, and `usize::checked_add` counter overflow.
/// Arrange: fault-injected `Sigstore` test ports covering each producer failure mode plus `checked_add_producer_count(usize::MAX, 1)`.
/// Act: run `run_artifact_verifier_producer_contract` against each faulty port and evaluate `checked_add_producer_count(usize::MAX, 1)`.
/// Assert: every fault produces its exact whole `ArtifactVerifierProducerContractError` at `case_index == 0`, `UnexpectedCallFailure` downcasts to `TestPortError`, and overflow yields `CaseCounterOverflow`.
#[test]
fn producer_contract_detects_every_call_output_attestation_commit_and_overflow_violation() {
    // Arrange
    let params = build_artifact_verifier_producer_contract_params(
        ArtifactVerifierProducerContractParamsOverrides::default(),
    );
    let secret_ticket_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 16,
        },
    };
    let expected_corrupt_decode_err =
        sample_from_strategy(arb_malformed_verified_artifact_attestation(
            VerifiedArtifactAttestationFormDescriptor::FreshInstallActivation,
        ))
        .decode_receipt(build_verified_artifact_attestation_receipt_params(
            VerifiedArtifactAttestationReceiptParamsOverrides::default(),
        ))
        .expect_err("deterministic malformed attestation fails decode_receipt");
    let violation_cases = [
        (
            TestPortFault::CorruptAttestationVerifier,
            ArtifactVerifierAttestationViolation::VerifierIdentity,
        ),
        (
            TestPortFault::CorruptAttestationTargetMatrix,
            ArtifactVerifierAttestationViolation::TargetMatrix,
        ),
        (
            TestPortFault::CorruptAttestationReleaseVersion,
            ArtifactVerifierAttestationViolation::ReleaseVersion,
        ),
        (
            TestPortFault::CorruptAttestationDigest,
            ArtifactVerifierAttestationViolation::ArtifactDigestOrLength,
        ),
        (
            TestPortFault::CorruptAttestationSignerBinding,
            ArtifactVerifierAttestationViolation::SignerBinding,
        ),
        (
            TestPortFault::CorruptAttestationSignerLifecycle,
            ArtifactVerifierAttestationViolation::SignerLifecycle,
        ),
        (
            TestPortFault::CorruptAttestationSuiteDigest,
            ArtifactVerifierAttestationViolation::CompatibilitySuite,
        ),
    ];

    // Act
    let violation_results: Vec<_> = violation_cases
        .into_iter()
        .map(|(fault, expected_violation)| {
            let port: Arc<dyn IArtifactVerifierPort> = Arc::new(ConfigurableTestPort::new(
                ArtifactVerifierIdentifier::Sigstore,
                fault,
            ));
            let deps = build_artifact_verifier_producer_contract_deps(
                ArtifactVerifierProducerContractDepsOverrides {
                    call_deps: Some(build_artifact_verifier_call_deps(
                        ArtifactVerifierCallDepsConstructorParamsOverrides {
                            members: Some(BTreeMap::from([(
                                ArtifactVerifierIdentifier::Sigstore,
                                build_registered_artifact_verifier_member(
                                    port,
                                    RegisteredArtifactVerifierMemberOverrides::default(),
                                ),
                            )])),
                        },
                    )),
                },
            );
            let err = poll_send_future(run_artifact_verifier_producer_contract(
                &deps,
                params.clone(),
                build_artifact_verifier_producer_contract_payload(
                    ArtifactVerifierProducerContractPayloadOverrides::default(),
                ),
            ))
            .expect_err("attestation view violation must fail");
            (err, expected_violation)
        })
        .collect();

    let fail_port: Arc<dyn IArtifactVerifierPort> = Arc::new(ConfigurableTestPort::new(
        ArtifactVerifierIdentifier::Sigstore,
        TestPortFault::ForceValueRefusal { code: 77 },
    ));
    let call_err = poll_send_future(run_artifact_verifier_producer_contract(
        &build_artifact_verifier_producer_contract_deps(
            ArtifactVerifierProducerContractDepsOverrides {
                call_deps: Some(build_artifact_verifier_call_deps(
                    ArtifactVerifierCallDepsConstructorParamsOverrides {
                        members: Some(BTreeMap::from([(
                            ArtifactVerifierIdentifier::Sigstore,
                            build_registered_artifact_verifier_member(
                                fail_port,
                                RegisteredArtifactVerifierMemberOverrides::default(),
                            ),
                        )])),
                    },
                )),
            },
        ),
        params.clone(),
        build_artifact_verifier_producer_contract_payload(
            ArtifactVerifierProducerContractPayloadOverrides::default(),
        ),
    ))
    .expect_err("unexpected call failure must be reported");

    let form_port: Arc<dyn IArtifactVerifierPort> = Arc::new(ConfigurableTestPort::new(
        ArtifactVerifierIdentifier::Sigstore,
        TestPortFault::WrongOutputAttestationForm,
    ));
    let form_err = poll_send_future(run_artifact_verifier_producer_contract(
        &build_artifact_verifier_producer_contract_deps(
            ArtifactVerifierProducerContractDepsOverrides {
                call_deps: Some(build_artifact_verifier_call_deps(
                    ArtifactVerifierCallDepsConstructorParamsOverrides {
                        members: Some(BTreeMap::from([(
                            ArtifactVerifierIdentifier::Sigstore,
                            build_registered_artifact_verifier_member(
                                form_port,
                                RegisteredArtifactVerifierMemberOverrides::default(),
                            ),
                        )])),
                    },
                )),
            },
        ),
        params.clone(),
        build_artifact_verifier_producer_contract_payload(
            ArtifactVerifierProducerContractPayloadOverrides::default(),
        ),
    ))
    .expect_err("wrong output form must fail");

    let decode_port: Arc<dyn IArtifactVerifierPort> = Arc::new(ConfigurableTestPort::new(
        ArtifactVerifierIdentifier::Sigstore,
        TestPortFault::CorruptOutputAttestation,
    ));
    let decode_err = poll_send_future(run_artifact_verifier_producer_contract(
        &build_artifact_verifier_producer_contract_deps(
            ArtifactVerifierProducerContractDepsOverrides {
                call_deps: Some(build_artifact_verifier_call_deps(
                    ArtifactVerifierCallDepsConstructorParamsOverrides {
                        members: Some(BTreeMap::from([(
                            ArtifactVerifierIdentifier::Sigstore,
                            build_registered_artifact_verifier_member(
                                decode_port,
                                RegisteredArtifactVerifierMemberOverrides::default(),
                            ),
                        )])),
                    },
                )),
            },
        ),
        params.clone(),
        build_artifact_verifier_producer_contract_payload(
            ArtifactVerifierProducerContractPayloadOverrides::default(),
        ),
    ))
    .expect_err("corrupt output attestation must fail");

    let commit_cases = [
        (
            TestPortFault::OmitSingleUseCommitReceipt,
            Some(secret_ticket_form),
            ArtifactVerifierProducerContractError::SingleUseCommitMismatch {
                case_index: 0,
                expected_ticket_form: Some(secret_ticket_form),
                actual_receipt: None,
            },
        ),
        (
            TestPortFault::WrongSingleUseCommitMode,
            Some(secret_ticket_form),
            ArtifactVerifierProducerContractError::SingleUseCommitMismatch {
                case_index: 0,
                expected_ticket_form: Some(secret_ticket_form),
                actual_receipt: Some(build_single_use_commit_receipt(
                    SingleUseCommitReceiptOverrides {
                        form_descriptor: Some(secret_ticket_form),
                        commit_mode: Some(SingleUseCommitMode::DurableStoreCustody),
                    },
                )),
            },
        ),
        (
            TestPortFault::SpuriousSingleUseCommitReceipt,
            None,
            ArtifactVerifierProducerContractError::SingleUseCommitMismatch {
                case_index: 0,
                expected_ticket_form: None,
                actual_receipt: Some(build_single_use_commit_receipt(
                    SingleUseCommitReceiptOverrides {
                        form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                            declared_byte_length: 16,
                        }),
                        commit_mode: Some(SingleUseCommitMode::OutputEmission),
                    },
                )),
            },
        ),
    ];
    let commit_results: Vec<_> = commit_cases
        .into_iter()
        .map(|(fault, maybe_form, expected_err)| {
            let port: Arc<dyn IArtifactVerifierPort> = Arc::new(ConfigurableTestPort::new(
                ArtifactVerifierIdentifier::Sigstore,
                fault,
            ));
            let payload = match maybe_form {
                Some(form_descriptor) => build_artifact_verifier_producer_contract_payload(
                    ArtifactVerifierProducerContractPayloadOverrides {
                        cases: Some(vec![build_artifact_verifier_accepted_contract_case(
                            ArtifactVerifierAcceptedContractCaseOverrides {
                                plan_params: Some(build_artifact_verifier_plan_params(
                                    ArtifactVerifierPlanParamsConstructorParamsOverrides {
                                        single_use_ticket_policy: Some(
                                            SingleUseTicketRequirement::RequireVerificationSecret,
                                        ),
                                        ..Default::default()
                                    },
                                )),
                                input: Some(build_artifact_verifier_input(
                                    ArtifactVerifierInputOverrides {
                                        compatibility_suite: Some(build_compatibility_suite_id(
                                            CompatibilitySuiteIdConstructorParamsOverrides {
                                                form_descriptor: None,
                                                view: Some(build_compatibility_suite_id_view(
                                                    CompatibilitySuiteIdViewOverrides {
                                                        bytes: Some(
                                                            [EXPECTED_SUITE_DIGEST_BYTE;
                                                                BYTES64_IDENTIFIER_BYTES],
                                                        ),
                                                    },
                                                )),
                                            },
                                        )),
                                        signer_key_commitment: Some(
                                            build_handshake_key_commitment(
                                                HandshakeKeyCommitmentConstructorParamsOverrides {
                                                    form_descriptor: None,
                                                    view: Some(
                                                        build_handshake_key_commitment_view(
                                                            HandshakeKeyCommitmentViewOverrides {
                                                                scheme_id: None,
                                                                commitment: Some(
                                                                    [ACTIVE_SIGNER_BYTE;
                                                                        BYTES64_IDENTIFIER_BYTES],
                                                                ),
                                                            },
                                                        ),
                                                    ),
                                                },
                                            ),
                                        ),
                                        single_use_ticket: Some(Some(build_single_use_wrapper(
                                            SingleUseWrapperConstructorParamsOverrides {
                                                form_descriptor: Some(form_descriptor),
                                                material: None,
                                            },
                                        ))),
                                        ..Default::default()
                                    },
                                )),
                                ..Default::default()
                            },
                        )]),
                    },
                ),
                None => build_artifact_verifier_producer_contract_payload(
                    ArtifactVerifierProducerContractPayloadOverrides::default(),
                ),
            };
            let err = poll_send_future(run_artifact_verifier_producer_contract(
                &build_artifact_verifier_producer_contract_deps(
                    ArtifactVerifierProducerContractDepsOverrides {
                        call_deps: Some(build_artifact_verifier_call_deps(
                            ArtifactVerifierCallDepsConstructorParamsOverrides {
                                members: Some(BTreeMap::from([(
                                    ArtifactVerifierIdentifier::Sigstore,
                                    build_registered_artifact_verifier_member(
                                        port,
                                        RegisteredArtifactVerifierMemberOverrides::default(),
                                    ),
                                )])),
                            },
                        )),
                    },
                ),
                params.clone(),
                payload,
            ))
            .expect_err("single-use commit mismatch must fail");
            (err, expected_err)
        })
        .collect();
    let overflow_res = checked_add_producer_count(usize::MAX, 1)
        .ok_or(ArtifactVerifierProducerContractError::CaseCounterOverflow);

    // Assert
    for (err, expected_violation) in violation_results {
        assert_eq!(
            err,
            ArtifactVerifierProducerContractError::AttestationViewViolation {
                case_index: 0,
                violation: expected_violation,
            }
        );
    }
    assert_eq!(
        call_err,
        ArtifactVerifierProducerContractError::UnexpectedCallFailure {
            case_index: 0,
            error: build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
                disposition: Some(ArtifactVerifierDisposition::ValueRefusal),
                cause: Some(ArtifactVerifierErrorCause::MemberSource {
                    verifier: ArtifactVerifierIdentifier::Sigstore,
                    source: Box::new(TestPortError { code: 77 }),
                }),
                unconsumed_single_use_ticket: Some(None),
            },),
        }
    );
    let call_inner = call_err
        .source()
        .and_then(|src| src.downcast_ref::<ArtifactVerifierError>())
        .expect("UnexpectedCallFailure exposes carried ArtifactVerifierError via Error::source");
    assert_eq!(
        call_inner.downcast_member_source_ref::<TestPortError>(),
        Some(&TestPortError { code: 77 })
    );
    assert_eq!(
        form_err,
        ArtifactVerifierProducerContractError::OutputFormMismatch {
            case_index: 0,
            expected_forms: build_artifact_verifier_output_forms(
                ArtifactVerifierOutputFormsOverrides::default(),
            ),
            actual_forms: build_artifact_verifier_output_forms(
                ArtifactVerifierOutputFormsOverrides {
                    attestation_form: Some(
                        VerifiedArtifactAttestationFormDescriptor::AtomicUpgradeCutover,
                    ),
                    ..Default::default()
                },
            ),
        }
    );
    assert_eq!(
        decode_err,
        ArtifactVerifierProducerContractError::OutputAttestationDecode {
            case_index: 0,
            source: expected_corrupt_decode_err,
        }
    );
    for (commit_err, expected_err) in commit_results {
        assert_eq!(commit_err, expected_err);
    }
    assert_eq!(
        overflow_res,
        Err(ArtifactVerifierProducerContractError::CaseCounterOverflow)
    );
} // producer_contract_detects_every_call_output_attestation_commit_and_overflow_violation
