//! Unit tests proving `run_artifact_verifier_port_contract` detects consumer, historical-key, revoked/forged, and single-use recovery violations.

#![allow(clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use crate::call::{
    ArtifactVerifierAttestationViolation, ArtifactVerifierCallDeps,
    ArtifactVerifierConsumerContractError, ArtifactVerifierProducerContractError,
    SingleArtifactVerifierMemberDepsParamsOverrides,
    build_single_artifact_verifier_member_deps_params,
};
use crate::declaration::{
    ArtifactVerifierIdentifier, ArtifactVerifierOutputOverrides, SigningKeyLifecycleState,
    VerifiedArtifactAttestationConstructorParamsOverrides,
    VerifiedArtifactAttestationViewOverrides, build_artifact_verifier_output,
    build_verified_artifact_attestation, build_verified_artifact_attestation_view,
};
use crate::error::{
    ArtifactVerifierDisposition, ArtifactVerifierErrorCause,
    ArtifactVerifierErrorConstructorParamsOverrides, ArtifactVerifierRefusalDetail,
    build_artifact_verifier_error,
};
use crate::port::{
    ArtifactVerifierCallFuture, ArtifactVerifierPortParams, ArtifactVerifierPortPayload,
    IArtifactVerifierPort,
};

use super::test::{
    ACTIVE_SIGNER_BYTE, DEFAULT_SUITE_BYTE, HISTORICAL_SIGNER_BYTE, poll_send_future,
};
use super::{
    ArtifactVerifierPortContractCaseGroup, ArtifactVerifierPortContractDepsOverrides,
    ArtifactVerifierPortContractError, ArtifactVerifierPortContractParamsOverrides,
    ArtifactVerifierPortContractPayloadOverrides,
    ArtifactVerifierSubstituteConstructorParamsOverrides,
    ArtifactVerifierSubstituteMemberErrorParamsOverrides, ArtifactVerifierSubstituteMemberReason,
    InMemoryArtifactVerifierPortSubstitute, build_artifact_verifier_port_contract_deps,
    build_artifact_verifier_port_contract_params, build_artifact_verifier_port_contract_payload,
    build_artifact_verifier_substitute_member_error,
    build_in_memory_artifact_verifier_port_substitute, run_artifact_verifier_port_contract,
};

#[derive(Clone, Copy)]
pub(super) enum FaultyPortMode {
    AlwaysSucceedWithActiveAttestation,
    EmitActiveHistoricalAttestationOnCallIndex(usize),
    RefuseWithoutMemberSourceOnCallIndex(usize),
    DropTicketOnCallIndex(usize),
    MutateTicketOnCallIndex(usize),
    FailReplayCallOnCallIndex(usize),
    NonConformingOutputOnCallIndex(usize),
    SucceedInsteadOfRefusingOnCallIndex(usize),
    WrongPreEffectErrorWithoutSource,
    SucceedOnPreEffect,
    DropTicketOnPreEffect,
}

pub(super) struct FaultyPort {
    delegate: InMemoryArtifactVerifierPortSubstitute,
    mode: FaultyPortMode,
    calls: AtomicUsize,
}

impl FaultyPort {
    pub(super) fn new(mode: FaultyPortMode) -> Self {
        Self {
            delegate: build_in_memory_artifact_verifier_port_substitute(
                ArtifactVerifierSubstituteConstructorParamsOverrides::default(),
            ),
            mode,
            calls: AtomicUsize::new(0),
        }
    }
}

impl IArtifactVerifierPort for FaultyPort {
    fn verify_artifact<'a>(
        &'a self,
        params: ArtifactVerifierPortParams,
        payload: ArtifactVerifierPortPayload,
    ) -> ArtifactVerifierCallFuture<'a> {
        let call_idx = self.calls.fetch_add(1, Ordering::SeqCst);
        match self.mode {
            FaultyPortMode::AlwaysSucceedWithActiveAttestation
            | FaultyPortMode::SucceedOnPreEffect => Box::pin(async {
                Ok(build_artifact_verifier_output(
                    ArtifactVerifierOutputOverrides::default(),
                ))
            }),
            FaultyPortMode::EmitActiveHistoricalAttestationOnCallIndex(target)
                if call_idx == target =>
            {
                Box::pin(async {
                    Ok(build_artifact_verifier_output(
                        ArtifactVerifierOutputOverrides {
                            verified_attestation: Some(build_verified_artifact_attestation(
                                VerifiedArtifactAttestationConstructorParamsOverrides {
                                    view: Some(build_verified_artifact_attestation_view(
                                        VerifiedArtifactAttestationViewOverrides {
                                            artifact_byte_length: Some(65_536),
                                            artifact_sha512_digest: Some(
                                                [0x11; BYTES64_IDENTIFIER_BYTES],
                                            ),
                                            verified_signer_key_commitment: Some(
                                                [HISTORICAL_SIGNER_BYTE; BYTES64_IDENTIFIER_BYTES],
                                            ),
                                            signer_lifecycle_state: Some(
                                                SigningKeyLifecycleState::Active,
                                            ),
                                            compatibility_suite_digest: Some(
                                                [DEFAULT_SUITE_BYTE; BYTES64_IDENTIFIER_BYTES],
                                            ),
                                            ..Default::default()
                                        },
                                    )),
                                    ..Default::default()
                                },
                            )),
                            single_use_commit_receipt: Some(None),
                        },
                    ))
                })
            }
            FaultyPortMode::RefuseWithoutMemberSourceOnCallIndex(target) if call_idx == target => {
                Box::pin(async move {
                    Err(build_artifact_verifier_error(
                        ArtifactVerifierErrorConstructorParamsOverrides {
                            disposition: Some(ArtifactVerifierDisposition::ValueRefusal),
                            cause: Some(ArtifactVerifierErrorCause::RefusalDetail(
                                ArtifactVerifierRefusalDetail::KeyPayloadMismatch,
                            )),
                            unconsumed_single_use_ticket: Some(payload.input.single_use_ticket),
                        },
                    ))
                })
            }
            FaultyPortMode::DropTicketOnCallIndex(target) if call_idx == target => {
                let fut = self.delegate.verify_artifact(params, payload);
                Box::pin(async move {
                    match fut.await {
                        Ok(out) => Ok(out),
                        Err(err) => Err(err
                            .split_unconsumed_single_use_ticket()
                            .error_without_ticket),
                    }
                })
            }
            FaultyPortMode::MutateTicketOnCallIndex(target) if call_idx == target => {
                Box::pin(async move {
                    let secret_form = SecretFormDescriptor::VerificationSecret {
                        declared_byte_length: 16,
                    };
                    Err(build_artifact_verifier_error(
                        ArtifactVerifierErrorConstructorParamsOverrides {
                            disposition: Some(ArtifactVerifierDisposition::ValueRefusal),
                            cause: Some(ArtifactVerifierErrorCause::MemberSource {
                                verifier: ArtifactVerifierIdentifier::Sigstore,
                                source: Box::new(build_artifact_verifier_substitute_member_error(
                                    ArtifactVerifierSubstituteMemberErrorParamsOverrides::default(),
                                )),
                            }),
                            unconsumed_single_use_ticket: Some(Some(build_single_use_wrapper(
                                SingleUseWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                                        secret_form,
                                    }),
                                    material: Some(SingleUseMaterial::Secret(
                                        build_secret_wrapper(
                                            SecretWrapperConstructorParamsOverrides {
                                                form_descriptor: Some(secret_form),
                                                secret_bytes: Some(b"CORRUPTED_TKT_99".to_vec()),
                                            },
                                        ),
                                    )),
                                },
                            ))),
                        },
                    ))
                })
            }
            FaultyPortMode::FailReplayCallOnCallIndex(target) if call_idx == target => {
                Box::pin(async move {
                    Err(build_artifact_verifier_error(
                        ArtifactVerifierErrorConstructorParamsOverrides {
                            disposition: Some(ArtifactVerifierDisposition::PreEffectFailure),
                            cause: Some(ArtifactVerifierErrorCause::MemberSource {
                                verifier: ArtifactVerifierIdentifier::Sigstore,
                                source: Box::new(build_artifact_verifier_substitute_member_error(
                                    ArtifactVerifierSubstituteMemberErrorParamsOverrides {
                                        reason: Some(
                                            ArtifactVerifierSubstituteMemberReason::VerifierRuntimeUnavailable,
                                        ),
                                        ..Default::default()
                                    },
                                )),
                            }),
                            unconsumed_single_use_ticket: Some(payload.input.single_use_ticket),
                        },
                    ))
                })
            }
            FaultyPortMode::NonConformingOutputOnCallIndex(target) if call_idx == target => {
                Box::pin(async {
                    Ok(build_artifact_verifier_output(
                        ArtifactVerifierOutputOverrides {
                            verified_attestation: Some(build_verified_artifact_attestation(
                                VerifiedArtifactAttestationConstructorParamsOverrides {
                                    view: Some(build_verified_artifact_attestation_view(
                                        VerifiedArtifactAttestationViewOverrides {
                                            artifact_sha512_digest: Some(
                                                [0xEE; BYTES64_IDENTIFIER_BYTES],
                                            ),
                                            verified_signer_key_commitment: Some(
                                                [ACTIVE_SIGNER_BYTE; BYTES64_IDENTIFIER_BYTES],
                                            ),
                                            ..Default::default()
                                        },
                                    )),
                                    ..Default::default()
                                },
                            )),
                            single_use_commit_receipt: Some(None),
                        },
                    ))
                })
            }
            FaultyPortMode::SucceedInsteadOfRefusingOnCallIndex(target) if call_idx == target => {
                Box::pin(async {
                    Ok(build_artifact_verifier_output(
                        ArtifactVerifierOutputOverrides::default(),
                    ))
                })
            }
            FaultyPortMode::WrongPreEffectErrorWithoutSource => Box::pin(async move {
                Err(build_artifact_verifier_error(
                    ArtifactVerifierErrorConstructorParamsOverrides {
                        disposition: Some(ArtifactVerifierDisposition::PreEffectFailure),
                        cause: Some(ArtifactVerifierErrorCause::RefusalDetail(
                            ArtifactVerifierRefusalDetail::UnselectedIdentifier {
                                identifier: ArtifactVerifierIdentifier::Sigstore,
                            },
                        )),
                        unconsumed_single_use_ticket: Some(payload.input.single_use_ticket),
                    },
                ))
            }),
            FaultyPortMode::DropTicketOnPreEffect => Box::pin(async move {
                Err(build_artifact_verifier_error(
                    ArtifactVerifierErrorConstructorParamsOverrides {
                        disposition: Some(ArtifactVerifierDisposition::PreEffectFailure),
                        cause: Some(ArtifactVerifierErrorCause::MemberSource {
                            verifier: ArtifactVerifierIdentifier::Sigstore,
                            source: Box::new(build_artifact_verifier_substitute_member_error(
                                ArtifactVerifierSubstituteMemberErrorParamsOverrides::default(),
                            )),
                        }),
                        unconsumed_single_use_ticket: Some(None),
                    },
                ))
            }),
            FaultyPortMode::EmitActiveHistoricalAttestationOnCallIndex(_)
            | FaultyPortMode::RefuseWithoutMemberSourceOnCallIndex(_)
            | FaultyPortMode::DropTicketOnCallIndex(_)
            | FaultyPortMode::MutateTicketOnCallIndex(_)
            | FaultyPortMode::FailReplayCallOnCallIndex(_)
            | FaultyPortMode::NonConformingOutputOnCallIndex(_)
            | FaultyPortMode::SucceedInsteadOfRefusingOnCallIndex(_) => {
                self.delegate.verify_artifact(params, payload)
            }
        }
    }
}

/// Covers: SI-04@v3, IC-02@v3, XA-08@v3, S30@v3, BRANCH-PORT-CONTRACT-CONSUMER-OR-HISTORICAL-ROTATION-VIOLATION
/// Contract: run_artifact_verifier_port_contract surfaces ConsumerObligation when consumer baseline fails and HistoricalKeyProducerObligation(AttestationViewViolation { violation: SignerLifecycle }) when historical rotated-key attestation emits Active instead of RetiredHistorical.
/// Arrange: one port failing consumer baseline (missing single-use commit receipt on call 0) and one port emitting a historical-matched attestation with SigningKeyLifecycleState::Active on call index 4.
/// Act: invoke run_artifact_verifier_port_contract against both faulty ports.
/// Assert: returns exact whole ConsumerObligation and HistoricalKeyProducerObligation(AttestationViewViolation { case_index: 0, violation: SignerLifecycle }) errors.
#[test]
fn port_contract_detects_consumer_and_historical_rotated_key_violations() {
    // Arrange
    let params = build_artifact_verifier_port_contract_params(
        ArtifactVerifierPortContractParamsOverrides::default(),
    );
    let ticket_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 16,
        },
    };
    let consumer_fail_deps =
        build_artifact_verifier_port_contract_deps(ArtifactVerifierPortContractDepsOverrides {
            call_deps: Some(ArtifactVerifierCallDeps::from_single_member(
                build_single_artifact_verifier_member_deps_params(
                    Arc::new(FaultyPort::new(
                        FaultyPortMode::AlwaysSucceedWithActiveAttestation,
                    )),
                    SingleArtifactVerifierMemberDepsParamsOverrides::default(),
                ),
            )),
            ..Default::default()
        });
    // Call sequence on default payload:
    // 0: consumer accepted, 1: consumer unaccepted, 2: consumer boundary, 3: consumer malformed,
    // 4: historical rotated key
    let hist_fail_deps =
        build_artifact_verifier_port_contract_deps(ArtifactVerifierPortContractDepsOverrides {
            call_deps: Some(ArtifactVerifierCallDeps::from_single_member(
                build_single_artifact_verifier_member_deps_params(
                    Arc::new(FaultyPort::new(
                        FaultyPortMode::EmitActiveHistoricalAttestationOnCallIndex(4),
                    )),
                    SingleArtifactVerifierMemberDepsParamsOverrides::default(),
                ),
            )),
            ..Default::default()
        });

    // Act
    let consumer_err = poll_send_future(run_artifact_verifier_port_contract(
        &consumer_fail_deps,
        params,
        build_artifact_verifier_port_contract_payload(
            ArtifactVerifierPortContractPayloadOverrides::default(),
        ),
    ))
    .expect_err("faulty consumer port must fail ConsumerObligation");
    let hist_err = poll_send_future(run_artifact_verifier_port_contract(
        &hist_fail_deps,
        params,
        build_artifact_verifier_port_contract_payload(
            ArtifactVerifierPortContractPayloadOverrides::default(),
        ),
    ))
    .expect_err("Active lifecycle on historical attestation must fail SignerLifecycle");

    // Assert
    assert_eq!(
        consumer_err,
        ArtifactVerifierPortContractError::ConsumerObligation(
            ArtifactVerifierConsumerContractError::ProducerObligation(
                ArtifactVerifierProducerContractError::SingleUseCommitMismatch {
                    case_index: 0,
                    expected_ticket_form: Some(ticket_form),
                    actual_receipt: None,
                },
            ),
        )
    );
    assert_eq!(
        hist_err,
        ArtifactVerifierPortContractError::HistoricalKeyProducerObligation(
            ArtifactVerifierProducerContractError::AttestationViewViolation {
                case_index: 0,
                violation: ArtifactVerifierAttestationViolation::SignerLifecycle,
            },
        )
    );
} // port_contract_detects_consumer_and_historical_rotated_key_violations

/// Covers: SI-04@v3, XA-08@v3, S30@v3, BRANCH-PORT-CONTRACT-REVOKED-OR-FORGED-REFUSAL-VIOLATION
/// Contract: run_artifact_verifier_port_contract rejects revoked/forged cases that unexpectedly succeed, forged refusals omitting member_source, and revoked/forged refusals that drop or alter unconsumed SingleUseWrapper tickets.
/// Arrange: faulty ports at call index 5 (revoked signer) and call index 6 (forged artifact) returning Ok, omitting member_source, dropping ticket, and corrupting ticket bytes.
/// Act: invoke run_artifact_verifier_port_contract across all four faulty modes plus checked_add overflow guard.
/// Assert: returns exact whole RefusalCaseUnexpectedlySucceeded, RefusalCaseWrongError, SingleUseRecoveryViolation, and CounterOverflow results.
#[test]
fn port_contract_detects_revoked_and_forged_refusal_and_ticket_violations() {
    // Arrange
    let params = build_artifact_verifier_port_contract_params(
        ArtifactVerifierPortContractParamsOverrides::default(),
    );
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 16,
    };
    let ticket_form = SingleUseFormDescriptor::Unscoped { secret_form };
    // Call 5 = revoked_or_expired_signer_cases[0], Call 6 = forged_or_tampered_artifact_cases[0]
    let rev_succeeds =
        build_artifact_verifier_port_contract_deps(ArtifactVerifierPortContractDepsOverrides {
            call_deps: Some(ArtifactVerifierCallDeps::from_single_member(
                build_single_artifact_verifier_member_deps_params(
                    Arc::new(FaultyPort::new(
                        FaultyPortMode::SucceedInsteadOfRefusingOnCallIndex(5),
                    )),
                    SingleArtifactVerifierMemberDepsParamsOverrides::default(),
                ),
            )),
            ..Default::default()
        });
    let forged_no_source =
        build_artifact_verifier_port_contract_deps(ArtifactVerifierPortContractDepsOverrides {
            call_deps: Some(ArtifactVerifierCallDeps::from_single_member(
                build_single_artifact_verifier_member_deps_params(
                    Arc::new(FaultyPort::new(
                        FaultyPortMode::RefuseWithoutMemberSourceOnCallIndex(6),
                    )),
                    SingleArtifactVerifierMemberDepsParamsOverrides::default(),
                ),
            )),
            ..Default::default()
        });
    let rev_drops_ticket =
        build_artifact_verifier_port_contract_deps(ArtifactVerifierPortContractDepsOverrides {
            call_deps: Some(ArtifactVerifierCallDeps::from_single_member(
                build_single_artifact_verifier_member_deps_params(
                    Arc::new(FaultyPort::new(FaultyPortMode::DropTicketOnCallIndex(5))),
                    SingleArtifactVerifierMemberDepsParamsOverrides::default(),
                ),
            )),
            ..Default::default()
        });
    let forged_mutates_ticket =
        build_artifact_verifier_port_contract_deps(ArtifactVerifierPortContractDepsOverrides {
            call_deps: Some(ArtifactVerifierCallDeps::from_single_member(
                build_single_artifact_verifier_member_deps_params(
                    Arc::new(FaultyPort::new(FaultyPortMode::MutateTicketOnCallIndex(6))),
                    SingleArtifactVerifierMemberDepsParamsOverrides::default(),
                ),
            )),
            ..Default::default()
        });

    // Act
    let err_succ = poll_send_future(run_artifact_verifier_port_contract(
        &rev_succeeds,
        params,
        build_artifact_verifier_port_contract_payload(
            ArtifactVerifierPortContractPayloadOverrides::default(),
        ),
    ))
    .expect_err("revoked signer succeeding must fail");
    let err_wrong = poll_send_future(run_artifact_verifier_port_contract(
        &forged_no_source,
        params,
        build_artifact_verifier_port_contract_payload(
            ArtifactVerifierPortContractPayloadOverrides::default(),
        ),
    ))
    .expect_err("forged refusal without member_source must fail");
    let err_drop = poll_send_future(run_artifact_verifier_port_contract(
        &rev_drops_ticket,
        params,
        build_artifact_verifier_port_contract_payload(
            ArtifactVerifierPortContractPayloadOverrides::default(),
        ),
    ))
    .expect_err("dropped ticket on revoked refusal must fail");
    let err_mutate = poll_send_future(run_artifact_verifier_port_contract(
        &forged_mutates_ticket,
        params,
        build_artifact_verifier_port_contract_payload(
            ArtifactVerifierPortContractPayloadOverrides::default(),
        ),
    ))
    .expect_err("corrupted ticket bytes on forged refusal must fail");
    let overflow = super::port_contract::checked_add_port_count(usize::MAX, 1);

    // Assert
    assert_eq!(
        err_succ,
        ArtifactVerifierPortContractError::RefusalCaseUnexpectedlySucceeded {
            group: ArtifactVerifierPortContractCaseGroup::RevokedOrExpiredSigner,
            case_index: 0,
            output: build_artifact_verifier_output(ArtifactVerifierOutputOverrides::default()),
        }
    );
    assert_eq!(
        err_wrong,
        ArtifactVerifierPortContractError::RefusalCaseWrongError {
            group: ArtifactVerifierPortContractCaseGroup::ForgedOrTamperedArtifact,
            case_index: 0,
            error: build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
                disposition: Some(ArtifactVerifierDisposition::ValueRefusal),
                cause: Some(ArtifactVerifierErrorCause::RefusalDetail(
                    ArtifactVerifierRefusalDetail::KeyPayloadMismatch,
                )),
                unconsumed_single_use_ticket: Some(Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(ticket_form),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(vec![0x85; 16]),
                            },
                        ))),
                    },
                ))),
            }),
        }
    );
    assert_eq!(
        err_drop,
        ArtifactVerifierPortContractError::SingleUseRecoveryViolation {
            group: ArtifactVerifierPortContractCaseGroup::RevokedOrExpiredSigner,
            case_index: 0,
            expected_ticket_form: Some(ticket_form),
            recovered_ticket_form: None,
        }
    );
    assert_eq!(
        err_mutate,
        ArtifactVerifierPortContractError::SingleUseRecoveryViolation {
            group: ArtifactVerifierPortContractCaseGroup::ForgedOrTamperedArtifact,
            case_index: 0,
            expected_ticket_form: Some(ticket_form),
            recovered_ticket_form: Some(ticket_form),
        }
    );
    assert_eq!(overflow, None);
} // port_contract_detects_revoked_and_forged_refusal_and_ticket_violations
