//! Unit tests verifying `dyn IPublisherProofPort` dynamic dispatch, direct verdict and error returns, strength-ordering and authority-posture contracts, opaque member-source downcasting, and cancel safety in [`super`].

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, UpstreamAttestationPresence,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::ClaimProofClassIdentifier;
use protocol_products::merkle_commitment::{
    CtMerkle512RootConstructorParamsOverrides, MERKLE_ROOT_BYTE_LENGTH, build_ct_merkle_512_root,
};

use crate::declaration::{
    PackageProvenanceAvailability, PublisherProofEvidenceConstructorParamsOverrides,
    PublisherProofEvidenceFormDescriptor, PublisherProofEvidenceReceiptParams,
    PublisherProofEvidenceView, PublisherProofIdentifier,
    PublisherProofPlanParamsConstructorParamsOverrides, PublisherProofPurpose,
    PublisherProofVerdictConstructorParams, PublisherProofVerdictFormDescriptor,
    PublisherProofVerdictProduct, PublisherProofVerdictReceiptParams, PublisherProofVerdictView,
    SigstoreTransparencyPolicy, VerifiedMaintainerOauthVerdictView, VerifiedProvenanceVerdictView,
    build_publisher_proof_evidence_product, build_publisher_proof_plan_params,
};
use crate::error::{
    PublisherProofDisposition, PublisherProofError, PublisherProofMemberSourceErrorParams,
    PublisherProofMemberSourceErrorParamsOverrides, PublisherProofRefusalDetail,
    PublisherProofRefusalErrorParams, PublisherProofRefusalErrorParamsOverrides,
    SamplePublisherProofMemberError, SamplePublisherProofMemberErrorOverrides,
    build_publisher_proof_member_source_error, build_publisher_proof_refusal_error,
    build_sample_publisher_proof_member_error,
};

use super::{
    IPublisherProofPort, PublisherProofPortFuture, PublisherProofPortParams,
    PublisherProofPortParamsOverrides, PublisherProofPortPayload,
    PublisherProofPortPayloadOverrides, PublisherProofPortReturn,
    build_publisher_proof_port_params, build_publisher_proof_port_payload,
};

fn poll_ready_send_future(mut future: PublisherProofPortFuture<'_>) -> PublisherProofPortReturn {
    fn require_send<F: std::future::Future + Send>(fut: &F) {
        let _ = fut;
    }
    require_send(&future);
    let mut cx = Context::from_waker(Waker::noop());
    match Pin::as_mut(&mut future).poll(&mut cx) {
        Poll::Ready(result) => result,
        Poll::Pending => panic!("test port future unexpectedly returned Pending"),
    }
}

#[derive(Clone, Copy)]
enum TestPortMode {
    VerifyMember(PublisherProofIdentifier),
    FailWithMemberError {
        disposition: PublisherProofDisposition,
        member: PublisherProofIdentifier,
        detail_code: u16,
    },
}

struct ContractTestPort {
    mode: TestPortMode,
    polled_count: AtomicUsize,
}

impl ContractTestPort {
    fn new(mode: TestPortMode) -> Self {
        Self {
            mode,
            polled_count: AtomicUsize::new(0),
        }
    }

    fn polled_count(&self) -> usize {
        self.polled_count.load(Ordering::SeqCst)
    }
}

impl IPublisherProofPort for ContractTestPort {
    fn verify_proof<'a>(
        &'a self,
        params: PublisherProofPortParams,
        payload: PublisherProofPortPayload,
    ) -> PublisherProofPortFuture<'a> {
        Box::pin(async move {
            self.polled_count.fetch_add(1, Ordering::SeqCst);
            match self.mode {
                TestPortMode::FailWithMemberError {
                    disposition,
                    member,
                    detail_code,
                } => Err(PublisherProofError::from_member_source(
                    PublisherProofMemberSourceErrorParams {
                        disposition,
                        member_identifier: member,
                        source: Box::new(build_sample_publisher_proof_member_error(
                            SamplePublisherProofMemberErrorOverrides {
                                detail_code: Some(detail_code),
                            },
                        )),
                    },
                )),
                TestPortMode::VerifyMember(member) => {
                    let evidence_form = payload.evidence.form_descriptor();
                    if !member.satisfies_availability(params.plan_params.provenance_availability())
                        || (evidence_form.proof_class()
                            == ClaimProofClassIdentifier::MaintainerOauth
                            && params.plan_params.provenance_availability()
                                == PackageProvenanceAvailability::Available)
                    {
                        return Err(PublisherProofError::from_refusal_detail(
                            PublisherProofRefusalErrorParams {
                                disposition: PublisherProofDisposition::ValueRefusal,
                                member_identifier: Some(member),
                                detail: PublisherProofRefusalDetail::ProvenanceRequired {
                                    availability: params.plan_params.provenance_availability(),
                                    presented_identifier: PublisherProofIdentifier::MaintainerOauth,
                                },
                            },
                        ));
                    }
                    if evidence_form.purpose() != params.plan_params.proof_purpose() {
                        return Err(PublisherProofError::from_refusal_detail(
                            PublisherProofRefusalErrorParams {
                                disposition: PublisherProofDisposition::ValueRefusal,
                                member_identifier: Some(member),
                                detail: PublisherProofRefusalDetail::AuthorityPostureMismatch {
                                    purpose: params.plan_params.proof_purpose(),
                                    expected_posture: params.plan_params.authority_posture(),
                                    actual_posture: evidence_form.required_authority_posture(),
                                },
                            },
                        ));
                    }
                    let decoded = payload
                        .evidence
                        .decode_receipt(PublisherProofEvidenceReceiptParams {
                            accepted_form: evidence_form,
                        })
                        .map_err(|err| {
                            PublisherProofError::from_refusal_detail(
                                PublisherProofRefusalErrorParams {
                                    disposition: PublisherProofDisposition::ValueRefusal,
                                    member_identifier: Some(member),
                                    detail: PublisherProofRefusalDetail::Declaration(err),
                                },
                            )
                        })?;
                    let expected_verdict_form = evidence_form.emitted_verdict_form();
                    let verdict_view = match decoded {
                        PublisherProofEvidenceView::SigstoreProvenance(view) => {
                            let verified_at = view.presented_at_unix_seconds;
                            let expires_at = verified_at.saturating_add(
                                params.plan_params.max_proof_validity_window_seconds(),
                            );
                            PublisherProofVerdictView::Provenance(VerifiedProvenanceVerdictView {
                                purpose: view.purpose,
                                transparency_policy: view.transparency_policy,
                                authority_posture: params.plan_params.authority_posture(),
                                proof_class: ClaimProofClassIdentifier::Provenance,
                                claimant_principal: view.claimant_principal,
                                package_namespace: view.package_namespace,
                                package_name: view.package_name,
                                claim_set_root: view.target_version_range_digest,
                                covered_version_count: 1,
                                upstream_attestation_presence: view.upstream_attestation_presence,
                                verified_repository_uri: view.repository_uri,
                                sigstore_bundle_digest: build_ct_merkle_512_root(
                                    CtMerkle512RootConstructorParamsOverrides {
                                        bytes: Some([0x71_u8; MERKLE_ROOT_BYTE_LENGTH]),
                                    },
                                ),
                                verified_at_unix_seconds: verified_at,
                                expires_at_unix_seconds: expires_at,
                            })
                        }
                        PublisherProofEvidenceView::MaintainerOauth(view) => {
                            let verified_at = view.presented_at_unix_seconds;
                            let expires_at = verified_at.saturating_add(
                                params.plan_params.max_proof_validity_window_seconds(),
                            );
                            PublisherProofVerdictView::MaintainerOauth(
                                VerifiedMaintainerOauthVerdictView {
                                    purpose: view.purpose,
                                    authority_posture: params.plan_params.authority_posture(),
                                    proof_class: ClaimProofClassIdentifier::MaintainerOauth,
                                    claimant_principal: view.claimant_principal,
                                    package_namespace: view.package_namespace,
                                    package_name: view.package_name,
                                    claim_set_root: view.target_version_range_digest,
                                    covered_version_count: 1,
                                    upstream_attestation_presence: view
                                        .upstream_attestation_presence,
                                    maintainer_verification_digest: build_ct_merkle_512_root(
                                        CtMerkle512RootConstructorParamsOverrides {
                                            bytes: Some([0x72_u8; MERKLE_ROOT_BYTE_LENGTH]),
                                        },
                                    ),
                                    verified_at_unix_seconds: verified_at,
                                    expires_at_unix_seconds: expires_at,
                                },
                            )
                        }
                    };
                    PublisherProofVerdictProduct::try_new(PublisherProofVerdictConstructorParams {
                        form_descriptor: expected_verdict_form,
                        view: verdict_view,
                    })
                    .map_err(|err| {
                        PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams {
                            disposition: PublisherProofDisposition::ValueRefusal,
                            member_identifier: Some(member),
                            detail: PublisherProofRefusalDetail::Declaration(err),
                        })
                    })
                }
            }
        })
    }
}

/// Covers: PC-01, PC-03
/// Contract: dispatching Sigstore provenance evidence for ExplicitPublishing through &dyn and Box<dyn> IPublisherProofPort returns a Send future resolving directly to PublisherProofVerdictProduct matching emitted_verdict_form() and ExplicitPublisher posture.
/// Arrange: ExplicitPublishing plan parameters, SigstoreProvenance evidence product, and &dyn plus Box<dyn> IPublisherProofPort instances.
/// Act: invoke verify_proof on both trait objects and decode the returned PublisherProofVerdictProduct.
/// Assert: both calls return identical Ok(PublisherProofVerdictProduct) values matching the expected Provenance verdict form descriptor, carrying ExplicitPublishing purpose, ExplicitPublisher posture, Provenance proof class, SignedSourceStatement presence, and 1_800-second validity window.
#[test]
fn dyn_port_emits_verified_provenance_verdict_for_explicit_publishing() {
    // Arrange
    let params = build_publisher_proof_port_params(PublisherProofPortParamsOverrides {
        plan_params: Some(build_publisher_proof_plan_params(
            PublisherProofPlanParamsConstructorParamsOverrides {
                proof_purpose: Some(PublisherProofPurpose::ExplicitPublishing),
                authority_posture: Some(DeploymentAuthorityPosture::ExplicitPublisher),
                principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
                provenance_availability: Some(PackageProvenanceAvailability::Available),
                minimum_proof_class: Some(ClaimProofClassIdentifier::Provenance),
                max_proof_validity_window_seconds: Some(1_800),
            },
        )),
    });
    let payload = build_publisher_proof_port_payload(PublisherProofPortPayloadOverrides {
        idempotency_key: None,
        evidence: Some(build_publisher_proof_evidence_product(
            PublisherProofEvidenceConstructorParamsOverrides {
                form_descriptor: Some(PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
                    purpose: PublisherProofPurpose::ExplicitPublishing,
                    principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                    transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
                }),
                view: None,
            },
        )),
    });
    let expected_verdict_form = PublisherProofVerdictFormDescriptor::Provenance {
        purpose: PublisherProofPurpose::ExplicitPublishing,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
    };
    let concrete = ContractTestPort::new(TestPortMode::VerifyMember(
        PublisherProofIdentifier::Provenance,
    ));
    let ref_port: &dyn IPublisherProofPort = &concrete;
    let box_port: Box<dyn IPublisherProofPort> = Box::new(ContractTestPort::new(
        TestPortMode::VerifyMember(PublisherProofIdentifier::Provenance),
    ));

    // Act
    let ref_verdict = poll_ready_send_future(ref_port.verify_proof(params, payload.clone()))
        .expect("ref dyn port admits valid ExplicitPublishing provenance evidence");
    let box_verdict = poll_ready_send_future(box_port.verify_proof(params, payload))
        .expect("box dyn port admits valid ExplicitPublishing provenance evidence");
    let decoded = ref_verdict
        .decode_receipt(PublisherProofVerdictReceiptParams {
            accepted_form: expected_verdict_form,
        })
        .expect("returned provenance verdict decodes cleanly");

    // Assert
    assert_eq!(ref_verdict.form_descriptor(), expected_verdict_form);
    assert_eq!(box_verdict, ref_verdict);
    match decoded {
        PublisherProofVerdictView::Provenance(view) => {
            assert_eq!(view.purpose, PublisherProofPurpose::ExplicitPublishing);
            assert_eq!(
                view.authority_posture,
                DeploymentAuthorityPosture::ExplicitPublisher
            );
            assert_eq!(view.proof_class, ClaimProofClassIdentifier::Provenance);
            assert_eq!(
                view.upstream_attestation_presence,
                UpstreamAttestationPresence::SignedSourceStatement
            );
            assert_eq!(
                view.expires_at_unix_seconds
                    .checked_sub(view.verified_at_unix_seconds),
                Some(1_800)
            );
        }
        PublisherProofVerdictView::MaintainerOauth(_) => {
            panic!("expected Provenance verdict view for SigstoreProvenance evidence");
        }
    }
} // dyn_port_emits_verified_provenance_verdict_for_explicit_publishing

/// Covers: PC-02, PC-03
/// Contract: dispatching NpmMaintainerOauth evidence for EscrowClaim when provenance is Absent emits a MaintainerOauth verdict bounded to FirstFinderEscrow posture without conferring ExplicitPublisher rights and preserving RecordedAbsence.
/// Arrange: EscrowClaim plan parameters with Absent provenance and MaintainerOauth minimum class, NpmMaintainerOauth evidence with RecordedAbsence, and an Arc<dyn IPublisherProofPort>.
/// Act: invoke verify_proof through Arc<dyn IPublisherProofPort> and decode the returned verdict product.
/// Assert: returned verdict matches the expected MaintainerOauth verdict form descriptor, carries EscrowClaim purpose, FirstFinderEscrow (never ExplicitPublisher), MaintainerOauth proof class, UpstreamAttestationPresence::RecordedAbsence, and validity window bounded to 1_200 seconds.
#[test]
fn dyn_port_emits_escrow_maintainer_oauth_verdict_without_explicit_publisher_rights() {
    // Arrange
    let params = build_publisher_proof_port_params(PublisherProofPortParamsOverrides {
        plan_params: Some(build_publisher_proof_plan_params(
            PublisherProofPlanParamsConstructorParamsOverrides {
                proof_purpose: Some(PublisherProofPurpose::EscrowClaim),
                authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
                principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
                provenance_availability: Some(PackageProvenanceAvailability::Absent),
                minimum_proof_class: Some(ClaimProofClassIdentifier::MaintainerOauth),
                max_proof_validity_window_seconds: Some(1_200),
            },
        )),
    });
    let payload = build_publisher_proof_port_payload(PublisherProofPortPayloadOverrides {
        idempotency_key: None,
        evidence: Some(build_publisher_proof_evidence_product(
            PublisherProofEvidenceConstructorParamsOverrides {
                form_descriptor: Some(PublisherProofEvidenceFormDescriptor::NpmMaintainerOauth {
                    purpose: PublisherProofPurpose::EscrowClaim,
                    principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                }),
                view: None,
            },
        )),
    });
    let expected_verdict_form = PublisherProofVerdictFormDescriptor::MaintainerOauth {
        purpose: PublisherProofPurpose::EscrowClaim,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
    };
    let arc_port: Arc<dyn IPublisherProofPort> = Arc::new(ContractTestPort::new(
        TestPortMode::VerifyMember(PublisherProofIdentifier::MaintainerOauth),
    ));

    // Act
    let verdict = poll_ready_send_future(arc_port.verify_proof(params, payload)).expect(
        "arc dyn port admits valid EscrowClaim maintainer OAuth evidence when provenance is absent",
    );
    let decoded = verdict
        .decode_receipt(PublisherProofVerdictReceiptParams {
            accepted_form: expected_verdict_form,
        })
        .expect("returned maintainer OAuth verdict decodes cleanly");

    // Assert
    assert_eq!(verdict.form_descriptor(), expected_verdict_form);
    match decoded {
        PublisherProofVerdictView::MaintainerOauth(view) => {
            assert_eq!(view.purpose, PublisherProofPurpose::EscrowClaim);
            assert_eq!(
                view.authority_posture,
                DeploymentAuthorityPosture::FirstFinderEscrow
            );
            assert_ne!(
                view.authority_posture,
                DeploymentAuthorityPosture::ExplicitPublisher
            );
            assert_eq!(view.proof_class, ClaimProofClassIdentifier::MaintainerOauth);
            assert_eq!(
                view.upstream_attestation_presence,
                UpstreamAttestationPresence::RecordedAbsence
            );
            assert_eq!(
                view.expires_at_unix_seconds
                    .checked_sub(view.verified_at_unix_seconds),
                Some(1_200)
            );
        }
        PublisherProofVerdictView::Provenance(_) => {
            panic!("expected MaintainerOauth verdict view for NpmMaintainerOauth evidence");
        }
    }
} // dyn_port_emits_escrow_maintainer_oauth_verdict_without_explicit_publisher_rights

/// Covers: PC-01, PC-03
/// Contract: presenting NpmMaintainerOauth evidence when provenance_availability is Available fails closed with ValueRefusal and ProvenanceRequired.
/// Arrange: EscrowClaim plan parameters with PackageProvenanceAvailability::Available, NpmMaintainerOauth payload, and expected whole PublisherProofError.
/// Act: invoke verify_proof through &dyn IPublisherProofPort.
/// Assert: returns Err matching the exact expected whole PublisherProofError carrying ValueRefusal and ProvenanceRequired.
#[test]
fn dyn_port_refuses_maintainer_oauth_fallback_when_provenance_is_available() {
    // Arrange
    let params = build_publisher_proof_port_params(PublisherProofPortParamsOverrides {
        plan_params: Some(build_publisher_proof_plan_params(
            PublisherProofPlanParamsConstructorParamsOverrides {
                proof_purpose: Some(PublisherProofPurpose::EscrowClaim),
                authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
                principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
                provenance_availability: Some(PackageProvenanceAvailability::Available),
                minimum_proof_class: Some(ClaimProofClassIdentifier::MaintainerOauth),
                max_proof_validity_window_seconds: Some(1_200),
            },
        )),
    });
    let payload = build_publisher_proof_port_payload(PublisherProofPortPayloadOverrides {
        idempotency_key: None,
        evidence: Some(build_publisher_proof_evidence_product(
            PublisherProofEvidenceConstructorParamsOverrides {
                form_descriptor: Some(PublisherProofEvidenceFormDescriptor::NpmMaintainerOauth {
                    purpose: PublisherProofPurpose::EscrowClaim,
                    principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                }),
                view: None,
            },
        )),
    });
    let expected_err =
        build_publisher_proof_refusal_error(PublisherProofRefusalErrorParamsOverrides {
            disposition: Some(PublisherProofDisposition::ValueRefusal),
            member_identifier: Some(Some(PublisherProofIdentifier::MaintainerOauth)),
            detail: Some(PublisherProofRefusalDetail::ProvenanceRequired {
                availability: PackageProvenanceAvailability::Available,
                presented_identifier: PublisherProofIdentifier::MaintainerOauth,
            }),
        });
    let concrete = ContractTestPort::new(TestPortMode::VerifyMember(
        PublisherProofIdentifier::MaintainerOauth,
    ));
    let port: &dyn IPublisherProofPort = &concrete;

    // Act
    let result = poll_ready_send_future(port.verify_proof(params, payload));

    // Assert
    assert_eq!(result, Err(expected_err));
} // dyn_port_refuses_maintainer_oauth_fallback_when_provenance_is_available

/// Covers: PC-01, PC-02
/// Contract: presenting EscrowClaim evidence against an ExplicitPublishing plan fails closed with ValueRefusal and AuthorityPostureMismatch so FirstFinderEscrow never confers ExplicitPublisher rights.
/// Arrange: ExplicitPublishing plan parameters, EscrowClaim SigstoreProvenance payload, and expected whole PublisherProofError.
/// Act: invoke verify_proof through &dyn IPublisherProofPort.
/// Assert: returns Err matching the exact expected whole PublisherProofError carrying ValueRefusal and AuthorityPostureMismatch.
#[test]
fn dyn_port_refuses_escrow_evidence_against_explicit_publishing_plan() {
    // Arrange
    let params = build_publisher_proof_port_params(PublisherProofPortParamsOverrides {
        plan_params: Some(build_publisher_proof_plan_params(
            PublisherProofPlanParamsConstructorParamsOverrides {
                proof_purpose: Some(PublisherProofPurpose::ExplicitPublishing),
                authority_posture: Some(DeploymentAuthorityPosture::ExplicitPublisher),
                principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
                provenance_availability: Some(PackageProvenanceAvailability::Available),
                minimum_proof_class: Some(ClaimProofClassIdentifier::Provenance),
                max_proof_validity_window_seconds: Some(1_800),
            },
        )),
    });
    let payload = build_publisher_proof_port_payload(PublisherProofPortPayloadOverrides {
        idempotency_key: None,
        evidence: Some(build_publisher_proof_evidence_product(
            PublisherProofEvidenceConstructorParamsOverrides {
                form_descriptor: Some(PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
                    purpose: PublisherProofPurpose::EscrowClaim,
                    principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                    transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
                }),
                view: None,
            },
        )),
    });
    let expected_err =
        build_publisher_proof_refusal_error(PublisherProofRefusalErrorParamsOverrides {
            disposition: Some(PublisherProofDisposition::ValueRefusal),
            member_identifier: Some(Some(PublisherProofIdentifier::Provenance)),
            detail: Some(PublisherProofRefusalDetail::AuthorityPostureMismatch {
                purpose: PublisherProofPurpose::ExplicitPublishing,
                expected_posture: DeploymentAuthorityPosture::ExplicitPublisher,
                actual_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
            }),
        });
    let concrete = ContractTestPort::new(TestPortMode::VerifyMember(
        PublisherProofIdentifier::Provenance,
    ));
    let port: &dyn IPublisherProofPort = &concrete;

    // Act
    let result = poll_ready_send_future(port.verify_proof(params, payload));

    // Assert
    assert_eq!(result, Err(expected_err));
} // dyn_port_refuses_escrow_evidence_against_explicit_publishing_plan

/// Covers: PC-01, PC-02, PC-03
/// Contract: IPublisherProofPort surfaces ValueRefusal and PreEffectFailure member errors directly inside PublisherProofError while preserving opaque member-source reference downcasting and safe-retry discrimination.
/// Arrange: Box<dyn IPublisherProofPort> instances returning ValueRefusal (code 4201) and PreEffectFailure (code 4202) carrying SamplePublisherProofMemberError opaque sources.
/// Act: invoke verify_proof on each boxed trait object and downcast each returned opaque member source by reference.
/// Assert: both errors match their expected whole outer PublisherProofError, PreEffectFailure admits safe retry while ValueRefusal refuses it, and reference downcasting recovers exact SamplePublisherProofMemberError detail codes.
#[test]
fn dyn_port_preserves_opaque_member_sources_for_value_refusal_and_pre_effect_failure() {
    // Arrange
    let params = build_publisher_proof_port_params(PublisherProofPortParamsOverrides::default());
    let payload = build_publisher_proof_port_payload(PublisherProofPortPayloadOverrides::default());
    let refusal_port: Box<dyn IPublisherProofPort> =
        Box::new(ContractTestPort::new(TestPortMode::FailWithMemberError {
            disposition: PublisherProofDisposition::ValueRefusal,
            member: PublisherProofIdentifier::Provenance,
            detail_code: 4_201,
        }));
    let outage_port: Box<dyn IPublisherProofPort> =
        Box::new(ContractTestPort::new(TestPortMode::FailWithMemberError {
            disposition: PublisherProofDisposition::PreEffectFailure,
            member: PublisherProofIdentifier::MaintainerOauth,
            detail_code: 4_202,
        }));
    let expected_refusal =
        build_publisher_proof_member_source_error(PublisherProofMemberSourceErrorParamsOverrides {
            disposition: Some(PublisherProofDisposition::ValueRefusal),
            member_identifier: Some(PublisherProofIdentifier::Provenance),
            source: None,
        });
    let expected_outage =
        build_publisher_proof_member_source_error(PublisherProofMemberSourceErrorParamsOverrides {
            disposition: Some(PublisherProofDisposition::PreEffectFailure),
            member_identifier: Some(PublisherProofIdentifier::MaintainerOauth),
            source: None,
        });

    // Act
    let refusal_err = poll_ready_send_future(refusal_port.verify_proof(params, payload.clone()))
        .expect_err("value refusal port returns Err");
    let outage_err = poll_ready_send_future(outage_port.verify_proof(params, payload))
        .expect_err("pre-effect outage port returns Err");

    // Assert
    assert_eq!(refusal_err, expected_refusal);
    assert!(!refusal_err.disposition().allows_safe_retry());
    assert_eq!(
        refusal_err.downcast_member_source_ref::<SamplePublisherProofMemberError>(),
        Some(&SamplePublisherProofMemberError { detail_code: 4_201 })
    );
    assert_eq!(outage_err, expected_outage);
    assert!(outage_err.disposition().allows_safe_retry());
    assert_eq!(
        outage_err.downcast_member_source_ref::<SamplePublisherProofMemberError>(),
        Some(&SamplePublisherProofMemberError { detail_code: 4_202 })
    );
} // dyn_port_preserves_opaque_member_sources_for_value_refusal_and_pre_effect_failure

/// Covers: PC-01, PC-02, PC-03
/// Contract: dropping an unpolled PublisherProofPortFuture is cancel-safe, mutates zero port state, and allows subsequent verify_proof calls to complete cleanly.
/// Arrange: ContractTestPort dispatched through &dyn IPublisherProofPort with valid ExplicitPublishing params and payload.
/// Act: create and immediately drop a PublisherProofPortFuture before polling, read polled_count, then invoke and poll a second verify_proof call.
/// Assert: dropping the unpolled future leaves polled_count at 0, and polling the subsequent future increments polled_count to 1 and returns Ok with the expected verdict form descriptor.
#[test]
fn dropping_unpolled_port_future_is_cancel_safe() {
    // Arrange
    let params = build_publisher_proof_port_params(PublisherProofPortParamsOverrides {
        plan_params: Some(build_publisher_proof_plan_params(
            PublisherProofPlanParamsConstructorParamsOverrides {
                principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
                ..Default::default()
            },
        )),
    });
    let payload = build_publisher_proof_port_payload(PublisherProofPortPayloadOverrides::default());
    let expected_verdict_form = PublisherProofVerdictFormDescriptor::Provenance {
        purpose: PublisherProofPurpose::ExplicitPublishing,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
    };
    let concrete = ContractTestPort::new(TestPortMode::VerifyMember(
        PublisherProofIdentifier::Provenance,
    ));
    let port: &dyn IPublisherProofPort = &concrete;

    // Act
    let dropped_future = port.verify_proof(params, payload.clone());
    drop(dropped_future);
    let count_after_drop = concrete.polled_count();
    let result = poll_ready_send_future(port.verify_proof(params, payload));
    let count_after_poll = concrete.polled_count();

    // Assert
    assert_eq!(count_after_drop, 0);
    assert_eq!(count_after_poll, 1);
    assert_eq!(
        result.map(|verdict| verdict.form_descriptor()),
        Ok(expected_verdict_form)
    );
} // dropping_unpolled_port_future_is_cancel_safe
