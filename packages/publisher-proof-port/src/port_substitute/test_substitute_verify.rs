//! Refusal-path unit tests for [`InMemoryPublisherProofPortSubstitute`] implementing [`IPublisherProofPort::verify_proof`] in [`super`].

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::ClaimProofClassIdentifier;

use crate::declaration::{
    MIN_PROOF_VALIDITY_WINDOW_SECONDS, PackageProvenanceAvailability,
    PublisherProofDeclarationError, PublisherProofEvidenceConstructorParamsOverrides,
    PublisherProofEvidenceFormDescriptor, PublisherProofEvidenceView, PublisherProofIdentifier,
    PublisherProofMemberDeclarationConstructorParamsOverrides,
    PublisherProofPlanParamsConstructorParamsOverrides, PublisherProofPurpose,
    SigstoreTransparencyPolicy, build_maintainer_oauth_evidence_view,
    build_publisher_proof_evidence_product, build_publisher_proof_member_declaration,
    build_publisher_proof_plan_params,
};
use crate::error::{
    PublisherProofDisposition, PublisherProofError, PublisherProofMemberSourceErrorParams,
    PublisherProofRefusalDetail, PublisherProofRefusalErrorParams,
};
use crate::port::{
    IPublisherProofPort, PublisherProofPortParams, PublisherProofPortPayloadOverrides,
    build_publisher_proof_port_payload,
};

use super::interface::{
    PublisherProofPackageKey, PublisherProofSubstituteMemberError,
    PublisherProofSubstituteOutcomeKind, PublisherProofSubstituteServiceMode,
};
use super::mock::{
    PublisherProofSubstituteConstructorParamsOverrides,
    build_in_memory_publisher_proof_port_substitute,
};
use super::test_harness::{
    declaration_for, evidence_form_for, malformed_evidence, plan_for, poll_ready,
    valid_evidence_for,
};

/// Covers: PC-01, PC-02, PC-03, BRANCH-VERIFY-ACCEPTANCE-REFUSED
/// Contract: verify_proof maps every PublisherProofCompositionRefusal to its exact PublisherProofRefusalDetail with ValueRefusal ahead of payload decoding and records ValueRefused.
/// Arrange: Provenance and MaintainerOauth substitutes (including restricted accepted_evidence_forms) with malformed or mismatched evidence forms triggering each refusal variant.
/// Act: invoke verify_proof for below-minimum-strength, weaker-fallback-with-provenance, validity-window-exceeded, proof-class-mismatch, purpose-mismatch, principal-form-mismatch, and undeclared-form.
/// Assert: every call returns ValueRefusal with the exact expected PublisherProofRefusalDetail and records ValueRefused without decoding payload bytes.
#[test]
fn verify_proof_maps_every_acceptance_refusal_before_decoding() {
    // Arrange
    let oauth_decl = declaration_for(PublisherProofIdentifier::MaintainerOauth);
    let oauth_sub = build_in_memory_publisher_proof_port_substitute(
        PublisherProofSubstituteConstructorParamsOverrides {
            declaration: Some(oauth_decl),
            ..Default::default()
        },
    );
    let prov_restricted_form = PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
        purpose: PublisherProofPurpose::ExplicitPublishing,
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
    };
    let prov_restricted_decl = build_publisher_proof_member_declaration(
        PublisherProofMemberDeclarationConstructorParamsOverrides {
            identifier: Some(PublisherProofIdentifier::Provenance),
            accepted_evidence_forms: Some(BTreeSet::from([prov_restricted_form])),
            emitted_verdict_forms: Some(BTreeSet::from([
                prov_restricted_form.emitted_verdict_form()
            ])),
            max_supported_validity_window_seconds: Some(600),
            ..Default::default()
        },
    );
    let prov_sub = build_in_memory_publisher_proof_port_substitute(
        PublisherProofSubstituteConstructorParamsOverrides {
            declaration: Some(prov_restricted_decl),
            ..Default::default()
        },
    );

    let oauth_ev_form = evidence_form_for(
        PublisherProofIdentifier::MaintainerOauth,
        PublisherProofPurpose::ExplicitPublishing,
        PrincipalIdFormDescriptor::ProtocolBytes64,
    );
    let malformed_oauth = malformed_evidence(oauth_ev_form);
    let malformed_prov = malformed_evidence(prov_restricted_form);

    // Act
    let r_strength = poll_ready(oauth_sub.verify_proof(
        PublisherProofPortParams {
            plan_params: build_publisher_proof_plan_params(
                PublisherProofPlanParamsConstructorParamsOverrides {
                    provenance_availability: Some(PackageProvenanceAvailability::Absent),
                    minimum_proof_class: Some(ClaimProofClassIdentifier::Provenance),
                    ..Default::default()
                },
            ),
        },
        build_publisher_proof_port_payload(PublisherProofPortPayloadOverrides {
            evidence: Some(malformed_oauth.clone()),
            ..Default::default()
        }),
    ));
    let r_prov_req = poll_ready(oauth_sub.verify_proof(
        PublisherProofPortParams {
            plan_params: build_publisher_proof_plan_params(
                PublisherProofPlanParamsConstructorParamsOverrides {
                    provenance_availability: Some(PackageProvenanceAvailability::Available),
                    minimum_proof_class: Some(ClaimProofClassIdentifier::MaintainerOauth),
                    ..Default::default()
                },
            ),
        },
        build_publisher_proof_port_payload(PublisherProofPortPayloadOverrides {
            evidence: Some(malformed_oauth.clone()),
            ..Default::default()
        }),
    ));
    let r_window = poll_ready(prov_sub.verify_proof(
        PublisherProofPortParams {
            plan_params: build_publisher_proof_plan_params(
                PublisherProofPlanParamsConstructorParamsOverrides {
                    max_proof_validity_window_seconds: Some(1_200),
                    ..Default::default()
                },
            ),
        },
        build_publisher_proof_port_payload(PublisherProofPortPayloadOverrides {
            evidence: Some(malformed_prov.clone()),
            ..Default::default()
        }),
    ));
    let r_class = poll_ready(prov_sub.verify_proof(
        PublisherProofPortParams {
            plan_params: build_publisher_proof_plan_params(
                PublisherProofPlanParamsConstructorParamsOverrides {
                    max_proof_validity_window_seconds: Some(600),
                    ..Default::default()
                },
            ),
        },
        build_publisher_proof_port_payload(PublisherProofPortPayloadOverrides {
            evidence: Some(malformed_oauth),
            ..Default::default()
        }),
    ));
    let r_purpose = poll_ready(prov_sub.verify_proof(
        PublisherProofPortParams {
            plan_params: build_publisher_proof_plan_params(
                PublisherProofPlanParamsConstructorParamsOverrides {
                    proof_purpose: Some(PublisherProofPurpose::EscrowClaim),
                    authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
                    max_proof_validity_window_seconds: Some(600),
                    ..Default::default()
                },
            ),
        },
        build_publisher_proof_port_payload(PublisherProofPortPayloadOverrides {
            evidence: Some(malformed_prov),
            ..Default::default()
        }),
    ));
    let r_principal = poll_ready(prov_sub.verify_proof(
        PublisherProofPortParams {
            plan_params: build_publisher_proof_plan_params(
                PublisherProofPlanParamsConstructorParamsOverrides {
                    principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
                    max_proof_validity_window_seconds: Some(600),
                    ..Default::default()
                },
            ),
        },
        build_publisher_proof_port_payload(PublisherProofPortPayloadOverrides {
            evidence: Some(malformed_evidence(prov_restricted_form)),
            ..Default::default()
        }),
    ));
    let undeclared_form = PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
        purpose: PublisherProofPurpose::EscrowClaim,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
    };
    let r_undeclared = poll_ready(prov_sub.verify_proof(
        PublisherProofPortParams {
            plan_params: build_publisher_proof_plan_params(
                PublisherProofPlanParamsConstructorParamsOverrides {
                    proof_purpose: Some(PublisherProofPurpose::EscrowClaim),
                    authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
                    principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
                    max_proof_validity_window_seconds: Some(600),
                    ..Default::default()
                },
            ),
        },
        build_publisher_proof_port_payload(PublisherProofPortPayloadOverrides {
            evidence: Some(malformed_evidence(undeclared_form)),
            ..Default::default()
        }),
    ));

    // Assert
    let assert_refusal = |res: Result<crate::port::PublisherProofPortReturn, &'static str>,
                          expected_member: PublisherProofIdentifier,
                          expected_detail: PublisherProofRefusalDetail| {
        let Ok(Err(err)) = res else {
            assert!(matches!(res, Ok(Err(_))));
            return;
        };
        let expected = PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams {
            disposition: PublisherProofDisposition::ValueRefusal,
            member_identifier: Some(expected_member),
            detail: expected_detail,
        });
        assert_eq!(err, expected);
    };
    assert_refusal(
        r_strength,
        PublisherProofIdentifier::MaintainerOauth,
        PublisherProofRefusalDetail::InsufficientProofStrength {
            minimum_proof_class: ClaimProofClassIdentifier::Provenance,
            presented_proof_class: ClaimProofClassIdentifier::MaintainerOauth,
        },
    );
    assert_refusal(
        r_prov_req,
        PublisherProofIdentifier::MaintainerOauth,
        PublisherProofRefusalDetail::ProvenanceRequired {
            availability: PackageProvenanceAvailability::Available,
            presented_identifier: PublisherProofIdentifier::MaintainerOauth,
        },
    );
    assert_refusal(
        r_window,
        PublisherProofIdentifier::Provenance,
        PublisherProofRefusalDetail::Declaration(
            PublisherProofDeclarationError::ValidityWindowOutOfBounds {
                actual_seconds: 1_200,
                min_seconds: MIN_PROOF_VALIDITY_WINDOW_SECONDS,
                max_seconds: 600,
            },
        ),
    );
    assert_refusal(
        r_class,
        PublisherProofIdentifier::Provenance,
        PublisherProofRefusalDetail::Declaration(
            PublisherProofDeclarationError::ProofClassMismatch {
                expected_class: ClaimProofClassIdentifier::Provenance,
                actual_class: ClaimProofClassIdentifier::MaintainerOauth,
            },
        ),
    );
    assert_refusal(
        r_purpose,
        PublisherProofIdentifier::Provenance,
        PublisherProofRefusalDetail::AuthorityPostureMismatch {
            purpose: PublisherProofPurpose::EscrowClaim,
            expected_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
            actual_posture: DeploymentAuthorityPosture::ExplicitPublisher,
        },
    );
    assert_refusal(
        r_principal,
        PublisherProofIdentifier::Provenance,
        PublisherProofRefusalDetail::Declaration(
            PublisherProofDeclarationError::PrincipalFormMismatch {
                expected_form: PrincipalIdFormDescriptor::EvmBytes20,
                actual_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
        ),
    );
    assert_refusal(
        r_undeclared,
        PublisherProofIdentifier::Provenance,
        PublisherProofRefusalDetail::ReceiptFormRefusal {
            expected_slot: crate::declaration::PublisherProofInputSlot::Evidence,
            expected_form: prov_restricted_form,
            actual_form: undeclared_form,
        },
    );
    let snap_res = prov_sub.snapshot();
    let Ok(snap) = snap_res else {
        assert!(snap_res.is_ok());
        return;
    };
    assert_eq!(snap.total_invocations, 5);
    assert!(
        snap.recorded_invocations
            .iter()
            .all(|r| r.outcome_kind == PublisherProofSubstituteOutcomeKind::ValueRefused)
    );
} // verify_proof_maps_every_acceptance_refusal_before_decoding

/// Covers: PC-01, PC-02, PC-03, BRANCH-VERIFY-LOCK-POISONED
/// Contract: verify_proof fails closed with PreEffectFailure and opaque StateLockPoisoned when the state mutex is poisoned after acceptance.
/// Arrange: valid Provenance substitute with poisoned lock, valid plan, and matching evidence.
/// Act: invoke verify_proof and inspect disposition and downcast member source.
/// Assert: returns PreEffectFailure with downcast PublisherProofSubstituteMemberError::StateLockPoisoned.
#[test]
fn verify_proof_fails_closed_when_state_lock_is_poisoned() {
    // Arrange
    let substitute = build_in_memory_publisher_proof_port_substitute(
        PublisherProofSubstituteConstructorParamsOverrides::default(),
    );
    substitute.poison_state_lock_for_test();
    let plan = plan_for(
        PublisherProofIdentifier::Provenance,
        PublisherProofPurpose::ExplicitPublishing,
        PrincipalIdFormDescriptor::ProtocolBytes64,
    );
    let evidence = valid_evidence_for(
        PublisherProofIdentifier::Provenance,
        PublisherProofPurpose::ExplicitPublishing,
        PrincipalIdFormDescriptor::ProtocolBytes64,
    );

    // Act
    let res = poll_ready(substitute.verify_proof(
        PublisherProofPortParams { plan_params: plan },
        build_publisher_proof_port_payload(PublisherProofPortPayloadOverrides {
            evidence: Some(evidence),
            ..Default::default()
        }),
    ));

    // Assert
    let Ok(Err(err)) = res else {
        assert!(matches!(res, Ok(Err(_))));
        return;
    };
    let expected_outer =
        PublisherProofError::from_member_source(PublisherProofMemberSourceErrorParams {
            disposition: PublisherProofDisposition::PreEffectFailure,
            member_identifier: PublisherProofIdentifier::Provenance,
            source: Box::new(PublisherProofSubstituteMemberError::StateLockPoisoned),
        });
    assert_eq!(err, expected_outer);
    assert_eq!(
        err.downcast_member_source_ref::<PublisherProofSubstituteMemberError>(),
        Some(&PublisherProofSubstituteMemberError::StateLockPoisoned)
    );
} // verify_proof_fails_closed_when_state_lock_is_poisoned

/// Covers: PC-01, PC-02, PC-03, BRANCH-VERIFY-OUTER-EDGE-PRE-EFFECT-FAILURE, BRANCH-VERIFY-OUTER-EDGE-AUTHORITATIVE-REFUSAL
/// Contract: outer-edge service modes return their exact disposition and opaque member source before payload decoding and record the matching outcome kind.
/// Arrange: Provenance substitute cycled across UpstreamUnavailable, DeadlineExceeded, ResponseSizeLimitExceeded, and AuthoritativeServiceRefusal with a malformed accepted-form payload.
/// Act: invoke verify_proof in each mode and inspect disposition, downcast member source, and recorded_invocations.
/// Assert: the three outage/ceiling modes return PreEffectFailure + PreEffectFailed and AuthoritativeServiceRefusal returns ValueRefusal + ValueRefused ahead of decoding.
#[test]
fn verify_proof_simulates_all_outer_edge_modes_ahead_of_decoding() {
    // Arrange
    let substitute = build_in_memory_publisher_proof_port_substitute(
        PublisherProofSubstituteConstructorParamsOverrides::default(),
    );
    let plan = plan_for(
        PublisherProofIdentifier::Provenance,
        PublisherProofPurpose::ExplicitPublishing,
        PrincipalIdFormDescriptor::ProtocolBytes64,
    );
    let form = evidence_form_for(
        PublisherProofIdentifier::Provenance,
        PublisherProofPurpose::ExplicitPublishing,
        PrincipalIdFormDescriptor::ProtocolBytes64,
    );
    let malformed = malformed_evidence(form);
    let cases = [
        (
            PublisherProofSubstituteServiceMode::UpstreamUnavailable,
            PublisherProofDisposition::PreEffectFailure,
            PublisherProofSubstituteMemberError::UpstreamServiceUnavailable,
            PublisherProofSubstituteOutcomeKind::PreEffectFailed,
        ),
        (
            PublisherProofSubstituteServiceMode::DeadlineExceeded,
            PublisherProofDisposition::PreEffectFailure,
            PublisherProofSubstituteMemberError::ServiceDeadlineExceeded,
            PublisherProofSubstituteOutcomeKind::PreEffectFailed,
        ),
        (
            PublisherProofSubstituteServiceMode::ResponseSizeLimitExceeded,
            PublisherProofDisposition::PreEffectFailure,
            PublisherProofSubstituteMemberError::ResponseSizeLimitExceeded,
            PublisherProofSubstituteOutcomeKind::PreEffectFailed,
        ),
        (
            PublisherProofSubstituteServiceMode::AuthoritativeServiceRefusal,
            PublisherProofDisposition::ValueRefusal,
            PublisherProofSubstituteMemberError::AuthoritativeServiceRefusal,
            PublisherProofSubstituteOutcomeKind::ValueRefused,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .iter()
        .copied()
        .map(|(mode, expected_disp, expected_err, expected_outcome)| {
            let set_res = substitute.set_service_mode(mode);
            let res = poll_ready(substitute.verify_proof(
                PublisherProofPortParams { plan_params: plan },
                build_publisher_proof_port_payload(PublisherProofPortPayloadOverrides {
                    evidence: Some(malformed.clone()),
                    ..Default::default()
                }),
            ));
            let last_outcome = substitute
                .snapshot()
                .ok()
                .and_then(|snap| snap.recorded_invocations.last().map(|r| r.outcome_kind));
            (
                set_res,
                res,
                last_outcome,
                expected_disp,
                expected_err,
                expected_outcome,
            )
        })
        .collect();

    // Assert
    for (set_res, res, last_outcome, expected_disp, expected_err, expected_outcome) in results {
        assert_eq!(set_res, Ok(()));
        let Ok(Err(err)) = res else {
            assert!(matches!(res, Ok(Err(_))));
            return;
        };
        let expected_outer =
            PublisherProofError::from_member_source(PublisherProofMemberSourceErrorParams {
                disposition: expected_disp,
                member_identifier: PublisherProofIdentifier::Provenance,
                source: Box::new(expected_err),
            });
        assert_eq!(err, expected_outer);
        assert_eq!(
            err.downcast_member_source_ref::<PublisherProofSubstituteMemberError>(),
            Some(&expected_err)
        );
        assert_eq!(last_outcome, Some(expected_outcome));
    }
} // verify_proof_simulates_all_outer_edge_modes_ahead_of_decoding

/// Covers: PC-01, PC-02, PC-03, BRANCH-VERIFY-RECEIPT-DECODE-FAILED
/// Contract: healthy verify_proof fails closed with ValueRefusal and Declaration error on malformed evidence encoding and records ValueRefused.
/// Arrange: healthy Provenance substitute, matching plan, and malformed evidence product under the accepted form.
/// Act: invoke verify_proof and inspect snapshot.
/// Assert: returns ValueRefusal with PublisherProofRefusalDetail::Declaration(_) and records ValueRefused.
#[test]
fn verify_proof_refuses_malformed_evidence_encoding_when_healthy() {
    // Arrange
    let substitute = build_in_memory_publisher_proof_port_substitute(
        PublisherProofSubstituteConstructorParamsOverrides::default(),
    );
    let plan = plan_for(
        PublisherProofIdentifier::Provenance,
        PublisherProofPurpose::ExplicitPublishing,
        PrincipalIdFormDescriptor::ProtocolBytes64,
    );
    let form = evidence_form_for(
        PublisherProofIdentifier::Provenance,
        PublisherProofPurpose::ExplicitPublishing,
        PrincipalIdFormDescriptor::ProtocolBytes64,
    );

    // Act
    let res = poll_ready(substitute.verify_proof(
        PublisherProofPortParams { plan_params: plan },
        build_publisher_proof_port_payload(PublisherProofPortPayloadOverrides {
            evidence: Some(malformed_evidence(form)),
            ..Default::default()
        }),
    ));
    let snap = substitute.snapshot();

    // Assert
    let Ok(Err(err)) = res else {
        assert!(matches!(res, Ok(Err(_))));
        return;
    };
    let expected = PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams {
        disposition: PublisherProofDisposition::ValueRefusal,
        member_identifier: Some(PublisherProofIdentifier::Provenance),
        detail: PublisherProofRefusalDetail::Declaration(
            PublisherProofDeclarationError::UnsupportedEncodingVersion { wire_code: 0xFF_u8 },
        ),
    });
    assert_eq!(err, expected);
    let Ok(snapshot) = snap else {
        assert!(snap.is_ok());
        return;
    };
    assert_eq!(snapshot.total_invocations, 1);
    assert_eq!(
        snapshot.recorded_invocations[0].outcome_kind,
        PublisherProofSubstituteOutcomeKind::ValueRefused
    );
} // verify_proof_refuses_malformed_evidence_encoding_when_healthy

/// Covers: PC-01, PC-03, BRANCH-VERIFY-UPSTREAM-PROVENANCE-PRECEDENCE-REFUSED
/// Contract: MaintainerOauth verify_proof refuses packages marked in provenance_available_packages with ValueRefusal and UpstreamProvenancePrecedenceRequired.
/// Arrange: healthy MaintainerOauth substitute with the target package marked provenance-available dynamically.
/// Act: invoke verify_proof with valid MaintainerOauth evidence for that package.
/// Assert: returns ValueRefusal with downcast PublisherProofSubstituteMemberError::UpstreamProvenancePrecedenceRequired.
#[test]
fn verify_proof_refuses_maintainer_oauth_when_upstream_provenance_is_marked_available() {
    // Arrange
    let oauth_decl = declaration_for(PublisherProofIdentifier::MaintainerOauth);
    let substitute = build_in_memory_publisher_proof_port_substitute(
        PublisherProofSubstituteConstructorParamsOverrides {
            declaration: Some(oauth_decl),
            ..Default::default()
        },
    );
    let view = build_maintainer_oauth_evidence_view(Default::default());
    let key = PublisherProofPackageKey {
        package_namespace: view.package_namespace.clone(),
        package_name: view.package_name.clone(),
    };
    assert_eq!(substitute.mark_package_provenance_available(key), Ok(()));
    let plan = plan_for(
        PublisherProofIdentifier::MaintainerOauth,
        view.purpose,
        view.claimant_principal.form_descriptor(),
    );
    let evidence =
        build_publisher_proof_evidence_product(PublisherProofEvidenceConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(PublisherProofEvidenceView::MaintainerOauth(view)),
        });

    // Act
    let res = poll_ready(substitute.verify_proof(
        PublisherProofPortParams { plan_params: plan },
        build_publisher_proof_port_payload(PublisherProofPortPayloadOverrides {
            evidence: Some(evidence),
            ..Default::default()
        }),
    ));

    // Assert
    let Ok(Err(err)) = res else {
        assert!(matches!(res, Ok(Err(_))));
        return;
    };
    let expected_outer =
        PublisherProofError::from_member_source(PublisherProofMemberSourceErrorParams {
            disposition: PublisherProofDisposition::ValueRefusal,
            member_identifier: PublisherProofIdentifier::MaintainerOauth,
            source: Box::new(
                PublisherProofSubstituteMemberError::UpstreamProvenancePrecedenceRequired,
            ),
        });
    assert_eq!(err, expected_outer);
    assert_eq!(
        err.downcast_member_source_ref::<PublisherProofSubstituteMemberError>(),
        Some(&PublisherProofSubstituteMemberError::UpstreamProvenancePrecedenceRequired)
    );
} // verify_proof_refuses_maintainer_oauth_when_upstream_provenance_is_marked_available
