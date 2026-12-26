//! Unit tests covering post-dispatch [`super::call_publisher_proof`] outcomes, cancel-safe drops, and secret-free `Debug`.

use std::sync::atomic::Ordering;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    PublisherProofEvidenceConstructorParamsOverrides, PublisherProofEvidenceView,
    PublisherProofIdentifier, PublisherProofPlanParamsConstructorParamsOverrides,
    PublisherProofPurpose, PublisherProofVerdictFormDescriptor,
    SigstoreProvenanceEvidenceViewOverrides, SigstoreTransparencyPolicy,
    build_publisher_proof_evidence_product, build_publisher_proof_member_declaration,
    build_publisher_proof_plan_params, build_sigstore_provenance_evidence_view,
};
use crate::error::{
    PublisherProofDisposition, PublisherProofError, PublisherProofMemberSourceErrorParams,
    PublisherProofRefusalDetail, PublisherProofRefusalErrorParams,
};

use super::call_publisher_proof;
use super::interface::{PublisherProofCallParams, PublisherProofRegisteredMember};
use super::mock::{PublisherProofCallPayloadOverrides, build_publisher_proof_call_payload};
use super::test_harness::{
    StubOpaqueMemberFailure, StubPortMode, StubPublisherProofPort, deps_with_member, poll_ready,
};

/// Covers: PC-01@v2, PC-02@v2, PC-03@v2, BRANCH-CALL-PORT-ERROR-PROPAGATED@v2
/// Contract: call_publisher_proof propagates port member errors unchanged so opaque member sources remain downcastable by reference.
/// Arrange: Provenance member returning an opaque StubOpaqueMemberFailure(42) with PreEffectFailure, plus evidence carrying an ASCII sentinel OAuth token.
/// Act: invoke call_publisher_proof and poll to Ready.
/// Assert: returns whole outer PublisherProofError matching PreEffectFailure on Provenance with MemberSource, downcast_member_source_ref == Some(&StubOpaqueMemberFailure(42)), and rendered error omits the sentinel token.
#[test]
fn call_propagates_port_error_with_opaque_source_downcast_intact() -> Result<(), &'static str> {
    // Arrange
    let sentinel = "SECRET_GH_TOKEN_PORT_ERR_991";
    let decl = build_publisher_proof_member_declaration(Default::default());
    let (port, invocations) = StubPublisherProofPort::handle_with_counter(
        decl.clone(),
        StubPortMode::OpaqueMemberError(PublisherProofDisposition::PreEffectFailure),
    );
    let deps = deps_with_member(PublisherProofIdentifier::Provenance, decl, port);
    let plan =
        build_publisher_proof_plan_params(PublisherProofPlanParamsConstructorParamsOverrides {
            principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
            ..Default::default()
        });
    let secret_token = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: sentinel.len(),
        },
        secret_bytes: sentinel.as_bytes().to_vec(),
    })
    .map_err(|_| "valid sentinel token failed construction")?;
    let evidence =
        build_publisher_proof_evidence_product(PublisherProofEvidenceConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(PublisherProofEvidenceView::SigstoreProvenance(
                build_sigstore_provenance_evidence_view(SigstoreProvenanceEvidenceViewOverrides {
                    github_oauth_token: Some(secret_token),
                    ..Default::default()
                }),
            )),
        });

    // Act
    let outcome = poll_ready(call_publisher_proof(
        &deps,
        PublisherProofCallParams {
            identifier: PublisherProofIdentifier::Provenance,
            plan_params: plan,
        },
        build_publisher_proof_call_payload(PublisherProofCallPayloadOverrides {
            evidence: Some(evidence),
            ..Default::default()
        }),
    ))?;

    // Assert
    assert_eq!(invocations.load(Ordering::Relaxed), 1);
    let Err(err) = outcome else {
        return Err("expected Err(PublisherProofError) from port");
    };
    let expected = PublisherProofError::from_member_source(PublisherProofMemberSourceErrorParams {
        disposition: PublisherProofDisposition::PreEffectFailure,
        member_identifier: PublisherProofIdentifier::Provenance,
        source: Box::new(StubOpaqueMemberFailure(42)),
    });
    assert_eq!(err, expected);
    assert_eq!(
        err.downcast_member_source_ref::<StubOpaqueMemberFailure>(),
        Some(&StubOpaqueMemberFailure(42))
    );
    assert!(!err.to_string().contains(sentinel));
    Ok(())
} // call_propagates_port_error_with_opaque_source_downcast_intact

/// Covers: PC-01@v2, PC-02@v2, PC-03@v2, BRANCH-CALL-EMITTED-VERDICT-FORM-MISMATCH@v2
/// Contract: call_publisher_proof fails closed with EmittedVerdictFormMismatch when the port returns a verdict whose form descriptor disagrees with accepted.verdict_form.
/// Arrange: Provenance member returning a MaintainerOauth verdict form instead of the accepted Provenance verdict form.
/// Act: invoke call_publisher_proof and poll to Ready.
/// Assert: returns exact ValueRefusal EmittedVerdictFormMismatch naming expected Provenance and actual MaintainerOauth forms.
#[test]
fn call_refuses_emitted_verdict_form_mismatch() -> Result<(), &'static str> {
    // Arrange
    let wrong_verdict_form = PublisherProofVerdictFormDescriptor::MaintainerOauth {
        purpose: PublisherProofPurpose::EscrowClaim,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
    };
    let expected_verdict_form = PublisherProofVerdictFormDescriptor::Provenance {
        purpose: PublisherProofPurpose::ExplicitPublishing,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
    };
    let decl = build_publisher_proof_member_declaration(Default::default());
    let (port, invocations) = StubPublisherProofPort::handle_with_counter(
        decl.clone(),
        StubPortMode::WrongVerdictForm(wrong_verdict_form),
    );
    let deps = deps_with_member(PublisherProofIdentifier::Provenance, decl, port);
    let plan =
        build_publisher_proof_plan_params(PublisherProofPlanParamsConstructorParamsOverrides {
            principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
            ..Default::default()
        });
    let payload = build_publisher_proof_call_payload(PublisherProofCallPayloadOverrides::default());

    // Act
    let outcome = poll_ready(call_publisher_proof(
        &deps,
        PublisherProofCallParams {
            identifier: PublisherProofIdentifier::Provenance,
            plan_params: plan,
        },
        payload,
    ))?;

    // Assert
    let expected = PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams {
        disposition: PublisherProofDisposition::ValueRefusal,
        member_identifier: Some(PublisherProofIdentifier::Provenance),
        detail: PublisherProofRefusalDetail::EmittedVerdictFormMismatch {
            expected_form: expected_verdict_form,
            actual_form: wrong_verdict_form,
        },
    });
    assert_eq!(outcome, Err(expected));
    assert_eq!(invocations.load(Ordering::Relaxed), 1);
    Ok(())
} // call_refuses_emitted_verdict_form_mismatch

/// Covers: PC-01@v2, PC-02@v2, PC-03@v2, BRANCH-CALL-VERIFIED-VERDICT-RETURNED@v2
/// Contract: call_publisher_proof dispatches accepted evidence, returns the verified PublisherProofVerdictProduct directly, and drops pending futures cancel-safely.
/// Arrange: conformant Provenance member with sentinel OAuth token evidence and an AlwaysPending member for cancel-safety check.
/// Act: call call_publisher_proof on the conformant member, and create+poll+drop a pending future.
/// Assert: returns Ok(verdict) matching expected Provenance form without exposing the sentinel token, and dropping the pending future performs zero side effect.
#[test]
fn call_returns_verified_verdict_and_drops_pending_cancel_safely() -> Result<(), &'static str> {
    // Arrange
    let sentinel = "SECRET_GH_TOKEN_SUCCESS_882";
    let decl = build_publisher_proof_member_declaration(Default::default());
    let (port, invocations) =
        StubPublisherProofPort::handle_with_counter(decl.clone(), StubPortMode::Conformant);
    let deps = deps_with_member(PublisherProofIdentifier::Provenance, decl.clone(), port);
    let plan =
        build_publisher_proof_plan_params(PublisherProofPlanParamsConstructorParamsOverrides {
            principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
            ..Default::default()
        });
    let secret_token = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: sentinel.len(),
        },
        secret_bytes: sentinel.as_bytes().to_vec(),
    })
    .map_err(|_| "valid sentinel token failed construction")?;
    let evidence =
        build_publisher_proof_evidence_product(PublisherProofEvidenceConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(PublisherProofEvidenceView::SigstoreProvenance(
                build_sigstore_provenance_evidence_view(SigstoreProvenanceEvidenceViewOverrides {
                    github_oauth_token: Some(secret_token),
                    ..Default::default()
                }),
            )),
        });
    let payload = build_publisher_proof_call_payload(PublisherProofCallPayloadOverrides {
        evidence: Some(evidence),
        ..Default::default()
    });

    // Act
    let outcome = poll_ready(call_publisher_proof(
        &deps,
        PublisherProofCallParams {
            identifier: PublisherProofIdentifier::Provenance,
            plan_params: plan,
        },
        payload.clone(),
    ))?;

    let (pending_port, pending_invocations) =
        StubPublisherProofPort::handle_with_counter(decl.clone(), StubPortMode::AlwaysPending);
    let pending_deps = deps_with_member(PublisherProofIdentifier::Provenance, decl, pending_port);
    let mut pending_fut = call_publisher_proof(
        &pending_deps,
        PublisherProofCallParams {
            identifier: PublisherProofIdentifier::Provenance,
            plan_params: plan,
        },
        payload,
    );
    let mut cx = Context::from_waker(Waker::noop());
    let first_poll = pending_fut.as_mut().poll(&mut cx);
    drop(pending_fut);

    // Assert
    let expected_verdict_form = PublisherProofVerdictFormDescriptor::Provenance {
        purpose: PublisherProofPurpose::ExplicitPublishing,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
    };
    assert_eq!(invocations.load(Ordering::Relaxed), 1);
    let Ok(verdict) = outcome else {
        return Err("expected Ok(PublisherProofVerdictProduct) from conformant port");
    };
    assert_eq!(verdict.form_descriptor(), expected_verdict_form);
    assert!(!format!("{verdict:?}").contains(sentinel));
    assert!(matches!(first_poll, Poll::Pending));
    assert_eq!(pending_invocations.load(Ordering::Relaxed), 0);
    Ok(())
} // call_returns_verified_verdict_and_drops_pending_cancel_safely

/// Covers: PC-01@v2, PC-02@v2, PC-03@v2, BRANCH-CALL-DEBUG-SECRET-FREE
/// Contract: PublisherProofRegisteredMember::fmt renders declaration and opaque "<dyn IPublisherProofPort>", and PublisherProofCallPayload::fmt renders metadata and form descriptor alone without raw OAuth token bytes.
/// Arrange: PublisherProofRegisteredMember and PublisherProofCallPayload containing a sentinel ASCII OAuth token.
/// Act: format both values with std::fmt::Debug.
/// Assert: member Debug includes "<dyn IPublisherProofPort>" and declaration, payload Debug includes form descriptor and idempotency_key metadata, and neither contains the sentinel OAuth token.
#[test]
fn debug_formatting_omits_raw_oauth_secrets_and_renders_opaque_port() -> Result<(), &'static str> {
    // Arrange
    let sentinel = "SECRET_DEBUG_OAUTH_TOKEN_774";
    let decl = build_publisher_proof_member_declaration(Default::default());
    let (port, _) =
        StubPublisherProofPort::handle_with_counter(decl.clone(), StubPortMode::Conformant);
    let registered = PublisherProofRegisteredMember {
        declaration: decl,
        port,
    };
    let secret_token = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: sentinel.len(),
        },
        secret_bytes: sentinel.as_bytes().to_vec(),
    })
    .map_err(|_| "valid sentinel token failed construction")?;
    let evidence =
        build_publisher_proof_evidence_product(PublisherProofEvidenceConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(PublisherProofEvidenceView::SigstoreProvenance(
                build_sigstore_provenance_evidence_view(SigstoreProvenanceEvidenceViewOverrides {
                    github_oauth_token: Some(secret_token),
                    ..Default::default()
                }),
            )),
        });
    let payload = build_publisher_proof_call_payload(PublisherProofCallPayloadOverrides {
        evidence: Some(evidence),
        ..Default::default()
    });

    // Act
    let member_debug = format!("{registered:?}");
    let payload_debug = format!("{payload:?}");

    // Assert
    assert!(member_debug.contains("PublisherProofRegisteredMember"));
    assert!(member_debug.contains("<dyn IPublisherProofPort>"));
    assert!(member_debug.contains("Provenance"));
    assert!(payload_debug.contains("PublisherProofCallPayload"));
    assert!(payload_debug.contains("idempotency_key"));
    assert!(payload_debug.contains("StageExecution"));
    assert!(payload_debug.contains("SigstoreProvenance"));
    assert!(!payload_debug.contains(sentinel));
    assert!(!member_debug.contains(sentinel));
    Ok(())
} // debug_formatting_omits_raw_oauth_secrets_and_renders_opaque_port
