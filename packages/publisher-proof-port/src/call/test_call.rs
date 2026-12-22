//! Unit tests covering pre-dispatch registry and acceptance refusal branches of [`super::call_publisher_proof`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;

use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::ClaimProofClassIdentifier;

use crate::declaration::{
    MIN_PROOF_VALIDITY_WINDOW_SECONDS, PackageProvenanceAvailability,
    PublisherProofDeclarationError, PublisherProofEvidenceConstructorParamsOverrides,
    PublisherProofEvidenceFormDescriptor, PublisherProofIdentifier, PublisherProofInputSlot,
    PublisherProofMemberDeclarationConstructorParamsOverrides,
    PublisherProofPlanParamsConstructorParamsOverrides, PublisherProofPurpose,
    SigstoreTransparencyPolicy, build_publisher_proof_evidence_product,
    build_publisher_proof_member_declaration, build_publisher_proof_plan_params,
};
use crate::error::{
    PublisherProofDisposition, PublisherProofError, PublisherProofRefusalDetail,
    PublisherProofRefusalErrorParams,
};

use super::call_publisher_proof;
use super::interface::{PublisherProofCallDeps, PublisherProofCallParams};
use super::mock::{
    PublisherProofCallParamsOverrides, PublisherProofCallPayloadOverrides,
    build_publisher_proof_call_params, build_publisher_proof_call_payload,
};
use super::test_harness::{
    StubPortMode, StubPublisherProofPort, capture_telemetry, deps_with_member, poll_ready,
};

/// Covers: PC-01, PC-02, PC-03, BRANCH-CALL-UNSELECTED-IDENTIFIER
/// Contract: call_publisher_proof refuses an identifier absent from deps.members ahead of any port call, emitting a secret-free refusal event.
/// Arrange: empty PublisherProofCallDeps and valid Provenance call params and payload.
/// Act: invoke call_publisher_proof inside capture_telemetry and poll the future to Ready.
/// Assert: returns exact ValueRefusal UnselectedIdentifier with None member_identifier and emits span "publisher_proof.call" plus a refusal event.
#[test]
fn call_refuses_unselected_identifier_without_port_dispatch() -> Result<(), &'static str> {
    // Arrange
    let deps = PublisherProofCallDeps {
        members: BTreeMap::new(),
    };
    let params = build_publisher_proof_call_params(PublisherProofCallParamsOverrides::default());
    let payload = build_publisher_proof_call_payload(PublisherProofCallPayloadOverrides::default());

    // Act
    let captured = capture_telemetry(|| poll_ready(call_publisher_proof(&deps, params, payload)));
    let outcome = captured.value?;

    // Assert
    let expected = PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams {
        disposition: PublisherProofDisposition::ValueRefusal,
        member_identifier: None,
        detail: PublisherProofRefusalDetail::UnselectedIdentifier {
            identifier: PublisherProofIdentifier::Provenance,
        },
    });
    assert_eq!(outcome, Err(expected));
    assert_eq!(captured.telemetry.spans.len(), 1);
    assert_eq!(captured.telemetry.spans[0].name, "publisher_proof.call");
    assert_eq!(captured.telemetry.events.len(), 1);
    assert_eq!(
        captured.telemetry.events[0]
            .fields
            .get("disposition")
            .map(String::as_str),
        Some("value_refusal")
    );
    Ok(())
} // call_refuses_unselected_identifier_without_port_dispatch

/// Covers: PC-01, PC-02, PC-03, BRANCH-CALL-DECLARATION-KEY-MISMATCH
/// Contract: call_publisher_proof fails closed when a registered member's declaration.identifier() disagrees with its BTreeMap key.
/// Arrange: Provenance registry key holding a MaintainerOauth declaration and stub port.
/// Act: invoke call_publisher_proof for Provenance and poll to Ready.
/// Assert: returns ValueRefusal UnselectedIdentifier with Some(Provenance) and invokes the port zero times.
#[test]
fn call_refuses_declaration_key_mismatch_without_dispatching() -> Result<(), &'static str> {
    // Arrange
    let mismatched_decl = build_publisher_proof_member_declaration(
        PublisherProofMemberDeclarationConstructorParamsOverrides {
            identifier: Some(PublisherProofIdentifier::MaintainerOauth),
            ..Default::default()
        },
    );
    let (port, invocations) = StubPublisherProofPort::handle_with_counter(
        mismatched_decl.clone(),
        StubPortMode::Conformant,
    );
    let deps = deps_with_member(PublisherProofIdentifier::Provenance, mismatched_decl, port);
    let params = build_publisher_proof_call_params(PublisherProofCallParamsOverrides::default());
    let payload = build_publisher_proof_call_payload(PublisherProofCallPayloadOverrides::default());

    // Act
    let outcome = poll_ready(call_publisher_proof(&deps, params, payload))?;

    // Assert
    let expected = PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams {
        disposition: PublisherProofDisposition::ValueRefusal,
        member_identifier: Some(PublisherProofIdentifier::Provenance),
        detail: PublisherProofRefusalDetail::UnselectedIdentifier {
            identifier: PublisherProofIdentifier::Provenance,
        },
    });
    assert_eq!(outcome, Err(expected));
    assert_eq!(invocations.load(Ordering::Relaxed), 0);
    Ok(())
} // call_refuses_declaration_key_mismatch_without_dispatching

/// Covers: PC-01, PC-03, BRANCH-CALL-ACCEPTANCE-BELOW-MINIMUM-STRENGTH
/// Contract: call_publisher_proof refuses MaintainerOauth when plan_params requires minimum_proof_class Provenance ahead of port dispatch.
/// Arrange: registered MaintainerOauth member, plan requiring minimum Provenance (Absent availability), and matching OAuth evidence.
/// Act: invoke call_publisher_proof and poll to Ready.
/// Assert: returns exact ValueRefusal InsufficientProofStrength with zero port invocations.
#[test]
fn call_refuses_member_below_minimum_strength() -> Result<(), &'static str> {
    // Arrange
    let decl = build_publisher_proof_member_declaration(
        PublisherProofMemberDeclarationConstructorParamsOverrides {
            identifier: Some(PublisherProofIdentifier::MaintainerOauth),
            ..Default::default()
        },
    );
    let (port, invocations) =
        StubPublisherProofPort::handle_with_counter(decl.clone(), StubPortMode::Conformant);
    let deps = deps_with_member(PublisherProofIdentifier::MaintainerOauth, decl, port);
    let plan =
        build_publisher_proof_plan_params(PublisherProofPlanParamsConstructorParamsOverrides {
            provenance_availability: Some(PackageProvenanceAvailability::Absent),
            minimum_proof_class: Some(ClaimProofClassIdentifier::Provenance),
            ..Default::default()
        });
    let evidence =
        build_publisher_proof_evidence_product(PublisherProofEvidenceConstructorParamsOverrides {
            form_descriptor: Some(PublisherProofEvidenceFormDescriptor::NpmMaintainerOauth {
                purpose: PublisherProofPurpose::ExplicitPublishing,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            }),
            view: None,
        });

    // Act
    let outcome = poll_ready(call_publisher_proof(
        &deps,
        PublisherProofCallParams {
            identifier: PublisherProofIdentifier::MaintainerOauth,
            plan_params: plan,
        },
        build_publisher_proof_call_payload(PublisherProofCallPayloadOverrides {
            evidence: Some(evidence),
            ..Default::default()
        }),
    ))?;

    // Assert
    let expected = PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams {
        disposition: PublisherProofDisposition::ValueRefusal,
        member_identifier: Some(PublisherProofIdentifier::MaintainerOauth),
        detail: PublisherProofRefusalDetail::InsufficientProofStrength {
            minimum_proof_class: ClaimProofClassIdentifier::Provenance,
            presented_proof_class: ClaimProofClassIdentifier::MaintainerOauth,
        },
    });
    assert_eq!(outcome, Err(expected));
    assert_eq!(invocations.load(Ordering::Relaxed), 0);
    Ok(())
} // call_refuses_member_below_minimum_strength

/// Covers: PC-01, PC-03, BRANCH-CALL-ACCEPTANCE-PROVENANCE-REQUIRED
/// Contract: call_publisher_proof enforces Sigstore provenance precedence by refusing MaintainerOauth when provenance_availability is Available.
/// Arrange: registered MaintainerOauth member, plan with minimum MaintainerOauth and provenance Available, and OAuth evidence.
/// Act: invoke call_publisher_proof and poll to Ready.
/// Assert: returns exact ValueRefusal ProvenanceRequired with zero port invocations.
#[test]
fn call_refuses_weaker_oauth_while_provenance_available() -> Result<(), &'static str> {
    // Arrange
    let decl = build_publisher_proof_member_declaration(
        PublisherProofMemberDeclarationConstructorParamsOverrides {
            identifier: Some(PublisherProofIdentifier::MaintainerOauth),
            ..Default::default()
        },
    );
    let (port, invocations) =
        StubPublisherProofPort::handle_with_counter(decl.clone(), StubPortMode::Conformant);
    let deps = deps_with_member(PublisherProofIdentifier::MaintainerOauth, decl, port);
    let plan =
        build_publisher_proof_plan_params(PublisherProofPlanParamsConstructorParamsOverrides {
            provenance_availability: Some(PackageProvenanceAvailability::Available),
            minimum_proof_class: Some(ClaimProofClassIdentifier::MaintainerOauth),
            ..Default::default()
        });
    let evidence =
        build_publisher_proof_evidence_product(PublisherProofEvidenceConstructorParamsOverrides {
            form_descriptor: Some(PublisherProofEvidenceFormDescriptor::NpmMaintainerOauth {
                purpose: PublisherProofPurpose::ExplicitPublishing,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            }),
            view: None,
        });

    // Act
    let outcome = poll_ready(call_publisher_proof(
        &deps,
        PublisherProofCallParams {
            identifier: PublisherProofIdentifier::MaintainerOauth,
            plan_params: plan,
        },
        build_publisher_proof_call_payload(PublisherProofCallPayloadOverrides {
            evidence: Some(evidence),
            ..Default::default()
        }),
    ))?;

    // Assert
    let expected = PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams {
        disposition: PublisherProofDisposition::ValueRefusal,
        member_identifier: Some(PublisherProofIdentifier::MaintainerOauth),
        detail: PublisherProofRefusalDetail::ProvenanceRequired {
            availability: PackageProvenanceAvailability::Available,
            presented_identifier: PublisherProofIdentifier::MaintainerOauth,
        },
    });
    assert_eq!(outcome, Err(expected));
    assert_eq!(invocations.load(Ordering::Relaxed), 0);
    Ok(())
} // call_refuses_weaker_oauth_while_provenance_available

/// Covers: PC-03, BRANCH-CALL-ACCEPTANCE-VALIDITY-WINDOW-EXCEEDS-LIMIT
/// Contract: call_publisher_proof refuses without clamping when plan max_proof_validity_window_seconds exceeds member max_supported_validity_window_seconds.
/// Arrange: Provenance member supporting up to 600s and plan requesting 1200s.
/// Act: invoke call_publisher_proof and poll to Ready.
/// Assert: returns ValueRefusal Declaration(ValidityWindowOutOfBounds) with zero port invocations.
#[test]
fn call_refuses_validity_window_above_member_limit() -> Result<(), &'static str> {
    // Arrange
    let decl = build_publisher_proof_member_declaration(
        PublisherProofMemberDeclarationConstructorParamsOverrides {
            max_supported_validity_window_seconds: Some(600),
            ..Default::default()
        },
    );
    let (port, invocations) =
        StubPublisherProofPort::handle_with_counter(decl.clone(), StubPortMode::Conformant);
    let deps = deps_with_member(PublisherProofIdentifier::Provenance, decl, port);
    let plan =
        build_publisher_proof_plan_params(PublisherProofPlanParamsConstructorParamsOverrides {
            max_proof_validity_window_seconds: Some(1_200),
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
        detail: PublisherProofRefusalDetail::Declaration(
            PublisherProofDeclarationError::ValidityWindowOutOfBounds {
                actual_seconds: 1_200,
                min_seconds: MIN_PROOF_VALIDITY_WINDOW_SECONDS,
                max_seconds: 600,
            },
        ),
    });
    assert_eq!(outcome, Err(expected));
    assert_eq!(invocations.load(Ordering::Relaxed), 0);
    Ok(())
} // call_refuses_validity_window_above_member_limit

/// Covers: PC-01, PC-03, BRANCH-CALL-ACCEPTANCE-PROOF-CLASS-MISMATCH
/// Contract: call_publisher_proof refuses cross-proof-class evidence routed to the wrong member ahead of port dispatch.
/// Arrange: Provenance member receiving NpmMaintainerOauth evidence.
/// Act: invoke call_publisher_proof and poll to Ready.
/// Assert: returns ValueRefusal Declaration(ProofClassMismatch) with zero port invocations.
#[test]
fn call_refuses_evidence_proof_class_mismatch() -> Result<(), &'static str> {
    // Arrange
    let decl = build_publisher_proof_member_declaration(Default::default());
    let (port, invocations) =
        StubPublisherProofPort::handle_with_counter(decl.clone(), StubPortMode::Conformant);
    let deps = deps_with_member(PublisherProofIdentifier::Provenance, decl, port);
    let params = build_publisher_proof_call_params(PublisherProofCallParamsOverrides::default());
    let wrong_evidence =
        build_publisher_proof_evidence_product(PublisherProofEvidenceConstructorParamsOverrides {
            form_descriptor: Some(PublisherProofEvidenceFormDescriptor::NpmMaintainerOauth {
                purpose: PublisherProofPurpose::ExplicitPublishing,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            }),
            view: None,
        });

    // Act
    let outcome = poll_ready(call_publisher_proof(
        &deps,
        params,
        build_publisher_proof_call_payload(PublisherProofCallPayloadOverrides {
            evidence: Some(wrong_evidence),
            ..Default::default()
        }),
    ))?;

    // Assert
    let expected = PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams {
        disposition: PublisherProofDisposition::ValueRefusal,
        member_identifier: Some(PublisherProofIdentifier::Provenance),
        detail: PublisherProofRefusalDetail::Declaration(
            PublisherProofDeclarationError::ProofClassMismatch {
                expected_class: ClaimProofClassIdentifier::Provenance,
                actual_class: ClaimProofClassIdentifier::MaintainerOauth,
            },
        ),
    });
    assert_eq!(outcome, Err(expected));
    assert_eq!(invocations.load(Ordering::Relaxed), 0);
    Ok(())
} // call_refuses_evidence_proof_class_mismatch

/// Covers: PC-01, PC-02, BRANCH-CALL-ACCEPTANCE-AUTHORITY-POSTURE-MISMATCH
/// Contract: call_publisher_proof refuses EscrowClaim evidence presented to an ExplicitPublishing plan so escrow records never confer explicit publisher rights.
/// Arrange: Provenance member, ExplicitPublishing plan, and EscrowClaim SigstoreProvenance evidence.
/// Act: invoke call_publisher_proof and poll to Ready.
/// Assert: returns ValueRefusal AuthorityPostureMismatch with zero port invocations.
#[test]
fn call_refuses_authority_posture_mismatch() -> Result<(), &'static str> {
    // Arrange
    let decl = build_publisher_proof_member_declaration(Default::default());
    let (port, invocations) =
        StubPublisherProofPort::handle_with_counter(decl.clone(), StubPortMode::Conformant);
    let deps = deps_with_member(PublisherProofIdentifier::Provenance, decl, port);
    let params = build_publisher_proof_call_params(PublisherProofCallParamsOverrides::default());
    let escrow_evidence =
        build_publisher_proof_evidence_product(PublisherProofEvidenceConstructorParamsOverrides {
            form_descriptor: Some(PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
                purpose: PublisherProofPurpose::EscrowClaim,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
            }),
            view: None,
        });

    // Act
    let outcome = poll_ready(call_publisher_proof(
        &deps,
        params,
        build_publisher_proof_call_payload(PublisherProofCallPayloadOverrides {
            evidence: Some(escrow_evidence),
            ..Default::default()
        }),
    ))?;

    // Assert
    let expected = PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams {
        disposition: PublisherProofDisposition::ValueRefusal,
        member_identifier: Some(PublisherProofIdentifier::Provenance),
        detail: PublisherProofRefusalDetail::AuthorityPostureMismatch {
            purpose: PublisherProofPurpose::ExplicitPublishing,
            expected_posture: DeploymentAuthorityPosture::ExplicitPublisher,
            actual_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
        },
    });
    assert_eq!(outcome, Err(expected));
    assert_eq!(invocations.load(Ordering::Relaxed), 0);
    Ok(())
} // call_refuses_authority_posture_mismatch

/// Covers: PC-01, PC-03, BRANCH-CALL-ACCEPTANCE-PRINCIPAL-FORM-MISMATCH
/// Contract: call_publisher_proof refuses EvmBytes20 evidence presented against a ProtocolBytes64 plan ahead of port dispatch.
/// Arrange: Provenance member, ProtocolBytes64 ExplicitPublishing plan, and EvmBytes20 SigstoreProvenance evidence.
/// Act: invoke call_publisher_proof and poll to Ready.
/// Assert: returns ValueRefusal Declaration(PrincipalFormMismatch) with zero port invocations.
#[test]
fn call_refuses_principal_form_mismatch() -> Result<(), &'static str> {
    // Arrange
    let decl = build_publisher_proof_member_declaration(Default::default());
    let (port, invocations) =
        StubPublisherProofPort::handle_with_counter(decl.clone(), StubPortMode::Conformant);
    let deps = deps_with_member(PublisherProofIdentifier::Provenance, decl, port);
    let params = build_publisher_proof_call_params(PublisherProofCallParamsOverrides::default());
    let evm_evidence =
        build_publisher_proof_evidence_product(PublisherProofEvidenceConstructorParamsOverrides {
            form_descriptor: Some(PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
                purpose: PublisherProofPurpose::ExplicitPublishing,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
            }),
            view: None,
        });

    // Act
    let outcome = poll_ready(call_publisher_proof(
        &deps,
        params,
        build_publisher_proof_call_payload(PublisherProofCallPayloadOverrides {
            evidence: Some(evm_evidence),
            ..Default::default()
        }),
    ))?;

    // Assert
    let expected = PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams {
        disposition: PublisherProofDisposition::ValueRefusal,
        member_identifier: Some(PublisherProofIdentifier::Provenance),
        detail: PublisherProofRefusalDetail::Declaration(
            PublisherProofDeclarationError::PrincipalFormMismatch {
                expected_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                actual_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
        ),
    });
    assert_eq!(outcome, Err(expected));
    assert_eq!(invocations.load(Ordering::Relaxed), 0);
    Ok(())
} // call_refuses_principal_form_mismatch

/// Covers: PC-01, PC-03, BRANCH-CALL-ACCEPTANCE-UNDECLARED-EVIDENCE-FORM
/// Contract: call_publisher_proof refuses an evidence form omitted from the member declaration with ReceiptFormRefusal naming the member's declared form.
/// Arrange: narrow Provenance member accepting only EvmBytes20 ExplicitPublishing, and ProtocolBytes64 ExplicitPublishing plan plus matching evidence.
/// Act: invoke call_publisher_proof and poll to Ready.
/// Assert: returns exact ValueRefusal ReceiptFormRefusal with expected_form EvmBytes20 and actual_form ProtocolBytes64, with zero port invocations.
#[test]
fn call_refuses_undeclared_evidence_form() -> Result<(), &'static str> {
    // Arrange
    let only_declared = PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
        purpose: PublisherProofPurpose::ExplicitPublishing,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
    };
    let undeclared_form = PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
        purpose: PublisherProofPurpose::ExplicitPublishing,
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
    };
    let decl = build_publisher_proof_member_declaration(
        PublisherProofMemberDeclarationConstructorParamsOverrides {
            accepted_evidence_forms: Some(BTreeSet::from([only_declared])),
            emitted_verdict_forms: Some(BTreeSet::from([only_declared.emitted_verdict_form()])),
            ..Default::default()
        },
    );
    let (port, invocations) =
        StubPublisherProofPort::handle_with_counter(decl.clone(), StubPortMode::Conformant);
    let deps = deps_with_member(PublisherProofIdentifier::Provenance, decl, port);
    let params = build_publisher_proof_call_params(PublisherProofCallParamsOverrides::default());
    let evidence =
        build_publisher_proof_evidence_product(PublisherProofEvidenceConstructorParamsOverrides {
            form_descriptor: Some(undeclared_form),
            view: None,
        });

    // Act
    let outcome = poll_ready(call_publisher_proof(
        &deps,
        params,
        build_publisher_proof_call_payload(PublisherProofCallPayloadOverrides {
            evidence: Some(evidence),
            ..Default::default()
        }),
    ))?;

    // Assert
    let expected = PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams {
        disposition: PublisherProofDisposition::ValueRefusal,
        member_identifier: Some(PublisherProofIdentifier::Provenance),
        detail: PublisherProofRefusalDetail::ReceiptFormRefusal {
            expected_slot: PublisherProofInputSlot::Evidence,
            expected_form: only_declared,
            actual_form: undeclared_form,
        },
    });
    assert_eq!(outcome, Err(expected));
    assert_eq!(invocations.load(Ordering::Relaxed), 0);
    Ok(())
} // call_refuses_undeclared_evidence_form
