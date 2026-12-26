//! Unit tests covering every branch of [`super::run_publisher_proof_producer_contract`].

use std::collections::BTreeMap;

use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    PublisherProofDeclarationError, PublisherProofEvidenceConstructorParamsOverrides,
    PublisherProofEvidenceFormDescriptor, PublisherProofIdentifier,
    PublisherProofMemberDeclarationConstructorParamsOverrides, PublisherProofPurpose,
    PublisherProofVerdictConstructorParamsOverrides, PublisherProofVerdictFormDescriptor,
    PublisherProofVerdictReceiptParams, SigstoreTransparencyPolicy,
    build_publisher_proof_evidence_product, build_publisher_proof_member_declaration,
    build_publisher_proof_verdict_product,
};
use crate::error::PublisherProofDisposition;

use super::contract_producer::verify_verdict_reencode;
use super::interface::PublisherProofCallDeps;
use super::interface_contract::{
    PublisherProofContractCheck, PublisherProofContractDeps, PublisherProofContractError,
};
use super::mock::{
    PublisherProofContractPayloadOverrides, PublisherProofProducerContractParamsOverrides,
    build_publisher_proof_contract_payload, build_publisher_proof_producer_contract_params,
};
use super::run_publisher_proof_producer_contract;
use super::test_harness::{StubPortMode, StubPublisherProofPort, deps_with_member, poll_ready};

/// Covers: PC-01@v2, PC-02@v2, PC-03@v2, BRANCH-PRODUCER-CONTRACT-INVALID-SAMPLE-COUNT
/// Contract: run_publisher_proof_producer_contract fails closed when samples_per_form == 0 so an empty run never reports a vacuous pass.
/// Arrange: conformant Provenance member and producer contract params with samples_per_form == 0.
/// Act: invoke run_publisher_proof_producer_contract and poll to Ready.
/// Assert: returns Err(InvalidSampleCount { check: ProducerAcceptedFormVerdict, requested_samples: 0 }).
#[test]
fn producer_contract_refuses_zero_sample_count() -> Result<(), &'static str> {
    // Arrange
    let decl = build_publisher_proof_member_declaration(Default::default());
    let (port, _) =
        StubPublisherProofPort::handle_with_counter(decl.clone(), StubPortMode::Conformant);
    let deps = PublisherProofContractDeps {
        call_deps: deps_with_member(PublisherProofIdentifier::Provenance, decl, port),
    };
    let params = build_publisher_proof_producer_contract_params(
        PublisherProofProducerContractParamsOverrides {
            samples_per_form: Some(0),
            ..Default::default()
        },
    );
    let payload =
        build_publisher_proof_contract_payload(PublisherProofContractPayloadOverrides::default());

    // Act
    let outcome = poll_ready(run_publisher_proof_producer_contract(
        &deps, params, payload,
    ))?;

    // Assert
    assert_eq!(
        outcome,
        Err(PublisherProofContractError::InvalidSampleCount {
            check: PublisherProofContractCheck::ProducerAcceptedFormVerdict,
            requested_samples: 0,
        })
    );
    Ok(())
} // producer_contract_refuses_zero_sample_count

/// Covers: PC-01@v2, PC-02@v2, PC-03@v2, BRANCH-PRODUCER-CONTRACT-MEMBER-NOT-REGISTERED
/// Contract: run_publisher_proof_producer_contract fails closed with MemberNotRegistered when the target identifier is absent or miskeyed in call_deps.members.
/// Arrange: empty call_deps and miskeyed call_deps (Provenance key holding MaintainerOauth declaration).
/// Act: invoke run_publisher_proof_producer_contract on both deps and poll to Ready.
/// Assert: both return Err(MemberNotRegistered { identifier: Provenance }).
#[test]
fn producer_contract_refuses_missing_or_miskeyed_member() -> Result<(), &'static str> {
    // Arrange
    let empty_deps = PublisherProofContractDeps {
        call_deps: PublisherProofCallDeps {
            members: BTreeMap::new(),
        },
    };
    let wrong_decl = build_publisher_proof_member_declaration(
        PublisherProofMemberDeclarationConstructorParamsOverrides {
            identifier: Some(PublisherProofIdentifier::MaintainerOauth),
            ..Default::default()
        },
    );
    let (port, _) =
        StubPublisherProofPort::handle_with_counter(wrong_decl.clone(), StubPortMode::Conformant);
    let miskeyed_deps = PublisherProofContractDeps {
        call_deps: deps_with_member(PublisherProofIdentifier::Provenance, wrong_decl, port),
    };
    let params = build_publisher_proof_producer_contract_params(
        PublisherProofProducerContractParamsOverrides {
            samples_per_form: Some(1),
            ..Default::default()
        },
    );
    let payload =
        build_publisher_proof_contract_payload(PublisherProofContractPayloadOverrides::default());

    // Act
    let missing_res = poll_ready(run_publisher_proof_producer_contract(
        &empty_deps,
        params,
        payload.clone(),
    ))?;
    let miskeyed_res = poll_ready(run_publisher_proof_producer_contract(
        &miskeyed_deps,
        params,
        payload,
    ))?;

    // Assert
    let expected = Err(PublisherProofContractError::MemberNotRegistered {
        identifier: PublisherProofIdentifier::Provenance,
    });
    assert_eq!(missing_res, expected);
    assert_eq!(miskeyed_res, expected);
    Ok(())
} // producer_contract_refuses_missing_or_miskeyed_member

/// Covers: PC-01@v2, PC-02@v2, PC-03@v2, BRANCH-PRODUCER-CONTRACT-ACCEPTED-FORM-REJECTED
/// Contract: run_publisher_proof_producer_contract halts with AcceptedFormRejected when a persisted valid regression (replayed first) or seeded accepted sample fails call_publisher_proof.
/// Arrange: Provenance member rejecting a specific persisted valid regression sample with PreEffectFailure.
/// Act: invoke run_publisher_proof_producer_contract with that persisted valid regression and poll to Ready.
/// Assert: returns Err(AcceptedFormRejected) carrying ProducerAcceptedFormVerdict, the regression's evidence_form, and PreEffectFailure.
#[test]
fn producer_contract_halts_when_accepted_regression_is_rejected() -> Result<(), &'static str> {
    // Arrange
    let regression =
        build_publisher_proof_evidence_product(PublisherProofEvidenceConstructorParamsOverrides {
            form_descriptor: Some(PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
                purpose: PublisherProofPurpose::EscrowClaim,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
            }),
            view: None,
        });
    let decl = build_publisher_proof_member_declaration(Default::default());
    let (port, _) = StubPublisherProofPort::handle_with_counter(
        decl.clone(),
        StubPortMode::RejectSpecificEvidence(regression.clone()),
    );
    let deps = PublisherProofContractDeps {
        call_deps: deps_with_member(PublisherProofIdentifier::Provenance, decl, port),
    };
    let params = build_publisher_proof_producer_contract_params(
        PublisherProofProducerContractParamsOverrides {
            samples_per_form: Some(1),
            ..Default::default()
        },
    );
    let payload = build_publisher_proof_contract_payload(PublisherProofContractPayloadOverrides {
        persisted_valid_regressions: Some(vec![regression.clone()]),
        ..Default::default()
    });

    // Act
    let outcome = poll_ready(run_publisher_proof_producer_contract(
        &deps, params, payload,
    ))?;

    // Assert
    assert_eq!(
        outcome,
        Err(PublisherProofContractError::AcceptedFormRejected {
            check: PublisherProofContractCheck::ProducerAcceptedFormVerdict,
            evidence_form: regression.form_descriptor(),
            disposition: PublisherProofDisposition::PreEffectFailure,
        })
    );
    Ok(())
} // producer_contract_halts_when_accepted_regression_is_rejected

/// Covers: PC-01@v2, PC-02@v2, PC-03@v2, BRANCH-PRODUCER-CONTRACT-VERDICT-DECODE-FAILED
/// Contract: run_publisher_proof_producer_contract halts with VerdictDecodeFailed propagating PublisherProofDeclarationError when emitted verdict bytes fail decode_receipt.
/// Arrange: Provenance member returning CorruptVerdictBytes with matching verdict form descriptor.
/// Act: invoke run_publisher_proof_producer_contract and poll to Ready.
/// Assert: returns Err(VerdictDecodeFailed { check: ProducerAcceptedFormVerdict, expected_form, error: UnsupportedEncodingVersion { wire_code: 0xFF } }).
#[test]
fn producer_contract_halts_when_emitted_verdict_fails_decode() -> Result<(), &'static str> {
    // Arrange
    let decl = build_publisher_proof_member_declaration(Default::default());
    let (port, _) = StubPublisherProofPort::handle_with_counter(
        decl.clone(),
        StubPortMode::CorruptVerdictBytes,
    );
    let deps = PublisherProofContractDeps {
        call_deps: deps_with_member(PublisherProofIdentifier::Provenance, decl, port),
    };
    let params = build_publisher_proof_producer_contract_params(
        PublisherProofProducerContractParamsOverrides {
            samples_per_form: Some(1),
            ..Default::default()
        },
    );
    let payload =
        build_publisher_proof_contract_payload(PublisherProofContractPayloadOverrides::default());

    // Act
    let outcome = poll_ready(run_publisher_proof_producer_contract(
        &deps, params, payload,
    ))?;

    // Assert
    let expected_first_form = PublisherProofVerdictFormDescriptor::Provenance {
        purpose: PublisherProofPurpose::ExplicitPublishing,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
    };
    assert_eq!(
        outcome,
        Err(PublisherProofContractError::VerdictDecodeFailed {
            check: PublisherProofContractCheck::ProducerAcceptedFormVerdict,
            expected_form: expected_first_form,
            error: PublisherProofDeclarationError::UnsupportedEncodingVersion { wire_code: 0xFF },
        })
    );
    Ok(())
} // producer_contract_halts_when_emitted_verdict_fails_decode

/// Covers: PC-01@v2, PC-02@v2, PC-03@v2, BRANCH-PRODUCER-CONTRACT-VERDICT-INVARIANT-VIOLATION
/// Contract: run_publisher_proof_producer_contract halts with VerdictInvariantViolation when decoded verdict disagrees on inherited fields or exceeds effective_max_proof_validity_window_seconds.
/// Arrange: two Provenance members — one tampering package_name and one emitting expires_at exceeding max_supported_validity_window_seconds.
/// Act: invoke run_publisher_proof_producer_contract on both and poll to Ready.
/// Assert: both return Err(VerdictInvariantViolation { check: ProducerAcceptedFormVerdict, expected_form }).
#[test]
fn producer_contract_halts_on_verdict_invariant_and_window_violations() -> Result<(), &'static str>
{
    // Arrange
    let decl = build_publisher_proof_member_declaration(Default::default());
    let (tamper_port, _) = StubPublisherProofPort::handle_with_counter(
        decl.clone(),
        StubPortMode::TamperedPackageName,
    );
    let (window_port, _) = StubPublisherProofPort::handle_with_counter(
        decl.clone(),
        StubPortMode::OversizeValidityWindow,
    );
    let tamper_deps = PublisherProofContractDeps {
        call_deps: deps_with_member(
            PublisherProofIdentifier::Provenance,
            decl.clone(),
            tamper_port,
        ),
    };
    let window_deps = PublisherProofContractDeps {
        call_deps: deps_with_member(PublisherProofIdentifier::Provenance, decl, window_port),
    };
    let params = build_publisher_proof_producer_contract_params(
        PublisherProofProducerContractParamsOverrides {
            samples_per_form: Some(1),
            ..Default::default()
        },
    );
    let payload =
        build_publisher_proof_contract_payload(PublisherProofContractPayloadOverrides::default());

    // Act
    let tamper_res = poll_ready(run_publisher_proof_producer_contract(
        &tamper_deps,
        params,
        payload.clone(),
    ))?;
    let window_res = poll_ready(run_publisher_proof_producer_contract(
        &window_deps,
        params,
        payload,
    ))?;

    // Assert
    let expected = Err(PublisherProofContractError::VerdictInvariantViolation {
        check: PublisherProofContractCheck::ProducerAcceptedFormVerdict,
        expected_form: PublisherProofVerdictFormDescriptor::Provenance {
            purpose: PublisherProofPurpose::ExplicitPublishing,
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
        },
    });
    assert_eq!(tamper_res, expected);
    assert_eq!(window_res, expected);
    Ok(())
} // producer_contract_halts_on_verdict_invariant_and_window_violations

/// Covers: PC-01@v2, PC-02@v2, PC-03@v2, BRANCH-PRODUCER-CONTRACT-NON-DETERMINISTIC-REENCODE
/// Contract: verify_verdict_reencode halts with NonDeterministicVerdictReencode when re-encoding the decoded verdict view differs from the emitted product.
/// Arrange: two distinct valid Provenance verdict products under the same form descriptor, decoding one and checking re-encode against the other.
/// Act: invoke verify_verdict_reencode with decoded view_a and mismatched emitted product_b.
/// Assert: returns Err(NonDeterministicVerdictReencode { check: ProducerVerdictReencodeDeterminism, verdict_form }).
#[test]
fn producer_contract_reencode_check_detects_non_deterministic_product() -> Result<(), &'static str>
{
    // Arrange
    let form = PublisherProofVerdictFormDescriptor::Provenance {
        purpose: PublisherProofPurpose::ExplicitPublishing,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
    };
    let product_a =
        build_publisher_proof_verdict_product(PublisherProofVerdictConstructorParamsOverrides {
            form_descriptor: Some(form),
            view: None,
        });
    let mut view_b = product_a
        .decode_receipt(PublisherProofVerdictReceiptParams {
            accepted_form: form,
        })
        .map_err(|_| "valid verdict product_a failed decode")?;
    match &mut view_b {
        crate::declaration::PublisherProofVerdictView::Provenance(inner) => {
            inner.package_name = "different-pkg".to_owned();
        }
        crate::declaration::PublisherProofVerdictView::MaintainerOauth(_) => {
            return Err("unexpected MaintainerOauth view");
        }
    }
    let product_b =
        build_publisher_proof_verdict_product(PublisherProofVerdictConstructorParamsOverrides {
            form_descriptor: Some(form),
            view: Some(view_b),
        });
    let decoded_a = product_a
        .decode_receipt(PublisherProofVerdictReceiptParams {
            accepted_form: form,
        })
        .map_err(|_| "valid verdict product_a failed second decode")?;

    // Act
    let outcome = verify_verdict_reencode(form, &product_b, decoded_a);

    // Assert
    assert_eq!(
        outcome,
        Err(
            PublisherProofContractError::NonDeterministicVerdictReencode {
                check: PublisherProofContractCheck::ProducerVerdictReencodeDeterminism,
                verdict_form: form,
            }
        )
    );
    Ok(())
} // producer_contract_reencode_check_detects_non_deterministic_product

/// Covers: PC-01@v2, PC-02@v2, PC-03@v2, BRANCH-PRODUCER-CONTRACT-PASS
/// Contract: run_publisher_proof_producer_contract verifies persisted valid regressions ahead of seeded samples across all accepted forms for both Provenance and MaintainerOauth members.
/// Arrange: conformant Provenance and MaintainerOauth members, 2 samples_per_form, and 1 persisted valid regression per member.
/// Act: invoke run_publisher_proof_producer_contract for both members and poll to Ready.
/// Assert: both return Ok with forms_verified == 4 and cases_verified == 9 (1 regression + 4 * 2 generated samples).
#[test]
fn producer_contract_passes_for_conformant_provenance_and_oauth_members() -> Result<(), &'static str>
{
    // Arrange
    let prov_decl = build_publisher_proof_member_declaration(Default::default());
    let (prov_port, _) =
        StubPublisherProofPort::handle_with_counter(prov_decl.clone(), StubPortMode::Conformant);
    let prov_deps = PublisherProofContractDeps {
        call_deps: deps_with_member(PublisherProofIdentifier::Provenance, prov_decl, prov_port),
    };
    let prov_reg =
        build_publisher_proof_evidence_product(PublisherProofEvidenceConstructorParamsOverrides {
            form_descriptor: Some(PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
                purpose: PublisherProofPurpose::ExplicitPublishing,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
            }),
            view: None,
        });

    let oauth_decl = build_publisher_proof_member_declaration(
        PublisherProofMemberDeclarationConstructorParamsOverrides {
            identifier: Some(PublisherProofIdentifier::MaintainerOauth),
            ..Default::default()
        },
    );
    let (oauth_port, _) =
        StubPublisherProofPort::handle_with_counter(oauth_decl.clone(), StubPortMode::Conformant);
    let oauth_deps = PublisherProofContractDeps {
        call_deps: deps_with_member(
            PublisherProofIdentifier::MaintainerOauth,
            oauth_decl,
            oauth_port,
        ),
    };
    let oauth_reg =
        build_publisher_proof_evidence_product(PublisherProofEvidenceConstructorParamsOverrides {
            form_descriptor: Some(PublisherProofEvidenceFormDescriptor::NpmMaintainerOauth {
                purpose: PublisherProofPurpose::EscrowClaim,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            }),
            view: None,
        });

    // Act
    let prov_res = poll_ready(run_publisher_proof_producer_contract(
        &prov_deps,
        build_publisher_proof_producer_contract_params(
            PublisherProofProducerContractParamsOverrides {
                identifier: Some(PublisherProofIdentifier::Provenance),
                samples_per_form: Some(2),
                ..Default::default()
            },
        ),
        build_publisher_proof_contract_payload(PublisherProofContractPayloadOverrides {
            persisted_valid_regressions: Some(vec![prov_reg]),
            ..Default::default()
        }),
    ))?;
    let oauth_res = poll_ready(run_publisher_proof_producer_contract(
        &oauth_deps,
        build_publisher_proof_producer_contract_params(
            PublisherProofProducerContractParamsOverrides {
                identifier: Some(PublisherProofIdentifier::MaintainerOauth),
                samples_per_form: Some(2),
                ..Default::default()
            },
        ),
        build_publisher_proof_contract_payload(PublisherProofContractPayloadOverrides {
            persisted_valid_regressions: Some(vec![oauth_reg]),
            ..Default::default()
        }),
    ))?;

    // Assert
    let Ok(prov_summary) = prov_res else {
        return Err("expected Ok summary for conformant Provenance member");
    };
    let Ok(oauth_summary) = oauth_res else {
        return Err("expected Ok summary for conformant MaintainerOauth member");
    };
    assert_eq!(
        prov_summary.identifier,
        PublisherProofIdentifier::Provenance
    );
    assert_eq!(prov_summary.forms_verified, 4);
    assert_eq!(prov_summary.cases_verified, 9);
    assert_eq!(
        oauth_summary.identifier,
        PublisherProofIdentifier::MaintainerOauth
    );
    assert_eq!(oauth_summary.forms_verified, 4);
    assert_eq!(oauth_summary.cases_verified, 9);
    Ok(())
} // producer_contract_passes_for_conformant_provenance_and_oauth_members
