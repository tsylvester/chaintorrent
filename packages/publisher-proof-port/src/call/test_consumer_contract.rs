//! Unit tests covering every branch of [`super::run_publisher_proof_consumer_contract`].

use std::collections::BTreeMap;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    PublisherProofDeclarationError, PublisherProofEvidenceFormDescriptor, PublisherProofIdentifier,
    PublisherProofMemberDeclarationConstructorParamsOverrides, PublisherProofPurpose,
    PublisherProofVerdictFormDescriptor, SigstoreTransparencyPolicy,
    build_publisher_proof_evidence_product_from_secret, build_publisher_proof_member_declaration,
};
use crate::error::PublisherProofDisposition;

use super::interface::PublisherProofCallDeps;
use super::interface_contract::{
    PublisherProofContractCheck, PublisherProofContractDeps, PublisherProofContractError,
};
use super::mock::{
    PublisherProofConsumerContractParamsOverrides, PublisherProofContractPayloadOverrides,
    build_publisher_proof_consumer_contract_params, build_publisher_proof_contract_payload,
};
use super::run_publisher_proof_consumer_contract;
use super::test_harness::{StubPortMode, StubPublisherProofPort, deps_with_member, poll_ready};

fn make_malformed_evidence(
    form: PublisherProofEvidenceFormDescriptor,
) -> Result<crate::declaration::PublisherProofEvidenceProduct, &'static str> {
    let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 4,
        },
        secret_bytes: vec![0xFF_u8; 4],
    })
    .map_err(|_| "malformed verification secret failed construction")?;
    Ok(build_publisher_proof_evidence_product_from_secret(
        form, secret,
    ))
}

/// Covers: PC-01@v2, PC-02@v2, PC-03@v2, BRANCH-CONSUMER-CONTRACT-INVALID-SAMPLE-COUNT
/// Contract: run_publisher_proof_consumer_contract fails closed when samples_per_form == 0 or malformed_samples_per_form == 0.
/// Arrange: conformant Provenance member with zero valid sample count and zero malformed sample count.
/// Act: invoke run_publisher_proof_consumer_contract for each invalid configuration and poll to Ready.
/// Assert: returns Err(InvalidSampleCount) naming ConsumerAcceptedFormSuccess and ConsumerMalformedEncodingRefusal respectively.
#[test]
fn consumer_contract_refuses_zero_valid_or_malformed_sample_counts() -> Result<(), &'static str> {
    // Arrange
    let decl = build_publisher_proof_member_declaration(Default::default());
    let (port, _) =
        StubPublisherProofPort::handle_with_counter(decl.clone(), StubPortMode::Conformant);
    let deps = PublisherProofContractDeps {
        call_deps: deps_with_member(PublisherProofIdentifier::Provenance, decl, port),
    };
    let payload =
        build_publisher_proof_contract_payload(PublisherProofContractPayloadOverrides::default());

    // Act
    let zero_valid = poll_ready(run_publisher_proof_consumer_contract(
        &deps,
        build_publisher_proof_consumer_contract_params(
            PublisherProofConsumerContractParamsOverrides {
                samples_per_form: Some(0),
                malformed_samples_per_form: Some(1),
                ..Default::default()
            },
        ),
        payload.clone(),
    ))?;
    let zero_malformed = poll_ready(run_publisher_proof_consumer_contract(
        &deps,
        build_publisher_proof_consumer_contract_params(
            PublisherProofConsumerContractParamsOverrides {
                samples_per_form: Some(1),
                malformed_samples_per_form: Some(0),
                ..Default::default()
            },
        ),
        payload,
    ))?;

    // Assert
    assert_eq!(
        zero_valid,
        Err(PublisherProofContractError::InvalidSampleCount {
            check: PublisherProofContractCheck::ConsumerAcceptedFormSuccess,
            requested_samples: 0,
        })
    );
    assert_eq!(
        zero_malformed,
        Err(PublisherProofContractError::InvalidSampleCount {
            check: PublisherProofContractCheck::ConsumerMalformedEncodingRefusal,
            requested_samples: 0,
        })
    );
    Ok(())
} // consumer_contract_refuses_zero_valid_or_malformed_sample_counts

/// Covers: PC-01@v2, PC-02@v2, PC-03@v2, BRANCH-CONSUMER-CONTRACT-MEMBER-NOT-REGISTERED
/// Contract: run_publisher_proof_consumer_contract fails closed with MemberNotRegistered when the target identifier is absent or miskeyed.
/// Arrange: empty call_deps and miskeyed call_deps (Provenance key carrying MaintainerOauth declaration).
/// Act: invoke run_publisher_proof_consumer_contract on both deps and poll to Ready.
/// Assert: both return Err(MemberNotRegistered { identifier: Provenance }).
#[test]
fn consumer_contract_refuses_missing_or_miskeyed_member() -> Result<(), &'static str> {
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
    let params = build_publisher_proof_consumer_contract_params(
        PublisherProofConsumerContractParamsOverrides {
            samples_per_form: Some(1),
            malformed_samples_per_form: Some(1),
            ..Default::default()
        },
    );
    let payload =
        build_publisher_proof_contract_payload(PublisherProofContractPayloadOverrides::default());

    // Act
    let missing_res = poll_ready(run_publisher_proof_consumer_contract(
        &empty_deps,
        params,
        payload.clone(),
    ))?;
    let miskeyed_res = poll_ready(run_publisher_proof_consumer_contract(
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
} // consumer_contract_refuses_missing_or_miskeyed_member

/// Covers: PC-01@v2, PC-02@v2, PC-03@v2, BRANCH-CONSUMER-CONTRACT-ACCEPTED-OR-BOUND-REJECTED
/// Contract: run_publisher_proof_consumer_contract halts with AcceptedFormRejected or VerdictDecodeFailed when an accepted-form sample fails call_publisher_proof or verdict decode_receipt.
/// Arrange: one Provenance member returning PreEffectFailure and another returning CorruptVerdictBytes.
/// Act: invoke run_publisher_proof_consumer_contract on both and poll to Ready.
/// Assert: first returns AcceptedFormRejected and second returns VerdictDecodeFailed under ConsumerAcceptedFormSuccess.
#[test]
fn consumer_contract_halts_when_accepted_sample_is_rejected_or_corrupt() -> Result<(), &'static str>
{
    // Arrange
    let decl = build_publisher_proof_member_declaration(Default::default());
    let (err_port, _) = StubPublisherProofPort::handle_with_counter(
        decl.clone(),
        StubPortMode::OpaqueMemberError(PublisherProofDisposition::PreEffectFailure),
    );
    let (corrupt_port, _) = StubPublisherProofPort::handle_with_counter(
        decl.clone(),
        StubPortMode::CorruptVerdictBytes,
    );
    let err_deps = PublisherProofContractDeps {
        call_deps: deps_with_member(PublisherProofIdentifier::Provenance, decl.clone(), err_port),
    };
    let corrupt_deps = PublisherProofContractDeps {
        call_deps: deps_with_member(PublisherProofIdentifier::Provenance, decl, corrupt_port),
    };
    let params = build_publisher_proof_consumer_contract_params(
        PublisherProofConsumerContractParamsOverrides {
            samples_per_form: Some(1),
            malformed_samples_per_form: Some(1),
            ..Default::default()
        },
    );
    let payload =
        build_publisher_proof_contract_payload(PublisherProofContractPayloadOverrides::default());

    // Act
    let err_res = poll_ready(run_publisher_proof_consumer_contract(
        &err_deps,
        params,
        payload.clone(),
    ))?;
    let corrupt_res = poll_ready(run_publisher_proof_consumer_contract(
        &corrupt_deps,
        params,
        payload,
    ))?;

    // Assert
    let first_ev_form = PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
        purpose: PublisherProofPurpose::ExplicitPublishing,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
    };
    assert_eq!(
        err_res,
        Err(PublisherProofContractError::AcceptedFormRejected {
            check: PublisherProofContractCheck::ConsumerAcceptedFormSuccess,
            evidence_form: first_ev_form,
            disposition: PublisherProofDisposition::PreEffectFailure,
        })
    );
    assert_eq!(
        corrupt_res,
        Err(PublisherProofContractError::VerdictDecodeFailed {
            check: PublisherProofContractCheck::ConsumerAcceptedFormSuccess,
            expected_form: PublisherProofVerdictFormDescriptor::Provenance {
                purpose: PublisherProofPurpose::ExplicitPublishing,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
            },
            error: PublisherProofDeclarationError::UnsupportedEncodingVersion { wire_code: 0xFF },
        })
    );
    Ok(())
} // consumer_contract_halts_when_accepted_sample_is_rejected_or_corrupt

/// Covers: PC-01@v2, PC-02@v2, PC-03@v2, BRANCH-CONSUMER-CONTRACT-UNACCEPTED-OR-OUT-OF-BOUND-ADMITTED
/// Contract: run_publisher_proof_consumer_contract halts with UnacceptedFormAdmitted when direct IPublisherProofPort::verify_proof fails open on an unaccepted evidence form.
/// Arrange: Provenance member with FailOpenOnAllInputs mode (passes valid calls, fails open on direct port unaccepted calls).
/// Act: invoke run_publisher_proof_consumer_contract and poll to Ready.
/// Assert: returns Err(UnacceptedFormAdmitted { check: ConsumerUnacceptedFormRefusal, evidence_form }).
#[test]
fn consumer_contract_halts_when_direct_port_admits_unaccepted_form() -> Result<(), &'static str> {
    // Arrange
    let decl = build_publisher_proof_member_declaration(Default::default());
    let (port, _) = StubPublisherProofPort::handle_with_counter(
        decl.clone(),
        StubPortMode::FailOpenOnAllInputs,
    );
    let deps = PublisherProofContractDeps {
        call_deps: deps_with_member(PublisherProofIdentifier::Provenance, decl, port),
    };
    let params = build_publisher_proof_consumer_contract_params(
        PublisherProofConsumerContractParamsOverrides {
            samples_per_form: Some(1),
            malformed_samples_per_form: Some(1),
            ..Default::default()
        },
    );
    let payload =
        build_publisher_proof_contract_payload(PublisherProofContractPayloadOverrides::default());

    // Act
    let outcome = poll_ready(run_publisher_proof_consumer_contract(
        &deps, params, payload,
    ))?;

    // Assert
    assert_eq!(
        outcome,
        Err(PublisherProofContractError::UnacceptedFormAdmitted {
            check: PublisherProofContractCheck::ConsumerUnacceptedFormRefusal,
            evidence_form: PublisherProofEvidenceFormDescriptor::NpmMaintainerOauth {
                purpose: PublisherProofPurpose::ExplicitPublishing,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
        })
    );
    Ok(())
} // consumer_contract_halts_when_direct_port_admits_unaccepted_form

/// Covers: PC-01@v2, PC-02@v2, PC-03@v2, BRANCH-CONSUMER-CONTRACT-MALFORMED-ADMITTED
/// Contract: run_publisher_proof_consumer_contract halts with MalformedEvidenceAdmitted when a persisted or generated malformed evidence sample under an accepted form returns Ok from call_publisher_proof.
/// Arrange: a local port that enforces acceptance on unaccepted/out-of-bound calls yet skips evidence decode_receipt and returns Ok on malformed evidence.
/// Act: invoke run_publisher_proof_consumer_contract with a persisted malformed regression and poll to Ready.
/// Assert: returns Err(MalformedEvidenceAdmitted { check: ConsumerMalformedEncodingRefusal, evidence_form }).
#[test]
fn consumer_contract_halts_when_malformed_evidence_is_admitted() -> Result<(), &'static str> {
    use std::sync::Arc;

    use crate::acceptance::{
        PublisherProofAcceptanceDeps, PublisherProofAcceptanceParams,
        PublisherProofAcceptancePayload, admit_publisher_proof_composition,
    };
    use crate::declaration::{
        PublisherProofVerdictConstructorParamsOverrides, build_publisher_proof_verdict_product,
    };
    use crate::error::{
        PublisherProofError, PublisherProofRefusalDetail, PublisherProofRefusalErrorParams,
    };
    use crate::port::{
        IPublisherProofPort, PublisherProofPortFuture, PublisherProofPortParams,
        PublisherProofPortPayload,
    };

    struct SkipDecodePort {
        declaration: crate::declaration::PublisherProofMemberDeclaration,
    }

    impl IPublisherProofPort for SkipDecodePort {
        fn verify_proof<'a>(
            &'a self,
            params: PublisherProofPortParams,
            payload: PublisherProofPortPayload,
        ) -> PublisherProofPortFuture<'a> {
            let decl = self.declaration.clone();
            Box::pin(async move {
                let accepted = admit_publisher_proof_composition(
                    &PublisherProofAcceptanceDeps {},
                    PublisherProofAcceptanceParams {
                        declaration: decl,
                        plan_params: params.plan_params,
                    },
                    PublisherProofAcceptancePayload {
                        evidence_form: payload.evidence.form_descriptor(),
                    },
                )
                .map_err(|_| {
                    PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams {
                        disposition: PublisherProofDisposition::ValueRefusal,
                        member_identifier: Some(PublisherProofIdentifier::Provenance),
                        detail: PublisherProofRefusalDetail::UnselectedIdentifier {
                            identifier: PublisherProofIdentifier::Provenance,
                        },
                    })
                })?;
                Ok(build_publisher_proof_verdict_product(
                    PublisherProofVerdictConstructorParamsOverrides {
                        form_descriptor: Some(accepted.verdict_form),
                        view: None,
                    },
                ))
            })
        }
    }

    // Arrange
    let decl = build_publisher_proof_member_declaration(Default::default());
    let port: super::interface::PublisherProofPortHandle = Arc::new(SkipDecodePort {
        declaration: decl.clone(),
    });
    let deps = PublisherProofContractDeps {
        call_deps: deps_with_member(PublisherProofIdentifier::Provenance, decl, port),
    };
    let bad_form = PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
        purpose: PublisherProofPurpose::EscrowClaim,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
    };
    let bad_regression = make_malformed_evidence(bad_form)?;
    let params = build_publisher_proof_consumer_contract_params(
        PublisherProofConsumerContractParamsOverrides {
            samples_per_form: Some(1),
            malformed_samples_per_form: Some(1),
            ..Default::default()
        },
    );
    let payload = build_publisher_proof_contract_payload(PublisherProofContractPayloadOverrides {
        persisted_malformed_regressions: Some(vec![bad_regression]),
        ..Default::default()
    });

    // Act
    let outcome = poll_ready(run_publisher_proof_consumer_contract(
        &deps, params, payload,
    ))?;

    // Assert
    assert_eq!(
        outcome,
        Err(PublisherProofContractError::MalformedEvidenceAdmitted {
            check: PublisherProofContractCheck::ConsumerMalformedEncodingRefusal,
            evidence_form: bad_form,
        })
    );
    Ok(())
} // consumer_contract_halts_when_malformed_evidence_is_admitted

/// Covers: PC-01@v2, PC-02@v2, PC-03@v2, BRANCH-CONSUMER-CONTRACT-UNEXPECTED-DISPOSITION
/// Contract: run_publisher_proof_consumer_contract halts with UnexpectedRefusalDisposition when a refusal returns a disposition other than ValueRefusal.
/// Arrange: Provenance member returning PreEffectFailure instead of ValueRefusal on refused inputs.
/// Act: invoke run_publisher_proof_consumer_contract and poll to Ready.
/// Assert: returns Err(UnexpectedRefusalDisposition) expecting ValueRefusal and observing PreEffectFailure.
#[test]
fn consumer_contract_halts_on_non_value_refusal_disposition() -> Result<(), &'static str> {
    // Arrange
    let decl = build_publisher_proof_member_declaration(Default::default());
    let (port, _) = StubPublisherProofPort::handle_with_counter(
        decl.clone(),
        StubPortMode::WrongRefusalDisposition(PublisherProofDisposition::PreEffectFailure),
    );
    let deps = PublisherProofContractDeps {
        call_deps: deps_with_member(PublisherProofIdentifier::Provenance, decl, port),
    };
    let params = build_publisher_proof_consumer_contract_params(
        PublisherProofConsumerContractParamsOverrides {
            samples_per_form: Some(1),
            malformed_samples_per_form: Some(1),
            ..Default::default()
        },
    );
    let payload =
        build_publisher_proof_contract_payload(PublisherProofContractPayloadOverrides::default());

    // Act
    let outcome = poll_ready(run_publisher_proof_consumer_contract(
        &deps, params, payload,
    ))?;

    // Assert
    assert_eq!(
        outcome,
        Err(PublisherProofContractError::UnexpectedRefusalDisposition {
            check: PublisherProofContractCheck::ConsumerUnacceptedFormRefusal,
            evidence_form: PublisherProofEvidenceFormDescriptor::NpmMaintainerOauth {
                purpose: PublisherProofPurpose::ExplicitPublishing,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
            expected_disposition: PublisherProofDisposition::ValueRefusal,
            actual_disposition: PublisherProofDisposition::PreEffectFailure,
        })
    );
    Ok(())
} // consumer_contract_halts_on_non_value_refusal_disposition

/// Covers: PC-01@v2, PC-02@v2, PC-03@v2, BRANCH-CONSUMER-CONTRACT-PASS
/// Contract: run_publisher_proof_consumer_contract passes across all accepted forms, declared bounds, out-of-bound refusals, unaccepted-form/strength/posture/principal refusals, and persisted + generated malformed evidence for both Provenance and MaintainerOauth members.
/// Arrange: conformant Provenance and MaintainerOauth members with persisted malformed regressions and 2 valid + 2 malformed samples per form.
/// Act: invoke run_publisher_proof_consumer_contract for both members and poll to Ready.
/// Assert: both return Ok with forms_verified == 4 and non-zero cases_verified covering every check bucket.
#[test]
fn consumer_contract_passes_for_conformant_provenance_and_oauth_members() -> Result<(), &'static str>
{
    // Arrange
    let prov_decl = build_publisher_proof_member_declaration(Default::default());
    let (prov_port, _) =
        StubPublisherProofPort::handle_with_counter(prov_decl.clone(), StubPortMode::Conformant);
    let prov_deps = PublisherProofContractDeps {
        call_deps: deps_with_member(PublisherProofIdentifier::Provenance, prov_decl, prov_port),
    };
    let prov_bad =
        make_malformed_evidence(PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
            purpose: PublisherProofPurpose::ExplicitPublishing,
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
        })?;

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
    let oauth_bad =
        make_malformed_evidence(PublisherProofEvidenceFormDescriptor::NpmMaintainerOauth {
            purpose: PublisherProofPurpose::EscrowClaim,
            principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        })?;

    // Act
    let prov_res = poll_ready(run_publisher_proof_consumer_contract(
        &prov_deps,
        build_publisher_proof_consumer_contract_params(
            PublisherProofConsumerContractParamsOverrides {
                identifier: Some(PublisherProofIdentifier::Provenance),
                samples_per_form: Some(2),
                malformed_samples_per_form: Some(2),
                ..Default::default()
            },
        ),
        build_publisher_proof_contract_payload(PublisherProofContractPayloadOverrides {
            persisted_malformed_regressions: Some(vec![prov_bad]),
            ..Default::default()
        }),
    ))?;
    let oauth_res = poll_ready(run_publisher_proof_consumer_contract(
        &oauth_deps,
        build_publisher_proof_consumer_contract_params(
            PublisherProofConsumerContractParamsOverrides {
                identifier: Some(PublisherProofIdentifier::MaintainerOauth),
                samples_per_form: Some(2),
                malformed_samples_per_form: Some(2),
                ..Default::default()
            },
        ),
        build_publisher_proof_contract_payload(PublisherProofContractPayloadOverrides {
            persisted_malformed_regressions: Some(vec![oauth_bad]),
            ..Default::default()
        }),
    ))?;

    // Assert
    let Ok(prov_summary) = prov_res else {
        return Err("expected Ok summary for conformant Provenance consumer contract");
    };
    let Ok(oauth_summary) = oauth_res else {
        return Err("expected Ok summary for conformant MaintainerOauth consumer contract");
    };
    assert_eq!(
        prov_summary.identifier,
        PublisherProofIdentifier::Provenance
    );
    assert_eq!(prov_summary.forms_verified, 4);
    assert!(prov_summary.cases_verified >= 30);
    assert_eq!(
        oauth_summary.identifier,
        PublisherProofIdentifier::MaintainerOauth
    );
    assert_eq!(oauth_summary.forms_verified, 4);
    assert!(oauth_summary.cases_verified >= 32);
    Ok(())
} // consumer_contract_passes_for_conformant_provenance_and_oauth_members
