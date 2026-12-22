//! Port-contract verification checks for diagnostic secret leakage, verdict invariants, strength/posture enforcement, outer-edge scenarios, unselected identifiers, and cancel-safe drop in [`super`].

use std::collections::BTreeMap;
use std::fmt::Write as _;

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use protocol_products::intent_and_voucher_forms::ClaimProofClassIdentifier;

use crate::call::{
    PublisherProofCallDeps, PublisherProofCallParams, PublisherProofCallPayload,
    PublisherProofRegisteredMember, call_publisher_proof,
};
use crate::declaration::{
    MIN_PROOF_VALIDITY_WINDOW_SECONDS, PackageProvenanceAvailability,
    PublisherProofEvidenceConstructorParamsOverrides, PublisherProofEvidenceFormDescriptor,
    PublisherProofEvidenceReceiptParams, PublisherProofEvidenceView, PublisherProofIdentifier,
    PublisherProofPlanParams, PublisherProofPlanParamsConstructorParams, PublisherProofPurpose,
    PublisherProofVerdictFormDescriptor, PublisherProofVerdictView, SigstoreTransparencyPolicy,
    build_publisher_proof_evidence_product,
};
use crate::error::{PublisherProofDisposition, PublisherProofError, PublisherProofRefusalDetail};
use crate::port::{PublisherProofPortParams, PublisherProofPortPayload};

use super::interface::{
    MIN_DIAGNOSTIC_LEAK_CHECK_TOKEN_BYTES, PublisherProofOuterEdgeScenario,
    PublisherProofPortContractCheck,
};
use super::interface_contract::{
    PublisherProofOuterEdgePortRegistry, PublisherProofPortContractError,
    PublisherProofPortContractValidCase,
};

pub(super) fn extract_oauth_token_bytes(evidence_view: &PublisherProofEvidenceView) -> &[u8] {
    match evidence_view {
        PublisherProofEvidenceView::SigstoreProvenance(view) => {
            view.github_oauth_token.expose_secret_bytes()
        }
        PublisherProofEvidenceView::MaintainerOauth(view) => {
            view.maintainer_oauth_token.expose_secret_bytes()
        }
    }
}

fn contains_token_leak(diagnostic: &str, token_bytes: &[u8]) -> bool {
    if token_bytes.len() < MIN_DIAGNOSTIC_LEAK_CHECK_TOKEN_BYTES {
        return false;
    }
    if let Ok(utf8) = std::str::from_utf8(token_bytes)
        && diagnostic.contains(utf8)
    {
        return true;
    }
    let mut lower_hex = String::with_capacity(token_bytes.len().saturating_mul(2));
    for &byte in token_bytes {
        let _ = write!(&mut lower_hex, "{byte:02x}");
    }
    diagnostic.contains(&lower_hex)
}

pub(super) fn assert_no_diagnostic_leak(
    check: PublisherProofPortContractCheck,
    diagnostic: &str,
    token_bytes: &[u8],
) -> Result<(), PublisherProofPortContractError> {
    if contains_token_leak(diagnostic, token_bytes) {
        return Err(PublisherProofPortContractError::SecretMaterialLeakedInDiagnostics { check });
    }
    Ok(())
}

pub(super) fn assert_error_no_leak(
    check: PublisherProofPortContractCheck,
    error: &PublisherProofError,
    token_bytes: &[u8],
) -> Result<(), PublisherProofPortContractError> {
    assert_no_diagnostic_leak(check, &format!("{error}"), token_bytes)?;
    assert_no_diagnostic_leak(check, &format!("{error:?}"), token_bytes)?;
    Ok(())
}

pub(super) fn verify_verdict_invariants(
    check: PublisherProofPortContractCheck,
    expected_form: PublisherProofVerdictFormDescriptor,
    effective_max_window_seconds: u64,
    expected_min_covered_versions: u32,
    evidence_view: &PublisherProofEvidenceView,
    verdict_view: &PublisherProofVerdictView,
) -> Result<(), PublisherProofPortContractError> {
    let violation = Err(PublisherProofPortContractError::VerdictInvariantViolation {
        check,
        expected_form,
    });
    match (evidence_view, verdict_view) {
        (
            PublisherProofEvidenceView::SigstoreProvenance(ev),
            PublisherProofVerdictView::Provenance(verdict),
        ) => {
            let Some(span) = verdict
                .expires_at_unix_seconds
                .checked_sub(verdict.verified_at_unix_seconds)
            else {
                return violation;
            };
            let matches = verdict.purpose == ev.purpose
                && verdict.authority_posture == ev.purpose.required_authority_posture()
                && verdict.proof_class == expected_form.proof_class()
                && verdict.claimant_principal == ev.claimant_principal
                && verdict.package_namespace == ev.package_namespace
                && verdict.package_name == ev.package_name
                && verdict.upstream_attestation_presence == ev.upstream_attestation_presence
                && verdict.covered_version_count >= expected_min_covered_versions
                && span >= MIN_PROOF_VALIDITY_WINDOW_SECONDS
                && span <= effective_max_window_seconds;
            if matches { Ok(()) } else { violation }
        }
        (
            PublisherProofEvidenceView::MaintainerOauth(ev),
            PublisherProofVerdictView::MaintainerOauth(verdict),
        ) => {
            let Some(span) = verdict
                .expires_at_unix_seconds
                .checked_sub(verdict.verified_at_unix_seconds)
            else {
                return violation;
            };
            let matches = verdict.purpose == ev.purpose
                && verdict.authority_posture == ev.purpose.required_authority_posture()
                && verdict.proof_class == expected_form.proof_class()
                && verdict.claimant_principal == ev.claimant_principal
                && verdict.package_namespace == ev.package_namespace
                && verdict.package_name == ev.package_name
                && verdict.upstream_attestation_presence == ev.upstream_attestation_presence
                && verdict.covered_version_count >= expected_min_covered_versions
                && span >= MIN_PROOF_VALIDITY_WINDOW_SECONDS
                && span <= effective_max_window_seconds;
            if matches { Ok(()) } else { violation }
        }
        (
            PublisherProofEvidenceView::SigstoreProvenance(_),
            PublisherProofVerdictView::MaintainerOauth(_),
        )
        | (
            PublisherProofEvidenceView::MaintainerOauth(_),
            PublisherProofVerdictView::Provenance(_),
        ) => violation,
    }
}

async fn assert_call_and_port_value_refusal(
    call_deps: &PublisherProofCallDeps,
    registered: &PublisherProofRegisteredMember,
    identifier: PublisherProofIdentifier,
    check: PublisherProofPortContractCheck,
    plan_params: PublisherProofPlanParams,
    payload: PublisherProofCallPayload,
    token_bytes: &[u8],
) -> Result<(), PublisherProofPortContractError> {
    let evidence_form = payload.evidence.form_descriptor();
    match call_publisher_proof(
        call_deps,
        PublisherProofCallParams {
            identifier,
            plan_params,
        },
        payload.clone(),
    )
    .await
    {
        Ok(_) => {
            return Err(PublisherProofPortContractError::InvalidCaseAdmitted {
                check,
                evidence_form,
            });
        }
        Err(error) => {
            assert_error_no_leak(check, &error, token_bytes)?;
            if error.disposition() != PublisherProofDisposition::ValueRefusal {
                return Err(
                    PublisherProofPortContractError::UnexpectedFailureDisposition {
                        check,
                        expected_disposition: PublisherProofDisposition::ValueRefusal,
                        actual_disposition: error.disposition(),
                    },
                );
            }
        }
    }

    match registered
        .port
        .verify_proof(
            PublisherProofPortParams { plan_params },
            PublisherProofPortPayload {
                idempotency_key: payload.idempotency_key,
                evidence: payload.evidence,
            },
        )
        .await
    {
        Ok(_) => Err(PublisherProofPortContractError::InvalidCaseAdmitted {
            check,
            evidence_form,
        }),
        Err(error) => {
            assert_error_no_leak(check, &error, token_bytes)?;
            if error.disposition() != PublisherProofDisposition::ValueRefusal {
                return Err(
                    PublisherProofPortContractError::UnexpectedFailureDisposition {
                        check,
                        expected_disposition: PublisherProofDisposition::ValueRefusal,
                        actual_disposition: error.disposition(),
                    },
                );
            }
            Ok(())
        }
    }
}

fn opposite_purpose(purpose: PublisherProofPurpose) -> PublisherProofPurpose {
    match purpose {
        PublisherProofPurpose::ExplicitPublishing => PublisherProofPurpose::EscrowClaim,
        PublisherProofPurpose::EscrowClaim => PublisherProofPurpose::ExplicitPublishing,
    }
}

fn sibling_identifier(identifier: PublisherProofIdentifier) -> PublisherProofIdentifier {
    match identifier {
        PublisherProofIdentifier::Provenance => PublisherProofIdentifier::MaintainerOauth,
        PublisherProofIdentifier::MaintainerOauth => PublisherProofIdentifier::Provenance,
    }
}

pub(super) async fn check_strength_and_posture(
    call_deps: &PublisherProofCallDeps,
    registered: &PublisherProofRegisteredMember,
    identifier: PublisherProofIdentifier,
    idempotency_key: ExecutionStageIdempotencyKey,
    valid_cases: &[PublisherProofPortContractValidCase],
    first_token_bytes: &[u8],
) -> Result<(), PublisherProofPortContractError> {
    let first = &valid_cases[0];
    let strength_check = PublisherProofPortContractCheck::StrengthAndAvailabilityEnforcement;

    let cross_class_form = match identifier {
        PublisherProofIdentifier::Provenance => {
            PublisherProofEvidenceFormDescriptor::NpmMaintainerOauth {
                purpose: first.plan_params.proof_purpose(),
                principal_form: first.plan_params.principal_form(),
            }
        }
        PublisherProofIdentifier::MaintainerOauth => {
            PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
                purpose: first.plan_params.proof_purpose(),
                principal_form: first.plan_params.principal_form(),
                transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
            }
        }
    };
    let cross_class_evidence =
        build_publisher_proof_evidence_product(PublisherProofEvidenceConstructorParamsOverrides {
            form_descriptor: Some(cross_class_form),
            view: None,
        });
    let cross_class_decoded = cross_class_evidence
        .decode_receipt(PublisherProofEvidenceReceiptParams {
            accepted_form: cross_class_form,
        })
        .ok();
    let cross_class_token_bytes = cross_class_decoded
        .as_ref()
        .map_or(&[][..], extract_oauth_token_bytes);
    assert_call_and_port_value_refusal(
        call_deps,
        registered,
        identifier,
        strength_check,
        first.plan_params,
        PublisherProofCallPayload {
            idempotency_key,
            evidence: cross_class_evidence,
        },
        cross_class_token_bytes,
    )
    .await?;

    if identifier == PublisherProofIdentifier::MaintainerOauth {
        if let Ok(available_plan) =
            PublisherProofPlanParams::try_new(PublisherProofPlanParamsConstructorParams {
                proof_purpose: first.plan_params.proof_purpose(),
                authority_posture: first.plan_params.authority_posture(),
                principal_form: first.plan_params.principal_form(),
                provenance_availability: PackageProvenanceAvailability::Available,
                minimum_proof_class: first.plan_params.minimum_proof_class(),
                max_proof_validity_window_seconds: first
                    .plan_params
                    .max_proof_validity_window_seconds(),
            })
        {
            assert_call_and_port_value_refusal(
                call_deps,
                registered,
                identifier,
                strength_check,
                available_plan,
                PublisherProofCallPayload {
                    idempotency_key,
                    evidence: first.evidence.clone(),
                },
                first_token_bytes,
            )
            .await?;
        }
        if let Ok(stronger_plan) =
            PublisherProofPlanParams::try_new(PublisherProofPlanParamsConstructorParams {
                proof_purpose: first.plan_params.proof_purpose(),
                authority_posture: first.plan_params.authority_posture(),
                principal_form: first.plan_params.principal_form(),
                provenance_availability: first.plan_params.provenance_availability(),
                minimum_proof_class: ClaimProofClassIdentifier::Provenance,
                max_proof_validity_window_seconds: first
                    .plan_params
                    .max_proof_validity_window_seconds(),
            })
        {
            assert_call_and_port_value_refusal(
                call_deps,
                registered,
                identifier,
                strength_check,
                stronger_plan,
                PublisherProofCallPayload {
                    idempotency_key,
                    evidence: first.evidence.clone(),
                },
                first_token_bytes,
            )
            .await?;
        }
    }

    let posture_check = PublisherProofPortContractCheck::AuthorityPostureSeparation;
    for case in valid_cases {
        let flipped_purpose = opposite_purpose(case.plan_params.proof_purpose());
        if let Ok(flipped_plan) =
            PublisherProofPlanParams::try_new(PublisherProofPlanParamsConstructorParams {
                proof_purpose: flipped_purpose,
                authority_posture: flipped_purpose.required_authority_posture(),
                principal_form: case.plan_params.principal_form(),
                provenance_availability: case.plan_params.provenance_availability(),
                minimum_proof_class: case.plan_params.minimum_proof_class(),
                max_proof_validity_window_seconds: case
                    .plan_params
                    .max_proof_validity_window_seconds(),
            })
        {
            let case_decoded = case
                .evidence
                .decode_receipt(PublisherProofEvidenceReceiptParams {
                    accepted_form: case.evidence.form_descriptor(),
                })
                .ok();
            let case_token_bytes = case_decoded
                .as_ref()
                .map_or(&[][..], extract_oauth_token_bytes);
            assert_call_and_port_value_refusal(
                call_deps,
                registered,
                identifier,
                posture_check,
                flipped_plan,
                PublisherProofCallPayload {
                    idempotency_key,
                    evidence: case.evidence.clone(),
                },
                case_token_bytes,
            )
            .await?;
        }
    }
    Ok(())
}

pub(super) async fn check_outer_edge_scenarios(
    outer_edge_ports: &PublisherProofOuterEdgePortRegistry,
    idempotency_key: ExecutionStageIdempotencyKey,
    first_valid: &PublisherProofPortContractValidCase,
    first_token_bytes: &[u8],
) -> Result<usize, PublisherProofPortContractError> {
    let check = PublisherProofPortContractCheck::OuterEdgeScenarioHandling;
    let evidence_form = first_valid.evidence.form_descriptor();
    let mut verified = 0_usize;

    for scenario in PublisherProofOuterEdgeScenario::ALL {
        let Some(port) = outer_edge_ports.get(&scenario) else {
            return Err(PublisherProofPortContractError::MissingOuterEdgeScenarioPort { scenario });
        };
        let expected_disposition = scenario.expected_disposition();
        match port
            .verify_proof(
                PublisherProofPortParams {
                    plan_params: first_valid.plan_params,
                },
                PublisherProofPortPayload {
                    idempotency_key,
                    evidence: first_valid.evidence.clone(),
                },
            )
            .await
        {
            Ok(_) => {
                return Err(PublisherProofPortContractError::InvalidCaseAdmitted {
                    check,
                    evidence_form,
                });
            }
            Err(error) => {
                assert_error_no_leak(check, &error, first_token_bytes)?;
                if error.disposition() != expected_disposition {
                    return Err(
                        PublisherProofPortContractError::UnexpectedFailureDisposition {
                            check,
                            expected_disposition,
                            actual_disposition: error.disposition(),
                        },
                    );
                }
                if error.member_source().is_none() {
                    return Err(PublisherProofPortContractError::MissingOpaqueMemberSource {
                        scenario,
                    });
                }
            }
        }
        verified = verified.saturating_add(1);
    }

    Ok(verified)
}

pub(super) async fn check_unselected_and_cancel_drop(
    registered: &PublisherProofRegisteredMember,
    identifier: PublisherProofIdentifier,
    idempotency_key: ExecutionStageIdempotencyKey,
    first_valid: &PublisherProofPortContractValidCase,
    first_token_bytes: &[u8],
) -> Result<(), PublisherProofPortContractError> {
    let unselected_check = PublisherProofPortContractCheck::UnselectedIdentifierRefusal;
    let evidence_form = first_valid.evidence.form_descriptor();
    let sibling = sibling_identifier(identifier);
    let single_member_deps = PublisherProofCallDeps {
        members: BTreeMap::from([(identifier, registered.clone())]),
    };
    match call_publisher_proof(
        &single_member_deps,
        PublisherProofCallParams {
            identifier: sibling,
            plan_params: first_valid.plan_params,
        },
        PublisherProofCallPayload {
            idempotency_key,
            evidence: first_valid.evidence.clone(),
        },
    )
    .await
    {
        Ok(_) => {
            return Err(PublisherProofPortContractError::InvalidCaseAdmitted {
                check: unselected_check,
                evidence_form,
            });
        }
        Err(error) => {
            assert_error_no_leak(unselected_check, &error, first_token_bytes)?;
            if error.disposition() != PublisherProofDisposition::ValueRefusal {
                return Err(
                    PublisherProofPortContractError::UnexpectedFailureDisposition {
                        check: unselected_check,
                        expected_disposition: PublisherProofDisposition::ValueRefusal,
                        actual_disposition: error.disposition(),
                    },
                );
            }
            let expected_detail = PublisherProofRefusalDetail::UnselectedIdentifier {
                identifier: sibling,
            };
            if error.refusal_detail() != Some(&expected_detail) {
                return Err(PublisherProofPortContractError::UnexpectedRefusalDetail {
                    check: unselected_check,
                });
            }
        }
    }

    let cancel_check = PublisherProofPortContractCheck::CancelSafeDrop;
    let unpolled = registered.port.verify_proof(
        PublisherProofPortParams {
            plan_params: first_valid.plan_params,
        },
        PublisherProofPortPayload {
            idempotency_key,
            evidence: first_valid.evidence.clone(),
        },
    );
    drop(unpolled);

    if let Err(error) = registered
        .port
        .verify_proof(
            PublisherProofPortParams {
                plan_params: first_valid.plan_params,
            },
            PublisherProofPortPayload {
                idempotency_key,
                evidence: first_valid.evidence.clone(),
            },
        )
        .await
    {
        assert_error_no_leak(cancel_check, &error, first_token_bytes)?;
        return Err(PublisherProofPortContractError::ValidCaseRejected {
            check: cancel_check,
            evidence_form,
            disposition: error.disposition(),
        });
    }

    Ok(())
}
