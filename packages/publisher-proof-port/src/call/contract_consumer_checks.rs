//! Accepted-form, unaccepted/policy refusal, out-of-bound, and malformed-encoding verification helpers for [`super::contract_consumer`].

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::ClaimProofClassIdentifier;

use crate::acceptance::{
    PublisherProofAcceptanceDeps, PublisherProofAcceptanceParams, PublisherProofAcceptancePayload,
    admit_publisher_proof_composition,
};
use crate::declaration::{
    ALL_EVIDENCE_FORM_DESCRIPTORS, MAX_PROOF_VALIDITY_WINDOW_SECONDS,
    MIN_PROOF_VALIDITY_WINDOW_SECONDS, PackageProvenanceAvailability,
    PublisherProofEvidenceConstructorParamsOverrides, PublisherProofEvidenceFormDescriptor,
    PublisherProofEvidenceProduct, PublisherProofIdentifier, PublisherProofMemberDeclaration,
    PublisherProofPlanParams, PublisherProofPlanParamsConstructorParams, PublisherProofPurpose,
    PublisherProofVerdictReceiptParams, build_publisher_proof_evidence_product,
};
use crate::error::PublisherProofDisposition;
use crate::port::{PublisherProofPortParams, PublisherProofPortPayload};

use super::contract_types::{default_provenance_availability_for, plan_params_for_form};
use super::dispatch::call_publisher_proof;
use super::interface::{
    PublisherProofCallDeps, PublisherProofCallParams, PublisherProofCallPayload,
    PublisherProofPortHandle,
};
use super::interface_contract::{PublisherProofContractCheck, PublisherProofContractError};

fn flip_purpose(purpose: PublisherProofPurpose) -> PublisherProofPurpose {
    match purpose {
        PublisherProofPurpose::ExplicitPublishing => PublisherProofPurpose::EscrowClaim,
        PublisherProofPurpose::EscrowClaim => PublisherProofPurpose::ExplicitPublishing,
    }
}

fn flip_principal_form(form: PrincipalIdFormDescriptor) -> PrincipalIdFormDescriptor {
    match form {
        PrincipalIdFormDescriptor::EvmBytes20 => PrincipalIdFormDescriptor::ProtocolBytes64,
        PrincipalIdFormDescriptor::ProtocolBytes64 => PrincipalIdFormDescriptor::EvmBytes20,
    }
}

pub(super) async fn verify_accepted_consumer_sample(
    call_deps: &PublisherProofCallDeps,
    declaration: &PublisherProofMemberDeclaration,
    check: PublisherProofContractCheck,
    params: PublisherProofCallParams,
    payload: PublisherProofCallPayload,
) -> Result<(), PublisherProofContractError> {
    let evidence_form = payload.evidence.form_descriptor();
    let accepted = admit_publisher_proof_composition(
        &PublisherProofAcceptanceDeps {},
        PublisherProofAcceptanceParams {
            declaration: declaration.clone(),
            plan_params: params.plan_params,
        },
        PublisherProofAcceptancePayload { evidence_form },
    )
    .map_err(|_| PublisherProofContractError::AcceptedFormRejected {
        check,
        evidence_form,
        disposition: PublisherProofDisposition::ValueRefusal,
    })?;

    let verdict = call_publisher_proof(call_deps, params, payload)
        .await
        .map_err(|error| PublisherProofContractError::AcceptedFormRejected {
            check,
            evidence_form,
            disposition: error.disposition(),
        })?;

    let _ = verdict
        .decode_receipt(PublisherProofVerdictReceiptParams {
            accepted_form: accepted.verdict_form,
        })
        .map_err(|error| PublisherProofContractError::VerdictDecodeFailed {
            check,
            expected_form: accepted.verdict_form,
            error,
        })?;

    Ok(())
}

async fn assert_call_and_port_value_refusal(
    call_deps: &PublisherProofCallDeps,
    port: &PublisherProofPortHandle,
    check: PublisherProofContractCheck,
    params: PublisherProofCallParams,
    payload: PublisherProofCallPayload,
) -> Result<(), PublisherProofContractError> {
    let evidence_form = payload.evidence.form_descriptor();
    match call_publisher_proof(call_deps, params, payload.clone()).await {
        Ok(_) => {
            return Err(PublisherProofContractError::UnacceptedFormAdmitted {
                check,
                evidence_form,
            });
        }
        Err(error) => {
            if error.disposition() != PublisherProofDisposition::ValueRefusal {
                return Err(PublisherProofContractError::UnexpectedRefusalDisposition {
                    check,
                    evidence_form,
                    expected_disposition: PublisherProofDisposition::ValueRefusal,
                    actual_disposition: error.disposition(),
                });
            }
        }
    }

    match port
        .verify_proof(
            PublisherProofPortParams {
                plan_params: params.plan_params,
            },
            PublisherProofPortPayload {
                idempotency_key: payload.idempotency_key,
                evidence: payload.evidence,
            },
        )
        .await
    {
        Ok(_) => Err(PublisherProofContractError::UnacceptedFormAdmitted {
            check,
            evidence_form,
        }),
        Err(error) => {
            if error.disposition() != PublisherProofDisposition::ValueRefusal {
                return Err(PublisherProofContractError::UnexpectedRefusalDisposition {
                    check,
                    evidence_form,
                    expected_disposition: PublisherProofDisposition::ValueRefusal,
                    actual_disposition: error.disposition(),
                });
            }
            Ok(())
        }
    }
}

pub(super) async fn run_unaccepted_and_policy_refusals(
    call_deps: &PublisherProofCallDeps,
    port: &PublisherProofPortHandle,
    declaration: &PublisherProofMemberDeclaration,
    identifier: PublisherProofIdentifier,
    idempotency_key: ExecutionStageIdempotencyKey,
    base_accepted_form: PublisherProofEvidenceFormDescriptor,
) -> Result<usize, PublisherProofContractError> {
    let check = PublisherProofContractCheck::ConsumerUnacceptedFormRefusal;
    let max_window = declaration.max_supported_validity_window_seconds();
    let mut verified = 0_usize;

    for unaccepted_form in ALL_EVIDENCE_FORM_DESCRIPTORS {
        if declaration.accepts_evidence_form(unaccepted_form) {
            continue;
        }
        let plan_form = if unaccepted_form.proof_class() == declaration.identifier().proof_class() {
            unaccepted_form
        } else {
            base_accepted_form
        };
        let plan_params =
            plan_params_for_form(declaration, plan_form, max_window).map_err(|_| {
                PublisherProofContractError::UnacceptedFormAdmitted {
                    check,
                    evidence_form: unaccepted_form,
                }
            })?;
        let evidence = build_publisher_proof_evidence_product(
            PublisherProofEvidenceConstructorParamsOverrides {
                form_descriptor: Some(unaccepted_form),
                view: None,
            },
        );
        assert_call_and_port_value_refusal(
            call_deps,
            port,
            check,
            PublisherProofCallParams {
                identifier,
                plan_params,
            },
            PublisherProofCallPayload {
                idempotency_key,
                evidence,
            },
        )
        .await?;
        verified = verified.saturating_add(1);
    }

    let availability = default_provenance_availability_for(declaration);
    let min_class = declaration.identifier().proof_class();
    for &accepted_form in declaration.accepted_evidence_forms() {
        let evidence = build_publisher_proof_evidence_product(
            PublisherProofEvidenceConstructorParamsOverrides {
                form_descriptor: Some(accepted_form),
                view: None,
            },
        );

        let flipped_purpose = flip_purpose(accepted_form.purpose());
        let posture_plan =
            PublisherProofPlanParams::try_new(PublisherProofPlanParamsConstructorParams {
                proof_purpose: flipped_purpose,
                authority_posture: flipped_purpose.required_authority_posture(),
                principal_form: accepted_form.principal_form(),
                provenance_availability: availability,
                minimum_proof_class: min_class,
                max_proof_validity_window_seconds: max_window,
            })
            .map_err(|_| PublisherProofContractError::UnacceptedFormAdmitted {
                check,
                evidence_form: accepted_form,
            })?;
        assert_call_and_port_value_refusal(
            call_deps,
            port,
            check,
            PublisherProofCallParams {
                identifier,
                plan_params: posture_plan,
            },
            PublisherProofCallPayload {
                idempotency_key,
                evidence: evidence.clone(),
            },
        )
        .await?;
        verified = verified.saturating_add(1);

        let principal_plan =
            PublisherProofPlanParams::try_new(PublisherProofPlanParamsConstructorParams {
                proof_purpose: accepted_form.purpose(),
                authority_posture: accepted_form.purpose().required_authority_posture(),
                principal_form: flip_principal_form(accepted_form.principal_form()),
                provenance_availability: availability,
                minimum_proof_class: min_class,
                max_proof_validity_window_seconds: max_window,
            })
            .map_err(|_| PublisherProofContractError::UnacceptedFormAdmitted {
                check,
                evidence_form: accepted_form,
            })?;
        assert_call_and_port_value_refusal(
            call_deps,
            port,
            check,
            PublisherProofCallParams {
                identifier,
                plan_params: principal_plan,
            },
            PublisherProofCallPayload {
                idempotency_key,
                evidence,
            },
        )
        .await?;
        verified = verified.saturating_add(1);
    }

    if declaration.identifier().proof_class() == ClaimProofClassIdentifier::MaintainerOauth {
        let base_evidence = build_publisher_proof_evidence_product(
            PublisherProofEvidenceConstructorParamsOverrides {
                form_descriptor: Some(base_accepted_form),
                view: None,
            },
        );
        let below_strength_plan =
            PublisherProofPlanParams::try_new(PublisherProofPlanParamsConstructorParams {
                proof_purpose: base_accepted_form.purpose(),
                authority_posture: base_accepted_form.purpose().required_authority_posture(),
                principal_form: base_accepted_form.principal_form(),
                provenance_availability: PackageProvenanceAvailability::Absent,
                minimum_proof_class: ClaimProofClassIdentifier::Provenance,
                max_proof_validity_window_seconds: max_window,
            })
            .map_err(|_| PublisherProofContractError::UnacceptedFormAdmitted {
                check,
                evidence_form: base_accepted_form,
            })?;
        assert_call_and_port_value_refusal(
            call_deps,
            port,
            check,
            PublisherProofCallParams {
                identifier,
                plan_params: below_strength_plan,
            },
            PublisherProofCallPayload {
                idempotency_key,
                evidence: base_evidence.clone(),
            },
        )
        .await?;
        verified = verified.saturating_add(1);

        let provenance_available_plan =
            PublisherProofPlanParams::try_new(PublisherProofPlanParamsConstructorParams {
                proof_purpose: base_accepted_form.purpose(),
                authority_posture: base_accepted_form.purpose().required_authority_posture(),
                principal_form: base_accepted_form.principal_form(),
                provenance_availability: PackageProvenanceAvailability::Available,
                minimum_proof_class: ClaimProofClassIdentifier::MaintainerOauth,
                max_proof_validity_window_seconds: max_window,
            })
            .map_err(|_| PublisherProofContractError::UnacceptedFormAdmitted {
                check,
                evidence_form: base_accepted_form,
            })?;
        assert_call_and_port_value_refusal(
            call_deps,
            port,
            check,
            PublisherProofCallParams {
                identifier,
                plan_params: provenance_available_plan,
            },
            PublisherProofCallPayload {
                idempotency_key,
                evidence: base_evidence,
            },
        )
        .await?;
        verified = verified.saturating_add(1);
    }

    Ok(verified)
}

pub(super) async fn run_out_of_bound_refusals(
    call_deps: &PublisherProofCallDeps,
    port: &PublisherProofPortHandle,
    declaration: &PublisherProofMemberDeclaration,
    identifier: PublisherProofIdentifier,
    idempotency_key: ExecutionStageIdempotencyKey,
    base_accepted_form: PublisherProofEvidenceFormDescriptor,
) -> Result<usize, PublisherProofContractError> {
    let check = PublisherProofContractCheck::ConsumerOutOfBoundRefused;
    let mut verified = 0_usize;

    for invalid_window in [
        MIN_PROOF_VALIDITY_WINDOW_SECONDS.saturating_sub(1),
        MAX_PROOF_VALIDITY_WINDOW_SECONDS.saturating_add(1),
    ] {
        if plan_params_for_form(declaration, base_accepted_form, invalid_window).is_ok() {
            return Err(PublisherProofContractError::UnacceptedFormAdmitted {
                check,
                evidence_form: base_accepted_form,
            });
        }
        verified = verified.saturating_add(1);
    }

    if let Some(over_member_limit) = declaration
        .max_supported_validity_window_seconds()
        .checked_add(1)
        .filter(|&window| window <= MAX_PROOF_VALIDITY_WINDOW_SECONDS)
    {
        let over_plan = plan_params_for_form(declaration, base_accepted_form, over_member_limit)
            .map_err(|_| PublisherProofContractError::UnacceptedFormAdmitted {
                check,
                evidence_form: base_accepted_form,
            })?;
        let evidence = build_publisher_proof_evidence_product(
            PublisherProofEvidenceConstructorParamsOverrides {
                form_descriptor: Some(base_accepted_form),
                view: None,
            },
        );
        assert_call_and_port_value_refusal(
            call_deps,
            port,
            check,
            PublisherProofCallParams {
                identifier,
                plan_params: over_plan,
            },
            PublisherProofCallPayload {
                idempotency_key,
                evidence,
            },
        )
        .await?;
        verified = verified.saturating_add(1);
    }

    Ok(verified)
}

pub(super) async fn verify_malformed_evidence_case(
    call_deps: &PublisherProofCallDeps,
    declaration: &PublisherProofMemberDeclaration,
    identifier: PublisherProofIdentifier,
    idempotency_key: ExecutionStageIdempotencyKey,
    malformed: PublisherProofEvidenceProduct,
) -> Result<(), PublisherProofContractError> {
    let check = PublisherProofContractCheck::ConsumerMalformedEncodingRefusal;
    let evidence_form = malformed.form_descriptor();
    let plan_params = plan_params_for_form(
        declaration,
        evidence_form,
        declaration.max_supported_validity_window_seconds(),
    )
    .map_err(|_| PublisherProofContractError::MalformedEvidenceAdmitted {
        check,
        evidence_form,
    })?;
    match call_publisher_proof(
        call_deps,
        PublisherProofCallParams {
            identifier,
            plan_params,
        },
        PublisherProofCallPayload {
            idempotency_key,
            evidence: malformed,
        },
    )
    .await
    {
        Ok(_) => Err(PublisherProofContractError::MalformedEvidenceAdmitted {
            check,
            evidence_form,
        }),
        Err(error) => {
            if error.disposition() != PublisherProofDisposition::ValueRefusal {
                return Err(PublisherProofContractError::UnexpectedRefusalDisposition {
                    check,
                    evidence_form,
                    expected_disposition: PublisherProofDisposition::ValueRefusal,
                    actual_disposition: error.disposition(),
                });
            }
            Ok(())
        }
    }
}
