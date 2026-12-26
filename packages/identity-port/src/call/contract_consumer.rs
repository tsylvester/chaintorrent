//! Reusable `test-support` consumer-contract runner [`run_identity_consumer_contract`] proving accepted-form success, boundary admission, unaccepted-form refusal and coverage, outside-bound and malformed-encoding `ValueRefusal`, and zero single-use retention for [`super`].

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, SuiteChainFormsIdentifier, UpstreamAttestationPresence,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier,
};

use crate::acceptance::{
    IdentityAcceptanceDeps, IdentityAcceptanceParams, IdentityAcceptancePayload,
    admit_identity_composition,
};
use crate::declaration::{
    EscrowIdentityCommitmentFormDescriptor, IdentityCallParams, IdentityInputSlotForms,
    IdentityMemberDeclaration, IdentityOperationKind, PublisherAuthorityBindingFormDescriptor,
};
use crate::error::{IdentityDisposition, IdentityRefusalDetail};

use super::call_identity;
use super::contract_producer::{run_identity_producer_contract, verify_admitted_case};
use super::interface::IdentityCallDeps;
use super::interface_contract::{
    IdentityConsumerContractDeps, IdentityConsumerContractFn, IdentityConsumerContractFuture,
    IdentityConsumerContractParams, IdentityConsumerContractPayload,
    IdentityConsumerContractReport, IdentityConsumerExpectedRefusalKind, IdentityContractCase,
    IdentityContractCheck, IdentityContractError, IdentityProducerContractDeps,
    IdentityProducerContractParams, IdentityProducerContractPayload, IdentityUnacceptedFormVariant,
};

fn record_unaccepted_input_forms(
    input_slot_forms: IdentityInputSlotForms,
    seen_forms: &mut BTreeSet<IdentityUnacceptedFormVariant>,
) {
    match input_slot_forms {
        IdentityInputSlotForms::PublisherBinding {
            binding_form,
            principal_form,
            handshake_form,
            pq_anchor_form,
            did_anchor_form,
            envelope_public_key_form,
            pop_statement_form,
            replay_keying_mode,
        } => {
            seen_forms.insert(IdentityUnacceptedFormVariant::PublisherBinding(
                binding_form,
            ));
            seen_forms.insert(IdentityUnacceptedFormVariant::Principal(principal_form));
            seen_forms.insert(IdentityUnacceptedFormVariant::Handshake(handshake_form));
            seen_forms.insert(IdentityUnacceptedFormVariant::PqAnchor(pq_anchor_form));
            seen_forms.insert(IdentityUnacceptedFormVariant::DidAnchor(did_anchor_form));
            seen_forms.insert(IdentityUnacceptedFormVariant::ReplayKeyingMode(
                replay_keying_mode,
            ));
            seen_forms.insert(IdentityUnacceptedFormVariant::EnvelopePublicKey(
                envelope_public_key_form,
            ));
            seen_forms.insert(IdentityUnacceptedFormVariant::PopStatement(
                pop_statement_form,
            ));
        }
        IdentityInputSlotForms::EscrowCommitment {
            escrow_form,
            deployment_id_form: _,
            escrow_parameter_set_form: _,
            upstream_attestation_presence,
        } => {
            seen_forms.insert(IdentityUnacceptedFormVariant::Escrow(escrow_form));
            seen_forms.insert(IdentityUnacceptedFormVariant::UpstreamAttestation(
                upstream_attestation_presence,
            ));
        }
        IdentityInputSlotForms::DidConstruction {
            did_record_form,
            principal_form,
            did_anchor_form,
            pq_anchor_form,
            envelope_public_key_form,
        } => {
            seen_forms.insert(IdentityUnacceptedFormVariant::Principal(principal_form));
            seen_forms.insert(IdentityUnacceptedFormVariant::DidAnchor(did_anchor_form));
            seen_forms.insert(IdentityUnacceptedFormVariant::DidAnchor(
                did_record_form.did_document_anchor_form(),
            ));
            seen_forms.insert(IdentityUnacceptedFormVariant::PqAnchor(pq_anchor_form));
            seen_forms.insert(IdentityUnacceptedFormVariant::EnvelopePublicKey(
                envelope_public_key_form,
            ));
        }
        IdentityInputSlotForms::DidVerification {
            did_record_form,
            expected_principal_form,
        } => {
            seen_forms.insert(IdentityUnacceptedFormVariant::Principal(
                expected_principal_form,
            ));
            seen_forms.insert(IdentityUnacceptedFormVariant::DidAnchor(
                did_record_form.did_document_anchor_form(),
            ));
        }
    }
}

fn verify_unaccepted_coverage(
    declaration: &IdentityMemberDeclaration,
    seen_operations: &BTreeSet<IdentityOperationKind>,
    seen_chain_forms: &BTreeSet<SuiteChainFormsIdentifier>,
    seen_postures: &BTreeSet<DeploymentAuthorityPosture>,
    seen_forms: &BTreeSet<IdentityUnacceptedFormVariant>,
) -> Result<(), IdentityContractError> {
    for operation in IdentityOperationKind::ALL {
        if !declaration.supported_operations().contains(&operation)
            && !seen_operations.contains(&operation)
        {
            return Err(IdentityContractError::MissingUnacceptedOperationCoverage { operation });
        }
    }
    for chain_forms in SuiteChainFormsIdentifier::ALL {
        if !declaration.accepted_chain_forms().contains(&chain_forms)
            && !seen_chain_forms.contains(&chain_forms)
        {
            return Err(IdentityContractError::MissingUnacceptedChainCoverage { chain_forms });
        }
    }
    for posture in DeploymentAuthorityPosture::ALL {
        if declaration.authority_posture() != posture && !seen_postures.contains(&posture) {
            return Err(IdentityContractError::MissingUnacceptedPostureCoverage { posture });
        }
    }

    let supports_bind = declaration
        .supported_operations()
        .contains(&IdentityOperationKind::BindPublisherAuthority);
    let supports_escrow = declaration
        .supported_operations()
        .contains(&IdentityOperationKind::CommitZeroMaintainerEscrow);
    let supports_construct_did = declaration
        .supported_operations()
        .contains(&IdentityOperationKind::ConstructDidAnchor);
    let supports_verify_did = declaration
        .supported_operations()
        .contains(&IdentityOperationKind::VerifyDidAnchor);

    if supports_bind {
        for form in PublisherAuthorityBindingFormDescriptor::ALL {
            let variant = IdentityUnacceptedFormVariant::PublisherBinding(form);
            if !declaration
                .accepted_publisher_binding_forms()
                .contains(&form)
                && !seen_forms.contains(&variant)
            {
                return Err(IdentityContractError::MissingUnacceptedFormCoverage { variant });
            }
        }
    }
    if supports_bind || supports_construct_did || supports_verify_did {
        for form in PrincipalIdFormDescriptor::ALL {
            let variant = IdentityUnacceptedFormVariant::Principal(form);
            if !declaration.accepted_principal_forms().contains(&form)
                && !seen_forms.contains(&variant)
            {
                return Err(IdentityContractError::MissingUnacceptedFormCoverage { variant });
            }
        }
    }
    if supports_bind {
        for form in HandshakeKeyCommitmentFormDescriptor::ALL {
            let variant = IdentityUnacceptedFormVariant::Handshake(form);
            if !declaration.accepted_handshake_forms().contains(&form)
                && !seen_forms.contains(&variant)
            {
                return Err(IdentityContractError::MissingUnacceptedFormCoverage { variant });
            }
        }
    }
    if supports_bind || supports_construct_did {
        for form in PqKeyCommitmentFormDescriptor::ALL {
            let variant = IdentityUnacceptedFormVariant::PqAnchor(form);
            if !declaration.accepted_pq_anchor_forms().contains(&form)
                && !seen_forms.contains(&variant)
            {
                return Err(IdentityContractError::MissingUnacceptedFormCoverage { variant });
            }
        }
    }
    if supports_bind || supports_construct_did || supports_verify_did {
        for form in DidDocumentAnchorFormDescriptor::ALL {
            let variant = IdentityUnacceptedFormVariant::DidAnchor(form);
            if !declaration.accepted_did_anchor_forms().contains(&form)
                && !seen_forms.contains(&variant)
            {
                return Err(IdentityContractError::MissingUnacceptedFormCoverage { variant });
            }
        }
    }
    if supports_bind {
        for mode in ReplayKeyingModeIdentifier::ALL {
            let variant = IdentityUnacceptedFormVariant::ReplayKeyingMode(mode);
            if !declaration.accepted_replay_keying_modes().contains(&mode)
                && !seen_forms.contains(&variant)
            {
                return Err(IdentityContractError::MissingUnacceptedFormCoverage { variant });
            }
        }
    }
    if supports_bind || supports_construct_did {
        for form in EnvelopePublicKeyFormDescriptor::ALL {
            let variant = IdentityUnacceptedFormVariant::EnvelopePublicKey(form);
            if !declaration
                .accepted_envelope_public_key_forms()
                .contains(&form)
                && !seen_forms.contains(&variant)
            {
                return Err(IdentityContractError::MissingUnacceptedFormCoverage { variant });
            }
        }
    }
    if supports_bind {
        for form in PopStatementFormDescriptor::ALL {
            let variant = IdentityUnacceptedFormVariant::PopStatement(form);
            if !declaration.accepted_pop_statement_forms().contains(&form)
                && !seen_forms.contains(&variant)
            {
                return Err(IdentityContractError::MissingUnacceptedFormCoverage { variant });
            }
        }
    }
    if supports_escrow {
        for form in EscrowIdentityCommitmentFormDescriptor::ALL {
            let variant = IdentityUnacceptedFormVariant::Escrow(form);
            if !declaration.accepted_escrow_forms().contains(&form)
                && !seen_forms.contains(&variant)
            {
                return Err(IdentityContractError::MissingUnacceptedFormCoverage { variant });
            }
        }
        for presence in UpstreamAttestationPresence::ALL {
            let variant = IdentityUnacceptedFormVariant::UpstreamAttestation(presence);
            if !declaration
                .accepted_upstream_attestation_presences()
                .contains(&presence)
                && !seen_forms.contains(&variant)
            {
                return Err(IdentityContractError::MissingUnacceptedFormCoverage { variant });
            }
        }
    }

    Ok(())
}

async fn verify_admitted_refusal_cases(
    call_deps: &IdentityCallDeps,
    declaration: &IdentityMemberDeclaration,
    cases: Vec<IdentityContractCase>,
    expected_refusal_kind: IdentityConsumerExpectedRefusalKind,
) -> Result<usize, IdentityContractError> {
    let acceptance_deps = IdentityAcceptanceDeps {};
    let verified_count = cases.len();
    for (case_index, case) in cases.into_iter().enumerate() {
        let input_slot_forms = case.call_payload.input.input_slot_forms();
        let _ = admit_identity_composition(
            &acceptance_deps,
            IdentityAcceptanceParams {
                declaration,
                plan_params: case.plan_params,
            },
            IdentityAcceptancePayload { input_slot_forms },
        )
        .map_err(
            |refusal| IdentityContractError::BoundOrMalformedCaseNotAdmitted {
                case_index,
                expected_refusal_kind,
                refusal,
            },
        )?;

        match call_identity(
            call_deps,
            IdentityCallParams {
                identifier: declaration.identifier(),
                plan_params: case.plan_params,
            },
            case.call_payload,
        )
        .await
        {
            Ok(output) => {
                return Err(
                    IdentityContractError::BoundOrMalformedCaseUnexpectedlySucceeded {
                        case_index,
                        expected_refusal_kind,
                        output_operation: output.operation(),
                    },
                );
            }
            Err(error) => {
                if error.disposition() != IdentityDisposition::ValueRefusal {
                    return Err(
                        IdentityContractError::BoundOrMalformedCaseWrongDisposition {
                            case_index,
                            expected_refusal_kind,
                            actual_disposition: error.disposition(),
                        },
                    );
                }
                let retained = error.into_unconsumed_single_use_inputs();
                if !retained.is_empty() {
                    return Err(IdentityContractError::UnexpectedSingleUseInputRetained {
                        case_index,
                        retained_count: retained.len(),
                    });
                }
            }
        }
    }
    Ok(verified_count)
}

/// Reusable `test-support` consumer-contract runner verifying accepted-form success, boundary admission, unaccepted-form refusal and coverage, outside-bound refusal, malformed-encoding `ValueRefusal`, and zero single-use retention.
///
/// # Examples
///
/// ```
/// // Covers: PC-01@v3, S42@v3, BRANCH-CONSUMER-CONTRACT-EMPTY-REQUIRED-CASES
/// // Contract: run_identity_consumer_contract refuses payloads with empty malformed_encoding_cases ahead of invocation with IdentityContractError::EmptyMalformedEncodingCases.
/// // Arrange: a default publisher declaration, empty IdentityCallDeps, and a consumer payload with empty malformed_encoding_cases.
/// // Act: invoke run_identity_consumer_contract and poll the returned Send future to completion.
/// // Assert: returns Err(IdentityContractError::EmptyMalformedEncodingCases).
/// use std::task::{Context, Poll, Waker};
///
/// use identity_port::call::{
///     IdentityCallDepsOverrides, IdentityConsumerContractDeps, IdentityConsumerContractParams,
///     IdentityConsumerContractPayloadOverrides, IdentityContractError, build_identity_call_deps,
///     build_identity_consumer_contract_payload, run_identity_consumer_contract,
/// };
/// use identity_port::declaration::{
///     IdentityMemberDeclarationConstructorParamsOverrides, build_identity_member_declaration,
/// };
///
/// // Arrange
/// let declaration = build_identity_member_declaration(
///     IdentityMemberDeclarationConstructorParamsOverrides::default(),
/// );
/// let deps = IdentityConsumerContractDeps {
///     call_deps: build_identity_call_deps(IdentityCallDepsOverrides::default()),
/// };
/// let payload = build_identity_consumer_contract_payload(
///     IdentityConsumerContractPayloadOverrides {
///         malformed_encoding_cases: Some(Vec::new()),
///         ..IdentityConsumerContractPayloadOverrides::default()
///     },
/// );
///
/// // Act
/// let mut fut = run_identity_consumer_contract(
///     &deps,
///     IdentityConsumerContractParams {
///         declaration: &declaration,
///     },
///     payload,
/// );
/// let mut cx = Context::from_waker(Waker::noop());
/// let outcome = match fut.as_mut().poll(&mut cx) {
///     Poll::Ready(res) => res,
///     Poll::Pending => panic!("empty consumer contract future resolved asynchronously"),
/// };
///
/// // Assert
/// assert_eq!(outcome, Err(IdentityContractError::EmptyMalformedEncodingCases));
/// ```
pub fn run_identity_consumer_contract<'a>(
    deps: &'a IdentityConsumerContractDeps,
    params: IdentityConsumerContractParams<'a>,
    payload: IdentityConsumerContractPayload,
) -> IdentityConsumerContractFuture<'a> {
    Box::pin(async move {
        if payload.accepted_cases.is_empty() {
            return Err(IdentityContractError::EmptyCaseList);
        }
        if payload.bound_admitted_cases.is_empty() || payload.outside_bound_cases.is_empty() {
            return Err(IdentityContractError::EmptyBoundCases);
        }
        if payload.malformed_encoding_cases.is_empty() {
            return Err(IdentityContractError::EmptyMalformedEncodingCases);
        }

        let declaration = params.declaration;
        let producer_deps = IdentityProducerContractDeps {
            call_deps: deps.call_deps.clone(),
        };
        let producer_report = run_identity_producer_contract(
            &producer_deps,
            IdentityProducerContractParams { declaration },
            IdentityProducerContractPayload {
                cases: payload.accepted_cases,
            },
        )
        .await?;

        let bound_admitted_cases_verified = payload.bound_admitted_cases.len();
        for (case_index, case) in payload.bound_admitted_cases.into_iter().enumerate() {
            let _ = verify_admitted_case(&deps.call_deps, declaration, case_index, case).await?;
        }

        let acceptance_deps = IdentityAcceptanceDeps {};
        let unaccepted_form_cases_verified = payload.unaccepted_form_cases.len();
        let mut seen_operations: BTreeSet<IdentityOperationKind> = BTreeSet::new();
        let mut seen_chain_forms: BTreeSet<SuiteChainFormsIdentifier> = BTreeSet::new();
        let mut seen_postures: BTreeSet<DeploymentAuthorityPosture> = BTreeSet::new();
        let mut seen_forms: BTreeSet<IdentityUnacceptedFormVariant> = BTreeSet::new();

        for (case_index, case) in payload.unaccepted_form_cases.into_iter().enumerate() {
            let input_slot_forms = case.call_payload.input.input_slot_forms();
            let plan_params = case.plan_params;
            if let Ok(output_forms) = admit_identity_composition(
                &acceptance_deps,
                IdentityAcceptanceParams {
                    declaration,
                    plan_params,
                },
                IdentityAcceptancePayload { input_slot_forms },
            ) {
                return Err(IdentityContractError::UnacceptedCaseUnexpectedlyAdmitted {
                    case_index,
                    output_forms,
                });
            }

            match call_identity(
                &deps.call_deps,
                IdentityCallParams {
                    identifier: declaration.identifier(),
                    plan_params,
                },
                case.call_payload,
            )
            .await
            {
                Ok(output) => {
                    return Err(IdentityContractError::UnacceptedCaseUnexpectedlySucceeded {
                        case_index,
                        output_operation: output.operation(),
                    });
                }
                Err(error) => {
                    if error.disposition() != IdentityDisposition::ValueRefusal {
                        return Err(IdentityContractError::UnacceptedCaseWrongDisposition {
                            case_index,
                            actual_disposition: error.disposition(),
                        });
                    }
                    let valid_refusal_detail = match error.refusal_detail() {
                        Some(
                            IdentityRefusalDetail::ReceiptFormRefusal { .. }
                            | IdentityRefusalDetail::SlotRelationRefusal { .. },
                        ) => true,
                        Some(
                            IdentityRefusalDetail::UnselectedIdentifier { .. }
                            | IdentityRefusalDetail::ReplayedFailure { .. }
                            | IdentityRefusalDetail::LiveLeaseConflict
                            | IdentityRefusalDetail::KeyPayloadMismatch
                            | IdentityRefusalDetail::AlreadyClaimedSingleUseOutput
                            | IdentityRefusalDetail::Declaration(_),
                        )
                        | None => false,
                    };
                    if !valid_refusal_detail {
                        return Err(IdentityContractError::UnacceptedCaseWrongRefusalDetail {
                            case_index,
                            error: Box::new(error),
                        });
                    }
                    let retained = error.into_unconsumed_single_use_inputs();
                    if !retained.is_empty() {
                        return Err(IdentityContractError::UnexpectedSingleUseInputRetained {
                            case_index,
                            retained_count: retained.len(),
                        });
                    }
                }
            }

            seen_operations.insert(plan_params.operation);
            seen_chain_forms.insert(plan_params.chain_forms);
            seen_postures.insert(plan_params.authority_posture);
            record_unaccepted_input_forms(input_slot_forms, &mut seen_forms);
        }

        verify_unaccepted_coverage(
            declaration,
            &seen_operations,
            &seen_chain_forms,
            &seen_postures,
            &seen_forms,
        )?;

        let outside_bound_cases_verified = verify_admitted_refusal_cases(
            &deps.call_deps,
            declaration,
            payload.outside_bound_cases,
            IdentityConsumerExpectedRefusalKind::OutsideDeclaredBound,
        )
        .await?;

        let malformed_encoding_cases_verified = verify_admitted_refusal_cases(
            &deps.call_deps,
            declaration,
            payload.malformed_encoding_cases,
            IdentityConsumerExpectedRefusalKind::MalformedEncoding,
        )
        .await?;

        Ok(IdentityConsumerContractReport {
            identifier: producer_report.identifier,
            accepted_cases_verified: producer_report.cases_verified,
            bound_admitted_cases_verified,
            unaccepted_form_cases_verified,
            outside_bound_cases_verified,
            malformed_encoding_cases_verified,
            covered_operations: producer_report.covered_operations,
            covered_chain_forms: producer_report.covered_chain_forms,
            checks_passed: BTreeSet::from(IdentityContractCheck::ALL),
        })
    })
}

const _: IdentityConsumerContractFn = run_identity_consumer_contract;
