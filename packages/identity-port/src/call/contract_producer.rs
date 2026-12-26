//! Reusable `test-support` producer-contract runner [`run_identity_producer_contract`] and shared admitted-case verifier for [`super`].

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;

use crate::acceptance::{
    IdentityAcceptanceDeps, IdentityAcceptanceParams, IdentityAcceptancePayload,
    admit_identity_composition,
};
use crate::declaration::{
    DidAnchorRecordFormDescriptor, DidAnchorRecordReceiptParams,
    EscrowIdentityCommitmentFormDescriptor, EscrowIdentityCommitmentReceiptParams,
    IdentityCallParams, IdentityMemberDeclaration, IdentityOperationKind, IdentityOutputSlotForms,
    IdentityPortOutput, PublisherAuthorityBindingFormDescriptor,
    PublisherAuthorityBindingReceiptParams,
};

use super::call_identity;
use super::interface::IdentityCallDeps;
use super::interface_contract::{
    IdentityContractCase, IdentityContractCheck, IdentityContractError,
    IdentityProducerContractDeps, IdentityProducerContractFn, IdentityProducerContractFuture,
    IdentityProducerContractParams, IdentityProducerContractPayload,
    IdentityProducerContractReport,
};

pub(super) enum VerifiedOutputForm {
    PublisherBinding(PublisherAuthorityBindingFormDescriptor),
    Escrow(EscrowIdentityCommitmentFormDescriptor),
    DidConstructed(DidAnchorRecordFormDescriptor),
    DidVerified(DidAnchorRecordFormDescriptor),
}

pub(super) async fn verify_admitted_case(
    call_deps: &IdentityCallDeps,
    declaration: &IdentityMemberDeclaration,
    case_index: usize,
    case: IdentityContractCase,
) -> Result<VerifiedOutputForm, IdentityContractError> {
    let acceptance_deps = IdentityAcceptanceDeps {};
    let expected_output_slot_forms = admit_identity_composition(
        &acceptance_deps,
        IdentityAcceptanceParams {
            declaration,
            plan_params: case.plan_params,
        },
        IdentityAcceptancePayload {
            input_slot_forms: case.call_payload.input.input_slot_forms(),
        },
    )
    .map_err(|refusal| IdentityContractError::ProducerCaseNotAdmitted {
        case_index,
        refusal,
    })?;

    let output = call_identity(
        call_deps,
        IdentityCallParams {
            identifier: declaration.identifier(),
            plan_params: case.plan_params,
        },
        case.call_payload,
    )
    .await
    .map_err(|error| IdentityContractError::ProducerCallFailed {
        case_index,
        error: Box::new(error),
    })?;

    let expected_operation = expected_output_slot_forms.operation();
    let actual_operation = output.operation();
    if actual_operation != expected_operation {
        return Err(IdentityContractError::ProducerOutputOperationMismatch {
            case_index,
            expected_operation,
            actual_operation,
        });
    }

    match (&expected_output_slot_forms, &output) {
        (
            IdentityOutputSlotForms::PublisherBound { binding_form, .. },
            IdentityPortOutput::PublisherBound(product),
        ) => {
            let _ = product
                .decode_receipt(PublisherAuthorityBindingReceiptParams {
                    accepted_form: *binding_form,
                })
                .map_err(
                    |error| IdentityContractError::ProducerOutputReceiptDecodeFailed {
                        case_index,
                        error,
                    },
                )?;
            Ok(VerifiedOutputForm::PublisherBinding(*binding_form))
        }
        (
            IdentityOutputSlotForms::EscrowCommitted { escrow_form, .. },
            IdentityPortOutput::EscrowCommitted(product),
        ) => {
            let _ = product
                .decode_receipt(EscrowIdentityCommitmentReceiptParams {
                    accepted_form: *escrow_form,
                })
                .map_err(
                    |error| IdentityContractError::ProducerOutputReceiptDecodeFailed {
                        case_index,
                        error,
                    },
                )?;
            Ok(VerifiedOutputForm::Escrow(*escrow_form))
        }
        (
            IdentityOutputSlotForms::DidConstructed {
                did_record_form, ..
            },
            IdentityPortOutput::DidConstructed(product),
        ) => {
            let _ = product
                .decode_receipt(DidAnchorRecordReceiptParams {
                    accepted_form: *did_record_form,
                })
                .map_err(
                    |error| IdentityContractError::ProducerOutputReceiptDecodeFailed {
                        case_index,
                        error,
                    },
                )?;
            Ok(VerifiedOutputForm::DidConstructed(*did_record_form))
        }
        (
            IdentityOutputSlotForms::DidVerified {
                did_record_form, ..
            },
            IdentityPortOutput::DidVerified(product),
        ) => {
            let _ = product
                .decode_receipt(DidAnchorRecordReceiptParams {
                    accepted_form: *did_record_form,
                })
                .map_err(
                    |error| IdentityContractError::ProducerOutputReceiptDecodeFailed {
                        case_index,
                        error,
                    },
                )?;
            Ok(VerifiedOutputForm::DidVerified(*did_record_form))
        }
        (
            IdentityOutputSlotForms::PublisherBound { .. },
            IdentityPortOutput::EscrowCommitted(_)
            | IdentityPortOutput::DidConstructed(_)
            | IdentityPortOutput::DidVerified(_),
        )
        | (
            IdentityOutputSlotForms::EscrowCommitted { .. },
            IdentityPortOutput::PublisherBound(_)
            | IdentityPortOutput::DidConstructed(_)
            | IdentityPortOutput::DidVerified(_),
        )
        | (
            IdentityOutputSlotForms::DidConstructed { .. },
            IdentityPortOutput::PublisherBound(_)
            | IdentityPortOutput::EscrowCommitted(_)
            | IdentityPortOutput::DidVerified(_),
        )
        | (
            IdentityOutputSlotForms::DidVerified { .. },
            IdentityPortOutput::PublisherBound(_)
            | IdentityPortOutput::EscrowCommitted(_)
            | IdentityPortOutput::DidConstructed(_),
        ) => Err(IdentityContractError::ProducerOutputOperationMismatch {
            case_index,
            expected_operation,
            actual_operation,
        }),
    }
}

fn expected_did_record_forms(
    declaration: &IdentityMemberDeclaration,
) -> BTreeSet<DidAnchorRecordFormDescriptor> {
    let mut expected = BTreeSet::new();
    for &chain_forms in declaration.accepted_chain_forms() {
        for &did_anchor_form in declaration.accepted_did_anchor_forms() {
            expected.insert(DidAnchorRecordFormDescriptor::from_chain_and_did_form(
                chain_forms,
                did_anchor_form,
            ));
        }
    }
    expected
}

/// Reusable `test-support` producer-contract runner verifying pre-run admission, [`call_identity`] dispatch, owning `decode_receipt` conformance, and full declared-set coverage without branching on `IdentityIdentifier`.
///
/// # Examples
///
/// ```
/// // Covers: PC-02@v3, S42@v3, BRANCH-PRODUCER-CONTRACT-EMPTY-CASES
/// // Contract: run_identity_producer_contract refuses an empty case list ahead of invocation with IdentityContractError::EmptyCaseList.
/// // Arrange: a default escrow IdentityMemberDeclaration, empty IdentityCallDeps, and empty cases list.
/// // Act: invoke run_identity_producer_contract and poll the returned Send future to completion.
/// // Assert: returns Err(IdentityContractError::EmptyCaseList).
/// use std::task::{Context, Poll, Waker};
///
/// use identity_port::call::{
///     IdentityCallDepsOverrides, IdentityContractError, IdentityProducerContractDeps,
///     IdentityProducerContractParams, IdentityProducerContractPayload,
///     build_identity_call_deps, run_identity_producer_contract,
/// };
/// use identity_port::declaration::{
///     IdentityMemberDeclarationConstructorParamsOverrides, build_identity_member_declaration,
/// };
/// use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
///
/// // Arrange
/// let declaration = build_identity_member_declaration(
///     IdentityMemberDeclarationConstructorParamsOverrides {
///         authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
///         ..IdentityMemberDeclarationConstructorParamsOverrides::default()
///     },
/// );
/// let deps = IdentityProducerContractDeps {
///     call_deps: build_identity_call_deps(IdentityCallDepsOverrides::default()),
/// };
///
/// // Act
/// let mut fut = run_identity_producer_contract(
///     &deps,
///     IdentityProducerContractParams {
///         declaration: &declaration,
///     },
///     IdentityProducerContractPayload { cases: Vec::new() },
/// );
/// let mut cx = Context::from_waker(Waker::noop());
/// let outcome = match fut.as_mut().poll(&mut cx) {
///     Poll::Ready(res) => res,
///     Poll::Pending => panic!("empty producer contract future resolved asynchronously"),
/// };
///
/// // Assert
/// assert_eq!(outcome, Err(IdentityContractError::EmptyCaseList));
/// ```
pub fn run_identity_producer_contract<'a>(
    deps: &'a IdentityProducerContractDeps,
    params: IdentityProducerContractParams<'a>,
    payload: IdentityProducerContractPayload,
) -> IdentityProducerContractFuture<'a> {
    Box::pin(async move {
        if payload.cases.is_empty() {
            return Err(IdentityContractError::EmptyCaseList);
        }

        let declaration = params.declaration;
        let cases_verified = payload.cases.len();
        let mut covered_operations: BTreeSet<IdentityOperationKind> = BTreeSet::new();
        let mut covered_chain_forms: BTreeSet<SuiteChainFormsIdentifier> = BTreeSet::new();
        let mut covered_publisher_binding_forms: BTreeSet<PublisherAuthorityBindingFormDescriptor> =
            BTreeSet::new();
        let mut covered_escrow_forms: BTreeSet<EscrowIdentityCommitmentFormDescriptor> =
            BTreeSet::new();
        let mut covered_did_construct_forms: BTreeSet<DidAnchorRecordFormDescriptor> =
            BTreeSet::new();
        let mut covered_did_verify_forms: BTreeSet<DidAnchorRecordFormDescriptor> = BTreeSet::new();

        for (case_index, case) in payload.cases.into_iter().enumerate() {
            let operation = case.plan_params.operation;
            let chain_forms = case.plan_params.chain_forms;
            let verified =
                verify_admitted_case(&deps.call_deps, declaration, case_index, case).await?;
            covered_operations.insert(operation);
            covered_chain_forms.insert(chain_forms);
            match verified {
                VerifiedOutputForm::PublisherBinding(form) => {
                    covered_publisher_binding_forms.insert(form);
                }
                VerifiedOutputForm::Escrow(form) => {
                    covered_escrow_forms.insert(form);
                }
                VerifiedOutputForm::DidConstructed(form) => {
                    covered_did_construct_forms.insert(form);
                }
                VerifiedOutputForm::DidVerified(form) => {
                    covered_did_verify_forms.insert(form);
                }
            }
        }

        for &operation in declaration.supported_operations() {
            if !covered_operations.contains(&operation) {
                return Err(IdentityContractError::MissingSupportedOperationCoverage { operation });
            }
        }
        for &chain_forms in declaration.accepted_chain_forms() {
            if !covered_chain_forms.contains(&chain_forms) {
                return Err(IdentityContractError::MissingAcceptedChainCoverage { chain_forms });
            }
        }
        if declaration
            .supported_operations()
            .contains(&IdentityOperationKind::BindPublisherAuthority)
        {
            for &binding_form in declaration.accepted_publisher_binding_forms() {
                if !covered_publisher_binding_forms.contains(&binding_form) {
                    return Err(
                        IdentityContractError::MissingAcceptedPublisherBindingFormCoverage {
                            binding_form,
                        },
                    );
                }
            }
        }
        if declaration
            .supported_operations()
            .contains(&IdentityOperationKind::CommitZeroMaintainerEscrow)
        {
            for &escrow_form in declaration.accepted_escrow_forms() {
                if !covered_escrow_forms.contains(&escrow_form) {
                    return Err(IdentityContractError::MissingAcceptedEscrowFormCoverage {
                        escrow_form,
                    });
                }
            }
        }
        let expected_did_forms = expected_did_record_forms(declaration);
        if declaration
            .supported_operations()
            .contains(&IdentityOperationKind::ConstructDidAnchor)
        {
            for &did_record_form in &expected_did_forms {
                if !covered_did_construct_forms.contains(&did_record_form) {
                    return Err(
                        IdentityContractError::MissingAcceptedDidRecordFormCoverage {
                            operation: IdentityOperationKind::ConstructDidAnchor,
                            did_record_form,
                        },
                    );
                }
            }
        }
        if declaration
            .supported_operations()
            .contains(&IdentityOperationKind::VerifyDidAnchor)
        {
            for &did_record_form in &expected_did_forms {
                if !covered_did_verify_forms.contains(&did_record_form) {
                    return Err(
                        IdentityContractError::MissingAcceptedDidRecordFormCoverage {
                            operation: IdentityOperationKind::VerifyDidAnchor,
                            did_record_form,
                        },
                    );
                }
            }
        }

        Ok(IdentityProducerContractReport {
            identifier: declaration.identifier(),
            cases_verified,
            covered_operations,
            covered_chain_forms,
            checks_passed: BTreeSet::from([
                IdentityContractCheck::ProducerCaseAdmitted,
                IdentityContractCheck::ProducerOutputReceiptDecoded,
                IdentityContractCheck::ProducerDeclaredCoverageComplete,
            ]),
        })
    })
}

const _: IdentityProducerContractFn = run_identity_producer_contract;
