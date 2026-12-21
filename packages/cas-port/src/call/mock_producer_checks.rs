//! Private producer-contract plan helpers and single-invocation conformance verifiers for [`super::mock_producer_contract`].

#![allow(clippy::expect_used)]

use std::cell::Cell;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, IdempotencyScopeKind,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};

use crate::acceptance::{
    CasAcceptanceDeps, CasAcceptanceParams, CasAcceptancePayload, accept_cas_forms,
};
use crate::declaration::{
    CasAdmittedFinalityMode, CasCiphertextIsolationForm, CasCommitProvenanceKind,
    CasCrashRepetitionBehavior, CasFinalityMode, CasHitAccessBoundaryForm, CasMemberDeclaration,
    CasOperationKind, CasPinFormDescriptor, CasProjectPinId, CasProjectPinIdConstructorParams,
    CasQuotaBytes, CasQuotaBytesConstructorParams, CasQuotaFormDescriptor, CasQuotaMode,
    CasRootFormDescriptor, CasStagePlanParams, CasSymlinkPolicyForm,
};
use crate::port::{
    CasCallPayload, CasCommitProvenanceInput, CasInput, CasInvocationEnvelope, CasOperationInput,
    CasOutput, CasProjectPinSlot,
};

use super::call_cas;
use super::interface::{
    CasCallParams, CasContractTicketSample, CasProducerContractCheck, CasProducerContractDeps,
    CasProducerContractError, CasProducerContractParams, CasRegisteredMember,
    CasVerifiedTarballFixture, InternalProducerOutputReturn, InternalProducerStepReturn,
    InternalProducerUnitReturn,
};
use super::mock_fixtures::{block_on_future, mint_contract_ticket};

const PRODUCER_BASE_UNIX_MILLIS: u64 = 1_700_010_000_000;

pub(super) fn increment_cases(total: &mut u64, delta: u64) -> InternalProducerStepReturn {
    *total = total
        .checked_add(delta)
        .ok_or_else(|| CasProducerContractError::ProptestRunner {
            reason: "verified case counter overflow".to_owned(),
        })?;
    Ok(*total)
}

pub(super) fn next_idempotency_key(
    counter: &Cell<u64>,
    scope_kind: IdempotencyScopeKind,
    domain_tag: u8,
) -> StageIdempotencyKey {
    let seq = counter.get().saturating_add(1);
    counter.set(seq);
    let seq_bytes = seq.to_le_bytes();
    let mut correlation_id = [domain_tag; CORRELATION_ID_BYTE_LENGTH];
    correlation_id[..8].copy_from_slice(&seq_bytes);
    let mut stage_identity_digest =
        [domain_tag.wrapping_add(0x31); STAGE_IDENTITY_DIGEST_BYTE_LENGTH];
    stage_identity_digest[..8].copy_from_slice(&seq_bytes);
    StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind,
        correlation_id,
        stage_identity_digest,
        issued_at_unix_millis: PRODUCER_BASE_UNIX_MILLIS.saturating_add(seq),
    })
    .expect("deterministic producer contract idempotency key is valid")
}

pub(super) fn first_admitted_scope(
    declaration: &CasMemberDeclaration,
    operation: CasOperationKind,
) -> IdempotencyScopeKind {
    let op_decl = declaration.operation_declaration(operation);
    if !op_decl.performs_irreversible_effect() {
        return IdempotencyScopeKind::StageExecution;
    }
    match op_decl.admitted_execution_scopes().iter().next().copied() {
        Some(ExecutionIdempotencyScopeKind::StageExecution) | None => {
            IdempotencyScopeKind::StageExecution
        }
        Some(ExecutionIdempotencyScopeKind::InnerFamilyCall) => {
            IdempotencyScopeKind::InnerFamilyCall
        }
        Some(ExecutionIdempotencyScopeKind::SagaCompensation) => {
            IdempotencyScopeKind::SagaCompensation
        }
        Some(ExecutionIdempotencyScopeKind::SagaFinalizer) => IdempotencyScopeKind::SagaFinalizer,
    }
}

pub(super) fn build_compliant_plan(
    declaration: &CasMemberDeclaration,
    operation: CasOperationKind,
    preferred_finality: Option<CasAdmittedFinalityMode>,
) -> CasStagePlanParams {
    let op_decl = declaration.operation_declaration(operation);
    let quota_form = if declaration
        .accepted_quota_modes()
        .contains(&CasQuotaMode::UnboundedRetention)
    {
        CasQuotaFormDescriptor::UnboundedRetention
    } else {
        CasQuotaFormDescriptor::BoundedBytes {
            max_retained_bytes: CasQuotaBytes::try_new(CasQuotaBytesConstructorParams {
                max_retained_bytes: declaration.max_tarball_byte_length().get(),
            })
            .expect("positive member max_tarball_byte_length forms valid CasQuotaBytes"),
        }
    };
    let eviction_form = declaration
        .accepted_eviction_forms()
        .iter()
        .next()
        .copied()
        .expect("declaration accepted_eviction_forms is non-empty");
    let (requested_finality, finalizer_wired, compensation_wired, admit_crash_repetition) =
        if !op_decl.performs_irreversible_effect() {
            (None, false, false, false)
        } else {
            let chosen = preferred_finality
                .filter(|mode| op_decl.admitted_finality_modes().contains(mode))
                .or_else(|| op_decl.admitted_finality_modes().iter().next().copied())
                .expect("irreversible operation admits at least one finality mode");
            let (finality, wired) = match chosen {
                CasAdmittedFinalityMode::Compensable => (CasFinalityMode::Compensable, true),
                CasAdmittedFinalityMode::Resumable => (CasFinalityMode::Resumable, false),
            };
            let admit_crash = matches!(
                op_decl.crash_repetition(),
                CasCrashRepetitionBehavior::MayRepeatAfterCrash
            );
            (Some(finality), wired, wired, admit_crash)
        };
    CasStagePlanParams {
        operation,
        requested_finality,
        finalizer_wired,
        compensation_wired,
        admit_crash_repetition,
        quota_form,
        eviction_form,
        symlink_policy: CasSymlinkPolicyForm::ZeroSymlinks,
        ciphertext_isolation: CasCiphertextIsolationForm::IndependentFromSeedHostObligations,
        hit_access_boundary: CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth,
        declared_tarball_byte_ceiling: Some(declaration.max_tarball_byte_length().get()),
    }
}

pub(super) fn default_commit_provenance(
    declaration: &CasMemberDeclaration,
) -> CasCommitProvenanceInput {
    if declaration
        .accepted_commit_provenance_kinds()
        .contains(&CasCommitProvenanceKind::PublicUpstreamIngest)
    {
        CasCommitProvenanceInput::PublicUpstreamIngest
    } else {
        CasCommitProvenanceInput::AuthorizedCiphertextDecryption {
            deployment_id: protocol_products::deployment_identity::build_deployment_id(
                Default::default(),
            ),
            reauthorizable_after_eviction: true,
        }
    }
}

pub(super) fn default_commit_pin_slot(
    declaration: &CasMemberDeclaration,
    seed: u8,
) -> CasProjectPinSlot {
    if declaration
        .accepted_pin_forms()
        .contains(&CasPinFormDescriptor::Unpinned)
    {
        CasProjectPinSlot {
            pin_form: CasPinFormDescriptor::Unpinned,
            project_pin_id: None,
        }
    } else {
        let pin_id = CasProjectPinId::try_new(CasProjectPinIdConstructorParams {
            bytes: [seed.max(1); protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES],
        })
        .expect("non-zero pin id");
        CasProjectPinSlot {
            pin_form: CasPinFormDescriptor::LiveProjectPinned,
            project_pin_id: Some(pin_id),
        }
    }
}

pub(super) fn verify_single_producer_call(
    deps: &CasProducerContractDeps<'_>,
    params: CasProducerContractParams,
    member: &CasRegisteredMember,
    plan_params: CasStagePlanParams,
    operation_input: CasOperationInput,
    ticket_sample: &CasContractTicketSample,
    idempotency_key: StageIdempotencyKey,
) -> InternalProducerOutputReturn {
    let operation = plan_params.operation;
    let single_use_ticket = mint_contract_ticket(ticket_sample);
    let input = CasInput {
        operation_input,
        single_use_ticket,
    };
    let expected_slot_forms = accept_cas_forms(
        &CasAcceptanceDeps {},
        CasAcceptanceParams {
            declaration: member.declaration.clone(),
            plan_params,
        },
        CasAcceptancePayload {
            input_forms: input.input_slot_forms(),
            requested_execution_scope: Some(idempotency_key.scope_kind()),
        },
    )
    .map_err(|refusal| CasProducerContractError::CheckViolation {
        check: CasProducerContractCheck::AcceptedInvocation,
        operation,
        detail: format!("producer input failed accept_cas_forms: {refusal}"),
    })?;

    let payload = CasCallPayload {
        idempotency_key,
        recovery_fencing_token: None,
        envelope: CasInvocationEnvelope::Fresh(Box::new(input)),
    };
    let output = block_on_future(call_cas(
        deps.call_deps,
        CasCallParams {
            identifier: params.identifier,
            plan_params,
        },
        payload,
    ))
    .map_err(|err| CasProducerContractError::CheckViolation {
        check: CasProducerContractCheck::AcceptedInvocation,
        operation,
        detail: format!("admitted producer call returned Err: {err}"),
    })?;

    if output.settled_fencing_token().is_some() != operation.performs_irreversible_effect() {
        return Err(CasProducerContractError::CheckViolation {
            check: CasProducerContractCheck::FencingTokenPresence,
            operation,
            detail: format!(
                "settled_fencing_token presence ({}) disagreed with performs_irreversible_effect ({})",
                output.settled_fencing_token().is_some(),
                operation.performs_irreversible_effect()
            ),
        });
    }
    if output.operation_kind() != operation {
        return Err(CasProducerContractError::CheckViolation {
            check: CasProducerContractCheck::OperationAlignment,
            operation,
            detail: format!(
                "returned output operation '{}' disagreed with requested '{}'",
                output.operation_kind().name(),
                operation.name()
            ),
        });
    }
    if output.output_slot_forms() != expected_slot_forms {
        return Err(CasProducerContractError::CheckViolation {
            check: CasProducerContractCheck::SlotFormsMatch,
            operation,
            detail: "returned output_slot_forms disagreed with accept_cas_forms".to_owned(),
        });
    }
    if let Err(err) = output.validate_receipt() {
        let check = match &output {
            CasOutput::PinProject(pin) if !pin.resolving_projects.contains(&pin.project_pin_id) => {
                CasProducerContractCheck::PinSetMembership
            }
            CasOutput::UnpinProject(unpin)
                if unpin.resolving_projects.contains(&unpin.project_pin_id) =>
            {
                CasProducerContractCheck::PinSetMembership
            }
            CasOutput::CommitArtifact(_)
            | CasOutput::FinalizeCommit(_)
            | CasOutput::CompensateCommit(_)
            | CasOutput::ServeHit(_)
            | CasOutput::PinProject(_)
            | CasOutput::UnpinProject(_)
            | CasOutput::EnforceQuotaEviction(_)
            | CasOutput::InspectCachePolicy(_) => CasProducerContractCheck::ReceiptConformance,
        };
        return Err(CasProducerContractError::CheckViolation {
            check,
            operation,
            detail: format!("CasOutput::validate_receipt failed: {err}"),
        });
    }
    Ok(output)
}

pub(super) fn verify_served_hit(
    output: &CasOutput,
    fixture: &CasVerifiedTarballFixture,
    expected_root_form: CasRootFormDescriptor,
) -> InternalProducerUnitReturn {
    match output {
        CasOutput::ServeHit(hit) => {
            if hit.served_tarball.verified_root != fixture.verified_root
                || hit.served_tarball.tarball_byte_length != fixture.tarball_byte_length
                || hit.served_tarball.root_form != expected_root_form
            {
                return Err(CasProducerContractError::CheckViolation {
                    check: CasProducerContractCheck::ServedHitIntegrity,
                    operation: CasOperationKind::ServeHit,
                    detail:
                        "served tarball root, form, or byte length disagreed with committed fixture"
                            .to_owned(),
                });
            }
            Ok(())
        }
        CasOutput::CommitArtifact(_)
        | CasOutput::FinalizeCommit(_)
        | CasOutput::CompensateCommit(_)
        | CasOutput::PinProject(_)
        | CasOutput::UnpinProject(_)
        | CasOutput::EnforceQuotaEviction(_)
        | CasOutput::InspectCachePolicy(_) => Err(CasProducerContractError::CheckViolation {
            check: CasProducerContractCheck::OperationAlignment,
            operation: CasOperationKind::ServeHit,
            detail: "expected ServeHit output".to_owned(),
        }),
    }
}

pub(super) fn verify_pin_membership(
    output: &CasOutput,
    pin_id: CasProjectPinId,
    expect_present: bool,
) -> InternalProducerUnitReturn {
    match output {
        CasOutput::PinProject(out) if expect_present => {
            if !out.resolving_projects.contains(&pin_id) {
                return Err(CasProducerContractError::CheckViolation {
                    check: CasProducerContractCheck::PinSetMembership,
                    operation: CasOperationKind::PinProject,
                    detail: "pinned project_pin_id absent from resolving_projects".to_owned(),
                });
            }
            Ok(())
        }
        CasOutput::UnpinProject(out) if !expect_present => {
            if out.resolving_projects.contains(&pin_id) {
                return Err(CasProducerContractError::CheckViolation {
                    check: CasProducerContractCheck::PinSetMembership,
                    operation: CasOperationKind::UnpinProject,
                    detail: "unpinned project_pin_id still present in resolving_projects"
                        .to_owned(),
                });
            }
            Ok(())
        }
        CasOutput::CommitArtifact(_)
        | CasOutput::FinalizeCommit(_)
        | CasOutput::CompensateCommit(_)
        | CasOutput::ServeHit(_)
        | CasOutput::PinProject(_)
        | CasOutput::UnpinProject(_)
        | CasOutput::EnforceQuotaEviction(_)
        | CasOutput::InspectCachePolicy(_) => Err(CasProducerContractError::CheckViolation {
            check: CasProducerContractCheck::PinSetMembership,
            operation: if expect_present {
                CasOperationKind::PinProject
            } else {
                CasOperationKind::UnpinProject
            },
            detail: "unexpected output variant for pin membership check".to_owned(),
        }),
    }
}
