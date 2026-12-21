//! Private scenario runners (family `call_ingest`, tarball fetch/faults, release attestations, `PC-02` escrow provenance, and opaque `MemberSource` checks) invoked by [`super::contract::run_ingest_port_contract`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;

use crate::call::{
    IngestCallDeps, IngestCallParams, IngestCallPayload, IngestRegisteredMember, call_ingest,
};
use crate::declaration::{
    IngestAttestationSchemePolicy, IngestMemberDeclaration, IngestOperationKind,
};
use crate::error::IngestDisposition;
use crate::port::{IngestInput, IngestInvocationEnvelope, IngestPortParams, IngestPortPayload};

use super::contract_verify::{
    EncodedContractFixtures, ExpectedRefusalProbe, build_plan_for_declaration,
    invoke_expect_refusal, verify_attestation_output, verify_escrow_output, verify_tarball_output,
};
use super::interface::{
    IngestPortContractCheck, IngestPortContractDeps, IngestPortContractError,
    IngestPortContractPayload, IngestUpstreamFaultScenario,
};

pub(super) struct ScenarioRunState<'a> {
    pub(super) deps: &'a IngestPortContractDeps,
    pub(super) declaration: &'a IngestMemberDeclaration,
    pub(super) payload: &'a IngestPortContractPayload,
    pub(super) key: StageIdempotencyKey,
    pub(super) fixtures: &'a EncodedContractFixtures,
    pub(super) scenario_cases_verified: usize,
    pub(super) verified_checks: BTreeSet<IngestPortContractCheck>,
}

pub(super) async fn run_call_and_tarball_scenarios(
    ctx: &mut ScenarioRunState<'_>,
) -> Result<(), IngestPortContractError> {
    let base_port_params = IngestPortParams {
        plan_params: ctx.fixtures.base_tarball_plan,
    };
    let retry_port_params = IngestPortParams {
        plan_params: ctx.fixtures.retry_tarball_plan,
    };

    // 2. FamilyCallEntrypointDispatch (registered + unselected identifier)
    let registered_deps = IngestCallDeps {
        members: BTreeMap::from([(
            ctx.declaration.identifier(),
            IngestRegisteredMember {
                declaration: ctx.declaration.clone(),
                port: Arc::clone(&ctx.deps.operational_member),
            },
        )]),
    };
    let call_params = IngestCallParams {
        identifier: ctx.declaration.identifier(),
        plan_params: ctx.fixtures.base_tarball_plan,
    };
    let dispatched = call_ingest(
        &registered_deps,
        call_params,
        IngestCallPayload {
            stage_idempotency_key: ctx.key,
            envelope: IngestInvocationEnvelope::Fresh(IngestInput::TarballFetchRequest(
                ctx.fixtures.primary_tarball_base.clone(),
            )),
        },
    )
    .await
    .map_err(
        |error| IngestPortContractError::UnexpectedInvocationFailure {
            check: IngestPortContractCheck::FamilyCallEntrypointDispatch,
            operation_kind: IngestOperationKind::FetchUpstreamTarball,
            error: Box::new(error),
        },
    )?;
    verify_tarball_output(
        IngestPortContractCheck::FamilyCallEntrypointDispatch,
        base_port_params,
        &dispatched,
        &ctx.fixtures.primary_tarball_view,
    )?;
    ctx.scenario_cases_verified = ctx.scenario_cases_verified.saturating_add(1);

    let empty_deps = IngestCallDeps {
        members: BTreeMap::new(),
    };
    match call_ingest(
        &empty_deps,
        call_params,
        IngestCallPayload {
            stage_idempotency_key: ctx.key,
            envelope: IngestInvocationEnvelope::Fresh(IngestInput::TarballFetchRequest(
                ctx.fixtures.primary_tarball_base.clone(),
            )),
        },
    )
    .await
    {
        Ok(output) => {
            return Err(IngestPortContractError::ExpectedRefusalAdmitted {
                check: IngestPortContractCheck::FamilyCallEntrypointDispatch,
                operation_kind: IngestOperationKind::FetchUpstreamTarball,
                output_slot: output.output_slot(),
            });
        }
        Err(error) if error.disposition() != IngestDisposition::PreEffectFailure => {
            return Err(IngestPortContractError::WrongFailureClassification {
                check: IngestPortContractCheck::FamilyCallEntrypointDispatch,
                expected_disposition: IngestDisposition::PreEffectFailure,
                actual_disposition: error.disposition(),
                error: Box::new(error),
            });
        }
        Err(_) => {
            ctx.scenario_cases_verified = ctx.scenario_cases_verified.saturating_add(1);
        }
    }
    ctx.verified_checks
        .insert(IngestPortContractCheck::FamilyCallEntrypointDispatch);

    // 3. VerifiedImmutableTarballFetch
    let fetched = ctx
        .deps
        .operational_member
        .invoke(
            base_port_params,
            IngestPortPayload {
                stage_idempotency_key: ctx.key,
                envelope: IngestInvocationEnvelope::Fresh(IngestInput::TarballFetchRequest(
                    ctx.fixtures.primary_tarball_base.clone(),
                )),
            },
        )
        .await
        .map_err(
            |error| IngestPortContractError::UnexpectedInvocationFailure {
                check: IngestPortContractCheck::VerifiedImmutableTarballFetch,
                operation_kind: IngestOperationKind::FetchUpstreamTarball,
                error: Box::new(error),
            },
        )?;
    verify_tarball_output(
        IngestPortContractCheck::VerifiedImmutableTarballFetch,
        base_port_params,
        &fetched,
        &ctx.fixtures.primary_tarball_view,
    )?;
    ctx.scenario_cases_verified = ctx.scenario_cases_verified.saturating_add(1);
    invoke_expect_refusal(
        ExpectedRefusalProbe {
            member: ctx.deps.operational_member.as_ref(),
            check: IngestPortContractCheck::VerifiedImmutableTarballFetch,
            port_params: base_port_params,
            stage_idempotency_key: ctx.key,
            input: IngestInput::TarballFetchRequest(
                ctx.fixtures.mismatched_integrity_tarball.clone(),
            ),
            expected_disposition: IngestDisposition::ValueRefusal,
            require_member_source: false,
        },
        &mut ctx.scenario_cases_verified,
    )
    .await?;
    ctx.verified_checks
        .insert(IngestPortContractCheck::VerifiedImmutableTarballFetch);

    // 4. UpstreamAbsenceNotFound
    invoke_expect_refusal(
        ExpectedRefusalProbe {
            member: ctx.deps.operational_member.as_ref(),
            check: IngestPortContractCheck::UpstreamAbsenceNotFound,
            port_params: base_port_params,
            stage_idempotency_key: ctx.key,
            input: IngestInput::TarballFetchRequest(ctx.fixtures.unhosted_tarball.clone()),
            expected_disposition: IngestDisposition::ValueRefusal,
            require_member_source: false,
        },
        &mut ctx.scenario_cases_verified,
    )
    .await?;
    ctx.verified_checks
        .insert(IngestPortContractCheck::UpstreamAbsenceNotFound);

    // 5. TransientRetryAndOutageExhaustion
    let transient_member =
        &ctx.deps.fault_members[&IngestUpstreamFaultScenario::TransientRecoveryWithinBudget];
    let recovered = transient_member
        .invoke(
            retry_port_params,
            IngestPortPayload {
                stage_idempotency_key: ctx.key,
                envelope: IngestInvocationEnvelope::Fresh(IngestInput::TarballFetchRequest(
                    ctx.fixtures.primary_tarball_retry.clone(),
                )),
            },
        )
        .await
        .map_err(
            |error| IngestPortContractError::UnexpectedInvocationFailure {
                check: IngestPortContractCheck::TransientRetryAndOutageExhaustion,
                operation_kind: IngestOperationKind::FetchUpstreamTarball,
                error: Box::new(error),
            },
        )?;
    verify_tarball_output(
        IngestPortContractCheck::TransientRetryAndOutageExhaustion,
        retry_port_params,
        &recovered,
        &ctx.fixtures.primary_tarball_view,
    )?;
    ctx.scenario_cases_verified = ctx.scenario_cases_verified.saturating_add(1);

    let outage_member =
        &ctx.deps.fault_members[&IngestUpstreamFaultScenario::PersistentOutageExhausted];
    invoke_expect_refusal(
        ExpectedRefusalProbe {
            member: outage_member.as_ref(),
            check: IngestPortContractCheck::TransientRetryAndOutageExhaustion,
            port_params: retry_port_params,
            stage_idempotency_key: ctx.key,
            input: IngestInput::TarballFetchRequest(ctx.fixtures.primary_tarball_retry.clone()),
            expected_disposition: IngestDisposition::PreEffectFailure,
            require_member_source: false,
        },
        &mut ctx.scenario_cases_verified,
    )
    .await?;
    ctx.verified_checks
        .insert(IngestPortContractCheck::TransientRetryAndOutageExhaustion);

    // 6. TarballMutabilityAndByteBounds
    for scenario in [
        IngestUpstreamFaultScenario::MutableUpstreamHeaders,
        IngestUpstreamFaultScenario::TruncatedTarballStream,
        IngestUpstreamFaultScenario::OversizedTarballPayload,
    ] {
        let member = &ctx.deps.fault_members[&scenario];
        invoke_expect_refusal(
            ExpectedRefusalProbe {
                member: member.as_ref(),
                check: IngestPortContractCheck::TarballMutabilityAndByteBounds,
                port_params: base_port_params,
                stage_idempotency_key: ctx.key,
                input: IngestInput::TarballFetchRequest(ctx.fixtures.primary_tarball_base.clone()),
                expected_disposition: IngestDisposition::ValueRefusal,
                require_member_source: false,
            },
            &mut ctx.scenario_cases_verified,
        )
        .await?;
    }
    ctx.verified_checks
        .insert(IngestPortContractCheck::TarballMutabilityAndByteBounds);

    // 7. CorruptedTarballRootRefusal
    let corrupted_member =
        &ctx.deps.fault_members[&IngestUpstreamFaultScenario::CorruptedTarballCommitment];
    invoke_expect_refusal(
        ExpectedRefusalProbe {
            member: corrupted_member.as_ref(),
            check: IngestPortContractCheck::CorruptedTarballRootRefusal,
            port_params: base_port_params,
            stage_idempotency_key: ctx.key,
            input: IngestInput::TarballFetchRequest(ctx.fixtures.primary_tarball_base.clone()),
            expected_disposition: IngestDisposition::ValueRefusal,
            require_member_source: false,
        },
        &mut ctx.scenario_cases_verified,
    )
    .await?;
    ctx.verified_checks
        .insert(IngestPortContractCheck::CorruptedTarballRootRefusal);
    Ok(())
}

pub(super) async fn run_attestation_escrow_and_opaque_scenarios(
    ctx: &mut ScenarioRunState<'_>,
) -> Result<(), IngestPortContractError> {
    let base_budget = ctx.fixtures.base_tarball_plan.call_budget;

    // 8. VerifiedP256AndP384Attestations
    for (policy, query_view, encoded_query) in &ctx.fixtures.policy_attestations {
        let att_port_params = IngestPortParams {
            plan_params: build_plan_for_declaration(
                ctx.declaration,
                IngestOperationKind::VerifyReleaseAttestation,
                *policy,
                base_budget,
            )?,
        };
        let out = ctx
            .deps
            .operational_member
            .invoke(
                att_port_params,
                IngestPortPayload {
                    stage_idempotency_key: ctx.key,
                    envelope: IngestInvocationEnvelope::Fresh(
                        IngestInput::AttestationVerificationQuery(encoded_query.clone()),
                    ),
                },
            )
            .await
            .map_err(
                |error| IngestPortContractError::UnexpectedInvocationFailure {
                    check: IngestPortContractCheck::VerifiedP256AndP384Attestations,
                    operation_kind: IngestOperationKind::VerifyReleaseAttestation,
                    error: Box::new(error),
                },
            )?;
        verify_attestation_output(
            IngestPortContractCheck::VerifiedP256AndP384Attestations,
            att_port_params,
            &out,
            query_view,
        )?;
        ctx.scenario_cases_verified = ctx.scenario_cases_verified.saturating_add(1);
    }
    let base_att_params = IngestPortParams {
        plan_params: build_plan_for_declaration(
            ctx.declaration,
            IngestOperationKind::VerifyReleaseAttestation,
            ctx.fixtures.base_policy,
            base_budget,
        )?,
    };
    let absence_out = ctx
        .deps
        .operational_member
        .invoke(
            base_att_params,
            IngestPortPayload {
                stage_idempotency_key: ctx.key,
                envelope: IngestInvocationEnvelope::Fresh(
                    IngestInput::AttestationVerificationQuery(
                        ctx.fixtures.recorded_absence_att.clone(),
                    ),
                ),
            },
        )
        .await
        .map_err(
            |error| IngestPortContractError::UnexpectedInvocationFailure {
                check: IngestPortContractCheck::VerifiedP256AndP384Attestations,
                operation_kind: IngestOperationKind::VerifyReleaseAttestation,
                error: Box::new(error),
            },
        )?;
    verify_attestation_output(
        IngestPortContractCheck::VerifiedP256AndP384Attestations,
        base_att_params,
        &absence_out,
        &ctx.payload.recorded_absence_query,
    )?;
    ctx.scenario_cases_verified = ctx.scenario_cases_verified.saturating_add(1);
    ctx.verified_checks
        .insert(IngestPortContractCheck::VerifiedP256AndP384Attestations);

    // 9. AttestationPolicyAndKeyWindow
    let p256_only_att_params = IngestPortParams {
        plan_params: build_plan_for_declaration(
            ctx.declaration,
            IngestOperationKind::VerifyReleaseAttestation,
            IngestAttestationSchemePolicy::EcdsaP256Only,
            base_budget,
        )?,
    };
    invoke_expect_refusal(
        ExpectedRefusalProbe {
            member: ctx.deps.operational_member.as_ref(),
            check: IngestPortContractCheck::AttestationPolicyAndKeyWindow,
            port_params: p256_only_att_params,
            stage_idempotency_key: ctx.key,
            input: IngestInput::AttestationVerificationQuery(
                ctx.fixtures.disallowed_scheme_att.clone(),
            ),
            expected_disposition: IngestDisposition::ValueRefusal,
            require_member_source: false,
        },
        &mut ctx.scenario_cases_verified,
    )
    .await?;
    invoke_expect_refusal(
        ExpectedRefusalProbe {
            member: ctx.deps.operational_member.as_ref(),
            check: IngestPortContractCheck::AttestationPolicyAndKeyWindow,
            port_params: base_att_params,
            stage_idempotency_key: ctx.key,
            input: IngestInput::AttestationVerificationQuery(
                ctx.fixtures.untrusted_key_att.clone(),
            ),
            expected_disposition: IngestDisposition::ValueRefusal,
            require_member_source: false,
        },
        &mut ctx.scenario_cases_verified,
    )
    .await?;
    ctx.verified_checks
        .insert(IngestPortContractCheck::AttestationPolicyAndKeyWindow);

    // 10. ForgedOrMismatchedPreimageSignature
    invoke_expect_refusal(
        ExpectedRefusalProbe {
            member: ctx.deps.operational_member.as_ref(),
            check: IngestPortContractCheck::ForgedOrMismatchedPreimageSignature,
            port_params: base_att_params,
            stage_idempotency_key: ctx.key,
            input: IngestInput::AttestationVerificationQuery(ctx.fixtures.forged_sig_att.clone()),
            expected_disposition: IngestDisposition::ValueRefusal,
            require_member_source: false,
        },
        &mut ctx.scenario_cases_verified,
    )
    .await?;
    ctx.verified_checks
        .insert(IngestPortContractCheck::ForgedOrMismatchedPreimageSignature);

    // 11. EscrowCoexistenceAndDeadRootIsolation
    let escrow_port_params = IngestPortParams {
        plan_params: ctx.fixtures.escrow_plan,
    };
    let coexisting_out = ctx
        .deps
        .operational_member
        .invoke(
            escrow_port_params,
            IngestPortPayload {
                stage_idempotency_key: ctx.key,
                envelope: IngestInvocationEnvelope::Fresh(
                    IngestInput::EscrowProvenanceBindingInput(
                        ctx.fixtures.coexisting_escrow.clone(),
                    ),
                ),
            },
        )
        .await
        .map_err(
            |error| IngestPortContractError::UnexpectedInvocationFailure {
                check: IngestPortContractCheck::EscrowCoexistenceAndDeadRootIsolation,
                operation_kind: IngestOperationKind::BindEscrowProvenance,
                error: Box::new(error),
            },
        )?;
    verify_escrow_output(
        IngestPortContractCheck::EscrowCoexistenceAndDeadRootIsolation,
        escrow_port_params,
        &coexisting_out,
        &ctx.payload.coexisting_escrow_input,
        false,
    )?;
    ctx.scenario_cases_verified = ctx.scenario_cases_verified.saturating_add(1);

    let recovery_out = ctx
        .deps
        .operational_member
        .invoke(
            escrow_port_params,
            IngestPortPayload {
                stage_idempotency_key: ctx.key,
                envelope: IngestInvocationEnvelope::Fresh(
                    IngestInput::EscrowProvenanceBindingInput(ctx.fixtures.recovery_escrow.clone()),
                ),
            },
        )
        .await
        .map_err(
            |error| IngestPortContractError::UnexpectedInvocationFailure {
                check: IngestPortContractCheck::EscrowCoexistenceAndDeadRootIsolation,
                operation_kind: IngestOperationKind::BindEscrowProvenance,
                error: Box::new(error),
            },
        )?;
    verify_escrow_output(
        IngestPortContractCheck::EscrowCoexistenceAndDeadRootIsolation,
        escrow_port_params,
        &recovery_out,
        &ctx.payload.dead_root_recovery_escrow_input,
        true,
    )?;
    ctx.scenario_cases_verified = ctx.scenario_cases_verified.saturating_add(1);

    invoke_expect_refusal(
        ExpectedRefusalProbe {
            member: ctx.deps.operational_member.as_ref(),
            check: IngestPortContractCheck::EscrowCoexistenceAndDeadRootIsolation,
            port_params: escrow_port_params,
            stage_idempotency_key: ctx.key,
            input: IngestInput::EscrowProvenanceBindingInput(ctx.fixtures.conflict_escrow.clone()),
            expected_disposition: IngestDisposition::ValueRefusal,
            require_member_source: false,
        },
        &mut ctx.scenario_cases_verified,
    )
    .await?;
    ctx.verified_checks
        .insert(IngestPortContractCheck::EscrowCoexistenceAndDeadRootIsolation);

    // 12. OpaqueMemberSourcePreservation
    let opaque_member =
        &ctx.deps.fault_members[&IngestUpstreamFaultScenario::OpaqueTransportMemberFault];
    invoke_expect_refusal(
        ExpectedRefusalProbe {
            member: opaque_member.as_ref(),
            check: IngestPortContractCheck::OpaqueMemberSourcePreservation,
            port_params: IngestPortParams {
                plan_params: ctx.fixtures.base_tarball_plan,
            },
            stage_idempotency_key: ctx.key,
            input: IngestInput::TarballFetchRequest(ctx.fixtures.primary_tarball_base.clone()),
            expected_disposition: IngestDisposition::PreEffectFailure,
            require_member_source: true,
        },
        &mut ctx.scenario_cases_verified,
    )
    .await?;
    ctx.verified_checks
        .insert(IngestPortContractCheck::OpaqueMemberSourcePreservation);
    Ok(())
}
