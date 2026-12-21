//! Port-contract check 4: compensable saga visibility and `InspectArchive` parity.

use crate::call::{MaterializeMerkleFixtureParams, MaterializeMerkleFixturePayload};
use crate::declaration::{
    SeedHostCustodyState, SeedHostEvictionPolicy, SeedHostFinalityMode, SeedHostHoldingKind,
    SeedHostInput, SeedHostInputConstructorParams, SeedHostInspectArchiveRequest,
    SeedHostInspectArchiveRequestConstructorParams, SeedHostInvocationEnvelope, SeedHostObjectRole,
    SeedHostOperationKind, SeedHostOperationPayload, SeedHostOutputPayload,
    SeedHostSettlementRequest, SeedHostSettlementRequestConstructorParams,
};

use super::contract_checks_custody::CustodyCheckContext;
use super::contract_helpers::{
    PinBuildParams, build_ciphertext_pin_input, build_stage_plan, expect_ok_output, invoke_entry,
    make_stage_key, materialize_fixture, prepare_subject,
};
use super::interface::{SeedHostPortContractCheck, SeedHostPortContractError};
use super::interface_contract::InternalCheckCasesReturn;

pub(super) async fn check_compensable_saga_and_archive_parity(
    ctx: &CustodyCheckContext<'_>,
    seq: &mut u64,
) -> InternalCheckCasesReturn {
    let check = SeedHostPortContractCheck::CompensableSagaVisibilityAndArchiveParity;
    let scope = ctx.declaration.authority_scope();
    let ops = scope.admitted_operations();
    if !ops.contains(&SeedHostOperationKind::PinCustody)
        || !ops.contains(&SeedHostOperationKind::FinalizeCustody)
        || !ops.contains(&SeedHostOperationKind::CompensateCustody)
        || !ops.contains(&SeedHostOperationKind::InspectArchive)
        || !ctx
            .declaration
            .finality()
            .admitted_custody_finality_modes()
            .contains(&SeedHostFinalityMode::Compensable)
    {
        return Ok(1_u32);
    }

    let subject = prepare_subject(
        ctx.subject_factory,
        ctx.declaration,
        ctx.initial_unix_millis,
        check,
    )
    .await?;
    let leaf_len = ctx.defaults.scheme_id.leaf_byte_length();
    let total_bytes = u64::try_from(leaf_len).unwrap_or(4_096_u64);
    let fixture = materialize_fixture(
        ctx.subject_factory,
        check,
        MaterializeMerkleFixtureParams {
            object_role: SeedHostObjectRole::Ciphertext,
            scheme_id: ctx.defaults.scheme_id,
            merkle_codec_kind: ctx.defaults.merkle_codec,
            challenged_leaf_index: 0,
        },
        MaterializeMerkleFixturePayload {
            object_bytes: vec![ctx.sample.fill_b; leaf_len],
            challenge_nonce: ctx.sample.nonce,
        },
    )
    .await?;
    let quota = scope.max_capacity_quota();

    // 1. Compensable PinCustody -> Provisional, invisible in InspectArchive
    *seq = seq.saturating_add(1_u64);
    let prov_out = expect_ok_output(
        check,
        SeedHostOperationKind::PinCustody,
        invoke_entry(
            ctx.entry_mode,
            ctx.declaration.member_id(),
            &subject.member_handle,
            build_stage_plan(
                ctx.defaults,
                SeedHostOperationKind::PinCustody,
                Some(SeedHostObjectRole::Ciphertext),
                Some(SeedHostHoldingKind::Obligated),
                quota,
                SeedHostEvictionPolicy::EvictVoluntaryLru,
                Some(SeedHostFinalityMode::Compensable),
            )?,
            make_stage_key(ctx.seed, *seq, subject.current_unix_millis)?,
            SeedHostInvocationEnvelope::Fresh(build_ciphertext_pin_input(PinBuildParams {
                defaults: ctx.defaults,
                fixture: &fixture,
                total_bytes,
                holding_kind: SeedHostHoldingKind::Obligated,
                locators: Vec::new(),
                single_use_ticket: None,
            })?),
        )
        .await,
    )?;
    if !matches!(
        prov_out.payload(),
        SeedHostOutputPayload::CustodyPinned { holding, .. }
            if holding.custody_state() == SeedHostCustodyState::Provisional
    ) {
        return Err(SeedHostPortContractError::ProtocolStateInvariantViolation {
            check,
            operation: SeedHostOperationKind::PinCustody,
        });
    }

    let inspect_plan = build_stage_plan(
        ctx.defaults,
        SeedHostOperationKind::InspectArchive,
        None,
        None,
        quota,
        SeedHostEvictionPolicy::EvictVoluntaryLru,
        None,
    )?;
    let make_inspect_input = || -> Result<SeedHostInput, SeedHostPortContractError> {
        let req = SeedHostInspectArchiveRequest::try_new(
            SeedHostInspectArchiveRequestConstructorParams {
                object_role: None,
                target_root: None,
                deployment_id: None,
                holding_kind: None,
            },
        )
        .map_err(SeedHostPortContractError::Declaration)?;
        SeedHostInput::try_new(SeedHostInputConstructorParams {
            payload: SeedHostOperationPayload::InspectArchive(req),
        })
        .map_err(|e| SeedHostPortContractError::Declaration(e.reason().clone()))
    };

    *seq = seq.saturating_add(1_u64);
    let arch_before = expect_ok_output(
        check,
        SeedHostOperationKind::InspectArchive,
        invoke_entry(
            ctx.entry_mode,
            ctx.declaration.member_id(),
            &subject.member_handle,
            inspect_plan,
            make_stage_key(ctx.seed, *seq, subject.current_unix_millis)?,
            SeedHostInvocationEnvelope::Fresh(make_inspect_input()?),
        )
        .await,
    )?;
    if !matches!(
        arch_before.payload(),
        SeedHostOutputPayload::ArchiveSnapshot { holdings } if holdings.is_empty()
    ) {
        return Err(SeedHostPortContractError::ProtocolStateInvariantViolation {
            check,
            operation: SeedHostOperationKind::InspectArchive,
        });
    }

    // 2. FinalizeCustody -> visible in InspectArchive
    let fin_plan = build_stage_plan(
        ctx.defaults,
        SeedHostOperationKind::FinalizeCustody,
        Some(SeedHostObjectRole::Ciphertext),
        None,
        quota,
        SeedHostEvictionPolicy::EvictVoluntaryLru,
        Some(SeedHostFinalityMode::Resumable),
    )?;
    let fin_req = SeedHostSettlementRequest::try_new(SeedHostSettlementRequestConstructorParams {
        operation: SeedHostOperationKind::FinalizeCustody,
        object_role: SeedHostObjectRole::Ciphertext,
        target_root: fixture.target_root.clone(),
    })
    .map_err(SeedHostPortContractError::Declaration)?;
    let fin_input = SeedHostInput::try_new(SeedHostInputConstructorParams {
        payload: SeedHostOperationPayload::Settlement(fin_req),
    })
    .map_err(|e| SeedHostPortContractError::Declaration(e.reason().clone()))?;
    *seq = seq.saturating_add(1_u64);
    let fin_out = expect_ok_output(
        check,
        SeedHostOperationKind::FinalizeCustody,
        invoke_entry(
            ctx.entry_mode,
            ctx.declaration.member_id(),
            &subject.member_handle,
            fin_plan,
            make_stage_key(ctx.seed, *seq, subject.current_unix_millis)?,
            SeedHostInvocationEnvelope::Fresh(fin_input),
        )
        .await,
    )?;
    if !matches!(
        fin_out.payload(),
        SeedHostOutputPayload::CustodyFinalized { holding }
            if holding.custody_state().is_visible_in_archive()
    ) {
        return Err(SeedHostPortContractError::ProtocolStateInvariantViolation {
            check,
            operation: SeedHostOperationKind::FinalizeCustody,
        });
    }

    *seq = seq.saturating_add(1_u64);
    let arch_after = expect_ok_output(
        check,
        SeedHostOperationKind::InspectArchive,
        invoke_entry(
            ctx.entry_mode,
            ctx.declaration.member_id(),
            &subject.member_handle,
            inspect_plan,
            make_stage_key(ctx.seed, *seq, subject.current_unix_millis)?,
            SeedHostInvocationEnvelope::Fresh(make_inspect_input()?),
        )
        .await,
    )?;
    if !matches!(
        arch_after.payload(),
        SeedHostOutputPayload::ArchiveSnapshot { holdings } if holdings.len() == 1
    ) {
        return Err(SeedHostPortContractError::ProtocolStateInvariantViolation {
            check,
            operation: SeedHostOperationKind::InspectArchive,
        });
    }
    Ok(4_u32)
}
