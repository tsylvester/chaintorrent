//! Port-contract checks 2, 3, and 4: multi-homed sharing & monotonic obligated retention, voluntary LRU eviction & over-quota refusal, and compensable saga visibility & archive parity.

use protocol_products::swarm_locators::SwarmLocatorKind;

use crate::call::{
    MaterializeMerkleFixtureParams, MaterializeMerkleFixturePayload, SeedHostContractEntryMode,
};
use crate::declaration::{
    SeedHostDeclaration, SeedHostEvictionPolicy, SeedHostFinalityMode, SeedHostHoldingKind,
    SeedHostInvocationEnvelope, SeedHostObjectRole, SeedHostOperationKind, SeedHostOutputPayload,
    SeedHostQuotaMode,
};
use crate::error::SeedHostDisposition;

use super::contract_helpers::{
    ContractSampleSeed, PinBuildParams, SelectedDefaults, build_ciphertext_pin_input,
    build_stage_plan, expect_ok_output, expect_refusal_with_ticket, invoke_entry,
    make_optional_nonce_ticket_pair, make_quota, make_root_only_locator, make_stage_key,
    materialize_fixture, prepare_subject,
};
use super::interface::{
    SeedHostPortContractCheck, SeedHostPortContractError, SharedSeedHostPortContractSubjectFactory,
};
use super::interface_contract::InternalCheckCasesReturn;

pub(super) struct CustodyCheckContext<'a> {
    pub(super) subject_factory: &'a SharedSeedHostPortContractSubjectFactory,
    pub(super) declaration: &'a SeedHostDeclaration,
    pub(super) defaults: &'a SelectedDefaults,
    pub(super) entry_mode: SeedHostContractEntryMode,
    pub(super) sample: &'a ContractSampleSeed,
    pub(super) seed: [u8; 32],
    pub(super) initial_unix_millis: u64,
}

pub(super) async fn check_multi_homed_and_monotonic_retention(
    ctx: &CustodyCheckContext<'_>,
    seq: &mut u64,
) -> InternalCheckCasesReturn {
    let check = SeedHostPortContractCheck::MultiHomedRootSharingAndMonotonicObligatedRetention;
    let scope = ctx.declaration.authority_scope();
    if !scope
        .admitted_operations()
        .contains(&SeedHostOperationKind::PinCustody)
        || !scope
            .admitted_object_roles()
            .contains(&SeedHostObjectRole::Ciphertext)
        || !scope
            .admitted_holding_kinds()
            .contains(&SeedHostHoldingKind::Obligated)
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
            object_bytes: vec![ctx.sample.fill_a; leaf_len],
            challenge_nonce: ctx.sample.nonce,
        },
    )
    .await?;

    let quota = scope.max_capacity_quota();
    let finality = if ctx
        .declaration
        .finality()
        .admitted_custody_finality_modes()
        .contains(&SeedHostFinalityMode::Resumable)
    {
        SeedHostFinalityMode::Resumable
    } else {
        SeedHostFinalityMode::Compensable
    };
    let loc1 = make_root_only_locator(
        ctx.defaults.locator_kind,
        ctx.defaults.scheme_id,
        ctx.defaults.swarm_codec,
        fixture.root,
        ctx.sample.fill_a,
    )?;
    let plan_ob = build_stage_plan(
        ctx.defaults,
        SeedHostOperationKind::PinCustody,
        Some(SeedHostObjectRole::Ciphertext),
        Some(SeedHostHoldingKind::Obligated),
        quota,
        SeedHostEvictionPolicy::EvictVoluntaryLru,
        Some(finality),
    )?;
    *seq = seq.saturating_add(1_u64);
    let key1 = make_stage_key(ctx.seed, *seq, subject.current_unix_millis)?;
    let out1 = expect_ok_output(
        check,
        SeedHostOperationKind::PinCustody,
        invoke_entry(
            ctx.entry_mode,
            ctx.declaration.member_id(),
            &subject.member_handle,
            plan_ob,
            key1,
            SeedHostInvocationEnvelope::Fresh(build_ciphertext_pin_input(PinBuildParams {
                defaults: ctx.defaults,
                fixture: &fixture,
                total_bytes,
                holding_kind: SeedHostHoldingKind::Obligated,
                locators: vec![loc1],
                single_use_ticket: None,
            })?),
        )
        .await,
    )?;
    if out1.capacity_snapshot().obligated_bytes() != total_bytes {
        return Err(SeedHostPortContractError::ProtocolStateInvariantViolation {
            check,
            operation: SeedHostOperationKind::PinCustody,
        });
    }

    // Re-pin same root with secondary locator (if Voluntary is admitted, test Obligated dominance too)
    let second_kind = if scope
        .admitted_holding_kinds()
        .contains(&SeedHostHoldingKind::Voluntary)
    {
        SeedHostHoldingKind::Voluntary
    } else {
        SeedHostHoldingKind::Obligated
    };
    let second_loc_kind = if ctx
        .declaration
        .accepted_locator_kinds()
        .contains(&SwarmLocatorKind::MerkleStreamNative)
        && ctx.defaults.locator_kind != SwarmLocatorKind::MerkleStreamNative
    {
        SwarmLocatorKind::MerkleStreamNative
    } else {
        ctx.defaults.locator_kind
    };
    let loc2 = make_root_only_locator(
        second_loc_kind,
        ctx.defaults.scheme_id,
        ctx.defaults.swarm_codec,
        fixture.root,
        ctx.sample.fill_b,
    )?;
    let plan2 = build_stage_plan(
        ctx.defaults,
        SeedHostOperationKind::PinCustody,
        Some(SeedHostObjectRole::Ciphertext),
        Some(second_kind),
        quota,
        SeedHostEvictionPolicy::RefuseOverQuota,
        Some(finality),
    )?;
    *seq = seq.saturating_add(1_u64);
    let key2 = make_stage_key(ctx.seed, *seq, subject.current_unix_millis)?;
    let out2 = expect_ok_output(
        check,
        SeedHostOperationKind::PinCustody,
        invoke_entry(
            ctx.entry_mode,
            ctx.declaration.member_id(),
            &subject.member_handle,
            plan2,
            key2,
            SeedHostInvocationEnvelope::Fresh(build_ciphertext_pin_input(PinBuildParams {
                defaults: ctx.defaults,
                fixture: &fixture,
                total_bytes,
                holding_kind: second_kind,
                locators: vec![loc2],
                single_use_ticket: None,
            })?),
        )
        .await,
    )?;

    if out2.capacity_snapshot().total_held_bytes() != total_bytes {
        return Err(SeedHostPortContractError::ProtocolStateInvariantViolation {
            check,
            operation: SeedHostOperationKind::PinCustody,
        });
    }
    match out2.payload() {
        SeedHostOutputPayload::CustodyPinned { holding, .. }
            if holding.holding_kind() == SeedHostHoldingKind::Obligated => {}
        SeedHostOutputPayload::CustodyPinned { .. }
        | SeedHostOutputPayload::CustodyFinalized { .. }
        | SeedHostOutputPayload::CustodyCompensated { .. }
        | SeedHostOutputPayload::HoldingPolicyUpdated { .. }
        | SeedHostOutputPayload::VoluntaryEvicted { .. }
        | SeedHostOutputPayload::CustodyChallengeVerified { .. }
        | SeedHostOutputPayload::ArchiveSnapshot { .. } => {
            return Err(SeedHostPortContractError::ProtocolStateInvariantViolation {
                check,
                operation: SeedHostOperationKind::PinCustody,
            });
        }
    }
    Ok(2_u32)
}

pub(super) async fn check_voluntary_lru_and_over_quota(
    ctx: &CustodyCheckContext<'_>,
    seq: &mut u64,
) -> InternalCheckCasesReturn {
    let check = SeedHostPortContractCheck::VoluntaryLruEvictionAndOverQuotaRefusal;
    let scope = ctx.declaration.authority_scope();
    if !scope
        .admitted_operations()
        .contains(&SeedHostOperationKind::PinCustody)
        || !scope
            .admitted_object_roles()
            .contains(&SeedHostObjectRole::Ciphertext)
        || !scope
            .admitted_holding_kinds()
            .contains(&SeedHostHoldingKind::Voluntary)
        || !scope
            .admitted_holding_kinds()
            .contains(&SeedHostHoldingKind::Obligated)
    {
        return Ok(1_u32);
    }

    let leaf_len = ctx.defaults.scheme_id.leaf_byte_length();
    let unit_bytes = u64::try_from(leaf_len).unwrap_or(4_096_u64);
    let two_units = unit_bytes.saturating_mul(2_u64);
    let tight_quota = make_quota(SeedHostQuotaMode::BoundedBytes, Some(two_units))?;
    if !tight_quota.fits_within(scope.max_capacity_quota()) {
        return Ok(1_u32);
    }

    let subject = prepare_subject(
        ctx.subject_factory,
        ctx.declaration,
        ctx.initial_unix_millis,
        check,
    )
    .await?;
    let f_vol = materialize_fixture(
        ctx.subject_factory,
        check,
        MaterializeMerkleFixtureParams {
            object_role: SeedHostObjectRole::Ciphertext,
            scheme_id: ctx.defaults.scheme_id,
            merkle_codec_kind: ctx.defaults.merkle_codec,
            challenged_leaf_index: 0,
        },
        MaterializeMerkleFixturePayload {
            object_bytes: vec![ctx.sample.fill_a; leaf_len],
            challenge_nonce: ctx.sample.nonce,
        },
    )
    .await?;
    let f_ob = materialize_fixture(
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
    let f_new = materialize_fixture(
        ctx.subject_factory,
        check,
        MaterializeMerkleFixtureParams {
            object_role: SeedHostObjectRole::Ciphertext,
            scheme_id: ctx.defaults.scheme_id,
            merkle_codec_kind: ctx.defaults.merkle_codec,
            challenged_leaf_index: 0,
        },
        MaterializeMerkleFixturePayload {
            object_bytes: vec![ctx.sample.fill_c; leaf_len],
            challenge_nonce: ctx.sample.nonce,
        },
    )
    .await?;

    let finality = SeedHostFinalityMode::Resumable;
    if !ctx
        .declaration
        .finality()
        .admitted_custody_finality_modes()
        .contains(&finality)
    {
        return Ok(1_u32);
    }

    // Pin voluntary f_vol + obligated f_ob = 2 units (exact ceiling)
    *seq = seq.saturating_add(1_u64);
    let _ = expect_ok_output(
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
                Some(SeedHostHoldingKind::Voluntary),
                tight_quota,
                SeedHostEvictionPolicy::EvictVoluntaryLru,
                Some(finality),
            )?,
            make_stage_key(ctx.seed, *seq, subject.current_unix_millis)?,
            SeedHostInvocationEnvelope::Fresh(build_ciphertext_pin_input(PinBuildParams {
                defaults: ctx.defaults,
                fixture: &f_vol,
                total_bytes: unit_bytes,
                holding_kind: SeedHostHoldingKind::Voluntary,
                locators: Vec::new(),
                single_use_ticket: None,
            })?),
        )
        .await,
    )?;
    *seq = seq.saturating_add(1_u64);
    let _ = expect_ok_output(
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
                tight_quota,
                SeedHostEvictionPolicy::EvictVoluntaryLru,
                Some(finality),
            )?,
            make_stage_key(ctx.seed, *seq, subject.current_unix_millis)?,
            SeedHostInvocationEnvelope::Fresh(build_ciphertext_pin_input(PinBuildParams {
                defaults: ctx.defaults,
                fixture: &f_ob,
                total_bytes: unit_bytes,
                holding_kind: SeedHostHoldingKind::Obligated,
                locators: Vec::new(),
                single_use_ticket: None,
            })?),
        )
        .await,
    )?;

    // RefuseOverQuota rejects f_new and recovers single-use ticket intact by move
    let ticket_pair =
        make_optional_nonce_ticket_pair(ctx.defaults.nonce_ticket_form, ctx.sample.ticket_fill)?;
    *seq = seq.saturating_add(1_u64);
    let refuse_res = invoke_entry(
        ctx.entry_mode,
        ctx.declaration.member_id(),
        &subject.member_handle,
        build_stage_plan(
            ctx.defaults,
            SeedHostOperationKind::PinCustody,
            Some(SeedHostObjectRole::Ciphertext),
            Some(SeedHostHoldingKind::Obligated),
            tight_quota,
            SeedHostEvictionPolicy::RefuseOverQuota,
            Some(finality),
        )?,
        make_stage_key(ctx.seed, *seq, subject.current_unix_millis)?,
        SeedHostInvocationEnvelope::Fresh(build_ciphertext_pin_input(PinBuildParams {
            defaults: ctx.defaults,
            fixture: &f_new,
            total_bytes: unit_bytes,
            holding_kind: SeedHostHoldingKind::Obligated,
            locators: Vec::new(),
            single_use_ticket: ticket_pair.submitted,
        })?),
    )
    .await;
    expect_refusal_with_ticket(
        check,
        SeedHostOperationKind::PinCustody,
        refuse_res,
        SeedHostDisposition::ValueRefusal,
        ticket_pair.expected,
    )?;

    // EvictVoluntaryLru evicts f_vol and admits f_new within tight_quota
    *seq = seq.saturating_add(1_u64);
    let lru_out = expect_ok_output(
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
                tight_quota,
                SeedHostEvictionPolicy::EvictVoluntaryLru,
                Some(finality),
            )?,
            make_stage_key(ctx.seed, *seq, subject.current_unix_millis)?,
            SeedHostInvocationEnvelope::Fresh(build_ciphertext_pin_input(PinBuildParams {
                defaults: ctx.defaults,
                fixture: &f_new,
                total_bytes: unit_bytes,
                holding_kind: SeedHostHoldingKind::Obligated,
                locators: Vec::new(),
                single_use_ticket: None,
            })?),
        )
        .await,
    )?;
    if lru_out.capacity_snapshot().total_held_bytes() != two_units
        || lru_out.capacity_snapshot().voluntary_bytes() != 0_u64
        || lru_out.capacity_snapshot().obligated_bytes() != two_units
    {
        return Err(SeedHostPortContractError::ProtocolStateInvariantViolation {
            check,
            operation: SeedHostOperationKind::PinCustody,
        });
    }
    Ok(3_u32)
}
