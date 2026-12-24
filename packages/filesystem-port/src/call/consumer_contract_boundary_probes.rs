//! Lower, upper, and just-outside declared-bound consumer contract checks for [`super::run_filesystem_consumer_contract`].

#![allow(clippy::expect_used)]

use crate::declaration::{
    FilesystemDeclaration, FilesystemIdentifier, FilesystemPathFormDescriptor,
    FilesystemStagePlanParams, FilesystemStagePlanParamsConstructorParams,
    MAX_ATOMIC_WRITE_PAYLOAD_BYTES, MAX_FILESYSTEM_CALL_DEADLINE_MILLIS,
    MAX_PATH_SEGMENT_BYTE_LENGTH, MAX_RELATIVE_PATH_DEPTH, MIN_ATOMIC_WRITE_MAX_BYTES,
    MIN_FILESYSTEM_CALL_DEADLINE_MILLIS, MIN_PATH_SEGMENT_BYTE_LENGTH, MIN_RELATIVE_PATH_DEPTH,
    PayloadPersistenceClass, build_staging_temp_key_descriptor,
};
use crate::error::{FilesystemCauseKind, FilesystemDisposition, FilesystemRecoveredInputs};
use crate::port::{
    FilesystemFreshInput, FilesystemFreshInputError, FilesystemFreshInputParams,
    FilesystemFreshInputParts, FilesystemInvocationEnvelope, FilesystemPortCallParams,
    FilesystemPortCallResult, FilesystemResumeInput, FilesystemResumeInputParams,
    FilesystemResumeOperationDirective, FilesystemTargetPath, FilesystemTargetPathParams,
    FilesystemTargetPathSpec, FilesystemWriteContent, FilesystemWritePayload,
    FilesystemWritePayloadParams, ScopedRelativePath, ScopedRelativePathParams,
    SharedFilesystemPortRef,
};

use super::consumer_contract_bounds::make_paired_fresh_refusal_probe;
use super::contract_shared::{
    deterministic_call_payload, duplicate_fresh_input, snapshot_expected_recovery_from_fresh,
    verify_consumer_refusal_probe,
};
use super::dispatch::call_filesystem;
use super::interface::{
    CallFilesystemDeps, FilesystemCallParams, FilesystemConsumerContractError,
    FilesystemContractCheckKind,
};
use super::interface_contract::{
    ConsumerRefusalProbe, InternalConsumerCountReturn, InternalConsumerUnitReturn,
};

fn build_relative_path_of_depth(depth: u8, segment_width: usize) -> ScopedRelativePath {
    let seg = "a".repeat(segment_width);
    let count = usize::from(depth);
    let segments = vec![seg; count];
    ScopedRelativePath::try_new(ScopedRelativePathParams {
        raw_relative_path: segments.join("/"),
    })
    .expect("in-bounds relative path depth and segment width satisfy ScopedRelativePath::try_new")
}

fn rebuild_fresh_from_parts(
    parts: FilesystemFreshInputParts,
) -> Result<FilesystemFreshInput, FilesystemFreshInputError> {
    FilesystemFreshInput::try_new(FilesystemFreshInputParams {
        directive: parts.directive,
        target_path: parts.target_path,
        principal_permission: parts.principal_permission,
        optional_write_payload: parts.optional_write_payload,
        optional_single_use_token: parts.optional_single_use_token,
        optional_merkle_root: parts.optional_merkle_root,
    })
}

fn replace_relative_path_on_fresh(
    base_fresh: &FilesystemFreshInput,
    new_rel: ScopedRelativePath,
    depth_override: Option<u8>,
) -> Option<FilesystemFreshInput> {
    let mut parts = duplicate_fresh_input(base_fresh).into_parts();
    let new_spec = match parts.target_path.spec() {
        FilesystemTargetPathSpec::NamedRelativeEntry {
            holder_scope,
            max_relative_depth,
            ..
        } => FilesystemTargetPathSpec::NamedRelativeEntry {
            holder_scope: *holder_scope,
            max_relative_depth: depth_override.unwrap_or(*max_relative_depth),
            relative_path: new_rel,
        },
        FilesystemTargetPathSpec::IdentityPartitioned {
            holder_scope,
            principal_id,
            optional_deployment_id,
            max_relative_depth,
            ..
        } => FilesystemTargetPathSpec::IdentityPartitioned {
            holder_scope: *holder_scope,
            principal_id: principal_id.clone(),
            optional_deployment_id: optional_deployment_id.clone(),
            max_relative_depth: depth_override.unwrap_or(*max_relative_depth),
            relative_path: new_rel,
        },
        FilesystemTargetPathSpec::RootDirectory { .. }
        | FilesystemTargetPathSpec::ContentAddressedMerkle { .. }
        | FilesystemTargetPathSpec::SameVolumeStagingTemp { .. } => return None,
    };
    parts.target_path =
        FilesystemTargetPath::try_new(FilesystemTargetPathParams { spec: new_spec }).ok()?;
    rebuild_fresh_from_parts(parts).ok()
}

fn rebuild_plan_with_bounds(
    plan_params: FilesystemStagePlanParams,
    max_io_bytes: u64,
    call_deadline_millis: u64,
) -> Option<FilesystemStagePlanParams> {
    FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
        holder_scope: plan_params.holder_scope(),
        operation_kind: plan_params.operation_kind(),
        expected_input_forms: plan_params.expected_input_forms(),
        effect_declaration: plan_params.effect_declaration(),
        admits_crash_repetition: plan_params.admits_crash_repetition(),
        max_io_bytes,
        call_deadline_millis,
    })
    .ok()
}

pub(super) struct BoundaryCheckContext<'a, 'port> {
    pub(super) deps: &'a CallFilesystemDeps<'port>,
    pub(super) identifier: FilesystemIdentifier,
    pub(super) declaration: &'port FilesystemDeclaration,
    pub(super) port: SharedFilesystemPortRef<'port>,
    pub(super) seed: [u8; 32],
    pub(super) plan_params: FilesystemStagePlanParams,
    pub(super) base_fresh: &'a FilesystemFreshInput,
}

#[derive(Clone, Copy)]
enum AtBoundOutcomePolicy {
    StrictOk,
    AdmitMinDeadlineExpiry,
}

fn check_at_bound_outcome(
    policy: AtBoundOutcomePolicy,
    check_kind: FilesystemContractCheckKind,
    probe_plan: FilesystemStagePlanParams,
    outcome: FilesystemPortCallResult,
    expected_recovery: Option<FilesystemRecoveredInputs>,
) -> InternalConsumerUnitReturn {
    let Err(error) = outcome else {
        return Ok(());
    };
    if matches!(policy, AtBoundOutcomePolicy::StrictOk) {
        return Err(Box::new(
            FilesystemConsumerContractError::AcceptedInputRejected {
                check_kind,
                plan_params: probe_plan,
                error: Box::new(error),
            },
        ));
    }
    match (error.cause_kind(), error.disposition()) {
        (FilesystemCauseKind::MemberSource, FilesystemDisposition::PreEffectFailure) => {
            if error.into_recovered_inputs() == expected_recovery {
                Ok(())
            } else {
                Err(Box::new(
                    FilesystemConsumerContractError::MissingSingleUseRecovery {
                        check_kind: FilesystemContractCheckKind::SingleUseInputMoveRecovery,
                        plan_params: probe_plan,
                    },
                ))
            }
        }
        (FilesystemCauseKind::MemberSource, FilesystemDisposition::AmbiguousInFlightFailure)
            if probe_plan.operation_kind().is_irreversible_mutation() =>
        {
            Ok(())
        }
        (
            FilesystemCauseKind::MemberSource,
            FilesystemDisposition::ValueRefusal
            | FilesystemDisposition::AmbiguousInFlightFailure
            | FilesystemDisposition::SettledPostEffectFailure,
        )
        | (
            FilesystemCauseKind::RefusalDetail,
            FilesystemDisposition::ValueRefusal
            | FilesystemDisposition::PreEffectFailure
            | FilesystemDisposition::AmbiguousInFlightFailure
            | FilesystemDisposition::SettledPostEffectFailure,
        ) => Err(Box::new(
            FilesystemConsumerContractError::AcceptedInputRejected {
                check_kind,
                plan_params: probe_plan,
                error: Box::new(error),
            },
        )),
    }
}

async fn verify_at_bound_pair<'port>(
    ctx: &BoundaryCheckContext<'_, 'port>,
    sequence_tag: &mut u64,
    probe_plan: FilesystemStagePlanParams,
    fresh_prototype: &FilesystemFreshInput,
    check_kind: FilesystemContractCheckKind,
    policy: AtBoundOutcomePolicy,
) -> InternalConsumerCountReturn {
    let call_fresh = duplicate_fresh_input(fresh_prototype);
    let direct_fresh = duplicate_fresh_input(fresh_prototype);
    let expected_call_recovery = matches!(policy, AtBoundOutcomePolicy::AdmitMinDeadlineExpiry)
        .then(|| snapshot_expected_recovery_from_fresh(&call_fresh))
        .flatten();
    let expected_direct_recovery = matches!(policy, AtBoundOutcomePolicy::AdmitMinDeadlineExpiry)
        .then(|| snapshot_expected_recovery_from_fresh(&direct_fresh))
        .flatten();
    let tag_a = *sequence_tag;
    *sequence_tag = sequence_tag.saturating_add(1);
    let tag_b = *sequence_tag;
    *sequence_tag = sequence_tag.saturating_add(1);

    let call_outcome = call_filesystem(
        ctx.deps,
        FilesystemCallParams {
            identifier: ctx.identifier,
            plan_params: probe_plan,
        },
        deterministic_call_payload(
            ctx.seed,
            probe_plan,
            tag_a,
            FilesystemInvocationEnvelope::Fresh(call_fresh),
        ),
    )
    .await;
    check_at_bound_outcome(
        policy,
        check_kind,
        probe_plan,
        call_outcome,
        expected_call_recovery,
    )?;

    let direct_outcome = ctx
        .port
        .invoke(
            FilesystemPortCallParams {
                plan_params: probe_plan,
            },
            deterministic_call_payload(
                ctx.seed,
                probe_plan,
                tag_b,
                FilesystemInvocationEnvelope::Fresh(direct_fresh),
            ),
        )
        .await;
    check_at_bound_outcome(
        policy,
        check_kind,
        probe_plan,
        direct_outcome,
        expected_direct_recovery,
    )?;

    Ok(2_u32)
}

fn fresh_with_public_write_len(
    base_fresh: &FilesystemFreshInput,
    write_form: crate::declaration::AtomicWriteFormDescriptor,
    byte_len: usize,
    fill_byte: u8,
) -> FilesystemFreshInput {
    let wp = FilesystemWritePayload::try_new(FilesystemWritePayloadParams {
        write_form,
        content: FilesystemWriteContent::PublicOrAtRestCiphertext(vec![fill_byte; byte_len]),
    })
    .expect("public write payload within MAX_ATOMIC_WRITE_PAYLOAD_BYTES constructs");
    let mut parts = duplicate_fresh_input(base_fresh).into_parts();
    parts.optional_write_payload = Some(wp);
    rebuild_fresh_from_parts(parts).expect("write fresh input constructs cleanly")
}

fn add_count(acc: u32, delta: u32) -> InternalConsumerCountReturn {
    acc.checked_add(delta)
        .ok_or_else(|| Box::new(FilesystemConsumerContractError::CaseCounterOverflow))
}

fn build_atomic_write_resume_for_len(
    base_fresh: &FilesystemFreshInput,
    write_form: crate::declaration::AtomicWriteFormDescriptor,
    expected_bytes: u64,
) -> Option<FilesystemResumeInput> {
    FilesystemResumeInput::try_new(FilesystemResumeInputParams {
        directive: FilesystemResumeOperationDirective::AtomicWrite {
            prior_staging_key: build_staging_temp_key_descriptor(Default::default()),
            replacement_policy: write_form.replacement_policy(),
            settled_output_custody: write_form.settled_output_custody(),
            optional_expected_byte_length: Some(expected_bytes),
        },
        target_path: base_fresh.target_path().clone(),
        principal_permission: base_fresh.principal_permission(),
        optional_merkle_root: base_fresh.optional_merkle_root().cloned(),
    })
    .ok()
}

fn outside_bound_admitted_err(
    plan_params: FilesystemStagePlanParams,
) -> Box<FilesystemConsumerContractError> {
    Box::new(FilesystemConsumerContractError::OutsideBoundInputAdmitted {
        check_kind: FilesystemContractCheckKind::OutsideDeclaredBoundRefusal,
        plan_params,
    })
}

async fn verify_outside_plan_bound<'port>(
    ctx: &BoundaryCheckContext<'_, 'port>,
    sequence_tag: &mut u64,
    declared_max: u64,
    absolute_max: u64,
    build_plan: impl Fn(u64) -> Option<FilesystemStagePlanParams>,
) -> InternalConsumerCountReturn {
    if declared_max < absolute_max {
        let Some(over_plan) = build_plan(declared_max.saturating_add(1)) else {
            return Ok(0_u32);
        };
        let probe = make_paired_fresh_refusal_probe(
            ctx.seed,
            sequence_tag,
            FilesystemContractCheckKind::OutsideDeclaredBoundRefusal,
            over_plan,
            ctx.plan_params,
            ctx.base_fresh,
        );
        verify_consumer_refusal_probe(ctx.deps, ctx.identifier, ctx.port, probe).await
    } else if build_plan(absolute_max.saturating_add(1)).is_some() {
        Err(outside_bound_admitted_err(ctx.plan_params))
    } else {
        Ok(1_u32)
    }
}

pub(super) async fn run_consumer_boundary_checks<'a, 'port>(
    ctx: BoundaryCheckContext<'a, 'port>,
    sequence_tag: &mut u64,
) -> InternalConsumerCountReturn {
    let mut verified = 0_u32;
    let at_bound = FilesystemContractCheckKind::AtDeclaredBoundAcceptance;
    let out_bound = FilesystemContractCheckKind::OutsideDeclaredBoundRefusal;
    let slots = ctx.plan_params.expected_input_forms();

    // 1. Relative path depth and segment width lower/upper/just-outside bounds.
    if let FilesystemPathFormDescriptor::NamedRelativeEntry {
        max_relative_depth, ..
    }
    | FilesystemPathFormDescriptor::IdentityPartitioned {
        max_relative_depth, ..
    } = slots.target_path_form()
    {
        for rel in [
            build_relative_path_of_depth(MIN_RELATIVE_PATH_DEPTH, MIN_PATH_SEGMENT_BYTE_LENGTH),
            build_relative_path_of_depth(max_relative_depth, MIN_PATH_SEGMENT_BYTE_LENGTH),
            build_relative_path_of_depth(MIN_RELATIVE_PATH_DEPTH, MAX_PATH_SEGMENT_BYTE_LENGTH),
        ] {
            if let Some(bound_fresh) = replace_relative_path_on_fresh(ctx.base_fresh, rel, None) {
                let delta = verify_at_bound_pair(
                    &ctx,
                    sequence_tag,
                    ctx.plan_params,
                    &bound_fresh,
                    at_bound,
                    AtBoundOutcomePolicy::StrictOk,
                )
                .await?;
                verified = add_count(verified, delta)?;
            }
        }

        // Segment width MAX_PATH_SEGMENT_BYTE_LENGTH + 1 constructor refusal.
        let over_seg = "a".repeat(MAX_PATH_SEGMENT_BYTE_LENGTH.saturating_add(1));
        if ScopedRelativePath::try_new(ScopedRelativePathParams {
            raw_relative_path: over_seg,
        })
        .is_ok()
        {
            return Err(outside_bound_admitted_err(ctx.plan_params));
        }
        verified = add_count(verified, 1)?;

        if max_relative_depth < MAX_RELATIVE_PATH_DEPTH {
            let deeper_depth = max_relative_depth.saturating_add(1);
            let deeper_rel =
                build_relative_path_of_depth(deeper_depth, MIN_PATH_SEGMENT_BYTE_LENGTH);
            let deeper_fresh =
                replace_relative_path_on_fresh(ctx.base_fresh, deeper_rel, Some(deeper_depth))
                    .expect("deeper spec within MAX_RELATIVE_PATH_DEPTH constructs valid fresh");
            let probe = make_paired_fresh_refusal_probe(
                ctx.seed,
                sequence_tag,
                out_bound,
                ctx.plan_params,
                ctx.plan_params,
                &deeper_fresh,
            );
            let delta =
                verify_consumer_refusal_probe(ctx.deps, ctx.identifier, ctx.port, probe).await?;
            verified = add_count(verified, delta)?;
        } else {
            let too_many_segments =
                vec!["a"; usize::from(MAX_RELATIVE_PATH_DEPTH).saturating_add(1)].join("/");
            if ScopedRelativePath::try_new(ScopedRelativePathParams {
                raw_relative_path: too_many_segments,
            })
            .is_ok()
            {
                return Err(outside_bound_admitted_err(ctx.plan_params));
            }
            verified = add_count(verified, 1)?;
        }
    }

    // 2. Write payload byte bounds (0, upper ceiling, and max_payload_bytes + 1).
    if let Some(write_form) = slots.atomic_write_form() {
        match write_form.payload_persistence() {
            PayloadPersistenceClass::PublicOrAtRestCiphertext => {
                let upper_bytes = write_form
                    .max_payload_bytes()
                    .min(ctx.declaration.max_supported_io_bytes());
                for byte_len in [0_u64, upper_bytes] {
                    if let Ok(len_usize) = usize::try_from(byte_len) {
                        let bound_fresh = fresh_with_public_write_len(
                            ctx.base_fresh,
                            write_form,
                            len_usize,
                            0x55_u8,
                        );
                        let delta = verify_at_bound_pair(
                            &ctx,
                            sequence_tag,
                            ctx.plan_params,
                            &bound_fresh,
                            at_bound,
                            AtBoundOutcomePolicy::StrictOk,
                        )
                        .await?;
                        verified = add_count(verified, delta)?;
                    }
                }
            }
            PayloadPersistenceClass::CustodyProtectedSecret { .. } => {
                let delta = verify_at_bound_pair(
                    &ctx,
                    sequence_tag,
                    ctx.plan_params,
                    ctx.base_fresh,
                    at_bound,
                    AtBoundOutcomePolicy::StrictOk,
                )
                .await?;
                verified = add_count(verified, delta)?;
            }
        }

        if write_form.max_payload_bytes() < MAX_ATOMIC_WRITE_PAYLOAD_BYTES {
            let over_bytes = write_form.max_payload_bytes().saturating_add(1);
            if matches!(
                write_form.payload_persistence(),
                PayloadPersistenceClass::PublicOrAtRestCiphertext
            ) && let Ok(over_usize) = usize::try_from(over_bytes)
            {
                let over_fresh =
                    fresh_with_public_write_len(ctx.base_fresh, write_form, over_usize, 0x66_u8);
                let probe = make_paired_fresh_refusal_probe(
                    ctx.seed,
                    sequence_tag,
                    out_bound,
                    ctx.plan_params,
                    ctx.plan_params,
                    &over_fresh,
                );
                let delta =
                    verify_consumer_refusal_probe(ctx.deps, ctx.identifier, ctx.port, probe)
                        .await?;
                verified = add_count(verified, delta)?;
            }

            // ResumeByKey expected_bytes == write_form.max_payload_bytes() + 1 refusal.
            let over_resume =
                build_atomic_write_resume_for_len(ctx.base_fresh, write_form, over_bytes)
                    .expect("ResumeByKey within MAX_ATOMIC_WRITE_PAYLOAD_BYTES constructs");
            let tag_a = *sequence_tag;
            *sequence_tag = sequence_tag.saturating_add(1);
            let tag_b = *sequence_tag;
            *sequence_tag = sequence_tag.saturating_add(1);
            let resume_probe = ConsumerRefusalProbe {
                check_kind: out_bound,
                probe_plan: ctx.plan_params,
                reported_plan: ctx.plan_params,
                call_payload: deterministic_call_payload(
                    ctx.seed,
                    ctx.plan_params,
                    tag_a,
                    FilesystemInvocationEnvelope::ResumeByKey(over_resume.clone()),
                ),
                direct_payload: deterministic_call_payload(
                    ctx.seed,
                    ctx.plan_params,
                    tag_b,
                    FilesystemInvocationEnvelope::ResumeByKey(over_resume),
                ),
                expected_call_recovery: None,
                expected_direct_recovery: None,
            };
            let delta =
                verify_consumer_refusal_probe(ctx.deps, ctx.identifier, ctx.port, resume_probe)
                    .await?;
            verified = add_count(verified, delta)?;
        } else {
            let over_abs = MAX_ATOMIC_WRITE_PAYLOAD_BYTES.saturating_add(1);
            if build_atomic_write_resume_for_len(ctx.base_fresh, write_form, over_abs).is_some() {
                return Err(outside_bound_admitted_err(ctx.plan_params));
            }
            verified = add_count(verified, 1)?;
        }
    } else {
        // Non-write stage max_io_bytes lower, upper, and max_supported_io_bytes + 1 bounds.
        for io_bound in [
            MIN_ATOMIC_WRITE_MAX_BYTES,
            ctx.declaration.max_supported_io_bytes(),
        ] {
            if let Some(io_plan) = rebuild_plan_with_bounds(
                ctx.plan_params,
                io_bound,
                ctx.plan_params.call_deadline_millis(),
            ) {
                let delta = verify_at_bound_pair(
                    &ctx,
                    sequence_tag,
                    io_plan,
                    ctx.base_fresh,
                    at_bound,
                    AtBoundOutcomePolicy::StrictOk,
                )
                .await?;
                verified = add_count(verified, delta)?;
            }
        }
        let delta = verify_outside_plan_bound(
            &ctx,
            sequence_tag,
            ctx.declaration.max_supported_io_bytes(),
            MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
            |io_bytes| {
                rebuild_plan_with_bounds(
                    ctx.plan_params,
                    io_bytes,
                    ctx.plan_params.call_deadline_millis(),
                )
            },
        )
        .await?;
        verified = add_count(verified, delta)?;
    }

    // 3. Deadline lower, upper, and max_supported_deadline_millis + 1 bounds.
    for deadline in [
        MIN_FILESYSTEM_CALL_DEADLINE_MILLIS,
        ctx.declaration.max_supported_deadline_millis(),
    ] {
        if let Some(dl_plan) =
            rebuild_plan_with_bounds(ctx.plan_params, ctx.plan_params.max_io_bytes(), deadline)
        {
            let policy = if deadline == MIN_FILESYSTEM_CALL_DEADLINE_MILLIS {
                AtBoundOutcomePolicy::AdmitMinDeadlineExpiry
            } else {
                AtBoundOutcomePolicy::StrictOk
            };
            let delta = verify_at_bound_pair(
                &ctx,
                sequence_tag,
                dl_plan,
                ctx.base_fresh,
                at_bound,
                policy,
            )
            .await?;
            verified = add_count(verified, delta)?;
        }
    }
    let delta = verify_outside_plan_bound(
        &ctx,
        sequence_tag,
        ctx.declaration.max_supported_deadline_millis(),
        MAX_FILESYSTEM_CALL_DEADLINE_MILLIS,
        |dl| rebuild_plan_with_bounds(ctx.plan_params, ctx.plan_params.max_io_bytes(), dl),
    )
    .await?;
    verified = add_count(verified, delta)?;

    Ok(verified)
}
