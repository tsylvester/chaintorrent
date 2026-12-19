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
use crate::port::{
    FilesystemFreshInput, FilesystemFreshInputParams, FilesystemInvocationEnvelope,
    FilesystemPortCallParams, FilesystemResumeInput, FilesystemResumeInputParams,
    FilesystemResumeOperationDirective, FilesystemTargetPath, FilesystemTargetPathParams,
    FilesystemTargetPathSpec, FilesystemWriteContent, FilesystemWritePayload,
    FilesystemWritePayloadParams, ScopedRelativePath, ScopedRelativePathParams,
    SharedFilesystemPortRef,
};

use super::consumer_contract_bounds::make_paired_fresh_refusal_probe;
use super::contract_shared::{
    deterministic_call_payload, duplicate_fresh_input, verify_consumer_refusal_probe,
};
use super::dispatch::call_filesystem;
use super::interface::{
    CallFilesystemDeps, FilesystemCallParams, FilesystemConsumerContractError,
    FilesystemContractCheckKind,
};
use super::interface_contract::{ConsumerRefusalProbe, InternalConsumerCountReturn};

fn build_relative_path_of_depth(depth: u8, segment_width: usize) -> ScopedRelativePath {
    let seg = "a".repeat(segment_width);
    let count = usize::from(depth);
    let segments = vec![seg; count];
    ScopedRelativePath::try_new(ScopedRelativePathParams {
        raw_relative_path: segments.join("/"),
    })
    .expect("in-bounds relative path depth and segment width satisfy ScopedRelativePath::try_new")
}

fn replace_relative_path_on_fresh(
    base_fresh: &FilesystemFreshInput,
    new_rel: ScopedRelativePath,
) -> Option<FilesystemFreshInput> {
    let mut parts = duplicate_fresh_input(base_fresh).into_parts();
    let new_spec = match parts.target_path.spec() {
        FilesystemTargetPathSpec::NamedRelativeEntry {
            holder_scope,
            max_relative_depth,
            ..
        } => FilesystemTargetPathSpec::NamedRelativeEntry {
            holder_scope: *holder_scope,
            max_relative_depth: *max_relative_depth,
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
            max_relative_depth: *max_relative_depth,
            relative_path: new_rel,
        },
        FilesystemTargetPathSpec::RootDirectory { .. }
        | FilesystemTargetPathSpec::ContentAddressedMerkle { .. }
        | FilesystemTargetPathSpec::SameVolumeStagingTemp { .. } => return None,
    };
    let new_target =
        FilesystemTargetPath::try_new(FilesystemTargetPathParams { spec: new_spec }).ok()?;
    parts.target_path = new_target;
    FilesystemFreshInput::try_new(FilesystemFreshInputParams {
        directive: parts.directive,
        target_path: parts.target_path,
        principal_permission: parts.principal_permission,
        optional_write_payload: parts.optional_write_payload,
        optional_single_use_token: parts.optional_single_use_token,
        optional_merkle_root: parts.optional_merkle_root,
    })
    .ok()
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

async fn verify_accepted_pair<'port>(
    ctx: &BoundaryCheckContext<'_, 'port>,
    sequence_tag: &mut u64,
    probe_plan: FilesystemStagePlanParams,
    fresh_prototype: &FilesystemFreshInput,
    check_kind: FilesystemContractCheckKind,
) -> InternalConsumerCountReturn {
    let call_fresh = duplicate_fresh_input(fresh_prototype);
    let direct_fresh = duplicate_fresh_input(fresh_prototype);
    let tag_a = *sequence_tag;
    *sequence_tag = sequence_tag.saturating_add(1);
    let tag_b = *sequence_tag;
    *sequence_tag = sequence_tag.saturating_add(1);

    let payload_a = deterministic_call_payload(
        ctx.seed,
        probe_plan,
        tag_a,
        FilesystemInvocationEnvelope::Fresh(call_fresh),
    );
    call_filesystem(
        ctx.deps,
        FilesystemCallParams {
            identifier: ctx.identifier,
            plan_params: probe_plan,
        },
        payload_a,
    )
    .await
    .map_err(|error| {
        Box::new(FilesystemConsumerContractError::AcceptedInputRejected {
            check_kind,
            plan_params: probe_plan,
            error: Box::new(error),
        })
    })?;

    let payload_b = deterministic_call_payload(
        ctx.seed,
        probe_plan,
        tag_b,
        FilesystemInvocationEnvelope::Fresh(direct_fresh),
    );
    ctx.port
        .invoke(
            FilesystemPortCallParams {
                plan_params: probe_plan,
            },
            payload_b,
        )
        .await
        .map_err(|error| {
            Box::new(FilesystemConsumerContractError::AcceptedInputRejected {
                check_kind,
                plan_params: probe_plan,
                error: Box::new(error),
            })
        })?;

    Ok(2_u32)
}

fn add_count(acc: u32, delta: u32) -> InternalConsumerCountReturn {
    acc.checked_add(delta)
        .ok_or_else(|| Box::new(FilesystemConsumerContractError::CaseCounterOverflow))
}

fn outside_bound_admitted_err(
    plan_params: FilesystemStagePlanParams,
) -> Box<FilesystemConsumerContractError> {
    Box::new(FilesystemConsumerContractError::OutsideBoundInputAdmitted {
        check_kind: FilesystemContractCheckKind::OutsideDeclaredBoundRefusal,
        plan_params,
    })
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
        holder_scope,
        max_relative_depth,
    }
    | FilesystemPathFormDescriptor::IdentityPartitioned {
        holder_scope,
        max_relative_depth,
        ..
    } = slots.target_path_form()
    {
        for rel in [
            build_relative_path_of_depth(MIN_RELATIVE_PATH_DEPTH, MIN_PATH_SEGMENT_BYTE_LENGTH),
            build_relative_path_of_depth(max_relative_depth, MIN_PATH_SEGMENT_BYTE_LENGTH),
            build_relative_path_of_depth(MIN_RELATIVE_PATH_DEPTH, MAX_PATH_SEGMENT_BYTE_LENGTH),
        ] {
            if let Some(bound_fresh) = replace_relative_path_on_fresh(ctx.base_fresh, rel) {
                let delta = verify_accepted_pair(
                    &ctx,
                    sequence_tag,
                    ctx.plan_params,
                    &bound_fresh,
                    at_bound,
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
            let deeper_spec = match ctx.base_fresh.target_path().spec() {
                FilesystemTargetPathSpec::IdentityPartitioned {
                    principal_id,
                    optional_deployment_id,
                    ..
                } => FilesystemTargetPathSpec::IdentityPartitioned {
                    holder_scope,
                    principal_id: principal_id.clone(),
                    optional_deployment_id: optional_deployment_id.clone(),
                    max_relative_depth: deeper_depth,
                    relative_path: deeper_rel,
                },
                FilesystemTargetPathSpec::NamedRelativeEntry { .. }
                | FilesystemTargetPathSpec::RootDirectory { .. }
                | FilesystemTargetPathSpec::ContentAddressedMerkle { .. }
                | FilesystemTargetPathSpec::SameVolumeStagingTemp { .. } => {
                    FilesystemTargetPathSpec::NamedRelativeEntry {
                        holder_scope,
                        max_relative_depth: deeper_depth,
                        relative_path: deeper_rel,
                    }
                }
            };
            let deeper_target =
                FilesystemTargetPath::try_new(FilesystemTargetPathParams { spec: deeper_spec })
                    .expect("deeper spec within MAX_RELATIVE_PATH_DEPTH constructs valid path");
            let mut parts = duplicate_fresh_input(ctx.base_fresh).into_parts();
            parts.target_path = deeper_target;
            let deeper_fresh = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                directive: parts.directive,
                target_path: parts.target_path,
                principal_permission: parts.principal_permission,
                optional_write_payload: parts.optional_write_payload,
                optional_single_use_token: parts.optional_single_use_token,
                optional_merkle_root: parts.optional_merkle_root,
            })
            .expect("deeper fresh input constructs cleanly");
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
                        let wp = FilesystemWritePayload::try_new(FilesystemWritePayloadParams {
                            write_form,
                            content: FilesystemWriteContent::PublicOrAtRestCiphertext(vec![
                                0x55_u8;
                                len_usize
                            ]),
                        })
                        .expect("at-bound public write payload is valid");
                        let mut parts = duplicate_fresh_input(ctx.base_fresh).into_parts();
                        parts.optional_write_payload = Some(wp);
                        let bound_fresh =
                            FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                                directive: parts.directive,
                                target_path: parts.target_path,
                                principal_permission: parts.principal_permission,
                                optional_write_payload: parts.optional_write_payload,
                                optional_single_use_token: parts.optional_single_use_token,
                                optional_merkle_root: parts.optional_merkle_root,
                            })
                            .expect("at-bound write fresh input is valid");
                        let delta = verify_accepted_pair(
                            &ctx,
                            sequence_tag,
                            ctx.plan_params,
                            &bound_fresh,
                            at_bound,
                        )
                        .await?;
                        verified = add_count(verified, delta)?;
                    }
                }
            }
            PayloadPersistenceClass::CustodyProtectedSecret { .. } => {
                let delta = verify_accepted_pair(
                    &ctx,
                    sequence_tag,
                    ctx.plan_params,
                    ctx.base_fresh,
                    at_bound,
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
                let over_wp = FilesystemWritePayload::try_new(FilesystemWritePayloadParams {
                    write_form,
                    content: FilesystemWriteContent::PublicOrAtRestCiphertext(vec![
                        0x66_u8;
                        over_usize
                    ]),
                })
                .expect("write payload within MAX_ATOMIC_WRITE_PAYLOAD_BYTES constructs");
                let mut parts = duplicate_fresh_input(ctx.base_fresh).into_parts();
                parts.optional_write_payload = Some(over_wp);
                let over_fresh = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                    directive: parts.directive,
                    target_path: parts.target_path,
                    principal_permission: parts.principal_permission,
                    optional_write_payload: parts.optional_write_payload,
                    optional_single_use_token: parts.optional_single_use_token,
                    optional_merkle_root: parts.optional_merkle_root,
                })
                .expect("oversized write fresh input constructs");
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
            let over_resume = FilesystemResumeInput::try_new(FilesystemResumeInputParams {
                directive: FilesystemResumeOperationDirective::AtomicWrite {
                    prior_staging_key: build_staging_temp_key_descriptor(Default::default()),
                    replacement_policy: write_form.replacement_policy(),
                    settled_output_custody: write_form.settled_output_custody(),
                    optional_expected_byte_length: Some(over_bytes),
                },
                target_path: ctx.base_fresh.target_path().clone(),
                principal_permission: ctx.base_fresh.principal_permission(),
                optional_merkle_root: ctx.base_fresh.optional_merkle_root().cloned(),
            })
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
            if FilesystemResumeInput::try_new(FilesystemResumeInputParams {
                directive: FilesystemResumeOperationDirective::AtomicWrite {
                    prior_staging_key: build_staging_temp_key_descriptor(Default::default()),
                    replacement_policy: write_form.replacement_policy(),
                    settled_output_custody: write_form.settled_output_custody(),
                    optional_expected_byte_length: Some(over_abs),
                },
                target_path: ctx.base_fresh.target_path().clone(),
                principal_permission: ctx.base_fresh.principal_permission(),
                optional_merkle_root: ctx.base_fresh.optional_merkle_root().cloned(),
            })
            .is_ok()
            {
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
                let delta =
                    verify_accepted_pair(&ctx, sequence_tag, io_plan, ctx.base_fresh, at_bound)
                        .await?;
                verified = add_count(verified, delta)?;
            }
        }
        if ctx.declaration.max_supported_io_bytes() < MAX_ATOMIC_WRITE_PAYLOAD_BYTES {
            let over_io = ctx.declaration.max_supported_io_bytes().saturating_add(1);
            if let Some(over_io_plan) = rebuild_plan_with_bounds(
                ctx.plan_params,
                over_io,
                ctx.plan_params.call_deadline_millis(),
            ) {
                let probe = make_paired_fresh_refusal_probe(
                    ctx.seed,
                    sequence_tag,
                    out_bound,
                    over_io_plan,
                    ctx.plan_params,
                    ctx.base_fresh,
                );
                let delta =
                    verify_consumer_refusal_probe(ctx.deps, ctx.identifier, ctx.port, probe)
                        .await?;
                verified = add_count(verified, delta)?;
            }
        } else if rebuild_plan_with_bounds(
            ctx.plan_params,
            MAX_ATOMIC_WRITE_PAYLOAD_BYTES.saturating_add(1),
            ctx.plan_params.call_deadline_millis(),
        )
        .is_some()
        {
            return Err(outside_bound_admitted_err(ctx.plan_params));
        } else {
            verified = add_count(verified, 1)?;
        }
    }

    // 3. Deadline lower, upper, and max_supported_deadline_millis + 1 bounds.
    for deadline in [
        MIN_FILESYSTEM_CALL_DEADLINE_MILLIS,
        ctx.declaration.max_supported_deadline_millis(),
    ] {
        if let Some(dl_plan) =
            rebuild_plan_with_bounds(ctx.plan_params, ctx.plan_params.max_io_bytes(), deadline)
        {
            let delta =
                verify_accepted_pair(&ctx, sequence_tag, dl_plan, ctx.base_fresh, at_bound).await?;
            verified = add_count(verified, delta)?;
        }
    }
    if ctx.declaration.max_supported_deadline_millis() < MAX_FILESYSTEM_CALL_DEADLINE_MILLIS {
        let over_dl = ctx
            .declaration
            .max_supported_deadline_millis()
            .saturating_add(1);
        if let Some(over_dl_plan) =
            rebuild_plan_with_bounds(ctx.plan_params, ctx.plan_params.max_io_bytes(), over_dl)
        {
            let probe = make_paired_fresh_refusal_probe(
                ctx.seed,
                sequence_tag,
                out_bound,
                over_dl_plan,
                ctx.plan_params,
                ctx.base_fresh,
            );
            let delta =
                verify_consumer_refusal_probe(ctx.deps, ctx.identifier, ctx.port, probe).await?;
            verified = add_count(verified, delta)?;
        }
    } else if rebuild_plan_with_bounds(
        ctx.plan_params,
        ctx.plan_params.max_io_bytes(),
        MAX_FILESYSTEM_CALL_DEADLINE_MILLIS.saturating_add(1),
    )
    .is_some()
    {
        return Err(outside_bound_admitted_err(ctx.plan_params));
    } else {
        verified = add_count(verified, 1)?;
    }

    Ok(verified)
}
