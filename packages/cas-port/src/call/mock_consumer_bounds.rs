//! Consumer-contract exact-bound, just-outside-bound, and mismatched-stream non-serveability probes for [`super::mock_consumer_contract`].

#![allow(clippy::expect_used)]

use std::cell::Cell;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use protocol_products::merkle_commitment::{
    CtMerkle512Root, CtMerkle512RootConstructorParams, MERKLE_ROOT_BYTE_LENGTH, MerkleRootForm,
    MerkleRootProduct, MerkleRootProductConstructorParams, MerkleRootView,
};

use crate::declaration::{
    CasOperationKind, CasQuotaBytes, CasQuotaBytesConstructorParams, CasQuotaFormDescriptor,
    CasQuotaMode, MAX_CAS_TARBALL_BYTE_LENGTH, MIN_CAS_TARBALL_BYTE_LENGTH,
};
use crate::port::{
    CasCallPayload, CasCommitArtifactInput, CasInput, CasInvocationEnvelope, CasOperationInput,
    CasServeHitInput, MAX_CAS_COMMIT_SLICE_COUNT,
};

use super::call_cas;
use super::interface::{
    CasCallParams, CasConsumerContractCheck, CasConsumerContractDeps, CasConsumerContractError,
    CasConsumerContractParams, CasRegisteredMember, CasVerifiedTarballFixture,
    InternalConsumerStepReturn,
};
use super::mock_consumer_probes::{
    assert_pre_effect_value_refusal, build_consumer_base_plan, default_consumer_pin_slot,
    default_consumer_provenance, first_consumer_scope, increment_consumer_cases, next_consumer_key,
    public_probe_ticket,
};
use super::mock_fixtures::block_on_future;

pub(super) fn run_bounds_and_mismatched_stream_probe(
    deps: &CasConsumerContractDeps<'_>,
    params: CasConsumerContractParams,
    member: &CasRegisteredMember,
    fixtures: &[CasVerifiedTarballFixture],
    primary_fixture: &CasVerifiedTarballFixture,
    key_counter: &Cell<u64>,
) -> InternalConsumerStepReturn {
    let decl = &member.declaration;
    let mut verified = 0_u64;
    let base_plan = build_consumer_base_plan(decl, CasOperationKind::CommitArtifact);
    let scope = first_consumer_scope(decl, CasOperationKind::CommitArtifact);
    let pub_ticket = public_probe_ticket(decl, 0x55);

    let exact_ceiling = primary_fixture
        .tarball_byte_length
        .max(MIN_CAS_TARBALL_BYTE_LENGTH);
    let mut at_bound_plan = base_plan;
    at_bound_plan.declared_tarball_byte_ceiling = Some(exact_ceiling);
    if decl
        .accepted_quota_modes()
        .contains(&CasQuotaMode::BoundedBytes)
    {
        at_bound_plan.quota_form = CasQuotaFormDescriptor::BoundedBytes {
            max_retained_bytes: CasQuotaBytes::try_new(CasQuotaBytesConstructorParams {
                max_retained_bytes: exact_ceiling,
            })
            .expect("positive exact ceiling forms valid quota"),
        };
    }
    let at_bound_payload = CasCallPayload {
        idempotency_key: next_consumer_key(key_counter, scope, 0x41),
        recovery_fencing_token: None,
        envelope: CasInvocationEnvelope::Fresh(Box::new(CasInput {
            operation_input: CasOperationInput::CommitArtifact(CasCommitArtifactInput {
                target_root: primary_fixture.target_root.clone(),
                tarball_outboard: primary_fixture.tarball_outboard.clone(),
                tarball_slices: primary_fixture.tarball_slices.clone(),
                commit_provenance: default_consumer_provenance(decl),
                pin_slot: default_consumer_pin_slot(decl, 0x41),
            }),
            single_use_ticket: None,
        })),
    };
    block_on_future(call_cas(
        deps.call_deps,
        CasCallParams {
            identifier: params.identifier,
            plan_params: at_bound_plan,
        },
        at_bound_payload,
    ))
    .map_err(|err| CasConsumerContractError::CheckViolation {
        check: CasConsumerContractCheck::AtDeclaredBoundHolds,
        operation: CasOperationKind::CommitArtifact,
        detail: format!("exact declared ceiling/quota bound failed: {err}"),
    })?;
    increment_consumer_cases(&mut verified, 1)?;

    let commit_base = CasCommitArtifactInput {
        target_root: primary_fixture.target_root.clone(),
        tarball_outboard: primary_fixture.tarball_outboard.clone(),
        tarball_slices: primary_fixture.tarball_slices.clone(),
        commit_provenance: default_consumer_provenance(decl),
        pin_slot: default_consumer_pin_slot(decl, 0x42),
    };

    let mut zero_ceiling_plan = base_plan;
    zero_ceiling_plan.declared_tarball_byte_ceiling = Some(0);
    assert_pre_effect_value_refusal(
        deps,
        params,
        zero_ceiling_plan,
        CasOperationInput::CommitArtifact(commit_base.clone()),
        &pub_ticket,
        next_consumer_key(key_counter, scope, 0x42),
        CasConsumerContractCheck::OutsideDeclaredBoundFails,
    )?;
    increment_consumer_cases(&mut verified, 1)?;

    let mut over_proto_plan = base_plan;
    over_proto_plan.declared_tarball_byte_ceiling =
        Some(MAX_CAS_TARBALL_BYTE_LENGTH.saturating_add(1));
    assert_pre_effect_value_refusal(
        deps,
        params,
        over_proto_plan,
        CasOperationInput::CommitArtifact(commit_base.clone()),
        &pub_ticket,
        next_consumer_key(key_counter, scope, 0x43),
        CasConsumerContractCheck::OutsideDeclaredBoundFails,
    )?;
    increment_consumer_cases(&mut verified, 1)?;

    if decl
        .accepted_quota_modes()
        .contains(&CasQuotaMode::BoundedBytes)
        && exact_ceiling > MIN_CAS_TARBALL_BYTE_LENGTH
    {
        let mut under_quota_plan = base_plan;
        under_quota_plan.declared_tarball_byte_ceiling = Some(exact_ceiling);
        under_quota_plan.quota_form = CasQuotaFormDescriptor::BoundedBytes {
            max_retained_bytes: CasQuotaBytes::try_new(CasQuotaBytesConstructorParams {
                max_retained_bytes: exact_ceiling.saturating_sub(1),
            })
            .expect("positive quota below ceiling"),
        };
        assert_pre_effect_value_refusal(
            deps,
            params,
            under_quota_plan,
            CasOperationInput::CommitArtifact(commit_base.clone()),
            &pub_ticket,
            next_consumer_key(key_counter, scope, 0x44),
            CasConsumerContractCheck::OutsideDeclaredBoundFails,
        )?;
        increment_consumer_cases(&mut verified, 1)?;
    }

    let mut empty_slice_commit = commit_base.clone();
    empty_slice_commit.tarball_slices = Vec::new();
    assert_pre_effect_value_refusal(
        deps,
        params,
        base_plan,
        CasOperationInput::CommitArtifact(empty_slice_commit),
        &pub_ticket,
        next_consumer_key(key_counter, scope, 0x45),
        CasConsumerContractCheck::OutsideDeclaredBoundFails,
    )?;
    increment_consumer_cases(&mut verified, 1)?;

    if let Some(first_slice) = primary_fixture.tarball_slices.first() {
        let mut too_many_commit = commit_base;
        too_many_commit.tarball_slices =
            vec![first_slice.clone(); MAX_CAS_COMMIT_SLICE_COUNT.saturating_add(1)];
        assert_pre_effect_value_refusal(
            deps,
            params,
            base_plan,
            CasOperationInput::CommitArtifact(too_many_commit),
            &pub_ticket,
            next_consumer_key(key_counter, scope, 0x46),
            CasConsumerContractCheck::OutsideDeclaredBoundFails,
        )?;
        increment_consumer_cases(&mut verified, 1)?;
    }

    if let Some(larger_fixture) = fixtures
        .iter()
        .find(|f| f.codec_kind == primary_fixture.codec_kind && f.tarball_byte_length >= 2)
    {
        let mut tight_plan = base_plan;
        tight_plan.declared_tarball_byte_ceiling =
            Some(larger_fixture.tarball_byte_length.saturating_sub(1));
        assert_pre_effect_value_refusal(
            deps,
            params,
            tight_plan,
            CasOperationInput::CommitArtifact(CasCommitArtifactInput {
                target_root: larger_fixture.target_root.clone(),
                tarball_outboard: larger_fixture.tarball_outboard.clone(),
                tarball_slices: larger_fixture.tarball_slices.clone(),
                commit_provenance: default_consumer_provenance(decl),
                pin_slot: default_consumer_pin_slot(decl, 0x47),
            }),
            &pub_ticket,
            next_consumer_key(key_counter, scope, 0x47),
            CasConsumerContractCheck::OutsideDeclaredBoundFails,
        )?;
        increment_consumer_cases(&mut verified, 1)?;
    }

    let bad_root = CtMerkle512Root::try_new(CtMerkle512RootConstructorParams {
        bytes: [0xEE_u8; MERKLE_ROOT_BYTE_LENGTH],
    })
    .expect("non-zero distinct bad root");
    let bad_root_product = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: MerkleRootForm::PlaintextPublic {
            codec_kind: primary_fixture.codec_kind,
        },
        view: MerkleRootView::PlaintextPublic {
            root: bad_root.into_merkle_root(),
        },
    })
    .expect("valid bad root product");
    assert_pre_effect_value_refusal(
        deps,
        params,
        base_plan,
        CasOperationInput::CommitArtifact(CasCommitArtifactInput {
            target_root: bad_root_product.clone(),
            tarball_outboard: primary_fixture.tarball_outboard.clone(),
            tarball_slices: primary_fixture.tarball_slices.clone(),
            commit_provenance: default_consumer_provenance(decl),
            pin_slot: default_consumer_pin_slot(decl, 0x48),
        }),
        &pub_ticket,
        next_consumer_key(key_counter, scope, 0x48),
        CasConsumerContractCheck::MismatchedStreamNotServed,
    )?;

    let serve_plan = build_consumer_base_plan(decl, CasOperationKind::ServeHit);
    let serve_outcome = block_on_future(call_cas(
        deps.call_deps,
        CasCallParams {
            identifier: params.identifier,
            plan_params: serve_plan,
        },
        CasCallPayload {
            idempotency_key: next_consumer_key(
                key_counter,
                IdempotencyScopeKind::StageExecution,
                0x49,
            ),
            recovery_fencing_token: None,
            envelope: CasInvocationEnvelope::Fresh(Box::new(CasInput {
                operation_input: CasOperationInput::ServeHit(CasServeHitInput {
                    target_root: bad_root_product,
                }),
                single_use_ticket: None,
            })),
        },
    ));
    if serve_outcome.is_ok() {
        return Err(CasConsumerContractError::CheckViolation {
            check: CasConsumerContractCheck::MismatchedStreamNotServed,
            operation: CasOperationKind::ServeHit,
            detail: "mismatched CommitArtifact stream became serveable under ServeHit".to_owned(),
        });
    }
    increment_consumer_cases(&mut verified, 1)?;
    Ok(verified)
}
