//! `IdempotencyStorePortSubstitute` fixture helpers for [`super`] unit tests.

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{InputFingerprint, StageIdempotencyKey};
use idempotency_store_port::call::{
    IdempotencyStoreCallDeps, IdempotencyStoreCallDepsOverrides,
    IdempotencyStoreRegisteredMemberOverrides, build_idempotency_store_call_deps,
    build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordForm, IdempotencyStoreIdentifier, IdempotencyStorePlanParams,
    SingleUseCustodySlot, build_idempotency_store_declaration, build_idempotency_store_plan_params,
    build_input_fingerprint_record,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequestOverrides, IIdempotencyStorePort, IdempotencyStoreInput,
    IdempotencyStorePayloadOverrides, IdempotencyStorePortParams,
    build_acquire_stage_lease_request, build_idempotency_store_payload,
};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParamsOverrides, AdvanceSubstituteClockPayloadOverrides,
    IdempotencyStorePortSubstitute, IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_advance_substitute_clock_params, build_advance_substitute_clock_payload,
    build_idempotency_store_port_substitute,
};

use crate::declaration::{FilesystemDeclaration, FilesystemIdentifier};
use crate::port::IFilesystemPort;

use super::test::poll_ready;
use super::{
    FilesystemReconcileRegisteredMember, FilesystemReconcileRegisteredMemberOverrides,
    ReconcileFilesystemStageDeps, ReconcileFilesystemStageDepsOverrides,
    build_filesystem_reconcile_registered_member, build_reconcile_filesystem_stage_deps,
};

pub(super) struct SeededStoreFixture {
    pub(super) substitute: IdempotencyStorePortSubstitute,
    pub(super) store_plan_params: IdempotencyStorePlanParams,
    pub(super) store_deps: IdempotencyStoreCallDeps,
    pub(super) input_fingerprint: InputFingerprint,
}

pub(super) fn seed_lapsed_stage_on_substitute(
    stage_key: StageIdempotencyKey,
    expected_outcome_form: IdempotencyOutcomeRecordForm,
    custody_inputs: Vec<SingleUseCustodySlot>,
    advance_past_lease: bool,
) -> SeededStoreFixture {
    let store_decl = build_idempotency_store_declaration(Default::default());
    let store_plan_params = build_idempotency_store_plan_params(Default::default());
    let substitute = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            declaration: Some(store_decl.clone()),
            initial_unix_millis: Some(stage_key.issued_at_unix_millis()),
            ..Default::default()
        },
    );
    let fp_record = build_input_fingerprint_record(Default::default());
    let composite_fp = fp_record.composite_fingerprint();
    let acq_req = build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
        stage_key: Some(stage_key),
        input_fingerprint: Some(fp_record),
        single_use_custody_inputs: Some(custody_inputs),
        expected_outcome_form: Some(expected_outcome_form),
        ..Default::default()
    });
    let _ = poll_ready(substitute.invoke(
        IdempotencyStorePortParams {
            plan_params: store_plan_params.clone(),
        },
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(acq_req))),
        }),
    ))
    .expect("seeding in-flight stage lease succeeds");

    if advance_past_lease {
        let delta = store_plan_params
            .timing_policy()
            .lease_duration_millis()
            .saturating_add(1_000_u64);
        let _ = substitute
            .advance_virtual_clock(
                build_advance_substitute_clock_params(AdvanceSubstituteClockParamsOverrides {
                    delta_millis: Some(delta),
                }),
                build_advance_substitute_clock_payload(AdvanceSubstituteClockPayloadOverrides),
            )
            .expect("advancing substitute virtual clock succeeds");
    }

    let store_member = build_idempotency_store_registered_member(
        Arc::new(substitute.clone()),
        IdempotencyStoreRegisteredMemberOverrides {
            declaration: Some(store_decl),
        },
    );
    let store_deps = build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
        members: Some(BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            store_member,
        )])),
    });

    SeededStoreFixture {
        substitute,
        store_plan_params,
        store_deps,
        input_fingerprint: composite_fp,
    }
}

pub(super) fn build_deps_with_port(
    declaration: FilesystemDeclaration,
    port: Arc<dyn IFilesystemPort>,
    store_deps: IdempotencyStoreCallDeps,
) -> ReconcileFilesystemStageDeps {
    let member: FilesystemReconcileRegisteredMember = build_filesystem_reconcile_registered_member(
        port,
        FilesystemReconcileRegisteredMemberOverrides {
            declaration: Some(declaration),
        },
    );
    build_reconcile_filesystem_stage_deps(ReconcileFilesystemStageDepsOverrides {
        filesystem_members: Some(BTreeMap::from([(FilesystemIdentifier::Os, member)])),
        idempotency_store: Some(store_deps),
    })
}
