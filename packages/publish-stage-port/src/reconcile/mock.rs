//! Reusable `test-support` `<Type>Overrides`, `build_<type>` owned-object builders, and production-typed `mock_reconcile_publish_stage` for [`super`] (zero closed-enum builders, zero `port_substitute`, zero concrete or adapter fixture types).

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    InputFingerprint, build_execution_stage_idempotency_key,
};
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyCallExecutionContextOverrides,
    IdempotencyStoreCallDeps, IdempotencyStoreCallDepsOverrides, IdempotencyStoreCallParams,
    IdempotencyStoreCallParamsOverrides, build_idempotency_call_execution_context,
    build_idempotency_store_call_deps, build_idempotency_store_call_params,
};
use idempotency_store_port::declaration::SingleUseCustodySlotForm;
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdConstructorParamsOverrides, build_deployment_id,
};

use crate::declaration::{
    PublishStageIdentifier, PublishStageInputForms, PublishStageInputFormsOverrides,
    PublishStageMemberDeclaration, PublishStageMemberDeclarationOverrides, PublishStagePlanParams,
    PublishStagePlanParamsOverrides, build_publish_stage_input_forms,
    build_publish_stage_member_declaration, build_publish_stage_plan_params,
};
use crate::port::BoxedPublishStagePort;

use super::interface::{
    PublishStageReconcileDeps, PublishStageReconcileFuture, PublishStageReconcileMember,
    PublishStageReconcileMemberMap, PublishStageReconcileOutcome, PublishStageReconcileParams,
    PublishStageReconcilePayload,
};
pub use super::mock_outcomes::{
    PublishStageAlreadySettledReplayOverrides, PublishStageEscalationReportOverrides,
    PublishStageObservedOutputSettledOverrides, PublishStageObservedRefusalSettledOverrides,
    PublishStageReexecutedAndSettledOverrides, ReconciledDerivePublisherKeysCustodyOverrides,
    build_publish_stage_already_settled_replay, build_publish_stage_escalation_report,
    build_publish_stage_observed_output_settled, build_publish_stage_observed_refusal_settled,
    build_publish_stage_reexecuted_and_settled, build_reconciled_derive_publisher_keys_custody,
};

/// Optional field overrides for [`build_publish_stage_reconcile_member`] (handed `port: BoxedPublishStagePort` is passed ahead of `overrides`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PublishStageReconcileMemberOverrides {
    /// Optional replacement static [`PublishStageMemberDeclaration`].
    pub declaration: Option<PublishStageMemberDeclaration>,
}

/// Builds a valid move-only [`PublishStageReconcileMember`] taking handed `port` ahead of `overrides`.
#[must_use]
pub fn build_publish_stage_reconcile_member(
    port: BoxedPublishStagePort,
    overrides: PublishStageReconcileMemberOverrides,
) -> PublishStageReconcileMember {
    PublishStageReconcileMember {
        declaration:
            overrides.declaration.unwrap_or_else(|| {
                build_publish_stage_member_declaration(
                    PublishStageMemberDeclarationOverrides::default(),
                )
            }),
        port,
    }
}

/// Optional field overrides for [`build_publish_stage_reconcile_deps`].
#[derive(Default)]
pub struct PublishStageReconcileDepsOverrides {
    /// Optional replacement [`IdempotencyStoreCallDeps`].
    pub store_deps: Option<IdempotencyStoreCallDeps>,
    /// Optional replacement [`PublishStageReconcileMemberMap`].
    pub members: Option<PublishStageReconcileMemberMap>,
}

/// Builds a valid move-only [`PublishStageReconcileDeps`] defaulting to empty store and publish-stage member maps.
#[must_use]
pub fn build_publish_stage_reconcile_deps(
    overrides: PublishStageReconcileDepsOverrides,
) -> PublishStageReconcileDeps {
    PublishStageReconcileDeps {
        store_deps: overrides.store_deps.unwrap_or_else(|| {
            build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides::default())
        }),
        members: overrides.members.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_publish_stage_reconcile_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PublishStageReconcileParamsOverrides {
    /// Optional replacement selected [`PublishStageIdentifier`].
    pub identifier: Option<PublishStageIdentifier>,
    /// Optional replacement fold-admitted [`PublishStagePlanParams`].
    pub plan_params: Option<PublishStagePlanParams>,
    /// Optional replacement pre-fold [`PublishStageInputForms`].
    pub input_forms: Option<PublishStageInputForms>,
    /// Optional replacement holder-scoped [`IdempotencyStoreCallParams`].
    pub store_params: Option<IdempotencyStoreCallParams>,
    /// Optional replacement positional custodied single-use input slot descriptors.
    pub custodied_input_slots: Option<Vec<SingleUseCustodySlotForm>>,
}

/// Builds a valid [`PublishStageReconcileParams`] coherent across explicit-publisher `PublishDeployment` and `idempotency-store-port`.
#[must_use]
pub fn build_publish_stage_reconcile_params(
    overrides: PublishStageReconcileParamsOverrides,
) -> PublishStageReconcileParams {
    PublishStageReconcileParams {
        identifier: overrides
            .identifier
            .unwrap_or(PublishStageIdentifier::ExplicitPublisher),
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_publish_stage_plan_params(PublishStagePlanParamsOverrides::default())
        }),
        input_forms: overrides.input_forms.unwrap_or_else(|| {
            build_publish_stage_input_forms(PublishStageInputFormsOverrides::default())
        }),
        store_params: overrides.store_params.unwrap_or_else(|| {
            build_idempotency_store_call_params(IdempotencyStoreCallParamsOverrides::default())
        }),
        custodied_input_slots: overrides.custodied_input_slots.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_publish_stage_reconcile_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PublishStageReconcilePayloadOverrides {
    /// Optional replacement caller-issued [`IdempotencyCallExecutionContext`].
    pub execution_context: Option<IdempotencyCallExecutionContext>,
    /// Optional replacement narrowed [`ExecutionStageIdempotencyKey`].
    pub idempotency_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement `Option<InputFingerprint>` forwarded for `KeyPayloadMismatch` checks.
    pub expected_fingerprint: Option<Option<InputFingerprint>>,
    /// Optional replacement `Option<DeploymentId>` forwarded to `observe_settlement`.
    pub target_deployment_id: Option<Option<DeploymentId>>,
}

/// Builds a valid [`PublishStageReconcilePayload`] carrying a narrowed `StageExecution` key and caller-issued execution context.
#[must_use]
pub fn build_publish_stage_reconcile_payload(
    overrides: PublishStageReconcilePayloadOverrides,
) -> PublishStageReconcilePayload {
    PublishStageReconcilePayload {
        execution_context: overrides.execution_context.unwrap_or_else(|| {
            build_idempotency_call_execution_context(
                IdempotencyCallExecutionContextOverrides::default(),
            )
        }),
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        expected_fingerprint: overrides.expected_fingerprint.unwrap_or(None),
        target_deployment_id: overrides.target_deployment_id.unwrap_or_else(|| {
            Some(build_deployment_id(
                DeploymentIdConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Production-typed function mock matching [`super::ReconcilePublishStageFn`] with zero call-recording state and zero collaborator invocations (`XA-03`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v3, BRANCH-MOCK-RECONCILE-PUBLISH-STAGE
/// // Contract: mock_reconcile_publish_stage matches ReconcilePublishStageFn and resolves immediately to AlreadySettledReplay bound to payload.idempotency_key without invoking collaborators.
/// // Arrange: empty PublishStageReconcileDeps, default params, and a PublishStageReconcilePayload with a distinct correlation_id.
/// // Act: assign mock_reconcile_publish_stage to ReconcilePublishStageFn and poll the returned Send future to completion.
/// // Assert: resolves to Ok(PublishStageReconcileOutcome::AlreadySettledReplay(_)) whose stage_key() equals payload.idempotency_key.
/// # #[cfg(feature = "test-support")]
/// # fn run() {
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
///     build_execution_stage_idempotency_key,
/// };
/// use publish_stage_port::reconcile::{
///     PublishStageReconcileDepsOverrides, PublishStageReconcileOutcome,
///     PublishStageReconcileParamsOverrides, PublishStageReconcilePayloadOverrides,
///     PublishStageReconcileResolutionKind, ReconcilePublishStageFn,
///     build_publish_stage_reconcile_deps, build_publish_stage_reconcile_params,
///     build_publish_stage_reconcile_payload, mock_reconcile_publish_stage,
/// };
///
/// // Arrange
/// let func: ReconcilePublishStageFn = mock_reconcile_publish_stage;
/// let deps = build_publish_stage_reconcile_deps(PublishStageReconcileDepsOverrides::default());
/// let params =
///     build_publish_stage_reconcile_params(PublishStageReconcileParamsOverrides::default());
/// let key = build_execution_stage_idempotency_key(
///     ExecutionStageIdempotencyKeyConstructorParamsOverrides {
///         correlation_id: Some([0x77_u8; CORRELATION_ID_BYTE_LENGTH]),
///         ..Default::default()
///     },
/// );
/// let payload = build_publish_stage_reconcile_payload(PublishStageReconcilePayloadOverrides {
///     idempotency_key: Some(key),
///     ..Default::default()
/// });
///
/// // Act
/// let mut fut = func(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let outcome = match fut.as_mut().poll(&mut cx) {
///     Poll::Ready(Ok(outcome)) => outcome,
///     Poll::Ready(Err(err)) => panic!("mock unexpectedly returned Err: {err}"),
///     Poll::Pending => panic!("mock future unexpectedly pending"),
/// };
///
/// // Assert
/// assert_eq!(
///     outcome.resolution_kind(),
///     PublishStageReconcileResolutionKind::AlreadySettledReplay
/// );
/// assert_eq!(outcome.stage_key(), key);
/// assert!(matches!(outcome, PublishStageReconcileOutcome::AlreadySettledReplay(_)));
/// # }
/// # #[cfg(feature = "test-support")]
/// # run();
/// ```
#[must_use]
pub fn mock_reconcile_publish_stage<'a>(
    _deps: &'a PublishStageReconcileDeps,
    _params: PublishStageReconcileParams,
    payload: PublishStageReconcilePayload,
) -> PublishStageReconcileFuture<'a> {
    let replay =
        build_publish_stage_already_settled_replay(PublishStageAlreadySettledReplayOverrides {
            stage_key: Some(payload.idempotency_key),
            ..Default::default()
        });
    Box::pin(std::future::ready(Ok(
        PublishStageReconcileOutcome::AlreadySettledReplay(Box::new(replay)),
    )))
}
