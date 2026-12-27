//! Owned-object collaborator `Overrides` and `build_*` builders for [`super::IrreversibleFamilyReconcileDeps`] and [`super::CompleterDeps`].

use cas_port::reconcile::CasReconcileDeps;
use claim_stage_port::reconcile::ClaimStageReconcileDeps;
use clock_port::call::CallClockDeps;
use credential_store_port::reconcile::CredentialStoreReconcileDeps;
use custody_port::reconcile::CustodyReconcileDeps;
use delivery_stage_port::reconcile::DeliveryStageReconcileDeps;
use filesystem_port::reconcile::ReconcileFilesystemStageDeps;
use firewall_port::reconcile::ReconcileFirewallDeps;
use first_finder_stage_port::reconcile::FirstFinderStageReconcileDeps;
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use identity_stage_port::reconcile::IdentityStageReconcileDeps;
use install_stage_port::reconcile::InstallStageReconcileDeps;
use lifecycle_port::reconcile::LifecycleReconcileDeps;
use operator_escalation_port::call::OperatorEscalationCallDeps;
use operator_escalation_port::reconcile::OperatorEscalationReconcileDeps;
use payment_port::reconcile::PaymentReconcileDeps;
use publish_stage_port::reconcile::PublishStageReconcileDeps;
use redirect_port::reconcile::RedirectReconcileDeps;
use resolution_stage_port::reconcile::ResolutionStageReconcileDeps;
use seed_host_port::reconcile::SeedHostReconcileDeps;
use submission_port::reconcile::SubmissionReconcileDeps;

use crate::saga_runner::SagaRunnerDeps;

use super::interface::{CompleterDeps, IrreversibleFamilyReconcileDeps};

/// Override bundle for [`build_irreversible_family_reconcile_deps`].
#[derive(Clone, Copy, Default)]
pub struct IrreversibleFamilyReconcileDepsOverrides<'a> {
    /// Optional override for `cas`.
    pub cas: Option<Option<&'a CasReconcileDeps>>,
    /// Optional override for `claim_stage`.
    pub claim_stage: Option<Option<&'a ClaimStageReconcileDeps>>,
    /// Optional override for `credential_store`.
    pub credential_store: Option<Option<&'a CredentialStoreReconcileDeps>>,
    /// Optional override for `custody`.
    pub custody: Option<Option<&'a CustodyReconcileDeps>>,
    /// Optional override for `delivery_stage`.
    pub delivery_stage: Option<Option<&'a DeliveryStageReconcileDeps>>,
    /// Optional override for `filesystem`.
    pub filesystem: Option<Option<&'a ReconcileFilesystemStageDeps>>,
    /// Optional override for `firewall`.
    pub firewall: Option<Option<&'a ReconcileFirewallDeps>>,
    /// Optional override for `first_finder_stage`.
    pub first_finder_stage: Option<Option<&'a FirstFinderStageReconcileDeps>>,
    /// Optional override for `identity_stage`.
    pub identity_stage: Option<Option<&'a IdentityStageReconcileDeps>>,
    /// Optional override for `install_stage`.
    pub install_stage: Option<Option<&'a InstallStageReconcileDeps>>,
    /// Optional override for `lifecycle`.
    pub lifecycle: Option<Option<&'a LifecycleReconcileDeps>>,
    /// Optional override for `operator_escalation`.
    pub operator_escalation: Option<Option<&'a OperatorEscalationReconcileDeps>>,
    /// Optional override for `payment`.
    pub payment: Option<Option<&'a PaymentReconcileDeps>>,
    /// Optional override for `publish_stage`.
    pub publish_stage: Option<Option<&'a PublishStageReconcileDeps>>,
    /// Optional override for `redirect`.
    pub redirect: Option<Option<&'a RedirectReconcileDeps>>,
    /// Optional override for `resolution_stage`.
    pub resolution_stage: Option<Option<&'a ResolutionStageReconcileDeps>>,
    /// Optional override for `seed_host`.
    pub seed_host: Option<Option<&'a SeedHostReconcileDeps>>,
    /// Optional override for `submission`.
    pub submission: Option<Option<&'a SubmissionReconcileDeps>>,
}

/// Builds an [`IrreversibleFamilyReconcileDeps`] defaulting every slot to `None`.
#[must_use]
pub fn build_irreversible_family_reconcile_deps<'a>(
    overrides: IrreversibleFamilyReconcileDepsOverrides<'a>,
) -> IrreversibleFamilyReconcileDeps<'a> {
    IrreversibleFamilyReconcileDeps {
        cas: overrides.cas.unwrap_or(None),
        claim_stage: overrides.claim_stage.unwrap_or(None),
        credential_store: overrides.credential_store.unwrap_or(None),
        custody: overrides.custody.unwrap_or(None),
        delivery_stage: overrides.delivery_stage.unwrap_or(None),
        filesystem: overrides.filesystem.unwrap_or(None),
        firewall: overrides.firewall.unwrap_or(None),
        first_finder_stage: overrides.first_finder_stage.unwrap_or(None),
        identity_stage: overrides.identity_stage.unwrap_or(None),
        install_stage: overrides.install_stage.unwrap_or(None),
        lifecycle: overrides.lifecycle.unwrap_or(None),
        operator_escalation: overrides.operator_escalation.unwrap_or(None),
        payment: overrides.payment.unwrap_or(None),
        publish_stage: overrides.publish_stage.unwrap_or(None),
        redirect: overrides.redirect.unwrap_or(None),
        resolution_stage: overrides.resolution_stage.unwrap_or(None),
        seed_host: overrides.seed_host.unwrap_or(None),
        submission: overrides.submission.unwrap_or(None),
    }
}

/// Override bundle for [`build_completer_deps`].
#[derive(Clone, Copy, Default)]
pub struct CompleterDepsOverrides<'a> {
    /// Optional override for `saga_runner`.
    pub saga_runner: Option<Option<&'a SagaRunnerDeps<'a>>>,
    /// Optional override for `stage_reconcilers`.
    pub stage_reconcilers: Option<IrreversibleFamilyReconcileDeps<'a>>,
}

/// Builds a [`CompleterDeps`] taking handed `clock`, `idempotency_store`, and `operator_escalation` collaborators ahead of `overrides`.
#[must_use]
pub fn build_completer_deps<'a>(
    clock: &'a CallClockDeps,
    idempotency_store: &'a IdempotencyStoreCallDeps,
    operator_escalation: &'a OperatorEscalationCallDeps,
    overrides: CompleterDepsOverrides<'a>,
) -> CompleterDeps<'a> {
    CompleterDeps {
        clock,
        idempotency_store,
        operator_escalation,
        saga_runner: overrides.saga_runner.unwrap_or(None),
        stage_reconcilers: overrides.stage_reconcilers.unwrap_or_else(|| {
            build_irreversible_family_reconcile_deps(
                IrreversibleFamilyReconcileDepsOverrides::default(),
            )
        }),
    }
}
