//! Closed `18`-family irreversible stage-reconciler collaborator registry, completer dependencies, stage reconciliation invocation union, and stage reconciliation output union for [`super`].

use cas_port::reconcile::{
    CasReconcileDeps, CasReconcileParams, CasReconcilePayload, CasReconcileSuccessReturn,
};
use claim_stage_port::reconcile::{
    ClaimStageReconcileDeps, ClaimStageReconcileOutcome, ClaimStageReconcileParams,
    ClaimStageReconcilePayload,
};
use clock_port::call::CallClockDeps;
use credential_store_port::reconcile::{
    CredentialStoreReconcileDeps, CredentialStoreReconcileOutcome, CredentialStoreReconcileParams,
    CredentialStoreReconcilePayload,
};
use custody_port::reconcile::{
    CustodyReconcileDeps, CustodyReconcileParams, CustodyReconcilePayload,
    CustodyReconcileSuccessReturn,
};
use delivery_stage_port::reconcile::{
    DeliveryStageReconcileDeps, DeliveryStageReconcileOutcome, DeliveryStageReconcileParams,
    DeliveryStageReconcilePayload,
};
use filesystem_port::reconcile::{
    ReconcileFilesystemStageDeps, ReconcileFilesystemStageParams, ReconcileFilesystemStagePayload,
    ReconcileFilesystemStageSuccessReturn,
};
use firewall_port::reconcile::{
    ReconcileFirewallDeps, ReconcileFirewallParams, ReconcileFirewallPayload,
    ReconcileFirewallSuccessReturn,
};
use first_finder_stage_port::reconcile::{
    FirstFinderStageReconcileDeps, FirstFinderStageReconcileParams,
    FirstFinderStageReconcilePayload, FirstFinderStageReconcileReport,
};
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use identity_stage_port::reconcile::{
    IdentityStageReconcileDeps, IdentityStageReconcileParams, IdentityStageReconcilePayload,
    IdentityStageReconcileReport,
};
use install_stage_port::reconcile::{
    InstallStageReconcileDeps, InstallStageReconcileOutcome, InstallStageReconcileParams,
    InstallStageReconcilePayload,
};
use lifecycle_port::reconcile::{
    LifecycleReconcileDeps, LifecycleReconcileParams, LifecycleReconcilePayload,
    LifecycleReconcileSuccessReturn,
};
use operator_escalation_port::call::OperatorEscalationCallDeps;
use operator_escalation_port::reconcile::{
    OperatorEscalationReconcileDeps, OperatorEscalationReconcileParams,
    OperatorEscalationReconcilePayload, OperatorEscalationReconcileSuccessReturn,
};
use payment_port::reconcile::{
    PaymentReconcileDeps, PaymentReconcileOutcome, PaymentReconcileParams, PaymentReconcilePayload,
};
use publish_stage_port::reconcile::{
    PublishStageReconcileDeps, PublishStageReconcileOutcome, PublishStageReconcileParams,
    PublishStageReconcilePayload,
};
use redirect_port::reconcile::{
    RedirectReconcileDeps, RedirectReconcileOutcome, RedirectReconcileParams,
    RedirectReconcilePayload,
};
use resolution_stage_port::reconcile::{
    ResolutionStageReconcileDeps, ResolutionStageReconcileParams, ResolutionStageReconcilePayload,
    ResolutionStageReconcileReport,
};
use seed_host_port::reconcile::{
    SeedHostReconcileDeps, SeedHostReconcileParams, SeedHostReconcilePayload,
    SeedHostReconcileSuccessReturn,
};
use submission_port::reconcile::{
    SubmissionReconcileDeps, SubmissionReconcileOutcome, SubmissionReconcileParams,
    SubmissionReconcilePayload,
};

use crate::saga_runner::SagaRunnerDeps;

/// Fieldless parameter struct for infallible [`IrreversibleFamilyReconcileDeps::empty`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EmptyIrreversibleFamilyReconcileDepsParams {}

/// Closed `18`-family irreversible stage-reconciler collaborator registry wired with least authority (`XA-03`, `XA-04`).
#[derive(Clone, Copy)]
pub struct IrreversibleFamilyReconcileDeps<'a> {
    /// Optional `cas-port` stage reconciler collaborator bundle.
    pub cas: Option<&'a CasReconcileDeps>,
    /// Optional `claim-stage-port` stage reconciler collaborator bundle.
    pub claim_stage: Option<&'a ClaimStageReconcileDeps>,
    /// Optional `credential-store-port` stage reconciler collaborator bundle.
    pub credential_store: Option<&'a CredentialStoreReconcileDeps>,
    /// Optional `custody-port` stage reconciler collaborator bundle.
    pub custody: Option<&'a CustodyReconcileDeps>,
    /// Optional `delivery-stage-port` stage reconciler collaborator bundle.
    pub delivery_stage: Option<&'a DeliveryStageReconcileDeps>,
    /// Optional `filesystem-port` stage reconciler collaborator bundle.
    pub filesystem: Option<&'a ReconcileFilesystemStageDeps>,
    /// Optional `firewall-port` stage reconciler collaborator bundle.
    pub firewall: Option<&'a ReconcileFirewallDeps>,
    /// Optional `first-finder-stage-port` stage reconciler collaborator bundle.
    pub first_finder_stage: Option<&'a FirstFinderStageReconcileDeps>,
    /// Optional `identity-stage-port` stage reconciler collaborator bundle.
    pub identity_stage: Option<&'a IdentityStageReconcileDeps>,
    /// Optional `install-stage-port` stage reconciler collaborator bundle.
    pub install_stage: Option<&'a InstallStageReconcileDeps>,
    /// Optional `lifecycle-port` stage reconciler collaborator bundle.
    pub lifecycle: Option<&'a LifecycleReconcileDeps>,
    /// Optional `operator-escalation-port` stage reconciler collaborator bundle.
    pub operator_escalation: Option<&'a OperatorEscalationReconcileDeps>,
    /// Optional `payment-port` stage reconciler collaborator bundle.
    pub payment: Option<&'a PaymentReconcileDeps>,
    /// Optional `publish-stage-port` stage reconciler collaborator bundle.
    pub publish_stage: Option<&'a PublishStageReconcileDeps>,
    /// Optional `redirect-port` stage reconciler collaborator bundle.
    pub redirect: Option<&'a RedirectReconcileDeps>,
    /// Optional `resolution-stage-port` stage reconciler collaborator bundle.
    pub resolution_stage: Option<&'a ResolutionStageReconcileDeps>,
    /// Optional `seed-host-port` stage reconciler collaborator bundle.
    pub seed_host: Option<&'a SeedHostReconcileDeps>,
    /// Optional `submission-port` stage reconciler collaborator bundle.
    pub submission: Option<&'a SubmissionReconcileDeps>,
}

/// Collaborator container for [`super::reconcile_lapsed_leases`] (`XA-03`, `XA-04`, `RO-05`).
#[derive(Clone, Copy)]
pub struct CompleterDeps<'a> {
    /// Required `clock-port` collaborator for deterministic wall-clock and monotonic deadline reads.
    pub clock: &'a CallClockDeps,
    /// Required `idempotency-store-port` collaborator for lapsed-record discovery and saga alert checkpoints.
    pub idempotency_store: &'a IdempotencyStoreCallDeps,
    /// Required `operator-escalation-port` collaborator for escalating unresolvable incidents.
    pub operator_escalation: &'a OperatorEscalationCallDeps,
    /// Optional `saga_runner` collaborator bundle (required for `SagaRunsBatch`, omitted on stage-only passes).
    pub saga_runner: Option<&'a SagaRunnerDeps<'a>>,
    /// Least-authority `18`-family irreversible stage-reconciler collaborator registry.
    pub stage_reconcilers: IrreversibleFamilyReconcileDeps<'a>,
}

/// Closed move-only `18`-family stage reconciliation invocation union ordered in strictly ascending [`super::CompleterIrreversibleFamilyIdentifier::ALL`] order.
pub enum StageReconcileInvocation {
    /// `cas-port` lapsed-lease reconciliation invocation.
    Cas {
        /// Fixed plan parameters for `reconcile_cas`.
        params: Box<CasReconcileParams>,
        /// Per-invocation payload for `reconcile_cas`.
        payload: Box<CasReconcilePayload>,
    },
    /// `claim-stage-port` lapsed-lease reconciliation invocation.
    ClaimStage {
        /// Fixed plan parameters for `reconcile_claim_stage`.
        params: Box<ClaimStageReconcileParams>,
        /// Per-invocation payload for `reconcile_claim_stage`.
        payload: Box<ClaimStageReconcilePayload>,
    },
    /// `credential-store-port` lapsed-lease reconciliation invocation.
    CredentialStore {
        /// Fixed plan parameters for `reconcile_credential_store`.
        params: Box<CredentialStoreReconcileParams>,
        /// Per-invocation payload for `reconcile_credential_store`.
        payload: Box<CredentialStoreReconcilePayload>,
    },
    /// `custody-port` lapsed-lease reconciliation invocation.
    Custody {
        /// Fixed plan parameters for `reconcile_custody`.
        params: Box<CustodyReconcileParams>,
        /// Per-invocation payload for `reconcile_custody`.
        payload: Box<CustodyReconcilePayload>,
    },
    /// `delivery-stage-port` lapsed-lease reconciliation invocation.
    DeliveryStage {
        /// Fixed plan parameters for `reconcile_delivery_stage`.
        params: Box<DeliveryStageReconcileParams>,
        /// Per-invocation payload for `reconcile_delivery_stage`.
        payload: Box<DeliveryStageReconcilePayload>,
    },
    /// `filesystem-port` lapsed-lease reconciliation invocation.
    Filesystem {
        /// Fixed plan parameters for `reconcile_filesystem_stage`.
        params: Box<ReconcileFilesystemStageParams>,
        /// Per-invocation payload for `reconcile_filesystem_stage`.
        payload: Box<ReconcileFilesystemStagePayload>,
    },
    /// `firewall-port` lapsed-lease reconciliation invocation.
    Firewall {
        /// Fixed plan parameters for `reconcile_firewall`.
        params: Box<ReconcileFirewallParams>,
        /// Per-invocation payload for `reconcile_firewall`.
        payload: Box<ReconcileFirewallPayload>,
    },
    /// `first-finder-stage-port` lapsed-lease reconciliation invocation.
    FirstFinderStage {
        /// Fixed plan parameters for `reconcile_first_finder_stage`.
        params: Box<FirstFinderStageReconcileParams>,
        /// Per-invocation payload for `reconcile_first_finder_stage`.
        payload: Box<FirstFinderStageReconcilePayload>,
    },
    /// `identity-stage-port` lapsed-lease reconciliation invocation.
    IdentityStage {
        /// Fixed plan parameters for `reconcile_lapsed_identity_stage_leases`.
        params: Box<IdentityStageReconcileParams>,
        /// Per-invocation payload for `reconcile_lapsed_identity_stage_leases`.
        payload: Box<IdentityStageReconcilePayload>,
    },
    /// `install-stage-port` lapsed-lease reconciliation invocation.
    InstallStage {
        /// Fixed plan parameters for `reconcile_install_stage`.
        params: Box<InstallStageReconcileParams>,
        /// Per-invocation payload for `reconcile_install_stage`.
        payload: Box<InstallStageReconcilePayload>,
    },
    /// `lifecycle-port` lapsed-lease reconciliation invocation.
    Lifecycle {
        /// Fixed plan parameters for `reconcile_lifecycle`.
        params: Box<LifecycleReconcileParams>,
        /// Per-invocation payload for `reconcile_lifecycle`.
        payload: Box<LifecycleReconcilePayload>,
    },
    /// `operator-escalation-port` lapsed-lease reconciliation invocation.
    OperatorEscalation {
        /// Fixed plan parameters for `reconcile_operator_escalation`.
        params: Box<OperatorEscalationReconcileParams>,
        /// Per-invocation payload for `reconcile_operator_escalation`.
        payload: Box<OperatorEscalationReconcilePayload>,
    },
    /// `payment-port` lapsed-lease reconciliation invocation.
    Payment {
        /// Fixed plan parameters for `reconcile_payment_lease`.
        params: Box<PaymentReconcileParams>,
        /// Per-invocation payload for `reconcile_payment_lease`.
        payload: Box<PaymentReconcilePayload>,
    },
    /// `publish-stage-port` lapsed-lease reconciliation invocation.
    PublishStage {
        /// Fixed plan parameters for `reconcile_publish_stage`.
        params: Box<PublishStageReconcileParams>,
        /// Per-invocation payload for `reconcile_publish_stage`.
        payload: Box<PublishStageReconcilePayload>,
    },
    /// `redirect-port` lapsed-lease reconciliation invocation.
    Redirect {
        /// Fixed plan parameters for `reconcile_redirect`.
        params: Box<RedirectReconcileParams>,
        /// Per-invocation payload for `reconcile_redirect`.
        payload: Box<RedirectReconcilePayload>,
    },
    /// `resolution-stage-port` lapsed-lease reconciliation invocation.
    ResolutionStage {
        /// Fixed plan parameters for `reconcile_resolution_stage`.
        params: Box<ResolutionStageReconcileParams>,
        /// Per-invocation payload for `reconcile_resolution_stage`.
        payload: Box<ResolutionStageReconcilePayload>,
    },
    /// `seed-host-port` lapsed-lease reconciliation invocation.
    SeedHost {
        /// Fixed plan parameters for `reconcile_seed_host`.
        params: Box<SeedHostReconcileParams>,
        /// Per-invocation payload for `reconcile_seed_host`.
        payload: Box<SeedHostReconcilePayload>,
    },
    /// `submission-port` lapsed-lease reconciliation invocation.
    Submission {
        /// Fixed plan parameters for `reconcile_submission_lapsed_lease`.
        params: Box<SubmissionReconcileParams>,
        /// Per-invocation payload for `reconcile_submission_lapsed_lease`.
        payload: Box<SubmissionReconcilePayload>,
    },
}

/// Closed move-only `18`-family stage reconciliation output union ordered in strictly ascending [`super::CompleterIrreversibleFamilyIdentifier::ALL`] order.
pub enum StageReconcileOutput {
    /// Settled `cas-port` reconciliation outcome.
    Cas(Box<CasReconcileSuccessReturn>),
    /// Settled `claim-stage-port` reconciliation outcome.
    ClaimStage(Box<ClaimStageReconcileOutcome>),
    /// Settled `credential-store-port` reconciliation outcome.
    CredentialStore(Box<CredentialStoreReconcileOutcome>),
    /// Settled `custody-port` reconciliation outcome.
    Custody(Box<CustodyReconcileSuccessReturn>),
    /// Settled `delivery-stage-port` reconciliation outcome.
    DeliveryStage(Box<DeliveryStageReconcileOutcome>),
    /// Settled `filesystem-port` reconciliation outcome.
    Filesystem(Box<ReconcileFilesystemStageSuccessReturn>),
    /// Settled `firewall-port` reconciliation outcome.
    Firewall(Box<ReconcileFirewallSuccessReturn>),
    /// Settled `first-finder-stage-port` reconciliation report.
    FirstFinderStage(Box<FirstFinderStageReconcileReport>),
    /// Settled `identity-stage-port` reconciliation report.
    IdentityStage(Box<IdentityStageReconcileReport>),
    /// Settled `install-stage-port` reconciliation outcome.
    InstallStage(Box<InstallStageReconcileOutcome>),
    /// Settled `lifecycle-port` reconciliation outcome.
    Lifecycle(Box<LifecycleReconcileSuccessReturn>),
    /// Settled `operator-escalation-port` reconciliation outcome.
    OperatorEscalation(Box<OperatorEscalationReconcileSuccessReturn>),
    /// Settled `payment-port` reconciliation outcome.
    Payment(Box<PaymentReconcileOutcome>),
    /// Settled `publish-stage-port` reconciliation outcome.
    PublishStage(Box<PublishStageReconcileOutcome>),
    /// Settled `redirect-port` reconciliation outcome.
    Redirect(Box<RedirectReconcileOutcome>),
    /// Settled `resolution-stage-port` reconciliation report.
    ResolutionStage(Box<ResolutionStageReconcileReport>),
    /// Settled `seed-host-port` reconciliation outcome.
    SeedHost(Box<SeedHostReconcileSuccessReturn>),
    /// Settled `submission-port` reconciliation outcome.
    Submission(Box<SubmissionReconcileOutcome>),
}
