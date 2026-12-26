//! Collaborator handles, four-slot reconciliation input types, named return/future/function-pointer aliases, and re-exported public types for [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use idempotency_store_port::call::{IdempotencyCallExecutionContext, IdempotencyStoreCallDeps};
use idempotency_store_port::declaration::{IdempotencyStoreIdentifier, IdempotencyStorePlanParams};
use idempotency_store_port::port::LapsedRecordFilter;

use crate::declaration::{
    IdentityStageIdentifier, IdentityStageInputFormBundle, IdentityStageMemberDeclaration,
    IdentityStagePlanParameters,
};
use crate::port::IIdentityStagePort;

pub use super::interface_identifiers::{
    IdentityStageEscalationReason, IdentityStageReconcileEntryKind,
    IdentityStageReconcileErrorKind, IdentityStageReconcileFilterRefusal,
    IdentityStageReconcileOutputMismatch, MAX_RECONCILE_BATCH_RECORDS, MIN_RECONCILE_BATCH_RECORDS,
};
pub use super::interface_outcomes::{
    IdentityStageEscalationCandidate, IdentityStageEscalationCause,
    IdentityStageReconcileEntryOutcome, IdentityStageReconcileEntryRecord,
    IdentityStageReconcileError, IdentityStageReconcileReport,
};

/// Shared dynamically dispatchable [`IIdentityStagePort`] handle held inside [`IdentityStageReconcileMember`].
pub type SharedIdentityStagePort = Arc<dyn IIdentityStagePort>;

/// Deterministic ordered member map keying [`IdentityStageReconcileMember`] entries by [`IdentityStageIdentifier`].
pub type IdentityStageReconcileMemberMap =
    BTreeMap<IdentityStageIdentifier, IdentityStageReconcileMember>;

/// Direct two-arm reconciliation return yielding [`IdentityStageReconcileReport`] or [`IdentityStageReconcileError`] with zero per-function return wrapper.
pub type IdentityStageReconcileReturn =
    Result<IdentityStageReconcileReport, IdentityStageReconcileError>;

/// Heap-allocated `Send` future returned by [`super::reconcile_lapsed_identity_stage_leases`], borrowing `'a` without imposing `'static` on callers.
pub type IdentityStageReconcileFuture<'a> =
    Pin<Box<dyn Future<Output = IdentityStageReconcileReturn> + Send + 'a>>;

/// Standalone four-slot function-pointer signature alias implemented by [`super::reconcile_lapsed_identity_stage_leases`].
pub type ReconcileLapsedIdentityStageLeasesFn = for<'a> fn(
    &'a IdentityStageReconcileDeps,
    IdentityStageReconcileParams,
    IdentityStageReconcilePayload,
) -> IdentityStageReconcileFuture<'a>;

/// Registered `identity-stage-port` member pairing its static [`IdentityStageMemberDeclaration`] with its dynamically dispatchable [`SharedIdentityStagePort`].
#[derive(Clone)]
pub struct IdentityStageReconcileMember {
    /// Static capability, finality, crash-repetition, and cross-slot relation declaration.
    pub declaration: IdentityStageMemberDeclaration,
    /// Shared dynamically dispatchable [`IIdentityStagePort`] handle invoked with `ResumeByKey`.
    pub port: SharedIdentityStagePort,
}

/// Collaborator dependencies for [`super::reconcile_lapsed_identity_stage_leases`] holding solely the idempotency-store collaborator map and ordered `identity-stage-port` members.
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v3, IW-04@v3, IW-05@v3, BRANCH-RECONCILE-DEPS-DEBUG-SECRET-FREE
/// // Contract: IdentityStageReconcileDeps formats idempotency_store metadata and sorted IdentityStageIdentifier::name() keys without exposing port internals.
/// // Arrange: a non-Debug IIdentityStagePort holding a private sentinel registered inside IdentityStageReconcileDeps.
/// // Act: format IdentityStageReconcileDeps via std::fmt::Debug.
/// // Assert: output contains "IdentityStageReconcileDeps" and "account_lifecycle" while omitting the private sentinel.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::sync::Arc;
///
/// use idempotency_store_port::call::{
///     IdempotencyStoreCallDepsOverrides, build_idempotency_store_call_deps,
/// };
/// use identity_stage_port::declaration::{
///     IdentityCustodyCapability, IdentityDeviceRole, IdentitySigningOrigin,
///     IdentityStageCrashRepetitionBehavior, IdentityStageCrossSlotRelation,
///     IdentityStageFinalityDeclaration, IdentityStageIdentifier,
///     IdentityStageInnerFamilySelection, IdentityStageIrreversibleEffectDeclaration,
///     IdentityStageMemberDeclaration, IdentityStageMemberDeclarationConstructorParams,
///     IdentityStageOperationKind, IdentityStagePayload, IdentityStagePortParams,
///     IdentityStageSideEffectDeclaration, IdentitySubmissionMode,
/// };
/// use identity_stage_port::port::{IIdentityStagePort, IdentityStageCallFuture};
/// use identity_stage_port::reconcile::{
///     IdentityStageReconcileDeps, IdentityStageReconcileMember,
/// };
/// use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
/// use protocol_products::envelope_and_pop_forms::{
///     EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor, WrapCoinsFormDescriptor,
/// };
/// use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
/// use protocol_products::key_commitment::{
///     DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
///     PqKeyCommitmentFormDescriptor,
/// };
///
/// struct OpaqueDocPort {
///     sentinel: &'static str,
/// }
///
/// impl IIdentityStagePort for OpaqueDocPort {
///     fn invoke<'a>(
///         &'a self,
///         _params: IdentityStagePortParams,
///         _payload: IdentityStagePayload,
///     ) -> IdentityStageCallFuture<'a> {
///         let _ = self.sentinel;
///         unreachable!("not invoked in Debug doctest")
///     }
/// }
///
/// // Arrange
/// let declaration = IdentityStageMemberDeclaration::try_new(
///     IdentityStageMemberDeclarationConstructorParams {
///         identifier: IdentityStageIdentifier::AccountLifecycle,
///         accepted_operations: BTreeSet::from([IdentityStageOperationKind::BindIdentity]),
///         accepted_chain_forms: BTreeSet::from([SuiteChainFormsIdentifier::Evm]),
///         accepted_intent_forms: BTreeSet::from([SignedIntentFormDescriptor::EvmEip712]),
///         accepted_handshake_forms: BTreeSet::from([
///             HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///         ]),
///         accepted_pq_commitment_forms: BTreeSet::from([
///             PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///         ]),
///         accepted_did_anchor_forms: BTreeSet::from([
///             DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
///         ]),
///         accepted_recipient_envelope_public_key_forms: BTreeSet::from([
///             EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
///         ]),
///         accepted_recipient_pop_forms: BTreeSet::from([
///             PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
///         ]),
///         accepted_pairwise_public_key_forms: BTreeSet::from([
///             EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral,
///         ]),
///         accepted_pairwise_pop_forms: BTreeSet::from([
///             PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding,
///         ]),
///         accepted_pairwise_wrap_coins_forms: BTreeSet::from([
///             WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
///         ]),
///         accepted_signing_origins: BTreeSet::from([IdentitySigningOrigin::LocalCustodyKey]),
///         accepted_device_roles: BTreeSet::from([IdentityDeviceRole::Root]),
///         accepted_custody_capabilities: BTreeSet::from([IdentityCustodyCapability::Signing]),
///         accepted_submission_modes: BTreeSet::from([IdentitySubmissionMode::PaymasterSponsored]),
///         inner_family_selections: BTreeSet::from([
///             IdentityStageInnerFamilySelection::Custody,
///             IdentityStageInnerFamilySelection::Identity,
///             IdentityStageInnerFamilySelection::Chain,
///             IdentityStageInnerFamilySelection::Submission,
///             IdentityStageInnerFamilySelection::IdempotencyStore,
///         ]),
///         required_cross_slot_relations: BTreeSet::from([
///             IdentityStageCrossSlotRelation::PrincipalMatchesChainForms,
///             IdentityStageCrossSlotRelation::SignedIntentMatchesChainAndAction,
///         ]),
///         operation_side_effects: BTreeMap::from([(
///             IdentityStageOperationKind::BindIdentity,
///             IdentityStageSideEffectDeclaration::Irreversible(
///                 IdentityStageIrreversibleEffectDeclaration {
///                     finality: IdentityStageFinalityDeclaration::Resumable {
///                         can_refuse_after_admission: true,
///                     },
///                     crash_repetition:
///                         IdentityStageCrashRepetitionBehavior::DeduplicatedByServiceIdentity,
///                 },
///             ),
///         )]),
///     },
/// )?;
/// let member = IdentityStageReconcileMember {
///     declaration,
///     port: Arc::new(OpaqueDocPort {
///         sentinel: "DOC_PORT_SECRET_5B",
///     }),
/// };
/// let mut members = BTreeMap::new();
/// members.insert(IdentityStageIdentifier::AccountLifecycle, member);
/// let deps = IdentityStageReconcileDeps {
///     idempotency_store: build_idempotency_store_call_deps(
///         IdempotencyStoreCallDepsOverrides::default(),
///     ),
///     identity_stage_members: members,
/// };
///
/// // Act
/// let rendered = format!("{deps:?}");
///
/// // Assert
/// assert!(rendered.contains("IdentityStageReconcileDeps"));
/// assert!(rendered.contains("account_lifecycle"));
/// assert!(!rendered.contains("DOC_PORT_SECRET_5B"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct IdentityStageReconcileDeps {
    /// Collaborator map handed to [`idempotency_store_port::call::call_idempotency_store`].
    pub idempotency_store: IdempotencyStoreCallDeps,
    /// Ordered map of registered `identity-stage-port` members keyed by [`IdentityStageIdentifier`].
    pub identity_stage_members: IdentityStageReconcileMemberMap,
}

/// Fixed reconciliation parameters selecting store and stage members, plan parameters, expected input forms, and bounded scan ceiling.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdentityStageReconcileParams {
    /// Closed durable idempotency-store member identifier.
    pub store_identifier: IdempotencyStoreIdentifier,
    /// Holder-scoped least-authority idempotency-store plan parameters.
    pub store_plan_params: IdempotencyStorePlanParams,
    /// Closed `identity-stage-port` member identifier to reconcile.
    pub identity_stage_identifier: IdentityStageIdentifier,
    /// Validated identity-stage plan parameters governing operation, chain forms, role, and custody invariants.
    pub identity_stage_plan_params: IdentityStagePlanParameters,
    /// Runtime-payload-free [`IdentityStageInputFormBundle`] verified via `admit_identity_stage_composition`.
    pub expected_input_forms: IdentityStageInputFormBundle,
    /// Inclusive bounded per-pass scan ceiling (`MIN_RECONCILE_BATCH_RECORDS..=MAX_RECONCILE_BATCH_RECORDS`).
    pub max_lapsed_records_per_pass: u16,
}

/// Per-pass reconciliation payload supplying caller clock start context, optional pagination cursor, and optional closed-descriptor filter narrowing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IdentityStageReconcilePayload {
    /// Enclosing run key and `clock-port`-issued start timestamp (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub execution_context: IdempotencyCallExecutionContext,
    /// Optional exclusive lower-bound [`StageIdempotencyKey`] pagination cursor.
    pub resume_after_key: Option<StageIdempotencyKey>,
    /// Optional closed-descriptor [`LapsedRecordFilter`] narrowing reconciled records.
    pub record_filter: Option<LapsedRecordFilter>,
}
