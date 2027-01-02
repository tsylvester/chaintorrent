//! [`FirstFinderStageCallDeps`] construction/accessors, identifier-only secret-free `Debug`, and sole [`call_first_finder_stage`] family entrypoint for [`super`].

use std::collections::BTreeSet;
use std::fmt::{self, Debug, Formatter};
use std::sync::Arc;

use crate::declaration::FirstFinderStageIdentifier;
use crate::error::{
    FirstFinderFailedCapability, FirstFinderRecoveryAction, FirstFinderStageError,
    FirstFinderValidatedErrorParams, FirstFinderValidatedErrorPayload,
    FirstFinderValueRefusalDetail,
};
use crate::port::{
    FirstFinderStageCallFuture, FirstFinderStageFreshInput, FirstFinderStageInvocationEnvelope,
    IFirstFinderStagePort,
};

use super::interface::{
    CallFirstFinderStageFn, FirstFinderStageCallDeps, FirstFinderStageCallDepsParams,
    FirstFinderStageCallParams, FirstFinderStageCallPayload,
};

impl Debug for FirstFinderStageCallDepsParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let member_names: Vec<&'static str> = self.members.keys().map(|id| id.name()).collect();
        f.debug_struct("FirstFinderStageCallDepsParams")
            .field("members", &member_names)
            .finish()
    }
}

impl Debug for FirstFinderStageCallDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let member_names: Vec<&'static str> = self.members.keys().map(|id| id.name()).collect();
        f.debug_struct("FirstFinderStageCallDeps")
            .field("members", &member_names)
            .finish()
    }
}

impl FirstFinderStageCallDeps {
    /// Infallibly constructs a collaborator map from `params`, admitting empty and populated maps alike (`FF-01` to `FF-09`, `CR-05`).
    #[must_use]
    pub fn from_members(params: FirstFinderStageCallDepsParams) -> Self {
        Self {
            members: params.members,
        }
    }

    /// Borrows the registered dynamically dispatchable [`IFirstFinderStagePort`] handle for `identifier`, if present.
    #[must_use]
    pub fn get(
        &self,
        identifier: FirstFinderStageIdentifier,
    ) -> Option<&Arc<dyn IFirstFinderStagePort>> {
        self.members.get(&identifier)
    }

    /// Returns `true` iff `identifier` is registered in `self`.
    #[must_use]
    pub fn contains(&self, identifier: FirstFinderStageIdentifier) -> bool {
        self.members.contains_key(&identifier)
    }

    /// Returns the ordered set of registered [`FirstFinderStageIdentifier`] keys in canonical ascending `Ord` order.
    #[must_use]
    pub fn registered_identifiers(&self) -> BTreeSet<FirstFinderStageIdentifier> {
        self.members.keys().copied().collect()
    }

    /// Returns the number of registered stage members.
    #[must_use]
    pub fn len(&self) -> usize {
        self.members.len()
    }

    /// Returns `true` when zero stage members are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }
}

/// Sole production family call entrypoint into `first-finder-stage-port` supporting `Fresh` and `ResumeByKey` envelopes (`FF-01` to `FF-09`, `CR-05`).
///
/// # Examples
///
/// ```
/// // Covers: FF-01@v3, FF-02@v3, FF-03@v3, BRANCH-CALL-UNSELECTED-IDENTIFIER-WITHOUT-SINGLE-USE@v3
/// // Contract: call_first_finder_stage fails closed ahead of dispatch with ValueRefusal + UnselectedIdentifier when params.identifier is absent from deps and returns a Send future resolving directly to Result<FirstFinderStageOutput, FirstFinderStageError>.
/// // Arrange: an empty FirstFinderStageCallDeps, Bootstrap call params at ForegroundCasServe, and a ResumeByKey payload.
/// // Act: invoke call_first_finder_stage, assert Send on the future, and poll once to completion.
/// // Assert: resolves to Err with ValueRefusal, StageAdmission, CorrectPlanOrFormDeclaration, UnselectedIdentifier { Bootstrap }, and has_unconsumed_inputs() == false.
/// use std::collections::BTreeMap;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
///     ExecutionStageIdempotencyKeyConstructorParams,
/// };
/// use first_finder_stage_port::call::{
///     FirstFinderStageCallDeps, FirstFinderStageCallDepsParams, FirstFinderStageCallParams,
///     call_first_finder_stage,
/// };
/// use first_finder_stage_port::declaration::{
///     ContentByteLimitPolicy, FirstFinderBootstrapOrigin, FirstFinderBootstrapPhase,
///     FirstFinderStageIdentifier, FirstFinderStagePlanParameters,
///     FirstFinderStagePlanParametersConstructorParams, MAX_FIRST_FINDER_FRAME_BYTES,
///     MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES,
/// };
/// use first_finder_stage_port::error::{
///     FirstFinderFailedCapability, FirstFinderRecoveryAction, FirstFinderStageDisposition,
///     FirstFinderStageRefusalDetail,
/// };
/// use first_finder_stage_port::port::{
///     FirstFinderStageInvocationEnvelope, FirstFinderStagePortParams,
///     FirstFinderStagePortPayload, FirstFinderStagePortPayloadParams,
///     FirstFinderStageResumeByKeyInput, FirstFinderStageResumeByKeyInputParams,
///     FirstFinderValidatedPhaseAction, FirstFinderValidatedPortParams,
/// };
/// use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
/// use protocol_products::compatibility_suite::{
///     CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier,
/// };
/// use protocol_products::deployment_identity::SettlementTierIdentifier;
/// use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
/// use protocol_products::merkle_commitment::CommitmentSchemeId;
/// use protocol_products::piece_geometry::CounterLayout;
///
/// fn assert_send<T: Send>(_: &T) {}
///
/// // Arrange
/// let deps = FirstFinderStageCallDeps::from_members(FirstFinderStageCallDepsParams {
///     members: BTreeMap::new(),
/// });
/// let plan_parameters = FirstFinderStagePlanParameters::try_new(
///     FirstFinderStagePlanParametersConstructorParams {
///         origin: FirstFinderBootstrapOrigin::DirectOnMiss,
///         compatibility_statement_form:
///             CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
///         commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
///         chain_forms: SuiteChainFormsIdentifier::ChainPq,
///         signed_intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
///         min_settlement_tier: SettlementTierIdentifier::Hard,
///         require_self_grant_on_completion: true,
///         require_persistent_seeding_on_completion: true,
///         content_byte_limit_policy: ContentByteLimitPolicy::Unbounded,
///         max_verified_slice_bytes: MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES,
///         max_frame_bytes: MAX_FIRST_FINDER_FRAME_BYTES,
///     },
/// )?;
/// let params = FirstFinderStageCallParams {
///     identifier: FirstFinderStageIdentifier::Bootstrap,
///     port_params: FirstFinderStagePortParams::from_validated(FirstFinderValidatedPortParams {
///         plan_parameters,
///         phase_action: FirstFinderValidatedPhaseAction::Execute {
///             target_phase: FirstFinderBootstrapPhase::ForegroundCasServe,
///         },
///     }),
/// };
/// let idempotency_key = ExecutionStageIdempotencyKey::try_new(
///     ExecutionStageIdempotencyKeyConstructorParams {
///         scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///         correlation_id: [0x11_u8; 32],
///         stage_identity_digest: [0x22_u8; 64],
///         issued_at_unix_millis: 1_700_000_000_000,
///     },
/// )?;
/// let payload = FirstFinderStagePortPayload::from_validated(FirstFinderStagePortPayloadParams {
///     idempotency_key,
///     envelope: FirstFinderStageInvocationEnvelope::ResumeByKey(
///         FirstFinderStageResumeByKeyInput::from_validated(
///             FirstFinderStageResumeByKeyInputParams {
///                 fencing_token: None,
///                 expected_input_fingerprint: None,
///                 last_observed_checkpoint: None,
///             },
///         ),
///     ),
/// });
///
/// // Act
/// let mut fut = call_first_finder_stage(&deps, params, payload);
/// assert_send(&fut);
/// let waker = Waker::noop();
/// let mut cx = Context::from_waker(waker);
/// let outcome = match fut.as_mut().poll(&mut cx) {
///     Poll::Ready(res) => res,
///     Poll::Pending => panic!("unselected identifier refusal resolves immediately"),
/// };
///
/// // Assert
/// let err = outcome.expect_err("unselected member must fail closed");
/// assert_eq!(err.disposition(), FirstFinderStageDisposition::ValueRefusal);
/// assert_eq!(
///     err.failed_capability(),
///     FirstFinderFailedCapability::StageAdmission
/// );
/// assert_eq!(
///     err.recovery_action(),
///     FirstFinderRecoveryAction::CorrectPlanOrFormDeclaration
/// );
/// assert_eq!(
///     err.refusal_detail(),
///     Some(&FirstFinderStageRefusalDetail::UnselectedIdentifier {
///         identifier: FirstFinderStageIdentifier::Bootstrap,
///     })
/// );
/// assert!(!err.has_unconsumed_inputs());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn call_first_finder_stage<'a>(
    deps: &'a FirstFinderStageCallDeps,
    params: FirstFinderStageCallParams,
    payload: FirstFinderStageCallPayload,
) -> FirstFinderStageCallFuture<'a> {
    Box::pin(async move {
        match deps.get(params.identifier) {
            None => {
                let unconsumed_inputs = match payload.into_parts().envelope {
                    FirstFinderStageInvocationEnvelope::Fresh(
                        FirstFinderStageFreshInput::DurableBootstrap(durable_input),
                    ) => Some(durable_input.into_unconsumed_inputs()),
                    FirstFinderStageInvocationEnvelope::Fresh(
                        FirstFinderStageFreshInput::ForegroundIngest(_),
                    )
                    | FirstFinderStageInvocationEnvelope::ResumeByKey(_) => None,
                };
                Err(FirstFinderStageError::from_validated(
                    FirstFinderValidatedErrorParams {
                        phase: params.port_params.target_phase(),
                        failed_capability: FirstFinderFailedCapability::StageAdmission,
                        recovery_action: FirstFinderRecoveryAction::CorrectPlanOrFormDeclaration,
                        payload: FirstFinderValidatedErrorPayload::ValueRefusalDetail {
                            detail: FirstFinderValueRefusalDetail::UnselectedIdentifier {
                                identifier: params.identifier,
                            },
                            unconsumed_inputs,
                        },
                    },
                ))
            }
            Some(member) => member.invoke(params.port_params, payload).await,
        }
    })
}

const _: CallFirstFinderStageFn = call_first_finder_stage;
