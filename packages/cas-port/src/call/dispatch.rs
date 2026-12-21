//! Sole `cas-port` family call entrypoint ([`call_cas`]) enforcing pre-effect member lookup, execution-context validation, pre-decode receipt checking, `accept_cas_forms` admission, and poll-scoped `tracing` instrumentation.

use crate::acceptance::{
    CasAcceptanceDeps, CasAcceptanceParams, CasAcceptancePayload, accept_cas_forms,
};
use crate::error::{
    CasError, CasPreEffectDisposition, CasPreEffectRefusalErrorParams,
    CasReadOnlyResumeRefusalErrorParams, CasUnselectedMemberErrorParams,
};
use crate::port::{
    CasCallFuture, CasCallPayload, CasInvocationEnvelope, CasPortParams,
    CasPreEffectContextRefusal, CasValidateExecutionContextParams, CasVerifyPreDecodeReceiptParams,
};

use super::instrumentation::{instrument_call_future, make_call_span, ready_error_future};
use super::interface::{CasCallDeps, CasCallFn, CasCallParams};
use super::refusal_map::{map_composition_refusal, synthesize_resume_baseline_input_forms};

/// Sole `cas-port` family call entrypoint validating member registration, execution scope, read-only resume rules, pre-decode receipt invariants, and `accept_cas_forms` admission ahead of `ICasPort::invoke` inside a poll-scoped `cas_port.call` `tracing` span (`PR-04`, `PR-05`, `PR-06`).
///
/// # Examples
///
/// ```
/// // Covers: PR-04, PR-05, PR-06, BRANCH-CALL-UNSELECTED-MEMBER
/// // Contract: call_cas refuses unselected CasIdentifier registrations ahead of port work and recovers any carried SingleUseWrapper intact by move.
/// // Arrange: empty CasCallDeps paired with a Fresh InspectCachePolicy CasCallPayload carrying a PublicUnscoped SingleUseWrapper.
/// // Act: invoke call_cas and poll the returned CasCallFuture once with Waker::noop().
/// // Assert: resolves to Err(CasError) with ValueRefusal, UnselectedIdentifier { Filesystem }, and recovers the SingleUseWrapper by move.
/// use std::collections::BTreeMap;
/// use std::future::Future;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use cas_port::call::{CasCallDeps, CasCallParams, call_cas};
/// use cas_port::declaration::{
///     CasCiphertextIsolationForm, CasEvictionFormDescriptor, CasHitAccessBoundaryForm,
///     CasIdentifier, CasOperationKind, CasQuotaFormDescriptor, CasStagePlanParams,
///     CasSymlinkPolicyForm,
/// };
/// use cas_port::error::{CasDisposition, CasRefusalDetail};
/// use cas_port::port::{
///     CasCallPayload, CasInput, CasInspectCachePolicyInput, CasInvocationEnvelope,
///     CasOperationInput,
/// };
///
/// // Arrange
/// let deps = CasCallDeps {
///     members: BTreeMap::new(),
/// };
/// let params = CasCallParams {
///     identifier: CasIdentifier::Filesystem,
///     plan_params: CasStagePlanParams {
///         operation: CasOperationKind::InspectCachePolicy,
///         requested_finality: None,
///         finalizer_wired: false,
///         compensation_wired: false,
///         admit_crash_repetition: false,
///         quota_form: CasQuotaFormDescriptor::UnboundedRetention,
///         eviction_form: CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
///         symlink_policy: CasSymlinkPolicyForm::ZeroSymlinks,
///         ciphertext_isolation: CasCiphertextIsolationForm::IndependentFromSeedHostObligations,
///         hit_access_boundary: CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth,
///         declared_tarball_byte_ceiling: None,
///     },
/// };
/// let ticket = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
///         material_kind: PublicSingleUseMaterialKind::SignedIntent,
///         declared_byte_length: 4,
///     },
///     material: SingleUseMaterial::Public(vec![1, 2, 3, 4]),
/// })?;
/// let payload = CasCallPayload {
///     idempotency_key: StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///         scope_kind: IdempotencyScopeKind::StageExecution,
///         correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: 1_700_000_000_000,
///     })?,
///     recovery_fencing_token: None,
///     envelope: CasInvocationEnvelope::Fresh(Box::new(CasInput {
///         operation_input: CasOperationInput::InspectCachePolicy(CasInspectCachePolicyInput {}),
///         single_use_ticket: Some(ticket),
///     })),
/// };
///
/// // Act
/// let mut fut = call_cas(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let Poll::Ready(result) = fut.as_mut().poll(&mut cx) else {
///     return Err("ready refusal future must resolve immediately".into());
/// };
///
/// // Assert
/// let err = result.expect_err("unselected member must refuse");
/// assert_eq!(err.disposition(), CasDisposition::ValueRefusal);
/// assert_eq!(
///     err.refusal_detail(),
///     Some(&CasRefusalDetail::UnselectedIdentifier {
///         identifier: CasIdentifier::Filesystem,
///     })
/// );
/// assert!(err.into_unconsumed_single_use_ticket().is_some());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// ```
/// // Covers: PR-05, PR-06, BRANCH-CALL-FRESH-DISPATCH
/// // Contract: call_cas admits a valid Fresh InspectCachePolicy invocation on a registered member and returns Ok(CasOutput::InspectCachePolicy(_)).
/// // Arrange: registered cohesive Filesystem member whose ICasPort stub returns a valid InspectCachePolicy output.
/// // Act: invoke call_cas and poll the returned CasCallFuture once with Waker::noop().
/// // Assert: resolves to Ok(CasOutput::InspectCachePolicy(_)) with None settled_fencing_token.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::future::Future;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     SettlementOutcomeRecordVersion, StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use cas_port::call::{CasCallDeps, CasCallParams, CasRegisteredMember, call_cas};
/// use cas_port::declaration::{
///     CasCiphertextIsolationForm, CasCohesiveMemberDeclarationParams, CasCohesiveOperationTable,
///     CasCompensableRefusalProfile, CasCrashRepetitionBehavior, CasCrossSlotRelation,
///     CasEvictionFormDescriptor, CasHitAccessBoundaryForm, CasIdentifier,
///     CasIndependentCiphertextGuarantee, CasInnerSelectionPolicy, CasLocalHitBoundaryGuarantee,
///     CasMemberDeclaration, CasOperationKind, CasPinFormDescriptor,
///     CasPrimaryExecutionScopeProfile, CasPrimaryFinalityProfile,
///     CasProvenanceAcceptanceProfile, CasPublicOutputCustodyGuarantee, CasQuotaFormDescriptor,
///     CasQuotaMode, CasRootFormDescriptor, CasStagePlanParams, CasSymlinkPolicyForm,
///     CasTarballByteLimit, CasTarballLimitPreset, CasTarballLimitPresetParams,
///     CasValidCompensationOperationParams, CasValidEvictionOperationParams,
///     CasValidFinalizerOperationParams, CasValidPrimaryIrreversibleParams,
///     CasValidReadOnlyOperationParams, CasZeroSymlinkGuarantee,
/// };
/// use cas_port::port::{
///     CasCachePolicyReport, CasCallFuture, CasCallPayload, CasInput, CasInspectCachePolicyInput,
///     CasInspectCachePolicyOutput, CasInvocationEnvelope, CasOperationInput, CasOutput,
///     CasPortParams, ICasPort,
/// };
/// use protocol_products::merkle_commitment::MerkleCodecKind;
///
/// struct StubInspectPort;
///
/// impl ICasPort for StubInspectPort {
///     fn invoke<'a>(&'a self, _params: CasPortParams, _payload: CasCallPayload) -> CasCallFuture<'a> {
///         Box::pin(async {
///             Ok(CasOutput::InspectCachePolicy(CasInspectCachePolicyOutput {
///                 cache_policy_report: CasCachePolicyReport {
///                     quota_form: CasQuotaFormDescriptor::UnboundedRetention,
///                     eviction_form: CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
///                     symlink_policy: CasZeroSymlinkGuarantee::ZeroSymlinks,
///                     ciphertext_isolation:
///                         CasIndependentCiphertextGuarantee::IndependentFromSeedHostObligations,
///                     exposes_eviction_warnings: true,
///                     retained_artifact_count: 0,
///                     retained_plaintext_bytes: 0,
///                     available_quota_headroom_bytes: None,
///                     pinned_artifact_count: 0,
///                     pinned_plaintext_bytes: 0,
///                     unpinned_evictable_bytes: 0,
///                     active_project_pin_count: 0,
///                     evicted_artifact_count: 0,
///                     evicted_plaintext_bytes: 0,
///                     hit_count: 0,
///                     miss_count: 0,
///                     cross_project_shared_artifact_count: 0,
///                     cross_project_reuse_count: 0,
///                     eviction_warnings: Vec::new(),
///                 },
///             }))
///         })
///     }
/// }
///
/// // Arrange
/// let primary = CasValidPrimaryIrreversibleParams {
///     execution_scope_profile: CasPrimaryExecutionScopeProfile::StageAndInnerFamilyCall,
///     crash_repetition: CasCrashRepetitionBehavior::DeduplicatedByContentRootAndKey,
///     finality_profile: CasPrimaryFinalityProfile::CompensableAndResumable {
///         refusal_profile: CasCompensableRefusalProfile::PreEffectRefusalOnly,
///     },
/// };
/// let declaration = CasMemberDeclaration::from_cohesive(CasCohesiveMemberDeclarationParams {
///     identifier: CasIdentifier::Filesystem,
///     primary_root_form: CasRootFormDescriptor::CtMerkle512PlaintextPublic {
///         codec_kind: MerkleCodecKind::FieldFrame,
///     },
///     additional_root_forms: BTreeSet::new(),
///     primary_pin_form: CasPinFormDescriptor::Unpinned,
///     additional_pin_forms: BTreeSet::from([
///         CasPinFormDescriptor::LiveProjectPinned,
///         CasPinFormDescriptor::LiveProjectUnpin,
///     ]),
///     primary_quota_mode: CasQuotaMode::UnboundedRetention,
///     additional_quota_modes: BTreeSet::from([CasQuotaMode::BoundedBytes]),
///     primary_eviction_form: CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
///     additional_eviction_forms: BTreeSet::new(),
///     provenance_profile: CasProvenanceAcceptanceProfile::UpstreamOnly,
///     symlink_guarantee: CasZeroSymlinkGuarantee::ZeroSymlinks,
///     ciphertext_isolation_guarantee:
///         CasIndependentCiphertextGuarantee::IndependentFromSeedHostObligations,
///     hit_access_boundary_guarantee:
///         CasLocalHitBoundaryGuarantee::LocalRetainedZeroRemoteZeroAuth,
///     admits_public_single_use_input: true,
///     max_tarball_byte_length: CasTarballByteLimit::from_preset(CasTarballLimitPresetParams {
///         preset: CasTarballLimitPreset::Maximum1GiB,
///     }),
///     required_slot_relations: BTreeSet::from(CasCrossSlotRelation::ALL),
///     inner_selection_policy: CasInnerSelectionPolicy::ProcessBoundaryLeafAdapter,
///     outcome_record_version: SettlementOutcomeRecordVersion::V1,
///     output_slot_custody_guarantee: CasPublicOutputCustodyGuarantee::PublicMultiUse,
///     operations: CasCohesiveOperationTable {
///         commit_artifact: primary,
///         finalize_commit: CasValidFinalizerOperationParams {
///             crash_repetition: CasCrashRepetitionBehavior::DeduplicatedByContentRootAndKey,
///             can_raise_post_admission_refusal: true,
///         },
///         compensate_commit: CasValidCompensationOperationParams {
///             crash_repetition: CasCrashRepetitionBehavior::DeduplicatedByContentRootAndKey,
///             can_raise_post_admission_refusal: true,
///         },
///         serve_hit: CasValidReadOnlyOperationParams {
///             can_raise_post_admission_refusal: true,
///         },
///         pin_project: primary,
///         unpin_project: primary,
///         enforce_quota_eviction: CasValidEvictionOperationParams {
///             execution_scope_profile: CasPrimaryExecutionScopeProfile::StageAndInnerFamilyCall,
///             crash_repetition: CasCrashRepetitionBehavior::DeduplicatedByContentRootAndKey,
///             can_raise_post_admission_refusal: true,
///         },
///         inspect_cache_policy: CasValidReadOnlyOperationParams {
///             can_raise_post_admission_refusal: true,
///         },
///     },
/// });
/// let deps = CasCallDeps {
///     members: BTreeMap::from([(
///         CasIdentifier::Filesystem,
///         CasRegisteredMember {
///             declaration,
///             port: Box::new(StubInspectPort),
///         },
///     )]),
/// };
/// let params = CasCallParams {
///     identifier: CasIdentifier::Filesystem,
///     plan_params: CasStagePlanParams {
///         operation: CasOperationKind::InspectCachePolicy,
///         requested_finality: None,
///         finalizer_wired: false,
///         compensation_wired: false,
///         admit_crash_repetition: false,
///         quota_form: CasQuotaFormDescriptor::UnboundedRetention,
///         eviction_form: CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
///         symlink_policy: CasSymlinkPolicyForm::ZeroSymlinks,
///         ciphertext_isolation: CasCiphertextIsolationForm::IndependentFromSeedHostObligations,
///         hit_access_boundary: CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth,
///         declared_tarball_byte_ceiling: None,
///     },
/// };
/// let payload = CasCallPayload {
///     idempotency_key: StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///         scope_kind: IdempotencyScopeKind::StageExecution,
///         correlation_id: [0x33_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x44_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: 1_700_000_000_000,
///     })?,
///     recovery_fencing_token: None,
///     envelope: CasInvocationEnvelope::Fresh(Box::new(CasInput {
///         operation_input: CasOperationInput::InspectCachePolicy(CasInspectCachePolicyInput {}),
///         single_use_ticket: None,
///     })),
/// };
///
/// // Act
/// let mut fut = call_cas(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let Poll::Ready(result) = fut.as_mut().poll(&mut cx) else {
///     return Err("ready stub future must resolve immediately".into());
/// };
///
/// // Assert
/// let output = result?;
/// assert_eq!(output.operation_kind(), CasOperationKind::InspectCachePolicy);
/// assert_eq!(output.settled_fencing_token(), None);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[must_use]
pub fn call_cas<'a>(
    deps: &'a CasCallDeps,
    params: CasCallParams,
    payload: CasCallPayload,
) -> CasCallFuture<'a> {
    let span = make_call_span(params, &payload);
    let operation = params.plan_params.operation;

    let Some(registered_member) = deps.members.get(&params.identifier) else {
        let error = CasError::from_unselected_member(CasUnselectedMemberErrorParams {
            disposition: CasPreEffectDisposition::ValueRefusal,
            operation,
            identifier: params.identifier,
            unconsumed_single_use_ticket: payload.into_unconsumed_single_use_ticket(),
        });
        return ready_error_future(span, error);
    };

    let operation_declaration = registered_member
        .declaration
        .operation_declaration(operation);
    let execution_key =
        match payload.validate_execution_context(CasValidateExecutionContextParams {
            operation_declaration,
        }) {
            Ok(key) => key,
            Err(boxed_refusal) => {
                let error = match *boxed_refusal {
                    CasPreEffectContextRefusal::TicketEligible(detail) => {
                        CasError::from_pre_effect_refusal(CasPreEffectRefusalErrorParams {
                            disposition: CasPreEffectDisposition::ValueRefusal,
                            operation,
                            member: Some(params.identifier),
                            detail,
                            unconsumed_single_use_ticket: payload
                                .into_unconsumed_single_use_ticket(),
                        })
                    }
                    CasPreEffectContextRefusal::ReadOnlyResume {
                        operation: read_only_op,
                    } => CasError::from_read_only_resume_refusal(
                        CasReadOnlyResumeRefusalErrorParams {
                            disposition: CasPreEffectDisposition::ValueRefusal,
                            operation: read_only_op,
                            member: Some(params.identifier),
                        },
                    ),
                };
                return ready_error_future(span, error);
            }
        };

    let input_forms = match &payload.envelope {
        CasInvocationEnvelope::Fresh(input) => {
            match input.verify_pre_decode_receipt(CasVerifyPreDecodeReceiptParams {
                expected_operation: operation,
            }) {
                Ok(forms) => forms,
                Err(boxed_detail) => {
                    let error = CasError::from_pre_effect_refusal(CasPreEffectRefusalErrorParams {
                        disposition: CasPreEffectDisposition::ValueRefusal,
                        operation,
                        member: Some(params.identifier),
                        detail: *boxed_detail,
                        unconsumed_single_use_ticket: payload.into_unconsumed_single_use_ticket(),
                    });
                    return ready_error_future(span, error);
                }
            }
        }
        CasInvocationEnvelope::ResumeByKey => {
            synthesize_resume_baseline_input_forms(&registered_member.declaration, operation)
        }
    };

    let acceptance_deps = CasAcceptanceDeps {};
    if let Err(composition_refusal) = accept_cas_forms(
        &acceptance_deps,
        CasAcceptanceParams {
            declaration: registered_member.declaration.clone(),
            plan_params: params.plan_params,
        },
        CasAcceptancePayload {
            input_forms,
            requested_execution_scope: Some(execution_key.scope_kind()),
        },
    ) {
        let detail = map_composition_refusal(params.plan_params, composition_refusal);
        let error = CasError::from_pre_effect_refusal(CasPreEffectRefusalErrorParams {
            disposition: CasPreEffectDisposition::ValueRefusal,
            operation,
            member: Some(params.identifier),
            detail,
            unconsumed_single_use_ticket: payload.into_unconsumed_single_use_ticket(),
        });
        return ready_error_future(span, error);
    }

    let inner = span.in_scope(|| {
        registered_member.port.invoke(
            CasPortParams {
                plan_params: params.plan_params,
            },
            payload,
        )
    });
    instrument_call_future(span, inner)
}

const _: CasCallFn = call_cas;
