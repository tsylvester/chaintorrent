//! Instrumented pure deterministic pre-run DAG-fold and pre-decode receipt form-acceptance entrypoint [`accept_package_host`].

use super::checks::evaluate_package_host;
use super::interface::{
    PackageHostAcceptanceDeps, PackageHostAcceptanceParams, PackageHostAcceptancePayload,
    PackageHostAcceptanceReturn,
};

/// Evaluates pure deterministic pre-run DAG-fold and pre-decode receipt form acceptance for `package-host-port` (`IC-05`, `XA-01`, `PR-01`, `PR-02`, `PR-09`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, XA-01, PR-01, PR-02, PR-09, BRANCH-ACCEPT-SERVE-LOOPBACK-REQUEST, BRANCH-ACCEPT-RESOLVE-CLIENT-EVIDENCE-ALIAS, BRANCH-ACCEPT-SYNTHESIZE-PORTABLE-PACKUMENT, BRANCH-REFUSE-NAMESPACE-BINDING-MISMATCH, BRANCH-REFUSE-SINGLE-USE-OR-SECRET-SLOT-BINDING, BRANCH-REFUSE-DISALLOWED-IDEMPOTENCY-KEY-SCOPE
/// // Contract: accept_package_host admits valid ServeLoopbackRequest, ResolveClientEvidenceAlias, and SynthesizePortablePackument plans while refusing all-zero namespace tags, offered single-use slot bindings, and SagaRun idempotency keys fail-closed.
/// // Arrange: a valid PackageHostMemberDeclaration, matching stage plan and input form bundles across all three operations, plus an all-zero namespace tag, a public DeploymentId single-use offer, and a SagaRun StageIdempotencyKey.
/// // Act: invoke accept_package_host across the three valid operations and the three refusal inputs.
/// // Assert: valid calls return Ok(PackageHostAcceptedForms) targeting the active input/output slots and inheriting declared forms; invalid calls return NamespaceBindingMismatch, DisallowedSingleUseSlotBinding, and DisallowedIdempotencyKeyScope.
/// use std::collections::{BTreeMap, BTreeSet};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::SingleUsePayloadKind;
/// use package_host_port::acceptance::{
///     PackageHostAcceptanceDeps, PackageHostAcceptanceParams, PackageHostAcceptancePayload,
///     PackageHostCompositionRefusal, accept_package_host,
/// };
/// use package_host_port::declaration::{
///     AliasEvidencePolicy, ClientEvidenceAliasFormDescriptor, DistTagsTrustClass,
///     LoopbackRegistryFormDescriptor, MAX_PRE_PARSE_REQUEST_CEILING_BYTES,
///     MIN_PRE_PARSE_REQUEST_CEILING_BYTES, MetadataStorePolicy, NAMESPACE_ID_BYTE_LENGTH,
///     PackageHostAuthorityScope, PackageHostCrashRepetition, PackageHostCrossSlotRelation,
///     PackageHostEffectPosture, PackageHostIdentifier, PackageHostInheritedProperty,
///     PackageHostInnerSelection, PackageHostInputFormBundle, PackageHostInputSlot,
///     PackageHostMemberDeclaration, PackageHostMemberDeclarationConstructorParams,
///     PackageHostOperationKind, PackageHostOutputInheritance, PackageHostOutputSlot,
///     PackageHostStagePlanParams, PackageNamespaceIdentifier, PortablePackumentFormDescriptor,
///     PreParseRequestCeiling, PreParseRequestCeilingConstructorParams,
///     UpstreamRegistryAvailability,
/// };
/// use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
/// use protocol_products::merkle_commitment::{CommitmentSchemeId, PlaintextRootDisclosureMode};
///
/// // Arrange
/// let deps = PackageHostAcceptanceDeps;
/// let min_ceiling = PreParseRequestCeiling::try_new(PreParseRequestCeilingConstructorParams {
///     max_bytes: MIN_PRE_PARSE_REQUEST_CEILING_BYTES,
/// })?;
/// let max_ceiling = PreParseRequestCeiling::try_new(PreParseRequestCeilingConstructorParams {
///     max_bytes: MAX_PRE_PARSE_REQUEST_CEILING_BYTES,
/// })?;
/// let stage_ceiling = PreParseRequestCeiling::try_new(PreParseRequestCeilingConstructorParams {
///     max_bytes: 4_096,
/// })?;
/// let declaration = PackageHostMemberDeclaration::try_new(
///     PackageHostMemberDeclarationConstructorParams {
///         identifier: PackageHostIdentifier::Npm,
///         namespace: PackageNamespaceIdentifier::Npm,
///         authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
///         min_pre_parse_ceiling: min_ceiling,
///         max_pre_parse_ceiling: max_ceiling,
///         admitted_evidence_policies: AliasEvidencePolicy::ALL.into_iter().collect(),
///         admitted_upstream_availabilities: UpstreamRegistryAvailability::ALL.into_iter().collect(),
///         accepted_commitment_schemes: BTreeSet::from([CommitmentSchemeId::CtMerkle512_4kV1]),
///         accepted_deployment_id_forms: BTreeSet::from([DeploymentIdFormDescriptor::CanonicalBytes64]),
///         metadata_store_policy: MetadataStorePolicy::ZeroLocalMetadataStore,
///         dist_tags_trust: DistTagsTrustClass::BestEffortMutableSourceState,
///         declared_single_use_slot_forms: PackageHostInputSlot::ALL
///             .into_iter()
///             .map(|slot| (slot, None))
///             .collect(),
///         output_inheritances: BTreeSet::from([PackageHostOutputInheritance {
///             output_slot: PackageHostOutputSlot::LoopbackOutboundResponse,
///             property: PackageHostInheritedProperty::Namespace,
///             source_input_slot: PackageHostInputSlot::LoopbackInboundRequest,
///         }]),
///         cross_slot_relations: PackageHostCrossSlotRelation::ALL.into_iter().collect(),
///         fixed_inner_selections: PackageHostInnerSelection::ALL.into_iter().collect(),
///         effect_posture: PackageHostEffectPosture::ReadOnlyNonIrreversible,
///         crash_repetition: PackageHostCrashRepetition::SafeReadOnlyRepeatable,
///         can_raise_post_admission_refusal: true,
///     },
/// )?;
/// let base_plan = PackageHostStagePlanParams {
///     operation_kind: PackageHostOperationKind::ServeLoopbackRequest,
///     namespace: PackageNamespaceIdentifier::Npm,
///     authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
///     pre_parse_ceiling: stage_ceiling,
///     evidence_policy: AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
///     metadata_store_policy: MetadataStorePolicy::ZeroLocalMetadataStore,
///     dist_tags_trust: DistTagsTrustClass::BestEffortMutableSourceState,
///     upstream_availability: UpstreamRegistryAvailability::Available,
///     commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///     deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
/// };
/// let input_forms = PackageHostInputFormBundle {
///     loopback_request: LoopbackRegistryFormDescriptor::InboundRequest {
///         namespace: PackageNamespaceIdentifier::Npm,
///         authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
///         pre_parse_ceiling: stage_ceiling,
///     },
///     alias_lookup: ClientEvidenceAliasFormDescriptor::LookupQuery {
///         namespace: PackageNamespaceIdentifier::Npm,
///         evidence_policy: AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
///         commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///         deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
///     },
///     packument_input: PortablePackumentFormDescriptor::SynthesisInput {
///         namespace: PackageNamespaceIdentifier::Npm,
///         metadata_store_policy: MetadataStorePolicy::ZeroLocalMetadataStore,
///         dist_tags_trust: DistTagsTrustClass::BestEffortMutableSourceState,
///         upstream_availability: UpstreamRegistryAvailability::Available,
///         commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///         deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
///     },
/// };
/// let expected_namespace_id = PackageNamespaceIdentifier::Npm.namespace_id_bytes32();
/// let expected_inner_selections: BTreeSet<PackageHostInnerSelection> =
///     PackageHostInnerSelection::ALL.into_iter().collect();
/// let public_single_use =
///     DeploymentIdFormDescriptor::CanonicalBytes64.single_use_form_descriptor();
/// let saga_run_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::SagaRun,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
///
/// // Act
/// let loopback_ok = accept_package_host(
///     &deps,
///     PackageHostAcceptanceParams {
///         plan_params: base_plan,
///         expected_namespace_id,
///         plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
///         expected_inner_selections: expected_inner_selections.clone(),
///     },
///     PackageHostAcceptancePayload {
///         declaration: &declaration,
///         input_forms,
///         offered_single_use_forms: BTreeMap::new(),
///         stage_idempotency_key: None,
///     },
/// )?;
/// let alias_ok = accept_package_host(
///     &deps,
///     PackageHostAcceptanceParams {
///         plan_params: PackageHostStagePlanParams {
///             operation_kind: PackageHostOperationKind::ResolveClientEvidenceAlias,
///             ..base_plan
///         },
///         expected_namespace_id,
///         plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
///         expected_inner_selections: expected_inner_selections.clone(),
///     },
///     PackageHostAcceptancePayload {
///         declaration: &declaration,
///         input_forms,
///         offered_single_use_forms: BTreeMap::new(),
///         stage_idempotency_key: None,
///     },
/// )?;
/// let packument_ok = accept_package_host(
///     &deps,
///     PackageHostAcceptanceParams {
///         plan_params: PackageHostStagePlanParams {
///             operation_kind: PackageHostOperationKind::SynthesizePortablePackument,
///             ..base_plan
///         },
///         expected_namespace_id,
///         plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
///         expected_inner_selections: expected_inner_selections.clone(),
///     },
///     PackageHostAcceptancePayload {
///         declaration: &declaration,
///         input_forms,
///         offered_single_use_forms: BTreeMap::new(),
///         stage_idempotency_key: None,
///     },
/// )?;
/// let bad_ns = accept_package_host(
///     &deps,
///     PackageHostAcceptanceParams {
///         plan_params: base_plan,
///         expected_namespace_id: [0_u8; NAMESPACE_ID_BYTE_LENGTH],
///         plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
///         expected_inner_selections: expected_inner_selections.clone(),
///     },
///     PackageHostAcceptancePayload {
///         declaration: &declaration,
///         input_forms,
///         offered_single_use_forms: BTreeMap::new(),
///         stage_idempotency_key: None,
///     },
/// );
/// let bad_single_use = accept_package_host(
///     &deps,
///     PackageHostAcceptanceParams {
///         plan_params: base_plan,
///         expected_namespace_id,
///         plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
///         expected_inner_selections: expected_inner_selections.clone(),
///     },
///     PackageHostAcceptancePayload {
///         declaration: &declaration,
///         input_forms,
///         offered_single_use_forms: BTreeMap::from([(
///             PackageHostInputSlot::LoopbackInboundRequest,
///             public_single_use,
///         )]),
///         stage_idempotency_key: None,
///     },
/// );
/// let bad_scope = accept_package_host(
///     &deps,
///     PackageHostAcceptanceParams {
///         plan_params: base_plan,
///         expected_namespace_id,
///         plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
///         expected_inner_selections,
///     },
///     PackageHostAcceptancePayload {
///         declaration: &declaration,
///         input_forms,
///         offered_single_use_forms: BTreeMap::new(),
///         stage_idempotency_key: Some(saga_run_key),
///     },
/// );
///
/// // Assert
/// assert_eq!(loopback_ok.active_input_slot, PackageHostInputSlot::LoopbackInboundRequest);
/// assert_eq!(loopback_ok.active_output_slot, PackageHostOutputSlot::LoopbackOutboundResponse);
/// assert_eq!(
///     loopback_ok.output_forms.loopback_response,
///     LoopbackRegistryFormDescriptor::OutboundResponse {
///         namespace: PackageNamespaceIdentifier::Npm,
///         authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
///     }
/// );
/// assert_eq!(loopback_ok.output_inheritances, *declaration.output_inheritances());
/// assert_eq!(alias_ok.active_input_slot, PackageHostInputSlot::AliasLookupQuery);
/// assert_eq!(alias_ok.active_output_slot, PackageHostOutputSlot::AliasResolutionRecord);
/// assert_eq!(
///     alias_ok.output_forms.alias_resolution,
///     ClientEvidenceAliasFormDescriptor::ResolutionRecord {
///         namespace: PackageNamespaceIdentifier::Npm,
///         evidence_policy: AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
///         commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///         deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
///     }
/// );
/// assert_eq!(packument_ok.active_input_slot, PackageHostInputSlot::PackumentSynthesisInput);
/// assert_eq!(packument_ok.active_output_slot, PackageHostOutputSlot::AssembledPortablePackument);
/// assert_eq!(
///     packument_ok.output_forms.assembled_packument,
///     PortablePackumentFormDescriptor::AssembledPackument {
///         namespace: PackageNamespaceIdentifier::Npm,
///         metadata_store_policy: MetadataStorePolicy::ZeroLocalMetadataStore,
///         dist_tags_trust: DistTagsTrustClass::BestEffortMutableSourceState,
///         upstream_availability: UpstreamRegistryAvailability::Available,
///         commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///         deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
///     }
/// );
/// assert_eq!(
///     bad_ns,
///     Err(PackageHostCompositionRefusal::NamespaceBindingMismatch {
///         declared_namespace: PackageNamespaceIdentifier::Npm,
///         declared_namespace_id: expected_namespace_id,
///         expected_namespace_id: [0_u8; NAMESPACE_ID_BYTE_LENGTH],
///     })
/// );
/// assert_eq!(
///     bad_single_use,
///     Err(PackageHostCompositionRefusal::DisallowedSingleUseSlotBinding {
///         slot: PackageHostInputSlot::LoopbackInboundRequest,
///         offered_form: public_single_use,
///         payload_kind: SingleUsePayloadKind::Public,
///         secret_custody_class: None,
///     })
/// );
/// assert_eq!(
///     bad_scope,
///     Err(PackageHostCompositionRefusal::DisallowedIdempotencyKeyScope {
///         actual_scope: IdempotencyScopeKind::SagaRun,
///     })
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn accept_package_host(
    _deps: &PackageHostAcceptanceDeps,
    params: PackageHostAcceptanceParams,
    payload: PackageHostAcceptancePayload<'_>,
) -> PackageHostAcceptanceReturn {
    let execution_scope = match payload.stage_idempotency_key.as_ref() {
        Some(key) => key.scope_kind().name(),
        None => "pre_fold",
    };
    let span = tracing::info_span!(
        "package_host_port.accept_package_host",
        member = payload.declaration.identifier().name(),
        operation_kind = params.plan_params.operation_kind.name(),
        execution_scope = execution_scope,
    );
    let _entered = span.enter();
    match evaluate_package_host(params, payload) {
        Ok(accepted) => {
            tracing::info!(
                accepted = true,
                active_input_slot = accepted.active_input_slot.name(),
                active_output_slot = accepted.active_output_slot.name(),
                "package_host_forms_accepted"
            );
            Ok(accepted)
        }
        Err(refusal) => {
            tracing::warn!(
                accepted = false,
                refusal_reason = refusal.reason().name(),
                "package_host_forms_refused"
            );
            Err(refusal)
        }
    }
}
