//! Sole production family call entrypoint [`call_publish_stage`] for `publish-stage-port` (`PC-01` to `PC-03`, `CR-05`, `LC-03`, `LI-01`, `FF-09`, `R10`).

use tracing::Instrument;

use crate::error::{
    PreEffectRefusalErrorParams, PublishStageError, PublishStageFailedCapability,
    PublishStagePreEffectDisposition, PublishStagePreEffectRefusalDetail,
    PublishStageRecoveryAction,
};
use crate::port::{
    PublishInvocationEnvelope, PublishStageCallFuture, PublishStagePayload, PublishStagePortParams,
    PublishStagePortReturn,
};

use super::call_refusal_map::map_composition_refusal;
use super::call_slot_checks::check_fresh_input_slots;
use super::call_telemetry::{PublishCallTelemetryContext, TelemetryTimer};
use super::interface::{PublishStageCallDeps, PublishStageCallParams};

fn build_value_refusal(
    params: &PublishStageCallParams,
    payload: PublishStagePayload,
    failed_capability: PublishStageFailedCapability,
    recovery_action: PublishStageRecoveryAction,
    detail: PublishStagePreEffectRefusalDetail,
) -> PublishStageError {
    PublishStageError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
        disposition: PublishStagePreEffectDisposition::ValueRefusal,
        operation: params.plan_params.operation(),
        failed_capability,
        recovery_action,
        detail,
        unconsumed_single_use_inputs: payload.into_unconsumed_single_use_inputs(),
    })
}

async fn execute_call_publish_stage(
    deps: &PublishStageCallDeps,
    params: PublishStageCallParams,
    payload: PublishStagePayload,
) -> PublishStagePortReturn {
    let Some(binding) = deps.members.get(&params.identifier) else {
        return Err(build_value_refusal(
            &params,
            payload,
            PublishStageFailedCapability::FamilyDispatch,
            PublishStageRecoveryAction::AlignPlanDeclarationAndRetry,
            PublishStagePreEffectRefusalDetail::UnselectedIdentifier {
                identifier: params.identifier,
            },
        ));
    };

    let output_forms = match (deps.admit_composition)(
        &binding.declaration,
        &params.plan_params,
        &params.input_forms,
    ) {
        Ok(forms) => forms,
        Err(refusal) => {
            let mapped = map_composition_refusal(&params.plan_params, refusal);
            return Err(build_value_refusal(
                &params,
                payload,
                mapped.failed_capability,
                mapped.recovery_action,
                mapped.detail,
            ));
        }
    };

    match &payload.envelope {
        PublishInvocationEnvelope::ResumeByKey => {
            binding
                .port
                .invoke(
                    PublishStagePortParams {
                        plan_params: params.plan_params,
                    },
                    payload,
                )
                .await
        }
        PublishInvocationEnvelope::Fresh(input) => {
            if let Err(mapped) = check_fresh_input_slots(
                &params.plan_params,
                &params.input_forms,
                &output_forms,
                input,
            ) {
                return Err(build_value_refusal(
                    &params,
                    payload,
                    mapped.failed_capability,
                    mapped.recovery_action,
                    mapped.detail,
                ));
            }
            binding
                .port
                .invoke(
                    PublishStagePortParams {
                        plan_params: params.plan_params,
                    },
                    payload,
                )
                .await
        }
    }
}

/// Sole production family call entrypoint for `publish-stage-port`, verifying member selection, composition admission, and non-decoding `Fresh` slot alignment ahead of `IPublishStagePort::invoke` while preserving all unconsumed single-use inputs by move on every pre-dispatch `ValueRefusal` (`PC-01` to `PC-03`, `CR-05`, `LC-03`, `LI-01`, `FF-09`, `R10`).
///
/// # Examples
///
/// ```
/// // Covers: CR-05, FF-09, LC-03, LI-01, PC-01, PC-02, PC-03, R10, BRANCH-CALL-UNSELECTED-IDENTIFIER
/// // Contract: call_publish_stage refuses an unselected PublishStageIdentifier with ValueRefusal ahead of member dispatch and returns empty single-use inputs on ResumeByKey.
/// // Arrange: an empty PublishStageCallDeps, valid PublishStageCallParams, and a ResumeByKey PublishStagePayload.
/// // Act: poll call_publish_stage to completion.
/// // Assert: resolves immediately to ValueRefusal with FamilyDispatch, AlignPlanDeclarationAndRetry, UnselectedIdentifier { ExplicitPublisher }, and empty unconsumed single-use inputs.
/// use std::collections::BTreeMap;
/// use std::future::Future;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
///     ExecutionStageIdempotencyKeyConstructorParams, MIN_ISSUED_AT_UNIX_MILLIS,
///     STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
/// };
/// use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
/// use protocol_products::capsule_and_key_forms::{
///     CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor,
///     SidecarEntryFormDescriptor, SidecarWrapSuiteIdentifier, WrappedPieceGroupKeyFormDescriptor,
/// };
/// use protocol_products::compatibility_suite::{
///     CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
///     SuiteKdfIdentifier, UpstreamAttestationPresence,
/// };
/// use protocol_products::credential_forms::{
///     CredentialForm, IssuanceSecretFormDescriptor, ParameterSetFormDescriptor,
/// };
/// use protocol_products::delivery_statements::{
///     DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor,
/// };
/// use protocol_products::deployment_identity::{
///     ContentTermsFormDescriptor, DeploymentIdFormDescriptor, PaymentAssetIdFormDescriptor,
/// };
/// use protocol_products::envelope_and_pop_forms::{
///     EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
/// };
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainNamespace, ClaimProofClassIdentifier, SignedIntentFormDescriptor,
/// };
/// use protocol_products::key_commitment::{
///     DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
///     PqKeyCommitmentFormDescriptor,
/// };
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MerkleCodecKind, MerkleRootForm, PlaintextRootDisclosureMode,
/// };
/// use protocol_products::piece_geometry::{
///     CounterLayout, ExtentWireWidth, GroupIndexForm, PieceGeometryForm,
/// };
/// use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm};
/// use publish_stage_port::acceptance::admit_publish_stage_composition;
/// use publish_stage_port::call::{
///     PublishStageCallDeps, PublishStageCallParams, call_publish_stage,
/// };
/// use publish_stage_port::declaration::{
///     CatalogPricingTier, DependencyClosureMode, KeyDerivationLineage, PublishKeyHierarchyForm,
///     PublishKeyHierarchyFormConstructorParams, PublishStageFinalityMode, PublishStageIdentifier,
///     PublishStageInputForms, PublishStageInputFormsConstructorParams, PublishStageOperationKind,
///     PublishStagePlanParams, PublishStagePlanParamsConstructorParams, SupplyIssuancePolicy,
/// };
/// use publish_stage_port::error::{
///     PreEffectRefusalErrorParams, PublishStageError, PublishStageFailedCapability,
///     PublishStagePreEffectDisposition, PublishStagePreEffectRefusalDetail,
///     PublishStageRecoveryAction,
/// };
/// use publish_stage_port::port::{PublishInvocationEnvelope, PublishStagePayload};
///
/// // Arrange
/// let seed_form = SecretFormDescriptor::PublisherDerivationSeed {
///     declared_byte_length: 64,
/// };
/// let key_hierarchy_form = PublishKeyHierarchyForm::try_new(
///     PublishKeyHierarchyFormConstructorParams {
///         lineage: KeyDerivationLineage::ExplicitPublisherHierarchy,
///         kdf_suite: SuiteKdfIdentifier::Kmac256,
///         sidecar_wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
///         deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
///         group_index_form: GroupIndexForm::EvmAbi,
///         piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
///         publisher_seed_form: Some(seed_form),
///     },
/// )?;
/// let plan_params = PublishStagePlanParams::try_new(PublishStagePlanParamsConstructorParams {
///     operation: PublishStageOperationKind::PublishDeployment,
///     chain_namespace: Caip2ChainNamespace::ChainPq,
///     catalog_pricing_tier: CatalogPricingTier::ExplicitPricedGeneralCatalog,
///     supply_policy: SupplyIssuancePolicy::UnboundedDiscretionary,
///     key_hierarchy_form,
///     content_terms_form: ContentTermsFormDescriptor::RightsHolder,
///     plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
///     compatibility_statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
///     credential_form: CredentialForm::C12MpCat5Asset,
///     dependency_closure_mode: DependencyClosureMode::LeafPackageZeroDependencies,
///     declared_closure_dependency_count: 0,
///     finality_mode: PublishStageFinalityMode::Compensable,
///     admit_crash_repetition: false,
///     require_day_one_pq_key_commitment: true,
/// })?;
/// let input_forms = PublishStageInputForms::try_new(PublishStageInputFormsConstructorParams {
///     deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
///     compatibility_statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
///     release_set_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
///     piece_geometry_form: PieceGeometryForm::EvmAbi {
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         extent_width: ExtentWireWidth::SixtyFour,
///     },
///     group_index_form: GroupIndexForm::EvmAbi,
///     plaintext_root_form: MerkleRootForm::PlaintextPublic {
///         codec_kind: MerkleCodecKind::EvmAbi,
///     },
///     ciphertext_root_form: MerkleRootForm::Ciphertext {
///         scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         codec_kind: MerkleCodecKind::EvmAbi,
///     },
///     sidecar_root_form: MerkleRootForm::Sidecar {
///         scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         codec_kind: MerkleCodecKind::EvmAbi,
///     },
///     content_terms_form: ContentTermsFormDescriptor::RightsHolder,
///     swarm_locator_form: SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
///         scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         codec_kind: SwarmCodecKind::EvmAbi,
///     },
///     payment_asset_form: Some(PaymentAssetIdFormDescriptor::Caip19Native),
///     upstream_attestation_presence: UpstreamAttestationPresence::RecordedAbsence,
///     publisher_seed_form: Some(seed_form),
///     parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
///     issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
///     capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
///     encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
///     piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
///     wrapped_piece_group_key_form: WrappedPieceGroupKeyFormDescriptor::Kmac256SixtyFourIvSixtyFour,
///     sidecar_entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
///     envelope_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
///     envelope_product_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
///     pop_statement_form: PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
///     delivery_statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
///     delivery_proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
///     signed_intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
///     authority_proof_class: Some(ClaimProofClassIdentifier::Provenance),
///     claim_voucher_form: None,
///     pq_key_commitment_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///     did_document_anchor_form: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
///     handshake_key_commitment_form:
///         HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
/// })?;
/// let empty_deps = PublishStageCallDeps {
///     members: BTreeMap::new(),
///     admit_composition: admit_publish_stage_composition,
/// };
/// let params = PublishStageCallParams {
///     identifier: PublishStageIdentifier::ExplicitPublisher,
///     plan_params,
///     input_forms,
/// };
/// let idempotency_key = ExecutionStageIdempotencyKey::try_new(
///     ExecutionStageIdempotencyKeyConstructorParams {
///         scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///         correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: MIN_ISSUED_AT_UNIX_MILLIS,
///     },
/// )?;
/// let payload = PublishStagePayload {
///     idempotency_key,
///     fencing_token: None,
///     envelope: PublishInvocationEnvelope::ResumeByKey,
/// };
///
/// let expected_err = PublishStageError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
///     disposition: PublishStagePreEffectDisposition::ValueRefusal,
///     operation: PublishStageOperationKind::PublishDeployment,
///     failed_capability: PublishStageFailedCapability::FamilyDispatch,
///     recovery_action: PublishStageRecoveryAction::AlignPlanDeclarationAndRetry,
///     detail: PublishStagePreEffectRefusalDetail::UnselectedIdentifier {
///         identifier: PublishStageIdentifier::ExplicitPublisher,
///     },
///     unconsumed_single_use_inputs: Vec::new(),
/// });
///
/// // Act
/// let mut fut = call_publish_stage(&empty_deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let outcome = match fut.as_mut().poll(&mut cx) {
///     Poll::Ready(res) => res,
///     Poll::Pending => panic!("unselected identifier refusal resolves immediately"),
/// };
/// let err = outcome.expect_err("unselected identifier must return Err");
///
/// // Assert
/// assert_eq!(err, expected_err);
/// assert!(err.into_unconsumed_single_use_inputs().is_empty());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn call_publish_stage<'a>(
    deps: &'a PublishStageCallDeps,
    params: PublishStageCallParams,
    payload: PublishStagePayload,
) -> PublishStageCallFuture<'a> {
    let telemetry_ctx = PublishCallTelemetryContext::from_call(&params, &payload);
    let span = telemetry_ctx.build_span();

    Box::pin(
        async move {
            let timer = TelemetryTimer::start();
            let outcome = execute_call_publish_stage(deps, params, payload).await;
            telemetry_ctx.emit_outcome_event(timer.elapsed_micros(), &outcome);
            outcome
        }
        .instrument(span),
    )
}
