//! Bounded [`ChainEndpointOrdinal`], private-port [`ChainRegisteredEndpoint`], and endpoint-indexed [`ChainCallDeps`] constructors, projections, and adapter-free `Debug` implementations for [`super`].

use std::collections::BTreeMap;
use std::fmt::{Debug, Formatter};

use crate::declaration::{ChainMemberDeclaration, ChainOperation};
use crate::ledger_views::ChainIdentifier;

use super::interface::{
    ChainCallDeps, ChainCallDepsBuildError, ChainCallDepsConstructorParams,
    ChainCallDepsTryNewReturn, ChainEndpointOrdinal, ChainEndpointOrdinalConstructorParams,
    ChainEndpointOrdinalReturn, ChainRegisteredEndpoint, ChainRegisteredEndpointConstructorParams,
    ChainRegisteredEndpointTryNewReturn, MAX_CONFIGURED_ENDPOINTS_PER_CHAIN,
};

impl ChainEndpointOrdinal {
    /// Sole constructor admitting zero-based endpoint ordinals strictly below [`MAX_CONFIGURED_ENDPOINTS_PER_CHAIN`] (`0_u8..16_u8`, `XA-06`).
    pub fn try_new(params: ChainEndpointOrdinalConstructorParams) -> ChainEndpointOrdinalReturn {
        if params.ordinal >= MAX_CONFIGURED_ENDPOINTS_PER_CHAIN {
            let max_ordinal = MAX_CONFIGURED_ENDPOINTS_PER_CHAIN.saturating_sub(1_u8);
            return Err(ChainCallDepsBuildError::OrdinalExceedsCeiling {
                supplied_ordinal: params.ordinal,
                max_ordinal,
            });
        }
        Ok(Self {
            ordinal: params.ordinal,
        })
    }

    /// Zero-based endpoint ordinal index (`0_u8..16_u8`).
    #[must_use]
    pub const fn index(self) -> u8 {
        self.ordinal
    }

    /// Zero-based endpoint ordinal widened to `usize` without `as` conversions.
    #[must_use]
    pub const fn as_usize(self) -> usize {
        match self.ordinal {
            0_u8 => 0,
            1_u8 => 1,
            2_u8 => 2,
            3_u8 => 3,
            4_u8 => 4,
            5_u8 => 5,
            6_u8 => 6,
            7_u8 => 7,
            8_u8 => 8,
            9_u8 => 9,
            10_u8 => 10,
            11_u8 => 11,
            12_u8 => 12,
            13_u8 => 13,
            14_u8 => 14,
            15_u8 | 16_u8..=u8::MAX => 15,
        }
    }
}

impl ChainRegisteredEndpoint {
    /// Sole constructor requiring `params.declaration.access_scope()` to admit at least one post-admission [`ChainOperation`] (`XA-06`).
    pub fn try_new(
        params: ChainRegisteredEndpointConstructorParams,
    ) -> ChainRegisteredEndpointTryNewReturn {
        let admits_post_admission = ChainOperation::ALL.iter().copied().any(|operation| {
            operation != ChainOperation::ReadServiceDeclaration
                && params
                    .declaration
                    .access_scope()
                    .admits_operation(operation)
        });
        if !admits_post_admission {
            return Err(ChainCallDepsBuildError::PreFoldOnlyAccessScopeRejected {
                chain: params.declaration.identifier(),
                endpoint_ordinal: params.endpoint_ordinal,
            });
        }
        Ok(Self {
            endpoint_ordinal: params.endpoint_ordinal,
            declaration: params.declaration,
            port: params.port,
        })
    }

    /// Registered zero-based [`ChainEndpointOrdinal`].
    #[must_use]
    pub const fn endpoint_ordinal(&self) -> ChainEndpointOrdinal {
        self.endpoint_ordinal
    }

    /// Owning [`ChainIdentifier`] derived from the registered declaration.
    #[must_use]
    pub const fn chain_identifier(&self) -> ChainIdentifier {
        self.declaration.identifier()
    }

    /// Borrows the validated [`ChainMemberDeclaration`] for this endpoint.
    #[must_use]
    pub const fn declaration(&self) -> &ChainMemberDeclaration {
        &self.declaration
    }
}

impl Debug for ChainRegisteredEndpoint {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChainRegisteredEndpoint")
            .field("chain_identifier", &self.declaration.identifier().name())
            .field("endpoint_ordinal", &self.endpoint_ordinal.index())
            .field("access_scope", self.declaration.access_scope())
            .finish()
    }
}

impl ChainCallDeps {
    /// Sole constructor validating non-empty endpoints, `1..=16` endpoints per chain, contiguous zero-based ascending ordinals, and uniform `(caip2_chain_id, registry_contract, adapter_registry_contract)` across multi-endpoint pools (`XA-06`).
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: LC-04, XA-06@v3, BRANCH-REGISTERED-ENDPOINT-TRY-NEW-AND-METADATA-DEBUG, BRANCH-CALL-DEPS-TRY-NEW-AND-PROJECTIONS, BRANCH-CALL-RESUME-BY-KEY-REFUSED-ON-READ-ONLY-PORT, BRANCH-CALL-SETTLEMENT-REFERENCE-AND-INSPECT-SUCCESS@v3
    /// // Contract: ChainCallDeps::try_new registers a private IChainPort handle, call_chain refuses ResumeByKey on read-only chain-port, and dispatches CurrentSettlementReference returning the verified Soft-tier reference.
    /// // Arrange: a minimal Send + Sync IChainPort implementer registered at Base[0] inside ChainCallDeps, a Soft-tier Base CurrentSettlementReference plan, and a ChainReadObservationContext.
    /// // Act: poll call_chain with ResumeByKey and then with Fresh(CurrentSettlementReference { target_tier: Soft }).
    /// // Assert: ResumeByKey yields whole ValueRefusal ReceiptFormRefusal ChainError on TargetSettlementTier, and Fresh returns Ok(ChainCallOutput::CurrentSettlementReference) carrying head.
    /// use std::collections::BTreeSet;
    /// use std::future::{Future, ready};
    /// use std::num::NonZeroU64;
    /// use std::pin::Pin;
    /// use std::sync::Arc;
    /// use std::task::{Context, Poll, Waker};
    /// use chain_port::call::{
    ///     ChainCallDeps, ChainCallDepsConstructorParams, ChainCallInput, ChainCallOutput,
    ///     ChainCallParams, ChainCallPayload, ChainEndpointOrdinal,
    ///     ChainEndpointOrdinalConstructorParams, ChainInvocationEnvelope, ChainRegisteredEndpoint,
    ///     ChainRegisteredEndpointConstructorParams, PRIMARY_CHAIN_ENDPOINT_INDEX, call_chain,
    /// };
    /// use chain_port::declaration::{
    ///     BaseRecipientArchiveEnvelopeForm, BaseUnpricedHashCardForm, BoundedQuorumEndpointCount,
    ///     BoundedQuorumEndpointCountConstructorParams, ChainInputForms, ChainInputSlot,
    ///     ChainMemberDeclaration, ChainOperation, ChainStagePlanParams,
    ///     CurrentSettlementReferenceInputForms, DistinctBaseContractPair,
    ///     DistinctBaseContractPairConstructorParams, NonArchiveChainOperation,
    ///     ValidatedBaseOperationScopeParams, ValidatedBasePricingPolicySet,
    ///     ValidatedBaseScopeAndCapabilitiesParams, ValidatedBaseStagePricingAndHashCard,
    ///     ValidatedChainMemberBinding, ValidatedChainMemberDeclarationParams,
    ///     ValidatedChainStagePlanBinding, ValidatedChainStagePlanParams,
    ///     ValidatedOperationIncludedScope, ValidatedOperationsAndNamespaces,
    ///     VerifiedBaseOperationScope, VerifiedBaseScopeAndCapabilities,
    /// };
    /// use chain_port::error::{
    ///     ChainError, ChainReceiptSlot, ChainValidErrorParams, ChainValidFailureEnvelope,
    ///     ServiceDeclarationRefusal, ValidServiceDeclarationFailure,
    ///     ValidServiceDeclarationRefusalParams,
    /// };
    /// use chain_port::ledger_views::{
    ///     ChainIdentifier, ChainReadObservationContext, SettlementHeaderRoots,
    ///     SettlementHeaderRootsConstructorParams, SettlementReference,
    ///     ValidatedChainReadObservationContextParams, ValidatedSettlementReferenceParams,
    ///     VerifiedReferenceObservationClock, VerifiedReferenceObservationClockConstructorParams,
    /// };
    /// use chain_port::port::{
    ///     CurrentSettlementReferenceFuture, CurrentSettlementReferenceOutput,
    ///     CurrentSettlementReferenceParams, CurrentSettlementReferencePayload,
    ///     EstimateFeeAndResourcesFuture, EstimateFeeAndResourcesParams,
    ///     EstimateFeeAndResourcesPayload, EvaluateAuthorizationBatchFuture,
    ///     EvaluateAuthorizationBatchParams, EvaluateAuthorizationBatchPayload,
    ///     EvaluateAuthorizationFuture, EvaluateAuthorizationParams, EvaluateAuthorizationPayload,
    ///     IChainPort, InspectReferenceTierFuture, InspectReferenceTierParams,
    ///     InspectReferenceTierPayload, ReadAccountAndEnvelopeKeysFuture,
    ///     ReadAccountAndEnvelopeKeysParams, ReadAccountAndEnvelopeKeysPayload,
    ///     ReadAssetSupplyAndParameterSetsFuture, ReadAssetSupplyAndParameterSetsParams,
    ///     ReadAssetSupplyAndParameterSetsPayload, ReadDeploymentAndLocatorsFuture,
    ///     ReadDeploymentAndLocatorsParams, ReadDeploymentAndLocatorsPayload,
    ///     ReadEntitlementTransitionsAndLocksFuture, ReadEntitlementTransitionsAndLocksParams,
    ///     ReadEntitlementTransitionsAndLocksPayload, ReadGrantRequestsBatchFuture,
    ///     ReadGrantRequestsBatchParams, ReadGrantRequestsBatchPayload, ReadServiceDeclarationFuture,
    ///     ReadServiceDeclarationParams, ReadServiceDeclarationPayload, RecoverArchiveEnvelopeFuture,
    ///     RecoverArchiveEnvelopeParams, RecoverArchiveEnvelopePayload, VerifyStateAndEventProofsFuture,
    ///     VerifyStateAndEventProofsParams, VerifyStateAndEventProofsPayload,
    /// };
    /// use protocol_products::delivery_statements::VerifierForm;
    /// use protocol_products::deployment_identity::{
    ///     ContentTermsFormDescriptor, DeploymentIdFormDescriptor, EvmBytes20PrincipalView,
    ///     PaymentAssetIdFormDescriptor, PrincipalId, PrincipalIdConstructorParams,
    ///     PrincipalIdFormDescriptor, PrincipalIdView, SettlementTierIdentifier,
    /// };
    /// use protocol_products::intent_and_voucher_forms::{
    ///     Eip155Caip2ChainId, ValidatedEip155Caip2ChainIdParams,
    /// };
    /// use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
    ///
    /// struct DocBasePort { head: SettlementReference }
    /// fn unsupported(operation: ChainOperation) -> ChainError {
    ///     ChainError::from_valid(ChainValidErrorParams {
    ///         envelope: ChainValidFailureEnvelope::UnselectedMember {
    ///             member: Some(ChainIdentifier::Base),
    ///             operation,
    ///             identifier: ChainIdentifier::Base,
    ///             recovered_input: None,
    ///         },
    ///         observation_context: None,
    ///     })
    /// }
    /// impl IChainPort for DocBasePort {
    ///     fn read_service_declaration<'a>(&'a self, _p: ReadServiceDeclarationParams, _pl: ReadServiceDeclarationPayload) -> ReadServiceDeclarationFuture<'a> {
    ///         Box::pin(ready(Err(ServiceDeclarationRefusal::from_valid(ValidServiceDeclarationRefusalParams {
    ///             failure: ValidServiceDeclarationFailure::TlsProfileRejected {
    ///                 chain_identifier: ChainIdentifier::Base,
    ///                 expected_profile_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
    ///             },
    ///             member_source: None,
    ///         }))))
    ///     }
    ///     fn current_settlement_reference<'a>(&'a self, _p: CurrentSettlementReferenceParams, _pl: CurrentSettlementReferencePayload) -> CurrentSettlementReferenceFuture<'a> {
    ///         Box::pin(ready(Ok(CurrentSettlementReferenceOutput { reference: self.head })))
    ///     }
    ///     fn inspect_reference_tier<'a>(&'a self, _p: InspectReferenceTierParams, _pl: InspectReferenceTierPayload) -> InspectReferenceTierFuture<'a> { Box::pin(ready(Err(unsupported(ChainOperation::InspectReferenceTier)))) }
    ///     fn evaluate_authorization<'a>(&'a self, _p: EvaluateAuthorizationParams, _pl: EvaluateAuthorizationPayload) -> EvaluateAuthorizationFuture<'a> { Box::pin(ready(Err(unsupported(ChainOperation::EvaluateAuthorization)))) }
    ///     fn evaluate_authorization_batch<'a>(&'a self, _p: EvaluateAuthorizationBatchParams, _pl: EvaluateAuthorizationBatchPayload) -> EvaluateAuthorizationBatchFuture<'a> { Box::pin(ready(Err(unsupported(ChainOperation::EvaluateAuthorizationBatch)))) }
    ///     fn read_deployment_and_locators<'a>(&'a self, _p: ReadDeploymentAndLocatorsParams, _pl: ReadDeploymentAndLocatorsPayload) -> ReadDeploymentAndLocatorsFuture<'a> { Box::pin(ready(Err(unsupported(ChainOperation::ReadDeploymentAndLocators)))) }
    ///     fn read_asset_supply_and_parameter_sets<'a>(&'a self, _p: ReadAssetSupplyAndParameterSetsParams, _pl: ReadAssetSupplyAndParameterSetsPayload) -> ReadAssetSupplyAndParameterSetsFuture<'a> { Box::pin(ready(Err(unsupported(ChainOperation::ReadAssetSupplyAndParameterSets)))) }
    ///     fn read_entitlement_transitions_and_locks<'a>(&'a self, _p: ReadEntitlementTransitionsAndLocksParams, _pl: ReadEntitlementTransitionsAndLocksPayload) -> ReadEntitlementTransitionsAndLocksFuture<'a> { Box::pin(ready(Err(unsupported(ChainOperation::ReadEntitlementTransitionsAndLocks)))) }
    ///     fn read_grant_requests_batch<'a>(&'a self, _p: ReadGrantRequestsBatchParams, _pl: ReadGrantRequestsBatchPayload) -> ReadGrantRequestsBatchFuture<'a> { Box::pin(ready(Err(unsupported(ChainOperation::ReadGrantRequestsBatch)))) }
    ///     fn read_account_and_envelope_keys<'a>(&'a self, _p: ReadAccountAndEnvelopeKeysParams, _pl: ReadAccountAndEnvelopeKeysPayload) -> ReadAccountAndEnvelopeKeysFuture<'a> { Box::pin(ready(Err(unsupported(ChainOperation::ReadAccountAndEnvelopeKeys)))) }
    ///     fn verify_state_and_event_proofs<'a>(&'a self, _p: VerifyStateAndEventProofsParams, _pl: VerifyStateAndEventProofsPayload) -> VerifyStateAndEventProofsFuture<'a> { Box::pin(ready(Err(unsupported(ChainOperation::VerifyStateAndEventProofs)))) }
    ///     fn recover_archive_envelope<'a>(&'a self, _p: RecoverArchiveEnvelopeParams, _pl: RecoverArchiveEnvelopePayload) -> RecoverArchiveEnvelopeFuture<'a> { Box::pin(ready(Err(unsupported(ChainOperation::RecoverArchiveEnvelope)))) }
    ///     fn estimate_fee_and_resources<'a>(&'a self, _p: EstimateFeeAndResourcesParams, _pl: EstimateFeeAndResourcesPayload<'a>) -> EstimateFeeAndResourcesFuture<'a> { Box::pin(ready(Err(unsupported(ChainOperation::EstimateFeeAndResources)))) }
    /// }
    /// fn poll_once<T>(mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>) -> T {
    ///     let mut cx = Context::from_waker(Waker::noop());
    ///     match future.as_mut().poll(&mut cx) {
    ///         Poll::Ready(value) => value,
    ///         Poll::Pending => unreachable!("doctest future resolves immediately"),
    ///     }
    /// }
    ///
    /// // Arrange
    /// let eip155 = Eip155Caip2ChainId::from_validated(ValidatedEip155Caip2ChainIdParams {
    ///     chain_id: NonZeroU64::new(8_453).ok_or("non-zero chain id")?,
    /// });
    /// let contracts = DistinctBaseContractPair::try_new(DistinctBaseContractPairConstructorParams {
    ///     registry_contract: PrincipalId::try_new(PrincipalIdConstructorParams {
    ///         form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
    ///         view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes: [0x11_u8; 20] }),
    ///     })?,
    ///     adapter_registry_contract: PrincipalId::try_new(PrincipalIdConstructorParams {
    ///         form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
    ///         view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes: [0x22_u8; 20] }),
    ///     })?,
    /// })?;
    /// let scope_and_caps = VerifiedBaseScopeAndCapabilities::from_validated(ValidatedBaseScopeAndCapabilitiesParams {
    ///     caip2_chain_id: eip155.clone(),
    ///     allowlisted_contracts: None,
    ///     operations_and_namespaces: ValidatedOperationsAndNamespaces::NoNamespacesArchiveDisallowed {
    ///         primary_operation: NonArchiveChainOperation::CurrentSettlementReference,
    ///         additional_operations: BTreeSet::new(),
    ///     },
    ///     contracts,
    ///     pricing_policy_set: ValidatedBasePricingPolicySet::ZeroPricePublicOnly,
    ///     primary_content_terms_form: ContentTermsFormDescriptor::RightsHolder,
    ///     additional_content_terms_forms: BTreeSet::new(),
    ///     primary_verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
    ///     additional_verifier_forms: BTreeSet::new(),
    ///     primary_payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
    ///     additional_payment_asset_forms: BTreeSet::new(),
    ///     tls_profile_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
    ///     quorum_endpoint_count: BoundedQuorumEndpointCount::try_new(BoundedQuorumEndpointCountConstructorParams { endpoint_count: 3_u8 })?,
    /// });
    /// let declaration = ChainMemberDeclaration::from_validated(ValidatedChainMemberDeclarationParams {
    ///     member_binding: ValidatedChainMemberBinding::Base {
    ///         scope_and_capabilities: scope_and_caps,
    ///         primary_archive_envelope_form: BaseRecipientArchiveEnvelopeForm::C12MpCat5AssetMlwe,
    ///         additional_archive_envelope_forms: BTreeSet::new(),
    ///     },
    ///     deployment_id_allocation_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    /// });
    /// let head = SettlementReference::from_validated(ValidatedSettlementReferenceParams {
    ///     chain_id_number: NonZeroU64::new(8_453).ok_or("non-zero chain id")?,
    ///     block_height: 150,
    ///     settlement_tier: SettlementTierIdentifier::Soft,
    ///     block_timestamp_unix_seconds: NonZeroU64::new(1_700_000_000).ok_or("non-zero ts")?,
    ///     header_roots: SettlementHeaderRoots::try_new(SettlementHeaderRootsConstructorParams::BaseEvm {
    ///         block_hash: [0x33_u8; 32], state_root: [0x44_u8; 32],
    ///     })?,
    /// });
    /// let ordinal = ChainEndpointOrdinal::try_new(ChainEndpointOrdinalConstructorParams { ordinal: PRIMARY_CHAIN_ENDPOINT_INDEX })?;
    /// let endpoint = ChainRegisteredEndpoint::try_new(ChainRegisteredEndpointConstructorParams {
    ///     endpoint_ordinal: ordinal, declaration, port: Arc::new(DocBasePort { head }),
    /// })?;
    /// let deps = ChainCallDeps::try_new(ChainCallDepsConstructorParams { endpoints: vec![endpoint] })?;
    /// let plan_params = ChainStagePlanParams::from_validated(ValidatedChainStagePlanParams {
    ///     chain_binding: ValidatedChainStagePlanBinding::Base {
    ///         operation_scope: VerifiedBaseOperationScope::from_validated(ValidatedBaseOperationScopeParams {
    ///             caip2_chain_id: eip155, allowlisted_contracts: None,
    ///             operation_and_scope: ValidatedOperationIncludedScope::NoNamespacesArchiveDisallowed {
    ///                 target_operation: NonArchiveChainOperation::CurrentSettlementReference,
    ///                 additional_operations: BTreeSet::new(),
    ///             },
    ///         }),
    ///         pricing_and_hash_card: ValidatedBaseStagePricingAndHashCard::Unpriced {
    ///             minimum_tier: SettlementTierIdentifier::Soft,
    ///             expected_hash_card_form: Some(BaseUnpricedHashCardForm::PublicRightsHolder),
    ///         },
    ///         expected_verifier_form: None,
    ///         expected_archive_envelope_form: Some(BaseRecipientArchiveEnvelopeForm::C12MpCat5AssetMlwe),
    ///     },
    ///     expected_content_terms_form: None, expected_payment_asset_form: None, observation_correlation_scope: None,
    /// });
    /// let observation_context = ChainReadObservationContext::from_validated(ValidatedChainReadObservationContextParams {
    ///     observation_clock: VerifiedReferenceObservationClock::try_new(VerifiedReferenceObservationClockConstructorParams {
    ///         settlement_reference: head, observed_at_unix_millis: 1_700_000_060_000,
    ///     })?,
    ///     stage_idempotency_key: None, fencing_token: None, input_fingerprint: None,
    /// });
    /// let params = ChainCallParams {
    ///     identifier: ChainIdentifier::Base, endpoint_ordinal: ordinal, plan_params,
    ///     input_forms: ChainInputForms::CurrentSettlementReference(CurrentSettlementReferenceInputForms {
    ///         chain_identifier: ChainIdentifier::Base, word_layout: ChainIdentifier::Base.word_layout(),
    ///         target_settlement_tier: SettlementTierIdentifier::Soft,
    ///     }),
    /// };
    ///
    /// // Act
    /// let resume_err = poll_once(call_chain(&deps, params.clone(), ChainCallPayload {
    ///     observation_context, envelope: ChainInvocationEnvelope::ResumeByKey,
    /// })).err().ok_or("expected ResumeByKey refusal")?;
    /// let ok_out = poll_once(call_chain(&deps, params, ChainCallPayload {
    ///     observation_context,
    ///     envelope: ChainInvocationEnvelope::Fresh(Box::new(ChainCallInput::CurrentSettlementReference {
    ///         target_tier: SettlementTierIdentifier::Soft,
    ///     })),
    /// }))?;
    ///
    /// // Assert
    /// assert_eq!(deps.configured_endpoint_count(ChainIdentifier::Base), 1_u8);
    /// assert_eq!(
    ///     resume_err,
    ///     ChainError::from_valid(ChainValidErrorParams {
    ///         envelope: ChainValidFailureEnvelope::ReceiptForm {
    ///             member: Some(ChainIdentifier::Base),
    ///             operation: ChainOperation::CurrentSettlementReference,
    ///             slot: ChainReceiptSlot::Input(ChainInputSlot::TargetSettlementTier),
    ///             declaration_error: None,
    ///             recovered_input: None,
    ///         },
    ///         observation_context: Some(observation_context),
    ///     })
    /// );
    /// assert_eq!(ok_out, ChainCallOutput::CurrentSettlementReference(CurrentSettlementReferenceOutput { reference: head }));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn try_new(params: ChainCallDepsConstructorParams) -> ChainCallDepsTryNewReturn {
        if params.endpoints.is_empty() {
            return Err(ChainCallDepsBuildError::EmptyEndpointTable);
        }
        let max_per_chain = usize::from(MAX_CONFIGURED_ENDPOINTS_PER_CHAIN);
        let mut grouped: BTreeMap<ChainIdentifier, Vec<ChainRegisteredEndpoint>> = BTreeMap::new();
        for endpoint in params.endpoints {
            grouped
                .entry(endpoint.chain_identifier())
                .or_default()
                .push(endpoint);
        }

        for (&chain, endpoints) in &mut grouped {
            if endpoints.len() > max_per_chain {
                return Err(ChainCallDepsBuildError::ChainEndpointLimitExceeded {
                    chain,
                    actual_count: endpoints.len(),
                    max_count: MAX_CONFIGURED_ENDPOINTS_PER_CHAIN,
                });
            }
            endpoints.sort_by_key(ChainRegisteredEndpoint::endpoint_ordinal);
            let mut expected_ordinal = 0_u8;
            for endpoint in endpoints.iter() {
                let actual_ordinal = endpoint.endpoint_ordinal().index();
                if actual_ordinal != expected_ordinal {
                    return Err(ChainCallDepsBuildError::NonContiguousOrdinalSequence {
                        chain,
                        expected_ordinal,
                        actual_ordinal,
                    });
                }
                expected_ordinal = expected_ordinal.saturating_add(1_u8);
            }
            if let Some(primary) = endpoints.first() {
                let primary_caps = primary.declaration().service_capabilities();
                let primary_caip2 = primary_caps.caip2_chain_id();
                let primary_registry = primary_caps.registry_contract();
                let primary_adapter_registry = primary_caps.adapter_registry_contract();
                for endpoint in endpoints.iter().skip(1) {
                    let caps = endpoint.declaration().service_capabilities();
                    if caps.caip2_chain_id() != primary_caip2
                        || caps.registry_contract() != primary_registry
                        || caps.adapter_registry_contract() != primary_adapter_registry
                    {
                        return Err(ChainCallDepsBuildError::MismatchedEndpointChainBinding {
                            chain,
                            offending_ordinal: endpoint.endpoint_ordinal(),
                        });
                    }
                }
            }
        }

        Ok(Self {
            endpoints_by_chain: grouped,
        })
    }

    /// Returns `true` when at least one endpoint is configured for `identifier`.
    #[must_use]
    pub fn has_chain(&self, identifier: ChainIdentifier) -> bool {
        self.endpoints_by_chain.contains_key(&identifier)
    }

    /// Returns the configured endpoint count (`0_u8..=16_u8`) for `identifier`.
    #[must_use]
    pub fn configured_endpoint_count(&self, identifier: ChainIdentifier) -> u8 {
        self.endpoints_by_chain
            .get(&identifier)
            .and_then(|eps| u8::try_from(eps.len()).ok())
            .unwrap_or(0_u8)
    }

    /// Returns the ascending configured [`ChainEndpointOrdinal`] list for `identifier` (empty when unconfigured).
    #[must_use]
    pub fn endpoint_ordinals(&self, identifier: ChainIdentifier) -> Vec<ChainEndpointOrdinal> {
        self.endpoints_by_chain
            .get(&identifier)
            .map(|eps| {
                eps.iter()
                    .map(ChainRegisteredEndpoint::endpoint_ordinal)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Borrows the validated [`ChainMemberDeclaration`] registered at `(identifier, ordinal)`, or `None` when unconfigured.
    #[must_use]
    pub fn endpoint_declaration(
        &self,
        identifier: ChainIdentifier,
        ordinal: ChainEndpointOrdinal,
    ) -> Option<&ChainMemberDeclaration> {
        self.lookup_endpoint(identifier, ordinal)
            .map(ChainRegisteredEndpoint::declaration)
    }

    pub(super) fn lookup_endpoint(
        &self,
        identifier: ChainIdentifier,
        ordinal: ChainEndpointOrdinal,
    ) -> Option<&ChainRegisteredEndpoint> {
        self.endpoints_by_chain
            .get(&identifier)
            .and_then(|eps| eps.get(ordinal.as_usize()))
    }
}

impl Debug for ChainCallDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let mut summary: BTreeMap<&'static str, Vec<u8>> = BTreeMap::new();
        for (&chain, endpoints) in &self.endpoints_by_chain {
            let ordinals: Vec<u8> = endpoints
                .iter()
                .map(|ep| ep.endpoint_ordinal().index())
                .collect();
            summary.insert(chain.name(), ordinals);
        }
        f.debug_struct("ChainCallDeps")
            .field("endpoints_by_chain", &summary)
            .finish()
    }
}
