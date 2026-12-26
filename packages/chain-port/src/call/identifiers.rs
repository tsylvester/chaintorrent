//! Closed [`ChainCallDomain`] admissions, [`ChainCallInput`]/[`ChainInvocationEnvelope`]/[`ChainCallOutput`] projections, and secret-free [`ChainCallDepsBuildError`] `Display`/`Error` implementations for [`super`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use crate::declaration::{ChainInputSlot, ChainOperation, ChainOutputSlot};
use crate::port::AssetLedgerQueryTarget;

use super::interface::{
    ChainCallDepsBuildError, ChainCallDomain, ChainCallDomainAdmissionReturn, ChainCallInput,
    ChainCallOutput, ChainInvocationEnvelope,
};

impl ChainCallDomain {
    /// Complete ordered array of all closed [`ChainCallDomain`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 3] = [Self::Domain, Self::RunnerSuite, Self::VerificationCategory];

    /// Total canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "call_domain",
            Self::RunnerSuite => "contract_runner_suite",
            Self::VerificationCategory => "contract_verification_category",
        }
    }

    /// Admits boundary text into [`ChainCallDomain`], refusing unrecognized spellings fail-closed without retaining untrusted text.
    pub fn try_from_name(name: &str) -> ChainCallDomainAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(ChainCallDepsBuildError::UnknownDomainSpelling {
            domain: Self::Domain,
        })
    }

    /// Distinct nonzero `u8` wire code (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::RunnerSuite => 2_u8,
            Self::VerificationCategory => 3_u8,
        }
    }

    /// Admits a boundary `u8` wire code into [`ChainCallDomain`], refusing `0_u8` and out-of-range discriminants fail-closed.
    pub fn try_from_wire_code(wire_code: u8) -> ChainCallDomainAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::Domain),
            2_u8 => Ok(Self::RunnerSuite),
            3_u8 => Ok(Self::VerificationCategory),
            0_u8 | 4_u8..=u8::MAX => Err(ChainCallDepsBuildError::UnrecognizedWireTag {
                domain: Self::Domain,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for ChainCallDomain {
    type Error = ChainCallDepsBuildError;

    fn try_from(value: &str) -> ChainCallDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ChainCallDomain {
    type Error = ChainCallDepsBuildError;

    fn try_from(value: u8) -> ChainCallDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ChainCallInput<'_> {
    /// Projects the post-admission [`ChainOperation`] selected by `self` via exhaustive matching.
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: LC-01, LC-02, LC-03, LC-04, LC-05, LC-06, LC-07, LC-08, LC-09, LC-10, LC-11, LC-12, LC-13, FF-04, CD-04, LI-01, XA-06@v3, R10, BS20, BS36, BRANCH-INPUT-ENVELOPE-AND-OUTPUT-PROJECTIONS
    /// // Contract: ChainCallInput and ChainInvocationEnvelope project bijective post-admission ChainOperation, ChainInputSlot (distinguishing AssetRootQuery vs AliasLookupQuery), and resume-by-key flags across all twelve post-admission operations.
    /// // Arrange: validated Base SettlementReference, identities, MerkleRoot, AttemptContext, batch request, archive lookup key, and UnsignedIntentCall target covering all thirteen ChainCallInput arms.
    /// // Act: project (operation(), primary_input_slot()) and Fresh/ResumeByKey is_resume_by_key() across every post-admission input variant.
    /// // Assert: every projected (ChainOperation, ChainInputSlot) pair and resume flag equals its exact declared post-admission target.
    /// use std::num::NonZeroU64;
    /// use chain_port::call::{ChainCallInput, ChainInvocationEnvelope};
    /// use chain_port::declaration::{ChainInputSlot, ChainOperation, ResourceEstimationInputForm};
    /// use chain_port::ledger_views::{
    ///     ArchiveEnvelopeLookupKey, ArchiveEnvelopeLookupKeyConstructorParams, AttemptContext,
    ///     AttemptContextConstructorParams, AuthorizationEvaluationBatchRequest,
    ///     AuthorizationEvaluationBatchRequestConstructorParams, ChainIdentifier,
    ///     SettlementHeaderRoots, SettlementHeaderRootsConstructorParams, SettlementReference,
    ///     ValidatedSettlementReferenceParams,
    /// };
    /// use chain_port::port::{AssetLedgerQueryTarget, ResourceEstimationTarget};
    /// use protocol_products::deployment_identity::{
    ///     DeploymentId, DeploymentIdConstructorParams, DeploymentIdFormDescriptor,
    ///     DeploymentIdView, EntitlementId, EntitlementIdConstructorParams,
    ///     EntitlementIdFormDescriptor, EntitlementIdView, EvmBytes20PrincipalView,
    ///     EvmUint256EntitlementView, IntervalIndex, IntervalIndexConstructorParams,
    ///     IntervalIndexFormDescriptor, IntervalIndexView, PrincipalId,
    ///     PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
    ///     SettlementTierIdentifier,
    /// };
    /// use protocol_products::intent_and_voucher_forms::{
    ///     Caip2ChainId, Caip2ChainNamespace, IntentActionKind, IntentNonce,
    ///     IntentNonceConstructorParams, ValidatedCaip2ChainIdParams,
    /// };
    /// use protocol_products::key_commitment::{
    ///     HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParams,
    ///     HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentView,
    ///     ReplayKeyingModeIdentifier, SignatureSchemeId,
    /// };
    /// use protocol_products::merkle_commitment::{
    ///     CommitmentSchemeId, MerkleRoot, MerkleRootConstructorParams,
    /// };
    ///
    /// // Arrange
    /// let reference = SettlementReference::from_validated(ValidatedSettlementReferenceParams {
    ///     chain_id_number: NonZeroU64::new(8_453).ok_or("non-zero chain id")?,
    ///     block_height: 200,
    ///     settlement_tier: SettlementTierIdentifier::Soft,
    ///     block_timestamp_unix_seconds: NonZeroU64::new(1_700_000_000).ok_or("non-zero ts")?,
    ///     header_roots: SettlementHeaderRoots::try_new(
    ///         SettlementHeaderRootsConstructorParams::BaseEvm {
    ///             block_hash: [0x11_u8; 32],
    ///             state_root: [0x22_u8; 32],
    ///         },
    ///     )?,
    /// });
    /// let asset_root = MerkleRoot::try_new(MerkleRootConstructorParams {
    ///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
    ///     bytes: [0x33_u8; 64],
    /// })?;
    /// let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
    ///     form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
    ///     view: DeploymentIdView { bytes: [0x44_u8; 64] },
    /// })?;
    /// let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
    ///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
    ///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes: [0x55_u8; 20] }),
    /// })?;
    /// let entitlement_id = EntitlementId::try_new(EntitlementIdConstructorParams {
    ///     form_descriptor: EntitlementIdFormDescriptor::EvmUint256,
    ///     view: EntitlementIdView::EvmUint256(EvmUint256EntitlementView { bytes: [0x66_u8; 32] }),
    /// })?;
    /// let interval = IntervalIndex::try_new(IntervalIndexConstructorParams {
    ///     form_descriptor: IntervalIndexFormDescriptor::GenesisZero,
    ///     view: IntervalIndexView { interval: 0 },
    /// })?;
    /// let handshake_key = HandshakeKeyCommitment::try_new(HandshakeKeyCommitmentConstructorParams {
    ///     form_descriptor: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
    ///     view: HandshakeKeyCommitmentView {
    ///         scheme_id: SignatureSchemeId::MlDsa87,
    ///         commitment: [0x77_u8; 64],
    ///     },
    /// })?;
    /// let attempt = AttemptContext::try_new(AttemptContextConstructorParams {
    ///     asset_root,
    ///     deployment_id: deployment_id.clone(),
    ///     entitlement_contract: principal.clone(),
    ///     entitlement_id: entitlement_id.clone(),
    ///     holder_principal: principal.clone(),
    ///     bound_handshake_key: handshake_key,
    ///     credential_interval: interval.clone(),
    ///     settlement_reference: reference,
    /// })?;
    /// let batch = AuthorizationEvaluationBatchRequest::try_new(
    ///     AuthorizationEvaluationBatchRequestConstructorParams {
    ///         settlement_reference: reference,
    ///         page_offset: 0,
    ///         max_page_items: 16,
    ///         contexts: vec![attempt.clone()],
    ///     },
    /// )?;
    /// let lookup_key = ArchiveEnvelopeLookupKey::try_new(
    ///     ArchiveEnvelopeLookupKeyConstructorParams {
    ///         chain_identifier: ChainIdentifier::Base,
    ///         entitlement_contract: principal.clone(),
    ///         entitlement_id: entitlement_id.clone(),
    ///         interval_index: interval,
    ///     },
    /// )?;
    /// let caip2 = Caip2ChainId::from_validated(ValidatedCaip2ChainIdParams {
    ///     namespace: Caip2ChainNamespace::Eip155,
    ///     chain_id: NonZeroU64::new(8_453).ok_or("non-zero chain id")?,
    /// });
    /// let nonce = IntentNonce::try_new(IntentNonceConstructorParams {
    ///     replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
    ///     counter: 0,
    /// })?;
    /// let cases = [
    ///     (ChainCallInput::CurrentSettlementReference { target_tier: SettlementTierIdentifier::Soft }, ChainOperation::CurrentSettlementReference, ChainInputSlot::TargetSettlementTier),
    ///     (ChainCallInput::InspectReferenceTier { checkpoint: reference, observed_now_unix_seconds: 1_700_000_060 }, ChainOperation::InspectReferenceTier, ChainInputSlot::ReferenceCheckpoint),
    ///     (ChainCallInput::EvaluateAuthorization { reference, attempt_context: attempt }, ChainOperation::EvaluateAuthorization, ChainInputSlot::SingleAttemptContext),
    ///     (ChainCallInput::EvaluateAuthorizationBatch { batch_request: batch }, ChainOperation::EvaluateAuthorizationBatch, ChainInputSlot::AttemptContextBatch),
    ///     (ChainCallInput::ReadDeploymentAndLocators { reference, deployment_id }, ChainOperation::ReadDeploymentAndLocators, ChainInputSlot::DeploymentLookup),
    ///     (ChainCallInput::ReadAssetSupplyAndParameterSets { reference, query: AssetLedgerQueryTarget::AssetRoot { asset_root, root_product: None } }, ChainOperation::ReadAssetSupplyAndParameterSets, ChainInputSlot::AssetRootQuery),
    ///     (ChainCallInput::ReadAssetSupplyAndParameterSets { reference, query: AssetLedgerQueryTarget::AliasKey { namespace: "crates.io".to_owned(), opaque_version_key: vec![1_u8] } }, ChainOperation::ReadAssetSupplyAndParameterSets, ChainInputSlot::AliasLookupQuery),
    ///     (ChainCallInput::ReadEntitlementTransitionsAndLocks { reference, entitlement_contract: principal.clone(), entitlement_id, target_interval: None }, ChainOperation::ReadEntitlementTransitionsAndLocks, ChainInputSlot::EntitlementLookup),
    ///     (ChainCallInput::ReadGrantRequestsBatch { include_closed_requests: false, reference, asset_root, requester_filter: None, page_offset: 0, max_page_items: 16 }, ChainOperation::ReadGrantRequestsBatch, ChainInputSlot::GrantRequestFilter),
    ///     (ChainCallInput::ReadAccountAndEnvelopeKeys { suite_filter: None, reference, account_principal: principal.clone() }, ChainOperation::ReadAccountAndEnvelopeKeys, ChainInputSlot::AccountPrincipalQuery),
    ///     (ChainCallInput::VerifyStateAndEventProofs { reference, state_slot_queries: Vec::new(), event_log_queries: Vec::new(), supplied_proof_bundle: None }, ChainOperation::VerifyStateAndEventProofs, ChainInputSlot::StateAndEventProofQuery),
    ///     (ChainCallInput::RecoverArchiveEnvelope { minimum_reference: Some(reference), lookup_key }, ChainOperation::RecoverArchiveEnvelope, ChainInputSlot::ArchiveEnvelopeQuery),
    ///     (ChainCallInput::EstimateFeeAndResources {
    ///         input_form: ResourceEstimationInputForm::UnsignedIntentTranscript(ChainIdentifier::Base.chain_forms_identifier().intent_transcript_form()),
    ///         is_priced_settlement: false,
    ///         reference,
    ///         target: ResourceEstimationTarget::UnsignedIntentCall {
    ///             action_kind: IntentActionKind::Deliver,
    ///             caip2_chain_id: caip2,
    ///             acting_principal: principal.clone(),
    ///             target_contract: principal,
    ///             intent_nonce: nonce,
    ///             call_payload_bytes: vec![0xAA_u8],
    ///         },
    ///     }, ChainOperation::EstimateFeeAndResources, ChainInputSlot::ResourceEstimationTarget),
    /// ];
    ///
    /// // Act
    /// let projected: Vec<(ChainOperation, ChainOperation, ChainInputSlot, ChainInputSlot, bool)> = cases
    ///     .into_iter()
    ///     .map(|(input, expected_op, expected_slot)| {
    ///         let op = input.operation();
    ///         let slot = input.primary_input_slot();
    ///         let is_resume = ChainInvocationEnvelope::Fresh(Box::new(input)).is_resume_by_key();
    ///         (op, expected_op, slot, expected_slot, is_resume)
    ///     })
    ///     .collect();
    /// let resume_flag = ChainInvocationEnvelope::ResumeByKey.is_resume_by_key();
    ///
    /// // Assert
    /// assert_eq!(projected.len(), 13);
    /// for (op, expected_op, slot, expected_slot, is_resume) in projected {
    ///     assert_eq!(op, expected_op);
    ///     assert_eq!(slot, expected_slot);
    ///     assert!(!is_resume);
    /// }
    /// assert!(resume_flag);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub const fn operation(&self) -> ChainOperation {
        match self {
            Self::CurrentSettlementReference { .. } => ChainOperation::CurrentSettlementReference,
            Self::InspectReferenceTier { .. } => ChainOperation::InspectReferenceTier,
            Self::EvaluateAuthorization { .. } => ChainOperation::EvaluateAuthorization,
            Self::EvaluateAuthorizationBatch { .. } => ChainOperation::EvaluateAuthorizationBatch,
            Self::ReadDeploymentAndLocators { .. } => ChainOperation::ReadDeploymentAndLocators,
            Self::ReadAssetSupplyAndParameterSets { .. } => {
                ChainOperation::ReadAssetSupplyAndParameterSets
            }
            Self::ReadEntitlementTransitionsAndLocks { .. } => {
                ChainOperation::ReadEntitlementTransitionsAndLocks
            }
            Self::ReadGrantRequestsBatch { .. } => ChainOperation::ReadGrantRequestsBatch,
            Self::ReadAccountAndEnvelopeKeys { .. } => ChainOperation::ReadAccountAndEnvelopeKeys,
            Self::VerifyStateAndEventProofs { .. } => ChainOperation::VerifyStateAndEventProofs,
            Self::RecoverArchiveEnvelope { .. } => ChainOperation::RecoverArchiveEnvelope,
            Self::EstimateFeeAndResources { .. } => ChainOperation::EstimateFeeAndResources,
        }
    }

    /// Projects the primary [`ChainInputSlot`] for `self` via exhaustive matching (`AssetRootQuery` vs `AliasLookupQuery` on `ReadAssetSupplyAndParameterSets`).
    #[must_use]
    pub const fn primary_input_slot(&self) -> ChainInputSlot {
        match self {
            Self::CurrentSettlementReference { .. } => ChainInputSlot::TargetSettlementTier,
            Self::InspectReferenceTier { .. } => ChainInputSlot::ReferenceCheckpoint,
            Self::EvaluateAuthorization { .. } => ChainInputSlot::SingleAttemptContext,
            Self::EvaluateAuthorizationBatch { .. } => ChainInputSlot::AttemptContextBatch,
            Self::ReadDeploymentAndLocators { .. } => ChainInputSlot::DeploymentLookup,
            Self::ReadAssetSupplyAndParameterSets {
                query: AssetLedgerQueryTarget::AssetRoot { .. },
                ..
            } => ChainInputSlot::AssetRootQuery,
            Self::ReadAssetSupplyAndParameterSets {
                query: AssetLedgerQueryTarget::AliasKey { .. },
                ..
            } => ChainInputSlot::AliasLookupQuery,
            Self::ReadEntitlementTransitionsAndLocks { .. } => ChainInputSlot::EntitlementLookup,
            Self::ReadGrantRequestsBatch { .. } => ChainInputSlot::GrantRequestFilter,
            Self::ReadAccountAndEnvelopeKeys { .. } => ChainInputSlot::AccountPrincipalQuery,
            Self::VerifyStateAndEventProofs { .. } => ChainInputSlot::StateAndEventProofQuery,
            Self::RecoverArchiveEnvelope { .. } => ChainInputSlot::ArchiveEnvelopeQuery,
            Self::EstimateFeeAndResources { .. } => ChainInputSlot::ResourceEstimationTarget,
        }
    }
}

impl ChainInvocationEnvelope<'_> {
    /// Returns `true` solely when `self` is [`ChainInvocationEnvelope::ResumeByKey`].
    #[must_use]
    pub const fn is_resume_by_key(&self) -> bool {
        match self {
            Self::Fresh(_) => false,
            Self::ResumeByKey => true,
        }
    }
}

impl ChainCallOutput {
    /// Projects the post-admission [`ChainOperation`] that produced `self` via exhaustive matching.
    #[must_use]
    pub const fn operation(&self) -> ChainOperation {
        match self {
            Self::CurrentSettlementReference(_) => ChainOperation::CurrentSettlementReference,
            Self::InspectReferenceTier(_) => ChainOperation::InspectReferenceTier,
            Self::EvaluateAuthorization(_) => ChainOperation::EvaluateAuthorization,
            Self::EvaluateAuthorizationBatch(_) => ChainOperation::EvaluateAuthorizationBatch,
            Self::ReadDeploymentAndLocators(_) => ChainOperation::ReadDeploymentAndLocators,
            Self::ReadAssetSupplyAndParameterSets(_) => {
                ChainOperation::ReadAssetSupplyAndParameterSets
            }
            Self::ReadEntitlementTransitionsAndLocks(_) => {
                ChainOperation::ReadEntitlementTransitionsAndLocks
            }
            Self::ReadGrantRequestsBatch(_) => ChainOperation::ReadGrantRequestsBatch,
            Self::ReadAccountAndEnvelopeKeys(_) => ChainOperation::ReadAccountAndEnvelopeKeys,
            Self::VerifyStateAndEventProofs(_) => ChainOperation::VerifyStateAndEventProofs,
            Self::RecoverArchiveEnvelope(_) => ChainOperation::RecoverArchiveEnvelope,
            Self::EstimateFeeAndResources(_) => ChainOperation::EstimateFeeAndResources,
        }
    }

    /// Projects the emitted [`ChainOutputSlot`] for `self` via exhaustive matching.
    #[must_use]
    pub const fn output_slot(&self) -> ChainOutputSlot {
        match self {
            Self::CurrentSettlementReference(_) => ChainOutputSlot::CurrentReference,
            Self::InspectReferenceTier(_) => ChainOutputSlot::InspectedReferenceStatus,
            Self::EvaluateAuthorization(_) => ChainOutputSlot::SingleAuthorizationEvaluation,
            Self::EvaluateAuthorizationBatch(_) => ChainOutputSlot::PaginatedAuthorizationBatch,
            Self::ReadDeploymentAndLocators(_) => ChainOutputSlot::DeploymentAndLocatorsRecord,
            Self::ReadAssetSupplyAndParameterSets(_) => {
                ChainOutputSlot::AssetSupplyAndParameterSetsRecord
            }
            Self::ReadEntitlementTransitionsAndLocks(_) => {
                ChainOutputSlot::EntitlementTransitionsAndLocksRecord
            }
            Self::ReadGrantRequestsBatch(_) => ChainOutputSlot::PaginatedGrantRequests,
            Self::ReadAccountAndEnvelopeKeys(_) => ChainOutputSlot::AccountAndEnvelopeKeysRecord,
            Self::VerifyStateAndEventProofs(_) => ChainOutputSlot::VerifiedStateAndEventProofs,
            Self::RecoverArchiveEnvelope(_) => ChainOutputSlot::RecoveredEnvelopeRecord,
            Self::EstimateFeeAndResources(_) => ChainOutputSlot::ResourceAndSponsorshipEstimate,
        }
    }
}

impl Display for ChainCallDepsBuildError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownDomainSpelling { domain } => {
                write!(f, "unrecognized identifier spelling for {}", domain.name())
            }
            Self::UnrecognizedWireTag { domain, wire_code } => {
                write!(f, "unrecognized wire tag {wire_code} for {}", domain.name())
            }
            Self::OrdinalExceedsCeiling {
                supplied_ordinal,
                max_ordinal,
            } => write!(
                f,
                "endpoint ordinal {supplied_ordinal} exceeds maximum {max_ordinal}"
            ),
            Self::PreFoldOnlyAccessScopeRejected {
                chain,
                endpoint_ordinal,
            } => write!(
                f,
                "endpoint {}[{}] access scope admits only pre-fold ReadServiceDeclaration",
                chain.name(),
                endpoint_ordinal.index()
            ),
            Self::EmptyEndpointTable => {
                write!(f, "ChainCallDeps requires at least one registered endpoint")
            }
            Self::ChainEndpointLimitExceeded {
                chain,
                actual_count,
                max_count,
            } => write!(
                f,
                "chain {} configured {actual_count} endpoints exceeding maximum {max_count}",
                chain.name()
            ),
            Self::NonContiguousOrdinalSequence {
                chain,
                expected_ordinal,
                actual_ordinal,
            } => write!(
                f,
                "chain {} endpoint ordinals non-contiguous: expected {expected_ordinal}, found {actual_ordinal}",
                chain.name()
            ),
            Self::MismatchedEndpointChainBinding {
                chain,
                offending_ordinal,
            } => write!(
                f,
                "chain {} endpoint {} disagreed with primary endpoint chain or contract binding",
                chain.name(),
                offending_ordinal.index()
            ),
        }
    }
}

impl Error for ChainCallDepsBuildError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
