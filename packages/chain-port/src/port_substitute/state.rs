//! Boundary `try_new`, infallible `from_valid`, posture validation, and accessors for relational witnesses and [`ChainSubstituteEntitlementLifecycleRecord`] (`XA-06`, `EC-08`).

use std::collections::BTreeMap;

use protocol_products::deployment_identity::{
    EntitlementId, PrincipalId, SettlementTierIdentifier,
};

use crate::declaration::ChainMemberDeclaration;
use crate::error::{
    ValidChainQuorumRefusal, ValidInvalidContractBinding, ValidQuorumReorg,
    ValidServiceDeclarationFailure,
};
use crate::ledger_views::{
    AuthorizationDecision, AuthorizationDenialReason, AuthorizationEvaluationOutcome,
    AuthorizationItemEvaluation, ChainIdentifier, ReferenceTierInspectionView, SettlementReference,
};

use super::interface::{
    ChainSubstituteEndpointHealth, ChainSubstituteError, ChainSubstituteTable,
    ChainSubstituteTransferStage, InternalSubstituteUnitReturn,
    MAX_SUBSTITUTE_LEDGER_ENTRIES_PER_TABLE, SettlementTierFinalitySplit,
};
use super::interface_state::{
    ChainSubstituteActivePosture, ChainSubstituteEntitlementLifecycleRecord,
    ChainSubstituteEntitlementLifecycleRecordConstructorParams,
    ChainSubstituteEntitlementLifecycleRecordTryNewReturn, ValidAuthorizedLifecycleRecordParams,
    ValidChainAgnosticPostureBindingParams, VerifiedAuthorizedEvaluation,
    VerifiedAuthorizedEvaluationConstructorParams, VerifiedAuthorizedEvaluationTryNewReturn,
    VerifiedChainDeclarationAndHead, VerifiedChainDeclarationAndHeadConstructorParams,
    VerifiedChainDeclarationAndHeadTryNewReturn, VerifiedSubstitutePostureBinding,
    VerifiedSubstitutePostureBindingConstructorParams,
    VerifiedSubstitutePostureBindingTryNewReturn,
};

pub(super) fn check_chain_and_id(
    expected_chain: ChainIdentifier,
    expected_chain_id: u64,
    reference: &SettlementReference,
) -> InternalSubstituteUnitReturn {
    if reference.chain_identifier() != expected_chain {
        return Err(ChainSubstituteError::ChainIdentityMismatch {
            expected_chain,
            actual_chain: reference.chain_identifier(),
        });
    }
    if reference.chain_id_number() != expected_chain_id {
        return Err(ChainSubstituteError::ChainIdNumberMismatch {
            expected_chain_id,
            actual_chain_id: reference.chain_id_number(),
        });
    }
    Ok(())
}

fn failure_chain_identifier(failure: &ValidServiceDeclarationFailure) -> ChainIdentifier {
    match failure {
        ValidServiceDeclarationFailure::EndpointUnreachable {
            chain_identifier, ..
        }
        | ValidServiceDeclarationFailure::TlsProfileRejected {
            chain_identifier, ..
        }
        | ValidServiceDeclarationFailure::ChainIdMismatch {
            expected_chain: chain_identifier,
            ..
        }
        | ValidServiceDeclarationFailure::QuorumReadinessInsufficient {
            chain_identifier, ..
        }
        | ValidServiceDeclarationFailure::DeclarationInvariantRejected {
            chain_identifier, ..
        } => *chain_identifier,
        ValidServiceDeclarationFailure::ContractBindingInvalid(binding) => match binding {
            ValidInvalidContractBinding::UnconfiguredSlot { chain_identifier } => *chain_identifier,
            ValidInvalidContractBinding::RejectedPrincipal { contract_principal } => {
                match contract_principal.form_descriptor() {
                    protocol_products::deployment_identity::PrincipalIdFormDescriptor::EvmBytes20 => {
                        ChainIdentifier::Base
                    }
                    protocol_products::deployment_identity::PrincipalIdFormDescriptor::ProtocolBytes64 => {
                        ChainIdentifier::ChainPq
                    }
                }
            }
        },
        ValidServiceDeclarationFailure::BaseCapabilityPolicy { .. } => ChainIdentifier::Base,
        ValidServiceDeclarationFailure::ChainPqCapabilityPolicy { .. } => ChainIdentifier::ChainPq,
    }
}

fn quorum_refusal_chain_and_ref(
    refusal: &ValidChainQuorumRefusal,
) -> (ChainIdentifier, Option<SettlementReference>) {
    match refusal {
        ValidChainQuorumRefusal::InsufficientAgreement {
            chain_identifier, ..
        } => (*chain_identifier, None),
        ValidChainQuorumRefusal::DivergentState { reference, .. } => {
            (reference.chain_identifier(), Some(*reference))
        }
        ValidChainQuorumRefusal::InvalidProof { target, .. } => {
            (ChainIdentifier::ChainPq, Some(target.reference()))
        }
        ValidChainQuorumRefusal::StaleReference { staleness, .. } => (
            staleness.reference().chain_identifier(),
            Some(staleness.reference()),
        ),
        ValidChainQuorumRefusal::SupersededByReorg { reorg, .. } => match reorg {
            ValidQuorumReorg::Unreplaced {
                superseded_reference,
            } => (
                superseded_reference.chain_identifier(),
                Some(*superseded_reference),
            ),
            ValidQuorumReorg::Replaced(rep) => (
                rep.superseded_reference().chain_identifier(),
                Some(rep.superseded_reference()),
            ),
        },
        ValidChainQuorumRefusal::InsufficientTier { deficit, .. } => (
            deficit.reference().chain_identifier(),
            Some(deficit.reference()),
        ),
    }
}

pub(super) fn validate_active_posture_for_chain(
    expected_chain: ChainIdentifier,
    expected_chain_id: u64,
    posture: &ChainSubstituteActivePosture,
) -> InternalSubstituteUnitReturn {
    match posture {
        ChainSubstituteActivePosture::HealthyCanonical
        | ChainSubstituteActivePosture::TransportUnavailable => Ok(()),
        ChainSubstituteActivePosture::PreFoldFault { failure, .. } => {
            let actual = failure_chain_identifier(failure);
            if actual != expected_chain {
                return Err(ChainSubstituteError::ChainIdentityMismatch {
                    expected_chain,
                    actual_chain: actual,
                });
            }
            Ok(())
        }
        ChainSubstituteActivePosture::LaggingBehindHead {
            lagging_head,
            canonical_inspection,
        } => {
            check_chain_and_id(expected_chain, expected_chain_id, lagging_head)?;
            if canonical_inspection.read_reference() != lagging_head {
                return Err(ChainSubstituteError::InspectionReferenceMismatch {
                    expected_height: lagging_head.block_height(),
                    actual_height: canonical_inspection.read_reference().block_height(),
                });
            }
            Ok(())
        }
        ChainSubstituteActivePosture::StalledHeadReference {
            stalled_head,
            canonical_inspection,
        } => {
            check_chain_and_id(expected_chain, expected_chain_id, stalled_head)?;
            if canonical_inspection.read_reference() != stalled_head {
                return Err(ChainSubstituteError::InspectionReferenceMismatch {
                    expected_height: stalled_head.block_height(),
                    actual_height: canonical_inspection.read_reference().block_height(),
                });
            }
            Ok(())
        }
        ChainSubstituteActivePosture::DivergentOverlay(overlay) => {
            check_chain_and_id(expected_chain, expected_chain_id, &overlay.target_reference)?;
            if overlay.corrupt_proof_verification
                && !expected_chain.requires_ct_jmt_and_receipt_proofs()
            {
                return Err(ChainSubstituteError::ChainIdentityMismatch {
                    expected_chain: ChainIdentifier::ChainPq,
                    actual_chain: expected_chain,
                });
            }
            if let Some(eval) = &overlay.conflicting_evaluation {
                check_chain_and_id(
                    expected_chain,
                    expected_chain_id,
                    eval.attempt_context().settlement_reference(),
                )?;
            }
            if let Some(page) = &overlay.conflicting_batch_page {
                check_chain_and_id(
                    expected_chain,
                    expected_chain_id,
                    page.settlement_reference(),
                )?;
            }
            if let Some(iv) = &overlay.conflicting_interval_state {
                check_chain_and_id(expected_chain, expected_chain_id, iv.settlement_reference())?;
            }
            Ok(())
        }
        ChainSubstituteActivePosture::QuorumFault { refusal, .. } => {
            let (actual, ref_opt) = quorum_refusal_chain_and_ref(refusal);
            if actual != expected_chain {
                return Err(ChainSubstituteError::ChainIdentityMismatch {
                    expected_chain,
                    actual_chain: actual,
                });
            }
            if let Some(r) = ref_opt {
                check_chain_and_id(expected_chain, expected_chain_id, &r)?;
            }
            Ok(())
        }
    }
}

pub(super) fn check_table_cap(
    table: ChainSubstituteTable,
    actual_count: usize,
) -> InternalSubstituteUnitReturn {
    if actual_count > MAX_SUBSTITUTE_LEDGER_ENTRIES_PER_TABLE {
        return Err(ChainSubstituteError::TableCapacityExceeded {
            table,
            actual_count,
            max_count: MAX_SUBSTITUTE_LEDGER_ENTRIES_PER_TABLE,
        });
    }
    Ok(())
}

pub(super) fn validate_monotonic_tier_heads(
    tier_heads: &BTreeMap<SettlementTierIdentifier, SettlementReference>,
) -> InternalSubstituteUnitReturn {
    let ordered_tiers = [
        SettlementTierIdentifier::Included,
        SettlementTierIdentifier::Soft,
        SettlementTierIdentifier::Hard,
        SettlementTierIdentifier::Settled,
    ];
    let mut prev: Option<(SettlementTierIdentifier, SettlementReference)> = None;
    for tier in ordered_tiers {
        if let Some(&head) = tier_heads.get(&tier) {
            if let Some((less_final_tier, less_final_head)) = prev
                && (head.block_height() > less_final_head.block_height()
                    || head.block_timestamp_unix_seconds()
                        > less_final_head.block_timestamp_unix_seconds())
            {
                return Err(ChainSubstituteError::NonMonotonicTierTimeline {
                    lower_tier: tier,
                    higher_tier: less_final_tier,
                });
            }
            prev = Some((tier, head));
        }
    }
    Ok(())
}

pub(super) fn eval_denial_reason(
    eval: &AuthorizationItemEvaluation,
) -> Option<AuthorizationDenialReason> {
    match eval.outcome() {
        AuthorizationEvaluationOutcome::Denied { reason, .. } => Some(*reason),
        AuthorizationEvaluationOutcome::Authorized { .. }
        | AuthorizationEvaluationOutcome::PendingSettlement { .. } => None,
    }
}

impl VerifiedChainDeclarationAndHead {
    /// Validates declaration chain, `CAIP-2` numeric chain ID, and inspection `read_reference()` alignment.
    pub fn try_new(
        params: VerifiedChainDeclarationAndHeadConstructorParams,
    ) -> VerifiedChainDeclarationAndHeadTryNewReturn {
        let expected_chain = params.member_declaration.identifier();
        let expected_chain_id = params
            .member_declaration
            .service_capabilities()
            .caip2_chain_id()
            .chain_id();
        check_chain_and_id(expected_chain, expected_chain_id, &params.canonical_head)?;
        if params.canonical_inspection.read_reference() != &params.canonical_head {
            return Err(ChainSubstituteError::InspectionReferenceMismatch {
                expected_height: params.canonical_head.block_height(),
                actual_height: params.canonical_inspection.read_reference().block_height(),
            });
        }
        Ok(Self {
            member_declaration: params.member_declaration,
            canonical_head: params.canonical_head,
            canonical_inspection: params.canonical_inspection,
        })
    }

    /// Borrows `member_declaration`.
    #[must_use]
    pub const fn member_declaration(&self) -> &ChainMemberDeclaration {
        &self.member_declaration
    }
    /// Borrows `canonical_head`.
    #[must_use]
    pub const fn canonical_head(&self) -> &SettlementReference {
        &self.canonical_head
    }
    /// Borrows `canonical_inspection`.
    #[must_use]
    pub const fn canonical_inspection(&self) -> &ReferenceTierInspectionView {
        &self.canonical_inspection
    }
    /// Returns owning `ChainIdentifier`.
    #[must_use]
    pub const fn chain_identifier(&self) -> ChainIdentifier {
        self.member_declaration.identifier()
    }
    /// Returns owning numeric `chain_id_number`.
    #[must_use]
    pub const fn chain_id_number(&self) -> u64 {
        self.canonical_head.chain_id_number()
    }
}

impl VerifiedSubstitutePostureBinding {
    /// Validates `active_posture` against `verified_head`'s chain, numeric chain ID, head inspection, and proof capability.
    pub fn try_new(
        params: VerifiedSubstitutePostureBindingConstructorParams,
    ) -> VerifiedSubstitutePostureBindingTryNewReturn {
        validate_active_posture_for_chain(
            params.verified_head.chain_identifier(),
            params.verified_head.chain_id_number(),
            &params.active_posture,
        )?;
        Ok(Self {
            verified_head: params.verified_head,
            active_posture: params.active_posture,
        })
    }

    /// Infallibly binds a chain-independent posture (`HealthyCanonical` or `TransportUnavailable`) with zero runtime checks.
    #[must_use]
    pub fn from_valid(params: ValidChainAgnosticPostureBindingParams) -> Self {
        Self {
            verified_head: params.verified_head,
            active_posture: params.posture.into_active_posture(),
        }
    }

    /// Borrows `verified_head`.
    #[must_use]
    pub const fn verified_head(&self) -> &VerifiedChainDeclarationAndHead {
        &self.verified_head
    }
    /// Borrows `active_posture`.
    #[must_use]
    pub const fn active_posture(&self) -> &ChainSubstituteActivePosture {
        &self.active_posture
    }
    /// Returns owning `ChainIdentifier`.
    #[must_use]
    pub const fn chain_identifier(&self) -> ChainIdentifier {
        self.verified_head.chain_identifier()
    }
    /// Projects `active_posture.health_mode()`.
    #[must_use]
    pub const fn endpoint_health(&self) -> ChainSubstituteEndpointHealth {
        self.active_posture.health_mode()
    }
}

impl VerifiedAuthorizedEvaluation {
    /// Validates that `params.evaluation` carries `AuthorizationDecision::Authorized`.
    pub fn try_new(
        params: VerifiedAuthorizedEvaluationConstructorParams,
    ) -> VerifiedAuthorizedEvaluationTryNewReturn {
        if params.evaluation.decision() != AuthorizationDecision::Authorized {
            return Err(ChainSubstituteError::EvaluationStageMismatch {
                stage: ChainSubstituteTransferStage::ActiveHolderAuthorized,
                decision: params.evaluation.decision(),
                denial_reason: eval_denial_reason(&params.evaluation),
                reached_hard_destruction_tier: params
                    .evaluation
                    .attempt_context()
                    .settlement_reference()
                    .has_reached_hard_destruction_tier(),
            });
        }
        Ok(Self {
            evaluation: params.evaluation,
        })
    }

    /// Borrows the verified `Authorized` evaluation.
    #[must_use]
    pub const fn evaluation(&self) -> &AuthorizationItemEvaluation {
        &self.evaluation
    }
}

impl ChainSubstituteEntitlementLifecycleRecord {
    /// Validates `EC-08` stage, settlement-tier finality, `hard_destruction_reference`, and evaluation invariants.
    pub fn try_new(
        params: ChainSubstituteEntitlementLifecycleRecordConstructorParams,
    ) -> ChainSubstituteEntitlementLifecycleRecordTryNewReturn {
        let expected_chain = params.chain_identifier;
        let expected_chain_id = params.observed_at_reference.chain_id_number();
        check_chain_and_id(
            expected_chain,
            expected_chain_id,
            &params.observed_at_reference,
        )?;
        let ctx = params.active_evaluation.attempt_context();
        check_chain_and_id(
            expected_chain,
            expected_chain_id,
            ctx.settlement_reference(),
        )?;
        if ctx.entitlement_contract() != &params.entitlement_contract
            || ctx.entitlement_id() != &params.entitlement_id
            || ctx.settlement_reference() != &params.observed_at_reference
        {
            return Err(ChainSubstituteError::EvaluationStageMismatch {
                stage: params.stage,
                decision: params.active_evaluation.decision(),
                denial_reason: eval_denial_reason(&params.active_evaluation),
                reached_hard_destruction_tier: params
                    .observed_at_reference
                    .has_reached_hard_destruction_tier(),
            });
        }
        if let Some(backup) = &params.pre_hard_authorized_backup {
            check_chain_and_id(
                expected_chain,
                expected_chain_id,
                backup.attempt_context().settlement_reference(),
            )?;
            if backup.decision() != AuthorizationDecision::Authorized {
                return Err(ChainSubstituteError::EvaluationStageMismatch {
                    stage: params.stage,
                    decision: backup.decision(),
                    denial_reason: eval_denial_reason(backup),
                    reached_hard_destruction_tier: backup
                        .attempt_context()
                        .settlement_reference()
                        .has_reached_hard_destruction_tier(),
                });
            }
        }
        let observed_tier = params.observed_at_reference.settlement_tier();
        let split = SettlementTierFinalitySplit::from_settlement_tier(observed_tier);
        let reached_hard = params
            .observed_at_reference
            .has_reached_hard_destruction_tier();
        let eval_err = || ChainSubstituteError::EvaluationStageMismatch {
            stage: params.stage,
            decision: params.active_evaluation.decision(),
            denial_reason: eval_denial_reason(&params.active_evaluation),
            reached_hard_destruction_tier: reached_hard,
        };
        match params.stage {
            ChainSubstituteTransferStage::ActiveHolderAuthorized
            | ChainSubstituteTransferStage::RolledBackByPreHardReorg => {
                if params.hard_destruction_reference.is_some()
                    || params.active_evaluation.decision() != AuthorizationDecision::Authorized
                {
                    return Err(eval_err());
                }
            }
            ChainSubstituteTransferStage::ObservedPreHardStop => {
                match split {
                    SettlementTierFinalitySplit::PreHard(_) => {}
                    SettlementTierFinalitySplit::Finalized(_) => {
                        return Err(ChainSubstituteError::InvalidTransferStageProgression {
                            from_stage: params.stage,
                            attempted_stage: params.stage,
                            observed_tier,
                        });
                    }
                }
                if params.hard_destruction_reference.is_some() {
                    return Err(eval_err());
                }
                if !matches!(
                    params.active_evaluation.outcome(),
                    AuthorizationEvaluationOutcome::Denied {
                        reason: AuthorizationDenialReason::PrincipalNotCurrentHolder
                            | AuthorizationDenialReason::StaleOrMismatchedInterval,
                        ..
                    }
                ) {
                    return Err(eval_err());
                }
            }
            ChainSubstituteTransferStage::FinalizedAtHardDestroy => {
                match split {
                    SettlementTierFinalitySplit::Finalized(_) => {}
                    SettlementTierFinalitySplit::PreHard(_) => {
                        return Err(ChainSubstituteError::InvalidTransferStageProgression {
                            from_stage: params.stage,
                            attempted_stage: params.stage,
                            observed_tier,
                        });
                    }
                }
                let Some(hard_ref) = params.hard_destruction_reference else {
                    return Err(eval_err());
                };
                check_chain_and_id(expected_chain, expected_chain_id, &hard_ref)?;
                if !hard_ref.has_reached_hard_destruction_tier()
                    || params.pre_hard_authorized_backup.is_some()
                {
                    return Err(eval_err());
                }
                if !matches!(
                    params.active_evaluation.outcome(),
                    AuthorizationEvaluationOutcome::Denied {
                        reason: AuthorizationDenialReason::PrincipalNotCurrentHolder
                            | AuthorizationDenialReason::StaleOrMismatchedInterval,
                        ..
                    }
                ) {
                    return Err(eval_err());
                }
            }
        }
        Ok(Self {
            chain_identifier: params.chain_identifier,
            entitlement_contract: params.entitlement_contract,
            entitlement_id: params.entitlement_id,
            stage: params.stage,
            observed_at_reference: params.observed_at_reference,
            hard_destruction_reference: params.hard_destruction_reference,
            active_evaluation: params.active_evaluation,
            pre_hard_authorized_backup: params.pre_hard_authorized_backup,
        })
    }

    /// Infallibly constructs an `ActiveHolderAuthorized` record from a [`VerifiedAuthorizedEvaluation`].
    #[must_use]
    pub fn from_valid(params: ValidAuthorizedLifecycleRecordParams) -> Self {
        let eval = params.verified_authorized.evaluation;
        let ctx = eval.attempt_context();
        let observed_at_reference = *ctx.settlement_reference();
        let chain_identifier = observed_at_reference.chain_identifier();
        let entitlement_contract = ctx.entitlement_contract().clone();
        let entitlement_id = ctx.entitlement_id().clone();
        Self {
            chain_identifier,
            entitlement_contract,
            entitlement_id,
            stage: ChainSubstituteTransferStage::ActiveHolderAuthorized,
            observed_at_reference,
            hard_destruction_reference: None,
            active_evaluation: eval,
            pre_hard_authorized_backup: None,
        }
    }

    /// Returns `chain_identifier`.
    #[must_use]
    pub const fn chain_identifier(&self) -> ChainIdentifier {
        self.chain_identifier
    }
    /// Borrows `entitlement_contract`.
    #[must_use]
    pub const fn entitlement_contract(&self) -> &PrincipalId {
        &self.entitlement_contract
    }
    /// Borrows `entitlement_id`.
    #[must_use]
    pub const fn entitlement_id(&self) -> &EntitlementId {
        &self.entitlement_id
    }
    /// Returns `stage`.
    #[must_use]
    pub const fn stage(&self) -> ChainSubstituteTransferStage {
        self.stage
    }
    /// Borrows `observed_at_reference`.
    #[must_use]
    pub const fn observed_at_reference(&self) -> &SettlementReference {
        &self.observed_at_reference
    }
    /// Borrows `hard_destruction_reference`.
    #[must_use]
    pub const fn hard_destruction_reference(&self) -> Option<&SettlementReference> {
        self.hard_destruction_reference.as_ref()
    }
    /// Borrows `active_evaluation`.
    #[must_use]
    pub const fn active_evaluation(&self) -> &AuthorizationItemEvaluation {
        &self.active_evaluation
    }
    /// Borrows `pre_hard_authorized_backup`.
    #[must_use]
    pub const fn pre_hard_authorized_backup(&self) -> Option<&AuthorizationItemEvaluation> {
        self.pre_hard_authorized_backup.as_ref()
    }
}
