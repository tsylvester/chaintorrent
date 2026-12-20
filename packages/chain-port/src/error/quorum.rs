//! `2`-of-`3` quorum refusal proof constructors, [`ChainQuorumRefusal::try_new`], infallible [`ChainQuorumRefusal::from_valid`], and accessors for [`super`].

use protocol_products::compatibility_suite::MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS;
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleRoot};

use crate::declaration::{
    ChainOperation, MIN_QUORUM_ENDPOINT_COUNT, REQUIRED_QUORUM_AGREEMENT_COUNT,
};
use crate::ledger_views::{ChainIdentifier, SettlementReference};

use super::interface::{
    ChainErrorInvariantViolation, ChainQuorumFailureKind, ChainSafeRecoveryAction,
};
use super::interface_quorum::{
    ChainQuorumProofTarget, ChainQuorumRefusal, ChainQuorumRefusalConstructorParams,
    ChainQuorumRefusalDetail, ChainQuorumRefusalTryNewReturn, ValidChainQuorumRefusal,
    ValidChainQuorumRefusalParams, ValidQuorumReorg, VerifiedChainPqProofTarget,
    VerifiedChainPqProofTargetConstructorParams, VerifiedChainPqProofTargetTryNewReturn,
    VerifiedInsufficientQuorumAgreement, VerifiedInsufficientQuorumAgreementConstructorParams,
    VerifiedInsufficientQuorumAgreementTryNewReturn, VerifiedInsufficientSettlementTier,
    VerifiedInsufficientSettlementTierConstructorParams,
    VerifiedInsufficientSettlementTierTryNewReturn, VerifiedReorgReplacement,
    VerifiedReorgReplacementConstructorParams, VerifiedReorgReplacementTryNewReturn,
    VerifiedStaleQuorumReference, VerifiedStaleQuorumReferenceConstructorParams,
    VerifiedStaleQuorumReferenceTryNewReturn, ZeroReachableQuorumParams,
};

impl ChainQuorumProofTarget {
    /// Projects the committed [`MerkleRoot`] verified against this proof target.
    #[must_use]
    pub const fn root(&self) -> MerkleRoot {
        match self {
            Self::CtJmtStateRoot { state_root, .. } => *state_root,
            Self::ReceiptsEventLog { receipts_root, .. } => *receipts_root,
        }
    }

    /// Projects the byte length of the rejected proof packet.
    #[must_use]
    pub const fn proof_byte_length(&self) -> usize {
        match self {
            Self::CtJmtStateRoot {
                proof_byte_length, ..
            }
            | Self::ReceiptsEventLog {
                proof_byte_length, ..
            } => *proof_byte_length,
        }
    }
}

impl ChainQuorumRefusalDetail {
    /// Projects the closed [`ChainQuorumFailureKind`] classifying `self`.
    #[must_use]
    pub const fn failure_kind(&self) -> ChainQuorumFailureKind {
        match self {
            Self::InsufficientReachableAgreement { .. } => {
                ChainQuorumFailureKind::InsufficientReachableAgreement
            }
            Self::DivergentStateAtReference { .. } => {
                ChainQuorumFailureKind::DivergentStateAtReference
            }
            Self::InvalidProofAgainstHeader { .. } => {
                ChainQuorumFailureKind::InvalidProofAgainstHeader
            }
            Self::StaleBeyondTauSoft { .. } => ChainQuorumFailureKind::StaleBeyondTauSoft,
            Self::ReferenceSupersededByReorg { .. } => {
                ChainQuorumFailureKind::ReferenceSupersededByReorg
            }
            Self::InsufficientSettlementTier { .. } => {
                ChainQuorumFailureKind::InsufficientSettlementTier
            }
        }
    }
}

impl VerifiedInsufficientQuorumAgreement {
    /// Validates failing `2`-of-`3` endpoint agreement counts (`XA-06`).
    pub fn try_new(
        params: VerifiedInsufficientQuorumAgreementConstructorParams,
    ) -> VerifiedInsufficientQuorumAgreementTryNewReturn {
        if params.configured_endpoint_count == 0
            || params.reachable_endpoint_count > params.configured_endpoint_count
            || params.highest_agreement_count > params.reachable_endpoint_count
            || (params.configured_endpoint_count >= MIN_QUORUM_ENDPOINT_COUNT
                && params.highest_agreement_count >= REQUIRED_QUORUM_AGREEMENT_COUNT)
        {
            return Err(ChainErrorInvariantViolation::QuorumEndpointCountsInconsistent);
        }
        Ok(Self {
            configured_endpoint_count: params.configured_endpoint_count,
            reachable_endpoint_count: params.reachable_endpoint_count,
            highest_agreement_count: params.highest_agreement_count,
        })
    }

    /// Infallibly constructs a zero-reachable insufficient-agreement witness from a nonzero configured count.
    #[must_use]
    pub const fn from_valid(params: ZeroReachableQuorumParams) -> Self {
        Self {
            configured_endpoint_count: params.configured_endpoint_count.get(),
            reachable_endpoint_count: 0_u8,
            highest_agreement_count: 0_u8,
        }
    }

    /// Configured independent endpoint count.
    #[must_use]
    pub const fn configured_endpoint_count(&self) -> u8 {
        self.configured_endpoint_count
    }

    /// Reachable endpoint count during the query.
    #[must_use]
    pub const fn reachable_endpoint_count(&self) -> u8 {
        self.reachable_endpoint_count
    }

    /// Largest agreeing endpoint subset count.
    #[must_use]
    pub const fn highest_agreement_count(&self) -> u8 {
        self.highest_agreement_count
    }
}

impl VerifiedChainPqProofTarget {
    /// Validates that `reference` targets `Chain_PQ` (`requires_ct_jmt_and_receipt_proofs()`) and `proof_target` carries a `CtMerkle512_4kV1` root (`XA-06`).
    pub fn try_new(
        params: VerifiedChainPqProofTargetConstructorParams,
    ) -> VerifiedChainPqProofTargetTryNewReturn {
        if !params
            .reference
            .chain_identifier()
            .requires_ct_jmt_and_receipt_proofs()
        {
            return Err(ChainErrorInvariantViolation::QuorumProofRequiresChainPqCtMerkle);
        }
        match params.proof_target.root().scheme_id() {
            CommitmentSchemeId::CtMerkle512_4kV1 => Ok(Self {
                reference: params.reference,
                proof_target: params.proof_target,
            }),
            CommitmentSchemeId::Blake3Bao1k => {
                Err(ChainErrorInvariantViolation::QuorumProofRequiresChainPqCtMerkle)
            }
        }
    }

    /// Validated `Chain_PQ` settlement reference.
    #[must_use]
    pub const fn reference(&self) -> SettlementReference {
        self.reference
    }

    /// Validated `CtMerkle512_4kV1` proof target.
    #[must_use]
    pub const fn proof_target(&self) -> ChainQuorumProofTarget {
        self.proof_target
    }
}

impl VerifiedStaleQuorumReference {
    /// Validates `tau_soft_seconds` in `1..=MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS` and `observed_age_seconds > u64::from(tau_soft_seconds)` (`XA-06`).
    pub fn try_new(
        params: VerifiedStaleQuorumReferenceConstructorParams,
    ) -> VerifiedStaleQuorumReferenceTryNewReturn {
        if !(1_u32..=MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS).contains(&params.tau_soft_seconds)
            || params.observed_age_seconds <= u64::from(params.tau_soft_seconds)
        {
            return Err(ChainErrorInvariantViolation::QuorumStalenessBoundsNotViolated);
        }
        Ok(Self {
            reference: params.reference,
            observed_age_seconds: params.observed_age_seconds,
            tau_soft_seconds: params.tau_soft_seconds,
        })
    }

    /// Validated stale settlement reference.
    #[must_use]
    pub const fn reference(&self) -> SettlementReference {
        self.reference
    }

    /// Observed reference age in seconds.
    #[must_use]
    pub const fn observed_age_seconds(&self) -> u64 {
        self.observed_age_seconds
    }

    /// Configured `tau_soft` freshness ceiling in seconds.
    #[must_use]
    pub const fn tau_soft_seconds(&self) -> u32 {
        self.tau_soft_seconds
    }
}

impl VerifiedReorgReplacement {
    /// Validates that `replacement_reference` shares `superseded_reference.chain_identifier()` and differs from `superseded_reference` (`XA-06`).
    pub fn try_new(
        params: VerifiedReorgReplacementConstructorParams,
    ) -> VerifiedReorgReplacementTryNewReturn {
        if params.superseded_reference.chain_identifier()
            != params.replacement_reference.chain_identifier()
            || params.superseded_reference == params.replacement_reference
        {
            return Err(ChainErrorInvariantViolation::QuorumReorgReplacementInvalid);
        }
        Ok(Self {
            superseded_reference: params.superseded_reference,
            replacement_reference: Box::new(params.replacement_reference),
        })
    }

    /// Superseded settlement reference.
    #[must_use]
    pub const fn superseded_reference(&self) -> SettlementReference {
        self.superseded_reference
    }

    /// Distinct same-chain replacement settlement reference.
    #[must_use]
    pub fn replacement_reference(&self) -> SettlementReference {
        *self.replacement_reference
    }
}

impl VerifiedInsufficientSettlementTier {
    /// Validates that `reference` does not satisfy `required_minimum_tier` (`XA-06`).
    pub fn try_new(
        params: VerifiedInsufficientSettlementTierConstructorParams,
    ) -> VerifiedInsufficientSettlementTierTryNewReturn {
        if params
            .reference
            .satisfies_minimum_tier(params.required_minimum_tier)
        {
            return Err(ChainErrorInvariantViolation::QuorumSettlementTierAlreadySatisfied);
        }
        Ok(Self {
            reference: params.reference,
            required_minimum_tier: params.required_minimum_tier,
        })
    }

    /// Observed settlement reference falling below `required_minimum_tier`.
    #[must_use]
    pub const fn reference(&self) -> SettlementReference {
        self.reference
    }

    /// Required minimum settlement finality tier.
    #[must_use]
    pub const fn required_minimum_tier(&self) -> SettlementTierIdentifier {
        self.required_minimum_tier
    }
}

impl ChainQuorumRefusal {
    /// Validates all `2`-of-`3` quorum, chain-identity, proof-target, staleness, reorg, and settlement-tier invariants (`XA-06`).
    pub fn try_new(params: ChainQuorumRefusalConstructorParams) -> ChainQuorumRefusalTryNewReturn {
        match &params.detail {
            ChainQuorumRefusalDetail::InsufficientReachableAgreement {
                configured_endpoint_count,
                reachable_endpoint_count,
                highest_agreement_count,
            } => {
                let _ = VerifiedInsufficientQuorumAgreement::try_new(
                    VerifiedInsufficientQuorumAgreementConstructorParams {
                        configured_endpoint_count: *configured_endpoint_count,
                        reachable_endpoint_count: *reachable_endpoint_count,
                        highest_agreement_count: *highest_agreement_count,
                    },
                )?;
            }
            ChainQuorumRefusalDetail::DivergentStateAtReference {
                reference,
                agreeing_endpoint_count,
                dissenting_endpoint_count,
            } => {
                if reference.chain_identifier() != params.chain_identifier {
                    return Err(ChainErrorInvariantViolation::QuorumReferenceChainMismatch);
                }
                if *agreeing_endpoint_count == 0 || *dissenting_endpoint_count == 0 {
                    return Err(ChainErrorInvariantViolation::QuorumDivergenceCountsInvalid);
                }
            }
            ChainQuorumRefusalDetail::InvalidProofAgainstHeader {
                reference,
                proof_target,
            } => {
                if reference.chain_identifier() != params.chain_identifier {
                    return Err(ChainErrorInvariantViolation::QuorumReferenceChainMismatch);
                }
                let _ = VerifiedChainPqProofTarget::try_new(
                    VerifiedChainPqProofTargetConstructorParams {
                        reference: *reference,
                        proof_target: *proof_target,
                    },
                )?;
            }
            ChainQuorumRefusalDetail::StaleBeyondTauSoft {
                reference,
                observed_age_seconds,
                tau_soft_seconds,
            } => {
                if reference.chain_identifier() != params.chain_identifier {
                    return Err(ChainErrorInvariantViolation::QuorumReferenceChainMismatch);
                }
                let _ = VerifiedStaleQuorumReference::try_new(
                    VerifiedStaleQuorumReferenceConstructorParams {
                        reference: *reference,
                        observed_age_seconds: *observed_age_seconds,
                        tau_soft_seconds: *tau_soft_seconds,
                    },
                )?;
            }
            ChainQuorumRefusalDetail::ReferenceSupersededByReorg {
                superseded_reference,
                replacement_reference,
            } => {
                if superseded_reference.chain_identifier() != params.chain_identifier {
                    return Err(ChainErrorInvariantViolation::QuorumReferenceChainMismatch);
                }
                if let Some(replacement) = replacement_reference {
                    let _ = VerifiedReorgReplacement::try_new(
                        VerifiedReorgReplacementConstructorParams {
                            superseded_reference: *superseded_reference,
                            replacement_reference: **replacement,
                        },
                    )?;
                }
            }
            ChainQuorumRefusalDetail::InsufficientSettlementTier {
                reference,
                required_minimum_tier,
            } => {
                if reference.chain_identifier() != params.chain_identifier {
                    return Err(ChainErrorInvariantViolation::QuorumReferenceChainMismatch);
                }
                let _ = VerifiedInsufficientSettlementTier::try_new(
                    VerifiedInsufficientSettlementTierConstructorParams {
                        reference: *reference,
                        required_minimum_tier: *required_minimum_tier,
                    },
                )?;
            }
        }
        Ok(Self {
            chain_identifier: params.chain_identifier,
            operation: params.operation,
            detail: Box::new(params.detail),
        })
    }

    /// Infallibly constructs [`ChainQuorumRefusal`] from compile-time-valid [`ValidChainQuorumRefusalParams`] with zero runtime checks.
    #[must_use]
    pub fn from_valid(params: ValidChainQuorumRefusalParams) -> Self {
        match params.refusal {
            ValidChainQuorumRefusal::InsufficientAgreement {
                chain_identifier,
                operation,
                counts,
            } => Self {
                chain_identifier,
                operation,
                detail: Box::new(ChainQuorumRefusalDetail::InsufficientReachableAgreement {
                    configured_endpoint_count: counts.configured_endpoint_count,
                    reachable_endpoint_count: counts.reachable_endpoint_count,
                    highest_agreement_count: counts.highest_agreement_count,
                }),
            },
            ValidChainQuorumRefusal::DivergentState {
                operation,
                reference,
                agreeing_endpoint_count,
                dissenting_endpoint_count,
            } => Self {
                chain_identifier: reference.chain_identifier(),
                operation,
                detail: Box::new(ChainQuorumRefusalDetail::DivergentStateAtReference {
                    reference,
                    agreeing_endpoint_count: agreeing_endpoint_count.get(),
                    dissenting_endpoint_count: dissenting_endpoint_count.get(),
                }),
            },
            ValidChainQuorumRefusal::InvalidProof { operation, target } => Self {
                chain_identifier: target.reference.chain_identifier(),
                operation,
                detail: Box::new(ChainQuorumRefusalDetail::InvalidProofAgainstHeader {
                    reference: target.reference,
                    proof_target: target.proof_target,
                }),
            },
            ValidChainQuorumRefusal::StaleReference {
                operation,
                staleness,
            } => Self {
                chain_identifier: staleness.reference.chain_identifier(),
                operation,
                detail: Box::new(ChainQuorumRefusalDetail::StaleBeyondTauSoft {
                    reference: staleness.reference,
                    observed_age_seconds: staleness.observed_age_seconds,
                    tau_soft_seconds: staleness.tau_soft_seconds,
                }),
            },
            ValidChainQuorumRefusal::SupersededByReorg { operation, reorg } => match reorg {
                ValidQuorumReorg::Unreplaced {
                    superseded_reference,
                } => Self {
                    chain_identifier: superseded_reference.chain_identifier(),
                    operation,
                    detail: Box::new(ChainQuorumRefusalDetail::ReferenceSupersededByReorg {
                        superseded_reference,
                        replacement_reference: None,
                    }),
                },
                ValidQuorumReorg::Replaced(replaced) => Self {
                    chain_identifier: replaced.superseded_reference.chain_identifier(),
                    operation,
                    detail: Box::new(ChainQuorumRefusalDetail::ReferenceSupersededByReorg {
                        superseded_reference: replaced.superseded_reference,
                        replacement_reference: Some(replaced.replacement_reference),
                    }),
                },
            },
            ValidChainQuorumRefusal::InsufficientTier { operation, deficit } => Self {
                chain_identifier: deficit.reference.chain_identifier(),
                operation,
                detail: Box::new(ChainQuorumRefusalDetail::InsufficientSettlementTier {
                    reference: deficit.reference,
                    required_minimum_tier: deficit.required_minimum_tier,
                }),
            },
        }
    }

    /// Target chain member (`Base` or `ChainPq`).
    #[must_use]
    pub const fn chain_identifier(&self) -> ChainIdentifier {
        self.chain_identifier
    }

    /// Target `IChainPort` operation.
    #[must_use]
    pub const fn operation(&self) -> ChainOperation {
        self.operation
    }

    /// Validated quorum refusal payload.
    #[must_use]
    pub fn detail(&self) -> &ChainQuorumRefusalDetail {
        self.detail.as_ref()
    }

    /// Closed [`ChainQuorumFailureKind`] classifying `self`.
    #[must_use]
    pub fn failure_kind(&self) -> ChainQuorumFailureKind {
        self.detail.failure_kind()
    }

    /// Actionable, bypass-free [`ChainSafeRecoveryAction`] for `self` (`XA-04`, `XA-06`).
    #[must_use]
    pub fn recovery_action(&self) -> ChainSafeRecoveryAction {
        self.detail.failure_kind().recovery_action()
    }
}
