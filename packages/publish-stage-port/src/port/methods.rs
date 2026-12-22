//! Behavioral methods implementing pricing classification, operation projection, deterministic single-use extraction, envelope/payload delegation, and settlement-observation classification for [`super`].

use protocol_products::deployment_identity::SettlementTierIdentifier;

use crate::declaration::PublishStageOperationKind;
use crate::error::{PublishStageSingleUseInput, PublishStageSingleUseInputForm};

use super::interface::PublishPricingSpecification;
use super::interface_inputs::{
    DependencyClosureBootstrapTarget, PublishInvocationEnvelope, PublishStageInput,
    PublishStagePayload,
};
use super::interface_outputs::{PublishStageOutput, PublishStageSettlementObservation};

impl PublishPricingSpecification {
    /// Returns whether this pricing specification requires non-zero payment (`false` for `ZeroPrice`, `true` for `PricedCatalog`, `LC-03`, `R10`).
    #[must_use]
    pub const fn is_priced(&self) -> bool {
        match self {
            Self::ZeroPrice => false,
            Self::PricedCatalog { .. } => true,
        }
    }

    /// Returns the minimum settlement finality tier required by this pricing specification (`Included` for `ZeroPrice`, `Soft` for `PricedCatalog`, `LC-03`, `R10`).
    #[must_use]
    pub const fn minimum_settlement_tier(&self) -> SettlementTierIdentifier {
        match self {
            Self::ZeroPrice => SettlementTierIdentifier::Included,
            Self::PricedCatalog { .. } => SettlementTierIdentifier::Soft,
        }
    }
}

impl PublishStageInput {
    /// Maps this closed stage input variant onto its matching [`PublishStageOperationKind`] (`PC-01`, `PC-02`, `CR-05`, `FF-09`, `R10`).
    #[must_use]
    pub const fn operation(&self) -> PublishStageOperationKind {
        match self {
            Self::DerivePublisherKeys(_) => PublishStageOperationKind::DerivePublisherKeys,
            Self::PublishDeployment(_) => PublishStageOperationKind::PublishDeployment,
            Self::BootstrapDependencyClosure(_) => {
                PublishStageOperationKind::BootstrapDependencyClosure
            }
            Self::SetDynamicPricingAndMint(_) => {
                PublishStageOperationKind::SetDynamicPricingAndMint
            }
        }
    }

    /// Borrows non-secret form descriptors for every carried single-use wrapper in fixed deterministic slot order without consuming any input (`PC-01` to `PC-03`, `CR-05`, `FF-09`, `R10`).
    #[must_use]
    pub fn unconsumed_single_use_input_forms(&self) -> Vec<PublishStageSingleUseInputForm> {
        match self {
            Self::DerivePublisherKeys(input) => {
                let extra = usize::from(input.supplementary_single_use_entropy.is_some());
                let mut forms = Vec::with_capacity(1_usize.saturating_add(extra));
                forms.push(PublishStageSingleUseInputForm::DeploymentAllocation(
                    input.deployment_allocation.form_descriptor(),
                ));
                if let Some(entropy) = &input.supplementary_single_use_entropy {
                    forms.push(PublishStageSingleUseInputForm::RawSingleUse(
                        entropy.form_descriptor(),
                    ));
                }
                forms
            }
            Self::PublishDeployment(input) => {
                let capacity = 3_usize
                    .saturating_add(usize::from(input.authority_claim_voucher.is_some()))
                    .saturating_add(input.encapsulated_keys.len())
                    .saturating_add(input.piece_group_keys.len());
                let mut forms = Vec::with_capacity(capacity);
                forms.push(PublishStageSingleUseInputForm::DeploymentAllocation(
                    input.deployment_allocation.form_descriptor(),
                ));
                if let Some(voucher) = &input.authority_claim_voucher {
                    forms.push(PublishStageSingleUseInputForm::ClaimVoucher(
                        voucher.form_descriptor(),
                    ));
                }
                forms.push(PublishStageSingleUseInputForm::IssuanceSecret(
                    input.issuance_secret.form_descriptor(),
                ));
                for encapsulated in &input.encapsulated_keys {
                    forms.push(PublishStageSingleUseInputForm::EncapsulatedKey(
                        encapsulated.form_descriptor(),
                    ));
                }
                for group_key in &input.piece_group_keys {
                    forms.push(PublishStageSingleUseInputForm::PieceGroupKey(
                        group_key.form_descriptor(),
                    ));
                }
                forms.push(PublishStageSingleUseInputForm::SignedIntent(
                    input.signed_intent.form_descriptor(),
                ));
                forms
            }
            Self::BootstrapDependencyClosure(input) => {
                let mut forms = Vec::new();
                for target in &input.dependency_targets {
                    match target {
                        DependencyClosureBootstrapTarget::Present(_) => {}
                        DependencyClosureBootstrapTarget::AbsentEscrow(escrow) => {
                            forms.push(PublishStageSingleUseInputForm::DeploymentAllocation(
                                escrow.escrow_allocation.form_descriptor(),
                            ));
                            forms.push(PublishStageSingleUseInputForm::SignedIntent(
                                escrow.signed_intent.form_descriptor(),
                            ));
                        }
                    }
                }
                forms
            }
            Self::SetDynamicPricingAndMint(input) => vec![
                PublishStageSingleUseInputForm::IssuanceSecret(
                    input.issuance_secret.form_descriptor(),
                ),
                PublishStageSingleUseInputForm::WrapCoins(input.wrap_coins.form_descriptor()),
                PublishStageSingleUseInputForm::SignedIntent(input.signed_intent.form_descriptor()),
            ],
        }
    }

    /// Consumes this stage input by move, extracting every carried single-use wrapper in fixed deterministic slot order matching [`Self::unconsumed_single_use_input_forms`] for pre-effect refusal recovery (`PC-01` to `PC-03`, `CR-05`, `FF-09`, `R10`).
    #[must_use]
    pub fn into_unconsumed_single_use_inputs(self) -> Vec<PublishStageSingleUseInput> {
        match self {
            Self::DerivePublisherKeys(input) => {
                let inner = *input;
                let extra = usize::from(inner.supplementary_single_use_entropy.is_some());
                let mut extracted = Vec::with_capacity(1_usize.saturating_add(extra));
                extracted.push(PublishStageSingleUseInput::DeploymentAllocation(
                    inner.deployment_allocation,
                ));
                if let Some(entropy) = inner.supplementary_single_use_entropy {
                    extracted.push(PublishStageSingleUseInput::RawSingleUse(entropy));
                }
                extracted
            }
            Self::PublishDeployment(input) => {
                let inner = *input;
                let capacity = 3_usize
                    .saturating_add(usize::from(inner.authority_claim_voucher.is_some()))
                    .saturating_add(inner.encapsulated_keys.len())
                    .saturating_add(inner.piece_group_keys.len());
                let mut extracted = Vec::with_capacity(capacity);
                extracted.push(PublishStageSingleUseInput::DeploymentAllocation(
                    inner.deployment_allocation,
                ));
                if let Some(voucher) = inner.authority_claim_voucher {
                    extracted.push(PublishStageSingleUseInput::ClaimVoucher(voucher));
                }
                extracted.push(PublishStageSingleUseInput::IssuanceSecret(
                    inner.issuance_secret,
                ));
                for encapsulated in inner.encapsulated_keys {
                    extracted.push(PublishStageSingleUseInput::EncapsulatedKey(encapsulated));
                }
                for group_key in inner.piece_group_keys {
                    extracted.push(PublishStageSingleUseInput::PieceGroupKey(group_key));
                }
                extracted.push(PublishStageSingleUseInput::SignedIntent(
                    inner.signed_intent,
                ));
                extracted
            }
            Self::BootstrapDependencyClosure(input) => {
                let inner = *input;
                let mut extracted = Vec::new();
                for target in inner.dependency_targets {
                    match target {
                        DependencyClosureBootstrapTarget::Present(_) => {}
                        DependencyClosureBootstrapTarget::AbsentEscrow(escrow) => {
                            let escrow_inner = *escrow;
                            extracted.push(PublishStageSingleUseInput::DeploymentAllocation(
                                escrow_inner.escrow_allocation,
                            ));
                            extracted.push(PublishStageSingleUseInput::SignedIntent(
                                escrow_inner.signed_intent,
                            ));
                        }
                    }
                }
                extracted
            }
            Self::SetDynamicPricingAndMint(input) => {
                let inner = *input;
                vec![
                    PublishStageSingleUseInput::IssuanceSecret(inner.issuance_secret),
                    PublishStageSingleUseInput::WrapCoins(inner.wrap_coins),
                    PublishStageSingleUseInput::SignedIntent(inner.signed_intent),
                ]
            }
        }
    }
}

impl PublishInvocationEnvelope {
    /// Returns the fresh [`PublishStageOperationKind`] when `Fresh`, or `None` on key-only `ResumeByKey`.
    #[must_use]
    pub const fn operation(&self) -> Option<PublishStageOperationKind> {
        match self {
            Self::Fresh(input) => Some(input.operation()),
            Self::ResumeByKey => None,
        }
    }

    /// Borrows form descriptors for all caller-held single-use inputs (`Fresh`), or returns an empty vector on `ResumeByKey`.
    #[must_use]
    pub fn unconsumed_single_use_input_forms(&self) -> Vec<PublishStageSingleUseInputForm> {
        match self {
            Self::Fresh(input) => input.unconsumed_single_use_input_forms(),
            Self::ResumeByKey => Vec::new(),
        }
    }

    /// Consumes this envelope by move, returning all caller-held single-use wrappers (`Fresh`) or an empty vector (`ResumeByKey`).
    #[must_use]
    pub fn into_unconsumed_single_use_inputs(self) -> Vec<PublishStageSingleUseInput> {
        match self {
            Self::Fresh(input) => input.into_unconsumed_single_use_inputs(),
            Self::ResumeByKey => Vec::new(),
        }
    }
}

impl PublishStagePayload {
    /// Returns the fresh [`PublishStageOperationKind`] carried by `self.envelope`, or `None` on `ResumeByKey`.
    #[must_use]
    pub const fn operation(&self) -> Option<PublishStageOperationKind> {
        self.envelope.operation()
    }

    /// Borrows form descriptors for all caller-held single-use inputs in `self.envelope` without consuming them.
    #[must_use]
    pub fn unconsumed_single_use_input_forms(&self) -> Vec<PublishStageSingleUseInputForm> {
        self.envelope.unconsumed_single_use_input_forms()
    }

    /// Consumes this payload by move, extracting every caller-held single-use wrapper in fixed deterministic slot order.
    #[must_use]
    pub fn into_unconsumed_single_use_inputs(self) -> Vec<PublishStageSingleUseInput> {
        self.envelope.into_unconsumed_single_use_inputs()
    }
}

impl PublishStageOutput {
    /// Maps this closed stage output variant onto its matching [`PublishStageOperationKind`] (`PC-01`, `PC-02`, `CR-05`, `FF-09`, `R10`).
    #[must_use]
    pub const fn operation(&self) -> PublishStageOperationKind {
        match self {
            Self::DerivePublisherKeys(_) => PublishStageOperationKind::DerivePublisherKeys,
            Self::PublishDeployment(_) => PublishStageOperationKind::PublishDeployment,
            Self::BootstrapDependencyClosure(_) => {
                PublishStageOperationKind::BootstrapDependencyClosure
            }
            Self::SetDynamicPricingAndMint(_) => {
                PublishStageOperationKind::SetDynamicPricingAndMint
            }
        }
    }
}

impl PublishStageSettlementObservation {
    /// Returns `true` when external settlement is definitively resolved (`Settled` or `DefinitiveRefusal`), and `false` when unsettled (`NoEffectRecorded` or `IndeterminateUnqueryable`).
    #[must_use]
    pub const fn is_settled(&self) -> bool {
        match self {
            Self::Settled(_) | Self::DefinitiveRefusal(_) => true,
            Self::NoEffectRecorded | Self::IndeterminateUnqueryable => false,
        }
    }
}
