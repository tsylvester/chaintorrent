//! Move-only [`FirstFinderStageUnconsumedInputs`] constructors, summary/total-count projections, and move extraction for [`super`].

use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::capsule_and_key_forms::{
    SingleUseEncapsulatedKeyProduct, SingleUsePieceGroupKeyProduct,
};
use protocol_products::credential_forms::{IssuanceSecretProduct, ReissueWitnessProduct};
use protocol_products::deployment_identity::SingleUseDeploymentId;
use protocol_products::envelope_and_pop_forms::WrapCoinsProduct;
use protocol_products::intent_and_voucher_forms::SignedIntentProduct;

use super::interface_refusal::FirstFinderStageErrorValidationError;
use super::interface_unconsumed::{
    BoundedRecoveredEncapsulatedKeys, BoundedRecoveredEncapsulatedKeysConstructorParams,
    BoundedRecoveredEncapsulatedKeysNarrowing, BoundedRecoveredPieceGroupKeys,
    BoundedRecoveredPieceGroupKeysConstructorParams, BoundedRecoveredPieceGroupKeysNarrowing,
    BoundedRecoveredSignedIntents, BoundedRecoveredSignedIntentsConstructorParams,
    BoundedRecoveredSignedIntentsNarrowing, DeploymentIdAllocationUnconsumedInputs,
    FirstFinderStageUnconsumedInputs, FirstFinderStageUnconsumedInputsConstructorParams,
    FirstFinderStageUnconsumedInputsParts, FirstFinderStageUnconsumedInputsReturn,
    FirstFinderStageUnconsumedInputsSummary, FirstFinderValidatedUnconsumedInputsParams,
    IssuanceSecretUnconsumedInputs, MintReissueWitnessUnconsumedInputs,
    PayloadCipherIvUnconsumedInputs, SelfGrantWrapCoinsUnconsumedInputs,
};

struct SlotPresenceCounts {
    optional_slots: [bool; 5],
    collection_lengths: [usize; 3],
}

fn saturating_total_count(counts: SlotPresenceCounts) -> usize {
    let mut total = 0_usize;
    for present in counts.optional_slots {
        total = total.saturating_add(usize::from(present));
    }
    for len in counts.collection_lengths {
        total = total.saturating_add(len);
    }
    total
}

impl FirstFinderStageUnconsumedInputsSummary {
    /// Returns the total count of recovered single-use wrappers using explicit saturating addition.
    #[must_use]
    pub fn total_count(&self) -> usize {
        saturating_total_count(SlotPresenceCounts {
            optional_slots: [
                self.deployment_id_allocation.is_some(),
                self.payload_cipher_iv.is_some(),
                self.issuance_secret.is_some(),
                self.mint_reissue_witness.is_some(),
                self.self_grant_wrap_coins.is_some(),
            ],
            collection_lengths: [
                self.piece_group_keys.len(),
                self.encapsulated_keys.len(),
                self.signed_intents.len(),
            ],
        })
    }
}

impl FirstFinderStageUnconsumedInputs {
    /// Validates non-emptiness and canonical collection ceilings, then delegates to [`Self::from_validated`].
    pub fn try_new(
        params: FirstFinderStageUnconsumedInputsConstructorParams,
    ) -> FirstFinderStageUnconsumedInputsReturn {
        let piece_group_keys = BoundedRecoveredPieceGroupKeys::try_new(
            BoundedRecoveredPieceGroupKeysConstructorParams {
                piece_group_keys: params.piece_group_keys,
            },
        )?;
        let encapsulated_keys = BoundedRecoveredEncapsulatedKeys::try_new(
            BoundedRecoveredEncapsulatedKeysConstructorParams {
                encapsulated_keys: params.encapsulated_keys,
            },
        )?;
        let signed_intents = BoundedRecoveredSignedIntents::try_new(
            BoundedRecoveredSignedIntentsConstructorParams {
                signed_intents: params.signed_intents,
            },
        )?;

        if let Some(deployment_id_allocation) = params.deployment_id_allocation {
            return Ok(Self::from_validated(
                FirstFinderValidatedUnconsumedInputsParams::DeploymentIdAllocation(Box::new(
                    DeploymentIdAllocationUnconsumedInputs {
                        deployment_id_allocation,
                        payload_cipher_iv: params.payload_cipher_iv,
                        issuance_secret: params.issuance_secret,
                        mint_reissue_witness: params.mint_reissue_witness,
                        self_grant_wrap_coins: params.self_grant_wrap_coins,
                        piece_group_keys,
                        encapsulated_keys,
                        signed_intents,
                    },
                )),
            ));
        }
        if let Some(payload_cipher_iv) = params.payload_cipher_iv {
            return Ok(Self::from_validated(
                FirstFinderValidatedUnconsumedInputsParams::PayloadCipherIv(Box::new(
                    PayloadCipherIvUnconsumedInputs {
                        payload_cipher_iv,
                        issuance_secret: params.issuance_secret,
                        mint_reissue_witness: params.mint_reissue_witness,
                        self_grant_wrap_coins: params.self_grant_wrap_coins,
                        piece_group_keys,
                        encapsulated_keys,
                        signed_intents,
                    },
                )),
            ));
        }
        if let Some(issuance_secret) = params.issuance_secret {
            return Ok(Self::from_validated(
                FirstFinderValidatedUnconsumedInputsParams::IssuanceSecret(Box::new(
                    IssuanceSecretUnconsumedInputs {
                        issuance_secret,
                        mint_reissue_witness: params.mint_reissue_witness,
                        self_grant_wrap_coins: params.self_grant_wrap_coins,
                        piece_group_keys,
                        encapsulated_keys,
                        signed_intents,
                    },
                )),
            ));
        }
        if let Some(mint_reissue_witness) = params.mint_reissue_witness {
            return Ok(Self::from_validated(
                FirstFinderValidatedUnconsumedInputsParams::MintReissueWitness(Box::new(
                    MintReissueWitnessUnconsumedInputs {
                        mint_reissue_witness,
                        self_grant_wrap_coins: params.self_grant_wrap_coins,
                        piece_group_keys,
                        encapsulated_keys,
                        signed_intents,
                    },
                )),
            ));
        }
        if let Some(self_grant_wrap_coins) = params.self_grant_wrap_coins {
            return Ok(Self::from_validated(
                FirstFinderValidatedUnconsumedInputsParams::SelfGrantWrapCoins(Box::new(
                    SelfGrantWrapCoinsUnconsumedInputs {
                        self_grant_wrap_coins,
                        piece_group_keys,
                        encapsulated_keys,
                        signed_intents,
                    },
                )),
            ));
        }

        match piece_group_keys.into_non_empty() {
            BoundedRecoveredPieceGroupKeysNarrowing::Populated(piece_group_keys) => {
                return Ok(Self::from_validated(
                    FirstFinderValidatedUnconsumedInputsParams::PieceGroupKeys {
                        piece_group_keys,
                        encapsulated_keys,
                        signed_intents,
                    },
                ));
            }
            BoundedRecoveredPieceGroupKeysNarrowing::Vacant => {}
        }

        match encapsulated_keys.into_non_empty() {
            BoundedRecoveredEncapsulatedKeysNarrowing::Populated(encapsulated_keys) => {
                return Ok(Self::from_validated(
                    FirstFinderValidatedUnconsumedInputsParams::EncapsulatedKeys {
                        encapsulated_keys,
                        signed_intents,
                    },
                ));
            }
            BoundedRecoveredEncapsulatedKeysNarrowing::Vacant => {}
        }

        match signed_intents.into_non_empty() {
            BoundedRecoveredSignedIntentsNarrowing::Populated(signed_intents) => {
                Ok(Self::from_validated(
                    FirstFinderValidatedUnconsumedInputsParams::SignedIntents { signed_intents },
                ))
            }
            BoundedRecoveredSignedIntentsNarrowing::Vacant => {
                Err(FirstFinderStageErrorValidationError::EmptyUnconsumedInputsBundle)
            }
        }
    }

    /// Moves a type-validated non-empty single-use recovery payload into private boxed custody with zero runtime checks.
    #[must_use]
    pub fn from_validated(params: FirstFinderValidatedUnconsumedInputsParams) -> Self {
        let parts = match params {
            FirstFinderValidatedUnconsumedInputsParams::DeploymentIdAllocation(boxed) => {
                let inner = *boxed;
                FirstFinderStageUnconsumedInputsParts {
                    deployment_id_allocation: Some(inner.deployment_id_allocation),
                    payload_cipher_iv: inner.payload_cipher_iv,
                    issuance_secret: inner.issuance_secret,
                    mint_reissue_witness: inner.mint_reissue_witness,
                    self_grant_wrap_coins: inner.self_grant_wrap_coins,
                    piece_group_keys: inner.piece_group_keys.into_vec(),
                    encapsulated_keys: inner.encapsulated_keys.into_vec(),
                    signed_intents: inner.signed_intents.into_vec(),
                }
            }
            FirstFinderValidatedUnconsumedInputsParams::PayloadCipherIv(boxed) => {
                let inner = *boxed;
                FirstFinderStageUnconsumedInputsParts {
                    deployment_id_allocation: None,
                    payload_cipher_iv: Some(inner.payload_cipher_iv),
                    issuance_secret: inner.issuance_secret,
                    mint_reissue_witness: inner.mint_reissue_witness,
                    self_grant_wrap_coins: inner.self_grant_wrap_coins,
                    piece_group_keys: inner.piece_group_keys.into_vec(),
                    encapsulated_keys: inner.encapsulated_keys.into_vec(),
                    signed_intents: inner.signed_intents.into_vec(),
                }
            }
            FirstFinderValidatedUnconsumedInputsParams::IssuanceSecret(boxed) => {
                let inner = *boxed;
                FirstFinderStageUnconsumedInputsParts {
                    deployment_id_allocation: None,
                    payload_cipher_iv: None,
                    issuance_secret: Some(inner.issuance_secret),
                    mint_reissue_witness: inner.mint_reissue_witness,
                    self_grant_wrap_coins: inner.self_grant_wrap_coins,
                    piece_group_keys: inner.piece_group_keys.into_vec(),
                    encapsulated_keys: inner.encapsulated_keys.into_vec(),
                    signed_intents: inner.signed_intents.into_vec(),
                }
            }
            FirstFinderValidatedUnconsumedInputsParams::MintReissueWitness(boxed) => {
                let inner = *boxed;
                FirstFinderStageUnconsumedInputsParts {
                    deployment_id_allocation: None,
                    payload_cipher_iv: None,
                    issuance_secret: None,
                    mint_reissue_witness: Some(inner.mint_reissue_witness),
                    self_grant_wrap_coins: inner.self_grant_wrap_coins,
                    piece_group_keys: inner.piece_group_keys.into_vec(),
                    encapsulated_keys: inner.encapsulated_keys.into_vec(),
                    signed_intents: inner.signed_intents.into_vec(),
                }
            }
            FirstFinderValidatedUnconsumedInputsParams::SelfGrantWrapCoins(boxed) => {
                let inner = *boxed;
                FirstFinderStageUnconsumedInputsParts {
                    deployment_id_allocation: None,
                    payload_cipher_iv: None,
                    issuance_secret: None,
                    mint_reissue_witness: None,
                    self_grant_wrap_coins: Some(inner.self_grant_wrap_coins),
                    piece_group_keys: inner.piece_group_keys.into_vec(),
                    encapsulated_keys: inner.encapsulated_keys.into_vec(),
                    signed_intents: inner.signed_intents.into_vec(),
                }
            }
            FirstFinderValidatedUnconsumedInputsParams::PieceGroupKeys {
                piece_group_keys,
                encapsulated_keys,
                signed_intents,
            } => FirstFinderStageUnconsumedInputsParts {
                deployment_id_allocation: None,
                payload_cipher_iv: None,
                issuance_secret: None,
                mint_reissue_witness: None,
                self_grant_wrap_coins: None,
                piece_group_keys: piece_group_keys.into_vec(),
                encapsulated_keys: encapsulated_keys.into_vec(),
                signed_intents: signed_intents.into_vec(),
            },
            FirstFinderValidatedUnconsumedInputsParams::EncapsulatedKeys {
                encapsulated_keys,
                signed_intents,
            } => FirstFinderStageUnconsumedInputsParts {
                deployment_id_allocation: None,
                payload_cipher_iv: None,
                issuance_secret: None,
                mint_reissue_witness: None,
                self_grant_wrap_coins: None,
                piece_group_keys: Vec::new(),
                encapsulated_keys: encapsulated_keys.into_vec(),
                signed_intents: signed_intents.into_vec(),
            },
            FirstFinderValidatedUnconsumedInputsParams::SignedIntents { signed_intents } => {
                FirstFinderStageUnconsumedInputsParts {
                    deployment_id_allocation: None,
                    payload_cipher_iv: None,
                    issuance_secret: None,
                    mint_reissue_witness: None,
                    self_grant_wrap_coins: None,
                    piece_group_keys: Vec::new(),
                    encapsulated_keys: Vec::new(),
                    signed_intents: signed_intents.into_vec(),
                }
            }
        };
        Self {
            inner: Box::new(parts),
        }
    }

    /// Projects every held slot onto its non-secret form descriptor without reading raw secret bytes.
    #[must_use]
    pub fn summary(&self) -> FirstFinderStageUnconsumedInputsSummary {
        summarize_parts(&self.inner)
    }

    /// Returns the total count of recovered single-use wrappers via explicit saturating addition.
    #[must_use]
    pub fn total_count(&self) -> usize {
        saturating_total_count(SlotPresenceCounts {
            optional_slots: [
                self.inner.deployment_id_allocation.is_some(),
                self.inner.payload_cipher_iv.is_some(),
                self.inner.issuance_secret.is_some(),
                self.inner.mint_reissue_witness.is_some(),
                self.inner.self_grant_wrap_coins.is_some(),
            ],
            collection_lengths: [
                self.inner.piece_group_keys.len(),
                self.inner.encapsulated_keys.len(),
                self.inner.signed_intents.len(),
            ],
        })
    }

    /// Consumes `self` and moves all eight recovered single-use slots out in a named record.
    #[must_use]
    pub fn into_parts(self) -> FirstFinderStageUnconsumedInputsParts {
        *self.inner
    }
}

pub(super) fn summarize_parts(
    parts: &FirstFinderStageUnconsumedInputsParts,
) -> FirstFinderStageUnconsumedInputsSummary {
    FirstFinderStageUnconsumedInputsSummary {
        deployment_id_allocation: parts
            .deployment_id_allocation
            .as_ref()
            .map(SingleUseDeploymentId::form_descriptor),
        payload_cipher_iv: parts
            .payload_cipher_iv
            .as_ref()
            .map(SingleUseWrapper::form_descriptor),
        issuance_secret: parts
            .issuance_secret
            .as_ref()
            .map(IssuanceSecretProduct::form_descriptor),
        mint_reissue_witness: parts
            .mint_reissue_witness
            .as_ref()
            .map(ReissueWitnessProduct::form_descriptor),
        self_grant_wrap_coins: parts
            .self_grant_wrap_coins
            .as_ref()
            .map(WrapCoinsProduct::form_descriptor),
        piece_group_keys: parts
            .piece_group_keys
            .iter()
            .map(SingleUsePieceGroupKeyProduct::form_descriptor)
            .collect(),
        encapsulated_keys: parts
            .encapsulated_keys
            .iter()
            .map(SingleUseEncapsulatedKeyProduct::form_descriptor)
            .collect(),
        signed_intents: parts
            .signed_intents
            .iter()
            .map(SignedIntentProduct::form_descriptor)
            .collect(),
    }
}
