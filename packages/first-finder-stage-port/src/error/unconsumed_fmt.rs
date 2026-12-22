//! Secret-free form-descriptor-only `Debug` and `Display` implementations for [`FirstFinderStageUnconsumedInputs`] and its parameter and parts records in [`super`].

use std::fmt::{self, Debug, Display, Formatter};

use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::capsule_and_key_forms::{
    SingleUseEncapsulatedKeyProduct, SingleUsePieceGroupKeyProduct,
};
use protocol_products::credential_forms::{IssuanceSecretProduct, ReissueWitnessProduct};
use protocol_products::deployment_identity::SingleUseDeploymentId;
use protocol_products::envelope_and_pop_forms::WrapCoinsProduct;
use protocol_products::intent_and_voucher_forms::SignedIntentProduct;

use super::interface_unconsumed::{
    DeploymentIdAllocationUnconsumedInputs, FirstFinderStageUnconsumedInputs,
    FirstFinderStageUnconsumedInputsConstructorParams, FirstFinderStageUnconsumedInputsParts,
    FirstFinderValidatedUnconsumedInputsParams, IssuanceSecretUnconsumedInputs,
    MintReissueWitnessUnconsumedInputs, PayloadCipherIvUnconsumedInputs,
    SelfGrantWrapCoinsUnconsumedInputs,
};
use super::unconsumed::summarize_parts;

impl Debug for DeploymentIdAllocationUnconsumedInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeploymentIdAllocationUnconsumedInputs")
            .field(
                "deployment_id_allocation",
                &self.deployment_id_allocation.form_descriptor(),
            )
            .field(
                "payload_cipher_iv",
                &self
                    .payload_cipher_iv
                    .as_ref()
                    .map(SingleUseWrapper::form_descriptor),
            )
            .field(
                "issuance_secret",
                &self
                    .issuance_secret
                    .as_ref()
                    .map(IssuanceSecretProduct::form_descriptor),
            )
            .field(
                "mint_reissue_witness",
                &self
                    .mint_reissue_witness
                    .as_ref()
                    .map(ReissueWitnessProduct::form_descriptor),
            )
            .field(
                "self_grant_wrap_coins",
                &self
                    .self_grant_wrap_coins
                    .as_ref()
                    .map(WrapCoinsProduct::form_descriptor),
            )
            .field("piece_group_keys", &self.piece_group_keys)
            .field("encapsulated_keys", &self.encapsulated_keys)
            .field("signed_intents", &self.signed_intents)
            .finish()
    }
}

impl Debug for PayloadCipherIvUnconsumedInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("PayloadCipherIvUnconsumedInputs")
            .field(
                "payload_cipher_iv",
                &self.payload_cipher_iv.form_descriptor(),
            )
            .field(
                "issuance_secret",
                &self
                    .issuance_secret
                    .as_ref()
                    .map(IssuanceSecretProduct::form_descriptor),
            )
            .field(
                "mint_reissue_witness",
                &self
                    .mint_reissue_witness
                    .as_ref()
                    .map(ReissueWitnessProduct::form_descriptor),
            )
            .field(
                "self_grant_wrap_coins",
                &self
                    .self_grant_wrap_coins
                    .as_ref()
                    .map(WrapCoinsProduct::form_descriptor),
            )
            .field("piece_group_keys", &self.piece_group_keys)
            .field("encapsulated_keys", &self.encapsulated_keys)
            .field("signed_intents", &self.signed_intents)
            .finish()
    }
}

impl Debug for IssuanceSecretUnconsumedInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuanceSecretUnconsumedInputs")
            .field("issuance_secret", &self.issuance_secret.form_descriptor())
            .field(
                "mint_reissue_witness",
                &self
                    .mint_reissue_witness
                    .as_ref()
                    .map(ReissueWitnessProduct::form_descriptor),
            )
            .field(
                "self_grant_wrap_coins",
                &self
                    .self_grant_wrap_coins
                    .as_ref()
                    .map(WrapCoinsProduct::form_descriptor),
            )
            .field("piece_group_keys", &self.piece_group_keys)
            .field("encapsulated_keys", &self.encapsulated_keys)
            .field("signed_intents", &self.signed_intents)
            .finish()
    }
}

impl Debug for MintReissueWitnessUnconsumedInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("MintReissueWitnessUnconsumedInputs")
            .field(
                "mint_reissue_witness",
                &self.mint_reissue_witness.form_descriptor(),
            )
            .field(
                "self_grant_wrap_coins",
                &self
                    .self_grant_wrap_coins
                    .as_ref()
                    .map(WrapCoinsProduct::form_descriptor),
            )
            .field("piece_group_keys", &self.piece_group_keys)
            .field("encapsulated_keys", &self.encapsulated_keys)
            .field("signed_intents", &self.signed_intents)
            .finish()
    }
}

impl Debug for SelfGrantWrapCoinsUnconsumedInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SelfGrantWrapCoinsUnconsumedInputs")
            .field(
                "self_grant_wrap_coins",
                &self.self_grant_wrap_coins.form_descriptor(),
            )
            .field("piece_group_keys", &self.piece_group_keys)
            .field("encapsulated_keys", &self.encapsulated_keys)
            .field("signed_intents", &self.signed_intents)
            .finish()
    }
}

impl Debug for FirstFinderValidatedUnconsumedInputsParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::DeploymentIdAllocation(boxed) => f
                .debug_tuple("DeploymentIdAllocation")
                .field(boxed)
                .finish(),
            Self::PayloadCipherIv(boxed) => f.debug_tuple("PayloadCipherIv").field(boxed).finish(),
            Self::IssuanceSecret(boxed) => f.debug_tuple("IssuanceSecret").field(boxed).finish(),
            Self::MintReissueWitness(boxed) => {
                f.debug_tuple("MintReissueWitness").field(boxed).finish()
            }
            Self::SelfGrantWrapCoins(boxed) => {
                f.debug_tuple("SelfGrantWrapCoins").field(boxed).finish()
            }
            Self::PieceGroupKeys {
                piece_group_keys,
                encapsulated_keys,
                signed_intents,
            } => f
                .debug_struct("PieceGroupKeys")
                .field("piece_group_keys", piece_group_keys)
                .field("encapsulated_keys", encapsulated_keys)
                .field("signed_intents", signed_intents)
                .finish(),
            Self::EncapsulatedKeys {
                encapsulated_keys,
                signed_intents,
            } => f
                .debug_struct("EncapsulatedKeys")
                .field("encapsulated_keys", encapsulated_keys)
                .field("signed_intents", signed_intents)
                .finish(),
            Self::SignedIntents { signed_intents } => f
                .debug_struct("SignedIntents")
                .field("signed_intents", signed_intents)
                .finish(),
        }
    }
}

impl Debug for FirstFinderStageUnconsumedInputsConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("FirstFinderStageUnconsumedInputsConstructorParams")
            .field(
                "deployment_id_allocation",
                &self
                    .deployment_id_allocation
                    .as_ref()
                    .map(SingleUseDeploymentId::form_descriptor),
            )
            .field(
                "payload_cipher_iv",
                &self
                    .payload_cipher_iv
                    .as_ref()
                    .map(SingleUseWrapper::form_descriptor),
            )
            .field(
                "issuance_secret",
                &self
                    .issuance_secret
                    .as_ref()
                    .map(IssuanceSecretProduct::form_descriptor),
            )
            .field(
                "mint_reissue_witness",
                &self
                    .mint_reissue_witness
                    .as_ref()
                    .map(ReissueWitnessProduct::form_descriptor),
            )
            .field(
                "self_grant_wrap_coins",
                &self
                    .self_grant_wrap_coins
                    .as_ref()
                    .map(WrapCoinsProduct::form_descriptor),
            )
            .field(
                "piece_group_keys",
                &self
                    .piece_group_keys
                    .iter()
                    .map(SingleUsePieceGroupKeyProduct::form_descriptor)
                    .collect::<Vec<_>>(),
            )
            .field(
                "encapsulated_keys",
                &self
                    .encapsulated_keys
                    .iter()
                    .map(SingleUseEncapsulatedKeyProduct::form_descriptor)
                    .collect::<Vec<_>>(),
            )
            .field(
                "signed_intents",
                &self
                    .signed_intents
                    .iter()
                    .map(SignedIntentProduct::form_descriptor)
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl Debug for FirstFinderStageUnconsumedInputsParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("FirstFinderStageUnconsumedInputsParts")
            .field("summary", &summarize_parts(self))
            .finish()
    }
}

impl Debug for FirstFinderStageUnconsumedInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("FirstFinderStageUnconsumedInputs")
            .field("summary", &self.summary())
            .finish()
    }
}

impl Display for FirstFinderStageUnconsumedInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let summary = self.summary();
        write!(
            f,
            "unconsumed_inputs(total_count={}, summary={summary:?})",
            summary.total_count()
        )
    }
}
