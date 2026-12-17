//! Reusable `test-support` owned-object `Overrides` structs and `build_*` builders for [`super`] addressing, execution-context, operation-parameter, slot-input, and payload types.

use boundary_wrappers::idempotency_primitives::{
    InputFingerprint, InputFingerprintConstructorParamsOverrides, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParamsOverrides, build_input_fingerprint,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{
    CredentialForm, MAX_C12_MP_MINT_WITNESS_ENCODED_BYTES,
    MAX_C12_MP_TRANSFER_WITNESS_ENCODED_BYTES, ParameterSetFormDescriptor, ParameterSetProduct,
    ParameterSetProductConstructorParamsOverrides, ReissueWitnessFormDescriptor,
    ReissueWitnessProduct, ReissueWitnessProductConstructorParamsOverrides,
    build_parameter_set_product, build_reissue_witness_product,
};
use protocol_products::delivery_statements::{
    DeliveryProofConstructorParamsOverrides, DeliveryProofFormDescriptor, DeliveryProofProduct,
    DeliveryPurpose, DeliveryStatementCommonContextOverrides,
    DeliveryStatementConstructorParamsOverrides, DeliveryStatementFormDescriptor,
    DeliveryStatementProduct, DeliveryStatementView, UnchainedLnp22StatementViewOverrides,
    VerifierForm, build_delivery_proof_product, build_delivery_statement_common_context,
    build_delivery_statement_product, build_unchained_lnp22_statement_view,
};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, build_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    ELGAMAL_SECRET_KEY_ENCODED_BYTES, EnvelopeSecretKeyFormDescriptor, EnvelopeSecretKeyProduct,
    MAX_ALTERNATIVE_D_SECRET_KEY_ENCODED_BYTES, MAX_MLWE_SECRET_KEY_ENCODED_BYTES,
    MAX_MLWE_WRAP_COINS_ENCODED_BYTES, ML_KEM_1024_P384_PAIRWISE_SECRET_KEY_ENCODED_BYTES,
    ML_KEM_1024_PAIRWISE_SECRET_KEY_ENCODED_BYTES, WrapCoinsFormDescriptor, WrapCoinsProduct,
    WrapCoinsProductConstructorParamsOverrides, build_wrap_coins_product,
};

use crate::declaration::{
    DeliveryProofIntervalSlotForms, DeliveryProofIntervalSlotFormsOverrides,
    DeliveryProofOperationKind, DeliveryProofStagePlanParams,
    DeliveryProofStagePlanParamsOverrides, build_delivery_proof_interval_slot_forms,
    build_delivery_proof_stage_plan_params,
};

use super::interface::{
    DeliveryProofAddressingForms, DeliveryProofExecutionContext, ProveMintInput, ProveMintParams,
    ProveMintPayload, ProveTransferInput, ProveTransferParams, ProveTransferPayload,
    VerifyDeliveryInput, VerifyDeliveryParams, VerifyDeliveryPayload,
};

pub(super) fn build_default_chain_pq_lnp22_statement(
    purpose: DeliveryPurpose,
) -> DeliveryStatementProduct {
    let contract = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: None,
    });
    let common = build_delivery_statement_common_context(DeliveryStatementCommonContextOverrides {
        purpose: Some(purpose),
        entitlement_contract: Some(contract),
        ..DeliveryStatementCommonContextOverrides::default()
    });
    let view = DeliveryStatementView::UnchainedLnp22Cat5RegimeBAsset(
        build_unchained_lnp22_statement_view(UnchainedLnp22StatementViewOverrides {
            verifier_form: Some(VerifierForm::Lnp22VeCat5RegimeB),
            common: Some(common),
            ..UnchainedLnp22StatementViewOverrides::default()
        }),
    );
    build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
        form_descriptor: Some(DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset),
        view: Some(view),
    })
}

/// Optional field overrides for [`build_delivery_proof_addressing_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofAddressingFormsOverrides {
    /// Optional replacement [`PrincipalIdFormDescriptor`].
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement [`EntitlementIdFormDescriptor`].
    pub entitlement_form: Option<EntitlementIdFormDescriptor>,
    /// Optional replacement [`DeliveryProofIntervalSlotForms`].
    pub interval_forms: Option<DeliveryProofIntervalSlotForms>,
}

/// Builds a valid [`DeliveryProofAddressingForms`] defaulting to `ChainPq` `(ProtocolBytes64, ProtocolBytes64)` and `Mint` `(GenesisZero, GenesisZero)` intervals.
#[must_use]
pub fn build_delivery_proof_addressing_forms(
    overrides: DeliveryProofAddressingFormsOverrides,
) -> DeliveryProofAddressingForms {
    let principal_form = overrides
        .principal_form
        .unwrap_or(PrincipalIdFormDescriptor::ProtocolBytes64);
    let entitlement_form = overrides.entitlement_form.unwrap_or(match principal_form {
        PrincipalIdFormDescriptor::EvmBytes20 => EntitlementIdFormDescriptor::EvmUint256,
        PrincipalIdFormDescriptor::ProtocolBytes64 => EntitlementIdFormDescriptor::ProtocolBytes64,
    });
    let interval_forms = overrides.interval_forms.unwrap_or_else(|| {
        build_delivery_proof_interval_slot_forms(DeliveryProofIntervalSlotFormsOverrides::default())
    });
    DeliveryProofAddressingForms {
        principal_form,
        entitlement_form,
        interval_forms,
    }
}

/// Optional field overrides for [`build_delivery_proof_execution_context`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofExecutionContextOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement `input_fingerprint` (`Some(None)` overrides to `None`).
    pub input_fingerprint: Option<Option<InputFingerprint>>,
}

/// Builds a valid [`DeliveryProofExecutionContext`] with a populated stage idempotency key and secret-safe input fingerprint.
#[must_use]
pub fn build_delivery_proof_execution_context(
    overrides: DeliveryProofExecutionContextOverrides,
) -> DeliveryProofExecutionContext {
    DeliveryProofExecutionContext {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        input_fingerprint: overrides.input_fingerprint.unwrap_or_else(|| {
            Some(build_input_fingerprint(
                InputFingerprintConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_prove_mint_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProveMintParamsOverrides {
    /// Optional replacement [`DeliveryProofStagePlanParams`].
    pub plan_params: Option<DeliveryProofStagePlanParams>,
}

/// Builds a valid [`ProveMintParams`] defaulting to `ProveMint` / `Mint` / `Lnp22VeCat5RegimeB` / `C12MpCat5Asset` / `ChainPq`.
#[must_use]
pub fn build_prove_mint_params(overrides: ProveMintParamsOverrides) -> ProveMintParams {
    ProveMintParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_delivery_proof_stage_plan_params(DeliveryProofStagePlanParamsOverrides {
                operation: Some(DeliveryProofOperationKind::ProveMint),
                purpose: Some(DeliveryPurpose::Mint),
                verifier_form: Some(VerifierForm::Lnp22VeCat5RegimeB),
                credential_form: Some(CredentialForm::C12MpCat5Asset),
                chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
            })
        }),
    }
}

/// Optional field overrides for [`build_prove_transfer_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProveTransferParamsOverrides {
    /// Optional replacement [`DeliveryProofStagePlanParams`].
    pub plan_params: Option<DeliveryProofStagePlanParams>,
}

/// Builds a valid [`ProveTransferParams`] defaulting to `ProveTransfer` / `Resale` / `Lnp22VeCat5RegimeB` / `C12MpCat5Asset` / `ChainPq`.
#[must_use]
pub fn build_prove_transfer_params(overrides: ProveTransferParamsOverrides) -> ProveTransferParams {
    ProveTransferParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_delivery_proof_stage_plan_params(DeliveryProofStagePlanParamsOverrides {
                operation: Some(DeliveryProofOperationKind::ProveTransfer),
                purpose: Some(DeliveryPurpose::Resale),
                verifier_form: Some(VerifierForm::Lnp22VeCat5RegimeB),
                credential_form: Some(CredentialForm::C12MpCat5Asset),
                chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
            })
        }),
    }
}

/// Optional field overrides for [`build_verify_delivery_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifyDeliveryParamsOverrides {
    /// Optional replacement [`DeliveryProofStagePlanParams`].
    pub plan_params: Option<DeliveryProofStagePlanParams>,
}

/// Builds a valid [`VerifyDeliveryParams`] defaulting to `Verify` / `Mint` / `Lnp22VeCat5RegimeB` / `C12MpCat5Asset` / `ChainPq`.
#[must_use]
pub fn build_verify_delivery_params(
    overrides: VerifyDeliveryParamsOverrides,
) -> VerifyDeliveryParams {
    VerifyDeliveryParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_delivery_proof_stage_plan_params(DeliveryProofStagePlanParamsOverrides {
                operation: Some(DeliveryProofOperationKind::Verify),
                purpose: Some(DeliveryPurpose::Mint),
                verifier_form: Some(VerifierForm::Lnp22VeCat5RegimeB),
                credential_form: Some(CredentialForm::C12MpCat5Asset),
                chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
            })
        }),
    }
}

pub(super) const DEFAULT_MINT_WITNESS_SINGLE_USE_DESCRIPTOR: SingleUseFormDescriptor =
    SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::ProtocolWitness {
            declared_byte_length: MAX_C12_MP_MINT_WITNESS_ENCODED_BYTES,
        },
    };

pub(super) const DEFAULT_TRANSFER_WITNESS_SINGLE_USE_DESCRIPTOR: SingleUseFormDescriptor =
    SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::ProtocolWitness {
            declared_byte_length: MAX_C12_MP_TRANSFER_WITNESS_ENCODED_BYTES,
        },
    };

pub(super) const DEFAULT_WRAP_COINS_SINGLE_USE_DESCRIPTOR: SingleUseFormDescriptor =
    SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::ProtocolWitness {
            declared_byte_length: MAX_MLWE_WRAP_COINS_ENCODED_BYTES,
        },
    };

const fn default_secret_descriptor_for_secret_key_form(
    form: EnvelopeSecretKeyFormDescriptor,
) -> SecretFormDescriptor {
    match form {
        EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient
        | EnvelopeSecretKeyFormDescriptor::ModuleLweCat3Recipient => {
            SecretFormDescriptor::RecipientEnvelopeSecret {
                declared_byte_length: MAX_MLWE_SECRET_KEY_ENCODED_BYTES,
            }
        }
        EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient
        | EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient => {
            SecretFormDescriptor::RecipientEnvelopeSecret {
                declared_byte_length: ELGAMAL_SECRET_KEY_ENCODED_BYTES,
            }
        }
        EnvelopeSecretKeyFormDescriptor::AlternativeDDualRecipient => {
            SecretFormDescriptor::RecipientEnvelopeSecret {
                declared_byte_length: MAX_ALTERNATIVE_D_SECRET_KEY_ENCODED_BYTES,
            }
        }
        EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral => {
            SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: ML_KEM_1024_PAIRWISE_SECRET_KEY_ENCODED_BYTES,
            }
        }
        EnvelopeSecretKeyFormDescriptor::MlKem1024P384PairwiseEphemeral => {
            SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: ML_KEM_1024_P384_PAIRWISE_SECRET_KEY_ENCODED_BYTES,
            }
        }
    }
}

/// Optional field overrides for [`build_prove_mint_input`].
#[derive(Default)]
pub struct ProveMintInputOverrides {
    /// Optional replacement [`ParameterSetProduct`].
    pub parameter_set: Option<ParameterSetProduct>,
    /// Optional replacement [`DeliveryStatementProduct`].
    pub statement: Option<DeliveryStatementProduct>,
    /// Optional replacement [`DeliveryProofAddressingForms`].
    pub addressing_forms: Option<DeliveryProofAddressingForms>,
    /// Optional replacement move-only mint [`ReissueWitnessProduct`].
    pub witness: Option<ReissueWitnessProduct>,
    /// Optional replacement `witness_single_use_descriptor` (`Some(None)` overrides to `None`).
    pub witness_single_use_descriptor: Option<Option<SingleUseFormDescriptor>>,
    /// Optional replacement move-only [`WrapCoinsProduct`].
    pub wrap_coins: Option<WrapCoinsProduct>,
    /// Optional replacement `wrap_coins_single_use_descriptor` (`Some(None)` overrides to `None`).
    pub wrap_coins_single_use_descriptor: Option<Option<SingleUseFormDescriptor>>,
}

/// Builds a valid move-only [`ProveMintInput`] defaulting to an `Lnp22VeCat5` `Mint` stage on `ChainPq`.
#[must_use]
pub fn build_prove_mint_input(overrides: ProveMintInputOverrides) -> ProveMintInput {
    ProveMintInput {
        parameter_set: overrides.parameter_set.unwrap_or_else(|| {
            build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
                form_descriptor: Some(ParameterSetFormDescriptor::C12MpCat5Asset),
                view: None,
            })
        }),
        statement: overrides
            .statement
            .unwrap_or_else(|| build_default_chain_pq_lnp22_statement(DeliveryPurpose::Mint)),
        addressing_forms: overrides.addressing_forms.unwrap_or_else(|| {
            build_delivery_proof_addressing_forms(DeliveryProofAddressingFormsOverrides::default())
        }),
        witness: overrides.witness.unwrap_or_else(|| {
            build_reissue_witness_product(ReissueWitnessProductConstructorParamsOverrides {
                form_descriptor: Some(ReissueWitnessFormDescriptor::C12MpCat5AssetMint),
                view: None,
            })
        }),
        witness_single_use_descriptor: overrides
            .witness_single_use_descriptor
            .unwrap_or(Some(DEFAULT_MINT_WITNESS_SINGLE_USE_DESCRIPTOR)),
        wrap_coins: overrides.wrap_coins.unwrap_or_else(|| {
            build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
                view: None,
            })
        }),
        wrap_coins_single_use_descriptor: overrides
            .wrap_coins_single_use_descriptor
            .unwrap_or(Some(DEFAULT_WRAP_COINS_SINGLE_USE_DESCRIPTOR)),
    }
}

/// Optional field overrides for [`build_prove_mint_payload`].
#[derive(Default)]
pub struct ProveMintPayloadOverrides {
    /// Optional replacement [`DeliveryProofExecutionContext`].
    pub context: Option<DeliveryProofExecutionContext>,
    /// Optional replacement move-only [`ProveMintInput`].
    pub input: Option<ProveMintInput>,
}

/// Builds a valid move-only [`ProveMintPayload`].
#[must_use]
pub fn build_prove_mint_payload(overrides: ProveMintPayloadOverrides) -> ProveMintPayload {
    ProveMintPayload {
        context:
            overrides.context.unwrap_or_else(|| {
                build_delivery_proof_execution_context(
                    DeliveryProofExecutionContextOverrides::default(),
                )
            }),
        input: overrides
            .input
            .unwrap_or_else(|| build_prove_mint_input(ProveMintInputOverrides::default())),
    }
}

/// Optional field overrides for [`build_prove_transfer_input`].
#[derive(Default)]
pub struct ProveTransferInputOverrides {
    /// Optional replacement [`ParameterSetProduct`].
    pub parameter_set: Option<ParameterSetProduct>,
    /// Optional replacement [`DeliveryStatementProduct`].
    pub statement: Option<DeliveryStatementProduct>,
    /// Optional replacement [`DeliveryProofAddressingForms`].
    pub addressing_forms: Option<DeliveryProofAddressingForms>,
    /// Optional replacement move-only transfer [`ReissueWitnessProduct`].
    pub witness: Option<ReissueWitnessProduct>,
    /// Optional replacement `witness_single_use_descriptor` (`Some(None)` overrides to `None`).
    pub witness_single_use_descriptor: Option<Option<SingleUseFormDescriptor>>,
    /// Optional replacement move-only [`WrapCoinsProduct`].
    pub wrap_coins: Option<WrapCoinsProduct>,
    /// Optional replacement `wrap_coins_single_use_descriptor` (`Some(None)` overrides to `None`).
    pub wrap_coins_single_use_descriptor: Option<Option<SingleUseFormDescriptor>>,
    /// Optional replacement `author_envelope_secret_key` (`Some(None)` overrides to `None`).
    pub author_envelope_secret_key: Option<Option<EnvelopeSecretKeyProduct>>,
    /// Optional replacement `author_secret_descriptor` (`Some(None)` overrides to `None`).
    pub author_secret_descriptor: Option<Option<SecretFormDescriptor>>,
}

/// Builds a valid move-only [`ProveTransferInput`] defaulting to an unchained `Lnp22VeCat5` `Resale` stage on `ChainPq`.
#[must_use]
pub fn build_prove_transfer_input(overrides: ProveTransferInputOverrides) -> ProveTransferInput {
    let author_envelope_secret_key = overrides.author_envelope_secret_key.unwrap_or(None);
    let author_secret_descriptor = overrides.author_secret_descriptor.unwrap_or_else(|| {
        author_envelope_secret_key.as_ref().map(|secret_key| {
            default_secret_descriptor_for_secret_key_form(secret_key.form_descriptor())
        })
    });
    ProveTransferInput {
        parameter_set: overrides.parameter_set.unwrap_or_else(|| {
            build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
                form_descriptor: Some(ParameterSetFormDescriptor::C12MpCat5Asset),
                view: None,
            })
        }),
        statement: overrides
            .statement
            .unwrap_or_else(|| build_default_chain_pq_lnp22_statement(DeliveryPurpose::Resale)),
        addressing_forms: overrides.addressing_forms.unwrap_or_else(|| {
            build_delivery_proof_addressing_forms(DeliveryProofAddressingFormsOverrides {
                interval_forms: Some(build_delivery_proof_interval_slot_forms(
                    DeliveryProofIntervalSlotFormsOverrides {
                        old_interval_form: Some(IntervalIndexFormDescriptor::UnconstrainedU64),
                        new_interval_form: Some(IntervalIndexFormDescriptor::PostGenesisPositive),
                    },
                )),
                ..DeliveryProofAddressingFormsOverrides::default()
            })
        }),
        witness: overrides.witness.unwrap_or_else(|| {
            build_reissue_witness_product(ReissueWitnessProductConstructorParamsOverrides {
                form_descriptor: Some(ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer),
                view: None,
            })
        }),
        witness_single_use_descriptor: overrides
            .witness_single_use_descriptor
            .unwrap_or(Some(DEFAULT_TRANSFER_WITNESS_SINGLE_USE_DESCRIPTOR)),
        wrap_coins: overrides.wrap_coins.unwrap_or_else(|| {
            build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
                view: None,
            })
        }),
        wrap_coins_single_use_descriptor: overrides
            .wrap_coins_single_use_descriptor
            .unwrap_or(Some(DEFAULT_WRAP_COINS_SINGLE_USE_DESCRIPTOR)),
        author_envelope_secret_key,
        author_secret_descriptor,
    }
}

/// Optional field overrides for [`build_prove_transfer_payload`].
#[derive(Default)]
pub struct ProveTransferPayloadOverrides {
    /// Optional replacement [`DeliveryProofExecutionContext`].
    pub context: Option<DeliveryProofExecutionContext>,
    /// Optional replacement move-only [`ProveTransferInput`].
    pub input: Option<ProveTransferInput>,
}

/// Builds a valid move-only [`ProveTransferPayload`].
#[must_use]
pub fn build_prove_transfer_payload(
    overrides: ProveTransferPayloadOverrides,
) -> ProveTransferPayload {
    ProveTransferPayload {
        context:
            overrides.context.unwrap_or_else(|| {
                build_delivery_proof_execution_context(
                    DeliveryProofExecutionContextOverrides::default(),
                )
            }),
        input: overrides
            .input
            .unwrap_or_else(|| build_prove_transfer_input(ProveTransferInputOverrides::default())),
    }
}

/// Optional field overrides for [`build_verify_delivery_input`].
#[derive(Clone, Default, PartialEq, Eq, Hash)]
pub struct VerifyDeliveryInputOverrides {
    /// Optional replacement [`ParameterSetProduct`].
    pub parameter_set: Option<ParameterSetProduct>,
    /// Optional replacement [`DeliveryStatementProduct`].
    pub statement: Option<DeliveryStatementProduct>,
    /// Optional replacement [`DeliveryProofAddressingForms`].
    pub addressing_forms: Option<DeliveryProofAddressingForms>,
    /// Optional replacement [`DeliveryProofProduct`].
    pub proof: Option<DeliveryProofProduct>,
}

/// Builds a valid [`VerifyDeliveryInput`] defaulting to an `Lnp22VeCat5` `Mint` verification stage on `ChainPq`.
#[must_use]
pub fn build_verify_delivery_input(overrides: VerifyDeliveryInputOverrides) -> VerifyDeliveryInput {
    VerifyDeliveryInput {
        parameter_set: overrides.parameter_set.unwrap_or_else(|| {
            build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
                form_descriptor: Some(ParameterSetFormDescriptor::C12MpCat5Asset),
                view: None,
            })
        }),
        statement: overrides
            .statement
            .unwrap_or_else(|| build_default_chain_pq_lnp22_statement(DeliveryPurpose::Mint)),
        addressing_forms: overrides.addressing_forms.unwrap_or_else(|| {
            build_delivery_proof_addressing_forms(DeliveryProofAddressingFormsOverrides::default())
        }),
        proof: overrides.proof.unwrap_or_else(|| {
            build_delivery_proof_product(DeliveryProofConstructorParamsOverrides {
                form_descriptor: Some(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB),
                view: None,
            })
        }),
    }
}

/// Optional field overrides for [`build_verify_delivery_payload`].
#[derive(Clone, Default, PartialEq, Eq, Hash)]
pub struct VerifyDeliveryPayloadOverrides {
    /// Optional replacement [`DeliveryProofExecutionContext`].
    pub context: Option<DeliveryProofExecutionContext>,
    /// Optional replacement [`VerifyDeliveryInput`].
    pub input: Option<VerifyDeliveryInput>,
}

/// Builds a valid [`VerifyDeliveryPayload`].
#[must_use]
pub fn build_verify_delivery_payload(
    overrides: VerifyDeliveryPayloadOverrides,
) -> VerifyDeliveryPayload {
    VerifyDeliveryPayload {
        context:
            overrides.context.unwrap_or_else(|| {
                build_delivery_proof_execution_context(
                    DeliveryProofExecutionContextOverrides::default(),
                )
            }),
        input: overrides.input.unwrap_or_else(|| {
            build_verify_delivery_input(VerifyDeliveryInputOverrides::default())
        }),
    }
}
