//! Reusable `test-support` `Option`-override builders for [`super`] delivery-settlement and recipient-PoP statement-transcript boundary parameter, input, payload, summary, and output structs.

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementCommonContextOverrides, CompatibilityStatementConstructorParamsOverrides,
    CompatibilityStatementFormDescriptor, CompatibilityStatementProduct,
    CompatibilityStatementView, PairingCompatibilityStatementViewOverrides,
    SuiteChainFormsIdentifier, build_compatibility_statement_common_context,
    build_compatibility_statement_product, build_pairing_compatibility_statement_view,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};
use protocol_products::delivery_statements::{
    ChainedSchnorrMintStatementViewOverrides, DeliveryPurpose,
    DeliveryStatementCommonContextOverrides, DeliveryStatementConstructorParamsOverrides,
    DeliveryStatementFormDescriptor, DeliveryStatementProduct, DeliveryStatementVersion,
    DeliveryStatementView, VerifierForm, build_chained_schnorr_mint_statement_view,
    build_delivery_statement_common_context, build_delivery_statement_product,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteId, CompatibilitySuiteIdConstructorParamsOverrides, EntitlementId,
    IntervalIndex, IntervalIndexConstructorParamsOverrides, IntervalIndexFormDescriptor,
    ParameterSetDigest, ParameterSetDigestConstructorParamsOverrides, PrincipalId,
    PrincipalIdFormDescriptor, build_compatibility_suite_id, build_interval_index,
    build_parameter_set_digest,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
    PopStatementProduct, PopStatementProductConstructorParamsOverrides, PopStatementView,
    SchnorrBls12_381PopStatementViewOverrides, build_pop_statement_product,
    build_schnorr_bls12_381_pop_statement_view,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, build_caip2_chain_id,
};
use protocol_products::key_commitment::{
    PqKeyCommitment, PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor,
    build_pq_key_commitment,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRoot, MerkleRootConstructorParamsOverrides, build_merkle_root,
};

use crate::declaration::{
    ChainDeliveryTranscriptFormDescriptor, ChainFormsIdentifier, ChainFormsPlanParams,
    ChainPopTranscriptFormDescriptor, ChainStatementInputForms,
    ChainStatementTranscriptConstructorParamsOverrides, ChainStatementTranscriptFormDescriptor,
    ChainStatementTranscriptProduct, ChainWordLayout, DeliveryStatementInputFormsOverrides,
    RecipientPopInputFormsOverrides, build_chain_statement_transcript_product,
    build_delivery_statement_input_forms, build_recipient_pop_input_forms,
};

use super::interface_statement::{
    DeliveryStatementTranscriptInput, DeliveryStatementTranscriptSummary,
    EncodeStatementTranscriptInput, EncodeStatementTranscriptInvocationEnvelope,
    EncodeStatementTranscriptOutput, EncodeStatementTranscriptParams,
    EncodeStatementTranscriptPayload, RecipientPopTranscriptInput, RecipientPopTranscriptSummary,
    StatementTranscriptBindingSummary,
};
use super::mock::{
    DEFAULT_EVM_CHAIN_ID, default_entitlement_for_chain, default_plan_for_chain,
    default_principal_for_chain,
};

fn default_classical_evm_compatibility_statement(
    suite_id: CompatibilitySuiteId,
) -> CompatibilityStatementProduct {
    build_compatibility_statement_product(CompatibilityStatementConstructorParamsOverrides {
        form_descriptor: Some(CompatibilityStatementFormDescriptor::ClassicalPairingLaunch),
        view: Some(CompatibilityStatementView::ClassicalPairingLaunch(
            build_pairing_compatibility_statement_view(
                PairingCompatibilityStatementViewOverrides {
                    common: Some(build_compatibility_statement_common_context(
                        CompatibilityStatementCommonContextOverrides {
                            suite_id: Some(suite_id),
                            credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
                            chain_forms: Some(SuiteChainFormsIdentifier::Evm),
                            ..CompatibilityStatementCommonContextOverrides::default()
                        },
                    )),
                    pairing_collaborators: None,
                },
            ),
        )),
    })
}

/// Optional field overrides for [`build_encode_statement_transcript_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EncodeStatementTranscriptParamsOverrides {
    /// Optional replacement [`ChainFormsPlanParams`].
    pub plan_params: Option<ChainFormsPlanParams>,
    /// Optional replacement [`ChainStatementInputForms`].
    pub input_forms: Option<ChainStatementInputForms>,
    /// Optional replacement [`CompatibilityStatementFormDescriptor`].
    pub expected_compatibility_form: Option<CompatibilityStatementFormDescriptor>,
    /// Optional replacement [`ChainStatementTranscriptFormDescriptor`].
    pub expected_transcript_form: Option<ChainStatementTranscriptFormDescriptor>,
}

/// Builds valid [`EncodeStatementTranscriptParams`], aligning unspecified fields with `expected_transcript_form` or `plan_params` (`Delivery(EvmChainedSchnorr)` by default).
#[must_use]
pub fn build_encode_statement_transcript_params(
    overrides: EncodeStatementTranscriptParamsOverrides,
) -> EncodeStatementTranscriptParams {
    let default_transcript_form = match overrides.plan_params.map(|p| p.expected_chain_forms) {
        Some(ChainFormsIdentifier::Pq) => ChainStatementTranscriptFormDescriptor::Delivery(
            ChainDeliveryTranscriptFormDescriptor::PqUnchainedLnp22,
        ),
        Some(ChainFormsIdentifier::Evm) | None => ChainStatementTranscriptFormDescriptor::Delivery(
            ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr,
        ),
    };
    let expected_transcript_form = overrides
        .expected_transcript_form
        .unwrap_or(default_transcript_form);
    let chain_forms = expected_transcript_form.chain_forms_identifier();
    let (default_input_forms, default_compat_form) = match expected_transcript_form {
        ChainStatementTranscriptFormDescriptor::Delivery(delivery_form) => {
            let statement_form = match delivery_form {
                ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr => {
                    DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint
                }
                ChainDeliveryTranscriptFormDescriptor::EvmUnchainedLnp22
                | ChainDeliveryTranscriptFormDescriptor::PqUnchainedLnp22 => {
                    DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset
                }
                ChainDeliveryTranscriptFormDescriptor::EvmAlternativeDConjunctive
                | ChainDeliveryTranscriptFormDescriptor::PqAlternativeDConjunctive => {
                    DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBMint
                }
            };
            let forms =
                build_delivery_statement_input_forms(DeliveryStatementInputFormsOverrides {
                    statement_form: Some(statement_form),
                    word_layout: Some(chain_forms.word_layout()),
                    ..DeliveryStatementInputFormsOverrides::default()
                });
            let compat = forms.compatibility_statement_form;
            (ChainStatementInputForms::DeliveryStatement(forms), compat)
        }
        ChainStatementTranscriptFormDescriptor::RecipientPop(pop_transcript_form) => {
            let pop_form = match pop_transcript_form {
                ChainPopTranscriptFormDescriptor::EvmClassicalSchnorr => {
                    PopStatementFormDescriptor::SchnorrBls12_381Pop
                }
                ChainPopTranscriptFormDescriptor::EvmMlweT1ShortKey
                | ChainPopTranscriptFormDescriptor::PqMlweT1ShortKey => {
                    PopStatementFormDescriptor::MlweCat5T1ShortKeyPop
                }
                ChainPopTranscriptFormDescriptor::EvmAlternativeDDual
                | ChainPopTranscriptFormDescriptor::PqAlternativeDDual => {
                    PopStatementFormDescriptor::AlternativeDDualPop
                }
            };
            let forms = build_recipient_pop_input_forms(RecipientPopInputFormsOverrides {
                pop_form: Some(pop_form),
                word_layout: Some(chain_forms.word_layout()),
                ..RecipientPopInputFormsOverrides::default()
            });
            let compat = forms.compatibility_statement_form;
            (
                ChainStatementInputForms::RecipientPopRegistration(forms),
                compat,
            )
        }
    };
    EncodeStatementTranscriptParams {
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| default_plan_for_chain(chain_forms)),
        input_forms: overrides.input_forms.unwrap_or(default_input_forms),
        expected_compatibility_form: overrides
            .expected_compatibility_form
            .unwrap_or(default_compat_form),
        expected_transcript_form,
    }
}

/// Optional field overrides for [`build_delivery_statement_transcript_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeliveryStatementTranscriptInputOverrides {
    /// Optional replacement [`Caip2ChainId`].
    pub caip2_chain_id: Option<Caip2ChainId>,
    /// Optional replacement [`CompatibilityStatementProduct`].
    pub compatibility_statement: Option<CompatibilityStatementProduct>,
    /// Optional replacement [`DeliveryStatementProduct`].
    pub delivery_statement: Option<DeliveryStatementProduct>,
}

/// Builds a valid [`DeliveryStatementTranscriptInput`] with suite-aligned `eip155:8453` `ChainedSchnorrBls12_381AssetMint` defaults.
#[must_use]
pub fn build_delivery_statement_transcript_input(
    overrides: DeliveryStatementTranscriptInputOverrides,
) -> DeliveryStatementTranscriptInput {
    let suite_id =
        build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides::default());
    DeliveryStatementTranscriptInput {
        caip2_chain_id: overrides.caip2_chain_id.unwrap_or_else(|| {
            build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
                namespace: Some(Caip2ChainNamespace::Eip155),
                chain_id: Some(DEFAULT_EVM_CHAIN_ID),
            })
        }),
        compatibility_statement: overrides
            .compatibility_statement
            .unwrap_or_else(|| default_classical_evm_compatibility_statement(suite_id.clone())),
        delivery_statement: overrides.delivery_statement.unwrap_or_else(|| {
            build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
                form_descriptor: Some(
                    DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
                ),
                view: Some(DeliveryStatementView::ChainedSchnorrBls12_381AssetMint(
                    build_chained_schnorr_mint_statement_view(
                        ChainedSchnorrMintStatementViewOverrides {
                            common: Some(build_delivery_statement_common_context(
                                DeliveryStatementCommonContextOverrides {
                                    suite_id: Some(suite_id),
                                    chain_id: Some(DEFAULT_EVM_CHAIN_ID),
                                    ..DeliveryStatementCommonContextOverrides::default()
                                },
                            )),
                            ..ChainedSchnorrMintStatementViewOverrides::default()
                        },
                    ),
                )),
            })
        }),
    }
}

/// Optional field overrides for [`build_recipient_pop_transcript_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecipientPopTranscriptInputOverrides {
    /// Optional replacement [`Caip2ChainId`].
    pub caip2_chain_id: Option<Caip2ChainId>,
    /// Optional replacement [`CompatibilityStatementProduct`].
    pub compatibility_statement: Option<CompatibilityStatementProduct>,
    /// Optional replacement target registry contract [`PrincipalId`].
    pub registry_contract: Option<PrincipalId>,
    /// Optional replacement registrant initial `ML-DSA-87` [`PqKeyCommitment`].
    pub registrant_pq_key_commitment: Option<PqKeyCommitment>,
    /// Optional replacement [`PopStatementProduct`].
    pub pop_statement: Option<PopStatementProduct>,
}

/// Builds a valid [`RecipientPopTranscriptInput`] with suite-aligned `eip155:8453` `SchnorrBls12_381Pop` defaults and `caip2_chain_id.namespace()`-aligned `registry_contract` width.
#[must_use]
pub fn build_recipient_pop_transcript_input(
    overrides: RecipientPopTranscriptInputOverrides,
) -> RecipientPopTranscriptInput {
    let suite_id =
        build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides::default());
    let caip2_chain_id = overrides.caip2_chain_id.unwrap_or_else(|| {
        build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
            namespace: Some(Caip2ChainNamespace::Eip155),
            chain_id: Some(DEFAULT_EVM_CHAIN_ID),
        })
    });
    let chain_forms = match caip2_chain_id.namespace() {
        Caip2ChainNamespace::Eip155 => ChainFormsIdentifier::Evm,
        Caip2ChainNamespace::ChainPq => ChainFormsIdentifier::Pq,
    };
    RecipientPopTranscriptInput {
        caip2_chain_id,
        compatibility_statement: overrides
            .compatibility_statement
            .unwrap_or_else(|| default_classical_evm_compatibility_statement(suite_id.clone())),
        registry_contract: overrides
            .registry_contract
            .unwrap_or_else(|| default_principal_for_chain(chain_forms, 0x45)),
        registrant_pq_key_commitment: overrides.registrant_pq_key_commitment.unwrap_or_else(|| {
            build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
                form_descriptor: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
                view: None,
            })
        }),
        pop_statement: overrides.pop_statement.unwrap_or_else(|| {
            build_pop_statement_product(PopStatementProductConstructorParamsOverrides {
                form_descriptor: Some(PopStatementFormDescriptor::SchnorrBls12_381Pop),
                view: Some(PopStatementView::SchnorrBls12_381Pop(
                    build_schnorr_bls12_381_pop_statement_view(
                        SchnorrBls12_381PopStatementViewOverrides {
                            suite_id: Some(suite_id),
                            recipient_principal: Some(default_principal_for_chain(
                                chain_forms,
                                0x46,
                            )),
                            ..SchnorrBls12_381PopStatementViewOverrides::default()
                        },
                    ),
                )),
            })
        }),
    }
}

/// Optional field overrides for [`build_encode_statement_transcript_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EncodeStatementTranscriptPayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`EncodeStatementTranscriptInvocationEnvelope`].
    pub envelope: Option<EncodeStatementTranscriptInvocationEnvelope>,
}

/// Builds a valid [`EncodeStatementTranscriptPayload`] defaulting to `Fresh(DeliverySettlement(...))`.
#[must_use]
pub fn build_encode_statement_transcript_payload(
    overrides: EncodeStatementTranscriptPayloadOverrides,
) -> EncodeStatementTranscriptPayload {
    EncodeStatementTranscriptPayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        envelope: overrides.envelope.unwrap_or_else(|| {
            EncodeStatementTranscriptInvocationEnvelope::Fresh(
                EncodeStatementTranscriptInput::DeliverySettlement(
                    build_delivery_statement_transcript_input(
                        DeliveryStatementTranscriptInputOverrides::default(),
                    ),
                ),
            )
        }),
    }
}

/// Optional field overrides for [`build_delivery_statement_transcript_summary`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeliveryStatementTranscriptSummaryOverrides {
    /// Optional replacement [`CompatibilitySuiteId`].
    pub suite_id: Option<CompatibilitySuiteId>,
    /// Optional replacement [`AlgebraicCapabilityChoice`].
    pub capability_choice: Option<AlgebraicCapabilityChoice>,
    /// Optional replacement [`CredentialForm`].
    pub credential_form: Option<CredentialForm>,
    /// Optional replacement [`IdentityScope`].
    pub identity_scope: Option<IdentityScope>,
    /// Optional replacement [`VerifierForm`].
    pub verifier_form: Option<VerifierForm>,
    /// Optional replacement [`DeliveryStatementVersion`].
    pub statement_version: Option<DeliveryStatementVersion>,
    /// Optional replacement [`DeliveryPurpose`].
    pub purpose: Option<DeliveryPurpose>,
    /// Optional replacement [`CommitmentSchemeId`].
    pub asset_root_scheme: Option<CommitmentSchemeId>,
    /// Optional replacement [`MerkleRoot`].
    pub asset_root: Option<MerkleRoot>,
    /// Optional replacement [`ParameterSetDigest`].
    pub parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional replacement source [`EntitlementId`].
    pub source_entitlement: Option<EntitlementId>,
    /// Optional replacement target [`EntitlementId`].
    pub target_entitlement: Option<EntitlementId>,
    /// Optional replacement prior [`IntervalIndex`].
    pub old_interval: Option<IntervalIndex>,
    /// Optional replacement next [`IntervalIndex`].
    pub new_interval: Option<IntervalIndex>,
    /// Optional replacement author [`PrincipalId`].
    pub author_principal: Option<PrincipalId>,
    /// Optional replacement recipient [`PrincipalId`].
    pub recipient_principal: Option<PrincipalId>,
}

/// Builds a valid [`DeliveryStatementTranscriptSummary`] aligned with `EvmChainedSchnorr` `Mint` defaults.
#[must_use]
pub fn build_delivery_statement_transcript_summary(
    overrides: DeliveryStatementTranscriptSummaryOverrides,
) -> DeliveryStatementTranscriptSummary {
    let credential_form = overrides
        .credential_form
        .unwrap_or(CredentialForm::BonehBoyenBls12_381Asset);
    let verifier_form = overrides
        .verifier_form
        .unwrap_or(VerifierForm::SchnorrG2Direct);
    let chain_forms =
        overrides
            .author_principal
            .as_ref()
            .map_or(ChainFormsIdentifier::Evm, |principal| {
                match principal.form_descriptor() {
                    PrincipalIdFormDescriptor::EvmBytes20 => ChainFormsIdentifier::Evm,
                    PrincipalIdFormDescriptor::ProtocolBytes64 => ChainFormsIdentifier::Pq,
                }
            });
    let default_entitlement = default_entitlement_for_chain(chain_forms, 0x61);
    DeliveryStatementTranscriptSummary {
        suite_id: overrides.suite_id.unwrap_or_else(|| {
            build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides::default())
        }),
        capability_choice: overrides
            .capability_choice
            .unwrap_or_else(|| credential_form.capability_choice()),
        credential_form,
        identity_scope: overrides
            .identity_scope
            .unwrap_or_else(|| credential_form.identity_scope()),
        verifier_form,
        statement_version: overrides
            .statement_version
            .unwrap_or_else(|| verifier_form.statement_version()),
        purpose: overrides.purpose.unwrap_or(DeliveryPurpose::Mint),
        asset_root_scheme: overrides
            .asset_root_scheme
            .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1),
        asset_root: overrides.asset_root.unwrap_or_else(|| {
            build_merkle_root(MerkleRootConstructorParamsOverrides {
                scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                bytes: None,
            })
        }),
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        source_entitlement: overrides
            .source_entitlement
            .unwrap_or_else(|| default_entitlement.clone()),
        target_entitlement: overrides.target_entitlement.unwrap_or(default_entitlement),
        old_interval: overrides.old_interval.unwrap_or_else(|| {
            build_interval_index(IntervalIndexConstructorParamsOverrides {
                form_descriptor: Some(IntervalIndexFormDescriptor::GenesisZero),
                view: None,
            })
        }),
        new_interval: overrides.new_interval.unwrap_or_else(|| {
            build_interval_index(IntervalIndexConstructorParamsOverrides {
                form_descriptor: Some(IntervalIndexFormDescriptor::GenesisZero),
                view: None,
            })
        }),
        author_principal: overrides
            .author_principal
            .unwrap_or_else(|| default_principal_for_chain(chain_forms, 0x42)),
        recipient_principal: overrides
            .recipient_principal
            .unwrap_or_else(|| default_principal_for_chain(chain_forms, 0x43)),
    }
}

/// Optional field overrides for [`build_recipient_pop_transcript_summary`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecipientPopTranscriptSummaryOverrides {
    /// Optional replacement [`CompatibilitySuiteId`].
    pub suite_id: Option<CompatibilitySuiteId>,
    /// Optional replacement [`EnvelopeAlgebraIdentifier`].
    pub envelope_algebra: Option<EnvelopeAlgebraIdentifier>,
    /// Optional replacement [`EnvelopePublicKeyFormDescriptor`].
    pub public_key_form: Option<EnvelopePublicKeyFormDescriptor>,
    /// Optional replacement [`PopStatementFormDescriptor`].
    pub pop_form: Option<PopStatementFormDescriptor>,
    /// Optional replacement registrant [`PrincipalId`].
    pub registrant_principal: Option<PrincipalId>,
    /// Optional replacement registrant [`PqKeyCommitment`].
    pub registrant_pq_key_commitment: Option<PqKeyCommitment>,
}

/// Builds a valid [`RecipientPopTranscriptSummary`] aligned with `SchnorrBls12_381Pop` defaults.
#[must_use]
pub fn build_recipient_pop_transcript_summary(
    overrides: RecipientPopTranscriptSummaryOverrides,
) -> RecipientPopTranscriptSummary {
    let pop_form = overrides
        .pop_form
        .unwrap_or(PopStatementFormDescriptor::SchnorrBls12_381Pop);
    let envelope_algebra = overrides
        .envelope_algebra
        .unwrap_or_else(|| pop_form.envelope_algebra());
    RecipientPopTranscriptSummary {
        suite_id: overrides.suite_id.unwrap_or_else(|| {
            build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides::default())
        }),
        envelope_algebra,
        public_key_form: overrides
            .public_key_form
            .unwrap_or_else(|| EnvelopePublicKeyFormDescriptor::from_algebra(envelope_algebra)),
        pop_form,
        registrant_principal: overrides
            .registrant_principal
            .unwrap_or_else(|| default_principal_for_chain(ChainFormsIdentifier::Evm, 0x46)),
        registrant_pq_key_commitment: overrides.registrant_pq_key_commitment.unwrap_or_else(|| {
            build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
                form_descriptor: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
                view: None,
            })
        }),
    }
}

/// Optional field overrides for [`build_encode_statement_transcript_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EncodeStatementTranscriptOutputOverrides {
    /// Optional replacement [`ChainStatementTranscriptFormDescriptor`].
    pub transcript_form: Option<ChainStatementTranscriptFormDescriptor>,
    /// Optional replacement [`ChainWordLayout`].
    pub word_layout: Option<ChainWordLayout>,
    /// Optional replacement [`ChainStatementTranscriptProduct`].
    pub transcript: Option<ChainStatementTranscriptProduct>,
    /// Optional replacement [`StatementTranscriptBindingSummary`].
    pub summary: Option<StatementTranscriptBindingSummary>,
}

/// Builds a valid [`EncodeStatementTranscriptOutput`], aligning unspecified fields with `transcript_form` or `transcript`.
#[must_use]
pub fn build_encode_statement_transcript_output(
    overrides: EncodeStatementTranscriptOutputOverrides,
) -> EncodeStatementTranscriptOutput {
    let transcript_form = overrides
        .transcript_form
        .or_else(|| {
            overrides
                .transcript
                .as_ref()
                .map(ChainStatementTranscriptProduct::form_descriptor)
        })
        .unwrap_or(ChainStatementTranscriptFormDescriptor::Delivery(
            ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr,
        ));
    let chain_forms = transcript_form.chain_forms_identifier();
    let default_summary = match transcript_form {
        ChainStatementTranscriptFormDescriptor::Delivery(_) => {
            StatementTranscriptBindingSummary::DeliverySettlement(Box::new(
                build_delivery_statement_transcript_summary(
                    DeliveryStatementTranscriptSummaryOverrides {
                        author_principal: Some(default_principal_for_chain(chain_forms, 0x42)),
                        recipient_principal: Some(default_principal_for_chain(chain_forms, 0x43)),
                        ..DeliveryStatementTranscriptSummaryOverrides::default()
                    },
                ),
            ))
        }
        ChainStatementTranscriptFormDescriptor::RecipientPop(pop_transcript_form) => {
            let pop_form = match pop_transcript_form {
                ChainPopTranscriptFormDescriptor::EvmClassicalSchnorr => {
                    PopStatementFormDescriptor::SchnorrBls12_381Pop
                }
                ChainPopTranscriptFormDescriptor::EvmMlweT1ShortKey
                | ChainPopTranscriptFormDescriptor::PqMlweT1ShortKey => {
                    PopStatementFormDescriptor::MlweCat5T1ShortKeyPop
                }
                ChainPopTranscriptFormDescriptor::EvmAlternativeDDual
                | ChainPopTranscriptFormDescriptor::PqAlternativeDDual => {
                    PopStatementFormDescriptor::AlternativeDDualPop
                }
            };
            StatementTranscriptBindingSummary::RecipientPopRegistration(
                build_recipient_pop_transcript_summary(RecipientPopTranscriptSummaryOverrides {
                    pop_form: Some(pop_form),
                    registrant_principal: Some(default_principal_for_chain(chain_forms, 0x46)),
                    ..RecipientPopTranscriptSummaryOverrides::default()
                }),
            )
        }
    };
    EncodeStatementTranscriptOutput {
        transcript_form,
        word_layout: overrides
            .word_layout
            .unwrap_or_else(|| transcript_form.word_layout()),
        transcript: overrides.transcript.unwrap_or_else(|| {
            build_chain_statement_transcript_product(
                ChainStatementTranscriptConstructorParamsOverrides {
                    form_descriptor: Some(transcript_form),
                    view: None,
                },
            )
        }),
        summary: overrides.summary.unwrap_or(default_summary),
    }
}
