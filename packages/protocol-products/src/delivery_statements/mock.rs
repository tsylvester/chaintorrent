//! Test-support owned-object `Overrides` and `build_*` builders for [`DeliveryStatementCommonContext`], per-version statement views, [`DeliveryStatementConstructorParams`], [`DeliveryStatementReceiptParams`], and [`DeliveryStatementProduct`].

#![allow(clippy::expect_used)]

use crate::credential_forms::CredentialForm;
use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, EntitlementId, EntitlementIdFormDescriptor,
    IntervalIndex, IntervalIndexReceiptParams, ParameterSetDigest, PrincipalId,
    PrincipalIdFormDescriptor,
};
use crate::envelope_and_pop_forms::{
    EnvelopeProduct, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopePublicKeyProduct,
};
use crate::key_commitment::{
    InitialPqKeyCommitmentViewOverrides, PqKeyCommitment,
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor, PqKeyCommitmentView,
    SignatureSchemeId, build_initial_pq_key_commitment_view, build_pq_key_commitment,
};
use crate::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParamsOverrides,
    build_merkle_root,
};

use super::interface::{DeliveryPurpose, DeliveryStatementFormDescriptor, VerifierForm};
use super::interface_products::{
    AlternativeDConjunctiveMintStatementView, AlternativeDConjunctiveTransferStatementView,
    ChainedSchnorrMintStatementView, ChainedSchnorrTransferStatementView,
    DeliveryStatementCommonContext, DeliveryStatementConstructorParams, DeliveryStatementProduct,
    DeliveryStatementReceiptParams, DeliveryStatementView, UnchainedLnp22StatementView,
};
use super::mock_helpers::{
    build_entitlement_for_form, build_interval_with_value, build_matching_envelope,
    build_matching_public_key, build_param_digest_with_byte, build_principal_for_form,
    build_suite_id_with_byte, default_statement_view_for_form,
};

pub(super) const DEFAULT_SUITE_ID_BYTE: u8 = 0x11;
pub(super) const DEFAULT_PARAM_DIGEST_BYTE: u8 = 0x22;
pub(super) const DEFAULT_CHAIN_ID: u64 = 8_453;
pub(super) const DEFAULT_EXPIRY_UNIX_SECONDS: u64 = 1_900_000_000;
pub(super) const DEFAULT_SHARED_T3_DIGEST_BYTE: u8 = 0xA5;
pub(super) const DEFAULT_PREVIOUS_ENVELOPE_DIGEST_BYTE: u8 = 0xB6;

fn read_interval_u64(interval: &IntervalIndex) -> u64 {
    interval
        .decode_receipt(IntervalIndexReceiptParams {
            accepted_form: interval.form_descriptor(),
        })
        .expect("built IntervalIndex decodes under its own form_descriptor")
        .interval
}

/// Optional field overrides for [`build_delivery_statement_common_context`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeliveryStatementCommonContextOverrides {
    /// Optional replacement [`DeliveryPurpose`].
    pub purpose: Option<DeliveryPurpose>,
    /// Optional replacement [`CompatibilitySuiteId`].
    pub suite_id: Option<CompatibilitySuiteId>,
    /// Optional replacement settlement `chain_id`.
    pub chain_id: Option<u64>,
    /// Optional replacement contract [`PrincipalId`].
    pub entitlement_contract: Option<PrincipalId>,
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
    /// Optional replacement new [`IntervalIndex`].
    pub new_interval: Option<IntervalIndex>,
    /// Optional replacement author [`PrincipalId`].
    pub author_principal: Option<PrincipalId>,
    /// Optional replacement recipient [`PrincipalId`].
    pub recipient_principal: Option<PrincipalId>,
    /// Optional replacement initial `ML-DSA-87` [`PqKeyCommitment`].
    pub recipient_pq_key_commitment: Option<PqKeyCommitment>,
    /// Optional replacement settlement `expiry_unix_seconds`.
    pub expiry_unix_seconds: Option<u64>,
}

/// Builds a valid [`DeliveryStatementCommonContext`], automatically aligning width pairing and purpose interval/entitlement defaults for omitted fields.
pub fn build_delivery_statement_common_context(
    overrides: DeliveryStatementCommonContextOverrides,
) -> DeliveryStatementCommonContext {
    let purpose = overrides.purpose.unwrap_or(DeliveryPurpose::Mint);
    let suite_id = overrides
        .suite_id
        .unwrap_or_else(|| build_suite_id_with_byte(DEFAULT_SUITE_ID_BYTE));
    let chain_id = overrides.chain_id.unwrap_or(DEFAULT_CHAIN_ID);
    let entitlement_contract = overrides
        .entitlement_contract
        .unwrap_or_else(|| build_principal_for_form(PrincipalIdFormDescriptor::EvmBytes20, 0x31));
    let principal_form = entitlement_contract.form_descriptor();
    let default_entitlement_form = match principal_form {
        PrincipalIdFormDescriptor::EvmBytes20 => EntitlementIdFormDescriptor::EvmUint256,
        PrincipalIdFormDescriptor::ProtocolBytes64 => EntitlementIdFormDescriptor::ProtocolBytes64,
    };
    let asset_root = overrides.asset_root.unwrap_or_else(|| {
        build_merkle_root(MerkleRootConstructorParamsOverrides {
            scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
            bytes: Some([0x55_u8; MERKLE_ROOT_BYTE_LENGTH]),
        })
    });
    let parameter_set_digest = overrides
        .parameter_set_digest
        .unwrap_or_else(|| build_param_digest_with_byte(DEFAULT_PARAM_DIGEST_BYTE));
    let source_entitlement = overrides
        .source_entitlement
        .unwrap_or_else(|| build_entitlement_for_form(default_entitlement_form, 0x41));
    let target_entitlement = overrides.target_entitlement.unwrap_or_else(|| {
        if purpose.requires_distinct_entitlements() {
            build_entitlement_for_form(source_entitlement.form_descriptor(), 0x42)
        } else {
            source_entitlement.clone()
        }
    });
    let old_interval = overrides.old_interval.unwrap_or_else(|| match purpose {
        DeliveryPurpose::Mint => build_interval_with_value(0),
        DeliveryPurpose::Grant => build_interval_with_value(3),
        DeliveryPurpose::Resale | DeliveryPurpose::Replacement => build_interval_with_value(0),
    });
    let new_interval = overrides.new_interval.unwrap_or_else(|| match purpose {
        DeliveryPurpose::Mint | DeliveryPurpose::Grant => build_interval_with_value(0),
        DeliveryPurpose::Resale | DeliveryPurpose::Replacement => {
            build_interval_with_value(read_interval_u64(&old_interval).saturating_add(1))
        }
    });
    let author_principal = overrides
        .author_principal
        .unwrap_or_else(|| build_principal_for_form(principal_form, 0x32));
    let recipient_principal = overrides
        .recipient_principal
        .unwrap_or_else(|| build_principal_for_form(principal_form, 0x33));
    let recipient_pq_key_commitment = overrides.recipient_pq_key_commitment.unwrap_or_else(|| {
        build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
            view: Some(PqKeyCommitmentView::InitialAnchor(
                build_initial_pq_key_commitment_view(InitialPqKeyCommitmentViewOverrides {
                    scheme_id: Some(SignatureSchemeId::MlDsa87),
                    commitment: Some([0x66_u8; BYTES64_IDENTIFIER_BYTES]),
                }),
            )),
        })
    });
    let expiry_unix_seconds = overrides
        .expiry_unix_seconds
        .unwrap_or(DEFAULT_EXPIRY_UNIX_SECONDS);

    DeliveryStatementCommonContext {
        purpose,
        suite_id,
        chain_id,
        entitlement_contract,
        asset_root,
        parameter_set_digest,
        source_entitlement,
        target_entitlement,
        old_interval,
        new_interval,
        author_principal,
        recipient_principal,
        recipient_pq_key_commitment,
        expiry_unix_seconds,
    }
}

fn default_schnorr_credential_for_verifier(verifier_form: VerifierForm) -> CredentialForm {
    match verifier_form {
        VerifierForm::SchnorrBn254G2FirstMessage => CredentialForm::BonehBoyenBn254Asset,
        VerifierForm::SchnorrG2Direct
        | VerifierForm::Lnp22VeCat5RegimeB
        | VerifierForm::Lnp22VeCat5RegimeA
        | VerifierForm::AlternativeDConjunctiveRegimeB
        | VerifierForm::AlternativeDConjunctiveRegimeA
        | VerifierForm::Lnp22VeCat3RegimeB
        | VerifierForm::Lnp22VeCat3RegimeA => CredentialForm::BonehBoyenBls12_381Asset,
    }
}

fn default_schnorr_verifier_for_credential(credential_form: CredentialForm) -> VerifierForm {
    match credential_form {
        CredentialForm::BonehBoyenBn254Asset | CredentialForm::BonehBoyenBn254Entitlement => {
            VerifierForm::SchnorrBn254G2FirstMessage
        }
        CredentialForm::C12MpCat5Asset
        | CredentialForm::BonehBoyenBls12_381Asset
        | CredentialForm::BonehBoyenBls12_381Entitlement
        | CredentialForm::AlternativeDDualEntitlement
        | CredentialForm::C12MpCat3Asset => VerifierForm::SchnorrG2Direct,
    }
}

/// Optional field overrides for [`build_chained_schnorr_mint_statement_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChainedSchnorrMintStatementViewOverrides {
    /// Optional replacement pairing [`VerifierForm`].
    pub verifier_form: Option<VerifierForm>,
    /// Optional replacement `BonehBoyen` [`CredentialForm`].
    pub credential_form: Option<CredentialForm>,
    /// Optional replacement [`DeliveryStatementCommonContext`].
    pub common: Option<DeliveryStatementCommonContext>,
    /// Optional replacement recipient [`EnvelopePublicKeyProduct`].
    pub recipient_envelope_public_key: Option<EnvelopePublicKeyProduct>,
    /// Optional replacement recipient [`EnvelopeProduct`].
    pub new_envelope: Option<EnvelopeProduct>,
}

/// Builds a valid [`ChainedSchnorrMintStatementView`].
pub fn build_chained_schnorr_mint_statement_view(
    overrides: ChainedSchnorrMintStatementViewOverrides,
) -> ChainedSchnorrMintStatementView {
    let verifier_form = match overrides.verifier_form {
        Some(vf) => vf,
        None => overrides.credential_form.map_or(
            VerifierForm::SchnorrG2Direct,
            default_schnorr_verifier_for_credential,
        ),
    };
    let credential_form = overrides
        .credential_form
        .unwrap_or_else(|| default_schnorr_credential_for_verifier(verifier_form));
    let common = overrides.common.unwrap_or_else(|| {
        build_delivery_statement_common_context(DeliveryStatementCommonContextOverrides {
            purpose: Some(DeliveryPurpose::Mint),
            ..DeliveryStatementCommonContextOverrides::default()
        })
    });
    let pk_form = EnvelopePublicKeyFormDescriptor::from_algebra(verifier_form.envelope_algebra());
    let env_form = EnvelopeProductFormDescriptor::from_credential_form(credential_form);
    let recipient_envelope_public_key = overrides
        .recipient_envelope_public_key
        .unwrap_or_else(|| build_matching_public_key(pk_form, common.suite_id.clone(), 0x72));
    let new_envelope = overrides.new_envelope.unwrap_or_else(|| {
        build_matching_envelope(env_form, common.parameter_set_digest.clone(), 0x91)
    });

    ChainedSchnorrMintStatementView {
        verifier_form,
        credential_form,
        common,
        recipient_envelope_public_key,
        new_envelope,
    }
}

/// Optional field overrides for [`build_chained_schnorr_transfer_statement_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChainedSchnorrTransferStatementViewOverrides {
    /// Optional replacement pairing [`VerifierForm`].
    pub verifier_form: Option<VerifierForm>,
    /// Optional replacement `BonehBoyen` [`CredentialForm`].
    pub credential_form: Option<CredentialForm>,
    /// Optional replacement [`DeliveryStatementCommonContext`].
    pub common: Option<DeliveryStatementCommonContext>,
    /// Optional replacement author [`EnvelopePublicKeyProduct`].
    pub author_envelope_public_key: Option<EnvelopePublicKeyProduct>,
    /// Optional replacement recipient [`EnvelopePublicKeyProduct`].
    pub recipient_envelope_public_key: Option<EnvelopePublicKeyProduct>,
    /// Optional replacement `64`-byte `previous_envelope_digest`.
    pub previous_envelope_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement prior [`EnvelopeProduct`].
    pub previous_envelope: Option<EnvelopeProduct>,
    /// Optional replacement new [`EnvelopeProduct`].
    pub new_envelope: Option<EnvelopeProduct>,
}

/// Builds a valid [`ChainedSchnorrTransferStatementView`].
pub fn build_chained_schnorr_transfer_statement_view(
    overrides: ChainedSchnorrTransferStatementViewOverrides,
) -> ChainedSchnorrTransferStatementView {
    let verifier_form = match overrides.verifier_form {
        Some(vf) => vf,
        None => overrides.credential_form.map_or(
            VerifierForm::SchnorrG2Direct,
            default_schnorr_verifier_for_credential,
        ),
    };
    let credential_form = overrides
        .credential_form
        .unwrap_or_else(|| default_schnorr_credential_for_verifier(verifier_form));
    let common = overrides.common.unwrap_or_else(|| {
        build_delivery_statement_common_context(DeliveryStatementCommonContextOverrides {
            purpose: Some(DeliveryPurpose::Resale),
            ..DeliveryStatementCommonContextOverrides::default()
        })
    });
    let pk_form = EnvelopePublicKeyFormDescriptor::from_algebra(verifier_form.envelope_algebra());
    let env_form = EnvelopeProductFormDescriptor::from_credential_form(credential_form);
    let author_envelope_public_key = overrides
        .author_envelope_public_key
        .unwrap_or_else(|| build_matching_public_key(pk_form, common.suite_id.clone(), 0x71));
    let recipient_envelope_public_key = overrides
        .recipient_envelope_public_key
        .unwrap_or_else(|| build_matching_public_key(pk_form, common.suite_id.clone(), 0x72));
    let previous_envelope_digest = overrides
        .previous_envelope_digest
        .unwrap_or([DEFAULT_PREVIOUS_ENVELOPE_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]);
    let previous_envelope = overrides.previous_envelope.unwrap_or_else(|| {
        build_matching_envelope(env_form, common.parameter_set_digest.clone(), 0x81)
    });
    let new_envelope = overrides.new_envelope.unwrap_or_else(|| {
        build_matching_envelope(env_form, common.parameter_set_digest.clone(), 0x91)
    });

    ChainedSchnorrTransferStatementView {
        verifier_form,
        credential_form,
        common,
        author_envelope_public_key,
        recipient_envelope_public_key,
        previous_envelope_digest,
        previous_envelope,
        new_envelope,
    }
}

/// Optional field overrides for [`build_unchained_lnp22_statement_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct UnchainedLnp22StatementViewOverrides {
    /// Optional replacement lattice [`VerifierForm`].
    pub verifier_form: Option<VerifierForm>,
    /// Optional replacement [`DeliveryStatementCommonContext`].
    pub common: Option<DeliveryStatementCommonContext>,
    /// Optional replacement `ModuleLweCat5Recipient` or `ModuleLweCat3Recipient` [`EnvelopePublicKeyProduct`].
    pub recipient_envelope_public_key: Option<EnvelopePublicKeyProduct>,
    /// Optional replacement `C12MpCat5AssetMlwe` or `C12MpCat3AssetMlwe` [`EnvelopeProduct`].
    pub new_envelope: Option<EnvelopeProduct>,
}

/// Builds a valid [`UnchainedLnp22StatementView`].
pub fn build_unchained_lnp22_statement_view(
    overrides: UnchainedLnp22StatementViewOverrides,
) -> UnchainedLnp22StatementView {
    let verifier_form = overrides
        .verifier_form
        .unwrap_or(VerifierForm::Lnp22VeCat5RegimeB);
    let (pk_form, env_form) = match verifier_form {
        VerifierForm::Lnp22VeCat3RegimeB | VerifierForm::Lnp22VeCat3RegimeA => (
            EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient,
            EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe,
        ),
        VerifierForm::Lnp22VeCat5RegimeB
        | VerifierForm::Lnp22VeCat5RegimeA
        | VerifierForm::SchnorrG2Direct
        | VerifierForm::SchnorrBn254G2FirstMessage
        | VerifierForm::AlternativeDConjunctiveRegimeB
        | VerifierForm::AlternativeDConjunctiveRegimeA => (
            EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
            EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
        ),
    };
    let common = overrides.common.unwrap_or_else(|| {
        build_delivery_statement_common_context(DeliveryStatementCommonContextOverrides {
            purpose: Some(DeliveryPurpose::Mint),
            ..DeliveryStatementCommonContextOverrides::default()
        })
    });
    let recipient_envelope_public_key = overrides
        .recipient_envelope_public_key
        .unwrap_or_else(|| build_matching_public_key(pk_form, common.suite_id.clone(), 0x72));
    let new_envelope = overrides.new_envelope.unwrap_or_else(|| {
        build_matching_envelope(env_form, common.parameter_set_digest.clone(), 0x91)
    });

    UnchainedLnp22StatementView {
        verifier_form,
        common,
        recipient_envelope_public_key,
        new_envelope,
    }
}

/// Optional field overrides for [`build_alternative_d_conjunctive_mint_statement_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AlternativeDConjunctiveMintStatementViewOverrides {
    /// Optional replacement conjunctive [`VerifierForm`].
    pub verifier_form: Option<VerifierForm>,
    /// Optional replacement [`DeliveryStatementCommonContext`].
    pub common: Option<DeliveryStatementCommonContext>,
    /// Optional replacement `64`-byte `shared_t3_context_digest`.
    pub shared_t3_context_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `AlternativeDDualRecipient` [`EnvelopePublicKeyProduct`].
    pub recipient_envelope_public_key: Option<EnvelopePublicKeyProduct>,
    /// Optional replacement `AlternativeDDualEntitlement` [`EnvelopeProduct`].
    pub new_envelope: Option<EnvelopeProduct>,
}

/// Builds a valid [`AlternativeDConjunctiveMintStatementView`].
pub fn build_alternative_d_conjunctive_mint_statement_view(
    overrides: AlternativeDConjunctiveMintStatementViewOverrides,
) -> AlternativeDConjunctiveMintStatementView {
    let verifier_form = overrides
        .verifier_form
        .unwrap_or(VerifierForm::AlternativeDConjunctiveRegimeB);
    let common = overrides.common.unwrap_or_else(|| {
        build_delivery_statement_common_context(DeliveryStatementCommonContextOverrides {
            purpose: Some(DeliveryPurpose::Mint),
            ..DeliveryStatementCommonContextOverrides::default()
        })
    });
    let shared_t3_context_digest = overrides
        .shared_t3_context_digest
        .unwrap_or([DEFAULT_SHARED_T3_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]);
    let recipient_envelope_public_key =
        overrides.recipient_envelope_public_key.unwrap_or_else(|| {
            build_matching_public_key(
                EnvelopePublicKeyFormDescriptor::AlternativeDDualRecipient,
                common.suite_id.clone(),
                0x72,
            )
        });
    let new_envelope = overrides.new_envelope.unwrap_or_else(|| {
        build_matching_envelope(
            EnvelopeProductFormDescriptor::AlternativeDDualEntitlement,
            common.parameter_set_digest.clone(),
            0x91,
        )
    });

    AlternativeDConjunctiveMintStatementView {
        verifier_form,
        common,
        shared_t3_context_digest,
        recipient_envelope_public_key,
        new_envelope,
    }
}

/// Optional field overrides for [`build_alternative_d_conjunctive_transfer_statement_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AlternativeDConjunctiveTransferStatementViewOverrides {
    /// Optional replacement conjunctive [`VerifierForm`].
    pub verifier_form: Option<VerifierForm>,
    /// Optional replacement [`DeliveryStatementCommonContext`].
    pub common: Option<DeliveryStatementCommonContext>,
    /// Optional replacement `64`-byte `shared_t3_context_digest`.
    pub shared_t3_context_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement author [`EnvelopePublicKeyProduct`].
    pub author_envelope_public_key: Option<EnvelopePublicKeyProduct>,
    /// Optional replacement recipient [`EnvelopePublicKeyProduct`].
    pub recipient_envelope_public_key: Option<EnvelopePublicKeyProduct>,
    /// Optional replacement `64`-byte `previous_envelope_digest`.
    pub previous_envelope_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement prior [`EnvelopeProduct`].
    pub previous_envelope: Option<EnvelopeProduct>,
    /// Optional replacement new [`EnvelopeProduct`].
    pub new_envelope: Option<EnvelopeProduct>,
}

/// Builds a valid [`AlternativeDConjunctiveTransferStatementView`].
pub fn build_alternative_d_conjunctive_transfer_statement_view(
    overrides: AlternativeDConjunctiveTransferStatementViewOverrides,
) -> AlternativeDConjunctiveTransferStatementView {
    let verifier_form = overrides
        .verifier_form
        .unwrap_or(VerifierForm::AlternativeDConjunctiveRegimeB);
    let common = overrides.common.unwrap_or_else(|| {
        build_delivery_statement_common_context(DeliveryStatementCommonContextOverrides {
            purpose: Some(DeliveryPurpose::Resale),
            ..DeliveryStatementCommonContextOverrides::default()
        })
    });
    let shared_t3_context_digest = overrides
        .shared_t3_context_digest
        .unwrap_or([DEFAULT_SHARED_T3_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]);
    let author_envelope_public_key = overrides.author_envelope_public_key.unwrap_or_else(|| {
        build_matching_public_key(
            EnvelopePublicKeyFormDescriptor::AlternativeDDualRecipient,
            common.suite_id.clone(),
            0x71,
        )
    });
    let recipient_envelope_public_key =
        overrides.recipient_envelope_public_key.unwrap_or_else(|| {
            build_matching_public_key(
                EnvelopePublicKeyFormDescriptor::AlternativeDDualRecipient,
                common.suite_id.clone(),
                0x72,
            )
        });
    let previous_envelope_digest = overrides
        .previous_envelope_digest
        .unwrap_or([DEFAULT_PREVIOUS_ENVELOPE_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]);
    let previous_envelope = overrides.previous_envelope.unwrap_or_else(|| {
        build_matching_envelope(
            EnvelopeProductFormDescriptor::AlternativeDDualEntitlement,
            common.parameter_set_digest.clone(),
            0x81,
        )
    });
    let new_envelope = overrides.new_envelope.unwrap_or_else(|| {
        build_matching_envelope(
            EnvelopeProductFormDescriptor::AlternativeDDualEntitlement,
            common.parameter_set_digest.clone(),
            0x91,
        )
    });

    AlternativeDConjunctiveTransferStatementView {
        verifier_form,
        common,
        shared_t3_context_digest,
        author_envelope_public_key,
        recipient_envelope_public_key,
        previous_envelope_digest,
        previous_envelope,
        new_envelope,
    }
}

/// Optional field overrides for [`build_delivery_statement_constructor_params`] and [`build_delivery_statement_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeliveryStatementConstructorParamsOverrides {
    /// Optional replacement [`DeliveryStatementFormDescriptor`].
    pub form_descriptor: Option<DeliveryStatementFormDescriptor>,
    /// Optional replacement [`DeliveryStatementView`].
    pub view: Option<DeliveryStatementView>,
}

/// Builds valid [`DeliveryStatementConstructorParams`], aligning unspecified `form_descriptor` or `view` when only one is overridden.
pub fn build_delivery_statement_constructor_params(
    overrides: DeliveryStatementConstructorParamsOverrides,
) -> DeliveryStatementConstructorParams {
    match overrides.form_descriptor {
        Some(form_descriptor) => match overrides.view {
            Some(view) => DeliveryStatementConstructorParams {
                form_descriptor,
                view,
            },
            None => DeliveryStatementConstructorParams {
                form_descriptor,
                view: default_statement_view_for_form(form_descriptor),
            },
        },
        None => match overrides.view {
            Some(view) => DeliveryStatementConstructorParams {
                form_descriptor: view.form_descriptor(),
                view,
            },
            None => {
                let default_form =
                    DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint;
                DeliveryStatementConstructorParams {
                    form_descriptor: default_form,
                    view: default_statement_view_for_form(default_form),
                }
            }
        },
    }
}

/// Builds a real [`DeliveryStatementProduct`] via [`DeliveryStatementProduct::try_new`].
pub fn build_delivery_statement_product(
    overrides: DeliveryStatementConstructorParamsOverrides,
) -> DeliveryStatementProduct {
    DeliveryStatementProduct::try_new(build_delivery_statement_constructor_params(overrides))
        .expect(
            "built DeliveryStatementConstructorParams satisfy DeliveryStatementProduct invariants",
        )
}

/// Optional field overrides for [`build_delivery_statement_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeliveryStatementReceiptParamsOverrides {
    /// Optional replacement accepted [`DeliveryStatementFormDescriptor`].
    pub accepted_form: Option<DeliveryStatementFormDescriptor>,
}

/// Builds [`DeliveryStatementReceiptParams`].
pub fn build_delivery_statement_receipt_params(
    overrides: DeliveryStatementReceiptParamsOverrides,
) -> DeliveryStatementReceiptParams {
    DeliveryStatementReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint),
    }
}
