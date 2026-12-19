//! Reusable `test-support` builders for asset-supply and entitlement-transition `*InputForms` / `*OutputForms` bundles.

use protocol_products::credential_forms::ParameterSetFormDescriptor;
use protocol_products::delivery_statements::{DeliveryStatementFormDescriptor, VerifierForm};
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, EntitlementIdFormDescriptor, IntervalIndexFormDescriptor,
    PaymentAssetIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::EnvelopePublicKeyFormDescriptor;
use protocol_products::intent_and_voucher_forms::ClaimVoucherFormDescriptor;
use protocol_products::key_commitment::PqKeyCommitmentFormDescriptor;
use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleRootForm};

use crate::ledger_views::ChainIdentifier;

use super::interface_forms_and_tables::{
    ReadAssetSupplyAndParameterSetsInputForms, ReadAssetSupplyAndParameterSetsOutputForms,
    ReadEntitlementTransitionsAndLocksInputForms, ReadEntitlementTransitionsAndLocksOutputForms,
};

/// Optional field overrides for [`build_read_asset_supply_and_parameter_sets_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReadAssetSupplyAndParameterSetsInputFormsOverrides {
    pub chain_identifier: Option<ChainIdentifier>,
    pub asset_root_form: Option<MerkleRootForm>,
    pub uses_alias_lookup: Option<bool>,
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    pub pq_anchor_form: Option<PqKeyCommitmentFormDescriptor>,
    pub content_terms_form: Option<ContentTermsFormDescriptor>,
    pub parameter_set_form: Option<ParameterSetFormDescriptor>,
    pub claim_voucher_form: Option<ClaimVoucherFormDescriptor>,
}

/// Builds valid [`ReadAssetSupplyAndParameterSetsInputForms`].
#[must_use]
pub fn build_read_asset_supply_and_parameter_sets_input_forms(
    overrides: ReadAssetSupplyAndParameterSetsInputFormsOverrides,
) -> ReadAssetSupplyAndParameterSetsInputForms {
    let chain_identifier = overrides.chain_identifier.unwrap_or(ChainIdentifier::Base);
    ReadAssetSupplyAndParameterSetsInputForms {
        chain_identifier,
        asset_root_form: overrides
            .asset_root_form
            .unwrap_or(MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::EvmAbi,
            }),
        uses_alias_lookup: overrides.uses_alias_lookup.unwrap_or(false),
        principal_form: overrides
            .principal_form
            .unwrap_or_else(|| chain_identifier.principal_form()),
        pq_anchor_form: overrides
            .pq_anchor_form
            .unwrap_or(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        content_terms_form: overrides
            .content_terms_form
            .unwrap_or(ContentTermsFormDescriptor::RightsHolder),
        parameter_set_form: overrides
            .parameter_set_form
            .unwrap_or(ParameterSetFormDescriptor::C12MpCat5Asset),
        claim_voucher_form: overrides
            .claim_voucher_form
            .unwrap_or_else(|| chain_identifier.claim_voucher_form()),
    }
}

/// Optional field overrides for [`build_read_asset_supply_and_parameter_sets_output_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReadAssetSupplyAndParameterSetsOutputFormsOverrides {
    pub chain_identifier: Option<ChainIdentifier>,
    pub asset_root_form: Option<MerkleRootForm>,
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    pub pq_anchor_form: Option<PqKeyCommitmentFormDescriptor>,
    pub content_terms_form: Option<ContentTermsFormDescriptor>,
    pub parameter_set_form: Option<ParameterSetFormDescriptor>,
    pub claim_voucher_form: Option<ClaimVoucherFormDescriptor>,
}

/// Builds valid [`ReadAssetSupplyAndParameterSetsOutputForms`].
#[must_use]
pub fn build_read_asset_supply_and_parameter_sets_output_forms(
    overrides: ReadAssetSupplyAndParameterSetsOutputFormsOverrides,
) -> ReadAssetSupplyAndParameterSetsOutputForms {
    let chain_identifier = overrides.chain_identifier.unwrap_or(ChainIdentifier::Base);
    ReadAssetSupplyAndParameterSetsOutputForms {
        chain_identifier,
        asset_root_form: overrides
            .asset_root_form
            .unwrap_or(MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::EvmAbi,
            }),
        principal_form: overrides
            .principal_form
            .unwrap_or_else(|| chain_identifier.principal_form()),
        pq_anchor_form: overrides
            .pq_anchor_form
            .unwrap_or(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        content_terms_form: overrides
            .content_terms_form
            .unwrap_or(ContentTermsFormDescriptor::RightsHolder),
        parameter_set_form: overrides
            .parameter_set_form
            .unwrap_or(ParameterSetFormDescriptor::C12MpCat5Asset),
        claim_voucher_form: overrides
            .claim_voucher_form
            .unwrap_or_else(|| chain_identifier.claim_voucher_form()),
    }
}

/// Optional field overrides for [`build_read_entitlement_transitions_and_locks_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReadEntitlementTransitionsAndLocksInputFormsOverrides {
    pub chain_identifier: Option<ChainIdentifier>,
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    pub entitlement_form: Option<EntitlementIdFormDescriptor>,
    pub interval_form: Option<IntervalIndexFormDescriptor>,
    pub envelope_public_key_form: Option<EnvelopePublicKeyFormDescriptor>,
    pub delivery_statement_form: Option<DeliveryStatementFormDescriptor>,
    pub verifier_form: Option<VerifierForm>,
    pub payment_asset_form: Option<PaymentAssetIdFormDescriptor>,
}

/// Builds valid [`ReadEntitlementTransitionsAndLocksInputForms`].
#[must_use]
pub fn build_read_entitlement_transitions_and_locks_input_forms(
    overrides: ReadEntitlementTransitionsAndLocksInputFormsOverrides,
) -> ReadEntitlementTransitionsAndLocksInputForms {
    let chain_identifier = overrides.chain_identifier.unwrap_or(ChainIdentifier::Base);
    ReadEntitlementTransitionsAndLocksInputForms {
        chain_identifier,
        principal_form: overrides
            .principal_form
            .unwrap_or_else(|| chain_identifier.principal_form()),
        entitlement_form: overrides
            .entitlement_form
            .unwrap_or_else(|| chain_identifier.entitlement_form()),
        interval_form: overrides
            .interval_form
            .unwrap_or(IntervalIndexFormDescriptor::UnconstrainedU64),
        envelope_public_key_form: overrides
            .envelope_public_key_form
            .unwrap_or(EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient),
        delivery_statement_form: overrides
            .delivery_statement_form
            .unwrap_or(DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset),
        verifier_form: overrides
            .verifier_form
            .unwrap_or(VerifierForm::Lnp22VeCat5RegimeB),
        payment_asset_form: overrides
            .payment_asset_form
            .unwrap_or(PaymentAssetIdFormDescriptor::Caip19Native),
    }
}

/// Optional field overrides for [`build_read_entitlement_transitions_and_locks_output_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReadEntitlementTransitionsAndLocksOutputFormsOverrides {
    pub chain_identifier: Option<ChainIdentifier>,
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    pub entitlement_form: Option<EntitlementIdFormDescriptor>,
    pub interval_form: Option<IntervalIndexFormDescriptor>,
    pub envelope_public_key_form: Option<EnvelopePublicKeyFormDescriptor>,
    pub delivery_statement_form: Option<DeliveryStatementFormDescriptor>,
    pub verifier_form: Option<VerifierForm>,
    pub payment_asset_form: Option<PaymentAssetIdFormDescriptor>,
}

/// Builds valid [`ReadEntitlementTransitionsAndLocksOutputForms`].
#[must_use]
pub fn build_read_entitlement_transitions_and_locks_output_forms(
    overrides: ReadEntitlementTransitionsAndLocksOutputFormsOverrides,
) -> ReadEntitlementTransitionsAndLocksOutputForms {
    let input = build_read_entitlement_transitions_and_locks_input_forms(
        ReadEntitlementTransitionsAndLocksInputFormsOverrides {
            chain_identifier: overrides.chain_identifier,
            principal_form: overrides.principal_form,
            entitlement_form: overrides.entitlement_form,
            interval_form: overrides.interval_form,
            envelope_public_key_form: overrides.envelope_public_key_form,
            delivery_statement_form: overrides.delivery_statement_form,
            verifier_form: overrides.verifier_form,
            payment_asset_form: overrides.payment_asset_form,
        },
    );
    ReadEntitlementTransitionsAndLocksOutputForms {
        chain_identifier: input.chain_identifier,
        principal_form: input.principal_form,
        entitlement_form: input.entitlement_form,
        interval_form: input.interval_form,
        envelope_public_key_form: input.envelope_public_key_form,
        delivery_statement_form: input.delivery_statement_form,
        verifier_form: input.verifier_form,
        payment_asset_form: input.payment_asset_form,
    }
}
