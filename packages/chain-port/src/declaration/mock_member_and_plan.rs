//! Reusable `test-support` builders for scope-and-capability witnesses and [`ChainMemberDeclaration`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use chain_forms_port::declaration::ChainFormsIdentifier;
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, DeploymentIdFormDescriptor, PaymentAssetIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::EnvelopeProductFormDescriptor;
use protocol_products::intent_and_voucher_forms::{ChainPqCaip2ChainId, Eip155Caip2ChainId};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;

use crate::ledger_views::{ChainIdentifier, PqStarkVerifierPosture, PqUtilityPrecompilePosture};

use super::CHAIN_OPERATION_DECLARATIONS;
use super::interface::{
    BaseRecipientArchiveEnvelopeForm, ChainCrashRepetitionPolicy, ChainOperation,
    ChainPqAdmittedVerifierForm, ValidatedBasePricingPolicySet,
};
use super::interface_capabilities::{
    BaseServiceCapabilities, BoundedChainPqMaxContractCodeBytes, BoundedChainPqTxMaxBytes,
    BoundedCtJmtProofCeilingBytes, BoundedPoaValidatorCount, BoundedQuorumEndpointCount,
    ChainPqBFreezeContinuitySummary, ChainPqServiceCapabilities, ChainServiceCapabilities,
    DistinctBaseContractPair, DistinctChainPqContractPair, ValidatedChainPqVerifierPolicy,
};
use super::interface_member_and_plan::{
    ChainDeclaredEffect, ChainMemberDeclaration, ChainMemberDeclarationConstructorParams,
    ValidatedBaseScopeAndCapabilitiesParams, ValidatedChainMemberBinding,
    ValidatedChainMemberDeclarationParams, ValidatedChainPqScopeAndCapabilitiesParams,
    VerifiedBaseScopeAndCapabilities, VerifiedBaseScopeAndCapabilitiesConstructorParams,
    VerifiedChainPqScopeAndCapabilities, VerifiedChainPqScopeAndCapabilitiesConstructorParams,
};
use super::interface_scope::{
    BaseChainAccessScope, ChainAccessScope, ChainPqChainAccessScope,
    ValidatedOperationsAndNamespaces, VerifiedBaseContractAllowlist,
    VerifiedChainPqContractAllowlist,
};
use super::interface_slot_tables::ChainOperationSlotDeclaration;
use super::mock::{
    BaseChainAccessScopeOverrides, ChainAccessScopeOverrides, ChainPqChainAccessScopeOverrides,
    build_base_chain_access_scope, build_chain_access_scope, build_chain_pq_chain_access_scope,
    default_chain_pq_caip2, default_eip155_caip2,
};
use super::mock_capabilities::{
    BaseServiceCapabilitiesOverrides, BoundedChainPqMaxContractCodeBytesOverrides,
    BoundedChainPqTxMaxBytesOverrides, BoundedCtJmtProofCeilingBytesOverrides,
    BoundedPoaValidatorCountOverrides, BoundedQuorumEndpointCountOverrides,
    DistinctBaseContractPairOverrides, DistinctChainPqContractPairOverrides,
    build_base_service_capabilities, build_bounded_chain_pq_max_contract_code_bytes,
    build_bounded_chain_pq_tx_max_bytes, build_bounded_ct_jmt_proof_ceiling_bytes,
    build_bounded_poa_validator_count, build_bounded_quorum_endpoint_count,
    build_distinct_base_contract_pair, build_distinct_chain_pq_contract_pair,
};
use super::mock_pq_capabilities::{
    ChainPqServiceCapabilitiesOverrides, build_chain_pq_service_capabilities,
};

/// Optional field overrides for [`build_verified_base_scope_and_capabilities_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedBaseScopeAndCapabilitiesConstructorParamsOverrides {
    pub access_scope: Option<BaseChainAccessScope>,
    pub service_capabilities: Option<BaseServiceCapabilities>,
}

/// Builds valid [`VerifiedBaseScopeAndCapabilitiesConstructorParams`].
#[must_use]
pub fn build_verified_base_scope_and_capabilities_constructor_params(
    overrides: VerifiedBaseScopeAndCapabilitiesConstructorParamsOverrides,
) -> VerifiedBaseScopeAndCapabilitiesConstructorParams {
    VerifiedBaseScopeAndCapabilitiesConstructorParams {
        access_scope: overrides.access_scope.unwrap_or_else(|| {
            build_base_chain_access_scope(BaseChainAccessScopeOverrides::default())
        }),
        service_capabilities: overrides.service_capabilities.unwrap_or_else(|| {
            build_base_service_capabilities(BaseServiceCapabilitiesOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_validated_base_scope_and_capabilities_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedBaseScopeAndCapabilitiesParamsOverrides {
    pub caip2_chain_id: Option<Eip155Caip2ChainId>,
    pub allowlisted_contracts: Option<Option<VerifiedBaseContractAllowlist>>,
    pub operations_and_namespaces: Option<ValidatedOperationsAndNamespaces>,
    pub contracts: Option<DistinctBaseContractPair>,
    pub pricing_policy_set: Option<ValidatedBasePricingPolicySet>,
    pub primary_content_terms_form: Option<ContentTermsFormDescriptor>,
    pub additional_content_terms_forms: Option<BTreeSet<ContentTermsFormDescriptor>>,
    pub primary_verifier_form: Option<VerifierForm>,
    pub additional_verifier_forms: Option<BTreeSet<VerifierForm>>,
    pub primary_payment_asset_form: Option<PaymentAssetIdFormDescriptor>,
    pub additional_payment_asset_forms: Option<BTreeSet<PaymentAssetIdFormDescriptor>>,
    pub tls_profile_form: Option<TlsProfileDescriptorFormDescriptor>,
    pub quorum_endpoint_count: Option<BoundedQuorumEndpointCount>,
}

/// Builds valid [`ValidatedBaseScopeAndCapabilitiesParams`].
#[must_use]
pub fn build_validated_base_scope_and_capabilities_params(
    overrides: ValidatedBaseScopeAndCapabilitiesParamsOverrides,
) -> ValidatedBaseScopeAndCapabilitiesParams {
    ValidatedBaseScopeAndCapabilitiesParams {
        caip2_chain_id: overrides
            .caip2_chain_id
            .unwrap_or_else(default_eip155_caip2),
        allowlisted_contracts: overrides.allowlisted_contracts.unwrap_or(None),
        operations_and_namespaces: overrides.operations_and_namespaces.unwrap_or(
            ValidatedOperationsAndNamespaces::NoNamespacesArchivePermitted {
                primary_operation: ChainOperation::EvaluateAuthorization,
                additional_operations: BTreeSet::from([ChainOperation::RecoverArchiveEnvelope]),
            },
        ),
        contracts: overrides.contracts.unwrap_or_else(|| {
            build_distinct_base_contract_pair(DistinctBaseContractPairOverrides::default())
        }),
        pricing_policy_set: overrides
            .pricing_policy_set
            .unwrap_or(ValidatedBasePricingPolicySet::WithProjectDogfoodFlowProof),
        primary_content_terms_form: overrides
            .primary_content_terms_form
            .unwrap_or(ContentTermsFormDescriptor::RightsHolder),
        additional_content_terms_forms: overrides
            .additional_content_terms_forms
            .unwrap_or_default(),
        primary_verifier_form: overrides
            .primary_verifier_form
            .unwrap_or(VerifierForm::Lnp22VeCat5RegimeB),
        additional_verifier_forms: overrides.additional_verifier_forms.unwrap_or_default(),
        primary_payment_asset_form: overrides
            .primary_payment_asset_form
            .unwrap_or(PaymentAssetIdFormDescriptor::Caip19Native),
        additional_payment_asset_forms: overrides
            .additional_payment_asset_forms
            .unwrap_or_default(),
        tls_profile_form: overrides
            .tls_profile_form
            .unwrap_or(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
        quorum_endpoint_count: overrides.quorum_endpoint_count.unwrap_or_else(|| {
            build_bounded_quorum_endpoint_count(BoundedQuorumEndpointCountOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_verified_base_scope_and_capabilities`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedBaseScopeAndCapabilitiesOverrides {
    pub access_scope: Option<BaseChainAccessScope>,
    pub service_capabilities: Option<BaseServiceCapabilities>,
}

/// Builds a validated [`VerifiedBaseScopeAndCapabilities`].
#[must_use]
pub fn build_verified_base_scope_and_capabilities(
    overrides: VerifiedBaseScopeAndCapabilitiesOverrides,
) -> VerifiedBaseScopeAndCapabilities {
    VerifiedBaseScopeAndCapabilities::try_new(
        build_verified_base_scope_and_capabilities_constructor_params(
            VerifiedBaseScopeAndCapabilitiesConstructorParamsOverrides {
                access_scope: overrides.access_scope,
                service_capabilities: overrides.service_capabilities,
            },
        ),
    )
    .expect("built VerifiedBaseScopeAndCapabilitiesConstructorParams share Base CAIP-2 ID")
}

/// Optional field overrides for [`build_verified_chain_pq_scope_and_capabilities_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedChainPqScopeAndCapabilitiesConstructorParamsOverrides {
    pub access_scope: Option<ChainPqChainAccessScope>,
    pub service_capabilities: Option<ChainPqServiceCapabilities>,
}

/// Builds valid [`VerifiedChainPqScopeAndCapabilitiesConstructorParams`].
#[must_use]
pub fn build_verified_chain_pq_scope_and_capabilities_constructor_params(
    overrides: VerifiedChainPqScopeAndCapabilitiesConstructorParamsOverrides,
) -> VerifiedChainPqScopeAndCapabilitiesConstructorParams {
    VerifiedChainPqScopeAndCapabilitiesConstructorParams {
        access_scope: overrides.access_scope.unwrap_or_else(|| {
            build_chain_pq_chain_access_scope(ChainPqChainAccessScopeOverrides::default())
        }),
        service_capabilities: overrides.service_capabilities.unwrap_or_else(|| {
            build_chain_pq_service_capabilities(ChainPqServiceCapabilitiesOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_validated_chain_pq_scope_and_capabilities_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedChainPqScopeAndCapabilitiesParamsOverrides {
    pub caip2_chain_id: Option<ChainPqCaip2ChainId>,
    pub allowlisted_contracts: Option<Option<VerifiedChainPqContractAllowlist>>,
    pub operations_and_namespaces: Option<ValidatedOperationsAndNamespaces>,
    pub contracts: Option<DistinctChainPqContractPair>,
    pub verifier_policy: Option<ValidatedChainPqVerifierPolicy>,
    pub utility_precompile_posture: Option<PqUtilityPrecompilePosture>,
    pub stark_verifier_posture: Option<PqStarkVerifierPosture>,
    pub ct_jmt_512_proof_ceiling_bytes: Option<BoundedCtJmtProofCeilingBytes>,
    pub tx_max_size_bytes: Option<BoundedChainPqTxMaxBytes>,
    pub max_contract_code_bytes: Option<BoundedChainPqMaxContractCodeBytes>,
    pub poa_validator_operator_count: Option<BoundedPoaValidatorCount>,
    pub b_freeze_continuity: Option<ChainPqBFreezeContinuitySummary>,
    pub primary_content_terms_form: Option<ContentTermsFormDescriptor>,
    pub additional_content_terms_forms: Option<BTreeSet<ContentTermsFormDescriptor>>,
    pub primary_payment_asset_form: Option<PaymentAssetIdFormDescriptor>,
    pub additional_payment_asset_forms: Option<BTreeSet<PaymentAssetIdFormDescriptor>>,
    pub tls_profile_form: Option<TlsProfileDescriptorFormDescriptor>,
    pub quorum_endpoint_count: Option<BoundedQuorumEndpointCount>,
}

/// Builds valid [`ValidatedChainPqScopeAndCapabilitiesParams`].
#[must_use]
pub fn build_validated_chain_pq_scope_and_capabilities_params(
    overrides: ValidatedChainPqScopeAndCapabilitiesParamsOverrides,
) -> ValidatedChainPqScopeAndCapabilitiesParams {
    ValidatedChainPqScopeAndCapabilitiesParams {
        caip2_chain_id: overrides
            .caip2_chain_id
            .unwrap_or_else(default_chain_pq_caip2),
        allowlisted_contracts: overrides.allowlisted_contracts.unwrap_or(None),
        operations_and_namespaces: overrides.operations_and_namespaces.unwrap_or(
            ValidatedOperationsAndNamespaces::NoNamespacesArchivePermitted {
                primary_operation: ChainOperation::VerifyStateAndEventProofs,
                additional_operations: BTreeSet::from([ChainOperation::RecoverArchiveEnvelope]),
            },
        ),
        contracts: overrides.contracts.unwrap_or_else(|| {
            build_distinct_chain_pq_contract_pair(DistinctChainPqContractPairOverrides::default())
        }),
        verifier_policy: overrides.verifier_policy.unwrap_or(
            ValidatedChainPqVerifierPolicy::ConjunctiveAlternativeDOnly {
                primary_verifier: ChainPqAdmittedVerifierForm::Lnp22VeCat5RegimeB,
                additional_verifiers: BTreeSet::from([
                    ChainPqAdmittedVerifierForm::AlternativeDConjunctiveRegimeB,
                ]),
            },
        ),
        utility_precompile_posture: overrides
            .utility_precompile_posture
            .unwrap_or(PqUtilityPrecompilePosture::RetainedQrvm512Adapted),
        stark_verifier_posture: overrides
            .stark_verifier_posture
            .unwrap_or(PqStarkVerifierPosture::ReservedFutureSeamInactive),
        ct_jmt_512_proof_ceiling_bytes: overrides.ct_jmt_512_proof_ceiling_bytes.unwrap_or_else(
            || {
                build_bounded_ct_jmt_proof_ceiling_bytes(
                    BoundedCtJmtProofCeilingBytesOverrides::default(),
                )
            },
        ),
        tx_max_size_bytes: overrides.tx_max_size_bytes.unwrap_or_else(|| {
            build_bounded_chain_pq_tx_max_bytes(BoundedChainPqTxMaxBytesOverrides::default())
        }),
        max_contract_code_bytes: overrides.max_contract_code_bytes.unwrap_or_else(|| {
            build_bounded_chain_pq_max_contract_code_bytes(
                BoundedChainPqMaxContractCodeBytesOverrides::default(),
            )
        }),
        poa_validator_operator_count: overrides.poa_validator_operator_count.unwrap_or_else(|| {
            build_bounded_poa_validator_count(BoundedPoaValidatorCountOverrides::default())
        }),
        b_freeze_continuity: overrides
            .b_freeze_continuity
            .unwrap_or(ChainPqBFreezeContinuitySummary::PreCutoverBaseLive),
        primary_content_terms_form: overrides
            .primary_content_terms_form
            .unwrap_or(ContentTermsFormDescriptor::RightsHolder),
        additional_content_terms_forms: overrides
            .additional_content_terms_forms
            .unwrap_or_default(),
        primary_payment_asset_form: overrides
            .primary_payment_asset_form
            .unwrap_or(PaymentAssetIdFormDescriptor::Caip19Native),
        additional_payment_asset_forms: overrides
            .additional_payment_asset_forms
            .unwrap_or_default(),
        tls_profile_form: overrides
            .tls_profile_form
            .unwrap_or(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
        quorum_endpoint_count: overrides.quorum_endpoint_count.unwrap_or_else(|| {
            build_bounded_quorum_endpoint_count(BoundedQuorumEndpointCountOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_verified_chain_pq_scope_and_capabilities`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedChainPqScopeAndCapabilitiesOverrides {
    pub access_scope: Option<ChainPqChainAccessScope>,
    pub service_capabilities: Option<ChainPqServiceCapabilities>,
}

/// Builds a validated [`VerifiedChainPqScopeAndCapabilities`].
#[must_use]
pub fn build_verified_chain_pq_scope_and_capabilities(
    overrides: VerifiedChainPqScopeAndCapabilitiesOverrides,
) -> VerifiedChainPqScopeAndCapabilities {
    VerifiedChainPqScopeAndCapabilities::try_new(
        build_verified_chain_pq_scope_and_capabilities_constructor_params(
            VerifiedChainPqScopeAndCapabilitiesConstructorParamsOverrides {
                access_scope: overrides.access_scope,
                service_capabilities: overrides.service_capabilities,
            },
        ),
    )
    .expect("built VerifiedChainPqScopeAndCapabilitiesConstructorParams share Chain_PQ CAIP-2 ID")
}

/// Optional field overrides for [`build_validated_chain_member_declaration_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedChainMemberDeclarationParamsOverrides {
    pub member_binding: Option<ValidatedChainMemberBinding>,
    pub deployment_id_allocation_form: Option<DeploymentIdFormDescriptor>,
}

/// Builds valid [`ValidatedChainMemberDeclarationParams`].
#[must_use]
pub fn build_validated_chain_member_declaration_params(
    overrides: ValidatedChainMemberDeclarationParamsOverrides,
) -> ValidatedChainMemberDeclarationParams {
    ValidatedChainMemberDeclarationParams {
        member_binding: overrides.member_binding.unwrap_or_else(|| {
            ValidatedChainMemberBinding::Base {
                scope_and_capabilities: build_verified_base_scope_and_capabilities(
                    VerifiedBaseScopeAndCapabilitiesOverrides::default(),
                ),
                primary_archive_envelope_form: BaseRecipientArchiveEnvelopeForm::C12MpCat5AssetMlwe,
                additional_archive_envelope_forms: BTreeSet::new(),
            }
        }),
        deployment_id_allocation_form: overrides
            .deployment_id_allocation_form
            .unwrap_or(DeploymentIdFormDescriptor::CanonicalBytes64),
    }
}

/// Optional field overrides for [`build_chain_member_declaration_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainMemberDeclarationConstructorParamsOverrides {
    pub identifier: Option<ChainIdentifier>,
    pub access_scope: Option<ChainAccessScope>,
    pub service_capabilities: Option<ChainServiceCapabilities>,
    pub expected_chain_forms: Option<ChainFormsIdentifier>,
    pub deployment_id_allocation_form: Option<DeploymentIdFormDescriptor>,
    pub admitted_archive_envelope_forms: Option<BTreeSet<EnvelopeProductFormDescriptor>>,
    pub operation_declarations: Option<&'static [ChainOperationSlotDeclaration]>,
    pub declared_effect: Option<ChainDeclaredEffect>,
    pub crash_repetition_policy: Option<ChainCrashRepetitionPolicy>,
    pub can_raise_post_admission_refusal: Option<bool>,
}

/// Builds chain-aligned valid [`ChainMemberDeclarationConstructorParams`].
#[must_use]
pub fn build_chain_member_declaration_constructor_params(
    overrides: ChainMemberDeclarationConstructorParamsOverrides,
) -> ChainMemberDeclarationConstructorParams {
    let identifier = overrides.identifier.unwrap_or(ChainIdentifier::Base);
    let access_scope = overrides.access_scope.unwrap_or_else(|| {
        build_chain_access_scope(ChainAccessScopeOverrides {
            chain_identifier: Some(identifier),
            ..ChainAccessScopeOverrides::default()
        })
    });
    let service_capabilities = overrides
        .service_capabilities
        .unwrap_or_else(|| match identifier {
            ChainIdentifier::Base => ChainServiceCapabilities::Base(
                build_base_service_capabilities(BaseServiceCapabilitiesOverrides::default()),
            ),
            ChainIdentifier::ChainPq => ChainServiceCapabilities::ChainPq(
                build_chain_pq_service_capabilities(ChainPqServiceCapabilitiesOverrides::default()),
            ),
        });
    let admitted_archive_envelope_forms =
        overrides
            .admitted_archive_envelope_forms
            .unwrap_or_else(|| match identifier {
                ChainIdentifier::Base => BTreeSet::from([
                    EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
                    EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal,
                    EnvelopeProductFormDescriptor::AlternativeDDualEntitlement,
                ]),
                ChainIdentifier::ChainPq => BTreeSet::from([
                    EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
                    EnvelopeProductFormDescriptor::AlternativeDDualEntitlement,
                    EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe,
                ]),
            });
    ChainMemberDeclarationConstructorParams {
        identifier,
        access_scope,
        service_capabilities,
        expected_chain_forms: overrides
            .expected_chain_forms
            .unwrap_or_else(|| identifier.chain_forms_identifier()),
        deployment_id_allocation_form: overrides
            .deployment_id_allocation_form
            .unwrap_or(DeploymentIdFormDescriptor::CanonicalBytes64),
        admitted_archive_envelope_forms,
        operation_declarations: overrides
            .operation_declarations
            .unwrap_or(&CHAIN_OPERATION_DECLARATIONS),
        declared_effect: overrides
            .declared_effect
            .unwrap_or(ChainDeclaredEffect::ReadOnlyExternalView),
        crash_repetition_policy: overrides
            .crash_repetition_policy
            .unwrap_or(ChainCrashRepetitionPolicy::IdempotentReadOnlyQuery),
        can_raise_post_admission_refusal: overrides
            .can_raise_post_admission_refusal
            .unwrap_or(true),
    }
}

/// Optional field overrides for [`build_chain_member_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainMemberDeclarationOverrides {
    pub identifier: Option<ChainIdentifier>,
    pub access_scope: Option<ChainAccessScope>,
    pub service_capabilities: Option<ChainServiceCapabilities>,
    pub expected_chain_forms: Option<ChainFormsIdentifier>,
    pub deployment_id_allocation_form: Option<DeploymentIdFormDescriptor>,
    pub admitted_archive_envelope_forms: Option<BTreeSet<EnvelopeProductFormDescriptor>>,
    pub operation_declarations: Option<&'static [ChainOperationSlotDeclaration]>,
    pub declared_effect: Option<ChainDeclaredEffect>,
    pub crash_repetition_policy: Option<ChainCrashRepetitionPolicy>,
    pub can_raise_post_admission_refusal: Option<bool>,
}

/// Builds a validated [`ChainMemberDeclaration`].
#[must_use]
pub fn build_chain_member_declaration(
    overrides: ChainMemberDeclarationOverrides,
) -> ChainMemberDeclaration {
    ChainMemberDeclaration::try_new(build_chain_member_declaration_constructor_params(
        ChainMemberDeclarationConstructorParamsOverrides {
            identifier: overrides.identifier,
            access_scope: overrides.access_scope,
            service_capabilities: overrides.service_capabilities,
            expected_chain_forms: overrides.expected_chain_forms,
            deployment_id_allocation_form: overrides.deployment_id_allocation_form,
            admitted_archive_envelope_forms: overrides.admitted_archive_envelope_forms,
            operation_declarations: overrides.operation_declarations,
            declared_effect: overrides.declared_effect,
            crash_repetition_policy: overrides.crash_repetition_policy,
            can_raise_post_admission_refusal: overrides.can_raise_post_admission_refusal,
        },
    ))
    .expect(
        "built ChainMemberDeclarationConstructorParams satisfy ChainMemberDeclaration invariants",
    )
}
