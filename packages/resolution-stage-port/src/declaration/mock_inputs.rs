//! Reusable `test-support` builders for fresh resolution-stage input structs.

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentAuthorityPosture,
    DeploymentHashCardFormDescriptor, DeploymentHashCardProduct, ReleaseCompatibilitySetProduct,
    build_deployment_hash_card_product, build_release_compatibility_set_product,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdConstructorParamsOverrides, ParameterSetDigest,
    ParameterSetDigestConstructorParamsOverrides, PrincipalId,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, build_deployment_id,
    build_parameter_set_digest, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace,
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, SignedIntentProduct,
    build_caip2_chain_id, build_signed_intent_product,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512Root, CtMerkle512RootConstructorParamsOverrides,
    build_ct_merkle_512_root,
};
use protocol_products::swarm_locators::{
    SwarmLocatorKind, SwarmLocatorProduct, SwarmLocatorProductConstructorParamsOverrides,
    build_swarm_locator_product,
};

use super::interface::{
    GrantRequestAssetDisposition, HealthProbeComponent, OutageAliasEvidenceKind,
    PrefetchDeferralConstraint, ResolutionOperatingMode, ResolutionStageFinalityMode,
    SetMatchStatus,
};
use super::interface_envelopes::{
    EnqueueGrantRequestBatchInput, EvaluateIndependenceHealthInput, GrantRequestBatchEntry,
    PrefetchSetMatchInput, ResolvePackageInput, SynthesizeOutagePackumentInput,
};
use super::interface_forms_and_policies::ResolutionStageInputForm;

pub(super) const fn default_hedged_resolve_input_form() -> ResolutionStageInputForm {
    ResolutionStageInputForm::ResolvePackageHedged {
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
    }
}

/// Optional field overrides for [`build_resolve_package_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResolvePackageInputOverrides {
    /// Optional replacement input form descriptor.
    pub input_form: Option<ResolutionStageInputForm>,
    /// Optional replacement optional expected plaintext asset root.
    pub expected_asset_root: Option<Option<CtMerkle512Root>>,
    /// Optional replacement optional deployment hash-card product.
    pub hash_card: Option<Option<DeploymentHashCardProduct>>,
    /// Optional replacement optional release compatibility set product.
    pub release_set: Option<Option<ReleaseCompatibilitySetProduct>>,
    /// Optional replacement optional requester principal.
    pub requester_principal: Option<Option<PrincipalId>>,
    /// Optional replacement ingest availability flag.
    pub ingest_available: Option<bool>,
}

/// Builds a valid [`ResolvePackageInput`] using upstream `protocol-products` builders.
#[must_use]
pub fn build_resolve_package_input(overrides: ResolvePackageInputOverrides) -> ResolvePackageInput {
    ResolvePackageInput {
        input_form: overrides
            .input_form
            .unwrap_or_else(default_hedged_resolve_input_form),
        expected_asset_root: overrides.expected_asset_root.unwrap_or_else(|| {
            Some(build_ct_merkle_512_root(
                CtMerkle512RootConstructorParamsOverrides::default(),
            ))
        }),
        hash_card: overrides
            .hash_card
            .unwrap_or_else(|| Some(build_deployment_hash_card_product(Default::default()))),
        release_set: overrides
            .release_set
            .unwrap_or_else(|| Some(build_release_compatibility_set_product(Default::default()))),
        requester_principal: overrides.requester_principal.unwrap_or_else(|| {
            Some(build_principal_id(
                PrincipalIdConstructorParamsOverrides::default(),
            ))
        }),
        ingest_available: overrides.ingest_available.unwrap_or(true),
    }
}

/// Optional field overrides for [`build_synthesize_outage_packument_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SynthesizeOutagePackumentInputOverrides {
    /// Optional replacement input form descriptor.
    pub input_form: Option<ResolutionStageInputForm>,
    /// Optional replacement ordered candidate roots.
    pub candidate_roots: Option<Vec<CtMerkle512Root>>,
    /// Optional replacement outage alias evidence kind.
    pub evidence_kind: Option<OutageAliasEvidenceKind>,
    /// Optional replacement decrypted deployment hash cards.
    pub decrypted_hash_cards: Option<Vec<DeploymentHashCardProduct>>,
}

/// Builds a valid [`SynthesizeOutagePackumentInput`] using upstream `protocol-products` builders.
#[must_use]
pub fn build_synthesize_outage_packument_input(
    overrides: SynthesizeOutagePackumentInputOverrides,
) -> SynthesizeOutagePackumentInput {
    SynthesizeOutagePackumentInput {
        input_form: overrides.input_form.unwrap_or(
            ResolutionStageInputForm::SynthesizeOutagePackument {
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
        ),
        candidate_roots: overrides.candidate_roots.unwrap_or_else(|| {
            vec![build_ct_merkle_512_root(
                CtMerkle512RootConstructorParamsOverrides::default(),
            )]
        }),
        evidence_kind: overrides
            .evidence_kind
            .unwrap_or(OutageAliasEvidenceKind::SignedStatementMatchingIntegrity),
        decrypted_hash_cards: overrides
            .decrypted_hash_cards
            .unwrap_or_else(|| vec![build_deployment_hash_card_product(Default::default())]),
    }
}

/// Optional field overrides for [`build_grant_request_batch_entry`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GrantRequestBatchEntryOverrides {
    /// Optional replacement universal plaintext asset root.
    pub asset_root: Option<CtMerkle512Root>,
    /// Optional replacement optional deployment identifier.
    pub deployment_id: Option<Option<DeploymentId>>,
    /// Optional replacement optional parameter set digest.
    pub parameter_set_digest: Option<Option<ParameterSetDigest>>,
    /// Optional replacement optional deployment authority posture.
    pub authority_posture: Option<Option<DeploymentAuthorityPosture>>,
    /// Optional replacement priced indicator.
    pub is_priced: Option<bool>,
    /// Optional replacement grant-request asset disposition.
    pub disposition: Option<GrantRequestAssetDisposition>,
}

/// Builds a valid [`GrantRequestBatchEntry`] using upstream `protocol-products` builders.
#[must_use]
pub fn build_grant_request_batch_entry(
    overrides: GrantRequestBatchEntryOverrides,
) -> GrantRequestBatchEntry {
    GrantRequestBatchEntry {
        asset_root: overrides.asset_root.unwrap_or_else(|| {
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default())
        }),
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            Some(build_deployment_id(
                DeploymentIdConstructorParamsOverrides::default(),
            ))
        }),
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            Some(build_parameter_set_digest(
                ParameterSetDigestConstructorParamsOverrides::default(),
            ))
        }),
        authority_posture: overrides
            .authority_posture
            .unwrap_or(Some(DeploymentAuthorityPosture::FirstFinderEscrow)),
        is_priced: overrides.is_priced.unwrap_or(false),
        disposition: overrides
            .disposition
            .unwrap_or(GrantRequestAssetDisposition::EligibleBatchedFree),
    }
}

/// Optional field overrides for [`build_enqueue_grant_request_batch_input`].
#[derive(Debug, Default)]
pub struct EnqueueGrantRequestBatchInputOverrides {
    /// Optional replacement input form descriptor.
    pub input_form: Option<ResolutionStageInputForm>,
    /// Optional replacement requester principal.
    pub requester_principal: Option<PrincipalId>,
    /// Optional replacement `CAIP-2` chain identifier.
    pub caip2_chain_id: Option<Caip2ChainId>,
    /// Optional replacement ordered per-asset batch entries.
    pub asset_entries: Option<Vec<GrantRequestBatchEntry>>,
    /// Optional replacement move-only signed intent products.
    pub signed_intents: Option<Vec<SignedIntentProduct>>,
}

/// Builds a valid [`EnqueueGrantRequestBatchInput`] using upstream `protocol-products` builders.
#[must_use]
pub fn build_enqueue_grant_request_batch_input(
    overrides: EnqueueGrantRequestBatchInputOverrides,
) -> EnqueueGrantRequestBatchInput {
    EnqueueGrantRequestBatchInput {
        input_form: overrides.input_form.unwrap_or(
            ResolutionStageInputForm::EnqueueGrantRequestBatch {
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
                caip2_namespace: Caip2ChainNamespace::Eip155,
                finality_mode: ResolutionStageFinalityMode::Compensable,
            },
        ),
        requester_principal: overrides.requester_principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        caip2_chain_id: overrides.caip2_chain_id.unwrap_or_else(|| {
            build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides::default())
        }),
        asset_entries: overrides
            .asset_entries
            .unwrap_or_else(|| vec![build_grant_request_batch_entry(Default::default())]),
        signed_intents: overrides.signed_intents.unwrap_or_else(|| {
            vec![build_signed_intent_product(
                SignedIntentConstructorParamsOverrides::default(),
            )]
        }),
    }
}

/// Optional field overrides for [`build_prefetch_set_match_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrefetchSetMatchInputOverrides {
    /// Optional replacement input form descriptor.
    pub input_form: Option<ResolutionStageInputForm>,
    /// Optional replacement universal plaintext asset root.
    pub asset_root: Option<CtMerkle512Root>,
    /// Optional replacement deployment identifier.
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement optional held parameter set digest.
    pub held_parameter_set_digest: Option<Option<ParameterSetDigest>>,
    /// Optional replacement optional granted parameter set digest.
    pub granted_parameter_set_digest: Option<Option<ParameterSetDigest>>,
    /// Optional replacement ordered ciphertext swarm locators.
    pub ciphertext_locators: Option<Vec<SwarmLocatorProduct>>,
    /// Optional replacement ordered sidecar swarm locators.
    pub sidecar_locators: Option<Vec<SwarmLocatorProduct>>,
    /// Optional replacement active deferral constraints.
    pub active_constraints: Option<BTreeSet<PrefetchDeferralConstraint>>,
    /// Optional replacement `SET_MATCH` status.
    pub set_match_status: Option<SetMatchStatus>,
}

/// Builds a valid [`PrefetchSetMatchInput`] using upstream `protocol-products` builders.
#[must_use]
pub fn build_prefetch_set_match_input(
    overrides: PrefetchSetMatchInputOverrides,
) -> PrefetchSetMatchInput {
    let default_digest =
        build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default());
    PrefetchSetMatchInput {
        input_form: overrides
            .input_form
            .unwrap_or(ResolutionStageInputForm::PrefetchSetMatch {
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                locator_kind: SwarmLocatorKind::BitTorrentV1,
                credential_form: CredentialForm::C12MpCat5Asset,
                finality_mode: ResolutionStageFinalityMode::Resumable,
            }),
        asset_root: overrides.asset_root.unwrap_or_else(|| {
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default())
        }),
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        held_parameter_set_digest: overrides
            .held_parameter_set_digest
            .unwrap_or_else(|| Some(default_digest.clone())),
        granted_parameter_set_digest: overrides
            .granted_parameter_set_digest
            .unwrap_or(Some(default_digest)),
        ciphertext_locators: overrides.ciphertext_locators.unwrap_or_else(|| {
            vec![build_swarm_locator_product(
                SwarmLocatorProductConstructorParamsOverrides::default(),
            )]
        }),
        sidecar_locators: overrides.sidecar_locators.unwrap_or_else(|| {
            vec![build_swarm_locator_product(
                SwarmLocatorProductConstructorParamsOverrides::default(),
            )]
        }),
        active_constraints: overrides.active_constraints.unwrap_or_default(),
        set_match_status: overrides
            .set_match_status
            .unwrap_or(SetMatchStatus::MatchedHeldDeployment),
    }
}

/// Optional field overrides for [`build_evaluate_independence_health_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EvaluateIndependenceHealthInputOverrides {
    /// Optional replacement input form descriptor.
    pub input_form: Option<ResolutionStageInputForm>,
    /// Optional replacement ordered project asset roots.
    pub asset_roots: Option<BTreeSet<CtMerkle512Root>>,
    /// Optional replacement non-empty active probe component set.
    pub probe_components: Option<BTreeSet<HealthProbeComponent>>,
}

/// Builds a valid [`EvaluateIndependenceHealthInput`] using upstream `protocol-products` builders.
#[must_use]
pub fn build_evaluate_independence_health_input(
    overrides: EvaluateIndependenceHealthInputOverrides,
) -> EvaluateIndependenceHealthInput {
    EvaluateIndependenceHealthInput {
        input_form: overrides.input_form.unwrap_or(
            ResolutionStageInputForm::EvaluateIndependenceHealth {
                operating_mode: ResolutionOperatingMode::DefaultHedged,
                tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
                secret_custody_class: SecretCustodyClass::CustodyProtected,
            },
        ),
        asset_roots: overrides.asset_roots.unwrap_or_else(|| {
            BTreeSet::from([build_ct_merkle_512_root(
                CtMerkle512RootConstructorParamsOverrides::default(),
            )])
        }),
        probe_components: overrides
            .probe_components
            .unwrap_or_else(|| BTreeSet::from(HealthProbeComponent::ALL)),
    }
}
