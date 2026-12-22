//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`RegistrationAndSeedingInput`] and [`FirstFinderDurableBootstrapInput`] and their constructor params and parts in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use protocol_products::compatibility_suite::{
    DeploymentHashCardConstructorParamsOverrides, DeploymentHashCardFormDescriptor,
    DeploymentHashCardProduct, build_deployment_hash_card_product,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteId, CompatibilitySuiteIdConstructorParamsOverrides,
    ContentTermsFormDescriptor, ContentTermsProduct, ContentTermsProductConstructorParamsOverrides,
    EntitlementId, EntitlementIdConstructorParamsOverrides, EntitlementIdFormDescriptor,
    ParameterSetDigest, ParameterSetDigestConstructorParamsOverrides, PrincipalId,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, SettlementTierIdentifier,
    build_compatibility_suite_id, build_content_terms_product, build_entitlement_id,
    build_parameter_set_digest, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace,
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, SignedIntentProduct,
    build_caip2_chain_id, build_signed_intent_product,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParamsOverrides, PqKeyCommitment,
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor,
    build_handshake_key_commitment, build_pq_key_commitment,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{
    CandidatePeerForm, CandidatePeerProduct, CandidatePeerProductConstructorParamsOverrides,
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorProduct,
    SwarmLocatorProductConstructorParamsOverrides, build_candidate_peer_product,
    build_swarm_locator_product,
};

use crate::error::{
    NonEmptyRecoveredSignedIntents, NonEmptyRecoveredSignedIntentsOverrides,
    build_non_empty_recovered_signed_intents,
};

use super::interface::{
    DeploymentBootstrapInput, EscrowKemAndDeliveryInput, FirstFinderDurableBootstrapInput,
    FirstFinderDurableBootstrapInputConstructorParams, FirstFinderDurableBootstrapInputParts,
    ForegroundIngestInput, RegistrationAndSeedingInput,
    RegistrationAndSeedingInputConstructorParams, RegistrationAndSeedingInputParts,
};
use super::mock_escrow::{EscrowKemAndDeliveryInputOverrides, build_escrow_kem_and_delivery_input};
use super::mock_inputs::{
    DeploymentBootstrapInputOverrides, ForegroundIngestInputOverrides,
    build_deployment_bootstrap_input, build_foreground_ingest_input,
};

const DEFAULT_CHAIN_PQ_ID: u64 = 512_001;

pub(super) fn build_default_ciphertext_locator() -> SwarmLocatorProduct {
    build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
        form: Some(SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
        }),
        ..SwarmLocatorProductConstructorParamsOverrides::default()
    })
}

pub(super) fn build_default_sidecar_locator() -> SwarmLocatorProduct {
    build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
        form: Some(SwarmLocatorForm::MerkleStreamDeploymentSidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
        }),
        ..SwarmLocatorProductConstructorParamsOverrides::default()
    })
}

/// Optional field overrides for [`build_registration_and_seeding_input_constructor_params`].
#[derive(Default, PartialEq, Eq)]
pub struct RegistrationAndSeedingInputConstructorParamsOverrides {
    /// Optional replacement escrow hash-card product.
    pub hash_card: Option<DeploymentHashCardProduct>,
    /// Optional replacement compatibility suite identifier.
    pub suite_id: Option<CompatibilitySuiteId>,
    /// Optional replacement parameter-set digest.
    pub parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional replacement finder principal identifier.
    pub finder_principal: Option<PrincipalId>,
    /// Optional replacement self-grant entitlement identifier.
    pub self_grant_entitlement: Option<EntitlementId>,
    /// Optional replacement minimum settlement finality tier.
    pub min_settlement_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement content-terms product.
    pub content_terms: Option<ContentTermsProduct>,
    /// Optional replacement handshake key commitment.
    pub handshake_key_commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement authority PQ anchor commitment.
    pub authority_pq_anchor: Option<PqKeyCommitment>,
    /// Optional replacement `CAIP-2` chain identifier.
    pub caip2_chain_id: Option<Caip2ChainId>,
    /// Optional replacement move-only signed intents.
    pub signed_intents: Option<Vec<SignedIntentProduct>>,
    /// Optional replacement ciphertext swarm locators.
    pub ciphertext_locators: Option<Vec<SwarmLocatorProduct>>,
    /// Optional replacement sidecar swarm locators.
    pub sidecar_locators: Option<Vec<SwarmLocatorProduct>>,
    /// Optional replacement initial candidate peer observations.
    pub initial_candidate_peers: Option<Vec<CandidatePeerProduct>>,
    /// Optional replacement durable settlement outcome record version.
    pub outcome_record_version: Option<SettlementOutcomeRecordVersion>,
    /// Optional replacement durable execution idempotency scope.
    pub idempotency_scope: Option<ExecutionIdempotencyScopeKind>,
    /// Optional replacement durable output-slot custody mode.
    pub output_slot_custody_mode: Option<OutputSlotCustodyMode>,
}

/// Optional field overrides for [`build_registration_and_seeding_input`].
#[derive(Default, PartialEq, Eq)]
pub struct RegistrationAndSeedingInputOverrides {
    /// Optional replacement escrow hash-card product.
    pub hash_card: Option<DeploymentHashCardProduct>,
    /// Optional replacement compatibility suite identifier.
    pub suite_id: Option<CompatibilitySuiteId>,
    /// Optional replacement parameter-set digest.
    pub parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional replacement finder principal identifier.
    pub finder_principal: Option<PrincipalId>,
    /// Optional replacement self-grant entitlement identifier.
    pub self_grant_entitlement: Option<EntitlementId>,
    /// Optional replacement minimum settlement finality tier.
    pub min_settlement_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement content-terms product.
    pub content_terms: Option<ContentTermsProduct>,
    /// Optional replacement handshake key commitment.
    pub handshake_key_commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement authority PQ anchor commitment.
    pub authority_pq_anchor: Option<PqKeyCommitment>,
    /// Optional replacement `CAIP-2` chain identifier.
    pub caip2_chain_id: Option<Caip2ChainId>,
    /// Optional replacement move-only signed intents.
    pub signed_intents: Option<Vec<SignedIntentProduct>>,
    /// Optional replacement ciphertext swarm locators.
    pub ciphertext_locators: Option<Vec<SwarmLocatorProduct>>,
    /// Optional replacement sidecar swarm locators.
    pub sidecar_locators: Option<Vec<SwarmLocatorProduct>>,
    /// Optional replacement initial candidate peer observations.
    pub initial_candidate_peers: Option<Vec<CandidatePeerProduct>>,
    /// Optional replacement durable settlement outcome record version.
    pub outcome_record_version: Option<SettlementOutcomeRecordVersion>,
    /// Optional replacement durable execution idempotency scope.
    pub idempotency_scope: Option<ExecutionIdempotencyScopeKind>,
    /// Optional replacement durable output-slot custody mode.
    pub output_slot_custody_mode: Option<OutputSlotCustodyMode>,
}

/// Optional field overrides for [`build_registration_and_seeding_input_parts`].
#[derive(Default, PartialEq, Eq)]
pub struct RegistrationAndSeedingInputPartsOverrides {
    /// Optional replacement escrow hash-card product.
    pub hash_card: Option<DeploymentHashCardProduct>,
    /// Optional replacement compatibility suite identifier.
    pub suite_id: Option<CompatibilitySuiteId>,
    /// Optional replacement parameter-set digest.
    pub parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional replacement finder principal identifier.
    pub finder_principal: Option<PrincipalId>,
    /// Optional replacement self-grant entitlement identifier.
    pub self_grant_entitlement: Option<EntitlementId>,
    /// Optional replacement minimum settlement finality tier.
    pub min_settlement_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement content-terms product.
    pub content_terms: Option<ContentTermsProduct>,
    /// Optional replacement handshake key commitment.
    pub handshake_key_commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement authority PQ anchor commitment.
    pub authority_pq_anchor: Option<PqKeyCommitment>,
    /// Optional replacement `CAIP-2` chain identifier.
    pub caip2_chain_id: Option<Caip2ChainId>,
    /// Optional replacement validated non-empty move-only signed intents.
    pub signed_intents: Option<NonEmptyRecoveredSignedIntents>,
    /// Optional replacement ciphertext swarm locators.
    pub ciphertext_locators: Option<Vec<SwarmLocatorProduct>>,
    /// Optional replacement sidecar swarm locators.
    pub sidecar_locators: Option<Vec<SwarmLocatorProduct>>,
    /// Optional replacement initial candidate peer observations.
    pub initial_candidate_peers: Option<Vec<CandidatePeerProduct>>,
    /// Optional replacement durable settlement outcome record version.
    pub outcome_record_version: Option<SettlementOutcomeRecordVersion>,
    /// Optional replacement durable execution idempotency scope.
    pub idempotency_scope: Option<ExecutionIdempotencyScopeKind>,
    /// Optional replacement durable output-slot custody mode.
    pub output_slot_custody_mode: Option<OutputSlotCustodyMode>,
}

/// Builds valid [`RegistrationAndSeedingInputConstructorParams`].
#[must_use]
pub fn build_registration_and_seeding_input_constructor_params(
    overrides: RegistrationAndSeedingInputConstructorParamsOverrides,
) -> RegistrationAndSeedingInputConstructorParams {
    RegistrationAndSeedingInputConstructorParams {
        hash_card: overrides.hash_card.unwrap_or_else(|| {
            build_deployment_hash_card_product(DeploymentHashCardConstructorParamsOverrides {
                form_descriptor: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
                ..DeploymentHashCardConstructorParamsOverrides::default()
            })
        }),
        suite_id: overrides.suite_id.unwrap_or_else(|| {
            build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides::default())
        }),
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        finder_principal: overrides.finder_principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                ..PrincipalIdConstructorParamsOverrides::default()
            })
        }),
        self_grant_entitlement: overrides.self_grant_entitlement.unwrap_or_else(|| {
            build_entitlement_id(EntitlementIdConstructorParamsOverrides {
                form_descriptor: Some(EntitlementIdFormDescriptor::ProtocolBytes64),
                ..EntitlementIdConstructorParamsOverrides::default()
            })
        }),
        min_settlement_tier: overrides
            .min_settlement_tier
            .unwrap_or(SettlementTierIdentifier::Hard),
        content_terms: overrides.content_terms.unwrap_or_else(|| {
            build_content_terms_product(ContentTermsProductConstructorParamsOverrides {
                form_descriptor: Some(ContentTermsFormDescriptor::RightsHolder),
                ..ContentTermsProductConstructorParamsOverrides::default()
            })
        }),
        handshake_key_commitment: overrides.handshake_key_commitment.unwrap_or_else(|| {
            build_handshake_key_commitment(
                HandshakeKeyCommitmentConstructorParamsOverrides::default(),
            )
        }),
        authority_pq_anchor: overrides.authority_pq_anchor.unwrap_or_else(|| {
            build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
                form_descriptor: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
                ..PqKeyCommitmentConstructorParamsOverrides::default()
            })
        }),
        caip2_chain_id: overrides.caip2_chain_id.unwrap_or_else(|| {
            build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
                namespace: Some(Caip2ChainNamespace::ChainPq),
                chain_id: Some(DEFAULT_CHAIN_PQ_ID),
            })
        }),
        signed_intents: overrides.signed_intents.unwrap_or_else(|| {
            vec![build_signed_intent_product(
                SignedIntentConstructorParamsOverrides {
                    form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                    ..SignedIntentConstructorParamsOverrides::default()
                },
            )]
        }),
        ciphertext_locators: overrides
            .ciphertext_locators
            .unwrap_or_else(|| vec![build_default_ciphertext_locator()]),
        sidecar_locators: overrides
            .sidecar_locators
            .unwrap_or_else(|| vec![build_default_sidecar_locator()]),
        initial_candidate_peers: overrides.initial_candidate_peers.unwrap_or_else(|| {
            vec![build_candidate_peer_product(
                CandidatePeerProductConstructorParamsOverrides {
                    form: Some(CandidatePeerForm::ObservedUnfiltered {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: SwarmCodecKind::EvmAbi,
                    }),
                    ..CandidatePeerProductConstructorParamsOverrides::default()
                },
            )]
        }),
        outcome_record_version: overrides
            .outcome_record_version
            .unwrap_or(SettlementOutcomeRecordVersion::V1),
        idempotency_scope: overrides
            .idempotency_scope
            .unwrap_or(ExecutionIdempotencyScopeKind::StageExecution),
        output_slot_custody_mode: overrides
            .output_slot_custody_mode
            .unwrap_or(OutputSlotCustodyMode::PublicMultiUse),
    }
}

/// Builds a real validated [`RegistrationAndSeedingInput`] via [`RegistrationAndSeedingInput::try_new`].
#[must_use]
pub fn build_registration_and_seeding_input(
    overrides: RegistrationAndSeedingInputOverrides,
) -> RegistrationAndSeedingInput {
    RegistrationAndSeedingInput::try_new(build_registration_and_seeding_input_constructor_params(
        RegistrationAndSeedingInputConstructorParamsOverrides {
            hash_card: overrides.hash_card,
            suite_id: overrides.suite_id,
            parameter_set_digest: overrides.parameter_set_digest,
            finder_principal: overrides.finder_principal,
            self_grant_entitlement: overrides.self_grant_entitlement,
            min_settlement_tier: overrides.min_settlement_tier,
            content_terms: overrides.content_terms,
            handshake_key_commitment: overrides.handshake_key_commitment,
            authority_pq_anchor: overrides.authority_pq_anchor,
            caip2_chain_id: overrides.caip2_chain_id,
            signed_intents: overrides.signed_intents,
            ciphertext_locators: overrides.ciphertext_locators,
            sidecar_locators: overrides.sidecar_locators,
            initial_candidate_peers: overrides.initial_candidate_peers,
            outcome_record_version: overrides.outcome_record_version,
            idempotency_scope: overrides.idempotency_scope,
            output_slot_custody_mode: overrides.output_slot_custody_mode,
        },
    ))
    .expect("built RegistrationAndSeedingInputConstructorParams satisfy all registration and seeding invariants")
}

/// Builds valid [`RegistrationAndSeedingInputParts`].
#[must_use]
pub fn build_registration_and_seeding_input_parts(
    overrides: RegistrationAndSeedingInputPartsOverrides,
) -> RegistrationAndSeedingInputParts {
    let base = build_registration_and_seeding_input_constructor_params(
        RegistrationAndSeedingInputConstructorParamsOverrides {
            hash_card: overrides.hash_card,
            suite_id: overrides.suite_id,
            parameter_set_digest: overrides.parameter_set_digest,
            finder_principal: overrides.finder_principal,
            self_grant_entitlement: overrides.self_grant_entitlement,
            min_settlement_tier: overrides.min_settlement_tier,
            content_terms: overrides.content_terms,
            handshake_key_commitment: overrides.handshake_key_commitment,
            authority_pq_anchor: overrides.authority_pq_anchor,
            caip2_chain_id: overrides.caip2_chain_id,
            signed_intents: None,
            ciphertext_locators: overrides.ciphertext_locators,
            sidecar_locators: overrides.sidecar_locators,
            initial_candidate_peers: overrides.initial_candidate_peers,
            outcome_record_version: overrides.outcome_record_version,
            idempotency_scope: overrides.idempotency_scope,
            output_slot_custody_mode: overrides.output_slot_custody_mode,
        },
    );
    RegistrationAndSeedingInputParts {
        hash_card: base.hash_card,
        suite_id: base.suite_id,
        parameter_set_digest: base.parameter_set_digest,
        finder_principal: base.finder_principal,
        self_grant_entitlement: base.self_grant_entitlement,
        min_settlement_tier: base.min_settlement_tier,
        content_terms: base.content_terms,
        handshake_key_commitment: base.handshake_key_commitment,
        authority_pq_anchor: base.authority_pq_anchor,
        caip2_chain_id: base.caip2_chain_id,
        signed_intents: overrides.signed_intents.unwrap_or_else(|| {
            build_non_empty_recovered_signed_intents(NonEmptyRecoveredSignedIntentsOverrides {
                signed_intents: Some(base.signed_intents),
            })
        }),
        ciphertext_locators: base.ciphertext_locators,
        sidecar_locators: base.sidecar_locators,
        initial_candidate_peers: base.initial_candidate_peers,
        outcome_record_version: base.outcome_record_version,
        idempotency_scope: base.idempotency_scope,
        output_slot_custody_mode: base.output_slot_custody_mode,
    }
}

/// Optional field overrides for [`build_first_finder_durable_bootstrap_input_constructor_params`].
#[derive(Default, PartialEq, Eq)]
pub struct FirstFinderDurableBootstrapInputConstructorParamsOverrides {
    /// Optional replacement validated foreground ingest input.
    pub foreground_ingest: Option<ForegroundIngestInput>,
    /// Optional replacement validated deployment bootstrap input.
    pub deployment_bootstrap: Option<DeploymentBootstrapInput>,
    /// Optional replacement validated escrow KEM and delivery input.
    pub escrow_kem_and_delivery: Option<EscrowKemAndDeliveryInput>,
    /// Optional replacement validated registration and seeding input.
    pub registration_and_seeding: Option<RegistrationAndSeedingInput>,
}

/// Optional field overrides for [`build_first_finder_durable_bootstrap_input`].
#[derive(Default, PartialEq, Eq)]
pub struct FirstFinderDurableBootstrapInputOverrides {
    /// Optional replacement validated foreground ingest input.
    pub foreground_ingest: Option<ForegroundIngestInput>,
    /// Optional replacement validated deployment bootstrap input.
    pub deployment_bootstrap: Option<DeploymentBootstrapInput>,
    /// Optional replacement validated escrow KEM and delivery input.
    pub escrow_kem_and_delivery: Option<EscrowKemAndDeliveryInput>,
    /// Optional replacement validated registration and seeding input.
    pub registration_and_seeding: Option<RegistrationAndSeedingInput>,
}

/// Optional field overrides for [`build_first_finder_durable_bootstrap_input_parts`].
#[derive(Default, PartialEq, Eq)]
pub struct FirstFinderDurableBootstrapInputPartsOverrides {
    /// Optional replacement validated foreground ingest input.
    pub foreground_ingest: Option<ForegroundIngestInput>,
    /// Optional replacement validated deployment bootstrap input.
    pub deployment_bootstrap: Option<DeploymentBootstrapInput>,
    /// Optional replacement validated escrow KEM and delivery input.
    pub escrow_kem_and_delivery: Option<EscrowKemAndDeliveryInput>,
    /// Optional replacement validated registration and seeding input.
    pub registration_and_seeding: Option<RegistrationAndSeedingInput>,
}

/// Builds valid [`FirstFinderDurableBootstrapInputConstructorParams`].
#[must_use]
pub fn build_first_finder_durable_bootstrap_input_constructor_params(
    overrides: FirstFinderDurableBootstrapInputConstructorParamsOverrides,
) -> FirstFinderDurableBootstrapInputConstructorParams {
    FirstFinderDurableBootstrapInputConstructorParams {
        foreground_ingest: overrides.foreground_ingest.unwrap_or_else(|| {
            build_foreground_ingest_input(ForegroundIngestInputOverrides::default())
        }),
        deployment_bootstrap: overrides.deployment_bootstrap.unwrap_or_else(|| {
            build_deployment_bootstrap_input(DeploymentBootstrapInputOverrides::default())
        }),
        escrow_kem_and_delivery: overrides.escrow_kem_and_delivery.unwrap_or_else(|| {
            build_escrow_kem_and_delivery_input(EscrowKemAndDeliveryInputOverrides::default())
        }),
        registration_and_seeding: overrides.registration_and_seeding.unwrap_or_else(|| {
            build_registration_and_seeding_input(RegistrationAndSeedingInputOverrides::default())
        }),
    }
}

/// Builds a real validated [`FirstFinderDurableBootstrapInput`] via [`FirstFinderDurableBootstrapInput::try_new`].
#[must_use]
pub fn build_first_finder_durable_bootstrap_input(
    overrides: FirstFinderDurableBootstrapInputOverrides,
) -> FirstFinderDurableBootstrapInput {
    FirstFinderDurableBootstrapInput::try_new(
        build_first_finder_durable_bootstrap_input_constructor_params(
            FirstFinderDurableBootstrapInputConstructorParamsOverrides {
                foreground_ingest: overrides.foreground_ingest,
                deployment_bootstrap: overrides.deployment_bootstrap,
                escrow_kem_and_delivery: overrides.escrow_kem_and_delivery,
                registration_and_seeding: overrides.registration_and_seeding,
            },
        ),
    )
    .expect("built FirstFinderDurableBootstrapInputConstructorParams satisfy cross-slot invariants")
}

/// Builds valid [`FirstFinderDurableBootstrapInputParts`].
#[must_use]
pub fn build_first_finder_durable_bootstrap_input_parts(
    overrides: FirstFinderDurableBootstrapInputPartsOverrides,
) -> FirstFinderDurableBootstrapInputParts {
    let params = build_first_finder_durable_bootstrap_input_constructor_params(
        FirstFinderDurableBootstrapInputConstructorParamsOverrides {
            foreground_ingest: overrides.foreground_ingest,
            deployment_bootstrap: overrides.deployment_bootstrap,
            escrow_kem_and_delivery: overrides.escrow_kem_and_delivery,
            registration_and_seeding: overrides.registration_and_seeding,
        },
    );
    FirstFinderDurableBootstrapInputParts {
        foreground_ingest: params.foreground_ingest,
        deployment_bootstrap: params.deployment_bootstrap,
        escrow_kem_and_delivery: params.escrow_kem_and_delivery,
        registration_and_seeding: params.registration_and_seeding,
    }
}
