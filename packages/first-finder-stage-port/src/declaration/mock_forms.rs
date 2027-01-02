//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for escrow KEM/delivery and registration/seeding input slot forms in [`super`], re-exporting foreground ingest and deployment bootstrap builders.

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor, SidecarEntryFormDescriptor,
    WrappedPieceGroupKeyFormDescriptor,
};
use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, DeploymentHashCardFormDescriptor,
};
use protocol_products::credential_forms::{
    CredentialProductFormDescriptor, IssuanceSecretFormDescriptor,
    MAX_C12_MP_ISSUANCE_SECRET_ENCODED_BYTES, ParameterSetFormDescriptor,
    ReissueWitnessFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, ContentTermsFormDescriptor, EntitlementIdFormDescriptor,
    IntervalIndexFormDescriptor, ParameterSetDigestFormDescriptor, PrincipalIdFormDescriptor,
    SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm};

use super::interface::{
    EscrowKemAndDeliveryInputForm, EscrowKemAndDeliveryInputFormConstructorParams,
    RegistrationAndSeedingInputForm, RegistrationAndSeedingInputFormConstructorParams,
};

pub use super::mock_ingest_and_bootstrap::{
    DeploymentBootstrapInputFormConstructorParamsOverrides, DeploymentBootstrapInputFormOverrides,
    ForegroundIngestInputFormConstructorParamsOverrides, ForegroundIngestInputFormOverrides,
    OpaqueContentMediaTypeConstructorParamsOverrides, OpaqueContentMediaTypeOverrides,
    build_deployment_bootstrap_input_form,
    build_deployment_bootstrap_input_form_constructor_params, build_foreground_ingest_input_form,
    build_foreground_ingest_input_form_constructor_params, build_opaque_content_media_type,
    build_opaque_content_media_type_constructor_params,
};

/// Optional field overrides for [`build_escrow_kem_and_delivery_input_form_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EscrowKemAndDeliveryInputFormConstructorParamsOverrides {
    /// Optional replacement parameter-set form descriptor.
    pub parameter_set_form: Option<ParameterSetFormDescriptor>,
    /// Optional replacement issuance-secret form descriptor.
    pub issuance_secret_form: Option<IssuanceSecretFormDescriptor>,
    /// Optional replacement issuance-secret single-use custody form descriptor.
    pub issuance_secret_custody_form: Option<SingleUseFormDescriptor>,
    /// Optional replacement credential product form descriptor.
    pub credential_product_form: Option<CredentialProductFormDescriptor>,
    /// Optional replacement reissue-witness form descriptor.
    pub reissue_witness_form: Option<ReissueWitnessFormDescriptor>,
    /// Optional replacement KEM capsule form descriptor.
    pub capsule_form: Option<CapsuleFormDescriptor>,
    /// Optional replacement encapsulated-key form descriptor.
    pub encapsulated_key_form: Option<EncapsulatedKeyFormDescriptor>,
    /// Optional replacement wrapped piece-group key form descriptor.
    pub wrapped_piece_group_key_form: Option<WrappedPieceGroupKeyFormDescriptor>,
    /// Optional replacement header-sidecar entry form descriptor.
    pub sidecar_entry_form: Option<SidecarEntryFormDescriptor>,
    /// Optional replacement finder envelope public-key form descriptor.
    pub finder_envelope_public_key_form: Option<EnvelopePublicKeyFormDescriptor>,
    /// Optional replacement self-grant envelope form descriptor.
    pub self_grant_envelope_form: Option<EnvelopeProductFormDescriptor>,
    /// Optional replacement self-grant wrap-coins form descriptor.
    pub self_grant_wrap_coins_form: Option<WrapCoinsFormDescriptor>,
    /// Optional replacement self-grant delivery-statement form descriptor.
    pub self_grant_statement_form: Option<DeliveryStatementFormDescriptor>,
    /// Optional replacement self-grant delivery-proof form descriptor.
    pub self_grant_proof_form: Option<DeliveryProofFormDescriptor>,
    /// Optional replacement self-grant interval form descriptor.
    pub self_grant_interval_form: Option<IntervalIndexFormDescriptor>,
}

/// Optional field overrides for [`build_escrow_kem_and_delivery_input_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EscrowKemAndDeliveryInputFormOverrides {
    /// Optional replacement parameter-set form descriptor.
    pub parameter_set_form: Option<ParameterSetFormDescriptor>,
    /// Optional replacement issuance-secret form descriptor.
    pub issuance_secret_form: Option<IssuanceSecretFormDescriptor>,
    /// Optional replacement issuance-secret single-use custody form descriptor.
    pub issuance_secret_custody_form: Option<SingleUseFormDescriptor>,
    /// Optional replacement credential product form descriptor.
    pub credential_product_form: Option<CredentialProductFormDescriptor>,
    /// Optional replacement reissue-witness form descriptor.
    pub reissue_witness_form: Option<ReissueWitnessFormDescriptor>,
    /// Optional replacement KEM capsule form descriptor.
    pub capsule_form: Option<CapsuleFormDescriptor>,
    /// Optional replacement encapsulated-key form descriptor.
    pub encapsulated_key_form: Option<EncapsulatedKeyFormDescriptor>,
    /// Optional replacement wrapped piece-group key form descriptor.
    pub wrapped_piece_group_key_form: Option<WrappedPieceGroupKeyFormDescriptor>,
    /// Optional replacement header-sidecar entry form descriptor.
    pub sidecar_entry_form: Option<SidecarEntryFormDescriptor>,
    /// Optional replacement finder envelope public-key form descriptor.
    pub finder_envelope_public_key_form: Option<EnvelopePublicKeyFormDescriptor>,
    /// Optional replacement self-grant envelope form descriptor.
    pub self_grant_envelope_form: Option<EnvelopeProductFormDescriptor>,
    /// Optional replacement self-grant wrap-coins form descriptor.
    pub self_grant_wrap_coins_form: Option<WrapCoinsFormDescriptor>,
    /// Optional replacement self-grant delivery-statement form descriptor.
    pub self_grant_statement_form: Option<DeliveryStatementFormDescriptor>,
    /// Optional replacement self-grant delivery-proof form descriptor.
    pub self_grant_proof_form: Option<DeliveryProofFormDescriptor>,
    /// Optional replacement self-grant interval form descriptor.
    pub self_grant_interval_form: Option<IntervalIndexFormDescriptor>,
}

/// Builds valid [`EscrowKemAndDeliveryInputFormConstructorParams`].
#[must_use]
pub fn build_escrow_kem_and_delivery_input_form_constructor_params(
    overrides: EscrowKemAndDeliveryInputFormConstructorParamsOverrides,
) -> EscrowKemAndDeliveryInputFormConstructorParams {
    EscrowKemAndDeliveryInputFormConstructorParams {
        parameter_set_form: overrides
            .parameter_set_form
            .unwrap_or(ParameterSetFormDescriptor::C12MpCat5Asset),
        issuance_secret_form: overrides
            .issuance_secret_form
            .unwrap_or(IssuanceSecretFormDescriptor::C12MpCat5Asset),
        issuance_secret_custody_form: overrides.issuance_secret_custody_form.unwrap_or(
            SingleUseFormDescriptor::AssetScoped {
                secret_form: SecretFormDescriptor::IssuanceSecret {
                    declared_byte_length: MAX_C12_MP_ISSUANCE_SECRET_ENCODED_BYTES,
                },
            },
        ),
        credential_product_form: overrides
            .credential_product_form
            .unwrap_or(CredentialProductFormDescriptor::C12MpCat5Asset),
        reissue_witness_form: overrides
            .reissue_witness_form
            .unwrap_or(ReissueWitnessFormDescriptor::C12MpCat5AssetMint),
        capsule_form: overrides
            .capsule_form
            .unwrap_or(CapsuleFormDescriptor::C12MpCat5Asset),
        encapsulated_key_form: overrides
            .encapsulated_key_form
            .unwrap_or(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
        wrapped_piece_group_key_form: overrides
            .wrapped_piece_group_key_form
            .unwrap_or(WrappedPieceGroupKeyFormDescriptor::Kmac256SixtyFourIvSixtyFour),
        sidecar_entry_form: overrides
            .sidecar_entry_form
            .unwrap_or(SidecarEntryFormDescriptor::C12MpCat5AssetKmac256),
        finder_envelope_public_key_form: overrides
            .finder_envelope_public_key_form
            .unwrap_or(EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient),
        self_grant_envelope_form: overrides
            .self_grant_envelope_form
            .unwrap_or(EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe),
        self_grant_wrap_coins_form: overrides
            .self_grant_wrap_coins_form
            .unwrap_or(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
        self_grant_statement_form: overrides
            .self_grant_statement_form
            .unwrap_or(DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset),
        self_grant_proof_form: overrides
            .self_grant_proof_form
            .unwrap_or(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB),
        self_grant_interval_form: overrides
            .self_grant_interval_form
            .unwrap_or(IntervalIndexFormDescriptor::GenesisZero),
    }
}

/// Builds a real validated [`EscrowKemAndDeliveryInputForm`] via [`EscrowKemAndDeliveryInputForm::try_new`].
#[must_use]
pub fn build_escrow_kem_and_delivery_input_form(
    overrides: EscrowKemAndDeliveryInputFormOverrides,
) -> EscrowKemAndDeliveryInputForm {
    EscrowKemAndDeliveryInputForm::try_new(
        build_escrow_kem_and_delivery_input_form_constructor_params(
            EscrowKemAndDeliveryInputFormConstructorParamsOverrides {
                parameter_set_form: overrides.parameter_set_form,
                issuance_secret_form: overrides.issuance_secret_form,
                issuance_secret_custody_form: overrides.issuance_secret_custody_form,
                credential_product_form: overrides.credential_product_form,
                reissue_witness_form: overrides.reissue_witness_form,
                capsule_form: overrides.capsule_form,
                encapsulated_key_form: overrides.encapsulated_key_form,
                wrapped_piece_group_key_form: overrides.wrapped_piece_group_key_form,
                sidecar_entry_form: overrides.sidecar_entry_form,
                finder_envelope_public_key_form: overrides.finder_envelope_public_key_form,
                self_grant_envelope_form: overrides.self_grant_envelope_form,
                self_grant_wrap_coins_form: overrides.self_grant_wrap_coins_form,
                self_grant_statement_form: overrides.self_grant_statement_form,
                self_grant_proof_form: overrides.self_grant_proof_form,
                self_grant_interval_form: overrides.self_grant_interval_form,
            },
        ),
    )
    .expect("built EscrowKemAndDeliveryInputFormConstructorParams satisfy all escrow invariants")
}

/// Optional field overrides for [`build_registration_and_seeding_input_form_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RegistrationAndSeedingInputFormConstructorParamsOverrides {
    /// Optional replacement authority posture.
    pub authority_posture: Option<DeploymentAuthorityPosture>,
    /// Optional replacement deployment hash-card form descriptor.
    pub hash_card_form: Option<DeploymentHashCardFormDescriptor>,
    /// Optional replacement suite identifier form descriptor.
    pub suite_id_form: Option<CompatibilitySuiteIdFormDescriptor>,
    /// Optional replacement parameter-set digest form descriptor.
    pub parameter_set_digest_form: Option<ParameterSetDigestFormDescriptor>,
    /// Optional replacement principal identifier form descriptor.
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement entitlement identifier form descriptor.
    pub entitlement_form: Option<EntitlementIdFormDescriptor>,
    /// Optional replacement minimum settlement finality tier.
    pub min_settlement_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement content-terms form descriptor.
    pub content_terms_form: Option<ContentTermsFormDescriptor>,
    /// Optional replacement handshake key-commitment form descriptor.
    pub handshake_key_commitment_form: Option<HandshakeKeyCommitmentFormDescriptor>,
    /// Optional replacement authority post-quantum anchor form descriptor.
    pub authority_pq_anchor_form: Option<PqKeyCommitmentFormDescriptor>,
    /// Optional replacement signed-intent form descriptor.
    pub signed_intent_form: Option<SignedIntentFormDescriptor>,
    /// Optional replacement `CAIP-2` chain namespace.
    pub caip2_namespace: Option<Caip2ChainNamespace>,
    /// Optional replacement ciphertext swarm locator form descriptor.
    pub ciphertext_locator_form: Option<SwarmLocatorForm>,
    /// Optional replacement sidecar swarm locator form descriptor.
    pub sidecar_locator_form: Option<SwarmLocatorForm>,
    /// Optional replacement durable idempotency scope.
    pub idempotency_scope: Option<ExecutionIdempotencyScopeKind>,
    /// Optional replacement durable outcome record version.
    pub outcome_record_version: Option<SettlementOutcomeRecordVersion>,
    /// Optional replacement durable output-slot custody mode.
    pub output_slot_custody_mode: Option<OutputSlotCustodyMode>,
}

/// Optional field overrides for [`build_registration_and_seeding_input_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RegistrationAndSeedingInputFormOverrides {
    /// Optional replacement authority posture.
    pub authority_posture: Option<DeploymentAuthorityPosture>,
    /// Optional replacement deployment hash-card form descriptor.
    pub hash_card_form: Option<DeploymentHashCardFormDescriptor>,
    /// Optional replacement suite identifier form descriptor.
    pub suite_id_form: Option<CompatibilitySuiteIdFormDescriptor>,
    /// Optional replacement parameter-set digest form descriptor.
    pub parameter_set_digest_form: Option<ParameterSetDigestFormDescriptor>,
    /// Optional replacement principal identifier form descriptor.
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement entitlement identifier form descriptor.
    pub entitlement_form: Option<EntitlementIdFormDescriptor>,
    /// Optional replacement minimum settlement finality tier.
    pub min_settlement_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement content-terms form descriptor.
    pub content_terms_form: Option<ContentTermsFormDescriptor>,
    /// Optional replacement handshake key-commitment form descriptor.
    pub handshake_key_commitment_form: Option<HandshakeKeyCommitmentFormDescriptor>,
    /// Optional replacement authority post-quantum anchor form descriptor.
    pub authority_pq_anchor_form: Option<PqKeyCommitmentFormDescriptor>,
    /// Optional replacement signed-intent form descriptor.
    pub signed_intent_form: Option<SignedIntentFormDescriptor>,
    /// Optional replacement `CAIP-2` chain namespace.
    pub caip2_namespace: Option<Caip2ChainNamespace>,
    /// Optional replacement ciphertext swarm locator form descriptor.
    pub ciphertext_locator_form: Option<SwarmLocatorForm>,
    /// Optional replacement sidecar swarm locator form descriptor.
    pub sidecar_locator_form: Option<SwarmLocatorForm>,
    /// Optional replacement durable idempotency scope.
    pub idempotency_scope: Option<ExecutionIdempotencyScopeKind>,
    /// Optional replacement durable outcome record version.
    pub outcome_record_version: Option<SettlementOutcomeRecordVersion>,
    /// Optional replacement durable output-slot custody mode.
    pub output_slot_custody_mode: Option<OutputSlotCustodyMode>,
}

/// Builds valid [`RegistrationAndSeedingInputFormConstructorParams`].
#[must_use]
pub fn build_registration_and_seeding_input_form_constructor_params(
    overrides: RegistrationAndSeedingInputFormConstructorParamsOverrides,
) -> RegistrationAndSeedingInputFormConstructorParams {
    RegistrationAndSeedingInputFormConstructorParams {
        authority_posture: overrides
            .authority_posture
            .unwrap_or(DeploymentAuthorityPosture::FirstFinderEscrow),
        hash_card_form: overrides
            .hash_card_form
            .unwrap_or(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
        suite_id_form: overrides
            .suite_id_form
            .unwrap_or(CompatibilitySuiteIdFormDescriptor::CanonicalBytes64),
        parameter_set_digest_form: overrides
            .parameter_set_digest_form
            .unwrap_or(ParameterSetDigestFormDescriptor::CanonicalBytes64),
        principal_form: overrides
            .principal_form
            .unwrap_or(PrincipalIdFormDescriptor::ProtocolBytes64),
        entitlement_form: overrides
            .entitlement_form
            .unwrap_or(EntitlementIdFormDescriptor::ProtocolBytes64),
        min_settlement_tier: overrides
            .min_settlement_tier
            .unwrap_or(SettlementTierIdentifier::Hard),
        content_terms_form: overrides
            .content_terms_form
            .unwrap_or(ContentTermsFormDescriptor::RightsHolder),
        handshake_key_commitment_form: overrides
            .handshake_key_commitment_form
            .unwrap_or(HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake),
        authority_pq_anchor_form: overrides
            .authority_pq_anchor_form
            .unwrap_or(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        signed_intent_form: overrides
            .signed_intent_form
            .unwrap_or(SignedIntentFormDescriptor::PqNativeMlDsa87),
        caip2_namespace: overrides
            .caip2_namespace
            .unwrap_or(Caip2ChainNamespace::ChainPq),
        ciphertext_locator_form: overrides.ciphertext_locator_form.unwrap_or(
            SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::EvmAbi,
            },
        ),
        sidecar_locator_form: overrides.sidecar_locator_form.unwrap_or(
            SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::EvmAbi,
            },
        ),
        idempotency_scope: overrides
            .idempotency_scope
            .unwrap_or(ExecutionIdempotencyScopeKind::StageExecution),
        outcome_record_version: overrides
            .outcome_record_version
            .unwrap_or(SettlementOutcomeRecordVersion::V1),
        output_slot_custody_mode: overrides
            .output_slot_custody_mode
            .unwrap_or(OutputSlotCustodyMode::PublicMultiUse),
    }
}

/// Builds a real validated [`RegistrationAndSeedingInputForm`] via [`RegistrationAndSeedingInputForm::try_new`].
#[must_use]
pub fn build_registration_and_seeding_input_form(
    overrides: RegistrationAndSeedingInputFormOverrides,
) -> RegistrationAndSeedingInputForm {
    RegistrationAndSeedingInputForm::try_new(
        build_registration_and_seeding_input_form_constructor_params(
            RegistrationAndSeedingInputFormConstructorParamsOverrides {
                authority_posture: overrides.authority_posture,
                hash_card_form: overrides.hash_card_form,
                suite_id_form: overrides.suite_id_form,
                parameter_set_digest_form: overrides.parameter_set_digest_form,
                principal_form: overrides.principal_form,
                entitlement_form: overrides.entitlement_form,
                min_settlement_tier: overrides.min_settlement_tier,
                content_terms_form: overrides.content_terms_form,
                handshake_key_commitment_form: overrides.handshake_key_commitment_form,
                authority_pq_anchor_form: overrides.authority_pq_anchor_form,
                signed_intent_form: overrides.signed_intent_form,
                caip2_namespace: overrides.caip2_namespace,
                ciphertext_locator_form: overrides.ciphertext_locator_form,
                sidecar_locator_form: overrides.sidecar_locator_form,
                idempotency_scope: overrides.idempotency_scope,
                outcome_record_version: overrides.outcome_record_version,
                output_slot_custody_mode: overrides.output_slot_custody_mode,
            },
        ),
    )
    .expect(
        "built RegistrationAndSeedingInputFormConstructorParams satisfy registration invariants",
    )
}
