//! [`EvmChainFormsDeclaration`] constructor, static projections, closed-set predicates, and stage plan builder for [`super`] (`CR-09`, `LC-13`, `BS33`, `S32`, `X33`).

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use chain_forms_port::declaration::{
    ChainFormsCrashRepetition, ChainFormsDeclaration, ChainFormsEffectPosture,
    ChainFormsIdentifier, ChainFormsInnerSelections, ChainFormsOperationKind,
    ChainFormsPlanConstructorParams, ChainFormsPlanParams, ChainIdentityFormDescriptor,
    ChainIntentTranscriptFormDescriptor, ChainWordLayout,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::AlgebraicCapabilityChoice;
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimVoucherFormDescriptor, IntentActionKind, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::settings::EvmChainFormsSettings;

use super::interface::{
    EVM_ADMITTED_CAPABILITY_CHOICES, EVM_ADMITTED_COMMITMENT_SCHEMES,
    EVM_ADMITTED_COMPATIBILITY_STATEMENT_FORMS, EVM_ADMITTED_OPERATIONS,
    EVM_ADMITTED_SINGLE_USE_MATERIAL_KINDS, EVM_CHAIN_FORMS_MEMBER_DECLARATION,
    EvmChainFormsDeclaration, EvmChainFormsDeclarationConstructorParams,
    EvmDeliveryTranscriptFamily, EvmIntentSignerAuthorityClass, EvmPopTranscriptFamily,
    EvmStagePlanParams,
};

impl EvmChainFormsDeclaration {
    /// Infallibly constructs the static Stage-1 `Base` EVM member declaration from admitted [`EvmChainFormsSettings`] and [`EVM_CHAIN_FORMS_MEMBER_DECLARATION`] (`CR-09`, `LC-13`, `BS33`, `S32`, `X33`).
    #[must_use]
    pub const fn new(params: EvmChainFormsDeclarationConstructorParams) -> Self {
        Self {
            settings: params.settings,
            port_declaration: EVM_CHAIN_FORMS_MEMBER_DECLARATION,
        }
    }

    /// Projects the admitted Stage-1 `Base` EVM zero-setting configuration value (`CR-09`, `LC-13`).
    #[must_use]
    pub const fn settings(&self) -> EvmChainFormsSettings {
        self.settings
    }

    /// Projects the canonical [`ChainFormsDeclaration`] equal to [`chain_forms_port::declaration::EVM_CHAIN_FORMS_DECLARATION`].
    #[must_use]
    pub const fn port_declaration(&self) -> ChainFormsDeclaration {
        self.port_declaration
    }

    /// Projects [`ChainFormsIdentifier::Evm`].
    #[must_use]
    pub const fn member_identifier(&self) -> ChainFormsIdentifier {
        self.port_declaration.identifier
    }

    /// Projects [`SuiteChainFormsIdentifier::Evm`].
    #[must_use]
    pub const fn suite_chain_forms(&self) -> SuiteChainFormsIdentifier {
        self.port_declaration.identifier.to_suite_chain_forms()
    }

    /// Projects [`ChainWordLayout::EvmWords256`] (`32`-byte EVM word alignment, `BS33`).
    #[must_use]
    pub const fn word_layout(&self) -> ChainWordLayout {
        self.port_declaration.word_layout
    }

    /// Projects [`ChainIdentityFormDescriptor::EvmBytes20`].
    #[must_use]
    pub const fn identity_form(&self) -> ChainIdentityFormDescriptor {
        self.port_declaration.identity_form
    }

    /// Projects [`PrincipalIdFormDescriptor::EvmBytes20`] (`20` B).
    #[must_use]
    pub const fn principal_form(&self) -> PrincipalIdFormDescriptor {
        self.port_declaration.principal_form
    }

    /// Projects [`EntitlementIdFormDescriptor::EvmUint256`] (`32` B).
    #[must_use]
    pub const fn entitlement_form(&self) -> EntitlementIdFormDescriptor {
        self.port_declaration.entitlement_form
    }

    /// Projects [`Caip2ChainNamespace::Eip155`].
    #[must_use]
    pub const fn caip2_namespace(&self) -> Caip2ChainNamespace {
        self.port_declaration.caip2_namespace
    }

    /// Projects [`ChainIntentTranscriptFormDescriptor::EvmEip712`] (`32`-byte `EIP-712` digests).
    #[must_use]
    pub const fn intent_transcript_form(&self) -> ChainIntentTranscriptFormDescriptor {
        self.port_declaration.identifier.intent_transcript_form()
    }

    /// Projects [`SignedIntentFormDescriptor::EvmEip712`].
    #[must_use]
    pub const fn signed_intent_form(&self) -> SignedIntentFormDescriptor {
        self.port_declaration.identifier.signed_intent_form()
    }

    /// Projects [`ClaimVoucherFormDescriptor::BaseDualSigned`].
    #[must_use]
    pub const fn claim_voucher_form(&self) -> ClaimVoucherFormDescriptor {
        self.port_declaration.identifier.claim_voucher_form()
    }

    /// Projects [`PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor`] (`X33`).
    #[must_use]
    pub const fn required_pq_anchor_form(&self) -> PqKeyCommitmentFormDescriptor {
        self.port_declaration
            .identity_form
            .required_pq_anchor_form()
    }

    /// Projects [`ReplayKeyingModeIdentifier::IntentCounter`] (`X33`).
    #[must_use]
    pub const fn required_replay_keying_mode(&self) -> ReplayKeyingModeIdentifier {
        self.port_declaration.required_replay_mode
    }

    /// Reports whether genesis principal derivation requires a handshake key-commitment slot (`true` on Stage-1 `Base` EVM).
    #[must_use]
    pub const fn requires_handshake_key_commitment_slot(&self) -> bool {
        self.port_declaration
            .identity_form
            .requires_handshake_key_commitment_slot()
    }

    /// Projects [`ChainFormsEffectPosture::PureStatelessTransform`] (`performs_irreversible_effect == false`).
    #[must_use]
    pub const fn effect_posture(&self) -> ChainFormsEffectPosture {
        self.port_declaration.effect_posture
    }

    /// Projects [`ChainFormsCrashRepetition::PureDeterministicIdempotent`].
    #[must_use]
    pub const fn crash_repetition(&self) -> ChainFormsCrashRepetition {
        self.port_declaration.crash_repetition
    }

    /// Projects [`ChainFormsInnerSelections::None`] (`0` signature-concrete or `entropy-port` collaborators).
    #[must_use]
    pub const fn inner_selections(&self) -> ChainFormsInnerSelections {
        self.port_declaration.inner_selections
    }

    /// Reports whether Stage-1 `Base` EVM chain forms can raise post-admission runtime value refusals (`true`).
    #[must_use]
    pub const fn can_raise_post_admission_refusal(&self) -> bool {
        self.port_declaration.can_raise_post_admission_refusal
    }

    /// Reports whether transcript fingerprinting requires secret-free [`boundary_wrappers::secret_wrapper::SecretWrapper::keyed_digest`] (`true`).
    #[must_use]
    pub const fn requires_secret_free_keyed_digest(&self) -> bool {
        true
    }

    /// Returns the strictly ascending slice of admitted [`EvmDeliveryTranscriptFamily`] variants.
    #[must_use]
    pub const fn admitted_delivery_transcript_families(
        &self,
    ) -> &'static [EvmDeliveryTranscriptFamily] {
        &EvmDeliveryTranscriptFamily::ALL
    }

    /// Returns the strictly ascending slice of admitted [`EvmPopTranscriptFamily`] variants.
    #[must_use]
    pub const fn admitted_pop_transcript_families(&self) -> &'static [EvmPopTranscriptFamily] {
        &EvmPopTranscriptFamily::ALL
    }

    /// Returns the strictly ascending slice of admitted [`AlgebraicCapabilityChoice`] suites.
    #[must_use]
    pub const fn admitted_capability_choices(&self) -> &'static [AlgebraicCapabilityChoice] {
        &EVM_ADMITTED_CAPABILITY_CHOICES
    }

    /// Returns the strictly ascending slice of admitted [`CompatibilityStatementFormDescriptor`] variants.
    #[must_use]
    pub const fn admitted_compatibility_statement_forms(
        &self,
    ) -> &'static [CompatibilityStatementFormDescriptor] {
        &EVM_ADMITTED_COMPATIBILITY_STATEMENT_FORMS
    }

    /// Returns the strictly ascending slice of admitted [`CommitmentSchemeId`] schemes.
    #[must_use]
    pub const fn admitted_commitment_schemes(&self) -> &'static [CommitmentSchemeId] {
        &EVM_ADMITTED_COMMITMENT_SCHEMES
    }

    /// Returns the strictly ascending slice of admitted move-only [`PublicSingleUseMaterialKind`] artifacts.
    #[must_use]
    pub const fn admitted_single_use_material_kinds(
        &self,
    ) -> &'static [PublicSingleUseMaterialKind] {
        &EVM_ADMITTED_SINGLE_USE_MATERIAL_KINDS
    }

    /// Returns the strictly ascending slice of admitted [`ChainFormsOperationKind`] operations.
    #[must_use]
    pub const fn admitted_operations(&self) -> &'static [ChainFormsOperationKind] {
        &EVM_ADMITTED_OPERATIONS
    }

    /// Delegates [`AlgebraicCapabilityChoice`] admission to [`ChainFormsIdentifier::Evm`] (`CR-09`, `S32`).
    #[must_use]
    pub const fn admits_capability_choice(
        &self,
        capability_choice: AlgebraicCapabilityChoice,
    ) -> bool {
        self.port_declaration
            .identifier
            .admits_capability_choice(capability_choice)
    }

    /// Delegates [`CompatibilityStatementFormDescriptor`] admission to [`ChainFormsIdentifier::Evm`] (`CR-09`, `S32`).
    #[must_use]
    pub const fn admits_compatibility_statement_form(
        &self,
        statement_form: CompatibilityStatementFormDescriptor,
    ) -> bool {
        self.port_declaration
            .identifier
            .admits_compatibility_statement_form(statement_form)
    }

    /// Exhaustively evaluates Stage-1 `Base` EVM [`CommitmentSchemeId`] admission (`CtMerkle512_4kV1` and `Blake3Bao1k`, `CR-09`, `BS33`).
    #[must_use]
    pub const fn admits_commitment_scheme(&self, scheme_id: CommitmentSchemeId) -> bool {
        match scheme_id {
            CommitmentSchemeId::CtMerkle512_4kV1 | CommitmentSchemeId::Blake3Bao1k => true,
        }
    }

    /// Delegates [`DidDocumentAnchorFormDescriptor`] admission to [`ChainIdentityFormDescriptor::EvmBytes20`], admitting solely [`DidDocumentAnchorFormDescriptor::OnChainJcsDigest`].
    #[must_use]
    pub const fn admits_did_anchor_form(
        &self,
        did_anchor_form: DidDocumentAnchorFormDescriptor,
    ) -> bool {
        self.port_declaration
            .identity_form
            .admits_did_anchor_form(did_anchor_form)
    }

    /// Exhaustively evaluates Stage-1 `Base` EVM handshake key-commitment admission (`PostQuantumOrHybridHandshake` and `LaunchStageHandshake` admitted; `AnySchemeSigner` refused, `CR-09`, `BS33`).
    #[must_use]
    pub const fn admits_handshake_key_commitment_form(
        &self,
        handshake_form: HandshakeKeyCommitmentFormDescriptor,
    ) -> bool {
        match handshake_form {
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake
            | HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake => true,
            HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner => false,
        }
    }

    /// Exhaustively admits non-zero-length [`SingleUseFormDescriptor::PublicUnscoped`] forms for `DeploymentId`, `SignedIntent`, and `ClaimVoucher`, refusing secret-backed, zero-length, and unrelated public forms (`CR-09`, `LC-13`, `X33`).
    #[must_use]
    pub const fn admits_single_use_form(&self, form_descriptor: SingleUseFormDescriptor) -> bool {
        match form_descriptor {
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind,
                declared_byte_length,
            } => {
                if declared_byte_length == 0 {
                    return false;
                }
                match material_kind {
                    PublicSingleUseMaterialKind::DeploymentId
                    | PublicSingleUseMaterialKind::SignedIntent
                    | PublicSingleUseMaterialKind::ClaimVoucher => true,
                    PublicSingleUseMaterialKind::PayloadCipherIv
                    | PublicSingleUseMaterialKind::PresenceConfirmationNonce => false,
                }
            }
            SingleUseFormDescriptor::Unscoped { .. }
            | SingleUseFormDescriptor::AssetScoped { .. }
            | SingleUseFormDescriptor::EntitlementScoped { .. } => false,
        }
    }

    /// Exhaustively classifies `action_kind` as [`EvmIntentSignerAuthorityClass::PostQuantumRotationAnchor`] for `RotatePqKeyCommitment` and [`EvmIntentSignerAuthorityClass::DeviceRegistryAccount`] for all other `25` actions (`LC-13`, `X33`).
    #[must_use]
    pub const fn intent_signer_authority_class(
        &self,
        action_kind: IntentActionKind,
    ) -> EvmIntentSignerAuthorityClass {
        match action_kind {
            IntentActionKind::RotatePqKeyCommitment => {
                EvmIntentSignerAuthorityClass::PostQuantumRotationAnchor
            }
            IntentActionKind::BindHandshakeKey
            | IntentActionKind::AdmitDevice
            | IntentActionKind::RescopeDevice
            | IntentActionKind::RevokeDevice
            | IntentActionKind::RegisterEnvelopeKeys
            | IntentActionKind::RequestGrants
            | IntentActionKind::WithdrawGrantRequests
            | IntentActionKind::Grant
            | IntentActionKind::Mint
            | IntentActionKind::Lock
            | IntentActionKind::Deliver
            | IntentActionKind::WithdrawLapsedLock
            | IntentActionKind::Replace
            | IntentActionKind::RegisterAsset
            | IntentActionKind::RegisterDeployment
            | IntentActionKind::AddSidecar
            | IntentActionKind::RegisterParameterSet
            | IntentActionKind::RetireParameterSet
            | IntentActionKind::RegisterEscrow
            | IntentActionKind::ClaimEscrow
            | IntentActionKind::TransferAuthority
            | IntentActionKind::RotateSourceKey
            | IntentActionKind::RevokeSourceKey
            | IntentActionKind::RotateVerifierKey
            | IntentActionKind::RevokeVerifierKey => {
                EvmIntentSignerAuthorityClass::DeviceRegistryAccount
            }
        }
    }

    /// Delegates Stage-1 `Base` EVM intent-signer verification to [`ChainFormsIdentifier::Evm`], restricting `RotatePqKeyCommitment` strictly to [`SignatureSchemeId::MlDsa87`] (`LC-13`, `X33`).
    #[must_use]
    pub const fn admits_intent_signer_scheme(
        &self,
        scheme_id: SignatureSchemeId,
        action_kind: IntentActionKind,
    ) -> bool {
        self.port_declaration
            .identifier
            .admits_intent_signer_scheme(scheme_id, action_kind)
    }

    /// Infallibly derives coherent validated-by-construction [`ChainFormsPlanParams`] for [`ChainFormsIdentifier::Evm`] with zero hidden production defaults (`CR-09`, `LC-13`, `BS33`).
    #[must_use]
    pub const fn plan_params_for_stage(&self, params: EvmStagePlanParams) -> ChainFormsPlanParams {
        ChainFormsPlanParams::for_identifier(ChainFormsPlanConstructorParams {
            identifier: self.port_declaration.identifier,
            release_compatibility_form: params.release_compatibility_form,
            expected_settlement_tier_floor: params.expected_settlement_tier_floor,
            expected_hash_card_form: params.expected_hash_card_form,
            expected_content_terms_form: params.expected_content_terms_form,
            expected_payment_asset_form: params.expected_payment_asset_form,
        })
    }
}
