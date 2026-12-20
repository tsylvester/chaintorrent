//! `BS32` namespace/protocol/scheme projections, `IW-07` secret-isolation and policy gates, and effect posture for [`super`].

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUsePayloadKind, SingleUseScope,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    CHAIN_PQ_SIGN_INTENT_WALLET_METHOD, Caip2ChainNamespace, IntentActionKind,
    SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{PqKeyCommitmentFormDescriptor, SignatureSchemeId};

use super::interface::{
    EVM_EIP712_SIGN_TYPED_DATA_V4_METHOD, WalletCustodyIsolationPosture, WalletEffectPosture,
    WalletIdentifier, WalletOperationKind, WalletPqAnchorRequirement, WalletPresenceTicketPolicy,
    WalletSecretIsolationCheckReturn, WalletSessionAuthPolicy, WalletSigningProtocol,
};
use super::interface_error::WalletDeclarationError;

impl WalletIdentifier {
    /// Returns `true` iff `self` supports the `CAIP-2` `namespace` (`BS32`: `Eip1193` admits `Eip155` alone).
    #[must_use]
    pub const fn admits_caip2_namespace(self, namespace: Caip2ChainNamespace) -> bool {
        match (self, namespace) {
            (Self::Eip1193, Caip2ChainNamespace::Eip155) => true,
            (Self::Eip1193, Caip2ChainNamespace::ChainPq) => false,
            (Self::WalletConnect, Caip2ChainNamespace::Eip155 | Caip2ChainNamespace::ChainPq) => {
                true
            }
        }
    }

    /// Returns `true` iff `self` supports `protocol`.
    #[must_use]
    pub const fn admits_signing_protocol(self, protocol: WalletSigningProtocol) -> bool {
        self.admits_caip2_namespace(protocol.caip2_namespace())
    }
}

impl WalletSigningProtocol {
    /// Projects the canonical signing protocol for `namespace`.
    #[must_use]
    pub const fn for_caip2_namespace(namespace: Caip2ChainNamespace) -> Self {
        match namespace {
            Caip2ChainNamespace::Eip155 => Self::Eip712TypedDataV4,
            Caip2ChainNamespace::ChainPq => Self::ChainPqCtSignIntent,
        }
    }

    /// Returns the canonical external-wallet RPC method name for `self`.
    #[must_use]
    pub const fn rpc_method_name(self) -> &'static str {
        match self {
            Self::Eip712TypedDataV4 => EVM_EIP712_SIGN_TYPED_DATA_V4_METHOD,
            Self::ChainPqCtSignIntent => CHAIN_PQ_SIGN_INTENT_WALLET_METHOD,
        }
    }

    /// Returns the `CAIP-2` chain namespace bound to `self`.
    #[must_use]
    pub const fn caip2_namespace(self) -> Caip2ChainNamespace {
        match self {
            Self::Eip712TypedDataV4 => Caip2ChainNamespace::Eip155,
            Self::ChainPqCtSignIntent => Caip2ChainNamespace::ChainPq,
        }
    }

    /// Returns the principal width form descriptor bound to `self`.
    #[must_use]
    pub const fn principal_form(self) -> PrincipalIdFormDescriptor {
        match self {
            Self::Eip712TypedDataV4 => PrincipalIdFormDescriptor::EvmBytes20,
            Self::ChainPqCtSignIntent => PrincipalIdFormDescriptor::ProtocolBytes64,
        }
    }

    /// Returns the emitted `SignedIntentFormDescriptor` bound to `self`.
    #[must_use]
    pub const fn signed_intent_form(self) -> SignedIntentFormDescriptor {
        match self {
            Self::Eip712TypedDataV4 => SignedIntentFormDescriptor::EvmEip712,
            Self::ChainPqCtSignIntent => SignedIntentFormDescriptor::PqNativeMlDsa87,
        }
    }

    /// Evaluates `BS32` signer-scheme authority for `(self, action_kind)`.
    #[must_use]
    pub const fn admits_signer_scheme(
        self,
        scheme_id: SignatureSchemeId,
        action_kind: IntentActionKind,
    ) -> bool {
        match self {
            Self::ChainPqCtSignIntent => scheme_id.has_pq_rotation_and_migration_authority(),
            Self::Eip712TypedDataV4 => match action_kind {
                IntentActionKind::RotatePqKeyCommitment => {
                    scheme_id.has_pq_rotation_and_migration_authority()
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
                | IntentActionKind::RevokeVerifierKey => match scheme_id {
                    SignatureSchemeId::MlDsa87
                    | SignatureSchemeId::MlDsa65
                    | SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
                    | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512
                    | SignatureSchemeId::Ed25519
                    | SignatureSchemeId::Secp256k1
                    | SignatureSchemeId::EcdsaP256
                    | SignatureSchemeId::EcdsaP384 => true,
                },
            },
        }
    }
}

impl WalletOperationKind {
    /// Returns `true` iff `self` requires a `WalletSigningRequest` input.
    #[must_use]
    pub const fn requires_signing_request(self) -> bool {
        match self {
            Self::InspectActiveSession => false,
            Self::SignExplicitNonceIntent => true,
        }
    }

    /// Returns `true` iff `self` emits a move-only `SignedIntentProduct`.
    #[must_use]
    pub const fn emits_signed_intent(self) -> bool {
        match self {
            Self::InspectActiveSession => false,
            Self::SignExplicitNonceIntent => true,
        }
    }
}

impl WalletCustodyIsolationPosture {
    /// External wallets never hold envelope, issuance, or derivation secrets (`false`, `IW-07`).
    #[must_use]
    pub const fn holds_envelope_or_issuance_secrets(self) -> bool {
        match self {
            Self::SigningOnlyZeroCustodySecrets => false,
        }
    }

    /// Refuses all custody-protected and non-`VerificationSecret` memory-only secret descriptors (`IW-07`).
    pub fn verify_secret_isolation(
        self,
        secret_form: SecretFormDescriptor,
    ) -> WalletSecretIsolationCheckReturn {
        match self {
            Self::SigningOnlyZeroCustodySecrets => {
                let material_kind = secret_form.material_kind();
                match secret_form.custody_class() {
                    SecretCustodyClass::CustodyProtected => {
                        Err(WalletDeclarationError::CustodySecretForbiddenInExternalWallet {
                            material_kind,
                        })
                    }
                    SecretCustodyClass::MemoryOnly => match material_kind {
                        SecretMaterialKind::VerificationSecret => Ok(secret_form),
                        SecretMaterialKind::IdentitySigningKey
                        | SecretMaterialKind::PostQuantumAnchorKey
                        | SecretMaterialKind::RecipientEnvelopeSecret
                        | SecretMaterialKind::IssuanceSecret
                        | SecretMaterialKind::HolderSeed
                        | SecretMaterialKind::PublisherDerivationSeed
                        | SecretMaterialKind::WrappingKey => {
                            Err(WalletDeclarationError::CustodySecretForbiddenInExternalWallet {
                                material_kind,
                            })
                        }
                        SecretMaterialKind::DecryptedCredential
                        | SecretMaterialKind::PieceGroupKey
                        | SecretMaterialKind::CipherState
                        | SecretMaterialKind::EphemeralPairingSecret
                        | SecretMaterialKind::TrapdoorSetupIntermediate
                        | SecretMaterialKind::ProtocolWitness
                        | SecretMaterialKind::DerivedKeyMaterial
                        | SecretMaterialKind::EntropyDraw => Err(
                            WalletDeclarationError::CryptographicRuntimeSecretForbiddenInExternalWallet {
                                material_kind,
                            },
                        ),
                    },
                }
            }
        }
    }
}

impl WalletPqAnchorRequirement {
    /// Returns `true` iff `form` satisfies `self`'s post-quantum anchor policy.
    #[must_use]
    pub const fn admits_form(self, form: Option<PqKeyCommitmentFormDescriptor>) -> bool {
        match (self, form) {
            (
                Self::NotRequired,
                None
                | Some(
                    PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor
                    | PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                ),
            ) => true,
            (
                Self::InitialOrRotatedMlDsa87,
                Some(
                    PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor
                    | PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                ),
            ) => true,
            (
                Self::RotationGuardedMlDsa87,
                Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
            ) => true,
            (Self::InitialOrRotatedMlDsa87, None)
            | (
                Self::RotationGuardedMlDsa87,
                None | Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
            ) => false,
        }
    }
}

impl WalletPresenceTicketPolicy {
    /// Returns `true` iff `form` satisfies `self` while refusing secret-backed and non-presence wrappers (`IW-07`).
    #[must_use]
    pub fn admits_single_use_form(self, form: Option<SingleUseFormDescriptor>) -> bool {
        match (self, form) {
            (Self::OptionalPublicPresenceNonce, None) => true,
            (Self::MandatoryConfirmation, None) => false,
            (Self::OptionalPublicPresenceNonce | Self::MandatoryConfirmation, Some(descriptor)) => {
                match (
                    descriptor.payload_kind(),
                    descriptor.scope(),
                    descriptor.public_material_kind(),
                ) {
                    (
                        SingleUsePayloadKind::Public,
                        SingleUseScope::Unscoped,
                        Some(PublicSingleUseMaterialKind::PresenceConfirmationNonce),
                    ) => true,
                    (
                        SingleUsePayloadKind::Secret,
                        SingleUseScope::Unscoped
                        | SingleUseScope::AssetScope
                        | SingleUseScope::EntitlementScope,
                        None
                        | Some(
                            PublicSingleUseMaterialKind::DeploymentId
                            | PublicSingleUseMaterialKind::PayloadCipherIv
                            | PublicSingleUseMaterialKind::SignedIntent
                            | PublicSingleUseMaterialKind::ClaimVoucher
                            | PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                        ),
                    )
                    | (
                        SingleUsePayloadKind::Public,
                        SingleUseScope::AssetScope | SingleUseScope::EntitlementScope,
                        None
                        | Some(
                            PublicSingleUseMaterialKind::DeploymentId
                            | PublicSingleUseMaterialKind::PayloadCipherIv
                            | PublicSingleUseMaterialKind::SignedIntent
                            | PublicSingleUseMaterialKind::ClaimVoucher
                            | PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                        ),
                    )
                    | (
                        SingleUsePayloadKind::Public,
                        SingleUseScope::Unscoped,
                        None
                        | Some(
                            PublicSingleUseMaterialKind::DeploymentId
                            | PublicSingleUseMaterialKind::PayloadCipherIv
                            | PublicSingleUseMaterialKind::SignedIntent
                            | PublicSingleUseMaterialKind::ClaimVoucher,
                        ),
                    ) => false,
                }
            }
        }
    }
}

impl WalletSessionAuthPolicy {
    /// Returns `true` iff `form` satisfies `self` while upholding `IW-07` secret isolation.
    #[must_use]
    pub fn admits_secret_form(self, form: Option<SecretFormDescriptor>) -> bool {
        match (self, form) {
            (Self::NoTransportAuthSecret, None) => true,
            (Self::NoTransportAuthSecret, Some(_secret_form)) => false,
            (Self::MemoryOnlyVerificationToken, None) => true,
            (Self::MemoryOnlyVerificationToken, Some(secret_form)) => {
                WalletCustodyIsolationPosture::SigningOnlyZeroCustodySecrets
                    .verify_secret_isolation(secret_form)
                    .is_ok()
            }
        }
    }
}

impl WalletEffectPosture {
    /// Returns `false`: `wallet-port` performs zero irreversible ledger or custody mutation.
    #[must_use]
    pub const fn performs_irreversible_effect(self) -> bool {
        match self {
            Self::SigningOnlyNonIrreversible => false,
        }
    }

    /// Returns `true`: an external user rejection or chain mismatch can arise after pre-fold admission.
    #[must_use]
    pub const fn can_raise_post_admission_refusal(self) -> bool {
        match self {
            Self::SigningOnlyNonIrreversible => true,
        }
    }

    /// Returns `false`: no irreversible effect precedes any refusal.
    #[must_use]
    pub const fn refusal_can_follow_own_effect(self) -> bool {
        match self {
            Self::SigningOnlyNonIrreversible => false,
        }
    }
}
