//! Layer-role, domain-context policy, replay-binding, effect-profile, cross-slot relation, and inherited-property identifier implementations (`CR-03`, `LC08`, `S40`, `X33`).

use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use protocol_products::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};

use super::identifiers::{admit_by_name, admit_by_u8_wire_code};
use super::interface::{
    MAX_SIGNATURE_DOMAIN_CONTEXT_BYTES, MIN_NON_EMPTY_DOMAIN_CONTEXT_BYTES,
    SignatureByteWidthBounds, SignatureContextPolicy, SignatureContextPolicyAdmissionReturn,
    SignatureDeclarationDomain, SignatureEffectProfile, SignatureEffectProfileAdmissionReturn,
    SignatureInheritedProperty, SignatureInheritedPropertyAdmissionReturn, SignatureLayerRole,
    SignatureLayerRoleAdmissionReturn, SignatureReplayBinding, SignatureReplayBindingKind,
    SignatureReplayBindingKindAdmissionReturn, SignatureReplayBindingValidationReturn,
    SignatureSlotRelation, SignatureSlotRelationAdmissionReturn,
};
use super::interface_error::SignatureDeclarationError;

macro_rules! impl_u8_identifier_admissions {
    ($ty:ty, $ret:ty, $domain:expr) => {
        impl $ty {
            /// Admits boundary text into its owning variant.
            pub fn try_from_name(name: &str) -> $ret {
                admit_by_name(&Self::ALL, Self::name, $domain, name)
            }

            /// Admits a boundary `u8` wire code into its owning variant.
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                admit_by_u8_wire_code(&Self::ALL, Self::wire_code, $domain, wire_code)
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = SignatureDeclarationError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = SignatureDeclarationError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl SignatureLayerRole {
    /// Complete ordered array of all eight closed [`SignatureLayerRole`] variants.
    pub const ALL: [Self; 8] = [
        Self::HandshakeAndContent,
        Self::DidRfc9964Profile,
        Self::ClaimVoucherAttestation,
        Self::BaseChainAccountAndIntent,
        Self::ChainPqNativeIntent,
        Self::ChainPqContractSigner,
        Self::PqAnchorRotationAndMigration,
        Self::UpstreamIngestAttestation,
    ];

    /// Total canonical lowercase snake-case spelling for this layer role.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::HandshakeAndContent => "handshake_and_content",
            Self::DidRfc9964Profile => "did_rfc9964_profile",
            Self::ClaimVoucherAttestation => "claim_voucher_attestation",
            Self::BaseChainAccountAndIntent => "base_chain_account_and_intent",
            Self::ChainPqNativeIntent => "chain_pq_native_intent",
            Self::ChainPqContractSigner => "chain_pq_contract_signer",
            Self::PqAnchorRotationAndMigration => "pq_anchor_rotation_and_migration",
            Self::UpstreamIngestAttestation => "upstream_ingest_attestation",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=8_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::HandshakeAndContent => 1,
            Self::DidRfc9964Profile => 2,
            Self::ClaimVoucherAttestation => 3,
            Self::BaseChainAccountAndIntent => 4,
            Self::ChainPqNativeIntent => 5,
            Self::ChainPqContractSigner => 6,
            Self::PqAnchorRotationAndMigration => 7,
            Self::UpstreamIngestAttestation => 8,
        }
    }

    /// Returns `true` if `scheme_id` holds signing/verifying authority on `self` (`CR-03`, `LC08`, `S40`, `X33`).
    #[must_use]
    pub const fn admits_scheme(self, scheme_id: SignatureSchemeId) -> bool {
        match self {
            Self::HandshakeAndContent => match scheme_id {
                SignatureSchemeId::MlDsa87
                | SignatureSchemeId::MlDsa65
                | SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
                | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512
                | SignatureSchemeId::Ed25519 => true,
                SignatureSchemeId::Secp256k1
                | SignatureSchemeId::EcdsaP256
                | SignatureSchemeId::EcdsaP384 => false,
            },
            Self::DidRfc9964Profile => match scheme_id {
                SignatureSchemeId::MlDsa87 | SignatureSchemeId::MlDsa65 => true,
                SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
                | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512
                | SignatureSchemeId::Ed25519
                | SignatureSchemeId::Secp256k1
                | SignatureSchemeId::EcdsaP256
                | SignatureSchemeId::EcdsaP384 => false,
            },
            Self::ClaimVoucherAttestation => match scheme_id {
                SignatureSchemeId::MlDsa87
                | SignatureSchemeId::Ed25519
                | SignatureSchemeId::Secp256k1
                | SignatureSchemeId::EcdsaP256
                | SignatureSchemeId::EcdsaP384 => true,
                SignatureSchemeId::MlDsa65
                | SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
                | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512 => false,
            },
            Self::BaseChainAccountAndIntent => match scheme_id {
                SignatureSchemeId::MlDsa87
                | SignatureSchemeId::MlDsa65
                | SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
                | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512
                | SignatureSchemeId::Ed25519
                | SignatureSchemeId::Secp256k1
                | SignatureSchemeId::EcdsaP256
                | SignatureSchemeId::EcdsaP384 => true,
            },
            Self::ChainPqNativeIntent | Self::PqAnchorRotationAndMigration => match scheme_id {
                SignatureSchemeId::MlDsa87 => true,
                SignatureSchemeId::MlDsa65
                | SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
                | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512
                | SignatureSchemeId::Ed25519
                | SignatureSchemeId::Secp256k1
                | SignatureSchemeId::EcdsaP256
                | SignatureSchemeId::EcdsaP384 => false,
            },
            Self::ChainPqContractSigner => match scheme_id {
                SignatureSchemeId::MlDsa87
                | SignatureSchemeId::MlDsa65
                | SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
                | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512 => true,
                SignatureSchemeId::Ed25519
                | SignatureSchemeId::Secp256k1
                | SignatureSchemeId::EcdsaP256
                | SignatureSchemeId::EcdsaP384 => false,
            },
            Self::UpstreamIngestAttestation => match scheme_id {
                SignatureSchemeId::EcdsaP256 | SignatureSchemeId::EcdsaP384 => true,
                SignatureSchemeId::MlDsa87
                | SignatureSchemeId::MlDsa65
                | SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
                | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512
                | SignatureSchemeId::Ed25519
                | SignatureSchemeId::Secp256k1 => false,
            },
        }
    }

    /// Returns `true` if `(self, scheme_id, policy)` satisfies scheme admission and domain-context policy (`CR-03`).
    #[must_use]
    pub const fn admits_context_policy(
        self,
        scheme_id: SignatureSchemeId,
        policy: SignatureContextPolicy,
    ) -> bool {
        if !self.admits_scheme(scheme_id) {
            return false;
        }
        match policy {
            SignatureContextPolicy::RequiredNonEmpty => match self {
                Self::DidRfc9964Profile => false,
                Self::HandshakeAndContent
                | Self::ClaimVoucherAttestation
                | Self::BaseChainAccountAndIntent
                | Self::ChainPqNativeIntent
                | Self::ChainPqContractSigner
                | Self::PqAnchorRotationAndMigration
                | Self::UpstreamIngestAttestation => true,
            },
            SignatureContextPolicy::EmptyExternalStandard => match self {
                Self::DidRfc9964Profile | Self::UpstreamIngestAttestation => true,
                Self::BaseChainAccountAndIntent => match scheme_id {
                    SignatureSchemeId::Secp256k1 => true,
                    SignatureSchemeId::MlDsa87
                    | SignatureSchemeId::MlDsa65
                    | SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
                    | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512
                    | SignatureSchemeId::Ed25519
                    | SignatureSchemeId::EcdsaP256
                    | SignatureSchemeId::EcdsaP384 => false,
                },
                Self::HandshakeAndContent
                | Self::ClaimVoucherAttestation
                | Self::ChainPqNativeIntent
                | Self::ChainPqContractSigner
                | Self::PqAnchorRotationAndMigration => false,
            },
        }
    }

    /// Returns the mandatory explicit replay-keying mode for `self` (`None` on non-counter layers, `X33`).
    #[must_use]
    pub const fn required_replay_keying_mode(self) -> Option<ReplayKeyingModeIdentifier> {
        match self {
            Self::HandshakeAndContent
            | Self::DidRfc9964Profile
            | Self::UpstreamIngestAttestation => None,
            Self::ClaimVoucherAttestation => Some(ReplayKeyingModeIdentifier::VoucherIdentifier),
            Self::BaseChainAccountAndIntent
            | Self::ChainPqNativeIntent
            | Self::ChainPqContractSigner => Some(ReplayKeyingModeIdentifier::IntentCounter),
            Self::PqAnchorRotationAndMigration => Some(ReplayKeyingModeIdentifier::RotationCounter),
        }
    }

    /// Returns [`SecretMaterialKind::PostQuantumAnchorKey`] on [`Self::PqAnchorRotationAndMigration`] and [`SecretMaterialKind::IdentitySigningKey`] on all other layers.
    #[must_use]
    pub const fn required_secret_material_kind(self) -> SecretMaterialKind {
        match self {
            Self::PqAnchorRotationAndMigration => SecretMaterialKind::PostQuantumAnchorKey,
            Self::HandshakeAndContent
            | Self::DidRfc9964Profile
            | Self::ClaimVoucherAttestation
            | Self::BaseChainAccountAndIntent
            | Self::ChainPqNativeIntent
            | Self::ChainPqContractSigner
            | Self::UpstreamIngestAttestation => SecretMaterialKind::IdentitySigningKey,
        }
    }
}

impl_u8_identifier_admissions!(
    SignatureLayerRole,
    SignatureLayerRoleAdmissionReturn,
    SignatureDeclarationDomain::LayerRole
);

impl SignatureContextPolicy {
    /// Complete ordered array of both closed [`SignatureContextPolicy`] variants.
    pub const ALL: [Self; 2] = [Self::RequiredNonEmpty, Self::EmptyExternalStandard];

    /// Total canonical lowercase snake-case spelling for this domain-context policy.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RequiredNonEmpty => "required_non_empty",
            Self::EmptyExternalStandard => "empty_external_standard",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::RequiredNonEmpty => 1,
            Self::EmptyExternalStandard => 2,
        }
    }

    /// Projects `1..=255` for [`Self::RequiredNonEmpty`] and `0..=0` for [`Self::EmptyExternalStandard`].
    #[must_use]
    pub const fn context_byte_bounds(self) -> SignatureByteWidthBounds {
        match self {
            Self::RequiredNonEmpty => SignatureByteWidthBounds {
                min_bytes: MIN_NON_EMPTY_DOMAIN_CONTEXT_BYTES,
                max_bytes: MAX_SIGNATURE_DOMAIN_CONTEXT_BYTES,
            },
            Self::EmptyExternalStandard => SignatureByteWidthBounds {
                min_bytes: 0,
                max_bytes: 0,
            },
        }
    }
}

impl_u8_identifier_admissions!(
    SignatureContextPolicy,
    SignatureContextPolicyAdmissionReturn,
    SignatureDeclarationDomain::ContextPolicy
);

impl SignatureReplayBindingKind {
    /// Complete ordered array of all four closed [`SignatureReplayBindingKind`] variants.
    pub const ALL: [Self; 4] = [
        Self::LayerScopedNoCounter,
        Self::ExplicitIntentCounter,
        Self::ExplicitVoucherIdentifier,
        Self::ExplicitRotationCounter,
    ];

    /// Total canonical lowercase snake-case spelling for this replay-binding kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::LayerScopedNoCounter => "layer_scoped_no_counter",
            Self::ExplicitIntentCounter => "explicit_intent_counter",
            Self::ExplicitVoucherIdentifier => "explicit_voucher_identifier",
            Self::ExplicitRotationCounter => "explicit_rotation_counter",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=4_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::LayerScopedNoCounter => 1,
            Self::ExplicitIntentCounter => 2,
            Self::ExplicitVoucherIdentifier => 3,
            Self::ExplicitRotationCounter => 4,
        }
    }
}

impl_u8_identifier_admissions!(
    SignatureReplayBindingKind,
    SignatureReplayBindingKindAdmissionReturn,
    SignatureDeclarationDomain::ReplayBindingKind
);

impl SignatureReplayBinding {
    /// Projects the closed [`SignatureReplayBindingKind`] discriminant of `self`.
    #[must_use]
    pub const fn kind(self) -> SignatureReplayBindingKind {
        match self {
            Self::LayerScopedNoCounter => SignatureReplayBindingKind::LayerScopedNoCounter,
            Self::ExplicitIntentCounter(_) => SignatureReplayBindingKind::ExplicitIntentCounter,
            Self::ExplicitVoucherIdentifier(_) => {
                SignatureReplayBindingKind::ExplicitVoucherIdentifier
            }
            Self::ExplicitRotationCounter(_) => SignatureReplayBindingKind::ExplicitRotationCounter,
        }
    }

    /// Projects the explicit [`ReplayKeyingModeIdentifier`] carried by `self` (`None` on [`Self::LayerScopedNoCounter`]).
    #[must_use]
    pub const fn replay_keying_mode(self) -> Option<ReplayKeyingModeIdentifier> {
        match self {
            Self::LayerScopedNoCounter => None,
            Self::ExplicitIntentCounter(nonce) => Some(nonce.replay_mode()),
            Self::ExplicitVoucherIdentifier(nonce) => Some(nonce.replay_mode()),
            Self::ExplicitRotationCounter(_) => Some(ReplayKeyingModeIdentifier::RotationCounter),
        }
    }

    /// Validates `self` against `layer_role`'s mandatory explicit-nonce regime and refuses zero rotation counters (`X33`).
    pub fn validate_for_layer(
        self,
        layer_role: SignatureLayerRole,
    ) -> SignatureReplayBindingValidationReturn {
        match self {
            Self::ExplicitRotationCounter(0) => {
                return Err(SignatureDeclarationError::ZeroExplicitRotationNonce);
            }
            Self::LayerScopedNoCounter
            | Self::ExplicitIntentCounter(_)
            | Self::ExplicitVoucherIdentifier(_)
            | Self::ExplicitRotationCounter(1..=u64::MAX) => {}
        }
        let expected_mode = layer_role.required_replay_keying_mode();
        if self.replay_keying_mode() != expected_mode {
            return Err(SignatureDeclarationError::ReplayBindingDisallowedForLayer {
                layer_role,
                expected_mode,
                actual_kind: self.kind(),
            });
        }
        Ok(self)
    }
}

impl SignatureEffectProfile {
    /// Complete ordered array of all closed [`SignatureEffectProfile`] variants.
    pub const ALL: [Self; 1] = [Self::PureInProcessTransform];

    /// Total canonical lowercase snake-case spelling for this effect profile.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PureInProcessTransform => "pure_in_process_transform",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PureInProcessTransform => 1,
        }
    }
}

impl_u8_identifier_admissions!(
    SignatureEffectProfile,
    SignatureEffectProfileAdmissionReturn,
    SignatureDeclarationDomain::EffectProfile
);

impl SignatureSlotRelation {
    /// Complete ordered array of all three closed [`SignatureSlotRelation`] variants.
    pub const ALL: [Self; 3] = [
        Self::SigningKeyMatchesMessageLayerAndScheme,
        Self::VerifyingKeyMatchesSignatureAndMessageLayer,
        Self::CompositeComponentKeysDisjointFromStandaloneKeys,
    ];

    /// Total canonical lowercase snake-case spelling for this cross-slot relation.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SigningKeyMatchesMessageLayerAndScheme => {
                "signing_key_matches_message_layer_and_scheme"
            }
            Self::VerifyingKeyMatchesSignatureAndMessageLayer => {
                "verifying_key_matches_signature_and_message_layer"
            }
            Self::CompositeComponentKeysDisjointFromStandaloneKeys => {
                "composite_component_keys_disjoint_from_standalone_keys"
            }
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SigningKeyMatchesMessageLayerAndScheme => 1,
            Self::VerifyingKeyMatchesSignatureAndMessageLayer => 2,
            Self::CompositeComponentKeysDisjointFromStandaloneKeys => 3,
        }
    }
}

impl_u8_identifier_admissions!(
    SignatureSlotRelation,
    SignatureSlotRelationAdmissionReturn,
    SignatureDeclarationDomain::SlotRelation
);

impl SignatureInheritedProperty {
    /// Complete ordered array of all seven closed [`SignatureInheritedProperty`] variants.
    pub const ALL: [Self; 7] = [
        Self::SchemeId,
        Self::UsageIsolation,
        Self::SignerKeyCommitment,
        Self::VerifiedKeyCommitment,
        Self::LayerRole,
        Self::ContextPolicy,
        Self::ReplayBinding,
    ];

    /// Total canonical lowercase snake-case spelling for this inherited property.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SchemeId => "scheme_id",
            Self::UsageIsolation => "usage_isolation",
            Self::SignerKeyCommitment => "signer_key_commitment",
            Self::VerifiedKeyCommitment => "verified_key_commitment",
            Self::LayerRole => "layer_role",
            Self::ContextPolicy => "context_policy",
            Self::ReplayBinding => "replay_binding",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=7_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SchemeId => 1,
            Self::UsageIsolation => 2,
            Self::SignerKeyCommitment => 3,
            Self::VerifiedKeyCommitment => 4,
            Self::LayerRole => 5,
            Self::ContextPolicy => 6,
            Self::ReplayBinding => 7,
        }
    }
}

impl_u8_identifier_admissions!(
    SignatureInheritedProperty,
    SignatureInheritedPropertyAdmissionReturn,
    SignatureDeclarationDomain::InheritedProperty
);
