//! Closed identifier, form-descriptor, and constructor-material classifications and formatting implementations for [`super`].

use crate::secret_wrapper::{SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind};

use super::interface::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUsePayloadKind, SingleUseScope,
};

impl SingleUseScope {
    /// All closed [`SingleUseScope`] variants in canonical ascending `tag` (`1_u8..=3_u8`) and `Ord` order.
    pub const ALL: [Self; 3] = [Self::Unscoped, Self::AssetScope, Self::EntitlementScope];

    /// Returns the total canonical snake-case spelling for this single-use scope.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Unscoped => "unscoped",
            Self::AssetScope => "asset_scope",
            Self::EntitlementScope => "entitlement_scope",
        }
    }

    /// Returns the distinct nonzero `u8` injective framing tag (`1_u8..=3_u8`) for this single-use scope.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Unscoped => 1_u8,
            Self::AssetScope => 2_u8,
            Self::EntitlementScope => 3_u8,
        }
    }

    /// Evaluates whether this single-use scope admits holder-assisted zero-price grant authorship.
    #[must_use]
    pub const fn admits_holder_assisted_grant(self) -> bool {
        match self {
            Self::AssetScope => true,
            Self::EntitlementScope | Self::Unscoped => false,
        }
    }
}

impl SingleUsePayloadKind {
    /// All closed [`SingleUsePayloadKind`] variants in canonical ascending `tag` (`1_u8..=2_u8`) and `Ord` order.
    pub const ALL: [Self; 2] = [Self::Secret, Self::Public];

    /// Returns the total canonical snake-case spelling for this single-use payload kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Secret => "secret",
            Self::Public => "public",
        }
    }

    /// Returns the distinct nonzero `u8` injective framing tag (`1_u8..=2_u8`) for this single-use payload kind.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Secret => 1_u8,
            Self::Public => 2_u8,
        }
    }
}

impl PublicSingleUseMaterialKind {
    /// All closed [`PublicSingleUseMaterialKind`] variants in canonical ascending `tag` (`1_u8..=5_u8`) and `Ord` order.
    pub const ALL: [Self; 5] = [
        Self::DeploymentId,
        Self::PayloadCipherIv,
        Self::SignedIntent,
        Self::ClaimVoucher,
        Self::PresenceConfirmationNonce,
    ];

    /// Returns the total canonical snake-case spelling for this non-secret single-use artifact kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DeploymentId => "deployment_id",
            Self::PayloadCipherIv => "payload_cipher_iv",
            Self::SignedIntent => "signed_intent",
            Self::ClaimVoucher => "claim_voucher",
            Self::PresenceConfirmationNonce => "presence_confirmation_nonce",
        }
    }

    /// Returns the distinct nonzero `u8` injective framing tag (`1_u8..=5_u8`) for this non-secret single-use artifact kind.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::DeploymentId => 1_u8,
            Self::PayloadCipherIv => 2_u8,
            Self::SignedIntent => 3_u8,
            Self::ClaimVoucher => 4_u8,
            Self::PresenceConfirmationNonce => 5_u8,
        }
    }
}

impl SingleUseCommitMode {
    /// All closed [`SingleUseCommitMode`] variants in canonical ascending `tag` (`1_u8..=3_u8`) and `Ord` order.
    pub const ALL: [Self; 3] = [
        Self::DurableStoreCustody,
        Self::OutputEmission,
        Self::HolderAssistedGrantEmission,
    ];

    /// Returns the total canonical snake-case spelling for this single-use commit mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DurableStoreCustody => "durable_store_custody",
            Self::OutputEmission => "output_emission",
            Self::HolderAssistedGrantEmission => "holder_assisted_grant_emission",
        }
    }

    /// Returns the distinct nonzero `u8` injective framing tag (`1_u8..=3_u8`) for this single-use commit mode.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::DurableStoreCustody => 1_u8,
            Self::OutputEmission => 2_u8,
            Self::HolderAssistedGrantEmission => 3_u8,
        }
    }
}

impl SingleUseFormDescriptor {
    /// Returns the [`SingleUseScope`] governing this single-use form descriptor.
    #[must_use]
    pub const fn scope(self) -> SingleUseScope {
        match self {
            Self::Unscoped { .. } | Self::PublicUnscoped { .. } => SingleUseScope::Unscoped,
            Self::AssetScoped { .. } => SingleUseScope::AssetScope,
            Self::EntitlementScoped { .. } => SingleUseScope::EntitlementScope,
        }
    }

    /// Classifies whether this form descriptor wraps secret-backed or non-secret public single-use material.
    #[must_use]
    pub const fn payload_kind(self) -> SingleUsePayloadKind {
        match self {
            Self::Unscoped { .. } | Self::AssetScoped { .. } | Self::EntitlementScoped { .. } => {
                SingleUsePayloadKind::Secret
            }
            Self::PublicUnscoped { .. } => SingleUsePayloadKind::Public,
        }
    }

    /// Extracts the underlying [`SecretFormDescriptor`] when secret-backed, or `None` for [`Self::PublicUnscoped`].
    #[must_use]
    pub const fn secret_form(self) -> Option<SecretFormDescriptor> {
        match self {
            Self::Unscoped { secret_form }
            | Self::AssetScoped { secret_form }
            | Self::EntitlementScoped { secret_form } => Some(secret_form),
            Self::PublicUnscoped { .. } => None,
        }
    }

    /// Extracts the [`PublicSingleUseMaterialKind`] for [`Self::PublicUnscoped`], or `None` for secret-backed forms.
    #[must_use]
    pub const fn public_material_kind(self) -> Option<PublicSingleUseMaterialKind> {
        match self {
            Self::PublicUnscoped { material_kind, .. } => Some(material_kind),
            Self::Unscoped { .. } | Self::AssetScoped { .. } | Self::EntitlementScoped { .. } => {
                None
            }
        }
    }

    /// Delegates secret material kind classification to [`SecretFormDescriptor::material_kind`], returning `None` for [`Self::PublicUnscoped`].
    #[must_use]
    pub const fn material_kind(self) -> Option<SecretMaterialKind> {
        match self.secret_form() {
            Some(secret_form) => Some(secret_form.material_kind()),
            None => None,
        }
    }

    /// Delegates secret custody persistence classification to [`SecretFormDescriptor::custody_class`], returning `None` for [`Self::PublicUnscoped`].
    #[must_use]
    pub const fn custody_class(self) -> Option<SecretCustodyClass> {
        match self.secret_form() {
            Some(secret_form) => Some(secret_form.custody_class()),
            None => None,
        }
    }

    /// Extracts the `declared_byte_length` from this secret-backed or public single-use form descriptor.
    #[must_use]
    pub const fn declared_byte_length(self) -> usize {
        match self {
            Self::Unscoped { secret_form }
            | Self::AssetScoped { secret_form }
            | Self::EntitlementScoped { secret_form } => secret_form.declared_byte_length(),
            Self::PublicUnscoped {
                declared_byte_length,
                ..
            } => declared_byte_length,
        }
    }
}

impl std::fmt::Display for SingleUseFormDescriptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unscoped { secret_form }
            | Self::AssetScoped { secret_form }
            | Self::EntitlementScoped { secret_form } => {
                write!(f, "{}:{secret_form}", self.scope().name())
            }
            Self::PublicUnscoped {
                material_kind,
                declared_byte_length,
            } => write!(
                f,
                "{}:{}:{}:{declared_byte_length}B",
                SingleUseScope::Unscoped.name(),
                SingleUsePayloadKind::Public.name(),
                material_kind.name()
            ),
        }
    }
}

impl SingleUseMaterial {
    /// Classifies whether this constructor payload holds secret or public single-use material without reading payload bytes.
    #[must_use]
    pub const fn payload_kind(&self) -> SingleUsePayloadKind {
        match self {
            Self::Secret(_) => SingleUsePayloadKind::Secret,
            Self::Public(_) => SingleUsePayloadKind::Public,
        }
    }
}

impl std::fmt::Debug for SingleUseMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Secret(secret) => f
                .debug_struct("SingleUseMaterial::Secret")
                .field("secret", secret)
                .finish(),
            Self::Public(bytes) => f
                .debug_struct("SingleUseMaterial::Public")
                .field("byte_length", &bytes.len())
                .finish(),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for SingleUseMaterial {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        let kind_match = self.payload_kind().tag().ct_eq(&other.payload_kind().tag());
        let payload_match = match (self, other) {
            (Self::Secret(left), Self::Secret(right)) => left.ct_eq(right),
            (Self::Public(left), Self::Public(right)) => left.as_slice().ct_eq(right.as_slice()),
            (Self::Secret(left), Self::Public(right)) => {
                subtle::Choice::from(0_u8) & left.expose_secret_bytes().ct_eq(right.as_slice())
            }
            (Self::Public(left), Self::Secret(right)) => {
                subtle::Choice::from(0_u8) & left.as_slice().ct_eq(right.expose_secret_bytes())
            }
        };
        kind_match & payload_match
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SingleUseMaterial {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SingleUseMaterial {}
