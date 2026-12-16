//! Closed policy identifiers and closed bounded form descriptors for `DeploymentId`, `CompatibilitySuiteId`, `ParameterSetDigest`, and `PrincipalId`.

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use canonical_codec::field_frame::{
    FieldDescriptor, FieldFrameSchema, FieldFrameSchemaConstructorParams,
};

use super::interface::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteIdFormDescriptor,
    CompatibilitySuiteIdFormDescriptorAdmissionReturn, ContentTermsPolicyIdentifier,
    ContentTermsPolicyIdentifierAdmissionReturn, DeploymentIdFormDescriptor,
    DeploymentIdFormDescriptorAdmissionReturn, DeploymentIdentityDomain,
    DeploymentIdentityEncodingVersion, DeploymentIdentityEncodingVersionAdmissionReturn,
    DeploymentIdentityError, FormDescriptorSchemaReturn, ParameterSetDigestFormDescriptor,
    ParameterSetDigestFormDescriptorAdmissionReturn, PaymentAssetKindIdentifier,
    PaymentAssetKindIdentifierAdmissionReturn, PrincipalIdFormDescriptor,
    PrincipalIdFormDescriptorAdmissionReturn, SettlementTierIdentifier,
    SettlementTierIdentifierAdmissionReturn, SettlementTierPricingCheckReturn,
    VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
};
use super::{admit_by_name, admit_by_wire_code};

pub(super) fn build_schema(
    descriptors: Vec<FieldDescriptor>,
    max_encoded_bytes: usize,
) -> FormDescriptorSchemaReturn {
    FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
        descriptors,
        max_encoded_bytes,
    })
    .map_err(DeploymentIdentityError::CanonicalCodec)
}

impl DeploymentIdentityEncodingVersion {
    /// Complete ordered slice of all closed [`DeploymentIdentityEncodingVersion`] variants.
    pub const ALL: [Self; 1] = [Self::V1];

    /// Total canonical lowercase snake-case spelling for this encoding version.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Admits boundary text into [`DeploymentIdentityEncodingVersion`].
    pub fn try_from_name(name: &str) -> DeploymentIdentityEncodingVersionAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            DeploymentIdentityDomain::EncodingVersion,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8`) for this encoding version.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::V1 => 1,
        }
    }

    /// Admits a boundary `u8` wire code into [`DeploymentIdentityEncodingVersion`].
    pub fn try_from_wire_code(wire_code: u8) -> DeploymentIdentityEncodingVersionAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            DeploymentIdentityDomain::EncodingVersion,
            wire_code,
        )
    }
}

impl TryFrom<&str> for DeploymentIdentityEncodingVersion {
    type Error = DeploymentIdentityError;

    fn try_from(value: &str) -> DeploymentIdentityEncodingVersionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for DeploymentIdentityEncodingVersion {
    type Error = DeploymentIdentityError;

    fn try_from(value: u8) -> DeploymentIdentityEncodingVersionAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PaymentAssetKindIdentifier {
    /// Complete ordered slice of both closed [`PaymentAssetKindIdentifier`] variants.
    pub const ALL: [Self; 2] = [Self::Native, Self::ContractAsset];

    /// Total canonical lowercase snake-case spelling for this payment-asset classification.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::ContractAsset => "contract_asset",
        }
    }

    /// Admits boundary text into its owning [`PaymentAssetKindIdentifier`] variant.
    pub fn try_from_name(name: &str) -> PaymentAssetKindIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            DeploymentIdentityDomain::PaymentAssetKind,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8`, `2_u8`) for this payment-asset classification.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Native => 1,
            Self::ContractAsset => 2,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`PaymentAssetKindIdentifier`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> PaymentAssetKindIdentifierAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            DeploymentIdentityDomain::PaymentAssetKind,
            wire_code,
        )
    }
}

impl TryFrom<&str> for PaymentAssetKindIdentifier {
    type Error = DeploymentIdentityError;

    fn try_from(value: &str) -> PaymentAssetKindIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PaymentAssetKindIdentifier {
    type Error = DeploymentIdentityError;

    fn try_from(value: u8) -> PaymentAssetKindIdentifierAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ContentTermsPolicyIdentifier {
    /// Complete ordered slice of both closed [`ContentTermsPolicyIdentifier`] variants.
    pub const ALL: [Self; 2] = [Self::RightsHolder, Self::ProjectPackage];

    /// Total canonical lowercase snake-case spelling for this content-terms policy identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RightsHolder => "rights_holder_terms",
            Self::ProjectPackage => "project_package_terms",
        }
    }

    /// Admits boundary text into its owning [`ContentTermsPolicyIdentifier`] variant.
    pub fn try_from_name(name: &str) -> ContentTermsPolicyIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            DeploymentIdentityDomain::ContentTermsPolicy,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8`, `2_u8`) for this content-terms policy identifier.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::RightsHolder => 1,
            Self::ProjectPackage => 2,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`ContentTermsPolicyIdentifier`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> ContentTermsPolicyIdentifierAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            DeploymentIdentityDomain::ContentTermsPolicy,
            wire_code,
        )
    }
}

impl TryFrom<&str> for ContentTermsPolicyIdentifier {
    type Error = DeploymentIdentityError;

    fn try_from(value: &str) -> ContentTermsPolicyIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ContentTermsPolicyIdentifier {
    type Error = DeploymentIdentityError;

    fn try_from(value: u8) -> ContentTermsPolicyIdentifierAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl DeploymentIdFormDescriptor {
    /// Complete ordered slice of all closed [`DeploymentIdFormDescriptor`] variants.
    pub const ALL: [Self; 1] = [Self::CanonicalBytes64];

    /// Total canonical lowercase snake-case spelling for this form descriptor.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CanonicalBytes64 => "deployment_id_bytes64",
        }
    }

    /// Admits boundary text into [`DeploymentIdFormDescriptor`].
    pub fn try_from_name(name: &str) -> DeploymentIdFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            DeploymentIdentityDomain::DeploymentIdForm,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::CanonicalBytes64 => 1,
        }
    }

    /// Admits a boundary `u8` wire code into [`DeploymentIdFormDescriptor`].
    pub fn try_from_wire_code(wire_code: u8) -> DeploymentIdFormDescriptorAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            DeploymentIdentityDomain::DeploymentIdForm,
            wire_code,
        )
    }

    /// Projects [`DeploymentIdFormDescriptor`] onto its move-only [`SingleUseFormDescriptor`] (`FF-04`).
    #[must_use]
    pub const fn single_use_form_descriptor(self) -> SingleUseFormDescriptor {
        match self {
            Self::CanonicalBytes64 => SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::DeploymentId,
                declared_byte_length: VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
            },
        }
    }

    /// Returns the validated `FieldFrameSchema` (`[Bytes64]`, `max_encoded_bytes: 64`) for this form.
    pub fn schema(self) -> FormDescriptorSchemaReturn {
        match self {
            Self::CanonicalBytes64 => {
                build_schema(vec![FieldDescriptor::Bytes64], BYTES64_IDENTIFIER_BYTES)
            }
        }
    }
}

impl TryFrom<&str> for DeploymentIdFormDescriptor {
    type Error = DeploymentIdentityError;
    fn try_from(value: &str) -> DeploymentIdFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for DeploymentIdFormDescriptor {
    type Error = DeploymentIdentityError;
    fn try_from(value: u8) -> DeploymentIdFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl CompatibilitySuiteIdFormDescriptor {
    /// Complete ordered slice of all closed [`CompatibilitySuiteIdFormDescriptor`] variants.
    pub const ALL: [Self; 1] = [Self::CanonicalBytes64];

    /// Total canonical lowercase snake-case spelling for this form descriptor.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CanonicalBytes64 => "compatibility_suite_id_bytes64",
        }
    }

    /// Admits boundary text into [`CompatibilitySuiteIdFormDescriptor`].
    pub fn try_from_name(name: &str) -> CompatibilitySuiteIdFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            DeploymentIdentityDomain::CompatibilitySuiteIdForm,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::CanonicalBytes64 => 1,
        }
    }

    /// Admits a boundary `u8` wire code into [`CompatibilitySuiteIdFormDescriptor`].
    pub fn try_from_wire_code(wire_code: u8) -> CompatibilitySuiteIdFormDescriptorAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            DeploymentIdentityDomain::CompatibilitySuiteIdForm,
            wire_code,
        )
    }

    /// Returns the validated `FieldFrameSchema` (`[Bytes64]`, `max_encoded_bytes: 64`) for this form.
    pub fn schema(self) -> FormDescriptorSchemaReturn {
        match self {
            Self::CanonicalBytes64 => {
                build_schema(vec![FieldDescriptor::Bytes64], BYTES64_IDENTIFIER_BYTES)
            }
        }
    }
}

impl TryFrom<&str> for CompatibilitySuiteIdFormDescriptor {
    type Error = DeploymentIdentityError;
    fn try_from(value: &str) -> CompatibilitySuiteIdFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for CompatibilitySuiteIdFormDescriptor {
    type Error = DeploymentIdentityError;
    fn try_from(value: u8) -> CompatibilitySuiteIdFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ParameterSetDigestFormDescriptor {
    /// Complete ordered slice of all closed [`ParameterSetDigestFormDescriptor`] variants.
    pub const ALL: [Self; 1] = [Self::CanonicalBytes64];

    /// Total canonical lowercase snake-case spelling for this form descriptor.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CanonicalBytes64 => "parameter_set_digest_bytes64",
        }
    }

    /// Admits boundary text into [`ParameterSetDigestFormDescriptor`].
    pub fn try_from_name(name: &str) -> ParameterSetDigestFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            DeploymentIdentityDomain::ParameterSetDigestForm,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::CanonicalBytes64 => 1,
        }
    }

    /// Admits a boundary `u8` wire code into [`ParameterSetDigestFormDescriptor`].
    pub fn try_from_wire_code(wire_code: u8) -> ParameterSetDigestFormDescriptorAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            DeploymentIdentityDomain::ParameterSetDigestForm,
            wire_code,
        )
    }

    /// Returns the validated `FieldFrameSchema` (`[Bytes64]`, `max_encoded_bytes: 64`) for this form.
    pub fn schema(self) -> FormDescriptorSchemaReturn {
        match self {
            Self::CanonicalBytes64 => {
                build_schema(vec![FieldDescriptor::Bytes64], BYTES64_IDENTIFIER_BYTES)
            }
        }
    }
}

impl TryFrom<&str> for ParameterSetDigestFormDescriptor {
    type Error = DeploymentIdentityError;
    fn try_from(value: &str) -> ParameterSetDigestFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ParameterSetDigestFormDescriptor {
    type Error = DeploymentIdentityError;
    fn try_from(value: u8) -> ParameterSetDigestFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PrincipalIdFormDescriptor {
    /// Complete ordered slice of both closed [`PrincipalIdFormDescriptor`] variants.
    pub const ALL: [Self; 2] = [Self::EvmBytes20, Self::ProtocolBytes64];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::EvmBytes20 => "principal_id_evm_bytes20",
            Self::ProtocolBytes64 => "principal_id_protocol_bytes64",
        }
    }

    pub fn try_from_name(name: &str) -> PrincipalIdFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            DeploymentIdentityDomain::PrincipalIdForm,
            name,
        )
    }

    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::EvmBytes20 => 1,
            Self::ProtocolBytes64 => 2,
        }
    }

    pub fn try_from_wire_code(wire_code: u8) -> PrincipalIdFormDescriptorAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            DeploymentIdentityDomain::PrincipalIdForm,
            wire_code,
        )
    }

    pub fn schema(self) -> FormDescriptorSchemaReturn {
        match self {
            Self::EvmBytes20 => build_schema(vec![FieldDescriptor::Bytes20], 32),
            Self::ProtocolBytes64 => {
                build_schema(vec![FieldDescriptor::Bytes64], BYTES64_IDENTIFIER_BYTES)
            }
        }
    }
}

impl TryFrom<&str> for PrincipalIdFormDescriptor {
    type Error = DeploymentIdentityError;
    fn try_from(value: &str) -> PrincipalIdFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PrincipalIdFormDescriptor {
    type Error = DeploymentIdentityError;
    fn try_from(value: u8) -> PrincipalIdFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SettlementTierIdentifier {
    /// Complete ordered slice of all four closed [`SettlementTierIdentifier`] variants.
    pub const ALL: [Self; 4] = [Self::Included, Self::Soft, Self::Hard, Self::Settled];

    /// Total canonical lowercase snake-case spelling for this settlement finality tier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Included => "included",
            Self::Soft => "soft",
            Self::Hard => "hard",
            Self::Settled => "settled",
        }
    }

    /// Admits boundary text into its owning [`SettlementTierIdentifier`] variant.
    pub fn try_from_name(name: &str) -> SettlementTierIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            DeploymentIdentityDomain::SettlementTier,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=4_u8`) matching `Included < Soft < Hard < Settled`.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Included => 1,
            Self::Soft => 2,
            Self::Hard => 3,
            Self::Settled => 4,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`SettlementTierIdentifier`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> SettlementTierIdentifierAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            DeploymentIdentityDomain::SettlementTier,
            wire_code,
        )
    }

    /// Checks whether `self` meets or exceeds `minimum_tier` under `Included < Soft < Hard < Settled`.
    #[must_use]
    pub const fn satisfies_minimum(self, minimum_tier: Self) -> bool {
        self.wire_code() >= minimum_tier.wire_code()
    }

    /// Enforces the `LC-04@v2` rule that priced deployments declare at least [`SettlementTierIdentifier::Soft`].
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: LC-04@v2, BRANCH-SETTLEMENT-TIER-PRICED-INCLUDED-REFUSAL, BRANCH-SETTLEMENT-TIER-PRICING-ADMITTED
    /// // Contract: priced deployments refuse SettlementTierIdentifier::Included and admit Soft or higher tiers.
    /// // Arrange: SettlementTierIdentifier::Included and SettlementTierIdentifier::Soft under is_priced = true.
    /// // Act: validate both tiers with validate_for_deployment_pricing(true).
    /// // Assert: Included fails with PricedDeploymentRequiresSoftOrHigherTier and Soft succeeds with Ok(Soft).
    /// use protocol_products::deployment_identity::{
    ///     DeploymentIdentityError, SettlementTierIdentifier,
    /// };
    ///
    /// // Arrange
    /// let included = SettlementTierIdentifier::Included;
    /// let soft = SettlementTierIdentifier::Soft;
    ///
    /// // Act
    /// let refused = included.validate_for_deployment_pricing(true);
    /// let admitted = soft.validate_for_deployment_pricing(true);
    ///
    /// // Assert
    /// assert_eq!(
    ///     refused,
    ///     Err(DeploymentIdentityError::PricedDeploymentRequiresSoftOrHigherTier {
    ///         attempted_tier: SettlementTierIdentifier::Included,
    ///     })
    /// );
    /// assert_eq!(admitted, Ok(SettlementTierIdentifier::Soft));
    /// ```
    pub fn validate_for_deployment_pricing(
        self,
        is_priced: bool,
    ) -> SettlementTierPricingCheckReturn {
        if is_priced && !self.satisfies_minimum(Self::Soft) {
            return Err(
                DeploymentIdentityError::PricedDeploymentRequiresSoftOrHigherTier {
                    attempted_tier: self,
                },
            );
        }
        Ok(self)
    }
}

impl TryFrom<&str> for SettlementTierIdentifier {
    type Error = DeploymentIdentityError;

    fn try_from(value: &str) -> SettlementTierIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SettlementTierIdentifier {
    type Error = DeploymentIdentityError;

    fn try_from(value: u8) -> SettlementTierIdentifierAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
