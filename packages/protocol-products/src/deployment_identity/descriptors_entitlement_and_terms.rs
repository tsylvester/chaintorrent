//! Closed bounded form descriptors and view-to-descriptor projections for `EntitlementId`, `IntervalIndex`, `PaymentAssetId`, and `ContentTermsProduct`.

use canonical_codec::field_frame::{ByteLengthBounds, FieldDescriptor};

use super::descriptors::build_schema;
use super::interface::{
    BYTES64_IDENTIFIER_BYTES, ContentTermsFormDescriptor,
    ContentTermsFormDescriptorAdmissionReturn, ContentTermsPolicyIdentifier,
    DeploymentIdentityDomain, DeploymentIdentityError, EntitlementIdFormDescriptor,
    EntitlementIdFormDescriptorAdmissionReturn, EntitlementIdView, FormDescriptorSchemaReturn,
    IntervalIndexFormDescriptor, IntervalIndexFormDescriptorAdmissionReturn,
    MAX_CAIP19_ASSET_TYPE_BYTES, MAX_CAIP19_PAYMENT_ASSET_ENCODED_BYTES,
    MAX_CONTENT_TERMS_ENCODED_BYTES, MAX_CONTENT_TERMS_TEXT_BYTES, MAX_LICENSE_IDENTIFIER_BYTES,
    MIN_CAIP19_ASSET_TYPE_BYTES, MIN_CONTENT_TERMS_TEXT_BYTES, MIN_LICENSE_IDENTIFIER_BYTES,
    PaymentAssetIdFormDescriptor, PaymentAssetIdFormDescriptorAdmissionReturn, PaymentAssetIdView,
    PaymentAssetKindIdentifier, PrincipalIdFormDescriptor, PrincipalIdView,
};
use super::{admit_by_name, admit_by_wire_code};

impl EntitlementIdFormDescriptor {
    /// Complete ordered slice of both closed [`EntitlementIdFormDescriptor`] variants.
    pub const ALL: [Self; 2] = [Self::EvmUint256, Self::ProtocolBytes64];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::EvmUint256 => "entitlement_id_evm_uint256",
            Self::ProtocolBytes64 => "entitlement_id_protocol_bytes64",
        }
    }

    pub fn try_from_name(name: &str) -> EntitlementIdFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            DeploymentIdentityDomain::EntitlementIdForm,
            name,
        )
    }

    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::EvmUint256 => 1,
            Self::ProtocolBytes64 => 2,
        }
    }

    pub fn try_from_wire_code(wire_code: u8) -> EntitlementIdFormDescriptorAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            DeploymentIdentityDomain::EntitlementIdForm,
            wire_code,
        )
    }

    pub fn schema(self) -> FormDescriptorSchemaReturn {
        match self {
            Self::EvmUint256 => build_schema(vec![FieldDescriptor::Uint256], 32),
            Self::ProtocolBytes64 => {
                build_schema(vec![FieldDescriptor::Bytes64], BYTES64_IDENTIFIER_BYTES)
            }
        }
    }
}

impl TryFrom<&str> for EntitlementIdFormDescriptor {
    type Error = DeploymentIdentityError;
    fn try_from(value: &str) -> EntitlementIdFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for EntitlementIdFormDescriptor {
    type Error = DeploymentIdentityError;
    fn try_from(value: u8) -> EntitlementIdFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl IntervalIndexFormDescriptor {
    /// Complete ordered slice of all three closed [`IntervalIndexFormDescriptor`] variants.
    pub const ALL: [Self; 3] = [
        Self::GenesisZero,
        Self::PostGenesisPositive,
        Self::UnconstrainedU64,
    ];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::GenesisZero => "interval_index_genesis_zero",
            Self::PostGenesisPositive => "interval_index_post_genesis_positive",
            Self::UnconstrainedU64 => "interval_index_unconstrained_u64",
        }
    }

    pub fn try_from_name(name: &str) -> IntervalIndexFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            DeploymentIdentityDomain::IntervalIndexForm,
            name,
        )
    }

    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::GenesisZero => 1,
            Self::PostGenesisPositive => 2,
            Self::UnconstrainedU64 => 3,
        }
    }

    pub fn try_from_wire_code(wire_code: u8) -> IntervalIndexFormDescriptorAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            DeploymentIdentityDomain::IntervalIndexForm,
            wire_code,
        )
    }

    pub fn schema(self) -> FormDescriptorSchemaReturn {
        match self {
            Self::GenesisZero | Self::PostGenesisPositive | Self::UnconstrainedU64 => {
                build_schema(vec![FieldDescriptor::Uint64], 32)
            }
        }
    }
}

impl TryFrom<&str> for IntervalIndexFormDescriptor {
    type Error = DeploymentIdentityError;
    fn try_from(value: &str) -> IntervalIndexFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for IntervalIndexFormDescriptor {
    type Error = DeploymentIdentityError;
    fn try_from(value: u8) -> IntervalIndexFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PaymentAssetIdFormDescriptor {
    /// Complete ordered slice of all three closed [`PaymentAssetIdFormDescriptor`] variants.
    pub const ALL: [Self; 3] = [
        Self::DigestBytes64,
        Self::Caip19NativeBytes64,
        Self::Caip19ContractAssetBytes64,
    ];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DigestBytes64 => "payment_asset_digest_bytes64",
            Self::Caip19NativeBytes64 => "payment_asset_caip19_native_bytes64",
            Self::Caip19ContractAssetBytes64 => "payment_asset_caip19_contract_asset_bytes64",
        }
    }

    pub fn try_from_name(name: &str) -> PaymentAssetIdFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            DeploymentIdentityDomain::PaymentAssetIdForm,
            name,
        )
    }

    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::DigestBytes64 => 1,
            Self::Caip19NativeBytes64 => 2,
            Self::Caip19ContractAssetBytes64 => 3,
        }
    }

    pub fn try_from_wire_code(wire_code: u8) -> PaymentAssetIdFormDescriptorAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            DeploymentIdentityDomain::PaymentAssetIdForm,
            wire_code,
        )
    }

    #[must_use]
    pub const fn asset_kind(self) -> Option<PaymentAssetKindIdentifier> {
        match self {
            Self::DigestBytes64 => None,
            Self::Caip19NativeBytes64 => Some(PaymentAssetKindIdentifier::Native),
            Self::Caip19ContractAssetBytes64 => Some(PaymentAssetKindIdentifier::ContractAsset),
        }
    }

    pub fn schema(self) -> FormDescriptorSchemaReturn {
        match self {
            Self::DigestBytes64 => {
                build_schema(vec![FieldDescriptor::Bytes64], BYTES64_IDENTIFIER_BYTES)
            }
            Self::Caip19NativeBytes64 | Self::Caip19ContractAssetBytes64 => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes(ByteLengthBounds {
                        min_bytes: MIN_CAIP19_ASSET_TYPE_BYTES,
                        max_bytes: MAX_CAIP19_ASSET_TYPE_BYTES,
                    }),
                ],
                MAX_CAIP19_PAYMENT_ASSET_ENCODED_BYTES,
            ),
        }
    }
}

impl TryFrom<&str> for PaymentAssetIdFormDescriptor {
    type Error = DeploymentIdentityError;
    fn try_from(value: &str) -> PaymentAssetIdFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PaymentAssetIdFormDescriptor {
    type Error = DeploymentIdentityError;
    fn try_from(value: u8) -> PaymentAssetIdFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ContentTermsFormDescriptor {
    /// Complete ordered slice of both closed [`ContentTermsFormDescriptor`] variants.
    pub const ALL: [Self; 2] = [Self::RightsHolderTerms, Self::ProjectPackageTerms];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RightsHolderTerms => "content_terms_rights_holder",
            Self::ProjectPackageTerms => "content_terms_project_package",
        }
    }

    pub fn try_from_name(name: &str) -> ContentTermsFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            DeploymentIdentityDomain::ContentTermsForm,
            name,
        )
    }

    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::RightsHolderTerms => 1,
            Self::ProjectPackageTerms => 2,
        }
    }

    pub fn try_from_wire_code(wire_code: u8) -> ContentTermsFormDescriptorAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            DeploymentIdentityDomain::ContentTermsForm,
            wire_code,
        )
    }

    #[must_use]
    pub const fn policy(self) -> ContentTermsPolicyIdentifier {
        match self {
            Self::RightsHolderTerms => ContentTermsPolicyIdentifier::RightsHolderTerms,
            Self::ProjectPackageTerms => ContentTermsPolicyIdentifier::ProjectPackageTerms,
        }
    }

    pub fn schema(self) -> FormDescriptorSchemaReturn {
        match self {
            Self::RightsHolderTerms | Self::ProjectPackageTerms => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes(ByteLengthBounds {
                        min_bytes: MIN_LICENSE_IDENTIFIER_BYTES,
                        max_bytes: MAX_LICENSE_IDENTIFIER_BYTES,
                    }),
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes(ByteLengthBounds {
                        min_bytes: MIN_CONTENT_TERMS_TEXT_BYTES,
                        max_bytes: MAX_CONTENT_TERMS_TEXT_BYTES,
                    }),
                    FieldDescriptor::Bool,
                    FieldDescriptor::Bool,
                ],
                MAX_CONTENT_TERMS_ENCODED_BYTES,
            ),
        }
    }
}

impl TryFrom<&str> for ContentTermsFormDescriptor {
    type Error = DeploymentIdentityError;
    fn try_from(value: &str) -> ContentTermsFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ContentTermsFormDescriptor {
    type Error = DeploymentIdentityError;
    fn try_from(value: u8) -> ContentTermsFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PrincipalIdView {
    #[must_use]
    pub const fn form_descriptor(&self) -> PrincipalIdFormDescriptor {
        match self {
            Self::EvmBytes20(_) => PrincipalIdFormDescriptor::EvmBytes20,
            Self::ProtocolBytes64(_) => PrincipalIdFormDescriptor::ProtocolBytes64,
        }
    }
}

impl EntitlementIdView {
    #[must_use]
    pub const fn form_descriptor(&self) -> EntitlementIdFormDescriptor {
        match self {
            Self::EvmUint256(_) => EntitlementIdFormDescriptor::EvmUint256,
            Self::ProtocolBytes64(_) => EntitlementIdFormDescriptor::ProtocolBytes64,
        }
    }
}

impl PaymentAssetIdView {
    #[must_use]
    pub const fn form_descriptor(&self) -> PaymentAssetIdFormDescriptor {
        match self {
            Self::DigestBytes64(_) => PaymentAssetIdFormDescriptor::DigestBytes64,
            Self::Caip19NativeBytes64(_) => PaymentAssetIdFormDescriptor::Caip19NativeBytes64,
            Self::Caip19ContractAssetBytes64(_) => {
                PaymentAssetIdFormDescriptor::Caip19ContractAssetBytes64
            }
        }
    }
}
