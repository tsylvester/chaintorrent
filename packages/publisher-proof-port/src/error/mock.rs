//! Reusable `test-support` secret-free sample member error and owned-object `Overrides` and `build_*` builders for [`super`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use protocol_products::intent_and_voucher_forms::ClaimProofClassIdentifier;

use crate::declaration::PublisherProofIdentifier;

use super::interface::{
    OpaqueMemberError, PublisherProofDisposition, PublisherProofError,
    PublisherProofMemberSourceErrorParams, PublisherProofRefusalDetail,
    PublisherProofRefusalErrorParams,
};

const DEFAULT_SAMPLE_MEMBER_ERROR_CODE: u16 = 4_101;

/// Owned secret-free sample member error for testing opaque-source boxing and downcasting without depending on any concrete or adapter package.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SamplePublisherProofMemberError {
    /// Non-secret numeric diagnostic code distinguishing sample member errors.
    pub detail_code: u16,
}

impl Display for SamplePublisherProofMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "sample_publisher_proof_member_error(detail_code={})",
            self.detail_code
        )
    }
}

impl Error for SamplePublisherProofMemberError {}

/// Optional field overrides for [`build_sample_publisher_proof_member_error`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SamplePublisherProofMemberErrorOverrides {
    /// Optional replacement numeric diagnostic code.
    pub detail_code: Option<u16>,
}

/// Builds a valid [`SamplePublisherProofMemberError`] with documented defaults.
#[must_use]
pub fn build_sample_publisher_proof_member_error(
    overrides: SamplePublisherProofMemberErrorOverrides,
) -> SamplePublisherProofMemberError {
    SamplePublisherProofMemberError {
        detail_code: overrides
            .detail_code
            .unwrap_or(DEFAULT_SAMPLE_MEMBER_ERROR_CODE),
    }
}

/// Optional field overrides for [`build_publisher_proof_member_source_error_params`] and [`build_publisher_proof_member_source_error`].
#[derive(Debug, Default)]
pub struct PublisherProofMemberSourceErrorParamsOverrides {
    /// Optional replacement [`PublisherProofDisposition`].
    pub disposition: Option<PublisherProofDisposition>,
    /// Optional replacement [`PublisherProofIdentifier`].
    pub member_identifier: Option<PublisherProofIdentifier>,
    /// Optional replacement uniquely owned [`OpaqueMemberError`].
    pub source: Option<OpaqueMemberError>,
}

/// Builds valid [`PublisherProofMemberSourceErrorParams`] defaulting to `ValueRefusal` on `Provenance` with [`SamplePublisherProofMemberError`].
#[must_use]
pub fn build_publisher_proof_member_source_error_params(
    overrides: PublisherProofMemberSourceErrorParamsOverrides,
) -> PublisherProofMemberSourceErrorParams {
    PublisherProofMemberSourceErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(PublisherProofDisposition::ValueRefusal),
        member_identifier: overrides
            .member_identifier
            .unwrap_or(PublisherProofIdentifier::Provenance),
        source: overrides.source.unwrap_or_else(|| {
            Box::new(build_sample_publisher_proof_member_error(
                SamplePublisherProofMemberErrorOverrides::default(),
            ))
        }),
    }
}

/// Builds a valid real [`PublisherProofError`] carrying an opaque member source via [`PublisherProofError::from_member_source`].
#[must_use]
pub fn build_publisher_proof_member_source_error(
    overrides: PublisherProofMemberSourceErrorParamsOverrides,
) -> PublisherProofError {
    PublisherProofError::from_member_source(build_publisher_proof_member_source_error_params(
        overrides,
    ))
}

/// Optional field overrides for [`build_publisher_proof_refusal_error_params`] and [`build_publisher_proof_refusal_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PublisherProofRefusalErrorParamsOverrides {
    /// Optional replacement [`PublisherProofDisposition`].
    pub disposition: Option<PublisherProofDisposition>,
    /// Optional replacement `Option<PublisherProofIdentifier>` (outer `Some` overrides presence).
    pub member_identifier: Option<Option<PublisherProofIdentifier>>,
    /// Optional replacement closed [`PublisherProofRefusalDetail`].
    pub detail: Option<PublisherProofRefusalDetail>,
}

/// Builds valid [`PublisherProofRefusalErrorParams`] defaulting to a `ValueRefusal` `InsufficientProofStrength` refusal.
#[must_use]
pub fn build_publisher_proof_refusal_error_params(
    overrides: PublisherProofRefusalErrorParamsOverrides,
) -> PublisherProofRefusalErrorParams {
    PublisherProofRefusalErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(PublisherProofDisposition::ValueRefusal),
        member_identifier: overrides
            .member_identifier
            .unwrap_or(Some(PublisherProofIdentifier::MaintainerOauth)),
        detail: overrides.detail.unwrap_or(
            PublisherProofRefusalDetail::InsufficientProofStrength {
                minimum_proof_class: ClaimProofClassIdentifier::Provenance,
                presented_proof_class: ClaimProofClassIdentifier::MaintainerOauth,
            },
        ),
    }
}

/// Builds a valid real [`PublisherProofError`] carrying a closed refusal detail via [`PublisherProofError::from_refusal_detail`].
#[must_use]
pub fn build_publisher_proof_refusal_error(
    overrides: PublisherProofRefusalErrorParamsOverrides,
) -> PublisherProofError {
    PublisherProofError::from_refusal_detail(build_publisher_proof_refusal_error_params(overrides))
}
