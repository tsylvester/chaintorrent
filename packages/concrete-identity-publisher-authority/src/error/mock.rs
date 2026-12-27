//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`super`] (`IW-01`, `IW-03`, `PC-01`, `XA-04`, `S42`).

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use identity_port::declaration::{IdentityCapabilityLayer, IdentityOperationKind};
use identity_port::error::{IdentityRecoverableDisposition, IdentityRecoveryAction};
use protocol_products::key_commitment::DidDocumentAnchorFormDescriptor;

use super::interface::{
    DidAnchorRejectionReason, PublisherAuthorityIdentityCause, PublisherAuthorityIdentityError,
    PublisherAuthorityIdentityErrorOutcome, PublisherAuthorityIdentityErrorParams,
    PublisherAuthorityIdentityErrorRecoverySplit,
};

/// Optional field overrides for [`build_publisher_authority_identity_error_params`] and [`build_publisher_authority_identity_error`].
#[derive(Debug, Default)]
pub struct PublisherAuthorityIdentityErrorParamsOverrides {
    /// Optional replacement `identity-port` operation kind (defaults to [`IdentityOperationKind::VerifyDidAnchor`]).
    pub operation: Option<IdentityOperationKind>,
    /// Optional replacement `IW-01` capability layer (defaults to [`IdentityCapabilityLayer::PostQuantumAnchor`]).
    pub capability_layer: Option<IdentityCapabilityLayer>,
    /// Optional replacement `XA-04` recovery action (defaults to [`IdentityRecoveryAction::SupplyValidDidAnchorCommitments`]).
    pub recovery_action: Option<IdentityRecoveryAction>,
    /// Optional replacement stage idempotency key (`Some(None)` clears, `Some(Some(k))` binds; defaults to `None`).
    pub stage_idempotency_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement member cause (defaults to [`PublisherAuthorityIdentityCause::DidAnchor`] with [`DidAnchorRejectionReason::ForbiddenPrivateKey`]).
    pub cause: Option<PublisherAuthorityIdentityCause>,
    /// Optional replacement compile-time outcome (defaults to `Recoverable` `ValueRefusal` with empty single-use inputs).
    pub outcome: Option<PublisherAuthorityIdentityErrorOutcome>,
}

/// Builds a valid [`PublisherAuthorityIdentityErrorParams`] value with documented defaults and field overrides.
#[must_use]
pub fn build_publisher_authority_identity_error_params(
    overrides: PublisherAuthorityIdentityErrorParamsOverrides,
) -> PublisherAuthorityIdentityErrorParams {
    PublisherAuthorityIdentityErrorParams {
        operation: overrides
            .operation
            .unwrap_or(IdentityOperationKind::VerifyDidAnchor),
        capability_layer: overrides
            .capability_layer
            .unwrap_or(IdentityCapabilityLayer::PostQuantumAnchor),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(IdentityRecoveryAction::SupplyValidDidAnchorCommitments),
        stage_idempotency_key: overrides.stage_idempotency_key.unwrap_or(None),
        cause: overrides
            .cause
            .unwrap_or(PublisherAuthorityIdentityCause::DidAnchor {
                reason: DidAnchorRejectionReason::ForbiddenPrivateKey,
                did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
            }),
        outcome: overrides
            .outcome
            .unwrap_or(PublisherAuthorityIdentityErrorOutcome::Recoverable {
                disposition: IdentityRecoverableDisposition::ValueRefusal,
                unconsumed_single_use_inputs: Vec::new(),
            }),
    }
}

/// Builds a valid [`PublisherAuthorityIdentityError`] value via [`PublisherAuthorityIdentityError::new`].
#[must_use]
pub fn build_publisher_authority_identity_error(
    overrides: PublisherAuthorityIdentityErrorParamsOverrides,
) -> PublisherAuthorityIdentityError {
    PublisherAuthorityIdentityError::new(build_publisher_authority_identity_error_params(overrides))
}

/// Optional field overrides for [`build_publisher_authority_identity_error_recovery_split`].
#[derive(Debug, Default)]
pub struct PublisherAuthorityIdentityErrorRecoverySplitOverrides {
    /// Optional replacement error without single-use inputs (defaults to [`build_publisher_authority_identity_error`]).
    pub error_without_inputs: Option<PublisherAuthorityIdentityError>,
    /// Optional replacement extracted move-only single-use inputs (defaults to empty `Vec`).
    pub unconsumed_single_use_inputs: Option<Vec<SingleUseWrapper>>,
}

/// Builds a valid [`PublisherAuthorityIdentityErrorRecoverySplit`] value with documented defaults and field overrides.
#[must_use]
pub fn build_publisher_authority_identity_error_recovery_split(
    overrides: PublisherAuthorityIdentityErrorRecoverySplitOverrides,
) -> PublisherAuthorityIdentityErrorRecoverySplit {
    PublisherAuthorityIdentityErrorRecoverySplit {
        error_without_inputs: overrides.error_without_inputs.unwrap_or_else(|| {
            build_publisher_authority_identity_error(
                PublisherAuthorityIdentityErrorParamsOverrides::default(),
            )
        }),
        unconsumed_single_use_inputs: overrides.unconsumed_single_use_inputs.unwrap_or_default(),
    }
}
