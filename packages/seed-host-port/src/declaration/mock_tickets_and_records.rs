//! Reusable `test-support` builders for [`super`] single-use tickets, move-recovery errors, holding records, capacity snapshots, and `bytes64` deduplication identities.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitReceipt,
    SingleUseCommitReceiptOverrides, SingleUseFormDescriptor, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_commit_receipt,
    build_single_use_wrapper,
};
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdConstructorParamsOverrides,
    SingleUseDeploymentIdConstructorParamsOverrides, build_deployment_id,
    build_single_use_deployment_id,
};

use super::interface::{
    SeedHostCommittedTicket, SeedHostDeclarationError, SeedHostMoveRecoveryError,
    SeedHostMoveRecoveryParts, SeedHostSingleUseTicket, SeedHostSingleUseTicketConstructorParams,
    SeedHostSingleUseTicketError, SeedHostSingleUseTicketPayload, SeedHostTicketCommitError,
    SeedHostTicketDigestParams,
};

pub(super) const DEFAULT_PRESENCE_NONCE_BYTES: usize = 32;
pub(super) const DEFAULT_TICKET_DIGEST_KEY: &[u8] = b"chaintorrent-seed-host-ticket-key-01";
pub(super) const DEFAULT_TICKET_DIGEST_CONTEXT: &[u8] = b"seed-host-ticket-context-v1";

/// Optional field overrides for [`build_seed_host_single_use_ticket_constructor_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SeedHostSingleUseTicketConstructorParamsOverrides {
    /// Optional replacement [`SeedHostSingleUseTicketPayload`].
    pub payload: Option<SeedHostSingleUseTicketPayload>,
}

/// Builds valid [`SeedHostSingleUseTicketConstructorParams`] (`DeploymentAllocation` by default).
#[must_use]
pub fn build_seed_host_single_use_ticket_constructor_params(
    overrides: SeedHostSingleUseTicketConstructorParamsOverrides,
) -> SeedHostSingleUseTicketConstructorParams {
    SeedHostSingleUseTicketConstructorParams {
        payload: overrides.payload.unwrap_or_else(|| {
            SeedHostSingleUseTicketPayload::DeploymentAllocation(build_single_use_deployment_id(
                SingleUseDeploymentIdConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_seed_host_single_use_ticket`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SeedHostSingleUseTicketOverrides {
    /// Optional replacement [`SeedHostSingleUseTicketPayload`].
    pub payload: Option<SeedHostSingleUseTicketPayload>,
}

/// Builds a valid move-only [`SeedHostSingleUseTicket`] via [`SeedHostSingleUseTicket::try_new`].
#[must_use]
pub fn build_seed_host_single_use_ticket(
    overrides: SeedHostSingleUseTicketOverrides,
) -> SeedHostSingleUseTicket {
    SeedHostSingleUseTicket::try_new(build_seed_host_single_use_ticket_constructor_params(
        SeedHostSingleUseTicketConstructorParamsOverrides {
            payload: overrides.payload,
        },
    ))
    .expect("built SeedHostSingleUseTicketConstructorParams carry a valid public ticket payload")
}

/// Optional field overrides for [`build_seed_host_single_use_ticket_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SeedHostSingleUseTicketErrorOverrides {
    /// Optional replacement [`SeedHostDeclarationError`].
    pub reason: Option<SeedHostDeclarationError>,
    /// Optional replacement `Option<SingleUseWrapper>`.
    pub unconsumed_wrapper: Option<Option<SingleUseWrapper>>,
}

/// Builds a valid move-only [`SeedHostSingleUseTicketError`].
#[must_use]
pub fn build_seed_host_single_use_ticket_error(
    overrides: SeedHostSingleUseTicketErrorOverrides,
) -> SeedHostSingleUseTicketError {
    let unconsumed_wrapper = overrides.unconsumed_wrapper.unwrap_or_else(|| {
        Some(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides::default(),
        ))
    });
    let reason = overrides
        .reason
        .unwrap_or(SeedHostDeclarationError::SecretSingleUseTicketForbidden);
    SeedHostSingleUseTicketError {
        reason: Box::new(reason),
        unconsumed_wrapper: unconsumed_wrapper.map(Box::new),
    }
}

/// Optional field overrides for [`build_seed_host_ticket_digest_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SeedHostTicketDigestParamsOverrides<'a> {
    /// Optional replacement `digest_key`.
    pub digest_key: Option<&'a [u8]>,
    /// Optional replacement `context`.
    pub context: Option<&'a [u8]>,
}

/// Builds valid [`SeedHostTicketDigestParams`] taking handed `&'a SecretWrapper` ahead of `overrides`.
#[must_use]
pub fn build_seed_host_ticket_digest_params<'a>(
    secret: &'a SecretWrapper,
    overrides: SeedHostTicketDigestParamsOverrides<'a>,
) -> SeedHostTicketDigestParams<'a> {
    SeedHostTicketDigestParams {
        secret,
        digest_key: overrides.digest_key.unwrap_or(DEFAULT_TICKET_DIGEST_KEY),
        context: overrides.context.unwrap_or(DEFAULT_TICKET_DIGEST_CONTEXT),
    }
}

/// Optional field overrides for [`build_seed_host_committed_ticket`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SeedHostCommittedTicketOverrides {
    /// Optional replacement `commit_receipt`.
    pub commit_receipt: Option<SingleUseCommitReceipt>,
    /// Optional replacement `emitted_deployment_id`.
    pub emitted_deployment_id: Option<Option<DeploymentId>>,
}

/// Builds a valid [`SeedHostCommittedTicket`].
#[must_use]
pub fn build_seed_host_committed_ticket(
    overrides: SeedHostCommittedTicketOverrides,
) -> SeedHostCommittedTicket {
    let emitted_deployment_id = overrides.emitted_deployment_id.unwrap_or_else(|| {
        Some(build_deployment_id(
            DeploymentIdConstructorParamsOverrides::default(),
        ))
    });
    let default_form = match emitted_deployment_id.as_ref() {
        Some(dep) => dep.form_descriptor().single_use_form_descriptor(),
        None => SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: DEFAULT_PRESENCE_NONCE_BYTES,
        },
    };
    let commit_receipt = overrides.commit_receipt.unwrap_or_else(|| {
        build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
            form_descriptor: Some(default_form),
            commit_mode: Some(SingleUseCommitMode::DurableStoreCustody),
        })
    });
    SeedHostCommittedTicket {
        commit_receipt,
        emitted_deployment_id,
    }
}

/// Optional field overrides for [`build_seed_host_ticket_commit_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SeedHostTicketCommitErrorOverrides {
    /// Optional replacement `reason`.
    pub reason: Option<SeedHostDeclarationError>,
    /// Optional replacement `unconsumed`.
    pub unconsumed: Option<SeedHostSingleUseTicket>,
}

/// Builds a valid move-only [`SeedHostTicketCommitError`].
#[must_use]
pub fn build_seed_host_ticket_commit_error(
    overrides: SeedHostTicketCommitErrorOverrides,
) -> SeedHostTicketCommitError {
    SeedHostTicketCommitError {
        reason: Box::new(overrides.reason.unwrap_or(
            SeedHostDeclarationError::UnsupportedSingleUseCommitMode {
                mode: SingleUseCommitMode::HolderAssistedGrantEmission,
            },
        )),
        unconsumed: Box::new(overrides.unconsumed.unwrap_or_else(|| {
            build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides::default())
        })),
    }
}

/// Optional field overrides for [`build_seed_host_move_recovery_parts`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SeedHostMoveRecoveryPartsOverrides {
    /// Optional replacement `reason`.
    pub reason: Option<SeedHostDeclarationError>,
    /// Optional replacement `unconsumed_ticket`.
    pub unconsumed_ticket: Option<Option<SeedHostSingleUseTicket>>,
}

/// Builds valid [`SeedHostMoveRecoveryParts`].
#[must_use]
pub fn build_seed_host_move_recovery_parts(
    overrides: SeedHostMoveRecoveryPartsOverrides,
) -> SeedHostMoveRecoveryParts {
    SeedHostMoveRecoveryParts {
        reason: overrides
            .reason
            .unwrap_or(SeedHostDeclarationError::MissingOutboardAndVerifiedSlices),
        unconsumed_ticket: overrides.unconsumed_ticket.unwrap_or_else(|| {
            Some(build_seed_host_single_use_ticket(
                SeedHostSingleUseTicketOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_seed_host_move_recovery_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SeedHostMoveRecoveryErrorOverrides {
    /// Optional replacement `reason`.
    pub reason: Option<SeedHostDeclarationError>,
    /// Optional replacement `unconsumed_ticket`.
    pub unconsumed_ticket: Option<Option<SeedHostSingleUseTicket>>,
}

/// Builds a valid move-only [`SeedHostMoveRecoveryError`].
#[must_use]
pub fn build_seed_host_move_recovery_error(
    overrides: SeedHostMoveRecoveryErrorOverrides,
) -> SeedHostMoveRecoveryError {
    SeedHostMoveRecoveryError::new(build_seed_host_move_recovery_parts(
        SeedHostMoveRecoveryPartsOverrides {
            reason: overrides.reason,
            unconsumed_ticket: overrides.unconsumed_ticket,
        },
    ))
}
