//! Implementations for [`super::SeedHostSingleUseTicket`], move-recovery errors, [`super::SeedHostHoldingRecord`], [`super::SeedHostCapacitySnapshot`], and [`super::SeedHostDeduplicationIdentity`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::secret_wrapper::KeyedDigestParams;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitParams,
    SingleUseFormDescriptor, SingleUsePayloadKind, SingleUseWrapper,
};
use protocol_products::deployment_identity::ProductKeyedDigestParams;
use protocol_products::merkle_commitment::MerkleRootForm;

use super::interface::{
    InternalCommitmentSchemeReturn, SEED_HOST_TICKET_DIGEST_CUSTOMIZATION, SeedHostCommittedTicket,
    SeedHostDeclarationError, SeedHostMoveRecoveryError, SeedHostMoveRecoveryParts,
    SeedHostSingleUseTicket, SeedHostSingleUseTicketConstructorParams,
    SeedHostSingleUseTicketError, SeedHostSingleUseTicketPayload,
    SeedHostSingleUseTicketTryNewReturn, SeedHostTicketCommitError, SeedHostTicketCommitReturn,
    SeedHostTicketDigestParams, SeedHostTicketKeyedDigestReturn,
};

pub(super) fn extract_verified_root_scheme(form: MerkleRootForm) -> InternalCommitmentSchemeReturn {
    match form {
        MerkleRootForm::Ciphertext { scheme_id, .. }
        | MerkleRootForm::Sidecar { scheme_id, .. } => Ok(scheme_id),
        MerkleRootForm::PlaintextPublic { .. }
        | MerkleRootForm::PlaintextKeyed { .. }
        | MerkleRootForm::PlaintextAbsent { .. }
        | MerkleRootForm::ClaimSet { .. } => {
            Err(SeedHostDeclarationError::ForbiddenMerkleObjectRole { role: form.role() })
        }
    }
}

impl SeedHostSingleUseTicket {
    /// Admits `DeploymentAllocation` or public `PresenceConfirmationNonce` wrappers while returning rejected wrappers unconsumed inside [`SeedHostSingleUseTicketError`].
    pub fn try_new(
        params: SeedHostSingleUseTicketConstructorParams,
    ) -> SeedHostSingleUseTicketTryNewReturn {
        match params.payload {
            SeedHostSingleUseTicketPayload::DeploymentAllocation(allocation) => Ok(Self {
                payload: SeedHostSingleUseTicketPayload::DeploymentAllocation(allocation),
            }),
            SeedHostSingleUseTicketPayload::PresenceConfirmation(wrapper) => {
                let form = wrapper.form_descriptor();
                match form.payload_kind() {
                    SingleUsePayloadKind::Secret => Err(SeedHostSingleUseTicketError {
                        reason: Box::new(SeedHostDeclarationError::SecretSingleUseTicketForbidden),
                        unconsumed_wrapper: Some(Box::new(wrapper)),
                    }),
                    SingleUsePayloadKind::Public => match form.public_material_kind() {
                        Some(PublicSingleUseMaterialKind::PresenceConfirmationNonce) => Ok(Self {
                            payload: SeedHostSingleUseTicketPayload::PresenceConfirmation(wrapper),
                        }),
                        Some(material_kind) => Err(SeedHostSingleUseTicketError {
                            reason: Box::new(
                                SeedHostDeclarationError::UnsupportedSingleUseTicketMaterial {
                                    material_kind,
                                },
                            ),
                            unconsumed_wrapper: Some(Box::new(wrapper)),
                        }),
                        None => Err(SeedHostSingleUseTicketError {
                            reason: Box::new(
                                SeedHostDeclarationError::SecretSingleUseTicketForbidden,
                            ),
                            unconsumed_wrapper: Some(Box::new(wrapper)),
                        }),
                    },
                }
            }
        }
    }

    /// Reads the underlying [`SingleUseFormDescriptor`] without consuming `self` or reading payload bytes.
    #[must_use]
    pub const fn single_use_form_descriptor(&self) -> SingleUseFormDescriptor {
        match &self.payload {
            SeedHostSingleUseTicketPayload::DeploymentAllocation(allocation) => {
                allocation.single_use_form_descriptor()
            }
            SeedHostSingleUseTicketPayload::PresenceConfirmation(wrapper) => {
                wrapper.form_descriptor()
            }
        }
    }

    /// Computes a borrow-only `64`-byte domain-separated `NIST SP 800-185` `KMAC256` [`boundary_wrappers::secret_wrapper::KeyedDigest`].
    pub fn keyed_digest(
        &self,
        params: SeedHostTicketDigestParams<'_>,
    ) -> SeedHostTicketKeyedDigestReturn {
        match &self.payload {
            SeedHostSingleUseTicketPayload::DeploymentAllocation(allocation) => allocation
                .keyed_digest(ProductKeyedDigestParams {
                    secret: params.secret,
                    digest_key: params.digest_key,
                    context: params.context,
                })
                .map_err(SeedHostDeclarationError::DeploymentIdentity),
            SeedHostSingleUseTicketPayload::PresenceConfirmation(wrapper) => wrapper
                .keyed_digest(KeyedDigestParams {
                    digest_key: params.digest_key,
                    customization: SEED_HOST_TICKET_DIGEST_CUSTOMIZATION,
                    context: params.context,
                })
                .map_err(SeedHostDeclarationError::SingleUseWrapper),
        }
    }

    /// Consumes `self` once under `DurableStoreCustody` or `OutputEmission`, refusing `HolderAssistedGrantEmission` prior to consumption.
    pub fn commit_for_custody_or_emission(
        self,
        params: SingleUseCommitParams,
    ) -> SeedHostTicketCommitReturn {
        match params.mode {
            SingleUseCommitMode::HolderAssistedGrantEmission => Err(SeedHostTicketCommitError {
                reason: Box::new(SeedHostDeclarationError::UnsupportedSingleUseCommitMode {
                    mode: params.mode,
                }),
                unconsumed: Box::new(self),
            }),
            SingleUseCommitMode::DurableStoreCustody | SingleUseCommitMode::OutputEmission => {
                match self.payload {
                    SeedHostSingleUseTicketPayload::DeploymentAllocation(allocation) => {
                        match allocation.commit(params) {
                            Ok(outcome) => Ok(SeedHostCommittedTicket {
                                commit_receipt: outcome.commit_receipt,
                                emitted_deployment_id: Some(outcome.deployment_id),
                            }),
                            Err(err) => {
                                let reason = SeedHostDeclarationError::DeploymentIdentity(
                                    err.reason().clone(),
                                );
                                let unconsumed = Self {
                                    payload: SeedHostSingleUseTicketPayload::DeploymentAllocation(
                                        err.into_unconsumed(),
                                    ),
                                };
                                Err(SeedHostTicketCommitError {
                                    reason: Box::new(reason),
                                    unconsumed: Box::new(unconsumed),
                                })
                            }
                        }
                    }
                    SeedHostSingleUseTicketPayload::PresenceConfirmation(wrapper) => {
                        match wrapper.commit(params) {
                            Ok(commit_receipt) => Ok(SeedHostCommittedTicket {
                                commit_receipt,
                                emitted_deployment_id: None,
                            }),
                            Err(err) => {
                                let reason = SeedHostDeclarationError::SingleUseWrapper(err.reason);
                                let unconsumed = Self {
                                    payload: SeedHostSingleUseTicketPayload::PresenceConfirmation(
                                        err.into_unconsumed(),
                                    ),
                                };
                                Err(SeedHostTicketCommitError {
                                    reason: Box::new(reason),
                                    unconsumed: Box::new(unconsumed),
                                })
                            }
                        }
                    }
                }
            }
        }
    }
}

impl Debug for SeedHostSingleUseTicket {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeedHostSingleUseTicket")
            .field("form_descriptor", &self.single_use_form_descriptor())
            .finish()
    }
}

impl Display for SeedHostSingleUseTicket {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SeedHostSingleUseTicket({})",
            self.single_use_form_descriptor()
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SeedHostSingleUseTicket {
    fn eq(&self, other: &Self) -> bool {
        self.payload == other.payload
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SeedHostSingleUseTicket {}

impl SeedHostSingleUseTicketError {
    /// Borrows the typed [`SeedHostDeclarationError`] explaining why [`SeedHostSingleUseTicket::try_new`] refused the wrapper.
    #[must_use]
    pub fn reason(&self) -> &SeedHostDeclarationError {
        &self.reason
    }

    /// Extracts any unconsumed move-only [`SingleUseWrapper`] by value.
    #[must_use]
    pub fn into_unconsumed_wrapper(self) -> Option<SingleUseWrapper> {
        self.unconsumed_wrapper.map(|boxed| *boxed)
    }
}

impl Debug for SeedHostSingleUseTicketError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let wrapper_form = self
            .unconsumed_wrapper
            .as_deref()
            .map(SingleUseWrapper::form_descriptor);
        f.debug_struct("SeedHostSingleUseTicketError")
            .field("reason", &self.reason)
            .field("unconsumed_wrapper_form", &wrapper_form)
            .finish()
    }
}

impl Display for SeedHostSingleUseTicketError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match &self.unconsumed_wrapper {
            Some(wrapper) => write!(
                f,
                "seed-host single-use ticket refused ({}): {}",
                wrapper.form_descriptor(),
                self.reason
            ),
            None => write!(f, "seed-host single-use ticket refused: {}", self.reason),
        }
    }
}

impl Error for SeedHostSingleUseTicketError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&*self.reason)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SeedHostSingleUseTicketError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason && self.unconsumed_wrapper == other.unconsumed_wrapper
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SeedHostSingleUseTicketError {}

impl SeedHostTicketCommitError {
    /// Borrows the typed [`SeedHostDeclarationError`] explaining why ticket consumption was refused.
    #[must_use]
    pub fn reason(&self) -> &SeedHostDeclarationError {
        &self.reason
    }

    /// Recovers the unconsumed move-only [`SeedHostSingleUseTicket`] by value.
    #[must_use]
    pub fn into_unconsumed(self) -> SeedHostSingleUseTicket {
        *self.unconsumed
    }
}

impl Debug for SeedHostTicketCommitError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeedHostTicketCommitError")
            .field("reason", &self.reason)
            .field("unconsumed", &self.unconsumed)
            .finish()
    }
}

impl Display for SeedHostTicketCommitError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "seed-host single-use ticket commit refused ({}): {}",
            self.unconsumed, self.reason
        )
    }
}

impl Error for SeedHostTicketCommitError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&*self.reason)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SeedHostTicketCommitError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason && self.unconsumed == other.unconsumed
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SeedHostTicketCommitError {}

impl SeedHostMoveRecoveryError {
    /// Wraps a typed [`SeedHostDeclarationError`] and any unconsumed [`SeedHostSingleUseTicket`] into a move-recovery refusal.
    #[must_use]
    pub fn new(parts: SeedHostMoveRecoveryParts) -> Self {
        Self {
            reason: Box::new(parts.reason),
            unconsumed_ticket: parts.unconsumed_ticket.map(Box::new),
        }
    }

    /// Borrows the typed [`SeedHostDeclarationError`] explaining why request construction failed.
    #[must_use]
    pub fn reason(&self) -> &SeedHostDeclarationError {
        &self.reason
    }

    /// Extracts any unconsumed move-only [`SeedHostSingleUseTicket`] by value.
    #[must_use]
    pub fn into_unconsumed_ticket(self) -> Option<SeedHostSingleUseTicket> {
        self.unconsumed_ticket.map(|boxed| *boxed)
    }

    /// Decomposes this refusal into its owned [`SeedHostMoveRecoveryParts`].
    #[must_use]
    pub fn into_parts(self) -> SeedHostMoveRecoveryParts {
        SeedHostMoveRecoveryParts {
            reason: *self.reason,
            unconsumed_ticket: self.unconsumed_ticket.map(|boxed| *boxed),
        }
    }
}

impl Debug for SeedHostMoveRecoveryError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeedHostMoveRecoveryError")
            .field("reason", &self.reason)
            .field("unconsumed_ticket", &self.unconsumed_ticket)
            .finish()
    }
}

impl Display for SeedHostMoveRecoveryError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match &self.unconsumed_ticket {
            Some(ticket) => write!(
                f,
                "seed-host request refused preserving {}: {}",
                ticket, self.reason
            ),
            None => write!(f, "seed-host request refused: {}", self.reason),
        }
    }
}

impl Error for SeedHostMoveRecoveryError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&*self.reason)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SeedHostMoveRecoveryError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason && self.unconsumed_ticket == other.unconsumed_ticket
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SeedHostMoveRecoveryError {}
