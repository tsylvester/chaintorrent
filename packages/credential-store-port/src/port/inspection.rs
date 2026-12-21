//! Constructors, projections, and secret-free `std::fmt::Display` implementations for non-secret slot-inspection types in [`super`].

use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::{FencingToken, ObservedSettlementFactKind};
use protocol_products::deployment_identity::PrincipalId;

use crate::declaration::{
    CredentialStoreIdentifier, WrappingKeySlotId, WrappingKeySlotLifecycleState,
};

use super::interface::{
    CredentialStoreObservedSlot, CredentialStoreSlotInspection,
    CredentialStoreSlotInspectionParams, CredentialStoreSlotObservation,
    CredentialStoreSlotPresence,
};

struct OptionalDisplay<T>(Option<T>);

impl<T: Display> Display for OptionalDisplay<T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match &self.0 {
            Some(value) => Display::fmt(value, f),
            None => f.write_str("none"),
        }
    }
}

struct SlotIdHex(WrappingKeySlotId);

impl Display for SlotIdHex {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("0x")?;
        for byte in self.0.as_bytes() {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl Display for CredentialStoreObservedSlot {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "width={}, state={}, recorded_fencing_token={}",
            self.wrapping_key_width.name(),
            self.lifecycle_state.name(),
            OptionalDisplay(self.recorded_fencing_token)
        )
    }
}

impl CredentialStoreSlotObservation {
    /// Projects the closed [`CredentialStoreSlotPresence`] discriminant for this observation.
    #[must_use]
    pub const fn presence(self) -> CredentialStoreSlotPresence {
        match self {
            Self::Absent => CredentialStoreSlotPresence::Absent,
            Self::Occupied(_) => CredentialStoreSlotPresence::Occupied,
        }
    }

    /// Borrows the observed non-secret slot attributes on [`Self::Occupied`], or returns `None` on [`Self::Absent`].
    #[must_use]
    pub const fn observed_slot(&self) -> Option<&CredentialStoreObservedSlot> {
        match self {
            Self::Absent => None,
            Self::Occupied(slot) => Some(slot),
        }
    }

    /// Maps this non-secret keystore observation into [`ObservedSettlementFactKind`] for lapsed-lease reconciliation.
    #[must_use]
    pub const fn settlement_fact_kind(self) -> ObservedSettlementFactKind {
        match self {
            Self::Absent => ObservedSettlementFactKind::NoEffectObserved,
            Self::Occupied(slot) => match slot.lifecycle_state {
                WrappingKeySlotLifecycleState::CompensatedRemoved => {
                    ObservedSettlementFactKind::RevertedOnServiceState
                }
                WrappingKeySlotLifecycleState::Provisional
                | WrappingKeySlotLifecycleState::Active
                | WrappingKeySlotLifecycleState::Retired => {
                    ObservedSettlementFactKind::CounterpartyStateOccupied
                }
            },
        }
    }
}

impl Display for CredentialStoreSlotObservation {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Absent => f.write_str(self.presence().name()),
            Self::Occupied(slot) => write!(f, "{}({slot})", self.presence().name()),
        }
    }
}

impl CredentialStoreSlotInspection {
    /// Infallibly seals `params` into a non-secret [`CredentialStoreSlotInspection`].
    #[must_use]
    pub fn new(params: CredentialStoreSlotInspectionParams) -> Self {
        Self {
            member_identifier: params.member_identifier,
            holder_principal: params.holder_principal,
            target_slot_id: params.target_slot_id,
            fencing_token: params.fencing_token,
            observation: params.observation,
        }
    }

    /// Returns the operating-system keystore adapter member identifier that executed the inspection.
    #[must_use]
    pub const fn member_identifier(&self) -> CredentialStoreIdentifier {
        self.member_identifier
    }

    /// Borrows the authorized holder principal owning the inspected slot.
    #[must_use]
    pub const fn holder_principal(&self) -> &PrincipalId {
        &self.holder_principal
    }

    /// Returns the inspected non-secret [`WrappingKeySlotId`].
    #[must_use]
    pub const fn target_slot_id(&self) -> WrappingKeySlotId {
        self.target_slot_id
    }

    /// Returns the [`FencingToken`] presented for this reconciliation inspection.
    #[must_use]
    pub const fn fencing_token(&self) -> FencingToken {
        self.fencing_token
    }

    /// Returns the non-secret [`CredentialStoreSlotObservation`].
    #[must_use]
    pub const fn observation(&self) -> CredentialStoreSlotObservation {
        self.observation
    }

    /// Projects [`CredentialStoreSlotPresence`] from [`Self::observation`].
    #[must_use]
    pub const fn presence(&self) -> CredentialStoreSlotPresence {
        self.observation.presence()
    }

    /// Projects [`ObservedSettlementFactKind`] from [`Self::observation`].
    #[must_use]
    pub const fn settlement_fact_kind(&self) -> ObservedSettlementFactKind {
        self.observation.settlement_fact_kind()
    }
}

impl Display for CredentialStoreSlotInspection {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "member={}, holder_principal_form={}, target_slot={}, fencing_token={}, observation={}",
            self.member_identifier.name(),
            self.holder_principal.form_descriptor().name(),
            SlotIdHex(self.target_slot_id),
            self.fencing_token,
            self.observation
        )
    }
}
