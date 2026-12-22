//! Secret-free `tracing` formatting helpers and monotonic elapsed-duration calculation for [`super::call_identity`].

use std::fmt::{Display, Formatter};
use std::time::Instant;

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;

use crate::declaration::IdentityPortOutput;
use crate::error::IdentityRefusalDetail;

pub(super) struct HexBytes<'a>(pub(super) &'a [u8]);

impl Display for HexBytes<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

pub(super) struct RefusalDetailSummary<'a>(pub(super) Option<&'a IdentityRefusalDetail>);

impl Display for RefusalDetailSummary<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            None => f.write_str("opaque_member_source"),
            Some(IdentityRefusalDetail::ReceiptFormRefusal { expected_slot }) => {
                write!(f, "receipt_form_refusal:{}", expected_slot.name())
            }
            Some(IdentityRefusalDetail::UnselectedIdentifier { identifier }) => {
                write!(f, "unselected_identifier:{}", identifier.name())
            }
            Some(IdentityRefusalDetail::ReplayedFailure { outcome }) => {
                write!(
                    f,
                    "replayed_failure:{}",
                    outcome.observation().fact_kind().name()
                )
            }
            Some(IdentityRefusalDetail::LiveLeaseConflict) => f.write_str("live_lease_conflict"),
            Some(IdentityRefusalDetail::KeyPayloadMismatch) => f.write_str("key_payload_mismatch"),
            Some(IdentityRefusalDetail::AlreadyClaimedSingleUseOutput) => {
                f.write_str("already_claimed_single_use_output")
            }
            Some(IdentityRefusalDetail::SlotRelationRefusal { violated_relation }) => {
                write!(f, "slot_relation_refusal:{}", violated_relation.name())
            }
            Some(IdentityRefusalDetail::Declaration(declaration_error)) => {
                write!(f, "declaration:{declaration_error}")
            }
        }
    }
}

pub(super) struct SingleUseFormSummary<'a>(pub(super) &'a [SingleUseFormDescriptor]);

impl Display for SingleUseFormSummary<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("[")?;
        for (index, form) in self.0.iter().enumerate() {
            if index > 0 {
                f.write_str(",")?;
            }
            write!(f, "{form}")?;
        }
        f.write_str("]")
    }
}

pub(super) const fn output_form_name(output: &IdentityPortOutput) -> &'static str {
    match output {
        IdentityPortOutput::PublisherBound(product) => product.form_descriptor().name(),
        IdentityPortOutput::EscrowCommitted(product) => product.form_descriptor().name(),
        IdentityPortOutput::DidConstructed(product) | IdentityPortOutput::DidVerified(product) => {
            product.form_descriptor().name()
        }
    }
}

pub(super) fn elapsed_micros(started_at: Instant) -> u64 {
    u64::try_from(started_at.elapsed().as_micros()).unwrap_or(u64::MAX)
}
