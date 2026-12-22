//! Secret-free `tracing` diagnostic formatters and monotonic duration projection for [`super::call_claim_verifier`].

use std::fmt::{Display, Formatter};
use std::time::Instant;

use crate::error::ClaimVerifierRefusalDetail;

pub(super) struct HexBytes<'a>(pub(super) &'a [u8]);

impl Display for HexBytes<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        for &byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

pub(super) struct RefusalDetailSummary<'a>(pub(super) Option<&'a ClaimVerifierRefusalDetail>);

impl Display for RefusalDetailSummary<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            None => f.write_str("opaque_member_source"),
            Some(ClaimVerifierRefusalDetail::UnselectedIdentifier) => {
                f.write_str("unselected_identifier")
            }
            Some(ClaimVerifierRefusalDetail::ReceiptFormRefusal { slot }) => {
                write!(f, "receipt_form_refusal:{}", slot.name())
            }
            Some(ClaimVerifierRefusalDetail::SlotRelationRefusal { relation }) => {
                write!(f, "slot_relation_refusal:{}", relation.name())
            }
            Some(ClaimVerifierRefusalDetail::Declaration(_)) => f.write_str("declaration"),
            Some(ClaimVerifierRefusalDetail::VoucherForms(_)) => f.write_str("voucher_forms"),
        }
    }
}

pub(super) fn elapsed_micros(started_at: Instant) -> u64 {
    u64::try_from(started_at.elapsed().as_micros()).unwrap_or(u64::MAX)
}
