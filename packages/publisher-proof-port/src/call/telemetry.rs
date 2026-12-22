//! Secret-free `tracing` field formatters and structured outcome event helpers for [`super::dispatch::call_publisher_proof`].

use std::fmt::{Display, Formatter};

use crate::declaration::{
    PublisherProofEvidenceFormDescriptor, PublisherProofIdentifier,
    PublisherProofVerdictFormDescriptor,
};
use crate::error::{PublisherProofError, PublisherProofRefusalDetail};

pub(super) struct HexBytes<'a>(pub(super) &'a [u8]);

impl Display for HexBytes<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        for &byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

pub(super) struct RefusalDetailSummary<'a>(pub(super) Option<&'a PublisherProofRefusalDetail>);

impl Display for RefusalDetailSummary<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            None => f.write_str("opaque_member_source"),
            Some(detail) => write!(f, "{detail}"),
        }
    }
}

pub(super) fn emit_error_or_refusal_event(error: &PublisherProofError) {
    let detail_summary = RefusalDetailSummary(error.refusal_detail());
    tracing::warn!(
        disposition = error.disposition().name(),
        recovery_action = error.recovery_action().name(),
        cause_kind = error.cause_kind().name(),
        refusal_detail = %detail_summary,
        "publisher_proof_call_failed"
    );
}

pub(super) fn emit_success_event(
    identifier: PublisherProofIdentifier,
    evidence_form: PublisherProofEvidenceFormDescriptor,
    verdict_form: PublisherProofVerdictFormDescriptor,
) {
    tracing::info!(
        member_identifier = identifier.name(),
        evidence_form = evidence_form.variant_name(),
        verdict_form = verdict_form.variant_name(),
        proof_class = verdict_form.proof_class().name(),
        "publisher_proof_call_succeeded"
    );
}
