//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`super::IpcCompositionRefusal`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use crate::declaration::{
    IpcControlPrincipalFormDescriptor, IpcFrameBoundFormDescriptor, IpcPresenceNonceFormDescriptor,
    IpcPresenceReceiptFormDescriptor, IpcSlotInheritanceRule,
};

use super::interface::IpcCompositionRefusal;

fn fmt_frame_bound(f: &mut Formatter<'_>, bound: IpcFrameBoundFormDescriptor) -> std::fmt::Result {
    match bound {
        IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
            max_inbound_frame_bytes,
            max_outbound_frame_bytes,
            max_inbound_queue_depth,
        } => write!(
            f,
            "{}(inbound={max_inbound_frame_bytes}B, outbound={max_outbound_frame_bytes}B, queue={max_inbound_queue_depth})",
            bound.name()
        ),
    }
}

fn fmt_principal_form(
    f: &mut Formatter<'_>,
    principal_form: IpcControlPrincipalFormDescriptor,
) -> std::fmt::Result {
    match principal_form {
        IpcControlPrincipalFormDescriptor::PackageCallerOnly => {
            write!(f, "{}", principal_form.name())
        }
        IpcControlPrincipalFormDescriptor::ControlPrincipalPeerCreds {
            principal_form: id_form,
            allows_local_presence_escalation,
        } => write!(
            f,
            "{}(principal={}, presence_escalation={allows_local_presence_escalation})",
            principal_form.name(),
            id_form.name()
        ),
        IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
            principal_form: id_form,
            token_secret_form,
            allows_local_presence_escalation,
        } => write!(
            f,
            "{}(principal={}, token={token_secret_form}, presence_escalation={allows_local_presence_escalation})",
            principal_form.name(),
            id_form.name()
        ),
    }
}

fn fmt_nonce_form(
    f: &mut Formatter<'_>,
    nonce_form: IpcPresenceNonceFormDescriptor,
) -> std::fmt::Result {
    match nonce_form {
        IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
            nonce_byte_length,
            max_ttl_millis,
            principal_form,
            allowed_surface,
        } => write!(
            f,
            "{}(bytes={nonce_byte_length}, max_ttl_ms={max_ttl_millis}, principal={}, surface={})",
            nonce_form.name(),
            principal_form.name(),
            allowed_surface.name()
        ),
    }
}

fn fmt_receipt_form(
    f: &mut Formatter<'_>,
    receipt_form: IpcPresenceReceiptFormDescriptor,
) -> std::fmt::Result {
    match receipt_form {
        IpcPresenceReceiptFormDescriptor::DaemonConfirmedPresenceReceipt {
            principal_form,
            confirmation_surface,
        } => write!(
            f,
            "{}(principal={}, surface={})",
            receipt_form.name(),
            principal_form.name(),
            confirmation_surface.name()
        ),
    }
}

fn fmt_inheritance_rule(f: &mut Formatter<'_>, rule: IpcSlotInheritanceRule) -> std::fmt::Result {
    write!(
        f,
        "{} <- {} ({})",
        rule.output_slot.name(),
        rule.source_slot.name(),
        rule.inherited_property.name()
    )
}

impl Display for IpcCompositionRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MemberIdentifierMismatch {
                selected_member,
                declared_member,
            } => write!(
                f,
                "selected ipc member {} disagrees with declared member {}",
                selected_member.name(),
                declared_member.name()
            ),
            Self::UnsupportedPlanOperation {
                member_id,
                operation,
            } => write!(
                f,
                "ipc member {} does not support planned operation {}",
                member_id.name(),
                operation.name()
            ),
            Self::UnacceptedPlanFrameBound { frame_bound } => {
                write!(f, "member declaration does not accept plan frame bound ")?;
                fmt_frame_bound(f, *frame_bound)
            }
            Self::Declaration(err) => write!(f, "ipc declaration refusal: {err}"),
            Self::InboundSlotDirectionMismatch { actual_direction } => write!(
                f,
                "inbound_frame slot requires inbound direction, got {}",
                actual_direction.name()
            ),
            Self::InboundFrameBoundMismatch {
                expected_frame_bound,
                actual_frame_bound,
            } => {
                write!(f, "inbound frame bound mismatch: expected ")?;
                fmt_frame_bound(f, *expected_frame_bound)?;
                write!(f, ", got ")?;
                fmt_frame_bound(f, *actual_frame_bound)
            }
            Self::UnacceptedCallerPrincipalForm { principal_form } => {
                write!(
                    f,
                    "member declaration does not accept caller principal form "
                )?;
                fmt_principal_form(f, *principal_form)
            }
            Self::InboundTierExceedsCallerPrincipal {
                inbound_tier,
                caller_max_tier,
                auth_mechanism,
            } => write!(
                f,
                "inbound authority tier {} exceeds caller principal ceiling {} under mechanism {}",
                inbound_tier.name(),
                caller_max_tier.name(),
                auth_mechanism.name()
            ),
            Self::InboundTierExceedsPlanCeiling {
                inbound_tier,
                plan_max_tier,
            } => write!(
                f,
                "inbound authority tier {} exceeds handle plan ceiling {}",
                inbound_tier.name(),
                plan_max_tier.name()
            ),
            Self::NoPlanOperationMatchesInboundForm {
                authority_tier,
                requires_idempotency_key,
            } => write!(
                f,
                "no planned operation matches inbound authority tier {} with requires_idempotency_key={requires_idempotency_key}",
                authority_tier.name()
            ),
            Self::UnexpectedPresenceSlotForTier {
                slot,
                authority_tier,
            } => write!(
                f,
                "unexpected {} slot form for non-presence authority tier {}",
                slot.name(),
                authority_tier.name()
            ),
            Self::MissingPresenceSlotForEscalation { missing_slot } => write!(
                f,
                "control_principal_with_local_presence requires {} slot form",
                missing_slot.name()
            ),
            Self::UnacceptedPresenceNonceForm { nonce_form } => {
                write!(f, "member declaration does not accept presence nonce form ")?;
                fmt_nonce_form(f, *nonce_form)
            }
            Self::UnacceptedPresenceReceiptForm { receipt_form } => {
                write!(
                    f,
                    "member declaration does not accept presence receipt form "
                )?;
                fmt_receipt_form(f, *receipt_form)
            }
            Self::PresenceSurfaceDisagreement {
                nonce_surface,
                receipt_surface,
            } => write!(
                f,
                "presence confirmation surface disagreement: nonce {} vs receipt {}",
                nonce_surface.name(),
                receipt_surface.name()
            ),
            Self::UnadmittedPresenceSurface { surface } => write!(
                f,
                "presence confirmation surface {} is not admitted by handle plan parameters",
                surface.name()
            ),
            Self::PresenceNonceTtlExceedsPlanLimit {
                nonce_max_ttl_millis,
                plan_ttl_millis,
            } => write!(
                f,
                "presence nonce max ttl {nonce_max_ttl_millis} ms exceeds plan ceiling {plan_ttl_millis} ms"
            ),
            Self::PrincipalFormMismatch {
                slot,
                expected_principal_form,
                actual_principal_form,
            } => write!(
                f,
                "{} principal form {} disagrees with caller principal form {}",
                slot.name(),
                actual_principal_form.name(),
                expected_principal_form.name()
            ),
            Self::IncompatibleSlotInheritanceRule { rule } => {
                write!(f, "incompatible slot inheritance rule ")?;
                fmt_inheritance_rule(f, *rule)
            }
            Self::NoMatchingOutboundFrameForm {
                authority_tier,
                requires_idempotency_key,
            } => write!(
                f,
                "no declared outbound frame form matches authority tier {} with requires_idempotency_key={requires_idempotency_key}",
                authority_tier.name()
            ),
            Self::OutboundFrameExceedsDeclaredCeiling {
                candidate_frame_bound,
                ceiling_frame_bound,
            } => {
                write!(f, "outbound frame candidate bound ")?;
                fmt_frame_bound(f, *candidate_frame_bound)?;
                write!(f, " exceeds declared ceiling ")?;
                fmt_frame_bound(f, *ceiling_frame_bound)
            }
            Self::UnsatisfiedSlotInheritanceRule { rule } => {
                write!(
                    f,
                    "no ceiling-bounded outbound frame form satisfies inheritance rule "
                )?;
                fmt_inheritance_rule(f, *rule)
            }
            Self::AmbiguousOutboundFrameForm { candidate_count } => write!(
                f,
                "ambiguous outbound frame form resolution: {candidate_count} distinct candidates remain"
            ),
        }
    }
}

impl Error for IpcCompositionRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration(err) => Some(err),
            Self::MemberIdentifierMismatch { .. }
            | Self::UnsupportedPlanOperation { .. }
            | Self::UnacceptedPlanFrameBound { .. }
            | Self::InboundSlotDirectionMismatch { .. }
            | Self::InboundFrameBoundMismatch { .. }
            | Self::UnacceptedCallerPrincipalForm { .. }
            | Self::InboundTierExceedsCallerPrincipal { .. }
            | Self::InboundTierExceedsPlanCeiling { .. }
            | Self::NoPlanOperationMatchesInboundForm { .. }
            | Self::UnexpectedPresenceSlotForTier { .. }
            | Self::MissingPresenceSlotForEscalation { .. }
            | Self::UnacceptedPresenceNonceForm { .. }
            | Self::UnacceptedPresenceReceiptForm { .. }
            | Self::PresenceSurfaceDisagreement { .. }
            | Self::UnadmittedPresenceSurface { .. }
            | Self::PresenceNonceTtlExceedsPlanLimit { .. }
            | Self::PrincipalFormMismatch { .. }
            | Self::IncompatibleSlotInheritanceRule { .. }
            | Self::NoMatchingOutboundFrameForm { .. }
            | Self::OutboundFrameExceedsDeclaredCeiling { .. }
            | Self::UnsatisfiedSlotInheritanceRule { .. }
            | Self::AmbiguousOutboundFrameForm { .. } => None,
        }
    }
}
