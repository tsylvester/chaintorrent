//! Secret-free lowercase-hex identity encoding and structured `tracing` outcome event helpers for [`super::call_lifecycle`].

use std::fmt::{Display, Formatter};
use std::time::Instant;

use crate::declaration::LifecycleAuthorizationFormDescriptor;
use crate::error::{LifecycleError, LifecycleRefusalDetail};

const LOWER_HEX_DIGITS: [u8; 16] = *b"0123456789abcdef";

pub(super) fn encode_lowercase_hex(bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let high = LOWER_HEX_DIGITS
            .get(usize::from(byte >> 4_u8))
            .copied()
            .unwrap_or(b'0');
        let low = LOWER_HEX_DIGITS
            .get(usize::from(byte & 0x0F_u8))
            .copied()
            .unwrap_or(b'0');
        encoded.push(char::from(high));
        encoded.push(char::from(low));
    }
    encoded
}

fn elapsed_micros(started_at: Instant) -> u64 {
    u64::try_from(started_at.elapsed().as_micros()).unwrap_or(u64::MAX)
}

struct OptionalRefusalDetailDisplay<'a>(Option<&'a LifecycleRefusalDetail>);

impl Display for OptionalRefusalDetailDisplay<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Some(detail) => Display::fmt(detail, f),
            None => f.write_str("none"),
        }
    }
}

struct OptionalAuthorizationFormDisplay(Option<LifecycleAuthorizationFormDescriptor>);

impl Display for OptionalAuthorizationFormDisplay {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Some(form) => write!(
                f,
                "{}:{}:{}:{}",
                form.authorization_kind.name(),
                form.privilege_scope.name(),
                form.lock_scope.name(),
                form.principal_id_form.name()
            ),
            None => f.write_str("none"),
        }
    }
}

pub(super) fn emit_call_success_event(started_at: Instant) {
    let duration_micros = elapsed_micros(started_at);
    tracing::info!(
        duration_micros = duration_micros,
        outcome = "ok",
        "lifecycle family call succeeded"
    );
}

pub(super) const fn map_composition_refusal_slot(
    refusal: crate::acceptance::LifecycleCompositionRefusal,
) -> crate::error::LifecycleReceiptSlot {
    use crate::acceptance::LifecycleCompositionRefusal;
    use crate::error::LifecycleReceiptSlot;

    match refusal.refused_input_slot() {
        Some(slot) => LifecycleReceiptSlot::from_input_slot(slot),
        None => match refusal {
            LifecycleCompositionRefusal::IncompatibleAuthorizationKindForOperation { .. }
            | LifecycleCompositionRefusal::MissingRequiredSlotRelation { .. } => {
                LifecycleReceiptSlot::Authorization
            }
            LifecycleCompositionRefusal::HostPlatformMismatch { .. }
            | LifecycleCompositionRefusal::UnacceptedPrivilegeScope { .. }
            | LifecycleCompositionRefusal::UnacceptedLockScope { .. }
            | LifecycleCompositionRefusal::UnacceptedPrincipalIdForm { .. }
            | LifecycleCompositionRefusal::UnacceptedBinaryRootCodec { .. }
            | LifecycleCompositionRefusal::UnacceptedOperation { .. }
            | LifecycleCompositionRefusal::UnacceptedFinalityMode { .. }
            | LifecycleCompositionRefusal::PostEffectRefusalRequiresCompensableFinality {
                ..
            }
            | LifecycleCompositionRefusal::UnadmittedCrashRepetition { .. }
            | LifecycleCompositionRefusal::UnacceptedCommandForm { .. }
            | LifecycleCompositionRefusal::CommandSlotFormMismatch { .. }
            | LifecycleCompositionRefusal::UnacceptedAuthorizationSlotForm { .. }
            | LifecycleCompositionRefusal::AuthorizationSlotFormMismatch { .. }
            | LifecycleCompositionRefusal::UnexpectedSingleUseWrapperForm { .. }
            | LifecycleCompositionRefusal::MemoryOnlySingleUseCustodyRefused { .. }
            | LifecycleCompositionRefusal::SingleUseAuthorizationWrapperFormMismatch { .. } => {
                LifecycleReceiptSlot::Command
            }
        },
    }
}

pub(super) fn emit_call_error_event(error: &LifecycleError, started_at: Instant) {
    let duration_micros = elapsed_micros(started_at);
    let disposition = error.disposition().name();
    let cause_kind = error.cause_kind().name();
    let refusal_kind = error
        .refusal_detail()
        .map_or("none", LifecycleRefusalDetail::refusal_name);
    let refusal_detail = OptionalRefusalDetailDisplay(error.refusal_detail());
    let recovery_action = error.recovery_action().name();
    let has_unconsumed_authorization = error.has_unconsumed_authorization();
    let unconsumed_authorization_form =
        OptionalAuthorizationFormDisplay(error.unconsumed_authorization_form());
    tracing::warn!(
        duration_micros = duration_micros,
        outcome = "err",
        disposition = disposition,
        cause_kind = cause_kind,
        refusal_kind = refusal_kind,
        refusal_detail = %refusal_detail,
        recovery_action = recovery_action,
        has_unconsumed_authorization = has_unconsumed_authorization,
        unconsumed_authorization_form = %unconsumed_authorization_form,
        "lifecycle family call failed"
    );
}
