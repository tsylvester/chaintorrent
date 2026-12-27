//! Secret-free `Debug`, `Display`, `std::error::Error`, and unconditional `PartialEq`/`Eq` implementations for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use chain_forms_port::error::ChainFormsError;
use protocol_products::intent_and_voucher_forms::{
    SignedIntentFormDescriptor, SignedIntentProduct,
};

use submission_port::declaration::SubmissionOperationKind;
use submission_port::error::{SubmissionDisposition, SubmissionRecoveryAction};

use super::interface::{
    PaymasterErrorOutcome, PaymasterErrorRecoverySplit, PaymasterFromChainErrorParams,
    PaymasterFromChainFormsErrorParams, PaymasterFromClockErrorParams,
    PaymasterFromIdempotencyStoreErrorParams, PaymasterFromSignatureErrorParams,
    PaymasterStoredOutcome, PaymasterSubmissionError, PaymasterSubmissionErrorKind,
    PaymasterSubmissionErrorParams, TypedPaymasterSubmissionErrorParams,
};

#[cfg(any(test, feature = "test-support"))]
pub(super) fn optional_signed_intent_eq(
    lhs: Option<&SignedIntentProduct>,
    rhs: Option<&SignedIntentProduct>,
) -> bool {
    lhs == rhs
}

#[cfg(not(any(test, feature = "test-support")))]
pub(super) fn optional_signed_intent_eq(
    lhs: Option<&SignedIntentProduct>,
    rhs: Option<&SignedIntentProduct>,
) -> bool {
    lhs.map(SignedIntentProduct::form_descriptor) == rhs.map(SignedIntentProduct::form_descriptor)
}

#[cfg(any(test, feature = "test-support"))]
fn chain_forms_error_eq(lhs: &ChainFormsError, rhs: &ChainFormsError) -> bool {
    lhs == rhs
}

#[cfg(not(any(test, feature = "test-support")))]
fn chain_forms_error_eq(lhs: &ChainFormsError, rhs: &ChainFormsError) -> bool {
    (
        lhs.disposition(),
        lhs.context(),
        lhs.refusal_detail(),
        lhs.member_source().is_some(),
    ) == (
        rhs.disposition(),
        rhs.context(),
        rhs.refusal_detail(),
        rhs.member_source().is_some(),
    )
}

fn optional_intent_form(
    intent: Option<&SignedIntentProduct>,
) -> Option<SignedIntentFormDescriptor> {
    intent.map(SignedIntentProduct::form_descriptor)
}

impl Debug for PaymasterSubmissionErrorKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Declaration(err) => f.debug_tuple("Declaration").field(err).finish(),
            Self::SponsorshipPolicy {
                fault,
                funding_mode,
                payment_class,
                action_kind,
                chain_namespace,
            } => f
                .debug_struct("SponsorshipPolicy")
                .field("fault", fault)
                .field("funding_mode", funding_mode)
                .field("payment_class", payment_class)
                .field("action_kind", action_kind)
                .field("chain_namespace", chain_namespace)
                .finish(),
            Self::TlsChannelRejected {
                expected_profile_form,
                zero_rtt_detected,
            } => f
                .debug_struct("TlsChannelRejected")
                .field("expected_profile_form", expected_profile_form)
                .field("zero_rtt_detected", zero_rtt_detected)
                .finish(),
            Self::WireTransport {
                fault,
                http_status,
                response_bytes,
            } => f
                .debug_struct("WireTransport")
                .field("fault", fault)
                .field("http_status", http_status)
                .field("response_bytes", response_bytes)
                .finish(),
            Self::Clock(err) => f.debug_tuple("Clock").field(err).finish(),
            Self::IdempotencyStore(err) => f.debug_tuple("IdempotencyStore").field(err).finish(),
            Self::Signature(err) => f.debug_tuple("Signature").field(err).finish(),
            Self::ChainForms(err) => f.debug_tuple("ChainForms").field(err).finish(),
            Self::Chain(err) => f.debug_tuple("Chain").field(err).finish(),
        }
    }
}

impl Display for PaymasterSubmissionErrorKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Declaration(err) => write!(f, "declaration({err})"),
            Self::SponsorshipPolicy {
                fault,
                funding_mode,
                payment_class,
                action_kind,
                chain_namespace,
            } => {
                write!(
                    f,
                    "sponsorship_policy(fault={}, funding_mode={}",
                    fault.name(),
                    funding_mode.name()
                )?;
                if let Some(class) = payment_class {
                    write!(f, ", payment_class={}", class.name())?;
                }
                if let Some(action) = action_kind {
                    write!(f, ", action_kind={}", action.name())?;
                }
                if let Some(ns) = chain_namespace {
                    write!(f, ", chain_namespace={}", ns.name())?;
                }
                f.write_str(")")
            }
            Self::TlsChannelRejected {
                expected_profile_form,
                zero_rtt_detected,
            } => write!(
                f,
                "tls_channel_rejected(expected_profile_form={}, zero_rtt_detected={zero_rtt_detected})",
                expected_profile_form.name()
            ),
            Self::WireTransport {
                fault,
                http_status,
                response_bytes,
            } => {
                write!(f, "wire_transport(fault={}", fault.name())?;
                if let Some(status) = http_status {
                    write!(f, ", http_status={status}")?;
                }
                if let Some(bytes) = response_bytes {
                    write!(f, ", response_bytes={bytes}")?;
                }
                f.write_str(")")
            }
            Self::Clock(err) => write!(f, "clock({err})"),
            Self::IdempotencyStore(err) => write!(f, "idempotency_store({err})"),
            Self::Signature(err) => write!(f, "signature({err})"),
            Self::ChainForms(err) => write!(f, "chain_forms({err})"),
            Self::Chain(err) => write!(f, "chain({err})"),
        }
    }
}

impl PartialEq for PaymasterSubmissionErrorKind {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Declaration(lhs), Self::Declaration(rhs)) => lhs == rhs,
            (
                Self::SponsorshipPolicy {
                    fault: lf,
                    funding_mode: lm,
                    payment_class: lp,
                    action_kind: la,
                    chain_namespace: ln,
                },
                Self::SponsorshipPolicy {
                    fault: rf,
                    funding_mode: rm,
                    payment_class: rp,
                    action_kind: ra,
                    chain_namespace: rn,
                },
            ) => lf == rf && lm == rm && lp == rp && la == ra && ln == rn,
            (
                Self::TlsChannelRejected {
                    expected_profile_form: lp,
                    zero_rtt_detected: lz,
                },
                Self::TlsChannelRejected {
                    expected_profile_form: rp,
                    zero_rtt_detected: rz,
                },
            ) => lp == rp && lz == rz,
            (
                Self::WireTransport {
                    fault: lf,
                    http_status: ls,
                    response_bytes: lb,
                },
                Self::WireTransport {
                    fault: rf,
                    http_status: rs,
                    response_bytes: rb,
                },
            ) => lf == rf && ls == rs && lb == rb,
            (Self::Clock(lhs), Self::Clock(rhs)) => lhs == rhs,
            (Self::IdempotencyStore(lhs), Self::IdempotencyStore(rhs)) => lhs == rhs,
            (Self::Signature(lhs), Self::Signature(rhs)) => lhs == rhs,
            (Self::ChainForms(lhs), Self::ChainForms(rhs)) => chain_forms_error_eq(lhs, rhs),
            (Self::Chain(lhs), Self::Chain(rhs)) => lhs == rhs,
            (
                Self::Declaration(_)
                | Self::SponsorshipPolicy { .. }
                | Self::TlsChannelRejected { .. }
                | Self::WireTransport { .. }
                | Self::Clock(_)
                | Self::IdempotencyStore(_)
                | Self::Signature(_)
                | Self::ChainForms(_)
                | Self::Chain(_),
                _,
            ) => false,
        }
    }
}

impl Eq for PaymasterSubmissionErrorKind {}

fn fmt_outcome_with_intent(
    f: &mut Formatter<'_>,
    name: &str,
    recovery_action: &dyn Debug,
    unconsumed_signed_intent: Option<&SignedIntentProduct>,
) -> std::fmt::Result {
    f.debug_struct(name)
        .field("recovery_action", recovery_action)
        .field(
            "unconsumed_signed_intent",
            &optional_intent_form(unconsumed_signed_intent),
        )
        .finish()
}

impl Debug for PaymasterErrorOutcome {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ValueRefusal {
                recovery_action,
                unconsumed_signed_intent,
            } => fmt_outcome_with_intent(
                f,
                "ValueRefusal",
                recovery_action,
                unconsumed_signed_intent.as_ref(),
            ),
            Self::PreEffectFailure {
                recovery_action,
                unconsumed_signed_intent,
            } => fmt_outcome_with_intent(
                f,
                "PreEffectFailure",
                recovery_action,
                unconsumed_signed_intent.as_ref(),
            ),
            Self::SettledPostEffectFailure { recovery_action } => f
                .debug_struct("SettledPostEffectFailure")
                .field("recovery_action", recovery_action)
                .finish(),
            Self::AmbiguousInFlightFailure { recovery_action } => f
                .debug_struct("AmbiguousInFlightFailure")
                .field("recovery_action", recovery_action)
                .finish(),
        }
    }
}

macro_rules! impl_outcome_eq {
    ($ty:ident, $intent_ref:ident) => {
        impl PartialEq for $ty {
            fn eq(&self, other: &Self) -> bool {
                fn parts(
                    o: &$ty,
                ) -> (
                    SubmissionDisposition,
                    SubmissionRecoveryAction,
                    Option<&SignedIntentProduct>,
                ) {
                    match o {
                        $ty::ValueRefusal {
                            recovery_action,
                            unconsumed_signed_intent,
                        } => (
                            SubmissionDisposition::ValueRefusal,
                            recovery_action.into_recovery_action(),
                            unconsumed_signed_intent.$intent_ref(),
                        ),
                        $ty::PreEffectFailure {
                            recovery_action,
                            unconsumed_signed_intent,
                        } => (
                            SubmissionDisposition::PreEffectFailure,
                            recovery_action.into_recovery_action(),
                            unconsumed_signed_intent.$intent_ref(),
                        ),
                        $ty::SettledPostEffectFailure { recovery_action } => (
                            SubmissionDisposition::SettledPostEffectFailure,
                            recovery_action.into_recovery_action(),
                            None,
                        ),
                        $ty::AmbiguousInFlightFailure { recovery_action } => (
                            SubmissionDisposition::AmbiguousInFlightFailure,
                            recovery_action.into_recovery_action(),
                            None,
                        ),
                    }
                }
                let (ld, la, li) = parts(self);
                let (rd, ra, ri) = parts(other);
                ld == rd && la == ra && optional_signed_intent_eq(li, ri)
            }
        }

        impl Eq for $ty {}
    };
}

impl_outcome_eq!(PaymasterErrorOutcome, as_ref);
impl_outcome_eq!(PaymasterStoredOutcome, as_deref);

impl Debug for TypedPaymasterSubmissionErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TypedPaymasterSubmissionErrorParams")
            .field("operation", &self.operation)
            .field("kind", &self.kind)
            .field("outcome", &self.outcome)
            .finish()
    }
}

impl PartialEq for TypedPaymasterSubmissionErrorParams {
    fn eq(&self, other: &Self) -> bool {
        self.operation == other.operation
            && self.kind == other.kind
            && self.outcome == other.outcome
    }
}

impl Eq for TypedPaymasterSubmissionErrorParams {}

impl Debug for PaymasterSubmissionErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PaymasterSubmissionErrorParams")
            .field("operation", &self.operation)
            .field("disposition", &self.disposition)
            .field("recovery_action", &self.recovery_action)
            .field("kind", &self.kind)
            .field(
                "unconsumed_signed_intent",
                &optional_intent_form(self.unconsumed_signed_intent.as_ref()),
            )
            .finish()
    }
}

impl PartialEq for PaymasterSubmissionErrorParams {
    fn eq(&self, other: &Self) -> bool {
        self.operation == other.operation
            && self.disposition == other.disposition
            && self.recovery_action == other.recovery_action
            && self.kind == other.kind
            && optional_signed_intent_eq(
                self.unconsumed_signed_intent.as_ref(),
                other.unconsumed_signed_intent.as_ref(),
            )
    }
}

impl Eq for PaymasterSubmissionErrorParams {}

fn fmt_inner_lift_params(
    f: &mut Formatter<'_>,
    name: &str,
    operation: SubmissionOperationKind,
    source: &dyn Debug,
    unconsumed_signed_intent: Option<&SignedIntentProduct>,
) -> std::fmt::Result {
    f.debug_struct(name)
        .field("operation", &operation)
        .field("source", source)
        .field(
            "unconsumed_signed_intent",
            &optional_intent_form(unconsumed_signed_intent),
        )
        .finish()
}

macro_rules! impl_from_inner_params_traits {
    ($ty:ident, $name:literal, $eq_source:expr) => {
        impl Debug for $ty {
            fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
                fmt_inner_lift_params(
                    f,
                    $name,
                    self.operation,
                    &self.source,
                    self.unconsumed_signed_intent.as_ref(),
                )
            }
        }

        impl PartialEq for $ty {
            fn eq(&self, other: &Self) -> bool {
                self.operation == other.operation
                    && $eq_source(&self.source, &other.source)
                    && optional_signed_intent_eq(
                        self.unconsumed_signed_intent.as_ref(),
                        other.unconsumed_signed_intent.as_ref(),
                    )
            }
        }

        impl Eq for $ty {}
    };
}

impl_from_inner_params_traits!(
    PaymasterFromClockErrorParams,
    "PaymasterFromClockErrorParams",
    PartialEq::eq
);
impl_from_inner_params_traits!(
    PaymasterFromIdempotencyStoreErrorParams,
    "PaymasterFromIdempotencyStoreErrorParams",
    PartialEq::eq
);
impl_from_inner_params_traits!(
    PaymasterFromSignatureErrorParams,
    "PaymasterFromSignatureErrorParams",
    PartialEq::eq
);
impl_from_inner_params_traits!(
    PaymasterFromChainFormsErrorParams,
    "PaymasterFromChainFormsErrorParams",
    chain_forms_error_eq
);
impl_from_inner_params_traits!(
    PaymasterFromChainErrorParams,
    "PaymasterFromChainErrorParams",
    PartialEq::eq
);

impl Debug for PaymasterErrorRecoverySplit {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PaymasterErrorRecoverySplit")
            .field("error_without_input", &self.error_without_input)
            .field(
                "unconsumed_signed_intent",
                &optional_intent_form(self.unconsumed_signed_intent.as_ref()),
            )
            .finish()
    }
}

impl PartialEq for PaymasterErrorRecoverySplit {
    fn eq(&self, other: &Self) -> bool {
        self.error_without_input == other.error_without_input
            && optional_signed_intent_eq(
                self.unconsumed_signed_intent.as_ref(),
                other.unconsumed_signed_intent.as_ref(),
            )
    }
}

impl Eq for PaymasterErrorRecoverySplit {}

impl Debug for PaymasterSubmissionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PaymasterSubmissionError")
            .field("operation", &self.operation)
            .field("disposition", &self.disposition())
            .field("recovery_action", &self.recovery_action())
            .field("kind", &self.kind)
            .field(
                "unconsumed_signed_intent",
                &self.unconsumed_signed_intent_form(),
            )
            .finish()
    }
}

impl Display for PaymasterSubmissionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self.unconsumed_signed_intent_form() {
            Some(form) => write!(
                f,
                "paymaster submission error (operation={}, disposition={}, recovery_action={}, unconsumed_signed_intent={}): {}",
                self.operation.name(),
                self.disposition().name(),
                self.recovery_action().name(),
                form.name(),
                self.kind
            ),
            None => write!(
                f,
                "paymaster submission error (operation={}, disposition={}, recovery_action={}): {}",
                self.operation.name(),
                self.disposition().name(),
                self.recovery_action().name(),
                self.kind
            ),
        }
    }
}

impl Error for PaymasterSubmissionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.kind {
            PaymasterSubmissionErrorKind::Declaration(err) => Some(err),
            PaymasterSubmissionErrorKind::Clock(err) => Some(err.as_ref()),
            PaymasterSubmissionErrorKind::IdempotencyStore(err) => Some(err.as_ref()),
            PaymasterSubmissionErrorKind::Signature(err) => Some(err.as_ref()),
            PaymasterSubmissionErrorKind::ChainForms(err) => Some(err.as_ref()),
            PaymasterSubmissionErrorKind::Chain(err) => Some(err.as_ref()),
            PaymasterSubmissionErrorKind::SponsorshipPolicy { .. }
            | PaymasterSubmissionErrorKind::TlsChannelRejected { .. }
            | PaymasterSubmissionErrorKind::WireTransport { .. } => None,
        }
    }
}

impl PartialEq for PaymasterSubmissionError {
    fn eq(&self, other: &Self) -> bool {
        self.operation == other.operation
            && self.kind == other.kind
            && self.outcome == other.outcome
    }
}

impl Eq for PaymasterSubmissionError {}
