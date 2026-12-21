//! Move-only [`FirewallInput`], [`FirewallInputCommitError`], [`FirewallInvocationEnvelope`], [`FirewallPortPayload`], and [`FirewallAdmittedInvocation`] operations, pre-effect admission, descriptor-only formatting, and test equality for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::idempotency_primitives::StageIdempotencyKeyNarrowing;
use boundary_wrappers::single_use_wrapper::{SingleUseCommitParams, SingleUseFormDescriptor};

use crate::declaration::{
    FirewallCrossSlotRelation, FirewallDeclarationError, FirewallInputFingerprintParams,
    FirewallInputFingerprintReturn, FirewallInputForms, FirewallPortSelectionMode,
    FirewallPresenceNonce, FirewallPresenceSlotFormDescriptor, FirewallRuleSpec,
};
use crate::error::{
    FirewallError, FirewallPreEffectDisposition, FirewallPreEffectRefusalDetail,
    FirewallPreEffectRefusalParams, FirewallReceiptSlot,
};

use super::interface::{
    FirewallAdmittedInvocation, FirewallAdmittedPayloadReturn, FirewallCommittedInput,
    FirewallCommittedInputReturn, FirewallInput, FirewallInputCommitError, FirewallInputParts,
    FirewallInvocationEnvelope, FirewallInvocationEnvelopeKind, FirewallPortInputFingerprintParams,
    FirewallPortLeaseContext, FirewallPortParams, FirewallPortPayload,
};

impl FirewallInput {
    /// Wraps `(rule_spec, presence_authorization)` into move-only [`FirewallInput`] without pre-rejecting cross-slot mismatches.
    #[must_use]
    pub fn from_parts(params: FirewallInputParts) -> Self {
        Self {
            rule_spec: params.rule_spec,
            presence_authorization: params.presence_authorization,
        }
    }

    /// Borrows the validated [`FirewallRuleSpec`].
    #[must_use]
    pub const fn rule_spec(&self) -> &FirewallRuleSpec {
        &self.rule_spec
    }

    /// Borrows the optional move-only [`FirewallPresenceNonce`].
    #[must_use]
    pub const fn presence_authorization(&self) -> Option<&FirewallPresenceNonce> {
        self.presence_authorization.as_ref()
    }

    /// Projects the closed [`FirewallPresenceSlotFormDescriptor`] for `self.presence_authorization`.
    #[must_use]
    pub const fn presence_slot_form(&self) -> FirewallPresenceSlotFormDescriptor {
        match &self.presence_authorization {
            Some(nonce) => nonce.slot_form(),
            None => FirewallPresenceSlotFormDescriptor::AbsentForReadOnlyQuery,
        }
    }

    /// Projects the optional underlying [`SingleUseFormDescriptor`] when a presence nonce is present.
    #[must_use]
    pub const fn presence_single_use_form_descriptor(&self) -> Option<SingleUseFormDescriptor> {
        match &self.presence_authorization {
            Some(nonce) => Some(nonce.single_use_form_descriptor()),
            None => None,
        }
    }

    /// Projects the paired [`FirewallInputForms`] across `rule_spec` and `presence_authorization`.
    #[must_use]
    pub const fn input_forms(&self) -> FirewallInputForms {
        FirewallInputForms {
            rule_spec: self.rule_spec.rule_form(),
            presence_authorization: self.presence_slot_form(),
        }
    }

    /// Evaluates the mandatory cross-slot presence relation across `self.input_forms()`.
    #[must_use]
    pub const fn satisfies_mandatory_presence_relation(&self) -> bool {
        self.input_forms().satisfies_cross_slot_relation(
            FirewallCrossSlotRelation::MutationRequiresSingleUsePresenceAndQueryForbidsPresence,
        )
    }

    /// Computes a deterministic [`boundary_wrappers::idempotency_primitives::InputFingerprint`] without consuming `self`.
    pub fn input_fingerprint(
        &self,
        params: FirewallPortInputFingerprintParams<'_>,
    ) -> FirewallInputFingerprintReturn {
        self.rule_spec
            .input_fingerprint(FirewallInputFingerprintParams {
                secret: params.secret,
                digest_key: params.digest_key,
                customization: params.customization,
                execution_key: params.execution_key,
                presence_nonce: self.presence_authorization.as_ref(),
            })
    }

    /// Consumes `self`, committing any [`FirewallPresenceNonce`] under `params` or preserving unconsumed `self` on pre-effect refusal.
    pub fn commit_presence(self, params: SingleUseCommitParams) -> FirewallCommittedInputReturn {
        let Self {
            rule_spec,
            presence_authorization,
        } = self;
        match presence_authorization {
            None => Ok(FirewallCommittedInput {
                rule_spec,
                commit_receipt: None,
            }),
            Some(nonce) => match nonce.commit(params) {
                Ok(receipt) => Ok(FirewallCommittedInput {
                    rule_spec,
                    commit_receipt: Some(receipt),
                }),
                Err(commit_err) => {
                    let reason = Box::new(commit_err.reason().clone());
                    let unconsumed = Box::new(Self {
                        rule_spec,
                        presence_authorization: Some(commit_err.into_unconsumed()),
                    });
                    Err(FirewallInputCommitError { reason, unconsumed })
                }
            },
        }
    }

    /// Moves out `rule_spec` and optional unconsumed [`FirewallPresenceNonce`] by value.
    #[must_use]
    pub fn into_parts(self) -> FirewallInputParts {
        FirewallInputParts {
            rule_spec: self.rule_spec,
            presence_authorization: self.presence_authorization,
        }
    }

    /// Moves out the optional unconsumed [`FirewallPresenceNonce`] by value.
    #[must_use]
    pub fn into_unconsumed_presence_nonce(self) -> Option<FirewallPresenceNonce> {
        self.presence_authorization
    }
}

impl Debug for FirewallInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let mut builder = f.debug_struct("FirewallInput");
        builder.field("rule_spec", &self.rule_spec);
        match &self.presence_authorization {
            Some(nonce) => builder.field("presence_authorization", nonce),
            None => builder.field("presence_authorization", &"none"),
        };
        builder.finish()
    }
}

impl Display for FirewallInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "FirewallInput(rule_label={}, operation={}, presence=",
            self.rule_spec.rule_label(),
            self.rule_spec.rule_form().operation_kind().name(),
        )?;
        match &self.presence_authorization {
            Some(nonce) => write!(f, "{nonce})"),
            None => f.write_str("none)"),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for FirewallInput {
    fn eq(&self, other: &Self) -> bool {
        self.rule_spec == other.rule_spec
            && self.presence_authorization == other.presence_authorization
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for FirewallInput {}

impl FirewallInputCommitError {
    /// Borrows the secret-free [`FirewallDeclarationError`] explaining why presence commit was refused.
    #[must_use]
    pub fn reason(&self) -> &FirewallDeclarationError {
        &self.reason
    }

    /// Moves out the intact unconsumed [`FirewallInput`] for pre-effect single-use recovery.
    #[must_use]
    pub fn into_unconsumed(self) -> FirewallInput {
        *self.unconsumed
    }

    /// Moves out the optional unconsumed [`FirewallPresenceNonce`] directly for pre-effect recovery.
    #[must_use]
    pub fn into_unconsumed_presence_nonce(self) -> Option<FirewallPresenceNonce> {
        self.into_unconsumed().into_unconsumed_presence_nonce()
    }
}

impl Debug for FirewallInputCommitError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirewallInputCommitError")
            .field("reason", &self.reason)
            .field("unconsumed", &self.unconsumed)
            .finish()
    }
}

impl Display for FirewallInputCommitError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "firewall input presence commit refused ({}): {}",
            self.unconsumed, self.reason
        )
    }
}

impl Error for FirewallInputCommitError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.reason.as_ref())
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for FirewallInputCommitError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason && self.unconsumed == other.unconsumed
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for FirewallInputCommitError {}

impl FirewallInvocationEnvelope {
    /// Projects the closed [`FirewallInvocationEnvelopeKind`] of `self`.
    #[must_use]
    pub const fn kind(&self) -> FirewallInvocationEnvelopeKind {
        match self {
            Self::Fresh(_) => FirewallInvocationEnvelopeKind::Fresh,
            Self::ResumeByKey => FirewallInvocationEnvelopeKind::ResumeByKey,
        }
    }

    /// Borrows the fresh [`FirewallInput`] when `self` is `Fresh`, or `None` on `ResumeByKey`.
    #[must_use]
    pub const fn fresh_input(&self) -> Option<&FirewallInput> {
        match self {
            Self::Fresh(input) => Some(input),
            Self::ResumeByKey => None,
        }
    }

    /// Projects [`FirewallInputForms`] when `self` is `Fresh`, or `None` on `ResumeByKey`.
    #[must_use]
    pub const fn input_forms(&self) -> Option<FirewallInputForms> {
        match self {
            Self::Fresh(input) => Some(input.input_forms()),
            Self::ResumeByKey => None,
        }
    }

    /// Moves out any unconsumed [`FirewallPresenceNonce`] held inside `Fresh`, or returns `None` on `ResumeByKey`.
    #[must_use]
    pub fn into_unconsumed_presence_nonce(self) -> Option<FirewallPresenceNonce> {
        match self {
            Self::Fresh(input) => input.into_unconsumed_presence_nonce(),
            Self::ResumeByKey => None,
        }
    }
}

impl Debug for FirewallInvocationEnvelope {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Fresh(input) => f.debug_tuple("Fresh").field(input).finish(),
            Self::ResumeByKey => f.write_str("ResumeByKey"),
        }
    }
}

impl Display for FirewallInvocationEnvelope {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Fresh(input) => write!(f, "FirewallInvocationEnvelope::Fresh({input})"),
            Self::ResumeByKey => f.write_str("FirewallInvocationEnvelope::ResumeByKey"),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for FirewallInvocationEnvelope {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Fresh(left), Self::Fresh(right)) => left == right,
            (Self::ResumeByKey, Self::ResumeByKey) => true,
            (Self::Fresh(_), Self::ResumeByKey) | (Self::ResumeByKey, Self::Fresh(_)) => false,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for FirewallInvocationEnvelope {}

impl FirewallPortPayload {
    /// Moves out any unconsumed [`FirewallPresenceNonce`] held inside `self.envelope`.
    #[must_use]
    pub fn into_unconsumed_presence_nonce(self) -> Option<FirewallPresenceNonce> {
        self.envelope.into_unconsumed_presence_nonce()
    }

    /// Performs pre-effect admission of `self` against `params`, preserving any unconsumed [`FirewallPresenceNonce`] inside [`FirewallError`] on every refusal path.
    pub fn admit_for_params(self, params: FirewallPortParams) -> FirewallAdmittedPayloadReturn {
        let Self {
            idempotency_key,
            envelope,
        } = self;

        let execution_key = match idempotency_key.into_narrowing() {
            StageIdempotencyKeyNarrowing::SagaRun(_) => {
                return Err(FirewallError::from_pre_effect_refusal(
                    FirewallPreEffectRefusalParams {
                        disposition: FirewallPreEffectDisposition::ValueRefusal,
                        detail: FirewallPreEffectRefusalDetail::ReceiptFormRefusal {
                            slot: FirewallReceiptSlot::StagePlanParameters,
                        },
                        unconsumed_presence_nonce: envelope.into_unconsumed_presence_nonce(),
                    },
                ));
            }
            StageIdempotencyKeyNarrowing::Execution(execution_key) => execution_key,
        };

        if !params
            .operation_kind()
            .admits_execution_scope(execution_key.execution_scope_kind())
        {
            return Err(FirewallError::from_pre_effect_refusal(
                FirewallPreEffectRefusalParams {
                    disposition: FirewallPreEffectDisposition::ValueRefusal,
                    detail: FirewallPreEffectRefusalDetail::ReceiptFormRefusal {
                        slot: FirewallReceiptSlot::StagePlanParameters,
                    },
                    unconsumed_presence_nonce: envelope.into_unconsumed_presence_nonce(),
                },
            ));
        }

        match envelope {
            FirewallInvocationEnvelope::ResumeByKey => {
                if !params.effect_mode().performs_irreversible_effect() {
                    return Err(FirewallError::from_pre_effect_refusal(
                        FirewallPreEffectRefusalParams {
                            disposition: FirewallPreEffectDisposition::ValueRefusal,
                            detail: FirewallPreEffectRefusalDetail::ReceiptFormRefusal {
                                slot: FirewallReceiptSlot::InvocationEnvelope,
                            },
                            unconsumed_presence_nonce: None,
                        },
                    ));
                }
                Ok(FirewallAdmittedInvocation {
                    params,
                    execution_key,
                    envelope: FirewallInvocationEnvelope::ResumeByKey,
                })
            }
            FirewallInvocationEnvelope::Fresh(input) => match params.lease_context() {
                FirewallPortLeaseContext::ReclaimedLease { .. } => Err(
                    FirewallError::from_pre_effect_refusal(FirewallPreEffectRefusalParams {
                        disposition: FirewallPreEffectDisposition::ValueRefusal,
                        detail: FirewallPreEffectRefusalDetail::ReceiptFormRefusal {
                            slot: FirewallReceiptSlot::InvocationEnvelope,
                        },
                        unconsumed_presence_nonce: input.into_unconsumed_presence_nonce(),
                    }),
                ),
                FirewallPortLeaseContext::StandardExecution => {
                    if !input.satisfies_mandatory_presence_relation() {
                        return Err(FirewallError::from_pre_effect_refusal(
                            FirewallPreEffectRefusalParams {
                                disposition: FirewallPreEffectDisposition::ValueRefusal,
                                detail: FirewallPreEffectRefusalDetail::ReceiptFormRefusal {
                                    slot: FirewallReceiptSlot::CrossSlotRelation,
                                },
                                unconsumed_presence_nonce: input.into_unconsumed_presence_nonce(),
                            },
                        ));
                    }
                    let plan = params.plan_params();
                    let spec = input.rule_spec();
                    let expected_form = plan.expected_rule_form(
                        spec.rule_form().base().platform,
                        spec.authorizing_principal().form_descriptor(),
                    );
                    let port_range_admitted = match plan.port_selection_mode() {
                        FirewallPortSelectionMode::Random => {
                            spec.port_range().is_within(plan.port_range())
                        }
                        FirewallPortSelectionMode::ExplicitPort
                        | FirewallPortSelectionMode::ExplicitRange => {
                            spec.port_range() == plan.port_range()
                        }
                    };
                    if spec.rule_form() != expected_form || !port_range_admitted {
                        return Err(FirewallError::from_pre_effect_refusal(
                            FirewallPreEffectRefusalParams {
                                disposition: FirewallPreEffectDisposition::ValueRefusal,
                                detail: FirewallPreEffectRefusalDetail::ReceiptFormRefusal {
                                    slot: FirewallReceiptSlot::RuleSpec,
                                },
                                unconsumed_presence_nonce: input.into_unconsumed_presence_nonce(),
                            },
                        ));
                    }
                    Ok(FirewallAdmittedInvocation {
                        params,
                        execution_key,
                        envelope: FirewallInvocationEnvelope::Fresh(input),
                    })
                }
            },
        }
    }
}

impl Debug for FirewallPortPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirewallPortPayload")
            .field("idempotency_key", &self.idempotency_key)
            .field("envelope", &self.envelope)
            .finish()
    }
}

impl Display for FirewallPortPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "FirewallPortPayload(scope={}, envelope={})",
            self.idempotency_key.scope_kind().name(),
            self.envelope
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for FirewallPortPayload {
    fn eq(&self, other: &Self) -> bool {
        self.idempotency_key == other.idempotency_key && self.envelope == other.envelope
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for FirewallPortPayload {}

impl Debug for FirewallAdmittedInvocation {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirewallAdmittedInvocation")
            .field("params", &self.params)
            .field("execution_key", &self.execution_key)
            .field("envelope", &self.envelope)
            .finish()
    }
}

impl Display for FirewallAdmittedInvocation {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "FirewallAdmittedInvocation(operation={}, lease_mode={}, scope={}, envelope={})",
            self.params.operation_kind().name(),
            self.params.lease_context().mode().name(),
            self.execution_key.execution_scope_kind().name(),
            self.envelope
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for FirewallAdmittedInvocation {
    fn eq(&self, other: &Self) -> bool {
        self.params == other.params
            && self.execution_key == other.execution_key
            && self.envelope == other.envelope
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for FirewallAdmittedInvocation {}
