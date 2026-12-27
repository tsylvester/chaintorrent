//! Secret-free `Debug` and `Display`, lossless `std::error::Error::source`, and unconditional `PartialEq`/`Eq` implementations for [`super`].

use std::error::Error;
use std::fmt;

use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};
use chain_forms_port::error::ChainFormsError;

use super::interface::{
    PublisherAuthorityIdentityCause, PublisherAuthorityIdentityError,
    PublisherAuthorityIdentityErrorOutcome, PublisherAuthorityIdentityErrorParams,
    PublisherAuthorityIdentityErrorRecoverySplit,
};

fn single_use_forms(inputs: &[SingleUseWrapper]) -> Vec<SingleUseFormDescriptor> {
    inputs
        .iter()
        .map(SingleUseWrapper::form_descriptor)
        .collect()
}

#[cfg(any(test, feature = "test-support"))]
fn single_use_inputs_eq(lhs: &[SingleUseWrapper], rhs: &[SingleUseWrapper]) -> bool {
    lhs == rhs
}

#[cfg(not(any(test, feature = "test-support")))]
fn single_use_inputs_eq(lhs: &[SingleUseWrapper], rhs: &[SingleUseWrapper]) -> bool {
    single_use_forms(lhs) == single_use_forms(rhs)
}

#[cfg(any(test, feature = "test-support"))]
fn chain_forms_error_eq(lhs: &ChainFormsError, rhs: &ChainFormsError) -> bool {
    lhs == rhs
}

#[cfg(not(any(test, feature = "test-support")))]
fn chain_forms_error_eq(lhs: &ChainFormsError, rhs: &ChainFormsError) -> bool {
    lhs.disposition() == rhs.disposition()
        && lhs.context() == rhs.context()
        && lhs.refusal_detail() == rhs.refusal_detail()
}

impl PartialEq for PublisherAuthorityIdentityCause {
    fn eq(&self, other: &Self) -> bool {
        match self {
            Self::Declaration(lhs) => {
                if let Self::Declaration(rhs) = other {
                    lhs == rhs
                } else {
                    false
                }
            }
            Self::Composition(lhs) => {
                if let Self::Composition(rhs) = other {
                    lhs == rhs
                } else {
                    false
                }
            }
            Self::Receipt(lhs) => {
                if let Self::Receipt(rhs) = other {
                    lhs == rhs
                } else {
                    false
                }
            }
            Self::DidAnchor {
                reason: lhs_reason,
                did_anchor_form: lhs_form,
            } => {
                if let Self::DidAnchor {
                    reason: rhs_reason,
                    did_anchor_form: rhs_form,
                } = other
                {
                    lhs_reason == rhs_reason && lhs_form == rhs_form
                } else {
                    false
                }
            }
            Self::CapabilityLayerReuse {
                first_layer: lhs_first,
                second_layer: lhs_second,
            } => {
                if let Self::CapabilityLayerReuse {
                    first_layer: rhs_first,
                    second_layer: rhs_second,
                } = other
                {
                    lhs_first == rhs_first && lhs_second == rhs_second
                } else {
                    false
                }
            }
            Self::AuthorityBinding {
                reason: lhs_reason,
                chain_forms: lhs_chain,
                principal_form: lhs_principal,
                envelope_public_key_form: lhs_env,
                pop_statement_form: lhs_pop,
            } => {
                if let Self::AuthorityBinding {
                    reason: rhs_reason,
                    chain_forms: rhs_chain,
                    principal_form: rhs_principal,
                    envelope_public_key_form: rhs_env,
                    pop_statement_form: rhs_pop,
                } = other
                {
                    lhs_reason == rhs_reason
                        && lhs_chain == rhs_chain
                        && lhs_principal == rhs_principal
                        && lhs_env == rhs_env
                        && lhs_pop == rhs_pop
                } else {
                    false
                }
            }
            Self::Hashing {
                operation: lhs_op,
                source: lhs_src,
            } => {
                if let Self::Hashing {
                    operation: rhs_op,
                    source: rhs_src,
                } = other
                {
                    lhs_op == rhs_op && lhs_src == rhs_src
                } else {
                    false
                }
            }
            Self::Signature {
                operation: lhs_op,
                source: lhs_src,
            } => {
                if let Self::Signature {
                    operation: rhs_op,
                    source: rhs_src,
                } = other
                {
                    lhs_op == rhs_op && lhs_src == rhs_src
                } else {
                    false
                }
            }
            Self::ChainForms {
                operation: lhs_op,
                source: lhs_src,
            } => {
                if let Self::ChainForms {
                    operation: rhs_op,
                    source: rhs_src,
                } = other
                {
                    lhs_op == rhs_op && chain_forms_error_eq(lhs_src, rhs_src)
                } else {
                    false
                }
            }
            Self::Ledger {
                operation: lhs_op,
                source: lhs_src,
            } => {
                if let Self::Ledger {
                    operation: rhs_op,
                    source: rhs_src,
                } = other
                {
                    lhs_op == rhs_op && lhs_src == rhs_src
                } else {
                    false
                }
            }
        }
    }
}

impl Eq for PublisherAuthorityIdentityCause {}

impl PartialEq for PublisherAuthorityIdentityErrorOutcome {
    fn eq(&self, other: &Self) -> bool {
        match self {
            Self::Recoverable {
                disposition: lhs_disp,
                unconsumed_single_use_inputs: lhs_inputs,
            } => {
                if let Self::Recoverable {
                    disposition: rhs_disp,
                    unconsumed_single_use_inputs: rhs_inputs,
                } = other
                {
                    lhs_disp == rhs_disp && single_use_inputs_eq(lhs_inputs, rhs_inputs)
                } else {
                    false
                }
            }
            Self::SettledOrAmbiguous {
                disposition: lhs_disp,
            } => {
                if let Self::SettledOrAmbiguous {
                    disposition: rhs_disp,
                } = other
                {
                    lhs_disp == rhs_disp
                } else {
                    false
                }
            }
        }
    }
}

impl Eq for PublisherAuthorityIdentityErrorOutcome {}

impl fmt::Debug for PublisherAuthorityIdentityErrorOutcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Recoverable {
                disposition,
                unconsumed_single_use_inputs,
            } => formatter
                .debug_struct("Recoverable")
                .field("disposition", disposition)
                .field(
                    "unconsumed_single_use_inputs",
                    &single_use_forms(unconsumed_single_use_inputs),
                )
                .finish(),
            Self::SettledOrAmbiguous { disposition } => formatter
                .debug_struct("SettledOrAmbiguous")
                .field("disposition", disposition)
                .finish(),
        }
    }
}

impl PartialEq for PublisherAuthorityIdentityErrorParams {
    fn eq(&self, other: &Self) -> bool {
        self.operation == other.operation
            && self.capability_layer == other.capability_layer
            && self.recovery_action == other.recovery_action
            && self.stage_idempotency_key == other.stage_idempotency_key
            && self.cause == other.cause
            && self.outcome == other.outcome
    }
}

impl Eq for PublisherAuthorityIdentityErrorParams {}

impl fmt::Debug for PublisherAuthorityIdentityErrorParams {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PublisherAuthorityIdentityErrorParams")
            .field("operation", &self.operation)
            .field("capability_layer", &self.capability_layer)
            .field("recovery_action", &self.recovery_action)
            .field("stage_idempotency_key", &self.stage_idempotency_key)
            .field("cause", &self.cause)
            .field("outcome", &self.outcome)
            .finish()
    }
}

impl PartialEq for PublisherAuthorityIdentityErrorRecoverySplit {
    fn eq(&self, other: &Self) -> bool {
        self.error_without_inputs == other.error_without_inputs
            && single_use_inputs_eq(
                &self.unconsumed_single_use_inputs,
                &other.unconsumed_single_use_inputs,
            )
    }
}

impl Eq for PublisherAuthorityIdentityErrorRecoverySplit {}

impl fmt::Debug for PublisherAuthorityIdentityErrorRecoverySplit {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PublisherAuthorityIdentityErrorRecoverySplit")
            .field("error_without_inputs", &self.error_without_inputs)
            .field(
                "unconsumed_single_use_inputs",
                &single_use_forms(&self.unconsumed_single_use_inputs),
            )
            .finish()
    }
}

impl PartialEq for PublisherAuthorityIdentityError {
    fn eq(&self, other: &Self) -> bool {
        self.inner.operation == other.inner.operation
            && self.inner.capability_layer == other.inner.capability_layer
            && self.inner.recovery_action == other.inner.recovery_action
            && self.inner.stage_idempotency_key == other.inner.stage_idempotency_key
            && self.disposition() == other.disposition()
            && self.inner.cause == other.inner.cause
            && single_use_inputs_eq(
                &self.inner.unconsumed_single_use_inputs,
                &other.inner.unconsumed_single_use_inputs,
            )
    }
}

impl Eq for PublisherAuthorityIdentityError {}

impl fmt::Debug for PublisherAuthorityIdentityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PublisherAuthorityIdentityError")
            .field("member_identifier", &self.member_identifier())
            .field("operation", &self.inner.operation)
            .field("capability_layer", &self.inner.capability_layer)
            .field("disposition", &self.disposition())
            .field("recovery_action", &self.inner.recovery_action)
            .field("stage_idempotency_key", &self.inner.stage_idempotency_key)
            .field("cause", &self.inner.cause)
            .field(
                "unconsumed_single_use_inputs",
                &self.unconsumed_single_use_forms(),
            )
            .finish()
    }
}

fn write_cause_display(
    cause: &PublisherAuthorityIdentityCause,
    formatter: &mut fmt::Formatter<'_>,
) -> fmt::Result {
    match cause {
        PublisherAuthorityIdentityCause::Declaration(inner) => write!(formatter, "{inner}"),
        PublisherAuthorityIdentityCause::Composition(inner) => write!(formatter, "{inner}"),
        PublisherAuthorityIdentityCause::Receipt(inner) => write!(formatter, "{inner}"),
        PublisherAuthorityIdentityCause::DidAnchor {
            reason,
            did_anchor_form,
        } => write!(
            formatter,
            "did_anchor({}, form={})",
            reason.name(),
            did_anchor_form.name(),
        ),
        PublisherAuthorityIdentityCause::CapabilityLayerReuse {
            first_layer,
            second_layer,
        } => write!(
            formatter,
            "capability_layer_reuse({}, {})",
            first_layer.name(),
            second_layer.name(),
        ),
        PublisherAuthorityIdentityCause::AuthorityBinding {
            reason,
            chain_forms,
            principal_form,
            envelope_public_key_form,
            pop_statement_form,
        } => {
            write!(
                formatter,
                "authority_binding({}, chain={}, principal={}",
                reason.name(),
                chain_forms.name(),
                principal_form.name(),
            )?;
            if let Some(env_form) = envelope_public_key_form {
                write!(formatter, ", envelope_key={}", env_form.name())?;
            }
            if let Some(pop_form) = pop_statement_form {
                write!(formatter, ", pop={}", pop_form.name())?;
            }
            formatter.write_str(")")
        }
        PublisherAuthorityIdentityCause::Hashing { operation, source } => {
            write!(formatter, "hashing({}): {source}", operation.name())
        }
        PublisherAuthorityIdentityCause::Signature { operation, source } => {
            write!(formatter, "signature({}): {source}", operation.name())
        }
        PublisherAuthorityIdentityCause::ChainForms { operation, source } => {
            write!(
                formatter,
                "transcript_forms({}): {source}",
                operation.name()
            )
        }
        PublisherAuthorityIdentityCause::Ledger { operation, source } => {
            write!(formatter, "chain_ledger({}): {source}", operation.name())
        }
    }
}

impl fmt::Display for PublisherAuthorityIdentityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} failed during {} on {} [disposition={}, category={}]: ",
            self.member_identifier().name(),
            self.inner.operation.name(),
            self.inner.capability_layer.name(),
            self.disposition().name(),
            self.category().name(),
        )?;
        write_cause_display(&self.inner.cause, formatter)?;
        let forms = self.unconsumed_single_use_forms();
        if !forms.is_empty() {
            formatter.write_str(" [unconsumed_single_use_forms=")?;
            for (idx, form) in forms.iter().enumerate() {
                if idx > 0 {
                    formatter.write_str(", ")?;
                }
                write!(formatter, "{form}")?;
            }
            formatter.write_str("]")?;
        }
        write!(
            formatter,
            " (recovery={}: {})",
            self.inner.recovery_action.name(),
            self.inner.recovery_action.guidance(),
        )
    }
}

impl Error for PublisherAuthorityIdentityError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.inner.cause {
            PublisherAuthorityIdentityCause::Declaration(error) => Some(error),
            PublisherAuthorityIdentityCause::Composition(error) => Some(error),
            PublisherAuthorityIdentityCause::Receipt(error) => Some(error),
            PublisherAuthorityIdentityCause::Hashing { source, .. } => Some(source.as_ref()),
            PublisherAuthorityIdentityCause::Signature { source, .. } => Some(source.as_ref()),
            PublisherAuthorityIdentityCause::ChainForms { source, .. } => Some(source.as_ref()),
            PublisherAuthorityIdentityCause::Ledger { source, .. } => Some(source.as_ref()),
            PublisherAuthorityIdentityCause::DidAnchor { .. }
            | PublisherAuthorityIdentityCause::CapabilityLayerReuse { .. }
            | PublisherAuthorityIdentityCause::AuthorityBinding { .. } => None,
        }
    }
}
