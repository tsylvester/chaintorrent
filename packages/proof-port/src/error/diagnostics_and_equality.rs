//! Secret-free `Debug` and `Display` rendering, `std::error::Error` source chains, outer error equality, and `test-support` constant-time single-use bundle equality for [`super`].

use super::interface::{
    DeliveryProofError, DeliveryProofErrorContext, DeliveryProofRefusalDetail,
    DeliveryProofSlotFormDescriptor, DeliveryProofStdErrorRef,
    DeliveryProofUnconsumedInputDescriptors, DeliveryProofUnconsumedInputs,
    InternalDeliveryProofCause,
};

impl std::fmt::Display for DeliveryProofSlotFormDescriptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind = self.kind_name();
        match *self {
            Self::ParameterSet(inner) => write!(f, "{kind}:{}", inner.name()),
            Self::DeliveryStatement(inner) => write!(f, "{kind}:{}", inner.name()),
            Self::ReissueWitness(inner) => write!(f, "{kind}:{}", inner.name()),
            Self::SingleUseCredential(inner) => write!(f, "{kind}:{}", inner.name()),
            Self::WrapCoins(inner) => write!(f, "{kind}:{}", inner.name()),
            Self::AuthorEnvelopeSecretKey(inner) => write!(f, "{kind}:{}", inner.name()),
            Self::DeliveryProof(inner) => write!(f, "{kind}:{}", inner.name()),
            Self::SecretEnvelope(inner) => write!(f, "{kind}:{inner}"),
            Self::SingleUseCustody(inner) => write!(f, "{kind}:{inner}"),
        }
    }
}

impl std::fmt::Display for DeliveryProofRefusalDetail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReceiptFormRefusal {
                expected_slot,
                violated_relation,
                expected_form,
                actual_form,
            } => {
                let relation_name = match violated_relation {
                    Some(relation) => relation.name(),
                    None => "none",
                };
                write!(
                    f,
                    "receipt form refusal on slot {} (relation={relation_name}, expected=",
                    expected_slot.name()
                )?;
                match expected_form {
                    Some(form) => write!(f, "{form}")?,
                    None => f.write_str("none")?,
                }
                f.write_str(", actual=")?;
                match actual_form {
                    Some(form) => write!(f, "{form}")?,
                    None => f.write_str("none")?,
                }
                f.write_str(")")
            }
            Self::UnselectedIdentifier { identifier } => {
                write!(
                    f,
                    "unselected delivery-proof member identifier {}",
                    identifier.name()
                )
            }
            Self::ReplayedFailure { outcome } => {
                write!(
                    f,
                    "replayed settled failure outcome (version={}, fencing_token={}, settled_at_unix_millis={}, kind={})",
                    outcome.record_version().name(),
                    outcome.fencing_token().sequence(),
                    outcome.settled_at_unix_millis(),
                    outcome.outcome_kind().name()
                )
            }
            Self::LiveLeaseConflict => f.write_str("live idempotency lease conflict"),
            Self::KeyPayloadMismatch => f.write_str("idempotency key payload fingerprint mismatch"),
            Self::AlreadyClaimedSingleUseOutput => f.write_str("single-use output already claimed"),
        }
    }
}

fn write_unconsumed_descriptors(
    f: &mut std::fmt::Formatter<'_>,
    descriptors: DeliveryProofUnconsumedInputDescriptors,
) -> std::fmt::Result {
    let witness_name = match descriptors.witness_form {
        Some(form) => form.name(),
        None => "none",
    };
    let credential_name = match descriptors.credential_form {
        Some(form) => form.name(),
        None => "none",
    };
    let wrap_coins_name = match descriptors.wrap_coins_form {
        Some(form) => form.name(),
        None => "none",
    };
    write!(
        f,
        "DeliveryProofUnconsumedInputs(witness={witness_name}, credential={credential_name}, wrap_coins={wrap_coins_name}, single_use_wrapper="
    )?;
    match descriptors.single_use_wrapper_form {
        Some(form) => write!(f, "{form}")?,
        None => f.write_str("none")?,
    }
    f.write_str(")")
}

impl std::fmt::Debug for DeliveryProofUnconsumedInputs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let descriptors = self.descriptors();
        f.debug_struct("DeliveryProofUnconsumedInputs")
            .field("witness_form", &descriptors.witness_form)
            .field("credential_form", &descriptors.credential_form)
            .field("wrap_coins_form", &descriptors.wrap_coins_form)
            .field(
                "single_use_wrapper_form",
                &descriptors.single_use_wrapper_form,
            )
            .finish()
    }
}

impl std::fmt::Display for DeliveryProofUnconsumedInputs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write_unconsumed_descriptors(f, self.descriptors())
    }
}

#[cfg(any(test, feature = "test-support"))]
fn option_ct_eq<T: subtle::ConstantTimeEq>(left: Option<&T>, right: Option<&T>) -> subtle::Choice {
    match (left, right) {
        (None, None) => subtle::Choice::from(1_u8),
        (Some(left_item), Some(right_item)) => left_item.ct_eq(right_item),
        (Some(_), None) | (None, Some(_)) => subtle::Choice::from(0_u8),
    }
}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for DeliveryProofUnconsumedInputs {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        let witness_choice = option_ct_eq(self.witness.as_ref(), other.witness.as_ref());
        let credential_choice = option_ct_eq(self.credential.as_ref(), other.credential.as_ref());
        let wrap_coins_choice = option_ct_eq(self.wrap_coins.as_ref(), other.wrap_coins.as_ref());
        let wrapper_choice = option_ct_eq(
            self.single_use_wrapper.as_ref(),
            other.single_use_wrapper.as_ref(),
        );
        witness_choice & credential_choice & wrap_coins_choice & wrapper_choice
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for DeliveryProofUnconsumedInputs {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for DeliveryProofUnconsumedInputs {}

fn write_error_context(
    f: &mut std::fmt::Formatter<'_>,
    context: DeliveryProofErrorContext,
) -> std::fmt::Result {
    let member_name = match context.member_identifier {
        Some(identifier) => identifier.name(),
        None => "none",
    };
    let operation_name = match context.operation {
        Some(operation) => operation.name(),
        None => "none",
    };
    let purpose_name = match context.purpose {
        Some(purpose) => purpose.name(),
        None => "none",
    };
    let verifier_name = match context.verifier_form {
        Some(verifier) => verifier.name(),
        None => "none",
    };
    write!(
        f,
        "member={member_name}, operation={operation_name}, purpose={purpose_name}, verifier_form={verifier_name}"
    )
}

impl PartialEq for DeliveryProofError {
    fn eq(&self, other: &Self) -> bool {
        let cause_matches = match (&self.cause, &other.cause) {
            (
                InternalDeliveryProofCause::MemberSource(_),
                InternalDeliveryProofCause::MemberSource(_),
            ) => true,
            (
                InternalDeliveryProofCause::RefusalDetail(left_detail),
                InternalDeliveryProofCause::RefusalDetail(right_detail),
            ) => left_detail == right_detail,
            (
                InternalDeliveryProofCause::MemberSource(_),
                InternalDeliveryProofCause::RefusalDetail(_),
            )
            | (
                InternalDeliveryProofCause::RefusalDetail(_),
                InternalDeliveryProofCause::MemberSource(_),
            ) => false,
        };
        self.disposition == other.disposition
            && self.context == other.context
            && cause_matches
            && self.unconsumed_inputs.descriptors() == other.unconsumed_inputs.descriptors()
    }
}

impl Eq for DeliveryProofError {}

impl std::fmt::Debug for DeliveryProofError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeliveryProofError")
            .field("disposition", &self.disposition.name())
            .field("context", &self.context)
            .field("cause", &self.cause())
            .field("unconsumed_inputs", &self.unconsumed_inputs.descriptors())
            .finish()
    }
}

impl std::fmt::Display for DeliveryProofError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "delivery-proof error ({}, ", self.disposition.name())?;
        write_error_context(f, self.context)?;
        f.write_str("): ")?;
        match &self.cause {
            InternalDeliveryProofCause::MemberSource(source) => write!(f, "{source}")?,
            InternalDeliveryProofCause::RefusalDetail(detail) => write!(f, "{detail}")?,
        }
        f.write_str(" [")?;
        write_unconsumed_descriptors(f, self.unconsumed_inputs.descriptors())?;
        f.write_str("]")
    }
}

impl std::error::Error for DeliveryProofError {
    fn source(&self) -> Option<DeliveryProofStdErrorRef<'_>> {
        match &self.cause {
            InternalDeliveryProofCause::MemberSource(source) => {
                let std_error: DeliveryProofStdErrorRef<'_> = source.as_ref();
                Some(std_error)
            }
            InternalDeliveryProofCause::RefusalDetail(_) => None,
        }
    }
}
