//! Secret-free `std::fmt::Display`, `std::error::Error`, and `PartialEq`/`Eq` implementations for
//! [`Blake3BaoErrorKind`], [`Blake3BaoError`], and [`Blake3BaoErrorParts`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use hashing_port::error::BorrowedStdErrorSource;

use crate::declaration::BLAKE3_BAO_IDENTIFIER;

use super::interface::{Blake3BaoError, Blake3BaoErrorKind, Blake3BaoErrorParts};

impl Error for Blake3BaoError {
    fn source(&self) -> BorrowedStdErrorSource<'_> {
        match &self.kind {
            Blake3BaoErrorKind::HashingDeclaration(inner) => Some(inner),
            Blake3BaoErrorKind::SecretWrapper(inner) => Some(inner),
            Blake3BaoErrorKind::SingleUseWrapper(inner) => Some(inner),
            Blake3BaoErrorKind::UnsupportedSecurityTier { .. }
            | Blake3BaoErrorKind::OptionC1Exclusion { .. }
            | Blake3BaoErrorKind::ConfidentialSourcePublicOutput
            | Blake3BaoErrorKind::VerificationSecretPresenceMismatch { .. }
            | Blake3BaoErrorKind::KeyedVerificationSecretWidthMismatch { .. }
            | Blake3BaoErrorKind::InputCeilingExceeded { .. }
            | Blake3BaoErrorKind::OutputByteLengthOutOfRange { .. }
            | Blake3BaoErrorKind::NonCanonicalRootPadding { .. }
            | Blake3BaoErrorKind::OutboardLengthMismatch { .. }
            | Blake3BaoErrorKind::SliceRangeOutOfBounds { .. }
            | Blake3BaoErrorKind::VerifiedSliceRootMismatch
            | Blake3BaoErrorKind::VerifiedSliceLengthMismatch { .. }
            | Blake3BaoErrorKind::CustodyChallengeMismatch { .. }
            | Blake3BaoErrorKind::BaoEngine { .. } => None,
        }
    }
}

impl Display for Blake3BaoErrorKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HashingDeclaration(inner) => write!(f, "{}({inner})", self.kind_name()),
            Self::SecretWrapper(inner) => write!(f, "{}({inner})", self.kind_name()),
            Self::SingleUseWrapper(inner) => write!(f, "{}({inner})", self.kind_name()),
            Self::UnsupportedSecurityTier { requested_tier } => write!(
                f,
                "{}(requested_tier={})",
                self.kind_name(),
                requested_tier.name()
            ),
            Self::OptionC1Exclusion { reason } => {
                write!(f, "{}(reason={})", self.kind_name(), reason.name())
            }
            Self::ConfidentialSourcePublicOutput => write!(f, "{}", self.kind_name()),
            Self::VerificationSecretPresenceMismatch {
                expected_present,
                actual_present,
            } => write!(
                f,
                "{}(expected_present={expected_present}, actual_present={actual_present})",
                self.kind_name()
            ),
            Self::KeyedVerificationSecretWidthMismatch {
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "{}(expected_bytes={expected_bytes}, actual_bytes={actual_bytes})",
                self.kind_name()
            ),
            Self::InputCeilingExceeded {
                field,
                ceiling_bytes,
                actual_bytes,
            } => write!(
                f,
                "{}(field={}, ceiling_bytes={ceiling_bytes}, actual_bytes={actual_bytes})",
                self.kind_name(),
                field.name()
            ),
            Self::OutputByteLengthOutOfRange {
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "{}(min_bytes={min_bytes}, max_bytes={max_bytes}, actual_bytes={actual_bytes})",
                self.kind_name()
            ),
            Self::NonCanonicalRootPadding {
                expected_zero_tail_bytes,
            } => write!(
                f,
                "{}(expected_zero_tail_bytes={expected_zero_tail_bytes})",
                self.kind_name()
            ),
            Self::OutboardLengthMismatch {
                object_byte_length,
                expected_outboard_bytes,
                actual_outboard_bytes,
            } => write!(
                f,
                "{}(object_byte_length={object_byte_length}, expected_outboard_bytes={expected_outboard_bytes}, actual_outboard_bytes={actual_outboard_bytes})",
                self.kind_name()
            ),
            Self::SliceRangeOutOfBounds {
                object_byte_length,
                slice_start,
                slice_byte_length,
            } => write!(
                f,
                "{}(object_byte_length={object_byte_length}, slice_start={slice_start}, slice_byte_length={slice_byte_length})",
                self.kind_name()
            ),
            Self::VerifiedSliceRootMismatch => write!(f, "{}", self.kind_name()),
            Self::VerifiedSliceLengthMismatch {
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "{}(expected_bytes={expected_bytes}, actual_bytes={actual_bytes})",
                self.kind_name()
            ),
            Self::CustodyChallengeMismatch { field } => {
                write!(f, "{}(field={})", self.kind_name(), field.name())
            }
            Self::BaoEngine { stage, category } => write!(
                f,
                "{}(stage={}, category={})",
                self.kind_name(),
                stage.name(),
                category.name()
            ),
        }
    }
}

fn fmt_single_use_slice(inputs: &[SingleUseWrapper], f: &mut Formatter<'_>) -> std::fmt::Result {
    write!(f, "[")?;
    for (index, wrapper) in inputs.iter().enumerate() {
        if index > 0 {
            write!(f, ", ")?;
        }
        write!(f, "{wrapper}")?;
    }
    write!(f, "]")
}

impl Display for Blake3BaoError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Blake3BaoError(member={}, operation={}, disposition={}, kind={}, unconsumed_single_use_inputs=",
            BLAKE3_BAO_IDENTIFIER.name(),
            self.operation.name(),
            self.disposition.name(),
            self.kind
        )?;
        fmt_single_use_slice(&self.unconsumed_single_use_inputs, f)?;
        write!(f, ")")
    }
}

impl Display for Blake3BaoErrorParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Blake3BaoErrorParts(member={}, operation={}, disposition={}, kind={}, unconsumed_single_use_inputs=",
            BLAKE3_BAO_IDENTIFIER.name(),
            self.operation.name(),
            self.disposition.name(),
            self.kind
        )?;
        fmt_single_use_slice(&self.unconsumed_single_use_inputs, f)?;
        write!(f, ")")
    }
}

#[cfg(any(test, feature = "test-support"))]
fn single_use_inputs_eq(left: &[SingleUseWrapper], right: &[SingleUseWrapper]) -> bool {
    left == right
}

#[cfg(not(any(test, feature = "test-support")))]
fn single_use_inputs_eq(left: &[SingleUseWrapper], right: &[SingleUseWrapper]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right.iter())
            .all(|(left_item, right_item)| {
                left_item.form_descriptor() == right_item.form_descriptor()
            })
}

impl PartialEq for Blake3BaoError {
    fn eq(&self, other: &Self) -> bool {
        self.operation == other.operation
            && self.disposition == other.disposition
            && self.kind == other.kind
            && single_use_inputs_eq(
                &self.unconsumed_single_use_inputs,
                &other.unconsumed_single_use_inputs,
            )
    }
}

impl Eq for Blake3BaoError {}

impl PartialEq for Blake3BaoErrorParts {
    fn eq(&self, other: &Self) -> bool {
        self.operation == other.operation
            && self.disposition == other.disposition
            && self.kind == other.kind
            && single_use_inputs_eq(
                &self.unconsumed_single_use_inputs,
                &other.unconsumed_single_use_inputs,
            )
    }
}

impl Eq for Blake3BaoErrorParts {}
