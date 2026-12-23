//! Secret-free `Debug`, `Display`, and `std::error::Error` chains across [`super`] types, plus `test-support` equality over [`super::EvmChainFormsFailureClassification`], [`super::EvmChainFormsErrorParams`], [`super::EvmChainFormsErrorParts`], and [`super::EvmChainFormsError`] (`CR-09`, `LC-13`, `BS33`, `X33`).

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use chain_forms_port::declaration::ChainFormsIdentifier;
use chain_forms_port::error::ChainFormsStageKeyContext;

use super::interface::{EvmChainFormsError, EvmChainFormsErrorDetail};
#[cfg(any(test, feature = "test-support"))]
use super::interface::{
    EvmChainFormsErrorParams, EvmChainFormsErrorParts, EvmChainFormsFailureClassification,
};

impl Display for EvmChainFormsErrorDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Declaration(error) => write!(f, "{}: {error}", self.kind().name()),
            Self::PortDeclaration(error) => write!(f, "{}: {error}", self.kind().name()),
            Self::ReceiptAcceptance { slot, source } => {
                write!(
                    f,
                    "{} (acceptance_slot={}): {source}",
                    self.kind().name(),
                    slot.name(),
                )
            }
            Self::SingleUseCustody { slot, source } => {
                write!(f, "{} (slot={}): {source}", self.kind().name(), slot.name())
            }
            Self::SecretDigest { slot, source } => {
                write!(f, "{} (slot={}): {source}", self.kind().name(), slot.name())
            }
            Self::WordAlignment {
                slot,
                defect,
                actual_byte_length,
                word_bytes,
            } => write!(
                f,
                "{} (slot={}, defect={}, actual_byte_length={actual_byte_length}, word_bytes={word_bytes})",
                self.kind().name(),
                slot.name(),
                defect.name(),
            ),
            Self::WireLengthOutOfBounds {
                slot,
                actual_byte_length,
                min_byte_length,
                max_byte_length,
            } => write!(
                f,
                "{} (slot={}, actual_byte_length={actual_byte_length}, min_byte_length={min_byte_length}, max_byte_length={max_byte_length})",
                self.kind().name(),
                slot.name(),
            ),
            Self::PrincipalDerivation {
                slot,
                expected_byte_length,
                actual_byte_length,
            } => write!(
                f,
                "{} (slot={}, expected_byte_length={expected_byte_length}, actual_byte_length={actual_byte_length})",
                self.kind().name(),
                slot.name(),
            ),
            Self::DeliveryTranscript {
                family,
                slot,
                defect,
            } => write!(
                f,
                "{} (family={}, slot={}, defect={})",
                self.kind().name(),
                family.name(),
                slot.name(),
                defect.name(),
            ),
            Self::PopTranscript {
                family,
                slot,
                defect,
            } => write!(
                f,
                "{} (family={}, slot={}, defect={})",
                self.kind().name(),
                family.name(),
                slot.name(),
                defect.name(),
            ),
            Self::Eip712Intent { slot, defect } => write!(
                f,
                "{} (slot={}, defect={})",
                self.kind().name(),
                slot.name(),
                defect.name(),
            ),
            Self::SignerAuthority {
                authority_class,
                slot,
                defect,
            } => write!(
                f,
                "{} (authority_class={}, slot={}, defect={})",
                self.kind().name(),
                authority_class.name(),
                slot.name(),
                defect.name(),
            ),
            Self::PrivateCodec {
                stage,
                slot,
                defect,
            } => write!(
                f,
                "{} (stage={}, slot={}, defect={})",
                self.kind().name(),
                stage.name(),
                slot.name(),
                defect.name(),
            ),
        }
    }
}

impl Debug for EvmChainFormsError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EvmChainFormsError")
            .field("member", &ChainFormsIdentifier::Evm.name())
            .field("disposition", &self.disposition().name())
            .field("operation", &self.operation().name())
            .field("stage_key", &self.stage_key())
            .field("kind", &self.kind().name())
            .field("detail", self.detail())
            .field("unconsumed_inputs", &self.unconsumed_single_use_inputs())
            .finish()
    }
}

impl Display for EvmChainFormsError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let stage_key_label = match self.stage_key() {
            ChainFormsStageKeyContext::Absent => "absent",
            ChainFormsStageKeyContext::Bound(_) => "bound",
        };
        write!(
            f,
            "evm chain-forms error (member={}, disposition={}, operation={}, stage_key={stage_key_label}, kind={}): {}",
            ChainFormsIdentifier::Evm.name(),
            self.disposition().name(),
            self.operation().name(),
            self.kind().name(),
            self.detail(),
        )?;
        let unconsumed = self.unconsumed_single_use_inputs();
        if !unconsumed.is_empty() {
            f.write_str(" [unconsumed_inputs: ")?;
            for (index, input) in unconsumed.iter().enumerate() {
                if index > 0 {
                    f.write_str(", ")?;
                }
                write!(f, "{input}")?;
            }
            f.write_str("]")?;
        }
        Ok(())
    }
}

impl Error for EvmChainFormsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.detail().upstream_source()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for EvmChainFormsFailureClassification {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::WithoutInputRecovery {
                    disposition: left_disposition,
                    detail: left_detail,
                },
                Self::WithoutInputRecovery {
                    disposition: right_disposition,
                    detail: right_detail,
                },
            ) => left_disposition == right_disposition && left_detail == right_detail,
            (
                Self::PreEffectRecovered {
                    disposition: left_disposition,
                    detail: left_detail,
                    unconsumed_inputs: left_inputs,
                },
                Self::PreEffectRecovered {
                    disposition: right_disposition,
                    detail: right_detail,
                    unconsumed_inputs: right_inputs,
                },
            ) => {
                left_disposition == right_disposition
                    && left_detail == right_detail
                    && left_inputs == right_inputs
            }
            (Self::WithoutInputRecovery { .. }, Self::PreEffectRecovered { .. })
            | (Self::PreEffectRecovered { .. }, Self::WithoutInputRecovery { .. }) => false,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for EvmChainFormsFailureClassification {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for EvmChainFormsErrorParams {
    fn eq(&self, other: &Self) -> bool {
        self.context == other.context && self.classification == other.classification
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for EvmChainFormsErrorParams {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for EvmChainFormsErrorParts {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.context == other.context
            && self.detail == other.detail
            && self.unconsumed_inputs == other.unconsumed_inputs
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for EvmChainFormsErrorParts {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for EvmChainFormsError {
    fn eq(&self, other: &Self) -> bool {
        self.inner.context == other.inner.context
            && self.inner.classification == other.inner.classification
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for EvmChainFormsError {}
