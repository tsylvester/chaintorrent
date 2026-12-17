//! Outer equality, descriptor-only diagnostics, and [`std::error::Error`] implementations for [`StorageError`] and its
//! parameter and parts structs.

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use super::interface::{
    OptionalStdErrorSource, PostCustodyMemberStorageErrorParams,
    PreCustodyMemberStorageErrorParams, StorageError, StorageErrorCause,
    StorageErrorConstructorParams, StorageErrorParts,
};
use super::single_use_and_causes::{
    DescriptorDebugList, single_use_inputs_eq, write_descriptor_list,
};

impl PartialEq for PreCustodyMemberStorageErrorParams {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.member_id == other.member_id
            && self.context == other.context
            && self.unconsumed_single_use_inputs == other.unconsumed_single_use_inputs
    }
}

impl Eq for PreCustodyMemberStorageErrorParams {}

impl PartialEq for PostCustodyMemberStorageErrorParams {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.member_id == other.member_id
            && self.context == other.context
    }
}

impl Eq for PostCustodyMemberStorageErrorParams {}

impl PartialEq for StorageErrorConstructorParams {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.cause == other.cause
            && self.context == other.context
            && single_use_inputs_eq(
                &self.unconsumed_single_use_inputs,
                &other.unconsumed_single_use_inputs,
            )
    }
}

impl Eq for StorageErrorConstructorParams {}

impl PartialEq for StorageErrorParts {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.cause == other.cause
            && self.context == other.context
            && single_use_inputs_eq(
                &self.unconsumed_single_use_inputs,
                &other.unconsumed_single_use_inputs,
            )
    }
}

impl Eq for StorageErrorParts {}

impl Debug for StorageError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StorageError")
            .field("disposition", &self.disposition.name())
            .field("cause", &self.cause)
            .field("context", &self.context)
            .field(
                "unconsumed_single_use_input_descriptors",
                &DescriptorDebugList(self.unconsumed_single_use_inputs.as_slice()),
            )
            .finish()
    }
}

impl Display for StorageError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "storage error (disposition={}): {}",
            self.disposition.name(),
            self.cause
        )?;
        if let Some(ctx) = &self.context {
            write!(f, " [context={ctx}]")?;
        }
        if !self.unconsumed_single_use_inputs.is_empty() {
            f.write_str(" [unconsumed_single_use_inputs=")?;
            write_descriptor_list(f, self.unconsumed_single_use_inputs.as_slice())?;
            f.write_str("]")?;
        }
        Ok(())
    }
}

impl Error for StorageError {
    fn source(&self) -> OptionalStdErrorSource<'_> {
        match &self.cause {
            StorageErrorCause::MemberSource { source, .. } => Some(source.as_ref()),
            StorageErrorCause::RefusalDetail(_) => None,
        }
    }
}

impl PartialEq for StorageError {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.cause == other.cause
            && self.context == other.context
            && self.unconsumed_single_use_inputs == other.unconsumed_single_use_inputs
    }
}

impl Eq for StorageError {}
