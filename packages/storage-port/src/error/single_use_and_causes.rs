//! Implementations for [`StorageSingleUseInput`], [`StorageSingleUseInputDescriptor`], [`StorageErrorCause`],
//! [`StorageErrorConstructionReason`], and [`StorageErrorConstructionError`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretFormDescriptor};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;

use super::interface::{
    CheckpointTicketUnconsumedInputParams, EmptyStorageUnconsumedInputsParams,
    MAX_UNCONSUMED_SINGLE_USE_INPUTS, OptionalStdErrorSource, SingleStorageUnconsumedInputParams,
    StorageErrorCause, StorageErrorConstructionError, StorageErrorConstructionReason,
    StorageSingleUseInput, StorageSingleUseInputDescriptor, StorageSingleUseInputKind,
    StorageUnconsumedInputs, StorageUnconsumedInputsConstructorParams,
    StorageUnconsumedInputsTryNewReturn,
};

pub(super) struct DescriptorDebugList<'a>(pub(super) &'a [StorageSingleUseInput]);

impl Debug for DescriptorDebugList<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_list()
            .entries(self.0.iter().map(StorageSingleUseInput::descriptor))
            .finish()
    }
}

fn write_single_use_descriptor(
    f: &mut Formatter<'_>,
    descriptor: StorageSingleUseInputDescriptor,
) -> std::fmt::Result {
    match descriptor {
        StorageSingleUseInputDescriptor::CheckpointTicket {
            checkpoint_form,
            single_use_form,
        } => write!(
            f,
            "checkpoint_ticket(form={}, single_use={single_use_form})",
            checkpoint_form.name()
        ),
        StorageSingleUseInputDescriptor::DeploymentId {
            deployment_id_form,
            single_use_form,
        } => write!(
            f,
            "deployment_id(form={}, single_use={single_use_form})",
            deployment_id_form.name()
        ),
        StorageSingleUseInputDescriptor::BoundaryWrapper { single_use_form } => {
            write!(f, "boundary_wrapper(single_use={single_use_form})")
        }
    }
}

pub(super) fn write_descriptor_list(
    f: &mut Formatter<'_>,
    inputs: &[StorageSingleUseInput],
) -> std::fmt::Result {
    f.write_str("[")?;
    for (idx, input) in inputs.iter().enumerate() {
        if idx > 0 {
            f.write_str(", ")?;
        }
        write_single_use_descriptor(f, input.descriptor())?;
    }
    f.write_str("]")
}

#[cfg(any(test, not(feature = "test-support")))]
pub(super) fn single_use_input_descriptors_eq(
    left: &[StorageSingleUseInput],
    right: &[StorageSingleUseInput],
) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right.iter())
            .all(|(lhs, rhs)| lhs.descriptor() == rhs.descriptor())
}

pub(super) fn single_use_inputs_eq(
    left: &[StorageSingleUseInput],
    right: &[StorageSingleUseInput],
) -> bool {
    #[cfg(any(test, feature = "test-support"))]
    {
        left == right
    }
    #[cfg(not(any(test, feature = "test-support")))]
    {
        single_use_input_descriptors_eq(left, right)
    }
}

impl StorageSingleUseInput {
    /// Classifies this move-only single-use input into [`StorageSingleUseInputKind`] without consuming `self`.
    #[must_use]
    pub const fn kind(&self) -> StorageSingleUseInputKind {
        match self {
            Self::CheckpointTicket(_) => StorageSingleUseInputKind::CheckpointTicket,
            Self::DeploymentId(_) => StorageSingleUseInputKind::DeploymentId,
            Self::BoundaryWrapper(_) => StorageSingleUseInputKind::BoundaryWrapper,
        }
    }

    /// Projects a closed secret-free [`StorageSingleUseInputDescriptor`] without consuming `self` or reading wrapped bytes.
    #[must_use]
    pub const fn descriptor(&self) -> StorageSingleUseInputDescriptor {
        match self {
            Self::CheckpointTicket(ticket) => StorageSingleUseInputDescriptor::CheckpointTicket {
                checkpoint_form: ticket.checkpoint_form(),
                single_use_form: ticket.single_use_form_descriptor(),
            },
            Self::DeploymentId(deployment_id) => StorageSingleUseInputDescriptor::DeploymentId {
                deployment_id_form: deployment_id.form_descriptor(),
                single_use_form: deployment_id.single_use_form_descriptor(),
            },
            Self::BoundaryWrapper(wrapper) => StorageSingleUseInputDescriptor::BoundaryWrapper {
                single_use_form: wrapper.form_descriptor(),
            },
        }
    }

    /// Projects the underlying [`SingleUseFormDescriptor`] without consuming `self` or reading wrapped bytes.
    #[must_use]
    pub const fn single_use_form_descriptor(&self) -> SingleUseFormDescriptor {
        match self {
            Self::CheckpointTicket(ticket) => ticket.single_use_form_descriptor(),
            Self::DeploymentId(deployment_id) => deployment_id.single_use_form_descriptor(),
            Self::BoundaryWrapper(wrapper) => wrapper.form_descriptor(),
        }
    }

    /// Projects the optional [`SecretFormDescriptor`] (`Some` on secret-backed wrappers, `None` on public single-use products).
    #[must_use]
    pub const fn secret_form(&self) -> Option<SecretFormDescriptor> {
        self.single_use_form_descriptor().secret_form()
    }

    /// Projects the optional [`SecretCustodyClass`] (`Some` on secret-backed wrappers, `None` on public single-use products).
    #[must_use]
    pub const fn custody_class(&self) -> Option<SecretCustodyClass> {
        self.single_use_form_descriptor().custody_class()
    }
}

impl Debug for StorageSingleUseInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CheckpointTicket(ticket) => {
                f.debug_tuple("CheckpointTicket").field(ticket).finish()
            }
            Self::DeploymentId(deployment_id) => {
                f.debug_tuple("DeploymentId").field(deployment_id).finish()
            }
            Self::BoundaryWrapper(wrapper) => {
                f.debug_tuple("BoundaryWrapper").field(wrapper).finish()
            }
        }
    }
}

impl Display for StorageSingleUseInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CheckpointTicket(ticket) => Display::fmt(ticket, f),
            Self::DeploymentId(deployment_id) => Display::fmt(deployment_id, f),
            Self::BoundaryWrapper(wrapper) => Display::fmt(wrapper, f),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for StorageSingleUseInput {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        match (self, other) {
            (Self::CheckpointTicket(lhs), Self::CheckpointTicket(rhs)) => lhs.ct_eq(rhs),
            (Self::DeploymentId(lhs), Self::DeploymentId(rhs)) => lhs.ct_eq(rhs),
            (Self::BoundaryWrapper(lhs), Self::BoundaryWrapper(rhs)) => lhs.ct_eq(rhs),
            (Self::CheckpointTicket(_), Self::DeploymentId(_) | Self::BoundaryWrapper(_))
            | (Self::DeploymentId(_), Self::CheckpointTicket(_) | Self::BoundaryWrapper(_))
            | (Self::BoundaryWrapper(_), Self::CheckpointTicket(_) | Self::DeploymentId(_)) => {
                subtle::Choice::from(0_u8)
            }
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for StorageSingleUseInput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for StorageSingleUseInput {}

impl PartialEq for StorageUnconsumedInputsConstructorParams {
    fn eq(&self, other: &Self) -> bool {
        single_use_inputs_eq(&self.inputs, &other.inputs)
    }
}

impl Eq for StorageUnconsumedInputsConstructorParams {}

impl PartialEq for SingleStorageUnconsumedInputParams {
    fn eq(&self, other: &Self) -> bool {
        single_use_inputs_eq(
            std::slice::from_ref(&self.input),
            std::slice::from_ref(&other.input),
        )
    }
}

impl Eq for SingleStorageUnconsumedInputParams {}

impl PartialEq for CheckpointTicketUnconsumedInputParams {
    fn eq(&self, other: &Self) -> bool {
        #[cfg(any(test, feature = "test-support"))]
        {
            self.migration_ticket == other.migration_ticket
        }
        #[cfg(not(any(test, feature = "test-support")))]
        {
            match (&self.migration_ticket, &other.migration_ticket) {
                (Some(lhs), Some(rhs)) => {
                    lhs.checkpoint_form() == rhs.checkpoint_form()
                        && lhs.single_use_form_descriptor() == rhs.single_use_form_descriptor()
                }
                (None, None) => true,
                (Some(_), None) | (None, Some(_)) => false,
            }
        }
    }
}

impl Eq for CheckpointTicketUnconsumedInputParams {}

impl StorageUnconsumedInputs {
    /// Admits a batch of `0..=MAX_UNCONSUMED_SINGLE_USE_INPUTS` (`16`) single-use inputs, or preserves all rejected inputs in [`StorageErrorConstructionError`].
    pub fn try_new(
        params: StorageUnconsumedInputsConstructorParams,
    ) -> StorageUnconsumedInputsTryNewReturn {
        let actual_count = params.inputs.len();
        if actual_count > MAX_UNCONSUMED_SINGLE_USE_INPUTS {
            return Err(StorageErrorConstructionError {
                reason: StorageErrorConstructionReason::UnconsumedSingleUseInputsExceedMaximum {
                    actual_count,
                    max_count: MAX_UNCONSUMED_SINGLE_USE_INPUTS,
                },
                unconsumed_single_use_inputs: params.inputs,
            });
        }
        Ok(Self {
            inputs: params.inputs,
        })
    }

    /// Infallibly constructs an empty [`StorageUnconsumedInputs`] carrier.
    #[must_use]
    pub const fn from_empty(params: EmptyStorageUnconsumedInputsParams) -> Self {
        let EmptyStorageUnconsumedInputsParams = params;
        Self { inputs: Vec::new() }
    }

    /// Infallibly constructs a single-element [`StorageUnconsumedInputs`] carrier.
    #[must_use]
    pub fn from_single_input(params: SingleStorageUnconsumedInputParams) -> Self {
        Self {
            inputs: vec![params.input],
        }
    }

    /// Infallibly constructs a `0`- or `1`-element [`StorageUnconsumedInputs`] carrier from an optional migration ticket.
    #[must_use]
    pub fn from_checkpoint_ticket(params: CheckpointTicketUnconsumedInputParams) -> Self {
        match params.migration_ticket {
            Some(ticket) => Self {
                inputs: vec![StorageSingleUseInput::CheckpointTicket(ticket)],
            },
            None => Self { inputs: Vec::new() },
        }
    }

    /// Borrows the recovered [`StorageSingleUseInput`] slice without consuming `self`.
    #[must_use]
    pub fn as_slice(&self) -> &[StorageSingleUseInput] {
        &self.inputs
    }

    /// Returns the number of unconsumed single-use inputs (`0..=MAX_UNCONSUMED_SINGLE_USE_INPUTS`).
    #[must_use]
    pub fn len(&self) -> usize {
        self.inputs.len()
    }

    /// Returns `true` when this carrier holds zero unconsumed single-use inputs.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inputs.is_empty()
    }

    /// Consumes this carrier and extracts all unconsumed [`StorageSingleUseInput`] items by move.
    #[must_use]
    pub fn into_vec(self) -> Vec<StorageSingleUseInput> {
        self.inputs
    }
}

impl Debug for StorageUnconsumedInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StorageUnconsumedInputs")
            .field("descriptors", &DescriptorDebugList(&self.inputs))
            .finish()
    }
}

impl Display for StorageUnconsumedInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write_descriptor_list(f, &self.inputs)
    }
}

impl PartialEq for StorageUnconsumedInputs {
    fn eq(&self, other: &Self) -> bool {
        single_use_inputs_eq(&self.inputs, &other.inputs)
    }
}

impl Eq for StorageUnconsumedInputs {}

impl PartialEq for StorageErrorCause {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::MemberSource {
                    member_id: left_member,
                    ..
                },
                Self::MemberSource {
                    member_id: right_member,
                    ..
                },
            ) => left_member == right_member,
            (Self::RefusalDetail(left_detail), Self::RefusalDetail(right_detail)) => {
                left_detail == right_detail
            }
            (Self::MemberSource { .. }, Self::RefusalDetail(_))
            | (Self::RefusalDetail(_), Self::MemberSource { .. }) => false,
        }
    }
}

impl Eq for StorageErrorCause {}

impl Debug for StorageErrorCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MemberSource { member_id, source } => f
                .debug_struct("MemberSource")
                .field("member_id", &member_id.name())
                .field("source", source)
                .finish(),
            Self::RefusalDetail(detail) => f.debug_tuple("RefusalDetail").field(detail).finish(),
        }
    }
}

impl Display for StorageErrorCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MemberSource { member_id, source } => {
                write!(f, "storage member {} error: {source}", member_id.name())
            }
            Self::RefusalDetail(detail) => Display::fmt(detail, f),
        }
    }
}

impl Display for StorageErrorConstructionReason {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::StoreRootDisagreesWithTableSchema {
                store_root,
                schema_store_root,
            } => write!(
                f,
                "explicit store root {} disagrees with table-schema store root {}",
                store_root.name(),
                schema_store_root.name()
            ),
            Self::OperationFormDisagreesWithTableSchema {
                operation_table_schema,
                context_table_schema,
            } => write!(
                f,
                "operation table schema {} disagrees with context table schema {}",
                operation_table_schema.name(),
                context_table_schema.name()
            ),
            Self::OperationFormDisagreesWithStoreRoot {
                operation_store_root,
                context_store_root,
            } => write!(
                f,
                "operation store root {} disagrees with context store root {}",
                operation_store_root.name(),
                context_store_root.name()
            ),
            Self::ObjectRootSchemeDisagreesWithContext {
                root_scheme_id,
                expected_scheme_id,
            } => write!(
                f,
                "target object root commitment scheme {} disagrees with expected context scheme {}",
                root_scheme_id.name(),
                expected_scheme_id.name()
            ),
            Self::CommitmentSchemeDisagreesWithTableSchema {
                context_scheme_id,
                table_schema,
            } => write!(
                f,
                "context commitment scheme {} disagrees with table schema {}",
                context_scheme_id.name(),
                table_schema.name()
            ),
            Self::LocatorKindDisagreesWithTableSchema {
                context_locator_kind,
                table_schema,
            } => write!(
                f,
                "context locator kind {} disagrees with table schema {}",
                context_locator_kind.name(),
                table_schema.name()
            ),
            Self::UnconsumedSingleUseInputsExceedMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "unconsumed single-use input count {actual_count} exceeds maximum {max_count}"
            ),
            Self::UnconsumedInputsDisallowedForDisposition {
                disposition,
                input_count,
            } => write!(
                f,
                "{input_count} unconsumed single-use inputs are disallowed under post-custody disposition {}",
                disposition.name()
            ),
            Self::UnconsumedInputsDisallowedForRefusalKind {
                refusal_kind,
                input_count,
            } => write!(
                f,
                "{input_count} unconsumed single-use inputs are disallowed under refusal kind {}",
                refusal_kind.name()
            ),
        }
    }
}

impl Error for StorageErrorConstructionReason {
    fn source(&self) -> OptionalStdErrorSource<'_> {
        None
    }
}

impl StorageErrorConstructionError {
    /// Borrows the secret-free [`StorageErrorConstructionReason`].
    #[must_use]
    pub const fn reason(&self) -> &StorageErrorConstructionReason {
        &self.reason
    }

    /// Borrows the preserved unconsumed [`StorageSingleUseInput`] slice in place.
    #[must_use]
    pub fn unconsumed_single_use_inputs(&self) -> &[StorageSingleUseInput] {
        &self.unconsumed_single_use_inputs
    }

    /// Consumes this construction error and recovers all preserved [`StorageSingleUseInput`] items by move.
    #[must_use]
    pub fn into_unconsumed_single_use_inputs(self) -> Vec<StorageSingleUseInput> {
        self.unconsumed_single_use_inputs
    }
}

impl Debug for StorageErrorConstructionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StorageErrorConstructionError")
            .field("reason", &self.reason)
            .field(
                "unconsumed_single_use_input_descriptors",
                &DescriptorDebugList(&self.unconsumed_single_use_inputs),
            )
            .finish()
    }
}

impl Display for StorageErrorConstructionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "storage error construction refused ({}); preserved_single_use_inputs=",
            self.reason
        )?;
        write_descriptor_list(f, &self.unconsumed_single_use_inputs)
    }
}

impl Error for StorageErrorConstructionError {
    fn source(&self) -> OptionalStdErrorSource<'_> {
        Some(&self.reason)
    }
}

impl PartialEq for StorageErrorConstructionError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason
            && single_use_inputs_eq(
                &self.unconsumed_single_use_inputs,
                &other.unconsumed_single_use_inputs,
            )
    }
}

impl Eq for StorageErrorConstructionError {}
