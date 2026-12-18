//! Move-only pre-custody [`super::FilesystemRecoveredInputs`], [`super::FilesystemRecoveredInputsParts`], and [`super::FilesystemUnconsumedInputs`] implementations for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::deployment_identity::SingleUseDeploymentId;

use super::interface::{
    FilesystemErrorConstructionError, FilesystemErrorConstructionReason,
    FilesystemNonEmptyStageRecovery, FilesystemRecoveredInputs,
    FilesystemRecoveredInputsConstructorParams, FilesystemRecoveredInputsParts,
    FilesystemRecoveredInputsTryNewReturn, FilesystemStageRecoveredInputsParams,
    FilesystemUnconsumedInputs, MAX_RECOVERED_FILESYSTEM_SINGLE_USE_INPUTS,
};

fn format_wrapper_bundle_display(
    type_name: &str,
    single_use_wrappers: &[SingleUseWrapper],
    single_use_deployment_ids: &[SingleUseDeploymentId],
    optional_custody_secret_payload: Option<&SecretWrapper>,
    f: &mut std::fmt::Formatter<'_>,
) -> std::fmt::Result {
    write!(f, "{type_name}(single_use_wrappers=[")?;
    for (idx, wrapper) in single_use_wrappers.iter().enumerate() {
        if idx > 0 {
            f.write_str(", ")?;
        }
        write!(f, "{wrapper}")?;
    }
    f.write_str("], single_use_deployment_ids=[")?;
    for (idx, deployment_id) in single_use_deployment_ids.iter().enumerate() {
        if idx > 0 {
            f.write_str(", ")?;
        }
        write!(f, "{deployment_id}")?;
    }
    f.write_str("], optional_custody_secret_payload=")?;
    match optional_custody_secret_payload {
        Some(secret) => write!(f, "{secret})"),
        None => f.write_str("none)"),
    }
}

#[cfg(any(test, feature = "test-support"))]
fn wrapper_bundles_eq(
    lhs_wrappers: &[SingleUseWrapper],
    lhs_deployment_ids: &[SingleUseDeploymentId],
    lhs_secret: Option<&SecretWrapper>,
    rhs_wrappers: &[SingleUseWrapper],
    rhs_deployment_ids: &[SingleUseDeploymentId],
    rhs_secret: Option<&SecretWrapper>,
) -> bool {
    lhs_wrappers == rhs_wrappers
        && lhs_deployment_ids == rhs_deployment_ids
        && lhs_secret == rhs_secret
}

#[cfg(not(any(test, feature = "test-support")))]
fn wrapper_bundles_eq(
    lhs_wrappers: &[SingleUseWrapper],
    lhs_deployment_ids: &[SingleUseDeploymentId],
    lhs_secret: Option<&SecretWrapper>,
    rhs_wrappers: &[SingleUseWrapper],
    rhs_deployment_ids: &[SingleUseDeploymentId],
    rhs_secret: Option<&SecretWrapper>,
) -> bool {
    lhs_wrappers.len() == rhs_wrappers.len()
        && lhs_wrappers
            .iter()
            .zip(rhs_wrappers.iter())
            .all(|(lhs, rhs)| lhs.form_descriptor() == rhs.form_descriptor())
        && lhs_deployment_ids.len() == rhs_deployment_ids.len()
        && lhs_deployment_ids
            .iter()
            .zip(rhs_deployment_ids.iter())
            .all(|(lhs, rhs)| lhs.form_descriptor() == rhs.form_descriptor())
        && lhs_secret.map(SecretWrapper::form_descriptor)
            == rhs_secret.map(SecretWrapper::form_descriptor)
}

impl FilesystemRecoveredInputs {
    /// Constructs [`FilesystemRecoveredInputs`] infallibly by moving single-stage non-empty wrappers directly into bounded private custody without runtime checks.
    #[must_use]
    pub fn from_stage_inputs(params: FilesystemStageRecoveredInputsParams) -> Self {
        match params.recovery {
            FilesystemNonEmptyStageRecovery::SingleUseWrapper {
                single_use_wrapper,
                optional_custody_secret_payload,
            } => Self {
                single_use_wrappers: vec![single_use_wrapper],
                single_use_deployment_ids: Vec::new(),
                optional_custody_secret_payload,
            },
            FilesystemNonEmptyStageRecovery::DeploymentId {
                single_use_deployment_id,
                optional_custody_secret_payload,
            } => Self {
                single_use_wrappers: Vec::new(),
                single_use_deployment_ids: vec![single_use_deployment_id],
                optional_custody_secret_payload,
            },
            FilesystemNonEmptyStageRecovery::WrapperAndDeploymentId {
                single_use_wrapper,
                single_use_deployment_id,
                optional_custody_secret_payload,
            } => Self {
                single_use_wrappers: vec![single_use_wrapper],
                single_use_deployment_ids: vec![single_use_deployment_id],
                optional_custody_secret_payload,
            },
            FilesystemNonEmptyStageRecovery::CustodySecret {
                custody_secret_payload,
            } => Self {
                single_use_wrappers: Vec::new(),
                single_use_deployment_ids: Vec::new(),
                optional_custody_secret_payload: Some(custody_secret_payload),
            },
        }
    }

    /// Validates non-empty recovery custody and [`MAX_RECOVERED_FILESYSTEM_SINGLE_USE_INPUTS`] (`16`) capacity bounds, returning every passed wrapper unconsumed inside [`FilesystemErrorConstructionError`] on refusal.
    pub fn try_new(
        params: FilesystemRecoveredInputsConstructorParams,
    ) -> FilesystemRecoveredInputsTryNewReturn {
        if params.single_use_wrappers.is_empty()
            && params.single_use_deployment_ids.is_empty()
            && params.optional_custody_secret_payload.is_none()
        {
            return Err(FilesystemErrorConstructionError {
                reason: FilesystemErrorConstructionReason::EmptyRecoveredInputs,
                unconsumed_inputs: FilesystemUnconsumedInputs {
                    single_use_wrappers: params.single_use_wrappers,
                    single_use_deployment_ids: params.single_use_deployment_ids,
                    optional_custody_secret_payload: params.optional_custody_secret_payload,
                },
            });
        }
        let wrapper_count = params.single_use_wrappers.len();
        if wrapper_count > MAX_RECOVERED_FILESYSTEM_SINGLE_USE_INPUTS {
            return Err(FilesystemErrorConstructionError {
                reason: FilesystemErrorConstructionReason::SingleUseWrapperCountExceedsMaximum {
                    actual_count: wrapper_count,
                    max_count: MAX_RECOVERED_FILESYSTEM_SINGLE_USE_INPUTS,
                },
                unconsumed_inputs: FilesystemUnconsumedInputs {
                    single_use_wrappers: params.single_use_wrappers,
                    single_use_deployment_ids: params.single_use_deployment_ids,
                    optional_custody_secret_payload: params.optional_custody_secret_payload,
                },
            });
        }
        let deployment_count = params.single_use_deployment_ids.len();
        if deployment_count > MAX_RECOVERED_FILESYSTEM_SINGLE_USE_INPUTS {
            return Err(FilesystemErrorConstructionError {
                reason:
                    FilesystemErrorConstructionReason::SingleUseDeploymentIdCountExceedsMaximum {
                        actual_count: deployment_count,
                        max_count: MAX_RECOVERED_FILESYSTEM_SINGLE_USE_INPUTS,
                    },
                unconsumed_inputs: FilesystemUnconsumedInputs {
                    single_use_wrappers: params.single_use_wrappers,
                    single_use_deployment_ids: params.single_use_deployment_ids,
                    optional_custody_secret_payload: params.optional_custody_secret_payload,
                },
            });
        }
        Ok(Self {
            single_use_wrappers: params.single_use_wrappers,
            single_use_deployment_ids: params.single_use_deployment_ids,
            optional_custody_secret_payload: params.optional_custody_secret_payload,
        })
    }

    /// Borrows the recovered [`SingleUseWrapper`] slice without consuming `self`.
    #[must_use]
    pub fn single_use_wrappers(&self) -> &[SingleUseWrapper] {
        &self.single_use_wrappers
    }

    /// Borrows the recovered [`SingleUseDeploymentId`] slice without consuming `self`.
    #[must_use]
    pub fn single_use_deployment_ids(&self) -> &[SingleUseDeploymentId] {
        &self.single_use_deployment_ids
    }

    /// Borrows the optional recovered [`SecretWrapper`] payload without consuming `self`.
    #[must_use]
    pub const fn optional_custody_secret_payload(&self) -> Option<&SecretWrapper> {
        self.optional_custody_secret_payload.as_ref()
    }

    /// Returns `true` when at least one unconsumed [`SingleUseWrapper`] or [`SingleUseDeploymentId`] is carried.
    #[must_use]
    pub fn has_single_use_inputs(&self) -> bool {
        !self.single_use_wrappers.is_empty() || !self.single_use_deployment_ids.is_empty()
    }

    /// Returns the total count of unconsumed single-use items via `usize::saturating_add`.
    #[must_use]
    pub fn single_use_input_count(&self) -> usize {
        self.single_use_wrappers
            .len()
            .saturating_add(self.single_use_deployment_ids.len())
    }

    /// Returns `true` when an unconsumed [`SecretWrapper`] write payload is carried.
    #[must_use]
    pub const fn has_custody_secret_payload(&self) -> bool {
        self.optional_custody_secret_payload.is_some()
    }

    /// Decomposes `self` by move into [`FilesystemRecoveredInputsParts`] without cloning wrappers.
    #[must_use]
    pub fn into_parts(self) -> FilesystemRecoveredInputsParts {
        FilesystemRecoveredInputsParts {
            single_use_wrappers: self.single_use_wrappers,
            single_use_deployment_ids: self.single_use_deployment_ids,
            optional_custody_secret_payload: self.optional_custody_secret_payload,
        }
    }
}

impl std::fmt::Debug for FilesystemRecoveredInputs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FilesystemRecoveredInputs")
            .field("single_use_wrappers", &self.single_use_wrappers)
            .field("single_use_deployment_ids", &self.single_use_deployment_ids)
            .field(
                "optional_custody_secret_payload",
                &self.optional_custody_secret_payload,
            )
            .finish()
    }
}

impl std::fmt::Display for FilesystemRecoveredInputs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        format_wrapper_bundle_display(
            "FilesystemRecoveredInputs",
            &self.single_use_wrappers,
            &self.single_use_deployment_ids,
            self.optional_custody_secret_payload.as_ref(),
            f,
        )
    }
}

impl PartialEq for FilesystemRecoveredInputs {
    fn eq(&self, other: &Self) -> bool {
        wrapper_bundles_eq(
            &self.single_use_wrappers,
            &self.single_use_deployment_ids,
            self.optional_custody_secret_payload.as_ref(),
            &other.single_use_wrappers,
            &other.single_use_deployment_ids,
            other.optional_custody_secret_payload.as_ref(),
        )
    }
}

impl Eq for FilesystemRecoveredInputs {}

impl std::fmt::Debug for FilesystemRecoveredInputsParts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FilesystemRecoveredInputsParts")
            .field("single_use_wrappers", &self.single_use_wrappers)
            .field("single_use_deployment_ids", &self.single_use_deployment_ids)
            .field(
                "optional_custody_secret_payload",
                &self.optional_custody_secret_payload,
            )
            .finish()
    }
}

impl std::fmt::Display for FilesystemRecoveredInputsParts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        format_wrapper_bundle_display(
            "FilesystemRecoveredInputsParts",
            &self.single_use_wrappers,
            &self.single_use_deployment_ids,
            self.optional_custody_secret_payload.as_ref(),
            f,
        )
    }
}

impl PartialEq for FilesystemRecoveredInputsParts {
    fn eq(&self, other: &Self) -> bool {
        wrapper_bundles_eq(
            &self.single_use_wrappers,
            &self.single_use_deployment_ids,
            self.optional_custody_secret_payload.as_ref(),
            &other.single_use_wrappers,
            &other.single_use_deployment_ids,
            other.optional_custody_secret_payload.as_ref(),
        )
    }
}

impl Eq for FilesystemRecoveredInputsParts {}

impl FilesystemUnconsumedInputs {
    /// Constructs an empty [`FilesystemUnconsumedInputs`] bundle when no pre-custody wrappers were supplied.
    #[must_use]
    pub(super) const fn empty() -> Self {
        Self {
            single_use_wrappers: Vec::new(),
            single_use_deployment_ids: Vec::new(),
            optional_custody_secret_payload: None,
        }
    }

    /// Moves extracted [`FilesystemRecoveredInputsParts`] fields into [`FilesystemUnconsumedInputs`].
    #[must_use]
    pub(super) fn from_parts(parts: FilesystemRecoveredInputsParts) -> Self {
        Self {
            single_use_wrappers: parts.single_use_wrappers,
            single_use_deployment_ids: parts.single_use_deployment_ids,
            optional_custody_secret_payload: parts.optional_custody_secret_payload,
        }
    }
}

impl std::fmt::Debug for FilesystemUnconsumedInputs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FilesystemUnconsumedInputs")
            .field("single_use_wrappers", &self.single_use_wrappers)
            .field("single_use_deployment_ids", &self.single_use_deployment_ids)
            .field(
                "optional_custody_secret_payload",
                &self.optional_custody_secret_payload,
            )
            .finish()
    }
}

impl std::fmt::Display for FilesystemUnconsumedInputs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        format_wrapper_bundle_display(
            "FilesystemUnconsumedInputs",
            &self.single_use_wrappers,
            &self.single_use_deployment_ids,
            self.optional_custody_secret_payload.as_ref(),
            f,
        )
    }
}

impl PartialEq for FilesystemUnconsumedInputs {
    fn eq(&self, other: &Self) -> bool {
        wrapper_bundles_eq(
            &self.single_use_wrappers,
            &self.single_use_deployment_ids,
            self.optional_custody_secret_payload.as_ref(),
            &other.single_use_wrappers,
            &other.single_use_deployment_ids,
            other.optional_custody_secret_payload.as_ref(),
        )
    }
}

impl Eq for FilesystemUnconsumedInputs {}
