//! Constructors, inspectors, `recovery_action`, consuming nonce recovery, `into_redirect_error`, and validation-error methods for [`super`].

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseWrapper, SingleUseWrapperError,
};
use filesystem_port::error::{FilesystemError, FilesystemRefusalKind};
use idempotency_store_port::error::{IdempotencyStoreError, IdempotencyStoreRefusalKind};
use redirect_port::declaration::{
    RedirectDeclarationError, RedirectIdentifier, RedirectOperationKind, RedirectScope,
};
use redirect_port::error::{
    RedirectDisposition, RedirectDispositionCustodyNarrowing, RedirectError,
    RedirectPostCustodyMemberErrorParams, RedirectPreEffectMemberErrorParams,
};

use crate::declaration::NPM_REDIRECT_IDENTIFIER;

use super::classifiers::{map_filesystem_disposition, map_idempotency_store_disposition};
use super::interface::{
    NpmRedirectError, NpmRedirectErrorConstructorParams, NpmRedirectErrorDetail,
    NpmRedirectErrorParts, NpmRedirectErrorSingleUseSplit, NpmRedirectErrorTryNewReturn,
    NpmRedirectErrorValidationError, NpmRedirectFailureCategory, NpmRedirectFilesystemErrorParams,
    NpmRedirectIdempotencyStoreErrorParams, NpmRedirectLocalPostCustodyParams,
    NpmRedirectLocalPreEffectParams, NpmRedirectRecoveryAction,
    NpmRedirectSingleUseCommitErrorParams,
};

impl NpmRedirectError {
    /// Constructs a pre-effect adapter-local [`NpmRedirectError`] carrying an optional unconsumed [`SingleUseWrapper`] by move.
    #[must_use]
    pub fn from_local_pre_effect(params: NpmRedirectLocalPreEffectParams) -> Self {
        Self {
            operation: params.operation,
            scope: params.scope,
            execution_scope: params.execution_scope,
            disposition: params.disposition.into_disposition(),
            detail: params.detail.into_error_detail(),
            unconsumed_presence_nonce: params.unconsumed_presence_nonce,
        }
    }

    /// Constructs a post-custody adapter-local [`NpmRedirectError`] fixing `unconsumed_presence_nonce` to `None` by type.
    #[must_use]
    pub fn from_local_post_custody(params: NpmRedirectLocalPostCustodyParams) -> Self {
        Self {
            operation: params.operation,
            scope: params.scope,
            execution_scope: params.execution_scope,
            disposition: params.disposition.into_disposition(),
            detail: params.detail.into_error_detail(),
            unconsumed_presence_nonce: None,
        }
    }

    /// Constructs a pre-effect [`NpmRedirectError`] from a [`boundary_wrappers::single_use_wrapper::SingleUseCommitError`], preserving its reason and unconsumed wrapper by move.
    #[must_use]
    pub fn from_single_use_commit_error(params: NpmRedirectSingleUseCommitErrorParams) -> Self {
        let reason = params.commit_error.reason;
        let unconsumed = params.commit_error.into_unconsumed();
        Self {
            operation: params.operation,
            scope: params.scope,
            execution_scope: params.execution_scope,
            disposition: params.disposition.into_disposition(),
            detail: NpmRedirectErrorDetail::SingleUseNonceCommit { reason },
            unconsumed_presence_nonce: Some(unconsumed),
        }
    }

    /// Constructs an [`NpmRedirectError`] wrapping an inner [`FilesystemError`] unchanged, deriving `disposition` via [`map_filesystem_disposition`] and refusing post-custody presence nonces.
    pub fn try_from_filesystem_error(
        params: NpmRedirectFilesystemErrorParams,
    ) -> NpmRedirectErrorTryNewReturn {
        let disposition = map_filesystem_disposition(params.filesystem_error.disposition());
        if !disposition.admits_unconsumed_single_use()
            && let Some(unconsumed_presence_nonce) = params.unconsumed_presence_nonce
        {
            return Err(
                NpmRedirectErrorValidationError::PostCustodyCarriesPresenceNonce {
                    disposition,
                    unconsumed_presence_nonce,
                },
            );
        }
        Ok(Self {
            operation: params.operation,
            scope: params.scope,
            execution_scope: params.execution_scope,
            disposition,
            detail: NpmRedirectErrorDetail::Filesystem(Box::new(params.filesystem_error)),
            unconsumed_presence_nonce: params.unconsumed_presence_nonce,
        })
    }

    /// Constructs an [`NpmRedirectError`] wrapping an inner [`IdempotencyStoreError`] unchanged, deriving `disposition` via [`map_idempotency_store_disposition`] and refusing post-custody presence nonces.
    pub fn try_from_idempotency_store_error(
        params: NpmRedirectIdempotencyStoreErrorParams,
    ) -> NpmRedirectErrorTryNewReturn {
        let disposition =
            map_idempotency_store_disposition(params.idempotency_store_error.disposition());
        if !disposition.admits_unconsumed_single_use()
            && let Some(unconsumed_presence_nonce) = params.unconsumed_presence_nonce
        {
            return Err(
                NpmRedirectErrorValidationError::PostCustodyCarriesPresenceNonce {
                    disposition,
                    unconsumed_presence_nonce,
                },
            );
        }
        Ok(Self {
            operation: params.operation,
            scope: params.scope,
            execution_scope: params.execution_scope,
            disposition,
            detail: NpmRedirectErrorDetail::IdempotencyStore(Box::new(
                params.idempotency_store_error,
            )),
            unconsumed_presence_nonce: params.unconsumed_presence_nonce,
        })
    }

    /// Boundary constructor validating inner-port disposition alignment and post-custody zero-nonce custody.
    pub fn try_new(params: NpmRedirectErrorConstructorParams) -> NpmRedirectErrorTryNewReturn {
        let expected_inner_disposition = match &params.detail {
            NpmRedirectErrorDetail::Filesystem(fs_err) => {
                Some(map_filesystem_disposition(fs_err.disposition()))
            }
            NpmRedirectErrorDetail::IdempotencyStore(store_err) => {
                Some(map_idempotency_store_disposition(store_err.disposition()))
            }
            NpmRedirectErrorDetail::NpmrcParseFailed { .. }
            | NpmRedirectErrorDetail::NpmrcWriteFailed { .. }
            | NpmRedirectErrorDetail::TargetOutsideConfinedRoot { .. }
            | NpmRedirectErrorDetail::SettingsBoundRefused { .. }
            | NpmRedirectErrorDetail::ConfigDriftDetected { .. }
            | NpmRedirectErrorDetail::BackupSnapshotUnavailable { .. }
            | NpmRedirectErrorDetail::RedirectDeclaration(_)
            | NpmRedirectErrorDetail::SingleUseNonceCommit { .. } => None,
        };
        if let Some(expected_disposition) = expected_inner_disposition
            && expected_disposition != params.disposition
        {
            return Err(NpmRedirectErrorValidationError::InnerDispositionMismatch {
                expected_disposition,
                actual_disposition: params.disposition,
                unconsumed_presence_nonce: params.unconsumed_presence_nonce,
            });
        }
        if !params.disposition.admits_unconsumed_single_use()
            && let Some(unconsumed_presence_nonce) = params.unconsumed_presence_nonce
        {
            return Err(
                NpmRedirectErrorValidationError::PostCustodyCarriesPresenceNonce {
                    disposition: params.disposition,
                    unconsumed_presence_nonce,
                },
            );
        }
        Ok(Self {
            operation: params.operation,
            scope: params.scope,
            execution_scope: params.execution_scope,
            disposition: params.disposition,
            detail: params.detail,
            unconsumed_presence_nonce: params.unconsumed_presence_nonce,
        })
    }

    /// Returns the static member identifier [`NPM_REDIRECT_IDENTIFIER`] (`RedirectIdentifier::Npm`).
    #[must_use]
    pub const fn member_identifier(&self) -> RedirectIdentifier {
        NPM_REDIRECT_IDENTIFIER
    }

    /// Returns the cohesive [`RedirectOperationKind`] that failed.
    #[must_use]
    pub const fn operation(&self) -> RedirectOperationKind {
        self.operation
    }

    /// Returns the optional [`RedirectScope`] active when the failure occurred.
    #[must_use]
    pub const fn scope(&self) -> Option<RedirectScope> {
        self.scope
    }

    /// Returns the optional [`ExecutionIdempotencyScopeKind`] active when the failure occurred.
    #[must_use]
    pub const fn execution_scope(&self) -> Option<ExecutionIdempotencyScopeKind> {
        self.execution_scope
    }

    /// Returns the concrete-independent [`RedirectDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> RedirectDisposition {
        self.disposition
    }

    /// Returns the closed [`NpmRedirectFailureCategory`] for this error's detail.
    #[must_use]
    pub const fn category(&self) -> NpmRedirectFailureCategory {
        self.detail.category()
    }

    /// Borrows the closed [`NpmRedirectErrorDetail`].
    #[must_use]
    pub const fn detail(&self) -> &NpmRedirectErrorDetail {
        &self.detail
    }

    /// Returns `true` if this error carries an unconsumed presence-confirmation nonce.
    #[must_use]
    pub const fn has_unconsumed_presence_nonce(&self) -> bool {
        self.unconsumed_presence_nonce.is_some()
    }

    /// Computes the safe, non-bypassing [`NpmRedirectRecoveryAction`] (`XA-04`) for this failure state.
    #[must_use]
    pub fn recovery_action(&self) -> NpmRedirectRecoveryAction {
        if !self.disposition.admits_unconsumed_single_use() {
            return NpmRedirectRecoveryAction::EscalatePostEffectInconsistency;
        }
        match &self.detail {
            NpmRedirectErrorDetail::NpmrcParseFailed { .. }
            | NpmRedirectErrorDetail::NpmrcWriteFailed { .. }
            | NpmRedirectErrorDetail::BackupSnapshotUnavailable { .. } => {
                NpmRedirectRecoveryAction::InspectAndRepairNpmrc
            }
            NpmRedirectErrorDetail::TargetOutsideConfinedRoot { .. }
            | NpmRedirectErrorDetail::SettingsBoundRefused { .. } => {
                NpmRedirectRecoveryAction::VerifyTargetBoundsAndPermissions
            }
            NpmRedirectErrorDetail::ConfigDriftDetected { .. } => {
                NpmRedirectRecoveryAction::ReconcileConfigDrift
            }
            NpmRedirectErrorDetail::RedirectDeclaration(_)
            | NpmRedirectErrorDetail::SingleUseNonceCommit { .. } => {
                NpmRedirectRecoveryAction::ReconfirmLocalPresence
            }
            NpmRedirectErrorDetail::Filesystem(fs_err) => match fs_err.refusal_kind() {
                Some(
                    FilesystemRefusalKind::LiveLeaseConflict
                    | FilesystemRefusalKind::KeyPayloadMismatch
                    | FilesystemRefusalKind::ReplayedFailure,
                ) => NpmRedirectRecoveryAction::RetryOrReconcileIdempotentStage,
                Some(
                    FilesystemRefusalKind::ReceiptFormRefusal
                    | FilesystemRefusalKind::UnselectedIdentifier
                    | FilesystemRefusalKind::AlreadyClaimedSingleUseOutput,
                )
                | None => NpmRedirectRecoveryAction::VerifyTargetBoundsAndPermissions,
            },
            NpmRedirectErrorDetail::IdempotencyStore(store_err) => match store_err.refusal_kind() {
                Some(
                    IdempotencyStoreRefusalKind::ReceiptFormRefusal
                    | IdempotencyStoreRefusalKind::UnselectedIdentifier,
                ) => NpmRedirectRecoveryAction::VerifyTargetBoundsAndPermissions,
                Some(
                    IdempotencyStoreRefusalKind::LiveLeaseConflict
                    | IdempotencyStoreRefusalKind::SupersededFencingToken
                    | IdempotencyStoreRefusalKind::LeaseLapsed
                    | IdempotencyStoreRefusalKind::KeyPayloadMismatch
                    | IdempotencyStoreRefusalKind::RecordNotFound
                    | IdempotencyStoreRefusalKind::RecordNotSettled
                    | IdempotencyStoreRefusalKind::RecordAlreadySettled
                    | IdempotencyStoreRefusalKind::AlreadyClaimedSingleUseOutput
                    | IdempotencyStoreRefusalKind::ReplayedFailure,
                )
                | None => NpmRedirectRecoveryAction::RetryOrReconcileIdempotentStage,
            },
        }
    }

    /// Borrows the preserved inner [`FilesystemError`] when present.
    #[must_use]
    pub fn filesystem_error(&self) -> Option<&FilesystemError> {
        match &self.detail {
            NpmRedirectErrorDetail::Filesystem(err) => Some(err.as_ref()),
            NpmRedirectErrorDetail::NpmrcParseFailed { .. }
            | NpmRedirectErrorDetail::NpmrcWriteFailed { .. }
            | NpmRedirectErrorDetail::TargetOutsideConfinedRoot { .. }
            | NpmRedirectErrorDetail::SettingsBoundRefused { .. }
            | NpmRedirectErrorDetail::ConfigDriftDetected { .. }
            | NpmRedirectErrorDetail::BackupSnapshotUnavailable { .. }
            | NpmRedirectErrorDetail::RedirectDeclaration(_)
            | NpmRedirectErrorDetail::SingleUseNonceCommit { .. }
            | NpmRedirectErrorDetail::IdempotencyStore(_) => None,
        }
    }

    /// Borrows the preserved inner [`IdempotencyStoreError`] when present.
    #[must_use]
    pub fn idempotency_store_error(&self) -> Option<&IdempotencyStoreError> {
        match &self.detail {
            NpmRedirectErrorDetail::IdempotencyStore(err) => Some(err.as_ref()),
            NpmRedirectErrorDetail::NpmrcParseFailed { .. }
            | NpmRedirectErrorDetail::NpmrcWriteFailed { .. }
            | NpmRedirectErrorDetail::TargetOutsideConfinedRoot { .. }
            | NpmRedirectErrorDetail::SettingsBoundRefused { .. }
            | NpmRedirectErrorDetail::ConfigDriftDetected { .. }
            | NpmRedirectErrorDetail::BackupSnapshotUnavailable { .. }
            | NpmRedirectErrorDetail::RedirectDeclaration(_)
            | NpmRedirectErrorDetail::SingleUseNonceCommit { .. }
            | NpmRedirectErrorDetail::Filesystem(_) => None,
        }
    }

    /// Borrows the preserved [`RedirectDeclarationError`] when present.
    #[must_use]
    pub fn declaration_error(&self) -> Option<&RedirectDeclarationError> {
        match &self.detail {
            NpmRedirectErrorDetail::RedirectDeclaration(err) => Some(err),
            NpmRedirectErrorDetail::NpmrcParseFailed { .. }
            | NpmRedirectErrorDetail::NpmrcWriteFailed { .. }
            | NpmRedirectErrorDetail::TargetOutsideConfinedRoot { .. }
            | NpmRedirectErrorDetail::SettingsBoundRefused { .. }
            | NpmRedirectErrorDetail::ConfigDriftDetected { .. }
            | NpmRedirectErrorDetail::BackupSnapshotUnavailable { .. }
            | NpmRedirectErrorDetail::SingleUseNonceCommit { .. }
            | NpmRedirectErrorDetail::Filesystem(_)
            | NpmRedirectErrorDetail::IdempotencyStore(_) => None,
        }
    }

    /// Borrows the preserved [`SingleUseWrapperError`] when present.
    #[must_use]
    pub fn single_use_wrapper_error(&self) -> Option<&SingleUseWrapperError> {
        match &self.detail {
            NpmRedirectErrorDetail::SingleUseNonceCommit { reason } => Some(reason),
            NpmRedirectErrorDetail::NpmrcParseFailed { .. }
            | NpmRedirectErrorDetail::NpmrcWriteFailed { .. }
            | NpmRedirectErrorDetail::TargetOutsideConfinedRoot { .. }
            | NpmRedirectErrorDetail::SettingsBoundRefused { .. }
            | NpmRedirectErrorDetail::ConfigDriftDetected { .. }
            | NpmRedirectErrorDetail::BackupSnapshotUnavailable { .. }
            | NpmRedirectErrorDetail::RedirectDeclaration(_)
            | NpmRedirectErrorDetail::Filesystem(_)
            | NpmRedirectErrorDetail::IdempotencyStore(_) => None,
        }
    }

    /// Returns the [`SingleUseFormDescriptor`] of any unconsumed presence nonce without reading raw payload bytes.
    #[must_use]
    pub fn unconsumed_presence_nonce_form(&self) -> Option<SingleUseFormDescriptor> {
        self.unconsumed_presence_nonce
            .as_ref()
            .map(SingleUseWrapper::form_descriptor)
    }

    /// Returns the [`SecretFormDescriptor`] if the unconsumed presence nonce is secret-backed, or `None` otherwise.
    #[must_use]
    pub fn unconsumed_secret_form(&self) -> Option<SecretFormDescriptor> {
        self.unconsumed_presence_nonce_form()
            .and_then(SingleUseFormDescriptor::secret_form)
    }

    /// Consumes `self` and moves out any unconsumed presence-confirmation nonce.
    #[must_use]
    pub fn into_unconsumed_presence_nonce(self) -> Option<SingleUseWrapper> {
        self.unconsumed_presence_nonce
    }

    /// Splits out any unconsumed presence-confirmation nonce by move while preserving `self` and its inner port errors intact.
    #[must_use]
    pub fn take_unconsumed_presence_nonce(mut self) -> NpmRedirectErrorSingleUseSplit {
        let unconsumed_presence_nonce = self.unconsumed_presence_nonce.take();
        NpmRedirectErrorSingleUseSplit {
            error: self,
            unconsumed_presence_nonce,
        }
    }

    /// Decomposes `self` by value into [`NpmRedirectErrorParts`].
    #[must_use]
    pub fn into_parts(self) -> NpmRedirectErrorParts {
        NpmRedirectErrorParts {
            operation: self.operation,
            scope: self.scope,
            execution_scope: self.execution_scope,
            disposition: self.disposition,
            detail: self.detail,
            unconsumed_presence_nonce: self.unconsumed_presence_nonce,
        }
    }

    /// Lifts `self` into the family [`RedirectError`] as a uniquely owned opaque member source while preserving any unconsumed presence nonce by move.
    #[must_use]
    pub fn into_redirect_error(self) -> RedirectError {
        match self.disposition.into_custody_narrowing() {
            RedirectDispositionCustodyNarrowing::PreEffect(pre_disp) => {
                let split = self.take_unconsumed_presence_nonce();
                RedirectError::from_pre_effect_member(RedirectPreEffectMemberErrorParams {
                    disposition: pre_disp,
                    member_source: Box::new(split.error),
                    unconsumed_single_use: split.unconsumed_presence_nonce,
                })
            }
            RedirectDispositionCustodyNarrowing::PostCustody(post_disp) => {
                RedirectError::from_post_custody_member(RedirectPostCustodyMemberErrorParams {
                    disposition: post_disp,
                    member_source: Box::new(self),
                })
            }
        }
    }
}

impl NpmRedirectErrorValidationError {
    /// Returns `true` if this validation error carries an unconsumed [`SingleUseWrapper`].
    #[must_use]
    pub const fn has_unconsumed_presence_nonce(&self) -> bool {
        match self {
            Self::PostCustodyCarriesPresenceNonce { .. } => true,
            Self::InnerDispositionMismatch {
                unconsumed_presence_nonce,
                ..
            } => unconsumed_presence_nonce.is_some(),
        }
    }

    /// Returns the [`SingleUseFormDescriptor`] of any rejected [`SingleUseWrapper`] without reading raw bytes.
    #[must_use]
    pub fn unconsumed_presence_nonce_form(&self) -> Option<SingleUseFormDescriptor> {
        match self {
            Self::PostCustodyCarriesPresenceNonce {
                unconsumed_presence_nonce,
                ..
            } => Some(unconsumed_presence_nonce.form_descriptor()),
            Self::InnerDispositionMismatch {
                unconsumed_presence_nonce,
                ..
            } => unconsumed_presence_nonce
                .as_ref()
                .map(SingleUseWrapper::form_descriptor),
        }
    }

    /// Consumes `self` and returns any rejected [`SingleUseWrapper`] intact by move.
    #[must_use]
    pub fn into_unconsumed_presence_nonce(self) -> Option<SingleUseWrapper> {
        match self {
            Self::PostCustodyCarriesPresenceNonce {
                unconsumed_presence_nonce,
                ..
            } => Some(unconsumed_presence_nonce),
            Self::InnerDispositionMismatch {
                unconsumed_presence_nonce,
                ..
            } => unconsumed_presence_nonce,
        }
    }
}
