//! Plan parameters, operational adapter call bounds, and static member declaration implementations for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use super::interface_descriptors::{
    PlatformPathsCallBounds, PlatformPathsCallBoundsConstructorParams,
    PlatformPathsCallBoundsReturn, PlatformPathsDeclarationError, PlatformPathsMemberDeclaration,
    PlatformPathsMemberDeclarationConstructorParams, PlatformPathsMemberDeclarationReturn,
    PlatformPathsPlanParameters, PlatformPathsPlanParametersConstructorParams,
    PlatformPathsPlanParametersReturn, StoreRootPathByteLimit,
    StoreRootPathByteLimitConstructorParams, StoreRootSlotSpec,
    ValidatedPlatformPathsMemberDeclarationParams, ValidatedStoreRootSlotSpecParams,
};
use super::interface_identifiers::{
    HostArchitectureIdentifier, MAX_DISCOVERY_DEADLINE_MILLIS, MAX_DISCOVERY_RETRY_ATTEMPTS,
    MAX_RETRY_BACKOFF_MILLIS, MIN_DISCOVERY_DEADLINE_MILLIS, MIN_RETRY_BACKOFF_MILLIS,
    PathSyntaxKind, PlatformPathsIdentifier, PlatformPathsIrreversibilityMode,
    PlatformPathsSlotRelation, PlatformPathsTransientFailureClass, PrincipalPermissionScope,
};

impl PlatformPathsPlanParameters {
    /// Admits holder-scoped OS discovery plan parameters after validating `params.max_path_bytes` through [`StoreRootPathByteLimit::try_new`].
    pub fn try_new(
        params: PlatformPathsPlanParametersConstructorParams,
    ) -> PlatformPathsPlanParametersReturn {
        let path_byte_limit =
            StoreRootPathByteLimit::try_new(StoreRootPathByteLimitConstructorParams {
                max_path_bytes: params.max_path_bytes,
            })?;
        Ok(Self {
            target_path_syntax: params.target_path_syntax,
            target_architecture: params.target_architecture,
            permission_scope: params.permission_scope,
            path_byte_limit,
        })
    }

    /// Returns the planned [`PathSyntaxKind`].
    #[must_use]
    pub const fn target_path_syntax(self) -> PathSyntaxKind {
        self.target_path_syntax
    }

    /// Returns the planned [`HostArchitectureIdentifier`].
    #[must_use]
    pub const fn target_architecture(self) -> HostArchitectureIdentifier {
        self.target_architecture
    }

    /// Returns the planned [`PrincipalPermissionScope`].
    #[must_use]
    pub const fn permission_scope(self) -> PrincipalPermissionScope {
        self.permission_scope
    }

    /// Returns the validated [`StoreRootPathByteLimit`].
    #[must_use]
    pub const fn path_byte_limit(self) -> StoreRootPathByteLimit {
        self.path_byte_limit
    }

    /// Returns the validated path-byte ceiling as a `u16`.
    #[must_use]
    pub const fn max_path_bytes(self) -> u16 {
        self.path_byte_limit.as_u16()
    }

    /// Derives the uniform [`StoreRootSlotSpec`] infallibly via [`StoreRootSlotSpec::from_validated`].
    #[must_use]
    pub const fn to_store_root_slot_spec(self) -> StoreRootSlotSpec {
        StoreRootSlotSpec::from_validated(ValidatedStoreRootSlotSpecParams {
            path_syntax: self.target_path_syntax,
            permission_scope: self.permission_scope,
            path_byte_limit: self.path_byte_limit,
        })
    }
}

impl PlatformPathsCallBounds {
    /// Validates operational per-call deadline, retry budget, base backoff, and retryable transient failure classes fail-closed.
    pub fn try_new(
        params: PlatformPathsCallBoundsConstructorParams,
    ) -> PlatformPathsCallBoundsReturn {
        if params.deadline_millis < MIN_DISCOVERY_DEADLINE_MILLIS
            || params.deadline_millis > MAX_DISCOVERY_DEADLINE_MILLIS
        {
            return Err(PlatformPathsDeclarationError::DeadlineMillisOutOfBounds {
                deadline_millis: params.deadline_millis,
                min_allowed: MIN_DISCOVERY_DEADLINE_MILLIS,
                max_allowed: MAX_DISCOVERY_DEADLINE_MILLIS,
            });
        }
        if params.max_retry_attempts > MAX_DISCOVERY_RETRY_ATTEMPTS {
            return Err(PlatformPathsDeclarationError::RetryAttemptsExceedMaximum {
                max_retry_attempts: params.max_retry_attempts,
                max_allowed: MAX_DISCOVERY_RETRY_ATTEMPTS,
            });
        }
        if params.max_retry_attempts == 0 {
            if params.retry_base_backoff_millis != 0
                || !params.retryable_transient_failures.is_empty()
            {
                return Err(PlatformPathsDeclarationError::RetryConfigInconsistentWithZeroAttempts);
            }
            return Ok(Self {
                deadline_millis: params.deadline_millis,
                max_retry_attempts: params.max_retry_attempts,
                retry_base_backoff_millis: params.retry_base_backoff_millis,
                retryable_transient_failures: params.retryable_transient_failures,
            });
        }
        if params.retry_base_backoff_millis < MIN_RETRY_BACKOFF_MILLIS
            || params.retry_base_backoff_millis > MAX_RETRY_BACKOFF_MILLIS
        {
            return Err(
                PlatformPathsDeclarationError::RetryBackoffMillisOutOfBounds {
                    retry_base_backoff_millis: params.retry_base_backoff_millis,
                    min_allowed: MIN_RETRY_BACKOFF_MILLIS,
                    max_allowed: MAX_RETRY_BACKOFF_MILLIS,
                },
            );
        }
        if params.retryable_transient_failures.is_empty() {
            return Err(PlatformPathsDeclarationError::EmptyRetryableTransientFailures);
        }
        Ok(Self {
            deadline_millis: params.deadline_millis,
            max_retry_attempts: params.max_retry_attempts,
            retry_base_backoff_millis: params.retry_base_backoff_millis,
            retryable_transient_failures: params.retryable_transient_failures,
        })
    }

    /// Returns the admitted per-call OS discovery deadline in milliseconds.
    #[must_use]
    pub const fn deadline_millis(&self) -> u64 {
        self.deadline_millis
    }

    /// Returns the admitted maximum retry attempts (`0..=MAX_DISCOVERY_RETRY_ATTEMPTS`).
    #[must_use]
    pub const fn max_retry_attempts(&self) -> u8 {
        self.max_retry_attempts
    }

    /// Returns the admitted base retry backoff in milliseconds (`0` when retries are disabled).
    #[must_use]
    pub const fn retry_base_backoff_millis(&self) -> u64 {
        self.retry_base_backoff_millis
    }

    /// Returns the admitted set of retryable [`PlatformPathsTransientFailureClass`] values.
    #[must_use]
    pub const fn retryable_transient_failures(
        &self,
    ) -> &BTreeSet<PlatformPathsTransientFailureClass> {
        &self.retryable_transient_failures
    }
}

impl PlatformPathsMemberDeclaration {
    /// Constructs a static [`PlatformPathsMemberDeclaration`] infallibly from pre-validated member parameters with zero runtime checks.
    #[must_use]
    pub fn from_validated(params: ValidatedPlatformPathsMemberDeclarationParams) -> Self {
        let mut accepted_principal_forms = params.additional_principal_forms;
        accepted_principal_forms.insert(params.primary_principal_form);

        let mut supported_architectures = params.additional_architectures;
        supported_architectures.insert(params.primary_architecture);

        let mut supported_permission_scopes = params.additional_permission_scopes;
        supported_permission_scopes.insert(params.primary_permission_scope);

        let mut admitted_execution_scopes = params.additional_execution_scopes;
        admitted_execution_scopes.insert(params.primary_execution_scope);

        Self {
            member: params.member,
            path_syntax: params.path_syntax,
            accepted_principal_forms,
            supported_architectures,
            supported_permission_scopes,
            max_supported_path_bytes: params.max_supported_path_bytes,
            required_slot_relations: PlatformPathsSlotRelation::ALL.into_iter().collect(),
            admitted_execution_scopes,
            retryable_transient_failures: params.retryable_transient_failures,
            irreversibility_mode: PlatformPathsIrreversibilityMode::NonIrreversibleReadOnly,
            crash_repetition_safe: true,
            can_raise_post_admission_refusal: true,
            can_refuse_after_own_effect: false,
            has_inner_family_selections: false,
        }
    }

    /// Validates a boundary [`PlatformPathsMemberDeclaration`] fail-closed across all required sets, path-byte bounds, slot relations, and read-only leaf-adapter invariants.
    pub fn try_new(
        params: PlatformPathsMemberDeclarationConstructorParams,
    ) -> PlatformPathsMemberDeclarationReturn {
        if params.accepted_principal_forms.is_empty() {
            return Err(PlatformPathsDeclarationError::EmptyAcceptedPrincipalForms);
        }
        if params.supported_architectures.is_empty() {
            return Err(PlatformPathsDeclarationError::EmptySupportedArchitectures);
        }
        if params.supported_permission_scopes.is_empty() {
            return Err(PlatformPathsDeclarationError::EmptySupportedPermissionScopes);
        }
        let max_supported_path_bytes =
            StoreRootPathByteLimit::try_new(StoreRootPathByteLimitConstructorParams {
                max_path_bytes: params.max_supported_path_bytes,
            })?;
        for relation in PlatformPathsSlotRelation::ALL {
            if !params.required_slot_relations.contains(&relation) {
                return Err(
                    PlatformPathsDeclarationError::IncompleteRequiredSlotRelations {
                        missing_relation: relation,
                    },
                );
            }
        }
        if params.admitted_execution_scopes.is_empty() {
            return Err(PlatformPathsDeclarationError::EmptyAdmittedExecutionScopes);
        }
        if !params.crash_repetition_safe {
            return Err(PlatformPathsDeclarationError::NonCrashSafeReadOnlyDeclaration);
        }
        if !params.can_raise_post_admission_refusal {
            return Err(PlatformPathsDeclarationError::PostAdmissionRefusalMustBeDeclared);
        }
        if params.can_refuse_after_own_effect {
            return Err(PlatformPathsDeclarationError::PostEffectRefusalImpossibleForReadOnlyPort);
        }
        if params.has_inner_family_selections {
            return Err(PlatformPathsDeclarationError::InnerFamilySelectionForbiddenOnLeafAdapter);
        }
        Ok(Self {
            member: params.member,
            path_syntax: params.path_syntax,
            accepted_principal_forms: params.accepted_principal_forms,
            supported_architectures: params.supported_architectures,
            supported_permission_scopes: params.supported_permission_scopes,
            max_supported_path_bytes,
            required_slot_relations: params.required_slot_relations,
            admitted_execution_scopes: params.admitted_execution_scopes,
            retryable_transient_failures: params.retryable_transient_failures,
            irreversibility_mode: params.irreversibility_mode,
            crash_repetition_safe: params.crash_repetition_safe,
            can_raise_post_admission_refusal: params.can_raise_post_admission_refusal,
            can_refuse_after_own_effect: params.can_refuse_after_own_effect,
            has_inner_family_selections: params.has_inner_family_selections,
        })
    }

    /// Returns the closed [`PlatformPathsIdentifier`] for this member.
    #[must_use]
    pub const fn member(&self) -> PlatformPathsIdentifier {
        self.member
    }

    /// Returns the absolute [`PathSyntaxKind`] produced by this member.
    #[must_use]
    pub const fn path_syntax(&self) -> PathSyntaxKind {
        self.path_syntax
    }

    /// Returns the non-empty set of accepted [`PrincipalIdFormDescriptor`] values.
    #[must_use]
    pub const fn accepted_principal_forms(&self) -> &BTreeSet<PrincipalIdFormDescriptor> {
        &self.accepted_principal_forms
    }

    /// Returns the non-empty set of supported [`HostArchitectureIdentifier`] values.
    #[must_use]
    pub const fn supported_architectures(&self) -> &BTreeSet<HostArchitectureIdentifier> {
        &self.supported_architectures
    }

    /// Returns the non-empty set of supported [`PrincipalPermissionScope`] values.
    #[must_use]
    pub const fn supported_permission_scopes(&self) -> &BTreeSet<PrincipalPermissionScope> {
        &self.supported_permission_scopes
    }

    /// Returns the validated [`StoreRootPathByteLimit`] supported by this member.
    #[must_use]
    pub const fn max_supported_path_bytes(&self) -> StoreRootPathByteLimit {
        self.max_supported_path_bytes
    }

    /// Returns the maximum supported path-byte ceiling as a `u16`.
    #[must_use]
    pub const fn max_supported_path_bytes_u16(&self) -> u16 {
        self.max_supported_path_bytes.as_u16()
    }

    /// Returns the complete set of required [`PlatformPathsSlotRelation`] invariants.
    #[must_use]
    pub const fn required_slot_relations(&self) -> &BTreeSet<PlatformPathsSlotRelation> {
        &self.required_slot_relations
    }

    /// Returns the non-empty set of admitted non-`SagaRun` [`ExecutionIdempotencyScopeKind`] values.
    #[must_use]
    pub const fn admitted_execution_scopes(&self) -> &BTreeSet<ExecutionIdempotencyScopeKind> {
        &self.admitted_execution_scopes
    }

    /// Returns the declared set of retryable [`PlatformPathsTransientFailureClass`] values.
    #[must_use]
    pub const fn retryable_transient_failures(
        &self,
    ) -> &BTreeSet<PlatformPathsTransientFailureClass> {
        &self.retryable_transient_failures
    }

    /// Returns the declared [`PlatformPathsIrreversibilityMode`].
    #[must_use]
    pub const fn irreversibility_mode(&self) -> PlatformPathsIrreversibilityMode {
        self.irreversibility_mode
    }

    /// Returns whether crash repetition is safe (`true` on every admitted declaration).
    #[must_use]
    pub const fn crash_repetition_safe(&self) -> bool {
        self.crash_repetition_safe
    }

    /// Returns whether post-admission refusal is declared (`true` on every admitted declaration).
    #[must_use]
    pub const fn can_raise_post_admission_refusal(&self) -> bool {
        self.can_raise_post_admission_refusal
    }

    /// Returns whether post-effect refusal is declared (`false` on every admitted declaration).
    #[must_use]
    pub const fn can_refuse_after_own_effect(&self) -> bool {
        self.can_refuse_after_own_effect
    }

    /// Returns whether inner family selections are declared (`false` on every admitted declaration).
    #[must_use]
    pub const fn has_inner_family_selections(&self) -> bool {
        self.has_inner_family_selections
    }
}
