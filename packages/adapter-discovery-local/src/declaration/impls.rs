//! Inherent methods, boundary admissions, monotonic settings narrowing, and pre-fold stage
//! plan admission for [`super`].

use discovery_port::declaration::{
    DiscoveryCrashRepetition, DiscoveryDeclaration, DiscoveryDeclarationConstructorParams,
    DiscoveryEffectPosture, DiscoveryIdentifier, DiscoveryInnerServiceExpectation,
    DiscoveryLocatorQueryForm, DiscoveryStagePlanParams, MAX_CANDIDATES_PER_SOURCE_LIMIT,
};
use protocol_products::swarm_locators::{CandidatePeerPolicy, SwarmCodecKind};

use crate::settings::{
    LocalDiscoverySettings, LocalInterfaceScope, MAX_CALL_DEADLINE_MILLIS, MAX_MAX_RETRY_ATTEMPTS,
    MAX_RETRY_BACKOFF_CEILING_MILLIS, MAX_RETRY_INITIAL_BACKOFF_MILLIS, MIN_CALL_DEADLINE_MILLIS,
    MIN_MAX_RETRY_ATTEMPTS, MIN_RETRY_BACKOFF_CEILING_MILLIS, MIN_RETRY_INITIAL_BACKOFF_MILLIS,
};

use super::interface::{
    LocalDiscoveryDeclaration, LocalDiscoveryDeclarationConstructorParams,
    LocalDiscoveryDeclarationDomain, LocalDiscoveryDeclarationDomainAdmissionReturn,
    LocalDiscoveryDeclarationError, LocalDiscoveryDeclarationReturn,
    LocalDiscoveryDeclarationScopeKind, LocalDiscoveryDeclarationScopeKindAdmissionReturn,
    LocalDiscoveryPlanAdmissionReturn,
};

pub(super) fn build_local_member_declaration(
    max_candidates_per_query: usize,
) -> Result<DiscoveryDeclaration, LocalDiscoveryDeclarationError> {
    let declaration = DiscoveryDeclaration::try_new(DiscoveryDeclarationConstructorParams {
        identifier: DiscoveryIdentifier::Local,
        accepted_query_forms: DiscoveryLocatorQueryForm::ALL.into_iter().collect(),
        emission_policy: CandidatePeerPolicy::ObservedUnfiltered,
        supported_output_codecs: SwarmCodecKind::ALL.into_iter().collect(),
        max_candidates_per_query,
        inner_service_expectation: DiscoveryInnerServiceExpectation::None,
        effect_posture: DiscoveryEffectPosture::ReadOnlyNonIrreversible,
        crash_repetition: DiscoveryCrashRepetition::SafeIdempotentRetry,
        can_raise_post_admission_failure: true,
    })?;
    Ok(declaration)
}

impl LocalDiscoveryDeclarationDomain {
    /// All closed declaration identifier domains in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::Domain, Self::ScopeKind];

    /// Returns the distinct canonical lowercase snake-case spelling for this domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::ScopeKind => "scope_kind",
        }
    }

    /// Admits a boundary domain spelling against [`Self::ALL`], failing closed on unrecognized names.
    pub fn try_from_name(name: &str) -> LocalDiscoveryDeclarationDomainAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(LocalDiscoveryDeclarationError::UnknownIdentifierName {
            domain: LocalDiscoveryDeclarationDomain::Domain,
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for LocalDiscoveryDeclarationDomain {
    type Error = LocalDiscoveryDeclarationError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl LocalDiscoveryDeclarationScopeKind {
    /// All closed declaration scope kinds in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::StaticFullCapability, Self::SettingsScoped];

    /// Returns the distinct canonical lowercase snake-case spelling for this scope kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::StaticFullCapability => "static_full_capability",
            Self::SettingsScoped => "settings_scoped",
        }
    }

    /// Admits a boundary scope-kind spelling against [`Self::ALL`], failing closed on unrecognized names.
    pub fn try_from_name(name: &str) -> LocalDiscoveryDeclarationScopeKindAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(LocalDiscoveryDeclarationError::UnknownIdentifierName {
            domain: LocalDiscoveryDeclarationDomain::ScopeKind,
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for LocalDiscoveryDeclarationScopeKind {
    type Error = LocalDiscoveryDeclarationError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl LocalDiscoveryDeclaration {
    /// Validates `DiscoveryIdentifier::Local` identity, all 24 accepted query forms,
    /// `ObservedUnfiltered` emission, dual `FieldFrame`/`EvmAbi` codec support, zero inner-service
    /// expectations, read-only retry posture, operational bounds, and scope consistency before
    /// constructing an immutable [`LocalDiscoveryDeclaration`].
    pub fn try_new(
        params: LocalDiscoveryDeclarationConstructorParams,
    ) -> LocalDiscoveryDeclarationReturn {
        let member = &params.member_declaration;

        if member.identifier() != DiscoveryIdentifier::Local {
            return Err(LocalDiscoveryDeclarationError::UnexpectedMemberIdentifier {
                actual_identifier: member.identifier(),
            });
        }
        for required_form in DiscoveryLocatorQueryForm::ALL {
            if !member.accepts_query_form(required_form) {
                return Err(LocalDiscoveryDeclarationError::MissingAcceptedQueryForm {
                    missing_form: required_form,
                });
            }
        }
        if member.emission_policy() != CandidatePeerPolicy::ObservedUnfiltered {
            return Err(LocalDiscoveryDeclarationError::UnexpectedEmissionPolicy {
                actual_policy: member.emission_policy(),
            });
        }
        for required_codec in SwarmCodecKind::ALL {
            if !member.supports_output_codec(required_codec) {
                return Err(
                    LocalDiscoveryDeclarationError::MissingSupportedOutputCodec {
                        missing_codec: required_codec,
                    },
                );
            }
        }
        if member.inner_service_expectation() != &DiscoveryInnerServiceExpectation::None {
            return Err(LocalDiscoveryDeclarationError::UnexpectedInnerServiceExpectation);
        }
        if member.effect_posture() != DiscoveryEffectPosture::ReadOnlyNonIrreversible
            || member.crash_repetition() != DiscoveryCrashRepetition::SafeIdempotentRetry
            || !member.can_raise_post_admission_failure()
        {
            return Err(LocalDiscoveryDeclarationError::InvalidEffectOrFailurePosture);
        }
        if !(MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS)
            .contains(&params.call_deadline_millis)
        {
            return Err(LocalDiscoveryDeclarationError::CallDeadlineOutOfBounds {
                actual_millis: params.call_deadline_millis,
                min_millis: MIN_CALL_DEADLINE_MILLIS,
                max_millis: MAX_CALL_DEADLINE_MILLIS,
            });
        }
        if !(MIN_RETRY_INITIAL_BACKOFF_MILLIS..=MAX_RETRY_INITIAL_BACKOFF_MILLIS)
            .contains(&params.retry_initial_backoff_millis)
        {
            return Err(
                LocalDiscoveryDeclarationError::RetryInitialBackoffOutOfBounds {
                    actual_millis: params.retry_initial_backoff_millis,
                    min_millis: MIN_RETRY_INITIAL_BACKOFF_MILLIS,
                    max_millis: MAX_RETRY_INITIAL_BACKOFF_MILLIS,
                },
            );
        }
        if !(MIN_RETRY_BACKOFF_CEILING_MILLIS..=MAX_RETRY_BACKOFF_CEILING_MILLIS)
            .contains(&params.retry_backoff_ceiling_millis)
        {
            return Err(
                LocalDiscoveryDeclarationError::RetryBackoffCeilingOutOfBounds {
                    actual_millis: params.retry_backoff_ceiling_millis,
                    min_millis: MIN_RETRY_BACKOFF_CEILING_MILLIS,
                    max_millis: MAX_RETRY_BACKOFF_CEILING_MILLIS,
                },
            );
        }
        if params.retry_backoff_ceiling_millis < params.retry_initial_backoff_millis {
            return Err(
                LocalDiscoveryDeclarationError::BackoffCeilingBelowInitialDelay {
                    initial_millis: params.retry_initial_backoff_millis,
                    ceiling_millis: params.retry_backoff_ceiling_millis,
                },
            );
        }
        if !(MIN_MAX_RETRY_ATTEMPTS..=MAX_MAX_RETRY_ATTEMPTS).contains(&params.max_retry_attempts) {
            return Err(
                LocalDiscoveryDeclarationError::MaxRetryAttemptsOutOfBounds {
                    actual_attempts: params.max_retry_attempts,
                    min_attempts: MIN_MAX_RETRY_ATTEMPTS,
                    max_attempts: MAX_MAX_RETRY_ATTEMPTS,
                },
            );
        }

        match params.scope_kind {
            LocalDiscoveryDeclarationScopeKind::StaticFullCapability => {
                if member.max_candidates_per_query() != MAX_CANDIDATES_PER_SOURCE_LIMIT
                    || params.interface_scope != LocalInterfaceScope::AllLocalInterfaces
                    || params.call_deadline_millis != MAX_CALL_DEADLINE_MILLIS
                    || params.retry_initial_backoff_millis != MAX_RETRY_INITIAL_BACKOFF_MILLIS
                    || params.retry_backoff_ceiling_millis != MAX_RETRY_BACKOFF_CEILING_MILLIS
                    || params.max_retry_attempts != MAX_MAX_RETRY_ATTEMPTS
                {
                    return Err(LocalDiscoveryDeclarationError::ScopeBoundsMismatch {
                        scope_kind: LocalDiscoveryDeclarationScopeKind::StaticFullCapability,
                    });
                }
            }
            LocalDiscoveryDeclarationScopeKind::SettingsScoped => {}
        }

        Ok(Self {
            scope_kind: params.scope_kind,
            member_declaration: params.member_declaration,
            interface_scope: params.interface_scope,
            call_deadline_millis: params.call_deadline_millis,
            retry_initial_backoff_millis: params.retry_initial_backoff_millis,
            retry_backoff_ceiling_millis: params.retry_backoff_ceiling_millis,
            max_retry_attempts: params.max_retry_attempts,
        })
    }

    /// Reads whether this declaration is `StaticFullCapability` or `SettingsScoped`.
    #[must_use]
    pub const fn scope_kind(&self) -> LocalDiscoveryDeclarationScopeKind {
        self.scope_kind
    }

    /// Reads the fixed discovery member identifier ([`DiscoveryIdentifier::Local`]).
    #[must_use]
    pub const fn member_id(&self) -> DiscoveryIdentifier {
        self.member_declaration.identifier()
    }

    /// Borrows the underlying [`DiscoveryDeclaration`] for `DiscoveryIdentifier::Local`.
    #[must_use]
    pub const fn member_declaration(&self) -> &DiscoveryDeclaration {
        &self.member_declaration
    }

    /// Reads the admitted LAN interface scope.
    #[must_use]
    pub const fn interface_scope(&self) -> LocalInterfaceScope {
        self.interface_scope
    }

    /// Reads the admitted per-query call deadline ceiling in milliseconds.
    #[must_use]
    pub const fn call_deadline_millis(&self) -> u64 {
        self.call_deadline_millis
    }

    /// Reads the admitted initial exponential retry backoff ceiling in milliseconds.
    #[must_use]
    pub const fn retry_initial_backoff_millis(&self) -> u64 {
        self.retry_initial_backoff_millis
    }

    /// Reads the admitted exponential retry backoff ceiling in milliseconds.
    #[must_use]
    pub const fn retry_backoff_ceiling_millis(&self) -> u64 {
        self.retry_backoff_ceiling_millis
    }

    /// Reads the admitted maximum retry attempt ceiling (`0..=8`).
    #[must_use]
    pub const fn max_retry_attempts(&self) -> u8 {
        self.max_retry_attempts
    }

    /// Returns `true` when `query_form` belongs to this declaration's accepted query-form set.
    #[must_use]
    pub fn accepts_query_form(&self, query_form: DiscoveryLocatorQueryForm) -> bool {
        self.member_declaration.accepts_query_form(query_form)
    }

    /// Monotonically narrows this declaration to admitted [`LocalDiscoverySettings`], refusing
    /// any widening across interface scope, candidate ceiling, call deadline, retry backoffs,
    /// or retry attempts.
    pub fn narrow_for_settings(
        &self,
        settings: &LocalDiscoverySettings,
    ) -> LocalDiscoveryDeclarationReturn {
        if settings.interface_scope() > self.interface_scope {
            return Err(
                LocalDiscoveryDeclarationError::InterfaceScopeWideningRefused {
                    parent_scope: self.interface_scope,
                    requested_scope: settings.interface_scope(),
                },
            );
        }
        let parent_limit = self.member_declaration.max_candidates_per_query();
        let requested_limit = settings.max_candidates_per_query().get();
        if requested_limit > parent_limit {
            return Err(
                LocalDiscoveryDeclarationError::CandidateLimitWideningRefused {
                    parent_limit,
                    requested_limit,
                },
            );
        }
        if settings.call_deadline_millis() > self.call_deadline_millis {
            return Err(
                LocalDiscoveryDeclarationError::CallDeadlineWideningRefused {
                    parent_deadline_millis: self.call_deadline_millis,
                    requested_deadline_millis: settings.call_deadline_millis(),
                },
            );
        }
        if settings.retry_initial_backoff_millis() > self.retry_initial_backoff_millis {
            return Err(
                LocalDiscoveryDeclarationError::RetryInitialBackoffWideningRefused {
                    parent_millis: self.retry_initial_backoff_millis,
                    requested_millis: settings.retry_initial_backoff_millis(),
                },
            );
        }
        if settings.retry_backoff_ceiling_millis() > self.retry_backoff_ceiling_millis {
            return Err(
                LocalDiscoveryDeclarationError::RetryBackoffCeilingWideningRefused {
                    parent_millis: self.retry_backoff_ceiling_millis,
                    requested_millis: settings.retry_backoff_ceiling_millis(),
                },
            );
        }
        if settings.max_retry_attempts() > self.max_retry_attempts {
            return Err(
                LocalDiscoveryDeclarationError::MaxRetryAttemptsWideningRefused {
                    parent_attempts: self.max_retry_attempts,
                    requested_attempts: settings.max_retry_attempts(),
                },
            );
        }

        let member_declaration = build_local_member_declaration(requested_limit)?;
        Self::try_new(LocalDiscoveryDeclarationConstructorParams {
            scope_kind: LocalDiscoveryDeclarationScopeKind::SettingsScoped,
            member_declaration,
            interface_scope: settings.interface_scope(),
            call_deadline_millis: settings.call_deadline_millis(),
            retry_initial_backoff_millis: settings.retry_initial_backoff_millis(),
            retry_backoff_ceiling_millis: settings.retry_backoff_ceiling_millis(),
            max_retry_attempts: settings.max_retry_attempts(),
        })
    }

    /// Verifies that a stage [`DiscoveryStagePlanParams`] includes `DiscoveryIdentifier::Local`,
    /// selects a supported output codec, and requests per-source candidates within this
    /// declaration's `max_candidates_per_query` ceiling.
    pub fn admits_plan_params(
        &self,
        plan_params: &DiscoveryStagePlanParams,
    ) -> LocalDiscoveryPlanAdmissionReturn {
        if !plan_params.includes_source(DiscoveryIdentifier::Local) {
            return Err(LocalDiscoveryDeclarationError::PlanExcludesLocalSource);
        }
        let output_codec_kind = plan_params.output_codec_kind();
        if !self
            .member_declaration
            .supports_output_codec(output_codec_kind)
        {
            return Err(LocalDiscoveryDeclarationError::PlanOutputCodecUnaccepted {
                output_codec_kind,
            });
        }
        let requested_limit = plan_params.max_candidates_per_source();
        let declared_limit = self.member_declaration.max_candidates_per_query();
        if requested_limit > declared_limit {
            return Err(
                LocalDiscoveryDeclarationError::PlanCandidatesPerSourceExceedsDeclaration {
                    requested_limit,
                    declared_limit,
                },
            );
        }
        Ok(())
    }
}
