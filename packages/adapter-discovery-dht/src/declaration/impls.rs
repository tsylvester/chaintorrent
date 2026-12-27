//! Inherent methods, boundary admissions, monotonic settings narrowing, and pre-fold stage
//! plan admission for [`super`].

use discovery_port::declaration::{
    DiscoveryCrashRepetition, DiscoveryDeclaration, DiscoveryDeclarationConstructorParams,
    DiscoveryEffectPosture, DiscoveryIdentifier, DiscoveryInnerServiceExpectation,
    DiscoveryLocatorQueryForm, DiscoveryStagePlanParams,
};
use protocol_products::swarm_locators::{CandidatePeerPolicy, SwarmCodecKind};

use crate::settings::{
    DhtDiscoverySettings, DhtUdpBindScope, MAX_CALL_DEADLINE_MILLIS, MAX_MAX_CONCURRENT_LOOKUPS,
    MAX_MAX_RETRY_ATTEMPTS, MAX_QUERY_FAN_OUT, MAX_RETRY_BACKOFF_CEILING_MILLIS,
    MAX_RETRY_INITIAL_BACKOFF_MILLIS, MAX_UDP_DATAGRAM_BYTES, MIN_CALL_DEADLINE_MILLIS,
    MIN_MAX_CONCURRENT_LOOKUPS, MIN_MAX_RETRY_ATTEMPTS, MIN_QUERY_FAN_OUT,
    MIN_RETRY_BACKOFF_CEILING_MILLIS, MIN_RETRY_INITIAL_BACKOFF_MILLIS, MIN_UDP_DATAGRAM_BYTES,
};

use super::interface::{
    DHT_DISCOVERY_MAX_CANDIDATES_PER_QUERY_CEILING, DhtDiscoveryDeclaration,
    DhtDiscoveryDeclarationConstructorParams, DhtDiscoveryDeclarationDomain,
    DhtDiscoveryDeclarationDomainAdmissionReturn, DhtDiscoveryDeclarationError,
    DhtDiscoveryDeclarationReturn, DhtDiscoveryDeclarationScopeKind,
    DhtDiscoveryDeclarationScopeKindAdmissionReturn, DhtDiscoveryPlanAdmissionReturn,
};

pub(super) fn build_dht_member_declaration(
    max_candidates_per_query: usize,
) -> Result<DiscoveryDeclaration, DhtDiscoveryDeclarationError> {
    let declaration = DiscoveryDeclaration::try_new(DiscoveryDeclarationConstructorParams {
        identifier: DiscoveryIdentifier::Dht,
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

impl DhtDiscoveryDeclarationDomain {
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
    pub fn try_from_name(name: &str) -> DhtDiscoveryDeclarationDomainAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(DhtDiscoveryDeclarationError::UnknownIdentifierName {
            domain: DhtDiscoveryDeclarationDomain::Domain,
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for DhtDiscoveryDeclarationDomain {
    type Error = DhtDiscoveryDeclarationError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl DhtDiscoveryDeclarationScopeKind {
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
    pub fn try_from_name(name: &str) -> DhtDiscoveryDeclarationScopeKindAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(DhtDiscoveryDeclarationError::UnknownIdentifierName {
            domain: DhtDiscoveryDeclarationDomain::ScopeKind,
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for DhtDiscoveryDeclarationScopeKind {
    type Error = DhtDiscoveryDeclarationError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl DhtDiscoveryDeclaration {
    /// Validates `DiscoveryIdentifier::Dht` identity, full 24-form query acceptance,
    /// `ObservedUnfiltered` emission, dual output codec support, zero inner-service expectation,
    /// read-only safe-idempotent retry posture, operational bounds, and scope consistency before
    /// constructing an immutable [`DhtDiscoveryDeclaration`].
    pub fn try_new(
        params: DhtDiscoveryDeclarationConstructorParams,
    ) -> DhtDiscoveryDeclarationReturn {
        let member = &params.member_declaration;

        if member.identifier() != DiscoveryIdentifier::Dht {
            return Err(DhtDiscoveryDeclarationError::UnexpectedMemberIdentifier {
                actual_identifier: member.identifier(),
            });
        }
        for required_form in DiscoveryLocatorQueryForm::ALL {
            if !member.accepted_query_forms().contains(&required_form) {
                return Err(DhtDiscoveryDeclarationError::MissingAcceptedQueryForm {
                    missing_form: required_form,
                });
            }
        }
        if member.emission_policy() != CandidatePeerPolicy::ObservedUnfiltered {
            return Err(DhtDiscoveryDeclarationError::UnexpectedEmissionPolicy {
                actual_policy: member.emission_policy(),
            });
        }
        for required_codec in SwarmCodecKind::ALL {
            if !member.supported_output_codecs().contains(&required_codec) {
                return Err(DhtDiscoveryDeclarationError::MissingSupportedOutputCodec {
                    missing_codec: required_codec,
                });
            }
        }
        if member.inner_service_expectation() != &DiscoveryInnerServiceExpectation::None {
            return Err(DhtDiscoveryDeclarationError::UnexpectedInnerServiceExpectation);
        }
        if member.effect_posture() != DiscoveryEffectPosture::ReadOnlyNonIrreversible
            || member.crash_repetition() != DiscoveryCrashRepetition::SafeIdempotentRetry
            || !member.can_raise_post_admission_failure()
        {
            return Err(DhtDiscoveryDeclarationError::InvalidEffectOrFailurePosture);
        }
        if !(MIN_QUERY_FAN_OUT..=MAX_QUERY_FAN_OUT).contains(&params.query_fan_out) {
            return Err(DhtDiscoveryDeclarationError::QueryFanOutOutOfBounds {
                actual_fan_out: params.query_fan_out,
                min_fan_out: MIN_QUERY_FAN_OUT,
                max_fan_out: MAX_QUERY_FAN_OUT,
            });
        }
        if !(MIN_MAX_CONCURRENT_LOOKUPS..=MAX_MAX_CONCURRENT_LOOKUPS)
            .contains(&params.max_concurrent_lookups)
        {
            return Err(
                DhtDiscoveryDeclarationError::MaxConcurrentLookupsOutOfBounds {
                    actual_lookups: params.max_concurrent_lookups,
                    min_lookups: MIN_MAX_CONCURRENT_LOOKUPS,
                    max_lookups: MAX_MAX_CONCURRENT_LOOKUPS,
                },
            );
        }
        if !(MIN_UDP_DATAGRAM_BYTES..=MAX_UDP_DATAGRAM_BYTES)
            .contains(&params.max_udp_datagram_bytes)
        {
            return Err(
                DhtDiscoveryDeclarationError::MaxUdpDatagramBytesOutOfBounds {
                    actual_bytes: params.max_udp_datagram_bytes,
                    min_bytes: MIN_UDP_DATAGRAM_BYTES,
                    max_bytes: MAX_UDP_DATAGRAM_BYTES,
                },
            );
        }
        if !(MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS)
            .contains(&params.call_deadline_millis)
        {
            return Err(DhtDiscoveryDeclarationError::CallDeadlineOutOfBounds {
                actual_millis: params.call_deadline_millis,
                min_millis: MIN_CALL_DEADLINE_MILLIS,
                max_millis: MAX_CALL_DEADLINE_MILLIS,
            });
        }
        if !(MIN_RETRY_INITIAL_BACKOFF_MILLIS..=MAX_RETRY_INITIAL_BACKOFF_MILLIS)
            .contains(&params.retry_initial_backoff_millis)
        {
            return Err(
                DhtDiscoveryDeclarationError::RetryInitialBackoffOutOfBounds {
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
                DhtDiscoveryDeclarationError::RetryBackoffCeilingOutOfBounds {
                    actual_millis: params.retry_backoff_ceiling_millis,
                    min_millis: MIN_RETRY_BACKOFF_CEILING_MILLIS,
                    max_millis: MAX_RETRY_BACKOFF_CEILING_MILLIS,
                },
            );
        }
        if params.retry_backoff_ceiling_millis < params.retry_initial_backoff_millis {
            return Err(
                DhtDiscoveryDeclarationError::BackoffCeilingBelowInitialDelay {
                    initial_millis: params.retry_initial_backoff_millis,
                    ceiling_millis: params.retry_backoff_ceiling_millis,
                },
            );
        }
        if !(MIN_MAX_RETRY_ATTEMPTS..=MAX_MAX_RETRY_ATTEMPTS).contains(&params.max_retry_attempts) {
            return Err(DhtDiscoveryDeclarationError::MaxRetryAttemptsOutOfBounds {
                actual_attempts: params.max_retry_attempts,
                min_attempts: MIN_MAX_RETRY_ATTEMPTS,
                max_attempts: MAX_MAX_RETRY_ATTEMPTS,
            });
        }

        match params.scope_kind {
            DhtDiscoveryDeclarationScopeKind::StaticFullCapability => {
                if member.max_candidates_per_query()
                    != DHT_DISCOVERY_MAX_CANDIDATES_PER_QUERY_CEILING
                    || params.udp_bind_scope != DhtUdpBindScope::DualStackUnspecified
                    || params.query_fan_out != MAX_QUERY_FAN_OUT
                    || params.max_concurrent_lookups != MAX_MAX_CONCURRENT_LOOKUPS
                    || params.max_udp_datagram_bytes != MAX_UDP_DATAGRAM_BYTES
                    || params.call_deadline_millis != MAX_CALL_DEADLINE_MILLIS
                    || params.retry_initial_backoff_millis != MAX_RETRY_INITIAL_BACKOFF_MILLIS
                    || params.retry_backoff_ceiling_millis != MAX_RETRY_BACKOFF_CEILING_MILLIS
                    || params.max_retry_attempts != MAX_MAX_RETRY_ATTEMPTS
                {
                    return Err(DhtDiscoveryDeclarationError::ScopeBoundsMismatch {
                        scope_kind: DhtDiscoveryDeclarationScopeKind::StaticFullCapability,
                    });
                }
            }
            DhtDiscoveryDeclarationScopeKind::SettingsScoped => {}
        }

        Ok(Self {
            scope_kind: params.scope_kind,
            member_declaration: params.member_declaration,
            udp_bind_scope: params.udp_bind_scope,
            query_fan_out: params.query_fan_out,
            max_concurrent_lookups: params.max_concurrent_lookups,
            max_udp_datagram_bytes: params.max_udp_datagram_bytes,
            call_deadline_millis: params.call_deadline_millis,
            retry_initial_backoff_millis: params.retry_initial_backoff_millis,
            retry_backoff_ceiling_millis: params.retry_backoff_ceiling_millis,
            max_retry_attempts: params.max_retry_attempts,
        })
    }

    /// Reads whether this declaration is `StaticFullCapability` or `SettingsScoped`.
    #[must_use]
    pub const fn scope_kind(&self) -> DhtDiscoveryDeclarationScopeKind {
        self.scope_kind
    }

    /// Reads the fixed discovery member identifier ([`DiscoveryIdentifier::Dht`]).
    #[must_use]
    pub const fn member_id(&self) -> DiscoveryIdentifier {
        self.member_declaration.identifier()
    }

    /// Borrows the underlying [`DiscoveryDeclaration`] for `DiscoveryIdentifier::Dht`.
    #[must_use]
    pub const fn member_declaration(&self) -> &DiscoveryDeclaration {
        &self.member_declaration
    }

    /// Reads the admitted local UDP socket bind scope ceiling.
    #[must_use]
    pub const fn udp_bind_scope(&self) -> DhtUdpBindScope {
        self.udp_bind_scope
    }

    /// Reads the admitted Kademlia per-step query fan-out ceiling.
    #[must_use]
    pub const fn query_fan_out(&self) -> u8 {
        self.query_fan_out
    }

    /// Reads the admitted concurrent active DHT lookup ceiling.
    #[must_use]
    pub const fn max_concurrent_lookups(&self) -> u8 {
        self.max_concurrent_lookups
    }

    /// Reads the admitted KRPC UDP datagram receive buffer ceiling in bytes.
    #[must_use]
    pub const fn max_udp_datagram_bytes(&self) -> u16 {
        self.max_udp_datagram_bytes
    }

    /// Reads the admitted per-query call deadline ceiling in milliseconds.
    #[must_use]
    pub const fn call_deadline_millis(&self) -> u64 {
        self.call_deadline_millis
    }

    /// Reads the admitted exponential retry initial backoff delay in milliseconds.
    #[must_use]
    pub const fn retry_initial_backoff_millis(&self) -> u64 {
        self.retry_initial_backoff_millis
    }

    /// Reads the admitted exponential retry backoff ceiling in milliseconds.
    #[must_use]
    pub const fn retry_backoff_ceiling_millis(&self) -> u64 {
        self.retry_backoff_ceiling_millis
    }

    /// Reads the admitted maximum retry attempt count ceiling.
    #[must_use]
    pub const fn max_retry_attempts(&self) -> u8 {
        self.max_retry_attempts
    }

    /// Returns `true` when `query_form` is accepted by the underlying [`DiscoveryDeclaration`].
    #[must_use]
    pub fn accepts_query_form(&self, query_form: DiscoveryLocatorQueryForm) -> bool {
        self.member_declaration.accepts_query_form(query_form)
    }

    /// Monotonically narrows this declaration to admitted [`DhtDiscoverySettings`], refusing any
    /// widening across UDP bind scope, candidate ceiling, fan-out, concurrency, datagram ceiling,
    /// call deadline, retry backoff delays, or retry attempt count.
    pub fn narrow_for_settings(
        &self,
        settings: &DhtDiscoverySettings,
    ) -> DhtDiscoveryDeclarationReturn {
        if settings.udp_bind_scope() > self.udp_bind_scope {
            return Err(DhtDiscoveryDeclarationError::UdpBindScopeWideningRefused {
                parent_scope: self.udp_bind_scope,
                requested_scope: settings.udp_bind_scope(),
            });
        }
        let parent_limit = self.member_declaration.max_candidates_per_query();
        let requested_limit = settings.max_candidates_per_query().get();
        if requested_limit > parent_limit {
            return Err(
                DhtDiscoveryDeclarationError::CandidateLimitWideningRefused {
                    parent_limit,
                    requested_limit,
                },
            );
        }
        if settings.query_fan_out() > self.query_fan_out {
            return Err(DhtDiscoveryDeclarationError::QueryFanOutWideningRefused {
                parent_fan_out: self.query_fan_out,
                requested_fan_out: settings.query_fan_out(),
            });
        }
        if settings.max_concurrent_lookups() > self.max_concurrent_lookups {
            return Err(
                DhtDiscoveryDeclarationError::MaxConcurrentLookupsWideningRefused {
                    parent_lookups: self.max_concurrent_lookups,
                    requested_lookups: settings.max_concurrent_lookups(),
                },
            );
        }
        if settings.max_udp_datagram_bytes() > self.max_udp_datagram_bytes {
            return Err(
                DhtDiscoveryDeclarationError::MaxUdpDatagramBytesWideningRefused {
                    parent_bytes: self.max_udp_datagram_bytes,
                    requested_bytes: settings.max_udp_datagram_bytes(),
                },
            );
        }
        if settings.call_deadline_millis() > self.call_deadline_millis {
            return Err(DhtDiscoveryDeclarationError::CallDeadlineWideningRefused {
                parent_deadline_millis: self.call_deadline_millis,
                requested_deadline_millis: settings.call_deadline_millis(),
            });
        }
        if settings.retry_initial_backoff_millis() > self.retry_initial_backoff_millis {
            return Err(
                DhtDiscoveryDeclarationError::RetryInitialBackoffWideningRefused {
                    parent_millis: self.retry_initial_backoff_millis,
                    requested_millis: settings.retry_initial_backoff_millis(),
                },
            );
        }
        if settings.retry_backoff_ceiling_millis() > self.retry_backoff_ceiling_millis {
            return Err(
                DhtDiscoveryDeclarationError::RetryBackoffCeilingWideningRefused {
                    parent_millis: self.retry_backoff_ceiling_millis,
                    requested_millis: settings.retry_backoff_ceiling_millis(),
                },
            );
        }
        if settings.max_retry_attempts() > self.max_retry_attempts {
            return Err(
                DhtDiscoveryDeclarationError::MaxRetryAttemptsWideningRefused {
                    parent_attempts: self.max_retry_attempts,
                    requested_attempts: settings.max_retry_attempts(),
                },
            );
        }

        let member_declaration = build_dht_member_declaration(requested_limit)?;
        Self::try_new(DhtDiscoveryDeclarationConstructorParams {
            scope_kind: DhtDiscoveryDeclarationScopeKind::SettingsScoped,
            member_declaration,
            udp_bind_scope: settings.udp_bind_scope(),
            query_fan_out: settings.query_fan_out(),
            max_concurrent_lookups: settings.max_concurrent_lookups(),
            max_udp_datagram_bytes: settings.max_udp_datagram_bytes(),
            call_deadline_millis: settings.call_deadline_millis(),
            retry_initial_backoff_millis: settings.retry_initial_backoff_millis(),
            retry_backoff_ceiling_millis: settings.retry_backoff_ceiling_millis(),
            max_retry_attempts: settings.max_retry_attempts(),
        })
    }

    /// Verifies that a stage [`DiscoveryStagePlanParams`] includes `DiscoveryIdentifier::Dht`,
    /// selects a supported output codec, and requests `max_candidates_per_source` within this
    /// declaration's `max_candidates_per_query` ceiling.
    pub fn admits_plan_params(
        &self,
        plan_params: &DiscoveryStagePlanParams,
    ) -> DhtDiscoveryPlanAdmissionReturn {
        if !plan_params.includes_source(DiscoveryIdentifier::Dht) {
            return Err(DhtDiscoveryDeclarationError::PlanExcludesDhtSource);
        }
        let output_codec_kind = plan_params.output_codec_kind();
        if !self
            .member_declaration
            .supports_output_codec(output_codec_kind)
        {
            return Err(DhtDiscoveryDeclarationError::PlanOutputCodecUnaccepted {
                output_codec_kind,
            });
        }
        let requested_limit = plan_params.max_candidates_per_source();
        let declared_limit = self.member_declaration.max_candidates_per_query();
        if requested_limit > declared_limit {
            return Err(
                DhtDiscoveryDeclarationError::PlanCandidatesPerSourceExceedsDeclaration {
                    requested_limit,
                    declared_limit,
                },
            );
        }
        Ok(())
    }
}
