//! Parameterized form-descriptor projections, output-form derivation, and validated rule-label, port-range, and interface-target implementations for [`super`].

use std::fmt::{Display, Formatter};

use protocol_products::swarm_locators::PeerIpReachability;

use super::interface::{
    FirewallActiveConsentPolicy, FirewallConsentPolicy, FirewallConsentPolicyNarrowing,
    FirewallCrashRepetitionBehavior, FirewallCrossSlotRelation, FirewallDeclarationError,
    FirewallDerivedOutputFormReturn, FirewallFinalityMode, FirewallInputForms,
    FirewallInterfaceScope, FirewallInterfaceTarget, FirewallInterfaceTargetConstructorParams,
    FirewallInterfaceTargetKind, FirewallInterfaceTargetReturn, FirewallOperationKind,
    FirewallOutputFormDescriptor, FirewallPortRange, FirewallPortRangeConstructorParams,
    FirewallPortRangeReturn, FirewallPortSelectionMode, FirewallRuleAppliedStatus,
    FirewallRuleBaseForm, FirewallRuleFormDescriptor, FirewallRuleLabel,
    FirewallRuleLabelConstructorParams, FirewallRuleLabelReturn, FirewallStageEffectMode,
    MAX_EXPLICIT_FIREWALL_PORT_SPAN, MAX_FIREWALL_RULE_LABEL_BYTES, MIN_FIREWALL_PORT,
};

impl FirewallRuleFormDescriptor {
    /// Projects the closed [`FirewallOperationKind`] carried by `self`.
    #[must_use]
    pub const fn operation_kind(self) -> FirewallOperationKind {
        match self {
            Self::ApplyConsentedRule { .. } => FirewallOperationKind::ApplyRule,
            Self::QueryRuleState { .. } => FirewallOperationKind::QueryRule,
            Self::CompensateRule { .. } => FirewallOperationKind::CompensateRule,
            Self::FinalizeProvisionalRule { .. } => FirewallOperationKind::FinalizeRule,
        }
    }

    /// Projects the shared [`FirewallRuleBaseForm`] carried by `self`.
    #[must_use]
    pub const fn base(self) -> FirewallRuleBaseForm {
        match self {
            Self::ApplyConsentedRule { base, .. }
            | Self::QueryRuleState { base, .. }
            | Self::CompensateRule { base, .. }
            | Self::FinalizeProvisionalRule { base, .. } => base,
        }
    }

    /// Projects the widened [`FirewallConsentPolicy`] carried by `self`.
    #[must_use]
    pub const fn consent_policy(self) -> FirewallConsentPolicy {
        match self {
            Self::ApplyConsentedRule { consent_policy, .. }
            | Self::FinalizeProvisionalRule { consent_policy, .. } => {
                consent_policy.into_consent_policy()
            }
            Self::QueryRuleState { consent_policy, .. }
            | Self::CompensateRule { consent_policy, .. } => consent_policy,
        }
    }

    /// Projects the active [`FirewallActiveConsentPolicy`] carried by `self`, or `None` when disabled.
    #[must_use]
    pub const fn active_consent_policy(self) -> Option<FirewallActiveConsentPolicy> {
        match self {
            Self::ApplyConsentedRule { consent_policy, .. }
            | Self::FinalizeProvisionalRule { consent_policy, .. } => Some(consent_policy),
            Self::QueryRuleState { consent_policy, .. }
            | Self::CompensateRule { consent_policy, .. } => {
                match consent_policy.into_narrowing() {
                    FirewallConsentPolicyNarrowing::Active(active) => Some(active),
                    FirewallConsentPolicyNarrowing::Disabled => None,
                }
            }
        }
    }

    /// Reports whether `self` performs an irreversible OS host-firewall side effect.
    #[must_use]
    pub const fn performs_irreversible_effect(self) -> bool {
        self.operation_kind().performs_irreversible_effect()
    }
}

impl FirewallInputForms {
    /// Evaluates whether `(self.rule_spec, self.presence_authorization)` satisfies `relation`.
    #[must_use]
    pub const fn satisfies_cross_slot_relation(self, relation: FirewallCrossSlotRelation) -> bool {
        relation.is_satisfied_by(self.rule_spec, self.presence_authorization)
    }
}

impl FirewallStageEffectMode {
    /// Reports whether `self` performs an irreversible host firewall mutation.
    #[must_use]
    pub const fn performs_irreversible_effect(self) -> bool {
        match self {
            Self::ReadOnlyInspection => false,
            Self::IrreversibleMutation { .. } => true,
        }
    }

    /// Projects the [`FirewallFinalityMode`] for irreversible mutations, or `None` on read-only inspection.
    #[must_use]
    pub const fn finality_mode(self) -> Option<FirewallFinalityMode> {
        match self {
            Self::ReadOnlyInspection => None,
            Self::IrreversibleMutation { finality_mode } => Some(finality_mode),
        }
    }

    /// Projects the required [`FirewallCrashRepetitionBehavior`] governed by `self`.
    #[must_use]
    pub const fn crash_repetition_behavior(self) -> FirewallCrashRepetitionBehavior {
        match self {
            Self::ReadOnlyInspection => FirewallCrashRepetitionBehavior::ReadOnlySafeReplay,
            Self::IrreversibleMutation { .. } => {
                FirewallCrashRepetitionBehavior::LeaseFencedIdempotent
            }
        }
    }
}

impl FirewallOutputFormDescriptor {
    /// Projects the inherited [`FirewallRuleBaseForm`] carried by `self`.
    #[must_use]
    pub const fn base(self) -> FirewallRuleBaseForm {
        match self {
            Self::ProvisionalRuleApplied { base, .. }
            | Self::CommittedRuleActive { base, .. }
            | Self::ObservedRuleStatus { base, .. }
            | Self::CompensatedRuleRemoved { base, .. } => base,
        }
    }

    /// Projects the inherited widened [`FirewallConsentPolicy`] carried by `self`.
    #[must_use]
    pub const fn consent_policy(self) -> FirewallConsentPolicy {
        match self {
            Self::ProvisionalRuleApplied { consent_policy, .. }
            | Self::CommittedRuleActive { consent_policy, .. } => {
                consent_policy.into_consent_policy()
            }
            Self::ObservedRuleStatus { consent_policy, .. }
            | Self::CompensatedRuleRemoved { consent_policy, .. } => consent_policy,
        }
    }

    /// Projects the expected post-call [`FirewallRuleAppliedStatus`], or `None` on read-only observation.
    #[must_use]
    pub const fn expected_applied_status(self) -> Option<FirewallRuleAppliedStatus> {
        match self {
            Self::ProvisionalRuleApplied { .. } => Some(FirewallRuleAppliedStatus::Provisional),
            Self::CommittedRuleActive { .. } => Some(FirewallRuleAppliedStatus::CommittedActive),
            Self::ObservedRuleStatus { .. } => None,
            Self::CompensatedRuleRemoved { .. } => {
                Some(FirewallRuleAppliedStatus::CompensatedRemoved)
            }
        }
    }

    /// Derives the closed output form descriptor from `(rule_form, effect_mode)`, refusing mismatched operation and effect postures.
    pub const fn derive_from_rule_form(
        rule_form: FirewallRuleFormDescriptor,
        effect_mode: FirewallStageEffectMode,
    ) -> FirewallDerivedOutputFormReturn {
        match (rule_form, effect_mode) {
            (
                FirewallRuleFormDescriptor::ApplyConsentedRule {
                    base,
                    consent_policy,
                },
                FirewallStageEffectMode::IrreversibleMutation {
                    finality_mode: FirewallFinalityMode::Compensable,
                },
            ) => Ok(Self::ProvisionalRuleApplied {
                base,
                consent_policy,
            }),
            (
                FirewallRuleFormDescriptor::ApplyConsentedRule {
                    base,
                    consent_policy,
                },
                FirewallStageEffectMode::IrreversibleMutation {
                    finality_mode: FirewallFinalityMode::Resumable,
                },
            )
            | (
                FirewallRuleFormDescriptor::FinalizeProvisionalRule {
                    base,
                    consent_policy,
                },
                FirewallStageEffectMode::IrreversibleMutation {
                    finality_mode: FirewallFinalityMode::Compensable,
                },
            ) => Ok(Self::CommittedRuleActive {
                base,
                consent_policy,
            }),
            (
                FirewallRuleFormDescriptor::QueryRuleState {
                    base,
                    consent_policy,
                },
                FirewallStageEffectMode::ReadOnlyInspection,
            ) => Ok(Self::ObservedRuleStatus {
                base,
                consent_policy,
            }),
            (
                FirewallRuleFormDescriptor::CompensateRule {
                    base,
                    consent_policy,
                },
                FirewallStageEffectMode::IrreversibleMutation {
                    finality_mode:
                        FirewallFinalityMode::Compensable | FirewallFinalityMode::Resumable,
                },
            ) => Ok(Self::CompensatedRuleRemoved {
                base,
                consent_policy,
            }),
            (
                FirewallRuleFormDescriptor::ApplyConsentedRule { .. }
                | FirewallRuleFormDescriptor::CompensateRule { .. }
                | FirewallRuleFormDescriptor::FinalizeProvisionalRule { .. },
                FirewallStageEffectMode::ReadOnlyInspection,
            )
            | (
                FirewallRuleFormDescriptor::QueryRuleState { .. },
                FirewallStageEffectMode::IrreversibleMutation { .. },
            )
            | (
                FirewallRuleFormDescriptor::FinalizeProvisionalRule { .. },
                FirewallStageEffectMode::IrreversibleMutation {
                    finality_mode: FirewallFinalityMode::Resumable,
                },
            ) => Err(
                FirewallDeclarationError::IncompatibleOperationAndEffectMode {
                    operation: rule_form.operation_kind(),
                    effect_mode,
                },
            ),
        }
    }
}

impl FirewallRuleLabel {
    /// Validates and admits an owned OS-safe firewall rule identifier (`[A-Za-z0-9][A-Za-z0-9._-]*`, `1..=128` bytes).
    pub fn try_new(params: FirewallRuleLabelConstructorParams) -> FirewallRuleLabelReturn {
        if params.label.is_empty() {
            return Err(FirewallDeclarationError::EmptyRuleLabel);
        }
        if params.label.len() > MAX_FIREWALL_RULE_LABEL_BYTES {
            return Err(FirewallDeclarationError::RuleLabelExceedsMaximum {
                actual_bytes: params.label.len(),
                max_bytes: MAX_FIREWALL_RULE_LABEL_BYTES,
            });
        }
        for (byte_offset, &byte) in params.label.as_bytes().iter().enumerate() {
            let valid = if byte_offset == 0 {
                byte.is_ascii_alphanumeric()
            } else {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
            };
            if !valid {
                return Err(FirewallDeclarationError::InvalidRuleLabelSyntax {
                    offending_byte: byte,
                    byte_offset,
                });
            }
        }
        Ok(Self {
            label: params.label,
        })
    }

    /// Borrows the validated canonical rule label text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.label
    }
}

impl Display for FirewallRuleLabel {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.label)
    }
}

impl FirewallPortRange {
    /// Validates inclusive listening-port bounds (`1 <= start_port <= end_port <= 65_535`).
    pub const fn try_new(params: FirewallPortRangeConstructorParams) -> FirewallPortRangeReturn {
        if params.start_port < MIN_FIREWALL_PORT || params.end_port < MIN_FIREWALL_PORT {
            return Err(FirewallDeclarationError::ZeroFirewallPort);
        }
        if params.start_port > params.end_port {
            return Err(FirewallDeclarationError::InvertedPortRange {
                start_port: params.start_port,
                end_port: params.end_port,
            });
        }
        Ok(Self {
            start_port: params.start_port,
            end_port: params.end_port,
        })
    }

    /// Returns the inclusive lower listening port bound.
    #[must_use]
    pub const fn start_port(self) -> u16 {
        self.start_port
    }

    /// Returns the inclusive upper listening port bound.
    #[must_use]
    pub const fn end_port(self) -> u16 {
        self.end_port
    }

    /// Returns the exact inclusive count of ports in `self` (`1..=65_535`).
    #[must_use]
    pub const fn port_count(self) -> u16 {
        self.end_port
            .saturating_sub(self.start_port)
            .saturating_add(1)
    }

    /// Reports whether `port` lies inside `[self.start_port, self.end_port]`.
    #[must_use]
    pub const fn contains_port(self, port: u16) -> bool {
        port >= self.start_port && port <= self.end_port
    }

    /// Reports whether every port in `self` lies within `envelope`.
    #[must_use]
    pub const fn is_within(self, envelope: Self) -> bool {
        self.start_port >= envelope.start_port && self.end_port <= envelope.end_port
    }

    /// Validates `self` against `mode` and explicit multi-port span ceiling `max_explicit_span` (`1..=64`).
    pub const fn validate_for_selection_mode(
        self,
        mode: FirewallPortSelectionMode,
        max_explicit_span: u16,
    ) -> FirewallPortRangeReturn {
        let port_count = self.port_count();
        if max_explicit_span == 0 || max_explicit_span > MAX_EXPLICIT_FIREWALL_PORT_SPAN {
            return Err(
                FirewallDeclarationError::PortRangeCountMismatchForSelectionMode {
                    mode,
                    port_count,
                    max_explicit_span,
                },
            );
        }
        let admitted = match mode {
            FirewallPortSelectionMode::Random => true,
            FirewallPortSelectionMode::ExplicitPort => port_count == 1,
            FirewallPortSelectionMode::ExplicitRange => {
                port_count >= 2 && port_count <= max_explicit_span
            }
        };
        if admitted {
            Ok(self)
        } else {
            Err(
                FirewallDeclarationError::PortRangeCountMismatchForSelectionMode {
                    mode,
                    port_count,
                    max_explicit_span,
                },
            )
        }
    }
}

impl Display for FirewallPortRange {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}..={}", self.start_port, self.end_port)
    }
}

impl FirewallInterfaceTarget {
    /// Validates a host network interface binding target, refusing port `0_u16` and [`PeerIpReachability::Bogon`] socket endpoints.
    pub const fn try_new(
        params: FirewallInterfaceTargetConstructorParams,
    ) -> FirewallInterfaceTargetReturn {
        match params.target {
            FirewallInterfaceTargetKind::AllInterfaces
            | FirewallInterfaceTargetKind::LoopbackOnly
            | FirewallInterfaceTargetKind::LocalNetworkOnly
            | FirewallInterfaceTargetKind::GlobalUnicastOnly => Ok(Self {
                kind: params.target,
            }),
            FirewallInterfaceTargetKind::SpecificIpv4(endpoint) => {
                if endpoint.port < MIN_FIREWALL_PORT {
                    return Err(FirewallDeclarationError::ZeroFirewallPort);
                }
                match endpoint.reachability() {
                    PeerIpReachability::Bogon => {
                        Err(FirewallDeclarationError::BogonInterfaceEndpointRefused {
                            reachability: PeerIpReachability::Bogon,
                        })
                    }
                    PeerIpReachability::GlobalUnicast
                    | PeerIpReachability::PrivateOrLan
                    | PeerIpReachability::Loopback => Ok(Self {
                        kind: FirewallInterfaceTargetKind::SpecificIpv4(endpoint),
                    }),
                }
            }
            FirewallInterfaceTargetKind::SpecificIpv6(endpoint) => {
                if endpoint.port < MIN_FIREWALL_PORT {
                    return Err(FirewallDeclarationError::ZeroFirewallPort);
                }
                match endpoint.reachability() {
                    PeerIpReachability::Bogon => {
                        Err(FirewallDeclarationError::BogonInterfaceEndpointRefused {
                            reachability: PeerIpReachability::Bogon,
                        })
                    }
                    PeerIpReachability::GlobalUnicast
                    | PeerIpReachability::PrivateOrLan
                    | PeerIpReachability::Loopback => Ok(Self {
                        kind: FirewallInterfaceTargetKind::SpecificIpv6(endpoint),
                    }),
                }
            }
        }
    }

    /// Returns the validated [`FirewallInterfaceTargetKind`].
    #[must_use]
    pub const fn kind(self) -> FirewallInterfaceTargetKind {
        self.kind
    }

    /// Projects the closed [`FirewallInterfaceScope`] for `self`.
    #[must_use]
    pub const fn scope(self) -> FirewallInterfaceScope {
        match self.kind {
            FirewallInterfaceTargetKind::AllInterfaces => FirewallInterfaceScope::All,
            FirewallInterfaceTargetKind::LoopbackOnly => FirewallInterfaceScope::Loopback,
            FirewallInterfaceTargetKind::LocalNetworkOnly => FirewallInterfaceScope::LocalNetwork,
            FirewallInterfaceTargetKind::GlobalUnicastOnly => FirewallInterfaceScope::GlobalUnicast,
            FirewallInterfaceTargetKind::SpecificIpv4(_)
            | FirewallInterfaceTargetKind::SpecificIpv6(_) => {
                FirewallInterfaceScope::SpecificEndpoint
            }
        }
    }

    /// Returns the specific socket listening port when `self` targets a specific IPv4 or IPv6 endpoint, or `None` on scope-wide targets.
    #[must_use]
    pub const fn specific_port(self) -> Option<u16> {
        match self.kind {
            FirewallInterfaceTargetKind::AllInterfaces
            | FirewallInterfaceTargetKind::LoopbackOnly
            | FirewallInterfaceTargetKind::LocalNetworkOnly
            | FirewallInterfaceTargetKind::GlobalUnicastOnly => None,
            FirewallInterfaceTargetKind::SpecificIpv4(endpoint) => Some(endpoint.port),
            FirewallInterfaceTargetKind::SpecificIpv6(endpoint) => Some(endpoint.port),
        }
    }
}
