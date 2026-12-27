//! Static `FirewallMemberDeclaration` for `FirewallIdentifier::Linux` (compensable and resumable finality modes, mandatory single-use presence relation, and pre-effect refusal posture) over [`crate::settings`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::swarm_locators`], and [`firewall_port::declaration`].
//!
//! This declaration folder depends on [`crate::settings`] and the shared wrapper, protocol-product, and firewall-port declaration modules with zero process-boundary or OS-handle dependencies. It constructs the static `FirewallMemberDeclaration` for `FirewallIdentifier::Linux` (`"linux"`) strictly from an explicitly supplied `LinuxFirewallSettings` value (with zero production defaults and zero infallible constructors over fallible validation), enumerates the exact admitted Linux `FirewallRuleFormDescriptor` set under the configured consent policy, privilege scope, port-mapping policy, and explicit port-span ceiling, binds all eight `FIREWALL_OUTPUT_INHERITANCE_RULES` with `0` inner family selections, and enforces pre-fold and runtime rule-form, cross-slot presence, port-envelope, and output-form checks consumed by `adapter-firewall-linux/error`, `adapter-firewall-linux/adapter`, and composition roots.
//!
//! Requirements:
//! - `SI-19`
//! - `ST-06`
//!
//! Architectural surface and owned types:
//! - Fixed Linux member-declaration posture constants:
//!   - `LINUX_FIREWALL_IDENTIFIER` (`FirewallIdentifier::Linux` from [`firewall_port::declaration`], canonical spelling `"linux"`).
//!   - `LINUX_FIREWALL_SUPPORTED_FINALITY_MODES` (`[FirewallFinalityMode::Compensable, FirewallFinalityMode::Resumable]`, admitting both provisional compensable host firewall rules with wired finalizers and idempotently resumable rules across daemon restarts while excluding `terminal` by construction).
//!   - `LINUX_FIREWALL_SUPPORTED_CRASH_REPETITIONS` (`[FirewallCrashRepetitionBehavior::LeaseFencedIdempotent, FirewallCrashRepetitionBehavior::ReadOnlySafeReplay]`, covering lease-fenced replay on mutating `nftables`/`ufw` operations and safe replay on read-only rule queries).
//!   - `LINUX_FIREWALL_REFUSAL_POSTURE` (`FirewallRefusalPosture::PreEffectRefusalOnly`, chosen because `FirewallMemberDeclaration::try_new` restricts `RefusalMayFollowProvisionalEffect` strictly to `{Compensable}` finality and runtime Linux consent or policy refusals occur before host firewall mutation enters custody).
//!   - `LINUX_FIREWALL_REQUIRED_CROSS_SLOT_RELATIONS` (`[FirewallCrossSlotRelation::MutationRequiresSingleUsePresenceAndQueryForbidsPresence]`, enforcing single-use `FirewallPresenceNonce` authorization over [`boundary_wrappers::single_use_wrapper`] on every mutating rule operation and forbidding extraneous presence material on read-only queries).
//!   - `LINUX_FIREWALL_ACCEPTED_PRESENCE_FORMS` (`FirewallPresenceSlotFormDescriptor::ALL`: `[AbsentForReadOnlyQuery, SingleUsePresenceNonce32, SingleUsePresenceNonce64]`, matching both `32`-byte and `64`-byte single-use `PresenceConfirmationNonce` forms and read-only absence).
//!   - `LINUX_FIREWALL_INNER_FAMILY_SELECTION_COUNT` (`0_usize`, declaring zero fixed inner family selections in the fold graph).
//! - Validated owned declaration wrapper `LinuxFirewallDeclaration` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), holding private `settings: LinuxFirewallSettings` from [`crate::settings`] and private `member_declaration: FirewallMemberDeclaration` from [`firewall_port::declaration`]:
//!   - Constructed exclusively via fallible `LinuxFirewallDeclaration::try_new(params: LinuxFirewallDeclarationConstructorParams) -> LinuxFirewallDeclarationReturn` (`Result<LinuxFirewallDeclaration, LinuxFirewallDeclarationError>`, where `LinuxFirewallDeclarationConstructorParams { pub settings: LinuxFirewallSettings }`), with zero `Default` implementation and zero infallible constructor.
//!   - Exposes total accessors: `const fn identifier(&self) -> FirewallIdentifier` (`FirewallIdentifier::Linux`), `const fn settings(&self) -> &LinuxFirewallSettings`, `const fn member_declaration(&self) -> &FirewallMemberDeclaration`, consuming `fn into_member_declaration(self) -> FirewallMemberDeclaration`, `const fn backend(&self) -> LinuxFirewallBackend`, `const fn refusal_posture(&self) -> FirewallRefusalPosture`, `const fn inner_family_selection_count(&self) -> usize` (`0`), and `const fn output_inheritance_rules(&self) -> &'static [FirewallOutputInheritanceRule]` (`&FIREWALL_OUTPUT_INHERITANCE_RULES`).
//!   - Exposes declaration admission and output-form helpers over [`firewall_port::declaration`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], and [`protocol_products::swarm_locators`]:
//!     - `admits_input_forms(&self, input_forms: FirewallInputForms) -> LinuxFirewallInputFormsAdmissionReturn` (`Result<(), LinuxFirewallDeclarationError>`) verifying `input_forms.rule_spec` membership in `accepted_rule_forms`, `input_forms.presence_authorization` membership in `accepted_presence_forms`, and `FirewallCrossSlotRelation::MutationRequiresSingleUsePresenceAndQueryForbidsPresence`.
//!     - `admits_rule_spec(&self, rule_spec: &FirewallRuleSpec) -> LinuxFirewallRuleSpecAdmissionReturn` (`Result<(), LinuxFirewallDeclarationError>`) verifying `rule_spec.rule_form()` admission, `rule_spec.port_range()` containment within `self.settings.admitted_port_envelope()`, and `FirewallPortRange::validate_for_selection_mode` against `self.settings.max_explicit_range_ports()`.
//!     - `derive_output_form(&self, rule_form: FirewallRuleFormDescriptor, effect_mode: FirewallStageEffectMode) -> LinuxFirewallDerivedOutputFormReturn` (`Result<FirewallOutputFormDescriptor, LinuxFirewallDeclarationError>`) gating `rule_form` against `accepted_rule_forms` ahead of `FirewallOutputFormDescriptor::derive_from_rule_form`.
//! - Standalone four-slot declaration entrypoint:
//!   - `LinuxFirewallDeclarationDeps {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, fieldless because static declaration performs zero process-boundary or inner-family calls), `LinuxFirewallDeclarationParams {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`), `LinuxFirewallDeclarationPayload { pub settings: LinuxFirewallSettings }` (`Clone`, `Debug`, `PartialEq`, `Eq`), `LinuxFirewallDeclarationFn = fn(&LinuxFirewallDeclarationDeps, LinuxFirewallDeclarationParams, LinuxFirewallDeclarationPayload) -> LinuxFirewallDeclarationReturn`, and `declare_linux_firewall_member(deps: &LinuxFirewallDeclarationDeps, params: LinuxFirewallDeclarationParams, payload: LinuxFirewallDeclarationPayload) -> LinuxFirewallDeclarationReturn` delegating to `LinuxFirewallDeclaration::try_new`.
//! - Uniquely owned thread-safe error `LinuxFirewallDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero secret or nonce bytes):
//!   - Upstream callee variant delegating `std::error::Error::source` to `Some(inner)`: `FirewallDeclaration(FirewallDeclarationError)` from [`firewall_port::declaration`].
//!   - Local declaration-admission variants returning `None` from `std::error::Error::source`: `RuleFormNotAccepted { operation: FirewallOperationKind, platform: FirewallIdentifier }`, `PresenceSlotFormNotAccepted { operation: FirewallOperationKind, presence_form: FirewallPresenceSlotFormDescriptor }`, and `PortRangeOutsideAdmittedEnvelope { requested: FirewallPortRange, admitted_envelope: FirewallPortRange }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`, standard `<Type>Overrides` and `build_<type>` builders for `LinuxFirewallDeclarationConstructorParams`, `LinuxFirewallDeclarationDeps`, `LinuxFirewallDeclarationParams`, `LinuxFirewallDeclarationPayload`, and `LinuxFirewallDeclaration`, sourcing documented test defaults from `build_linux_firewall_settings` in [`crate::settings`].
//!
//! Branches (`LinuxFirewallDeclaration::try_new` and `declare_linux_firewall_member`):
//! - `BRANCH-DECLARATION-ACTIVE-CONSENT-FULL-MODES`: Condition: `settings.consent_policy().into_narrowing()` yields `FirewallConsentPolicyNarrowing::Active(active_consent)` (`Prompt` or `PreConsented`) and `settings.max_explicit_range_ports() >= 2`.
//!   Decision: enumerates `FirewallRuleBaseForm` over `FirewallIdentifier::Linux`, `FirewallTransportProtocol::ALL` (`3`), `FirewallPortSelectionMode::ALL` (`3`: `Random`, `ExplicitPort`, `ExplicitRange`), `FirewallInterfaceScope::ALL` (`5`), `PrincipalIdFormDescriptor::ALL` (`2` from [`protocol_products::deployment_identity`]), `settings.port_mapping_policy()`, and `settings.privilege_scope()`, populates `ApplyConsentedRule`, `QueryRuleState`, `CompensateRule`, and `FinalizeProvisionalRule` (`360` rule forms) together with `LINUX_FIREWALL_ACCEPTED_PRESENCE_FORMS`, `LINUX_FIREWALL_REQUIRED_CROSS_SLOT_RELATIONS`, `LINUX_FIREWALL_SUPPORTED_FINALITY_MODES`, `LINUX_FIREWALL_SUPPORTED_CRASH_REPETITIONS`, and `LINUX_FIREWALL_REFUSAL_POSTURE`, and delegates validation to `FirewallMemberDeclaration::try_new`. Dependency: `FirewallConsentPolicy::into_narrowing` and `FirewallMemberDeclaration::try_new` from [`firewall_port::declaration`].
//!   Outcome: returns `Ok(LinuxFirewallDeclaration)` holding `settings` and the validated `FirewallMemberDeclaration`.
//! - `BRANCH-DECLARATION-ACTIVE-CONSENT-SINGLE-PORT-CAP`: Condition: `settings.consent_policy().into_narrowing()` yields `FirewallConsentPolicyNarrowing::Active(active_consent)` and `settings.max_explicit_range_ports() == 1`.
//!   Decision: omits `FirewallPortSelectionMode::ExplicitRange` because an explicit range requires at least `2` contiguous ports under `FirewallPortRange::validate_for_selection_mode`, enumerates `ApplyConsentedRule`, `QueryRuleState`, `CompensateRule`, and `FinalizeProvisionalRule` across `Random` and `ExplicitPort` (`240` rule forms), and delegates validation to `FirewallMemberDeclaration::try_new`. Dependency: `FirewallConsentPolicy::into_narrowing` and `FirewallMemberDeclaration::try_new` from [`firewall_port::declaration`].
//!   Outcome: returns `Ok(LinuxFirewallDeclaration)` holding `settings` and the validated `FirewallMemberDeclaration`.
//! - `BRANCH-DECLARATION-DISABLED-CONSENT`: Condition: `settings.consent_policy().into_narrowing()` yields `FirewallConsentPolicyNarrowing::Disabled`.
//!   Decision: excludes `ApplyConsentedRule` and `FinalizeProvisionalRule` so unconsented host firewall installation and finalization are unrepresentable (`SI-19`), emits `QueryRuleState` and `CompensateRule` over the admitted port-selection modes (`180` forms when `max_explicit_range_ports >= 2`, `120` forms when `max_explicit_range_ports == 1`) so existing rules remain inspectable and compensable, and delegates validation to `FirewallMemberDeclaration::try_new`. Dependency: `FirewallConsentPolicy::into_narrowing` and `FirewallMemberDeclaration::try_new` from [`firewall_port::declaration`].
//!   Outcome: returns `Ok(LinuxFirewallDeclaration)` holding `settings` and the validated `FirewallMemberDeclaration`.
//! - `BRANCH-DECLARATION-UPSTREAM-REFUSAL`: Condition: `FirewallMemberDeclaration::try_new` refuses the assembled `FirewallMemberDeclarationConstructorParams`.
//!   Decision: propagates the upstream `FirewallDeclarationError` unchanged without panicking or masking the refusal. Dependency: `FirewallMemberDeclaration::try_new` from [`firewall_port::declaration`].
//!   Outcome: returns `Err(LinuxFirewallDeclarationError::FirewallDeclaration(error))`.
//!
//! Branches (`LinuxFirewallDeclaration` accessors `identifier`, `settings`, `member_declaration`, `into_member_declaration`, `backend`, `refusal_posture`, `inner_family_selection_count`, and `output_inheritance_rules`):
//! - `BRANCH-DECLARATION-ACCESSORS`: Condition: a validated `LinuxFirewallDeclaration` is queried via any getter or consumed via `into_member_declaration`.
//!   Decision: projects `LINUX_FIREWALL_IDENTIFIER` (`FirewallIdentifier::Linux`), borrows `&self.settings` or `&self.member_declaration`, moves out `self.member_declaration`, delegates `backend` to `LinuxFirewallSettings::backend`, and returns `LINUX_FIREWALL_REFUSAL_POSTURE`, `LINUX_FIREWALL_INNER_FAMILY_SELECTION_COUNT` (`0`), and `&FIREWALL_OUTPUT_INHERITANCE_RULES`. Dependency: `LinuxFirewallSettings::backend` from [`crate::settings`] and `FirewallMemberDeclaration::output_inheritance_rules` from [`firewall_port::declaration`].
//!   Outcome: returns the exact projected identifier, settings reference, member declaration, backend, refusal posture, inner-selection count, or static inheritance-rule slice.
//!
//! Branches (`LinuxFirewallDeclaration::admits_input_forms`):
//! - `BRANCH-ADMIT-INPUT-FORMS-RULE-REFUSED`: Condition: `!self.member_declaration.accepted_rule_forms().contains(&input_forms.rule_spec)`.
//!   Decision: refuses rule forms targeting another platform, an unconfigured policy/scope, disabled-consent mutations, or excluded `ExplicitRange` mode ahead of presence checks. Dependency: `FirewallMemberDeclaration::accepted_rule_forms`, `FirewallRuleFormDescriptor::operation_kind`, and `FirewallRuleFormDescriptor::base` from [`firewall_port::declaration`].
//!   Outcome: returns `Err(LinuxFirewallDeclarationError::RuleFormNotAccepted { operation: input_forms.rule_spec.operation_kind(), platform: input_forms.rule_spec.base().platform })`.
//! - `BRANCH-ADMIT-INPUT-FORMS-PRESENCE-REFUSED`: Condition: `input_forms.rule_spec` is accepted and either `!self.member_declaration.accepted_presence_forms().contains(&input_forms.presence_authorization)` or `!input_forms.satisfies_cross_slot_relation(FirewallCrossSlotRelation::MutationRequiresSingleUsePresenceAndQueryForbidsPresence)`.
//!   Decision: enforces the mandatory cross-slot presence relation forbidding mutating calls without a single-use presence nonce and forbidding read-only queries with an extraneous presence nonce (`SI-19`). Dependency: `FirewallMemberDeclaration::accepted_presence_forms` and `FirewallInputForms::satisfies_cross_slot_relation` from [`firewall_port::declaration`].
//!   Outcome: returns `Err(LinuxFirewallDeclarationError::PresenceSlotFormNotAccepted { operation: input_forms.rule_spec.operation_kind(), presence_form: input_forms.presence_authorization })`.
//! - `BRANCH-ADMIT-INPUT-FORMS-VALID`: Condition: `input_forms.rule_spec` and `input_forms.presence_authorization` are both accepted and satisfy `MutationRequiresSingleUsePresenceAndQueryForbidsPresence`.
//!   Decision: admits the input-form pair for `FirewallIdentifier::Linux`. Dependency: `FirewallMemberDeclaration::accepted_rule_forms`, `FirewallMemberDeclaration::accepted_presence_forms`, and `FirewallInputForms::satisfies_cross_slot_relation` from [`firewall_port::declaration`].
//!   Outcome: returns `Ok(())`.
//!
//! Branches (`LinuxFirewallDeclaration::admits_rule_spec`):
//! - `BRANCH-ADMIT-RULE-SPEC-FORM-REFUSED`: Condition: `!self.member_declaration.accepted_rule_forms().contains(&rule_spec.rule_form())`.
//!   Decision: refuses rule specifications whose form descriptor is outside this Linux declaration's admitted set. Dependency: `FirewallMemberDeclaration::accepted_rule_forms` and `FirewallRuleSpec::rule_form` from [`firewall_port::declaration`].
//!   Outcome: returns `Err(LinuxFirewallDeclarationError::RuleFormNotAccepted { operation: rule_spec.rule_form().operation_kind(), platform: rule_spec.rule_form().base().platform })`.
//! - `BRANCH-ADMIT-RULE-SPEC-ENVELOPE-REFUSED`: Condition: `rule_spec.rule_form()` is accepted and `!rule_spec.port_range().is_within(self.settings.admitted_port_envelope())`.
//!   Decision: enforces the configured listening port-range envelope (`ST-06`) before host firewall rule mutation. Dependency: `FirewallRuleSpec::port_range` and `FirewallPortRange::is_within` from [`firewall_port::declaration`] and `LinuxFirewallSettings::admitted_port_envelope` from [`crate::settings`].
//!   Outcome: returns `Err(LinuxFirewallDeclarationError::PortRangeOutsideAdmittedEnvelope { requested: rule_spec.port_range(), admitted_envelope: self.settings.admitted_port_envelope() })`.
//! - `BRANCH-ADMIT-RULE-SPEC-SPAN-REFUSED`: Condition: `rule_spec.rule_form()` and `admitted_port_envelope` hold and `rule_spec.port_range().validate_for_selection_mode(rule_spec.rule_form().base().port_selection_mode, self.settings.max_explicit_range_ports())` fails.
//!   Decision: enforces the configured `max_explicit_range_ports` ceiling (`ST-06`) and preserves the upstream `FirewallDeclarationError` unchanged. Dependency: `FirewallPortRange::validate_for_selection_mode` from [`firewall_port::declaration`] and `LinuxFirewallSettings::max_explicit_range_ports` from [`crate::settings`].
//!   Outcome: returns `Err(LinuxFirewallDeclarationError::FirewallDeclaration(error))`.
//! - `BRANCH-ADMIT-RULE-SPEC-VALID`: Condition: `rule_spec.rule_form()`, `admitted_port_envelope`, and `max_explicit_range_ports` validation all hold.
//!   Decision: admits `rule_spec` under this Linux declaration. Dependency: `FirewallMemberDeclaration::accepted_rule_forms`, `FirewallPortRange::is_within`, and `FirewallPortRange::validate_for_selection_mode` from [`firewall_port::declaration`].
//!   Outcome: returns `Ok(())`.
//!
//! Branches (`LinuxFirewallDeclaration::derive_output_form`):
//! - `BRANCH-DERIVE-OUTPUT-FORM-UNACCEPTED-RULE`: Condition: `!self.member_declaration.accepted_rule_forms().contains(&rule_form)`.
//!   Decision: refuses deriving an output form for a `rule_form` outside this Linux declaration's admitted set. Dependency: `FirewallMemberDeclaration::accepted_rule_forms` from [`firewall_port::declaration`].
//!   Outcome: returns `Err(LinuxFirewallDeclarationError::RuleFormNotAccepted { operation: rule_form.operation_kind(), platform: rule_form.base().platform })`.
//! - `BRANCH-DERIVE-OUTPUT-FORM-INCOMPATIBLE-EFFECT`: Condition: `rule_form` is accepted and `FirewallOutputFormDescriptor::derive_from_rule_form(rule_form, effect_mode)` fails.
//!   Decision: delegates output-form inheritance and effect-mode validation to `FirewallOutputFormDescriptor::derive_from_rule_form` and surfaces `FirewallDeclarationError` unchanged. Dependency: `FirewallOutputFormDescriptor::derive_from_rule_form` from [`firewall_port::declaration`].
//!   Outcome: returns `Err(LinuxFirewallDeclarationError::FirewallDeclaration(error))`.
//! - `BRANCH-DERIVE-OUTPUT-FORM-VALID`: Condition: `rule_form` is accepted and `FirewallOutputFormDescriptor::derive_from_rule_form(rule_form, effect_mode)` succeeds.
//!   Decision: returns the inherited `FirewallOutputFormDescriptor` (`ProvisionalRuleApplied`, `CommittedRuleActive`, `ObservedRuleStatus`, or `CompensatedRuleRemoved`). Dependency: `FirewallOutputFormDescriptor::derive_from_rule_form` from [`firewall_port::declaration`].
//!   Outcome: returns `Ok(FirewallOutputFormDescriptor)`.
//!
//! Branches (`LinuxFirewallDeclarationError::fmt` and `LinuxFirewallDeclarationError::source`):
//! - `BRANCH-ERROR-DISPLAY-SECRET-FREE`: Condition: any `LinuxFirewallDeclarationError` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` formats diagnostic text strictly from closed-set `name()` spellings, non-secret `FirewallPortRange` `Display` bounds, and upstream secret-free `FirewallDeclarationError::fmt` without reading raw secret or nonce bytes. Dependency: `FirewallOperationKind::name`, `FirewallIdentifier::name`, `FirewallPresenceSlotFormDescriptor::name`, `FirewallPortRange::fmt`, `FirewallDeclarationError::fmt` from [`firewall_port::declaration`], and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-SOURCE-DELEGATE`: Condition: `self` is `LinuxFirewallDeclarationError::FirewallDeclaration(inner)` queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` exposes the wrapped `FirewallDeclarationError` reference intact. Dependency: none.
//!   Outcome: returns `Some(inner)`.
//! - `BRANCH-ERROR-SOURCE-NONE`: Condition: `self` is any local `LinuxFirewallDeclarationError` variant (`RuleFormNotAccepted`, `PresenceSlotFormNotAccepted`, or `PortRangeOutsideAdmittedEnvelope`) queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` reports zero lower error source. Dependency: none.
//!   Outcome: returns `None`.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_admission;

pub use interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;

use firewall_port::declaration::{
    FirewallConsentPolicy, FirewallConsentPolicyNarrowing, FirewallCrossSlotRelation,
    FirewallIdentifier, FirewallInputForms, FirewallInterfaceScope, FirewallMemberDeclaration,
    FirewallMemberDeclarationConstructorParams, FirewallOutputFormDescriptor,
    FirewallOutputInheritanceRule, FirewallPortSelectionMode, FirewallRefusalPosture,
    FirewallRuleBaseForm, FirewallRuleFormDescriptor, FirewallRuleSpec, FirewallStageEffectMode,
    FirewallTransportProtocol,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::settings::{LinuxFirewallBackend, LinuxFirewallSettings};

impl LinuxFirewallDeclaration {
    /// Constructs the validated static [`FirewallMemberDeclaration`] for [`FirewallIdentifier::Linux`] strictly from explicitly supplied [`LinuxFirewallSettings`].
    pub fn try_new(
        params: LinuxFirewallDeclarationConstructorParams,
    ) -> LinuxFirewallDeclarationReturn {
        let port_selection_modes: &[FirewallPortSelectionMode] =
            if params.settings.max_explicit_range_ports() >= 2 {
                &FirewallPortSelectionMode::ALL
            } else {
                &[
                    FirewallPortSelectionMode::Random,
                    FirewallPortSelectionMode::ExplicitPort,
                ]
            };

        let mut accepted_rule_forms = BTreeSet::new();
        let consent_narrowing = params.settings.consent_policy().into_narrowing();

        for protocol in FirewallTransportProtocol::ALL {
            for &port_selection_mode in port_selection_modes {
                for interface_scope in FirewallInterfaceScope::ALL {
                    for principal_form in PrincipalIdFormDescriptor::ALL {
                        let base = FirewallRuleBaseForm {
                            platform: LINUX_FIREWALL_IDENTIFIER,
                            protocol,
                            port_selection_mode,
                            interface_scope,
                            port_mapping: params.settings.port_mapping_policy(),
                            privilege_scope: params.settings.privilege_scope(),
                            principal_form,
                        };
                        match consent_narrowing {
                            FirewallConsentPolicyNarrowing::Active(active_consent) => {
                                let _ = accepted_rule_forms.insert(
                                    FirewallRuleFormDescriptor::ApplyConsentedRule {
                                        base,
                                        consent_policy: active_consent,
                                    },
                                );
                                let _ = accepted_rule_forms.insert(
                                    FirewallRuleFormDescriptor::QueryRuleState {
                                        base,
                                        consent_policy: active_consent.into_consent_policy(),
                                    },
                                );
                                let _ = accepted_rule_forms.insert(
                                    FirewallRuleFormDescriptor::CompensateRule {
                                        base,
                                        consent_policy: active_consent.into_consent_policy(),
                                    },
                                );
                                let _ = accepted_rule_forms.insert(
                                    FirewallRuleFormDescriptor::FinalizeProvisionalRule {
                                        base,
                                        consent_policy: active_consent,
                                    },
                                );
                            }
                            FirewallConsentPolicyNarrowing::Disabled => {
                                let _ = accepted_rule_forms.insert(
                                    FirewallRuleFormDescriptor::QueryRuleState {
                                        base,
                                        consent_policy: FirewallConsentPolicy::Disabled,
                                    },
                                );
                                let _ = accepted_rule_forms.insert(
                                    FirewallRuleFormDescriptor::CompensateRule {
                                        base,
                                        consent_policy: FirewallConsentPolicy::Disabled,
                                    },
                                );
                            }
                        }
                    }
                }
            }
        }

        let member_declaration =
            FirewallMemberDeclaration::try_new(FirewallMemberDeclarationConstructorParams {
                identifier: LINUX_FIREWALL_IDENTIFIER,
                accepted_rule_forms,
                accepted_presence_forms: BTreeSet::from(LINUX_FIREWALL_ACCEPTED_PRESENCE_FORMS),
                required_cross_slot_relations: BTreeSet::from(
                    LINUX_FIREWALL_REQUIRED_CROSS_SLOT_RELATIONS,
                ),
                admitted_port_envelope: params.settings.admitted_port_envelope(),
                max_explicit_range_ports: params.settings.max_explicit_range_ports(),
                supported_finality_modes: BTreeSet::from(LINUX_FIREWALL_SUPPORTED_FINALITY_MODES),
                supported_crash_repetitions: BTreeSet::from(
                    LINUX_FIREWALL_SUPPORTED_CRASH_REPETITIONS,
                ),
                refusal_posture: LINUX_FIREWALL_REFUSAL_POSTURE,
            })
            .map_err(LinuxFirewallDeclarationError::FirewallDeclaration)?;

        Ok(Self {
            settings: params.settings,
            member_declaration,
        })
    }

    /// Returns the fixed host firewall member identifier ([`FirewallIdentifier::Linux`]).
    #[must_use]
    pub const fn identifier(&self) -> FirewallIdentifier {
        LINUX_FIREWALL_IDENTIFIER
    }

    /// Borrows the validated [`LinuxFirewallSettings`] backing this declaration.
    #[must_use]
    pub const fn settings(&self) -> &LinuxFirewallSettings {
        &self.settings
    }

    /// Borrows the validated upstream [`FirewallMemberDeclaration`].
    #[must_use]
    pub const fn member_declaration(&self) -> &FirewallMemberDeclaration {
        &self.member_declaration
    }

    /// Consumes this wrapper and returns the owned [`FirewallMemberDeclaration`].
    #[must_use]
    pub fn into_member_declaration(self) -> FirewallMemberDeclaration {
        self.member_declaration
    }

    /// Returns the configured Linux host firewall backend (`nftables` or `ufw`).
    #[must_use]
    pub const fn backend(&self) -> LinuxFirewallBackend {
        self.settings.backend()
    }

    /// Returns the static Linux post-admission refusal posture ([`LINUX_FIREWALL_REFUSAL_POSTURE`]).
    #[must_use]
    pub const fn refusal_posture(&self) -> FirewallRefusalPosture {
        LINUX_FIREWALL_REFUSAL_POSTURE
    }

    /// Returns the declared inner family selection count (`0`).
    #[must_use]
    pub const fn inner_family_selection_count(&self) -> usize {
        LINUX_FIREWALL_INNER_FAMILY_SELECTION_COUNT
    }

    /// Returns the static slice of all eight [`FirewallOutputInheritanceRule`] bindings.
    #[must_use]
    pub const fn output_inheritance_rules(&self) -> &'static [FirewallOutputInheritanceRule] {
        self.member_declaration.output_inheritance_rules()
    }

    /// Verifies that `input_forms` satisfies accepted Linux rule forms, accepted presence forms, and the mandatory cross-slot presence relation (`SI-19`).
    pub fn admits_input_forms(
        &self,
        input_forms: FirewallInputForms,
    ) -> LinuxFirewallInputFormsAdmissionReturn {
        if !self
            .member_declaration
            .accepted_rule_forms()
            .contains(&input_forms.rule_spec)
        {
            return Err(LinuxFirewallDeclarationError::RuleFormNotAccepted {
                operation: input_forms.rule_spec.operation_kind(),
                platform: input_forms.rule_spec.base().platform,
            });
        }
        if !self
            .member_declaration
            .accepted_presence_forms()
            .contains(&input_forms.presence_authorization)
            || !input_forms.satisfies_cross_slot_relation(
                FirewallCrossSlotRelation::MutationRequiresSingleUsePresenceAndQueryForbidsPresence,
            )
        {
            return Err(LinuxFirewallDeclarationError::PresenceSlotFormNotAccepted {
                operation: input_forms.rule_spec.operation_kind(),
                presence_form: input_forms.presence_authorization,
            });
        }
        Ok(())
    }

    /// Verifies that `rule_spec` satisfies accepted Linux rule forms, the configured listening port envelope, and the explicit port-span ceiling (`ST-06`).
    pub fn admits_rule_spec(
        &self,
        rule_spec: &FirewallRuleSpec,
    ) -> LinuxFirewallRuleSpecAdmissionReturn {
        let rule_form = rule_spec.rule_form();
        if !self
            .member_declaration
            .accepted_rule_forms()
            .contains(&rule_form)
        {
            return Err(LinuxFirewallDeclarationError::RuleFormNotAccepted {
                operation: rule_form.operation_kind(),
                platform: rule_form.base().platform,
            });
        }
        let requested_range = rule_spec.port_range();
        let admitted_envelope = self.settings.admitted_port_envelope();
        if !requested_range.is_within(admitted_envelope) {
            return Err(
                LinuxFirewallDeclarationError::PortRangeOutsideAdmittedEnvelope {
                    requested: requested_range,
                    admitted_envelope,
                },
            );
        }
        let _ = requested_range
            .validate_for_selection_mode(
                rule_form.base().port_selection_mode,
                self.settings.max_explicit_range_ports(),
            )
            .map_err(LinuxFirewallDeclarationError::FirewallDeclaration)?;
        Ok(())
    }

    /// Gates `rule_form` against this Linux declaration's accepted rule forms and derives its inherited [`FirewallOutputFormDescriptor`].
    pub fn derive_output_form(
        &self,
        rule_form: FirewallRuleFormDescriptor,
        effect_mode: FirewallStageEffectMode,
    ) -> LinuxFirewallDerivedOutputFormReturn {
        if !self
            .member_declaration
            .accepted_rule_forms()
            .contains(&rule_form)
        {
            return Err(LinuxFirewallDeclarationError::RuleFormNotAccepted {
                operation: rule_form.operation_kind(),
                platform: rule_form.base().platform,
            });
        }
        FirewallOutputFormDescriptor::derive_from_rule_form(rule_form, effect_mode)
            .map_err(LinuxFirewallDeclarationError::FirewallDeclaration)
    }
}

/// Standalone four-slot declaration entrypoint constructing [`LinuxFirewallDeclaration`] from validated [`LinuxFirewallSettings`].
///
/// # Examples
///
/// ```
/// // Covers: SI-19, ST-06, BRANCH-DECLARATION-ACTIVE-CONSENT-FULL-MODES
/// // Contract: declare_linux_firewall_member constructs a validated LinuxFirewallDeclaration through the four-slot signature.
/// // Arrange: fieldless deps/params and payload holding default_settings().
/// // Act: call declare_linux_firewall_member(&deps, params, payload).
/// // Assert: returns Ok(declaration) targeting FirewallIdentifier::Linux.
/// use adapter_firewall_linux::declaration::{
///     LinuxFirewallDeclarationDeps, LinuxFirewallDeclarationError, LinuxFirewallDeclarationFn,
///     LinuxFirewallDeclarationParams, LinuxFirewallDeclarationPayload,
///     declare_linux_firewall_member,
/// };
/// use adapter_firewall_linux::settings::LinuxFirewallSettings;
/// use firewall_port::declaration::FirewallIdentifier;
///
/// // Arrange
/// let deps = LinuxFirewallDeclarationDeps {};
/// let params = LinuxFirewallDeclarationParams {};
/// let payload = LinuxFirewallDeclarationPayload {
///     settings: LinuxFirewallSettings::default_settings(),
/// };
/// let entrypoint: LinuxFirewallDeclarationFn = declare_linux_firewall_member;
///
/// // Act
/// let declaration = entrypoint(&deps, params, payload)?;
///
/// // Assert
/// assert_eq!(declaration.identifier(), FirewallIdentifier::Linux);
/// # Ok::<(), LinuxFirewallDeclarationError>(())
/// ```
pub fn declare_linux_firewall_member(
    _deps: &LinuxFirewallDeclarationDeps,
    _params: LinuxFirewallDeclarationParams,
    payload: LinuxFirewallDeclarationPayload,
) -> LinuxFirewallDeclarationReturn {
    LinuxFirewallDeclaration::try_new(LinuxFirewallDeclarationConstructorParams {
        settings: payload.settings,
    })
}

impl fmt::Display for LinuxFirewallDeclarationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FirewallDeclaration(inner) => {
                write!(f, "linux firewall member declaration refusal: {inner}")
            }
            Self::RuleFormNotAccepted {
                operation,
                platform,
            } => write!(
                f,
                "linux firewall declaration does not accept rule form for operation {} on platform {}",
                operation.name(),
                platform.name()
            ),
            Self::PresenceSlotFormNotAccepted {
                operation,
                presence_form,
            } => write!(
                f,
                "linux firewall declaration refuses presence slot form {} for operation {}",
                presence_form.name(),
                operation.name()
            ),
            Self::PortRangeOutsideAdmittedEnvelope {
                requested,
                admitted_envelope,
            } => write!(
                f,
                "linux firewall rule port range {requested} lies outside admitted envelope {admitted_envelope}"
            ),
        }
    }
}

impl Error for LinuxFirewallDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::FirewallDeclaration(inner) => Some(inner),
            Self::RuleFormNotAccepted { .. }
            | Self::PresenceSlotFormNotAccepted { .. }
            | Self::PortRangeOutsideAdmittedEnvelope { .. } => None,
        }
    }
}
