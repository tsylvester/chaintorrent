//! Closed root-form slot metadata and secret-free [`Display`], [`Error`], and member projection for [`super`].

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};

use crate::declaration::{
    RedirectBackupPolicy, RedirectBackupSnapshotForm, RedirectConsentSlotForm, RedirectIdentifier,
    RedirectPresentRootForm, RedirectScope, RedirectScopeForm, RedirectScopedBindingForm,
    RedirectTargetBindingKind,
};

use super::interface::{RedirectCompositionRefusal, RedirectRootFormSlot};

impl RedirectRootFormSlot {
    /// Complete ordered list of all closed root descriptor slots in strictly ascending derived `Ord` and nonzero `u8` `tag` order.
    pub const ALL: [Self; 2] = [Self::AppliedConfig, Self::TargetDirectory];

    /// Returns this slot's canonical static spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AppliedConfig => "applied_config",
            Self::TargetDirectory => "target_directory",
        }
    }

    /// Returns this slot's nonzero `u8` framing tag (`1_u8`, `2_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::AppliedConfig => 1_u8,
            Self::TargetDirectory => 2_u8,
        }
    }
}

impl RedirectCompositionRefusal {
    /// Returns the refusing [`RedirectIdentifier`] carried by this composition refusal.
    #[must_use]
    pub const fn member(&self) -> RedirectIdentifier {
        match self {
            Self::FinalityModeMismatch { member, .. }
            | Self::MissingCompensationWiring { member, .. }
            | Self::MissingFinalizerWiring { member, .. }
            | Self::CrashRepetitionDisallowed { member, .. }
            | Self::DisallowedExecutionScope { member, .. }
            | Self::ScopeTargetScopeMismatch { member, .. }
            | Self::ScopeTargetBackupPolicyMismatch { member, .. }
            | Self::MissingPriorSnapshotForTransition { member, .. }
            | Self::DisallowedPriorSnapshotLifecycle { member, .. } => *member,
            Self::UnacceptedScope(detail) => detail.member,
            Self::UnacceptedBackupPolicy(detail) => detail.member,
            Self::UnacceptedTargetBinding(detail) => detail.member,
            Self::UnacceptedPrincipalForm(detail) => detail.member,
            Self::UnacceptedCommitmentScheme(detail) => detail.member,
            Self::UnacceptedMerkleCodec(detail) => detail.member,
            Self::ConsentFormOperationDisallowed(detail) => detail.member,
            Self::PresenceNonceBoundsExceeded(detail) => detail.member,
            Self::UnexpectedPriorSnapshotOnApply(detail) => detail.member,
            Self::PriorSnapshotScopeTargetMismatch(detail) => detail.member,
        }
    }
}

fn fmt_named_set<T: Copy>(
    f: &mut Formatter<'_>,
    values: &BTreeSet<T>,
    name_fn: fn(T) -> &'static str,
) -> std::fmt::Result {
    f.write_str("[")?;
    for (index, &value) in values.iter().enumerate() {
        if index > 0 {
            f.write_str(", ")?;
        }
        f.write_str(name_fn(value))?;
    }
    f.write_str("]")
}

fn fmt_present_root_form(f: &mut Formatter<'_>, form: RedirectPresentRootForm) -> std::fmt::Result {
    match form {
        RedirectPresentRootForm::PlaintextPublicCtMerkle512 { .. } => write!(
            f,
            "plaintext_public(scheme={}, codec={})",
            form.scheme_id().name(),
            form.codec_kind().name(),
        ),
        RedirectPresentRootForm::PlaintextKeyed { .. } => write!(
            f,
            "plaintext_keyed(scheme={}, codec={})",
            form.scheme_id().name(),
            form.codec_kind().name(),
        ),
    }
}

fn fmt_scoped_binding_form(
    f: &mut Formatter<'_>,
    binding: RedirectScopedBindingForm,
) -> std::fmt::Result {
    write!(
        f,
        "scope={}, binding={}",
        binding.scope().name(),
        binding.target_binding_kind().name(),
    )?;
    if let Some(dir_root) = binding.directory_root_form() {
        f.write_str(", directory_root=")?;
        fmt_present_root_form(f, dir_root)?;
    }
    Ok(())
}

fn fmt_consent_slot_form(
    f: &mut Formatter<'_>,
    consent_form: RedirectConsentSlotForm,
) -> std::fmt::Result {
    match consent_form {
        RedirectConsentSlotForm::SagaGoverned => f.write_str("saga_governed"),
        RedirectConsentSlotForm::PresenceConfirmed { nonce_length } => {
            write!(f, "presence_confirmed({}B)", nonce_length.get())
        }
    }
}

fn fmt_scope_form(f: &mut Formatter<'_>, scope_form: &RedirectScopeForm) -> std::fmt::Result {
    write!(f, "scope_form(member={}, ", scope_form.member.name())?;
    fmt_scoped_binding_form(f, scope_form.scoped_binding)?;
    write!(
        f,
        ", backup_policy={}, principal_form={}, applied_config_root=",
        scope_form.backup_policy.name(),
        scope_form.principal_form.name(),
    )?;
    fmt_present_root_form(f, scope_form.applied_config_root_form)?;
    f.write_str(")")
}

fn fmt_snapshot_form(
    f: &mut Formatter<'_>,
    snapshot: &RedirectBackupSnapshotForm,
) -> std::fmt::Result {
    write!(f, "snapshot_form(member={}, ", snapshot.member.name())?;
    fmt_scoped_binding_form(f, snapshot.scoped_binding)?;
    write!(
        f,
        ", backup_policy={}, principal_form={}, config_root=",
        snapshot.backup_policy.name(),
        snapshot.principal_form.name(),
    )?;
    fmt_present_root_form(f, snapshot.config_root_form)?;
    write!(f, ", lifecycle_state={})", snapshot.lifecycle_state.name())
}

fn fmt_custody_class(custody_class: Option<SecretCustodyClass>) -> &'static str {
    match custody_class {
        Some(class) => class.name(),
        None => "none",
    }
}

impl Display for RedirectCompositionRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::FinalityModeMismatch {
                member,
                declared_finality,
                requested_finality,
            } => write!(
                f,
                "redirect member {} finality mismatch: declared={}, requested={}",
                member.name(),
                declared_finality.name(),
                requested_finality.name(),
            ),
            Self::MissingCompensationWiring {
                member,
                finality_mode,
            } => write!(
                f,
                "redirect member {} missing compensation wiring for finality_mode={}",
                member.name(),
                finality_mode.name(),
            ),
            Self::MissingFinalizerWiring {
                member,
                finality_mode,
            } => write!(
                f,
                "redirect member {} missing finalizer wiring for finality_mode={}",
                member.name(),
                finality_mode.name(),
            ),
            Self::CrashRepetitionDisallowed {
                member,
                declared_mode,
            } => write!(
                f,
                "redirect member {} crash repetition disallowed for declared_mode={}",
                member.name(),
                declared_mode.name(),
            ),
            Self::DisallowedExecutionScope {
                member,
                operation,
                scope_kind,
            } => write!(
                f,
                "redirect member {} disallowed execution scope {} for operation={}",
                member.name(),
                scope_kind.name(),
                operation.name(),
            ),
            Self::ScopeTargetScopeMismatch {
                member,
                relation,
                planned_scope,
                input_scope,
            } => write!(
                f,
                "redirect member {} violated {}: planned_scope={}, input_scope={}",
                member.name(),
                relation.name(),
                planned_scope.name(),
                input_scope.name(),
            ),
            Self::ScopeTargetBackupPolicyMismatch {
                member,
                relation,
                planned_backup_policy,
                input_backup_policy,
            } => write!(
                f,
                "redirect member {} violated {}: planned_backup_policy={}, input_backup_policy={}",
                member.name(),
                relation.name(),
                planned_backup_policy.name(),
                input_backup_policy.name(),
            ),
            Self::MissingPriorSnapshotForTransition {
                member,
                relation,
                operation,
            } => write!(
                f,
                "redirect member {} violated {}: missing prior snapshot for operation={}",
                member.name(),
                relation.name(),
                operation.name(),
            ),
            Self::DisallowedPriorSnapshotLifecycle {
                member,
                operation,
                lifecycle_state,
            } => write!(
                f,
                "redirect member {} disallowed prior snapshot lifecycle_state={} for operation={}",
                member.name(),
                lifecycle_state.name(),
                operation.name(),
            ),
            Self::UnacceptedScope(detail) => {
                write!(
                    f,
                    "redirect member {} unaccepted scope {}: accepted=",
                    detail.member.name(),
                    detail.requested_scope.name(),
                )?;
                fmt_named_set(f, &detail.accepted_scopes, RedirectScope::name)
            }
            Self::UnacceptedBackupPolicy(detail) => {
                write!(
                    f,
                    "redirect member {} unaccepted backup_policy {}: accepted=",
                    detail.member.name(),
                    detail.requested_backup_policy.name(),
                )?;
                fmt_named_set(
                    f,
                    &detail.accepted_backup_policies,
                    RedirectBackupPolicy::name,
                )
            }
            Self::UnacceptedTargetBinding(detail) => {
                write!(
                    f,
                    "redirect member {} unaccepted target_binding {} for scope={}: accepted=",
                    detail.member.name(),
                    detail.requested_target_binding.name(),
                    detail.scope.name(),
                )?;
                fmt_named_set(
                    f,
                    &detail.accepted_target_bindings,
                    RedirectTargetBindingKind::name,
                )
            }
            Self::UnacceptedPrincipalForm(detail) => {
                write!(
                    f,
                    "redirect member {} unaccepted principal_form {}: accepted=",
                    detail.member.name(),
                    detail.requested_principal_form.name(),
                )?;
                fmt_named_set(
                    f,
                    &detail.accepted_principal_forms,
                    PrincipalIdFormDescriptor::name,
                )
            }
            Self::UnacceptedCommitmentScheme(detail) => {
                write!(
                    f,
                    "redirect member {} unaccepted commitment_scheme {} on slot={}: accepted=",
                    detail.member.name(),
                    detail.requested_scheme.name(),
                    detail.slot.name(),
                )?;
                fmt_named_set(f, &detail.accepted_schemes, CommitmentSchemeId::name)
            }
            Self::UnacceptedMerkleCodec(detail) => {
                write!(
                    f,
                    "redirect member {} unaccepted merkle_codec {} on slot={}: accepted=",
                    detail.member.name(),
                    detail.requested_codec.name(),
                    detail.slot.name(),
                )?;
                fmt_named_set(f, &detail.accepted_codecs, MerkleCodecKind::name)
            }
            Self::ConsentFormOperationDisallowed(detail) => {
                write!(
                    f,
                    "redirect member {} violated {} for operation={}: consent_form=",
                    detail.member.name(),
                    detail.relation.name(),
                    detail.operation.name(),
                )?;
                fmt_consent_slot_form(f, detail.consent_form)
            }
            Self::PresenceNonceBoundsExceeded(detail) => write!(
                f,
                "redirect member {} presence nonce bounds exceeded: descriptor={}, custody_class={}, min_bytes={}, max_bytes={}",
                detail.member.name(),
                detail.received_descriptor,
                fmt_custody_class(detail.received_custody_class),
                detail.declared_min_bytes.get(),
                detail.declared_max_bytes.get(),
            ),
            Self::UnexpectedPriorSnapshotOnApply(detail) => {
                write!(
                    f,
                    "redirect member {} violated {} on operation={}: unexpected ",
                    detail.member.name(),
                    detail.relation.name(),
                    detail.operation.name(),
                )?;
                fmt_snapshot_form(f, &detail.prior_snapshot)
            }
            Self::PriorSnapshotScopeTargetMismatch(detail) => {
                write!(
                    f,
                    "redirect member {} violated {}: ",
                    detail.member.name(),
                    detail.relation.name(),
                )?;
                fmt_scope_form(f, &detail.scope_target)?;
                f.write_str(" vs ")?;
                fmt_snapshot_form(f, &detail.prior_snapshot)
            }
        }
    }
}

impl Error for RedirectCompositionRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
