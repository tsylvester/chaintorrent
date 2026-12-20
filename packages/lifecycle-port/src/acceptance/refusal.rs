//! Canonical slot attribution, secret-free `Display`, and `Error::source` implementations for [`super::LifecycleCompositionRefusal`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;

use crate::declaration::{
    LifecycleAuthorizationSlotForm, LifecycleCommandFormDescriptor, LifecycleInputSlot,
};

use super::interface::LifecycleCompositionRefusal;

impl LifecycleCompositionRefusal {
    /// Classifies command-slot and authorization-slot composition refusals onto their owning [`LifecycleInputSlot`], returning `None` for declaration and stage-plan refusals.
    #[must_use]
    pub const fn refused_input_slot(&self) -> Option<LifecycleInputSlot> {
        match self {
            Self::UnacceptedCommandForm { .. } | Self::CommandSlotFormMismatch { .. } => {
                Some(LifecycleInputSlot::Command)
            }
            Self::UnacceptedAuthorizationSlotForm { .. }
            | Self::AuthorizationSlotFormMismatch { .. }
            | Self::UnexpectedSingleUseWrapperForm { .. }
            | Self::MemoryOnlySingleUseCustodyRefused { .. }
            | Self::SingleUseAuthorizationWrapperFormMismatch { .. } => {
                Some(LifecycleInputSlot::Authorization)
            }
            Self::HostPlatformMismatch { .. }
            | Self::UnacceptedPrivilegeScope { .. }
            | Self::UnacceptedLockScope { .. }
            | Self::UnacceptedPrincipalIdForm { .. }
            | Self::UnacceptedBinaryRootCodec { .. }
            | Self::UnacceptedOperation { .. }
            | Self::UnacceptedFinalityMode { .. }
            | Self::PostEffectRefusalRequiresCompensableFinality { .. }
            | Self::UnadmittedCrashRepetition { .. }
            | Self::IncompatibleAuthorizationKindForOperation { .. }
            | Self::MissingRequiredSlotRelation { .. } => None,
        }
    }
}

fn fmt_command_form(
    form: LifecycleCommandFormDescriptor,
    f: &mut Formatter<'_>,
) -> std::fmt::Result {
    match form {
        LifecycleCommandFormDescriptor::SingleInstanceLock {
            host_platform,
            privilege_scope,
            lock_scope,
            principal_id_form,
        } => write!(
            f,
            "single_instance_lock({},{},{},{})",
            host_platform.name(),
            privilege_scope.name(),
            lock_scope.name(),
            principal_id_form.name(),
        ),
        LifecycleCommandFormDescriptor::DaemonService {
            host_platform,
            privilege_scope,
            lock_scope,
            principal_id_form,
            suite_id_form,
            binary_root_codec,
        } => write!(
            f,
            "daemon_service({},{},{},{},{},{})",
            host_platform.name(),
            privilege_scope.name(),
            lock_scope.name(),
            principal_id_form.name(),
            suite_id_form.name(),
            binary_root_codec.name(),
        ),
    }
}

fn fmt_authorization_slot(
    slot: LifecycleAuthorizationSlotForm,
    f: &mut Formatter<'_>,
) -> std::fmt::Result {
    match slot {
        LifecycleAuthorizationSlotForm::Absent => f.write_str("absent"),
        LifecycleAuthorizationSlotForm::Required(auth_form) => write!(
            f,
            "required({},{},{},{})",
            auth_form.authorization_kind.name(),
            auth_form.privilege_scope.name(),
            auth_form.lock_scope.name(),
            auth_form.principal_id_form.name(),
        ),
    }
}

fn fmt_optional_single_use_form(
    form: Option<SingleUseFormDescriptor>,
    f: &mut Formatter<'_>,
) -> std::fmt::Result {
    match form {
        Some(inner) => write!(f, "{inner}"),
        None => f.write_str("none"),
    }
}

impl Display for LifecycleCompositionRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HostPlatformMismatch {
                member,
                declared_platform,
                requested_platform,
            } => write!(
                f,
                "lifecycle member {} targets host platform {}, refusing stage plan for {}",
                member.name(),
                declared_platform.name(),
                requested_platform.name(),
            ),
            Self::UnacceptedPrivilegeScope {
                member,
                requested_scope,
            } => write!(
                f,
                "lifecycle member {} does not admit privilege scope {}",
                member.name(),
                requested_scope.name(),
            ),
            Self::UnacceptedLockScope {
                member,
                requested_scope,
            } => write!(
                f,
                "lifecycle member {} does not admit lock scope {}",
                member.name(),
                requested_scope.name(),
            ),
            Self::UnacceptedPrincipalIdForm {
                member,
                requested_form,
            } => write!(
                f,
                "lifecycle member {} does not admit principal id form {}",
                member.name(),
                requested_form.name(),
            ),
            Self::UnacceptedBinaryRootCodec {
                member,
                requested_codec,
            } => write!(
                f,
                "lifecycle member {} does not admit binary root codec {}",
                member.name(),
                requested_codec.name(),
            ),
            Self::UnacceptedOperation {
                member,
                requested_operation,
            } => write!(
                f,
                "lifecycle member {} does not admit operation {}",
                member.name(),
                requested_operation.name(),
            ),
            Self::UnacceptedFinalityMode {
                member,
                operation,
                requested_finality,
            } => write!(
                f,
                "lifecycle member {} does not admit finality mode {} for operation {}",
                member.name(),
                requested_finality.name(),
                operation.name(),
            ),
            Self::PostEffectRefusalRequiresCompensableFinality {
                member,
                operation,
                refusal_posture,
            } => write!(
                f,
                "lifecycle member {} declares refusal posture {} and requires compensable finality for primary mutation {}",
                member.name(),
                refusal_posture.name(),
                operation.name(),
            ),
            Self::UnadmittedCrashRepetition {
                member,
                operation,
                declared_behavior,
            } => write!(
                f,
                "lifecycle member {} declares crash repetition {} for operation {}, which stage plan does not admit",
                member.name(),
                declared_behavior.name(),
                operation.name(),
            ),
            Self::IncompatibleAuthorizationKindForOperation {
                operation,
                authorization_kind,
            } => write!(
                f,
                "lifecycle authorization kind {} is incompatible with operation {}",
                authorization_kind.name(),
                operation.name(),
            ),
            Self::MissingRequiredSlotRelation { expected_relation } => write!(
                f,
                "lifecycle two-slot stage plan requires slot relation {}",
                expected_relation.name(),
            ),
            Self::UnacceptedCommandForm {
                member,
                actual_form,
            } => {
                write!(
                    f,
                    "lifecycle member {} does not admit command form ",
                    member.name(),
                )?;
                fmt_command_form(*actual_form, f)
            }
            Self::CommandSlotFormMismatch {
                expected_form,
                actual_form,
            } => {
                f.write_str("lifecycle command slot form mismatch: expected ")?;
                fmt_command_form(*expected_form, f)?;
                f.write_str(", got ")?;
                fmt_command_form(*actual_form, f)
            }
            Self::UnacceptedAuthorizationSlotForm {
                member,
                actual_slot,
            } => {
                write!(
                    f,
                    "lifecycle member {} does not admit authorization slot form ",
                    member.name(),
                )?;
                fmt_authorization_slot(*actual_slot, f)
            }
            Self::AuthorizationSlotFormMismatch {
                expected_slot,
                actual_slot,
            } => {
                f.write_str("lifecycle authorization slot form mismatch: expected ")?;
                fmt_authorization_slot(*expected_slot, f)?;
                f.write_str(", got ")?;
                fmt_authorization_slot(*actual_slot, f)
            }
            Self::UnexpectedSingleUseWrapperForm {
                actual_single_use_form,
            } => write!(
                f,
                "lifecycle stage with absent authorization slot received unexpected single-use wrapper form {actual_single_use_form}",
            ),
            Self::MemoryOnlySingleUseCustodyRefused {
                custody_class,
                actual_single_use_form,
            } => write!(
                f,
                "lifecycle durable single-use custody refuses {} wrapper form {actual_single_use_form}",
                custody_class.name(),
            ),
            Self::SingleUseAuthorizationWrapperFormMismatch {
                expected_single_use_form,
                actual_single_use_form,
            } => {
                write!(
                    f,
                    "lifecycle single-use authorization wrapper form mismatch: expected {expected_single_use_form}, got ",
                )?;
                fmt_optional_single_use_form(*actual_single_use_form, f)
            }
        }
    }
}

impl Error for LifecycleCompositionRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
