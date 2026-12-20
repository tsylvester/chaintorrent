//! Form descriptor projections, [`LifecycleUnitName`], and [`LifecycleFinalityDeclaration`] implementations for [`super`].

use std::fmt::{Display, Formatter};

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::MerkleRootForm;

use super::interface::{
    LifecycleCompensableRefusalSpec, LifecycleCrashRepetitionBehavior, LifecycleFinalityMode,
    LifecycleFinalitySpec, LifecycleHostPlatform, LifecycleInheritedFieldBinding,
    LifecycleInheritedProperty, LifecycleInputSlot, LifecycleLockScope, LifecyclePrivilegeScope,
    LifecycleRefusalPosture, LifecycleTargetKind, MAX_LIFECYCLE_UNIT_NAME_BYTES,
    MIN_LIFECYCLE_UNIT_NAME_BYTES, VERSIONED_EVM_AUTHORIZATION_ENCODED_BYTES,
    VERSIONED_EVM_LOCK_COMMAND_ENCODED_BYTES, VERSIONED_EVM_LOCK_OUTCOME_ENCODED_BYTES,
    VERSIONED_EVM_SERVICE_COMMAND_ENCODED_BYTES, VERSIONED_EVM_SERVICE_OUTCOME_ENCODED_BYTES,
    VERSIONED_PROTOCOL_BYTES64_AUTHORIZATION_ENCODED_BYTES,
    VERSIONED_PROTOCOL_BYTES64_LOCK_COMMAND_ENCODED_BYTES,
    VERSIONED_PROTOCOL_BYTES64_LOCK_OUTCOME_ENCODED_BYTES,
    VERSIONED_PROTOCOL_BYTES64_SERVICE_COMMAND_ENCODED_BYTES,
    VERSIONED_PROTOCOL_BYTES64_SERVICE_OUTCOME_ENCODED_BYTES,
};
use super::interface_error::LifecycleDeclarationError;
use super::interface_forms::{
    LifecycleAuthorizationFormDescriptor, LifecycleCommandFormDescriptor,
    LifecycleFinalityBoundaryParams, LifecycleFinalityDeclaration,
    LifecycleFinalityDeclarationTryNewReturn, LifecycleFinalityVerifiedParams,
    LifecycleOutcomeFormDescriptor, LifecycleUnitName, LifecycleUnitNameConstructorParams,
    LifecycleUnitNameTryNewReturn,
};

const LOCK_OUTCOME_INHERITED_FIELDS: [LifecycleInheritedFieldBinding; 4] = [
    LifecycleInheritedFieldBinding {
        source_slot: LifecycleInputSlot::Command,
        property: LifecycleInheritedProperty::HostPlatform,
    },
    LifecycleInheritedFieldBinding {
        source_slot: LifecycleInputSlot::Command,
        property: LifecycleInheritedProperty::PrivilegeScope,
    },
    LifecycleInheritedFieldBinding {
        source_slot: LifecycleInputSlot::Command,
        property: LifecycleInheritedProperty::LockScope,
    },
    LifecycleInheritedFieldBinding {
        source_slot: LifecycleInputSlot::Command,
        property: LifecycleInheritedProperty::PrincipalIdForm,
    },
];

const SERVICE_OUTCOME_INHERITED_FIELDS: [LifecycleInheritedFieldBinding; 6] = [
    LifecycleInheritedFieldBinding {
        source_slot: LifecycleInputSlot::Command,
        property: LifecycleInheritedProperty::HostPlatform,
    },
    LifecycleInheritedFieldBinding {
        source_slot: LifecycleInputSlot::Command,
        property: LifecycleInheritedProperty::PrivilegeScope,
    },
    LifecycleInheritedFieldBinding {
        source_slot: LifecycleInputSlot::Command,
        property: LifecycleInheritedProperty::LockScope,
    },
    LifecycleInheritedFieldBinding {
        source_slot: LifecycleInputSlot::Command,
        property: LifecycleInheritedProperty::PrincipalIdForm,
    },
    LifecycleInheritedFieldBinding {
        source_slot: LifecycleInputSlot::Command,
        property: LifecycleInheritedProperty::SuiteIdForm,
    },
    LifecycleInheritedFieldBinding {
        source_slot: LifecycleInputSlot::Command,
        property: LifecycleInheritedProperty::BinaryRootCodec,
    },
];

impl LifecycleCommandFormDescriptor {
    /// Returns the target resource kind governed by this command form.
    #[must_use]
    pub const fn target_kind(self) -> LifecycleTargetKind {
        match self {
            Self::SingleInstanceLock { .. } => LifecycleTargetKind::SingleInstanceLock,
            Self::DaemonService { .. } => LifecycleTargetKind::DaemonService,
        }
    }

    /// Returns the host platform declared on this command form.
    #[must_use]
    pub const fn host_platform(self) -> LifecycleHostPlatform {
        match self {
            Self::SingleInstanceLock { host_platform, .. }
            | Self::DaemonService { host_platform, .. } => host_platform,
        }
    }

    /// Returns the privilege scope declared on this command form.
    #[must_use]
    pub const fn privilege_scope(self) -> LifecyclePrivilegeScope {
        match self {
            Self::SingleInstanceLock {
                privilege_scope, ..
            }
            | Self::DaemonService {
                privilege_scope, ..
            } => privilege_scope,
        }
    }

    /// Returns the single-instance lock scope declared on this command form.
    #[must_use]
    pub const fn lock_scope(self) -> LifecycleLockScope {
        match self {
            Self::SingleInstanceLock { lock_scope, .. }
            | Self::DaemonService { lock_scope, .. } => lock_scope,
        }
    }

    /// Returns the principal identifier form declared on this command form.
    #[must_use]
    pub const fn principal_id_form(self) -> PrincipalIdFormDescriptor {
        match self {
            Self::SingleInstanceLock {
                principal_id_form, ..
            }
            | Self::DaemonService {
                principal_id_form, ..
            } => principal_id_form,
        }
    }

    /// Returns the compatibility suite form (`Some` on `DaemonService`, `None` on `SingleInstanceLock`).
    #[must_use]
    pub const fn suite_id_form(self) -> Option<CompatibilitySuiteIdFormDescriptor> {
        match self {
            Self::SingleInstanceLock { .. } => None,
            Self::DaemonService { suite_id_form, .. } => Some(suite_id_form),
        }
    }

    /// Returns the universal `PlaintextPublic` binary commitment form (`Some` on `DaemonService`, `None` on `SingleInstanceLock`).
    #[must_use]
    pub const fn binary_root_form(self) -> Option<MerkleRootForm> {
        match self {
            Self::SingleInstanceLock { .. } => None,
            Self::DaemonService {
                binary_root_codec, ..
            } => Some(MerkleRootForm::PlaintextPublic {
                codec_kind: binary_root_codec,
            }),
        }
    }

    /// Returns the exact fixed `V1` encoded byte length for this command form.
    #[must_use]
    pub const fn encoded_byte_length(self) -> usize {
        match self {
            Self::SingleInstanceLock {
                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                ..
            } => VERSIONED_EVM_LOCK_COMMAND_ENCODED_BYTES,
            Self::SingleInstanceLock {
                principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                ..
            } => VERSIONED_PROTOCOL_BYTES64_LOCK_COMMAND_ENCODED_BYTES,
            Self::DaemonService {
                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                ..
            } => VERSIONED_EVM_SERVICE_COMMAND_ENCODED_BYTES,
            Self::DaemonService {
                principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                ..
            } => VERSIONED_PROTOCOL_BYTES64_SERVICE_COMMAND_ENCODED_BYTES,
        }
    }
}

impl LifecycleAuthorizationFormDescriptor {
    /// Returns the exact fixed `V1` encoded byte length for this authorization form (`138` or `182`).
    #[must_use]
    pub const fn encoded_byte_length(self) -> usize {
        match self.principal_id_form {
            PrincipalIdFormDescriptor::EvmBytes20 => VERSIONED_EVM_AUTHORIZATION_ENCODED_BYTES,
            PrincipalIdFormDescriptor::ProtocolBytes64 => {
                VERSIONED_PROTOCOL_BYTES64_AUTHORIZATION_ENCODED_BYTES
            }
        }
    }

    /// Projects this authorization descriptor onto its underlying `PublicUnscoped` [`SingleUseFormDescriptor`].
    #[must_use]
    pub const fn single_use_form_descriptor(self) -> SingleUseFormDescriptor {
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: self.encoded_byte_length(),
        }
    }
}

impl LifecycleOutcomeFormDescriptor {
    /// Returns the target resource kind governed by this outcome form.
    #[must_use]
    pub const fn target_kind(self) -> LifecycleTargetKind {
        match self {
            Self::LockOutcome { .. } => LifecycleTargetKind::SingleInstanceLock,
            Self::ServiceOutcome { .. } => LifecycleTargetKind::DaemonService,
        }
    }

    /// Returns the host platform inherited on this outcome form.
    #[must_use]
    pub const fn host_platform(self) -> LifecycleHostPlatform {
        match self {
            Self::LockOutcome { host_platform, .. }
            | Self::ServiceOutcome { host_platform, .. } => host_platform,
        }
    }

    /// Returns the privilege scope inherited on this outcome form.
    #[must_use]
    pub const fn privilege_scope(self) -> LifecyclePrivilegeScope {
        match self {
            Self::LockOutcome {
                privilege_scope, ..
            }
            | Self::ServiceOutcome {
                privilege_scope, ..
            } => privilege_scope,
        }
    }

    /// Returns the single-instance lock scope inherited on this outcome form.
    #[must_use]
    pub const fn lock_scope(self) -> LifecycleLockScope {
        match self {
            Self::LockOutcome { lock_scope, .. } | Self::ServiceOutcome { lock_scope, .. } => {
                lock_scope
            }
        }
    }

    /// Returns the principal identifier form inherited on this outcome form.
    #[must_use]
    pub const fn principal_id_form(self) -> PrincipalIdFormDescriptor {
        match self {
            Self::LockOutcome {
                principal_id_form, ..
            }
            | Self::ServiceOutcome {
                principal_id_form, ..
            } => principal_id_form,
        }
    }

    /// Returns the compatibility suite form (`Some` on `ServiceOutcome`, `None` on `LockOutcome`).
    #[must_use]
    pub const fn suite_id_form(self) -> Option<CompatibilitySuiteIdFormDescriptor> {
        match self {
            Self::LockOutcome { .. } => None,
            Self::ServiceOutcome { suite_id_form, .. } => Some(suite_id_form),
        }
    }

    /// Returns the universal `PlaintextPublic` binary commitment form (`Some` on `ServiceOutcome`, `None` on `LockOutcome`).
    #[must_use]
    pub const fn binary_root_form(self) -> Option<MerkleRootForm> {
        match self {
            Self::LockOutcome { .. } => None,
            Self::ServiceOutcome {
                binary_root_codec, ..
            } => Some(MerkleRootForm::PlaintextPublic {
                codec_kind: binary_root_codec,
            }),
        }
    }

    /// Returns whether this outcome represents a provisional (`Compensable`) stage result.
    #[must_use]
    pub const fn is_provisional(self) -> bool {
        match self {
            Self::LockOutcome { provisional, .. } | Self::ServiceOutcome { provisional, .. } => {
                provisional
            }
        }
    }

    /// Returns the exact fixed `V1` encoded byte length for this outcome form.
    #[must_use]
    pub const fn encoded_byte_length(self) -> usize {
        match self {
            Self::LockOutcome {
                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                ..
            } => VERSIONED_EVM_LOCK_OUTCOME_ENCODED_BYTES,
            Self::LockOutcome {
                principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                ..
            } => VERSIONED_PROTOCOL_BYTES64_LOCK_OUTCOME_ENCODED_BYTES,
            Self::ServiceOutcome {
                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                ..
            } => VERSIONED_EVM_SERVICE_OUTCOME_ENCODED_BYTES,
            Self::ServiceOutcome {
                principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                ..
            } => VERSIONED_PROTOCOL_BYTES64_SERVICE_OUTCOME_ENCODED_BYTES,
        }
    }

    /// Returns the static slice of inherited outcome properties bound to [`LifecycleInputSlot::Command`].
    #[must_use]
    pub const fn inherited_fields(self) -> &'static [LifecycleInheritedFieldBinding] {
        match self {
            Self::LockOutcome { .. } => &LOCK_OUTCOME_INHERITED_FIELDS,
            Self::ServiceOutcome { .. } => &SERVICE_OUTCOME_INHERITED_FIELDS,
        }
    }
}

impl LifecycleUnitName {
    /// Validates and seals a canonical OS unit or lock identifier (`1..=64` bytes, `[a-z0-9][a-z0-9._-]*`, no `".."`).
    pub fn try_new(params: LifecycleUnitNameConstructorParams) -> LifecycleUnitNameTryNewReturn {
        let bytes = params.name.as_bytes();
        let byte_length = bytes.len();
        let Some(&first) = bytes.first() else {
            return Err(LifecycleDeclarationError::InvalidUnitName { byte_length });
        };
        let valid_len =
            (MIN_LIFECYCLE_UNIT_NAME_BYTES..=MAX_LIFECYCLE_UNIT_NAME_BYTES).contains(&byte_length);
        let valid_head = matches!(first, b'a'..=b'z' | b'0'..=b'9');
        let valid_chars = bytes
            .iter()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'));
        let has_traversal = params.name.contains("..");
        if !valid_len || !valid_head || !valid_chars || has_traversal {
            return Err(LifecycleDeclarationError::InvalidUnitName { byte_length });
        }
        Ok(Self { name: params.name })
    }

    /// Borrows the validated canonical unit identifier string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.name
    }

    /// Borrows the validated canonical unit identifier bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.name.as_bytes()
    }
}

impl Display for LifecycleUnitName {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl LifecycleFinalityDeclaration {
    /// Constructs a validated [`LifecycleFinalityDeclaration`] infallibly from a closed [`LifecycleFinalitySpec`].
    #[must_use]
    pub const fn new(params: LifecycleFinalityVerifiedParams) -> Self {
        match params.spec {
            LifecycleFinalitySpec::Compensable {
                refusal_spec,
                default_crash_repetition,
            } => {
                let (refusal_posture, can_refuse_after_admission) = match refusal_spec {
                    LifecycleCompensableRefusalSpec::NeverAfterAdmission => {
                        (LifecycleRefusalPosture::PreEffectOnly, false)
                    }
                    LifecycleCompensableRefusalSpec::PreEffectOnlyAfterAdmission => {
                        (LifecycleRefusalPosture::PreEffectOnly, true)
                    }
                    LifecycleCompensableRefusalSpec::MayFollowOwnEffectAfterAdmission => {
                        (LifecycleRefusalPosture::MayFollowOwnEffect, true)
                    }
                };
                Self {
                    finality_mode: LifecycleFinalityMode::Compensable,
                    refusal_posture,
                    default_crash_repetition,
                    can_refuse_after_admission,
                }
            }
            LifecycleFinalitySpec::Resumable {
                admits_pre_effect_refusal_after_admission,
                default_crash_repetition,
            } => Self {
                finality_mode: LifecycleFinalityMode::Resumable,
                refusal_posture: LifecycleRefusalPosture::PreEffectOnly,
                default_crash_repetition,
                can_refuse_after_admission: admits_pre_effect_refusal_after_admission,
            },
        }
    }

    /// Validates an unvalidated boundary finality declaration and seals it.
    pub fn try_new(
        params: LifecycleFinalityBoundaryParams,
    ) -> LifecycleFinalityDeclarationTryNewReturn {
        match (params.finality_mode, params.refusal_posture) {
            (LifecycleFinalityMode::Resumable, LifecycleRefusalPosture::MayFollowOwnEffect) => {
                return Err(LifecycleDeclarationError::ResumableFinalityForbidsPostEffectRefusal);
            }
            (LifecycleFinalityMode::Compensable, LifecycleRefusalPosture::MayFollowOwnEffect)
                if !params.can_refuse_after_admission =>
            {
                return Err(LifecycleDeclarationError::InconsistentPostAdmissionRefusalDeclaration);
            }
            (
                LifecycleFinalityMode::Compensable | LifecycleFinalityMode::Resumable,
                LifecycleRefusalPosture::PreEffectOnly,
            )
            | (LifecycleFinalityMode::Compensable, LifecycleRefusalPosture::MayFollowOwnEffect) => {
            }
        }
        Ok(Self {
            finality_mode: params.finality_mode,
            refusal_posture: params.refusal_posture,
            default_crash_repetition: params.default_crash_repetition,
            can_refuse_after_admission: params.can_refuse_after_admission,
        })
    }

    /// Returns the declared [`LifecycleFinalityMode`].
    #[must_use]
    pub const fn finality_mode(&self) -> LifecycleFinalityMode {
        self.finality_mode
    }

    /// Returns the declared [`LifecycleRefusalPosture`].
    #[must_use]
    pub const fn refusal_posture(&self) -> LifecycleRefusalPosture {
        self.refusal_posture
    }

    /// Returns the default [`LifecycleCrashRepetitionBehavior`] for mutating operations.
    #[must_use]
    pub const fn default_crash_repetition(&self) -> LifecycleCrashRepetitionBehavior {
        self.default_crash_repetition
    }

    /// Returns whether refusals may occur after initial admission.
    #[must_use]
    pub const fn can_refuse_after_admission(&self) -> bool {
        self.can_refuse_after_admission
    }

    /// Returns whether a post-admission refusal may follow the stage's own provisional effect.
    #[must_use]
    pub const fn refusal_can_follow_own_effect(&self) -> bool {
        matches!(
            self.refusal_posture,
            LifecycleRefusalPosture::MayFollowOwnEffect
        )
    }
}
