//! Secret-free `Debug` and `Display` implementations for [`super::InstallStageError`] and constructor parameter structs carrying single-use inputs or opaque member sources (`SI-11`, `IC-04`, `IC-08`, `XA-04`).

use std::fmt::{self, Debug, Display, Formatter};

use crate::declaration::{InstallCheckpointKind, InstallOperationKind};

use super::interface::{
    InstallStageError, InstallStageErrorCause, InstallStageMemberRecoveryErrorParams,
    InstallStagePostEffectMemberErrorParams, InstallStagePreEffectRefusalParams,
    InstallStageReceiptFormRefusalParams, InstallStageUnselectedIdentifierParams,
    UnconsumedInstallStageInputsParams,
};
use super::unconsumed_inputs::SlotFormMapDebug;

impl Debug for UnconsumedInstallStageInputsParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnconsumedInstallStageInputsParams")
            .field("entries", &SlotFormMapDebug(&self.entries))
            .finish()
    }
}

impl Debug for InstallStageMemberRecoveryErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstallStageMemberRecoveryErrorParams")
            .field("member_source", &format_args!("{}", self.member_source))
            .field("operation", &self.operation.map(InstallOperationKind::name))
            .field(
                "checkpoint",
                &self.checkpoint.map(InstallCheckpointKind::name),
            )
            .field("unconsumed_inputs", &self.unconsumed_inputs)
            .finish()
    }
}

impl Debug for InstallStagePostEffectMemberErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstallStagePostEffectMemberErrorParams")
            .field("member_source", &format_args!("{}", self.member_source))
            .field("operation", &self.operation.map(InstallOperationKind::name))
            .field(
                "checkpoint",
                &self.checkpoint.map(InstallCheckpointKind::name),
            )
            .finish()
    }
}

impl Debug for InstallStageReceiptFormRefusalParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstallStageReceiptFormRefusalParams")
            .field("expected_slot", &self.expected_slot.name())
            .field("operation", &self.operation.map(InstallOperationKind::name))
            .field(
                "checkpoint",
                &self.checkpoint.map(InstallCheckpointKind::name),
            )
            .field("unconsumed_inputs", &self.unconsumed_inputs)
            .finish()
    }
}

impl Debug for InstallStageUnselectedIdentifierParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstallStageUnselectedIdentifierParams")
            .field("identifier", &self.identifier.name())
            .field("operation", &self.operation.map(InstallOperationKind::name))
            .field(
                "checkpoint",
                &self.checkpoint.map(InstallCheckpointKind::name),
            )
            .field("unconsumed_inputs", &self.unconsumed_inputs)
            .finish()
    }
}

impl Debug for InstallStagePreEffectRefusalParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstallStagePreEffectRefusalParams")
            .field("operation", &self.operation.map(InstallOperationKind::name))
            .field(
                "checkpoint",
                &self.checkpoint.map(InstallCheckpointKind::name),
            )
            .field("unconsumed_inputs", &self.unconsumed_inputs)
            .finish()
    }
}

impl Debug for InstallStageError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut builder = f.debug_struct("InstallStageError");
        builder
            .field("capability", &"install-stage-port")
            .field("disposition", &self.disposition.name())
            .field("operation", &self.operation.map(InstallOperationKind::name))
            .field(
                "checkpoint",
                &self.checkpoint.map(InstallCheckpointKind::name),
            );
        match &self.cause {
            InstallStageErrorCause::RefusalDetail(detail) => {
                builder.field("cause", &format_args!("{detail}"));
            }
            InstallStageErrorCause::MemberSource(source) => {
                builder.field("cause", &format_args!("MemberSource({source})"));
            }
        }
        builder
            .field("unconsumed_inputs", &self.unconsumed_inputs)
            .field("safe_recovery_action", &self.safe_recovery_action().name())
            .finish()
    }
}

impl Display for InstallStageError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let operation_name = self.operation.map_or("none", InstallOperationKind::name);
        let checkpoint_name = self.checkpoint.map_or("none", InstallCheckpointKind::name);
        write!(
            f,
            "install-stage-port [disposition={}, operation={}, checkpoint={}]: ",
            self.disposition.name(),
            operation_name,
            checkpoint_name
        )?;
        match &self.cause {
            InstallStageErrorCause::RefusalDetail(detail) => write!(f, "refusal={detail}")?,
            InstallStageErrorCause::MemberSource(source) => {
                write!(f, "member_source={source}")?;
            }
        }
        write!(
            f,
            " (unconsumed_inputs={}, safe_recovery_action={})",
            self.unconsumed_inputs,
            self.safe_recovery_action().name()
        )
    }
}
