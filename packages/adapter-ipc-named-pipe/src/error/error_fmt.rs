//! Secret-free `Debug`, `Display`, `std::error::Error`, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq`/`Eq` implementations for [`super`].

use std::error::Error;
use std::fmt;

use super::interface::{NamedPipeIpcError, NamedPipeIpcErrorCause};

impl fmt::Debug for NamedPipeIpcErrorCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Win32PipeIo {
                operation,
                win32_error_code,
            } => f
                .debug_struct("Win32PipeIo")
                .field("operation", operation)
                .field("win32_error_code", win32_error_code)
                .finish(),
            Self::PipeAccessDeniedOrDaclViolation {
                operation,
                win32_error_code,
            } => f
                .debug_struct("PipeAccessDeniedOrDaclViolation")
                .field("operation", operation)
                .field("win32_error_code", win32_error_code)
                .finish(),
            Self::RemoteClientRejected {
                operation,
                win32_error_code,
            } => f
                .debug_struct("RemoteClientRejected")
                .field("operation", operation)
                .field("win32_error_code", win32_error_code)
                .finish(),
            Self::FirstInstanceSquattingDetected { win32_error_code } => f
                .debug_struct("FirstInstanceSquattingDetected")
                .field("win32_error_code", win32_error_code)
                .finish(),
            Self::TokenFileAccessOrPermissionViolation { win32_error_code } => f
                .debug_struct("TokenFileAccessOrPermissionViolation")
                .field("win32_error_code", win32_error_code)
                .finish(),
            Self::FrameEncodingOrBoundaryViolation { direction, detail } => f
                .debug_struct("FrameEncodingOrBoundaryViolation")
                .field("direction", direction)
                .field("detail", detail)
                .finish(),
            Self::PipeDeadlineExceeded {
                operation,
                deadline_millis,
            } => f
                .debug_struct("PipeDeadlineExceeded")
                .field("operation", operation)
                .field("deadline_millis", deadline_millis)
                .finish(),
            Self::InnerEntropyFailure {
                entropy_member_id,
                source,
            } => f
                .debug_struct("InnerEntropyFailure")
                .field("entropy_member_id", entropy_member_id)
                .field("source", source)
                .finish(),
            Self::DeclarationFailure(err) => {
                f.debug_tuple("DeclarationFailure").field(err).finish()
            }
        }
    }
}

impl fmt::Display for NamedPipeIpcErrorCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Win32PipeIo {
                operation,
                win32_error_code: Some(code),
            } => write!(
                f,
                "win32 named-pipe I/O failure during {} (win32_code={code})",
                operation.name()
            ),
            Self::Win32PipeIo {
                operation,
                win32_error_code: None,
            } => write!(
                f,
                "win32 named-pipe I/O failure during {}",
                operation.name()
            ),
            Self::PipeAccessDeniedOrDaclViolation {
                operation,
                win32_error_code: Some(code),
            } => write!(
                f,
                "named-pipe owner-only DACL violation during {} (win32_code={code})",
                operation.name()
            ),
            Self::PipeAccessDeniedOrDaclViolation {
                operation,
                win32_error_code: None,
            } => write!(
                f,
                "named-pipe owner-only DACL violation during {}",
                operation.name()
            ),
            Self::RemoteClientRejected {
                operation,
                win32_error_code: Some(code),
            } => write!(
                f,
                "remote SMB named-pipe client rejected during {} (win32_code={code})",
                operation.name()
            ),
            Self::RemoteClientRejected {
                operation,
                win32_error_code: None,
            } => write!(
                f,
                "remote SMB named-pipe client rejected during {}",
                operation.name()
            ),
            Self::FirstInstanceSquattingDetected {
                win32_error_code: Some(code),
            } => write!(
                f,
                "first-instance named-pipe squatting detected (win32_code={code})"
            ),
            Self::FirstInstanceSquattingDetected {
                win32_error_code: None,
            } => f.write_str("first-instance named-pipe squatting detected"),
            Self::TokenFileAccessOrPermissionViolation {
                win32_error_code: Some(code),
            } => write!(
                f,
                "user-only control token file access or ACL violation (win32_code={code})"
            ),
            Self::TokenFileAccessOrPermissionViolation {
                win32_error_code: None,
            } => f.write_str("user-only control token file access or ACL violation"),
            Self::FrameEncodingOrBoundaryViolation { direction, detail } => write!(
                f,
                "named-pipe {} frame boundary violation: {detail}",
                direction.name()
            ),
            Self::PipeDeadlineExceeded {
                operation,
                deadline_millis,
            } => write!(
                f,
                "named-pipe {} exceeded call deadline of {deadline_millis}ms",
                operation.name()
            ),
            Self::InnerEntropyFailure {
                entropy_member_id,
                source,
            } => write!(
                f,
                "inner entropy member {} failed: {source}",
                entropy_member_id.name()
            ),
            Self::DeclarationFailure(err) => write!(f, "named-pipe declaration failure: {err}"),
        }
    }
}

impl fmt::Debug for NamedPipeIpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NamedPipeIpcError")
            .field("member_id", &self.member_id())
            .field("kind", &self.kind())
            .field("cause", self.cause())
            .field("unconsumed_inputs", self.unconsumed_inputs())
            .finish()
    }
}

impl fmt::Display for NamedPipeIpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "named-pipe IPC error ({}): {} [{}]",
            self.kind().name(),
            self.cause(),
            self.unconsumed_inputs()
        )
    }
}

impl Error for NamedPipeIpcError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.inner.cause {
            NamedPipeIpcErrorCause::InnerEntropyFailure { source, .. } => Some(source),
            NamedPipeIpcErrorCause::DeclarationFailure(err) => Some(err),
            NamedPipeIpcErrorCause::FrameEncodingOrBoundaryViolation { detail, .. } => Some(detail),
            NamedPipeIpcErrorCause::Win32PipeIo { .. }
            | NamedPipeIpcErrorCause::PipeAccessDeniedOrDaclViolation { .. }
            | NamedPipeIpcErrorCause::RemoteClientRejected { .. }
            | NamedPipeIpcErrorCause::FirstInstanceSquattingDetected { .. }
            | NamedPipeIpcErrorCause::TokenFileAccessOrPermissionViolation { .. }
            | NamedPipeIpcErrorCause::PipeDeadlineExceeded { .. } => None,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for NamedPipeIpcError {
    fn eq(&self, other: &Self) -> bool {
        self.inner.cause == other.inner.cause
            && self.inner.unconsumed_inputs == other.inner.unconsumed_inputs
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for NamedPipeIpcError {}
