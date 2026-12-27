//! Secret-free `Debug`, `Display`, and `std::error::Error` implementations for [`super`].

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};
use package_host_port::declaration::PackageHostInputSlot;
use package_host_port::error::PreEffectPackageHostRefusalDetail;

use crate::declaration::NPM_PACKAGE_HOST_MEMBER_IDENTIFIER;

use super::interface::{
    LocalNpmPackageHostErrorParams, MisroutedSingleUseErrorParams, NpmPackageHostError,
    NpmPackageHostErrorCause, NpmPackageHostErrorConstructorParams, NpmPackageHostErrorParts,
    NpmPackageHostErrorRecoverySplit, NpmPackageHostLocalCause,
};

fn project_single_use_forms(
    inputs: &BTreeMap<PackageHostInputSlot, SingleUseWrapper>,
) -> BTreeMap<&'static str, SingleUseFormDescriptor> {
    inputs
        .iter()
        .map(|(&slot, wrapper)| (slot.name(), wrapper.form_descriptor()))
        .collect()
}

fn fmt_single_use_form_map(
    f: &mut Formatter<'_>,
    inputs: &BTreeMap<PackageHostInputSlot, SingleUseWrapper>,
) -> std::fmt::Result {
    f.write_str("{")?;
    for (index, (slot, wrapper)) in inputs.iter().enumerate() {
        if index > 0 {
            f.write_str(", ")?;
        }
        write!(f, "{}: {}", slot.name(), wrapper.form_descriptor())?;
    }
    f.write_str("}")
}

impl Display for NpmPackageHostLocalCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LoopbackTransport {
                operation,
                kind,
                bind_port,
            } => write!(
                f,
                "{}(operation={}, kind={}, bind_port={bind_port})",
                self.category().name(),
                operation.name(),
                kind.name()
            ),
            Self::CallDeadlineExceeded {
                operation,
                deadline_millis,
            } => write!(
                f,
                "{}(operation={}, deadline_millis={deadline_millis})",
                self.category().name(),
                operation.name()
            ),
            Self::ConcurrencyLimitReached {
                operation,
                max_concurrent_requests,
            } => write!(
                f,
                "{}(operation={}, max_concurrent_requests={max_concurrent_requests})",
                self.category().name(),
                operation.name()
            ),
            Self::PreParseRequestBounds {
                actual_bytes,
                ceiling,
            } => write!(
                f,
                "{}(actual_bytes={actual_bytes}, ceiling_bytes={})",
                self.category().name(),
                ceiling.max_bytes()
            ),
            Self::MalformedHttpRequest {
                operation,
                raw_byte_length,
            } => write!(
                f,
                "{}(operation={}, raw_byte_length={raw_byte_length})",
                self.category().name(),
                operation.name()
            ),
            Self::LeastAuthorityViolation { scope, violation } => {
                let refusal = PreEffectPackageHostRefusalDetail::LeastAuthorityViolation {
                    scope: *scope,
                    violation: *violation,
                };
                write!(f, "{refusal}")
            }
            Self::AdapterDeclaration(err) => write!(f, "adapter_declaration({err})"),
            Self::PortDeclaration(err) => write!(f, "port_declaration({err})"),
            Self::CompetingAliasRoots {
                alias_key,
                evidence_policy,
                competing_roots,
            } => {
                let refusal = PreEffectPackageHostRefusalDetail::CompetingAliasRoots {
                    alias_key: alias_key.clone(),
                    evidence_policy: *evidence_policy,
                    competing_roots: competing_roots.clone(),
                };
                write!(f, "{refusal}")
            }
            Self::UnregisteredAlias { alias_key } => write!(
                f,
                "{}(alias={})",
                self.category().name(),
                alias_key.opaque_key_string()
            ),
            Self::VerifiedTarballMismatch { alias_key } => write!(
                f,
                "{}(alias={})",
                self.category().name(),
                alias_key.opaque_key_string()
            ),
            Self::PackumentSynthesis {
                package_name,
                upstream_availability,
                reason,
            } => {
                let refusal = PreEffectPackageHostRefusalDetail::PackumentSynthesis {
                    package_name: package_name.clone(),
                    upstream_availability: *upstream_availability,
                    reason: reason.clone(),
                };
                write!(f, "{refusal}")
            }
        }
    }
}

impl Debug for NpmPackageHostErrorCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Local(local) => f.debug_tuple("Local").field(local).finish(),
            Self::Hashing(err) => f.debug_tuple("Hashing").field(err).finish(),
            Self::Storage(err) => f.debug_tuple("Storage").field(err).finish(),
            Self::Cas(err) => f.debug_tuple("Cas").field(err).finish(),
        }
    }
}

impl Display for NpmPackageHostErrorCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Local(local) => write!(f, "local={local}"),
            Self::Hashing(err) => write!(f, "inner_hashing={err}"),
            Self::Storage(err) => write!(f, "inner_storage={err}"),
            Self::Cas(err) => write!(f, "inner_cas={err}"),
        }
    }
}

impl Debug for LocalNpmPackageHostErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let forms = project_single_use_forms(&self.misrouted_single_use_inputs);
        f.debug_struct("LocalNpmPackageHostErrorParams")
            .field("cause", &self.cause)
            .field("misrouted_single_use_forms", &forms)
            .finish()
    }
}

impl Debug for MisroutedSingleUseErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MisroutedSingleUseErrorParams")
            .field("slot", &self.slot.name())
            .field("single_use_form", &self.wrapper.form_descriptor())
            .finish()
    }
}

impl Debug for NpmPackageHostErrorConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Local(params) => f.debug_tuple("Local").field(params).finish(),
            Self::MisroutedSingleUse(params) => {
                f.debug_tuple("MisroutedSingleUse").field(params).finish()
            }
            Self::Hashing(err) => f.debug_tuple("Hashing").field(err).finish(),
            Self::Storage(err) => f.debug_tuple("Storage").field(err).finish(),
            Self::Cas(err) => f.debug_tuple("Cas").field(err).finish(),
        }
    }
}

impl Debug for NpmPackageHostErrorParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let forms = project_single_use_forms(&self.misrouted_single_use_inputs);
        f.debug_struct("NpmPackageHostErrorParts")
            .field("cause", &self.cause)
            .field("misrouted_single_use_forms", &forms)
            .finish()
    }
}

impl Display for NpmPackageHostErrorParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "npm package_host error parts (member={}); {}",
            NPM_PACKAGE_HOST_MEMBER_IDENTIFIER.name(),
            self.cause
        )?;
        if !self.misrouted_single_use_inputs.is_empty() {
            f.write_str("; misrouted_single_use_forms=")?;
            fmt_single_use_form_map(f, &self.misrouted_single_use_inputs)?;
        }
        Ok(())
    }
}

impl Debug for NpmPackageHostErrorRecoverySplit {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let forms = project_single_use_forms(&self.misrouted_single_use_inputs);
        f.debug_struct("NpmPackageHostErrorRecoverySplit")
            .field("error", &self.error)
            .field("misrouted_single_use_forms", &forms)
            .finish()
    }
}

impl Display for NpmPackageHostErrorRecoverySplit {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.error)?;
        if !self.misrouted_single_use_inputs.is_empty() {
            f.write_str("; recovered_misrouted_single_use_forms=")?;
            fmt_single_use_form_map(f, &self.misrouted_single_use_inputs)?;
        }
        Ok(())
    }
}

impl Debug for NpmPackageHostError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let inner = &*self.inner;
        let forms = project_single_use_forms(&inner.misrouted_single_use_inputs);
        f.debug_struct("NpmPackageHostError")
            .field("member", &NPM_PACKAGE_HOST_MEMBER_IDENTIFIER.name())
            .field("category", &self.category().name())
            .field("disposition", &self.disposition().name())
            .field("cause", &inner.cause)
            .field("misrouted_single_use_forms", &forms)
            .finish()
    }
}

impl Display for NpmPackageHostError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let inner = &*self.inner;
        write!(
            f,
            "package_host member={} category={} disposition={}; {}",
            NPM_PACKAGE_HOST_MEMBER_IDENTIFIER.name(),
            self.category().name(),
            self.disposition().name(),
            inner.cause
        )?;
        if !inner.misrouted_single_use_inputs.is_empty() {
            f.write_str("; misrouted_single_use_forms=")?;
            fmt_single_use_form_map(f, &inner.misrouted_single_use_inputs)?;
        }
        Ok(())
    }
}

impl Error for NpmPackageHostError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.inner.cause {
            NpmPackageHostErrorCause::Local(local) => match local {
                NpmPackageHostLocalCause::AdapterDeclaration(err) => Some(err),
                NpmPackageHostLocalCause::PortDeclaration(err) => Some(err),
                NpmPackageHostLocalCause::LoopbackTransport { .. }
                | NpmPackageHostLocalCause::CallDeadlineExceeded { .. }
                | NpmPackageHostLocalCause::ConcurrencyLimitReached { .. }
                | NpmPackageHostLocalCause::PreParseRequestBounds { .. }
                | NpmPackageHostLocalCause::MalformedHttpRequest { .. }
                | NpmPackageHostLocalCause::LeastAuthorityViolation { .. }
                | NpmPackageHostLocalCause::CompetingAliasRoots { .. }
                | NpmPackageHostLocalCause::UnregisteredAlias { .. }
                | NpmPackageHostLocalCause::VerifiedTarballMismatch { .. }
                | NpmPackageHostLocalCause::PackumentSynthesis { .. } => None,
            },
            NpmPackageHostErrorCause::Hashing(err) => Some(err),
            NpmPackageHostErrorCause::Storage(err) => Some(err),
            NpmPackageHostErrorCause::Cas(err) => Some(err),
        }
    }
}
