//! Secret-free `Debug`, `Display`, and `std::error::Error` implementations for [`super`].

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};
use protocol_products::merkle_commitment::CtMerkle512Root;

use crate::declaration::{CompetingAssetRoots, PackageHostInputSlot};

#[cfg(any(test, feature = "test-support"))]
use super::interface::SamplePackageHostMemberError;
use super::interface::{
    PackageHostAuthorityViolation, PackageHostError, PackageHostErrorCause,
    PackageHostErrorConstructorParams, PackageHostErrorParts, PackageHostRefusalDetail,
    PackumentSynthesisFailureReason, PostCustodyMemberErrorParams, PreEffectMemberErrorParams,
    PreEffectPackageHostRefusalDetail, PreEffectRefusalErrorParams,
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

fn fmt_ct_merkle_root_hex(f: &mut Formatter<'_>, root: &CtMerkle512Root) -> std::fmt::Result {
    for &byte in root.as_bytes() {
        write!(f, "{byte:02x}")?;
    }
    Ok(())
}

fn fmt_competing_roots_hex(
    f: &mut Formatter<'_>,
    competing_roots: &CompetingAssetRoots,
) -> std::fmt::Result {
    f.write_str("[")?;
    for (index, root) in competing_roots.roots().iter().enumerate() {
        if index > 0 {
            f.write_str(", ")?;
        }
        fmt_ct_merkle_root_hex(f, root)?;
    }
    f.write_str("]")
}

fn fmt_authority_violation(
    f: &mut Formatter<'_>,
    violation: &PackageHostAuthorityViolation,
) -> std::fmt::Result {
    match violation {
        PackageHostAuthorityViolation::WriteVerbOnReadOnlyEndpoint => {
            f.write_str(violation.kind_name())
        }
        PackageHostAuthorityViolation::SingleUseInputOnReadOnlySlot {
            slot,
            single_use_form,
        } => write!(
            f,
            "{}(slot={}, single_use_form={single_use_form})",
            violation.kind_name(),
            slot.name()
        ),
        PackageHostAuthorityViolation::SecretMaterialExposure { secret_form } => {
            write!(f, "{}(secret_form={secret_form})", violation.kind_name())
        }
        PackageHostAuthorityViolation::NonExecutionIdempotencyScope { scope_kind } => write!(
            f,
            "{}(scope_kind={})",
            violation.kind_name(),
            scope_kind.name()
        ),
    }
}

fn fmt_packument_reason(
    f: &mut Formatter<'_>,
    reason: &PackumentSynthesisFailureReason,
) -> std::fmt::Result {
    match reason {
        PackumentSynthesisFailureReason::NoDecryptableVersions => f.write_str(reason.kind_name()),
        PackumentSynthesisFailureReason::DanglingDistTag {
            dist_tag,
            referenced_version,
        } => write!(
            f,
            "{}(dist_tag={}, referenced_version={})",
            reason.kind_name(),
            dist_tag.as_str(),
            referenced_version.as_str()
        ),
        PackumentSynthesisFailureReason::NonCanonicalTarballHost { expected_host } => write!(
            f,
            "{}(expected_host={})",
            reason.kind_name(),
            expected_host.as_str()
        ),
    }
}

fn fmt_refusal_detail(
    f: &mut Formatter<'_>,
    detail: &PackageHostRefusalDetail,
) -> std::fmt::Result {
    match detail {
        PackageHostRefusalDetail::ReceiptFormRefusal { expected_slot } => write!(
            f,
            "{}(expected_slot={})",
            detail.detail_name(),
            expected_slot.name()
        ),
        PackageHostRefusalDetail::UnselectedIdentifier { identifier } => write!(
            f,
            "{}(identifier={})",
            detail.detail_name(),
            identifier.name()
        ),
        PackageHostRefusalDetail::ReplayedFailure { outcome } => write!(
            f,
            "{}(fact_kind={}, fencing_token={})",
            detail.detail_name(),
            outcome.observation().fact_kind().name(),
            outcome.fencing_token().sequence()
        ),
        PackageHostRefusalDetail::LiveLeaseConflict
        | PackageHostRefusalDetail::KeyPayloadMismatch
        | PackageHostRefusalDetail::AlreadyClaimedSingleUseOutput => {
            f.write_str(detail.detail_name())
        }
        PackageHostRefusalDetail::Declaration(err) => {
            write!(f, "{}({err})", detail.detail_name())
        }
        PackageHostRefusalDetail::PreParseRequestSizeBounds {
            actual_bytes,
            ceiling,
        } => write!(
            f,
            "{}(actual_bytes={actual_bytes}, ceiling_bytes={})",
            detail.detail_name(),
            ceiling.max_bytes()
        ),
        PackageHostRefusalDetail::LeastAuthorityViolation { scope, violation } => {
            write!(
                f,
                "{}(scope={}, violation=",
                detail.detail_name(),
                scope.name()
            )?;
            fmt_authority_violation(f, violation)?;
            f.write_str(")")
        }
        PackageHostRefusalDetail::UnsupportedCommitmentOrDeploymentForm {
            namespace,
            commitment_scheme,
            deployment_id_form,
        } => write!(
            f,
            "{}(namespace={}, commitment_scheme={}, deployment_id_form={})",
            detail.detail_name(),
            namespace.name(),
            commitment_scheme.name(),
            deployment_id_form.name()
        ),
        PackageHostRefusalDetail::CompetingAliasRoots {
            alias_key,
            evidence_policy,
            competing_roots,
        } => {
            write!(
                f,
                "{}(alias={}, evidence_policy={}, competing_roots=",
                detail.detail_name(),
                alias_key.opaque_key_string(),
                evidence_policy.name()
            )?;
            fmt_competing_roots_hex(f, competing_roots)?;
            f.write_str(")")
        }
        PackageHostRefusalDetail::UnregisteredPackageAlias { alias_key } => write!(
            f,
            "{}(alias={})",
            detail.detail_name(),
            alias_key.opaque_key_string()
        ),
        PackageHostRefusalDetail::VerifiedTarballRootMismatch {
            alias_key,
            expected_root,
            deployment_id,
        } => {
            write!(
                f,
                "{}(alias={}, expected_root=",
                detail.detail_name(),
                alias_key.opaque_key_string()
            )?;
            fmt_ct_merkle_root_hex(f, expected_root)?;
            write!(
                f,
                ", deployment_id_form={})",
                deployment_id.form_descriptor().name()
            )
        }
        PackageHostRefusalDetail::PackumentSynthesis {
            package_name,
            upstream_availability,
            reason,
        } => {
            write!(
                f,
                "{}(package={}, upstream_availability={}, reason=",
                detail.detail_name(),
                package_name.as_str(),
                upstream_availability.name()
            )?;
            fmt_packument_reason(f, reason)?;
            f.write_str(")")
        }
    }
}

impl Display for PreEffectPackageHostRefusalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        fmt_refusal_detail(f, &self.clone().into_refusal_detail())
    }
}

impl Display for PackageHostRefusalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        fmt_refusal_detail(f, self)
    }
}

impl Debug for PackageHostErrorCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MemberSource { member, source } => f
                .debug_struct("MemberSource")
                .field("member", &member.name())
                .field("source", source)
                .finish(),
            Self::RefusalDetail(detail) => f.debug_tuple("RefusalDetail").field(detail).finish(),
        }
    }
}

impl Display for PackageHostErrorCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MemberSource { member, source } => {
                write!(f, "member={} source={source}", member.name())
            }
            Self::RefusalDetail(detail) => write!(f, "refusal={detail}"),
        }
    }
}

impl Debug for PreEffectMemberErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let forms = project_single_use_forms(&self.unconsumed_single_use_inputs);
        f.debug_struct("PreEffectMemberErrorParams")
            .field("member", &self.member.name())
            .field("disposition", &self.disposition.name())
            .field("source", &self.source)
            .field("unconsumed_single_use_forms", &forms)
            .finish()
    }
}

impl Debug for PostCustodyMemberErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostCustodyMemberErrorParams")
            .field("member", &self.member.name())
            .field("disposition", &self.disposition.name())
            .field("source", &self.source)
            .finish()
    }
}

impl Debug for PreEffectRefusalErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let forms = project_single_use_forms(&self.unconsumed_single_use_inputs);
        f.debug_struct("PreEffectRefusalErrorParams")
            .field("detail", &self.detail)
            .field("unconsumed_single_use_forms", &forms)
            .finish()
    }
}

impl Debug for PackageHostErrorConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PreEffectMember(params) => {
                f.debug_tuple("PreEffectMember").field(params).finish()
            }
            Self::PostCustodyMember(params) => {
                f.debug_tuple("PostCustodyMember").field(params).finish()
            }
            Self::PreEffectRefusal(params) => {
                f.debug_tuple("PreEffectRefusal").field(params).finish()
            }
            Self::ReplayedFailure(params) => {
                f.debug_tuple("ReplayedFailure").field(params).finish()
            }
        }
    }
}

impl Debug for PackageHostErrorParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let forms = project_single_use_forms(&self.unconsumed_single_use_inputs);
        f.debug_struct("PackageHostErrorParts")
            .field("disposition", &self.disposition.name())
            .field("cause", &self.cause)
            .field("unconsumed_single_use_forms", &forms)
            .finish()
    }
}

impl Display for PackageHostErrorParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "package_host error (disposition={}); {}",
            self.disposition.name(),
            self.cause
        )?;
        if !self.unconsumed_single_use_inputs.is_empty() {
            f.write_str("; unconsumed_single_use_forms=")?;
            fmt_single_use_form_map(f, &self.unconsumed_single_use_inputs)?;
        }
        Ok(())
    }
}

impl Debug for PackageHostError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let inner = &*self.inner;
        let forms = project_single_use_forms(&inner.unconsumed_single_use_inputs);
        f.debug_struct("PackageHostError")
            .field("disposition", &inner.disposition.name())
            .field("cause", &inner.cause)
            .field("unconsumed_single_use_forms", &forms)
            .finish()
    }
}

impl Display for PackageHostError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let inner = &*self.inner;
        write!(
            f,
            "package_host error (disposition={}); {}",
            inner.disposition.name(),
            inner.cause
        )?;
        if !inner.unconsumed_single_use_inputs.is_empty() {
            f.write_str("; unconsumed_single_use_forms=")?;
            fmt_single_use_form_map(f, &inner.unconsumed_single_use_inputs)?;
        }
        Ok(())
    }
}

impl Error for PackageHostError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.inner.cause {
            PackageHostErrorCause::MemberSource { source, .. } => {
                let err: &(dyn Error + 'static) = source.as_ref();
                Some(err)
            }
            PackageHostErrorCause::RefusalDetail(detail) => match detail {
                PackageHostRefusalDetail::Declaration(declaration_error) => Some(declaration_error),
                PackageHostRefusalDetail::ReceiptFormRefusal { .. }
                | PackageHostRefusalDetail::UnselectedIdentifier { .. }
                | PackageHostRefusalDetail::ReplayedFailure { .. }
                | PackageHostRefusalDetail::LiveLeaseConflict
                | PackageHostRefusalDetail::KeyPayloadMismatch
                | PackageHostRefusalDetail::AlreadyClaimedSingleUseOutput
                | PackageHostRefusalDetail::PreParseRequestSizeBounds { .. }
                | PackageHostRefusalDetail::LeastAuthorityViolation { .. }
                | PackageHostRefusalDetail::UnsupportedCommitmentOrDeploymentForm { .. }
                | PackageHostRefusalDetail::CompetingAliasRoots { .. }
                | PackageHostRefusalDetail::UnregisteredPackageAlias { .. }
                | PackageHostRefusalDetail::VerifiedTarballRootMismatch { .. }
                | PackageHostRefusalDetail::PackumentSynthesis { .. } => None,
            },
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Display for SamplePackageHostMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.label)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Error for SamplePackageHostMemberError {}
