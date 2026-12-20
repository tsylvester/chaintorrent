//! Family-error conversion, secret-free `Display`, and `std::error::Error` chaining for [`super::PlatformPathsPortProductError`].

use protocol_products::deployment_identity::DeploymentIdentityError;

use crate::declaration::{PlatformPathsInputSlot, PlatformPathsSlot, StoreRootKind};
use crate::error::{
    BorrowedStdError, NonReplayPlatformPathsRefusalDetail, PlatformPathsError,
    PlatformPathsFailedCapability, PlatformPathsFailureContext, PlatformPathsRecoveryAction,
    PreEffectMemberSourceRecoveryParams, PreEffectPlatformPathsDisposition,
    PreEffectRefusalRecoveryParams,
};

use super::interface_port::{
    PlatformPathsDiscoveryInput, PlatformPathsPortProductError, ProductErrorToFamilyErrorParams,
};

const fn build_context(
    params: ProductErrorToFamilyErrorParams,
    store_root: Option<StoreRootKind>,
    failed_capability: PlatformPathsFailedCapability,
    recovery_action: PlatformPathsRecoveryAction,
) -> PlatformPathsFailureContext {
    PlatformPathsFailureContext {
        execution_key: params.execution_key,
        member: params.member,
        principal_form: params.principal_form,
        store_root,
        failed_capability,
        recovery_action,
    }
}

fn receipt_form_refusal(
    params: ProductErrorToFamilyErrorParams,
    expected_slot: PlatformPathsSlot,
    store_root: Option<StoreRootKind>,
    failed_capability: PlatformPathsFailedCapability,
    recovery_action: PlatformPathsRecoveryAction,
) -> PlatformPathsError {
    PlatformPathsError::from_pre_effect_refusal_with_recovery(PreEffectRefusalRecoveryParams {
        disposition: PreEffectPlatformPathsDisposition::ValueRefusal,
        context: build_context(params, store_root, failed_capability, recovery_action),
        detail: NonReplayPlatformPathsRefusalDetail::ReceiptFormRefusal { expected_slot },
        unconsumed_single_use_inputs: PlatformPathsDiscoveryInput::empty_single_use_recovery(),
    })
}

fn opaque_value_refusal(
    err: PlatformPathsPortProductError,
    params: ProductErrorToFamilyErrorParams,
    store_root: Option<StoreRootKind>,
    failed_capability: PlatformPathsFailedCapability,
    recovery_action: PlatformPathsRecoveryAction,
) -> PlatformPathsError {
    PlatformPathsError::from_pre_effect_member_source_with_recovery(
        PreEffectMemberSourceRecoveryParams {
            disposition: PreEffectPlatformPathsDisposition::ValueRefusal,
            context: build_context(params, store_root, failed_capability, recovery_action),
            source: Box::new(err),
            unconsumed_single_use_inputs: PlatformPathsDiscoveryInput::empty_single_use_recovery(),
        },
    )
}

impl PlatformPathsPortProductError {
    /// Converts outer slot-form mismatches to `ReceiptFormRefusal` and boxes all other product, layout, scope, or digest refusals intact as opaque member sources under `ValueRefusal`.
    #[must_use]
    pub fn into_platform_paths_error(
        self,
        params: ProductErrorToFamilyErrorParams,
    ) -> PlatformPathsError {
        match self {
            Self::HolderPrincipalSlotFormMismatch { .. } => receipt_form_refusal(
                params,
                PlatformPathsSlot::Input(PlatformPathsInputSlot::HolderPrincipal),
                None,
                PlatformPathsFailedCapability::HolderPrincipalScope,
                PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions,
            ),
            Self::DeploymentIdentity(inner) => {
                if let DeploymentIdentityError::PrincipalIdFormMismatch { .. } = inner {
                    receipt_form_refusal(
                        params,
                        PlatformPathsSlot::Input(PlatformPathsInputSlot::HolderPrincipal),
                        None,
                        PlatformPathsFailedCapability::HolderPrincipalScope,
                        PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions,
                    )
                } else {
                    opaque_value_refusal(
                        Self::DeploymentIdentity(inner),
                        params,
                        None,
                        PlatformPathsFailedCapability::HolderPrincipalScope,
                        PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions,
                    )
                }
            }
            Self::HostTargetFormMismatch { .. } => receipt_form_refusal(
                params,
                PlatformPathsSlot::Input(PlatformPathsInputSlot::HostTarget),
                None,
                PlatformPathsFailedCapability::AdapterSelectionAndHostDetection,
                PlatformPathsRecoveryAction::SelectSupportedPlatformMember,
            ),
            Self::StoreRootFormMismatch { expected_form, .. } => {
                let kind = expected_form.store_root_kind();
                receipt_form_refusal(
                    params,
                    PlatformPathsSlot::Output(kind),
                    Some(kind),
                    PlatformPathsFailedCapability::StoreRootDirectoryLayout,
                    PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots,
                )
            }
            Self::EncodedStoreRootPrincipalFormMismatch {
                store_root_kind,
                expected_principal_form,
                decoded_principal_form,
            } => opaque_value_refusal(
                Self::EncodedStoreRootPrincipalFormMismatch {
                    store_root_kind,
                    expected_principal_form,
                    decoded_principal_form,
                },
                params,
                Some(store_root_kind),
                PlatformPathsFailedCapability::HolderPrincipalScope,
                PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions,
            ),
            err @ (Self::UnadmittedExecutionScope { .. } | Self::IdempotencyPrimitive(_)) => {
                opaque_value_refusal(
                    err,
                    params,
                    None,
                    PlatformPathsFailedCapability::ExecutionIdempotencyGuard,
                    PlatformPathsRecoveryAction::InspectExecutionStateWithFreshKey,
                )
            }
            err @ (Self::InvalidHostTargetEncodingLength { .. }
            | Self::EncodedHostTargetDescriptorMismatch { .. }) => opaque_value_refusal(
                err,
                params,
                None,
                PlatformPathsFailedCapability::AdapterSelectionAndHostDetection,
                PlatformPathsRecoveryAction::SelectSupportedPlatformMember,
            ),
            Self::InvalidStoreRootUtf8 { store_root_kind } => opaque_value_refusal(
                Self::InvalidStoreRootUtf8 { store_root_kind },
                params,
                Some(store_root_kind),
                PlatformPathsFailedCapability::StoreRootDirectoryLayout,
                PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots,
            ),
            Self::EmptyStoreRootPath { store_root_kind } => opaque_value_refusal(
                Self::EmptyStoreRootPath { store_root_kind },
                params,
                Some(store_root_kind),
                PlatformPathsFailedCapability::StoreRootDirectoryLayout,
                PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots,
            ),
            Self::StoreRootPathExceedsByteLimit {
                store_root_kind,
                actual_bytes,
                max_path_bytes,
            } => opaque_value_refusal(
                Self::StoreRootPathExceedsByteLimit {
                    store_root_kind,
                    actual_bytes,
                    max_path_bytes,
                },
                params,
                Some(store_root_kind),
                PlatformPathsFailedCapability::StoreRootDirectoryLayout,
                PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots,
            ),
            Self::InvalidStoreRootPathSyntax {
                store_root_kind,
                expected_syntax,
            } => opaque_value_refusal(
                Self::InvalidStoreRootPathSyntax {
                    store_root_kind,
                    expected_syntax,
                },
                params,
                Some(store_root_kind),
                PlatformPathsFailedCapability::StoreRootDirectoryLayout,
                PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots,
            ),
            Self::EncodedStoreRootDescriptorMismatch {
                expected_form,
                decoded_form,
            } => opaque_value_refusal(
                Self::EncodedStoreRootDescriptorMismatch {
                    expected_form,
                    decoded_form,
                },
                params,
                Some(expected_form.store_root_kind()),
                PlatformPathsFailedCapability::StoreRootDirectoryLayout,
                PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots,
            ),
            Self::MissingDiscoveredStoreRoot { missing_root } => opaque_value_refusal(
                Self::MissingDiscoveredStoreRoot { missing_root },
                params,
                Some(missing_root),
                PlatformPathsFailedCapability::StoreRootDirectoryLayout,
                PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots,
            ),
            Self::CoincidingStoreRootDirectories {
                left_root,
                right_root,
            } => opaque_value_refusal(
                Self::CoincidingStoreRootDirectories {
                    left_root,
                    right_root,
                },
                params,
                Some(left_root),
                PlatformPathsFailedCapability::StoreRootDirectoryLayout,
                PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots,
            ),
            err @ (Self::Declaration(_)
            | Self::SecretWrapper(_)
            | Self::UnrecognizedIdentifierName { .. }
            | Self::OutOfRangeWireCode { .. }
            | Self::EmptyProductEncoding
            | Self::ProductEncodingExceedsMaximum { .. }
            | Self::UnsupportedProductEncodingVersion { .. }
            | Self::DigestContextExceedsMaximum { .. }
            | Self::DigestTranscriptLengthOverflow { .. }
            | Self::TruncatedStoreRootHeader { .. }
            | Self::StoreRootPayloadLengthMismatch { .. }
            | Self::DiscoveredOutputFormsMismatch) => opaque_value_refusal(
                err,
                params,
                None,
                PlatformPathsFailedCapability::StoreRootDirectoryLayout,
                PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots,
            ),
        }
    }
}

impl std::fmt::Display for PlatformPathsPortProductError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Declaration(err) => write!(f, "platform-paths declaration error: {err}"),
            Self::DeploymentIdentity(err) => {
                write!(f, "platform-paths deployment identity error: {err}")
            }
            Self::SecretWrapper(err) => write!(f, "platform-paths secret wrapper error: {err}"),
            Self::IdempotencyPrimitive(err) => {
                write!(f, "platform-paths idempotency primitive error: {err}")
            }
            Self::UnrecognizedIdentifierName { domain } => write!(
                f,
                "unrecognized platform-paths port {} identifier spelling",
                domain.name()
            ),
            Self::OutOfRangeWireCode { domain, wire_code } => write!(
                f,
                "out-of-range platform-paths port {} wire code: {wire_code}",
                domain.name()
            ),
            Self::EmptyProductEncoding => {
                f.write_str("platform-paths boundary product encoding is empty")
            }
            Self::ProductEncodingExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "platform-paths product encoding length {actual_bytes} exceeds maximum {max_bytes} bytes"
            ),
            Self::UnsupportedProductEncodingVersion { wire_code } => write!(
                f,
                "unsupported platform-paths product encoding version wire code: {wire_code}"
            ),
            Self::DigestContextExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "platform-paths digest context length {actual_bytes} exceeds maximum {max_bytes} bytes"
            ),
            Self::DigestTranscriptLengthOverflow {
                context_bytes,
                payload_bytes,
            } => write!(
                f,
                "platform-paths digest transcript length overflow (context={context_bytes}, payload={payload_bytes})"
            ),
            Self::HostTargetFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "host-target form mismatch: expected {} / {} / {}, got {} / {} / {}",
                expected_form.path_syntax().name(),
                expected_form.architecture().name(),
                expected_form.permission_scope().name(),
                actual_form.path_syntax().name(),
                actual_form.architecture().name(),
                actual_form.permission_scope().name()
            ),
            Self::InvalidHostTargetEncodingLength {
                actual_bytes,
                expected_bytes,
            } => write!(
                f,
                "invalid host-target V1 encoding length: got {actual_bytes} bytes, expected {expected_bytes}"
            ),
            Self::EncodedHostTargetDescriptorMismatch {
                expected_form,
                decoded_form,
            } => write!(
                f,
                "encoded host-target descriptor mismatch: expected {} / {} / {}, decoded {} / {} / {}",
                expected_form.path_syntax().name(),
                expected_form.architecture().name(),
                expected_form.permission_scope().name(),
                decoded_form.path_syntax().name(),
                decoded_form.architecture().name(),
                decoded_form.permission_scope().name()
            ),
            Self::StoreRootFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "store-root form mismatch: expected {} ({} / {} / {}B), got {} ({} / {} / {}B)",
                expected_form.store_root_kind().name(),
                expected_form.path_syntax().name(),
                expected_form.permission_scope().name(),
                expected_form.max_path_bytes(),
                actual_form.store_root_kind().name(),
                actual_form.path_syntax().name(),
                actual_form.permission_scope().name(),
                actual_form.max_path_bytes()
            ),
            Self::TruncatedStoreRootHeader {
                actual_bytes,
                min_header_bytes,
            } => write!(
                f,
                "truncated store-root V1 header: got {actual_bytes} bytes, minimum {min_header_bytes}"
            ),
            Self::StoreRootPayloadLengthMismatch {
                declared_path_bytes,
                actual_payload_bytes,
            } => write!(
                f,
                "store-root V1 payload length mismatch: declared {declared_path_bytes} bytes, actual {actual_payload_bytes}"
            ),
            Self::InvalidStoreRootUtf8 { store_root_kind } => write!(
                f,
                "invalid UTF-8 directory path bytes for store root {}",
                store_root_kind.name()
            ),
            Self::EmptyStoreRootPath { store_root_kind } => write!(
                f,
                "empty directory path for store root {}",
                store_root_kind.name()
            ),
            Self::StoreRootPathExceedsByteLimit {
                store_root_kind,
                actual_bytes,
                max_path_bytes,
            } => write!(
                f,
                "directory path for store root {} is {actual_bytes} bytes, exceeding ceiling {max_path_bytes}",
                store_root_kind.name()
            ),
            Self::InvalidStoreRootPathSyntax {
                store_root_kind,
                expected_syntax,
            } => write!(
                f,
                "invalid {} directory path syntax for store root {}",
                expected_syntax.name(),
                store_root_kind.name()
            ),
            Self::EncodedStoreRootPrincipalFormMismatch {
                store_root_kind,
                expected_principal_form,
                decoded_principal_form,
            } => write!(
                f,
                "encoded store-root {} principal form mismatch: expected {}, decoded {}",
                store_root_kind.name(),
                expected_principal_form.name(),
                decoded_principal_form.name()
            ),
            Self::EncodedStoreRootDescriptorMismatch {
                expected_form,
                decoded_form,
            } => write!(
                f,
                "encoded store-root descriptor mismatch: expected {} ({} / {} / {}B), decoded {} ({} / {} / {}B)",
                expected_form.store_root_kind().name(),
                expected_form.path_syntax().name(),
                expected_form.permission_scope().name(),
                expected_form.max_path_bytes(),
                decoded_form.store_root_kind().name(),
                decoded_form.path_syntax().name(),
                decoded_form.permission_scope().name(),
                decoded_form.max_path_bytes()
            ),
            Self::MissingDiscoveredStoreRoot { missing_root } => write!(
                f,
                "missing required ST-02 store root {} in discovered bundle",
                missing_root.name()
            ),
            Self::DiscoveredOutputFormsMismatch => {
                f.write_str("discovered platform paths output forms disagree with expected forms")
            }
            Self::CoincidingStoreRootDirectories {
                left_root,
                right_root,
            } => write!(
                f,
                "store roots {} and {} coincide or nest inside one another",
                left_root.name(),
                right_root.name()
            ),
            Self::HolderPrincipalSlotFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "holder-principal slot form mismatch: expected {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::UnadmittedExecutionScope { scope_kind } => write!(
                f,
                "execution scope {} is not admitted by selected platform-paths member",
                scope_kind.name()
            ),
        }
    }
}

impl std::error::Error for PlatformPathsPortProductError {
    fn source(&self) -> Option<BorrowedStdError<'_>> {
        match self {
            Self::Declaration(err) => Some(err),
            Self::DeploymentIdentity(err) => Some(err),
            Self::SecretWrapper(err) => Some(err),
            Self::IdempotencyPrimitive(err) => Some(err),
            Self::UnrecognizedIdentifierName { .. }
            | Self::OutOfRangeWireCode { .. }
            | Self::EmptyProductEncoding
            | Self::ProductEncodingExceedsMaximum { .. }
            | Self::UnsupportedProductEncodingVersion { .. }
            | Self::DigestContextExceedsMaximum { .. }
            | Self::DigestTranscriptLengthOverflow { .. }
            | Self::HostTargetFormMismatch { .. }
            | Self::InvalidHostTargetEncodingLength { .. }
            | Self::EncodedHostTargetDescriptorMismatch { .. }
            | Self::StoreRootFormMismatch { .. }
            | Self::TruncatedStoreRootHeader { .. }
            | Self::StoreRootPayloadLengthMismatch { .. }
            | Self::InvalidStoreRootUtf8 { .. }
            | Self::EmptyStoreRootPath { .. }
            | Self::StoreRootPathExceedsByteLimit { .. }
            | Self::InvalidStoreRootPathSyntax { .. }
            | Self::EncodedStoreRootPrincipalFormMismatch { .. }
            | Self::EncodedStoreRootDescriptorMismatch { .. }
            | Self::MissingDiscoveredStoreRoot { .. }
            | Self::DiscoveredOutputFormsMismatch
            | Self::CoincidingStoreRootDirectories { .. }
            | Self::HolderPrincipalSlotFormMismatch { .. }
            | Self::UnadmittedExecutionScope { .. } => None,
        }
    }
}
