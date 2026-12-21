//! `test-support` builders, `Overrides` structs, and untrusted byte-wrapping helpers for lifecycle commands and single-use authorizations in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides, MIN_ISSUED_AT_UNIX_MILLIS,
    build_fencing_token,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    MAX_SINGLE_USE_BYTE_LENGTH, PublicSingleUseMaterialKind, SingleUseCommitReceipt,
    SingleUseCommitReceiptOverrides, SingleUseFormDescriptor, SingleUseMaterial, SingleUseScope,
    SingleUseWrapper, SingleUseWrapperConstructorParams, SingleUseWrapperError,
    build_single_use_commit_receipt,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteId, CompatibilitySuiteIdConstructorParamsOverrides, PrincipalId,
    PrincipalIdConstructorParamsOverrides, build_compatibility_suite_id, build_principal_id,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind,
    MerkleRootConstructorParamsOverrides, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParamsOverrides, MerkleRootView, build_merkle_root,
    build_merkle_root_product,
};

use super::interface::{
    LIFECYCLE_CONFIRMATION_NONCE_BYTES, LifecycleAuthorizationKind, LifecycleHostPlatform,
    LifecycleLockScope, LifecycleOperationKind, LifecyclePrivilegeScope, LifecycleRestartPolicy,
    MIN_LIFECYCLE_DEADLINE_MILLIS, MIN_LIFECYCLE_LEASE_TTL_MILLIS,
};
use super::interface_error::LifecycleDeclarationError;
use super::interface_forms::{
    LifecycleAuthorizationFormDescriptor, LifecycleCommandFormDescriptor,
    LifecycleOutcomeFormDescriptor, LifecycleUnitName,
};
use super::interface_products::{
    LifecycleAuthorizationReceiptParams, LifecycleAuthorizationView, LifecycleCommandProduct,
    LifecycleCommandProductConstructorParams, LifecycleCommandProductReceiptParams,
    LifecycleCommandView, LifecycleExpectedCommandRelation, LifecycleLockCommandView,
    LifecycleOutcomeProduct, LifecycleProductKeyedDigestParams, LifecycleServiceCommandView,
    SingleUseLifecycleAuthorizationCommitError, SingleUseLifecycleAuthorizationCommitOutcome,
    SingleUseLifecycleAuthorizationConstructorParams, SingleUseLifecycleAuthorizationProduct,
    SingleUseLifecycleAuthorizationTryNewReturn,
};
use super::mock::{
    LifecycleAuthorizationFormDescriptorOverrides, LifecycleUnitNameConstructorParamsOverrides,
    build_lifecycle_authorization_form_descriptor, build_lifecycle_unit_name,
};

/// Optional field overrides for [`build_lifecycle_product_keyed_digest_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LifecycleProductKeyedDigestParamsOverrides<'a> {
    /// Optional replacement `KMAC256` PRF key slice.
    pub digest_key: Option<&'a [u8]>,
    /// Optional replacement caller context slice.
    pub context: Option<&'a [u8]>,
}

/// Builds valid [`LifecycleProductKeyedDigestParams`] handing the borrowed [`SecretWrapper`] ahead of `overrides`.
#[must_use]
pub fn build_lifecycle_product_keyed_digest_params<'a>(
    secret: &'a SecretWrapper,
    overrides: LifecycleProductKeyedDigestParamsOverrides<'a>,
) -> LifecycleProductKeyedDigestParams<'a> {
    LifecycleProductKeyedDigestParams {
        secret,
        digest_key: overrides
            .digest_key
            .unwrap_or(b"lifecycle-port-test-digest-key"),
        context: overrides.context.unwrap_or(b"lifecycle-stage-context"),
    }
}

/// Optional field overrides for [`build_lifecycle_lock_command_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct LifecycleLockCommandViewOverrides {
    /// Optional replacement lock operation.
    pub operation: Option<LifecycleOperationKind>,
    /// Optional replacement host platform.
    pub host_platform: Option<LifecycleHostPlatform>,
    /// Optional replacement privilege scope.
    pub privilege_scope: Option<LifecyclePrivilegeScope>,
    /// Optional replacement lock scope.
    pub lock_scope: Option<LifecycleLockScope>,
    /// Optional replacement holder principal.
    pub owner_principal: Option<PrincipalId>,
    /// Optional replacement canonical lock unit name.
    pub service_unit_id: Option<LifecycleUnitName>,
    /// Optional replacement fencing token.
    pub fencing_token: Option<FencingToken>,
    /// Optional replacement lease TTL in milliseconds.
    pub lease_ttl_millis: Option<u64>,
}

/// Builds a valid [`LifecycleLockCommandView`].
#[must_use]
pub fn build_lifecycle_lock_command_view(
    overrides: LifecycleLockCommandViewOverrides,
) -> LifecycleLockCommandView {
    LifecycleLockCommandView {
        operation: overrides
            .operation
            .unwrap_or(LifecycleOperationKind::AcquireLock),
        host_platform: overrides
            .host_platform
            .unwrap_or(LifecycleHostPlatform::Linux),
        privilege_scope: overrides
            .privilege_scope
            .unwrap_or(LifecyclePrivilegeScope::UserPersistent),
        lock_scope: overrides
            .lock_scope
            .unwrap_or(LifecycleLockScope::UserPrincipalSingleInstance),
        owner_principal: overrides.owner_principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        service_unit_id: overrides.service_unit_id.unwrap_or_else(|| {
            build_lifecycle_unit_name(LifecycleUnitNameConstructorParamsOverrides::default())
        }),
        fencing_token: overrides.fencing_token.unwrap_or_else(|| {
            build_fencing_token(FencingTokenConstructorParamsOverrides::default())
        }),
        lease_ttl_millis: overrides
            .lease_ttl_millis
            .unwrap_or(MIN_LIFECYCLE_LEASE_TTL_MILLIS),
    }
}

/// Optional field overrides for [`build_lifecycle_service_command_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LifecycleServiceCommandViewOverrides {
    /// Optional replacement daemon service operation.
    pub operation: Option<LifecycleOperationKind>,
    /// Optional replacement host platform.
    pub host_platform: Option<LifecycleHostPlatform>,
    /// Optional replacement privilege scope.
    pub privilege_scope: Option<LifecyclePrivilegeScope>,
    /// Optional replacement lock scope.
    pub lock_scope: Option<LifecycleLockScope>,
    /// Optional replacement holder principal.
    pub owner_principal: Option<PrincipalId>,
    /// Optional replacement canonical service unit name.
    pub service_unit_id: Option<LifecycleUnitName>,
    /// Optional replacement compatibility suite identifier.
    pub compatibility_suite_id: Option<CompatibilitySuiteId>,
    /// Optional replacement authenticated daemon binary commitment.
    pub binary_commitment: Option<MerkleRootProduct>,
    /// Optional replacement restart policy.
    pub restart_policy: Option<LifecycleRestartPolicy>,
    /// Optional replacement boot auto-start flag.
    pub enable_on_boot: Option<bool>,
    /// Optional replacement fencing token.
    pub fencing_token: Option<FencingToken>,
    /// Optional replacement operation deadline in milliseconds.
    pub operation_deadline_millis: Option<u64>,
}

/// Builds a valid [`LifecycleServiceCommandView`].
#[must_use]
pub fn build_lifecycle_service_command_view(
    overrides: LifecycleServiceCommandViewOverrides,
) -> LifecycleServiceCommandView {
    LifecycleServiceCommandView {
        operation: overrides
            .operation
            .unwrap_or(LifecycleOperationKind::InstallService),
        host_platform: overrides
            .host_platform
            .unwrap_or(LifecycleHostPlatform::Linux),
        privilege_scope: overrides
            .privilege_scope
            .unwrap_or(LifecyclePrivilegeScope::UserPersistent),
        lock_scope: overrides
            .lock_scope
            .unwrap_or(LifecycleLockScope::UserPrincipalSingleInstance),
        owner_principal: overrides.owner_principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        service_unit_id: overrides.service_unit_id.unwrap_or_else(|| {
            build_lifecycle_unit_name(LifecycleUnitNameConstructorParamsOverrides::default())
        }),
        compatibility_suite_id: overrides.compatibility_suite_id.unwrap_or_else(|| {
            build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides::default())
        }),
        binary_commitment: overrides.binary_commitment.unwrap_or_else(|| {
            build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
                form: Some(MerkleRootForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::FieldFrame,
                }),
                view: Some(MerkleRootView::PlaintextPublic {
                    root: build_merkle_root(MerkleRootConstructorParamsOverrides {
                        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                        bytes: Some([0x5A_u8; MERKLE_ROOT_BYTE_LENGTH]),
                    }),
                }),
            })
        }),
        restart_policy: overrides
            .restart_policy
            .unwrap_or(LifecycleRestartPolicy::OnFailure),
        enable_on_boot: overrides.enable_on_boot.unwrap_or(true),
        fencing_token: overrides.fencing_token.unwrap_or_else(|| {
            build_fencing_token(FencingTokenConstructorParamsOverrides::default())
        }),
        operation_deadline_millis: overrides
            .operation_deadline_millis
            .unwrap_or(MIN_LIFECYCLE_DEADLINE_MILLIS),
    }
}

/// Optional field overrides for [`build_lifecycle_command_product_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LifecycleCommandProductConstructorParamsOverrides {
    /// Optional replacement command form descriptor.
    pub form_descriptor: Option<LifecycleCommandFormDescriptor>,
    /// Optional replacement command view.
    pub view: Option<LifecycleCommandView>,
}

/// Builds valid [`LifecycleCommandProductConstructorParams`].
#[must_use]
pub fn build_lifecycle_command_product_constructor_params(
    overrides: LifecycleCommandProductConstructorParamsOverrides,
) -> LifecycleCommandProductConstructorParams {
    let view = overrides.view.unwrap_or_else(|| {
        LifecycleCommandView::DaemonService(build_lifecycle_service_command_view(
            LifecycleServiceCommandViewOverrides::default(),
        ))
    });
    let form_descriptor = overrides
        .form_descriptor
        .unwrap_or_else(|| view.form_descriptor());
    LifecycleCommandProductConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a real validated [`LifecycleCommandProduct`].
#[must_use]
pub fn build_lifecycle_command_product(
    overrides: LifecycleCommandProductConstructorParamsOverrides,
) -> LifecycleCommandProduct {
    LifecycleCommandProduct::try_new(build_lifecycle_command_product_constructor_params(
        overrides,
    ))
    .expect("default lifecycle command product constructor params must be valid")
}

/// Optional field overrides for [`build_lifecycle_command_product_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LifecycleCommandProductReceiptParamsOverrides {
    /// Optional replacement accepted command form descriptor.
    pub accepted_form: Option<LifecycleCommandFormDescriptor>,
}

/// Builds valid [`LifecycleCommandProductReceiptParams`].
#[must_use]
pub fn build_lifecycle_command_product_receipt_params(
    overrides: LifecycleCommandProductReceiptParamsOverrides,
) -> LifecycleCommandProductReceiptParams {
    LifecycleCommandProductReceiptParams {
        accepted_form: overrides.accepted_form.unwrap_or_else(|| {
            build_lifecycle_command_product(
                LifecycleCommandProductConstructorParamsOverrides::default(),
            )
            .form_descriptor()
        }),
    }
}

/// Optional field overrides for [`build_lifecycle_authorization_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct LifecycleAuthorizationViewOverrides {
    /// Optional replacement authorization kind.
    pub authorization_kind: Option<LifecycleAuthorizationKind>,
    /// Optional replacement privilege scope.
    pub privilege_scope: Option<LifecyclePrivilegeScope>,
    /// Optional replacement lock scope.
    pub lock_scope: Option<LifecycleLockScope>,
    /// Optional replacement holder principal.
    pub owner_principal: Option<PrincipalId>,
    /// Optional replacement canonical unit name.
    pub service_unit_id: Option<LifecycleUnitName>,
    /// Optional replacement confirmation nonce.
    pub confirmation_nonce: Option<[u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES]>,
    /// Optional replacement minimum fencing token.
    pub minimum_fencing_token: Option<FencingToken>,
    /// Optional replacement issue timestamp in Unix milliseconds.
    pub issued_at_unix_millis: Option<u64>,
}

/// Builds a valid [`LifecycleAuthorizationView`].
#[must_use]
pub fn build_lifecycle_authorization_view(
    overrides: LifecycleAuthorizationViewOverrides,
) -> LifecycleAuthorizationView {
    LifecycleAuthorizationView {
        authorization_kind: overrides
            .authorization_kind
            .unwrap_or(LifecycleAuthorizationKind::PresenceConfirmedMutation),
        privilege_scope: overrides
            .privilege_scope
            .unwrap_or(LifecyclePrivilegeScope::UserPersistent),
        lock_scope: overrides
            .lock_scope
            .unwrap_or(LifecycleLockScope::UserPrincipalSingleInstance),
        owner_principal: overrides.owner_principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        service_unit_id: overrides.service_unit_id.unwrap_or_else(|| {
            build_lifecycle_unit_name(LifecycleUnitNameConstructorParamsOverrides::default())
        }),
        confirmation_nonce: overrides
            .confirmation_nonce
            .unwrap_or([0x42_u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES]),
        minimum_fencing_token: overrides.minimum_fencing_token.unwrap_or_else(|| {
            build_fencing_token(FencingTokenConstructorParamsOverrides::default())
        }),
        issued_at_unix_millis: overrides
            .issued_at_unix_millis
            .unwrap_or(MIN_ISSUED_AT_UNIX_MILLIS),
    }
}

/// Optional field overrides for [`build_single_use_lifecycle_authorization_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SingleUseLifecycleAuthorizationConstructorParamsOverrides {
    /// Optional replacement authorization form descriptor.
    pub form_descriptor: Option<LifecycleAuthorizationFormDescriptor>,
    /// Optional replacement authorization view.
    pub view: Option<LifecycleAuthorizationView>,
}

/// Builds valid [`SingleUseLifecycleAuthorizationConstructorParams`].
#[must_use]
pub fn build_single_use_lifecycle_authorization_constructor_params(
    overrides: SingleUseLifecycleAuthorizationConstructorParamsOverrides,
) -> SingleUseLifecycleAuthorizationConstructorParams {
    let view = overrides.view.unwrap_or_else(|| {
        build_lifecycle_authorization_view(LifecycleAuthorizationViewOverrides::default())
    });
    let form_descriptor = overrides
        .form_descriptor
        .unwrap_or_else(|| view.form_descriptor());
    SingleUseLifecycleAuthorizationConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a real validated move-only [`SingleUseLifecycleAuthorizationProduct`].
#[must_use]
pub fn build_single_use_lifecycle_authorization_product(
    overrides: SingleUseLifecycleAuthorizationConstructorParamsOverrides,
) -> SingleUseLifecycleAuthorizationProduct {
    SingleUseLifecycleAuthorizationProduct::try_new(
        build_single_use_lifecycle_authorization_constructor_params(overrides),
    )
    .expect("default single-use lifecycle authorization constructor params must be valid")
}

/// Optional field overrides for [`build_lifecycle_expected_command_relation`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LifecycleExpectedCommandRelationOverrides {
    /// Optional replacement accepted command form descriptor.
    pub accepted_command_form: Option<LifecycleCommandFormDescriptor>,
}

/// Builds valid [`LifecycleExpectedCommandRelation`] handing the borrowed command ahead of `overrides`.
#[must_use]
pub fn build_lifecycle_expected_command_relation<'a>(
    command: &'a LifecycleCommandProduct,
    overrides: LifecycleExpectedCommandRelationOverrides,
) -> LifecycleExpectedCommandRelation<'a> {
    LifecycleExpectedCommandRelation {
        command,
        accepted_command_form: overrides
            .accepted_command_form
            .unwrap_or_else(|| command.form_descriptor()),
    }
}

/// Optional field overrides for [`build_lifecycle_authorization_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LifecycleAuthorizationReceiptParamsOverrides<'a> {
    /// Optional replacement accepted authorization form descriptor.
    pub accepted_form: Option<LifecycleAuthorizationFormDescriptor>,
    /// Optional replacement expected command relation (`Some(None)` clears it).
    pub expected_command: Option<Option<LifecycleExpectedCommandRelation<'a>>>,
}

/// Builds valid [`LifecycleAuthorizationReceiptParams`].
#[must_use]
pub fn build_lifecycle_authorization_receipt_params<'a>(
    overrides: LifecycleAuthorizationReceiptParamsOverrides<'a>,
) -> LifecycleAuthorizationReceiptParams<'a> {
    LifecycleAuthorizationReceiptParams {
        accepted_form: overrides.accepted_form.unwrap_or_else(|| {
            build_lifecycle_authorization_form_descriptor(
                LifecycleAuthorizationFormDescriptorOverrides::default(),
            )
        }),
        expected_command: overrides.expected_command.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_single_use_lifecycle_authorization_commit_outcome`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SingleUseLifecycleAuthorizationCommitOutcomeOverrides {
    /// Optional replacement single-use commit receipt.
    pub commit_receipt: Option<SingleUseCommitReceipt>,
    /// Optional replacement decoded authorization view.
    pub authorization_view: Option<LifecycleAuthorizationView>,
}

/// Builds a valid [`SingleUseLifecycleAuthorizationCommitOutcome`].
#[must_use]
pub fn build_single_use_lifecycle_authorization_commit_outcome(
    overrides: SingleUseLifecycleAuthorizationCommitOutcomeOverrides,
) -> SingleUseLifecycleAuthorizationCommitOutcome {
    let authorization_view = overrides.authorization_view.unwrap_or_else(|| {
        build_lifecycle_authorization_view(LifecycleAuthorizationViewOverrides::default())
    });
    let commit_receipt = overrides.commit_receipt.unwrap_or_else(|| {
        build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
            form_descriptor: Some(
                authorization_view
                    .form_descriptor()
                    .single_use_form_descriptor(),
            ),
            ..Default::default()
        })
    });
    SingleUseLifecycleAuthorizationCommitOutcome {
        commit_receipt,
        authorization_view,
    }
}

/// Optional field overrides for [`build_single_use_lifecycle_authorization_commit_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SingleUseLifecycleAuthorizationCommitErrorOverrides {
    /// Optional replacement commit refusal reason.
    pub reason: Option<LifecycleDeclarationError>,
    /// Optional replacement unconsumed move-only authorization product.
    pub unconsumed: Option<SingleUseLifecycleAuthorizationProduct>,
}

/// Builds a valid move-only [`SingleUseLifecycleAuthorizationCommitError`].
#[must_use]
pub fn build_single_use_lifecycle_authorization_commit_error(
    overrides: SingleUseLifecycleAuthorizationCommitErrorOverrides,
) -> SingleUseLifecycleAuthorizationCommitError {
    let unconsumed = overrides.unconsumed.unwrap_or_else(|| {
        build_single_use_lifecycle_authorization_product(
            SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
        )
    });
    let reason = overrides
        .reason
        .unwrap_or(LifecycleDeclarationError::SingleUseWrapper(
            SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                scope: SingleUseScope::Unscoped,
            },
        ));
    SingleUseLifecycleAuthorizationCommitError {
        reason,
        unconsumed: Box::new(unconsumed),
    }
}

/// Wraps untrusted raw bytes under `form_descriptor` into [`LifecycleCommandProduct`] for fuzz and malformed-encoding receipt tests.
#[must_use]
pub fn wrap_untrusted_lifecycle_command_bytes(
    form_descriptor: LifecycleCommandFormDescriptor,
    encoding: Vec<u8>,
) -> LifecycleCommandProduct {
    LifecycleCommandProduct {
        form_descriptor,
        encoding,
    }
}

/// Wraps untrusted raw bytes under `form_descriptor` into [`SingleUseLifecycleAuthorizationProduct`] for fuzz and malformed-encoding receipt tests.
#[must_use]
pub fn wrap_untrusted_single_use_lifecycle_authorization_bytes(
    form_descriptor: LifecycleAuthorizationFormDescriptor,
    encoding: Vec<u8>,
) -> SingleUseLifecycleAuthorizationProduct {
    let wrapper = if !encoding.is_empty() && encoding.len() <= MAX_SINGLE_USE_BYTE_LENGTH {
        let single_use_form = SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: encoding.len(),
        };
        SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
            form_descriptor: single_use_form,
            material: SingleUseMaterial::Public(encoding),
        })
        .expect("bounded non-empty PublicUnscoped SingleUseWrapper construction must succeed")
    } else {
        SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
            form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: 1,
            },
            material: SingleUseMaterial::Public(vec![0_u8]),
        })
        .expect("sentinel mismatched PublicUnscoped SingleUseWrapper construction must succeed")
    };
    SingleUseLifecycleAuthorizationProduct {
        form_descriptor,
        wrapper,
    }
}

/// Wraps untrusted raw bytes under `form_descriptor` into [`LifecycleOutcomeProduct`] for fuzz and malformed-encoding receipt tests.
#[must_use]
pub fn wrap_untrusted_lifecycle_outcome_bytes(
    form_descriptor: LifecycleOutcomeFormDescriptor,
    encoding: Vec<u8>,
) -> LifecycleOutcomeProduct {
    LifecycleOutcomeProduct {
        form_descriptor,
        encoding,
    }
}

/// Wraps untrusted raw bytes under custom `single_use_form_descriptor` into [`SingleUseLifecycleAuthorizationProduct`] without decoding the frame.
pub fn try_wrap_untrusted_single_use_lifecycle_authorization_with_single_use_form(
    form_descriptor: LifecycleAuthorizationFormDescriptor,
    single_use_form_descriptor: SingleUseFormDescriptor,
    raw_bytes: &[u8],
) -> SingleUseLifecycleAuthorizationTryNewReturn {
    let material = match single_use_form_descriptor {
        SingleUseFormDescriptor::Unscoped { secret_form }
        | SingleUseFormDescriptor::AssetScoped { secret_form }
        | SingleUseFormDescriptor::EntitlementScoped { secret_form } => {
            let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: secret_form,
                secret_bytes: raw_bytes.to_vec(),
            })
            .map_err(LifecycleDeclarationError::SecretWrapper)?;
            SingleUseMaterial::Secret(secret)
        }
        SingleUseFormDescriptor::PublicUnscoped { .. } => {
            SingleUseMaterial::Public(raw_bytes.to_vec())
        }
    };
    let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: single_use_form_descriptor,
        material,
    })
    .map_err(LifecycleDeclarationError::SingleUseWrapper)?;
    Ok(SingleUseLifecycleAuthorizationProduct {
        form_descriptor,
        wrapper,
    })
}

/// Builds a deterministic `SecretCustodyClass::MemoryOnly` [`SingleUseLifecycleAuthorizationProduct`] carrying the canonical `V1` frame of `base_view`.
#[must_use]
pub fn build_memory_only_single_use_lifecycle_authorization_product(
    base_view: &LifecycleAuthorizationView,
) -> SingleUseLifecycleAuthorizationProduct {
    let form = base_view.form_descriptor();
    let valid = SingleUseLifecycleAuthorizationProduct::try_new(
        SingleUseLifecycleAuthorizationConstructorParams {
            form_descriptor: form,
            view: base_view.clone(),
        },
    )
    .expect("base_view must encode as a valid SingleUseLifecycleAuthorizationProduct");
    let single_use_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: form.encoded_byte_length(),
        },
    };
    try_wrap_untrusted_single_use_lifecycle_authorization_with_single_use_form(
        form,
        single_use_form,
        valid.encoded_bytes(),
    )
    .expect("canonical V1 authorization frame must wrap under VerificationSecret MemoryOnly form")
}
