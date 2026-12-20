//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`super`] runtime carriers, snapshots, payloads, outputs, and validated views.

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use protocol_products::deployment_identity::{
    PrincipalId, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    build_evm_bytes20_principal_view, build_principal_id, build_protocol_bytes64_principal_view,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
    MerkleRootProduct, MerkleRootProductConstructorParamsOverrides, MerkleRootView,
    build_merkle_root_product,
};

use super::interface::{
    RedirectBackupBaselineState, RedirectBackupSnapshot, RedirectBackupSnapshotConstructorParams,
    RedirectBackupSnapshotForm, RedirectBackupSnapshotReceiptView, RedirectConsentInput,
    RedirectLoopbackPort, RedirectPassthroughCount, RedirectPresentRootForm,
    RedirectPriorConfigBaseline, RedirectScopedBinding, RedirectScopedBindingForm,
};
use super::mock::{
    RedirectBackupSnapshotFormOverrides, RedirectLoopbackPortConstructorParamsOverrides,
    RedirectPassthroughCountConstructorParamsOverrides, RedirectPresenceNonceLengthParamsOverrides,
    build_redirect_backup_snapshot_form, build_redirect_loopback_port,
    build_redirect_passthrough_count, build_redirect_presence_nonce_length,
};

pub(super) const DEFAULT_DIRECTORY_ROOT_FILL_BYTE: u8 = 0x41_u8;
pub(super) const DEFAULT_PRIOR_CONFIG_ROOT_FILL_BYTE: u8 = 0x52_u8;
pub(super) const DEFAULT_APPLIED_CONFIG_ROOT_FILL_BYTE: u8 = 0x63_u8;
pub(super) const DEFAULT_PRESENCE_NONCE_FILL_BYTE: u8 = 0x74_u8;

pub(super) fn canonical_merkle_root(scheme_id: CommitmentSchemeId, fill_byte: u8) -> MerkleRoot {
    let non_zero = if fill_byte == 0_u8 {
        DEFAULT_APPLIED_CONFIG_ROOT_FILL_BYTE
    } else {
        fill_byte
    };
    let bytes = match scheme_id {
        CommitmentSchemeId::CtMerkle512_4kV1 => [non_zero; MERKLE_ROOT_BYTE_LENGTH],
        CommitmentSchemeId::Blake3Bao1k => {
            let mut arr = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
            arr[..32].fill(non_zero);
            arr
        }
    };
    MerkleRoot::try_new(MerkleRootConstructorParams { scheme_id, bytes })
        .expect("canonical non-zero scheme root bytes satisfy MerkleRoot invariants")
}

pub(super) fn merkle_root_product_for_present_form(
    form: RedirectPresentRootForm,
    fill_byte: u8,
) -> MerkleRootProduct {
    let root = canonical_merkle_root(form.scheme_id(), fill_byte);
    let view = match form {
        RedirectPresentRootForm::PlaintextPublicCtMerkle512 { .. } => {
            MerkleRootView::PlaintextPublic { root }
        }
        RedirectPresentRootForm::PlaintextKeyed { scheme_id, .. } => {
            MerkleRootView::PlaintextKeyed { scheme_id, root }
        }
    };
    build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
        form: Some(form.into_merkle_root_form()),
        view: Some(view),
    })
}

pub(super) fn absent_merkle_root_product_for_present_form(
    form: RedirectPresentRootForm,
) -> MerkleRootProduct {
    build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
        form: Some(form.absent_merkle_root_form()),
        view: Some(MerkleRootView::PlaintextAbsent),
    })
}

pub(super) fn scoped_binding_for_form(
    form: RedirectScopedBindingForm,
    fill_byte: u8,
) -> RedirectScopedBinding {
    match form {
        RedirectScopedBindingForm::User => RedirectScopedBinding::User,
        RedirectScopedBindingForm::Project {
            directory_root_form,
        } => RedirectScopedBinding::Project {
            directory_root: merkle_root_product_for_present_form(directory_root_form, fill_byte),
        },
        RedirectScopedBindingForm::Workspace {
            directory_root_form,
        } => RedirectScopedBinding::Workspace {
            directory_root: merkle_root_product_for_present_form(directory_root_form, fill_byte),
        },
        RedirectScopedBindingForm::ProxyUser => RedirectScopedBinding::ProxyUser,
        RedirectScopedBindingForm::ProxyDirectory {
            directory_root_form,
        } => RedirectScopedBinding::ProxyDirectory {
            directory_root: merkle_root_product_for_present_form(directory_root_form, fill_byte),
        },
        RedirectScopedBindingForm::CustomRegistryUser => RedirectScopedBinding::CustomRegistryUser,
        RedirectScopedBindingForm::CustomRegistryDirectory {
            directory_root_form,
        } => RedirectScopedBinding::CustomRegistryDirectory {
            directory_root: merkle_root_product_for_present_form(directory_root_form, fill_byte),
        },
    }
}

pub(super) fn default_presence_consent_input(
    declared_byte_length: usize,
    fill_byte: u8,
) -> RedirectConsentInput {
    let nonce_len =
        build_redirect_presence_nonce_length(RedirectPresenceNonceLengthParamsOverrides {
            declared_byte_length: Some(declared_byte_length),
        });
    let wrapper = build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(nonce_len.into_single_use_form_descriptor()),
        material: Some(SingleUseMaterial::Public(vec![
            fill_byte;
            declared_byte_length
        ])),
    });
    RedirectConsentInput::PresenceConfirmed {
        presence_nonce: wrapper,
    }
}

/// Optional field overrides for [`build_redirect_backup_snapshot_constructor_params`] and [`build_redirect_backup_snapshot`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedirectBackupSnapshotConstructorParamsOverrides {
    /// Optional replacement backup-snapshot form descriptor.
    pub form: Option<RedirectBackupSnapshotForm>,
    /// Optional replacement originating execution idempotency key.
    pub originating_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement authorizing control principal product.
    pub authorizing_principal: Option<PrincipalId>,
    /// Optional replacement runtime scoped binding.
    pub scoped_binding: Option<RedirectScopedBinding>,
    /// Optional replacement loopback port.
    pub loopback_port: Option<RedirectLoopbackPort>,
    /// Optional replacement pre-mutation host configuration baseline.
    pub prior_baseline: Option<RedirectPriorConfigBaseline>,
    /// Optional replacement applied host configuration root product.
    pub applied_config_root: Option<MerkleRootProduct>,
}

/// Builds valid [`RedirectBackupSnapshotConstructorParams`], aligning default products with `form`.
#[must_use]
pub fn build_redirect_backup_snapshot_constructor_params(
    overrides: RedirectBackupSnapshotConstructorParamsOverrides,
) -> RedirectBackupSnapshotConstructorParams {
    let form = overrides.form.unwrap_or_else(|| {
        build_redirect_backup_snapshot_form(RedirectBackupSnapshotFormOverrides::default())
    });
    let authorizing_principal = overrides.authorizing_principal.unwrap_or_else(|| {
        build_principal_id(PrincipalIdConstructorParamsOverrides {
            form_descriptor: Some(form.principal_form),
            view: None,
        })
    });
    let scoped_binding = overrides.scoped_binding.unwrap_or_else(|| {
        scoped_binding_for_form(form.scoped_binding, DEFAULT_DIRECTORY_ROOT_FILL_BYTE)
    });
    let prior_baseline =
        overrides
            .prior_baseline
            .unwrap_or_else(|| RedirectPriorConfigBaseline::PriorPresent {
                prior_root: merkle_root_product_for_present_form(
                    form.config_root_form,
                    DEFAULT_PRIOR_CONFIG_ROOT_FILL_BYTE,
                ),
                preserved_passthrough_count: build_redirect_passthrough_count(
                    RedirectPassthroughCountConstructorParamsOverrides::default(),
                ),
            });
    let applied_config_root = overrides.applied_config_root.unwrap_or_else(|| {
        merkle_root_product_for_present_form(
            form.config_root_form,
            DEFAULT_APPLIED_CONFIG_ROOT_FILL_BYTE,
        )
    });
    RedirectBackupSnapshotConstructorParams {
        form,
        originating_key: overrides.originating_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        authorizing_principal,
        scoped_binding,
        loopback_port: overrides.loopback_port.unwrap_or_else(|| {
            build_redirect_loopback_port(RedirectLoopbackPortConstructorParamsOverrides::default())
        }),
        prior_baseline,
        applied_config_root,
    }
}

/// Builds a validated [`RedirectBackupSnapshot`] via [`RedirectBackupSnapshot::try_new`].
#[must_use]
pub fn build_redirect_backup_snapshot(
    overrides: RedirectBackupSnapshotConstructorParamsOverrides,
) -> RedirectBackupSnapshot {
    RedirectBackupSnapshot::try_new(build_redirect_backup_snapshot_constructor_params(overrides))
        .expect("built RedirectBackupSnapshotConstructorParams satisfy snapshot invariants")
}

/// Optional field overrides for [`build_redirect_backup_snapshot_receipt_view`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RedirectBackupSnapshotReceiptViewOverrides {
    /// Optional replacement backup-snapshot form descriptor.
    pub form: Option<RedirectBackupSnapshotForm>,
    /// Optional replacement originating execution idempotency key.
    pub originating_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement authorizing control principal view.
    pub authorizing_principal: Option<PrincipalIdView>,
    /// Optional replacement directory-root commitment (`Some(None)` clears explicitly).
    pub directory_root: Option<Option<MerkleRoot>>,
    /// Optional replacement loopback port.
    pub loopback_port: Option<RedirectLoopbackPort>,
    /// Optional replacement pre-mutation baseline existence classification.
    pub prior_baseline_state: Option<RedirectBackupBaselineState>,
    /// Optional replacement pre-mutation configuration root (`Some(None)` clears explicitly).
    pub prior_config_root: Option<Option<MerkleRoot>>,
    /// Optional replacement preserved passthrough count (`Some(None)` clears explicitly).
    pub preserved_passthrough_count: Option<Option<RedirectPassthroughCount>>,
    /// Optional replacement applied configuration root.
    pub applied_config_root: Option<MerkleRoot>,
}

/// Builds a valid [`RedirectBackupSnapshotReceiptView`].
#[must_use]
pub fn build_redirect_backup_snapshot_receipt_view(
    overrides: RedirectBackupSnapshotReceiptViewOverrides,
) -> RedirectBackupSnapshotReceiptView {
    let form = overrides.form.unwrap_or_else(|| {
        build_redirect_backup_snapshot_form(RedirectBackupSnapshotFormOverrides::default())
    });
    let authorizing_principal =
        overrides
            .authorizing_principal
            .unwrap_or_else(|| match form.principal_form {
                PrincipalIdFormDescriptor::EvmBytes20 => PrincipalIdView::EvmBytes20(
                    build_evm_bytes20_principal_view(Default::default()),
                ),
                PrincipalIdFormDescriptor::ProtocolBytes64 => PrincipalIdView::ProtocolBytes64(
                    build_protocol_bytes64_principal_view(Default::default()),
                ),
            });
    let directory_root = overrides.directory_root.unwrap_or_else(|| {
        form.scoped_binding.directory_root_form().map(|root_form| {
            canonical_merkle_root(root_form.scheme_id(), DEFAULT_DIRECTORY_ROOT_FILL_BYTE)
        })
    });
    let prior_baseline_state = overrides
        .prior_baseline_state
        .unwrap_or(RedirectBackupBaselineState::PriorPresent);
    let prior_config_root =
        overrides
            .prior_config_root
            .unwrap_or_else(|| match prior_baseline_state {
                RedirectBackupBaselineState::PriorAbsent => None,
                RedirectBackupBaselineState::PriorPresent => Some(canonical_merkle_root(
                    form.config_root_form.scheme_id(),
                    DEFAULT_PRIOR_CONFIG_ROOT_FILL_BYTE,
                )),
            });
    let preserved_passthrough_count =
        overrides
            .preserved_passthrough_count
            .unwrap_or_else(|| match prior_baseline_state {
                RedirectBackupBaselineState::PriorAbsent => None,
                RedirectBackupBaselineState::PriorPresent => {
                    Some(build_redirect_passthrough_count(
                        RedirectPassthroughCountConstructorParamsOverrides::default(),
                    ))
                }
            });
    RedirectBackupSnapshotReceiptView {
        form,
        originating_key: overrides.originating_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        authorizing_principal,
        directory_root,
        loopback_port: overrides.loopback_port.unwrap_or_else(|| {
            build_redirect_loopback_port(RedirectLoopbackPortConstructorParamsOverrides::default())
        }),
        prior_baseline_state,
        prior_config_root,
        preserved_passthrough_count,
        applied_config_root: overrides.applied_config_root.unwrap_or_else(|| {
            canonical_merkle_root(
                form.config_root_form.scheme_id(),
                DEFAULT_APPLIED_CONFIG_ROOT_FILL_BYTE,
            )
        }),
    }
}
