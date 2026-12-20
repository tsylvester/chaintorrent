//! Runtime boundary carriers (`RedirectScopedBinding`, `RedirectConsentInput`, `RedirectPriorConfigBaseline`) and `RedirectBackupSnapshot` implementations for [`super`].

use std::fmt::{Debug, Formatter};

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use boundary_wrappers::single_use_wrapper::{ReceiptInspectionParams, SingleUseWrapper};
use protocol_products::deployment_identity::{PrincipalId, PrincipalIdReceiptParams};
use protocol_products::merkle_commitment::{
    DecodeMerkleRootParams, MerkleCommitmentError, MerkleRoot, MerkleRootProduct, MerkleRootView,
};

use super::interface::{
    RedirectBackupBaselineState, RedirectBackupSnapshot, RedirectBackupSnapshotConstructorParams,
    RedirectBackupSnapshotForm, RedirectBackupSnapshotReceiptView,
    RedirectBackupSnapshotReceiptViewReturn, RedirectBackupSnapshotReturn, RedirectConsentInput,
    RedirectConsentReceiptReturn, RedirectConsentSlotForm, RedirectConsentSlotFormReturn,
    RedirectDeclarationError, RedirectLoopbackPort, RedirectPresenceNonceLength,
    RedirectPresentRootForm, RedirectPriorBaselineReceiptReturn, RedirectPriorConfigBaseline,
    RedirectScopedBinding, RedirectScopedBindingForm, RedirectScopedBindingFormReturn,
    RedirectScopedBindingReceiptReturn,
};

pub(super) fn decode_present_merkle_root(
    product: &MerkleRootProduct,
    expected_form: RedirectPresentRootForm,
) -> Result<MerkleRoot, RedirectDeclarationError> {
    let decoded = product
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: expected_form.into_merkle_root_form(),
        })
        .map_err(RedirectDeclarationError::MerkleCommitment)?;
    match decoded.view {
        MerkleRootView::PlaintextPublic { root } | MerkleRootView::PlaintextKeyed { root, .. } => {
            Ok(root)
        }
        MerkleRootView::PlaintextAbsent
        | MerkleRootView::Ciphertext { .. }
        | MerkleRootView::Sidecar { .. }
        | MerkleRootView::ClaimSet { .. } => Err(RedirectDeclarationError::MerkleCommitment(
            MerkleCommitmentError::ViewDoesNotMatchForm,
        )),
    }
}

impl RedirectScopedBinding {
    /// Derives the closed [`RedirectScopedBindingForm`] carried by this runtime scoped binding.
    pub fn scoped_binding_form(&self) -> RedirectScopedBindingFormReturn {
        match self {
            Self::User => Ok(RedirectScopedBindingForm::User),
            Self::Project { directory_root } => Ok(RedirectScopedBindingForm::Project {
                directory_root_form: RedirectPresentRootForm::try_from_merkle_root_form(
                    directory_root.form(),
                )?,
            }),
            Self::Workspace { directory_root } => Ok(RedirectScopedBindingForm::Workspace {
                directory_root_form: RedirectPresentRootForm::try_from_merkle_root_form(
                    directory_root.form(),
                )?,
            }),
            Self::ProxyUser => Ok(RedirectScopedBindingForm::ProxyUser),
            Self::ProxyDirectory { directory_root } => {
                Ok(RedirectScopedBindingForm::ProxyDirectory {
                    directory_root_form: RedirectPresentRootForm::try_from_merkle_root_form(
                        directory_root.form(),
                    )?,
                })
            }
            Self::CustomRegistryUser => Ok(RedirectScopedBindingForm::CustomRegistryUser),
            Self::CustomRegistryDirectory { directory_root } => {
                Ok(RedirectScopedBindingForm::CustomRegistryDirectory {
                    directory_root_form: RedirectPresentRootForm::try_from_merkle_root_form(
                        directory_root.form(),
                    )?,
                })
            }
        }
    }

    /// Validates this scoped binding against `expected_form` and decodes any directory-root [`MerkleRootProduct`] receipt.
    pub fn verify_receipt(
        &self,
        expected_form: RedirectScopedBindingForm,
    ) -> RedirectScopedBindingReceiptReturn {
        let actual_form = self.scoped_binding_form()?;
        if actual_form != expected_form {
            return Err(RedirectDeclarationError::ScopedBindingFormMismatch {
                expected_form,
                actual_form,
            });
        }
        match (self, expected_form.directory_root_form()) {
            (Self::User | Self::ProxyUser | Self::CustomRegistryUser, None) => Ok(None),
            (
                Self::Project { directory_root }
                | Self::Workspace { directory_root }
                | Self::ProxyDirectory { directory_root }
                | Self::CustomRegistryDirectory { directory_root },
                Some(directory_root_form),
            ) => decode_present_merkle_root(directory_root, directory_root_form).map(Some),
            (Self::User | Self::ProxyUser | Self::CustomRegistryUser, Some(_))
            | (
                Self::Project { .. }
                | Self::Workspace { .. }
                | Self::ProxyDirectory { .. }
                | Self::CustomRegistryDirectory { .. },
                None,
            ) => Err(RedirectDeclarationError::ScopedBindingFormMismatch {
                expected_form,
                actual_form,
            }),
        }
    }
}

impl RedirectConsentInput {
    /// Derives the closed [`RedirectConsentSlotForm`] by shared reference without consuming any single-use token.
    pub fn slot_form(&self) -> RedirectConsentSlotFormReturn {
        match self {
            Self::SagaGoverned => Ok(RedirectConsentSlotForm::SagaGoverned),
            Self::PresenceConfirmed { presence_nonce } => {
                let nonce_length = RedirectPresenceNonceLength::from_single_use_form(
                    presence_nonce.form_descriptor(),
                )?;
                Ok(RedirectConsentSlotForm::PresenceConfirmed { nonce_length })
            }
        }
    }

    /// Validates this consent carrier against `expected_form` and borrows any presence-confirmation nonce bytes without consuming `self`.
    pub fn inspect_for_receipt(
        &self,
        expected_form: RedirectConsentSlotForm,
    ) -> RedirectConsentReceiptReturn<'_> {
        let actual_form = self.slot_form()?;
        if actual_form != expected_form {
            return Err(RedirectDeclarationError::ConsentSlotFormMismatch {
                expected_form,
                actual_form,
            });
        }
        match (self, expected_form) {
            (Self::SagaGoverned, RedirectConsentSlotForm::SagaGoverned) => Ok(None),
            (
                Self::PresenceConfirmed { presence_nonce },
                RedirectConsentSlotForm::PresenceConfirmed { nonce_length },
            ) => presence_nonce
                .inspect_for_receipt(ReceiptInspectionParams {
                    accepted_form: nonce_length.into_single_use_form_descriptor(),
                })
                .map(Some)
                .map_err(RedirectDeclarationError::SingleUseWrapper),
            (Self::SagaGoverned, RedirectConsentSlotForm::PresenceConfirmed { .. })
            | (Self::PresenceConfirmed { .. }, RedirectConsentSlotForm::SagaGoverned) => {
                Err(RedirectDeclarationError::ConsentSlotFormMismatch {
                    expected_form,
                    actual_form,
                })
            }
        }
    }

    /// Consumes `self` and moves out any unconsumed [`SingleUseWrapper`] for pre-effect recovery.
    #[must_use]
    pub fn into_unconsumed_single_use(self) -> Option<SingleUseWrapper> {
        match self {
            Self::SagaGoverned => None,
            Self::PresenceConfirmed { presence_nonce } => Some(presence_nonce),
        }
    }
}

impl Debug for RedirectConsentInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SagaGoverned => f.write_str("SagaGoverned"),
            Self::PresenceConfirmed { presence_nonce } => f
                .debug_struct("PresenceConfirmed")
                .field("form_descriptor", &presence_nonce.form_descriptor())
                .finish(),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for RedirectConsentInput {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        match (self, other) {
            (Self::SagaGoverned, Self::SagaGoverned) => subtle::Choice::from(1_u8),
            (
                Self::PresenceConfirmed {
                    presence_nonce: left,
                },
                Self::PresenceConfirmed {
                    presence_nonce: right,
                },
            ) => left.ct_eq(right),
            (Self::SagaGoverned, Self::PresenceConfirmed { .. })
            | (Self::PresenceConfirmed { .. }, Self::SagaGoverned) => subtle::Choice::from(0_u8),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for RedirectConsentInput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for RedirectConsentInput {}

impl RedirectPriorConfigBaseline {
    /// Classifies whether a prior package-manager configuration existed before redirect.
    #[must_use]
    pub const fn baseline_state(&self) -> RedirectBackupBaselineState {
        match self {
            Self::PriorAbsent { .. } => RedirectBackupBaselineState::PriorAbsent,
            Self::PriorPresent { .. } => RedirectBackupBaselineState::PriorPresent,
        }
    }

    /// Borrows the underlying [`MerkleRootProduct`] commitment for this baseline.
    #[must_use]
    pub const fn merkle_root_product(&self) -> &MerkleRootProduct {
        match self {
            Self::PriorAbsent { absent_root } => absent_root,
            Self::PriorPresent { prior_root, .. } => prior_root,
        }
    }

    /// Validates this baseline against `config_root_form`, returning `Ok(None)` on valid `PriorAbsent` and `Ok(Some(MerkleRoot))` on valid `PriorPresent`.
    pub fn verify_receipt(
        &self,
        config_root_form: RedirectPresentRootForm,
    ) -> RedirectPriorBaselineReceiptReturn {
        match self {
            Self::PriorAbsent { absent_root } => {
                let decoded = absent_root
                    .decode_receipt(DecodeMerkleRootParams {
                        accepted_form: config_root_form.absent_merkle_root_form(),
                    })
                    .map_err(RedirectDeclarationError::MerkleCommitment)?;
                match decoded.view {
                    MerkleRootView::PlaintextAbsent => Ok(None),
                    MerkleRootView::PlaintextPublic { .. }
                    | MerkleRootView::PlaintextKeyed { .. }
                    | MerkleRootView::Ciphertext { .. }
                    | MerkleRootView::Sidecar { .. }
                    | MerkleRootView::ClaimSet { .. } => {
                        Err(RedirectDeclarationError::MerkleCommitment(
                            MerkleCommitmentError::ViewDoesNotMatchForm,
                        ))
                    }
                }
            }
            Self::PriorPresent { prior_root, .. } => {
                decode_present_merkle_root(prior_root, config_root_form).map(Some)
            }
        }
    }
}

impl RedirectBackupSnapshot {
    /// Validates every constituent boundary product against `params.form` and constructs [`RedirectBackupSnapshot`].
    pub fn try_new(
        params: RedirectBackupSnapshotConstructorParams,
    ) -> RedirectBackupSnapshotReturn {
        let _ = params
            .authorizing_principal
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: params.form.principal_form,
            })
            .map_err(RedirectDeclarationError::DeploymentIdentity)?;
        let _ = params
            .scoped_binding
            .verify_receipt(params.form.scoped_binding)?;
        let _ = params
            .prior_baseline
            .verify_receipt(params.form.config_root_form)?;
        let _ =
            decode_present_merkle_root(&params.applied_config_root, params.form.config_root_form)?;
        Ok(Self {
            form: params.form,
            originating_key: params.originating_key,
            authorizing_principal: params.authorizing_principal,
            scoped_binding: params.scoped_binding,
            loopback_port: params.loopback_port,
            prior_baseline: params.prior_baseline,
            applied_config_root: params.applied_config_root,
        })
    }

    /// Returns this snapshot's closed [`RedirectBackupSnapshotForm`].
    #[must_use]
    pub const fn form(&self) -> RedirectBackupSnapshotForm {
        self.form
    }

    /// Returns the execution idempotency key that originated this snapshot.
    #[must_use]
    pub const fn originating_key(&self) -> ExecutionStageIdempotencyKey {
        self.originating_key
    }

    /// Borrows this snapshot's authorizing [`PrincipalId`] product.
    #[must_use]
    pub const fn authorizing_principal(&self) -> &PrincipalId {
        &self.authorizing_principal
    }

    /// Borrows this snapshot's runtime [`RedirectScopedBinding`].
    #[must_use]
    pub const fn scoped_binding(&self) -> &RedirectScopedBinding {
        &self.scoped_binding
    }

    /// Returns this snapshot's validated unprivileged [`RedirectLoopbackPort`].
    #[must_use]
    pub const fn loopback_port(&self) -> RedirectLoopbackPort {
        self.loopback_port
    }

    /// Borrows this snapshot's pre-mutation [`RedirectPriorConfigBaseline`].
    #[must_use]
    pub const fn prior_baseline(&self) -> &RedirectPriorConfigBaseline {
        &self.prior_baseline
    }

    /// Borrows this snapshot's applied configuration [`MerkleRootProduct`].
    #[must_use]
    pub const fn applied_config_root(&self) -> &MerkleRootProduct {
        &self.applied_config_root
    }

    /// Validates this snapshot against `expected_form` and decodes every inner product into [`RedirectBackupSnapshotReceiptView`].
    pub fn verify_receipt(
        &self,
        expected_form: RedirectBackupSnapshotForm,
    ) -> RedirectBackupSnapshotReceiptViewReturn {
        if self.form != expected_form {
            return Err(RedirectDeclarationError::BackupSnapshotFormMismatch {
                expected_form,
                actual_form: self.form,
            });
        }
        let authorizing_principal = self
            .authorizing_principal
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: expected_form.principal_form,
            })
            .map_err(RedirectDeclarationError::DeploymentIdentity)?;
        let directory_root = self
            .scoped_binding
            .verify_receipt(expected_form.scoped_binding)?;
        let prior_config_root = self
            .prior_baseline
            .verify_receipt(expected_form.config_root_form)?;
        let applied_config_root =
            decode_present_merkle_root(&self.applied_config_root, expected_form.config_root_form)?;
        let preserved_passthrough_count = match self.prior_baseline {
            RedirectPriorConfigBaseline::PriorAbsent { .. } => None,
            RedirectPriorConfigBaseline::PriorPresent {
                preserved_passthrough_count,
                ..
            } => Some(preserved_passthrough_count),
        };
        Ok(RedirectBackupSnapshotReceiptView {
            form: self.form,
            originating_key: self.originating_key,
            authorizing_principal,
            directory_root,
            loopback_port: self.loopback_port,
            prior_baseline_state: self.prior_baseline.baseline_state(),
            prior_config_root,
            preserved_passthrough_count,
            applied_config_root,
        })
    }
}
