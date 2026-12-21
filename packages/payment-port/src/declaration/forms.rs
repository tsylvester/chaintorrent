//! Form-descriptor projections, validation rules, and output-form derivation for [`PaymentInputFormDescriptor`] and [`PaymentOutputFormDescriptor`] in [`super`].

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PaymentAssetIdFormDescriptor, PrincipalIdFormDescriptor,
    SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentFormDescriptor,
};

use super::interface::{
    PaymentDeclarationError, PaymentFinalityMode, PaymentIdentifier, PaymentInputFormDescriptor,
    PaymentInputFormValidationReturn, PaymentLockLifecycleState, PaymentOperationKind,
    PaymentOutputFormDescriptor, PaymentOutputFormValidationReturn,
};

const fn canonical_principal_form(
    chain_namespace: Caip2ChainNamespace,
) -> PrincipalIdFormDescriptor {
    match chain_namespace {
        Caip2ChainNamespace::Eip155 => PrincipalIdFormDescriptor::EvmBytes20,
        Caip2ChainNamespace::ChainPq => PrincipalIdFormDescriptor::ProtocolBytes64,
    }
}

const fn canonical_entitlement_form(
    chain_namespace: Caip2ChainNamespace,
) -> EntitlementIdFormDescriptor {
    match chain_namespace {
        Caip2ChainNamespace::Eip155 => EntitlementIdFormDescriptor::EvmUint256,
        Caip2ChainNamespace::ChainPq => EntitlementIdFormDescriptor::ProtocolBytes64,
    }
}

const fn canonical_signed_intent_form(
    chain_namespace: Caip2ChainNamespace,
) -> SignedIntentFormDescriptor {
    match chain_namespace {
        Caip2ChainNamespace::Eip155 => SignedIntentFormDescriptor::EvmEip712,
        Caip2ChainNamespace::ChainPq => SignedIntentFormDescriptor::PqNativeMlDsa87,
    }
}

impl PaymentInputFormDescriptor {
    /// Projects the closed [`PaymentOperationKind`] of this input form descriptor.
    #[must_use]
    pub const fn operation_kind(&self) -> PaymentOperationKind {
        match self {
            Self::LockCreation { .. } => PaymentOperationKind::CreateLock,
            Self::DeliveryRelease { .. } => PaymentOperationKind::ReleaseOnDelivery,
            Self::ExpiryRefund { .. } => PaymentOperationKind::RefundOnExpiry,
        }
    }

    /// Projects the closed [`PaymentIdentifier`] of this input form descriptor.
    #[must_use]
    pub const fn payment_identifier(&self) -> PaymentIdentifier {
        match self {
            Self::LockCreation {
                payment_identifier, ..
            }
            | Self::DeliveryRelease {
                payment_identifier, ..
            }
            | Self::ExpiryRefund {
                payment_identifier, ..
            } => *payment_identifier,
        }
    }

    /// Projects the architectural [`PaymentFinalityMode`] derived from [`Self::operation_kind`].
    #[must_use]
    pub const fn finality_mode(&self) -> PaymentFinalityMode {
        self.operation_kind().finality_mode()
    }

    /// Projects the closed [`Caip2ChainNamespace`] of this input form descriptor.
    #[must_use]
    pub const fn chain_namespace(&self) -> Caip2ChainNamespace {
        match self {
            Self::LockCreation {
                chain_namespace, ..
            }
            | Self::DeliveryRelease {
                chain_namespace, ..
            }
            | Self::ExpiryRefund {
                chain_namespace, ..
            } => *chain_namespace,
        }
    }

    /// Projects the closed [`PrincipalIdFormDescriptor`] of this input form descriptor.
    #[must_use]
    pub const fn principal_form(&self) -> PrincipalIdFormDescriptor {
        match self {
            Self::LockCreation { principal_form, .. }
            | Self::DeliveryRelease { principal_form, .. }
            | Self::ExpiryRefund { principal_form, .. } => *principal_form,
        }
    }

    /// Projects the closed [`EntitlementIdFormDescriptor`] of this input form descriptor.
    #[must_use]
    pub const fn entitlement_form(&self) -> EntitlementIdFormDescriptor {
        match self {
            Self::LockCreation {
                entitlement_form, ..
            }
            | Self::DeliveryRelease {
                entitlement_form, ..
            }
            | Self::ExpiryRefund {
                entitlement_form, ..
            } => *entitlement_form,
        }
    }

    /// Projects the closed [`PaymentAssetIdFormDescriptor`] of this input form descriptor.
    #[must_use]
    pub const fn payment_asset_form(&self) -> PaymentAssetIdFormDescriptor {
        match self {
            Self::LockCreation {
                payment_asset_form, ..
            }
            | Self::DeliveryRelease {
                payment_asset_form, ..
            }
            | Self::ExpiryRefund {
                payment_asset_form, ..
            } => *payment_asset_form,
        }
    }

    /// Projects the closed [`SignedIntentFormDescriptor`] of this input form descriptor.
    #[must_use]
    pub const fn signed_intent_form(&self) -> SignedIntentFormDescriptor {
        match self {
            Self::LockCreation {
                signed_intent_form, ..
            }
            | Self::DeliveryRelease {
                signed_intent_form, ..
            }
            | Self::ExpiryRefund {
                signed_intent_form, ..
            } => *signed_intent_form,
        }
    }

    /// Projects the closed minimum [`SettlementTierIdentifier`] of this input form descriptor.
    #[must_use]
    pub const fn minimum_settlement_tier(&self) -> SettlementTierIdentifier {
        match self {
            Self::LockCreation {
                minimum_settlement_tier,
                ..
            }
            | Self::DeliveryRelease {
                minimum_settlement_tier,
                ..
            }
            | Self::ExpiryRefund {
                minimum_settlement_tier,
                ..
            } => *minimum_settlement_tier,
        }
    }

    /// Projects the single-use material kind carried across payment boundaries (`PublicSingleUseMaterialKind::SignedIntent`).
    #[must_use]
    pub const fn single_use_material_kind(&self) -> PublicSingleUseMaterialKind {
        PublicSingleUseMaterialKind::SignedIntent
    }

    /// Validates payment-asset `CAIP-19` alignment, chain geometry, priced settlement tier, and variant-specific delivery-proof or freeze-trigger invariants.
    pub fn validate_form(&self) -> PaymentInputFormValidationReturn {
        let payment_identifier = self.payment_identifier();
        let expected_form = payment_identifier.expected_payment_asset_form();
        let actual_form = self.payment_asset_form();
        if actual_form != expected_form {
            return Err(PaymentDeclarationError::PaymentAssetFormMismatch {
                payment_identifier,
                expected_form,
                actual_form,
            });
        }
        let chain_namespace = self.chain_namespace();
        let principal_form = self.principal_form();
        let entitlement_form = self.entitlement_form();
        let signed_intent_form = self.signed_intent_form();
        if principal_form != canonical_principal_form(chain_namespace)
            || entitlement_form != canonical_entitlement_form(chain_namespace)
            || signed_intent_form != canonical_signed_intent_form(chain_namespace)
        {
            return Err(PaymentDeclarationError::ChainGeometryMismatch {
                chain_namespace,
                principal_form,
                entitlement_form,
                signed_intent_form,
            });
        }
        let _ = self
            .minimum_settlement_tier()
            .validate_for_deployment_pricing(true)
            .map_err(PaymentDeclarationError::DeploymentIdentity)?;
        match self {
            Self::LockCreation { .. } => Ok(()),
            Self::DeliveryRelease {
                delivery_statement_form,
                delivery_proof_form,
                ..
            } => {
                let expected_proof_form = delivery_statement_form.expected_proof_form();
                if *delivery_proof_form != expected_proof_form {
                    return Err(PaymentDeclarationError::DeliveryProofFormMismatch {
                        statement_form: *delivery_statement_form,
                        expected_proof_form,
                        actual_proof_form: *delivery_proof_form,
                    });
                }
                Ok(())
            }
            Self::ExpiryRefund {
                chain_namespace,
                refund_trigger,
                ..
            } => {
                if !refund_trigger.is_supported_on_namespace(*chain_namespace) {
                    return Err(
                        PaymentDeclarationError::FreezeCutoverUnsupportedOnNamespace {
                            chain_namespace: *chain_namespace,
                        },
                    );
                }
                Ok(())
            }
        }
    }

    /// Deterministically derives the corresponding [`PaymentOutputFormDescriptor`] inheriting all closed input fields alongside lifecycle state, finality, and `outcome_record_version`.
    #[must_use]
    pub const fn expected_output_form(
        &self,
        outcome_record_version: SettlementOutcomeRecordVersion,
    ) -> PaymentOutputFormDescriptor {
        match self {
            Self::LockCreation {
                payment_identifier,
                chain_namespace,
                principal_form,
                entitlement_form,
                payment_asset_form,
                minimum_settlement_tier,
                ..
            } => PaymentOutputFormDescriptor::LockedFunds {
                payment_identifier: *payment_identifier,
                chain_namespace: *chain_namespace,
                principal_form: *principal_form,
                entitlement_form: *entitlement_form,
                payment_asset_form: *payment_asset_form,
                minimum_settlement_tier: *minimum_settlement_tier,
                resulting_state: PaymentLockLifecycleState::ProvisionalLocked,
                finality_mode: PaymentFinalityMode::Compensable,
                outcome_record_version,
            },
            Self::DeliveryRelease {
                payment_identifier,
                chain_namespace,
                principal_form,
                entitlement_form,
                payment_asset_form,
                delivery_statement_form,
                delivery_proof_form,
                minimum_settlement_tier,
                ..
            } => PaymentOutputFormDescriptor::ReleasedSettlement {
                payment_identifier: *payment_identifier,
                chain_namespace: *chain_namespace,
                principal_form: *principal_form,
                entitlement_form: *entitlement_form,
                payment_asset_form: *payment_asset_form,
                delivery_statement_form: *delivery_statement_form,
                delivery_proof_form: *delivery_proof_form,
                minimum_settlement_tier: *minimum_settlement_tier,
                resulting_state: PaymentLockLifecycleState::ReleasedToSeller,
                finality_mode: PaymentFinalityMode::Terminal,
                outcome_record_version,
            },
            Self::ExpiryRefund {
                payment_identifier,
                chain_namespace,
                principal_form,
                entitlement_form,
                payment_asset_form,
                refund_trigger,
                minimum_settlement_tier,
                ..
            } => PaymentOutputFormDescriptor::RefundedLock {
                payment_identifier: *payment_identifier,
                chain_namespace: *chain_namespace,
                principal_form: *principal_form,
                entitlement_form: *entitlement_form,
                payment_asset_form: *payment_asset_form,
                refund_trigger: *refund_trigger,
                minimum_settlement_tier: *minimum_settlement_tier,
                resulting_state: PaymentLockLifecycleState::RefundedToBuyer,
                finality_mode: PaymentFinalityMode::Terminal,
                outcome_record_version,
            },
        }
    }
}

impl PaymentOutputFormDescriptor {
    /// Projects the closed [`PaymentOperationKind`] of this output form descriptor.
    #[must_use]
    pub const fn operation_kind(&self) -> PaymentOperationKind {
        match self {
            Self::LockedFunds { .. } => PaymentOperationKind::CreateLock,
            Self::ReleasedSettlement { .. } => PaymentOperationKind::ReleaseOnDelivery,
            Self::RefundedLock { .. } => PaymentOperationKind::RefundOnExpiry,
        }
    }

    /// Projects the closed [`PaymentIdentifier`] of this output form descriptor.
    #[must_use]
    pub const fn payment_identifier(&self) -> PaymentIdentifier {
        match self {
            Self::LockedFunds {
                payment_identifier, ..
            }
            | Self::ReleasedSettlement {
                payment_identifier, ..
            }
            | Self::RefundedLock {
                payment_identifier, ..
            } => *payment_identifier,
        }
    }

    /// Projects the closed [`Caip2ChainNamespace`] of this output form descriptor.
    #[must_use]
    pub const fn chain_namespace(&self) -> Caip2ChainNamespace {
        match self {
            Self::LockedFunds {
                chain_namespace, ..
            }
            | Self::ReleasedSettlement {
                chain_namespace, ..
            }
            | Self::RefundedLock {
                chain_namespace, ..
            } => *chain_namespace,
        }
    }

    /// Projects the closed [`PaymentLockLifecycleState`] resulting from this settlement output.
    #[must_use]
    pub const fn resulting_state(&self) -> PaymentLockLifecycleState {
        match self {
            Self::LockedFunds {
                resulting_state, ..
            }
            | Self::ReleasedSettlement {
                resulting_state, ..
            }
            | Self::RefundedLock {
                resulting_state, ..
            } => *resulting_state,
        }
    }

    /// Projects the closed [`PaymentFinalityMode`] of this output form descriptor.
    #[must_use]
    pub const fn finality_mode(&self) -> PaymentFinalityMode {
        match self {
            Self::LockedFunds { finality_mode, .. }
            | Self::ReleasedSettlement { finality_mode, .. }
            | Self::RefundedLock { finality_mode, .. } => *finality_mode,
        }
    }

    /// Projects the additive [`SettlementOutcomeRecordVersion`] of this output form descriptor.
    #[must_use]
    pub const fn outcome_record_version(&self) -> SettlementOutcomeRecordVersion {
        match self {
            Self::LockedFunds {
                outcome_record_version,
                ..
            }
            | Self::ReleasedSettlement {
                outcome_record_version,
                ..
            }
            | Self::RefundedLock {
                outcome_record_version,
                ..
            } => *outcome_record_version,
        }
    }

    const fn principal_form(&self) -> PrincipalIdFormDescriptor {
        match self {
            Self::LockedFunds { principal_form, .. }
            | Self::ReleasedSettlement { principal_form, .. }
            | Self::RefundedLock { principal_form, .. } => *principal_form,
        }
    }

    const fn entitlement_form(&self) -> EntitlementIdFormDescriptor {
        match self {
            Self::LockedFunds {
                entitlement_form, ..
            }
            | Self::ReleasedSettlement {
                entitlement_form, ..
            }
            | Self::RefundedLock {
                entitlement_form, ..
            } => *entitlement_form,
        }
    }

    const fn payment_asset_form(&self) -> PaymentAssetIdFormDescriptor {
        match self {
            Self::LockedFunds {
                payment_asset_form, ..
            }
            | Self::ReleasedSettlement {
                payment_asset_form, ..
            }
            | Self::RefundedLock {
                payment_asset_form, ..
            } => *payment_asset_form,
        }
    }

    const fn minimum_settlement_tier(&self) -> SettlementTierIdentifier {
        match self {
            Self::LockedFunds {
                minimum_settlement_tier,
                ..
            }
            | Self::ReleasedSettlement {
                minimum_settlement_tier,
                ..
            }
            | Self::RefundedLock {
                minimum_settlement_tier,
                ..
            } => *minimum_settlement_tier,
        }
    }

    const fn expected_resulting_state(&self) -> PaymentLockLifecycleState {
        match self {
            Self::LockedFunds { .. } => PaymentLockLifecycleState::ProvisionalLocked,
            Self::ReleasedSettlement { .. } => PaymentLockLifecycleState::ReleasedToSeller,
            Self::RefundedLock { .. } => PaymentLockLifecycleState::RefundedToBuyer,
        }
    }

    /// Validates asset form, chain geometry, settlement tier, lifecycle state, finality mode, and variant-specific invariants.
    pub fn validate_form(&self) -> PaymentOutputFormValidationReturn {
        let payment_identifier = self.payment_identifier();
        let expected_form = payment_identifier.expected_payment_asset_form();
        let actual_form = self.payment_asset_form();
        if actual_form != expected_form {
            return Err(PaymentDeclarationError::PaymentAssetFormMismatch {
                payment_identifier,
                expected_form,
                actual_form,
            });
        }
        let chain_namespace = self.chain_namespace();
        let principal_form = self.principal_form();
        let entitlement_form = self.entitlement_form();
        if principal_form != canonical_principal_form(chain_namespace)
            || entitlement_form != canonical_entitlement_form(chain_namespace)
        {
            return Err(PaymentDeclarationError::ChainGeometryMismatch {
                chain_namespace,
                principal_form,
                entitlement_form,
                signed_intent_form: canonical_signed_intent_form(chain_namespace),
            });
        }
        let _ = self
            .minimum_settlement_tier()
            .validate_for_deployment_pricing(true)
            .map_err(PaymentDeclarationError::DeploymentIdentity)?;
        let operation_kind = self.operation_kind();
        let expected_state = self.expected_resulting_state();
        let actual_state = self.resulting_state();
        if actual_state != expected_state {
            return Err(PaymentDeclarationError::OutputLifecycleStateMismatch {
                operation_kind,
                expected_state,
                actual_state,
            });
        }
        let expected_mode = operation_kind.finality_mode();
        let actual_mode = self.finality_mode();
        if actual_mode != expected_mode {
            return Err(PaymentDeclarationError::FinalityModeMismatch {
                operation_kind,
                expected_mode,
                actual_mode,
            });
        }
        match self {
            Self::LockedFunds { .. } => Ok(()),
            Self::ReleasedSettlement {
                delivery_statement_form,
                delivery_proof_form,
                ..
            } => {
                let expected_proof_form = delivery_statement_form.expected_proof_form();
                if *delivery_proof_form != expected_proof_form {
                    return Err(PaymentDeclarationError::DeliveryProofFormMismatch {
                        statement_form: *delivery_statement_form,
                        expected_proof_form,
                        actual_proof_form: *delivery_proof_form,
                    });
                }
                Ok(())
            }
            Self::RefundedLock {
                chain_namespace,
                refund_trigger,
                ..
            } => {
                if !refund_trigger.is_supported_on_namespace(*chain_namespace) {
                    return Err(
                        PaymentDeclarationError::FreezeCutoverUnsupportedOnNamespace {
                            chain_namespace: *chain_namespace,
                        },
                    );
                }
                Ok(())
            }
        }
    }
}
