//! Validation implementations for [`PaymentPlanParams`] and [`PaymentMemberDeclaration`] in [`super`].

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PaymentAssetIdFormDescriptor, PaymentAssetIdReceiptParams,
    PaymentAssetIdView,
};

use super::interface::{
    MAX_ADMITTED_PAYMENT_ASSETS_PER_MEMBER, MAX_CALL_DEADLINE_MILLIS,
    MAX_LOCK_EXPIRY_WINDOW_SECONDS, MIN_CALL_DEADLINE_MILLIS, MIN_LOCK_EXPIRY_WINDOW_SECONDS,
    PaymentDeclarationDomain, PaymentDeclarationError, PaymentMemberDeclaration,
    PaymentMemberDeclarationValidationReturn, PaymentOperationKind, PaymentPlanParams,
    PaymentPlanParamsValidationReturn,
};

fn validate_expiry_window_cap(duration_seconds: u64) -> PaymentPlanParamsValidationReturn {
    if duration_seconds < MIN_LOCK_EXPIRY_WINDOW_SECONDS {
        return Err(PaymentDeclarationError::ExpiryWindowBelowMinimum {
            duration_seconds,
            min_seconds: MIN_LOCK_EXPIRY_WINDOW_SECONDS,
        });
    }
    if duration_seconds > MAX_LOCK_EXPIRY_WINDOW_SECONDS {
        return Err(PaymentDeclarationError::ExpiryWindowExceedsMaximum {
            duration_seconds,
            max_seconds: MAX_LOCK_EXPIRY_WINDOW_SECONDS,
        });
    }
    Ok(())
}

fn validate_call_deadline(deadline_millis: u64) -> PaymentPlanParamsValidationReturn {
    if !(MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS).contains(&deadline_millis) {
        return Err(PaymentDeclarationError::CallDeadlineOutOfBounds {
            deadline_millis,
            min_millis: MIN_CALL_DEADLINE_MILLIS,
            max_millis: MAX_CALL_DEADLINE_MILLIS,
        });
    }
    Ok(())
}

impl PaymentPlanParams {
    /// Validates funding mode (`RO-02`), `CAIP-19` payment-asset conformance (`BS28`, `LC-10`), priced settlement tier, expiry window bound, and call deadline bound.
    pub fn validate(&self) -> PaymentPlanParamsValidationReturn {
        if !self.funding_mode.is_admitted_for_nonzero_payment() {
            return Err(PaymentDeclarationError::SponsoredPaidAcquisitionRefused {
                funding_mode: self.funding_mode,
            });
        }
        let expected_form = self.member_id.expected_payment_asset_form();
        let actual_form = self.payment_asset_id.form_descriptor();
        if actual_form != expected_form {
            return Err(PaymentDeclarationError::PaymentAssetFormMismatch {
                payment_identifier: self.member_id,
                expected_form,
                actual_form,
            });
        }
        let _ = self
            .payment_asset_id
            .decode_receipt(PaymentAssetIdReceiptParams {
                accepted_form: expected_form,
            })
            .map_err(PaymentDeclarationError::DeploymentIdentity)?;
        let _ = self
            .minimum_settlement_tier
            .validate_for_deployment_pricing(true)
            .map_err(PaymentDeclarationError::DeploymentIdentity)?;
        validate_expiry_window_cap(self.max_lock_expiry_window_seconds)?;
        validate_call_deadline(self.call_deadline_millis)?;
        Ok(())
    }
}

impl PaymentMemberDeclaration {
    fn validate_posture_and_sets(&self) -> PaymentMemberDeclarationValidationReturn {
        if !self.performs_irreversible_effect {
            return Err(PaymentDeclarationError::NonIrreversiblePaymentMemberRefused);
        }
        if !self.can_raise_post_admission_refusal {
            return Err(PaymentDeclarationError::MissingPostAdmissionRefusalDeclaration);
        }
        if self.refusal_can_follow_own_effect {
            return Err(PaymentDeclarationError::PostEffectRefusalDisallowed);
        }
        if self.supported_chain_namespaces.is_empty() {
            return Err(PaymentDeclarationError::EmptyDeclarationSet {
                domain: PaymentDeclarationDomain::ChainNamespace,
            });
        }
        if self.accepted_input_forms.is_empty() {
            return Err(PaymentDeclarationError::EmptyDeclarationSet {
                domain: PaymentDeclarationDomain::InputForm,
            });
        }
        if self.emitted_output_forms.is_empty() {
            return Err(PaymentDeclarationError::EmptyDeclarationSet {
                domain: PaymentDeclarationDomain::OutputForm,
            });
        }
        if self.admitted_payment_assets.is_empty() {
            return Err(PaymentDeclarationError::EmptyDeclarationSet {
                domain: PaymentDeclarationDomain::PaymentIdentifier,
            });
        }
        if self.supported_outcome_record_versions.is_empty() {
            return Err(PaymentDeclarationError::EmptyDeclarationSet {
                domain: PaymentDeclarationDomain::OutcomeRecordVersion,
            });
        }
        Ok(())
    }

    fn validate_admitted_assets(&self) -> PaymentMemberDeclarationValidationReturn {
        if self.admitted_payment_assets.len() > MAX_ADMITTED_PAYMENT_ASSETS_PER_MEMBER {
            return Err(
                PaymentDeclarationError::AdmittedPaymentAssetCountExceedsMaximum {
                    actual_count: self.admitted_payment_assets.len(),
                    max_count: MAX_ADMITTED_PAYMENT_ASSETS_PER_MEMBER,
                },
            );
        }
        let expected_form = self.member_id.expected_payment_asset_form();
        for (asset_key, payment_asset_id) in &self.admitted_payment_assets {
            if *asset_key == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                return Err(PaymentDeclarationError::ZeroAdmittedPaymentAssetKey);
            }
            let actual_form = payment_asset_id.form_descriptor();
            if actual_form != expected_form {
                return Err(PaymentDeclarationError::PaymentAssetFormMismatch {
                    payment_identifier: self.member_id,
                    expected_form,
                    actual_form,
                });
            }
            let decoded = payment_asset_id
                .decode_receipt(PaymentAssetIdReceiptParams {
                    accepted_form: expected_form,
                })
                .map_err(PaymentDeclarationError::DeploymentIdentity)?;
            match decoded {
                PaymentAssetIdView::Caip19Native(view)
                | PaymentAssetIdView::Caip19ContractAsset(view) => {
                    if view.asset_id != *asset_key {
                        return Err(PaymentDeclarationError::AdmittedPaymentAssetKeyMismatch);
                    }
                }
                PaymentAssetIdView::Digest(_) => {
                    return Err(PaymentDeclarationError::PaymentAssetFormMismatch {
                        payment_identifier: self.member_id,
                        expected_form,
                        actual_form: PaymentAssetIdFormDescriptor::Digest,
                    });
                }
            }
        }
        Ok(())
    }

    fn validate_forms_and_coverage(&self) -> PaymentMemberDeclarationValidationReturn {
        for input_form in &self.accepted_input_forms {
            input_form.validate_form()?;
            let actual_member = input_form.payment_identifier();
            if actual_member != self.member_id {
                return Err(PaymentDeclarationError::MemberIdentifierMismatch {
                    expected_member: self.member_id,
                    actual_member,
                });
            }
            let chain_namespace = input_form.chain_namespace();
            if !self.supported_chain_namespaces.contains(&chain_namespace) {
                return Err(PaymentDeclarationError::UnsupportedChainNamespace { chain_namespace });
            }
        }
        for output_form in &self.emitted_output_forms {
            output_form.validate_form()?;
            let actual_member = output_form.payment_identifier();
            if actual_member != self.member_id {
                return Err(PaymentDeclarationError::MemberIdentifierMismatch {
                    expected_member: self.member_id,
                    actual_member,
                });
            }
            let chain_namespace = output_form.chain_namespace();
            if !self.supported_chain_namespaces.contains(&chain_namespace) {
                return Err(PaymentDeclarationError::UnsupportedChainNamespace { chain_namespace });
            }
            let version = output_form.outcome_record_version();
            if !self.supported_outcome_record_versions.contains(&version) {
                return Err(PaymentDeclarationError::UnsupportedOutcomeRecordVersion { version });
            }
        }
        for input_form in &self.accepted_input_forms {
            for &version in &self.supported_outcome_record_versions {
                let expected_output_form = input_form.expected_output_form(version);
                if !self.emitted_output_forms.contains(&expected_output_form) {
                    return Err(PaymentDeclarationError::MissingExpectedOutputForm {
                        expected_output_form,
                    });
                }
            }
        }
        Ok(())
    }

    fn validate_finality_and_crash_policies(&self) -> PaymentMemberDeclarationValidationReturn {
        for (&operation_kind, &actual_mode) in &self.finality_by_operation {
            let expected_mode = operation_kind.finality_mode();
            if actual_mode != expected_mode {
                return Err(PaymentDeclarationError::FinalityModeMismatch {
                    operation_kind,
                    expected_mode,
                    actual_mode,
                });
            }
        }
        for input_form in &self.accepted_input_forms {
            let operation_kind = input_form.operation_kind();
            if !self.finality_by_operation.contains_key(&operation_kind) {
                return Err(PaymentDeclarationError::IncompleteFinalityDeclaration {
                    operation_kind,
                });
            }
            if !self
                .crash_repetition_by_operation
                .contains_key(&operation_kind)
            {
                return Err(
                    PaymentDeclarationError::IncompleteCrashRepetitionDeclaration {
                        operation_kind,
                    },
                );
            }
        }
        if self
            .finality_by_operation
            .contains_key(&PaymentOperationKind::CreateLock)
            && (!self
                .finality_by_operation
                .contains_key(&PaymentOperationKind::ReleaseOnDelivery)
                || !self
                    .finality_by_operation
                    .contains_key(&PaymentOperationKind::RefundOnExpiry))
        {
            return Err(PaymentDeclarationError::MissingCompensableLifecyclePairing);
        }
        Ok(())
    }

    /// Validates irreversible posture, non-empty declaration sets, admitted `CAIP-19` payment assets, expiry/deadline bounds, input/output form coverage, finality pairing, and crash-repetition policies.
    pub fn validate(&self) -> PaymentMemberDeclarationValidationReturn {
        self.validate_posture_and_sets()?;
        self.validate_admitted_assets()?;
        validate_expiry_window_cap(self.max_lock_expiry_window_seconds)?;
        validate_call_deadline(self.max_call_deadline_millis)?;
        self.validate_forms_and_coverage()?;
        self.validate_finality_and_crash_policies()?;
        Ok(())
    }
}
