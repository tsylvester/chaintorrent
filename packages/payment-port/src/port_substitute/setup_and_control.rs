//! Setup constructors, control-plane mutations, snapshot inspection, subject factory preparation, and contract driver implementations for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard};

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PaymentAssetIdReceiptParams, PaymentAssetIdView,
    PrincipalIdReceiptParams,
};

use crate::declaration::{
    CheckedPaymentAmount, PaymentDeclarationError, PaymentInputFormDescriptor,
    PaymentLockLifecycleState, PaymentLockStatusSnapshot,
};
use crate::error::{PaymentDisposition, PaymentRefusalDetail};
use crate::reconcile::SharedPaymentPort;

use super::interface::{
    AdvancePaymentClockParams, AdvancePaymentClockPayload, AdvancePaymentClockReturn,
    AdvancePortContractClockParams, AdvancePortContractClockPayload,
    AdvancePortContractClockReturn, ConfigurePortContractBalanceParams,
    ConfigurePortContractBalancePayload, ConfigurePortContractBalanceReturn,
    IPaymentPortContractDriver, IPaymentPortContractSubjectFactory, InspectPaymentSubstituteParams,
    InspectPaymentSubstitutePayload, MIN_SUBSTITUTE_UNIX_SECONDS, PaymentAccountBalanceUpdated,
    PaymentClockAdvanced, PaymentPortSubstitute, PaymentPortSubstituteConstructorParams,
    PaymentPortSubstituteTryNewReturn, PaymentServiceStateTransitioned,
    PaymentSettlementTierUpdated, PaymentSubstituteControlError, PaymentSubstituteMemberError,
    PaymentSubstituteServiceState, PaymentSubstituteSetupError, PaymentSubstituteSnapshot,
    PaymentSubstituteSubjectFactory, PaymentSubstituteSubjectFactoryConstructorParams,
    PaymentSubstituteSubjectFactoryTryNewReturn, PreparePaymentPortContractSubjectParams,
    PreparePaymentPortContractSubjectPayload, PreparePaymentPortContractSubjectReturn,
    PreparedPaymentPortContractSubject, QueryPortContractBalanceParams,
    QueryPortContractBalancePayload, QueryPortContractBalanceReturn, ResumablePaymentSeeded,
    SUBSTITUTE_SETTLEMENT_DIGEST_KEY_BYTES, SeedResumablePaymentParams,
    SeedResumablePaymentPayload, SeedResumablePaymentReturn, SetPaymentAccountBalanceParams,
    SetPaymentAccountBalancePayload, SetPaymentAccountBalanceReturn,
    SetPaymentSettlementTierParams, SetPaymentSettlementTierPayload,
    SetPaymentSettlementTierReturn, SharedPaymentPortContractDriver,
    TransitionPaymentServiceStateParams, TransitionPaymentServiceStatePayload,
};
use super::interface_substitute::{
    PaymentSubstituteState, StoredLockRecord, StoredResumableTemplate,
};
use super::substitute_helpers::{make_member_error, make_refusal_error};

pub(super) fn validate_digest_key(
    digest_key: &SecretWrapper,
) -> Result<(), PaymentSubstituteSetupError> {
    let actual_form = digest_key.form_descriptor();
    if actual_form
        != (SecretFormDescriptor::WrappingKey {
            declared_byte_length: SUBSTITUTE_SETTLEMENT_DIGEST_KEY_BYTES,
        })
    {
        return Err(PaymentSubstituteSetupError::InvalidDigestKeyForm { actual_form });
    }
    if digest_key.expose_secret_bytes().iter().all(|b| *b == 0_u8) {
        return Err(PaymentSubstituteSetupError::AllZeroDigestKeyMaterial);
    }
    Ok(())
}

pub(super) fn snapshot_from_lock(
    lock: &StoredLockRecord,
    observed_at_unix_seconds: u64,
) -> PaymentLockStatusSnapshot {
    PaymentLockStatusSnapshot {
        lock_id: lock.lock_id,
        lifecycle_state: lock.lifecycle_state,
        payment_asset_id: Some(lock.payment_asset_id.clone()),
        amount: Some(lock.amount),
        expiry_window: Some(lock.expiry_window),
        settled_tier: Some(lock.settled_tier),
        observed_at_unix_seconds,
    }
}

impl PaymentPortSubstitute {
    pub(super) fn lock_state(&self) -> MutexGuard<'_, PaymentSubstituteState> {
        match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// Validates member declaration, nonzero initial virtual timestamp, `32`-byte non-all-zero `WrappingKey`, and initial buyer balances before constructing [`PaymentPortSubstitute`] (`LC-05`, `LC-10`, `RO-02`, `XA-03`, `BS28`).
    pub fn try_new(
        params: PaymentPortSubstituteConstructorParams,
    ) -> PaymentPortSubstituteTryNewReturn {
        Self::try_new_internal(params, None)
    }

    pub(super) fn try_new_with_amount_bounds(
        params: PaymentPortSubstituteConstructorParams,
        bounds: (CheckedPaymentAmount, CheckedPaymentAmount),
    ) -> PaymentPortSubstituteTryNewReturn {
        Self::try_new_internal(params, Some(bounds))
    }

    fn try_new_internal(
        params: PaymentPortSubstituteConstructorParams,
        configured_amount_bounds: Option<(CheckedPaymentAmount, CheckedPaymentAmount)>,
    ) -> PaymentPortSubstituteTryNewReturn {
        params
            .declaration
            .validate()
            .map_err(PaymentSubstituteSetupError::Declaration)?;
        if params.initial_unix_seconds < MIN_SUBSTITUTE_UNIX_SECONDS {
            return Err(PaymentSubstituteSetupError::ZeroInitialTimestamp);
        }
        validate_digest_key(&params.digest_key)?;
        for key in params.initial_balances.keys() {
            if !params
                .declaration
                .admitted_payment_assets
                .contains_key(&key.asset_key)
            {
                return Err(PaymentSubstituteSetupError::UnadmittedInitialBalanceAsset {
                    asset_key: key.asset_key,
                });
            }
            let _ = key
                .principal
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: key.principal.form_descriptor(),
                })
                .map_err(PaymentSubstituteSetupError::InvalidInitialBalancePrincipal)?;
        }

        Ok(Self {
            declaration: params.declaration,
            digest_key: params.digest_key,
            default_unseeded_buyer_balance: params.default_unseeded_buyer_balance,
            configured_amount_bounds,
            state: Arc::new(Mutex::new(PaymentSubstituteState {
                active_state: params.initial_state,
                current_unix_seconds: params.initial_unix_seconds,
                observed_settlement_tier: params.observed_settlement_tier,
                balances: params.initial_balances,
                locks: BTreeMap::new(),
                executions: BTreeMap::new(),
                resumable_templates: BTreeMap::new(),
                resumable_by_lock: BTreeMap::new(),
                spent_intent_replay_keys: BTreeSet::new(),
                spent_delivery_intervals: BTreeSet::new(),
            })),
        })
    }

    /// Transitions the explicit outer-edge or healthy service state of this substitute.
    #[must_use]
    pub fn transition_service_state(
        &self,
        params: TransitionPaymentServiceStateParams,
        _payload: TransitionPaymentServiceStatePayload,
    ) -> PaymentServiceStateTransitioned {
        let mut guard = self.lock_state();
        let previous_state = guard.active_state;
        guard.active_state = params.target_state;
        PaymentServiceStateTransitioned {
            previous_state,
            active_state: params.target_state,
        }
    }

    /// Advances virtual chain time deterministically via `u64::checked_add` without wall-clock sleeps (`LC-10`).
    pub fn advance_virtual_clock(
        &self,
        params: AdvancePaymentClockParams,
        _payload: AdvancePaymentClockPayload,
    ) -> AdvancePaymentClockReturn {
        let mut guard = self.lock_state();
        let previous_unix_seconds = guard.current_unix_seconds;
        let Some(current_unix_seconds) = previous_unix_seconds.checked_add(params.delta_seconds)
        else {
            return Err(PaymentSubstituteControlError::VirtualClockOverflow {
                current_unix_seconds: previous_unix_seconds,
                delta_seconds: params.delta_seconds,
            });
        };
        guard.current_unix_seconds = current_unix_seconds;
        Ok(PaymentClockAdvanced {
            previous_unix_seconds,
            current_unix_seconds,
        })
    }

    /// Sets an account balance in minor units for an admitted `CAIP-19` `bytes64` payment asset (`RO-02`, `BS28`).
    pub fn set_account_balance(
        &self,
        params: SetPaymentAccountBalanceParams,
        _payload: SetPaymentAccountBalancePayload,
    ) -> SetPaymentAccountBalanceReturn {
        if !self
            .declaration
            .admitted_payment_assets
            .contains_key(&params.account_key.asset_key)
        {
            return Err(PaymentSubstituteControlError::UnadmittedBalanceAsset {
                asset_key: params.account_key.asset_key,
            });
        }
        let _ = params
            .account_key
            .principal
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: params.account_key.principal.form_descriptor(),
            })
            .map_err(PaymentSubstituteControlError::InvalidBalancePrincipal)?;

        let mut guard = self.lock_state();
        let previous_balance_minor_units = guard
            .balances
            .insert(params.account_key, params.minor_units)
            .unwrap_or(self.default_unseeded_buyer_balance);
        Ok(PaymentAccountBalanceUpdated {
            previous_balance_minor_units,
            current_balance_minor_units: params.minor_units,
        })
    }

    /// Updates observed settlement confirmation tier globally and optionally on one tracked lock (`LC-05`, `XA-03`).
    pub fn set_observed_settlement_tier(
        &self,
        params: SetPaymentSettlementTierParams,
        _payload: SetPaymentSettlementTierPayload,
    ) -> SetPaymentSettlementTierReturn {
        let mut guard = self.lock_state();
        if let Some(lock_id) = params.target_lock_id {
            let Some(lock) = guard.locks.get_mut(&lock_id) else {
                return Err(PaymentSubstituteControlError::TargetLockNotFound { lock_id });
            };
            lock.settled_tier = params.settled_tier;
        }
        let previous_tier = guard.observed_settlement_tier;
        guard.observed_settlement_tier = params.settled_tier;
        Ok(PaymentSettlementTierUpdated {
            previous_tier,
            active_tier: params.settled_tier,
        })
    }

    /// Seeds a deterministic crash-resume operation template (or pre-recorded `ObservedSettlementOutcome`) for key-only `ResumeByKey` recovery tests (`XA-03`).
    pub fn seed_resumable_lock_operation(
        &self,
        params: SeedResumablePaymentParams,
        _payload: SeedResumablePaymentPayload,
    ) -> SeedResumablePaymentReturn {
        params
            .input_form
            .validate_form()
            .map_err(PaymentSubstituteControlError::InvalidSeededOperation)?;
        let actual_member = params.input_form.payment_identifier();
        if actual_member != self.declaration.member_id {
            return Err(PaymentSubstituteControlError::InvalidSeededOperation(
                PaymentDeclarationError::MemberIdentifierMismatch {
                    expected_member: self.declaration.member_id,
                    actual_member,
                },
            ));
        }
        let expected_asset_form = self.declaration.member_id.expected_payment_asset_form();
        let decoded_asset = params
            .payment_asset_id
            .decode_receipt(PaymentAssetIdReceiptParams {
                accepted_form: expected_asset_form,
            })
            .map_err(|err| {
                PaymentSubstituteControlError::InvalidSeededOperation(
                    PaymentDeclarationError::DeploymentIdentity(err),
                )
            })?;
        let asset_key: [u8; BYTES64_IDENTIFIER_BYTES] = match decoded_asset {
            PaymentAssetIdView::Caip19Native(v) | PaymentAssetIdView::Caip19ContractAsset(v) => {
                v.asset_id
            }
            PaymentAssetIdView::Digest(_) => {
                return Err(PaymentSubstituteControlError::InvalidSeededOperation(
                    PaymentDeclarationError::PaymentAssetFormMismatch {
                        payment_identifier: self.declaration.member_id,
                        expected_form: expected_asset_form,
                        actual_form: params.payment_asset_id.form_descriptor(),
                    },
                ));
            }
        };
        if self.declaration.admitted_payment_assets.get(&asset_key)
            != Some(&params.payment_asset_id)
        {
            return Err(PaymentSubstituteControlError::UnadmittedBalanceAsset { asset_key });
        }

        let operation_kind = params.input_form.operation_kind();
        match params.input_form {
            PaymentInputFormDescriptor::LockCreation { .. } => {}
            PaymentInputFormDescriptor::DeliveryRelease { .. } => {
                if params.old_interval.is_none() || params.new_interval.is_none() {
                    return Err(
                        PaymentSubstituteControlError::SeededOperationParametersMismatch {
                            operation_kind,
                        },
                    );
                }
            }
            PaymentInputFormDescriptor::ExpiryRefund { refund_trigger, .. } => {
                if params.refund_trigger != Some(refund_trigger) {
                    return Err(
                        PaymentSubstituteControlError::SeededOperationParametersMismatch {
                            operation_kind,
                        },
                    );
                }
            }
        }

        let lock_id = params.lock_id;
        let execution_key = params.execution_key;
        let template = StoredResumableTemplate {
            execution_key,
            input_fingerprint: params.input_fingerprint,
            input_form: params.input_form,
            lock_id,
            payment_asset_id: params.payment_asset_id,
            asset_key,
            amount: params.amount,
            buyer_principal: params.buyer_principal,
            seller_principal: params.seller_principal,
            entitlement_id: params.entitlement_id,
            expiry_window: params.expiry_window,
            old_interval: params.old_interval,
            new_interval: params.new_interval,
            refund_trigger: params.refund_trigger,
            pre_recorded_observed_failure: params.pre_recorded_observed_failure,
        };
        let mut guard = self.lock_state();
        let _ = guard.resumable_templates.insert(execution_key, template);
        let _ = guard
            .resumable_by_lock
            .insert((lock_id, operation_kind), execution_key);
        Ok(ResumablePaymentSeeded {
            lock_id,
            operation_kind,
        })
    }

    /// Projects a secret-free diagnostic snapshot of substitute state, clock, counts, and optional account/lock queries.
    #[must_use]
    pub fn inspect_substitute_snapshot(
        &self,
        params: InspectPaymentSubstituteParams,
        _payload: InspectPaymentSubstitutePayload,
    ) -> PaymentSubstituteSnapshot {
        let guard = self.lock_state();
        let queried_account_balance = params.account_filter.as_ref().map(|account_key| {
            guard
                .balances
                .get(account_key)
                .copied()
                .unwrap_or(self.default_unseeded_buyer_balance)
        });
        let queried_lock_snapshot =
            params
                .lock_filter
                .map(|lock_id| match guard.locks.get(&lock_id) {
                    Some(lock) => snapshot_from_lock(lock, guard.current_unix_seconds),
                    None => PaymentLockStatusSnapshot {
                        lock_id,
                        lifecycle_state: PaymentLockLifecycleState::Absent,
                        payment_asset_id: None,
                        amount: None,
                        expiry_window: None,
                        settled_tier: None,
                        observed_at_unix_seconds: guard.current_unix_seconds,
                    },
                });
        PaymentSubstituteSnapshot {
            declaration: self.declaration.clone(),
            active_state: guard.active_state,
            current_unix_seconds: guard.current_unix_seconds,
            observed_settlement_tier: guard.observed_settlement_tier,
            default_unseeded_buyer_balance: self.default_unseeded_buyer_balance,
            tracked_account_count: guard.balances.len(),
            tracked_lock_count: guard.locks.len(),
            spent_intent_nonce_count: guard.spent_intent_replay_keys.len(),
            spent_delivery_interval_count: guard.spent_delivery_intervals.len(),
            queried_account_balance,
            queried_lock_snapshot,
        }
    }
}

impl PaymentSubstituteSubjectFactory {
    /// Validates declaration, digest key, non-inverted checked amount bounds, and complete namespace-aligned `chain_ids_by_namespace` (`LC-05`, `LC-10`, `RO-02`, `BS28`).
    pub fn try_new(
        params: PaymentSubstituteSubjectFactoryConstructorParams,
    ) -> PaymentSubstituteSubjectFactoryTryNewReturn {
        params
            .declaration
            .validate()
            .map_err(PaymentSubstituteSetupError::Declaration)?;
        validate_digest_key(&params.digest_key)?;
        if params
            .max_payment_amount
            .checked_remaining_after_debit(params.min_payment_amount)
            .is_err()
        {
            return Err(PaymentSubstituteSetupError::InvertedAmountBounds {
                min_payment_amount: params.min_payment_amount,
                max_payment_amount: params.max_payment_amount,
            });
        }
        for (&map_namespace, chain_id) in &params.chain_ids_by_namespace {
            let actual_ns = chain_id.namespace();
            if actual_ns != map_namespace {
                return Err(PaymentSubstituteSetupError::ChainIdNamespaceMismatch {
                    map_namespace,
                    chain_namespace: actual_ns,
                });
            }
        }
        for &required_ns in &params.declaration.supported_chain_namespaces {
            if !params.chain_ids_by_namespace.contains_key(&required_ns) {
                return Err(PaymentSubstituteSetupError::MissingChainIdForNamespace {
                    chain_namespace: required_ns,
                });
            }
        }
        Ok(Self {
            declaration: params.declaration,
            chain_ids_by_namespace: params.chain_ids_by_namespace,
            min_payment_amount: params.min_payment_amount,
            max_payment_amount: params.max_payment_amount,
            observed_settlement_tier: params.observed_settlement_tier,
            digest_key: params.digest_key,
        })
    }
}

impl IPaymentPortContractSubjectFactory for PaymentSubstituteSubjectFactory {
    fn prepare_port_contract_subject(
        &self,
        params: PreparePaymentPortContractSubjectParams,
        _payload: PreparePaymentPortContractSubjectPayload,
    ) -> PreparePaymentPortContractSubjectReturn {
        if params.initial_unix_seconds < MIN_SUBSTITUTE_UNIX_SECONDS {
            return Err(make_refusal_error(
                PaymentDisposition::PreEffectFailure,
                Some(self.declaration.member_id),
                None,
                None,
                PaymentRefusalDetail::Declaration(PaymentDeclarationError::ZeroExpiryTimestamp),
                None,
            ));
        }
        let substitute = PaymentPortSubstitute::try_new_with_amount_bounds(
            PaymentPortSubstituteConstructorParams {
                declaration: self.declaration.clone(),
                initial_state: PaymentSubstituteServiceState::Healthy,
                initial_unix_seconds: params.initial_unix_seconds,
                observed_settlement_tier: self.observed_settlement_tier,
                default_unseeded_buyer_balance: params.default_unseeded_buyer_balance,
                initial_balances: BTreeMap::new(),
                digest_key: self.digest_key.clone(),
            },
            (self.min_payment_amount, self.max_payment_amount),
        )
        .map_err(|setup_err| {
            make_member_error(
                PaymentDisposition::PreEffectFailure,
                Some(self.declaration.member_id),
                None,
                None,
                Box::new(setup_err),
                None,
            )
        })?;
        let shared = Arc::new(substitute);
        let port: SharedPaymentPort = shared.clone();
        let driver: SharedPaymentPortContractDriver = shared;
        Ok(PreparedPaymentPortContractSubject {
            declaration: self.declaration.clone(),
            port,
            chain_ids_by_namespace: self.chain_ids_by_namespace.clone(),
            min_payment_amount: self.min_payment_amount,
            max_payment_amount: self.max_payment_amount,
            current_unix_seconds: params.initial_unix_seconds,
            driver,
        })
    }
}

impl IPaymentPortContractDriver for PaymentPortSubstitute {
    fn advance_settlement_clock(
        &self,
        params: AdvancePortContractClockParams,
        _payload: AdvancePortContractClockPayload,
    ) -> AdvancePortContractClockReturn {
        match self.advance_virtual_clock(
            AdvancePaymentClockParams {
                delta_seconds: params.delta_seconds,
            },
            AdvancePaymentClockPayload {},
        ) {
            Ok(advanced) => Ok(advanced.current_unix_seconds),
            Err(ctrl_err) => Err(make_member_error(
                PaymentDisposition::PreEffectFailure,
                Some(self.declaration.member_id),
                None,
                None,
                Box::new(ctrl_err),
                None,
            )),
        }
    }

    fn configure_buyer_balance(
        &self,
        params: ConfigurePortContractBalanceParams,
        _payload: ConfigurePortContractBalancePayload,
    ) -> ConfigurePortContractBalanceReturn {
        match self.set_account_balance(
            SetPaymentAccountBalanceParams {
                account_key: params.account_key,
                minor_units: params.minor_units,
            },
            SetPaymentAccountBalancePayload {},
        ) {
            Ok(updated) => Ok(updated.current_balance_minor_units),
            Err(ctrl_err) => {
                let source: Box<dyn std::error::Error + Send + Sync + 'static> = match ctrl_err {
                    PaymentSubstituteControlError::UnadmittedBalanceAsset { .. } => {
                        Box::new(PaymentSubstituteMemberError::UnboundPaymentAsset {
                            member_id: self.declaration.member_id,
                        })
                    }
                    other @ (PaymentSubstituteControlError::VirtualClockOverflow { .. }
                    | PaymentSubstituteControlError::InvalidBalancePrincipal(_)
                    | PaymentSubstituteControlError::TargetLockNotFound { .. }
                    | PaymentSubstituteControlError::InvalidSeededOperation(_)
                    | PaymentSubstituteControlError::SeededOperationParametersMismatch {
                        ..
                    }) => Box::new(other),
                };
                Err(make_member_error(
                    PaymentDisposition::ValueRefusal,
                    Some(self.declaration.member_id),
                    None,
                    None,
                    source,
                    None,
                ))
            }
        }
    }

    fn query_account_balance(
        &self,
        params: QueryPortContractBalanceParams,
        _payload: QueryPortContractBalancePayload,
    ) -> QueryPortContractBalanceReturn {
        let snapshot = self.inspect_substitute_snapshot(
            InspectPaymentSubstituteParams {
                account_filter: Some(params.account_key),
                lock_filter: None,
            },
            InspectPaymentSubstitutePayload {},
        );
        Ok(snapshot
            .queried_account_balance
            .unwrap_or(self.default_unseeded_buyer_balance))
    }
}
