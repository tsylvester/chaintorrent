//! Form encoder (`try_new`), receipt decoder (`decode_receipt`), action admission (`admits_action`), checked debit (`checked_debit`), and `KMAC256` fingerprinting for [`QuotaAllowance`] (`LC07`, `RO-01`, `RO-02`).

use std::collections::BTreeSet;

use protocol_products::deployment_identity::{PrincipalId, ProductKeyedDigestParams};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace, IntentActionKind,
};

use super::codec::{
    BinaryCursor, PRODUCT_TAG_QUOTA_ALLOWANCE, compute_product_keyed_digest,
    principal_form_for_namespace, read_principal, write_principal,
};
use super::identifier_policies::is_action_sponsorable_on_free_path;
use super::interface::{
    AllowedActionsQuotaView, MAX_QUOTA_ALLOWANCE_ENCODED_BYTES, MAX_QUOTA_ALLOWANCE_UNITS,
    MAX_QUOTA_ALLOWED_ACTIONS, MAX_QUOTA_PERIOD_DURATION_SECONDS,
    MIN_QUOTA_ALLOWANCE_ENCODED_BYTES, MIN_QUOTA_ALLOWANCE_UNITS,
    MIN_QUOTA_PERIOD_DURATION_SECONDS, PeriodicAllowedActionsQuotaView, PeriodicWindowQuotaView,
    QuotaActionAdmitReturn, QuotaActionCheckParams, QuotaAllowance,
    QuotaAllowanceConstructorParams, QuotaAllowanceDecodeReceiptReturn,
    QuotaAllowanceFormDescriptor, QuotaAllowanceReceiptParams, QuotaAllowanceTryNewReturn,
    QuotaAllowanceView, QuotaDebitParams, QuotaPeriodicWindow, SubmissionDeclarationError,
    SubmissionEncodingVersion, SubmissionKeyedDigestReturn,
};

impl QuotaAllowanceView {
    /// Returns the closed [`QuotaAllowanceFormDescriptor`] corresponding to this view variant.
    #[must_use]
    pub const fn form_descriptor(&self) -> QuotaAllowanceFormDescriptor {
        match self {
            Self::PeriodicWindow(_) => QuotaAllowanceFormDescriptor::PeriodicWindow,
            Self::AllowedActions(_) => QuotaAllowanceFormDescriptor::AllowedActions,
            Self::PeriodicAllowedActions(_) => QuotaAllowanceFormDescriptor::PeriodicAllowedActions,
        }
    }
}

struct QuotaCommonFields<'a> {
    chain_id: &'a Caip2ChainId,
    granter_principal: &'a PrincipalId,
    grantee_principal: &'a PrincipalId,
    total_spend_limit_units: u64,
    remaining_units: u64,
    expires_at_unix_seconds: u64,
    periodic_window: Option<QuotaPeriodicWindow>,
    allowed_actions: Option<&'a BTreeSet<IntentActionKind>>,
}

fn borrow_quota_fields(view: &QuotaAllowanceView) -> QuotaCommonFields<'_> {
    match view {
        QuotaAllowanceView::PeriodicWindow(v) => QuotaCommonFields {
            chain_id: &v.chain_id,
            granter_principal: &v.granter_principal,
            grantee_principal: &v.grantee_principal,
            total_spend_limit_units: v.total_spend_limit_units,
            remaining_units: v.remaining_units,
            expires_at_unix_seconds: v.expires_at_unix_seconds,
            periodic_window: Some(v.periodic_window),
            allowed_actions: None,
        },
        QuotaAllowanceView::AllowedActions(v) => QuotaCommonFields {
            chain_id: &v.chain_id,
            granter_principal: &v.granter_principal,
            grantee_principal: &v.grantee_principal,
            total_spend_limit_units: v.total_spend_limit_units,
            remaining_units: v.remaining_units,
            expires_at_unix_seconds: v.expires_at_unix_seconds,
            periodic_window: None,
            allowed_actions: Some(&v.allowed_actions),
        },
        QuotaAllowanceView::PeriodicAllowedActions(v) => QuotaCommonFields {
            chain_id: &v.chain_id,
            granter_principal: &v.granter_principal,
            grantee_principal: &v.grantee_principal,
            total_spend_limit_units: v.total_spend_limit_units,
            remaining_units: v.remaining_units,
            expires_at_unix_seconds: v.expires_at_unix_seconds,
            periodic_window: Some(v.periodic_window),
            allowed_actions: Some(&v.allowed_actions),
        },
    }
}

fn validate_quota_window(
    window: QuotaPeriodicWindow,
    total_spend_limit_units: u64,
) -> Result<(), SubmissionDeclarationError> {
    if !(MIN_QUOTA_PERIOD_DURATION_SECONDS..=MAX_QUOTA_PERIOD_DURATION_SECONDS)
        .contains(&window.period_duration_seconds)
    {
        return Err(SubmissionDeclarationError::QuotaPeriodDurationOutOfBounds {
            actual_seconds: window.period_duration_seconds,
            min_seconds: MIN_QUOTA_PERIOD_DURATION_SECONDS,
            max_seconds: MAX_QUOTA_PERIOD_DURATION_SECONDS,
        });
    }
    if !(MIN_QUOTA_ALLOWANCE_UNITS..=MAX_QUOTA_ALLOWANCE_UNITS)
        .contains(&window.period_spend_limit_units)
    {
        return Err(SubmissionDeclarationError::QuotaUnitsOutOfBounds {
            actual_units: window.period_spend_limit_units,
            min_units: MIN_QUOTA_ALLOWANCE_UNITS,
            max_units: MAX_QUOTA_ALLOWANCE_UNITS,
        });
    }
    if window.period_spend_limit_units > total_spend_limit_units {
        return Err(SubmissionDeclarationError::QuotaPeriodLimitExceedsTotal {
            period_limit_units: window.period_spend_limit_units,
            total_limit_units: total_spend_limit_units,
        });
    }
    if window.period_remaining_units > window.period_spend_limit_units {
        return Err(SubmissionDeclarationError::QuotaRemainingExceedsLimit {
            remaining_units: window.period_remaining_units,
            limit_units: window.period_spend_limit_units,
        });
    }
    if window.period_reset_at_unix_seconds == 0 {
        return Err(SubmissionDeclarationError::ZeroQuotaPeriodResetTimestamp);
    }
    Ok(())
}

impl QuotaAllowance {
    /// Validates and canonically encodes a [`QuotaAllowanceView`] into a [`QuotaAllowance`] (`LC07`, `RO-02`).
    pub fn try_new(params: QuotaAllowanceConstructorParams) -> QuotaAllowanceTryNewReturn {
        let form = params.form_descriptor;
        let view_form = params.view.form_descriptor();
        if view_form != form {
            return Err(SubmissionDeclarationError::QuotaFormMismatch {
                expected_form: form,
                actual_form: view_form,
            });
        }
        let fields = borrow_quota_fields(&params.view);
        let expected_principal_form = principal_form_for_namespace(fields.chain_id.namespace());
        let granter_form = fields.granter_principal.form_descriptor();
        if granter_form != expected_principal_form {
            return Err(SubmissionDeclarationError::PrincipalFormNamespaceMismatch {
                expected_form: expected_principal_form,
                actual_form: granter_form,
            });
        }
        let grantee_form = fields.grantee_principal.form_descriptor();
        if grantee_form != expected_principal_form {
            return Err(SubmissionDeclarationError::PrincipalFormNamespaceMismatch {
                expected_form: expected_principal_form,
                actual_form: grantee_form,
            });
        }
        if fields.granter_principal == fields.grantee_principal {
            return Err(SubmissionDeclarationError::GranterMatchesGrantee);
        }
        if !(MIN_QUOTA_ALLOWANCE_UNITS..=MAX_QUOTA_ALLOWANCE_UNITS)
            .contains(&fields.total_spend_limit_units)
        {
            return Err(SubmissionDeclarationError::QuotaUnitsOutOfBounds {
                actual_units: fields.total_spend_limit_units,
                min_units: MIN_QUOTA_ALLOWANCE_UNITS,
                max_units: MAX_QUOTA_ALLOWANCE_UNITS,
            });
        }
        if fields.remaining_units > fields.total_spend_limit_units {
            return Err(SubmissionDeclarationError::QuotaRemainingExceedsLimit {
                remaining_units: fields.remaining_units,
                limit_units: fields.total_spend_limit_units,
            });
        }
        if fields.expires_at_unix_seconds == 0 {
            return Err(SubmissionDeclarationError::ZeroExpiryTimestamp);
        }
        if let Some(window) = fields.periodic_window {
            validate_quota_window(window, fields.total_spend_limit_units)?;
        }
        let mut sorted_action_codes: Vec<u8> = Vec::new();
        if let Some(actions) = fields.allowed_actions {
            if actions.is_empty() {
                return Err(SubmissionDeclarationError::EmptyQuotaAllowedActions);
            }
            if actions.len() > MAX_QUOTA_ALLOWED_ACTIONS {
                return Err(
                    SubmissionDeclarationError::QuotaAllowedActionCountExceedsMaximum {
                        actual_count: actions.len(),
                        max_count: MAX_QUOTA_ALLOWED_ACTIONS,
                    },
                );
            }
            for &action in actions {
                if !is_action_sponsorable_on_free_path(action) {
                    return Err(SubmissionDeclarationError::UnsponsorableActionRefused {
                        action_kind: action,
                    });
                }
                sorted_action_codes.push(action.wire_code());
            }
            sorted_action_codes.sort_unstable();
        }

        let mut out = Vec::with_capacity(MAX_QUOTA_ALLOWANCE_ENCODED_BYTES);
        out.push(SubmissionEncodingVersion::V1.wire_code());
        out.push(form.wire_code());
        out.push(fields.chain_id.namespace().wire_code());
        out.extend_from_slice(&fields.chain_id.chain_id().to_be_bytes());
        write_principal(&mut out, fields.granter_principal, expected_principal_form)?;
        write_principal(&mut out, fields.grantee_principal, expected_principal_form)?;
        out.extend_from_slice(&fields.total_spend_limit_units.to_be_bytes());
        out.extend_from_slice(&fields.remaining_units.to_be_bytes());
        out.extend_from_slice(&fields.expires_at_unix_seconds.to_be_bytes());
        match fields.periodic_window {
            Some(window) => {
                out.push(1_u8);
                out.extend_from_slice(&window.period_duration_seconds.to_be_bytes());
                out.extend_from_slice(&window.period_spend_limit_units.to_be_bytes());
                out.extend_from_slice(&window.period_remaining_units.to_be_bytes());
                out.extend_from_slice(&window.period_reset_at_unix_seconds.to_be_bytes());
            }
            None => {
                out.push(0_u8);
            }
        }
        let action_count_u8 = u8::try_from(sorted_action_codes.len())
            .map_err(|_| SubmissionDeclarationError::NonCanonicalReencoding)?;
        out.push(action_count_u8);
        out.extend_from_slice(&sorted_action_codes);
        if !(MIN_QUOTA_ALLOWANCE_ENCODED_BYTES..=MAX_QUOTA_ALLOWANCE_ENCODED_BYTES)
            .contains(&out.len())
        {
            return Err(SubmissionDeclarationError::NonCanonicalReencoding);
        }
        Ok(Self {
            form_descriptor: form,
            encoding: out,
        })
    }

    /// Returns the closed [`QuotaAllowanceFormDescriptor`] governing this allowance.
    #[must_use]
    pub const fn form_descriptor(&self) -> QuotaAllowanceFormDescriptor {
        self.form_descriptor
    }

    /// Verifies form conformance, canonical wire framing, strictly ascending action wire codes, domain invariants, and re-encoding equality.
    pub fn decode_receipt(
        &self,
        params: QuotaAllowanceReceiptParams,
    ) -> QuotaAllowanceDecodeReceiptReturn {
        if params.accepted_form != self.form_descriptor {
            return Err(SubmissionDeclarationError::QuotaFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let mut cursor = BinaryCursor::new(&self.encoding)?;
        let _version = cursor.read_version()?;
        let wire_form = QuotaAllowanceFormDescriptor::try_from_wire_code(cursor.read_u8()?)?;
        if wire_form != params.accepted_form {
            return Err(SubmissionDeclarationError::QuotaFormMismatch {
                expected_form: params.accepted_form,
                actual_form: wire_form,
            });
        }
        let namespace = Caip2ChainNamespace::try_from_wire_code(cursor.read_u8()?)
            .map_err(SubmissionDeclarationError::IntentAndVoucherForms)?;
        let chain_id = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
            namespace,
            chain_id: cursor.read_u64_be()?,
        })
        .map_err(SubmissionDeclarationError::IntentAndVoucherForms)?;
        let expected_principal_form = principal_form_for_namespace(namespace);
        let granter_principal = read_principal(&mut cursor, expected_principal_form)?;
        let grantee_principal = read_principal(&mut cursor, expected_principal_form)?;
        let total_spend_limit_units = cursor.read_u64_be()?;
        let remaining_units = cursor.read_u64_be()?;
        let expires_at_unix_seconds = cursor.read_u64_be()?;
        let has_window_byte = cursor.read_u8()?;
        let has_window = match has_window_byte {
            0_u8 => false,
            1_u8 => true,
            byte => return Err(SubmissionDeclarationError::InvalidBooleanWireByte { byte }),
        };
        let periodic_window = if has_window {
            if !wire_form.requires_periodic_window() {
                return Err(SubmissionDeclarationError::UnexpectedQuotaPeriodicWindow);
            }
            Some(QuotaPeriodicWindow {
                period_duration_seconds: cursor.read_u64_be()?,
                period_spend_limit_units: cursor.read_u64_be()?,
                period_remaining_units: cursor.read_u64_be()?,
                period_reset_at_unix_seconds: cursor.read_u64_be()?,
            })
        } else {
            if wire_form.requires_periodic_window() {
                return Err(SubmissionDeclarationError::MissingQuotaPeriodicWindow);
            }
            None
        };
        let action_count = usize::from(cursor.read_u8()?);
        if wire_form.requires_allowed_actions() {
            if action_count == 0 {
                return Err(SubmissionDeclarationError::EmptyQuotaAllowedActions);
            }
            if action_count > MAX_QUOTA_ALLOWED_ACTIONS {
                return Err(
                    SubmissionDeclarationError::QuotaAllowedActionCountExceedsMaximum {
                        actual_count: action_count,
                        max_count: MAX_QUOTA_ALLOWED_ACTIONS,
                    },
                );
            }
        } else if action_count != 0 {
            return Err(SubmissionDeclarationError::UnexpectedQuotaAllowedActions);
        }
        let mut allowed_actions = BTreeSet::new();
        let mut previous_code: Option<u8> = None;
        for _ in 0..action_count {
            let code = cursor.read_u8()?;
            if let Some(prev) = previous_code
                && code <= prev
            {
                return Err(
                    SubmissionDeclarationError::NonAscendingQuotaActionWireCode {
                        previous_wire_code: prev,
                        offending_wire_code: code,
                    },
                );
            }
            previous_code = Some(code);
            let action = IntentActionKind::try_from_wire_code(code)
                .map_err(SubmissionDeclarationError::IntentAndVoucherForms)?;
            allowed_actions.insert(action);
        }
        cursor.ensure_eof()?;

        let view = match (wire_form, periodic_window) {
            (QuotaAllowanceFormDescriptor::PeriodicWindow, Some(window)) => {
                QuotaAllowanceView::PeriodicWindow(PeriodicWindowQuotaView {
                    chain_id,
                    granter_principal,
                    grantee_principal,
                    total_spend_limit_units,
                    remaining_units,
                    expires_at_unix_seconds,
                    periodic_window: window,
                })
            }
            (QuotaAllowanceFormDescriptor::AllowedActions, None) => {
                QuotaAllowanceView::AllowedActions(AllowedActionsQuotaView {
                    chain_id,
                    granter_principal,
                    grantee_principal,
                    total_spend_limit_units,
                    remaining_units,
                    expires_at_unix_seconds,
                    allowed_actions,
                })
            }
            (QuotaAllowanceFormDescriptor::PeriodicAllowedActions, Some(window)) => {
                QuotaAllowanceView::PeriodicAllowedActions(PeriodicAllowedActionsQuotaView {
                    chain_id,
                    granter_principal,
                    grantee_principal,
                    total_spend_limit_units,
                    remaining_units,
                    expires_at_unix_seconds,
                    periodic_window: window,
                    allowed_actions,
                })
            }
            (
                QuotaAllowanceFormDescriptor::PeriodicWindow
                | QuotaAllowanceFormDescriptor::PeriodicAllowedActions,
                None,
            ) => return Err(SubmissionDeclarationError::MissingQuotaPeriodicWindow),
            (QuotaAllowanceFormDescriptor::AllowedActions, Some(_)) => {
                return Err(SubmissionDeclarationError::UnexpectedQuotaPeriodicWindow);
            }
        };
        let reencoded = Self::try_new(QuotaAllowanceConstructorParams {
            form_descriptor: wire_form,
            view: view.clone(),
        })?;
        if reencoded.encoding != self.encoding {
            return Err(SubmissionDeclarationError::NonCanonicalReencoding);
        }
        Ok(view)
    }

    /// Evaluates whether `params.action_kind` is sponsorable on the free path and admitted by this allowance (`RO-02`, `LC07`).
    pub fn admits_action(&self, params: QuotaActionCheckParams) -> QuotaActionAdmitReturn {
        let view = self.decode_receipt(QuotaAllowanceReceiptParams {
            accepted_form: self.form_descriptor,
        })?;
        if !is_action_sponsorable_on_free_path(params.action_kind) {
            return Err(SubmissionDeclarationError::UnsponsorableActionRefused {
                action_kind: params.action_kind,
            });
        }
        match view {
            QuotaAllowanceView::PeriodicWindow(_) => Ok(true),
            QuotaAllowanceView::AllowedActions(v) => {
                Ok(v.allowed_actions.contains(&params.action_kind))
            }
            QuotaAllowanceView::PeriodicAllowedActions(v) => {
                Ok(v.allowed_actions.contains(&params.action_kind))
            }
        }
    }

    /// Performs checked-arithmetic debit (`u64::checked_sub`) against total and periodic remaining balances (`LC07`, `RO-01`, `RO-02`).
    pub fn checked_debit(&self, params: QuotaDebitParams) -> QuotaAllowanceTryNewReturn {
        if params.units == 0 {
            return Err(SubmissionDeclarationError::ZeroQuotaDebitUnits);
        }
        if !is_action_sponsorable_on_free_path(params.action_kind) {
            return Err(SubmissionDeclarationError::UnsponsorableActionRefused {
                action_kind: params.action_kind,
            });
        }
        let view = self.decode_receipt(QuotaAllowanceReceiptParams {
            accepted_form: self.form_descriptor,
        })?;
        let debited_view = match view {
            QuotaAllowanceView::PeriodicWindow(mut v) => {
                if params.now_unix_seconds >= v.expires_at_unix_seconds {
                    return Err(SubmissionDeclarationError::QuotaExpired {
                        now_unix_seconds: params.now_unix_seconds,
                        expires_at_unix_seconds: v.expires_at_unix_seconds,
                    });
                }
                v.remaining_units = v.remaining_units.checked_sub(params.units).ok_or(
                    SubmissionDeclarationError::InsufficientQuotaUnits {
                        requested_units: params.units,
                        available_units: v.remaining_units,
                    },
                )?;
                v.periodic_window.period_remaining_units = v
                    .periodic_window
                    .period_remaining_units
                    .checked_sub(params.units)
                    .ok_or(SubmissionDeclarationError::InsufficientQuotaUnits {
                        requested_units: params.units,
                        available_units: v.periodic_window.period_remaining_units,
                    })?;
                QuotaAllowanceView::PeriodicWindow(v)
            }
            QuotaAllowanceView::AllowedActions(mut v) => {
                if params.now_unix_seconds >= v.expires_at_unix_seconds {
                    return Err(SubmissionDeclarationError::QuotaExpired {
                        now_unix_seconds: params.now_unix_seconds,
                        expires_at_unix_seconds: v.expires_at_unix_seconds,
                    });
                }
                if !v.allowed_actions.contains(&params.action_kind) {
                    return Err(SubmissionDeclarationError::ActionNotAdmittedByQuota {
                        action_kind: params.action_kind,
                    });
                }
                v.remaining_units = v.remaining_units.checked_sub(params.units).ok_or(
                    SubmissionDeclarationError::InsufficientQuotaUnits {
                        requested_units: params.units,
                        available_units: v.remaining_units,
                    },
                )?;
                QuotaAllowanceView::AllowedActions(v)
            }
            QuotaAllowanceView::PeriodicAllowedActions(mut v) => {
                if params.now_unix_seconds >= v.expires_at_unix_seconds {
                    return Err(SubmissionDeclarationError::QuotaExpired {
                        now_unix_seconds: params.now_unix_seconds,
                        expires_at_unix_seconds: v.expires_at_unix_seconds,
                    });
                }
                if !v.allowed_actions.contains(&params.action_kind) {
                    return Err(SubmissionDeclarationError::ActionNotAdmittedByQuota {
                        action_kind: params.action_kind,
                    });
                }
                v.remaining_units = v.remaining_units.checked_sub(params.units).ok_or(
                    SubmissionDeclarationError::InsufficientQuotaUnits {
                        requested_units: params.units,
                        available_units: v.remaining_units,
                    },
                )?;
                v.periodic_window.period_remaining_units = v
                    .periodic_window
                    .period_remaining_units
                    .checked_sub(params.units)
                    .ok_or(SubmissionDeclarationError::InsufficientQuotaUnits {
                        requested_units: params.units,
                        available_units: v.periodic_window.period_remaining_units,
                    })?;
                QuotaAllowanceView::PeriodicAllowedActions(v)
            }
        };
        Self::try_new(QuotaAllowanceConstructorParams {
            form_descriptor: self.form_descriptor,
            view: debited_view,
        })
    }

    /// Computes a domain-separated `64`-byte `KMAC256` digest over this quota allowance (`PRODUCT_TAG_QUOTA_ALLOWANCE = 2`).
    pub fn keyed_digest(
        &self,
        params: ProductKeyedDigestParams<'_>,
    ) -> SubmissionKeyedDigestReturn {
        compute_product_keyed_digest(
            PRODUCT_TAG_QUOTA_ALLOWANCE,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }
}
