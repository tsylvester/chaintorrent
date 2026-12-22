//! Stateful in-memory [`WalletPortSubstitute`] lifecycle (`try_new`, `declaration`, `set_active_session`, `set_response_mode`, and `snapshot`).

use std::collections::BTreeMap;
use std::sync::Mutex;

use crate::declaration::{
    WalletMemberDeclaration, WalletSessionBinding, WalletSessionBindingReceiptParams,
    WalletSessionBindingView,
};

use super::interface::{
    WalletPortSubstitute, WalletPortSubstituteConfig, WalletPortSubstituteError,
    WalletPortSubstituteInnerState, WalletPortSubstituteMutationReturn,
    WalletPortSubstituteSnapshotReturn, WalletPortSubstituteTryNewReturn,
    WalletSubstituteResponseMode, WalletSubstituteSnapshot,
};

fn validate_active_session_for_substitute(
    declaration: &WalletMemberDeclaration,
    active_session: &WalletSessionBinding,
) -> Result<WalletSessionBindingView, WalletPortSubstituteError> {
    let session_form = active_session.form_descriptor();
    if session_form.wallet_identifier() != declaration.member_id() {
        return Err(WalletPortSubstituteError::SessionFormMemberMismatch {
            declaration_member: declaration.member_id(),
            session_form,
        });
    }
    if !declaration.accepted_session_forms().contains(&session_form) {
        return Err(
            WalletPortSubstituteError::SessionFormNotAcceptedByDeclaration {
                member_id: declaration.member_id(),
                session_form,
            },
        );
    }
    let session_view = active_session
        .decode_receipt(WalletSessionBindingReceiptParams {
            accepted_form: session_form,
        })
        .map_err(|error| WalletPortSubstituteError::InvalidActiveSession {
            error: Box::new(error),
        })?;
    if !declaration
        .supported_signing_schemes()
        .contains(&session_view.signer_scheme)
    {
        return Err(WalletPortSubstituteError::SessionSignerSchemeUnsupported {
            member_id: declaration.member_id(),
            scheme_id: session_view.signer_scheme,
        });
    }
    Ok(session_view)
}

impl WalletPortSubstitute {
    /// Constructs a stateful signing-only external wallet substitute in an explicit initial service state (`IW-07`, `BS32`).
    pub fn try_new(config: WalletPortSubstituteConfig) -> WalletPortSubstituteTryNewReturn {
        if config.signature_seed == [0_u8; 32] {
            return Err(WalletPortSubstituteError::ZeroSignatureSeed);
        }
        let _validated_view =
            validate_active_session_for_substitute(&config.declaration, &config.active_session)?;
        Ok(Self {
            declaration: config.declaration,
            signature_seed: config.signature_seed,
            state: Mutex::new(WalletPortSubstituteInnerState {
                active_session: config.active_session,
                response_mode: config.response_mode,
                total_calls: 0_u64,
                inspected_session_count: 0_u64,
                signed_intent_count: 0_u64,
                rejected_prompt_count: 0_u64,
                chain_or_account_mismatch_count: 0_u64,
                pre_effect_fault_count: 0_u64,
                committed_presence_ticket_count: 0_u64,
                signed_nonces_by_account: BTreeMap::new(),
                recorded_calls: Vec::new(),
                history_truncated: false,
            }),
        })
    }

    /// Borrows the immutable [`WalletMemberDeclaration`] configured on this substitute.
    #[must_use]
    pub const fn declaration(&self) -> &WalletMemberDeclaration {
        &self.declaration
    }

    /// Validates `active_session` against `self.declaration` before acquiring the single internal lock and updating the live external wallet session.
    pub fn set_active_session(
        &self,
        active_session: WalletSessionBinding,
    ) -> WalletPortSubstituteMutationReturn {
        let _validated_view =
            validate_active_session_for_substitute(&self.declaration, &active_session)?;
        let mut guard = self
            .state
            .lock()
            .map_err(|_| WalletPortSubstituteError::StateLockPoisoned)?;
        guard.active_session = active_session;
        Ok(())
    }

    /// Updates the outer-edge [`WalletSubstituteResponseMode`] inside a single synchronous lock acquisition.
    pub fn set_response_mode(
        &self,
        response_mode: WalletSubstituteResponseMode,
    ) -> WalletPortSubstituteMutationReturn {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| WalletPortSubstituteError::StateLockPoisoned)?;
        guard.response_mode = response_mode;
        Ok(())
    }

    /// Clones the current state, counters, ordered `signed_nonces_by_account`, and chronological `recorded_calls` into [`WalletSubstituteSnapshot`].
    pub fn snapshot(&self) -> WalletPortSubstituteSnapshotReturn {
        let guard = self
            .state
            .lock()
            .map_err(|_| WalletPortSubstituteError::StateLockPoisoned)?;
        Ok(WalletSubstituteSnapshot {
            member_id: self.declaration.member_id(),
            active_session: guard.active_session.clone(),
            response_mode: guard.response_mode,
            total_calls: guard.total_calls,
            inspected_session_count: guard.inspected_session_count,
            signed_intent_count: guard.signed_intent_count,
            rejected_prompt_count: guard.rejected_prompt_count,
            chain_or_account_mismatch_count: guard.chain_or_account_mismatch_count,
            pre_effect_fault_count: guard.pre_effect_fault_count,
            committed_presence_ticket_count: guard.committed_presence_ticket_count,
            signed_nonces_by_account: guard.signed_nonces_by_account.clone(),
            recorded_calls: guard.recorded_calls.clone(),
            history_truncated: guard.history_truncated,
        })
    }
}
