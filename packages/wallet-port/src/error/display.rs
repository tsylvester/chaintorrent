//! Secret-safe `Debug` and `Display` formatting and `std::error::Error` source chains for [`WalletError`], [`WalletErrorValidationReason`], and [`WalletErrorInvariantError`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};

use crate::declaration::WalletIdentifier;

use super::interface::{
    WalletAccessScopeRefusal, WalletError, WalletErrorCause, WalletErrorInvariantError,
    WalletErrorValidationReason, WalletRefusalDetail, WalletRefusedSlot,
    WalletSecretIsolationRefusal, WalletStdErrorSource,
};

fn fmt_refusal_detail(detail: &WalletRefusalDetail, f: &mut Formatter<'_>) -> std::fmt::Result {
    match detail {
        WalletRefusalDetail::ReceiptFormRefusal { refused_slot } => match refused_slot {
            WalletRefusedSlot::Operation { received } => {
                write!(f, "receipt_form_refusal(operation={})", received.name())
            }
            WalletRefusedSlot::Input { slot } => {
                write!(f, "receipt_form_refusal(input_slot={})", slot.name())
            }
            WalletRefusedSlot::Output { slot } => {
                write!(f, "receipt_form_refusal(output_slot={})", slot.name())
            }
        },
        WalletRefusalDetail::UnselectedIdentifier { identifier } => {
            write!(f, "unselected_identifier(identifier={})", identifier.name())
        }
        WalletRefusalDetail::LiveLeaseConflict => f.write_str("live_lease_conflict"),
        WalletRefusalDetail::KeyPayloadMismatch => f.write_str("key_payload_mismatch"),
        WalletRefusalDetail::AlreadyClaimedSingleUseOutput => {
            f.write_str("already_claimed_single_use_output")
        }
        WalletRefusalDetail::SecretIsolation { violation } => match violation {
            WalletSecretIsolationRefusal::ForbiddenSecretMaterial {
                material_kind,
                custody_class,
            } => write!(
                f,
                "secret_isolation(forbidden_secret_material: material_kind={}, custody_class={})",
                material_kind.name(),
                custody_class.name()
            ),
            WalletSecretIsolationRefusal::InvalidPresenceTicket {
                policy,
                actual_form,
            } => match actual_form {
                Some(form) => write!(
                    f,
                    "secret_isolation(invalid_presence_ticket: policy={}, actual_form={form})",
                    policy.name()
                ),
                None => write!(
                    f,
                    "secret_isolation(invalid_presence_ticket: policy={}, actual_form=none)",
                    policy.name()
                ),
            },
            WalletSecretIsolationRefusal::UnexpectedTransportAuthToken { actual_form } => write!(
                f,
                "secret_isolation(unexpected_transport_auth_token: actual_form={actual_form})"
            ),
        },
        WalletRefusalDetail::DeclarationValidation { error } => {
            write!(f, "declaration_validation({error})")
        }
        WalletRefusalDetail::NamespaceOrProtocol {
            wallet_identifier,
            namespace,
            protocol,
        } => write!(
            f,
            "namespace_or_protocol(member={}, namespace={}, protocol={})",
            wallet_identifier.name(),
            namespace.name(),
            protocol.name()
        ),
        WalletRefusalDetail::ChainOrAccountMismatch {
            expected_chain_id,
            actual_chain_id,
            expected_account,
            actual_account,
        } => write!(
            f,
            "chain_or_account_mismatch(expected_chain={expected_chain_id}, actual_chain={actual_chain_id}, expected_account={expected_account}, actual_account={actual_account})"
        ),
        WalletRefusalDetail::AccessScope { violation } => match violation {
            WalletAccessScopeRefusal::Chain { chain_id } => {
                write!(f, "access_scope(chain={chain_id})")
            }
            WalletAccessScopeRefusal::Account { account } => {
                write!(f, "access_scope(account={account})")
            }
            WalletAccessScopeRefusal::TargetContract {
                target_contract,
                expected_principal_form,
            } => write!(
                f,
                "access_scope(target_contract_form={}, expected_principal_form={})",
                target_contract.form_descriptor().name(),
                expected_principal_form.name()
            ),
            WalletAccessScopeRefusal::Action { action_kind } => {
                write!(f, "access_scope(action={})", action_kind.name())
            }
        },
        WalletRefusalDetail::SignerAuthority {
            action_kind,
            actual_scheme,
            pq_anchor_form,
            signer_commitment_form,
        } => write!(
            f,
            "signer_authority(action={}, actual_scheme={}, pq_anchor_form={}, signer_commitment_form={})",
            action_kind.name(),
            actual_scheme.name(),
            pq_anchor_form.map_or("none", PqKeyCommitmentFormDescriptor::name),
            signer_commitment_form.map_or("none", HandshakeKeyCommitmentFormDescriptor::name)
        ),
        WalletRefusalDetail::UserPromptRejected {
            operation,
            target_chain_id,
            signer_account,
            intent_nonce,
        } => match intent_nonce {
            Some(nonce) => write!(
                f,
                "user_prompt_rejected(operation={}, chain={target_chain_id}, account={signer_account}, nonce={})",
                operation.name(),
                nonce.counter()
            ),
            None => write!(
                f,
                "user_prompt_rejected(operation={}, chain={target_chain_id}, account={signer_account}, nonce=none)",
                operation.name()
            ),
        },
        WalletRefusalDetail::EmittedSignedIntentForm {
            expected_form,
            actual_form,
        } => write!(
            f,
            "emitted_signed_intent_form(expected_form={}, actual_form={})",
            expected_form.name(),
            actual_form.map_or("none", SignedIntentFormDescriptor::name)
        ),
        WalletRefusalDetail::ReplayedFailure { outcome } => write!(
            f,
            "replayed_failure(record_version={}, fact={})",
            outcome.record_version().name(),
            outcome.observation().fact_kind().name()
        ),
    }
}

impl Display for WalletErrorValidationReason {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized {} identifier name {unrecognized_name:?}",
                domain.name()
            ),
            Self::SingleUseTicketForbiddenOnPostCustodyDisposition { disposition } => write!(
                f,
                "unconsumed single-use presence ticket is forbidden on post-custody disposition {}",
                disposition.name()
            ),
            Self::SingleUseTicketForbiddenOnReplayedFailure => f.write_str(
                "unconsumed single-use presence ticket is forbidden on replayed failure",
            ),
            Self::InvalidDispositionForReplayedFailure { disposition } => write!(
                f,
                "replayed failure requires value_refusal or settled_post_effect_failure disposition, got {}",
                disposition.name()
            ),
        }
    }
}

impl Error for WalletErrorValidationReason {
    fn source(&self) -> WalletStdErrorSource<'_> {
        match self {
            Self::UnknownIdentifierName { .. }
            | Self::SingleUseTicketForbiddenOnPostCustodyDisposition { .. }
            | Self::SingleUseTicketForbiddenOnReplayedFailure
            | Self::InvalidDispositionForReplayedFailure { .. } => None,
        }
    }
}

impl Debug for WalletErrorInvariantError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WalletErrorInvariantError")
            .field("reason", &self.reason)
            .field(
                "unconsumed_presence_ticket",
                &self.unconsumed_presence_ticket,
            )
            .finish()
    }
}

impl Display for WalletErrorInvariantError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "wallet error invariant violated: {}", self.reason)?;
        if let Some(ticket) = &self.unconsumed_presence_ticket {
            write!(f, " (unconsumed_presence_ticket={ticket})")?;
        }
        Ok(())
    }
}

impl Error for WalletErrorInvariantError {
    fn source(&self) -> WalletStdErrorSource<'_> {
        Some(&self.reason)
    }
}

impl Debug for WalletError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WalletError")
            .field("disposition", &self.disposition.name())
            .field("failed_capability", &self.failed_capability.name())
            .field("member_id", &self.member_id.map(WalletIdentifier::name))
            .field("recovery_action", &self.recovery_action.name())
            .field("cause", &self.cause)
            .field(
                "unconsumed_presence_ticket",
                &self.unconsumed_presence_ticket,
            )
            .finish()
    }
}

impl Display for WalletError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "wallet error [disposition={}, capability={}",
            self.disposition.name(),
            self.failed_capability.name()
        )?;
        if let Some(member) = self.member_id {
            write!(f, ", member={}", member.name())?;
        }
        write!(f, ", recovery_action={}]: ", self.recovery_action.name())?;
        match &self.cause {
            WalletErrorCause::RefusalDetail(detail) => fmt_refusal_detail(detail, f)?,
            WalletErrorCause::MemberSource(source) => write!(f, "member_source({source})")?,
        }
        if let Some(ticket) = &self.unconsumed_presence_ticket {
            write!(f, " (unconsumed_presence_ticket={ticket})")?;
        }
        Ok(())
    }
}

impl Error for WalletError {
    fn source(&self) -> WalletStdErrorSource<'_> {
        match &self.cause {
            WalletErrorCause::MemberSource(source) => Some(source.as_ref()),
            WalletErrorCause::RefusalDetail(WalletRefusalDetail::DeclarationValidation {
                error,
            }) => Some(error.as_ref()),
            WalletErrorCause::RefusalDetail(
                WalletRefusalDetail::ReceiptFormRefusal { .. }
                | WalletRefusalDetail::UnselectedIdentifier { .. }
                | WalletRefusalDetail::LiveLeaseConflict
                | WalletRefusalDetail::KeyPayloadMismatch
                | WalletRefusalDetail::AlreadyClaimedSingleUseOutput
                | WalletRefusalDetail::SecretIsolation { .. }
                | WalletRefusalDetail::NamespaceOrProtocol { .. }
                | WalletRefusalDetail::ChainOrAccountMismatch { .. }
                | WalletRefusalDetail::AccessScope { .. }
                | WalletRefusalDetail::SignerAuthority { .. }
                | WalletRefusalDetail::UserPromptRejected { .. }
                | WalletRefusalDetail::EmittedSignedIntentForm { .. }
                | WalletRefusalDetail::ReplayedFailure { .. },
            ) => None,
        }
    }
}
