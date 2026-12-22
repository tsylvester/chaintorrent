//! Infallible widening from [`LiveWalletRefusalDetail`] and consuming partitioning on [`WalletRefusalDetail`].

use super::interface::{
    LiveWalletRefusalDetail, WalletRefusalDetail, WalletRefusalDetailNarrowing,
};

impl LiveWalletRefusalDetail {
    /// Infallibly widens this live refusal detail into [`WalletRefusalDetail`] without cloning.
    #[must_use]
    pub fn into_refusal_detail(self) -> WalletRefusalDetail {
        match self {
            Self::ReceiptFormRefusal { refused_slot } => {
                WalletRefusalDetail::ReceiptFormRefusal { refused_slot }
            }
            Self::UnselectedIdentifier { identifier } => {
                WalletRefusalDetail::UnselectedIdentifier { identifier }
            }
            Self::LiveLeaseConflict => WalletRefusalDetail::LiveLeaseConflict,
            Self::KeyPayloadMismatch => WalletRefusalDetail::KeyPayloadMismatch,
            Self::AlreadyClaimedSingleUseOutput => {
                WalletRefusalDetail::AlreadyClaimedSingleUseOutput
            }
            Self::SecretIsolation { violation } => {
                WalletRefusalDetail::SecretIsolation { violation }
            }
            Self::DeclarationValidation { error } => {
                WalletRefusalDetail::DeclarationValidation { error }
            }
            Self::NamespaceOrProtocol {
                wallet_identifier,
                namespace,
                protocol,
            } => WalletRefusalDetail::NamespaceOrProtocol {
                wallet_identifier,
                namespace,
                protocol,
            },
            Self::ChainOrAccountMismatch {
                expected_chain_id,
                actual_chain_id,
                expected_account,
                actual_account,
            } => WalletRefusalDetail::ChainOrAccountMismatch {
                expected_chain_id,
                actual_chain_id,
                expected_account,
                actual_account,
            },
            Self::AccessScope { violation } => WalletRefusalDetail::AccessScope { violation },
            Self::SignerAuthority {
                action_kind,
                actual_scheme,
                pq_anchor_form,
                signer_commitment_form,
            } => WalletRefusalDetail::SignerAuthority {
                action_kind,
                actual_scheme,
                pq_anchor_form,
                signer_commitment_form,
            },
            Self::UserPromptRejected {
                operation,
                target_chain_id,
                signer_account,
                intent_nonce,
            } => WalletRefusalDetail::UserPromptRejected {
                operation,
                target_chain_id,
                signer_account,
                intent_nonce,
            },
            Self::EmittedSignedIntentForm {
                expected_form,
                actual_form,
            } => WalletRefusalDetail::EmittedSignedIntentForm {
                expected_form,
                actual_form,
            },
            Self::CompositionContract { violation } => {
                WalletRefusalDetail::CompositionContract { violation }
            }
        }
    }
}

impl WalletRefusalDetail {
    /// Consumes this refusal detail and partitions it losslessly into [`WalletRefusalDetailNarrowing::Live`] vs [`WalletRefusalDetailNarrowing::Replayed`].
    #[must_use]
    pub fn into_narrowing(self) -> WalletRefusalDetailNarrowing {
        match self {
            Self::ReceiptFormRefusal { refused_slot } => {
                WalletRefusalDetailNarrowing::Live(LiveWalletRefusalDetail::ReceiptFormRefusal {
                    refused_slot,
                })
            }
            Self::UnselectedIdentifier { identifier } => {
                WalletRefusalDetailNarrowing::Live(LiveWalletRefusalDetail::UnselectedIdentifier {
                    identifier,
                })
            }
            Self::LiveLeaseConflict => {
                WalletRefusalDetailNarrowing::Live(LiveWalletRefusalDetail::LiveLeaseConflict)
            }
            Self::KeyPayloadMismatch => {
                WalletRefusalDetailNarrowing::Live(LiveWalletRefusalDetail::KeyPayloadMismatch)
            }
            Self::AlreadyClaimedSingleUseOutput => WalletRefusalDetailNarrowing::Live(
                LiveWalletRefusalDetail::AlreadyClaimedSingleUseOutput,
            ),
            Self::SecretIsolation { violation } => {
                WalletRefusalDetailNarrowing::Live(LiveWalletRefusalDetail::SecretIsolation {
                    violation,
                })
            }
            Self::DeclarationValidation { error } => {
                WalletRefusalDetailNarrowing::Live(LiveWalletRefusalDetail::DeclarationValidation {
                    error,
                })
            }
            Self::NamespaceOrProtocol {
                wallet_identifier,
                namespace,
                protocol,
            } => WalletRefusalDetailNarrowing::Live(LiveWalletRefusalDetail::NamespaceOrProtocol {
                wallet_identifier,
                namespace,
                protocol,
            }),
            Self::ChainOrAccountMismatch {
                expected_chain_id,
                actual_chain_id,
                expected_account,
                actual_account,
            } => WalletRefusalDetailNarrowing::Live(
                LiveWalletRefusalDetail::ChainOrAccountMismatch {
                    expected_chain_id,
                    actual_chain_id,
                    expected_account,
                    actual_account,
                },
            ),
            Self::AccessScope { violation } => {
                WalletRefusalDetailNarrowing::Live(LiveWalletRefusalDetail::AccessScope {
                    violation,
                })
            }
            Self::SignerAuthority {
                action_kind,
                actual_scheme,
                pq_anchor_form,
                signer_commitment_form,
            } => WalletRefusalDetailNarrowing::Live(LiveWalletRefusalDetail::SignerAuthority {
                action_kind,
                actual_scheme,
                pq_anchor_form,
                signer_commitment_form,
            }),
            Self::UserPromptRejected {
                operation,
                target_chain_id,
                signer_account,
                intent_nonce,
            } => WalletRefusalDetailNarrowing::Live(LiveWalletRefusalDetail::UserPromptRejected {
                operation,
                target_chain_id,
                signer_account,
                intent_nonce,
            }),
            Self::EmittedSignedIntentForm {
                expected_form,
                actual_form,
            } => WalletRefusalDetailNarrowing::Live(
                LiveWalletRefusalDetail::EmittedSignedIntentForm {
                    expected_form,
                    actual_form,
                },
            ),
            Self::CompositionContract { violation } => {
                WalletRefusalDetailNarrowing::Live(LiveWalletRefusalDetail::CompositionContract {
                    violation,
                })
            }
            Self::ReplayedFailure { outcome } => WalletRefusalDetailNarrowing::Replayed(outcome),
        }
    }
}
