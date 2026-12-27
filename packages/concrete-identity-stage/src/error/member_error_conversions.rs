//! `From` conversions and 1-to-1 inner-port disposition projection helpers for [`super::IdentityLifecycleError`].

use at_rest_cipher_port::error::{AtRestCipherDisposition, AtRestCipherError};
use chain_forms_port::error::{ChainFormsDisposition, ChainFormsError};
use chain_port::error::{ChainDisposition, ChainError};
use chain_port::quorum_view::QuorumViewError;
use clock_port::error::{ClockDisposition, ClockError};
use custody_port::error::{CustodyDisposition, CustodyError};
use entropy_port::error::{EntropyDisposition, EntropyError};
use envelope_port::error::{EnvelopeDisposition, EnvelopeError};
use hashing_port::error::{HashingDisposition, HashingError};
use idempotency_store_port::error::{IdempotencyStoreDisposition, IdempotencyStoreError};
use identity_port::error::{IdentityDisposition, IdentityError};
use identity_stage_port::acceptance::IdentityStageCompositionRefusal;
use identity_stage_port::declaration::IdentityStageDeclarationError;
use identity_stage_port::error::IdentityStageDisposition;
use kdf_port::error::{KdfDisposition, KdfError};
use pairing_stage_port::error::{PairingStageDisposition, PairingStageError};
use signature_port::error::{SignatureDisposition, SignatureError};
use submission_port::error::{SubmissionDisposition, SubmissionError};
use wallet_port::error::{WalletDisposition, WalletError};

use crate::declaration::AccountLifecycleDeclarationError;

use super::interface::{
    BackupPolicyRefusal, IdentityLifecycleError, LifecycleStageRefusal, OfflineKitRefusal,
    RecoveryBundleRefusal, RestoreFsmRefusal,
};

pub(super) const fn map_entropy_disposition(
    disposition: EntropyDisposition,
) -> IdentityStageDisposition {
    match disposition {
        EntropyDisposition::ValueRefusal => IdentityStageDisposition::ValueRefusal,
        EntropyDisposition::PreEffectFailure => IdentityStageDisposition::PreEffectFailure,
        EntropyDisposition::SettledPostEffectFailure => {
            IdentityStageDisposition::SettledPostEffectFailure
        }
        EntropyDisposition::AmbiguousInFlightFailure => {
            IdentityStageDisposition::AmbiguousInFlightFailure
        }
    }
}

pub(super) const fn map_clock_disposition(
    disposition: ClockDisposition,
) -> IdentityStageDisposition {
    match disposition {
        ClockDisposition::ValueRefusal => IdentityStageDisposition::ValueRefusal,
        ClockDisposition::PreEffectFailure => IdentityStageDisposition::PreEffectFailure,
        ClockDisposition::SettledPostEffectFailure => {
            IdentityStageDisposition::SettledPostEffectFailure
        }
        ClockDisposition::AmbiguousInFlightFailure => {
            IdentityStageDisposition::AmbiguousInFlightFailure
        }
    }
}

pub(super) const fn map_idempotency_store_disposition(
    disposition: IdempotencyStoreDisposition,
) -> IdentityStageDisposition {
    match disposition {
        IdempotencyStoreDisposition::ValueRefusal => IdentityStageDisposition::ValueRefusal,
        IdempotencyStoreDisposition::PreEffectFailure => IdentityStageDisposition::PreEffectFailure,
        IdempotencyStoreDisposition::SettledPostEffectFailure => {
            IdentityStageDisposition::SettledPostEffectFailure
        }
        IdempotencyStoreDisposition::AmbiguousInFlightFailure => {
            IdentityStageDisposition::AmbiguousInFlightFailure
        }
    }
}

pub(super) const fn map_at_rest_cipher_disposition(
    disposition: AtRestCipherDisposition,
) -> IdentityStageDisposition {
    match disposition {
        AtRestCipherDisposition::ValueRefusal => IdentityStageDisposition::ValueRefusal,
        AtRestCipherDisposition::PreEffectFailure => IdentityStageDisposition::PreEffectFailure,
        AtRestCipherDisposition::SettledPostEffectFailure => {
            IdentityStageDisposition::SettledPostEffectFailure
        }
        AtRestCipherDisposition::AmbiguousInFlightFailure => {
            IdentityStageDisposition::AmbiguousInFlightFailure
        }
    }
}

pub(super) const fn map_hashing_disposition(
    disposition: HashingDisposition,
) -> IdentityStageDisposition {
    match disposition {
        HashingDisposition::ValueRefusal => IdentityStageDisposition::ValueRefusal,
        HashingDisposition::PreEffectFailure => IdentityStageDisposition::PreEffectFailure,
        HashingDisposition::SettledPostEffectFailure => {
            IdentityStageDisposition::SettledPostEffectFailure
        }
        HashingDisposition::AmbiguousInFlightFailure => {
            IdentityStageDisposition::AmbiguousInFlightFailure
        }
    }
}

pub(super) const fn map_kdf_disposition(disposition: KdfDisposition) -> IdentityStageDisposition {
    match disposition {
        KdfDisposition::ValueRefusal => IdentityStageDisposition::ValueRefusal,
        KdfDisposition::PreEffectFailure => IdentityStageDisposition::PreEffectFailure,
        KdfDisposition::SettledPostEffectFailure => {
            IdentityStageDisposition::SettledPostEffectFailure
        }
        KdfDisposition::AmbiguousInFlightFailure => {
            IdentityStageDisposition::AmbiguousInFlightFailure
        }
    }
}

pub(super) const fn map_signature_disposition(
    disposition: SignatureDisposition,
) -> IdentityStageDisposition {
    match disposition {
        SignatureDisposition::ValueRefusal => IdentityStageDisposition::ValueRefusal,
        SignatureDisposition::PreEffectFailure => IdentityStageDisposition::PreEffectFailure,
        SignatureDisposition::SettledPostEffectFailure => {
            IdentityStageDisposition::SettledPostEffectFailure
        }
        SignatureDisposition::AmbiguousInFlightFailure => {
            IdentityStageDisposition::AmbiguousInFlightFailure
        }
    }
}

pub(super) const fn map_chain_forms_disposition(
    disposition: ChainFormsDisposition,
) -> IdentityStageDisposition {
    match disposition {
        ChainFormsDisposition::ValueRefusal => IdentityStageDisposition::ValueRefusal,
        ChainFormsDisposition::PreEffectFailure => IdentityStageDisposition::PreEffectFailure,
        ChainFormsDisposition::SettledPostEffectFailure => {
            IdentityStageDisposition::SettledPostEffectFailure
        }
        ChainFormsDisposition::AmbiguousInFlightFailure => {
            IdentityStageDisposition::AmbiguousInFlightFailure
        }
    }
}

pub(super) const fn map_envelope_disposition(
    disposition: EnvelopeDisposition,
) -> IdentityStageDisposition {
    match disposition {
        EnvelopeDisposition::ValueRefusal => IdentityStageDisposition::ValueRefusal,
        EnvelopeDisposition::PreEffectFailure => IdentityStageDisposition::PreEffectFailure,
        EnvelopeDisposition::SettledPostEffectFailure => {
            IdentityStageDisposition::SettledPostEffectFailure
        }
        EnvelopeDisposition::AmbiguousInFlightFailure => {
            IdentityStageDisposition::AmbiguousInFlightFailure
        }
    }
}

pub(super) const fn map_chain_disposition(
    disposition: ChainDisposition,
) -> IdentityStageDisposition {
    match disposition {
        ChainDisposition::ValueRefusal => IdentityStageDisposition::ValueRefusal,
        ChainDisposition::PreEffectFailure => IdentityStageDisposition::PreEffectFailure,
        ChainDisposition::SettledPostEffectFailure => {
            IdentityStageDisposition::SettledPostEffectFailure
        }
        ChainDisposition::AmbiguousInFlightFailure => {
            IdentityStageDisposition::AmbiguousInFlightFailure
        }
    }
}

pub(super) const fn map_custody_disposition(
    disposition: CustodyDisposition,
) -> IdentityStageDisposition {
    match disposition {
        CustodyDisposition::ValueRefusal => IdentityStageDisposition::ValueRefusal,
        CustodyDisposition::PreEffectFailure => IdentityStageDisposition::PreEffectFailure,
        CustodyDisposition::SettledPostEffectFailure => {
            IdentityStageDisposition::SettledPostEffectFailure
        }
        CustodyDisposition::AmbiguousInFlightFailure => {
            IdentityStageDisposition::AmbiguousInFlightFailure
        }
    }
}

pub(super) const fn map_pairing_stage_disposition(
    disposition: PairingStageDisposition,
) -> IdentityStageDisposition {
    match disposition {
        PairingStageDisposition::ValueRefusal => IdentityStageDisposition::ValueRefusal,
        PairingStageDisposition::PreEffectFailure => IdentityStageDisposition::PreEffectFailure,
        PairingStageDisposition::SettledPostEffectFailure => {
            IdentityStageDisposition::SettledPostEffectFailure
        }
        PairingStageDisposition::AmbiguousInFlightFailure => {
            IdentityStageDisposition::AmbiguousInFlightFailure
        }
    }
}

pub(super) const fn map_wallet_disposition(
    disposition: WalletDisposition,
) -> IdentityStageDisposition {
    match disposition {
        WalletDisposition::ValueRefusal => IdentityStageDisposition::ValueRefusal,
        WalletDisposition::PreEffectFailure => IdentityStageDisposition::PreEffectFailure,
        WalletDisposition::SettledPostEffectFailure => {
            IdentityStageDisposition::SettledPostEffectFailure
        }
        WalletDisposition::AmbiguousInFlightFailure => {
            IdentityStageDisposition::AmbiguousInFlightFailure
        }
    }
}

pub(super) const fn map_identity_disposition(
    disposition: IdentityDisposition,
) -> IdentityStageDisposition {
    match disposition {
        IdentityDisposition::ValueRefusal => IdentityStageDisposition::ValueRefusal,
        IdentityDisposition::PreEffectFailure => IdentityStageDisposition::PreEffectFailure,
        IdentityDisposition::SettledPostEffectFailure => {
            IdentityStageDisposition::SettledPostEffectFailure
        }
        IdentityDisposition::AmbiguousInFlightFailure => {
            IdentityStageDisposition::AmbiguousInFlightFailure
        }
    }
}

pub(super) const fn map_submission_disposition(
    disposition: SubmissionDisposition,
) -> IdentityStageDisposition {
    match disposition {
        SubmissionDisposition::ValueRefusal => IdentityStageDisposition::ValueRefusal,
        SubmissionDisposition::PreEffectFailure => IdentityStageDisposition::PreEffectFailure,
        SubmissionDisposition::SettledPostEffectFailure => {
            IdentityStageDisposition::SettledPostEffectFailure
        }
        SubmissionDisposition::AmbiguousInFlightFailure => {
            IdentityStageDisposition::AmbiguousInFlightFailure
        }
    }
}

impl From<EntropyError> for IdentityLifecycleError {
    fn from(error: EntropyError) -> Self {
        Self::Entropy(Box::new(error))
    }
}

impl From<ClockError> for IdentityLifecycleError {
    fn from(error: ClockError) -> Self {
        Self::Clock(Box::new(error))
    }
}

impl From<IdempotencyStoreError> for IdentityLifecycleError {
    fn from(error: IdempotencyStoreError) -> Self {
        Self::IdempotencyStore(Box::new(error))
    }
}

impl From<AtRestCipherError> for IdentityLifecycleError {
    fn from(error: AtRestCipherError) -> Self {
        Self::AtRestCipher(Box::new(error))
    }
}

impl From<HashingError> for IdentityLifecycleError {
    fn from(error: HashingError) -> Self {
        Self::Hashing(Box::new(error))
    }
}

impl From<KdfError> for IdentityLifecycleError {
    fn from(error: KdfError) -> Self {
        Self::Kdf(Box::new(error))
    }
}

impl From<SignatureError> for IdentityLifecycleError {
    fn from(error: SignatureError) -> Self {
        Self::Signature(Box::new(error))
    }
}

impl From<ChainFormsError> for IdentityLifecycleError {
    fn from(error: ChainFormsError) -> Self {
        Self::ChainForms(Box::new(error))
    }
}

impl From<EnvelopeError> for IdentityLifecycleError {
    fn from(error: EnvelopeError) -> Self {
        Self::Envelope(Box::new(error))
    }
}

impl From<ChainError> for IdentityLifecycleError {
    fn from(error: ChainError) -> Self {
        Self::Chain(Box::new(error))
    }
}

impl From<QuorumViewError> for IdentityLifecycleError {
    fn from(error: QuorumViewError) -> Self {
        Self::QuorumView(Box::new(error))
    }
}

impl From<CustodyError> for IdentityLifecycleError {
    fn from(error: CustodyError) -> Self {
        Self::Custody(Box::new(error))
    }
}

impl From<PairingStageError> for IdentityLifecycleError {
    fn from(error: PairingStageError) -> Self {
        Self::PairingStage(Box::new(error))
    }
}

impl From<WalletError> for IdentityLifecycleError {
    fn from(error: WalletError) -> Self {
        Self::Wallet(Box::new(error))
    }
}

impl From<IdentityError> for IdentityLifecycleError {
    fn from(error: IdentityError) -> Self {
        Self::Identity(Box::new(error))
    }
}

impl From<SubmissionError> for IdentityLifecycleError {
    fn from(error: SubmissionError) -> Self {
        Self::Submission(Box::new(error))
    }
}

impl From<AccountLifecycleDeclarationError> for IdentityLifecycleError {
    fn from(error: AccountLifecycleDeclarationError) -> Self {
        Self::DeclarationPolicy(error)
    }
}

impl From<IdentityStageDeclarationError> for IdentityLifecycleError {
    fn from(error: IdentityStageDeclarationError) -> Self {
        Self::StageDeclaration(error)
    }
}

impl From<IdentityStageCompositionRefusal> for IdentityLifecycleError {
    fn from(error: IdentityStageCompositionRefusal) -> Self {
        Self::CompositionRefusal(Box::new(error))
    }
}

impl From<RecoveryBundleRefusal> for IdentityLifecycleError {
    fn from(error: RecoveryBundleRefusal) -> Self {
        Self::RecoveryBundle(error)
    }
}

impl From<OfflineKitRefusal> for IdentityLifecycleError {
    fn from(error: OfflineKitRefusal) -> Self {
        Self::OfflineKit(error)
    }
}

impl From<BackupPolicyRefusal> for IdentityLifecycleError {
    fn from(error: BackupPolicyRefusal) -> Self {
        Self::BackupPolicy(error)
    }
}

impl From<RestoreFsmRefusal> for IdentityLifecycleError {
    fn from(error: RestoreFsmRefusal) -> Self {
        Self::RestoreFsm(error)
    }
}

impl From<LifecycleStageRefusal> for IdentityLifecycleError {
    fn from(error: LifecycleStageRefusal) -> Self {
        Self::LifecycleStage(error)
    }
}
