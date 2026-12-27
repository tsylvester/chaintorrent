//! Unconditional `PartialEq` and `Eq` implementation (first 12 variants + `ChainForms`/`Custody` feature-parity helpers) for [`super::IdentityLifecycleError`].

use chain_forms_port::error::ChainFormsError;
use custody_port::error::CustodyError;

use super::interface::IdentityLifecycleError;
use super::member_error_eq_tail::eq_tail;

fn eq_chain_forms(left: &ChainFormsError, right: &ChainFormsError) -> bool {
    #[cfg(any(test, feature = "test-support"))]
    {
        left == right
    }
    #[cfg(not(any(test, feature = "test-support")))]
    {
        left.disposition() == right.disposition()
            && left.context() == right.context()
            && left.refusal_detail() == right.refusal_detail()
            && left.member_source().is_some() == right.member_source().is_some()
    }
}

fn eq_custody(left: &CustodyError, right: &CustodyError) -> bool {
    #[cfg(any(test, feature = "test-support"))]
    {
        left == right
    }
    #[cfg(not(any(test, feature = "test-support")))]
    {
        left.disposition() == right.disposition()
            && left.member_identifier() == right.member_identifier()
            && left.operation_kind() == right.operation_kind()
            && left.failed_capability() == right.failed_capability()
            && left.recovery_action() == right.recovery_action()
            && left.refusal_detail() == right.refusal_detail()
            && left.has_member_source() == right.has_member_source()
    }
}

impl PartialEq for IdentityLifecycleError {
    fn eq(&self, other: &Self) -> bool {
        match self {
            Self::Entropy(left) => match other {
                Self::Entropy(right) => left == right,
                Self::Clock(_)
                | Self::IdempotencyStore(_)
                | Self::AtRestCipher(_)
                | Self::Hashing(_)
                | Self::Kdf(_)
                | Self::Signature(_)
                | Self::ChainForms(_)
                | Self::Envelope(_)
                | Self::Chain(_)
                | Self::QuorumView(_)
                | Self::Custody(_)
                | Self::PairingStage(_)
                | Self::Wallet(_)
                | Self::Identity(_)
                | Self::Submission(_)
                | Self::DeclarationPolicy(_)
                | Self::StageDeclaration(_)
                | Self::CompositionRefusal(_)
                | Self::RecoveryBundle(_)
                | Self::OfflineKit(_)
                | Self::BackupPolicy(_)
                | Self::RestoreFsm(_)
                | Self::LifecycleStage(_) => false,
            },
            Self::Clock(left) => match other {
                Self::Clock(right) => left == right,
                Self::Entropy(_)
                | Self::IdempotencyStore(_)
                | Self::AtRestCipher(_)
                | Self::Hashing(_)
                | Self::Kdf(_)
                | Self::Signature(_)
                | Self::ChainForms(_)
                | Self::Envelope(_)
                | Self::Chain(_)
                | Self::QuorumView(_)
                | Self::Custody(_)
                | Self::PairingStage(_)
                | Self::Wallet(_)
                | Self::Identity(_)
                | Self::Submission(_)
                | Self::DeclarationPolicy(_)
                | Self::StageDeclaration(_)
                | Self::CompositionRefusal(_)
                | Self::RecoveryBundle(_)
                | Self::OfflineKit(_)
                | Self::BackupPolicy(_)
                | Self::RestoreFsm(_)
                | Self::LifecycleStage(_) => false,
            },
            Self::IdempotencyStore(left) => match other {
                Self::IdempotencyStore(right) => left == right,
                Self::Entropy(_)
                | Self::Clock(_)
                | Self::AtRestCipher(_)
                | Self::Hashing(_)
                | Self::Kdf(_)
                | Self::Signature(_)
                | Self::ChainForms(_)
                | Self::Envelope(_)
                | Self::Chain(_)
                | Self::QuorumView(_)
                | Self::Custody(_)
                | Self::PairingStage(_)
                | Self::Wallet(_)
                | Self::Identity(_)
                | Self::Submission(_)
                | Self::DeclarationPolicy(_)
                | Self::StageDeclaration(_)
                | Self::CompositionRefusal(_)
                | Self::RecoveryBundle(_)
                | Self::OfflineKit(_)
                | Self::BackupPolicy(_)
                | Self::RestoreFsm(_)
                | Self::LifecycleStage(_) => false,
            },
            Self::AtRestCipher(left) => match other {
                Self::AtRestCipher(right) => left == right,
                Self::Entropy(_)
                | Self::Clock(_)
                | Self::IdempotencyStore(_)
                | Self::Hashing(_)
                | Self::Kdf(_)
                | Self::Signature(_)
                | Self::ChainForms(_)
                | Self::Envelope(_)
                | Self::Chain(_)
                | Self::QuorumView(_)
                | Self::Custody(_)
                | Self::PairingStage(_)
                | Self::Wallet(_)
                | Self::Identity(_)
                | Self::Submission(_)
                | Self::DeclarationPolicy(_)
                | Self::StageDeclaration(_)
                | Self::CompositionRefusal(_)
                | Self::RecoveryBundle(_)
                | Self::OfflineKit(_)
                | Self::BackupPolicy(_)
                | Self::RestoreFsm(_)
                | Self::LifecycleStage(_) => false,
            },
            Self::Hashing(left) => match other {
                Self::Hashing(right) => left == right,
                Self::Entropy(_)
                | Self::Clock(_)
                | Self::IdempotencyStore(_)
                | Self::AtRestCipher(_)
                | Self::Kdf(_)
                | Self::Signature(_)
                | Self::ChainForms(_)
                | Self::Envelope(_)
                | Self::Chain(_)
                | Self::QuorumView(_)
                | Self::Custody(_)
                | Self::PairingStage(_)
                | Self::Wallet(_)
                | Self::Identity(_)
                | Self::Submission(_)
                | Self::DeclarationPolicy(_)
                | Self::StageDeclaration(_)
                | Self::CompositionRefusal(_)
                | Self::RecoveryBundle(_)
                | Self::OfflineKit(_)
                | Self::BackupPolicy(_)
                | Self::RestoreFsm(_)
                | Self::LifecycleStage(_) => false,
            },
            Self::Kdf(left) => match other {
                Self::Kdf(right) => left == right,
                Self::Entropy(_)
                | Self::Clock(_)
                | Self::IdempotencyStore(_)
                | Self::AtRestCipher(_)
                | Self::Hashing(_)
                | Self::Signature(_)
                | Self::ChainForms(_)
                | Self::Envelope(_)
                | Self::Chain(_)
                | Self::QuorumView(_)
                | Self::Custody(_)
                | Self::PairingStage(_)
                | Self::Wallet(_)
                | Self::Identity(_)
                | Self::Submission(_)
                | Self::DeclarationPolicy(_)
                | Self::StageDeclaration(_)
                | Self::CompositionRefusal(_)
                | Self::RecoveryBundle(_)
                | Self::OfflineKit(_)
                | Self::BackupPolicy(_)
                | Self::RestoreFsm(_)
                | Self::LifecycleStage(_) => false,
            },
            Self::Signature(left) => match other {
                Self::Signature(right) => left == right,
                Self::Entropy(_)
                | Self::Clock(_)
                | Self::IdempotencyStore(_)
                | Self::AtRestCipher(_)
                | Self::Hashing(_)
                | Self::Kdf(_)
                | Self::ChainForms(_)
                | Self::Envelope(_)
                | Self::Chain(_)
                | Self::QuorumView(_)
                | Self::Custody(_)
                | Self::PairingStage(_)
                | Self::Wallet(_)
                | Self::Identity(_)
                | Self::Submission(_)
                | Self::DeclarationPolicy(_)
                | Self::StageDeclaration(_)
                | Self::CompositionRefusal(_)
                | Self::RecoveryBundle(_)
                | Self::OfflineKit(_)
                | Self::BackupPolicy(_)
                | Self::RestoreFsm(_)
                | Self::LifecycleStage(_) => false,
            },
            Self::ChainForms(left) => match other {
                Self::ChainForms(right) => eq_chain_forms(left, right),
                Self::Entropy(_)
                | Self::Clock(_)
                | Self::IdempotencyStore(_)
                | Self::AtRestCipher(_)
                | Self::Hashing(_)
                | Self::Kdf(_)
                | Self::Signature(_)
                | Self::Envelope(_)
                | Self::Chain(_)
                | Self::QuorumView(_)
                | Self::Custody(_)
                | Self::PairingStage(_)
                | Self::Wallet(_)
                | Self::Identity(_)
                | Self::Submission(_)
                | Self::DeclarationPolicy(_)
                | Self::StageDeclaration(_)
                | Self::CompositionRefusal(_)
                | Self::RecoveryBundle(_)
                | Self::OfflineKit(_)
                | Self::BackupPolicy(_)
                | Self::RestoreFsm(_)
                | Self::LifecycleStage(_) => false,
            },
            Self::Envelope(left) => match other {
                Self::Envelope(right) => left == right,
                Self::Entropy(_)
                | Self::Clock(_)
                | Self::IdempotencyStore(_)
                | Self::AtRestCipher(_)
                | Self::Hashing(_)
                | Self::Kdf(_)
                | Self::Signature(_)
                | Self::ChainForms(_)
                | Self::Chain(_)
                | Self::QuorumView(_)
                | Self::Custody(_)
                | Self::PairingStage(_)
                | Self::Wallet(_)
                | Self::Identity(_)
                | Self::Submission(_)
                | Self::DeclarationPolicy(_)
                | Self::StageDeclaration(_)
                | Self::CompositionRefusal(_)
                | Self::RecoveryBundle(_)
                | Self::OfflineKit(_)
                | Self::BackupPolicy(_)
                | Self::RestoreFsm(_)
                | Self::LifecycleStage(_) => false,
            },
            Self::Chain(left) => match other {
                Self::Chain(right) => left == right,
                Self::Entropy(_)
                | Self::Clock(_)
                | Self::IdempotencyStore(_)
                | Self::AtRestCipher(_)
                | Self::Hashing(_)
                | Self::Kdf(_)
                | Self::Signature(_)
                | Self::ChainForms(_)
                | Self::Envelope(_)
                | Self::QuorumView(_)
                | Self::Custody(_)
                | Self::PairingStage(_)
                | Self::Wallet(_)
                | Self::Identity(_)
                | Self::Submission(_)
                | Self::DeclarationPolicy(_)
                | Self::StageDeclaration(_)
                | Self::CompositionRefusal(_)
                | Self::RecoveryBundle(_)
                | Self::OfflineKit(_)
                | Self::BackupPolicy(_)
                | Self::RestoreFsm(_)
                | Self::LifecycleStage(_) => false,
            },
            Self::QuorumView(left) => match other {
                Self::QuorumView(right) => left == right,
                Self::Entropy(_)
                | Self::Clock(_)
                | Self::IdempotencyStore(_)
                | Self::AtRestCipher(_)
                | Self::Hashing(_)
                | Self::Kdf(_)
                | Self::Signature(_)
                | Self::ChainForms(_)
                | Self::Envelope(_)
                | Self::Chain(_)
                | Self::Custody(_)
                | Self::PairingStage(_)
                | Self::Wallet(_)
                | Self::Identity(_)
                | Self::Submission(_)
                | Self::DeclarationPolicy(_)
                | Self::StageDeclaration(_)
                | Self::CompositionRefusal(_)
                | Self::RecoveryBundle(_)
                | Self::OfflineKit(_)
                | Self::BackupPolicy(_)
                | Self::RestoreFsm(_)
                | Self::LifecycleStage(_) => false,
            },
            Self::Custody(left) => match other {
                Self::Custody(right) => eq_custody(left, right),
                Self::Entropy(_)
                | Self::Clock(_)
                | Self::IdempotencyStore(_)
                | Self::AtRestCipher(_)
                | Self::Hashing(_)
                | Self::Kdf(_)
                | Self::Signature(_)
                | Self::ChainForms(_)
                | Self::Envelope(_)
                | Self::Chain(_)
                | Self::QuorumView(_)
                | Self::PairingStage(_)
                | Self::Wallet(_)
                | Self::Identity(_)
                | Self::Submission(_)
                | Self::DeclarationPolicy(_)
                | Self::StageDeclaration(_)
                | Self::CompositionRefusal(_)
                | Self::RecoveryBundle(_)
                | Self::OfflineKit(_)
                | Self::BackupPolicy(_)
                | Self::RestoreFsm(_)
                | Self::LifecycleStage(_) => false,
            },
            Self::PairingStage(_)
            | Self::Wallet(_)
            | Self::Identity(_)
            | Self::Submission(_)
            | Self::DeclarationPolicy(_)
            | Self::StageDeclaration(_)
            | Self::CompositionRefusal(_)
            | Self::RecoveryBundle(_)
            | Self::OfflineKit(_)
            | Self::BackupPolicy(_)
            | Self::RestoreFsm(_)
            | Self::LifecycleStage(_) => eq_tail(self, other),
        }
    }
}

impl Eq for IdentityLifecycleError {}
