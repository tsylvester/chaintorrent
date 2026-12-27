//! Test- and `test-support`-gated outer `PartialEq`/`Eq` implementation for [`super::HedgedResolutionError`].

use super::interface::HedgedResolutionError;

impl PartialEq for HedgedResolutionError {
    fn eq(&self, other: &Self) -> bool {
        match self {
            Self::Cas(left) => match other {
                Self::Cas(right) => left == right,
                Self::Ingest(_)
                | Self::ConsumptionStage(_)
                | Self::Chain(_)
                | Self::QuorumView(_)
                | Self::Submission(_)
                | Self::Transport(_)
                | Self::Discovery(_)
                | Self::SeedHost(_)
                | Self::Custody(_)
                | Self::Storage(_)
                | Self::Clock(_)
                | Self::IdempotencyStore(_)
                | Self::Hashing(_)
                | Self::ChainForms(_)
                | Self::Declaration(_)
                | Self::Acceptance(_)
                | Self::StageDeclaration(_)
                | Self::StageErrorValidation(_)
                | Self::ProtocolRefusal(_) => false,
            },
            Self::Ingest(left) => match other {
                Self::Ingest(right) => left == right,
                Self::Cas(_)
                | Self::ConsumptionStage(_)
                | Self::Chain(_)
                | Self::QuorumView(_)
                | Self::Submission(_)
                | Self::Transport(_)
                | Self::Discovery(_)
                | Self::SeedHost(_)
                | Self::Custody(_)
                | Self::Storage(_)
                | Self::Clock(_)
                | Self::IdempotencyStore(_)
                | Self::Hashing(_)
                | Self::ChainForms(_)
                | Self::Declaration(_)
                | Self::Acceptance(_)
                | Self::StageDeclaration(_)
                | Self::StageErrorValidation(_)
                | Self::ProtocolRefusal(_) => false,
            },
            Self::ConsumptionStage(left) => match other {
                Self::ConsumptionStage(right) => left == right,
                Self::Cas(_)
                | Self::Ingest(_)
                | Self::Chain(_)
                | Self::QuorumView(_)
                | Self::Submission(_)
                | Self::Transport(_)
                | Self::Discovery(_)
                | Self::SeedHost(_)
                | Self::Custody(_)
                | Self::Storage(_)
                | Self::Clock(_)
                | Self::IdempotencyStore(_)
                | Self::Hashing(_)
                | Self::ChainForms(_)
                | Self::Declaration(_)
                | Self::Acceptance(_)
                | Self::StageDeclaration(_)
                | Self::StageErrorValidation(_)
                | Self::ProtocolRefusal(_) => false,
            },
            Self::Chain(left) => match other {
                Self::Chain(right) => left == right,
                Self::Cas(_)
                | Self::Ingest(_)
                | Self::ConsumptionStage(_)
                | Self::QuorumView(_)
                | Self::Submission(_)
                | Self::Transport(_)
                | Self::Discovery(_)
                | Self::SeedHost(_)
                | Self::Custody(_)
                | Self::Storage(_)
                | Self::Clock(_)
                | Self::IdempotencyStore(_)
                | Self::Hashing(_)
                | Self::ChainForms(_)
                | Self::Declaration(_)
                | Self::Acceptance(_)
                | Self::StageDeclaration(_)
                | Self::StageErrorValidation(_)
                | Self::ProtocolRefusal(_) => false,
            },
            Self::QuorumView(left) => match other {
                Self::QuorumView(right) => left == right,
                Self::Cas(_)
                | Self::Ingest(_)
                | Self::ConsumptionStage(_)
                | Self::Chain(_)
                | Self::Submission(_)
                | Self::Transport(_)
                | Self::Discovery(_)
                | Self::SeedHost(_)
                | Self::Custody(_)
                | Self::Storage(_)
                | Self::Clock(_)
                | Self::IdempotencyStore(_)
                | Self::Hashing(_)
                | Self::ChainForms(_)
                | Self::Declaration(_)
                | Self::Acceptance(_)
                | Self::StageDeclaration(_)
                | Self::StageErrorValidation(_)
                | Self::ProtocolRefusal(_) => false,
            },
            Self::Submission(left) => match other {
                Self::Submission(right) => left == right,
                Self::Cas(_)
                | Self::Ingest(_)
                | Self::ConsumptionStage(_)
                | Self::Chain(_)
                | Self::QuorumView(_)
                | Self::Transport(_)
                | Self::Discovery(_)
                | Self::SeedHost(_)
                | Self::Custody(_)
                | Self::Storage(_)
                | Self::Clock(_)
                | Self::IdempotencyStore(_)
                | Self::Hashing(_)
                | Self::ChainForms(_)
                | Self::Declaration(_)
                | Self::Acceptance(_)
                | Self::StageDeclaration(_)
                | Self::StageErrorValidation(_)
                | Self::ProtocolRefusal(_) => false,
            },
            Self::Transport(left) => match other {
                Self::Transport(right) => left == right,
                Self::Cas(_)
                | Self::Ingest(_)
                | Self::ConsumptionStage(_)
                | Self::Chain(_)
                | Self::QuorumView(_)
                | Self::Submission(_)
                | Self::Discovery(_)
                | Self::SeedHost(_)
                | Self::Custody(_)
                | Self::Storage(_)
                | Self::Clock(_)
                | Self::IdempotencyStore(_)
                | Self::Hashing(_)
                | Self::ChainForms(_)
                | Self::Declaration(_)
                | Self::Acceptance(_)
                | Self::StageDeclaration(_)
                | Self::StageErrorValidation(_)
                | Self::ProtocolRefusal(_) => false,
            },
            Self::Discovery(left) => match other {
                Self::Discovery(right) => left == right,
                Self::Cas(_)
                | Self::Ingest(_)
                | Self::ConsumptionStage(_)
                | Self::Chain(_)
                | Self::QuorumView(_)
                | Self::Submission(_)
                | Self::Transport(_)
                | Self::SeedHost(_)
                | Self::Custody(_)
                | Self::Storage(_)
                | Self::Clock(_)
                | Self::IdempotencyStore(_)
                | Self::Hashing(_)
                | Self::ChainForms(_)
                | Self::Declaration(_)
                | Self::Acceptance(_)
                | Self::StageDeclaration(_)
                | Self::StageErrorValidation(_)
                | Self::ProtocolRefusal(_) => false,
            },
            Self::SeedHost(left) => match other {
                Self::SeedHost(right) => left == right,
                Self::Cas(_)
                | Self::Ingest(_)
                | Self::ConsumptionStage(_)
                | Self::Chain(_)
                | Self::QuorumView(_)
                | Self::Submission(_)
                | Self::Transport(_)
                | Self::Discovery(_)
                | Self::Custody(_)
                | Self::Storage(_)
                | Self::Clock(_)
                | Self::IdempotencyStore(_)
                | Self::Hashing(_)
                | Self::ChainForms(_)
                | Self::Declaration(_)
                | Self::Acceptance(_)
                | Self::StageDeclaration(_)
                | Self::StageErrorValidation(_)
                | Self::ProtocolRefusal(_) => false,
            },
            Self::Custody(left) => match other {
                Self::Custody(right) => left == right,
                Self::Cas(_)
                | Self::Ingest(_)
                | Self::ConsumptionStage(_)
                | Self::Chain(_)
                | Self::QuorumView(_)
                | Self::Submission(_)
                | Self::Transport(_)
                | Self::Discovery(_)
                | Self::SeedHost(_)
                | Self::Storage(_)
                | Self::Clock(_)
                | Self::IdempotencyStore(_)
                | Self::Hashing(_)
                | Self::ChainForms(_)
                | Self::Declaration(_)
                | Self::Acceptance(_)
                | Self::StageDeclaration(_)
                | Self::StageErrorValidation(_)
                | Self::ProtocolRefusal(_) => false,
            },
            Self::Storage(left) => match other {
                Self::Storage(right) => left == right,
                Self::Cas(_)
                | Self::Ingest(_)
                | Self::ConsumptionStage(_)
                | Self::Chain(_)
                | Self::QuorumView(_)
                | Self::Submission(_)
                | Self::Transport(_)
                | Self::Discovery(_)
                | Self::SeedHost(_)
                | Self::Custody(_)
                | Self::Clock(_)
                | Self::IdempotencyStore(_)
                | Self::Hashing(_)
                | Self::ChainForms(_)
                | Self::Declaration(_)
                | Self::Acceptance(_)
                | Self::StageDeclaration(_)
                | Self::StageErrorValidation(_)
                | Self::ProtocolRefusal(_) => false,
            },
            Self::Clock(left) => match other {
                Self::Clock(right) => left == right,
                Self::Cas(_)
                | Self::Ingest(_)
                | Self::ConsumptionStage(_)
                | Self::Chain(_)
                | Self::QuorumView(_)
                | Self::Submission(_)
                | Self::Transport(_)
                | Self::Discovery(_)
                | Self::SeedHost(_)
                | Self::Custody(_)
                | Self::Storage(_)
                | Self::IdempotencyStore(_)
                | Self::Hashing(_)
                | Self::ChainForms(_)
                | Self::Declaration(_)
                | Self::Acceptance(_)
                | Self::StageDeclaration(_)
                | Self::StageErrorValidation(_)
                | Self::ProtocolRefusal(_) => false,
            },
            Self::IdempotencyStore(left) => match other {
                Self::IdempotencyStore(right) => left == right,
                Self::Cas(_)
                | Self::Ingest(_)
                | Self::ConsumptionStage(_)
                | Self::Chain(_)
                | Self::QuorumView(_)
                | Self::Submission(_)
                | Self::Transport(_)
                | Self::Discovery(_)
                | Self::SeedHost(_)
                | Self::Custody(_)
                | Self::Storage(_)
                | Self::Clock(_)
                | Self::Hashing(_)
                | Self::ChainForms(_)
                | Self::Declaration(_)
                | Self::Acceptance(_)
                | Self::StageDeclaration(_)
                | Self::StageErrorValidation(_)
                | Self::ProtocolRefusal(_) => false,
            },
            Self::Hashing(left) => match other {
                Self::Hashing(right) => left == right,
                Self::Cas(_)
                | Self::Ingest(_)
                | Self::ConsumptionStage(_)
                | Self::Chain(_)
                | Self::QuorumView(_)
                | Self::Submission(_)
                | Self::Transport(_)
                | Self::Discovery(_)
                | Self::SeedHost(_)
                | Self::Custody(_)
                | Self::Storage(_)
                | Self::Clock(_)
                | Self::IdempotencyStore(_)
                | Self::ChainForms(_)
                | Self::Declaration(_)
                | Self::Acceptance(_)
                | Self::StageDeclaration(_)
                | Self::StageErrorValidation(_)
                | Self::ProtocolRefusal(_) => false,
            },
            Self::ChainForms(left) => match other {
                Self::ChainForms(right) => left == right,
                Self::Cas(_)
                | Self::Ingest(_)
                | Self::ConsumptionStage(_)
                | Self::Chain(_)
                | Self::QuorumView(_)
                | Self::Submission(_)
                | Self::Transport(_)
                | Self::Discovery(_)
                | Self::SeedHost(_)
                | Self::Custody(_)
                | Self::Storage(_)
                | Self::Clock(_)
                | Self::IdempotencyStore(_)
                | Self::Hashing(_)
                | Self::Declaration(_)
                | Self::Acceptance(_)
                | Self::StageDeclaration(_)
                | Self::StageErrorValidation(_)
                | Self::ProtocolRefusal(_) => false,
            },
            Self::Declaration(left) => match other {
                Self::Declaration(right) => left == right,
                Self::Cas(_)
                | Self::Ingest(_)
                | Self::ConsumptionStage(_)
                | Self::Chain(_)
                | Self::QuorumView(_)
                | Self::Submission(_)
                | Self::Transport(_)
                | Self::Discovery(_)
                | Self::SeedHost(_)
                | Self::Custody(_)
                | Self::Storage(_)
                | Self::Clock(_)
                | Self::IdempotencyStore(_)
                | Self::Hashing(_)
                | Self::ChainForms(_)
                | Self::Acceptance(_)
                | Self::StageDeclaration(_)
                | Self::StageErrorValidation(_)
                | Self::ProtocolRefusal(_) => false,
            },
            Self::Acceptance(left) => match other {
                Self::Acceptance(right) => left == right,
                Self::Cas(_)
                | Self::Ingest(_)
                | Self::ConsumptionStage(_)
                | Self::Chain(_)
                | Self::QuorumView(_)
                | Self::Submission(_)
                | Self::Transport(_)
                | Self::Discovery(_)
                | Self::SeedHost(_)
                | Self::Custody(_)
                | Self::Storage(_)
                | Self::Clock(_)
                | Self::IdempotencyStore(_)
                | Self::Hashing(_)
                | Self::ChainForms(_)
                | Self::Declaration(_)
                | Self::StageDeclaration(_)
                | Self::StageErrorValidation(_)
                | Self::ProtocolRefusal(_) => false,
            },
            Self::StageDeclaration(left) => match other {
                Self::StageDeclaration(right) => left == right,
                Self::Cas(_)
                | Self::Ingest(_)
                | Self::ConsumptionStage(_)
                | Self::Chain(_)
                | Self::QuorumView(_)
                | Self::Submission(_)
                | Self::Transport(_)
                | Self::Discovery(_)
                | Self::SeedHost(_)
                | Self::Custody(_)
                | Self::Storage(_)
                | Self::Clock(_)
                | Self::IdempotencyStore(_)
                | Self::Hashing(_)
                | Self::ChainForms(_)
                | Self::Declaration(_)
                | Self::Acceptance(_)
                | Self::StageErrorValidation(_)
                | Self::ProtocolRefusal(_) => false,
            },
            Self::StageErrorValidation(left) => match other {
                Self::StageErrorValidation(right) => left == right,
                Self::Cas(_)
                | Self::Ingest(_)
                | Self::ConsumptionStage(_)
                | Self::Chain(_)
                | Self::QuorumView(_)
                | Self::Submission(_)
                | Self::Transport(_)
                | Self::Discovery(_)
                | Self::SeedHost(_)
                | Self::Custody(_)
                | Self::Storage(_)
                | Self::Clock(_)
                | Self::IdempotencyStore(_)
                | Self::Hashing(_)
                | Self::ChainForms(_)
                | Self::Declaration(_)
                | Self::Acceptance(_)
                | Self::StageDeclaration(_)
                | Self::ProtocolRefusal(_) => false,
            },
            Self::ProtocolRefusal(left) => match other {
                Self::ProtocolRefusal(right) => left == right,
                Self::Cas(_)
                | Self::Ingest(_)
                | Self::ConsumptionStage(_)
                | Self::Chain(_)
                | Self::QuorumView(_)
                | Self::Submission(_)
                | Self::Transport(_)
                | Self::Discovery(_)
                | Self::SeedHost(_)
                | Self::Custody(_)
                | Self::Storage(_)
                | Self::Clock(_)
                | Self::IdempotencyStore(_)
                | Self::Hashing(_)
                | Self::ChainForms(_)
                | Self::Declaration(_)
                | Self::Acceptance(_)
                | Self::StageDeclaration(_)
                | Self::StageErrorValidation(_) => false,
            },
        }
    }
}

impl Eq for HedgedResolutionError {}
