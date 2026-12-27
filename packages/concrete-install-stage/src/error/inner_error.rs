//! Confinement conversions, family and disposition projections, reference downcasting, redacted [`std::fmt::Display`], and [`std::error::Error`] for [`InstallCoordinatorInnerError`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use artifact_verifier_port::error::{ArtifactVerifierDisposition, ArtifactVerifierError};
use at_rest_cipher_port::error::{AtRestCipherDisposition, AtRestCipherError};
use cas_port::error::{CasDisposition, CasError};
use chain_forms_port::error::{ChainFormsDisposition, ChainFormsError};
use chain_port::error::{ChainDisposition, ChainError};
use claim_verifier_port::error::{ClaimVerifierDisposition, ClaimVerifierError};
use credential_store_port::error::{CredentialStoreDisposition, CredentialStoreError};
use custody_port::error::{CustodyDisposition, CustodyError};
use discovery_port::error::{DiscoveryDisposition, DiscoveryError};
use entropy_port::error::{EntropyDisposition, EntropyError};
use envelope_port::error::{EnvelopeDisposition, EnvelopeError};
use filesystem_port::error::{FilesystemDisposition, FilesystemError};
use firewall_port::error::{FirewallDisposition, FirewallError};
use hashing_port::error::{HashingDisposition, HashingError};
use idempotency_store_port::error::{IdempotencyStoreDisposition, IdempotencyStoreError};
use identity_port::error::{IdentityDisposition, IdentityError};
use ingest_port::error::{IngestDisposition, IngestError};
use install_stage_port::declaration::InstallStageInnerFamilyKind;
use install_stage_port::error::InstallStageDisposition;
use ipc_port::error::{IpcDisposition, IpcError};
use kdf_port::error::{KdfDisposition, KdfError};
use lifecycle_port::error::{LifecycleDisposition, LifecycleError};
use package_host_port::error::{PackageHostDisposition, PackageHostError};
use pairing_stage_port::error::{PairingStageDisposition, PairingStageError};
use payment_port::error::{PaymentDisposition, PaymentError};
use platform_paths_port::error::{PlatformPathsDisposition, PlatformPathsError};
use publisher_proof_port::error::{PublisherProofDisposition, PublisherProofError};
use redirect_port::error::{RedirectDisposition, RedirectError};
use seed_host_port::error::{SeedHostDisposition, SeedHostError};
use signature_port::error::{SignatureDisposition, SignatureError};
use storage_port::error::{StorageDisposition, StorageError};
use submission_port::error::{SubmissionDisposition, SubmissionError};
use transport_port::error::{TransportDisposition, TransportError};
use wallet_port::error::{WalletDisposition, WalletError};

use super::interface::InstallCoordinatorInnerError;

macro_rules! project_disposition {
    ($disp_ty:ident, $value:expr) => {
        match $value {
            $disp_ty::ValueRefusal => InstallStageDisposition::ValueRefusal,
            $disp_ty::PreEffectFailure => InstallStageDisposition::PreEffectFailure,
            $disp_ty::SettledPostEffectFailure => InstallStageDisposition::SettledPostEffectFailure,
            $disp_ty::AmbiguousInFlightFailure => InstallStageDisposition::AmbiguousInFlightFailure,
        }
    };
}

macro_rules! impl_from_inner_error {
    ($($variant:ident => $err_ty:ty),+ $(,)?) => {
        $(
            impl From<$err_ty> for InstallCoordinatorInnerError {
                fn from(error: $err_ty) -> Self {
                    Self::$variant(Box::new(error))
                }
            }
        )+
    };
}

impl_from_inner_error!(
    PlatformPaths => PlatformPathsError,
    Ipc => IpcError,
    ArtifactVerifier => ArtifactVerifierError,
    Lifecycle => LifecycleError,
    CredentialStore => CredentialStoreError,
    Firewall => FirewallError,
    Redirect => RedirectError,
    Cas => CasError,
    PackageHost => PackageHostError,
    Ingest => IngestError,
    Custody => CustodyError,
    PairingStage => PairingStageError,
    Wallet => WalletError,
    Identity => IdentityError,
    Payment => PaymentError,
    Submission => SubmissionError,
    PublisherProof => PublisherProofError,
    ClaimVerifier => ClaimVerifierError,
    Chain => ChainError,
    Storage => StorageError,
    Transport => TransportError,
    Discovery => DiscoveryError,
    SeedHost => SeedHostError,
    Hashing => HashingError,
    Kdf => KdfError,
    Signature => SignatureError,
    ChainForms => ChainFormsError,
    Envelope => EnvelopeError,
    Entropy => EntropyError,
    Filesystem => FilesystemError,
    IdempotencyStore => IdempotencyStoreError,
    AtRestCipher => AtRestCipherError,
);

impl InstallCoordinatorInnerError {
    /// Projects the exact [`InstallStageInnerFamilyKind`] owning this confined inner error.
    #[must_use]
    pub const fn inner_family(&self) -> InstallStageInnerFamilyKind {
        match self {
            Self::PlatformPaths(_) => InstallStageInnerFamilyKind::PlatformPaths,
            Self::Ipc(_) => InstallStageInnerFamilyKind::Ipc,
            Self::ArtifactVerifier(_) => InstallStageInnerFamilyKind::ArtifactVerifier,
            Self::Lifecycle(_) => InstallStageInnerFamilyKind::Lifecycle,
            Self::CredentialStore(_) => InstallStageInnerFamilyKind::CredentialStore,
            Self::Firewall(_) => InstallStageInnerFamilyKind::Firewall,
            Self::Redirect(_) => InstallStageInnerFamilyKind::Redirect,
            Self::Cas(_) => InstallStageInnerFamilyKind::Cas,
            Self::PackageHost(_) => InstallStageInnerFamilyKind::PackageHost,
            Self::Ingest(_) => InstallStageInnerFamilyKind::Ingest,
            Self::Custody(_) => InstallStageInnerFamilyKind::Custody,
            Self::PairingStage(_) => InstallStageInnerFamilyKind::PairingStage,
            Self::Wallet(_) => InstallStageInnerFamilyKind::Wallet,
            Self::Identity(_) => InstallStageInnerFamilyKind::Identity,
            Self::Payment(_) => InstallStageInnerFamilyKind::Payment,
            Self::Submission(_) => InstallStageInnerFamilyKind::Submission,
            Self::PublisherProof(_) => InstallStageInnerFamilyKind::PublisherProof,
            Self::ClaimVerifier(_) => InstallStageInnerFamilyKind::ClaimVerifier,
            Self::Chain(_) => InstallStageInnerFamilyKind::Chain,
            Self::Storage(_) => InstallStageInnerFamilyKind::Storage,
            Self::Transport(_) => InstallStageInnerFamilyKind::Transport,
            Self::Discovery(_) => InstallStageInnerFamilyKind::Discovery,
            Self::SeedHost(_) => InstallStageInnerFamilyKind::SeedHost,
            Self::Hashing(_) => InstallStageInnerFamilyKind::Hashing,
            Self::Kdf(_) => InstallStageInnerFamilyKind::Kdf,
            Self::Signature(_) => InstallStageInnerFamilyKind::Signature,
            Self::ChainForms(_) => InstallStageInnerFamilyKind::ChainForms,
            Self::Envelope(_) => InstallStageInnerFamilyKind::Envelope,
            Self::Entropy(_) => InstallStageInnerFamilyKind::Entropy,
            Self::Filesystem(_) => InstallStageInnerFamilyKind::Filesystem,
            Self::IdempotencyStore(_) => InstallStageInnerFamilyKind::IdempotencyStore,
            Self::AtRestCipher(_) => InstallStageInnerFamilyKind::AtRestCipher,
        }
    }

    /// Projects the confined inner family error's four-arm disposition onto the identical [`InstallStageDisposition`] arm (`XA-04`).
    #[must_use]
    pub fn disposition(&self) -> InstallStageDisposition {
        match self {
            Self::PlatformPaths(err) => {
                project_disposition!(PlatformPathsDisposition, err.disposition())
            }
            Self::Ipc(err) => project_disposition!(IpcDisposition, err.disposition()),
            Self::ArtifactVerifier(err) => {
                project_disposition!(ArtifactVerifierDisposition, err.disposition())
            }
            Self::Lifecycle(err) => project_disposition!(LifecycleDisposition, err.disposition()),
            Self::CredentialStore(err) => {
                project_disposition!(CredentialStoreDisposition, err.disposition())
            }
            Self::Firewall(err) => project_disposition!(FirewallDisposition, err.disposition()),
            Self::Redirect(err) => project_disposition!(RedirectDisposition, err.disposition()),
            Self::Cas(err) => project_disposition!(CasDisposition, err.disposition()),
            Self::PackageHost(err) => {
                project_disposition!(PackageHostDisposition, err.disposition())
            }
            Self::Ingest(err) => project_disposition!(IngestDisposition, err.disposition()),
            Self::Custody(err) => project_disposition!(CustodyDisposition, err.disposition()),
            Self::PairingStage(err) => {
                project_disposition!(PairingStageDisposition, err.disposition())
            }
            Self::Wallet(err) => project_disposition!(WalletDisposition, err.disposition()),
            Self::Identity(err) => project_disposition!(IdentityDisposition, err.disposition()),
            Self::Payment(err) => project_disposition!(PaymentDisposition, err.disposition()),
            Self::Submission(err) => project_disposition!(SubmissionDisposition, err.disposition()),
            Self::PublisherProof(err) => {
                project_disposition!(PublisherProofDisposition, err.disposition())
            }
            Self::ClaimVerifier(err) => {
                project_disposition!(ClaimVerifierDisposition, err.disposition())
            }
            Self::Chain(err) => project_disposition!(ChainDisposition, err.disposition()),
            Self::Storage(err) => project_disposition!(StorageDisposition, err.disposition()),
            Self::Transport(err) => project_disposition!(TransportDisposition, err.disposition()),
            Self::Discovery(err) => project_disposition!(DiscoveryDisposition, err.disposition()),
            Self::SeedHost(err) => project_disposition!(SeedHostDisposition, err.disposition()),
            Self::Hashing(err) => project_disposition!(HashingDisposition, err.disposition()),
            Self::Kdf(err) => project_disposition!(KdfDisposition, err.disposition()),
            Self::Signature(err) => project_disposition!(SignatureDisposition, err.disposition()),
            Self::ChainForms(err) => project_disposition!(ChainFormsDisposition, err.disposition()),
            Self::Envelope(err) => project_disposition!(EnvelopeDisposition, err.disposition()),
            Self::Entropy(err) => project_disposition!(EntropyDisposition, err.disposition()),
            Self::Filesystem(err) => project_disposition!(FilesystemDisposition, err.disposition()),
            Self::IdempotencyStore(err) => {
                project_disposition!(IdempotencyStoreDisposition, err.disposition())
            }
            Self::AtRestCipher(err) => {
                project_disposition!(AtRestCipherDisposition, err.disposition())
            }
        }
    }

    /// Borrows the confined inner family error as a thread-safe [`std::error::Error`] trait object without moving or altering it.
    #[must_use]
    pub fn as_std_error(&self) -> &(dyn Error + Send + Sync + 'static) {
        match self {
            Self::PlatformPaths(err) => err.as_ref(),
            Self::Ipc(err) => err.as_ref(),
            Self::ArtifactVerifier(err) => err.as_ref(),
            Self::Lifecycle(err) => err.as_ref(),
            Self::CredentialStore(err) => err.as_ref(),
            Self::Firewall(err) => err.as_ref(),
            Self::Redirect(err) => err.as_ref(),
            Self::Cas(err) => err.as_ref(),
            Self::PackageHost(err) => err.as_ref(),
            Self::Ingest(err) => err.as_ref(),
            Self::Custody(err) => err.as_ref(),
            Self::PairingStage(err) => err.as_ref(),
            Self::Wallet(err) => err.as_ref(),
            Self::Identity(err) => err.as_ref(),
            Self::Payment(err) => err.as_ref(),
            Self::Submission(err) => err.as_ref(),
            Self::PublisherProof(err) => err.as_ref(),
            Self::ClaimVerifier(err) => err.as_ref(),
            Self::Chain(err) => err.as_ref(),
            Self::Storage(err) => err.as_ref(),
            Self::Transport(err) => err.as_ref(),
            Self::Discovery(err) => err.as_ref(),
            Self::SeedHost(err) => err.as_ref(),
            Self::Hashing(err) => err.as_ref(),
            Self::Kdf(err) => err.as_ref(),
            Self::Signature(err) => err.as_ref(),
            Self::ChainForms(err) => err.as_ref(),
            Self::Envelope(err) => err.as_ref(),
            Self::Entropy(err) => err.as_ref(),
            Self::Filesystem(err) => err.as_ref(),
            Self::IdempotencyStore(err) => err.as_ref(),
            Self::AtRestCipher(err) => err.as_ref(),
        }
    }

    /// Downcasts the confined inner family error by shared reference to concrete inner error type `E`, failing closed with `None` on type mismatch.
    #[must_use]
    pub fn downcast_ref<E: Error + 'static>(&self) -> Option<&E> {
        self.as_std_error().downcast_ref::<E>()
    }
}

impl Display for InstallCoordinatorInnerError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.inner_family().name(), self.as_std_error())
    }
}

impl Error for InstallCoordinatorInnerError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.as_std_error())
    }
}
