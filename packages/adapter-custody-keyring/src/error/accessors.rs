//! Preserved inner-error reference accessors and form-descriptor-only unconsumed-input inspectors for [`KeyringCustodyError`].

use at_rest_cipher_port::error::AtRestCipherError;
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};
use chain_port::error::ChainError;
use credential_store_port::error::CredentialStoreError;
use custody_port::declaration::CustodyDeclarationError;
use custody_port::error::CustodyUnconsumedInputs;
use entropy_port::error::EntropyError;
use filesystem_port::error::FilesystemError;
use idempotency_store_port::error::IdempotencyStoreError;
use kdf_port::error::KdfError;
use protocol_products::credential_forms::{IssuanceSecretFormDescriptor, IssuanceSecretProduct};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeSecretKeyFormDescriptor, EnvelopeSecretKeyProduct,
};
use signature_port::error::SignatureError;

use super::interface::{KeyringCustodyCause, KeyringCustodyError};

impl KeyringCustodyError {
    /// Borrows the preserved [`CustodyDeclarationError`] when `cause` is [`KeyringCustodyCause::Declaration`].
    #[must_use]
    pub fn declaration_error(&self) -> Option<&CustodyDeclarationError> {
        match &self.inner.cause {
            KeyringCustodyCause::Declaration(err) => Some(err),
            KeyringCustodyCause::BlobFraming { .. }
            | KeyringCustodyCause::UpgradeVerification { .. }
            | KeyringCustodyCause::BackupExportPresence { .. }
            | KeyringCustodyCause::RecoveryVerification { .. }
            | KeyringCustodyCause::CallDeadlineExpired { .. }
            | KeyringCustodyCause::CredentialStore(_)
            | KeyringCustodyCause::Filesystem(_)
            | KeyringCustodyCause::IdempotencyStore(_)
            | KeyringCustodyCause::AtRestCipher(_)
            | KeyringCustodyCause::Entropy(_)
            | KeyringCustodyCause::Kdf(_)
            | KeyringCustodyCause::Signature(_)
            | KeyringCustodyCause::Chain(_) => None,
        }
    }

    /// Borrows the preserved [`CredentialStoreError`] when `cause` is [`KeyringCustodyCause::CredentialStore`].
    #[must_use]
    pub fn credential_store_error(&self) -> Option<&CredentialStoreError> {
        match &self.inner.cause {
            KeyringCustodyCause::CredentialStore(err) => Some(err.as_ref()),
            KeyringCustodyCause::Declaration(_)
            | KeyringCustodyCause::BlobFraming { .. }
            | KeyringCustodyCause::UpgradeVerification { .. }
            | KeyringCustodyCause::BackupExportPresence { .. }
            | KeyringCustodyCause::RecoveryVerification { .. }
            | KeyringCustodyCause::CallDeadlineExpired { .. }
            | KeyringCustodyCause::Filesystem(_)
            | KeyringCustodyCause::IdempotencyStore(_)
            | KeyringCustodyCause::AtRestCipher(_)
            | KeyringCustodyCause::Entropy(_)
            | KeyringCustodyCause::Kdf(_)
            | KeyringCustodyCause::Signature(_)
            | KeyringCustodyCause::Chain(_) => None,
        }
    }

    /// Borrows the preserved [`FilesystemError`] when `cause` is [`KeyringCustodyCause::Filesystem`].
    #[must_use]
    pub fn filesystem_error(&self) -> Option<&FilesystemError> {
        match &self.inner.cause {
            KeyringCustodyCause::Filesystem(err) => Some(err.as_ref()),
            KeyringCustodyCause::Declaration(_)
            | KeyringCustodyCause::BlobFraming { .. }
            | KeyringCustodyCause::UpgradeVerification { .. }
            | KeyringCustodyCause::BackupExportPresence { .. }
            | KeyringCustodyCause::RecoveryVerification { .. }
            | KeyringCustodyCause::CallDeadlineExpired { .. }
            | KeyringCustodyCause::CredentialStore(_)
            | KeyringCustodyCause::IdempotencyStore(_)
            | KeyringCustodyCause::AtRestCipher(_)
            | KeyringCustodyCause::Entropy(_)
            | KeyringCustodyCause::Kdf(_)
            | KeyringCustodyCause::Signature(_)
            | KeyringCustodyCause::Chain(_) => None,
        }
    }

    /// Borrows the preserved [`IdempotencyStoreError`] when `cause` is [`KeyringCustodyCause::IdempotencyStore`].
    #[must_use]
    pub fn idempotency_store_error(&self) -> Option<&IdempotencyStoreError> {
        match &self.inner.cause {
            KeyringCustodyCause::IdempotencyStore(err) => Some(err.as_ref()),
            KeyringCustodyCause::Declaration(_)
            | KeyringCustodyCause::BlobFraming { .. }
            | KeyringCustodyCause::UpgradeVerification { .. }
            | KeyringCustodyCause::BackupExportPresence { .. }
            | KeyringCustodyCause::RecoveryVerification { .. }
            | KeyringCustodyCause::CallDeadlineExpired { .. }
            | KeyringCustodyCause::CredentialStore(_)
            | KeyringCustodyCause::Filesystem(_)
            | KeyringCustodyCause::AtRestCipher(_)
            | KeyringCustodyCause::Entropy(_)
            | KeyringCustodyCause::Kdf(_)
            | KeyringCustodyCause::Signature(_)
            | KeyringCustodyCause::Chain(_) => None,
        }
    }

    /// Borrows the preserved [`AtRestCipherError`] when `cause` is [`KeyringCustodyCause::AtRestCipher`].
    #[must_use]
    pub fn at_rest_cipher_error(&self) -> Option<&AtRestCipherError> {
        match &self.inner.cause {
            KeyringCustodyCause::AtRestCipher(err) => Some(err.as_ref()),
            KeyringCustodyCause::Declaration(_)
            | KeyringCustodyCause::BlobFraming { .. }
            | KeyringCustodyCause::UpgradeVerification { .. }
            | KeyringCustodyCause::BackupExportPresence { .. }
            | KeyringCustodyCause::RecoveryVerification { .. }
            | KeyringCustodyCause::CallDeadlineExpired { .. }
            | KeyringCustodyCause::CredentialStore(_)
            | KeyringCustodyCause::Filesystem(_)
            | KeyringCustodyCause::IdempotencyStore(_)
            | KeyringCustodyCause::Entropy(_)
            | KeyringCustodyCause::Kdf(_)
            | KeyringCustodyCause::Signature(_)
            | KeyringCustodyCause::Chain(_) => None,
        }
    }

    /// Borrows the preserved [`EntropyError`] when `cause` is [`KeyringCustodyCause::Entropy`].
    #[must_use]
    pub fn entropy_error(&self) -> Option<&EntropyError> {
        match &self.inner.cause {
            KeyringCustodyCause::Entropy(err) => Some(err.as_ref()),
            KeyringCustodyCause::Declaration(_)
            | KeyringCustodyCause::BlobFraming { .. }
            | KeyringCustodyCause::UpgradeVerification { .. }
            | KeyringCustodyCause::BackupExportPresence { .. }
            | KeyringCustodyCause::RecoveryVerification { .. }
            | KeyringCustodyCause::CallDeadlineExpired { .. }
            | KeyringCustodyCause::CredentialStore(_)
            | KeyringCustodyCause::Filesystem(_)
            | KeyringCustodyCause::IdempotencyStore(_)
            | KeyringCustodyCause::AtRestCipher(_)
            | KeyringCustodyCause::Kdf(_)
            | KeyringCustodyCause::Signature(_)
            | KeyringCustodyCause::Chain(_) => None,
        }
    }

    /// Borrows the preserved [`KdfError`] when `cause` is [`KeyringCustodyCause::Kdf`].
    #[must_use]
    pub fn kdf_error(&self) -> Option<&KdfError> {
        match &self.inner.cause {
            KeyringCustodyCause::Kdf(err) => Some(err.as_ref()),
            KeyringCustodyCause::Declaration(_)
            | KeyringCustodyCause::BlobFraming { .. }
            | KeyringCustodyCause::UpgradeVerification { .. }
            | KeyringCustodyCause::BackupExportPresence { .. }
            | KeyringCustodyCause::RecoveryVerification { .. }
            | KeyringCustodyCause::CallDeadlineExpired { .. }
            | KeyringCustodyCause::CredentialStore(_)
            | KeyringCustodyCause::Filesystem(_)
            | KeyringCustodyCause::IdempotencyStore(_)
            | KeyringCustodyCause::AtRestCipher(_)
            | KeyringCustodyCause::Entropy(_)
            | KeyringCustodyCause::Signature(_)
            | KeyringCustodyCause::Chain(_) => None,
        }
    }

    /// Borrows the preserved [`SignatureError`] when `cause` is [`KeyringCustodyCause::Signature`].
    #[must_use]
    pub fn signature_error(&self) -> Option<&SignatureError> {
        match &self.inner.cause {
            KeyringCustodyCause::Signature(err) => Some(err.as_ref()),
            KeyringCustodyCause::Declaration(_)
            | KeyringCustodyCause::BlobFraming { .. }
            | KeyringCustodyCause::UpgradeVerification { .. }
            | KeyringCustodyCause::BackupExportPresence { .. }
            | KeyringCustodyCause::RecoveryVerification { .. }
            | KeyringCustodyCause::CallDeadlineExpired { .. }
            | KeyringCustodyCause::CredentialStore(_)
            | KeyringCustodyCause::Filesystem(_)
            | KeyringCustodyCause::IdempotencyStore(_)
            | KeyringCustodyCause::AtRestCipher(_)
            | KeyringCustodyCause::Entropy(_)
            | KeyringCustodyCause::Kdf(_)
            | KeyringCustodyCause::Chain(_) => None,
        }
    }

    /// Borrows the preserved [`ChainError`] when `cause` is [`KeyringCustodyCause::Chain`].
    #[must_use]
    pub fn chain_error(&self) -> Option<&ChainError> {
        match &self.inner.cause {
            KeyringCustodyCause::Chain(err) => Some(err.as_ref()),
            KeyringCustodyCause::Declaration(_)
            | KeyringCustodyCause::BlobFraming { .. }
            | KeyringCustodyCause::UpgradeVerification { .. }
            | KeyringCustodyCause::BackupExportPresence { .. }
            | KeyringCustodyCause::RecoveryVerification { .. }
            | KeyringCustodyCause::CallDeadlineExpired { .. }
            | KeyringCustodyCause::CredentialStore(_)
            | KeyringCustodyCause::Filesystem(_)
            | KeyringCustodyCause::IdempotencyStore(_)
            | KeyringCustodyCause::AtRestCipher(_)
            | KeyringCustodyCause::Entropy(_)
            | KeyringCustodyCause::Kdf(_)
            | KeyringCustodyCause::Signature(_) => None,
        }
    }

    /// Borrows the held [`CustodyUnconsumedInputs`] container without exposing secret bytes.
    #[must_use]
    pub fn unconsumed_inputs(&self) -> &CustodyUnconsumedInputs {
        &self.inner.unconsumed_inputs
    }

    /// Returns `true` when at least one unconsumed secret, recipient-envelope, erased-`R_Z` issuance, or single-use wrapper is held.
    #[must_use]
    pub fn has_unconsumed_inputs(&self) -> bool {
        !self.inner.unconsumed_inputs.is_empty()
    }

    /// Returns `true` when any single-use or erased-`R_Z` issuance wrapper is held unconsumed.
    #[must_use]
    pub fn has_unconsumed_single_use_material(&self) -> bool {
        self.inner.unconsumed_inputs.has_single_use_material()
    }

    /// Projects held [`SecretWrapper`] descriptors in positional order without reading secret bytes (`CR-07`).
    #[must_use]
    pub fn unconsumed_secret_forms(&self) -> Vec<SecretFormDescriptor> {
        self.inner
            .unconsumed_inputs
            .secrets()
            .iter()
            .map(SecretWrapper::form_descriptor)
            .collect()
    }

    /// Projects held [`EnvelopeSecretKeyProduct`] descriptors in positional order without reading secret bytes (`CR-07`).
    #[must_use]
    pub fn unconsumed_recipient_envelope_secret_forms(
        &self,
    ) -> Vec<EnvelopeSecretKeyFormDescriptor> {
        self.inner
            .unconsumed_inputs
            .recipient_envelope_secrets()
            .iter()
            .map(EnvelopeSecretKeyProduct::form_descriptor)
            .collect()
    }

    /// Projects the optional held [`IssuanceSecretProduct`] descriptor without reading secret bytes (`CR-07`).
    #[must_use]
    pub fn unconsumed_issuance_secret_form(&self) -> Option<IssuanceSecretFormDescriptor> {
        self.inner
            .unconsumed_inputs
            .erased_rz_issuance_secret()
            .map(IssuanceSecretProduct::form_descriptor)
    }

    /// Projects held [`SingleUseWrapper`] descriptors in positional order without reading secret bytes (`CR-07`).
    #[must_use]
    pub fn unconsumed_single_use_forms(&self) -> Vec<SingleUseFormDescriptor> {
        self.inner
            .unconsumed_inputs
            .single_use_wrappers()
            .iter()
            .map(SingleUseWrapper::form_descriptor)
            .collect()
    }
}
