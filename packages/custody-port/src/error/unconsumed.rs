//! Constructors, accessors, decomposition, form-descriptor-only diagnostics, and test equality for [`CustodyUnconsumedInputs`].

use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};
use protocol_products::credential_forms::IssuanceSecretProduct;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeSecretKeyFormDescriptor, EnvelopeSecretKeyProduct,
};

use super::interface::{
    CustodyErrorConstructionError, CustodyUnconsumedInputParts, CustodyUnconsumedInputs,
    CustodyUnconsumedInputsConstructorParams, CustodyUnconsumedInputsInfallibleParams,
    CustodyUnconsumedInputsTryNewReturn, CustodyUnconsumedSlotSet,
    MAX_UNCONSUMED_RECIPIENT_ENVELOPE_SECRETS, MAX_UNCONSUMED_SECRET_WRAPPERS,
    MAX_UNCONSUMED_SINGLE_USE_WRAPPERS,
};

impl CustodyUnconsumedInputs {
    /// Infallibly constructs [`CustodyUnconsumedInputs`] by moving wrappers from a statically bounded [`CustodyUnconsumedSlotSet`].
    #[must_use]
    pub fn new(params: CustodyUnconsumedInputsInfallibleParams) -> Self {
        match params.slots {
            CustodyUnconsumedSlotSet::Empty => Self {
                secrets: Vec::new(),
                recipient_envelope_secrets: Vec::new(),
                erased_rz_issuance_secret: None,
                single_use_wrappers: Vec::new(),
            },
            CustodyUnconsumedSlotSet::HolderAndAuthoritySecrets {
                holder_seed,
                signing_secret,
                pq_anchor_secret,
                publisher_seed,
            } => {
                let mut secrets = Vec::with_capacity(4);
                for secret in [
                    holder_seed,
                    signing_secret,
                    pq_anchor_secret,
                    publisher_seed,
                ]
                .into_iter()
                .flatten()
                {
                    secrets.push(secret);
                }
                Self {
                    secrets,
                    recipient_envelope_secrets: Vec::new(),
                    erased_rz_issuance_secret: None,
                    single_use_wrappers: Vec::new(),
                }
            }
            CustodyUnconsumedSlotSet::DeviceAndEnvelopeSecrets {
                device_signing_secret,
                primary_envelope_secret,
                additional_envelope_secrets,
            } => {
                let secrets = match device_signing_secret {
                    Some(secret) => vec![secret],
                    None => Vec::new(),
                };
                let mut recipient_envelope_secrets = Vec::with_capacity(5);
                recipient_envelope_secrets.push(primary_envelope_secret);
                for envelope_secret in additional_envelope_secrets.into_iter().flatten() {
                    recipient_envelope_secrets.push(envelope_secret);
                }
                Self {
                    secrets,
                    recipient_envelope_secrets,
                    erased_rz_issuance_secret: None,
                    single_use_wrappers: Vec::new(),
                }
            }
            CustodyUnconsumedSlotSet::ErasedRzIssuance {
                issuance_secret,
                accompanying_single_use,
            } => {
                let single_use_wrappers = match accompanying_single_use {
                    Some(wrapper) => vec![wrapper],
                    None => Vec::new(),
                };
                Self {
                    secrets: Vec::new(),
                    recipient_envelope_secrets: Vec::new(),
                    erased_rz_issuance_secret: Some(issuance_secret),
                    single_use_wrappers,
                }
            }
            CustodyUnconsumedSlotSet::SingleUseOnly {
                primary_single_use,
                accompanying_single_use,
            } => {
                let mut single_use_wrappers = Vec::with_capacity(2);
                single_use_wrappers.push(primary_single_use);
                if let Some(wrapper) = accompanying_single_use {
                    single_use_wrappers.push(wrapper);
                }
                Self {
                    secrets: Vec::new(),
                    recipient_envelope_secrets: Vec::new(),
                    erased_rz_issuance_secret: None,
                    single_use_wrappers,
                }
            }
        }
    }

    /// Validates all wrapper count ceilings and moves unconsumed wrappers into private custody, scrubbing via `Drop` on refusal (`CR-07`).
    ///
    /// # Errors
    ///
    /// Returns [`CustodyErrorConstructionError::TooManyUnconsumedSecrets`], [`CustodyErrorConstructionError::TooManyUnconsumedEnvelopeSecrets`], or [`CustodyErrorConstructionError::TooManyUnconsumedSingleUseWrappers`] when any input vector exceeds its declared ceiling.
    pub fn try_new(
        params: CustodyUnconsumedInputsConstructorParams,
    ) -> CustodyUnconsumedInputsTryNewReturn {
        if params.secrets.len() > MAX_UNCONSUMED_SECRET_WRAPPERS {
            return Err(CustodyErrorConstructionError::TooManyUnconsumedSecrets {
                actual_count: params.secrets.len(),
                max_count: MAX_UNCONSUMED_SECRET_WRAPPERS,
            });
        }
        if params.recipient_envelope_secrets.len() > MAX_UNCONSUMED_RECIPIENT_ENVELOPE_SECRETS {
            return Err(
                CustodyErrorConstructionError::TooManyUnconsumedEnvelopeSecrets {
                    actual_count: params.recipient_envelope_secrets.len(),
                    max_count: MAX_UNCONSUMED_RECIPIENT_ENVELOPE_SECRETS,
                },
            );
        }
        if params.single_use_wrappers.len() > MAX_UNCONSUMED_SINGLE_USE_WRAPPERS {
            return Err(
                CustodyErrorConstructionError::TooManyUnconsumedSingleUseWrappers {
                    actual_count: params.single_use_wrappers.len(),
                    max_count: MAX_UNCONSUMED_SINGLE_USE_WRAPPERS,
                },
            );
        }
        Ok(Self {
            secrets: params.secrets,
            recipient_envelope_secrets: params.recipient_envelope_secrets,
            erased_rz_issuance_secret: params.erased_rz_issuance_secret,
            single_use_wrappers: params.single_use_wrappers,
        })
    }

    /// Returns `true` when zero secret, envelope, issuance, or single-use wrappers are held.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.secrets.is_empty()
            && self.recipient_envelope_secrets.is_empty()
            && self.erased_rz_issuance_secret.is_none()
            && self.single_use_wrappers.is_empty()
    }

    /// Returns `true` when any `R_Z`-erased issuance secret or [`SingleUseWrapper`] is held.
    #[must_use]
    pub const fn has_single_use_material(&self) -> bool {
        self.erased_rz_issuance_secret.is_some() || !self.single_use_wrappers.is_empty()
    }

    /// Borrows all unconsumed [`SecretWrapper`] instances without cloning.
    #[must_use]
    pub fn secrets(&self) -> &[SecretWrapper] {
        self.secrets.as_slice()
    }

    /// Borrows all unconsumed [`EnvelopeSecretKeyProduct`] instances without cloning.
    #[must_use]
    pub fn recipient_envelope_secrets(&self) -> &[EnvelopeSecretKeyProduct] {
        self.recipient_envelope_secrets.as_slice()
    }

    /// Borrows any unconsumed single-use `R_Z`-erased [`IssuanceSecretProduct`] without cloning.
    #[must_use]
    pub const fn erased_rz_issuance_secret(&self) -> Option<&IssuanceSecretProduct> {
        self.erased_rz_issuance_secret.as_ref()
    }

    /// Borrows all unconsumed [`SingleUseWrapper`] instances without cloning.
    #[must_use]
    pub fn single_use_wrappers(&self) -> &[SingleUseWrapper] {
        self.single_use_wrappers.as_slice()
    }

    /// Consumes this container by value and moves all four wrapper collections into [`CustodyUnconsumedInputParts`].
    #[must_use]
    pub fn into_parts(self) -> CustodyUnconsumedInputParts {
        CustodyUnconsumedInputParts {
            secrets: self.secrets,
            recipient_envelope_secrets: self.recipient_envelope_secrets,
            erased_rz_issuance_secret: self.erased_rz_issuance_secret,
            single_use_wrappers: self.single_use_wrappers,
        }
    }
}

impl Debug for CustodyUnconsumedInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let secret_forms: Vec<SecretFormDescriptor> = self
            .secrets
            .iter()
            .map(SecretWrapper::form_descriptor)
            .collect();
        let envelope_forms: Vec<EnvelopeSecretKeyFormDescriptor> = self
            .recipient_envelope_secrets
            .iter()
            .map(EnvelopeSecretKeyProduct::form_descriptor)
            .collect();
        let issuance_form = self
            .erased_rz_issuance_secret
            .as_ref()
            .map(IssuanceSecretProduct::form_descriptor);
        let single_use_forms: Vec<SingleUseFormDescriptor> = self
            .single_use_wrappers
            .iter()
            .map(SingleUseWrapper::form_descriptor)
            .collect();
        f.debug_struct("CustodyUnconsumedInputs")
            .field("secrets", &secret_forms)
            .field("recipient_envelope_secrets", &envelope_forms)
            .field("erased_rz_issuance_secret", &issuance_form)
            .field("single_use_wrappers", &single_use_forms)
            .finish()
    }
}

impl Display for CustodyUnconsumedInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        if self.is_empty() {
            return f.write_str("unconsumed=none");
        }
        f.write_str("unconsumed(secrets=[")?;
        for (index, secret) in self.secrets.iter().enumerate() {
            if index > 0 {
                f.write_str(", ")?;
            }
            Display::fmt(&secret.form_descriptor(), f)?;
        }
        f.write_str("], recipient_envelope_secrets=[")?;
        for (index, envelope) in self.recipient_envelope_secrets.iter().enumerate() {
            if index > 0 {
                f.write_str(", ")?;
            }
            f.write_str(envelope.form_descriptor().name())?;
        }
        f.write_str("], erased_rz_issuance_secret=")?;
        match &self.erased_rz_issuance_secret {
            Some(issuance) => f.write_str(issuance.form_descriptor().name())?,
            None => f.write_str("none")?,
        }
        f.write_str(", single_use_wrappers=[")?;
        for (index, single_use) in self.single_use_wrappers.iter().enumerate() {
            if index > 0 {
                f.write_str(", ")?;
            }
            Display::fmt(&single_use.form_descriptor(), f)?;
        }
        f.write_str("])")
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for CustodyUnconsumedInputs {
    fn eq(&self, other: &Self) -> bool {
        self.secrets == other.secrets
            && self.recipient_envelope_secrets == other.recipient_envelope_secrets
            && self.erased_rz_issuance_secret == other.erased_rz_issuance_secret
            && self.single_use_wrappers == other.single_use_wrappers
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for CustodyUnconsumedInputs {}
