//! Move-only `SingleUseDeploymentId` and `SingleUseDeploymentIdCommitError` implementations (`FF-04`).

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::single_use_wrapper::{
    ReceiptInspectionParams, SingleUseCommitParams, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapper, SingleUseWrapperConstructorParams,
};

use super::interface::{
    DeploymentId, DeploymentIdConstructorParams, DeploymentIdDecodeReceiptReturn,
    DeploymentIdFormDescriptor, DeploymentIdReceiptParams, DeploymentIdView,
    DeploymentIdentityError, ProductKeyedDigestParams, ProductKeyedDigestReturn,
    SingleUseDeploymentId, SingleUseDeploymentIdCommitError, SingleUseDeploymentIdCommitOutcome,
    SingleUseDeploymentIdCommitReturn, SingleUseDeploymentIdConstructorParams,
    SingleUseDeploymentIdTryNewReturn,
};
use super::products::{
    PRODUCT_TAG_SINGLE_USE_DEPLOYMENT_ID, compute_product_keyed_digest, decode_non_zero_bytes64,
    encode_non_zero_bytes64,
};

impl SingleUseDeploymentId {
    /// Validates and canonically encodes a non-zero `64`-byte deployment allocation into move-only [`SingleUseWrapper`] custody (`FF-04`).
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: FF-04, IC-05@v3, XA-01@v2, BRANCH-SINGLE-USE-DEPLOYMENT-ID-ENCODE-VALID, BRANCH-SINGLE-USE-DEPLOYMENT-ID-DECODE-VALID, BRANCH-SINGLE-USE-DEPLOYMENT-ID-COMMIT-SUCCESS
    /// // Contract: SingleUseDeploymentId::try_new wraps a non-zero 64-byte DeploymentIdView in move-only custody, supports borrow-only decode_receipt, and commits once into SingleUseDeploymentIdCommitOutcome.
    /// // Arrange: non-zero 64-byte SingleUseDeploymentIdConstructorParams under DeploymentIdFormDescriptor::CanonicalBytes64.
    /// // Act: construct SingleUseDeploymentId, borrow-decode via decode_receipt, and consume via commit(DurableStoreCustody).
    /// // Assert: borrowed receipt matches input bytes and commit emits DurableStoreCustody receipt with matching DeploymentId.
    /// use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
    /// use protocol_products::deployment_identity::{
    ///     BYTES64_IDENTIFIER_BYTES, DeploymentIdFormDescriptor, DeploymentIdReceiptParams,
    ///     DeploymentIdView, SingleUseDeploymentId, SingleUseDeploymentIdConstructorParams,
    /// };
    ///
    /// // Arrange
    /// let expected_view = DeploymentIdView { bytes: [0x6A_u8; BYTES64_IDENTIFIER_BYTES] };
    /// let allocation = SingleUseDeploymentId::try_new(SingleUseDeploymentIdConstructorParams {
    ///     form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
    ///     view: expected_view,
    /// })?;
    ///
    /// // Act
    /// let inspected = allocation.decode_receipt(DeploymentIdReceiptParams {
    ///     accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    /// })?;
    /// let committed = allocation
    ///     .commit(SingleUseCommitParams {
    ///         mode: SingleUseCommitMode::DurableStoreCustody,
    ///     })
    ///     .map_err(|err| err.reason().clone())?;
    ///
    /// // Assert
    /// assert_eq!(inspected, expected_view);
    /// assert_eq!(committed.commit_receipt.commit_mode, SingleUseCommitMode::DurableStoreCustody);
    /// assert_eq!(
    ///     committed.deployment_id.decode_receipt(DeploymentIdReceiptParams {
    ///         accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    ///     })?,
    ///     expected_view
    /// );
    /// # Ok::<(), protocol_products::deployment_identity::DeploymentIdentityError>(())
    /// ```
    pub fn try_new(
        params: SingleUseDeploymentIdConstructorParams,
    ) -> SingleUseDeploymentIdTryNewReturn {
        let encoding = encode_non_zero_bytes64(
            params.form_descriptor.schema()?,
            params.view.bytes,
            DeploymentIdentityError::ZeroDeploymentId,
        )?;
        let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
            form_descriptor: params.form_descriptor.single_use_form_descriptor(),
            material: SingleUseMaterial::Public(encoding),
        })
        .map_err(DeploymentIdentityError::SingleUseWrapper)?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            wrapper,
        })
    }

    /// Reads the closed [`DeploymentIdFormDescriptor`] without consuming `self` or reading wrapped bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> DeploymentIdFormDescriptor {
        self.form_descriptor
    }

    /// Reads the underlying [`SingleUseFormDescriptor`] without consuming `self` or reading wrapped bytes.
    #[must_use]
    pub const fn single_use_form_descriptor(&self) -> SingleUseFormDescriptor {
        self.wrapper.form_descriptor()
    }

    /// Borrow-only receipt-decoder conformance check returning [`DeploymentIdView`] without consuming `self`.
    pub fn decode_receipt(
        &self,
        params: DeploymentIdReceiptParams,
    ) -> DeploymentIdDecodeReceiptReturn {
        let inspected = self
            .wrapper
            .inspect_for_receipt(ReceiptInspectionParams {
                accepted_form: params.accepted_form.single_use_form_descriptor(),
            })
            .map_err(DeploymentIdentityError::SingleUseWrapper)?;
        let bytes = decode_non_zero_bytes64(
            params.accepted_form.schema()?,
            inspected,
            DeploymentIdentityError::ZeroDeploymentId,
        )?;
        Ok(DeploymentIdView { bytes })
    }

    /// Borrow-only domain-separated `64`-byte `KMAC256` fingerprinter using product tag `9_u8`.
    pub fn keyed_digest(&self, params: ProductKeyedDigestParams<'_>) -> ProductKeyedDigestReturn {
        compute_product_keyed_digest(
            PRODUCT_TAG_SINGLE_USE_DEPLOYMENT_ID,
            self.form_descriptor.wire_code(),
            self.wrapper.expose_secret_bytes(),
            params,
        )
    }

    /// Consumes `self` once under `params.mode`, returning `SingleUseDeploymentIdCommitOutcome` or preserving unconsumed `self` on pre-effect refusal.
    pub fn commit(self, params: SingleUseCommitParams) -> SingleUseDeploymentIdCommitReturn {
        let view = match self.decode_receipt(DeploymentIdReceiptParams {
            accepted_form: self.form_descriptor,
        }) {
            Ok(view) => view,
            Err(reason) => {
                return Err(SingleUseDeploymentIdCommitError {
                    reason,
                    unconsumed: self,
                });
            }
        };
        let deployment_id = match DeploymentId::try_new(DeploymentIdConstructorParams {
            form_descriptor: self.form_descriptor,
            view,
        }) {
            Ok(deployment_id) => deployment_id,
            Err(reason) => {
                return Err(SingleUseDeploymentIdCommitError {
                    reason,
                    unconsumed: self,
                });
            }
        };
        let Self {
            form_descriptor,
            wrapper,
        } = self;
        match wrapper.commit(params) {
            Ok(commit_receipt) => Ok(SingleUseDeploymentIdCommitOutcome {
                commit_receipt,
                deployment_id,
            }),
            Err(commit_error) => {
                let reason = DeploymentIdentityError::SingleUseWrapper(commit_error.reason);
                let unconsumed_wrapper = commit_error.into_unconsumed();
                Err(SingleUseDeploymentIdCommitError {
                    reason,
                    unconsumed: Self {
                        form_descriptor,
                        wrapper: unconsumed_wrapper,
                    },
                })
            }
        }
    }
}

impl Debug for SingleUseDeploymentId {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SingleUseDeploymentId")
            .field("form_descriptor", &self.form_descriptor)
            .field("wrapper", &self.wrapper)
            .finish()
    }
}

impl Display for SingleUseDeploymentId {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SingleUseDeploymentId(form={}, wrapper={})",
            self.form_descriptor.name(),
            self.wrapper
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for SingleUseDeploymentId {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.form_descriptor
            .wire_code()
            .ct_eq(&other.form_descriptor.wire_code())
            & self.wrapper.ct_eq(&other.wrapper)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SingleUseDeploymentId {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SingleUseDeploymentId {}

impl SingleUseDeploymentIdCommitError {
    /// Borrows the secret-free [`DeploymentIdentityError`] explaining why [`SingleUseDeploymentId::commit`] refused consumption.
    #[must_use]
    pub const fn reason(&self) -> &DeploymentIdentityError {
        &self.reason
    }

    /// Recovers the intact unconsumed move-only [`SingleUseDeploymentId`] by move.
    #[must_use]
    pub fn into_unconsumed(self) -> SingleUseDeploymentId {
        self.unconsumed
    }
}

impl Debug for SingleUseDeploymentIdCommitError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SingleUseDeploymentIdCommitError")
            .field("reason", &self.reason)
            .field("unconsumed", &self.unconsumed)
            .finish()
    }
}

impl Display for SingleUseDeploymentIdCommitError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "single-use deployment id commit refused ({}): {}",
            self.unconsumed, self.reason
        )
    }
}

impl Error for SingleUseDeploymentIdCommitError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.reason)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SingleUseDeploymentIdCommitError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason && self.unconsumed == other.unconsumed
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SingleUseDeploymentIdCommitError {}
