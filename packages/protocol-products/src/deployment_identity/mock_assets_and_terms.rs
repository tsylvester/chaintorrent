//! Reusable `test-support` `Overrides` and `build_*` builders for [`PaymentAssetId`], [`ContentTermsProduct`], and [`ProductKeyedDigestParams`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitReceipt, SingleUseCommitReceiptOverrides, SingleUseScope, SingleUseWrapperError,
    build_single_use_commit_receipt,
};

use super::interface::{
    BYTES64_IDENTIFIER_BYTES, Caip19PaymentAssetView, ContentTermsFormDescriptor,
    ContentTermsPolicyIdentifier, ContentTermsProduct, ContentTermsProductConstructorParams,
    ContentTermsProductReceiptParams, ContentTermsView, DeploymentId, DeploymentIdFormDescriptor,
    DeploymentIdView, DeploymentIdentityError, DigestBytes64PaymentAssetView, PaymentAssetId,
    PaymentAssetIdConstructorParams, PaymentAssetIdFormDescriptor, PaymentAssetIdReceiptParams,
    PaymentAssetIdView, PaymentAssetKindIdentifier, ProductKeyedDigestParams,
    SingleUseDeploymentId, SingleUseDeploymentIdCommitError, SingleUseDeploymentIdCommitOutcome,
    SingleUseDeploymentIdConstructorParams,
};
use super::mock::{
    DEFAULT_CONTENT_TERMS_DIGEST_BYTE, DEFAULT_CONTENT_TERMS_TEXT, DEFAULT_CONTRACT_CAIP19,
    DEFAULT_LICENSE_ID, DEFAULT_NATIVE_CAIP19, DEFAULT_PAYMENT_ASSET_BYTE,
    DeploymentIdConstructorParamsOverrides, DeploymentIdViewOverrides, build_deployment_id,
    build_deployment_id_view,
};

/// Optional field overrides for [`build_digest_bytes64_payment_asset_view`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DigestBytes64PaymentAssetViewOverrides {
    pub asset_id: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Builds a valid [`DigestBytes64PaymentAssetView`] with non-zero default bytes.
pub fn build_digest_bytes64_payment_asset_view(
    overrides: DigestBytes64PaymentAssetViewOverrides,
) -> DigestBytes64PaymentAssetView {
    DigestBytes64PaymentAssetView {
        asset_id: overrides
            .asset_id
            .unwrap_or([DEFAULT_PAYMENT_ASSET_BYTE; BYTES64_IDENTIFIER_BYTES]),
    }
}

/// Optional field overrides for [`build_caip19_payment_asset_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Caip19PaymentAssetViewOverrides {
    pub asset_kind: Option<PaymentAssetKindIdentifier>,
    pub asset_id: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    pub caip19_asset_type: Option<String>,
}

/// Builds a valid [`Caip19PaymentAssetView`] (`Native` `"eip155:1/slip44:60"` by default).
pub fn build_caip19_payment_asset_view(
    overrides: Caip19PaymentAssetViewOverrides,
) -> Caip19PaymentAssetView {
    let asset_kind = overrides
        .asset_kind
        .unwrap_or(PaymentAssetKindIdentifier::Native);
    let default_caip19 = match asset_kind {
        PaymentAssetKindIdentifier::Native => DEFAULT_NATIVE_CAIP19,
        PaymentAssetKindIdentifier::ContractAsset => DEFAULT_CONTRACT_CAIP19,
    };
    Caip19PaymentAssetView {
        asset_kind,
        asset_id: overrides
            .asset_id
            .unwrap_or([DEFAULT_PAYMENT_ASSET_BYTE; BYTES64_IDENTIFIER_BYTES]),
        caip19_asset_type: overrides
            .caip19_asset_type
            .unwrap_or_else(|| default_caip19.to_owned()),
    }
}

/// Optional field overrides for [`build_payment_asset_id_constructor_params`] and [`build_payment_asset_id`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PaymentAssetIdConstructorParamsOverrides {
    pub form_descriptor: Option<PaymentAssetIdFormDescriptor>,
    pub view: Option<PaymentAssetIdView>,
}

/// Builds valid [`PaymentAssetIdConstructorParams`], aligning unspecified `form_descriptor` or `view` when only one is overridden.
pub fn build_payment_asset_id_constructor_params(
    overrides: PaymentAssetIdConstructorParamsOverrides,
) -> PaymentAssetIdConstructorParams {
    let (form_descriptor, view) = match (overrides.form_descriptor, overrides.view) {
        (Some(form), Some(explicit_view)) => (form, explicit_view),
        (None, Some(explicit_view)) => (explicit_view.form_descriptor(), explicit_view),
        (Some(PaymentAssetIdFormDescriptor::Digest), None) | (None, None) => (
            PaymentAssetIdFormDescriptor::Digest,
            PaymentAssetIdView::Digest(build_digest_bytes64_payment_asset_view(
                DigestBytes64PaymentAssetViewOverrides::default(),
            )),
        ),
        (Some(PaymentAssetIdFormDescriptor::Caip19Native), None) => (
            PaymentAssetIdFormDescriptor::Caip19Native,
            PaymentAssetIdView::Caip19Native(build_caip19_payment_asset_view(
                Caip19PaymentAssetViewOverrides {
                    asset_kind: Some(PaymentAssetKindIdentifier::Native),
                    ..Caip19PaymentAssetViewOverrides::default()
                },
            )),
        ),
        (Some(PaymentAssetIdFormDescriptor::Caip19ContractAsset), None) => (
            PaymentAssetIdFormDescriptor::Caip19ContractAsset,
            PaymentAssetIdView::Caip19ContractAsset(build_caip19_payment_asset_view(
                Caip19PaymentAssetViewOverrides {
                    asset_kind: Some(PaymentAssetKindIdentifier::ContractAsset),
                    ..Caip19PaymentAssetViewOverrides::default()
                },
            )),
        ),
    };
    PaymentAssetIdConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a real [`PaymentAssetId`] via [`PaymentAssetId::try_new`].
pub fn build_payment_asset_id(
    overrides: PaymentAssetIdConstructorParamsOverrides,
) -> PaymentAssetId {
    PaymentAssetId::try_new(build_payment_asset_id_constructor_params(overrides))
        .expect("built PaymentAssetIdConstructorParams satisfy PaymentAssetId invariants")
}

/// Optional field overrides for [`build_payment_asset_id_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PaymentAssetIdReceiptParamsOverrides {
    pub accepted_form: Option<PaymentAssetIdFormDescriptor>,
}

/// Builds [`PaymentAssetIdReceiptParams`].
pub fn build_payment_asset_id_receipt_params(
    overrides: PaymentAssetIdReceiptParamsOverrides,
) -> PaymentAssetIdReceiptParams {
    PaymentAssetIdReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(PaymentAssetIdFormDescriptor::Digest),
    }
}

/// Optional field overrides for [`build_content_terms_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ContentTermsViewOverrides {
    pub policy: Option<ContentTermsPolicyIdentifier>,
    pub spdx_or_license_id: Option<String>,
    pub terms_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    pub terms_text: Option<String>,
    pub obligates_entitlement_for_use: Option<bool>,
    pub obligates_license_per_distributed_copy: Option<bool>,
}

/// Builds a valid [`ContentTermsView`].
pub fn build_content_terms_view(overrides: ContentTermsViewOverrides) -> ContentTermsView {
    ContentTermsView {
        policy: overrides
            .policy
            .unwrap_or(ContentTermsPolicyIdentifier::RightsHolder),
        spdx_or_license_id: overrides
            .spdx_or_license_id
            .unwrap_or_else(|| DEFAULT_LICENSE_ID.to_owned()),
        terms_digest: overrides
            .terms_digest
            .unwrap_or([DEFAULT_CONTENT_TERMS_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
        terms_text: overrides
            .terms_text
            .unwrap_or_else(|| DEFAULT_CONTENT_TERMS_TEXT.to_owned()),
        obligates_entitlement_for_use: overrides.obligates_entitlement_for_use.unwrap_or(true),
        obligates_license_per_distributed_copy: overrides
            .obligates_license_per_distributed_copy
            .unwrap_or(true),
    }
}

/// Optional field overrides for [`build_content_terms_product_constructor_params`] and [`build_content_terms_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ContentTermsProductConstructorParamsOverrides {
    pub form_descriptor: Option<ContentTermsFormDescriptor>,
    pub view: Option<ContentTermsView>,
}

/// Builds valid [`ContentTermsProductConstructorParams`], aligning unspecified `form_descriptor` or `view` when only one is overridden.
pub fn build_content_terms_product_constructor_params(
    overrides: ContentTermsProductConstructorParamsOverrides,
) -> ContentTermsProductConstructorParams {
    let (form_descriptor, view) = match (overrides.form_descriptor, overrides.view) {
        (Some(form), Some(explicit_view)) => (form, explicit_view),
        (None, Some(explicit_view)) => {
            let inferred_form = match explicit_view.policy {
                ContentTermsPolicyIdentifier::RightsHolder => {
                    ContentTermsFormDescriptor::RightsHolder
                }
                ContentTermsPolicyIdentifier::ProjectPackage => {
                    ContentTermsFormDescriptor::ProjectPackage
                }
            };
            (inferred_form, explicit_view)
        }
        (Some(form), None) => (
            form,
            build_content_terms_view(ContentTermsViewOverrides {
                policy: Some(form.policy()),
                ..ContentTermsViewOverrides::default()
            }),
        ),
        (None, None) => (
            ContentTermsFormDescriptor::RightsHolder,
            build_content_terms_view(ContentTermsViewOverrides::default()),
        ),
    };
    ContentTermsProductConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a real [`ContentTermsProduct`] via [`ContentTermsProduct::try_new`].
pub fn build_content_terms_product(
    overrides: ContentTermsProductConstructorParamsOverrides,
) -> ContentTermsProduct {
    ContentTermsProduct::try_new(build_content_terms_product_constructor_params(overrides))
        .expect("built ContentTermsProductConstructorParams satisfy ContentTermsProduct invariants")
}

/// Optional field overrides for [`build_content_terms_product_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ContentTermsProductReceiptParamsOverrides {
    pub accepted_form: Option<ContentTermsFormDescriptor>,
}

/// Builds [`ContentTermsProductReceiptParams`].
pub fn build_content_terms_product_receipt_params(
    overrides: ContentTermsProductReceiptParamsOverrides,
) -> ContentTermsProductReceiptParams {
    ContentTermsProductReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(ContentTermsFormDescriptor::RightsHolder),
    }
}

/// Unit overrides struct for [`build_product_keyed_digest_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ProductKeyedDigestParamsOverrides;

/// Builds [`ProductKeyedDigestParams`], taking handed borrows `secret`, `digest_key`, and `context` ahead of `overrides`.
pub fn build_product_keyed_digest_params<'a>(
    secret: &'a SecretWrapper,
    digest_key: &'a [u8],
    context: &'a [u8],
    _overrides: ProductKeyedDigestParamsOverrides,
) -> ProductKeyedDigestParams<'a> {
    ProductKeyedDigestParams {
        secret,
        digest_key,
        context,
    }
}

/// Optional field overrides for [`build_single_use_deployment_id_constructor_params`] and [`build_single_use_deployment_id`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SingleUseDeploymentIdConstructorParamsOverrides {
    pub form_descriptor: Option<DeploymentIdFormDescriptor>,
    pub view: Option<DeploymentIdView>,
}

/// Builds valid [`SingleUseDeploymentIdConstructorParams`].
pub fn build_single_use_deployment_id_constructor_params(
    overrides: SingleUseDeploymentIdConstructorParamsOverrides,
) -> SingleUseDeploymentIdConstructorParams {
    SingleUseDeploymentIdConstructorParams {
        form_descriptor: overrides
            .form_descriptor
            .unwrap_or(DeploymentIdFormDescriptor::CanonicalBytes64),
        view: overrides
            .view
            .unwrap_or_else(|| build_deployment_id_view(DeploymentIdViewOverrides::default())),
    }
}

/// Builds a real move-only [`SingleUseDeploymentId`] via [`SingleUseDeploymentId::try_new`].
pub fn build_single_use_deployment_id(
    overrides: SingleUseDeploymentIdConstructorParamsOverrides,
) -> SingleUseDeploymentId {
    SingleUseDeploymentId::try_new(build_single_use_deployment_id_constructor_params(overrides))
        .expect(
            "built SingleUseDeploymentIdConstructorParams satisfy SingleUseDeploymentId invariants",
        )
}

/// Optional field overrides for [`build_single_use_deployment_id_commit_outcome`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SingleUseDeploymentIdCommitOutcomeOverrides {
    pub commit_receipt: Option<SingleUseCommitReceipt>,
    pub deployment_id: Option<DeploymentId>,
}

/// Builds a valid [`SingleUseDeploymentIdCommitOutcome`].
pub fn build_single_use_deployment_id_commit_outcome(
    overrides: SingleUseDeploymentIdCommitOutcomeOverrides,
) -> SingleUseDeploymentIdCommitOutcome {
    let deployment_id = overrides
        .deployment_id
        .unwrap_or_else(|| build_deployment_id(DeploymentIdConstructorParamsOverrides::default()));
    let commit_receipt = overrides.commit_receipt.unwrap_or_else(|| {
        build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
            form_descriptor: Some(deployment_id.form_descriptor().single_use_form_descriptor()),
            commit_mode: None,
        })
    });
    SingleUseDeploymentIdCommitOutcome {
        commit_receipt,
        deployment_id,
    }
}

/// Optional field overrides for [`build_single_use_deployment_id_commit_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SingleUseDeploymentIdCommitErrorOverrides {
    pub reason: Option<DeploymentIdentityError>,
    pub unconsumed: Option<SingleUseDeploymentId>,
}

/// Builds a valid move-only [`SingleUseDeploymentIdCommitError`].
pub fn build_single_use_deployment_id_commit_error(
    overrides: SingleUseDeploymentIdCommitErrorOverrides,
) -> SingleUseDeploymentIdCommitError {
    let unconsumed = overrides.unconsumed.unwrap_or_else(|| {
        build_single_use_deployment_id(SingleUseDeploymentIdConstructorParamsOverrides::default())
    });
    let reason = overrides
        .reason
        .unwrap_or(DeploymentIdentityError::SingleUseWrapper(
            SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                scope: SingleUseScope::Unscoped,
            },
        ));
    SingleUseDeploymentIdCommitError { reason, unconsumed }
}
