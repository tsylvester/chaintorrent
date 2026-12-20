//! Ordered pre-effect single-use move recovery (`into_unconsumed_single_use_items`) and pre-effect receipt-form refusal error construction (`into_receipt_form_refusal_error`) for [`super`].

use crate::declaration::{SidecarStageOperationKind, SidecarUnconsumedSingleUseItem};
use crate::error::{
    PreEffectRefusalErrorParams, PreEffectSidecarDisposition, PreEffectSidecarRefusalDetail,
    SidecarStageError,
};

use super::interface::{
    BuildHeaderSidecarInput, BuildHeaderSidecarPayload, ReceiptFormRefusalParams,
    SidecarBuildSourceInput, SidecarEncapsulateGroupBuildInput, SidecarKeyedVerificationBuildInput,
    SidecarStageInput, UnwrapPieceGroupKeyInput, UnwrapPieceGroupKeyPayload,
    ValidateManifestAndSidecarInput, ValidateManifestAndSidecarPayload, WrapPieceGroupKeyInput,
    WrapPieceGroupKeyPayload,
};

fn build_receipt_form_refusal(
    operation: SidecarStageOperationKind,
    params: ReceiptFormRefusalParams,
    unconsumed_single_use_inputs: Vec<SidecarUnconsumedSingleUseItem>,
) -> SidecarStageError {
    SidecarStageError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
        disposition: PreEffectSidecarDisposition::ValueRefusal,
        operation: Some(operation),
        member_identifier: params.member_identifier,
        detail: PreEffectSidecarRefusalDetail::ReceiptFormRefusal {
            expected_slot: params.expected_slot,
        },
        unconsumed_single_use_inputs,
    })
}

impl WrapPieceGroupKeyInput {
    /// Extracts all unconsumed single-use wrappers in declared slot order (`encapsulated_key` then `piece_group_key`).
    #[must_use]
    pub fn into_unconsumed_single_use_items(self) -> Vec<SidecarUnconsumedSingleUseItem> {
        let mut items = self.encapsulated_key.into_unconsumed_single_use_items();
        items.extend(self.piece_group_key.into_unconsumed_single_use_items());
        items
    }

    /// Consumes this input into a pre-effect `ValueRefusal` [`SidecarStageError`] preserving all unconsumed single-use wrappers by move.
    #[must_use]
    pub fn into_receipt_form_refusal_error(
        self,
        params: ReceiptFormRefusalParams,
    ) -> SidecarStageError {
        build_receipt_form_refusal(
            SidecarStageOperationKind::WrapPieceGroupKey,
            params,
            self.into_unconsumed_single_use_items(),
        )
    }
}

impl WrapPieceGroupKeyPayload {
    /// Extracts all unconsumed single-use wrappers from `self.input` in declared slot order.
    #[must_use]
    pub fn into_unconsumed_single_use_items(self) -> Vec<SidecarUnconsumedSingleUseItem> {
        self.input.into_unconsumed_single_use_items()
    }

    /// Consumes this payload into a pre-effect `ValueRefusal` [`SidecarStageError`] preserving all unconsumed single-use wrappers by move.
    #[must_use]
    pub fn into_receipt_form_refusal_error(
        self,
        params: ReceiptFormRefusalParams,
    ) -> SidecarStageError {
        self.input.into_receipt_form_refusal_error(params)
    }
}

impl UnwrapPieceGroupKeyInput {
    /// Extracts any unconsumed single-use encapsulated key wrapper by move.
    #[must_use]
    pub fn into_unconsumed_single_use_items(self) -> Vec<SidecarUnconsumedSingleUseItem> {
        self.encapsulated_key.into_unconsumed_single_use_items()
    }

    /// Consumes this input into a pre-effect `ValueRefusal` [`SidecarStageError`] preserving any unconsumed single-use wrapper by move.
    #[must_use]
    pub fn into_receipt_form_refusal_error(
        self,
        params: ReceiptFormRefusalParams,
    ) -> SidecarStageError {
        build_receipt_form_refusal(
            SidecarStageOperationKind::UnwrapPieceGroupKey,
            params,
            self.into_unconsumed_single_use_items(),
        )
    }
}

impl UnwrapPieceGroupKeyPayload {
    /// Extracts any unconsumed single-use wrapper from `self.input` by move.
    #[must_use]
    pub fn into_unconsumed_single_use_items(self) -> Vec<SidecarUnconsumedSingleUseItem> {
        self.input.into_unconsumed_single_use_items()
    }

    /// Consumes this payload into a pre-effect `ValueRefusal` [`SidecarStageError`] preserving any unconsumed single-use wrapper by move.
    #[must_use]
    pub fn into_receipt_form_refusal_error(
        self,
        params: ReceiptFormRefusalParams,
    ) -> SidecarStageError {
        self.input.into_receipt_form_refusal_error(params)
    }
}

impl SidecarEncapsulateGroupBuildInput {
    /// Extracts all unconsumed single-use wrappers in declared slot order (`piece_group_key` followed by `capsule_coins`).
    #[must_use]
    pub fn into_unconsumed_single_use_items(self) -> Vec<SidecarUnconsumedSingleUseItem> {
        let mut items = self.piece_group_key.into_unconsumed_single_use_items();
        if let Some(coins) = self.capsule_coins {
            items.extend(coins.into_unconsumed_single_use_items());
        }
        items
    }
}

impl SidecarKeyedVerificationBuildInput {
    /// Extracts any unconsumed single-use capsule-coin entropy wrapper by move.
    #[must_use]
    pub fn into_unconsumed_single_use_items(self) -> Vec<SidecarUnconsumedSingleUseItem> {
        match self.capsule_coins {
            Some(coins) => coins.into_unconsumed_single_use_items(),
            None => Vec::new(),
        }
    }
}

impl SidecarBuildSourceInput {
    /// Extracts all unconsumed single-use wrappers in caller slot-submission order (`groups` in order, then `keyed_verification`).
    #[must_use]
    pub fn into_unconsumed_single_use_items(self) -> Vec<SidecarUnconsumedSingleUseItem> {
        match self {
            Self::EncapsulateAndWrap {
                groups,
                keyed_verification,
                ..
            } => {
                let mut items = Vec::new();
                for group in groups {
                    items.extend(group.into_unconsumed_single_use_items());
                }
                if let Some(kv) = keyed_verification {
                    items.extend(kv.into_unconsumed_single_use_items());
                }
                items
            }
            Self::PreWrappedEntries { .. } => Vec::new(),
        }
    }
}

impl BuildHeaderSidecarInput {
    /// Extracts all unconsumed single-use wrappers in caller slot-submission order (`deployment_id` followed by `build_source` items).
    #[must_use]
    pub fn into_unconsumed_single_use_items(self) -> Vec<SidecarUnconsumedSingleUseItem> {
        let mut items = self.deployment_id.into_unconsumed_single_use_items();
        items.extend(self.build_source.into_unconsumed_single_use_items());
        items
    }

    /// Consumes this input into a pre-effect `ValueRefusal` [`SidecarStageError`] preserving all unconsumed single-use wrappers by move.
    #[must_use]
    pub fn into_receipt_form_refusal_error(
        self,
        params: ReceiptFormRefusalParams,
    ) -> SidecarStageError {
        build_receipt_form_refusal(
            SidecarStageOperationKind::BuildHeaderSidecar,
            params,
            self.into_unconsumed_single_use_items(),
        )
    }
}

impl BuildHeaderSidecarPayload {
    /// Extracts all unconsumed single-use wrappers from `self.input` in caller slot-submission order.
    #[must_use]
    pub fn into_unconsumed_single_use_items(self) -> Vec<SidecarUnconsumedSingleUseItem> {
        self.input.into_unconsumed_single_use_items()
    }

    /// Consumes this payload into a pre-effect `ValueRefusal` [`SidecarStageError`] preserving all unconsumed single-use wrappers by move.
    #[must_use]
    pub fn into_receipt_form_refusal_error(
        self,
        params: ReceiptFormRefusalParams,
    ) -> SidecarStageError {
        self.input.into_receipt_form_refusal_error(params)
    }
}

impl ValidateManifestAndSidecarInput {
    /// Returns an empty vector because pre-decapsulation validation carries zero single-use or credential inputs (`CR-06`, `EC-01`).
    #[must_use]
    pub fn into_unconsumed_single_use_items(self) -> Vec<SidecarUnconsumedSingleUseItem> {
        Vec::new()
    }

    /// Consumes this input into a pre-effect `ValueRefusal` [`SidecarStageError`] with zero unconsumed single-use wrappers.
    #[must_use]
    pub fn into_receipt_form_refusal_error(
        self,
        params: ReceiptFormRefusalParams,
    ) -> SidecarStageError {
        build_receipt_form_refusal(
            SidecarStageOperationKind::ValidateManifestAndSidecar,
            params,
            self.into_unconsumed_single_use_items(),
        )
    }
}

impl ValidateManifestAndSidecarPayload {
    /// Returns an empty vector because pre-decapsulation validation carries zero single-use inputs.
    #[must_use]
    pub fn into_unconsumed_single_use_items(self) -> Vec<SidecarUnconsumedSingleUseItem> {
        self.input.into_unconsumed_single_use_items()
    }

    /// Consumes this payload into a pre-effect `ValueRefusal` [`SidecarStageError`] with zero unconsumed single-use wrappers.
    #[must_use]
    pub fn into_receipt_form_refusal_error(
        self,
        params: ReceiptFormRefusalParams,
    ) -> SidecarStageError {
        self.input.into_receipt_form_refusal_error(params)
    }
}

impl SidecarStageInput {
    /// Extracts all unconsumed single-use wrappers from the active operation variant in deterministic caller slot-submission order.
    #[must_use]
    pub fn into_unconsumed_single_use_items(self) -> Vec<SidecarUnconsumedSingleUseItem> {
        match self {
            Self::WrapPieceGroupKey(input) => input.into_unconsumed_single_use_items(),
            Self::UnwrapPieceGroupKey(input) => input.into_unconsumed_single_use_items(),
            Self::BuildHeaderSidecar(input) => input.into_unconsumed_single_use_items(),
            Self::ValidateManifestAndSidecar(input) => input.into_unconsumed_single_use_items(),
        }
    }

    /// Consumes the active operation variant into a pre-effect `ValueRefusal` [`SidecarStageError`] preserving all unconsumed single-use wrappers by move.
    #[must_use]
    pub fn into_receipt_form_refusal_error(
        self,
        params: ReceiptFormRefusalParams,
    ) -> SidecarStageError {
        match self {
            Self::WrapPieceGroupKey(input) => input.into_receipt_form_refusal_error(params),
            Self::UnwrapPieceGroupKey(input) => input.into_receipt_form_refusal_error(params),
            Self::BuildHeaderSidecar(input) => input.into_receipt_form_refusal_error(params),
            Self::ValidateManifestAndSidecar(input) => {
                input.into_receipt_form_refusal_error(params)
            }
        }
    }
}
