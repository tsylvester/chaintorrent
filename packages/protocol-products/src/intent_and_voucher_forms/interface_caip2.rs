//! Public `CAIP-2` namespace identifier, validated `Caip2ChainId`, namespace-narrowed `Eip155Caip2ChainId` and `ChainPqCaip2ChainId`, consuming `Caip2ChainIdNarrowing`, constructor/validated parameter records, and admission return aliases for [`super`] (`BS32@v3`, `XA-01@v3`).

use std::num::NonZeroU64;

use super::interface_error::IntentAndVoucherFormsError;

/// Closed `CAIP-2` chain namespace identifier scoping `Base` `EIP-1193`/`EIP-712` vs `Chain_PQ` `ct_signIntent` external wallet signing (`BS32@v3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Caip2ChainNamespace {
    /// `Base` EVM `CAIP-2` chain namespace (`"eip155"`, wire code `1_u8`).
    Eip155,
    /// `Chain_PQ` post-quantum `CAIP-2` chain namespace (`"chainpq"`, wire code `2_u8`).
    ChainPq,
}

/// Two-arm boundary admission return type for [`Caip2ChainNamespace`].
pub type Caip2ChainNamespaceAdmissionReturn =
    Result<Caip2ChainNamespace, IntentAndVoucherFormsError>;

/// Boundary constructor parameters for [`Caip2ChainId::try_new`] (`BS32@v3`, `XA-01@v3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Caip2ChainIdConstructorParams {
    /// Closed `CAIP-2` chain namespace (`Eip155` or `ChainPq`).
    pub namespace: Caip2ChainNamespace,
    /// Non-zero numeric chain identifier (`>= 1`).
    pub chain_id: u64,
}

/// Pre-validated constructor parameters for infallible [`Caip2ChainId::from_validated`] (`BS32@v3`, `XA-01@v3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedCaip2ChainIdParams {
    /// Closed `CAIP-2` chain namespace (`Eip155` or `ChainPq`).
    pub namespace: Caip2ChainNamespace,
    /// Validated non-zero numeric chain identifier.
    pub chain_id: NonZeroU64,
}

/// Two-arm boundary admission return type for [`Caip2ChainId::try_new`], [`Caip2ChainId::try_from_caip2_text`], [`super::SignedIntentFormDescriptor::admit_caip2_chain_id`], and [`super::SignedIntentView::caip2_chain_id`].
pub type Caip2ChainIdAdmissionReturn = Result<Caip2ChainId, IntentAndVoucherFormsError>;

/// Validated `CAIP-2` `<namespace>:<chain_id>` chain identifier enforcing `eip155:<chain_id>` vs `chainpq:<chain_id>` external wallet isolation (`BS32@v3`, `XA-01@v3`).
///
/// # Examples
///
/// ```
/// // Covers: BS32@v3, XA-01@v3, BRANCH-CAIP2-CHAIN-ID-TRY-NEW-VALID@v2, BRANCH-CAIP2-CHAIN-ID-FROM-VALIDATED, BRANCH-CAIP2-CHAIN-ID-PARSE-VALID-AND-PROJECTION@v2, BRANCH-CAIP2-CHAIN-ID-CANONICAL-ORDER@v2
/// // Contract: Caip2ChainId::try_new, from_validated, and try_from_caip2_text construct and parse canonical eip155:<chain_id> and chainpq:<chain_id> identifiers without leading zeros, and derived Ord orders by (namespace, chain_id) numerically across BTreeSet.
/// // Arrange: Caip2ChainIdConstructorParams for ChainPq chain_id 512001, ValidatedCaip2ChainIdParams for Eip155 NonZeroU64(2), plus untrusted strings "eip155:10" and "eip155:8453".
/// // Act: construct pq_chain via try_new, construct base_two infallibly via from_validated, parse base_ten and base_chain via try_from_caip2_text, and collect unsorted identifiers with a duplicate into BTreeSet.
/// // Assert: projections return exact namespaces, u64 and NonZeroU64 chain IDs, decimal references, and formatted CAIP-2 text, numeric Ord ranks eip155:2 < eip155:10 < chainpq:512001, and BTreeSet deduplicates into canonical (namespace, chain_id) order.
/// use std::collections::BTreeSet;
/// use std::num::NonZeroU64;
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace,
///     IntentAndVoucherFormsError, ValidatedCaip2ChainIdParams,
/// };
///
/// // Arrange
/// let pq_params = Caip2ChainIdConstructorParams {
///     namespace: Caip2ChainNamespace::ChainPq,
///     chain_id: 512_001,
/// };
/// let nonzero_two = NonZeroU64::new(2).ok_or(IntentAndVoucherFormsError::ZeroChainId)?;
/// let base_two_params = ValidatedCaip2ChainIdParams {
///     namespace: Caip2ChainNamespace::Eip155,
///     chain_id: nonzero_two,
/// };
///
/// // Act
/// let pq_chain = Caip2ChainId::try_new(pq_params)?;
/// let base_two = Caip2ChainId::from_validated(base_two_params);
/// let base_ten = Caip2ChainId::try_from_caip2_text("eip155:10")?;
/// let base_chain = Caip2ChainId::try_from_caip2_text("eip155:8453")?;
/// let ordered: Vec<Caip2ChainId> = BTreeSet::from([
///     pq_chain.clone(),
///     base_ten.clone(),
///     base_chain.clone(),
///     base_two.clone(),
///     base_chain.clone(),
/// ])
/// .into_iter()
/// .collect();
///
/// // Assert
/// assert_eq!(pq_chain.namespace(), Caip2ChainNamespace::ChainPq);
/// assert_eq!(pq_chain.chain_id(), 512_001);
/// assert_eq!(pq_chain.nonzero_chain_id().get(), 512_001);
/// assert_eq!(pq_chain.reference(), "512001");
/// assert_eq!(pq_chain.as_caip2_text(), "chainpq:512001");
/// assert_eq!(base_two.nonzero_chain_id(), nonzero_two);
/// assert_eq!(base_two.as_caip2_text(), "eip155:2");
/// assert_eq!(base_chain.namespace(), Caip2ChainNamespace::Eip155);
/// assert_eq!(base_chain.chain_id(), 8_453);
/// assert_eq!(base_chain.to_string(), "eip155:8453");
/// assert!(base_two < base_ten);
/// assert!(base_ten < pq_chain);
/// assert_eq!(ordered, vec![base_two, base_ten, base_chain, pq_chain]);
/// # Ok::<(), IntentAndVoucherFormsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Caip2ChainId {
    pub(super) namespace: Caip2ChainNamespace,
    pub(super) chain_id: NonZeroU64,
    pub(super) reference: String,
    pub(super) caip2_text: String,
}

/// Boundary constructor parameters for [`Eip155Caip2ChainId::try_new`] (`BS32@v3`, `XA-01@v3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Eip155Caip2ChainIdConstructorParams {
    /// Non-zero numeric `Base` EVM chain identifier (`>= 1`).
    pub chain_id: u64,
}

/// Pre-validated constructor parameters for infallible [`Eip155Caip2ChainId::from_validated`] (`BS32@v3`, `XA-01@v3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedEip155Caip2ChainIdParams {
    /// Validated non-zero numeric `Base` EVM chain identifier.
    pub chain_id: NonZeroU64,
}

/// Two-arm boundary admission return type for [`Eip155Caip2ChainId::try_new`].
pub type Eip155Caip2ChainIdAdmissionReturn = Result<Eip155Caip2ChainId, IntentAndVoucherFormsError>;

/// Namespace-narrowed `CAIP-2` `eip155:<chain_id>` chain identifier guaranteed [`Caip2ChainNamespace::Eip155`] (`BS32@v3`, `XA-01@v3`).
///
/// # Examples
///
/// ```
/// // Covers: BS32@v3, XA-01@v3, BRANCH-NARROWED-CAIP2-CHAIN-ID-TRY-NEW-ZERO-REFUSAL, BRANCH-NARROWED-CAIP2-CHAIN-ID-VALID-INFALLIBLE-AND-WIDENING
/// // Contract: Eip155Caip2ChainId::try_new and ChainPqCaip2ChainId::try_new refuse zero chain IDs, from_validated constructs infallibly from NonZeroU64, and into_caip2_chain_id widens losslessly to Caip2ChainId.
/// // Arrange: zero Eip155Caip2ChainIdConstructorParams, positive Eip155Caip2ChainIdConstructorParams (8453), and ValidatedChainPqCaip2ChainIdParams (NonZeroU64(512001)).
/// // Act: attempt zero construction, construct base_id via try_new and pq_id via from_validated, inspect projections, and widen both via into_caip2_chain_id.
/// // Assert: zero returns Err(ZeroChainId), base_id projects Eip155 and "eip155:8453", pq_id projects ChainPq and "chainpq:512001", and widened Caip2ChainId values preserve exact text and namespace.
/// use std::num::NonZeroU64;
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainNamespace, ChainPqCaip2ChainId, Eip155Caip2ChainId,
///     Eip155Caip2ChainIdConstructorParams, IntentAndVoucherFormsError,
///     ValidatedChainPqCaip2ChainIdParams,
/// };
///
/// // Arrange
/// let zero_params = Eip155Caip2ChainIdConstructorParams { chain_id: 0 };
/// let base_params = Eip155Caip2ChainIdConstructorParams { chain_id: 8_453 };
/// let pq_nonzero = NonZeroU64::new(512_001).ok_or(IntentAndVoucherFormsError::ZeroChainId)?;
///
/// // Act
/// let zero_outcome = Eip155Caip2ChainId::try_new(zero_params);
/// let base_id = Eip155Caip2ChainId::try_new(base_params)?;
/// let pq_id = ChainPqCaip2ChainId::from_validated(ValidatedChainPqCaip2ChainIdParams {
///     chain_id: pq_nonzero,
/// });
/// let base_borrowed = base_id.as_caip2_chain_id().clone();
/// let base_widened = base_id.into_caip2_chain_id();
/// let pq_widened = pq_id.into_caip2_chain_id();
///
/// // Assert
/// assert_eq!(zero_outcome, Err(IntentAndVoucherFormsError::ZeroChainId));
/// assert_eq!(base_borrowed, base_widened);
/// assert_eq!(base_widened.namespace(), Caip2ChainNamespace::Eip155);
/// assert_eq!(base_widened.as_caip2_text(), "eip155:8453");
/// assert_eq!(pq_widened.namespace(), Caip2ChainNamespace::ChainPq);
/// assert_eq!(pq_widened.as_caip2_text(), "chainpq:512001");
/// # Ok::<(), IntentAndVoucherFormsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Eip155Caip2ChainId {
    pub(super) inner: Caip2ChainId,
}

/// Boundary constructor parameters for [`ChainPqCaip2ChainId::try_new`] (`BS32@v3`, `XA-01@v3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainPqCaip2ChainIdConstructorParams {
    /// Non-zero numeric `Chain_PQ` chain identifier (`>= 1`).
    pub chain_id: u64,
}

/// Pre-validated constructor parameters for infallible [`ChainPqCaip2ChainId::from_validated`] (`BS32@v3`, `XA-01@v3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedChainPqCaip2ChainIdParams {
    /// Validated non-zero numeric `Chain_PQ` chain identifier.
    pub chain_id: NonZeroU64,
}

/// Two-arm boundary admission return type for [`ChainPqCaip2ChainId::try_new`].
pub type ChainPqCaip2ChainIdAdmissionReturn =
    Result<ChainPqCaip2ChainId, IntentAndVoucherFormsError>;

/// Namespace-narrowed `CAIP-2` `chainpq:<chain_id>` chain identifier guaranteed [`Caip2ChainNamespace::ChainPq`] (`BS32@v3`, `XA-01@v3`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainPqCaip2ChainId {
    pub(super) inner: Caip2ChainId,
}

/// Closed consuming namespace-narrowing sum partitioning a validated [`Caip2ChainId`] into [`Eip155Caip2ChainId`] or [`ChainPqCaip2ChainId`] without fallible re-validation (`BS32@v3`, `XA-01@v3`).
///
/// # Examples
///
/// ```
/// // Covers: BS32@v3, XA-01@v3, BRANCH-CAIP2-CHAIN-ID-NARROW-EIP155, BRANCH-CAIP2-CHAIN-ID-NARROW-CHAIN-PQ
/// // Contract: Caip2ChainId::into_narrowing partitions validated eip155:<chain_id> and chainpq:<chain_id> identifiers into Caip2ChainIdNarrowing via one exhaustive consuming match and widens losslessly back to Caip2ChainId.
/// // Arrange: parsed Caip2ChainId values for "eip155:8453" and "chainpq:512001".
/// // Act: consume both Caip2ChainId values via into_narrowing, inspect namespace and as_caip2_chain_id, and widen via into_caip2_chain_id.
/// // Assert: Eip155 arm carries Eip155Caip2ChainId(8453), ChainPq arm carries ChainPqCaip2ChainId(512001), and both round-trip losslessly to their original Caip2ChainId values.
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainId, Caip2ChainIdNarrowing, Caip2ChainNamespace, IntentAndVoucherFormsError,
/// };
///
/// // Arrange
/// let base_chain = Caip2ChainId::try_from_caip2_text("eip155:8453")?;
/// let pq_chain = Caip2ChainId::try_from_caip2_text("chainpq:512001")?;
///
/// // Act
/// let narrowed_base = base_chain.clone().into_narrowing();
/// let narrowed_pq = pq_chain.clone().into_narrowing();
///
/// // Assert
/// assert_eq!(narrowed_base.namespace(), Caip2ChainNamespace::Eip155);
/// assert_eq!(narrowed_base.as_caip2_chain_id(), &base_chain);
/// match &narrowed_base {
///     Caip2ChainIdNarrowing::Eip155(eip155) => assert_eq!(eip155.chain_id(), 8_453),
///     Caip2ChainIdNarrowing::ChainPq(_) => return Err(IntentAndVoucherFormsError::ZeroChainId),
/// }
/// assert_eq!(narrowed_pq.namespace(), Caip2ChainNamespace::ChainPq);
/// assert_eq!(narrowed_pq.as_caip2_chain_id(), &pq_chain);
/// match &narrowed_pq {
///     Caip2ChainIdNarrowing::ChainPq(pq) => assert_eq!(pq.chain_id(), 512_001),
///     Caip2ChainIdNarrowing::Eip155(_) => return Err(IntentAndVoucherFormsError::ZeroChainId),
/// }
/// assert_eq!(narrowed_base.into_caip2_chain_id(), base_chain);
/// assert_eq!(narrowed_pq.into_caip2_chain_id(), pq_chain);
/// # Ok::<(), IntentAndVoucherFormsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Caip2ChainIdNarrowing {
    /// Narrowed `Base` EVM `eip155:<chain_id>` chain identifier.
    Eip155(Eip155Caip2ChainId),
    /// Narrowed `Chain_PQ` post-quantum `chainpq:<chain_id>` chain identifier.
    ChainPq(ChainPqCaip2ChainId),
}
