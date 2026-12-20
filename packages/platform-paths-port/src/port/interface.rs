//! Public interface surface for [`super`] assembling constants, closed-set identifiers, boundary product wrappers, typed views, discovery bundles, product validation errors, call future aliases, and [`IPlatformPathsPort`].

pub use super::interface_port::{
    IPlatformPathsPort, PlatformPathsCallFuture, PlatformPathsCallReturn,
    PlatformPathsDiscoveryInput, PlatformPathsDiscoveryInputDecodeReceiptReturn,
    PlatformPathsDiscoveryInputReceiptParams, PlatformPathsDiscoveryInputView,
    PlatformPathsExecutionScopeCheckReturn, PlatformPathsInputFingerprintParams,
    PlatformPathsInputFingerprintReturn, PlatformPathsInvocationEnvelope, PlatformPathsPortParams,
    PlatformPathsPortPayload, PlatformPathsPortProductError, ProductErrorToFamilyErrorParams,
};
pub use super::interface_products::{
    DiscoveredPlatformPaths, DiscoveredPlatformPathsConstructorParams,
    DiscoveredPlatformPathsDecodeReceiptReturn, DiscoveredPlatformPathsReceiptParams,
    DiscoveredPlatformPathsTryNewReturn, DiscoveredPlatformPathsView,
    DiscoveredPlatformPathsViewConstructorParams, HOST_TARGET_V1_ENCODED_BYTES,
    HostTargetDecodeReceiptReturn, HostTargetProduct, HostTargetProductConstructorParams,
    HostTargetProductTryNewReturn, HostTargetReceiptParams, HostTargetView,
    MAX_PORT_DIGEST_CONTEXT_BYTES, MAX_STORE_ROOT_V1_ENCODED_BYTES,
    PLATFORM_PATHS_INPUT_FINGERPRINT_CUSTOMIZATION, PLATFORM_PATHS_PORT_DIGEST_CUSTOMIZATION,
    PLATFORM_PATHS_PRODUCT_VERSION_TAG_BYTES, PORT_DIGEST_HEADER_BYTES,
    PORT_DIGEST_LENGTH_PREFIX_BYTES, PlatformPathsKeyedDigestParams,
    PlatformPathsKeyedDigestReturn, PlatformPathsPortDomain,
    PlatformPathsPortDomainAdmissionReturn, PlatformPathsProductEncodingVersion,
    PlatformPathsProductEncodingVersionAdmissionReturn, STORE_ROOT_V1_HEADER_BYTES,
    StoreRootDecodeReceiptReturn, StoreRootDirectoryProduct,
    StoreRootDirectoryProductConstructorParams, StoreRootDirectoryProductTryNewReturn,
    StoreRootDirectoryView, StoreRootReceiptParams,
};
