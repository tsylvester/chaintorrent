# Private external-runtime counterparts (e.g., Solidity)

Part of [Mocks](../mocks.md).

Where a concrete or adapter package privately owns an external-runtime counterpart such as a Solidity contract suite (see [families](../../families/ports.md)), its internal Foundry test suite uses `[Contract]Mock.sol` with free `pure` struct builders returning `memory` values at documented defaults (overridden via direct field assignment before use, with no `Overrides` or `Corruptions` types since the ABI decoder narrows calldata) and stateless `MockI<Interface> is I<Interface>` contracts whose call-specific responses or reverts are arranged at the call site via `vm.mockCall`, `vm.mockCallRevert`, and `vm.expectCall`.
