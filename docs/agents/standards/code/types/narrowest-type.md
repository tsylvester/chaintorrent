# Narrowest type wins

Part of [Types](../types.md).

- Use the narrowest type available for the purpose. Never use a broad type where a narrower, more specific one exists.
- Locate and use application and product types before persistence or wire-schema types. Persistence or wire-schema types stay inside the concrete or adapter package that owns them and are used only when no application or product type applies.
