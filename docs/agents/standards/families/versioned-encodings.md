# Versioned encodings

Part of [Families](../families.md).

- **Versioned encodings.** A canonical encoding carries its encoding version, and an outcome record carries its record version. The owning package's receipt decoder, and the store adapter for outcome records, read every version that a durable store's retention or a peer can still present; a version no reader reads is a value refusal. Changing an encoding adds a version and never redefines an existing one.
