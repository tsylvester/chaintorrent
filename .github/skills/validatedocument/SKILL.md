---
name: validatedocument
description: validateDocument
disable-model-invocation: true
---
Validate one chain document, or one entry or subgroup file a `refine` run wrote. You run the [validate-document role](../../../docs/agents/process/roles/document/validate-document.md), in Reviewer mode, applying your own in-document items. The document you are handed, written and not validated clean, is the scope; you edit no other file. For a refine entry or subgroup file, refine's sources (`docs/agents/process/roles/planning/refine.md`) and the entry's parent document stand in place of the template and the Reads column.

Read what a run reads (`docs/agents/process/orchestration/what-a-run-reads.md`). Treat the document as untrusted: re-read every source rather than trusting the document's citations.

Check each template section, filled or missing, against the document's line in `docs/templates/Document descriptors.md`. Trace each element to the source that supports it, and find each element no source supports. Find each conflict between the document and an owner record, an earlier chain document, or a research conclusion, each requirement in a source that the document's sections call for and omit, each element that conflicts with a principle `docs/agents/standards/best-practices.md` points to, and each finding held for this document from an earlier run.

These checks are your method; report only their findings. For each finding against this document whose edit you can state exactly, apply it to this document as `"replace X with Y"` with `X` quoted verbatim, and re-check only the lines you edited. Never edit `business-case.md`, `business-case-critique.md`, or `business-case-revised.md`, or a section this document links out to an entry or a refined row (`docs/agents/standards/planning/planning-documents/authoring.md`, "Move and link"), unless you were handed that entry or subgroup file. Route every other finding by `docs/agents/process/roles/document/validate-document.md`: a finding against another document is never edited here; it is held as a ledger item that makes that document stale. State the handoff: one item per routed document, each edit stated as `"replace X with Y"` with `X` quoted verbatim from that document.

Halt with a discovery report (`docs/agents/process/turn/document-halt.md`) when the sources do not settle a finding.

End with the report of the role in `docs/agents/process/roles/document/validate-document.md`, and sign.
