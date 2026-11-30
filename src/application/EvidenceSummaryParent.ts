import type { Evidence } from "../domain/evidence.js";
import { isRecord } from "../kernel/isRecord.js";

/**
 * The complete producer a summary names, when `evidence` is the
 * inspect_analysis_view summary of that producer.
 */
export const summaryParentEvidenceId = (
  evidence: Evidence,
  producer: string,
): string | undefined => {
  if (evidence.operation !== "inspect_analysis_view") return undefined;
  const summary = evidence.normalized_result;
  return isRecord(summary) &&
    summary.kind === "summary" &&
    summary.parent_operation === producer &&
    typeof summary.parent_evidence_id === "string"
    ? summary.parent_evidence_id
    : undefined;
};
