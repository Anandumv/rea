import { webPageInspectionSchema } from "./browserObservationSchemas.js";
import { retainedBrowserScenarioCaptureSchema } from "./browserScenarioCapture.js";
import type {
  CapturedWebScript,
  WebScriptExportResult,
} from "./webScriptExport.js";
import { pageScripts } from "./pageScriptCapture.js";
import { scenarioScripts } from "./scenarioScriptCapture.js";

/** Capture-specific parsing and source selection, independent of publication. */
export interface ScriptCaptureAdapter {
  readonly operation: string;
  readonly parse: (input: unknown) => SelectedScriptCapture | undefined;
}

/** Verified source records with the original capture coverage and limitations. */
export interface SelectedScriptCapture {
  readonly kind: WebScriptExportResult["capture_kind"];
  readonly completeness: WebScriptExportResult["capture_completeness"];
  readonly scripts: readonly CapturedWebScript[];
  readonly limitations: readonly string[];
}

/** Built-in adapters; add capture formats here without changing the publisher. */
export const SCRIPT_CAPTURE_ADAPTERS: readonly ScriptCaptureAdapter[] = [
  {
    operation: "inspect_web_page",
    parse: (input) => {
      const parsed = webPageInspectionSchema.safeParse(input);
      return parsed.success
        ? {
            kind: "page-inspection",
            completeness: parsed.data.completeness,
            scripts: pageScripts(parsed.data),
            limitations: parsed.data.limitations,
          }
        : undefined;
    },
  },
  {
    operation: "capture_browser_scenario",
    parse: (input) => {
      const parsed = retainedBrowserScenarioCaptureSchema.safeParse(input);
      return parsed.success
        ? {
            kind: "browser-scenario",
            completeness: parsed.data.completeness,
            scripts: scenarioScripts(parsed.data),
            limitations: parsed.data.limitations,
          }
        : undefined;
    },
  },
];

/**
 * Select scripts from one normalized capture. Evidence envelopes, retained
 * references, summaries and bundles are admitted by the export workflow.
 */
export const selectScriptCapture = (
  raw: unknown,
  adapters: readonly ScriptCaptureAdapter[] = SCRIPT_CAPTURE_ADAPTERS,
): SelectedScriptCapture & { readonly sourceEvidenceId: string | null } => {
  for (const adapter of adapters) {
    const selected = adapter.parse(raw);
    if (selected !== undefined) return { ...selected, sourceEvidenceId: null };
  }
  throw new TypeError(
    "Expected a valid inspect_web_page or capture_browser_scenario capture, with retained script sources or response bytes.",
  );
};
