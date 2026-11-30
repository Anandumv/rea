import type { Logger } from "pino";

import { exportWebScripts } from "../application/WebScriptExportService.js";
import { absoluteCallerPath } from "../filesystem/callerPath.js";
import { evidenceBundleOption } from "./evidenceInputCommand.js";
import { ArtifactResourceScope } from "../resources/index.js";
import { WEB_SCRIPT_TOOL_CONTRACTS } from "../contracts/webScriptToolContracts.js";
import { WEB_SCRIPT_EXPORT_PROVIDER } from "../domain/investigationProviders.js";
import { contractNamed } from "./contractCliDescription.js";
import { registerContractCommand } from "./contractCommand.js";
import { finishAnalysisCommand } from "./finishAnalysisCommand.js";
import type { CliInstance } from "./types.js";

/** Register the local captured-script export CLI workflow. */
export const registerWebScriptCommands = (
  cli: CliInstance,
  logger: Logger,
): void =>
  registerContractCommand(
    cli,
    logger,
    contractNamed(WEB_SCRIPT_TOOL_CONTRACTS, "export_web_scripts"),
    {
      description:
        "Export retained website scripts into an absent directory for static JavaScript analysis",
      positionals: ["capture_path", "output_directory"],
      callerPaths: ["capture_path", "output_directory"],
      omit: {
        capture:
          "Pass the capture file as the first argument. Retained Evidence references use the MCP capture field.",
      },
      cliOptions: { evidenceBundle: evidenceBundleOption },
      fields: {
        capture_path: {
          description:
            "Saved inspect_web_page or capture_browser_scenario JSON: normalized result, complete Evidence, a summary record, or an Evidence bundle. A relative path resolves against the current directory",
        },
        evidence_id: {
          description:
            "Record to read when capture_path is an Evidence bundle with more than one record",
        },
        output_directory: {
          description:
            "Absent directory for verified scripts and manifest; its parent must exist. A relative path resolves against the current directory",
        },
      },
    },
    async (input, { operation, signal, cliOptions }) => {
      const resources = new ArtifactResourceScope();
      const result = await finishAnalysisCommand(
        async () => {
          const bundlePath = cliOptions.evidenceBundle;
          if (bundlePath === undefined)
            return exportWebScripts(input, resources, { signal });
          const { readImmutableEvidenceBundle } =
            await import("../application/EvidenceBundleFiles.js");
          const bundle = await readImmutableEvidenceBundle(
            absoluteCallerPath(bundlePath),
            signal,
            resources,
            operation,
          );
          if (!bundle.ok) return bundle;
          const records = new Map(
            bundle.value.records.map((record) => [record.evidence_id, record]),
          );
          return exportWebScripts(input, resources, { signal }, (id) =>
            records.get(id),
          );
        },
        resources,
        WEB_SCRIPT_EXPORT_PROVIDER.id,
        operation,
        signal,
        "Web script export resources",
      );
      return result.ok
        ? result.value
        : { error: "Script export failed", ...result.error };
    },
  );
