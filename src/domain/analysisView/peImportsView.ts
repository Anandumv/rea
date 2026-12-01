import { artifactSummaryViewFields } from "./analysisViewBase.js";
import { viewParentIdentity } from "./viewParentIdentity.js";
import { z } from "zod";
import { peImportsSchema, type PeImports } from "../native/peImports.js";
import { ok } from "../result.js";
import type { AnalysisViewParent } from "./analysisViewParent.js";
import {
  ownedView,
  type AdmittedView,
  type SummaryAnalysisView,
} from "./analysisViewShape.js";
import { invalidAnalysisView } from "./analysisViewErrors.js";
import { createAnalysisViewResultReader } from "./analysisViewParent.js";
import {
  boundedViewLimitations,
  completeWithinViewCoverage,
} from "./analysisViewCoverage.js";

/** Image identity and counts; import rows, issues and limitations stay in the complete parent. */
export const peImportsSummarySchema = peImportsSchema
  .pick({
    artifact: true,
    format: true,
    machine: true,
    bits: true,
    architecture: true,
    image_base: true,
    import_directory: true,
    delay_import_directory: true,
    imphash: true,
    coverage: true,
    header_anomalies: true,
  })
  .extend({
    import_count: z.int().nonnegative(),
    imported_function_count: z.int().nonnegative(),
    delay_import_count: z.int().nonnegative(),
    delay_imported_function_count: z.int().nonnegative(),
    issue_count: z.int().nonnegative(),
    limitation_count: z.int().nonnegative(),
  });

const readReport = createAnalysisViewResultReader(peImportsSchema);

const functionCount = (
  tables: readonly { readonly functions: readonly unknown[] }[],
): number => tables.reduce((total, table) => total + table.functions.length, 0);

const headerAnomalies = (report: PeImports) =>
  report.header_anomalies === undefined
    ? {}
    : { header_anomalies: report.header_anomalies };

/** Summarize retained PE import facts without reopening the image. */
export const projectPeImportsView = (
  parent: AnalysisViewParent,
  admitted: AdmittedView,
) => {
  const view = ownedView<SummaryAnalysisView>(admitted, "summary");
  if (view === undefined)
    return invalidAnalysisView("PE import Evidence supports the summary view.");
  const parsed = readReport(parent);
  if (!parsed.ok) return parsed;
  const report = parsed.value;
  const importedFunctionCount = functionCount(report.imports);
  const delayImportedFunctionCount = functionCount(report.delay_imports);
  const summary = {
    artifact: report.artifact,
    format: report.format,
    machine: report.machine,
    bits: report.bits,
    architecture: report.architecture,
    image_base: report.image_base,
    import_directory: report.import_directory,
    delay_import_directory: report.delay_import_directory,
    imphash: report.imphash,
    coverage: report.coverage,
    ...headerAnomalies(report),
    import_count: report.imports.length,
    imported_function_count: importedFunctionCount,
    delay_import_count: report.delay_imports.length,
    delay_imported_function_count: delayImportedFunctionCount,
    issue_count: report.issues.length,
    limitation_count: report.limitations.length,
  };
  const { artifact, ...fields } = artifactSummaryViewFields(
    view,
    summary,
    importedFunctionCount + delayImportedFunctionCount,
  );
  return ok({
    ...viewParentIdentity(parent, "inspect_pe_imports"),
    artifact,
    limitations: boundedViewLimitations(parent, report.limitations),
    unknowns:
      report.coverage.status === "complete"
        ? []
        : [
            report.coverage.reason ??
              "Import coverage is incomplete; counts do not prove absence.",
          ],
    ...fields,
  });
};
