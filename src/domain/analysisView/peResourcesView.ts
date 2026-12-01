import { artifactSummaryViewFields } from "./analysisViewBase.js";
import { viewParentIdentity } from "./viewParentIdentity.js";
import { z } from "zod";
import { peResourcesSchema, type PeResources } from "../native/peResources.js";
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

/** Image identity and counts; directory rows, resources and icon groups stay in the complete parent. */
export const peResourcesSummarySchema = peResourcesSchema
  .pick({
    artifact: true,
    format: true,
    machine: true,
    image_base: true,
    directory: true,
    coverage: true,
    header_anomalies: true,
  })
  .extend({
    directory_count: z.int().nonnegative(),
    resource_count: z.int().nonnegative(),
    icon_group_count: z.int().nonnegative(),
    limitation_count: z.int().nonnegative(),
  });

const readReport = createAnalysisViewResultReader(peResourcesSchema);

const headerAnomalies = (report: PeResources) =>
  report.header_anomalies === undefined
    ? {}
    : { header_anomalies: report.header_anomalies };

/** Summarize retained PE resource facts without reopening the image. */
export const projectPeResourcesView = (
  parent: AnalysisViewParent,
  admitted: AdmittedView,
) => {
  const view = ownedView<SummaryAnalysisView>(admitted, "summary");
  if (view === undefined)
    return invalidAnalysisView(
      "PE resource Evidence supports the summary view.",
    );
  const parsed = readReport(parent);
  if (!parsed.ok) return parsed;
  const report = parsed.value;
  const summary = {
    artifact: report.artifact,
    format: report.format,
    machine: report.machine,
    image_base: report.image_base,
    directory: report.directory,
    coverage: report.coverage,
    ...headerAnomalies(report),
    directory_count: report.directories.length,
    resource_count: report.resources.length,
    icon_group_count: report.icon_groups.length,
    limitation_count: report.limitations.length,
  };
  const { artifact, ...fields } = artifactSummaryViewFields(
    view,
    summary,
    summary.directory_count + summary.resource_count + summary.icon_group_count,
  );
  return ok({
    ...viewParentIdentity(parent, "inspect_pe_resources"),
    artifact,
    limitations: boundedViewLimitations(parent, report.limitations),
    unknowns: [],
    ...fields,
  });
};
