import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterEach, expect, it } from "vitest";

import { exportWebScripts } from "./WebScriptExportService.js";
import { projectAnalysisError } from "../domain/analysisErrorProjection.js";
import { createEvidence } from "../domain/evidence.js";
import { createEvidenceBundle } from "../domain/evidenceBundle.js";
import { unknownTarget } from "../domain/targetIdentity.js";
import type { Evidence } from "../domain/evidence.js";
import { ArtifactResourceScope } from "../resources/ArtifactResourceScope.js";
import {
  scriptCaptureEvidenceFixture,
  scriptScenarioFixture,
} from "../../tests/fixtures/webScriptCapture.js";

const directories: string[] = [];

afterEach(async () => {
  await Promise.all(
    directories
      .splice(0)
      .map((path) => rm(path, { recursive: true, force: true })),
  );
});

const workspace = async () => {
  const root = await mkdtemp(join(tmpdir(), "rea-web-script-evidence-"));
  directories.push(root);
  const resources = new ArtifactResourceScope();
  return {
    root,
    resources,
    output_directory: join(root, "export"),
  };
};

const summaryOf = (complete: Evidence) =>
  createEvidence(
    unknownTarget("not-observed"),
    { id: "source-fixture", name: "Source fixture", version: "1" },
    {
      operation: "inspect_analysis_view",
      parameters: {},
      result: {
        kind: "summary",
        parent_operation: "capture_browser_scenario",
        parent_evidence_id: complete.evidence_id,
      },
      confidence: "derived",
      authority: "controlled-replay",
    },
  );

const lookupFor = (records: readonly Evidence[]) => {
  const byId = new Map(records.map((record) => [record.evidence_id, record]));
  return (id: string) => byId.get(id);
};

it("exports a retained capture and a retained summary of that capture", async () => {
  const { resources, output_directory } = await workspace();
  const complete = scriptCaptureEvidenceFixture();
  const summary = summaryOf(complete);
  const lookup = lookupFor([complete, summary]);
  const retained = await exportWebScripts(
    {
      capture: { kind: "retained-evidence", evidence_id: complete.evidence_id },
      output_directory,
    },
    resources,
    {},
    lookup,
  );
  expect(retained.ok).toBe(true);
  await resources.close();
  const again = new ArtifactResourceScope();
  const fromSummary = await exportWebScripts(
    {
      capture: { kind: "retained-evidence", evidence_id: summary.evidence_id },
      output_directory: `${output_directory}-summary`,
    },
    again,
    {},
    lookup,
  );
  expect(fromSummary.ok).toBe(true);
  await again.close();
});

it("exports one bundle record and asks for evidence_id when several are present", async () => {
  const { root, resources, output_directory } = await workspace();
  const complete = scriptCaptureEvidenceFixture();
  const summary = summaryOf(complete);
  const single = join(root, "one.json");
  await writeFile(single, JSON.stringify(createEvidenceBundle([complete])));
  const exported = await exportWebScripts(
    { capture_path: single, output_directory },
    resources,
  );
  expect(exported.ok).toBe(true);

  const many = join(root, "many.json");
  await writeFile(
    many,
    JSON.stringify(createEvidenceBundle([complete, summary])),
  );
  const ambiguous = await exportWebScripts(
    { capture_path: many, output_directory: join(root, "ambiguous") },
    resources,
  );
  expect(ambiguous.ok).toBe(false);
  if (ambiguous.ok) return;
  expect(projectAnalysisError(ambiguous.error)).toMatchObject({
    code: "invalid_request",
    details: { issues: [{ path: ["evidence_id"] }] },
  });
  expect(ambiguous.error.message.length).toBeLessThan(600);

  const selected = await exportWebScripts(
    {
      capture_path: many,
      evidence_id: summary.evidence_id,
      output_directory: join(root, "selected"),
    },
    resources,
    {},
    lookupFor([complete]),
  );
  expect(selected.ok).toBe(true);
  await resources.close();
});

it("rejects an empty capture with a bounded integrity error", async () => {
  const { resources, output_directory } = await workspace();
  const result = await exportWebScripts(
    { capture: {}, output_directory },
    resources,
  );
  expect(result.ok).toBe(false);
  if (result.ok) return;
  expect(result.error._tag).toBe("EvidenceIntegrityError");
  expect(result.error.message.length).toBeLessThan(600);
  expect(result.error.message).not.toMatch(/"code"\s*:/);
  const projected = projectAnalysisError(result.error);
  expect(projected.code).toBe("evidence_integrity_mismatch");
  expect(JSON.stringify(projected).length).toBeLessThan(2000);
  await resources.close();
});

it("rejects a tampered capture file as an integrity failure", async () => {
  const { root, resources, output_directory } = await workspace();
  const evidence = scriptCaptureEvidenceFixture();
  const tampered = JSON.parse(JSON.stringify(evidence)) as {
    normalized_result: { limitations: string[] };
  };
  tampered.normalized_result.limitations = ["tampered"];
  const capture_path = join(root, "tampered.json");
  await writeFile(capture_path, JSON.stringify(tampered));
  const result = await exportWebScripts(
    { capture_path, output_directory },
    resources,
  );
  expect(result.ok).toBe(false);
  if (result.ok) return;
  expect(result.error._tag).toBe("EvidenceIntegrityError");
  expect(result.error.message.length).toBeLessThan(600);
  expect(projectAnalysisError(result.error).code).toBe(
    "evidence_integrity_mismatch",
  );
  await resources.close();
});

it("still exports a normalized capture file", async () => {
  const { root, resources, output_directory } = await workspace();
  const capture_path = join(root, "capture.json");
  await writeFile(capture_path, JSON.stringify(scriptScenarioFixture()));
  const result = await exportWebScripts(
    { capture_path, output_directory },
    resources,
  );
  expect(result.ok).toBe(true);
  await resources.close();
});
