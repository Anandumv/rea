import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { expect } from "vitest";

import { DEFAULT_AGENT_RESULT_BUDGET_BYTES } from "../../../src/domain/analysisResourceLimits.js";
import { peResourceFixture } from "../../../src/domain/pe/peResources.fixture.js";
import { peImportImage } from "../../fixtures/binaryDiagnostics/peImports.js";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";
import { cliTest } from "../../support/cli/cliFixture.js";

const IMPORT_COUNT = 320;
const RESOURCE_COUNT = 160;

const largeImportImage = (): Buffer =>
  peImportImage({
    bits: 64,
    sectionBytes: 0x8000,
    dlls: [
      {
        name: "KERNEL32.dll",
        functions: Array.from({ length: IMPORT_COUNT }, (_, index) => ({
          name: `BudgetMarker${String(index).padStart(3, "0")}`,
        })),
      },
    ],
  });

const largeResourceImage = (): Buffer =>
  peResourceFixture(
    true,
    [
      {
        type: 10,
        name: "BudgetMarker",
        language: 1033,
        payload: Buffer.from("marker"),
      },
      ...Array.from({ length: RESOURCE_COUNT - 1 }, (_, index) => ({
        type: 10,
        name: index + 1,
        language: 1033,
        payload: Buffer.from(`resource-payload-${String(index)}`),
      })),
    ],
    65536,
  ).bytes;

cliTest(
  "returns complete PE import Evidence inline when it fits the agent budget",
  async ({ cli }) => {
    const root = await createTestTempDirectory("rea-pe-import-budget-small-");
    const path = join(root, "small.exe");
    await writeFile(path, peImportImage({ bits: 64 }));
    const omitted = await cli.run({
      delivery: "budgeted",
      arguments: ["inspect-pe-imports", path, "--json"],
    });
    expect(omitted.exitCode, omitted.stderr).toBe(0);
    expect(omitted.json).toMatchObject({
      operation: "inspect_pe_imports",
      normalized_result: {
        imports: [{ name: "KERNEL32.dll" }],
      },
    });
    expect(omitted.json).not.toHaveProperty("delivery");
  },
);

cliTest(
  "summarizes a large PE import inventory when detail is omitted",
  async ({ cli }) => {
    const root = await createTestTempDirectory("rea-pe-import-budget-");
    const path = join(root, "imports.dll");
    await writeFile(path, largeImportImage());
    const omitted = await cli.run({
      delivery: "budgeted",
      arguments: ["inspect-pe-imports", path, "--json"],
    });
    expect(omitted.exitCode, omitted.stderr).toBe(0);
    expect(omitted.json).toMatchObject({
      summary: {
        operation: "inspect_analysis_view",
        normalized_result: {
          kind: "summary",
          parent_operation: "inspect_pe_imports",
          summary: {
            import_count: 1,
            imported_function_count: IMPORT_COUNT,
          },
        },
      },
      delivery: {
        kind: "agent-budget-summary",
        budget_bytes: DEFAULT_AGENT_RESULT_BUDGET_BYTES,
      },
    });
    expect(JSON.stringify(omitted.json)).not.toContain("BudgetMarker000");
    const complete = await cli.run({
      delivery: "budgeted",
      arguments: ["inspect-pe-imports", path, "--detail", "complete", "--json"],
    });
    expect(complete.exitCode, complete.stderr).toBe(0);
    expect(Buffer.byteLength(JSON.stringify(complete.json))).toBeGreaterThan(
      DEFAULT_AGENT_RESULT_BUDGET_BYTES,
    );
    expect(JSON.stringify(complete.json)).toContain("BudgetMarker000");
    expect(JSON.stringify(complete.json)).toContain(
      `BudgetMarker${String(IMPORT_COUNT - 1).padStart(3, "0")}`,
    );
  },
);

cliTest(
  "returns complete PE resource Evidence inline when it fits the agent budget",
  async ({ cli }) => {
    const root = await createTestTempDirectory("rea-pe-resource-budget-small-");
    const path = join(root, "small.exe");
    await writeFile(path, peResourceFixture(true).bytes);
    const omitted = await cli.run({
      delivery: "budgeted",
      arguments: ["inspect-pe-resources", path, "--json"],
    });
    expect(omitted.exitCode, omitted.stderr).toBe(0);
    expect(omitted.json).toMatchObject({
      operation: "inspect_pe_resources",
      normalized_result: {
        coverage: { status: "complete", resources: 5 },
      },
    });
    expect(omitted.json).not.toHaveProperty("delivery");
  },
);

cliTest(
  "summarizes a large PE resource inventory when detail is omitted",
  async ({ cli }) => {
    const root = await createTestTempDirectory("rea-pe-resource-budget-");
    const path = join(root, "resources.exe");
    await writeFile(path, largeResourceImage());
    const omitted = await cli.run({
      delivery: "budgeted",
      arguments: ["inspect-pe-resources", path, "--json"],
    });
    expect(omitted.exitCode, omitted.stderr).toBe(0);
    expect(omitted.json).toMatchObject({
      summary: {
        operation: "inspect_analysis_view",
        normalized_result: {
          kind: "summary",
          parent_operation: "inspect_pe_resources",
          summary: {
            resource_count: RESOURCE_COUNT,
          },
        },
      },
      delivery: {
        kind: "agent-budget-summary",
        budget_bytes: DEFAULT_AGENT_RESULT_BUDGET_BYTES,
      },
    });
    expect(JSON.stringify(omitted.json)).not.toContain("BudgetMarker");
    const complete = await cli.run({
      delivery: "budgeted",
      arguments: [
        "inspect-pe-resources",
        path,
        "--detail",
        "complete",
        "--json",
      ],
    });
    expect(complete.exitCode, complete.stderr).toBe(0);
    expect(Buffer.byteLength(JSON.stringify(complete.json))).toBeGreaterThan(
      DEFAULT_AGENT_RESULT_BUDGET_BYTES,
    );
    expect(JSON.stringify(complete.json)).toContain("BudgetMarker");
  },
);
