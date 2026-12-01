import { rename, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { expect, it } from "vitest";

import { DEFAULT_AGENT_RESULT_BUDGET_BYTES } from "../domain/analysisResourceLimits.js";
import { peResourceFixture } from "../domain/pe/peResources.fixture.js";
import { peImportImage } from "../../tests/fixtures/binaryDiagnostics/peImports.js";
import { createApplicationMcpHarness } from "../../tests/fixtures/applicationMcpHarness.js";
import { budgetedSummaryOf } from "../../tests/fixtures/mcpClientProjection.js";
import { createTestBinarySession } from "../../tests/fixtures/binarySession.js";
import { createTestTempDirectory } from "../../tests/fixtures/temporaryDirectory.js";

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

const connect = () =>
  createApplicationMcpHarness({
    session: createTestBinarySession(() => {
      throw new Error("PE inventory inspection must not start a deep provider");
    }),
    testDelivery: "budgeted",
  });

it("summarizes a large PE import inventory over the agent result budget and keeps complete Evidence retained", async () => {
  const { client, close } = await connect();
  try {
    const root = await createTestTempDirectory("rea-pe-import-budget-mcp-");
    const small = join(root, "small.exe");
    await writeFile(small, peImportImage({ bits: 64 }));
    const inline = await client.callTool({
      name: "inspect_pe_imports",
      arguments: { path: small },
    });
    expect(inline.isError, JSON.stringify(inline.content)).not.toBe(true);
    expect(inline.structuredContent).toMatchObject({
      operation: "inspect_pe_imports",
      normalized_result: { imports: [{ name: "KERNEL32.dll" }] },
    });

    const large = join(root, "imports.dll");
    await writeFile(large, largeImportImage());
    const summarized = await client.callTool({
      name: "inspect_pe_imports",
      arguments: { path: large },
    });
    expect(summarized.isError, JSON.stringify(summarized.content)).not.toBe(
      true,
    );
    const summary = budgetedSummaryOf(summarized) as {
      readonly operation: string;
      readonly normalized_result: {
        readonly parent_evidence_id: string;
        readonly summary: { readonly imported_function_count: number };
      };
    };
    expect(summary).toMatchObject({
      operation: "inspect_analysis_view",
      normalized_result: {
        kind: "summary",
        parent_operation: "inspect_pe_imports",
        summary: { import_count: 1, imported_function_count: IMPORT_COUNT },
      },
    });
    expect(JSON.stringify(summary)).not.toContain("BudgetMarker000");
    const parentId = summary.normalized_result.parent_evidence_id;
    const moved = `${large}.moved`;
    await rename(large, moved);
    const retained = await client.callTool({
      name: "inspect_analysis_view",
      arguments: {
        source: { kind: "retained-evidence", evidence_id: parentId },
        view: { kind: "evidence-json", offset: 0 },
      },
    });
    expect(retained.isError, JSON.stringify(retained.content)).not.toBe(true);
    expect(JSON.stringify(retained.structuredContent)).toContain(
      "BudgetMarker000",
    );
    await rename(moved, large);
    const complete = await client.callTool({
      name: "inspect_pe_imports",
      arguments: { path: large, detail: "complete" },
    });
    expect(complete.isError, JSON.stringify(complete.content)).not.toBe(true);
    const completeText = JSON.stringify(complete.structuredContent);
    expect(Buffer.byteLength(completeText)).toBeGreaterThan(
      DEFAULT_AGENT_RESULT_BUDGET_BYTES,
    );
    expect(complete.structuredContent).toMatchObject({
      evidence_id: parentId,
      operation: "inspect_pe_imports",
    });
    expect(completeText).toContain(
      `BudgetMarker${String(IMPORT_COUNT - 1).padStart(3, "0")}`,
    );
  } finally {
    await close();
  }
});

it("summarizes a large PE resource inventory over the agent result budget and keeps complete Evidence retained", async () => {
  const { client, close } = await connect();
  try {
    const root = await createTestTempDirectory("rea-pe-resource-budget-mcp-");
    const small = join(root, "small.exe");
    await writeFile(small, peResourceFixture(true).bytes);
    const inline = await client.callTool({
      name: "inspect_pe_resources",
      arguments: { path: small },
    });
    expect(inline.isError, JSON.stringify(inline.content)).not.toBe(true);
    expect(inline.structuredContent).toMatchObject({
      operation: "inspect_pe_resources",
      normalized_result: { coverage: { resources: 5 } },
    });

    const large = join(root, "resources.exe");
    await writeFile(large, largeResourceImage());
    const summarized = await client.callTool({
      name: "inspect_pe_resources",
      arguments: { path: large },
    });
    expect(summarized.isError, JSON.stringify(summarized.content)).not.toBe(
      true,
    );
    const summary = budgetedSummaryOf(summarized) as {
      readonly normalized_result: { readonly parent_evidence_id: string };
    };
    expect(summary).toMatchObject({
      operation: "inspect_analysis_view",
      normalized_result: {
        kind: "summary",
        parent_operation: "inspect_pe_resources",
        summary: { resource_count: RESOURCE_COUNT },
      },
    });
    expect(JSON.stringify(summary)).not.toContain("BudgetMarker");
    const parentId = summary.normalized_result.parent_evidence_id;
    const moved = `${large}.moved`;
    await rename(large, moved);
    const retained = await client.callTool({
      name: "inspect_analysis_view",
      arguments: {
        source: { kind: "retained-evidence", evidence_id: parentId },
        view: { kind: "evidence-json", offset: 0 },
      },
    });
    expect(retained.isError, JSON.stringify(retained.content)).not.toBe(true);
    expect(JSON.stringify(retained.structuredContent)).toContain(
      "BudgetMarker",
    );
    await rename(moved, large);
    const complete = await client.callTool({
      name: "inspect_pe_resources",
      arguments: { path: large, detail: "complete" },
    });
    expect(complete.isError, JSON.stringify(complete.content)).not.toBe(true);
    expect(
      Buffer.byteLength(JSON.stringify(complete.structuredContent)),
    ).toBeGreaterThan(DEFAULT_AGENT_RESULT_BUDGET_BYTES);
    expect(complete.structuredContent).toMatchObject({
      evidence_id: parentId,
      operation: "inspect_pe_resources",
    });
  } finally {
    await close();
  }
});
