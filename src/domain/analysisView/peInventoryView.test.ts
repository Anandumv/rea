import { expect, it } from "vitest";

import { createEvidence } from "../evidence.js";
import { peImportsSchema } from "../native/peImports.js";
import { peResourcesSchema } from "../native/peResources.js";
import { projectAnalysisView } from "./analysisView.js";
import type { AnalysisViewParent } from "./analysisViewParent.js";
import { analysisViewRequestSchema } from "./analysisViewRequest.js";
import { peImportsSummaryViewResultSchema } from "./summarySchemas/peImportsSummarySchema.js";
import { peResourcesSummaryViewResultSchema } from "./summarySchemas/peResourcesSummarySchema.js";

const digest = "a".repeat(64);

const parentOf = (
  operation: "inspect_pe_imports" | "inspect_pe_resources",
  result: unknown,
  limitations: readonly string[],
): AnalysisViewParent => {
  const evidence = createEvidence(
    { path: "/artifacts/app.exe", sha256: digest, format: "file" },
    { id: "rea-pe", name: "REA PE reader", version: "1" },
    { operation, parameters: {}, result, limitations },
  );
  return {
    predicateType: evidence.predicate_type,
    evidenceId: evidence.evidence_id,
    operation: evidence.operation,
    normalizedResult: result,
    subject: evidence.subject,
    limitations: evidence.limitations,
  };
};

const project = (parent: AnalysisViewParent) => {
  const result = projectAnalysisView(
    parent,
    analysisViewRequestSchema.parse({ kind: "summary" }),
  );
  if (!result.ok) throw result.error;
  return result.value;
};

it("counts PE import rows and keeps a partial coverage reason", () => {
  const report = peImportsSchema.parse({
    artifact: { path: "/artifacts/app.exe", sha256: digest, bytes: 100 },
    format: "pe32-plus",
    machine: 0x8664,
    bits: 64,
    architecture: "x86_64",
    image_base: "0x140000000",
    import_directory: {
      rva: 0x1000,
      size: 20,
      locations: [{ offset: 0x400, bytes: 20 }],
    },
    delay_import_directory: null,
    imports: [
      {
        index: 0,
        name: "KERNEL32.dll",
        name_rva: 0x2000,
        original_first_thunk_rva: 0x1800,
        first_thunk_rva: 0x3000,
        time_date_stamp: 0,
        forwarder_chain: 0,
        location: { offset: 0x400, bytes: 20 },
        functions: [
          {
            hint: 1,
            name: "ExitProcess",
            ordinal: null,
            ilt_rva: 0x1800,
            iat_rva: 0x3000,
            thunk_hex: "1",
          },
        ],
      },
    ],
    delay_imports: [
      {
        index: 0,
        name: "USER32.dll",
        name_rva: 0x2100,
        attributes: 1,
        import_address_table_rva: 0x3100,
        import_name_table_rva: 0x1900,
        bound_import_rva: 0,
        unload_information_table_rva: 0,
        module_handle_rva: 0,
        time_date_stamp: 0,
        location: { offset: 0x420, bytes: 32 },
        functions: [
          {
            hint: null,
            name: null,
            ordinal: 2,
            ilt_rva: 0x1900,
            iat_rva: 0x3100,
            thunk_hex: "2",
          },
        ],
      },
    ],
    imphash: {
      algorithm: "pefile",
      md5: null,
      reason: "The table is partial.",
    },
    coverage: {
      status: "partial",
      reason: "A thunk is unreadable.",
      examined_dlls: 2,
      imports: 1,
      delay_imports: 1,
    },
    issues: [
      {
        code: "thunk_unreadable",
        location: "0x1808",
        message: "A thunk is unreadable.",
      },
    ],
    limitations: ["Bound imports are not resolved."],
  });
  const parent = parentOf("inspect_pe_imports", report, ["Parent limitation"]);
  const view = peImportsSummaryViewResultSchema.parse(project(parent));
  expect(view.summary).toMatchObject({
    import_count: 1,
    imported_function_count: 1,
    delay_import_count: 1,
    delay_imported_function_count: 1,
    issue_count: 1,
    limitation_count: 1,
    imphash: { md5: null },
  });
  expect(view.summary).not.toHaveProperty("imports");
  expect(view.unknowns).toEqual(["A thunk is unreadable."]);
  expect(view.coverage).toMatchObject({
    status: "complete-within-view",
    examined: 2,
    total: 2,
  });
  expect(JSON.stringify(view)).not.toContain("ExitProcess");
});

it("counts PE resource rows without copying the tree", () => {
  const report = peResourcesSchema.parse({
    artifact: { path: "/artifacts/app.exe", sha256: digest, bytes: 100 },
    format: "pe32",
    machine: 0x14c,
    image_base: "0x400000",
    directory: {
      rva: 0x2000,
      location: { offset: 0x400, bytes: 16 },
      data_directory_location: { offset: 0x180, bytes: 8 },
    },
    directories: [
      {
        path: [],
        entry_locations: [],
        location: { offset: 0x400, bytes: 16 },
        characteristics: 0,
        timestamp: 0,
        major_version: 0,
        minor_version: 0,
        named_entries: 1,
        id_entries: 0,
      },
    ],
    resources: [
      {
        index: 0,
        type: { kind: "id", id: 10 },
        name: {
          kind: "name",
          name: "BudgetMarker",
          utf16le_hex: "4200",
          location: { offset: 0x500, bytes: 4 },
        },
        language: { kind: "id", id: 1033 },
        entry_locations: [
          { offset: 0x410, bytes: 8 },
          { offset: 0x430, bytes: 8 },
          { offset: 0x450, bytes: 8 },
        ],
        data_entry_location: { offset: 0x460, bytes: 16 },
        code_page: 0,
        reserved: 0,
        payload: {
          rva: 0x3000,
          location: { offset: 0x600, bytes: 4 },
          sha256: digest,
        },
      },
    ],
    icon_groups: [],
    coverage: { status: "complete", examined_entries: 3, resources: 1 },
    limitations: ["Payload bytes stay opaque."],
  });
  const parent = parentOf("inspect_pe_resources", report, []);
  const view = peResourcesSummaryViewResultSchema.parse(project(parent));
  expect(view.summary).toMatchObject({
    directory_count: 1,
    resource_count: 1,
    icon_group_count: 0,
    limitation_count: 1,
    directory: { rva: 0x2000 },
  });
  expect(view.summary).not.toHaveProperty("resources");
  expect(view.unknowns).toEqual([]);
  expect(view.coverage).toMatchObject({ examined: 2, total: 2 });
  expect(JSON.stringify(view)).not.toContain("BudgetMarker");
});
