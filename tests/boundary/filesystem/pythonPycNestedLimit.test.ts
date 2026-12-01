import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { projectAnalysisError } from "../../../src/domain/analysisErrorProjection.js";
import { analysisRefusalRemediation } from "../../../src/domain/analysisRefusal.js";
import { runWithAnalysisRefusalSpelling } from "../../../src/domain/analysisRefusalSpelling.js";
import { pythonPycBudgetLimit } from "../../../src/domain/python/pythonPyc.js";
import { pythonPycFixture } from "../../../src/python/PythonPyc.fixture.js";
import { pythonPycLimit } from "../../../src/python/PythonPyc.errors.js";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";

// The nested-code allowances are max_objects * max_depth, and no marshal
// fixture can spend them: each code object costs dozens of objects, so the
// object and depth budgets refuse first. The parser is therefore replaced
// here so the provider's real classification and projection run on the
// refusal it would raise.
const parser = vi.hoisted(() => ({ limit: undefined as unknown }));
vi.mock("../../../src/python/PythonPycParser.js", () => ({
  parsePythonPyc: () => {
    throw parser.limit;
  },
}));

const { createPythonPycService } =
  await import("../../../src/composition/pythonPyc.js");

const NESTED_LIMITS = ["nested_code_steps", "nested_code_references"] as const;

/**
 * Smallest value of one control that admits `required` product units while
 * the other control stays at its selected value.
 */
const fieldRequirement = (required: number, otherSelected: number): number =>
  Math.ceil(required / otherSelected);

/** The shared owner's sentence for each implicated budget, in order. */
const sharedRecovery = (
  selected: { readonly max_objects: number; readonly max_depth: number },
  requirements: {
    readonly max_objects?: number;
    readonly max_depth?: number;
  },
): string =>
  (["max_objects", "max_depth"] as const)
    .map((field) =>
      analysisRefusalRemediation({
        kind: "adjustable_budget",
        operation: "inspect_python_pyc",
        budget: {
          ...pythonPycBudgetLimit(field, selected[field]),
          ...(requirements[field] === undefined
            ? {}
            : { required_value: requirements[field] }),
        },
      }),
    )
    .join(" ");

const inspectNested = async (
  name: (typeof NESTED_LIMITS)[number],
  selected: { readonly max_objects: number; readonly max_depth: number },
  required?: number,
) => {
  parser.limit = pythonPycLimit(
    name,
    selected.max_objects * selected.max_depth,
    "Nested code walk is too large.",
    required,
  );
  const root = await createTestTempDirectory("rea-pyc-nested-limit-");
  const path = join(root, "sample.pyc");
  await writeFile(path, pythonPycFixture("py311"));
  return createPythonPycService().inspect({ path, ...selected });
};

describe("pyc nested-code limits", () => {
  it.each(NESTED_LIMITS)(
    "reports %s as a product of two controls, not one range",
    async (name) => {
      const selected = { max_objects: 64, max_depth: 64 };
      const refused = await inspectNested(name, selected);
      if (refused.ok) throw new Error(`Expected ${name} refusal`);
      const { details, remediation } = projectAnalysisError(refused.error);
      expect(details).toMatchObject({
        resource: "memory",
        related_parameters: ["max_objects", "max_depth"],
      });
      expect(details).not.toHaveProperty("limit");
      expect(details).not.toHaveProperty("refusal");
      expect(remediation?.action).toBe(sharedRecovery(selected, {}));
      expect(remediation?.action).toContain("Pass a larger max_objects");
      expect(remediation?.action).toContain("Pass a larger max_depth");
      expect(remediation?.action).not.toContain("Raise max_objects");
    },
  );

  it.each(NESTED_LIMITS)(
    "states an unmeetable %s requirement from the measured product",
    async (name) => {
      // 20,000 steps need 200 objects if depth stays at 100, which fits,
      // and 625 of depth if the object budget stays at 32, above 256.
      const selected = { max_objects: 32, max_depth: 100 };
      const required = 20_000;
      const requirements = {
        max_objects: fieldRequirement(required, selected.max_depth),
        max_depth: fieldRequirement(required, selected.max_objects),
      };
      expect(requirements).toEqual({ max_objects: 200, max_depth: 625 });
      const refused = await inspectNested(name, selected, required);
      if (refused.ok) throw new Error(`Expected ${name} refusal`);
      const { details, remediation } = projectAnalysisError(refused.error);
      expect(details).toMatchObject({
        resource: "memory",
        related_parameters: ["max_objects", "max_depth"],
        reported_limits: {
          boundary: name,
          maximum: selected.max_objects * selected.max_depth,
          required,
        },
      });
      expect(details).not.toHaveProperty("limit");
      const action = remediation?.action ?? "";
      expect(action).toBe(sharedRecovery(selected, requirements));
      expect(action).toContain(
        `Pass a larger max_objects on the next inspect_python_pyc call (at least ${String(requirements.max_objects)}`,
      );
      expect(action).toContain(
        `The request requires ${String(requirements.max_depth)}, above the max_depth maximum`,
      );
      expect(action).not.toContain("up to 256");
      expect(action).not.toContain("Raise max_depth");
    },
  );

  it.each(NESTED_LIMITS)(
    "states the measured %s requirement when raising each control can admit the input",
    async (name) => {
      const selected = { max_objects: 40, max_depth: 50 };
      const required = 4097;
      const requirements = {
        max_objects: fieldRequirement(required, selected.max_depth),
        max_depth: fieldRequirement(required, selected.max_objects),
      };
      expect(requirements).toEqual({ max_objects: 82, max_depth: 103 });
      const refused = await inspectNested(name, selected, required);
      if (refused.ok) throw new Error(`Expected ${name} refusal`);
      const action = projectAnalysisError(refused.error).remediation?.action;
      expect(action).toBe(sharedRecovery(selected, requirements));
      expect(action).toContain(`at least ${String(requirements.max_objects)}`);
      expect(action).toContain(`at least ${String(requirements.max_depth)}`);
      expect(action).toContain("Pass a larger max_objects");
      expect(action).toContain("Pass a larger max_depth");
      expect(action).not.toContain("above the max_objects maximum");
      expect(action).not.toContain("above the max_depth maximum");
      expect(action).not.toContain("up to 65536");
    },
  );

  it("spells a raisable nested-code control the way the delivering adapter names it", async () => {
    const selected = { max_objects: 64, max_depth: 64 };
    const refused = await runWithAnalysisRefusalSpelling(
      {
        control: (parameter) => `--${parameter.replaceAll("_", "-")}`,
        call: () => "the next inspect-python-pyc run",
      },
      () => inspectNested("nested_code_steps", selected, 4097),
    );
    if (refused.ok) throw new Error("Expected nested_code_steps refusal");
    const action =
      projectAnalysisError(refused.error).remediation?.action ?? "";
    expect(action).toContain(
      "Pass a larger --max-objects on the next inspect-python-pyc run (at least 65",
    );
    expect(action).toContain(
      "Pass a larger --max-depth on the next inspect-python-pyc run (at least 65",
    );
    expect(projectAnalysisError(refused.error).details).toMatchObject({
      related_parameters: ["max_objects", "max_depth"],
    });
  });
});
