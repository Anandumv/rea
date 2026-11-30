import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { expect, it } from "vitest";
import { projectAnalysisError } from "../domain/analysisErrorProjection.js";
import {
  inspectPythonPycInputSchema,
  PYTHON_PYC_READ_BUDGETS,
} from "../domain/python/pythonPyc.js";
import { createTestTempDirectory } from "../../tests/fixtures/temporaryDirectory.js";
import { uint32LE as u32 } from "../native/BinaryInteger.fixture.js";
import { marshalCode, pythonPycHeader } from "./PythonPyc.fixture.js";
import { PythonPycProvider } from "./PythonPycProvider.js";

const claimedString = (bytes: number): Buffer =>
  Buffer.concat([
    pythonPycHeader(3531),
    marshalCode("py311", {
      constsObject: Buffer.concat([Buffer.from([0x73]), u32(bytes)]),
    }),
  ]);

const inspectClaim = async (claimed: number, budget: number) => {
  const root = await createTestTempDirectory("rea-pyc-string-limit-");
  const path = join(root, "sample.pyc");
  const bytes = claimedString(claimed);
  await writeFile(path, bytes);
  const provider = new PythonPycProvider();
  try {
    return await provider.inspect(
      inspectPythonPycInputSchema.parse({
        path,
        max_string_bytes: budget,
      }),
    );
  } finally {
    await provider.close();
  }
};

it("does not tell the caller to raise max_string_bytes past its maximum", async () => {
  const claimed =
    PYTHON_PYC_READ_BUDGETS.max_string_bytes.maximum + 1024 * 1024;
  const result = await inspectClaim(claimed, 1024);
  expect(result.ok).toBe(false);
  if (result.ok) return;
  const projected = projectAnalysisError(result.error);
  expect(projected.remediation.action).toContain(
    "above the max_string_bytes maximum",
  );
  expect(projected.remediation.action).toContain(String(claimed));
  expect(projected.remediation.action).not.toMatch(
    /Pass a larger|Raise max_string_bytes|up to/u,
  );
  expect(projected.details).toMatchObject({
    limit: {
      parameter: "max_string_bytes",
      effective_value: 1024,
      maximum: PYTHON_PYC_READ_BUDGETS.max_string_bytes.maximum,
      required_value: claimed,
    },
  });
});

it("names max_string_bytes when the claimed string still fits under the maximum", async () => {
  const result = await inspectClaim(4096, 1024);
  expect(result.ok).toBe(false);
  if (result.ok) return;
  const action = projectAnalysisError(result.error).remediation.action;
  expect(action).toContain("max_string_bytes");
  expect(action).toContain("1024");
  expect(action).toContain(
    String(PYTHON_PYC_READ_BUDGETS.max_string_bytes.maximum),
  );
  expect(action).toContain("4096");
  expect(action).toMatch(/Pass a larger/u);
});
