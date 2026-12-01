import { PYTHON_PYC_PROVIDER_IDENTITY } from "./PythonPycProviderIdentity.js";
import {
  artifactFilePrimaryFacts,
  closeArtifactResources,
  projectStableArtifactFailure,
  type StableArtifactSnapshot,
  readStableArtifact,
  ArtifactResourceScope,
} from "../resources/index.js";
import type { PythonPycPort } from "../ports/python/PythonPycPort.js";
import type { ExecutionOptions } from "../ports/AnalysisProvider.js";
import { AnalysisResourceConstraintError } from "../domain/analysisErrorCore.js";
import {
  pythonPycBudgetLimit,
  type InspectPythonPycInput,
  type PythonPycLimits,
} from "../domain/python/pythonPyc.js";
import { analysisRefusalRemediation } from "../domain/analysisRefusal.js";
import { err, ok } from "../domain/result.js";
import {
  PYTHON_PYC_FORMAT,
  pythonPycLimitControls,
} from "./PythonPyc.errors.js";
import {
  isParseLimit,
  parseLimitConstraint,
} from "../domain/parseFailureAnalysisError.js";
import { parsePythonPyc } from "./PythonPycParser.js";
import { classifyProviderFailure } from "../providers/classifyProviderFailure.js";
import { offlineArtifactFailureDialect } from "../providers/offlineArtifactFailure.js";

const OPERATION = "inspect_python_pyc";

/**
 * Smallest value of `field` that admits a product-budget measurement while
 * every other implicated control stays at its selected value. Divide the
 * parser's product measurement by those selected controls.
 */
const productFieldRequirement = (
  field: keyof PythonPycLimits,
  fields: readonly (keyof PythonPycLimits)[],
  input: InspectPythonPycInput,
  required: number | undefined,
): number | undefined => {
  if (required === undefined) return undefined;
  let others = 1;
  for (const other of fields) {
    if (other === field) continue;
    others *= input[other];
  }
  if (!Number.isSafeInteger(others) || others < 1) return undefined;
  const needed = Math.ceil(required / others);
  return Number.isSafeInteger(needed) ? needed : undefined;
};

/**
 * Recovery for the caller-selected budgets that determine one parser limit.
 * A limit owned by one control is typed, with the requirement the parser
 * measured, so the shared refusal owner states whether raising it can help.
 * A product of several controls has no single range. Each control stays in
 * `related.parameters`, and the shared owner writes that control's sentence
 * from the requirement that admits the input while the others stay selected.
 */
const parserLimitRecovery = (
  input: InspectPythonPycInput,
  fields: readonly (keyof PythonPycLimits)[],
  required?: number | bigint,
) => {
  const measured = typeof required === "number" ? required : undefined;
  const [only] = fields;
  if (fields.length === 1 && only !== undefined)
    return {
      retryable: false as const,
      limit: {
        ...pythonPycBudgetLimit(only, input[only]),
        ...(measured === undefined ? {} : { required_value: measured }),
      },
    };
  const sentences = fields.map((field) => {
    const needed = productFieldRequirement(field, fields, input, measured);
    return analysisRefusalRemediation({
      kind: "adjustable_budget",
      operation: OPERATION,
      budget: {
        ...pythonPycBudgetLimit(field, input[field]),
        ...(needed === undefined ? {} : { required_value: needed }),
      },
    });
  });
  return {
    retryable: false as const,
    ...(fields.length > 1 ? { related: { parameters: [...fields] } } : {}),
    ...(sentences.length === 0
      ? {}
      : { remediationAction: sentences.join(" ") }),
  };
};

const failureFor = (
  cause: unknown,
  input: InspectPythonPycInput,
  snapshot?: StableArtifactSnapshot,
) => {
  const facts = artifactFilePrimaryFacts(cause);
  return projectStableArtifactFailure(
    cause,
    classifyProviderFailure(
      facts.cause,
      offlineArtifactFailureDialect(facts, {
        operation: OPERATION,
        providerId: PYTHON_PYC_PROVIDER_IDENTITY.id,
        path: input.path,
        description: "pyc",
        recognise: (failure) => {
          if (!isParseLimit(failure, PYTHON_PYC_FORMAT)) return undefined;
          const { name } = failure.failure.limit;
          return parseLimitConstraint(
            OPERATION,
            name === "max_depth" ? "capacity" : "memory",
            failure,
            parserLimitRecovery(
              input,
              pythonPycLimitControls(name),
              failure.failure.limit.required,
            ),
          );
        },
        fileSize: (failure) =>
          new AnalysisResourceConstraintError(
            OPERATION,
            "file-size",
            failure.message,
            { max_file_bytes: input.max_file_bytes },
            {
              cause: failure,
              ...parserLimitRecovery(input, ["max_file_bytes"]),
            },
          ),
      }),
    ),
    input.path,
    PYTHON_PYC_PROVIDER_IDENTITY.id,
    OPERATION,
    snapshot,
  );
};

/** Portable parser over one bounded, identity-checked regular file. */
export class PythonPycProvider implements PythonPycPort {
  readonly identity = PYTHON_PYC_PROVIDER_IDENTITY;
  readonly #resources = new ArtifactResourceScope();

  close(): Promise<void> {
    return closeArtifactResources(
      () => this.#resources.close(),
      PYTHON_PYC_PROVIDER_IDENTITY,
      OPERATION,
    );
  }

  async inspect(input: InspectPythonPycInput, options?: ExecutionOptions) {
    let snapshot: StableArtifactSnapshot | undefined;
    try {
      snapshot = await this.#resources.run(() =>
        readStableArtifact(
          input.path,
          input.max_file_bytes,
          options?.signal,
          undefined,
          this.#resources,
        ),
      );
      return ok(
        parsePythonPyc(
          snapshot.bytes,
          {
            path: input.path,
            sha256: snapshot.sha256,
            bytes: snapshot.bytes.length,
          },
          input,
        ),
      );
    } catch (cause) {
      return err(failureFor(cause, input, snapshot));
    }
  }
}
