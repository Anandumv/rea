import { decodeStrictUtf8 } from "../domain/strictUtf8.js";

import { z } from "zod";

import {
  ArtifactReaderFailure,
  AnalysisCleanupLeaseGroup,
  type AnalysisCleanupLease,
  type ArtifactResourceScope,
  withArtifactCleanupFailure,
  artifactOperationReason,
  artifactReaderTargetFailure,
} from "../resources/index.js";
import { summaryParentEvidenceId } from "./EvidenceSummaryParent.js";
import {
  resolveEvidenceInput,
  resolveEvidenceRequest,
  type EvidenceLookup,
} from "./EvidenceInputResolver.js";
import { authenticateEvidenceBundleValue } from "./EvidenceBundleFiles.js";
import {
  evidenceFileEnvelopeKind,
  snapshotWrongEvidenceKind,
} from "./EvidenceFileEnvelope.js";
import { publishWebScripts } from "./PublishWebScripts.js";
import { selectScriptCapture } from "../domain/webScriptCaptureAdapters.js";
import {
  AnalysisAccessDeniedError,
  AnalysisInputError,
  AnalysisOutputError,
  cancelledBy,
  carriedReason,
} from "../domain/analysisErrorCore.js";
import { AnalysisError } from "../domain/analysisErrorBase.js";
import { analysisErrorWithCancellation } from "../domain/analysisErrorCancellation.js";
import { WindowsChangeTimeConfigurationError } from "../config/windowsChangeTimeSettle.js";
import { ConfigurationError } from "../domain/configurationErrors.js";
import { createEvidence, type Evidence } from "../domain/evidence.js";
import { readEvidence } from "../domain/evidenceValidation.js";
import { retainedEvidenceReferenceSchema } from "../domain/evidenceReference.js";
import type { EvidenceInputPath } from "../domain/evidenceInputContract.js";
import { analysisErrorWithCleanupFailure } from "../domain/analysisErrorCleanup.js";
import { analysisInputErrorFromIssues } from "../domain/inputIssueProjection.js";
import { ProviderAdapterError } from "../domain/providerAdapterError.js";
import { ProviderCleanupError } from "../domain/providerCleanupError.js";
import { err, ok, type Result } from "../domain/result.js";
import { safeParseJson } from "../domain/safeJson.js";
import { exportWebScriptsInputSchema } from "../domain/webScriptExport.js";
import { WebScriptExportError } from "../domain/webScriptExportError.js";
import type { ExecutionOptions } from "../ports/AnalysisProvider.js";
import { WEB_SCRIPT_EXPORT_PROVIDER as PROVIDER } from "../domain/investigationProviders.js";
import {
  readRegularFile,
  RegularFileReadFailure,
  retryRegularFileCleanup,
} from "../process/RegularFileRead.js";
import {
  NonRegularFileReadError,
  RegularFileChangedError,
  RegularFileOperationCancelled,
} from "../filesystem/RegularFile.js";
import {
  RegularFileCleanupFailure,
  regularFileCancellation,
} from "../filesystem/OwnedRegularFile.js";
import { errorMessage } from "../kernel/errorMessage.js";
import { isRecord } from "../kernel/isRecord.js";
import { sha256Hex } from "../kernel/sha256Hex.js";

const OPERATION = "export_web_scripts";
const CAPTURE_PRODUCERS = [
  "inspect_web_page",
  "capture_browser_scenario",
] as const;

type SelectedCapture = ReturnType<typeof selectScriptCapture>;

interface CaptureRead {
  readonly bytes: Buffer;
  readonly cleanup?: {
    readonly reason: string;
    readonly incomplete: boolean;
    readonly cause: unknown;
    readonly lease?: AnalysisCleanupLease;
  };
}

interface PreparedCapture {
  readonly capturePath: string;
  readonly sha256: string;
  readonly loaded: SelectedCapture;
}

/** Export one capture through the shared CLI/MCP application workflow. */
export const exportWebScripts = async (
  rawInput: unknown,
  resources: ArtifactResourceScope,
  options: ExecutionOptions = {},
  lookup?: EvidenceLookup,
): Promise<Result<Evidence, AnalysisError>> => {
  const resolved = resolveEvidenceRequest(
    OPERATION,
    rawInput,
    exportWebScriptsInputSchema,
    lookup,
    {
      ...(options.signal === undefined ? {} : { signal: options.signal }),
      readEvidence: (input, path) => admitCapturedEvidence(input, path, lookup),
    },
  );
  if (!resolved.ok) return resolved;
  const input = resolved.value.input;
  const selection = exclusiveCapture(input);
  if (!selection.ok) return selection;
  const publication = {
    capture_path: selection.value.capturePath,
    output_directory: input.output_directory,
  };
  try {
    if (options.signal?.aborted)
      return err(cancelledBy(OPERATION, options.signal));
    const prepared = await prepareSelectedCapture(
      input.capture,
      selection.value.capturePath,
      input.evidence_id,
      resources,
      options.signal,
      lookup,
    );
    if (!prepared.ok) return prepared;
    const loaded = prepared.value.loaded;
    if (options.signal?.aborted)
      return err(cancelledBy(OPERATION, options.signal));
    const result = await publishWebScripts(
      {
        capture_path: prepared.value.capturePath,
        output_directory: input.output_directory,
      },
      loaded,
      prepared.value.sha256,
      {
        resources,
        ...(options.signal === undefined ? {} : { signal: options.signal }),
      },
    );
    if (options.signal?.aborted === true)
      return err(
        cancelledBy(OPERATION, options.signal, {
          partialObservation: { kind: "web-script-export", result },
        }),
      );
    return ok(
      createEvidence(
        {
          path: prepared.value.capturePath,
          sha256: prepared.value.sha256,
          format: "file",
        },
        PROVIDER,
        {
          predicateType: "rea.web-script-export",
          operation: OPERATION,
          parameters: {
            capture_path: prepared.value.capturePath,
            output_directory: input.output_directory,
          },
          result,
          rawResult: null,
          confidence: "derived",
          authority: "historical-reference",
          limitations: result.limitations,
          locations: [{ kind: "artifact-path", path: result.manifest.path }],
          evidenceLinks:
            loaded.sourceEvidenceId === null ? [] : [loaded.sourceEvidenceId],
        },
      ),
    );
  } catch (cause: unknown) {
    return err(mapExportFailure(cause, publication));
  }
};

const prepareCapture = async (
  path: string,
  evidenceId: string | undefined,
  resources: ArtifactResourceScope,
  signal: AbortSignal | undefined,
  lookup: EvidenceLookup | undefined,
): Promise<Result<PreparedCapture, AnalysisError>> => {
  const read = await resources.run(() => readCapture(path, resources, signal));
  if (!read.ok) return read;
  const cleanup = read.value.cleanup;
  const loaded = parseCapture(
    read.value.bytes,
    path,
    evidenceId,
    lookup,
    cleanup === undefined || cleanup.incomplete
      ? undefined
      : { cause: cleanup.cause },
  );
  if (!loaded.ok)
    return err(
      cleanup?.incomplete === true
        ? incompleteCaptureCleanup(loaded.error, path, cleanup)
        : loaded.error,
    );
  if (cleanup !== undefined) {
    const primary = new WebScriptExportError(
      "io",
      path,
      `Capture handle close failed: ${cleanup.reason}`,
      { cause: cleanup.cause },
    );
    return err(
      cleanup.incomplete
        ? incompleteCaptureCleanup(primary, path, cleanup)
        : primary,
    );
  }
  return ok({
    capturePath: path,
    sha256: sha256Hex(read.value.bytes),
    loaded: loaded.value,
  });
};

const mapExportFailure = (
  cause: unknown,
  input: {
    readonly capture_path: string;
    readonly output_directory: string;
  },
): AnalysisError => {
  if (cause instanceof AnalysisError) return cause;
  if (cause instanceof ArtifactReaderFailure) {
    const primary =
      cause.cancellation !== undefined
        ? cancelledBy(OPERATION, carriedReason(cause.cancellation.reason), {
            partialObservation: cause.partialObservation,
          })
        : (artifactReaderTargetFailure(OPERATION, input.capture_path, cause) ??
          new WebScriptExportError(
            artifactOperationReason(cause),
            input.output_directory,
            cause.message,
            { cause, partialObservation: cause.partialObservation },
          ));
    return withArtifactCleanupFailure(cause, primary, PROVIDER.id, OPERATION);
  }
  if (cause instanceof z.ZodError)
    return new AnalysisOutputError(OPERATION, cause.message, { cause });
  if (
    cause instanceof Error &&
    "code" in cause &&
    typeof cause.code === "string"
  )
    return new WebScriptExportError(
      "io",
      `${input.capture_path} → ${input.output_directory}`,
      cause.message,
      { cause },
    );
  return new ProviderAdapterError(PROVIDER.id, OPERATION, {
    cause,
    diagnostics: {
      capture_path: input.capture_path,
      output_directory: input.output_directory,
      error_name: cause instanceof Error ? cause.name : "UnknownError",
      error_message:
        cause instanceof Error
          ? cause.message
          : typeof cause === "string"
            ? cause
            : "Unknown script export failure",
    },
  });
};

/**
 * Read the caller-selected capture. A missing, non-file or unreadable
 * selection is a caller or host-permission failure, not an export failure.
 */
const readCapture = async (
  path: string,
  resources: ArtifactResourceScope,
  signal: AbortSignal | undefined,
): Promise<Result<CaptureRead, AnalysisError>> => {
  try {
    return ok({
      bytes: await readRegularFile(path, {
        signal,
        cancellationFailure: (reason) =>
          new RegularFileOperationCancelled(reason),
      }),
    });
  } catch (cause: unknown) {
    if (cause instanceof RegularFileCleanupFailure) {
      const retry = await retryRegularFileCleanup(cause, resources, signal);
      const cleanup = {
        reason: retry.cleanup?.reason ?? errorMessage(cause.cleanupCause),
        incomplete: retry.cleanup !== undefined,
        cause: cause.cleanupCause,
        ...(retry.cleanupLease === undefined
          ? {}
          : { lease: retry.cleanupLease }),
      };
      if (cause.outcome.kind === "completed") {
        const cancellation =
          regularFileCancellation(cause) ??
          (signal?.aborted === true ? { reason: signal.reason } : undefined);
        if (cancellation !== undefined) {
          const primary = cancelledBy(
            OPERATION,
            carriedReason(cancellation.reason),
          );
          return err(
            retry.cleanup === undefined
              ? primary
              : incompleteCaptureCleanup(primary, path, cleanup),
          );
        }
        return ok({ bytes: cause.outcome.value as Buffer, cleanup });
      }
      const primary = captureReadErrorWithCancellation(
        captureReadFailure(
          path,
          cause,
          retry.cleanup === undefined
            ? { cause: cause.cleanupCause }
            : undefined,
        ),
        signal,
      );
      return err(
        retry.cleanup === undefined
          ? primary
          : incompleteCaptureCleanup(primary, path, cleanup),
      );
    }
    return err(
      captureReadErrorWithCancellation(captureReadFailure(path, cause), signal),
    );
  }
};

const captureReadErrorWithCancellation = (
  error: AnalysisError,
  signal: AbortSignal | undefined,
): AnalysisError =>
  signal?.aborted === true
    ? analysisErrorWithCancellation(error, cancelledBy(OPERATION, signal))
    : error;

const captureReadFailure = (
  path: string,
  failure: unknown,
  closeFailure?: { readonly cause: unknown },
): AnalysisError => {
  const cancellation = regularFileCancellation(failure);
  if (cancellation !== undefined)
    return cancelledBy(OPERATION, carriedReason(cancellation.reason));
  const primary =
    failure instanceof RegularFileCleanupFailure &&
    failure.outcome.kind === "failed"
      ? (failure.operationFailure ?? failure.outcome.cause)
      : failure;
  const cause =
    primary instanceof RegularFileReadFailure
      ? primary.operationCause
      : primary;
  const causeWithClose =
    closeFailure === undefined
      ? cause
      : new AggregateError(
          [cause, closeFailure.cause],
          "Capture read and file-handle close both failed",
          { cause },
        );
  if (cause instanceof WindowsChangeTimeConfigurationError) {
    if (closeFailure === undefined) return cause;
    return new ConfigurationError(cause.message, {
      cause: causeWithClose,
      settings: cause.settings,
      ...(cause.remediationAction === undefined
        ? {}
        : { remediationAction: cause.remediationAction }),
    });
  }
  const code =
    cause instanceof Error && "code" in cause ? String(cause.code) : "";
  if (code === "EACCES" || code === "EPERM")
    return new AnalysisAccessDeniedError(OPERATION, path, code, {
      cause: causeWithClose,
    });
  if (
    cause instanceof NonRegularFileReadError ||
    cause instanceof RegularFileChangedError ||
    code === "ENOENT" ||
    code === "ENOTDIR" ||
    code === "EISDIR" ||
    code === "ENXIO"
  )
    return new AnalysisInputError(OPERATION, { cause: causeWithClose }, [
      {
        path: ["capture_path"],
        reason: "invalid_value",
        message:
          cause instanceof NonRegularFileReadError && code !== "EISDIR"
            ? cause.message
            : code === "EISDIR"
              ? `Selected capture is a directory, not a file: ${path}`
              : `Selected capture could not be read (${code}): ${path}`,
      },
    ]);
  if (code !== "")
    return new WebScriptExportError("io", path, errorMessage(cause), {
      cause: causeWithClose,
    });
  return new ProviderAdapterError(PROVIDER.id, OPERATION, {
    cause: causeWithClose,
    diagnostics: {
      capture_path: path,
      error_name: cause instanceof Error ? cause.name : "UnknownError",
      error_message: errorMessage(cause),
    },
  });
};

const incompleteCaptureCleanup = (
  primary: AnalysisError,
  path: string,
  cleanup: NonNullable<CaptureRead["cleanup"]>,
): AnalysisError => {
  const error = analysisErrorWithCleanupFailure(
    primary,
    new ProviderCleanupError(
      PROVIDER.id,
      [path],
      { reason: cleanup.reason },
      { cause: cleanup.cause, operation: OPERATION },
    ),
    OPERATION,
  );
  if (cleanup.lease !== undefined)
    new AnalysisCleanupLeaseGroup(error, [cleanup.lease]);
  return error;
};

const parseCapture = (
  bytes: Buffer,
  path: string,
  evidenceId: string | undefined,
  lookup: EvidenceLookup | undefined,
  closeFailure?: { readonly cause: unknown },
): Result<SelectedCapture, AnalysisError> => {
  let value: unknown;
  try {
    const text = decodeStrictUtf8(bytes, "preserve");
    const json = safeParseJson(text);
    if (!json.ok) throw new TypeError(json.error);
    value = json.value;
  } catch (cause: unknown) {
    const reported =
      cause instanceof Error
        ? cause
        : new TypeError("Capture is not valid UTF-8 JSON evidence.");
    return err(
      new AnalysisInputError(
        OPERATION,
        {
          cause:
            closeFailure === undefined
              ? reported
              : new AggregateError(
                  [reported, closeFailure.cause],
                  "Capture parse and file-handle close both failed",
                  { cause: reported },
                ),
        },
        [
          {
            path: ["capture_path"],
            reason: "invalid_format",
            message: reported.message,
          },
        ],
      ),
    );
  }
  return admitCaptureDocument(value, path, evidenceId, lookup);
};

const prepareSelectedCapture = async (
  capture: Evidence | undefined,
  capturePath: string,
  evidenceId: string | undefined,
  resources: ArtifactResourceScope,
  signal: AbortSignal | undefined,
  lookup: EvidenceLookup | undefined,
): Promise<Result<PreparedCapture, AnalysisError>> => {
  if (capture === undefined)
    return prepareCapture(capturePath, evidenceId, resources, signal, lookup);
  const loaded = scriptsFromEvidence(capture, ["capture"]);
  if (!loaded.ok) return loaded;
  return ok({
    capturePath: capture.evidence_id,
    sha256: capture.evidence_id.slice("ev_".length),
    loaded: loaded.value,
  });
};

const exclusiveCapture = (input: {
  readonly capture?: Evidence | undefined;
  readonly capture_path?: string | undefined;
  readonly evidence_id?: string | undefined;
}): Result<{ readonly capturePath: string }, AnalysisError> => {
  if (input.capture !== undefined && input.capture_path !== undefined)
    return err(
      captureKindError(
        ["capture"],
        "Provide capture_path or capture, not both.",
      ),
    );
  if (input.capture === undefined && input.capture_path === undefined)
    return err(
      captureKindError(
        ["capture_path"],
        "Provide capture_path or a retained capture reference in capture.",
      ),
    );
  if (input.evidence_id !== undefined && input.capture_path === undefined)
    return err(
      captureKindError(
        ["evidence_id"],
        "evidence_id selects a record from capture_path.",
      ),
    );
  const capturePath = input.capture_path ?? input.capture?.evidence_id;
  if (capturePath === undefined)
    return err(
      captureKindError(
        ["capture_path"],
        "Provide capture_path or a retained capture reference in capture.",
      ),
    );
  return ok({ capturePath });
};

/** Authenticate one resolved Evidence input and follow a summary to its parent. */
const admitCapturedEvidence = (
  input: unknown,
  path: EvidenceInputPath,
  lookup: EvidenceLookup | undefined,
): Result<Evidence, AnalysisError> => {
  const record = readEvidence(input);
  if (!record.ok) return record;
  return completeCaptureEvidence(record.value, lookup, path);
};

const completeCaptureEvidence = (
  evidence: Evidence,
  lookup: EvidenceLookup | undefined,
  path: EvidenceInputPath,
): Result<Evidence, AnalysisError> => {
  for (const producer of CAPTURE_PRODUCERS) {
    const parentId = summaryParentEvidenceId(evidence, producer);
    if (parentId === undefined) continue;
    const parent = resolveEvidenceInput(
      { kind: "retained-evidence", evidence_id: parentId },
      lookup,
    );
    if (!parent.ok) return parent;
    const authenticated = readEvidence(parent.value);
    if (!authenticated.ok) return authenticated;
    if (authenticated.value.operation !== producer)
      return err(
        captureKindError(
          path,
          `Summary ${evidence.evidence_id} names ${parentId}, which is ${authenticated.value.operation} Evidence, not ${producer}.`,
        ),
      );
    return ok(authenticated.value);
  }
  if (evidence.operation === "inspect_analysis_view")
    return err(
      captureKindError(
        path,
        "Select retained inspect_web_page or capture_browser_scenario Evidence, or the summary of one of those captures.",
      ),
    );
  if (
    evidence.operation !== "inspect_web_page" &&
    evidence.operation !== "capture_browser_scenario"
  )
    return err(
      captureKindError(
        path,
        `Select inspect_web_page or capture_browser_scenario Evidence; received ${evidence.operation}.`,
      ),
    );
  return ok(evidence);
};

const admitCaptureDocument = (
  value: unknown,
  path: string,
  evidenceId: string | undefined,
  lookup: EvidenceLookup | undefined,
): Result<SelectedCapture, AnalysisError> => {
  const kind = evidenceFileEnvelopeKind(value);
  if (kind === "analysis-snapshot")
    return err(snapshotWrongEvidenceKind(path, OPERATION, "record-or-bundle"));
  if (kind === "evidence-bundle") {
    const bundle = authenticateEvidenceBundleValue(value, path, {
      operation: OPERATION,
      immutable: true,
    });
    if (!bundle.ok) return bundle;
    const selected = selectBundleRecord(bundle.value.records, path, evidenceId);
    if (!selected.ok) return selected;
    const admitted = completeCaptureEvidence(
      selected.value,
      (id) =>
        bundle.value.records.find((record) => record.evidence_id === id) ??
        lookup?.(id),
      ["capture_path"],
    );
    return admitted.ok
      ? scriptsFromEvidence(admitted.value, ["capture_path"])
      : admitted;
  }
  if (evidenceId !== undefined)
    return err(
      captureKindError(
        ["evidence_id"],
        "evidence_id selects a record from an Evidence bundle.",
      ),
    );
  if (isRecord(value) && value.kind === "retained-evidence") {
    const reference = retainedEvidenceReferenceSchema.safeParse(value);
    if (!reference.success)
      return err(
        analysisInputErrorFromIssues(
          OPERATION,
          reference.error.issues.map((issue) => ({
            ...issue,
            path: ["capture_path", ...issue.path],
          })),
          value,
          { cause: reference.error },
        ),
      );
    const found = resolveEvidenceInput(reference.data, lookup);
    if (!found.ok) return found;
    const record = readEvidence(found.value);
    if (!record.ok) return record;
    const admitted = completeCaptureEvidence(record.value, lookup, [
      "capture_path",
    ]);
    return admitted.ok
      ? scriptsFromEvidence(admitted.value, ["capture_path"])
      : admitted;
  }
  if (
    isRecord(value) &&
    ("evidence_id" in value || "normalized_result" in value)
  ) {
    const record = readEvidence(value);
    if (!record.ok) return record;
    const admitted = completeCaptureEvidence(record.value, lookup, [
      "capture_path",
    ]);
    return admitted.ok
      ? scriptsFromEvidence(admitted.value, ["capture_path"])
      : admitted;
  }
  return scriptsFromEvidence(undefined, ["capture_path"], value);
};

const selectBundleRecord = (
  records: readonly Evidence[],
  path: string,
  evidenceId: string | undefined,
): Result<Evidence, AnalysisError> => {
  if (evidenceId !== undefined) {
    const selected = records.find(
      (record) => record.evidence_id === evidenceId,
    );
    return selected === undefined
      ? err(
          captureKindError(
            ["evidence_id"],
            `Evidence bundle ${path} holds no record ${evidenceId}.`,
          ),
        )
      : ok(selected);
  }
  const only = records[0];
  if (only === undefined)
    return err(
      captureKindError(
        ["capture_path"],
        `Evidence bundle ${path} holds no records.`,
      ),
    );
  if (records.length > 1)
    return err(
      captureKindError(
        ["evidence_id"],
        `Evidence bundle ${path} holds ${String(records.length)} records; set evidence_id to the complete capture or to a summary's parent_evidence_id.`,
      ),
    );
  return ok(only);
};

const scriptsFromEvidence = (
  evidence: Evidence | undefined,
  path: EvidenceInputPath,
  document?: unknown,
): Result<SelectedCapture, AnalysisError> => {
  try {
    const selected = selectScriptCapture(
      evidence === undefined ? document : evidence.normalized_result,
    );
    return ok(
      evidence === undefined
        ? selected
        : { ...selected, sourceEvidenceId: evidence.evidence_id },
    );
  } catch (cause: unknown) {
    return err(
      captureKindError(
        path,
        cause instanceof Error
          ? cause.message
          : "Capture is not inspect_web_page or capture_browser_scenario.",
        cause,
      ),
    );
  }
};

const captureKindError = (
  path: EvidenceInputPath,
  message: string,
  cause?: unknown,
): AnalysisInputError =>
  new AnalysisInputError(
    OPERATION,
    {
      userMessage: message,
      ...(cause === undefined ? {} : { cause }),
    },
    [{ path: [...path], reason: "invalid_value", message }],
  );
