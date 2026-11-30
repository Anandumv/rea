import { isMachOFormat } from "../binaryTargetTypes.js";
import { getEvidenceInputContract } from "../evidenceInputContract.js";
import { managedNativeVerificationRequestSchema } from "./managedNativeVerificationSchemas.js";

import {
  evidenceFileTarget,
  type Evidence,
  evidenceSubjectDisplay,
} from "../evidence.js";
import { AnalysisInputError } from "../analysisErrorCore.js";
import type { AnalysisError } from "../analysisErrorBase.js";
import { EvidenceIntegrityError } from "../evidenceErrors.js";
import { analysisInputErrorFromIssues } from "../inputIssueProjection.js";
import { readEvidence, readEvidencePayload } from "../evidenceValidation.js";
import { err, ok, type Result } from "../result.js";
import { functionDossierSchema } from "../native/functionDossier.js";
import { inspectMachoSchema } from "../native/nativeInspection.js";
import {
  nativeExportsSchema,
  type ElfExport,
  type NativeExports,
  type PeExport,
} from "../native/nativeExports.js";
import {
  managedNativeBoundaryInspectionSchema,
  type ManagedNativeBoundaryInspection,
} from "./managedArtifact.js";
import { readManagedInspectionEvidence } from "./managedInspectionEvidence.js";
import type { NativeSymbol } from "./managedNativeVerificationSchemas.js";

const OPERATION = "verify_managed_native_boundaries" as const;
const MANAGED_OPERATION = "inspect_managed_native_boundaries" as const;
const SUPPORTED_NATIVE_PRODUCERS = [
  "inspect_native_exports",
  "inspect_macho",
  "analyze_function",
] as const;

/** Why a parsed PE/ELF export row cannot verify as an exact in-image name. */
export type NativeExportQualification =
  | "forwarded"
  | "hidden-version"
  | "version-unknown";

export interface QualifiedNativeExport {
  readonly symbol: NativeSymbol;
  readonly qualification: NativeExportQualification;
}

const requestFrameSchema = getEvidenceInputContract(
  managedNativeVerificationRequestSchema,
).frameSchema;

export interface ManagedNativeVerificationSource {
  readonly managedEvidence: Evidence;
  readonly managed: ManagedNativeBoundaryInspection;
  readonly nativeObservations: readonly ManagedNativeObservationFacts[];
}

/** Module lookup semantics proved by the native subject's format. */
export type ManagedNativePlatform = "pe" | "elf" | "mach-o" | null;

export interface ManagedNativeObservationFacts {
  readonly evidence: Evidence;
  readonly symbols: readonly NativeSymbol[];
  /** Named exports that were read but must not verify as exact name matches. */
  readonly qualifiedExports: readonly QualifiedNativeExport[];
  readonly supported: boolean;
  readonly platform: ManagedNativePlatform;
  /** Set when the operation is not a supported producer; names that operation. */
  readonly unsupportedReason: string | null;
  /** Coverage of an export inventory; function observations are targeted. */
  readonly exportCoverage?: {
    readonly exhaustive: boolean;
    readonly limitations: readonly string[];
  };
}

const inputFailure = (
  path: readonly (string | number)[],
  message: string,
): AnalysisInputError =>
  new AnalysisInputError(OPERATION, { userMessage: message }, [
    { path, reason: "invalid_value", message },
  ]);

const integrityFailure = (message: string): EvidenceIntegrityError =>
  new EvidenceIntegrityError(message, { userMessage: message });

const unsupportedNativeReason = (operation: string): string =>
  `Native Evidence operation ${operation} is not accepted by verify_managed_native_boundaries. Supported producers: ${SUPPORTED_NATIVE_PRODUCERS.join(", ")}.`;

const countedLimitation = (
  count: number,
  singular: string,
  plural: string,
): string | undefined =>
  count === 0
    ? undefined
    : `${String(count)} ${count === 1 ? singular : plural}`;

const nativeExportSymbol = (
  evidence: Evidence,
  name: string,
  address: string | null,
  moduleName: string | null,
  modulePath: string | null,
): NativeSymbol => ({
  evidence_id: evidence.evidence_id,
  operation: evidence.operation,
  name,
  address,
  module_name: moduleName,
  module_path: modulePath,
  source: "native-export",
});

const elfQualification = (
  version: ElfExport["version"],
): NativeExportQualification | null =>
  version === "unknown"
    ? "version-unknown"
    : version !== null && version.hidden
      ? "hidden-version"
      : null;

/** Project one parsed export inventory into exact and non-exact name rows. */
const readNativeExportObservation = (
  evidence: Evidence,
): Result<ManagedNativeObservationFacts, EvidenceIntegrityError> => {
  const payload = readEvidencePayload(
    nativeExportsSchema,
    evidence.normalized_result,
    { within: ["normalized_result"] },
  );
  if (!payload.ok) return payload;
  const inventory = payload.value;
  const subjectSha256 = evidenceFileTarget(evidence)?.sha256;
  if (
    subjectSha256 !== undefined &&
    subjectSha256 !== inventory.artifact.sha256
  )
    return err(
      integrityFailure(
        `Native export Evidence inspect_native_exports (${evidence.evidence_id}) subject SHA-256 ${subjectSha256} does not match normalized artifact SHA-256 ${inventory.artifact.sha256}`,
      ),
    );
  const subjectFormat = evidenceFileTarget(evidence)?.format;
  if (subjectFormat !== undefined && subjectFormat !== inventory.format)
    return err(
      integrityFailure(
        `Native export Evidence inspect_native_exports (${evidence.evidence_id}) subject format ${subjectFormat} does not match export inventory format ${inventory.format}`,
      ),
    );
  const subject = evidenceSubjectDisplay(evidence);
  const modulePath = subject?.local_path ?? inventory.artifact.path;
  const moduleName =
    inventory.format === "pe"
      ? (inventory.export_directory?.dll_name ?? subject?.name ?? null)
      : (subject?.name ?? null);
  const projected = projectNativeExports(
    evidence,
    inventory,
    moduleName,
    modulePath,
  );
  const limitations = [
    ...(inventory.coverage.reason === null ? [] : [inventory.coverage.reason]),
    ...projected.limitations,
  ];
  return ok({
    evidence,
    platform: inventory.format,
    supported: true,
    unsupportedReason: null,
    exportCoverage: {
      exhaustive: inventory.coverage.status === "complete",
      limitations,
    },
    symbols: projected.symbols,
    qualifiedExports: projected.qualifiedExports,
  });
};

const projectNativeExports = (
  evidence: Evidence,
  inventory: NativeExports,
  moduleName: string | null,
  modulePath: string | null,
): {
  readonly symbols: NativeSymbol[];
  readonly qualifiedExports: QualifiedNativeExport[];
  readonly limitations: readonly string[];
} => {
  const symbols: NativeSymbol[] = [];
  const qualifiedExports: QualifiedNativeExport[] = [];
  let forwarded = 0;
  let ordinalOnly = 0;
  let hiddenVersion = 0;
  let unresolvedVersion = 0;
  const admit = (
    name: string,
    address: string | null,
    qualification: NativeExportQualification | null,
  ): void => {
    const symbol = nativeExportSymbol(
      evidence,
      name,
      address,
      moduleName,
      modulePath,
    );
    if (qualification === null) symbols.push(symbol);
    else qualifiedExports.push({ symbol, qualification });
  };
  if (inventory.format === "pe") {
    for (const row of inventory.exports) {
      const projected = projectPeExport(row);
      if (projected.kind === "forwarded") forwarded += 1;
      if (projected.kind === "ordinal-only") ordinalOnly += 1;
      if (projected.row !== null)
        admit(
          projected.row.name,
          projected.row.address,
          projected.row.qualification,
        );
    }
  } else {
    for (const row of inventory.exports) {
      const qualification = elfQualification(row.version);
      if (qualification === "hidden-version") hiddenVersion += 1;
      if (qualification === "version-unknown") unresolvedVersion += 1;
      admit(row.name, row.value, qualification);
    }
  }
  return {
    symbols,
    qualifiedExports,
    limitations: [
      countedLimitation(
        forwarded,
        "forwarded export is not an exact in-image name match",
        "forwarded exports are not exact in-image name matches",
      ),
      countedLimitation(
        ordinalOnly,
        "ordinal-only export has no name to match",
        "ordinal-only exports have no name to match",
      ),
      countedLimitation(
        hiddenVersion,
        "hidden-version export is not the default version a by-name lookup selects",
        "hidden-version exports are not the default version a by-name lookup selects",
      ),
      countedLimitation(
        unresolvedVersion,
        "export whose symbol version is unresolved is not an exact name match",
        "exports whose symbol versions are unresolved are not exact name matches",
      ),
    ].filter((item): item is string => item !== undefined),
  };
};

const projectPeExport = (
  row: PeExport,
): {
  readonly kind: "forwarded" | "ordinal-only" | "exact";
  readonly row: {
    readonly name: string;
    readonly address: string | null;
    readonly qualification: NativeExportQualification | null;
  } | null;
} => {
  if (row.forwarder !== null)
    return {
      kind: "forwarded",
      row:
        row.name === null
          ? null
          : {
              name: row.name,
              address: row.address,
              qualification: "forwarded",
            },
    };
  if (row.name === null) return { kind: "ordinal-only", row: null };
  return {
    kind: "exact",
    row: { name: row.name, address: row.address, qualification: null },
  };
};

const readNativeObservation = (
  raw: unknown,
): Result<
  ManagedNativeVerificationSource["nativeObservations"][number],
  AnalysisInputError | EvidenceIntegrityError
> => {
  const read = readEvidence(raw);
  if (!read.ok) return read;
  const evidence = read.value;
  const format = evidenceFileTarget(evidence)?.format;
  const platform: ManagedNativePlatform = isMachOFormat(format)
    ? "mach-o"
    : format === "pe" || format === "elf"
      ? format
      : null;
  if (evidence.operation === "inspect_macho") {
    const payload = readEvidencePayload(
      inspectMachoSchema,
      evidence.normalized_result,
      { within: ["normalized_result"] },
    );
    if (!payload.ok) return payload;
    return ok({
      evidence,
      platform,
      supported: true,
      exportCoverage: {
        exhaustive: payload.value.exports.exhaustive,
        limitations: payload.value.exports.limitations,
      },
      symbols: payload.value.exports.items.map((symbol) => ({
        evidence_id: evidence.evidence_id,
        operation: evidence.operation,
        name: symbol.name,
        address: symbol.address,
        module_name: evidenceSubjectDisplay(evidence)?.name ?? null,
        module_path: evidenceSubjectDisplay(evidence)?.local_path ?? null,
        source: "macho-export" as const,
      })),
      qualifiedExports: [],
      unsupportedReason: null,
    });
  }
  if (evidence.operation === "analyze_function") {
    const payload = readEvidencePayload(
      functionDossierSchema,
      evidence.normalized_result,
      { within: ["normalized_result"] },
    );
    if (!payload.ok) return payload;
    return ok({
      evidence,
      platform,
      supported: true,
      symbols: [
        {
          evidence_id: evidence.evidence_id,
          operation: evidence.operation,
          name: payload.value.procedure.name,
          address: payload.value.procedure.address,
          module_name: evidenceSubjectDisplay(evidence)?.name ?? null,
          module_path: evidenceSubjectDisplay(evidence)?.local_path ?? null,
          source: "function-dossier" as const,
        },
      ],
      qualifiedExports: [],
      unsupportedReason: null,
    });
  }
  if (evidence.operation === "inspect_native_exports")
    return readNativeExportObservation(evidence);
  return ok({
    evidence,
    platform,
    supported: false,
    symbols: [],
    qualifiedExports: [],
    unsupportedReason: unsupportedNativeReason(evidence.operation),
  });
};

/** Authenticate and parse source Evidence once, retaining it for session recording. */
export const readManagedNativeVerificationSource = (
  rawInput: unknown,
): Result<ManagedNativeVerificationSource, AnalysisError> => {
  const frame = requestFrameSchema.safeParse(rawInput);
  if (!frame.success)
    return err(
      analysisInputErrorFromIssues(OPERATION, frame.error.issues, rawInput, {
        cause: frame.error,
      }),
    );
  const managed = readManagedInspectionEvidence(
    frame.data.managed_boundaries,
    MANAGED_OPERATION,
    managedNativeBoundaryInspectionSchema,
    { operation: OPERATION, path: ["managed_boundaries"] },
  );
  if (!managed.ok) return managed;

  const nativeObservations: ManagedNativeVerificationSource["nativeObservations"][number][] =
    [];
  const ids = new Set([managed.value.evidence.evidence_id]);
  for (const [index, raw] of frame.data.native_observations.entries()) {
    const native = readNativeObservation(raw);
    if (!native.ok) return native;
    const id = native.value.evidence.evidence_id;
    if (ids.has(id))
      return err(
        inputFailure(
          ["native_observations", index],
          id === managed.value.evidence.evidence_id
            ? "Native observation Evidence must be distinct from managed boundary Evidence"
            : "Native observation Evidence IDs must be unique",
        ),
      );
    ids.add(id);
    nativeObservations.push(native.value);
  }
  return ok({
    managedEvidence: managed.value.evidence,
    managed: managed.value.result,
    nativeObservations,
  });
};
