import { managedModuleRow } from "./managedModuleIdentity.js";
import { z } from "zod";

import { evidenceSchema, type Evidence } from "../evidence.js";
import { evidenceInputSchema } from "../evidenceReference.js";
import type { EvidenceRequestFrameInput } from "../evidenceInputContract.js";
import {
  cliMetadataGuidSchema,
  managedMetadataTokenSchema,
  managedMetadataStatusSchema,
  managedMemberInspectionSchema,
  type ManagedMemberInspection,
} from "./managedArtifact.js";
import { digestCanonicalValue } from "../canonicalDigest.js";
import { digestSchema, prefixedDigestSchema } from "../digests.js";
import { readManagedInspectionEvidence } from "./managedInspectionEvidence.js";
import { AnalysisInputError } from "../analysisErrorCore.js";
import { EvidenceIntegrityError } from "../evidenceErrors.js";
import { err, ok, type Result } from "../result.js";
import { nonEmptyTextSchema } from "../textSchemas.js";
import { sha256Hex } from "../../kernel/sha256Hex.js";

const evidenceIdSchema = prefixedDigestSchema("ev");

const decompilerSchema = z.strictObject({
  name: nonEmptyTextSchema,
  version: nonEmptyTextSchema.nullable().default(null),
  family: z.enum(["ilspy", "dnspy", "dnlib", "mono-cecil", "other"]),
  executable_sha256: digestSchema.nullable().default(null),
  options: z.array(z.string()).default([]),
});

const managedReconstructionMethodInputSchema = z.strictObject({
  token: managedMetadataTokenSchema,
  signature_sha256: digestSchema,
  normalized_il_sha256: digestSchema.nullable(),
  reconstruction: z.strictObject({
    kind: z.enum(["decompiled-csharp", "decompiled-il", "semantic-pseudocode"]),
    language: z.enum(["csharp", "il", "pseudocode"]),
    text: nonEmptyTextSchema,
    text_sha256: digestSchema.optional(),
    source_path: nonEmptyTextSchema.nullable().optional(),
    start_line: z.int().min(1).nullable().optional(),
    end_line: z.int().min(1).nullable().optional(),
  }),
});

type ManagedReconstructionMethodInput = z.infer<
  typeof managedReconstructionMethodInputSchema
>;

const managedReconstructionImportRequestShape = {
  decompiler: decompilerSchema,
  methods: z.array(managedReconstructionMethodInputSchema).min(1),
  notes: z.array(nonEmptyTextSchema).default([]),
};

const reconstructionInput = <Source extends z.ZodType>(source: Source) =>
  z.strictObject({
    ...managedReconstructionImportRequestShape,
    static_members: source,
  });

/** Complete semantic reconstruction input with its original source record. */
export const managedReconstructionImportInputSchema =
  reconstructionInput(evidenceSchema);

/** Public reconstruction request accepts records inline or by exact retained identity. */
export const managedReconstructionImportRequestSchema =
  reconstructionInput(evidenceInputSchema);

const importedMethodSchema = z.strictObject({
  token: managedMetadataTokenSchema,
  declaring_type: z.string().nullable(),
  name: z.string(),
  signature_sha256: digestSchema,
  normalized_il_sha256: digestSchema.nullable(),
  body_sha256: digestSchema.nullable(),
  il_size: z.int().min(0),
  reconstruction: z.strictObject({
    kind: z.enum(["decompiled-csharp", "decompiled-il", "semantic-pseudocode"]),
    language: z.enum(["csharp", "il", "pseudocode"]),
    text: nonEmptyTextSchema,
    text_sha256: digestSchema,
    text_length: z.int().min(1),
    line_count: z.int().min(1),
    source_path: nonEmptyTextSchema.nullable(),
    start_line: z.int().min(1).nullable(),
    end_line: z.int().min(1).nullable(),
  }),
  validation: z.strictObject({
    matched_static_member: z.literal(true),
    exact_build_required: z.literal(true),
    canonical_observation: z.literal(false),
    confidence_floor: z.literal("inference"),
  }),
});

export const managedReconstructionImportResultSchema = z.strictObject({
  reconstruction_id: prefixedDigestSchema("mre"),
  phase: z.literal("reconstruction-import"),
  executed: z.literal(false),
  static_observation: z.strictObject({
    evidence_id: evidenceIdSchema,
    artifact_sha256: digestSchema,
    artifact_path: z.string().min(1),
    byte_length: z.int().min(0),
    module_name: z.string().nullable(),
    mvid: cliMetadataGuidSchema.nullable(),
    metadata_status: managedMetadataStatusSchema,
  }),
  decompiler: decompilerSchema.extend({
    options_sha256: digestSchema,
  }),
  summary: z.strictObject({
    imported_methods: z.int().min(1),
    decompiled_csharp_methods: z.int().min(0),
    decompiled_il_methods: z.int().min(0),
    pseudocode_methods: z.int().min(0),
    total_text_bytes: z.int().min(1),
  }),
  methods: z.array(importedMethodSchema).min(1),
  notes: z.array(nonEmptyTextSchema),
  evidence_links: z.array(evidenceIdSchema).length(1),
  limitations: z.array(nonEmptyTextSchema),
});

export type ManagedReconstructionImportInput = z.infer<
  typeof managedReconstructionImportInputSchema
>;
export type ManagedReconstructionImportRequest =
  EvidenceRequestFrameInput<ManagedReconstructionImportInput>;
export type ManagedReconstructionImportResult = z.infer<
  typeof managedReconstructionImportResultSchema
>;

type Member = ManagedMemberInspection["methods"][number];
type ImportedMethod = ManagedReconstructionImportResult["methods"][number];
type StaticObservation =
  ManagedReconstructionImportResult["static_observation"];

const countLines = (text: string): number =>
  text.length === 0 ? 0 : text.split(/\r\n|\r|\n/u).length;

const RECONSTRUCTION_LANGUAGE = {
  "decompiled-csharp": "csharp",
  "decompiled-il": "il",
  "semantic-pseudocode": "pseudocode",
} as const satisfies Record<
  ManagedReconstructionMethodInput["reconstruction"]["kind"],
  ManagedReconstructionMethodInput["reconstruction"]["language"]
>;

const reconstructionInputIssue = (
  path: readonly (string | number)[],
  message: string,
): AnalysisInputError =>
  new AnalysisInputError("import_managed_reconstruction", {}, [
    { path, reason: "invalid_value", message },
  ]);

/** Kind, language, and line range agree before a method is admitted. */
const reconstructionShapeIssue = (
  index: number,
  candidate: ManagedReconstructionMethodInput,
): AnalysisInputError | undefined => {
  const {
    kind,
    language,
    start_line: start,
    end_line: end,
  } = candidate.reconstruction;
  const expected = RECONSTRUCTION_LANGUAGE[kind];
  if (language !== expected)
    return reconstructionInputIssue(
      ["methods", index, "reconstruction", "language"],
      `Reconstruction kind ${kind} requires language ${expected}, but language is ${language}`,
    );
  if (start != null && end != null && start > end)
    return reconstructionInputIssue(
      ["methods", index, "reconstruction", "end_line"],
      `Reconstruction end_line ${String(end)} is before start_line ${String(start)}`,
    );
  return undefined;
};

const lockKey = (candidate: ManagedReconstructionMethodInput): string =>
  `${candidate.token}\u0000${candidate.signature_sha256}\u0000${candidate.normalized_il_sha256 ?? ""}`;

const duplicateLockIssue = (
  previous: { readonly index: number; readonly text: string },
  index: number,
  candidate: ManagedReconstructionMethodInput,
): AnalysisInputError => {
  const text =
    previous.text === candidate.reconstruction.text
      ? "duplicate lock"
      : "duplicate lock with different reconstruction text";
  return reconstructionInputIssue(
    ["methods", index],
    `Reconstruction methods[${String(index)}] conflicts with methods[${String(previous.index)}]: ${text} on token ${candidate.token}, signature_sha256, and normalized_il_sha256`,
  );
};

/**
 * The first lock field that disagrees with the static member, or the member
 * when token, signature, and normalized IL all agree.
 */
const resolveObservedMethod = (
  members: ManagedMemberInspection,
  candidate: ManagedReconstructionMethodInput,
  index: number,
): Result<Member, AnalysisInputError> => {
  const sameToken = members.methods.filter(
    (item) => item.token === candidate.token,
  );
  if (sameToken.length === 0)
    return err(
      reconstructionInputIssue(
        ["methods", index, "token"],
        `Reconstruction method lock field token does not match a static managed member observation`,
      ),
    );
  const sameSignature = sameToken.filter(
    (item) => item.signature.raw_sha256 === candidate.signature_sha256,
  );
  if (sameSignature.length === 0)
    return err(
      reconstructionInputIssue(
        ["methods", index, "signature_sha256"],
        `Reconstruction method lock field signature_sha256 does not match static member ${candidate.token}`,
      ),
    );
  const observed = sameSignature.find(
    (item) =>
      item.body.status === "present" &&
      item.body.normalized_il_sha256 !== null &&
      candidate.normalized_il_sha256 !== null &&
      item.body.normalized_il_sha256 === candidate.normalized_il_sha256,
  );
  if (observed !== undefined) return ok(observed);
  const body = sameSignature[0]?.body;
  const detail =
    body === undefined ||
    body.status !== "present" ||
    body.normalized_il_sha256 === null
      ? `the observed body is ${body?.status ?? "absent"} and has no normalized IL hash`
      : candidate.normalized_il_sha256 === null
        ? "the import supplies no normalized IL hash"
        : "the hash differs from the observed body";
  return err(
    reconstructionInputIssue(
      ["methods", index, "normalized_il_sha256"],
      `Reconstruction method lock field normalized_il_sha256 does not match static member ${candidate.token}: ${detail}`,
    ),
  );
};

const buildImportedMethod = (
  observed: Member,
  candidate: ManagedReconstructionMethodInput,
  textSha256: string,
): ImportedMethod => ({
  token: observed.token,
  declaring_type: observed.declaring_type,
  name: observed.name,
  signature_sha256: observed.signature.raw_sha256,
  normalized_il_sha256: observed.body.normalized_il_sha256,
  body_sha256: observed.body.il_sha256,
  il_size: observed.body.il_size,
  reconstruction: {
    kind: candidate.reconstruction.kind,
    language: candidate.reconstruction.language,
    text: candidate.reconstruction.text,
    text_sha256: textSha256,
    text_length: candidate.reconstruction.text.length,
    line_count: countLines(candidate.reconstruction.text),
    source_path: candidate.reconstruction.source_path ?? null,
    start_line: candidate.reconstruction.start_line ?? null,
    end_line: candidate.reconstruction.end_line ?? null,
  },
  validation: {
    matched_static_member: true as const,
    exact_build_required: true as const,
    canonical_observation: false as const,
    confidence_floor: "inference" as const,
  },
});

const buildReconstructionSummary = (
  methods: readonly ImportedMethod[],
): ManagedReconstructionImportResult["summary"] => ({
  imported_methods: methods.length,
  decompiled_csharp_methods: methods.filter(
    ({ reconstruction }) => reconstruction.kind === "decompiled-csharp",
  ).length,
  decompiled_il_methods: methods.filter(
    ({ reconstruction }) => reconstruction.kind === "decompiled-il",
  ).length,
  pseudocode_methods: methods.filter(
    ({ reconstruction }) => reconstruction.kind === "semantic-pseudocode",
  ).length,
  total_text_bytes: methods.reduce(
    (total, { reconstruction }) =>
      total + Buffer.byteLength(reconstruction.text, "utf8"),
    0,
  ),
});

const buildStaticObservation = (
  staticEvidence: Evidence,
  members: ManagedMemberInspection,
): StaticObservation => {
  const module = managedModuleRow(members);
  return {
    evidence_id: staticEvidence.evidence_id,
    artifact_sha256: members.artifact.sha256,
    artifact_path: members.artifact.path,
    byte_length: members.artifact.byte_length,
    module_name: module?.name ?? null,
    mvid: module?.mvid ?? null,
    metadata_status: members.metadata.status,
  };
};

const buildDecompilerRecord = (
  decompiler: ManagedReconstructionImportInput["decompiler"],
): ManagedReconstructionImportResult["decompiler"] => ({
  ...decompiler,
  options_sha256: digestCanonicalValue(
    decompiler.options,
    "Managed reconstruction",
  ),
});

const RECONSTRUCTION_LIMITATIONS = [
  "Decompiler output is imported as reconstruction evidence and analyst inference; metadata and IL observations remain canonical.",
  "This operation did not execute, load, reflect over, debug, instrument, patch, or decompile the target artifact.",
  "The imported reconstruction is valid only for the exact artifact SHA-256, MVID, method signature, and normalized IL shape recorded here.",
  "Obfuscated names, decompiler variables, and control-flow restructuring are not treated as proof without separate validation.",
];

const buildReconstructionWithoutId = (
  input: ManagedReconstructionImportRequest,
  staticEvidence: Evidence,
  members: ManagedMemberInspection,
  methods: readonly ImportedMethod[],
): Omit<ManagedReconstructionImportResult, "reconstruction_id"> => ({
  phase: "reconstruction-import" as const,
  executed: false as const,
  static_observation: buildStaticObservation(staticEvidence, members),
  decompiler: buildDecompilerRecord(input.decompiler),
  summary: buildReconstructionSummary(methods),
  methods: [...methods],
  notes: input.notes,
  evidence_links: [staticEvidence.evidence_id],
  limitations: RECONSTRUCTION_LIMITATIONS,
});

export interface ResolvedManagedReconstructionImport {
  readonly request: ManagedReconstructionImportRequest;
  readonly staticEvidence: Evidence;
  readonly members: ManagedMemberInspection;
  readonly methods: readonly ImportedMethod[];
}

/** Parse the managed member facts once, then validate every caller lock at its request path. */
export const resolveManagedReconstructionImport = (
  input: ManagedReconstructionImportRequest,
): Result<
  ResolvedManagedReconstructionImport,
  AnalysisInputError | EvidenceIntegrityError
> => {
  const source = readManagedInspectionEvidence(
    input.static_members,
    "inspect_managed_members",
    managedMemberInspectionSchema,
    { operation: "import_managed_reconstruction", path: ["static_members"] },
  );
  if (!source.ok) return source;

  const methods: ImportedMethod[] = [];
  const admittedLocks = new Map<
    string,
    { readonly index: number; readonly text: string }
  >();
  for (const [index, candidate] of input.methods.entries()) {
    const shape = reconstructionShapeIssue(index, candidate);
    if (shape !== undefined) return err(shape);
    const observed = resolveObservedMethod(
      source.value.result,
      candidate,
      index,
    );
    if (!observed.ok) return observed;
    const previous = admittedLocks.get(lockKey(candidate));
    if (previous !== undefined)
      return err(duplicateLockIssue(previous, index, candidate));
    const textSha256 = sha256Hex(candidate.reconstruction.text);
    if (
      candidate.reconstruction.text_sha256 !== undefined &&
      candidate.reconstruction.text_sha256 !== textSha256
    ) {
      const message = `Reconstruction text hash mismatch for ${candidate.token}`;
      return err(
        new AnalysisInputError("import_managed_reconstruction", {}, [
          {
            path: ["methods", index, "reconstruction", "text_sha256"],
            reason: "invalid_value",
            message,
          },
        ]),
      );
    }
    admittedLocks.set(lockKey(candidate), {
      index,
      text: candidate.reconstruction.text,
    });
    methods.push(buildImportedMethod(observed.value, candidate, textSha256));
  }
  return ok({
    request: input,
    staticEvidence: source.value.evidence,
    members: source.value.result,
    methods,
  });
};

/** Build the import solely from facts authenticated and validated by the resolver. */
export const executeManagedReconstructionImport = (
  resolved: ResolvedManagedReconstructionImport,
): ManagedReconstructionImportResult => {
  const withoutId = buildReconstructionWithoutId(
    resolved.request,
    resolved.staticEvidence,
    resolved.members,
    resolved.methods,
  );
  return managedReconstructionImportResultSchema.parse({
    ...withoutId,
    reconstruction_id: `mre_${digestCanonicalValue(
      withoutId,
      "Managed reconstruction",
    )}`,
  });
};
