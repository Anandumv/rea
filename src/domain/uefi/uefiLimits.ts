import type { AnalysisParameterLimit } from "../analysisSettings.js";

/** Budgets for the pure TypeScript UEFI firmware parser; every bound is explicit. */
export const UEFI_FIRMWARE_LIMITS = {
  /** Largest accepted firmware image; Gigabyte AMI images are 16 MiB. */
  inputBytes: 128 * 1024 * 1024,
  /** Prefix bytes inspected for signature-based format admission. */
  scanProbeBytes: 1024 * 1024,
  /** Maximum firmware volumes mapped before coverage turns partial. */
  maxVolumes: 1024,
  defaultMaxVolumes: 512,
  /** Maximum FFS files mapped before coverage turns partial. */
  maxFiles: 100_000,
  defaultMaxFiles: 20_000,
  /** Maximum nested section and sub-volume depth, clamped by caller input. */
  maxDepth: 5,
  defaultMaxDepth: 3,
  /** Maximum total bytes of staged extraction files. */
  maxOutputBytes: 256 * 1024 * 1024,
  defaultMaxOutputBytes: 256 * 1024 * 1024,
  maxOutputFiles: 10_000,
  defaultMaxOutputFiles: 10_000,
  /** Whole-operation deadline for parser and worker runs. */
  timeoutMs: 60_000,
  /** Per-stream decompressed output ceiling for both decoders. */
  lzmaOutputBytes: 64 * 1024 * 1024,
  /** Shared structural record ceiling per inspection or extraction. */
  scanRecords: 100_000,
  /** Limit retained and traversed decoded data across all streams in an operation. */
  decodedBytes: 128 * 1024 * 1024,
  /** Limitation lines retained per scan; coverage still turns partial past it. */
  limitationLines: 512,
  /** Diagnostic text retained inline before truncation. */
  diagnosticBytes: 8 * 1024 * 1024,
} as const;

/** Caller output budgets on `extract_uefi_firmware`, shared by the schema and the limit fact. */
export const UEFI_OUTPUT_BUDGETS = {
  max_output_files: {
    minimum: 1,
    maximum: UEFI_FIRMWARE_LIMITS.maxOutputFiles,
    default_value: UEFI_FIRMWARE_LIMITS.defaultMaxOutputFiles,
    unit: "count",
  },
  max_output_bytes: {
    minimum: 1,
    maximum: UEFI_FIRMWARE_LIMITS.maxOutputBytes,
    default_value: UEFI_FIRMWARE_LIMITS.defaultMaxOutputBytes,
    unit: "bytes",
  },
} as const;
export type UefiOutputBudget = keyof typeof UEFI_OUTPUT_BUDGETS;

/**
 * The output budget that stopped publication. `requiredValue` is the measured
 * file count or byte total, and is recorded only when that complete need is
 * above the effective budget.
 */
export const uefiOutputBudgetLimit = (
  parameter: UefiOutputBudget,
  effectiveValue: number,
  requiredValue: number,
): AnalysisParameterLimit => {
  const bounds = UEFI_OUTPUT_BUDGETS[parameter];
  return {
    control_kind: "parameter",
    parameter,
    effective_value: effectiveValue,
    unit: bounds.unit,
    minimum: bounds.minimum,
    maximum: bounds.maximum,
    default_value: bounds.default_value,
    applies_at: "next_call",
    ...(requiredValue > effectiveValue
      ? { required_value: requiredValue }
      : {}),
  };
};

/** Why extraction is partial when one caller output budget stopped publication. */
export const uefiOutputBudgetLimitation = (
  limit: AnalysisParameterLimit,
): string => {
  const measured =
    limit.required_value === undefined
      ? ""
      : ` The measured need is ${String(limit.required_value)} ${limit.parameter === "max_output_files" ? "files" : "bytes"}.`;
  const withinRange =
    limit.required_value === undefined
      ? limit.effective_value < limit.maximum
      : limit.required_value <= limit.maximum;
  const recovery = withinRange
    ? `Pass a larger ${limit.parameter} on the next extract_uefi_firmware call (range ${String(limit.minimum)}..${String(limit.maximum)}).`
    : `Select a smaller volume, file, or section. ${limit.parameter} admits at most ${String(limit.maximum)}.`;
  return `Extraction is partial because ${limit.parameter} is ${String(limit.effective_value)}.${measured} ${recovery}`;
};
