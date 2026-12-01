import { describe, expect, it } from "vitest";
import {
  decodeLzma1Alone,
  LZMA1_UNKNOWN_SIZE,
  lzma1AloneHeader,
  type Lzma1Codec,
} from "./Lzma1.js";

/** A 13-byte LZMA-Alone header (lc=3 lp=0 pb=2) plus a zero lead-in. */
const alone = (): Buffer => {
  const bytes = Buffer.alloc(18);
  bytes[0] = 0x5d;
  bytes.writeUInt32LE(1 << 16, 1);
  bytes.writeBigUInt64LE(4n, 5);
  return bytes;
};

const codecThrowing = (cause: unknown): Lzma1Codec => ({
  decompressFile() {
    throw cause;
  },
});

const decode = (codec: Lzma1Codec) =>
  decodeLzma1Alone(codec, alone(), lzma1AloneHeader(1 << 16, 4n), {
    outputLimit: 16,
  });

describe("LZMA1 verdicts versus host faults", () => {
  it.each(["Error in data stream", "Incorrect stream properties"])(
    "reports the codec's own verdict %j as malformed",
    (verdict) => {
      expect(decode(codecThrowing(verdict))).toEqual({
        ok: false,
        kind: "malformed",
        message: `${verdict}.`,
      });
    },
  );

  it.each([
    new RangeError("Array buffer allocation failed"),
    new TypeError("codec defect"),
    "an unrecognized string",
  ])(
    "leaves a host fault (%s) to its host instead of calling it malformed",
    (fault) => {
      expect(() => decode(codecThrowing(fault))).toThrow(
        fault instanceof Error ? fault : undefined,
      );
    },
  );
});

const headerBytes = (size: bigint): Buffer => {
  const bytes = Buffer.alloc(18);
  bytes[0] = 0x5d;
  bytes.writeUInt32LE(1 << 16, 1);
  bytes.writeBigUInt64LE(size, 5);
  return bytes;
};

const writing = (count: number): Lzma1Codec => ({
  decompressFile(_input, output) {
    for (let index = 0; index < count; index += 1) output.writeByte(0);
  },
});

describe("LZMA output-limit requirements", () => {
  it("does not report the first byte past an unknown-size bound as the requirement", () => {
    const header = lzma1AloneHeader(1 << 16, LZMA1_UNKNOWN_SIZE);
    const refuseAt = (outputLimit: number) =>
      decodeLzma1Alone(writing(40), headerBytes(LZMA1_UNKNOWN_SIZE), header, {
        outputLimit,
      });
    const first = refuseAt(16);
    expect(first).toMatchObject({
      ok: false,
      kind: "output-limit",
      message: "Decompressed output exceeds the 16 byte budget.",
      limit: { maximum: 16 },
    });
    if (first.ok) return;
    expect(first.limit).not.toHaveProperty("required");
    const second = refuseAt(17);
    expect(second).toMatchObject({
      ok: false,
      kind: "output-limit",
      limit: { maximum: 17 },
    });
    if (second.ok) return;
    expect(second.limit).not.toHaveProperty("required");
  });

  it("reports a declared size that is already larger than the output limit", () => {
    const header = lzma1AloneHeader(1 << 16, 40n);
    const result = decodeLzma1Alone(writing(0), headerBytes(40n), header, {
      outputLimit: 16,
    });
    expect(result).toEqual({
      ok: false,
      kind: "output-limit",
      message: "Declared LZMA output exceeds 16 bytes.",
      limit: { maximum: 16, required: 40n },
    });
  });
});
