import { expect, it } from "vitest";

import { DEFAULT_SWF_READER_LIMITS } from "./artifactReaderLimits.js";
import type { SwfReaderLimits } from "./artifactReaderLimits.js";
import { createSwfDecoder } from "./swfMovie.js";

const tag = (code: number, bytes = Buffer.alloc(0)): Buffer => {
  const header = Buffer.alloc(2);
  header.writeUInt16LE((code << 6) | bytes.length);
  return Buffer.concat([header, bytes]);
};

const movie = (tags: readonly Buffer[]): Buffer => {
  const rectAndFrames = Buffer.from([0x36, 0xca, 0x7c, 0xa8, 0x80, 24, 1, 0]);
  const body = Buffer.concat([rectAndFrames, ...tags, tag(0)]);
  const header = Buffer.alloc(8);
  header.write("FWS");
  header[3] = 13;
  header.writeUInt32LE(header.length + body.length, 4);
  return Buffer.concat([header, body]);
};

const binary = (id: number, bytes: Buffer): Buffer => {
  const header = Buffer.alloc(6);
  header.writeUInt16LE(id);
  return tag(87, Buffer.concat([header, bytes]));
};

const finish = (bytes: Buffer, limits: Partial<SwfReaderLimits>) => {
  const decoder = createSwfDecoder(bytes.length, {
    ...DEFAULT_SWF_READER_LIMITS,
    ...limits,
  });
  expect(decoder.ok).toBe(true);
  if (!decoder.ok) throw new Error("SWF admission refused the fixture");
  const written = decoder.value.write(bytes);
  expect(written.ok).toBe(true);
  return decoder.value.finish();
};

it("does not report the stopping SWF tag count as a requirement", () => {
  const bytes = movie([tag(1), tag(2), tag(3)]);
  const first = finish(bytes, { tag_count: 1 });
  expect(first.ok).toBe(false);
  if (first.ok) return;
  expect(first.error.readerLimit).toEqual({
    parameter: "artifact_limits.swf.tag_count",
    effective: 1,
    unit: "count",
  });
  const second = finish(bytes, { tag_count: 2 });
  expect(second.ok).toBe(false);
  if (second.ok) return;
  expect(second.error.readerLimit).toEqual({
    parameter: "artifact_limits.swf.tag_count",
    effective: 2,
    unit: "count",
  });
});

it("does not report the stopping SWF binary-data count as a requirement", () => {
  const bytes = movie([
    binary(1, Buffer.from("A")),
    binary(2, Buffer.from("B")),
    binary(3, Buffer.from("C")),
  ]);
  const first = finish(bytes, { binary_data_count: 1 });
  expect(first.ok).toBe(false);
  if (first.ok) return;
  expect(first.error.readerLimit).toEqual({
    parameter: "artifact_limits.swf.binary_data_count",
    effective: 1,
    unit: "count",
  });
  const second = finish(bytes, { binary_data_count: 2 });
  expect(second.ok).toBe(false);
  if (second.ok) return;
  expect(second.error.readerLimit).not.toHaveProperty("required");
});
