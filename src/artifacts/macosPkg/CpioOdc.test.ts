import { expect, it } from "vitest";

import { buildCpioOdc } from "./MacosPkg.fixture.js";
import { parseCpioOdcPrefix } from "./CpioOdc.js";

const archive = buildCpioOdc([
  { name: "a", mode: 0o100644, data: Buffer.from("a") },
  { name: "b", mode: 0o100644, data: Buffer.from("b") },
  { name: "c", mode: 0o100644, data: Buffer.from("c") },
]);

const memberLimit = (maximum: number) => {
  const parsed = parseCpioOdcPrefix(archive, maximum, maximum);
  expect(parsed.failure).not.toBeNull();
  const failure = parsed.failure?.failure;
  expect(failure).toMatchObject({
    kind: "limit",
    limit: { name: "macos_pkg_cpio_members", maximum },
  });
  if (failure?.kind !== "limit") throw new Error("expected a member limit");
  expect(failure.limit).not.toHaveProperty("required");
  expect(failure.detail).toContain("does not declare a member total");
  return failure.limit;
};

it("does not report the stopping cpio member count as a requirement", () => {
  const first = memberLimit(1);
  // One past the stop still leaves a later member unread.
  const second = memberLimit(first.maximum + 1);
  expect(second).toEqual({ name: "macos_pkg_cpio_members", maximum: 2 });
});
