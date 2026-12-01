import { Uint8ArrayWriter, type Entry, type FileEntry } from "@zip.js/zip.js";

import { Budget } from "../domain/budget.js";

export const zipMemberSize = (value: number | undefined): number | null =>
  typeof value === "number" && Number.isSafeInteger(value) && value >= 0
    ? value
    : null;

export const isZipFileEntry = (entry: Entry): entry is FileEntry =>
  !entry.directory && "getData" in entry;

/**
 * Refuse expansion past the selected budget before buffering more output.
 * `ceiling` is the largest value the caller can select for this budget.
 */
class BoundedUint8ArrayWriter extends Uint8ArrayWriter {
  readonly #budget: Budget;

  constructor(
    maximum: number,
    private readonly exceeded: (required?: number) => Error,
    private readonly ceiling: number,
  ) {
    super();
    this.#budget = new Budget(maximum);
  }

  override async init(size?: number): Promise<void> {
    // The decoder announces the whole output size before the first chunk.
    if (size !== undefined && size > this.#budget.maximum)
      throw this.exceeded(size);
    await super.init?.(size);
  }

  override async writeUint8Array(array: Uint8Array): Promise<void> {
    const observed = this.#budget.used + array.length;
    this.#budget.charge(array.length, () =>
      // The unread tail can still be larger. The sum is a requirement only
      // when the bytes already seen cannot fit under the control maximum.
      this.exceeded(observed > this.ceiling ? observed : undefined),
    );
    await super.writeUint8Array(array);
  }
}

/**
 * Bound the declared and emitted bytes of one buffered member.
 * A size the member declares is the requirement. A chunk that crosses the
 * selected budget is only a lower bound, reported when it exceeds `ceiling`.
 */
export const readBoundedZipMember = (
  entry: FileEntry,
  signal: AbortSignal | undefined,
  maximum: number,
  exceeded: (required?: number) => Error,
  ceiling: number,
): Promise<Uint8Array> => {
  const declared = zipMemberSize(entry.uncompressedSize);
  if (declared !== null && declared > maximum) throw exceeded(declared);
  return entry.getData(
    new BoundedUint8ArrayWriter(maximum, exceeded, ceiling),
    {
      checkSignature: true,
      ...(signal === undefined ? {} : { signal }),
    },
  );
};
