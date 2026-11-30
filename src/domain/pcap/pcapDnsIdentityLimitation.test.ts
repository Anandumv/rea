import { expect, it } from "vitest";
import {
  PCAP_PRODUCER_LIMIT_MAXIMA,
  pcapDnsIdentityLimitation,
  pcapProducerLimit,
} from "./pcapAnalysis.js";

const reason = "tshark produced no DNS records";

it("does not ask to raise output_bytes when that budget is already at its maximum", () => {
  const text = pcapDnsIdentityLimitation(
    reason,
    pcapProducerLimit("output_bytes", PCAP_PRODUCER_LIMIT_MAXIMA.output_bytes),
  );
  expect(text).toContain("cannot be raised far enough");
  expect(text).toContain(String(PCAP_PRODUCER_LIMIT_MAXIMA.output_bytes));
  expect(text).not.toMatch(/pass a larger|raise it/iu);
});

it("does not ask to raise output_bytes when the DNS pass needs more than the maximum", () => {
  const needed = PCAP_PRODUCER_LIMIT_MAXIMA.output_bytes + 1;
  const text = pcapDnsIdentityLimitation(
    reason,
    pcapProducerLimit("output_bytes", 1024, needed),
  );
  expect(text).toContain("cannot be raised far enough");
  expect(text).toContain(`the pass needs ${String(needed)} bytes`);
  expect(text).not.toContain("pass a larger");
});

it("names output_bytes when a larger value can still run the DNS pass", () => {
  const text = pcapDnsIdentityLimitation(
    reason,
    pcapProducerLimit("output_bytes", 1024),
  );
  expect(text).toContain("producer_limits.output_bytes is 1024 bytes");
  expect(text).toContain("pass a larger value");
  expect(text).toContain(
    `maximum ${String(PCAP_PRODUCER_LIMIT_MAXIMA.output_bytes)} bytes`,
  );
});
