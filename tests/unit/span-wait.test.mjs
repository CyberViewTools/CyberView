import { test } from "node:test";
import assert from "node:assert/strict";
import { spanTail } from "../../scripts/span-wait.mjs";

test("spanTail: ends with the span's own CyberView sweep line, or says the span ended", () => {
  assert.deepEqual(spanTail("a\nCyberView sweep: 3 cycles, 4 new\nlater\n"), ["CyberView sweep: 3 cycles, 4 new"]);
  assert.deepEqual(spanTail(""), ["CyberView sweep: research span ended"]);
  assert.deepEqual(spanTail("HEADLESS UNAVAILABLE: x\n"), ["HEADLESS UNAVAILABLE: x", "CyberView sweep: research span ended"]);
});
