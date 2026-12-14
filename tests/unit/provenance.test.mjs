// 160 of 984 reviewed events (7 days to 2026-12-01) were named in no writer's run log: the researcher wrote the event and
// ended before its log. finish.mjs records them so the accuracy report can say which job wrote them.
import { test } from "node:test";
import assert from "node:assert/strict";
import { unloggedAdded, unloggedLog } from "../../scripts/lib/provenance.mjs";

test("new events no run log of this run lists are the unlogged ones", () => {
  const files = ["?? events/2026-11/acme-breach-2026-11.json", "?? events/2026-11/beta-outage-2026-11.json", " M events/2026-11/old-2026-11.json"];
  const logs = [{ job: "sweep-r1", added: ["acme-breach-2026-11"] }, { job: "sweep-r2", added: [{ id: "x-2026-11" }], updated: ["old-2026-11"] }];
  assert.deepEqual(unloggedAdded(files, logs), ["beta-outage-2026-11"]);
  assert.deepEqual(unloggedAdded(files, [{ added: [{ event: "beta-outage-2026-11" }, "acme-breach-2026-11"] }]), []);
  assert.deepEqual(unloggedAdded([], logs), []);
});
test("the record names the job and its researcher role, never a model it does not know", () => {
  const l = unloggedLog("backlog", ["beta-outage-2026-11"], "2026-12-01T02:10:00Z");
  assert.deepEqual([l.job, l.worker_role, l.worker_model, l.added, l.finished_at], ["backlog-unlogged", "researcher", "unknown", ["beta-outage-2026-11"], "2026-12-01T02:10:00Z"]);
  assert.match(l.notes, /no run log/);
});
