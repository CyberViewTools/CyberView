// CyberView clock (Cloudflare Worker cron trigger on the "cyberview" Worker, wrangler.toml [triggers]; owner 2026-12-06:
// "needs to be 30 mins at least, our goal is 15").
// GitHub runs scheduled workflows late or not at all under load: collect.yml is scheduled every 15 minutes but GitHub fired
// it only every 6 to 8 hours (5-6 Dec 2026). Cloudflare's cron triggers fire on time, so every 15 minutes this asks GitHub
// to run the no-AI collection (collect.yml); it commits new leads and starts the deploy, so the site moves every ~15 minutes.
// Needs the Worker secret GH_DISPATCH_TOKEN (a fine-grained GitHub token, repository CyberViewTools/CyberView only,
// permission Actions: Read and write), which .github/workflows/cams-worker.yml copies from the repository secret of that
// name. Without it the clock does nothing. Nothing about visitors is involved: this runs on a timer, not on a request.
export const REPO = "CyberViewTools/CyberView";
export const WORKFLOWS = ["collect.yml"];

/** Pure: the GitHub API request that starts one workflow on main. */
export function dispatchRequest(workflow, token) {
  return {
    url: `https://api.github.com/repos/${REPO}/actions/workflows/${workflow}/dispatches`,
    init: {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        accept: "application/vnd.github+json",
        "x-github-api-version": "2022-11-28",
        "user-agent": "cyberview-clock",
        "content-type": "application/json",
      },
      body: JSON.stringify({ ref: "main" }),
    },
  };
}

/** Starts each workflow; answers one line per workflow ("collect.yml ok" / "collect.yml 401"), or a note when unset. */
export async function tick(env, fetchImpl = fetch) {
  const token = env && env.GH_DISPATCH_TOKEN;
  if (!token) return ["clock: GH_DISPATCH_TOKEN not set"];
  const out = [];
  for (const wf of WORKFLOWS) {
    const { url, init } = dispatchRequest(wf, token);
    try { const r = await fetchImpl(url, init); out.push(`${wf} ${r.status === 204 ? "ok" : r.status}`); }
    catch { out.push(`${wf} network`); }
  }
  return out;
}

export default {
  scheduled(_event, env, ctx) { ctx.waitUntil(tick(env)); },
};
