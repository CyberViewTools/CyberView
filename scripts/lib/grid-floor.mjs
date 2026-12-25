// Which single power outages the globe draws. Pure rules, applied at the build (scripts/build.mjs); the page only reads
// the result. Nothing is removed: an outage under the floor is marked `quiet`, stays in the data and in the Grid view's
// list, and is counted where the page says how many smaller ones are not drawn.
//
// A single outage is drawn when any of these holds; incidents and grid signals are always drawn:
//   - at least globe_min_customers customers (1,000);
//   - at least globe_min_share (1%) of the operator's customers, where the source states customers_served;
//   - grid-analysis flags it as unusual for this hour of the week.
// The same dials apply to every source, so a new source needs no tuning. Dials: config/grid.json.

export const FLOOR_DEFAULTS = { globe_min_customers: 1000, globe_min_share: 0.01 };

/** The dials in force: a missing or unusable value falls back to its default. */
export function floorOf(cfg) {
  const n = cfg && cfg.globe_min_customers, s = cfg && cfg.globe_min_share;
  return {
    globe_min_customers: typeof n === "number" && n >= 0 ? n : FLOOR_DEFAULTS.globe_min_customers,
    globe_min_share: typeof s === "number" && s >= 0 && s <= 1 ? s : FLOOR_DEFAULTS.globe_min_share,
  };
}

/** The same match the page uses for its "unusual for this hour of the week" note (site/app.js gridNotes). */
export function isUnusual(item, anomalies) {
  return (anomalies || []).some((a) => a && ((a.id && a.id === item.id)
    || (!a.id && a.source && a.source === item.source && a.region && a.region === item.region)));
}

/** items: the grid context layer; served: source key -> customers served (or nothing). -> { items, quiet } */
export function globeFloor(items, { anomalies = [], served = () => null, cfg = {} } = {}) {
  const { globe_min_customers: min, globe_min_share: share } = floorOf(cfg);
  let quiet = 0;
  const out = (items || []).map((item) => {
    const { quiet: _was, ...x } = item;
    if (x.scope !== "outage" || !Number.isFinite(x.customers) || x.customers >= min) return x;
    const base = served(x.source);
    if (share > 0 && base > 0 && x.customers >= base * share) return x;
    if (isUnusual(x, anomalies)) return x;
    quiet++;
    return { ...x, quiet: true };
  });
  return { items: out, quiet };
}
