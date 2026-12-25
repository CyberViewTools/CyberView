# Grid and camera coverage scout, 2026-12-25

Candidate sources for expanding the Grid layer and World cams, found by reading operators' own pages and open-data portals. Nothing here is connected yet.

| Lane | Candidates | Need a key |
|---|---|---|
| Grid, Canada and United States | 10 | 0 |
| Grid, rest of world | 9 | 2 |
| Cameras, Canada and United States | 17 | 16 |
| Cameras, rest of world | 16 | 5 |

## State
- No data endpoint has been fetched: the build session cannot reach these hosts. Every URL comes from a page or search result the scout read; `confidence` on each entry says which.
- robots.txt and terms are unchecked for most entries.
- Next step: fetch each candidate once from GitHub's network (robots.txt first), save the real replies as fixtures, then write one parser and one unit test per source under the existing contracts (`scripts/grid-sources/README.md`, `config/cams-sources.json`). Add only sources that answer, allow reuse and do not block automated readers.
- Most large utilities not listed here are already recorded as blocked or refused in `config/data-access.json`.
- The cams relay refuses image URLs with query strings (`imgAllowed()`); several candidates need that decided first.
