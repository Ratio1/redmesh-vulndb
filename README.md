# redmesh-vulndb

Builder and data pipeline for the RedMesh vulnerability database.

RedMesh matches service fingerprints (product and version) against known CVEs. This repository
builds that database from public feeds and publishes it for the RedMesh backend in
[edge_node](https://gh.hhj520.top/Ratio1/edge_node) to pin and ship.

## Status

The builder exists (RM-169 Phase 1). It builds the database from a fetch cache, deterministically, and runs
the gates. The weekly gated release workflow and the manifest exist (RM-172 Phase 1, `.github/workflows/build.yml`: build,
publish to an immutable release on `main`, issue on failure). Not yet built: the staleness alarm and the pin-bump pull request
(RM-172, in edge-node), the edge-node reader (RM-169 Phase 2), runtime refresh (RM-171) and CVSS v4 scoring (RM-170).

## Use

```bash
uv sync
uv run redmesh-vulndb fetch --cache CACHE            # NVD yearly + modified, nvd-data-overrides, cvelistV5, KEV, EPSS, Ubuntu OVAL, Debian tracker; sha256 per input
uv run redmesh-vulndb build --offline --cache CACHE --out OUT.sqlite [--baseline OLD.sqlite]   # without --offline: fetch what the cache lacks first
uv run redmesh-vulndb gate OUT.sqlite [--baseline OLD.sqlite]   # integrity, schema, T1-T4, lost-CVE check, size; with --baseline also per-product row delta
uv run redmesh-vulndb manifest --db OUT.sqlite --zst OUT.sqlite.zst --cache CACHE --out manifest.json   # zstd made with the zstd CLI
uv run redmesh-vulndb diff OLD.sqlite NEW.sqlite     # per-product pair delta, KEV changes, severity-band changes
uv run pytest -q                                      # offline, on tests/fixtures; EDGE_NODE_PATH=<edge-node checkout> adds the matcher parity test
```

`build` writes `OUT.sqlite` and `OUT.sqlite.build.json` (build id, `content_hash`, sha256, row counts, build stats,
gate results, diff). The database has no timestamp: the same cache, data files and SQLite version give the same bytes.
`content_hash` is the portable identity: file bytes depend on the SQLite version that wrote them.
`build` without `--offline` fetches only the files the cache lacks (use `fetch --refresh` to replace them). `--root` defaults to
the checkout of the package, else the working directory.

## Layout

- `redmesh_vulndb/`: `fetch.py` (cache and manifest), `nvd.py` (NVD feeds and overrides), `cvelist.py` (CNA ranges, CVSS,
  titles), `cvss4.py` (v4.0 scorer wrapper), `versions.py` (the edge-node matcher, vendored at `3205d18`), `build.py` (rules, deterministic writer,
  `content_hash`), `distro.py` (Ubuntu OVAL and Debian tracker rows), `diff.py` (diff and gates), `manifest.py` (manifest, flags), `cli.py`.
- `product_map.toml`: probe product key to NVD `vendor:product` names and reviewed CNA alias pairs.
- `overlay/curated.json`: the edge-node `CVE_DATABASE` at `3205d18` (374 rows). This repository is its master from now on;
  `scripts/export_overlay.py` was the one-off export.
- `distro_map.toml`: the `distro_fix` table (schema 1.0.1): releases, product to source-package patterns, and golden facts.
- `eol.toml`: oldest supported branch per product (hand-kept, reviewed by pull request).
- `exposure.toml`: the `exposure` table (schema 1.0.2, RM-283): finding definitions that are not CVEs (id, product, title, severity,
  CWE, remediation; the severity reason, references and reporter id stay in the file for the gate). A row holds no request, path or payload.
- `allowlist/lost.tsv`: CVEs allowed to disappear between builds, each with a reason.
- `allowlist/delta.tsv`: products exempt from the per-product row-delta gate for a run with a known large change (`product<TAB>reason`).
- `tests/golden/`: matcher cases, vulhub recall table, the 9 prototype regressions, the product expectations (`product_expect.json`:
  per product key one affected version that must fire and one fixed version that must not). `tests/fixtures/cache/`: the fixture
  feeds (about 300 KB, made by `scripts/make_fixtures.py`).
- The schema is in `docs/resources/redmesh/contracts/vulndb.md` of the RedMesh hub (section Schema).

## Rules in short

- NVD ranges for the mapped products, with the anchore overrides layered on CVEs NVD has not analysed. CNA ranges only for a
  (product, CVE) pair NVD has no row for, reached through exact case-folded vendor/product alias pairs. An NVD or override
  range with no lower bound, or a lower one, takes the lowest floor of the pair's structured CNA rows, open-ended ones
  (`X lessThan *`) included as floors only, never as rows (none if any of them has no floor). A floorless `<=X` or `<X`
  range otherwise takes the pair's lowest NVD exact row when that is a branch start (`X.Y`, `X.Y.0`) and every exact row is
  on X's branch at or below X. Upper bounds never change, and a floor is never raised onto a row the pair has. The curated
  overlay wins per pair. Open-ended ranges give no row. An exact row is kept only for `^\d+(\.\d+)*[a-z]?$` or a BIND `-S`/`-P` form;
  pre-releases and odd suffixes (`sp1`, `gamma`, `7.x-1.0`) are dropped. A rejected CVE that has rows becomes a `REJECTED`
  tombstone. `mysql` is not a letter-release product. `vuln.severity` is the overlay severity, else the band of the display score.
  Display CVSS order: CNA v3, NVD v3, ADP v3, then v4.
  Every v4.0 score is recomputed from its vector (`cvss4.py`, `cvss==3.6`, Red Hat half-up rounding; the feed score is dropped). An
  invalid, out-of-order or over-long vector keeps a NULL score. Build stats: `cvss_v4_recomputed`, `cvss_v4_mismatch` (feed gap over 0.1 or
  another band), `cvss_v4_invalid`; the build fails when invalid rows exceed 5 and 1% of v4 rows. The score is that of the vector as given
  (base, or BT/BE/BTE if the vector carries threat or environmental metrics); the build adds no Threat metric (RM-268 D59). Tests: the
  FIRST macro-vector table exact, plus a regression check against the library's reference vectors (not FIRST-generated).
- Gates (all offline): `PRAGMA integrity_check`, schema check, T1 vulhub recall, the 9 prototype regressions and the product expectations, T2 no row fires
  at its first-fixed bound, T3 a version above the maximum bound gives 0 findings, T4 the matcher cases, the exposure gate (every row has a fixed title, a severity in the enum with a reason, a
  `CWE-<n>` or none, a remediation, an https reference and a reporter id; ids are unique and `EXP-<product>-<slug>`; the product is a
  `product_map.toml` key, an overlay product or `any`; no other key; the table equals the file), lost-CVE diff.

## Distro fixes (`distro_fix`, schema 1.0.1)

Licence: the published database contains Canonical CVE OVAL data and is distributed under CC BY-SA 4.0 (see `THIRD_PARTY_DATA_NOTICES`).

One row per distro release, source package and CVE: `status` is `fixed` (with the full package version in `fixed_version`),
`not_affected` or `open`. Sources: Canonical CVE OVAL (trusty, focal, jammy, noble; `ubuntu_oval`) and the Debian Security Tracker
JSON (bookworm, trixie; `debian_tracker`; bullseye is no longer in the tracker). Only products of `distro_map.toml` and only
CVEs that already have an `affected` row for the product. Ubuntu: a CVE definition that does not list the package is
`not_affected`; no definition means no row; a package listed only in an ESM pocket (Ubuntu Pro: `esm-*/<release>` or `<release>/esm`) is `open`, which assumes a host
without Pro. Debian: `resolved`
at version `0` is `not_affected`. Opt-in, never in a release build (no licence): `fetch --elts` / `build --elts` add the Freexian ELTS tracker JSON (`debian_elts_tracker`) for
buster and bullseye (`[debian_elts]`); a release takes rows from one Debian JSON only, and the golden facts marked `elts = true` apply only then. The `distro_fix` gate (runs whenever `distro_map.toml` exists) fails on a configured
release with no rows (also when the sources are missing from the cache) or a wrong golden fact; the build fails on an OVAL phrase it does not understand. A row says what the distribution did, not what a host runs: the reader compares
the installed package version with `fixed_version`. Without `distro_map.toml` the table is empty and the gate does not run.

## Release workflow

`.github/workflows/build.yml` runs weekly, on every merge to `main` that changes the builder or its data, and on dispatch. `build` fetches the feeds, builds against the baseline (the newest
published, non-prerelease `vulndb-*` release), gates, compresses and writes the manifest. `publish` runs on `main` only, in the
`release` environment: it re-checks the zst sha256 and the gate results, then by release state: published, skip; draft,
re-upload with `--clobber` and publish; absent, draft, upload, publish. A failed or cancelled run opens one `build-failure`
issue; the `build-output` artifact keeps the gate output. Row-delta: a product new in the product map and pairs lost to
tombstones are not counted; `allowlist/delta.tsv` exempts a product with a reason. Everything runs with `uv run --locked`.

Owner settings (not done by an agent): protect `main`, and add a deployment branch rule for `main` to the `release` environment.

## Licence

Code: not chosen yet. Published database: CC BY-SA 4.0, because it contains Canonical CVE OVAL data. Third-party data
notices (CVE, NVD, KEV, EPSS, FIRST CVSS, Anchore overrides, Canonical CVE OVAL, Debian Security Tracker) are in
`THIRD_PARTY_DATA_NOTICES` and ship with every published build.
