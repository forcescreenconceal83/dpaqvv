import { dimensions, options, type FindingsPage, type OrgFinding, type Dimension } from "./findings";
import { SAMPLE_FINDINGS, SAMPLE_REPOSITORIES } from "./mockData";

export function sampleFindings(params: URLSearchParams, suppressed: string[] = []): FindingsPage {
  const repositories = SAMPLE_REPOSITORIES;
  const rows: OrgFinding[] = SAMPLE_FINDINGS.map((f) => {
    const r = repositories.find((repo) => repo.scan_id === f.scan_id)!;
    return {
      ...f,
      repo_key: r.key,
      repo_url: r.repo_url,
      repo_name: r.name,
      repo_id: null,
      scanned_at: r.scanned_at,
      scan_id: r.scan_id,
      status: suppressed.includes([f.file_path, f.algorithm, f.line_start].join(":"))
        ? "suppressed"
        : f.is_false_positive
          ? "dismissed"
          : "open",
      tier:
        f.tier2_class === "config"
          ? "tier_2a"
          : f.tier2_class === "cross_boundary" ||
              (f.fix_tier === "tier_2_review" && (f.data_impact === "stored" || f.data_impact === "external"))
            ? "tier_2c"
            : f.fix_tier,
    };
  });
  const facets: FindingsPage["facets"] = { status: {}, severity: {}, tier: {}, repo: {}, wave: {}, algorithm: {} };
  const value = (f: OrgFinding, k: Dimension) =>
    k === "repo" ? f.repo_key : k === "wave" ? String(f.migration_wave) : f[k];
  const q = params.get("q")?.toLowerCase() ?? "";
  const items = rows.filter((f) => {
    if (![f.algorithm, f.file_path].some((s) => s.toLowerCase().includes(q))) return false;
    const misses = dimensions.filter((k) => params.has(k) && !params.getAll(k).includes(value(f, k)));
    for (const k of dimensions)
      if (!misses.length || (misses.length === 1 && misses[0] === k)) {
        const v = value(f, k);
        facets[k][v] = (facets[k][v] ?? 0) + 1;
      }
    return !misses.length;
  });
  const rank = (s: string) => options.severity.findIndex((x) => x === s);
  items.sort((a, b) => {
    switch (params.get("sort")) {
      case "severity":
        return rank(a.severity) - rank(b.severity) || b.risk_score - a.risk_score;
      case "wave":
        return a.migration_wave - b.migration_wave || b.risk_score - a.risk_score;
      case "file":
        return a.file_path.localeCompare(b.file_path);
      case "repo":
        return a.repo_name.localeCompare(b.repo_name);
      case "algorithm":
        return a.algorithm.localeCompare(b.algorithm);
      default:
        return b.risk_score - a.risk_score;
    }
  });
  const limit = Number(params.get("limit") ?? 50),
    offset = Number(params.get("offset") ?? 0);
  return { items: items.slice(offset, offset + limit), total: items.length, limit, offset, facets, repositories };
}
