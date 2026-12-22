"""Write the made-up company of seed.py as the sample of the project page.

Run:  python -m app.sample > ../docs/assets/demo-data.js

The scores in it are the ones this code gives, and the page counts its dates from today.
"""
from __future__ import annotations
import contextlib
import datetime as dt
import io
import json
import os

os.environ["DATABASE_URL"] = "sqlite://"

from . import models, seed  # noqa: E402
from .config import get_settings  # noqa: E402
from .database import SessionLocal  # noqa: E402

HEAD = """// A made-up company for the project page. Written by backend/app/sample.py, so do not edit the lists by hand.
// It answers like the API, and what a visitor changes is gone when the page closes.
"""
BODY = """
window.DEMO = (function () {
  const DAY = 864e5, now = Date.now();
  const WAITING = ['open', 'triaged', 'in_progress'];
  const findings = SAMPLE.findings.map((f) => {
    const a = SAMPLE.assets[f.asset], v = SAMPLE.vulnerabilities[f.vulnerability];
    return { id: f.id, title: v.title, cve_id: v.cve_id, severity: v.severity, cvss_score: v.cvss_score, asset_name: a.name, status: f.status, risk_score: f.risk_score,
      assigned_to: f.assigned_to, first: now - f.seen * DAY, due: now + (SAMPLE.days[v.severity] - f.seen) * DAY, closed: f.closed === null ? null : now - f.closed * DAY };
  });
  const isLate = (f) => WAITING.includes(f.status) && f.due < now;
  const order = (a, b) => b.risk_score - a.risk_score || b.cvss_score - a.cvss_score || a.first - b.first || a.id - b.id;
  const row = (f) => ({ ...f, first_seen: new Date(f.first).toISOString(), due_date: new Date(f.due).toISOString(), overdue: isLate(f) });

  return {
    assets: () => SAMPLE.assets.slice().sort((a, b) => b.criticality - a.criticality || a.name.localeCompare(b.name)),
    findings: () => findings.slice().sort(order).map(row),
    setStatus(id, status) {
      const f = findings.find((x) => x.id === id);
      f.status = status;
      f.closed = WAITING.includes(status) ? null : now;
    },
    overview() {
      const open = findings.filter((f) => WAITING.includes(f.status)).sort(order), closed = findings.filter((f) => f.closed !== null);
      const by = { Critical: 0, High: 0, Medium: 0, Low: 0, Info: 0 };
      open.forEach((f) => { by[f.severity] += 1; });
      return {
        totals: { assets: SAMPLE.assets.length, open_findings: open.length, overdue: open.filter(isLate).length,
          mttr_days: closed.length ? Math.round(closed.reduce((sum, f) => sum + (f.closed - f.first) / DAY, 0) / closed.length * 10) / 10 : null },
        by_severity: by,
        top_risks: open.slice(0, 10).map((f) => ({ risk_score: f.risk_score, title: f.title, cve: f.cve_id, severity: f.severity, cvss_score: f.cvss_score, asset: f.asset_name, first_seen: new Date(f.first).toISOString(), status: f.status, overdue: isLate(f) })),
      };
    },
  };
})();
"""


def sample() -> dict:
    with contextlib.redirect_stdout(io.StringIO()):
        seed.run()
    db = SessionLocal()
    now = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)
    ago = lambda when: None if when is None else round((now - when.replace(tzinfo=None)).total_seconds() / 86400)
    assets, vulns = db.query(models.Asset).all(), db.query(models.Vulnerability).all()
    at = {a.id: i for i, a in enumerate(assets)}
    vt = {v.id: i for i, v in enumerate(vulns)}
    return {
        "days": get_settings().SLA_DAYS,
        "assets": [{k: getattr(a, k) for k in ("name", "ip_address", "asset_type", "environment", "business_unit", "criticality", "internet_facing")} for a in assets],
        "vulnerabilities": [{k: getattr(v, k) for k in ("title", "cve_id", "cvss_score", "severity")} for v in vulns],
        "findings": [{"id": f.id, "asset": at[f.asset_id], "vulnerability": vt[f.vulnerability_id], "status": f.status.value, "risk_score": f.risk_score,
                      "assigned_to": f.assigned_to, "seen": ago(f.first_seen), "closed": ago(f.resolved_at)} for f in db.query(models.Finding).all()],
    }


def script(data: dict) -> str:
    lines = [f"  days: {json.dumps(data['days'])},"]
    for name in ("assets", "vulnerabilities", "findings"):
        lines += [f"  {name}: ["] + [f"    {json.dumps(x, ensure_ascii=False)}," for x in data[name]] + ["  ],"]
    return HEAD + "const SAMPLE = {\n" + "\n".join(lines) + "\n};\n" + BODY


if __name__ == "__main__":
    print(script(sample()), end="")
