import sqlite3
import tomllib

import pytest

from redmesh_vulndb import build, diff

from .conftest import FIXTURE_CACHE, PLAIN_ROOT

# RM-283 batch 1: the RM-166 product exposures (RM-283 Phase 0 log).
BATCH_1 = {
  "EXP-odoo-db-manager-open", "EXP-odoo-db-list-open", "EXP-odoo-direct-port-open",
  "EXP-wordpress-debug-log", "EXP-wordpress-author-enum", "EXP-laravel_ignition-debug-trace",
  "EXP-roundcube-installer-exposed", "EXP-cockpit-login-os-leak",
  "EXP-jupyter_server-status-noauth", "EXP-jupyter_server-kernels-noauth", "EXP-streamlit-host-config",
  "EXP-seaweedfs-list-buckets-anon", "EXP-seaweedfs-master-status", "EXP-mailpit-info-noauth",
  "EXP-nginx-alias-traversal", "EXP-any-backup-file",
}

GOOD = {"product": "odoo", "title": "Odoo thing", "severity": "HIGH", "severity_reason": "because", "cwe": "CWE-306",
        "remediation": "Fix it.", "refs": ["https://www.odoo.com/documentation/"], "reporter": "rm166.odoo"}
KEYS = {"odoo", "laravel_ignition"}


def test_exposure_table_ships_the_source_rows(db):
  assert [c[1] for c in db.execute("PRAGMA table_info(exposure)")] == ["id", "product", "title", "severity", "cwe", "remediation"]
  assert {r[0] for r in db.execute("SELECT id FROM exposure")} == BATCH_1  # row equality: gate_exposure


NO_CWE = {k: v for k, v in GOOD.items() if k != "cwe"}


@pytest.mark.parametrize("eid, row, problem", [
  ("EXP-odoo-thing", GOOD, None),
  ("EXP-any-thing", {**NO_CWE, "product": "any"}, None),    # product-neutral, CWE optional
  ("EXP-odoo-thing", {**GOOD, "product": "laravel_ignition"}, "id prefix"),  # a key of the overlay only is a known product
  ("EXP-odoo-Bad_Slug", GOOD, "id prefix"),
  ("EXP-odoo-thing", {**GOOD, "product": "nope"}, "product"),
  ("EXP-odoo-thing", {**GOOD, "product": ["odoo"]}, "product"),  # wrong type: a message, never an exception
  ("EXP-odoo-thing", {**GOOD, "title": ""}, "title"),
  ("EXP-odoo-thing", {**GOOD, "title": "}"}, "title"),       # no letter or digit
  ("EXP-odoo-thing", {**GOOD, "title": "Odoo {version}"}, "title"),
  ("EXP-odoo-thing", {**GOOD, "severity": "SEVERE"}, "severity"),
  ("EXP-odoo-thing", {**GOOD, "severity": ["HIGH"]}, "severity"),
  ("EXP-odoo-thing", {**GOOD, "severity_reason": ""}, "severity_reason"),
  ("EXP-odoo-thing", {**GOOD, "cwe": "306"}, "cwe"),
  ("EXP-odoo-thing", {**GOOD, "cwe": 306}, "cwe"),
  ("EXP-odoo-thing", {**GOOD, "remediation": ""}, "remediation"),
  ("EXP-odoo-thing", {**GOOD, "refs": []}, "refs"),
  ("EXP-odoo-thing", {**GOOD, "refs": "https://www.odoo.com/"}, "refs"),
  ("EXP-odoo-thing", {**GOOD, "refs": ["http://www.odoo.com/"]}, "refs"),
  ("EXP-odoo-thing", {**GOOD, "refs": ["https://"]}, "refs"),  # no host
  ("EXP-odoo-thing", {**GOOD, "refs": ["https://[x"]}, "refs"),  # urlparse raises on it
  ("EXP-odoo-thing", {**GOOD, "reporter": ""}, "reporter"),
  ("EXP-odoo-thing", {**GOOD, "path": "/web/database/manager"}, "unknown key"),  # a row cannot carry a request, path or payload
  ("EXP-odoo-thing", "a string, not a table", "not a table"),
])
def test_exposure_gate_checks_each_rule(eid, row, problem):
  probs = build.exposure_problems({eid: row}, KEYS)
  if problem is None:
    assert probs == []
  else:
    assert len(probs) == 1 and problem in probs[0], probs


def test_exposure_gate_reports_a_wrong_type_without_raising(built, root_copy):
  with (root_copy / "exposure.toml").open("a") as f:
    f.write('\n["EXP-odoo-bad"]\nproduct = ["odoo"]\ntitle = "Bad"\nseverity = "HIGH"\nseverity_reason = "r"\nremediation = "x"\n'
            'refs = ["https://www.odoo.com/"]\nreporter = "r"\n')
  res = diff.gate_exposure(diff.connect(built[0]), root_copy)
  assert res["ok"] is False and any("EXP-odoo-bad: product" in d for d in res["detail"]), res


def test_duplicate_exposure_id_does_not_load(root_copy):
  text = (root_copy / "exposure.toml").read_text()
  first = text[text.index('["EXP-'):].split("\n\n")[0]
  (root_copy / "exposure.toml").write_text(text + "\n" + first + "\n")
  with pytest.raises(tomllib.TOMLDecodeError):
    build.load_config(root_copy)


def test_build_refuses_a_bad_exposure_row(root_copy, tmp_path):
  with (root_copy / "exposure.toml").open("a") as f:
    f.write('\n["EXP-odoo-bad"]\nproduct = "odoo"\ntitle = "Bad"\nseverity = "HIGH"\nremediation = "x"\nrefs = ["https://x.example/"]\nreporter = "r"\n')
  with pytest.raises(ValueError, match="severity_reason"):
    build.build(FIXTURE_CACHE, tmp_path / "v.sqlite", root=root_copy, log=lambda *_: None)


def test_exposure_gate_fails_when_the_table_differs_from_the_source(built, tmp_path):
  assert diff.gate_exposure(diff.connect(built[0]), PLAIN_ROOT)["ok"] is True
  bad = tmp_path / "bad.sqlite"
  sqlite3.connect(built[0]).execute("VACUUM INTO ?", (str(bad),))
  con = sqlite3.connect(bad)
  con.execute("UPDATE exposure SET title='Changed' WHERE id='EXP-any-backup-file'")
  con.commit()
  con.close()
  res = diff.gate_exposure(diff.connect(bad), PLAIN_ROOT)
  assert res["ok"] is False and res["detail"] == ["table differs from exposure.toml: EXP-any-backup-file"]
