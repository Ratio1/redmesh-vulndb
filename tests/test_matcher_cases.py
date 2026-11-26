import json
from pathlib import Path

from redmesh_vulndb.versions import MATCHER_REV, _matches_constraint, norm_cpanel, validate_constraint

GOLDEN = Path(__file__).parent / "golden"


def test_matcher_cases_from_edge_node():
  """38 cases come from edge-node 6bd9d71; the 16 RM-282 cases (7 cPanel) are builder-authored.

  The cPanel cases pass only through `norm_cpanel`; edge-node has a verbatim copy since RM-282 Phase 2.
  """
  data = json.loads((GOLDEN / "matcher_cases.json").read_text())
  assert data["source_commit"] == "6bd9d71" and MATCHER_REV == "edge-node@6bd9d71"
  assert len(data["cases"]) == 54
  for c in data["cases"]:
    assert _matches_constraint(norm_cpanel(c["version"], c["product"]), c["constraint"], c["product"]) == c["expected"], c["why"]


def test_cpanel_cases_fail_without_the_normalisation():
  """The cPanel negative cases in the parent form (11.N, N >= 52) give the other answer on the raw banner."""
  cases = [c for c in json.loads((GOLDEN / "matcher_cases.json").read_text())["cases"] if c["product"] == "cpanel"]
  parent = [c for c in cases if norm_cpanel(c["version"], "cpanel") != c["version"]]
  assert sum(_matches_constraint(c["version"], c["constraint"], "cpanel") != c["expected"] for c in parent) >= 2
  assert norm_cpanel("cPanel 11.110.0.5", "cpanel") == "cPanel 110.0.5" and norm_cpanel("11.110.0.5", "apache") == "11.110.0.5"


def test_validate_constraint():
  assert validate_constraint(">=2.4.49,<2.4.51", "apache")
  assert validate_constraint("==9.18.24-S1", "bind")
  assert not validate_constraint(">=3.0,<2.0")  # inverted
  assert not validate_constraint("<abc")
  assert not validate_constraint("1.2.3")
  assert not validate_constraint("<")
