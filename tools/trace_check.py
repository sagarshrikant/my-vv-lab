"""Traceability gate: every requirement needs at least one test."""
import re
import sys
from pathlib import Path

import yaml  # needs: pip install pyyaml

# PART 1: read the requirement IDs from the YAML file
reqs = yaml.safe_load(Path("requirements/requirements.yaml").read_text())
required = {r["id"] for r in reqs}

# PART 2: find every  @pytest.mark.req("REQ-...")  in the test files
covered = set()
for test_file in Path("tests").glob("test_*.py"):
    covered |= set(re.findall(r'mark\.req\("([^"]+)"\)', test_file.read_text()))

# PART 3: compare the two sets
uncovered = sorted(required - covered)   # requirements without any test
unknown = sorted(covered - required)     # tests pointing to a missing requirement

print(f"{len(required)} requirements, {len(covered & required)} covered")
for r in uncovered:
    print(f"  NO TEST FOR: {r}")
for r in unknown:
    print(f"  UNKNOWN REQUIREMENT IN TEST: {r}")

# PART 4: exit code 1 = gate fails (CI would turn red)
sys.exit(1 if uncovered or unknown else 0)