"""Gate the manuscript against the committed evaluation artifacts.

The artifact-to-paper validators that CI runs are also part of the pytest
suite, so a local run catches drift too: `pytest` fails if any number
reported in a manuscript drifts from what the committed result files
support.
"""
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"


def _run(script, *args):
    return subprocess.run(
        [sys.executable, str(SCRIPTS / script), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        cwd=str(ROOT),
    )


@pytest.mark.parametrize("script", ["verify_paper_numbers.py", "verify_numbers.py",
                                    "verify_revision_numbers.py"])
def test_reported_numbers_match_artifacts(script):
    proc = _run(script)
    assert proc.returncode == 0, (
        "%s reported a mismatch between the paper and the artifacts:\n\n%s\n%s"
        % (script, proc.stdout, proc.stderr)
    )


def test_latency_artifact_stays_within_the_published_bound():
    """Appendix D must transcribe the committed artifact, and the in-protocol run
    must stay under 0.5 ms p99 on an idle host.

    Out-of-protocol runs on a loaded host are committed as evidence of spread and
    are expected to exceed that bound, so the validator reports them as warnings.
    """
    proc = _run("verify_paper_numbers.py")
    bound_line = [l for l in proc.stdout.splitlines() if "in-protocol p99 stays below" in l]
    assert bound_line, proc.stdout
    assert bound_line[0].strip().startswith("PASS"), proc.stdout
