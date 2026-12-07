"""Run the `run:` steps of one job of .github/workflows/ci.yml, in order, on this machine (meant for scripts/ci_runner.sh).

    python3 scripts/ci_steps.py static            # the "Hygiene and Docker build" job
    python3 scripts/ci_steps.py static 6 9        # only steps 6..9 (1-based, counting only the run: steps)

Every step runs even if an earlier one failed (CI would stop; here you want the whole picture). `uses:` steps are skipped (checkout, setup-python
are what ci_runner.sh already does). Prints PASS/FAIL per step and the tail of a failing step's output. Counts steps, never prints secrets."""
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent


def main(argv: list) -> int:
    job = argv[0]
    wf = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = [s for s in wf["jobs"][job]["steps"] if "run" in s]
    lo, hi = (int(argv[1]), int(argv[2])) if len(argv) == 3 else (1, len(steps))
    failed = []
    for i, st in enumerate(steps, 1):
        if not lo <= i <= hi:
            continue
        name = st.get("name", st["run"].splitlines()[0])[:90]
        r = subprocess.run(["bash", "-eo", "pipefail", "-c", st["run"]], capture_output=True, text=True, cwd=ROOT)
        print(f"{'PASS' if r.returncode == 0 else 'FAIL'}  {i:2}. {name}")
        if r.returncode != 0:
            failed.append(i)
            print("      " + "\n      ".join((r.stdout + r.stderr).strip().splitlines()[-12:]))
    print(f"{len([i for i in range(lo, hi + 1)]) - len(failed)} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
