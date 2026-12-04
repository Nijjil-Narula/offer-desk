"""Self-check for the network split: the candidate side must not be able to reach the staff app, and vice versa.

    python network_check.py            (static part always; the live part when the stack is running)

STATIC (needs only Docker Compose, no running containers): reads `docker compose config` and checks who sits on which network.
LIVE (needs `docker compose up -d`): from inside the portal container "app" must not even resolve and http://app:5000 must fail;
from inside the app container "portal" must not resolve; and BOTH must still reach Postgres and OpenBao.
Why it matters: the staff app trusts identity headers (X-Forwarded-Email) that only oauth2-proxy may set. If the portal could call the
staff app directly it could forge them."""
from __future__ import annotations

import json
import subprocess
import sys

PASSED = FAILED = SKIPPED = 0


def check(name: str, ok: bool, detail: str = "") -> None:
    global PASSED, FAILED
    if ok:
        PASSED += 1
        print(f"  PASS  {name}")
    else:
        FAILED += 1
        print(f"  FAIL  {name}" + (f"   <-  {detail}" if detail else ""))


def skip(name: str, why: str) -> None:
    global SKIPPED
    SKIPPED += 1
    print(f"  SKIP  {name}  ({why})")


STAFF_NETS = {"staff_data", "staff_edge"}
CAND_NETS = {"cand_data", "cand_edge"}
SHARED_OK = {"postgres", "vault"}            # the only services allowed on both sides


def violations(cfg: dict) -> list[str]:
    """Rules for a parsed `docker compose config --format json`. Returns the broken ones (empty list = all good)."""
    bad = []
    svc = cfg["services"]
    nets = {n: set((s.get("networks") or {}).keys()) for n, s in svc.items()}
    if "data" in set().union(*nets.values()):
        bad.append("a service is still on the old shared 'data' network")
    for name in ("portal", "waf"):
        if name in nets and nets[name] & STAFF_NETS:
            bad.append(f"{name} is on a staff network: {sorted(nets[name] & STAFF_NETS)}")
    for name in ("app", "desk", "desk-check", "oauth2-proxy", "vault-init", "vault-unseal"):
        if name in nets and nets[name] & CAND_NETS:
            bad.append(f"{name} is on a candidate network: {sorted(nets[name] & CAND_NETS)}")
    for name, n in nets.items():
        if n & STAFF_NETS and n & CAND_NETS and name not in SHARED_OK and name != "nginx":
            bad.append(f"{name} bridges the staff and candidate sides (only postgres, vault and nginx may)")
    return bad


def compose_config() -> dict | None:
    r = subprocess.run(["docker", "compose", "--profile", "*", "config", "--format", "json"], capture_output=True, text=True)
    return json.loads(r.stdout) if r.returncode == 0 and r.stdout.strip() else None


def static_part() -> None:
    print("1. Static: who is on which network (from docker compose config)")
    cfg = compose_config()
    if cfg is None:
        skip("compose config", "docker compose is not available or the file is invalid")
        return
    check("no service breaks the split", violations(cfg) == [], "; ".join(violations(cfg)))
    nets = {n: set((s.get("networks") or {}).keys()) for n, s in cfg["services"].items()}
    check("the portal is on cand_data and cand_edge only", nets["portal"] == {"cand_data", "cand_edge"}, str(nets["portal"]))
    check("the staff app is on staff_data and staff_edge only", nets["app"] == {"staff_data", "staff_edge"}, str(nets["app"]))
    check("Postgres and OpenBao are on both data networks", all({"staff_data", "cand_data"} <= nets[n] for n in ("postgres", "vault")))
    # negative cases: the rule check must notice each way of breaking the split
    import copy
    broken = copy.deepcopy(cfg)
    broken["services"]["portal"]["networks"]["staff_data"] = None
    check("NEGATIVE: putting the portal on staff_data is caught", any("portal is on a staff network" in v for v in violations(broken)))
    broken = copy.deepcopy(cfg)
    broken["services"]["app"]["networks"]["cand_data"] = None
    check("NEGATIVE: putting the staff app on cand_data is caught", any("app is on a candidate network" in v for v in violations(broken)))
    broken = copy.deepcopy(cfg)
    broken["services"]["waf"]["networks"]["data"] = None
    check("NEGATIVE: bringing back the shared 'data' network is caught", any("old shared 'data'" in v for v in violations(broken)))


def running(name: str) -> bool:
    r = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", name], capture_output=True, text=True)
    return r.stdout.strip() == "true"


def py(container: str, code: str, timeout: int = 40) -> tuple[int, str]:
    r = subprocess.run(["docker", "exec", container, "python", "-c", code], capture_output=True, text=True, timeout=timeout)
    return r.returncode, (r.stdout + r.stderr).strip()


RESOLVE = "import socket,sys\ntry:\n    print(socket.gethostbyname(sys.argv[1] if len(sys.argv)>1 else '{h}'))\nexcept OSError as e:\n    print('NORESOLVE'); sys.exit(3)"
HTTP = "import urllib.request,sys\ntry:\n    urllib.request.urlopen('{u}', timeout=5); print('REACHED')\nexcept Exception as e:\n    print('FAILED', type(e).__name__)"
TCP = "import socket\ns=socket.create_connection(('{h}',{p}),timeout=5); print('CONNECTED')"


def live_part() -> None:
    print("\n2. Live: from inside the running containers")
    if not (running("offerdesk-portal") and running("offerdesk-app")):
        skip("live checks", "offerdesk-app and offerdesk-portal are not both running (docker compose up -d)")
        return
    code, out = py("offerdesk-portal", RESOLVE.format(h="app"))
    check("from the portal, the name 'app' does NOT resolve", code != 0 and "NORESOLVE" in out, out)
    code, out = py("offerdesk-portal", HTTP.format(u="http://app:5000/"))
    check("from the portal, http://app:5000 FAILS", "FAILED" in out and "REACHED" not in out, out)
    code, out = py("offerdesk-portal", RESOLVE.format(h="oauth2-proxy"))
    check("from the portal, 'oauth2-proxy' does not resolve either", "NORESOLVE" in out, out)
    code, out = py("offerdesk-app", RESOLVE.format(h="portal"))
    check("from the staff app, the name 'portal' does NOT resolve", code != 0 and "NORESOLVE" in out, out)
    code, out = py("offerdesk-app", HTTP.format(u="http://portal:5000/"))
    check("from the staff app, http://portal:5000 FAILS", "FAILED" in out and "REACHED" not in out, out)
    for who in ("offerdesk-portal", "offerdesk-app"):
        label = who.replace("offerdesk-", "the " + ("candidate portal" if who.endswith("portal") else "staff app"))
        label = "the candidate portal" if who.endswith("portal") else "the staff app"
        code, out = py(who, TCP.format(h="postgres", p=5432))
        check(f"{label} still reaches Postgres", "CONNECTED" in out, out)
        code, out = py(who, HTTP.format(u="http://vault:8200/v1/sys/health?standbyok=true"))
        check(f"{label} still reaches OpenBao", "REACHED" in out, out)


def main() -> int:
    static_part()
    live_part()
    print(f"\n{PASSED} passed, {FAILED} failed" + (f", {SKIPPED} skipped" if SKIPPED else ""))
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
