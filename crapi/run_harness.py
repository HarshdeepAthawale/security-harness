"""Run the harness against the local crAPI (the first run on a real target).

    python crapi/seed.py             # once: accounts + one order each
    python crapi/run_harness.py      # as often as you like
    python crapi/run_harness.py --llm   # also ask the model for hypotheses (LLM_PROVIDER=ollama|openrouter)

What it does: logs in twice as each test user (the second login is the
"fresh" credential the judge replays with), hands those tokens straight to the
broker's credential store (bound to the crAPI origin), signs a scope contract
that allows nothing but GET on the order endpoint, then lets the kernel,
broker, judge and Brains find and prove any IDOR/BOLA. The tokens are never
printed or written anywhere; the broker's signed ledger stores redacted
exchanges in crapi/broker-ledger/.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from brains.adapter import IdorBrains                       # noqa: E402
from brains.coverage import format_coverage                 # noqa: E402
from broker.src.harness import PROBE_IDENTITY, build_kernel_broker   # noqa: E402
from crapi import seed                                      # noqa: E402
from judge.idor import IdorJudge                            # noqa: E402
from kernel.db import connect_and_init                      # noqa: E402
from kernel.models import Budget, Contract                  # noqa: E402
from kernel.orchestrator import Orchestrator                # noqa: E402

ORIGIN = "http://127.0.0.1:8888"
ORDER_PREFIX = "/workshop/api/shop/orders"
ORDER_TEMPLATE = ORDER_PREFIX + "/{order_id}"
USERS = seed.USERS
DEFAULT_SPEC = HERE / "upstream" / "openapi-spec" / "crapi-openapi-spec.json"


def credentials_and_identities(env: dict) -> tuple[list[dict], dict[str, str]]:
    """Log in twice per user. Returns the kernel's identity rows (handles only)
    and the tokens, which go only to the broker's in-memory credential store."""
    identities, tokens = [], {}
    for user in USERS:
        role = "victim" if user == USERS[0] else "attacker"
        for label in (user, user + "_fresh"):
            token = seed.login(env[f"{user.upper()}_EMAIL"], env[f"{user.upper()}_PASSWORD"])
            if token is None:
                raise SystemExit(f"could not log in as {user}: run crapi/seed.py first")
            tokens[label] = token
            identities.append({"label": label, "role": role, "cred_ref": f"broker:{label}"})
    return identities, tokens


def permission_rules(orders: dict) -> list[dict]:
    """crAPI's design: an order is visible only to the user who placed it."""
    rules = []
    for owner, order_id in orders.items():
        path = f"{ORDER_PREFIX}/{order_id}"
        for user in USERS:
            for label in (user, user + "_fresh"):
                rules.append({"identity": label, "method": "GET", "path": path,
                              "decision": "allow" if user == owner else "deny",
                              "source": "crAPI design: an order is private to the user who placed it"})
    return rules


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--llm", action="store_true", help="ask the configured model for hypotheses too")
    parser.add_argument("--spec", default=str(DEFAULT_SPEC), help="OpenAPI spec to discover endpoints from")
    parser.add_argument("--no-discovery", action="store_true", help="skip the spec; test only the one hand-listed endpoint")
    args = parser.parse_args()

    env, state = seed.load_env(), (json.loads(seed.STATE_FILE.read_text()) if seed.STATE_FILE.exists() else {})
    orders = state.get("orders", {})
    if not env or set(orders) != set(USERS):
        print("no test accounts yet: run  python crapi/seed.py  first")
        return 1

    identities, tokens = credentials_and_identities(env)
    labels = [i["label"] for i in identities]

    contract = Contract(
        run_id=time.strftime("crapi-%Y%m%d-%H%M%S"), target="127.0.0.1", allowed_origins=[ORIGIN],
        allowed_paths=[ORDER_PREFIX + "/*"], allowed_methods=["GET"], identities=labels + [PROBE_IDENTITY],
        stop_conditions=[],
        contract_hash="", permission_rules=permission_rules(orders),
        fresh_identity_map={user: user + "_fresh" for user in USERS},
    )
    contract.contract_hash = contract.compute_hash()


    llm = None
    if args.llm:
        from brains.llm_client import make_llm_client
        llm = make_llm_client()
    object_ids = {"orders": {user: str(order_id) for user, order_id in orders.items()}}
    if args.no_discovery or not Path(args.spec).exists():
        if not args.no_discovery:
            print(f"no spec at {args.spec}: testing only the hand-listed endpoint (see crapi/README.md)")
        brains = IdorBrains([{"method": "GET", "path": ORDER_TEMPLATE, "auth_required": True}], object_ids,
                            llm_client=llm, use_llm=args.llm)
    else:
        # Endpoints come from the spec. What is TESTED is still decided by the
        # signed contract (GET on orders only) and by which objects we hold ids for.
        brains = IdorBrains.from_openapi(args.spec, object_ids, base_path="", llm_client=llm, use_llm=args.llm)
        print(format_coverage(brains.coverage()))
        print()

    db_path = HERE / "run.db"
    for suffix in ("", "-wal", "-shm", "-journal"):
        Path(str(db_path) + suffix).unlink(missing_ok=True)
    conn = connect_and_init(db_path)

    broker = build_kernel_broker(
        origin=ORIGIN, bearer_tokens=tokens, allowed_path_prefixes=(ORDER_PREFIX,),
        ledger_dir=HERE / "broker-ledger", probe_path="/", probe_marker="crAPI",
        allow_loopback=True)                                   # crAPI runs on this machine

    print(f"run {contract.run_id}: {ORIGIN}, GET {ORDER_PREFIX}/<id> only, orders {orders}")
    try:
        result = Orchestrator(conn).run(
            contract, Budget(max_hunter_calls=20, max_validator_calls=10, max_requests=60),
            broker, IdorJudge(), brains, identities=identities)
    finally:
        broker.close()

    print(f"\nstatus: {result.status}" + (f"  ({result.reason})" if result.reason else ""))
    print(result.report or "(no report: the run stopped before the report step)")
    print("\nrequests the kernel sent:", dict(conn.execute("SELECT outcome, COUNT(*) FROM dispatches GROUP BY outcome").fetchall()))
    if result.report:
        (HERE / "report.md").write_text(result.report + "\n")
    return 0 if result.status == "complete" else 1


if __name__ == "__main__":
    sys.exit(main())
