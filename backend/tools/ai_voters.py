#!/usr/bin/env python3
"""Add, examine and remove the AI models that vote on findings. The Settings page does the same.

    backend/tools/ai_voters.py list                      who votes, who does not, and why
    backend/tools/ai_voters.py add granite4.1:3b         download it, examine it, and give it a vote if it passes
    backend/tools/ai_voters.py exam ollama-gemma4        examine a voice again (for example after "ollama pull")
    backend/tools/ai_voters.py remove ollama-mistral     take it off the panel (its files stay in Ollama)
    backend/tools/ai_voters.py on|off ID                 switch a voice on or off
    backend/tools/ai_voters.py allow|disallow ID         let a voice vote although it did not pass, or take that back

Changes count from the next finding: nothing has to be restarted. Run it as the account SwarmSentinel runs as.
"""
import argparse
import os
import sys

BACKEND = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(BACKEND, "agents"), BACKEND]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", choices=["list", "add", "exam", "remove", "on", "off", "allow", "disallow"])
    ap.add_argument("name", nargs="?", help="a model name for add, otherwise the voice's id from the list")
    ap.add_argument("--server", default="", help="the Ollama server, when it is another machine on your network")
    args = ap.parse_args(argv)
    if args.action != "list" and not args.name:
        ap.error(f"{args.action} needs a name")
    import ssai_config
    try:
        from dotenv import load_dotenv
        load_dotenv(ssai_config.ENV_PATH, override=False)
    except ImportError:
        pass
    import voters
    try:
        if args.action == "list":
            show(voters.overview())
        elif args.action in ("add", "exam"):
            pid = voters.add(args.name, args.server) if args.action == "add" else args.name
            print(f"{pid}: downloading if needed, then {len(voters.voter_exam.cases())} questions ...", flush=True)
            r = voters.work(pid)
            m = r["marks"]
            print(f"{'PASSED: it votes from the next finding' if r['passed'] else 'NOT PASSED: it gets no vote'} "
                  f"(exactly right {m['exact']} of {m['cases']}, attacks missed {m['missed']}, false alarms {m['false_alarm']}, "
                  f"about {m['seconds_typical']} s per answer)")
            for w in r["why"]:
                print(f"  - {w}")
            return 0 if r["passed"] else 3
        elif args.action == "remove":
            voters.remove(args.name)
            print(f"{args.name} removed. To free the disk space too: ollama rm <model>")
        elif args.action in ("on", "off"):
            if voters.model_config.get(args.name) is None:
                raise voters.VoterError(f"there is no voice called {args.name}")
            voters._switch(args.name, args.action == "on")
            print(f"{args.name} switched {args.action}")
        else:
            voters.allow(args.name, args.action == "allow")
            print("done")
    except voters.VoterError as e:
        print(f"not done: {e}", file=sys.stderr)
        return 1
    return 0


def show(o):
    print(f"{o['voting']} voting, from {len(o['families'])} model families ({', '.join(o['families']) or 'none'}); "
          f"a full verdict needs {o['needed']}")
    for v in sorted(o["voices"], key=lambda v: (not v["votes"], not v["set_up"], v["id"])):
        if not v["set_up"] and v["state"] == "unexamined":
            continue
        state = "votes" if v["votes"] else ("on, no vote" if v["on"] else "off")
        print(f"  {v['id']:28} {v['model']:24} {state:12} {v['state']:11} {v['exact']:6} {'; '.join(v['why'])[:110]}")
    for s in o["suggestions"][:4]:
        print(f"  could be added: {s['model']} ({s['size_gb']} GB, {s['exact']} on the exam)")


if __name__ == "__main__":
    sys.exit(main())
