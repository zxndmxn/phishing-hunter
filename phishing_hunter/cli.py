"""Command line."""

import argparse
import json
import os
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import __version__, ctlog, demo, evaluate, freeze, report
from .agent import Recorded
from .lookups import Lookups
from .pace import Retries, Stop
from .rules import match
from .score import assess


def _write(path, data):
    """Replace a file in one step, so a stopped run never leaves half of one."""
    path.parent.mkdir(parents=True, exist_ok=True)
    part = path.with_suffix(".part")
    part.write_text(json.dumps(data))
    os.replace(part, path)


def _read(path, default):
    return json.loads(path.read_text()) if path.exists() else default


def _plain(text):
    """Error text can quote a server, so drop anything that could steer the terminal."""
    return "".join(c if c.isprintable() else "?" for c in str(text))


def _day(text):
    day = datetime.strptime(text, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    if day + timedelta(days=1) > datetime.now(timezone.utc):
        raise argparse.ArgumentTypeError("pick a day that is over (UTC)")
    return day


def scan(day, folder, logs=ctlog.LOGS):
    start = int(day.timestamp() * 1000)
    end = start + 86_400_000
    problems, retries = {}, Retries()        # one allowance for both logs

    def read(name, url):
        path = folder / f"{name}.json"
        state = _read(path, {})
        log = ctlog.Log(url, retries=retries)
        begun = time.monotonic()
        try:
            ctlog.scan(log, start, end, state, lambda: _write(path, state))
        except Stop as error:
            problems[name] = str(error)
        except Exception as error:      # a thread must not fail in silence
            problems[name] = f"{type(error).__name__}: {error}"
        finally:
            log.conn.close()
        done = state.get("next", 0) - state.get("first", 0)
        print(f"{name}: {done} of {state.get('last', 0) - state.get('first', 0)} files, "
              f"{state.get('certs', 0):,} log entries, {len(state.get('kept', {}))} names kept, "
              f"{log.bytes / 1e6:.0f} MB, {log.connections} connection(s), "
              f"{time.monotonic() - begun:.0f} s", flush=True)

    threads = [threading.Thread(target=read, args=item) for item in logs.items()]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    print(f"{retries.total} second tries used")
    for name, why in problems.items():
        print(f"{name} STOPPED: {_plain(why)}\nRun the same command to go on from there.", file=sys.stderr)
    return 2 if problems else 0


def _merged(folder):
    """{name: first seen} from every log."""
    kept = {}
    for log in ctlog.LOGS:
        state = _read(folder / f"{log}.json", None)
        if state is None or "last" not in state or state["next"] < state["last"]:
            raise Stop(f"the {log} log has not been read to the end; run scan first")
        if "kept" not in state:
            raise Stop("this day was read by an older version; run scan again in a new folder")
        for name, when in state["kept"].items():
            kept[name] = min(when, kept.get(name, when))
    return kept


def _best(kept):
    """{domain: (strongest match, first seen)}: one entry for each owner."""
    best = {}
    for name in sorted(kept):
        found = match(name)
        if found is None:
            continue
        old = best.get(found.domain)
        seen = min(kept[name], old[1]) if old else kept[name]
        best[found.domain] = (found if old is None or found.points > old[0].points else old[0], seen)
    return best


def check(folder):
    records_path = folder / "records.json"
    records = _read(records_path, {})
    todo = sorted(((d, *found) for d, found in _best(_merged(folder)).items() if d not in records),
                  key=lambda item: -item[1].points)
    look = Lookups()
    try:
        for i, (domain, found, seen) in enumerate(todo, 1):
            records[domain] = assess(found, seen, look)
            if i % 25 == 0:
                _write(records_path, records)
    finally:
        _write(records_path, records)
        print(f"{len(records)} domains scored, {look.pace.count} lookups, "
              f"{look.breaker.total} failed, {len(look.set_aside)} registries set aside")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="phishing-hunter", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--data", type=Path, default=Path("data"), help="where results are kept")
    sub = parser.add_subparsers(dest="command", required=True)
    for name, text in (("scan", "read one day of certificate names"),
                       ("check", "look up public records and score the matches"),
                       ("report", "print the strongest alerts")):
        p = sub.add_parser(name, help=text)
        p.add_argument("day", type=_day, metavar="YYYY-MM-DD")
        if name == "report":
            p.add_argument("--top", type=int, default=report.TOP)
            p.add_argument("--recorded", type=Path, help="folder of recorded agent answers")
    sub.add_parser("demo", help="show the output on made-up names, with no network")
    p = sub.add_parser("measure", help="count misses or false alarms on a labelled list")
    p.add_argument("list", type=Path)
    p.add_argument("--after-freeze", action="store_true", help="only entries added after the rules froze")
    p.add_argument("--skip", type=int, default=0, help="leave out the first N names")
    args = parser.parse_args(argv)
    try:
        if args.command == "demo":
            print(demo.run())
            return 0
        if args.command == "measure":
            if not freeze.intact():
                print("the rules changed after the freeze; these numbers would not count", file=sys.stderr)
                return 2
            names = evaluate.load(args.list, freeze.frozen()[1] if args.after_freeze else None)
            names = dict(list(names.items())[args.skip:])
            look = Lookups()
            now = int(time.time() * 1000)
            result = evaluate.measure(names, now, lambda m, seen: assess(m, seen, look))
            _write(args.data / "measure" / f"{args.list.stem}.json", result)
            records = result.pop("records")
            print(json.dumps({"list": args.list.stem, **result, "alerted domains":
                              sum(r["alert"] for r in records), "lookups": look.pace.count,
                              "failed lookups": look.breaker.total}, indent=1))
            return 0
        folder = args.data / args.day.date().isoformat()
        if args.command == "scan":
            return scan(args.day, folder)
        if args.command == "check":
            return check(folder)
        records = _read(folder / "records.json", None)
        if records is None:
            raise Stop("nothing scored for that day; run scan and check first")
        client = Recorded(args.recorded) if args.recorded else None
        print(report.many(list(records.values()), args.top, client))
        return 0
    except Stop as error:
        print(f"stopped: {_plain(error)}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("stopped by you; run the same command to go on", file=sys.stderr)
        return 130
