#!/usr/bin/env python3 -I
"""Drive target_host and run the objdiag CLI against the live process."""
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BUILD = os.path.join(ROOT, "build")
CLI = os.path.join(BUILD, "objdiag")
TARGET = os.path.join(BUILD, "tests", "target_host.stripped")


def parse_table(text):
    kv = {}
    for line in text.splitlines():
        for tok in line.split():
            if "=" in tok and tok.split("=", 1)[0] not in ("pid",):
                k, v = tok.split("=", 1)
                kv[k] = v
    pid_line = next(l for l in text.splitlines() if l.startswith(("ready", "probe")))
    kv["pid"] = int(pid_line.split("pid=")[1])
    return kv


def main():
    t = subprocess.Popen([TARGET], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(0.4)
    # Read the ready banner + four address lines.
    table = ""
    for _ in range(5):
        table += t.stdout.readline()
    kv = parse_table(table)
    pid = kv["pid"]
    print(f"target pid={pid} (stripped binary)\n")

    # One-time indexing phase, kept separate from the per-sample budget.
    print("=" * 78)
    print("warmup (one-time module indexing; not charged per-sample)")
    print("=" * 78)
    r = subprocess.run([CLI, "warmup", "--pid", str(pid)],
                       capture_output=True, text=True)
    print(r.stdout)

    cases = [
        ("AudioPlugin/IService*", kv["svc_audio"]),
        ("VideoPlugin/IService*", kv["svc_video"]),
        ("VideoPlugin/IEvent* (second base)", kv["evt_video"]),
        ("MixedPlugin/IEvent* (virtual base)", kv["evt_mixed"]),
    ]
    for label, addr in cases:
        print("=" * 78)
        print(f"diagnose {label}  ptr={addr}")
        print("=" * 78)
        r = subprocess.run([CLI, "inspect", "--pid", str(pid), addr],
                           capture_output=True, text=True)
        print(r.stdout)

    # JSON output for one case.
    print("=" * 78)
    print("JSON output (MixedPlugin/IService*)")
    print("=" * 78)
    r = subprocess.run([CLI, "inspect", "--pid", str(pid), "--json", kv["svc_mixed"]],
                       capture_output=True, text=True)
    parsed = json.loads(r.stdout)
    print(json.dumps(parsed, indent=2)[:1400])

    # Invalid vptr: corrupt scratch, then diagnose.
    print("\n" + "=" * 78)
    print("invalid vptr handling")
    print("=" * 78)
    t.stdin.write("invalid\n"); t.stdin.flush()
    print("target:", t.stdout.readline().strip())
    r = subprocess.run([CLI, "inspect", "--pid", str(pid), kv["scratch"]],
                       capture_output=True, text=True)
    print(r.stdout)

    t.stdin.write("quit\n"); t.stdin.flush()
    t.wait(timeout=5)


if __name__ == "__main__":
    main()
