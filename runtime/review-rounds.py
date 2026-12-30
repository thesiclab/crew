#!/usr/bin/env python3
# Append-only round ledger. General and security roles have separate counters;
# judge decisions do not consume a round. No-answer attempts are void.
#
# Exit codes: 0 allowed/done, 2 invalid or unavailable, 3 limit, 4 missing.
import argparse, fcntl, os, re, sys, time

LEDGER = "/var/lib/crew-ledger/rounds.tsv"
COLS = ["time", "caller", "event", "repo", "branch", "round", "run_id", "sha", "verdict", "note"]
REVIEWERS = REQUIRED = ("codex", "security")
RUNNER = {"codex": "codex", "security": "codex-security"}
COL11 = ("security", "judge")
SCOPED_ROLES = ("codex", "security", "judge")
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
BRANCH_PREFIX = "run:"                        # ':' is forbidden in a git branch name
JUDGE_STAGES = {"in": ("skip", "escalate"), "out": ("fix", "issue", "operator-decides")}
JUDGE_REASON_MAX = 300
MAX_ROUNDS = 2
EXIT_MISSING = 4
WHO = {"security": "Security"}
R2_RULE = ("Provenance findings require a fix in every round. Other round-two findings are local issue drafts.")
# The verdict line: alone on its line, optional markdown emphasis or code ticks around it. A quoted code line
# ("> SECURITY: no") does not count. The LAST such line in the answer wins.
VERDICT_RE = re.compile(r"^[ \t*_`]*SECURITY[ \t*_`]*:[ \t*_`]*(yes|no)[ \t*_`.]*$", re.I)


def die(msg, code=2):
    sys.stderr.write("review-rounds: " + msg + "\n")
    sys.exit(code)


# Every character that can break a row or a line in some reader: C0/C1 controls (tab, CR, LF, VT, FF, the file and
# record separators, NEL) and the Unicode line and paragraph separators.
BREAKS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]+")


def clean(v):
    return BREAKS_RE.sub(" ", str(v)).strip()


def wire_branch(branch, logical_run, round2=False):
    # The boxed writer accepts --branch but no new option. This is only the wire
    # format; the ledger stores the real branch and logical run separately.
    return f"{BRANCH_PREFIX}{logical_run}:{'round2' if round2 else 'normal'}:{branch}" if logical_run else branch


def decode_scope(a):
    a.logical_run = getattr(a, "logical_run", None)
    a.round2 = getattr(a, "round2", False)
    branch = getattr(a, "branch", "")
    if branch.startswith(BRANCH_PREFIX):
        if a.logical_run is not None or a.round2:
            die("use either a scoped branch or --run/--round2, not both")
        fields = branch.split(":", 3)
        if (len(fields) != 4 or fields[2] not in ("normal", "round2") or
                not fields[3].strip() or ":" in fields[3] or BREAKS_RE.search(fields[3])):
            die("invalid scoped branch")
        _, a.logical_run, mode, a.branch = fields
        a.round2 = mode == "round2"
    if a.logical_run is not None and not UUID_RE.fullmatch(a.logical_run):
        die("--run must be a lowercase UUID (8-4-4-4-12 hex digits)")
    if a.logical_run and (not branch or not a.branch.strip() or ":" in a.branch or BREAKS_RE.search(a.branch)):
        die("--branch must be a git branch name for --run")
    if a.round2 and (not a.logical_run or a.cmd not in ("check", "start")):
        die("--round2 requires --run and applies only to check or start")


def same_scope(row, repo, branch, logical_run):
    if row["logical_run"] != logical_run:
        return False
    match = row["repo"] == repo and row["branch"] == branch
    if logical_run is not None and not match:
        die("run UUID already belongs to a different repository or branch")
    return match


def scope_label(repo, branch, logical_run):
    project = f"project {repo} branch {branch}"
    return f"run {logical_run} ({project})" if logical_run else f"{project} (legacy scope)"


def verdict_of(text):
    v = "missing"
    for line in text.splitlines():
        m = VERDICT_RE.match(line)
        if m:
            v = m.group(1).lower()
    return v


def caller():
    # The broker clears the environment and sets this to its authorized peer UID.
    return os.environ.get("CREW_CALLER_UID") or str(os.getuid())


def read_rows(f):
    """Read legacy project rows and scoped rows without rewriting either format."""
    f.seek(0)
    rows = []
    for line in f.read().split("\n"):   # rows end in "\n" only (str.splitlines would also split on U+2028 and more)
        parts = line.split("\t")
        if not parts or parts[0] == "time":
            continue
        logical_run = None
        if len(parts) == len(COLS):
            reviewer = "codex"
        elif len(parts) == len(COLS) + 1 and parts[-1] in COL11:
            reviewer = parts.pop()
        elif len(parts) == len(COLS) + 2 and parts[-2] in SCOPED_ROLES and UUID_RE.fullmatch(parts[-1]):
            logical_run = parts.pop()
            reviewer = parts.pop()
        else:
            continue
        r = dict(zip(COLS, parts))
        r["reviewer"] = reviewer
        r["logical_run"] = logical_run
        rows.append(r)
    return rows


def alive(pid_field):
    """'pid:starttime' -> True while that exact process runs (a reused pid has another start time)."""
    try:
        pid, start = pid_field.split(":", 1)
        with open(f"/proc/{int(pid)}/stat") as s:
            fields = s.read().rsplit(")", 1)[1].split()
        return fields[19] == start and fields[0] not in ("Z", "X")   # field 22 is process start time
    except (OSError, ValueError, IndexError):
        return False


def proc_id(pid):
    try:
        with open(f"/proc/{int(pid)}/stat") as s:
            return f"{int(pid)}:{s.read().rsplit(')', 1)[1].split()[19]}"
    except (OSError, ValueError, IndexError):
        die(f"--pid {pid}: no such process")


def runs_of(rows, repo, branch, reviewer="codex", *, logical_run=None):
    """Ordered attempts in one scope for one role."""
    runs, order = {}, []
    for r in rows:
        if not same_scope(r, repo, branch, logical_run) or r["reviewer"] != reviewer:
            continue
        if r["event"] == "start":
            runs[r["run_id"]] = {"start": r, "end": None, "void": None}
            order.append(r["run_id"])
        elif r["event"] in ("end", "void") and r["run_id"] in runs:
            runs[r["run_id"]][r["event"]] = r
    out = []
    for rid in order:
        x = runs[rid]
        # the start row's note holds 'pid=<pid:starttime>'
        m = re.search(r"\bpid=(\S+)", x["start"]["note"])
        x["gone"] = x["end"] is None and x["void"] is None and not (m and alive(m.group(1)))
        out.append(x)
    return out


def seal_gone(f, runs):
    """Under the writer lock, prevent a dead attempt from ending after its slot is reused."""
    for x in runs:
        if x["gone"]:
            s = x["start"]
            note = "its process is gone and it never ended"
            append(f, s["reviewer"], event="void", repo=s["repo"], branch=s["branch"], round=s["round"],
                   run_id=s["run_id"], sha=s["sha"], note=note, caller=s["caller"], logical_run=s["logical_run"])
            x["void"], x["gone"] = {"note": note}, False


def counted(runs):
    return [x for x in runs if x["void"] is None and not x["gone"]]


def decide(runs, reviewer, *, round2=False):
    """Return admission and a round number for one role."""
    live = counted(runs)
    label = "review" if reviewer == "codex" else f"{WHO[reviewer]} round"
    if any(x["end"] is None for x in live):
        return False, 0, [f"{label} is still running in this scope"]
    used = len(live)
    if used >= MAX_ROUNDS:
        return False, 0, [f"no {label} {used + 1}: this run has used its two answered rounds"]
    if used and not round2:
        return False, 0, [f"pass --round2 to request the last {label}"]
    return True, used + 1, [f"{label} {used + 1} of {MAX_ROUNDS}: allowed"]


def ran_of(start):
    """The runner and reason recorded at start. Old security rows did not name the runner."""
    m = re.search(r"\bran=(\S+)", start["note"])
    w = re.search(r"\bwhy=(.*)$", start["note"])
    role = start["reviewer"]
    default = "previous security reviewer" if role == "security" else RUNNER.get(role, role)
    return (m.group(1) if m else default), (w.group(1) if w else "")


def norm_repo(repo):
    return repo.strip()


def judge_rows(rows, repo, branch, stage=None, *, logical_run=None):
    """The judge rows in one scope, oldest first."""
    out = []
    for r in rows:
        if not same_scope(r, repo, branch, logical_run) or r["reviewer"] != "judge":
            continue
        if stage is None or r["note"].startswith(f"stage={stage} ") or r["note"] == f"stage={stage}":
            out.append(r)
    return out


def sha_match(a, b):
    a, b = (a or "").lower(), (b or "").lower()
    return len(a) >= 7 and len(b) >= 7 and (a.startswith(b) or b.startswith(a))


def status(rows, repo, branch, sha=None, *, logical_run=None):
    """The read-only check agents run before freezing an installer. Returns the exit code."""
    print(f"review-rounds status: {scope_label(repo, branch, logical_run)}")
    if not any(same_scope(r, repo, branch, logical_run) for r in rows):
        print("  no rows for this scope in the ledger")
        near = sorted({r["repo"] for r in rows if r["repo"].endswith("/" + repo.split("/")[-1])} - {repo})
        if near and logical_run is None:
            print("  repos in the ledger with that name: " + ", ".join(near[:5]))
    missing = []
    for role in REQUIRED:
        c = counted(runs_of(rows, repo, branch, role, logical_run=logical_run))
        ended = [x for x in c if x["end"] is not None]
        line = f"  {role}: {len(ended)} of {MAX_ROUNDS} round(s) used"
        if c:
            x = c[-1]
            s = x["start"]
            who, why = ran_of(s)
            if x["end"] is None:
                v = "running"
            else:
                v = x["end"]["verdict"]
                v = "SECURITY: " + ("no (no SECURITY line: counted as no)" if v == "missing" else v)
            by = f" ran by {who}" + (f" ({why})" if why else "")
            line += f"; latest: round {s['round']} at {s['time']} by {s['caller']}{by} ({s['sha'][:10]}): {v}"
        print(line)
        if len(c) == 1 and ended:
            if ended[0]["end"]["verdict"] == "yes":
                print(f"  note: {role} round 1 said SECURITY: yes: fix its findings, then freeze; a {role} round 2 "
                      "may run alongside. " + R2_RULE)
            elif logical_run:
                print(f"  note: pass --round2 to explicitly request the last {role} round.")
        if not ended or (logical_run and sha and not any(len(x["start"]["sha"]) in (40, 64)
                and x["start"]["sha"].lower().startswith(sha.lower()) for x in ended)):
            missing.append(role + (" (no answer for requested commit)" if ended else " (a round is still running)" if c else ""))
    jin = judge_rows(rows, repo, branch, "in", logical_run=logical_run)
    skip = None
    if jin:
        j = jin[-1]
        print(f"  judge: latest decision {j['verdict']} at {j['time']} by {j['caller']} for {j['sha'][:10]}: "
              + j["note"][len("stage=in "):][:200])
        if j["verdict"] == "skip":
            skip = j
    if not missing:
        print("review-rounds status: ok: the general review and the security review are both done in this scope")
        return 0
    if skip is not None:
        if sha and sha_match(sha, skip["sha"]):
            print(f"review-rounds status: ok: the judge skipped external review for {skip['sha'][:10]} (the commit "
                  "asked about); the operator still needs to read and test the change")
            return 0
        print(f"  note: the judge skipped external review for {skip['sha'][:10]}; that counts only for that commit: "
              "pass --sha <commit> (a later commit needs second-opinion again)")
    run_arg = f" --run {logical_run}" if logical_run else ""
    print("review-rounds status: MISSING: " + ", ".join(missing) + f". Inspect the review reports.{run_arg}")
    return EXIT_MISSING


def as_writer(a, argv_tail, raw=None):
    """Re-run this tool as the ledger writer when the caller cannot append."""
    if os.access(a.ledger, os.W_OK):
        return None
    if a.ledger != LEDGER:
        die("cannot delegate a nonstandard ledger")
    cmd = ["/usr/bin/python3", "-I", "/usr/local/lib/crew-separated/crew-request.py", "ledger", *argv_tail]
    import subprocess
    return subprocess.run(cmd, input=raw).returncode


def judge(a):
    """One judge decision as a ledger row."""
    repo = norm_repo(a.repo)
    if not repo or not a.branch.strip() or re.search(r"[\t\r\n]", repo + a.branch):
        die("judge: --repo and --branch both non-empty, no tab or line break")
    if a.stage not in JUDGE_STAGES:
        die("judge: --stage is in or out")
    if a.decision not in JUDGE_STAGES[a.stage]:
        die(f"judge: --decision for stage {a.stage} is one of {', '.join(JUDGE_STAGES[a.stage])}")
    if not re.fullmatch(r"[0-9a-fA-F]{7,64}", a.sha or ""):
        die("judge: --sha is a commit id (7-64 hex characters)")
    if a.finding is not None and not re.fullmatch(r"[A-Za-z0-9:._-]{1,40}", a.finding):
        die("judge: --finding: letters, digits, : . _ - only (at most 40)")
    reason = clean(a.reason or "")[:JUDGE_REASON_MAX] or "(no reason given)"
    extra = clean(a.extra or "")[:JUDGE_REASON_MAX]
    tail = ["judge", "--repo", repo, "--branch", wire_branch(a.branch, a.logical_run), "--sha", a.sha, "--stage",
            a.stage, "--decision", a.decision, "--reason=" + reason] + (["--finding", a.finding] if a.finding else []) \
        + (["--extra=" + extra] if extra else [])
    rc = as_writer(a, tail)
    if rc is not None:
        return rc
    f = open_ledger(a.ledger, write=True)
    if a.logical_run:
        for row in read_rows(f):
            same_scope(row, repo, a.branch, a.logical_run)
    run_id = f"judge-{a.stage}-{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}"
    note = f"stage={a.stage}" + (f" finding={a.finding}" if a.finding else "") + (f" {extra}" if extra else "") \
        + f" reason={reason}"
    append(f, "judge", event="judge", repo=repo, branch=a.branch, run_id=run_id, sha=a.sha, verdict=a.decision,
           note=note, logical_run=a.logical_run)
    print(f"review-rounds: judge {a.stage}: {a.decision} recorded for {scope_label(repo, a.branch, a.logical_run)} "
          f"{a.sha[:10]}")
    return 0


def history(runs):
    out = []
    for x in runs:
        s = x["start"]
        if x["void"]:
            state = "void (" + (x["void"]["note"] or "no answer") + ")"
        elif x["gone"]:
            state = "void (its process is gone and it never ended)"
        elif x["end"]:
            state = "SECURITY: " + x["end"]["verdict"]
        else:
            state = "running"
        project = f" ({s['repo']} {s['branch']})" if s["logical_run"] else ""
        out.append(f"  round {s['round']}  {s['time']}  {s['caller']}  {s['sha'][:10]}  {s['run_id']}  {state}{project}")
    return out


def append(f, reviewer="codex", *, logical_run=None, **kw):
    """Append one row, keeping the old formats for unscoped writes."""
    if reviewer != "codex" and reviewer not in COL11:
        die(f"unknown reviewer {reviewer}")
    row = {k: clean(kw.get(k, "")) for k in COLS}
    row["time"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    row["caller"] = clean(kw.get("caller") or caller())
    cells = [row[k] for k in COLS]
    if logical_run is not None:
        cells.extend((reviewer, logical_run))
    elif reviewer != "codex":
        cells.append(reviewer)
    f.seek(0, os.SEEK_END)
    f.write("\t".join(cells) + "\n")
    f.flush()
    os.fsync(f.fileno())


def open_ledger(path, write):
    if not os.path.isfile(path) or os.path.islink(path):
        die(f"no ledger at {path} (the review limit is not installed?). Refusing: the limit fails closed.")
    try:
        f = open(path, "a+" if write else "r", encoding="utf-8")
    except OSError as e:
        die(f"cannot open {path} {'for append' if write else ''}: {e.strerror}. "
            + ("Only the reviewer user writes it, through review-core." if write else ""))
    fcntl.flock(f.fileno(), fcntl.LOCK_EX if write else fcntl.LOCK_SH)
    return f


def key_ok(a):
    for name in ("repo", "branch"):
        v = getattr(a, name, None)
        if v is not None and (not v.strip() or re.search(r"[\t\r\n]", v)):
            die(f"--{name} is empty or has a tab or line break")


def main():
    ap = argparse.ArgumentParser(prog="review-rounds")
    ap.add_argument("--ledger", default=LEDGER)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("check", "start", "show"):
        p = sub.add_parser(name)
        p.add_argument("--repo", required=True)
        p.add_argument("--branch", required=True)
        p.add_argument("--reviewer", choices=REVIEWERS, default="codex")
        p.add_argument("--run", dest="logical_run", metavar="UUID")
        if name != "show":
            p.add_argument("--round2", action="store_true", help="explicitly request the second round of this run")
        if name == "start":
            for k in ("--run-id", "--sha", "--name", "--pid"):
                p.add_argument(k, required=True)
    sub.choices["check"].add_argument("--unanswered-pass", action="store_true",
                                     help="require no active or completed second-pass attempt for this role")
    p = sub.add_parser("end"); p.add_argument("--run-id", required=True)
    sub.add_parser("verdict")
    p = sub.add_parser("status"); p.add_argument("repo"); p.add_argument("branch"); p.add_argument("--sha")
    p.add_argument("--run", dest="logical_run", metavar="UUID")
    p = sub.add_parser("judge")
    for k in ("--repo", "--branch", "--sha", "--stage", "--decision"):
        p.add_argument(k, required=True)
    p.add_argument("--reason", required=True); p.add_argument("--finding"); p.add_argument("--extra")
    p.add_argument("--run", dest="logical_run", metavar="UUID")
    a = ap.parse_args()
    decode_scope(a)
    key_ok(a)

    if a.cmd == "verdict":
        print(verdict_of(sys.stdin.read()))
        return 0

    if a.cmd == "judge":
        return judge(a)

    if a.cmd == "status":
        repo = norm_repo(a.repo)
        if not repo or not a.branch.strip() or re.search(r"[\t\r\n]", repo + a.branch):
            die("status REPO BRANCH: both non-empty, no tab or line break")
        if a.sha is not None and not re.fullmatch(r"[0-9a-fA-F]{7,64}", a.sha):
            die("status --sha: a commit id (7-64 hex characters)")
        return status(read_rows(open_ledger(a.ledger, write=False)), repo, a.branch, a.sha, logical_run=a.logical_run)

    if a.cmd in ("check", "show"):
        rows = read_rows(open_ledger(a.ledger, write=False))
        runs = runs_of(rows, a.repo, a.branch, a.reviewer, logical_run=a.logical_run)
        print(f"review-rounds: {scope_label(a.repo, a.branch, a.logical_run)} reviewer {a.reviewer}")
        print("\n".join(history(runs)) or "  no rounds yet")
        if a.cmd == "show":
            return 0
        if a.unanswered_pass:
            if not a.round2 or not any(same_scope(r, a.repo, a.branch, a.logical_run) for r in rows):
                die("cannot confirm a scoped run in the protected ledger")
            if any("round2=requested" in run["start"]["note"].split() for run in counted(runs)):
                die("a second-pass role already ran or is active")
        ok, _, msg = decide(runs, a.reviewer, round2=a.round2)
        print("review-rounds: " + " ".join(msg))
        return 0 if ok else 3

    if a.cmd == "start":
        if not re.fullmatch(r"[A-Za-z0-9._-]+", a.run_id):
            die("--run-id: letters, digits, . _ - only")
        if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", a.sha):
            die("--sha: a complete Git object ID is required")
        if not re.fullmatch(r"[A-Za-z0-9._-]+", a.name):
            die("--name: letters, digits, . _ - only")
        ran_note = " ran=codex-security" if a.reviewer == "security" else ""
        pid = proc_id(a.pid)
        f = open_ledger(a.ledger, write=True)
        rows = read_rows(f)
        if any(r["run_id"] == a.run_id for r in rows):
            die(f"run id {a.run_id} is already in the ledger")
        rv = a.reviewer
        runs = runs_of(rows, a.repo, a.branch, rv, logical_run=a.logical_run)
        seal_gone(f, runs)
        ok, n, msg = decide(runs, rv, round2=a.round2)
        common = dict(repo=a.repo, branch=a.branch, run_id=a.run_id, sha=a.sha, logical_run=a.logical_run)
        sys.stderr.write(f"review-rounds: {scope_label(a.repo, a.branch, a.logical_run)} reviewer {rv}\n")
        if not ok:
            append(f, rv, event="refused", note=" ".join(msg), **common)
            sys.stderr.write("review-rounds: REFUSED: " + " ".join(msg) + "\n")
            return 3
        intent = " round2=requested" if a.round2 else ""
        append(f, rv, event="start", round=n, note=f"pid={pid} name={a.name}{ran_note}{intent}", **common)
        sys.stderr.write("review-rounds: " + " ".join(msg) + "\n")
        print(f"round={n}")
        return 0

    if a.cmd == "end":
        text = sys.stdin.read()
        f = open_ledger(a.ledger, write=True)
        rows = read_rows(f)
        st = [r for r in rows if r["run_id"] == a.run_id and r["event"] == "start"]
        if not st:
            die(f"run id {a.run_id} has no start row")
        if any(r["run_id"] == a.run_id and r["event"] in ("end", "void") for r in rows):
            die(f"run id {a.run_id} has already ended")
        s = st[0]
        rv = s["reviewer"]
        common = dict(repo=s["repo"], branch=s["branch"], round=s["round"], run_id=a.run_id, sha=s["sha"],
                      caller=s["caller"], logical_run=s["logical_run"])
        v = verdict_of(text)
        if v == "missing":
            append(f, rv, event="void", note="no final security verdict: this round does not count", **common)
            print(f"review-rounds: round {s['round']} gave no final verdict and does not count")
            return 0
        append(f, rv, event="end", verdict=v, **common)
        print(f"review-rounds: {rv} round {s['round']} recorded: SECURITY: {v}")
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
