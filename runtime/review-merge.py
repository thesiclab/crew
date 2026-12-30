"""Parse and compare local build-review findings. Model text is never executed."""
import re

SEVERITIES = ["Blocker", "Important", "Nit", "Pre-existing"]
KEYS = {"id": "id", "where": "where", "file": "where", "location": "where", "claim": "claim",
        "fails when": "fails", "how it fails": "fails", "failure": "fails", "failure scenario": "fails",
        "severity": "severity", "confidence": "confidence", "code": "code", "quoted code": "code",
        "evidence": "code", "category": "category", "kind": "category"}
KEY_RE = re.compile(r"^\s*(?:[-*]\s+)?[*_`]*\s*(" + "|".join(sorted(map(re.escape, KEYS), key=len, reverse=True))
                    + r")\s*[*_`]*\s*:\s*[*_`]*\s?(.*)$", re.I)
START_RE = re.compile(r"^\s*[*_`#\s]*=+\s*FINDINGS\s*=+[*_`\s]*$", re.I)
END_RE = re.compile(r"^\s*[*_`#\s]*=+\s*END\s+FINDINGS\s*=+[*_`\s]*$", re.I)
NONE_RE = re.compile(r"^\s*[*_`]*\s*NO\s+FINDINGS\b", re.I)
# Keep old headings readable without implying the role selects a particular provider.
SECTION_LETTER = {"General review": ("C", "codex"), "Security review": ("S", "codex-security"),
                  "Codex": ("C", "codex"), "Codex security": ("S", "codex-security")}
SECTION_RE = re.compile(r"^## (" + "|".join(SECTION_LETTER) + r") \(([^)]*)\): exit (\S+)\s*$")
FENCE_RE = re.compile(r"^(`{3,})markdown\s*$")
MARKDOWN_FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})(.*)$")
STOP = set("the a an and or of to in on at is are be it its this that for with as by from when not no if then "
           "into can will does do has have was were which who what but so than any all only also".split())


def norm_sev(s):
    t = re.sub(r"[^a-z]", "", (s or "").lower())
    for name in SEVERITIES:
        if t.startswith(re.sub(r"[^a-z]", "", name.lower())):
            return name
    return "?"


def norm_conf(s):
    t = (s or "").strip().lower()
    for name in ("high", "medium", "low"):
        if t.startswith(name[:3]):
            return name
    return "?"


def closes_fence(line, fence):
    line = line.strip()
    return len(line) >= len(fence) and not line.strip(fence[0])


def finding_structure(lines):
    """Mask code for key/marker parsing but recognize fences that wrap the findings."""
    structure, wrappers = [], set()
    wrapper, fence = None, None
    in_findings = False
    for i, raw in enumerate(lines):
        line = raw.rstrip()
        if fence:
            if closes_fence(line, fence):
                fence = None
            structure.append("")
        elif wrapper and closes_fence(line, wrapper):
            wrappers.add(i)
            wrapper = None
            in_findings = False
            structure.append("")
        elif m := MARKDOWN_FENCE_RE.match(line):
            mark = m[1]
            j = i + 1
            while j < len(lines) and not lines[j].strip():
                j += 1
            next_line = lines[j] if j < len(lines) else ""
            key = KEY_RE.match(next_line)
            if not wrapper and not in_findings and (START_RE.match(next_line) or NONE_RE.match(next_line)
                                                    or (key and key[1].lower() == "id")):
                wrapper = mark
                wrappers.add(i)
            else:
                fence = mark
            structure.append("")
        else:
            if START_RE.match(line):
                in_findings = True
            elif END_RE.match(line):
                in_findings = False
            elif key := KEY_RE.match(line):
                if key[1].lower() == "id":
                    in_findings = True
            structure.append(line)
    return structure, wrappers


def parse_findings(text, *, full_text=False):
    """Return (findings, status), optionally including each original Markdown block in `text`."""
    lines = text.split("\n")
    structure, wrappers = finding_structure(lines)
    # The last marked block plus any immediately preceding closed blocks without prose between them.
    blocks, i = [], 0
    while i < len(lines):
        if not START_RE.match(structure[i]):
            i += 1
            continue
        j = i + 1
        while j < len(lines) and not END_RE.match(structure[j]) and not START_RE.match(structure[j]):
            j += 1
        closed = j < len(lines) and bool(END_RE.match(structure[j]))
        blocks.append((i, j, closed))
        i = j + 1 if closed else j
    if blocks:
        k = len(blocks) - 1
        while k > 0 and blocks[k - 1][2] and not any(
                l.strip() for l in lines[blocks[k - 1][1] + 1:blocks[k][0]]):
            k -= 1
        ranges, status = [(s + 1, e) for s, e, _ in blocks[k:]], "ok"
    else:
        ranges, status = [(0, len(lines))], "unmarked"
    findings, none = [], False
    for start, end in ranges:
        cur, field, raw_block = None, None, None
        for i in range(start, end):
            if i in wrappers:
                continue
            raw, line = lines[i], structure[i]
            m = KEY_RE.match(line)
            if m and KEYS[m[1].lower()] == "id":
                if raw_block is not None:
                    cur["text"] = "\n".join(raw_block).rstrip("\n")
                val = m[2].strip().strip("*`").strip()
                cur = {"id": val or f"F{len(findings) + 1}"}
                findings.append(cur)
                field = "id"
                raw_block = [raw] if full_text else None
                continue
            if raw_block is not None:
                raw_block.append(raw)
            if cur is None:
                none |= bool(NONE_RE.match(line))
            elif m:
                field, val = KEYS[m[1].lower()], m[2].strip().strip("*`").strip()
                cur[field] = val if field != "code" else (val + "\n" if val and val != "|" else "")
            elif field == "code" and raw.strip():
                cur["code"] = cur.get("code", "") + raw.rstrip() + "\n"
            elif field in ("fails", "claim") and line:
                cur[field] = (cur.get(field, "") + " " + line.strip()).strip()
        if raw_block is not None:
            cur["text"] = "\n".join(raw_block).rstrip("\n")
    if not findings:
        return [], "none" if none else ("ok" if status == "ok" else "missing")
    for f in findings:
        f["severity"] = norm_sev(f.get("severity"))
        f["confidence"] = norm_conf(f.get("confidence"))
        f.setdefault("where", "")
        f.setdefault("claim", "")
        f.setdefault("fails", "")
        c = re.sub(r"[^a-z]", "", (f.get("category") or "").lower())
        f["category"] = c if c in ("security", "bug", "enhancement", "provenance") else ""
        f["code"] = f.get("code", "").rstrip("\n")
    return findings, status


def parse_combined(text):
    """Split a second-opinion file into reviewer sections: [(label, model, exit, answer_text_or_None)]."""
    lines, out, i = text.split("\n"), [], 0
    while i < len(lines):
        m = SECTION_RE.match(lines[i])
        if not m:
            i += 1
            continue
        label, model, rc = m.groups()
        i += 1
        answer = None
        while i < len(lines) and not SECTION_RE.match(lines[i]):
            fm = FENCE_RE.match(lines[i])
            if fm:
                fence, j = fm.group(1), i + 1
                while j < len(lines) and lines[j].rstrip() != fence:
                    j += 1
                if j < len(lines):
                    answer = "\n".join(lines[i + 1:j])
                    i = j + 1
                    break
            i += 1
        out.append((label, model, rc, answer))
    return out


def split_where(w):
    """'a/b.sh:12-20' -> ('a/b.sh', 12, 20); 'Section 3' -> ('section 3', None, None)."""
    w = w.strip().strip("`").strip()
    w = re.split(r"\s+\(", w)[0].strip()
    m = re.match(r"^(.*?):L?(\d+)(?:\s*[-–,]\s*L?(\d+))?\b", w)
    if m and m.group(1):
        a = int(m.group(2))
        b = int(m.group(3)) if m.group(3) else a
        path = m.group(1)
    else:
        a = b = None
        path = w
    path = re.sub(r"^(\./|[ab]/)", "", path.strip()).lower()
    return path, a, min(a, b) if a is not None else None, max(a, b) if a is not None else None


def same_path(p, q):
    if not p or not q:
        return False
    return p == q or p.endswith("/" + q) or q.endswith("/" + p)


def tokens(s):
    return {t for t in re.findall(r"[a-z0-9_]+", s.lower()) if len(t) >= 3 and t not in STOP}


def near(f, g, window):
    pf, _, a1, b1 = f["_loc"]
    pg, _, a2, b2 = g["_loc"]
    if not same_path(pf, pg):
        return False
    if a1 is None or a2 is None:
        return a1 is None and a2 is None  # same plan section / same file with no line
    return a1 - window <= b2 and a2 - window <= b1


def similar(f, g, threshold=0.6):
    a, b = tokens(f["claim"]), tokens(g["claim"])
    if len(a) < 4 or len(b) < 4:
        return False
    return len(a & b) / len(a | b) >= threshold


