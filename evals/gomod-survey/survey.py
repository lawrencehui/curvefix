"""Survey the go line in go.mod across the most-starred Go repos on GitHub.

Population: top N repos by stars with language:Go (GitHub search API, as of run date).
For each: root go.mod on the default branch; go line; any godebug tlsmlkem setting;
whether the repo root has main.go or a cmd/ dir (rough proxy for "builds a program",
which is what matters: GODEBUG defaults come from the MAIN module's go.mod).
"""
import base64, json, re, subprocess, sys
from concurrent.futures import ThreadPoolExecutor

N = int(sys.argv[1]) if len(sys.argv) > 1 else 300


def gh(path):
    r = subprocess.run(["gh", "api", path], capture_output=True, text=True)
    if r.returncode != 0:
        return None
    return json.loads(r.stdout)


repos = []
for page in range(1, N // 100 + 1):
    d = gh(f"search/repositories?q=language:go&sort=stars&order=desc&per_page=100&page={page}")
    if d is None:
        sys.exit(f"search failed on page {page}")
    repos += [x["full_name"] for x in d["items"]]
repos = repos[:N]


def probe(name):
    gm = gh(f"repos/{name}/contents/go.mod")
    if not gm or "content" not in gm:
        return {"repo": name, "gomod": False}
    text = base64.b64decode(gm["content"]).decode("utf-8", "replace")
    m = re.search(r"^go\s+(\d+)\.(\d+)", text, re.M)
    dbg = re.search(r"tlsmlkem\s*=\s*(\d)", text)
    top = gh(f"repos/{name}/contents/") or []
    names = {e["name"] for e in top if isinstance(e, dict)}
    return {
        "repo": name,
        "gomod": True,
        "go": (int(m.group(1)), int(m.group(2))) if m else None,
        "tlsmlkem": dbg.group(1) if dbg else None,
        "program": "main.go" in names or "cmd" in names,
    }


with ThreadPoolExecutor(8) as ex:
    rows = list(ex.map(probe, repos))

json.dump(rows, open(sys.argv[2] if len(sys.argv) > 2 else "gomod_rows.json", "w"), indent=1)

has = [r for r in rows if r["gomod"] and r["go"]]
old = [r for r in has if r["go"] < (1, 24)]
fixed = [r for r in old if r["tlsmlkem"] == "1"]
prog = [r for r in has if r["program"]]
prog_old = [r for r in prog if r["go"] < (1, 24)]
print(f"repos surveyed: {len(rows)}")
print(f"with root go.mod and a go line: {len(has)}")
print(f"go line below 1.24: {len(old)} ({100*len(old)/len(has):.1f}%)")
print(f"  of those with godebug tlsmlkem=1: {len(fixed)}")
print(f"explicit tlsmlkem=0 anywhere: {sum(1 for r in has if r['tlsmlkem']=='0')}")
print(f"program-like (root main.go or cmd/): {len(prog)}; below 1.24: {len(prog_old)} ({100*len(prog_old)/max(1,len(prog)):.1f}%)")
from collections import Counter
c = Counter(f"{a}.{b}" for a, b in (r["go"] for r in has))
print("go line distribution:", sorted(c.items(), key=lambda kv: tuple(map(int, kv[0].split(".")))))
print("program-like repos below 1.24:", [r["repo"] for r in prog_old][:40])
