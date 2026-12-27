"""Check the PDP and gateway binaries against the upstream checksum files kept in downloads/."""
import hashlib, json, pathlib, sys
ROOT = pathlib.Path(__file__).resolve().parents[1]
D = ROOT / "downloads"
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def listed(sumfile, name):
    for line in (D / sumfile).read_text().splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].lstrip("*").endswith(name): return parts[0]
checks = {
    "cerbos_0.58.0_Linux_x86_64.tar.gz": (sha(D / "cerbos.tgz"), listed("cerbos_checksums.txt", "cerbos_0.58.0_Linux_x86_64.tar.gz")),
    "openfga_1.23.1_linux_amd64.tar.gz": (sha(D / "openfga.tgz"), listed("checksums_openfga.txt", "openfga_1.23.1_linux_amd64.tar.gz")),
    "agentgateway-linux-amd64 (1.8.1)": (sha(D / "agentgateway"), listed("agentgateway.sha256", "agentgateway-linux-amd64")),
}
ok = all(a == b and a for a, b in checks.values())
out = {k: {"sha256": a, "published": b, "match": a == b} for k, (a, b) in checks.items()}
(ROOT / "results").mkdir(exist_ok=True)
(ROOT / "results" / "binaries.json").write_text(json.dumps(out, indent=1))
print(json.dumps(out, indent=1)); sys.exit(0 if ok else 1)
