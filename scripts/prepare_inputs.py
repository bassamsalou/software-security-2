"""Reconstruct third-party source/rule inputs; fail on a changed snapshot."""
import hashlib
import json
import urllib.request
import urllib.error
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RULE_HASH = "fe02c5825aed72db1cfd630f1c58c58e11ce12ab95fcaf92c98c90c81d908b76"

def get(url):
    with urllib.request.urlopen(url, timeout=60) as response:
        return response.read()

def sha(data):
    return hashlib.sha256(data).hexdigest()

def verified_file(path, url, expected):
    if path.exists() and sha(path.read_bytes())==expected:
        return
    data=get(url)
    if sha(data)!=expected:
        raise RuntimeError(f"Hash mismatch: {url}. Refusing a different experimental input.")
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_bytes(data)

def main():
    verified_file(ROOT/"config/semgrep-python.yml","https://semgrep.dev/c/p/python",RULE_HASH)
    provenance=json.loads((ROOT/"metadata/real_source_provenance.json").read_text())
    for case in provenance:
        prefix=f"https://raw.githubusercontent.com/{case['repo']}/{case['tag']}/"
        dest=ROOT/"benchmark/real_world"/case["id"]
        for path, digest in case["source_hashes"].items():
            verified_file(dest/path,prefix+path,digest)
        license=case["license_path"]
        if not (dest/license).exists():
            (dest/license).write_bytes(get(prefix+license))
        try:
            if not (dest/"NOTICE").exists():
                (dest/"NOTICE").write_bytes(get(prefix+"NOTICE"))
        except urllib.error.HTTPError as error:
            if error.code!=404:
                raise
        print("Verified",case["id"],case["tag"])
    print("All required source files and the rule pack match the recorded hashes.")

if __name__=="__main__":
    main()
