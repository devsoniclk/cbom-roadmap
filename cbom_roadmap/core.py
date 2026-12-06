"""CycloneDX 1.6 CBOM in, migration roadmap out.

Reads cryptographic-asset components (cryptoProperties) and the dependency
graph, finds systems that rely on quantum-vulnerable public key cryptography,
scores each by harvest-now-decrypt-later exposure and reach, estimates effort,
and schedules the work into waves that respect dependencies (a shared library
is migrated before the applications that depend on it) and team capacity.
"""
import json, re
from collections import defaultdict

_L, _R = r"(?<![a-z0-9-])", r"(?![a-z0-9])"
# short tokens must stand alone ("DSA" but not "ML-DSA"); long ones may sit inside names like X25519MLKEM768
VULN = re.compile(_L + r"(rsa|ecdsa|ecdhe?|ecc|dsa|dhe?|ffdhe?|elgamal)" + _R +
                  r"|x25519|x448|ed25519|ed448|secp\d+[rk]1|p-?(256|384|521)(?![0-9])|brainpool", re.I)
PQ = re.compile(r"ml-?kem|kyber|ml-?dsa|dilithium|slh-?dsa|sphincs|fn-?dsa|falcon|frodo|classic-?mceliece|xmss|"
                + _L + r"(lms|hss|hqc|bike)" + _R, re.I)
WEAK = re.compile(_L + r"(des|3des|tdea|rc4|md5|sha-?1)" + _R, re.I)

# default effort in engineer hours per affected item, by how the crypto is used
EFFORT = {"protocol": 40, "certificate": 8, "algorithm": 24, "related-crypto-material": 6, "library": 80, "default": 16}


def load_cbom(path):
    with open(path) as f:
        d = json.load(f)
    if d.get("bomFormat") != "CycloneDX":
        raise ValueError("not a CycloneDX document")
    return d


def classify(comp):
    cp = comp.get("cryptoProperties") or {}
    ap = cp.get("algorithmProperties") or {}
    text = " ".join(str(x) for x in [comp.get("name", ""), ap.get("parameterSetIdentifier", ""), ap.get("curve", ""),
                                     cp.get("oid", ""), (cp.get("protocolProperties") or {}).get("type", ""),
                                     " ".join(s.get("name", "") for s in (cp.get("protocolProperties") or {}).get("cipherSuites", []))])
    lvl = ap.get("nistQuantumSecurityLevel")
    prim = ap.get("primitive", "")
    if PQ.search(text) and not VULN.search(text):
        status = "pq-safe"
    elif PQ.search(text) and VULN.search(text):
        status = "hybrid"
    elif VULN.search(text) or (lvl == 0 and prim in ("pke", "signature", "key-agree", "kem")):
        status = "quantum-vulnerable"
    elif WEAK.search(text):
        status = "classically-weak"
    else:
        status = "ok"
    kind = "signature" if prim == "signature" or re.search(r"dsa|sign|ed25519|ed448", text, re.I) else "confidentiality"
    return {"status": status, "kind": kind, "assetType": cp.get("assetType", "default")}


def _props(comp):
    return {p.get("name"): p.get("value") for p in comp.get("properties", [])}


def work_items(cbom, hour_rate=0.0, effort=None):
    effort = {**EFFORT, **(effort or {})}
    comps = {c["bom-ref"]: c for c in cbom.get("components", []) if "bom-ref" in c}
    deps = {d["ref"]: d.get("dependsOn", []) for d in cbom.get("dependencies", [])}
    crypto = {r: classify(c) for r, c in comps.items() if c.get("type") == "cryptographic-asset"}
    items = {}
    for ref, c in comps.items():
        if c.get("type") == "cryptographic-asset":
            continue
        bad = [d for d in deps.get(ref, []) if crypto.get(d, {}).get("status") in ("quantum-vulnerable", "classically-weak")]
        if not bad:
            continue
        pr = _props(c)
        shelf = float(pr.get("data:shelf-life-years", 5))
        external = str(pr.get("exposure", "internal")).lower() in ("internet", "external", "partner")
        conf = any(crypto[b]["kind"] == "confidentiality" and crypto[b]["status"] == "quantum-vulnerable" for b in bad)
        hours = sum(effort.get(crypto[b]["assetType"], effort["default"]) for b in bad)
        if c.get("type") == "library":
            hours += effort["library"]
        # harvest now, decrypt later: long-lived confidential data scores highest
        score = (shelf * (3 if conf else 1)) + (5 if external else 0) + (2 * sum(1 for d in deps.values() if ref in d))
        items[ref] = {"ref": ref, "name": c.get("name", ref), "type": c.get("type"), "findings": [
                        {"asset": comps[b].get("name", b), "status": crypto[b]["status"], "kind": crypto[b]["kind"]} for b in bad],
                      "score": round(score, 1), "hours": hours, "cost": hours * hour_rate,
                      "blocked_by": [d for d in deps.get(ref, []) if d in comps and comps[d].get("type") != "cryptographic-asset"]}
    for it in items.values():
        it["blocked_by"] = [b for b in it["blocked_by"] if b in items]
    return items


def schedule(items, capacity_hours=320):
    """Greedy waves: highest score first, never before its blockers, within capacity per wave."""
    if capacity_hours <= 0:
        raise ValueError("capacity must be positive")
    # detect cycles
    state = {}
    def visit(n, path):
        if state.get(n) == 1:
            raise ValueError("dependency cycle: " + " -> ".join(path + [n]))
        if state.get(n) == 2:
            return
        state[n] = 1
        for b in items[n]["blocked_by"]:
            visit(b, path + [n])
        state[n] = 2
    for n in items:
        visit(n, [])
    done, waves = {}, []
    remaining = set(items)
    while remaining:
        wave, used = [], 0
        ready = sorted((r for r in remaining if all(b in done for b in items[r]["blocked_by"])),
                       key=lambda r: -items[r]["score"])
        for r in ready:
            h = items[r]["hours"]
            if used + h <= capacity_hours or not wave:
                wave.append(r); used += h
        for r in wave:
            done[r] = len(waves) + 1; remaining.discard(r)
        waves.append({"wave": len(waves) + 1, "items": wave, "hours": used,
                      "cost": sum(items[r]["cost"] for r in wave)})
    return waves


def inventory_summary(cbom):
    s = defaultdict(int)
    for c in cbom.get("components", []):
        if c.get("type") == "cryptographic-asset":
            s[classify(c)["status"]] += 1
    return dict(s)
