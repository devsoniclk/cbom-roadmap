# cbom-roadmap

Turn a cryptographic inventory into a costed post-quantum migration plan.

Open source scanners now produce CycloneDX 1.6 CBOMs (cryptography bills of materials) listing every algorithm, certificate and protocol a system uses. The next question is the one boards ask: what do we fix first, in what order, how long will it take and what will it cost? That planning step is mostly sold as commercial services. cbom-roadmap does it from the CBOM alone.

```
cbom-roadmap examples/cbom.json --rate 120 --capacity 320
cbom-roadmap cbom.json --format markdown > roadmap.md
cbom-roadmap cbom.json --format json --effort my-effort.json
```

## Install

```bash
pip install "git+https://github.com/devsoniclk/cbom-roadmap.git"
```

## How it works

* **Classify** each cryptographic asset as quantum vulnerable (RSA, elliptic curve, finite-field Diffie-Hellman), hybrid, PQ safe (ML-KEM, ML-DSA, SLH-DSA, FN-DSA, LMS, XMSS) or classically weak (SHA-1, DES, RC4, MD5), using names, curves, cipher suites and `nistQuantumSecurityLevel`.
* **Score** each application or library that depends on vulnerable crypto: data shelf life (property `data:shelf-life-years`) weighted three times for confidentiality, because recorded traffic can be decrypted later; external exposure (property `exposure`); and how many systems depend on it.
* **Estimate** effort in engineer hours per asset type (override with `--effort`), and cost at `--rate`.
* **Schedule** waves of work within team capacity, highest score first, never migrating a system before the shared libraries it depends on. Dependency cycles are reported.

## Limits

Effort defaults are starting points, not benchmarks; calibrate them on your first wave. The score is a transparent heuristic you can read in the code, not a standard.

## Related work

CBOMkit, QuantumShield and other tools generate CBOMs; cbomctl works on them; commercial products such as IBM Quantum Safe and SandboxAQ AQtive Guard offer prioritisation. We found no open source tool that produces a sequenced, costed roadmap from a CBOM.

MIT licensed. No dependencies.
