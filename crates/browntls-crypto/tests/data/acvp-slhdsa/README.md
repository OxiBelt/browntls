# NIST ACVP SLH-DSA vectors

These files are trimmed copies of the SLH-DSA (FIPS 205) test vectors of the
NIST Automated Cryptographic Validation Protocol server, used by the
known-answer tests in `src/slhdsa/kat_tests.rs`.

- Upstream repository: <https://github.com/usnistgov/ACVP-Server>
- Commit: `975de31eb83d87039ec88934fdc47d8c312b892d`
- Source files (each `internalProjection.json`, which holds the prompts
  together with the expected results), with their SHA-256 digests:
  - `gen-val/json-files/SLH-DSA-keyGen-FIPS205/internalProjection.json`:
    `d7c53a1b6450087047b57aae83a5a51a0ac89ecdb23ebe071e83fbb69ae9d920`
  - `gen-val/json-files/SLH-DSA-sigGen-FIPS205/internalProjection.json`:
    `62b42e7c27fda5de8a94aba2943ae413b59b6ea08141f3bc035b1eceae235dba`
  - `gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json`:
    `a013fc2104f4ed4799d96d51141f65b965969b2cf10646626a021b6d456ce792`
- Local files: `SLH-DSA-keyGen-FIPS205.json`, `SLH-DSA-sigGen-FIPS205.json`,
  `SLH-DSA-sigVer-FIPS205.json`.

## Trimming

The files were modified (December 2026) to keep the repository small (from
about 69 MB to 5.1 MB). The JSON structure, field names and values are
unchanged; only groups, cases and fields were removed, and the `deferred`
field is dropped everywhere:

- `keyGen`: every case (12 groups, 120 cases).
- `sigGen` (48 groups, 80 cases): the SLH-DSA-*-128s and -128f sets keep
  every group (pure, pre-hash and internal interfaces, each deterministic and
  hedged); the larger sets keep half of the groups, alternating the
  interface and determinism with the set so that every combination stays
  covered across sets. Pre-hash groups keep every case whose hash function
  browntls implements for the -128s sets, and the RFC 9909 function of the
  set otherwise; other groups keep their case with the shortest message. The
  `pk` field is removed (signing uses `sk`).
- `sigVer` (12 groups, 43 cases): one group per set, the interface
  alternating with the set; pre-hash groups only with hash functions
  browntls implements. For each failure `reason` the case with the shortest
  message is kept; for the larger sets only the valid cases and the modified
  hypertree signature. The `sk` and `additionalRandomness` fields are
  removed.

The trimmed files are reproduced exactly with Python 3, given the directory
holding the three upstream files saved as
`SLH-DSA-{keyGen,sigGen,sigVer}-FIPS205.internalProjection.json` and an
output directory:

```python
import json, pathlib, sys

src, dst = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
SETS = [f"SLH-DSA-{f}-{c}{v}" for f in ("SHA2", "SHAKE")
        for c in (128, 192, 256) for v in "sf"]
SMALL = {s for s in SETS if s.endswith(("128s", "128f"))}
# The pre-hash functions browntls implements, and the RFC 9909 ones.
SUPPORTED = {"SHA2-224", "SHA2-256", "SHA2-384", "SHA2-512", "SHA3-256",
             "SHA3-384", "SHA3-512", "SHAKE-128", "SHAKE-256"}
def rfc9909(s):
    if "SHAKE" in s:
        return "SHAKE-128" if "128" in s else "SHAKE-256"
    return "SHA2-256" if "128" in s else "SHA2-512"
IFACES = ["pure", "preHash", "none"]  # external pure, external pre-hash, internal
def shortest(tests):
    return min(tests, key=lambda t: (len(t["message"]), t["tcId"]))
def drop(t, *keys):
    return {k: v for k, v in t.items() if k not in keys + ("deferred",)}

for mode in ("keyGen", "sigGen", "sigVer"):
    name = f"SLH-DSA-{mode}-FIPS205"
    data = json.loads((src / f"{name}.internalProjection.json").read_text())
    groups = []
    for g in data["testGroups"]:
        s = g["parameterSet"]
        tests = g["tests"]
        if mode == "keyGen":
            tests = [drop(t) for t in tests]
        elif mode == "sigGen":
            i = IFACES.index(g["preHash"])
            det = 1 if g["deterministic"] else 0
            if s not in SMALL and (i + det) % 2 != SETS.index(s) % 2:
                continue
            if g["preHash"] == "preHash":
                if s.endswith("128s"):
                    ok = SUPPORTED
                else:
                    ok = {rfc9909(s)}
                tests = [t for t in tests if t["hashAlg"] in ok]
                tests.sort(key=lambda t: t["tcId"])
            else:
                tests = [shortest(tests)]
            tests = [drop(t, "pk") for t in tests]
        else:
            i = IFACES.index(g["preHash"])
            if i != SETS.index(s) % 3:
                continue
            if g["preHash"] == "preHash":
                tests = [t for t in tests if t["hashAlg"] in SUPPORTED]
            reasons = {}
            for t in tests:
                r = t["reason"]
                if r not in reasons or len(t["message"]) < len(reasons[r]["message"]):
                    reasons[r] = t
            if s not in SMALL:
                reasons = {r: t for r, t in reasons.items()
                           if r.startswith("valid") or r == "modified signature - SIGHT"}
            tests = sorted(reasons.values(), key=lambda t: t["tcId"])
            tests = [drop(t, "sk", "additionalRandomness") for t in tests]
        groups.append(dict(g, tests=tests))
    data["testGroups"] = groups
    (dst / f"{name}.json").write_text(json.dumps(data, indent=1) + "\n")
```

SHA-256 digests of the trimmed files:

| File | SHA-256 |
| --- | --- |
| `SLH-DSA-keyGen-FIPS205.json` | `79e4a2cba851ca2dc4b0118800ac58292b8d278395771a99cc3f3c9ea858eded` |
| `SLH-DSA-sigGen-FIPS205.json` | `f380da22e63452312683d1a6daabb0d06d08d78b7fb6c55bbd806f9ba2c7ebe4` |
| `SLH-DSA-sigVer-FIPS205.json` | `551fd5e0195988fa966796932afaac5f6fb987a11054f0239981208a4fb16dce` |

## Licence

The upstream repository states the NIST software licence in its `README.md`
(it has no separate licence file); the notice is reproduced here in full, as
it requires:

> NIST-developed software is provided by NIST as a public service. You may
> use, copy, and distribute copies of the software in any medium, provided
> that you keep intact this entire notice. You may improve, modify, and
> create derivative works of the software or any portion of the software, and
> you may copy and distribute such modifications or works. Modified works
> should carry a notice stating that you changed the software and should note
> the date and nature of any such change. Please explicitly acknowledge the
> National Institute of Standards and Technology as the source of the
> software.
>
> NIST-developed software is expressly provided "AS IS." NIST MAKES NO
> WARRANTY OF ANY KIND, EXPRESS, IMPLIED, IN FACT, OR ARISING BY OPERATION OF
> LAW, INCLUDING, WITHOUT LIMITATION, THE IMPLIED WARRANTY OF MERCHANTABILITY,
> FITNESS FOR A PARTICULAR PURPOSE, NON-INFRINGEMENT, AND DATA ACCURACY. NIST
> NEITHER REPRESENTS NOR WARRANTS THAT THE OPERATION OF THE SOFTWARE WILL BE
> UNINTERRUPTED OR ERROR-FREE, OR THAT ANY DEFECTS WILL BE CORRECTED. NIST
> DOES NOT WARRANT OR MAKE ANY REPRESENTATIONS REGARDING THE USE OF THE
> SOFTWARE OR THE RESULTS THEREOF, INCLUDING BUT NOT LIMITED TO THE
> CORRECTNESS, ACCURACY, RELIABILITY, OR USEFULNESS OF THE SOFTWARE.
>
> You are solely responsible for determining the appropriateness of using and
> distributing the software and you assume all risks associated with its use,
> including but not limited to the risks and costs of program errors,
> compliance with applicable laws, damage to or loss of data, programs or
> equipment, and the unavailability or interruption of operation. This
> software is not intended to be used in any situation where a failure could
> cause risk of injury or damage to property. The software developed by NIST
> employees is not subject to copyright protection within the United States.

The vectors are the work of the National Institute of Standards and
Technology.
