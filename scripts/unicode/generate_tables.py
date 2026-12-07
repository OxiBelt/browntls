#!/usr/bin/env python3
"""Generate the Unicode tables of browntls-core's text preparation.

SRP (RFC 5054 §2.3) prepares user names and passwords with SASLprep (RFC
4013), a stringprep profile (RFC 3454) fixed to Unicode 3.2. TLS-PWD (RFC
8492) uses the OpaqueString profile of PRECIS (RFC 8265, RFC 8264), which
follows the current Unicode version. This script writes:

- `crates/browntls-core/src/unicode/nfkc32.rs`: normalisation form KC of
  Unicode 3.2, taken from Python's frozen `unicodedata.ucd_3_2_0` (the
  database IDNA2003 and stringprep implementations use);
- `crates/browntls-core/src/unicode/stringprep.rs`: the RFC 3454 tables
  SASLprep uses (B.1, C.1.2, the prohibited tables of RFC 4013 §2.3, A.1,
  D.1, D.2), from Python's `stringprep` module;
- `crates/browntls-core/src/unicode/nfc.rs` and `precis.rs`: normalisation
  form C, the FreeformClass derived property (RFC 8264 §8, §9) and the
  context rule data (RFC 5892 Appendix A) of the Unicode version of the
  pinned ICU release below;
- `crates/browntls-core/src/unicode/expected.rs` and
  `crates/browntls-core/tests/fixtures/unicode/normalization.txt`: test
  oracles. The form C expectations come from the Unicode conformance file
  `NormalizationTest.txt`, the 3.2 form KC ones from `ucd_3_2_0`, the
  SASLprep ones from a reference implementation over Python's `stringprep`
  module, and the OpaqueString ones from a reference implementation over
  the generated property (whose form C passes the conformance file).

Usage: generate_tables.py [--cache DIR]

The Unicode Character Database files are fetched from the ICU release
below (the unicode.org server is not reachable from every build
environment) and checked against pinned SHA-256 digests.
"""

import argparse
import hashlib
import pathlib
import stringprep
import sys
import unicodedata
import urllib.request

ICU_TAG = "release-79.1"
UNICODE_VERSION = "18.0.0"
ICU_BASE = (
    "https://raw.githubusercontent.com/unicode-org/icu/"
    + ICU_TAG
    + "/icu4c/source/data/unidata/"
)
SOURCES = {
    "UnicodeData.txt": "0736451de439ae7baf1425136617da495e09ee5afbe6e394374db7009ea08950",
    "DerivedCoreProperties.txt": "5e65e031d1f986861fc1029c57e73067ead2cde62b3d25bbb4ec7ea6c8094be8",
    "DerivedNormalizationProps.txt": "a8520eb851d4eaeb7d5a97735b4b740c9af401dee4210303ee5d9f4946f902c2",
    "ppucd.txt": "65ae1bd5c81539dadc37db35d04cab353bb50ee5dcf1a9eb062597f4671f9625",
    "NormalizationTest.txt": "790fa1d646580b8e303a5d7184a54a477e59948f8ff993176f253c396635cfd9",
}

REPO = pathlib.Path(__file__).resolve().parents[2]
OUT = REPO / "crates/browntls-core/src/unicode"
FIXTURE = REPO / "crates/browntls-core/tests/fixtures/unicode/normalization.txt"

MAX = 0x110000
SURROGATES = range(0xD800, 0xE000)
S_BASE, L_BASE, V_BASE, T_BASE = 0xAC00, 0x1100, 0x1161, 0x11A7
L_COUNT, V_COUNT, T_COUNT = 19, 21, 28
N_COUNT = V_COUNT * T_COUNT
S_COUNT = L_COUNT * N_COUNT

U32 = unicodedata.ucd_3_2_0


def scalars():
    for cp in range(MAX):
        if cp not in SURROGATES:
            yield cp


# ------------------------------------------------------------------ sources


def fetch(cache):
    cache.mkdir(parents=True, exist_ok=True)
    paths = {}
    for name, digest in SOURCES.items():
        path = cache / name
        if not path.exists():
            with urllib.request.urlopen(ICU_BASE + name) as response:
                path.write_bytes(response.read())
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual != digest:
            sys.exit(f"{name}: SHA-256 {actual}, expected {digest}")
        paths[name] = path
    return paths


def data_lines(path):
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            yield [field.strip() for field in line.split(";")]


def code_range(text):
    if ".." in text:
        first, last = text.split("..")
        return range(int(first, 16), int(last, 16) + 1)
    return range(int(text, 16), int(text, 16) + 1)


class Ucd:
    """The properties of the current Unicode version this script needs."""

    def __init__(self, paths):
        self.gc = ["Cn"] * MAX
        self.ccc = [0] * MAX
        self.decomposition = {}
        first = None
        for fields in data_lines(paths["UnicodeData.txt"]):
            cp = int(fields[0], 16)
            name, gc = fields[1], fields[2]
            if name.endswith(", First>"):
                first = cp
                continue
            start = first if name.endswith(", Last>") else cp
            first = None
            for c in range(start, cp + 1):
                self.gc[c] = gc
                self.ccc[c] = int(fields[3])
            if fields[5]:
                self.decomposition[cp] = fields[5]
        version = paths["DerivedCoreProperties.txt"].read_text().splitlines()[0]
        if UNICODE_VERSION not in version:
            sys.exit(f"unexpected UCD version: {version}")
        self.default_ignorable = self.binary(
            paths["DerivedCoreProperties.txt"], "Default_Ignorable_Code_Point"
        )
        self.composition_exclusion = self.binary(
            paths["DerivedNormalizationProps.txt"], "Full_Composition_Exclusion"
        )
        # ppucd.txt has no Hangul_Syllable_Type. The Grapheme_Cluster_Break
        # values L, V and T include its values L, V and T (UAX #29), but
        # since Unicode 16 GCB=V also covers Kirat Rai vowel signs, which
        # are not conjoining jamo. Hangul_Syllable_Type L, V and T is the
        # GCB value restricted to the Hangul Jamo blocks, checked against
        # the ranges of HangulSyllableType.txt.
        props = self.ppucd(paths["ppucd.txt"], ("jt", "sc", "GCB", "gc", "ccc"))
        self.joining_type, self.script, gcb, ppucd_gc, ppucd_ccc = props
        self.hangul_type = [None] * len(gcb)
        for lo, hi in JAMO_BLOCKS:
            self.hangul_type[lo : hi + 1] = gcb[lo : hi + 1]
        jamo = {cp for cp, v in enumerate(self.hangul_type) if v in ("L", "V", "T")}
        if jamo != {cp for lo, hi in HANGUL_JAMO_LVT for cp in range(lo, hi + 1)}:
            sys.exit("Hangul_Syllable_Type L/V/T differs from the known ranges")
        # The two sources agree on the general category and combining class.
        for cp in scalars():
            if ppucd_gc[cp] != self.gc[cp]:
                sys.exit(f"U+{cp:04X}: gc {self.gc[cp]} vs ppucd {ppucd_gc[cp]}")
            if int(ppucd_ccc[cp] or 0) != self.ccc[cp]:
                sys.exit(f"U+{cp:04X}: ccc {self.ccc[cp]} vs ppucd {ppucd_ccc[cp]}")

    @staticmethod
    def binary(path, name):
        out = set()
        for fields in data_lines(path):
            if len(fields) >= 2 and fields[1] == name:
                out.update(code_range(fields[0]))
        return out

    @staticmethod
    def ppucd(path, keys):
        """Resolves enumerated properties from ICU's preparsed UCD."""
        values = {key: [None] * MAX for key in keys}
        defaults = {}
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line or line.startswith("#"):
                continue
            fields = line.split(";")
            if fields[0] not in ("defaults", "block", "cp", "unassigned"):
                continue
            span = code_range(fields[1])
            given = dict(field.partition("=")[::2] for field in fields[2:])
            if fields[0] == "defaults":
                defaults = given
            elif fields[0] == "unassigned":
                # An unassigned range takes the defaults, not its block's;
                # a property without a default has no value there.
                given = {**{key: None for key in values}, **defaults, **given}
            for key, value in given.items():
                if key in values:
                    column = values[key]
                    for cp in span:
                        column[cp] = value
        return [values[key] for key in keys]


# ------------------------------------------------------------ emit helpers

HEADER = """// @generated by scripts/unicode/generate_tables.py: do not edit.
//
// {what}
"""


def chunks(items, per_line):
    for i in range(0, len(items), per_line):
        yield items[i : i + per_line]


def emit_array(name, ty, items, per_line, doc):
    lines = [f"/// {line}".rstrip() for line in doc.split("\n")]
    lines.append("#[rustfmt::skip]")
    lines.append(f"pub(super) static {name}: &[{ty}] = &[")
    for chunk in chunks(items, per_line):
        lines.append("    " + " ".join(f"{item}," for item in chunk))
    lines.append("];")
    return "\n".join(lines) + "\n"


def ranges(predicate):
    """Sorted inclusive ranges of the scalars satisfying `predicate`."""
    out = []
    start = None
    for cp in range(MAX + 1):
        inside = cp < MAX and cp not in SURROGATES and predicate(cp)
        if cp in SURROGATES:
            continue
        if inside and start is None:
            start = cp
        elif not inside and start is not None:
            out.append((start, cp - 1))
            start = None
    return out


def valued_ranges(value_of):
    """Maximal runs of scalars with the same value other than None."""
    out = []
    current = None
    for cp in range(MAX + 1):
        if cp in SURROGATES:
            continue
        value = value_of(cp) if cp < MAX else None
        if current and value == current[2] and cp == current[1] + 1:
            current[1] = cp
            continue
        if current:
            out.append(tuple(current))
        current = [cp, cp, value] if value is not None else None
    return out


def hexes(values):
    return [f"0x{v:04X}" for v in values]


def range_items(rs):
    return [f"(0x{a:04X}, 0x{b:04X})" for a, b in rs]


def emit_normalization(what, decomposition, ccc, composition):
    """Decomposition: cp -> full decomposition; ccc: cp -> class (nonzero);
    composition: (a, b) -> composite."""
    index = []
    data = []
    for cp in sorted(decomposition):
        seq = decomposition[cp]
        assert len(seq) < 32
        index.append(f"(0x{cp:04X}, {len(data) << 5 | len(seq)})")
        data.extend(seq)
    classes = valued_ranges(lambda cp: ccc.get(cp))
    pairs = sorted(composition.items())
    text = HEADER.format(what=what)
    text += "\n"
    text += emit_array(
        "DECOMPOSITION",
        "(u32, u32)",
        index,
        8,
        "Code points with a decomposition: the code point, then the\n"
        "offset of its full decomposition in `DECOMPOSITION_DATA`\n"
        "shifted left by five bits, ORed with its length. Hangul\n"
        "syllables are decomposed arithmetically instead.",
    )
    text += "\n"
    text += emit_array(
        "COMBINING_CLASS",
        "(u32, u32, u8)",
        [f"(0x{a:04X}, 0x{b:04X}, {v})" for a, b, v in classes],
        6,
        "Ranges of code points with a nonzero canonical combining class.",
    )
    text += "\n"
    text += emit_array(
        "COMPOSITION",
        "(u32, u32, u32)",
        [f"(0x{a:04X}, 0x{b:04X}, 0x{c:04X})" for (a, b), c in pairs],
        5,
        "Primary composites other than Hangul syllables, by the pair\n"
        "they compose from.",
    )
    data_text = HEADER.format(what=what) + "\n" + emit_array(
        "DECOMPOSITION_DATA", "u32", hexes(data), 14, "The full decompositions."
    )
    return text, data_text


# ------------------------------------------------------------ Unicode 3.2


def nfkc32_tables():
    decomposition = {}
    ccc = {}
    composition = {}
    for cp in scalars():
        c = chr(cp)
        if U32.combining(c):
            ccc[cp] = U32.combining(c)
        if S_BASE <= cp < S_BASE + S_COUNT:
            continue
        full = U32.normalize("NFKD", c)
        if full != c:
            decomposition[cp] = [ord(x) for x in full]
        single = U32.decomposition(c)
        if single and not single.startswith("<"):
            parts = [int(x, 16) for x in single.split()]
            if len(parts) == 2:
                pair = chr(parts[0]) + chr(parts[1])
                if U32.normalize("NFC", pair) == c:
                    composition[tuple(parts)] = cp
    return decomposition, ccc, composition


def write_nfkc32():
    decomposition, ccc, composition = nfkc32_tables()
    text, data = emit_normalization(
        "Normalisation form KC of Unicode 3.2.0 (Python's"
        " `unicodedata.ucd_3_2_0`),\n// for SASLprep (RFC 4013 §2.2).",
        decomposition,
        ccc,
        composition,
    )
    (OUT / "nfkc32.rs").write_text(text)
    (OUT / "nfkc32_data.rs").write_text(data)


# The stringprep tables of SASLprep (RFC 4013 §2).
def in_prohibited(c):
    return (
        stringprep.in_table_c12(c)
        or stringprep.in_table_c21_c22(c)
        or stringprep.in_table_c3(c)
        or stringprep.in_table_c4(c)
        or stringprep.in_table_c5(c)
        or stringprep.in_table_c6(c)
        or stringprep.in_table_c7(c)
        or stringprep.in_table_c8(c)
        or stringprep.in_table_c9(c)
    )


def write_stringprep():
    def table(name, test, doc):
        rs = ranges(lambda cp: test(chr(cp)))
        return emit_array(name, "(u32, u32)", range_items(rs), 6, doc) + "\n"

    text = HEADER.format(
        what="The RFC 3454 tables SASLprep (RFC 4013) uses, from Python's"
        " `stringprep`\n// module (Unicode 3.2.0)."
    )
    text += "\n"
    text += table(
        "MAPPED_TO_SPACE",
        stringprep.in_table_c12,
        "Table C.1.2, non-ASCII spaces: mapped to U+0020 (RFC 4013 §2.1).",
    )
    text += table(
        "MAPPED_TO_NOTHING",
        stringprep.in_table_b1,
        "Table B.1, commonly mapped to nothing (RFC 4013 §2.1).",
    )
    text += table(
        "PROHIBITED",
        in_prohibited,
        "Tables C.1.2, C.2.1, C.2.2, C.3, C.4, C.5, C.6, C.7, C.8 and C.9\n"
        "(RFC 4013 §2.3).",
    )
    text += table(
        "UNASSIGNED",
        stringprep.in_table_a1,
        "Table A.1, unassigned in Unicode 3.2 (RFC 4013 §2.5).",
    )
    text += table(
        "RAND_AL_CAT",
        stringprep.in_table_d1,
        "Table D.1, characters with bidirectional property R or AL.",
    )
    text += table(
        "L_CAT",
        stringprep.in_table_d2,
        "Table D.2, characters with bidirectional property L.",
    )
    text = text.rstrip("\n") + "\n"
    (OUT / "stringprep.rs").write_text(text)


def ref_saslprep(s):
    """The SASLprep of browntls: C.1.2 is mapped before B.1, so U+200B
    (in both) becomes a space."""
    s = "".join(" " if stringprep.in_table_c12(c) else c for c in s)
    s = "".join(c for c in s if not stringprep.in_table_b1(c))
    s = U32.normalize("NFKC", s)
    for c in s:
        if in_prohibited(c) or stringprep.in_table_a1(c):
            return None
    if any(stringprep.in_table_d1(c) for c in s):
        if any(stringprep.in_table_d2(c) for c in s):
            return None
        if not (stringprep.in_table_d1(s[0]) and stringprep.in_table_d1(s[-1])):
            return None
    return s


# ------------------------------------------------------- current Unicode


def full_canonical(ucd, cp, memo):
    if cp in memo:
        return memo[cp]
    if S_BASE <= cp < S_BASE + S_COUNT:
        index = cp - S_BASE
        out = [L_BASE + index // N_COUNT, V_BASE + index % N_COUNT // T_COUNT]
        if index % T_COUNT:
            out.append(T_BASE + index % T_COUNT)
        memo[cp] = out
        return out
    text = ucd.decomposition.get(cp)
    if not text or text.startswith("<"):
        memo[cp] = [cp]
        return memo[cp]
    out = []
    for part in text.split():
        out.extend(full_canonical(ucd, int(part, 16), memo))
    memo[cp] = out
    return out


def nfc_tables(ucd):
    memo = {}
    decomposition = {}
    composition = {}
    for cp in scalars():
        if S_BASE <= cp < S_BASE + S_COUNT:
            continue
        full = full_canonical(ucd, cp, memo)
        if full != [cp]:
            decomposition[cp] = full
        text = ucd.decomposition.get(cp)
        if text and not text.startswith("<"):
            parts = [int(x, 16) for x in text.split()]
            if len(parts) == 2 and cp not in ucd.composition_exclusion:
                composition[tuple(parts)] = cp
    ccc = {cp: ucd.ccc[cp] for cp in scalars() if ucd.ccc[cp]}
    return decomposition, ccc, composition


class Nfc:
    """A reference normaliser over the generated tables, for the
    OpaqueString oracle (checked against NormalizationTest.txt)."""

    def __init__(self, decomposition, ccc, composition):
        self.decomposition = decomposition
        self.ccc = ccc
        self.composition = composition

    def __call__(self, s):
        out = []
        for c in s:
            cp = ord(c)
            if S_BASE <= cp < S_BASE + S_COUNT:
                index = cp - S_BASE
                out.append(L_BASE + index // N_COUNT)
                out.append(V_BASE + index % N_COUNT // T_COUNT)
                if index % T_COUNT:
                    out.append(T_BASE + index % T_COUNT)
            else:
                out.extend(self.decomposition.get(cp, [cp]))
        # Canonical ordering.
        i = 0
        while i < len(out):
            j = i
            while j < len(out) and self.ccc.get(out[j], 0):
                j += 1
            if j > i:
                out[i:j] = sorted(out[i:j], key=lambda x: self.ccc[x])
                i = j
            else:
                i += 1
        # Composition.
        result = []
        starter = None
        last = None
        for cp in out:
            cc = self.ccc.get(cp, 0)
            if starter is not None and (last is None or (last != 0 and last < cc)):
                composite = self.compose(result[starter], cp)
                if composite is not None:
                    result[starter] = composite
                    continue
            if cc == 0:
                starter = len(result)
                last = None
            else:
                last = cc
            result.append(cp)
        return "".join(chr(c) for c in result)

    def compose(self, a, b):
        if L_BASE <= a < L_BASE + L_COUNT and V_BASE <= b < V_BASE + V_COUNT:
            return S_BASE + ((a - L_BASE) * V_COUNT + b - V_BASE) * T_COUNT
        if (
            S_BASE <= a < S_BASE + S_COUNT
            and (a - S_BASE) % T_COUNT == 0
            and T_BASE < b < T_BASE + T_COUNT
        ):
            return a + b - T_BASE
        return self.composition.get((a, b))


# RFC 5892 §2.6 exceptions, as RFC 8264 §9.6 takes them.
EXCEPTIONS = {
    0x00DF: "PVALID", 0x03C2: "PVALID", 0x06FD: "PVALID", 0x06FE: "PVALID",
    0x0F0B: "PVALID", 0x3007: "PVALID",
    0x00B7: "CONTEXTO", 0x0375: "CONTEXTO", 0x05F3: "CONTEXTO",
    0x05F4: "CONTEXTO", 0x30FB: "CONTEXTO",
    0x0640: "DISALLOWED", 0x07FA: "DISALLOWED", 0x302E: "DISALLOWED",
    0x302F: "DISALLOWED", 0x3031: "DISALLOWED", 0x3032: "DISALLOWED",
    0x3033: "DISALLOWED", 0x3034: "DISALLOWED", 0x3035: "DISALLOWED",
    0x303B: "DISALLOWED",
}
for _cp in list(range(0x0660, 0x066A)) + list(range(0x06F0, 0x06FA)):
    EXCEPTIONS[_cp] = "CONTEXTO"

NONCHARACTER = set(range(0xFDD0, 0xFDF0)) | {
    plane << 16 | low for plane in range(17) for low in (0xFFFE, 0xFFFF)
}
JOIN_CONTROL = {0x200C, 0x200D}

# The Hangul Jamo, Hangul Jamo Extended-A and Hangul Jamo Extended-B blocks.
JAMO_BLOCKS = ((0x1100, 0x11FF), (0xA960, 0xA97F), (0xD7B0, 0xD7FF))
# HangulSyllableType.txt (unchanged since Unicode 5.2): L, V and T.
HANGUL_JAMO_LVT = (
    (0x1100, 0x115F),
    (0xA960, 0xA97C),
    (0x1160, 0x11A7),
    (0xD7B0, 0xD7C6),
    (0x11A8, 0x11FF),
    (0xD7CB, 0xD7FB),
)


def freeform_class(ucd, cp, nfkc):
    """The FreeformClass derived property (RFC 8264 §8): PVALID and
    FREE_PVAL are both "valid"."""
    if cp in EXCEPTIONS:
        return EXCEPTIONS[cp]
    gc = ucd.gc[cp]
    if gc == "Cn" and cp not in NONCHARACTER:
        return "UNASSIGNED"
    if 0x21 <= cp <= 0x7E:
        return "PVALID"
    if cp in JOIN_CONTROL:
        return "CONTEXTJ"
    if ucd.hangul_type[cp] in ("L", "V", "T"):
        return "DISALLOWED"
    if cp in ucd.default_ignorable or cp in NONCHARACTER:
        return "DISALLOWED"
    if gc == "Cc":
        return "DISALLOWED"
    if nfkc(cp):
        return "PVALID"  # HasCompat: FREE_PVAL
    if gc in ("Ll", "Lu", "Lo", "Nd", "Lm", "Mn", "Mc"):
        return "PVALID"
    if gc in ("Lt", "Nl", "No", "Me"):
        return "PVALID"  # FREE_PVAL
    if gc in ("Zs", "Sm", "Sc", "Sk", "So", "Pc", "Pd", "Ps", "Pe", "Pi", "Pf", "Po"):
        return "PVALID"  # FREE_PVAL
    return "DISALLOWED"


def has_compat_fn(ucd, nfc_tables_):
    """HasCompat (RFC 8264 §9.17): NFKC(cp) != cp. A code point whose
    canonical decomposition differs is not HasCompat by itself, but its
    compatibility decomposition (recursive) differs if any compatibility
    mapping is involved; NFKC(cp) != cp also holds for canonical
    singletons, which never recompose."""
    memo = {}

    def full_compat(cp):
        if cp in memo:
            return memo[cp]
        if S_BASE <= cp < S_BASE + S_COUNT:
            memo[cp] = full_canonical(ucd, cp, {})
            return memo[cp]
        text = ucd.decomposition.get(cp)
        if not text:
            memo[cp] = [cp]
            return memo[cp]
        parts = text.split()
        if parts[0].startswith("<"):
            parts = parts[1:]
        out = []
        for part in parts:
            out.extend(full_compat(int(part, 16)))
        memo[cp] = out
        return out

    decomposition, ccc, composition = nfc_tables_
    compat = dict(decomposition)
    for cp in scalars():
        full = full_compat(cp)
        if full != [cp] and not (S_BASE <= cp < S_BASE + S_COUNT):
            compat[cp] = full
    nfkc = Nfc(compat, ccc, composition)
    return lambda cp: nfkc(chr(cp)) != chr(cp)


SCRIPTS = {"Grek": "GREEK", "Hebr": "HEBREW", "Hira": "HIRAGANA", "Kana": "KATAKANA", "Hani": "HAN"}


def write_nfc_and_precis(ucd):
    tables = nfc_tables(ucd)
    text, data = emit_normalization(
        f"Normalisation form C of Unicode {UNICODE_VERSION} (ICU {ICU_TAG}"
        " UnicodeData.txt and\n// DerivedNormalizationProps.txt), for the"
        " OpaqueString profile (RFC 8265 §4.2).",
        *tables,
    )
    (OUT / "nfc.rs").write_text(text)
    (OUT / "nfc_data.rs").write_text(data)

    has_compat = has_compat_fn(ucd, tables)
    classes = [None] * MAX
    for cp in scalars():
        classes[cp] = freeform_class(ucd, cp, has_compat)
    kinds = {"UNASSIGNED": "Unassigned", "DISALLOWED": "Disallowed",
             "CONTEXTJ": "ContextJ", "CONTEXTO": "ContextO"}
    derived = valued_ranges(lambda cp: kinds.get(classes[cp]))
    spaces = ranges(lambda cp: ucd.gc[cp] == "Zs" and cp != 0x20)
    joining = valued_ranges(
        lambda cp: {"L": "L", "D": "D", "R": "R", "T": "T"}.get(ucd.joining_type[cp])
    )
    scripts = valued_ranges(lambda cp: SCRIPTS.get(ucd.script[cp]))

    text = HEADER.format(
        what=f"The FreeformClass of PRECIS (RFC 8264) and the data of its"
        f" context rules\n// (RFC 5892 Appendix A), Unicode {UNICODE_VERSION}"
        f" (ICU {ICU_TAG})."
    )
    text += "\nuse super::{Class, JoiningType, Script};\n\n"
    text += emit_array(
        "NON_ASCII_SPACES",
        "(u32, u32)",
        range_items(spaces),
        6,
        "General category Zs, other than U+0020 (RFC 8265 §4.2.1).",
    )
    text += "\n"
    text += emit_array(
        "CLASSES",
        "(u32, u32, Class)",
        [f"(0x{a:04X}, 0x{b:04X}, Class::{v})" for a, b, v in derived],
        3,
        "Ranges of code points that are not valid FreeformClass code\n"
        "points (PVALID or FREE_PVAL); any other code point is.",
    )
    text += "\n"
    text += emit_array(
        "JOINING_TYPES",
        "(u32, u32, JoiningType)",
        [f"(0x{a:04X}, 0x{b:04X}, JoiningType::{v})" for a, b, v in joining],
        3,
        "Joining types L, D, R and T (RFC 5892 Appendix A.1).",
    )
    text += "\n"
    text += emit_array(
        "SCRIPTS",
        "(u32, u32, Script)",
        [f"(0x{a:04X}, 0x{b:04X}, Script::{v.capitalize()})" for a, b, v in scripts],
        3,
        "The scripts the context rules name (RFC 5892 Appendix A.4 to A.7).",
    )
    (OUT / "precis.rs").write_text(text)
    return tables, classes


def ref_opaque_string(s, nfc, classes, ucd):
    """OpaqueString enforcement (RFC 8265 §4.2.2) over the generated
    property and context rules."""
    if any(classes[ord(c)] in ("UNASSIGNED", "DISALLOWED") for c in s):
        return None
    s = "".join(" " if ucd.gc[ord(c)] == "Zs" else c for c in s)
    s = nfc(s)
    if not s:
        return None
    for i, c in enumerate(s):
        cls = classes[ord(c)]
        if cls in ("UNASSIGNED", "DISALLOWED"):
            return None
        if cls == "CONTEXTJ" and not contextj(s, i, ucd):
            return None
        if cls == "CONTEXTO" and not contexto(s, i, ucd):
            return None
    return s


def contextj(s, i, ucd):
    if i > 0 and ucd.ccc[ord(s[i - 1])] == 9:
        return True
    if ord(s[i]) != 0x200C:
        return False
    j = i - 1
    while j >= 0 and ucd.joining_type[ord(s[j])] == "T":
        j -= 1
    if j < 0 or ucd.joining_type[ord(s[j])] not in ("L", "D"):
        return False
    k = i + 1
    while k < len(s) and ucd.joining_type[ord(s[k])] == "T":
        k += 1
    return k < len(s) and ucd.joining_type[ord(s[k])] in ("R", "D")


def contexto(s, i, ucd):
    cp = ord(s[i])
    if cp == 0x00B7:
        return 0 < i < len(s) - 1 and s[i - 1] == "l" and s[i + 1] == "l"
    if cp == 0x0375:
        return i + 1 < len(s) and ucd.script[ord(s[i + 1])] == "Grek"
    if cp in (0x05F3, 0x05F4):
        return i > 0 and ucd.script[ord(s[i - 1])] == "Hebr"
    if cp == 0x30FB:
        return any(ucd.script[ord(c)] in ("Hira", "Kana", "Hani") for c in s)
    if 0x0660 <= cp <= 0x0669:
        return not any(0x06F0 <= ord(c) <= 0x06F9 for c in s)
    if 0x06F0 <= cp <= 0x06F9:
        return not any(0x0660 <= ord(c) <= 0x0669 for c in s)
    return False


# ------------------------------------------------------------- the oracles


def digest(results):
    """SHA-256 over each input's code points (UTF-8) and its result: 0xFF
    for an error, else its length (u32, big-endian) and UTF-8 bytes."""
    h = hashlib.sha256()
    for source, result in results:
        h.update(source.encode("utf-8"))
        if result is None:
            h.update(b"\xff")
        else:
            data = result.encode("utf-8")
            h.update(len(data).to_bytes(4, "big"))
            h.update(data)
    return h.hexdigest()


def normalization_test(path):
    """Parts 0 and 2 to 5 (sequences) and the code points of Part 1, with
    their NFC (column 2)."""
    part = None
    sequences = []
    single = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        if raw.startswith("@Part"):
            part = int(raw[5])
            continue
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        columns = [
            "".join(chr(int(x, 16)) for x in col.split()) for col in line.split(";")[:5]
        ]
        if part == 1:
            single[ord(columns[0])] = columns[1]
        else:
            sequences.append((columns[0], columns[1]))
    return sequences, single


def write_oracles(paths, nfc_tables_, classes, ucd):
    sequences, single = normalization_test(paths["NormalizationTest.txt"])
    nfc = Nfc(*nfc_tables_)
    # The reference normaliser agrees with the conformance file.
    for source, expected in sequences:
        assert nfc(source) == expected, source
    for cp in scalars():
        assert nfc(chr(cp)) == single.get(cp, chr(cp)), hex(cp)

    FIXTURE.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "# Normalisation test sequences: Parts 0 and 2 to 5 of the Unicode"
        f" {UNICODE_VERSION}",
        "# NormalizationTest.txt (ICU " + ICU_TAG + "). Columns: source; NFC"
        " (Unicode " + UNICODE_VERSION + ");",
        "# NFKC of Unicode 3.2.0 (Python's unicodedata.ucd_3_2_0), or - where"
        " the source",
        "# holds a code point unassigned in Unicode 3.2.",
        "# @generated by scripts/unicode/generate_tables.py: do not edit.",
    ]
    for source, expected in sequences:
        # CPython orders the marks of `ucd_3_2_0` by their current combining
        # class, so its form KC is Unicode 3.2's only for code points
        # assigned in 3.2 (SASLprep refuses the others).
        if any(U32.category(c) == "Cn" for c in source):
            kc = None
        else:
            kc = U32.normalize("NFKC", source)
        lines.append(
            ";".join(
                "-" if col is None else " ".join(f"{ord(c):04X}" for c in col)
                for col in (source, expected, kc)
            )
        )
    FIXTURE.write_text("\n".join(lines) + "\n")

    every = [chr(cp) for cp in scalars()]
    nfc_all = digest((c, single.get(ord(c), c)) for c in every)
    nfkc32_all = digest((c, U32.normalize("NFKC", c)) for c in every)
    sasl_all = digest((c, ref_saslprep(c)) for c in every)
    opaque_all = digest((c, ref_opaque_string(c, nfc, classes, ucd)) for c in every)

    text = HEADER.format(what="Digests of the test oracles; see the generator.")
    text += "\n"
    for name, value, doc in (
        ("NFC_ALL", nfc_all, "NFC of every scalar value, from NormalizationTest.txt."),
        ("NFKC32_ALL", nfkc32_all, "NFKC 3.2 of every scalar value, from ucd_3_2_0."),
        ("SASLPREP_ALL", sasl_all, "SASLprep of every scalar value."),
        ("OPAQUE_STRING_ALL", opaque_all, "OpaqueString of every scalar value."),
    ):
        # As rustfmt lays it out (max_width 100).
        line = f'pub(crate) const {name}: &str = "{value}";'
        if len(line) > 100:
            line = f'pub(crate) const {name}: &str =\n    "{value}";'
        text += f"/// {doc}\n{line}\n"
    (OUT / "expected.rs").write_text(text)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--cache", default="/tmp/browntls-ucd")
    args = parser.parse_args()
    if U32.unidata_version != "3.2.0":
        sys.exit("Python's ucd_3_2_0 is not Unicode 3.2.0")
    paths = fetch(pathlib.Path(args.cache))
    ucd = Ucd(paths)
    write_nfkc32()
    write_stringprep()
    nfc_tables_, classes = write_nfc_and_precis(ucd)
    write_oracles(paths, nfc_tables_, classes, ucd)


if __name__ == "__main__":
    main()
