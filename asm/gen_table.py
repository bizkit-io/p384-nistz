import re, sys
src, dst = sys.argv[1], sys.argv[2]
text = open(src).read()
license = "\n".join(l for l in text.splitlines()[:13])
body = text[text.index("ecp_nistz384_precomputed[65]"):]
words = [(int(h, 16) << 32) | int(l, 16) for h, l in re.findall(r"TOBN\((0x[0-9a-f]+),\s*(0x[0-9a-f]+)\)", body)]
assert len(words) == 65 * 32 * 12, len(words)
out = [license.replace("// ", "// ", 1), "",
       "// Generated from BoringSSL's crypto/fipsmodule/ec/p384-nistz-table.h (commit 46d3ca95) by a",
       "// script that only reformats it. Row `i` holds `j * 2^(6i) * G` for `j` in 1..=32, as affine",
       "// x and y in Montgomery form, six little-endian limbs each.", "",
       "use super::PrecomputedTable;", "",
       "#[rustfmt::skip]", "pub(super) static PRECOMPUTED: PrecomputedTable = PrecomputedTable(["]
i = 0
for row in range(65):
    out.append("    [")
    for point in range(32):
        limbs = words[i:i + 12]; i += 12
        out.append("        [" + ", ".join(f"0x{w:016x}" for w in limbs) + "],")
    out.append("    ],")
out.append("]);")
open(dst, "w").write("\n".join(out) + "\n")
