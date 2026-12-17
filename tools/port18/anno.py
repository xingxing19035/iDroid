import sys, struct, pickle, os
sys.path.insert(0, r"E:\idroid-work\iDroid-full\tools\port18")
import dcache, arm64x1

CACHE_OUT = r"E:\idroid-work\cache-work\cache-out"
CACHE_TEST = r"E:\idroid-work\cache-test"
maps_test = pickle.load(open(r"E:\idroid-work\cache-work\index_test.pkl", "rb"))


def rd_test(addr, n):
    for a, s, p, fo in maps_test:
        if a <= addr < a + s:
            with open(p, "rb") as f:
                f.seek(fo + addr - a)
                return f.read(n)
    raise KeyError(hex(addr))


def dec_adrp(w, pc):
    if (w & 0x9F000000) != 0x90000000:
        return None
    immlo = (w >> 29) & 3
    immhi = (w >> 5) & 0x7FFFF
    imm = (immhi << 2) | immlo
    if imm & (1 << 20):
        imm -= 1 << 21
    return ((pc >> 12) + imm) << 12


def stub_target(t, depth=0):
    """Follow common stub patterns; return (final, kind)."""
    if depth > 4:
        return t, "?"
    try:
        w = dcache.read_words(t, 4)
    except Exception:
        return t, "unmapped"
    p0 = dec_adrp(w[0], t)
    if p0 is not None and (w[1] & 0xFF8003FF) == 0x91000210 and w[2] == 0xD61F0200:
        off = ((w[1] >> 10) & 0xFFF) << ((w[1] >> 22) & 3)
        return stub_target(p0 + off, depth + 1)
    if p0 is not None and (w[0] & 31) == 17 and (w[1] & 0xFF8003FF) == 0x91000231 and w[2] == 0xF9400230 and w[3] == 0xD71F0A11:
        off = ((w[1] >> 10) & 0xFFF) << ((w[1] >> 22) & 3)
        try:
            val = struct.unpack("<Q", rd_test(p0 + off, 8))[0]
            if val:
                return stub_target(val, depth + 1)
        except Exception:
            pass
        return p0 + off, "got"
    # adrp x1..; add x1..; b objc_msgSend  (selector stub)
    if p0 is not None and (w[0] & 31) == 1 and (w[1] & 0xFF8003FF) == 0x91000021 and (w[2] & 0xFC000000) == 0x14000000:
        off = ((w[1] >> 10) & 0xFFF) << ((w[1] >> 22) & 3)
        addr = p0 + off
        try:
            b = bytearray()
            while len(b) < 64:
                c = dcache.read(addr + len(b), 1)
                if c == b"\0":
                    break
                b += c
            s = b.decode("utf-8", "replace")
            return t, "sel:" + s
        except Exception:
            return t, "sel?"
    return t, "code"


def annotate(start, nwords=120, symbols=None):
    lines = []
    for a, w, d in dcache.disasm(start, nwords):
        if d is None:
            s = ".word %08x" % w
        else:
            mn, op = d
            s = f"{mn:12s} {op}"
            if mn == "bl":
                t = int(op.lstrip("#"), 16)
                fin, kind = stub_target(t)
                nm = ""
                if kind.startswith("sel:"):
                    nm = kind
                else:
                    try:
                        nm = ",".join(S.at(fin)[:2]) if S else ""
                    except Exception:
                        nm = ""
                s += f"  ; {hex(t)} -> {kind}" + (f" [{nm}]" if nm else "")
        lines.append(f"{a:#011x}: {w:08x}  {s}")
    return "\n".join(lines)


S = None


if __name__ == "__main__":
    S = dcache.Symbols()
    start = int(sys.argv[1], 0)
    n = int(sys.argv[2]) if len(sys.argv) > 2 else 100
    print(annotate(start, n))
