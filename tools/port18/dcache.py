#!/usr/bin/env python3
"""Dyld shared cache helper for the iPhone 19,3 (arm64e.x1) 24B156 cache.

- Builds/loads a mapping index (subcache -> vmaddr range, file).
- Loads local symbols from dyld_shared_cache_arm64e_x1.symbols with numpy.
- find(substr) -> [(addr, name, type)]
- disasm(addr, n_words) via capstone (or raw words).
"""
import os, sys, struct, pickle, mmap

sys.path.insert(0, r"E:\idroid-work\toolchain\pylibs")

CACHE_DIR = r"E:\idroid-work\cache-work\cache-out"
MAIN = "dyld_shared_cache_arm64e_x1"
SYMS = "dyld_shared_cache_arm64e_x1.symbols"
IDX = r"E:\idroid-work\cache-work\index.pkl"
SYMIDX = r"E:\idroid-work\cache-work\symindex.npz"


def build_index():
    maps = []  # (addr, size, path, foff)
    for name in sorted(os.listdir(CACHE_DIR)):
        if not name.startswith("dyld_shared_cache_arm64e_x1"):
            continue
        if name.endswith(".atlas") or name.endswith(".symbols"):
            continue
        p = os.path.join(CACHE_DIR, name)
        with open(p, "rb") as f:
            h = f.read(0x1000)
        if h[:16].split(b"\0")[0] != b"dyld_v1arm64ex1":
            continue
        mo, mc = struct.unpack_from("<II", h, 0x10)
        for i in range(mc):
            a, s, fo, mp, ip = struct.unpack_from("<QQQII", h, mo + 32 * i)
            maps.append((a, s, p, fo))
    maps.sort()
    with open(IDX, "wb") as f:
        pickle.dump(maps, f)
    return maps


def load_index():
    if not os.path.exists(IDX):
        return build_index()
    with open(IDX, "rb") as f:
        return pickle.load(f)


MAPS = None


def maps():
    global MAPS
    if MAPS is None:
        MAPS = load_index()
    return MAPS


def which(vmaddr):
    import bisect
    ms = maps()
    if not getattr(which, "_starts", None) or len(which._starts) != len(ms):
        which._starts = [m[0] for m in ms]
    i = bisect.bisect_right(which._starts, vmaddr) - 1
    if i >= 0 and ms[i][0] <= vmaddr < ms[i][0] + ms[i][1]:
        a, s, p, fo = ms[i]
        return p, fo + (vmaddr - a)
    for a, s, p, fo in ms:
        if a <= vmaddr < a + s:
            return p, fo + (vmaddr - a)
    return None, None


_fds = {}


def read(vmaddr, n):
    import os as _os
    p, off = which(vmaddr)
    if p is None:
        raise KeyError(f"{vmaddr:#x} not mapped")
    fd = _fds.get(p)
    if fd is None:
        fd = _os.open(p, _os.O_RDONLY | getattr(_os, "O_BINARY", 0))
        _fds[p] = fd
    _os.lseek(fd, off, _os.SEEK_SET)
    return _os.read(fd, n)


def cstr(vmaddr, limit=200):
    out = bytearray()
    while len(out) < limit:
        c = read(vmaddr + len(out), 1)
        if not c or c == b"\0":
            break
        out += c
    return out.decode("utf-8", "replace")


def read_words(vmaddr, nwords):
    b = read(vmaddr, 4 * nwords)
    return list(struct.unpack("<%dI" % nwords, b))


class Symbols:
    """Parsed local symbols (nlist_64 entries + strings) from the .symbols file."""

    def __init__(self):
        import numpy as np
        self.np = np
        blob = 0x4000
        path = os.path.join(CACHE_DIR, SYMS)
        self.mm = mmap.mmap(os.open(path, os.O_RDONLY), 0, access=mmap.ACCESS_READ)
        noff, ncnt, soff, ssz, eoff, ecnt = struct.unpack_from("<6I", self.mm, blob)
        self.base = blob
        self.ncnt, self.ecnt = ncnt, ecnt
        self.strs = bytes(self.mm[blob + soff: blob + soff + ssz])
        self.eoff, self.ecnt = blob + eoff, ecnt
        dt = np.dtype([("strx", "<u4"), ("type", "u1"), ("sect", "u1"), ("desc", "<u2"), ("value", "<u8")])
        self.nl = np.frombuffer(self.mm, dtype=dt, count=ncnt, offset=blob + noff)
        self.names_off = blob + soff
        self.strs_off = blob + soff

    def name_of(self, i):
        o = int(self.nl["strx"][i])
        s = self.strs
        e = s.find(b"\0", o)
        return s[o:e].decode("utf-8", "replace")

    def find(self, sub, limit=50):
        np = self.np
        res = []
        if isinstance(sub, str):
            sub = sub.encode()
        s = self.strs
        pos = 0
        while len(res) < limit:
            i = s.find(sub, pos)
            if i < 0:
                break
            st = s.rfind(bytes([0]), 0, i) + 1
            idx = np.where(self.nl["strx"] == st)[0]
            for j in idx:
                res.append((int(self.nl["value"][j]), self.name_of(j), int(self.nl["type"][j])))
                if len(res) >= limit:
                    return res
            pos = i + 1
        return res

    def at(self, addr):
        np = self.np
        m = np.where(self.nl["value"] == addr)[0]
        return [self.name_of(int(j)) for j in m]


# ---- disassembly ----
_cs = None


def cs():
    global _cs
    if _cs is None:
        import capstone
        _cs = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    return _cs


def disasm(vmaddr, nwords, raw=False):
    words = read_words(vmaddr, nwords)
    if raw:
        return words
    import arm64x1
    out = []
    for i, w in enumerate(words):
        a = vmaddr + 4 * i
        out.append((a, w, arm64x1.decode(w, a)))
    return out


def fmt(vmaddr, nwords):
    lines = []
    for a, w, d in disasm(vmaddr, nwords):
        if d is None:
            lines.append(f"{a:#011x}: {w:08x}  .word {w:#010x}")
        else:
            mn, op = d
            lines.append(f"{a:#011x}: {w:08x}  {mn:12s} {op}".rstrip())
    return chr(10).join(lines)


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["find", "dis", "words", "at", "maps"])
    ap.add_argument("arg", nargs="?")
    ap.add_argument("-n", type=int, default=20)
    a = ap.parse_args()
    if a.cmd == "maps":
        for m in maps():
            print(f"{m[0]:#x}-{m[0]+m[1]:#x} {os.path.basename(m[2])}")
    elif a.cmd == "find":
        S = Symbols()
        for addr, name, t in S.find(a.arg, limit=a.n):
            print(f"{addr:#012x} {t:02x} {name}")
    elif a.cmd == "at":
        S = Symbols()
        print(S.at(int(a.arg, 0)))
    elif a.cmd == "words":
        print(" ".join(f"{w:08x}" for w in read_words(int(a.arg, 0), a.n)))
    elif a.cmd == "dis":
        print(fmt(int(a.arg, 0), a.n))
