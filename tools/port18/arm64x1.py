#!/usr/bin/env python3
"""AArch64 decoder covering arm64e.x1 additions missing from Capstone 5:
FEAT_PAuth_LR (armv9.5a): paciasppc/pacibsppc/pacnbiasppc/pacnbibsppc,
autiasppc/autibsppc <label>, retaasppc/retabsppc <label>,
autiasppcr/autibsppcr Xn, retaasppcr/retabsppcr Xn, pacia171615..., pacm.
FEAT_CPA: addpt/subpt Rd, Rn, Rm, lsl #imm3; maddpt/msubpt Rd, Rn, Rm, Ra.
Encodings taken from LLVM llvm/lib/Target/AArch64/AArch64InstrFormats.td.
"""
import struct
import capstone

_md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)

REGS = ["x%d" % i for i in range(31)] + ["sp"]
RREGS = ["x%d" % i for i in range(31)] + ["xzr"]

FIXED = {
    0xDAC1A3FE: "paciasppc",
    0xDAC1A7FE: "pacibsppc",
    0xDAC183FE: "pacnbiasppc",
    0xDAC187FE: "pacnbibsppc",
    0xDAC18BFE: "pacia171615",
    0xDAC18FFE: "pacib171615",
    0xDAC1BBFE: "autia171615",
    0xDAC1BFFE: "autib171615",
    0xD50324FF: "pacm",
}


def decode_extra(w, addr=0):
    """Return (mnemonic, operands) for an arm64e.x1-only instruction, or None."""
    if w in FIXED:
        return FIXED[w], ""
    # ADDPT / SUBPT Rd, Rn, Rm, lsl #shift
    if w & 0xBFE0E000 == 0x9A002000:
        mn = "subpt" if (w >> 30) & 1 else "addpt"
        rd, rn, rm, sh = w & 31, (w >> 5) & 31, (w >> 16) & 31, (w >> 10) & 7
        ops = f"{REGS[rd]}, {REGS[rn]}, {REGS[rm]}"
        if sh:
            ops += f", lsl #{sh}"
        return mn, ops
    # MADDPT / MSUBPT Rd, Rn, Rm, Ra
    if w & 0xFFE00000 == 0x9B600000:
        mn = "msubpt" if (w >> 15) & 1 else "maddpt"
        rd, rn, rm, ra = w & 31, (w >> 5) & 31, (w >> 16) & 31, (w >> 10) & 31
        return mn, f"{RREGS[rd]}, {RREGS[rn]}, {RREGS[rm]}, {RREGS[ra]}"
    # SignAuthOneReg: AUTIASPPCr / AUTIBSPPCr Xn (bits15..10 = 100100 / 100101)
    if (w & 0xFFFFFC1F) in (0xDAC1901E, 0xDAC1941E):
        mn = "autiasppcr" if (w & 0xFFFFFC1F) == 0xDAC1901E else "autibsppcr"
        return mn, RREGS[(w >> 5) & 31]
    # SignAuthReturnReg: RETAASPPCr / RETABSPPCr Rm (bits15..10 = 000010 / 000011)
    if (w & 0xFFFF0000) == 0xD65F0000 and (w & 0x3E0) == 0x3E0:
        op3 = (w >> 10) & 63
        if op3 in (2, 3):
            mn = "retaasppcr" if op3 == 2 else "retabsppcr"
            return mn, RREGS[w & 31]
    # SignAuthPCRel: AUTIASPPC / AUTIBSPPC <label>
    if (w & 0xFF00001F) == 0xF300001F:
        opc = (w >> 21) & 3
        if opc in (0, 1):
            mn = "autiasppc" if opc == 0 else "autibsppc"
            return mn, f"#{(w >> 5) & 0xFFFF}"
    # SignAuthReturnPCRel: RETAASPPC / RETABSPPC <label>
    if (w & 0xFF00001F) == 0x5500001F:
        opc = (w >> 21) & 7
        if opc in (0, 1):
            mn = "retaasppc" if opc == 0 else "retabsppc"
            return mn, f"#{(w >> 5) & 0xFFFF}"
    return None


def decode(w, addr=0):
    """Return (mnemonic, op_str) using capstone first, then the arm64e.x1 table."""
    if w == 0xD50324FF:
        return "pacm", ""
    b = struct.pack("<I", w)
    res = list(_md.disasm(b, addr, 1))
    if res:
        ins = res[0]
        if ins.size == 4:
            return ins.mnemonic, ins.op_str
    r = decode_extra(w, addr)
    if r:
        return r
    return None


def fmt_line(addr, w):
    d = decode(w, addr)
    if d is None:
        return f"{addr:#011x}: {w:08x}  .word {w:#010x}"
    mn, op = d
    return f"{addr:#011x}: {w:08x}  {mn:12s} {op}".rstrip()


if __name__ == "__main__":
    tests = [
        (0x9A022020, "addpt"), (0x9A023C20, "addpt"), (0xDA022020, "subpt"),
        (0x9B620C20, "maddpt"), (0x9B628C20, "msubpt"),
        (0xDAC1A3FE, "paciasppc"), (0xDAC1A7FE, "pacibsppc"),
        (0xDAC183FE, "pacnbiasppc"), (0xDAC187FE, "pacnbibsppc"),
        (0xDAC1901E, "autiasppcr"), (0xDAC193FE, "autiasppcr"),
        (0xDAC1943E, "autibsppcr"), (0xDAC197FE, "autibsppcr"),
        (0xDAC18BFE, "pacia171615"), (0xDAC1BBFE, "autia171615"),
        (0xD65F0BE2, "retaasppcr"), (0xD65F0FE3, "retabsppcr"),
        (0xF3A0001F, "autibsppc"), (0x5500001F, "retaasppc"), (0xD50324FF, "pacm"),
    ]
    for w, want in tests:
        got = decode(w)
        ok = got is not None and got[0].startswith(want)
        print(("OK  " if ok else "FAIL"), f"{w:08x}", got, "want", want)
