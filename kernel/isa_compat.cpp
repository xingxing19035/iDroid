// SPDX-License-Identifier: GPL-3.0-or-later

#include "isa_compat.h"

#include <asm/sigcontext.h>
#include <sys/auxv.h>
#include <sys/random.h>
#include <sys/uio.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <bit>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <new>

#include "loader.h"
#include "lock.h"
#include "log.h"
#include "pacga.h"
#include "plain_forms.h"
#include "vm.h"

namespace idroid::isa_compat {
namespace {

bool g_jscvt, g_address_pac, g_generic_pac, g_rcpc, g_sha3, g_pauth_lr;
std::atomic<bool> g_cntpct{false};
bool g_pacga_stubs = true;
std::array<uint64_t, 2> g_generic_key;

fpsimd_context* fp_context(mcontext_t& m) {
  auto* p = m.__reserved;
  auto* end = p + sizeof m.__reserved;
  while (static_cast<size_t>(end - p) >= sizeof(_aarch64_ctx)) {
    auto* header = reinterpret_cast<_aarch64_ctx*>(p);
    if (header->size < sizeof *header || (header->size & 15) || header->size > end - p)
      break;
    if (header->magic == FPSIMD_MAGIC && header->size == sizeof(fpsimd_context))
      return reinterpret_cast<fpsimd_context*>(p);
    p += header->size;
  }
  return nullptr;
}

// FJCVTZS truncates toward zero modulo 2^32. The Z flag records whether the
// signed conversion was exact, with negative zero treated as inexact.
bool jscvt(mcontext_t& m, uint32_t insn) {
  auto* fp = fp_context(m);
  if (!fp || (fp->fpcr & 3)) return false;  // Alternate FP modes (AH/FIZ).
  const uint64_t bits = fp->vregs[(insn >> 5) & 31];
  const unsigned exponent = (bits >> 52) & 0x7ff;
  const uint64_t fraction = bits & ((1ull << 52) - 1);
  const bool negative = bits >> 63;
  constexpr uint32_t kInvalid = 1u, kInexact = 1u << 4, kInputDenormal = 1u << 7;
  uint32_t result = 0, exception = 0;
  bool exact = bits == 0;

  if (exponent == 0x7ff) {
    exception = kInvalid;
  } else if (exponent < 1023) {
    if (exponent || fraction)
      exception = exponent == 0 && (fp->fpcr & (1u << 24)) ? kInputDenormal : kInexact;
  } else {
    const unsigned shift = exponent - 1023;
    const uint64_t significand = (1ull << 52) | fraction;
    uint64_t magnitude = 0;
    bool integral = true;
    if (shift < 52) {
      const unsigned right = 52 - shift;
      magnitude = significand >> right;
      integral = (significand & ((1ull << right) - 1)) == 0;
    } else if (shift < 84) {
      magnitude = significand << (shift - 52);
    }
    result = static_cast<uint32_t>(negative ? 0 - magnitude : magnitude);
    const bool in_range = shift <= 31 && magnitude <= (negative ? 0x80000000ull : 0x7fffffffull);
    exception = !in_range ? kInvalid : !integral ? kInexact : 0;
    exact = exception == 0;
  }
  if (fp->fpcr & (exception << 8)) return false;  // Trapping FP exceptions.
  fp->fpsr |= exception;
  if ((insn & 31) != 31) m.regs[insn & 31] = result;
  m.pstate = (m.pstate & ~0xf0000000ull) | (exact ? 1ull << 30 : 0);
  m.pc += 4;
  return true;
}

// Software PACGA, x1's CPA-flavoured form: the pointer's top byte takes a keyed 8-bit
// code and the rest of the pointer is kept (the classic 64-bit code would eat bits
// 35:32 of the address, and the cache's pointers are dereferenced once their tag is
// AND-stripped). Keep the key across guest forks so related processes compute the same
// code; the stubs that replace a trapping PACGA read this same key (patch_pacga).
uint64_t generic_code(uint64_t pointer, uint64_t modifier) {
  const uint64_t c = pacga::code(g_generic_key.data(), pointer, modifier);
  return (c & 0xff00000000000000ull) | (pointer & 0x00ffffffffffffffull);
}

// PACGA Xd, Xn, Xm|SP.
bool generic_pac(mcontext_t& m, unsigned rm, unsigned rn, unsigned rd) {
  const uint64_t pointer = rn == 31 ? 0 : m.regs[rn];
  // Diagnosis for the odd+tagged receiver that reaches _objc_retain_x1 as an object: a
  // signed isa word used in the place of the object. Log every signing of the class
  // (with and without the isa bit) so the site that builds the bad value shows itself.
  if (pointer == 0x1ee083d19ull || pointer == 0x1ee083d18ull)
    logf("ikernel: pacga watch: pc %#llx lr %#llx rd %u rn %u rm %u x0 %#llx x1 %#llx x2 %#llx x3 %#llx",
         (unsigned long long)m.pc, (unsigned long long)m.regs[30], rd, rn, rm,
         (unsigned long long)m.regs[0], (unsigned long long)m.regs[1],
         (unsigned long long)m.regs[2], (unsigned long long)m.regs[3]);
  if (rd != 31) m.regs[rd] = generic_code(pointer, rm == 31 ? m.sp : m.regs[rm]);
  m.pc += 4;
  return true;
}

// ---- traps replaced by plain instructions ----
//
// Each instruction the processor lacks costs a signal and its return, some microseconds, every
// time. The shared cache has its plain forms already (tools/fwprep/cache.go); the programs, their
// frameworks and the GPU's Metal bundle have not, and nearly every function of theirs returns with
// one. So the first trap in a page of such an image rewrites the page: only the pages that run are
// copied, and only what the Mach-O header calls instructions is looked at. PACGA and FJCVTZS have no
// plain form and go on being done in software.
plain_forms::CodeRanges g_ranges;
Lock g_ranges_lock;

plain_forms::Lacks lacks() {
  return {g_address_pac, g_rcpc, g_cntpct.load(std::memory_order_relaxed), g_pauth_lr};
}

// The trap at pc: true when its page has been rewritten and the instruction is to run again.
bool rewrite_page(uint64_t pc) {
  static uint32_t words[vm::kPage / 4];  // (under the lock)
  const auto l = lacks();
  if (!l.address_pac && !l.rcpc && !l.cntpct && !l.pauth_lr) return false;
  Hold hold(g_ranges_lock);
  if (!g_ranges.contains(pc)) return false;
  const uint64_t page = vm::round_down(pc), page_end = page + vm::kPage;
  // Runs of sections are written each for itself: what lies between them may not even be mapped.
  bool done = false;
  for (int i = 0; i < g_ranges.count; ++i) {
    const auto& r = g_ranges.ranges[i];
    const uint64_t lo = r.lo > page ? r.lo : page;
    const uint64_t hi = r.hi < page_end ? r.hi : page_end;
    if (lo >= hi) continue;
    const size_t count = (hi - lo) / 4;
    memcpy(words, reinterpret_cast<const void*>(lo), count * 4);
    bool changed = false;
    for (size_t k = 0; k < count; ++k)
      if (const uint32_t p = plain_forms::plain_form(words[k], l)) words[k] = p, changed = true;
    if (!changed) continue;
    if (!vm::write_code(lo, words, count * 4)) continue;
    if (pc >= lo && pc < hi) done = true;
  }
  return done;
}

// The trap at pc was taken before another thread rewrote its page: the word is plain by now.
bool rewritten_meanwhile(uint64_t pc) {
  const auto l = lacks();
  if (!l.address_pac && !l.rcpc && !l.cntpct && !l.pauth_lr) return false;
  Hold hold(g_ranges_lock);
  return g_ranges.contains(pc) && plain_forms::is_plain(*reinterpret_cast<const uint32_t*>(pc));
}

// The cache already contains unsigned addresses and ikernel disables guest
// address-authentication keys on hosts that implement them. The shared cache's
// authenticated branches, PAC/AUT, XPACD and most LDRAA are rewritten to plain forms when
// it is prepared, and XPACI and the stubs' BRAA where fwprep ran on a host without PAuth
// (tools/fwprep/cache.go: rewriteCode); what reaches here is the LDRAA whose offset no LDR
// takes, corecrypto, and code outside the cache (dyld, the programs).
bool address_pac(mcontext_t& m, uint32_t insn) {
  const uint32_t op = insn & 0xffffe000u;
  const uint32_t unary = insn & 0xffffffe0u;
  if (op == 0xdac10000u || (op == 0xdac12000u && ((insn >> 5) & 31) == 31) ||
      unary == 0xdac143e0u || unary == 0xdac147e0u) {
    m.pc += 4;  // PAC/AUT, their zero-modifier variants, and XPAC.
    return true;
  }

  const uint32_t branch = insn & 0xffdff800u;
  const bool reg_branch = branch == 0xd71f0800u ||
      (branch == 0xd61f0800u && (insn & 31) == 31);
  const bool ret = insn == 0xd65f0bffu || insn == 0xd65f0fffu;
  if (reg_branch || ret) {
    const unsigned reg = ret ? 30 : (insn >> 5) & 31;
    if (reg == 31) return false;
    const uint64_t target = m.regs[reg];
    if ((target & 3) || !vm::range_in_guest(target, 4)) return false;
    if (!ret && (insn & (1u << 21))) m.regs[30] = m.pc + 4;
    m.pc = target;
    return true;
  }

  if ((insn & 0xff200400u) != 0xf8200400u) return false;  // LDRAA/LDRAB.
  const unsigned rn = (insn >> 5) & 31;
  const unsigned rt = insn & 31;
  const bool write_back = insn & (1u << 11);
  if (write_back && rn == rt && rn != 31) return false;
  if (rn == 31 && (m.sp & 15)) return false;
  const int imm = static_cast<int>((insn >> 12) & 0x1ff) - static_cast<int>((insn >> 13) & 0x200);
  const uint64_t addr = (rn == 31 ? m.sp : m.regs[rn]) + imm * 8;
  uint64_t value;
  if (!vm::range_in_guest(addr, sizeof value)) return false;
  iovec local{&value, sizeof value};
  iovec remote{reinterpret_cast<void*>(addr), sizeof value};
  // A bad guest operand should fail without faulting in the host signal handler.
  const int saved_errno = errno;
  const auto bytes = process_vm_readv(getpid(), &local, 1, &remote, 1, 0);
  errno = saved_errno;
  if (bytes != sizeof value) return false;
  if (rt != 31) m.regs[rt] = value;
  if (write_back) {
    if (rn == 31) m.sp = addr;
    else m.regs[rn] = addr;
  }
  m.pc += 4;
  return true;
}

// LDAPR{B,H}: a load-acquire, done as LDAR's stronger one. The shared cache's are LDAR
// already where fwprep ran on a host without RCpc (tools/fwprep/cache.go); this is for the
// rest (corecrypto, dyld, the programs).
bool ldapr(mcontext_t& m, uint32_t insn) {
  const unsigned size = 1u << (insn >> 30);
  const unsigned rn = (insn >> 5) & 31;
  const unsigned rt = insn & 31;
  const uint64_t addr = rn == 31 ? m.sp : m.regs[rn];
  // What the hardware would fault on faults here too: unaligned, or not readable (looked at
  // without touching it, so as not to fault in the signal handler).
  if ((addr & (size - 1)) || !vm::range_in_guest(addr, size)) return false;
  uint64_t probe;
  iovec local{&probe, size};
  iovec remote{reinterpret_cast<void*>(addr), size};
  const int saved_errno = errno;
  const auto bytes = process_vm_readv(getpid(), &local, 1, &remote, 1, 0);
  errno = saved_errno;
  if (bytes != static_cast<ssize_t>(size)) return false;
  uint64_t value;
  switch (size) {
    case 1: value = __atomic_load_n(reinterpret_cast<uint8_t*>(addr), __ATOMIC_ACQUIRE); break;
    case 2: value = __atomic_load_n(reinterpret_cast<uint16_t*>(addr), __ATOMIC_ACQUIRE); break;
    case 4: value = __atomic_load_n(reinterpret_cast<uint32_t*>(addr), __ATOMIC_ACQUIRE); break;
    default: value = __atomic_load_n(reinterpret_cast<uint64_t*>(addr), __ATOMIC_ACQUIRE); break;
  }
  if (rt != 31) m.regs[rt] = value;
  m.pc += 4;
  return true;
}

// FEAT_SHA3 (EOR3, BCAX, RAX1, XAR): Apple Silicon arm64e binaries (such as macOS
// Installer Progress and SecurityAgent) emit these without a runtime capability check,
// trapping with SIGILL on ARMv8.2-A CPUs like Cortex-A76/A55.
bool sha3(mcontext_t& m, uint32_t insn) {
  auto* fp = fp_context(m);
  if (!fp) return false;
  const unsigned rd = insn & 31;
  const unsigned rn = (insn >> 5) & 31;
  const unsigned rm = (insn >> 16) & 31;
  if ((insn & 0xffe08000u) == 0xce000000u) {  // EOR3 Vd.16B, Vn.16B, Vm.16B, Va.16B
    const unsigned ra = (insn >> 10) & 31;
    fp->vregs[rd] = fp->vregs[rn] ^ fp->vregs[rm] ^ fp->vregs[ra];
  } else if ((insn & 0xffe08000u) == 0xce200000u) {  // BCAX Vd.16B, Vn.16B, Vm.16B, Va.16B
    const unsigned ra = (insn >> 10) & 31;
    fp->vregs[rd] = fp->vregs[rn] ^ (fp->vregs[rm] & ~fp->vregs[ra]);
  } else if ((insn & 0xffe0fc00u) == 0xce608c00u) {  // RAX1 Vd.2D, Vn.2D, Vm.2D
    uint64_t n[2], b[2], d[2];
    memcpy(n, &fp->vregs[rn], sizeof n);
    memcpy(b, &fp->vregs[rm], sizeof b);
    d[0] = n[0] ^ std::rotl(b[0], 1);
    d[1] = n[1] ^ std::rotl(b[1], 1);
    memcpy(&fp->vregs[rd], d, sizeof d);
  } else if ((insn & 0xffe00000u) == 0xce800000u) {  // XAR Vd.2D, Vn.2D, Vm.2D, #imm6
    const int imm6 = static_cast<int>((insn >> 10) & 63u);
    uint64_t n[2], b[2], d[2];
    memcpy(n, &fp->vregs[rn], sizeof n);
    memcpy(b, &fp->vregs[rm], sizeof b);
    d[0] = std::rotr(n[0] ^ b[0], imm6);
    d[1] = std::rotr(n[1] ^ b[1], imm6);
    memcpy(&fp->vregs[rd], d, sizeof d);
  } else {
    return false;
  }
  m.pc += 4;
  return true;
}

// FEAT_PAuth_LR (arm64e.x1) signs and authenticates the program counter itself with the
// SPC key, using a program-address discriminator: PAC* SPPC at a function's entry, AUT*
// SPPC after its calls, RET* SPPC for its returns. No ARMv8 host implements the extension,
// so each of these traps; the shared cache's are their plain forms already
// (tools/fwprep/cache.go), as are the pages of images that were trapped in (plain_form):
// what reaches here is dyld, the programs, and the RET* label form the rewriter leaves
// (its 16 fixed bits would hit plain constants). With the guest's keys off, signing and
// authenticating leave the register alone, and an authenticated return is plain RET.
bool pauth_lr(mcontext_t& m, uint32_t insn) {
  const uint32_t w = insn;
  // RET* SPPC label forms: the top byte is 0x55 and the low 5 bits are 0x1f, with the
  // variant (RET A/B keys, and the plain RET) in bits 23:21. The cache's two real ones
  // are 0x55000000 and 0x55800000; dyld (rootfs, never rewritten) runs 0x55200000
  // (1602 of them) and 0x55400000 (6) as well, so any 0x55xxxx1f word is taken.
  const bool ret_label = (w & 0xff00001fu) == 0x5500001fu;
  const bool ret_reg = (w & 0xffffffe0u) == 0xd721fbe0u || (w & 0xffffffe0u) == 0xd721ffe0u ||
                       (w & 0xffffffe0u) == 0xd65f0be0u || (w & 0xffffffe0u) == 0xd65f0fe0u;
      // (the last two: RETAA/RETAB SPPC to a register, the cache's common return)
  if (ret_label || ret_reg) {
    // RET* SPPC, to LR (label form) or to the named register.
    const unsigned reg = ret_reg ? w & 31 : 30;
    const uint64_t target = m.regs[reg];
    if ((target & 3) || !vm::range_in_guest(target, 4)) return false;
    m.pc = target;
    return true;
  }
  const bool unary = ((w & 0xffffe000u) == 0xdac18000u || (w & 0xffffe000u) == 0xdac1a000u) &&
                     (w & 31) == 30;
  const bool label = (w & 0xffe0001fu) == 0xf380001fu || (w & 0xffe0001fu) == 0xf3a0001fu;
  if (unary || label) {
    m.pc += 4;  // PAC* SPPC, PAC* 171615, AUT* SPPC (either form), AUT* 171615.
    return true;
  }
  return false;
}

// FEAT_CPA (arm64e.x1) computes on poisoned pointers: the top byte of the pointer holds
// its tag, the arithmetic runs on the rest of it, and the result takes the first
// operand's tag. Plain ADD would pour the tag into the address, and no plain form keeps
// it: each trap is done here. The cache's are not rewritten either
// (tools/fwprep/cache.go), so every one reaches here first.
bool cpa(mcontext_t& m, uint32_t insn) {
  uint64_t base, val;
  if ((insn & 0xffe02000u) == 0x9a002000u || (insn & 0xffe02000u) == 0xda002000u) {
    // ADDPT/SUBPT Xd, Xn, Xm, lsl #imm3: sub is bit 30.
    const unsigned rm = (insn >> 16) & 31;
    const unsigned rn = (insn >> 5) & 31;
    base = rn == 31 ? m.sp : m.regs[rn];
    val = rm == 31 ? 0 : m.regs[rm] << ((insn >> 10) & 7);
    if (insn & (1u << 30)) val = ~val + 1;
  } else if ((insn & 0xffe00000u) == 0x9b600000u) {
    // MADDPT/MSUBPT Xd, Xn, Xm, Xa: sub is bit 15.
    const unsigned rn = (insn >> 5) & 31;
    const unsigned rm = (insn >> 16) & 31;
    const unsigned ra = (insn >> 10) & 31;
    base = ra == 31 ? 0 : m.regs[ra];
    const uint64_t prod = (rn == 31 ? 0 : m.regs[rn]) * (rm == 31 ? 0 : m.regs[rm]);
    val = insn & (1u << 15) ? ~prod + 1 : prod;
  } else
    return false;
  const uint64_t tag = base & 0xff00000000000000ull;
  const uint64_t body = (base & 0x00ffffffffffffffull) + val;
  if ((insn & 31) != 31) m.regs[insn & 31] = (body & 0x00ffffffffffffffull) | tag;
  m.pc += 4;
  return true;
}

// The 2025 scalar integer min/max (SMAX/UMAX/SMIN/UMIN, DP 2-source opcodes 011000-011011):
// dyld clamps with these (38 UMIN and 28 UMAX sites), and so will the programs. No shipping
// AArch64 core implements them yet, so each traps; there is no plain form, so each is done here.
bool minmax(mcontext_t& m, uint32_t insn) {
  const uint32_t top = insn & 0xffe00000u;
  if (top != 0x9ac00000u && top != 0x1ac00000u) return false;  // DP 2-source, 64/32-bit
  const unsigned op = (insn >> 10) & 63u;
  if (op < 0b011000u || op > 0b011011u) return false;
  const unsigned rm = (insn >> 16) & 31;
  const unsigned rn = (insn >> 5) & 31;
  const uint64_t a = rn == 31 ? 0 : m.regs[rn];
  const uint64_t b = rm == 31 ? 0 : m.regs[rm];
  const bool wide = top == 0x9ac00000u;
  const int64_t sa = wide ? static_cast<int64_t>(a) : static_cast<int32_t>(a);
  const int64_t sb = wide ? static_cast<int64_t>(b) : static_cast<int32_t>(b);
  int64_t r;
  switch (op) {
    case 0b011000u: r = sa > sb ? sa : sb; break;  // SMAX
    case 0b011001u: r = a > b ? a : b; break;      // UMAX
    case 0b011010u: r = sa < sb ? sa : sb; break;  // SMIN
    default: r = a < b ? a : b; break;             // UMIN
  }
  if ((insn & 31) != 31) m.regs[insn & 31] = wide ? r : r & 0xffffffffull;
  m.pc += 4;
  return true;
}

// The immediate forms of the same min/max family: SMAX/UMAX/SMIN/UMIN Xd, Xn, #imm8,
// encoded like an add/sub immediate (sf 0 10001 110, variant in bits 19:18, the 8-bit
// immediate signed for the S forms and unsigned for the U ones in bits 17:10).
bool minmax_imm(mcontext_t& m, uint32_t insn) {
  const uint32_t top = insn & 0xffe00000u;
  if (top != 0x91c00000u && top != 0x11c00000u) return false;
  const unsigned variant = (insn >> 18) & 3u;
  const bool wide = top == 0x91c00000u;
  const bool signed_op = (variant & 1) == 0;
  const unsigned rn = (insn >> 5) & 31;
  const uint64_t a = rn == 31 ? 0 : m.regs[rn];
  const int64_t sa = wide ? static_cast<int64_t>(a) : static_cast<int32_t>(a);
  int64_t r;
  if (signed_op) {
    const int64_t imm = static_cast<int8_t>((insn >> 10) & 0xffu);
    r = (variant & 2) == 0 ? (sa > imm ? sa : imm) : (sa < imm ? sa : imm);
  } else {
    const uint64_t imm = (insn >> 10) & 0xffu;
    r = (variant & 2) == 0 ? (a > imm ? a : imm) : (a < imm ? a : imm);
  }
  if ((insn & 31) != 31) m.regs[insn & 31] = wide ? r : r & 0xffffffffull;
  m.pc += 4;
  return true;
}

// CTZ, CNT and ABS (2025 additions to the one-source group, beside CLZ/CLS): count
// trailing zeros (of zero, the register's width), population count, absolute value.
bool ctz_cnt_abs(mcontext_t& m, uint32_t insn) {
  const uint32_t top = insn & 0x7fe00000u;
  if (top != 0x5ac00000u) return false;
  const unsigned op2 = (insn >> 10) & 63u;
  if (op2 < 6 || op2 > 8) return false;
  const bool wide = (insn >> 31) & 1;
  const unsigned rn = (insn >> 5) & 31;
  const uint64_t v = rn == 31 ? 0 : m.regs[rn];
  uint64_t r;
  if (op2 == 6) {  // CTZ: of zero, the register's width
    if (!v) r = wide ? 64 : 32;
    else r = wide ? __builtin_ctzll(v) : __builtin_ctz(static_cast<unsigned>(v));
  } else if (op2 == 7) {  // CNT: population count
    r = wide ? __builtin_popcountll(v) : __builtin_popcount(static_cast<unsigned>(v));
  } else if (wide) {  // ABS
    const int64_t s = static_cast<int64_t>(v);
    r = s < 0 ? 0 - s : s;
  } else {
    const int32_t s = static_cast<int32_t>(v);
    r = static_cast<uint32_t>(s < 0 ? 0 - s : s);
  }
  if ((insn & 31) != 31) m.regs[insn & 31] = wide ? r : (uint32_t)r;
  m.pc += 4;
  return true;
}

// FEAT_CMPBR (2024, Armv9.6) compare-and-branch. Register form: sf 1110100 cc Rm sz
// target Rt; immediate form: sf 1110101 cc imm6 0 target Rt. Conditions: GT/GE or
// GT/LT (signed), HI/HS or HI/LO (unsigned), EQ/NE; the register form's halfword and
// byte variants compare the bottom 16/8 bits. Target: pc + signext(imm9) * 4.
bool cmpbr(mcontext_t& m, uint32_t insn) {
  const uint32_t grp = insn & 0xfe000000u;
  if (grp != 0x74000000u && grp != 0xf4000000u) return false;
  const unsigned cc = (insn >> 21) & 7u;
  if (cc == 4 || cc == 5) return false;
  const bool wide = grp == 0xf4000000u;
  const bool imm_form = insn & (1u << 24);
  const unsigned rt = insn & 31;
  uint64_t a = rt == 31 ? 0 : m.regs[rt];
  uint64_t b;
  if (imm_form) {
    b = (insn >> 15) & 0x3fu;
  } else {
    const unsigned rm = (insn >> 16) & 31;
    b = rm == 31 ? 0 : m.regs[rm];
  }
  unsigned width = 0;  // register form only: 0 full, 2 byte, 3 halfword
  if (!imm_form) width = (insn >> 14) & 3u;
  if (width == 2) a &= 0xffu, b &= 0xffu;
  else if (width == 3) a &= 0xffffu, b &= 0xffffu;
  else if (!wide) a &= 0xffffffffu, b &= 0xffffffffu;
  int64_t sa;
  if (width == 2) sa = static_cast<int8_t>(a);
  else if (width == 3) sa = static_cast<int16_t>(a);
  else if (!wide) sa = static_cast<int32_t>(a);
  else sa = static_cast<int64_t>(a);
  int64_t sb;
  if (imm_form) sb = static_cast<int64_t>(b);
  else if (width == 2) sb = static_cast<int8_t>(b);
  else if (width == 3) sb = static_cast<int16_t>(b);
  else if (!wide) sb = static_cast<int32_t>(b);
  else sb = static_cast<int64_t>(b);
  bool taken;
  switch (cc) {
    case 0: taken = sa > sb; break;                                        // GT
    case 1: taken = imm_form ? sa < sb : sa >= sb; break;                  // LT / GE
    case 2: taken = a > b; break;                                          // HI
    case 3: taken = imm_form ? a < b : a >= b; break;                      // LO / HS
    case 6: taken = a == b; break;                                         // EQ
    default: taken = a != b; break;                                        // NE
  }
  const uint32_t t9 = (insn >> 5) & 0x1ffu;
  const int64_t off = (t9 & 0x100u) ? static_cast<int64_t>(t9) - 0x200u : t9;
  m.pc += taken ? off * 4 : 4;
  return true;
}

// MTE pointer-tag arithmetic (IRG/GMI/SUBP/SUBPS) for a host with no MTE. The guest
// runs with every tag 0 (accesses through tagged pointers have no tag masking here),
// so IRG keeps the pointer's body untagged; SUBPS's flags come from the 56-bit bodies.
bool tag_ops(mcontext_t& m, uint32_t insn) {
  if ((insn & 0xffe00000u) != 0x9ac00000u) return false;  // 64-bit DP 2-source only
  const unsigned op = (insn >> 10) & 63u;
  if (op < 8 || op > 11) return false;  // IRG, GMI, SUBP, SUBPS
  const unsigned rm = (insn >> 16) & 31;
  const unsigned rn = (insn >> 5) & 31;
  constexpr uint64_t body = 0x00ffffffffffffffull;
  const uint64_t n = rn == 31 ? 0 : m.regs[rn];
  const uint64_t mm = rm == 31 ? 0 : m.regs[rm];
  uint64_t r;
  if (op == 8) r = n & body;                     // IRG: a fresh tag, kept 0 (see above)
  else if (op == 9) {
    r = (n & body) | (mm & ~body);  // GMI: Xn's body, Xm's tag
    // Diagnosis for the odd+tagged word that reaches _objc_retain_x1 as an object: log
    // every GMI around the observed class so the site composing the bad value shows up.
    const uint64_t nb = n & body;
    if (nb == 0x1ee083d18ull || nb == 0x1ee083d19ull || r == 0x2000001ee083d19ull)
      logf("ikernel: gmi watch: pc %#llx lr %#llx rn %u rm %u n %#llx m %#llx -> %#llx | x0 %#llx x1 %#llx x2 %#llx x16 %#llx",
           (unsigned long long)m.pc, (unsigned long long)m.regs[30], rn, rm,
           (unsigned long long)n, (unsigned long long)mm, (unsigned long long)r,
           (unsigned long long)m.regs[0], (unsigned long long)m.regs[1],
           (unsigned long long)m.regs[2], (unsigned long long)m.regs[16]);
  }
  else r = (n & body) - (mm & body) & body;      // SUBP/SUBPS
  if ((insn & 31) != 31) m.regs[insn & 31] = r;
  if (op == 11) {  // SUBPS: NZCV from the 56-bit subtraction
    const uint64_t na = n & body, nb = mm & body, d = na - nb;
    const bool neg = d & (1ull << 55), z = (d & body) == 0, carry = na >= nb;
    const bool ovf = ((na ^ nb) & (1ull << 55)) != 0 && ((na ^ d) & (1ull << 55)) != 0;
    m.pstate = (m.pstate & ~0xf0000000ull) | (neg ? 1ull << 31 : 0) | (z ? 1ull << 30 : 0) |
               (carry ? 1ull << 29 : 0) | (ovf ? 1ull << 28 : 0);
  }
  m.pc += 4;
  return true;
}

}  // namespace

bool emulates_address_pac() { return g_address_pac; }
bool emulates_generic_pac() { return g_generic_pac; }
const uint64_t* generic_key() { return g_generic_key.data(); }
void set_pacga_stubs(bool on) { g_pacga_stubs = on; }
bool pacga_stubs() { return g_generic_pac && g_pacga_stubs; }

void init() {
  const unsigned long hwcap = getauxval(AT_HWCAP);
  g_jscvt = !(hwcap & HWCAP_JSCVT);
  g_address_pac = !(hwcap & HWCAP_PACA);
  g_generic_pac = !(hwcap & HWCAP_PACG);
  g_rcpc = !(hwcap & HWCAP_LRCPC);
  g_sha3 = !(hwcap & HWCAP_SHA3);
  // No AArch64 host exposes FEAT_PAuth_LR (arm64e.x1's sign-PC authentication) yet; and
  // where one would, the guest's keys are off, so its plain forms are exact all the same.
  g_pauth_lr = true;
  // (also where the processor has PACGA: the shared cache may ask for it all the same, see emulate())
  if (getrandom(g_generic_key.data(), sizeof g_generic_key, 0) != sizeof g_generic_key)
    fatal("cannot initialize software PACGA key");
  if (g_jscvt || g_address_pac || g_generic_pac || g_rcpc || g_sha3 || g_pauth_lr)
    ILOG(kLoad, "software ARM64 instructions:%s%s%s%s%s%s", g_jscvt ? " JSCVT" : "",
         g_address_pac ? " address PAuth" : "", g_generic_pac ? " PACGA" : "",
         g_rcpc ? " RCpc" : "", g_sha3 ? " SHA3" : "", g_pauth_lr ? " PAuth_LR" : "");
}

// The host lets a guest read these counters only where its kernel enables them at EL0 (CNTKCTL_EL1),
// and Android leaves the physical counter off: a guest that times its frames reads CNTPCT_EL0 and
// takes SIGILL. Both counters count the same ticks at the same rate, so the physical one answers
// with the virtual one's reading, and CNTFRQ_EL0 with the host's rate.
static uint64_t host_counter() {
  uint64_t v;
  asm volatile("isb; mrs %0, cntvct_el0" : "=r"(v));
  return v;
}

static uint64_t host_frequency() {
  uint64_t f;
  asm volatile("mrs %0, cntfrq_el0" : "=r"(f));
  return f;
}

void note_image(uint64_t header, uint64_t len) {
  Hold hold(g_ranges_lock);
  g_ranges.forget(header, header + len);
  plain_forms::each_code_section(header, len, [](uint64_t lo, uint64_t hi) { g_ranges.add(lo, hi); });
}

void note_copy(uint64_t src, uint64_t dst, uint64_t len) {
  Hold hold(g_ranges_lock);
  g_ranges.copy(src, dst, len);
}

void forget(uint64_t addr, uint64_t len) {
  Hold hold(g_ranges_lock);
  g_ranges.forget(addr, addr + len);
}

void reset_after_fork() { new (&g_ranges_lock) Lock(); }  // (the lock may be another thread's, not here)

void forget_all() {
  reset_after_fork();
  g_ranges.count = 0;
}

bool emulate(ucontext_t* uc) {
  auto& m = uc->uc_mcontext;
  uint32_t insn;
  memcpy(&insn, reinterpret_cast<void*>(m.pc), sizeof insn);
  // Before the feature flags: a host that has all of JSCVT, PAuth and RCpc still traps these.
  const uint32_t op = insn & 0xffffffe0u;
  if (op == 0xd53be020u) {  // mrs xN, CNTPCT_EL0
    g_cntpct.store(true, std::memory_order_relaxed);
    if (rewrite_page(m.pc)) return true;
  }
  if (op == 0xd53be000u ||  // mrs xN, CNTFRQ_EL0
      op == 0xd53be020u ||  // mrs xN, CNTPCT_EL0
      op == 0xd53be040u) {  // mrs xN, CNTVCT_EL0
    const unsigned rt = insn & 31;
    if (rt != 31) m.regs[rt] = op == 0xd53be000u ? host_frequency() : host_counter();
    m.pc += 4;
    return true;
  }
  // PACGA where fwprep found the host's cores to disagree on it: UDF #(1<<15 | m<<10 | n<<5 | d), in
  // the shared cache alone (tools/fwprep/cache.go: Options.SoftPacga).
  if ((insn & 0xffff8000u) == 0x8000u && m.pc >= vm::kSharedRegionBase && m.pc < vm::kAllocHint)
    return generic_pac(m, (insn >> 10) & 31, (insn >> 5) & 31, insn & 31);
  if (!g_jscvt && !g_address_pac && !g_generic_pac && !g_rcpc && !g_sha3 && !g_pauth_lr)
    return false;
  if (plain_forms::plain_form(insn, lacks()) && rewrite_page(m.pc)) return true;
  if (g_jscvt && (insn & 0xfffffc00u) == 0x1e7e0000u)
    return jscvt(m, insn);
  if (g_sha3 && (insn & 0xff000000u) == 0xce000000u)
    return sha3(m, insn);
  if (cpa(m, insn)) return true;
  if (minmax(m, insn)) return true;
  if (minmax_imm(m, insn)) return true;
  if (ctz_cnt_abs(m, insn)) return true;
  if (cmpbr(m, insn)) return true;
  if (tag_ops(m, insn)) return true;
  if (g_pauth_lr && pauth_lr(m, insn)) return true;
  if (g_generic_pac && pacga::is_pacga(insn)) {
    const unsigned rd = insn & 31;
    const unsigned rn = (insn >> 5) & 31;
    const unsigned rm = (insn >> 16) & 31;
    if (rd != 31) m.regs[rd] = generic_code(rn == 31 ? 0 : m.regs[rn], rm == 31 ? m.sp : m.regs[rm]);
    // This one is done; the next run at this site takes a stub instead, where it can.
    if (g_pacga_stubs) loader::patch_pacga(m.pc, insn);
    m.pc += 4;
    return true;
  }
  if (g_rcpc && (insn & 0x3ffffc00u) == 0x38bfc000u)
    return ldapr(m, insn);
  if (g_address_pac && address_pac(m, insn)) return true;
  // Another thread may have rewritten a shared-cache PACGA to its stub after this thread trapped.
  if (g_generic_pac && g_pacga_stubs && loader::is_pacga_branch(m.pc, insn)) return true;
  if (rewritten_meanwhile(m.pc)) return true;
  ILOG(kLoad, "isa_compat: unhandled trap at pc %#llx insn %08x (jscvt %d apac %d gpac %d rcpc %d sha3 %d plr %d)",
       (unsigned long long)m.pc, insn, g_jscvt, g_address_pac, g_generic_pac, g_rcpc, g_sha3, g_pauth_lr);
  return false;
}

}  // namespace idroid::isa_compat
