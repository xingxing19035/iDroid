// SPDX-License-Identifier: GPL-3.0-or-later
// Diagnostic: run emit_routine on device, print actual vs expected values and
// dump the routine words for offline disassembly.
#include <sys/mman.h>
#include <unistd.h>

#include <cstdint>
#include <cstdio>
#include <cstring>

#include "../../kernel/pacga.h"

using namespace idroid;

static uint64_t x1_code(const uint64_t key[2], uint64_t pointer, uint64_t modifier) {
  const uint64_t c = pacga::code(key, pointer, modifier);
  return (c & 0xff00000000000000ull) | (pointer & 0x00ffffffffffffffull);
}

int main() {
  uint8_t* buf = (uint8_t*)mmap(nullptr, 0x1000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (buf == MAP_FAILED) {
    perror("mmap");
    return 1;
  }
  uint64_t key[2] = {0x1111222233334444ull, 0x5555666677778888ull};
  const size_t size = pacga::emit_routine(buf, key);
  printf("routine size %zu entry %zu\n", size, pacga::kRoutineEntry);
  mprotect(buf, 0x1000, PROT_READ | PROT_EXEC);
  __builtin___clear_cache((char*)buf, (char*)buf + 0x1000);
  const auto routine = reinterpret_cast<uint64_t (*)(uint64_t, uint64_t)>(buf + pacga::kRoutineEntry);

  const uint32_t* w = reinterpret_cast<const uint32_t*>(buf);
  printf("page words:");
  for (size_t i = 0; i * 4 < size; ++i) printf(" %08x", w[i]);
  printf("\n");

  const uint64_t tests[][2] = {
      {0x180001234ull, 0x42},
      {0x0ull, 0x0ull},
      {0xdeadbeefcafeull, 0x1234},
      {0x02000001ee083d19ull, 0x7aull},
  };
  for (const auto& t : tests) {
    const uint64_t r = routine(t[0], t[1]);
    const uint64_t e = x1_code(key, t[0], t[1]);
    printf("p=%016llx m=%016llx routine=%016llx expect=%016llx code=%016llx %s\n", (unsigned long long)t[0],
           (unsigned long long)t[1], (unsigned long long)r, (unsigned long long)e,
           (unsigned long long)pacga::code(key, t[0], t[1]), r == e ? "OK" : "MISMATCH");
  }
  return 0;
}
