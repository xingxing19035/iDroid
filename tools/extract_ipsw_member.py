#!/usr/bin/env python3
"""Extract a single member from a large remote IPSW using HTTP Range requests.

Usage:
  python extract_member.py <ipsw-url> <member-name> <outfile>

Reads the ZIP central directory from the tail, resolves ZIP64 fields, then
streams only the requested member's local header + data via Range requests.
No full IPSW download required.
"""
import sys, os, struct, urllib.request, math

CHUNK = 4 * 1024 * 1024


def http_range(url, start, end):
    req = urllib.request.Request(url, headers={"Range": f"bytes={start}-{end}"})
    with urllib.request.urlopen(req, timeout=120) as r:
        data = r.read()
    if r.status != 206:
        raise RuntimeError(f"unexpected status {r.status}")
    return data


def content_length(url):
    req = urllib.request.Request(url, method="HEAD")
    with urllib.request.urlopen(req, timeout=60) as r:
        return int(r.headers["Content-Length"])


def parse_zip64(extra, usize, csize, lo):
    p = 0
    while p + 4 <= len(extra):
        hid, hsz = struct.unpack_from("<HH", extra, p)
        p += 4
        if hid == 1:
            q = list(struct.unpack_from("<" + "Q" * (hsz // 8), extra, p))
            if usize == 0xFFFFFFFF and q:
                usize = q.pop(0)
            if csize == 0xFFFFFFFF and q:
                csize = q.pop(0)
            if lo == 0xFFFFFFFF and q:
                lo = q.pop(0)
            break
        p += hsz
    return usize, csize, lo


def find_member(tail, total_size, tail_base, member):
    sig = b"PK\x01\x02"
    pos = 0
    while True:
        i = tail.find(sig, pos)
        if i < 0:
            return None
        v = list(struct.unpack_from("<IHHHHHHIIIHHHHHII", tail, i))
        c, u, nl, el, cl = v[8], v[9], v[10], v[11], v[12]
        name = tail[i + 46:i + 46 + nl].decode("utf-8", "replace")
        extra = tail[i + 46 + nl:i + 46 + nl + el]
        lo = v[16]
        method = v[4]
        u, c, lo = parse_zip64(extra, u, c, lo)
        if name == member:
            return {"offset": lo, "csize": c, "usize": u, "method": method, "crc": v[7]}
        pos = i + 46 + nl + el + cl


def main():
    url, member, out = sys.argv[1], sys.argv[2], sys.argv[3]
    total = content_length(url)
    tail_len = min(1024 * 1024, total)
    tail_base = total - tail_len
    tail = http_range(url, tail_base, total - 1)
    m = find_member(tail, total, tail_base, member)
    if not m:
        print(f"member not found: {member}", file=sys.stderr)
        sys.exit(1)
    print(f"found: offset={m['offset']} csize={m['csize']} "
          f"usize={m['usize']} method={m['method']}", flush=True)

    # local header: 30 bytes + name + extra
    hdr = http_range(url, m["offset"], m["offset"] + 4095)
    nl = struct.unpack_from("<H", hdr, 26)[0]
    el = struct.unpack_from("<H", hdr, 28)[0]
    data_off = m["offset"] + 30 + nl + el
    print(f"data offset={data_off}", flush=True)

    # resume support: skip bytes already present in out
    have = os.path.getsize(out) if os.path.exists(out) else 0
    if have:
        print(f"resuming from {have}", flush=True)

    with open(out, "ab" if have else "wb") as f:
        if m["method"] == 0:  # stored: copy verbatim
            pos = data_off + have
            end = data_off + m["csize"]
            while pos < end:
                n = min(CHUNK, end - pos)
                f.write(http_range(url, pos, pos + n - 1))
                pos += n
                done = pos - data_off
                if done % (64 * 1024 * 1024) < CHUNK:
                    print(f"  {done}/{m['csize']}", flush=True)
        else:  # deflate
            import zlib
            if have:
                print("cannot resume deflate mid-stream; restarting", flush=True)
                f.seek(0); f.truncate(); have = 0
            pos, end = data_off, data_off + m["csize"]
            d = zlib.decompressobj(-15)
            written = 0
            while pos < end:
                n = min(CHUNK, end - pos)
                raw = http_range(url, pos, pos + n - 1)
                dec = d.decompress(raw)
                if dec:
                    f.write(dec)
                    written += len(dec)
                pos += n
                if written % (64 * 1024 * 1024) < CHUNK and written:
                    print(f"  {written}/{m['usize']}", flush=True)
            tail_dec = d.flush()
            if tail_dec:
                f.write(tail_dec)
    if m.get("crc") and m["method"] == 0:
        import zlib
        crc = 0
        with open(out, "rb") as f:
            for chunk in iter(lambda: f.read(8 * 1024 * 1024), b""):
                crc = zlib.crc32(chunk, crc)
        if crc != m["crc"]:
            print(f"CRC MISMATCH: got {crc:08x}, expected {m['crc']:08x} — download corrupt", file=sys.stderr)
            sys.exit(3)
        print(f"crc32 OK: {crc:08x}")
    print(f"done: {out}")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        print("usage: extract_ipsw_member.py IPSW_URL MEMBER_NAME OUT")
        sys.exit(2)
    main()
