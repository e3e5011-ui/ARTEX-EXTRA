#!/usr/bin/env python3
"""Precompute a wordlist (rockyou-style) into a compact hash->plaintext SQLite
lookup DB for unsalted MD5 / NTLM / SHA1. The modern, two-orders-of-magnitude
smaller replacement for rainbow tables: a point lookup is an index seek, and a
hit is instant.

Schema (WITHOUT ROWID clustered PK, raw-digest BLOBs to halve on-disk size):

    CREATE TABLE lookups(
        algo  TEXT NOT NULL,   -- 'md5' | 'ntlm' | 'sha1'
        hash  BLOB NOT NULL,   -- raw digest bytes (16 or 20)
        plain TEXT NOT NULL,
        PRIMARY KEY (algo, hash)
    ) WITHOUT ROWID;

Usage:
    python3 wordlist_to_hashdb.py rockyou.txt -o /opt/hashdb/hashes.sqlite
    python3 wordlist_to_hashdb.py rockyou.txt crackstation.txt --algos md5,ntlm

Design:
- stdlib only. MD5/SHA1 via hashlib; NTLM = MD4(utf-16le) with a pure-Python MD4
  fallback because modern OpenSSL drops MD4 from hashlib.
- INSERT OR IGNORE dedups; one transaction per --batch rows.
- Rows are keyed by raw digest, so the same DB answers both a 32-hex MD5 and a
  32-hex NTLM without ambiguity (the caller's algo picks the row).
"""
import argparse, hashlib, os, sqlite3, struct, sys


# --- pure-Python MD4 (NTLM), used when hashlib has no 'md4' ------------------
def _md4(data: bytes) -> bytes:
    def lrot(x, n):
        x &= 0xFFFFFFFF
        return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF

    msg = bytearray(data)
    ln = (8 * len(data)) & 0xFFFFFFFFFFFFFFFF
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += struct.pack("<Q", ln)
    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    for off in range(0, len(msg), 64):
        x = list(struct.unpack("<16I", msg[off:off + 64]))
        aa, bb, cc, dd = a, b, c, d
        for i in [0, 4, 8, 12]:
            a = lrot(a + ((b & c) | (~b & d)) + x[i], 3)
            d = lrot(d + ((a & b) | (~a & c)) + x[i + 1], 7)
            c = lrot(c + ((d & a) | (~d & b)) + x[i + 2], 11)
            b = lrot(b + ((c & d) | (~c & a)) + x[i + 3], 19)
        for i in [0, 1, 2, 3]:
            a = lrot(a + ((b & c) | (b & d) | (c & d)) + x[i] + 0x5A827999, 3)
            d = lrot(d + ((a & b) | (a & c) | (b & c)) + x[i + 4] + 0x5A827999, 5)
            c = lrot(c + ((d & a) | (d & b) | (a & b)) + x[i + 8] + 0x5A827999, 9)
            b = lrot(b + ((c & d) | (c & a) | (d & a)) + x[i + 12] + 0x5A827999, 13)
        for i in [0, 2, 1, 3]:
            a = lrot(a + (b ^ c ^ d) + x[i] + 0x6ED9EBA1, 3)
            d = lrot(d + (a ^ b ^ c) + x[i + 8] + 0x6ED9EBA1, 9)
            c = lrot(c + (d ^ a ^ b) + x[i + 4] + 0x6ED9EBA1, 11)
            b = lrot(b + (c ^ d ^ a) + x[i + 12] + 0x6ED9EBA1, 15)
        a = (a + aa) & 0xFFFFFFFF
        b = (b + bb) & 0xFFFFFFFF
        c = (c + cc) & 0xFFFFFFFF
        d = (d + dd) & 0xFFFFFFFF
    return struct.pack("<4I", a, b, c, d)


try:
    hashlib.new("md4")
    def ntlm(pw: str) -> bytes:
        return hashlib.new("md4", pw.encode("utf-16le")).digest()
except Exception:
    def ntlm(pw: str) -> bytes:
        return _md4(pw.encode("utf-16le"))


def md5(pw: str) -> bytes:
    return hashlib.md5(pw.encode("utf-8", "surrogatepass")).digest()


def sha1(pw: str) -> bytes:
    return hashlib.sha1(pw.encode("utf-8", "surrogatepass")).digest()


ALGOS = {"md5": md5, "ntlm": ntlm, "sha1": sha1}


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("wordlists", nargs="+", help="plaintext wordlist file(s)")
    ap.add_argument("-o", "--out", default="/opt/hashdb/hashes.sqlite")
    ap.add_argument("--algos", default="md5,ntlm,sha1",
                    help="comma list of md5,ntlm,sha1 (default: all)")
    ap.add_argument("--batch", type=int, default=100000)
    ap.add_argument("--max-len", type=int, default=128,
                    help="skip candidate passwords longer than this")
    args = ap.parse_args()

    algos = [a.strip().lower() for a in args.algos.split(",") if a.strip()]
    for a in algos:
        if a not in ALGOS:
            sys.exit("unknown algo: %s (choose from md5,ntlm,sha1)" % a)

    os.makedirs(os.path.dirname(os.path.abspath(args.out)) or ".", exist_ok=True)
    con = sqlite3.connect(args.out)
    con.execute("PRAGMA journal_mode=OFF")
    con.execute("PRAGMA synchronous=OFF")
    con.execute("PRAGMA cache_size=-200000")  # ~200MB page cache
    con.execute("""CREATE TABLE IF NOT EXISTS lookups(
        algo TEXT NOT NULL, hash BLOB NOT NULL, plain TEXT NOT NULL,
        PRIMARY KEY (algo, hash)) WITHOUT ROWID""")
    con.execute("""CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT)""")

    total, rows = 0, []
    def flush():
        con.executemany("INSERT OR IGNORE INTO lookups(algo,hash,plain) VALUES(?,?,?)", rows)
        con.commit()
        rows.clear()

    for wl in args.wordlists:
        with open(wl, "rb") as f:
            for raw in f:
                pw = raw.rstrip(b"\r\n")
                if not pw or len(pw) > args.max_len:
                    continue
                try:
                    s = pw.decode("utf-8")
                except UnicodeDecodeError:
                    s = pw.decode("latin-1")
                for a in algos:
                    rows.append((a, ALGOS[a](s), s))
                total += 1
                if len(rows) >= args.batch:
                    flush()
                    if total % 1000000 == 0:
                        print("  %dM candidates..." % (total // 1000000), file=sys.stderr)
    if rows:
        flush()
    con.execute("INSERT OR REPLACE INTO meta(k,v) VALUES('algos',?)", (",".join(algos),))
    con.execute("INSERT OR REPLACE INTO meta(k,v) VALUES('candidates',?)", (str(total),))
    con.execute("ANALYZE")
    con.commit()
    n = con.execute("SELECT count(*) FROM lookups").fetchone()[0]
    con.close()
    sz = os.path.getsize(args.out)
    print("wrote %s: %d rows from %d candidates x %d algo(s), %.1f MB"
          % (args.out, n, total, len(algos), sz / 1e6))


if __name__ == "__main__":
    main()
