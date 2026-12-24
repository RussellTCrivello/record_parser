#!/usr/bin/env python3
"""Generate a representative scan corpus for benchmarking.

Two profiles of identical size:

  low   -- log-like lines with a small repeating vocabulary (URLs, emails,
           phones, IPs). Models typical machine logs: dictionary cache
           always warm, values mostly unique-free.
  high  -- same record shapes but every value freshly randomized per line
           (unique tokens/emails/urls). Models credential dumps / high
           entropy data: dictionary growth, cache misses, many classes.

Usage: gen_corpus.py <low|high> <out_dir> <mib>
"""
import ipaddress
import random
import sys
import uuid
from datetime import datetime, timedelta, timezone

random.seed(20261219)

TLDS = ["com", "org", "net", "io", "de", "nl", "co.uk", "com.br", "co.jp"]
SUBS = ["www", "api", "cdn", "mail", "app", "stage", "internal"]
SECTIONS = ["login", "admin", "v1", "v2", "users", "products", "search", "docs"]
FIRST = ["alice", "bob", "carol", "dave", "eve", "frank", "grace", "heidi"]
LAST = ["smith", "jones", "garcia", "kowalski", "mueller", "tanaka", "silva"]
COUNTRIES = ["+1", "+44", "+49", "+31", "+81", "+91", "+55", "+61"]
DOM = ["555", "202", "303", "404", "555", "617", "720", "808"]
WORDS = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel"]


def rand_token(n):
    return "".join(random.choice("abcdefghijkmnpqrstuvwxyz23456789") for _ in range(n))


def rand_email():
    local = random.choice(FIRST) + random.choice([".", "_", ""]) + random.choice(LAST)
    if random.random() < 0.25:
        local += "+" + rand_token(6)
    if random.random() < 0.15:
        local = local.upper()
    domain = random.choice(SUBS[:3] if random.random() < 0.3 else FIRST) + "." + random.choice(TLDS)
    return f"{local}@{domain}"


def rand_url():
    scheme = random.choice(["https", "https", "http", "ftp"])
    sub = random.choice(SUBS)
    dom = random.choice(FIRST) if random.random() < 0.7 else rand_token(8)
    tld = random.choice(TLDS)
    port = f":{random.choice([8080, 8443, 443, 80])}" if random.random() < 0.2 else ""
    path = "/" + "/".join(random.choice(SECTIONS) for _ in range(random.randint(1, 3)))
    query = f"?id={random.randint(1, 99999)}&ref={rand_token(4)}" if random.random() < 0.4 else ""
    frag = "#top" if random.random() < 0.1 else ""
    return f"{scheme}://{sub}.{dom}.{tld}{port}{path}{query}{frag}"


def rand_phone():
    style = random.randint(0, 3)
    cc = random.choice(COUNTRIES)
    if style == 0:
        return f"{cc} {random.choice(DOM)} {random.randint(100,999)} {random.randint(1000,9999)}"
    if style == 1:
        return f"{cc}({random.choice(DOM)}){random.randint(100,999)}-{random.randint(1000,9999)}"
    if style == 2:
        return f"({random.choice(DOM)}) {random.randint(100,999)}-{random.randint(1000,9999)}"
    ext = f" x{random.randint(100,9999)}" if random.random() < 0.25 else ""
    return f"{random.choice(DOM)}-{random.randint(100,999)}-{random.randint(1000,9999)}{ext}"


def rand_ip4():
    if random.random() < 0.5:
        return ".".join(str(random.randint(0, 255)) for _ in range(4))
    return str(ipaddress.IPv4Address(random.getrandbits(32)))


def rand_ip6():
    return str(ipaddress.IPv6Address(random.getrandbits(128)))


def rand_ts():
    style = random.randint(0, 4)
    dt = datetime(2024, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=random.randint(0, 3 * 365 * 86400))
    if style == 0:
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    if style == 1:
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    if style == 2:
        return dt.strftime("%d/%m/%Y:%H:%M:%S +0000")
    if style == 3:
        return dt.strftime("%m/%d/%Y %I:%M %p")
    return str(int(dt.timestamp()))


def line_low(i):
    kind = i % 7
    if kind == 0:
        return (f'{rand_ip4()} - - [{rand_ts()}] "GET {rand_url()} HTTP/1.1" '
                f'{random.choice([200,200,301,404,500])} {random.randint(100,99999)}')
    if kind == 1:
        return f"from={random.choice(FIRST)}@example.com to={rand_email()} subject=hello world"
    if kind == 2:
        return f"contact phone={rand_phone()} alt={rand_phone()}"
    if kind == 3:
        return f"host={rand_ip6()} peer={rand_ip4()} user={random.choice(FIRST)} session={uuid.UUID(int=i).__str__()}"
    if kind == 4:
        return f"event at {rand_ts()} user_id={random.randint(1000,9999)} status=ok"
    if kind == 5:
        return (f"url={rand_url()} referrer={rand_url()} ip={rand_ip4()} "
                f"email={rand_email()} phone={rand_phone()}")
    return f"plain message number {i} about {random.choice(WORDS)} and {random.choice(WORDS)}"


def line_high(i):
    kind = i % 7
    tok = rand_token(24)
    if kind == 0:
        return (f'{rand_ip4()} - - [{rand_ts()}] "GET /{rand_token(16)}/{rand_token(8)} '
                f'HTTP/1.1" 200 {random.randint(100,99999)} token={tok}')
    if kind == 1:
        return f"from={rand_email()} to={rand_email()} msgid=<{rand_token(16)}@mail.example>"
    if kind == 2:
        return f"phone={rand_phone()} pin={random.randint(100000,999999)} acct={rand_token(12)}"
    if kind == 3:
        return f"host={rand_ip6()} src={rand_ip4()} uuid={uuid.uuid4()} secret={tok}"
    if kind == 4:
        return f"ts={rand_ts()} id={uuid.uuid4()} val={random.randint(-99999,99999)} hash={rand_token(32)}"
    if kind == 5:
        return f"url={rand_url()} mail={rand_email()} ip={rand_ip4()} api_key={tok}"
    return f"line {i}: {rand_token(40)} {rand_token(40)} {rand_token(40)}"


def main():
    profile, out, mib = sys.argv[1], sys.argv[2], float(sys.argv[3])
    import os
    os.makedirs(out, exist_ok=True)
    target = int(mib * 1024 * 1024)
    gen = line_low if profile == "low" else line_high
    written = 0
    fidx = 0
    fh = None
    per_file = 4 * 1024 * 1024
    file_written = 0
    i = 0
    while written < target:
        if fh is None:
            fh = open(os.path.join(out, f"part{fidx:03d}.log"), "w", encoding="utf-8")
            file_written = 0
        line = gen(i)
        data = line + "\n"
        fh.write(data)
        n = len(data.encode())
        written += n
        file_written += n
        i += 1
        if file_written >= per_file:
            fh.close()
            fh = None
            fidx += 1
    if fh:
        fh.close()
    print(f"{profile}: {i} lines, {written} bytes, {fidx + 1} files -> {out}")


if __name__ == "__main__":
    main()
