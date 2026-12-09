#!/usr/bin/env python3
"""Pull the OFAC SDN XML and extract sanctioned EVM, TRON and BTC addresses.

Writes to ./docs (served by GitHub Pages):
  evm.txt / tron.txt / btc.txt   one address per line
  addresses.json                 every address with entity, programs, OFAC label
  meta.json                      publish date, counts, run time
  rejected.json                  addresses OFAC tagged for these chains that failed validation

Stdlib only. Refuses to overwrite good output with a suspiciously small result.
"""
import hashlib
import json
import os
import re
import sys
import tempfile
import time
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

SDN_URL = "https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.XML"
OUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "docs")
LABEL_PREFIX = "Digital Currency Address - "
MAX_BYTES = 200 * 1024 * 1024
MIN_RATIO = 0.5  # new total must be >= 50% of last total, or we abort

# OFAC asset labels that can carry each address format.
EVM_LABELS = {"ETH", "USDT", "USDC", "ETC", "ARB", "BSC", "BNB"}
TRON_LABELS = {"TRX", "USDT", "USDC"}
BTC_LABELS = {"XBT", "USDT"}  # USDT here = Omni layer on Bitcoin

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
EVM_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
TRON_RE = re.compile(r"^T[1-9A-HJ-NP-Za-km-z]{33}$")
BTC_B58_RE = re.compile(r"^[13][1-9A-HJ-NP-Za-km-z]{25,34}$")
BECH32_CHARS = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def log(msg):
    print(f"[{datetime.now(timezone.utc).isoformat(timespec='seconds')}] {msg}", flush=True)


# ---------- validation ----------

def b58check_decode(s):
    n = 0
    for c in s:
        i = B58.find(c)
        if i < 0:
            return None
        n = n * 58 + i
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    raw = b"\x00" * (len(s) - len(s.lstrip("1"))) + raw
    if len(raw) < 5:
        return None
    body, chk = raw[:-4], raw[-4:]
    if hashlib.sha256(hashlib.sha256(body).digest()).digest()[:4] != chk:
        return None
    return body


def bech32_polymod(values):
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk


def valid_bc1(addr):
    a = addr.lower()
    if addr != a and addr != addr.upper():
        return False
    if not a.startswith("bc1") or not (14 <= len(a) <= 90):
        return False
    data = a[3:]
    if any(c not in BECH32_CHARS for c in data) or len(data) < 7:
        return False
    vals = [BECH32_CHARS.index(c) for c in data]
    const = bech32_polymod([ord(x) >> 5 for x in "bc"] + [0] + [ord(x) & 31 for x in "bc"] + vals)
    witver = vals[0]
    if witver == 0:
        return const == 1  # bech32
    return const == 0x2BC830A3 and witver <= 16  # bech32m


def classify(addr):
    """Return 'evm' | 'tron' | 'btc' | None based on address format alone."""
    if EVM_RE.match(addr):
        return "evm"
    if TRON_RE.match(addr):
        body = b58check_decode(addr)
        return "tron" if body is not None and len(body) == 21 and body[0] == 0x41 else None
    if addr.lower().startswith("bc1"):
        return "btc" if valid_bc1(addr) else None
    if BTC_B58_RE.match(addr):
        body = b58check_decode(addr)
        return "btc" if body is not None and len(body) == 21 and body[0] in (0x00, 0x05) else None
    return None


def allowed(chain, label):
    # EVM (0x + 40 hex) and TRON (base58check, 0x41 prefix) formats are unambiguous,
    # so accept them under any OFAC label (catches mislabels like a TRON address tagged XBT).
    # BTC-style base58 is shared with BCH/BSV/BTG/LTC, so BTC requires a BTC label.
    if chain in ("evm", "tron"):
        return True
    return label in BTC_LABELS


# ---------- fetch + parse ----------

def fetch(url):
    last = None
    for attempt in range(1, 4):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "ofac-crypto-addresses/1.0"})
            with urllib.request.urlopen(req, timeout=120) as r:
                if r.status != 200:
                    raise RuntimeError(f"HTTP {r.status}")
                data = r.read(MAX_BYTES + 1)
            if len(data) > MAX_BYTES:
                raise RuntimeError("response too large")
            if len(data) < 1_000_000:
                raise RuntimeError(f"response too small ({len(data)} bytes)")
            return data
        except Exception as e:  # noqa: BLE001 - retry any network failure
            last = e
            log(f"fetch attempt {attempt} failed: {e}")
            time.sleep(5 * attempt)
    raise RuntimeError(f"fetch failed after 3 attempts: {last}")


def local(tag):
    return tag.rsplit("}", 1)[-1]


def child_text(el, name):
    for c in el:
        if local(c.tag) == name:
            return (c.text or "").strip()
    return ""


def parse(xml_bytes):
    head = xml_bytes[:4096].upper()
    if b"<!DOCTYPE" in head or b"<!ENTITY" in head:
        raise RuntimeError("XML contains DOCTYPE/ENTITY; refusing to parse")
    root = ET.fromstring(xml_bytes)
    if local(root.tag) != "sdnList":
        raise RuntimeError(f"unexpected root <{local(root.tag)}>")

    publish_date = ""
    for el in root:
        if local(el.tag) == "publshInformation":
            publish_date = child_text(el, "Publish_Date")
    if not publish_date:
        raise RuntimeError("missing Publish_Date")

    found, rejected = {}, []
    entries = 0
    for entry in root:
        if local(entry.tag) != "sdnEntry":
            continue
        entries += 1
        uid = child_text(entry, "uid")
        name = " ".join(x for x in (child_text(entry, "firstName"), child_text(entry, "lastName")) if x)
        sdn_type = child_text(entry, "sdnType")
        programs = [(p.text or "").strip() for p in entry.iter() if local(p.tag) == "program" and p.text]
        for idel in entry.iter():
            if local(idel.tag) != "id":
                continue
            id_type = child_text(idel, "idType")
            if not id_type.startswith(LABEL_PREFIX):
                continue
            label = id_type[len(LABEL_PREFIX):].strip()
            addr = re.sub(r"\s+", "", child_text(idel, "idNumber"))
            if not addr:
                continue
            chain = classify(addr)
            relevant = label in EVM_LABELS | TRON_LABELS | BTC_LABELS
            if chain is None or not allowed(chain, label):
                if relevant:
                    rejected.append({"address": addr, "label": label, "sdn_uid": uid, "name": name,
                                     "reason": "invalid format/checksum" if chain is None else f"looks like {chain}"})
                continue
            key = addr.lower() if chain == "evm" else addr
            rec = found.setdefault((chain, key), {
                "chain": chain, "address": key, "labels": [], "sdn_uid": uid, "name": name,
                "sdn_type": sdn_type, "programs": programs})
            if label not in rec["labels"]:
                rec["labels"].append(label)
    if entries < 1000:
        raise RuntimeError(f"only {entries} SDN entries parsed; feed looks broken")
    return publish_date, entries, sorted(found.values(), key=lambda r: (r["chain"], r["address"])), rejected


# ---------- write ----------

def atomic_write(path, text):
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path))
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.replace(tmp, path)


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    log(f"downloading {SDN_URL}")
    data = fetch(SDN_URL)
    log(f"got {len(data):,} bytes")
    publish_date, entries, records, rejected = parse(data)

    counts = {c: sum(1 for r in records if r["chain"] == c) for c in ("evm", "tron", "btc")}
    total = sum(counts.values())
    log(f"publish date {publish_date}, {entries:,} entries, counts {counts}, rejected {len(rejected)}")

    meta_path = os.path.join(OUT_DIR, "meta.json")
    if os.path.exists(meta_path):
        try:
            prev_total = sum(json.load(open(meta_path))["counts"].values())
        except Exception:  # noqa: BLE001 - corrupt meta shouldn't block a good run
            prev_total = 0
        if prev_total and total < prev_total * MIN_RATIO:
            log(f"ABORT: total {total} < {MIN_RATIO:.0%} of previous {prev_total}; keeping old output")
            return 1
    if total == 0:
        log("ABORT: zero addresses parsed")
        return 1

    for chain in counts:
        atomic_write(os.path.join(OUT_DIR, f"{chain}.txt"),
                     "".join(r["address"] + "\n" for r in records if r["chain"] == chain))
    atomic_write(os.path.join(OUT_DIR, "addresses.json"), json.dumps(records, indent=1) + "\n")
    atomic_write(os.path.join(OUT_DIR, "rejected.json"), json.dumps(rejected, indent=1) + "\n")
    atomic_write(meta_path, json.dumps({
        "source": SDN_URL,
        "ofac_publish_date": publish_date,
        "sdn_entries": entries,
        "counts": counts,
        "rejected": len(rejected),
        "last_run_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }, indent=2) + "\n")
    log("wrote output")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001
        log(f"FAILED: {e}")
        sys.exit(1)
