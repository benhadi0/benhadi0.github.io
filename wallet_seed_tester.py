#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wallet_seed_tester.py — أداة اختبار عبارات استرداد المحافظ (BIP39)

الوظائف:
  1) التحقق من صحة عبارة الاسترداد (عدد الكلمات + BIP39 checksum)
  2) اشتقاق العناوين من العبارة (BIP44 / BIP49 / BIP84)
  3) الاستعلام عن الأرصدة عبر واجهات API عامة
  4) اختبار دفعات من العبارات (عبارة واحدة / ملف / توليد عشوائي)
  5) حفظ أي عبارة برصيد > 0 في ملف JSON تلقائيًا

العملات المدعومة:
  eth   Ethereum            bnb  BNB Smart Chain (BSC)
  btc   Bitcoin (Legacy)     btc49 Bitcoin (P2SH-SegWit)
  btc84 Bitcoin (Bech32)     ltc  Litecoin
  tron  TRON                  sol  Solana
  doge  Dogecoin

التثبيت:
  pip install mnemonic bip_utils requests

أمثلة:
  python3 wallet_seed_tester.py --mnemonic "word word ... word"
  python3 wallet_seed_tester.py --file seeds.txt --workers 16
  python3 wallet_seed_tester.py --generate 1000 --words 12 --workers 16
  python3 wallet_seed_tester.py --forever --words 24 --workers 16
  python3 wallet_seed_tester.py --mnemonic "..." --no-balance
  python3 wallet_seed_tester.py --list-coins

ملاحظة: فضاء التوليد العشوائي هائل جدًا (2048^12) — التوليد العشوائي
العملي يكون مع قوائم عبارات معروفة/مُسرّبة أو عبارات واردة من مصادر خارجية.
"""

import argparse
import json
import os
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed, wait, FIRST_COMPLETED
from datetime import datetime, timezone

import requests

from mnemonic import Mnemonic
from bip_utils import (
    Bip39SeedGenerator,
    Bip44, Bip44Coins, Bip44Changes,
    Bip49, Bip49Coins,
    Bip84, Bip84Coins,
)

# ---------------------------------------------------------------------------
# نقاط الواجهة الشبكية (endpoints) مع بدائل
# ---------------------------------------------------------------------------
ENDPOINTS = {
    "eth": [
        "https://ethereum-rpc.publicnode.com",
        "https://eth.drpc.org",
        "https://cloudflare-eth.com",
    ],
    "bnb": [
        "https://bsc-rpc.publicnode.com",
        "https://bsc-dataseed.binance.org",
    ],
    "btc": [
        "https://blockstream.info/api",
        "https://mempool.space/api",
    ],
    "ltc": [
        "https://litecoinspace.org/api",
    ],
}

DEFAULT_COINS = ["eth", "bnb", "btc", "btc49", "btc84", "ltc", "tron", "sol", "doge"]

COIN_DESC = {
    "eth":   "Ethereum (BIP44 m/44'/60'/0'/0/i)",
    "bnb":   "BNB Smart Chain (BSC) — نفس عنوان ETH، رصيد BSC",
    "btc":   "Bitcoin Legacy (BIP44 m/44'/0'/0'/0/i) — يبدأ بـ 1",
    "btc49": "Bitcoin P2SH-SegWit (BIP49 m/49'/0'/0'/0/i) — يبدأ بـ 3",
    "btc84": "Bitcoin Native SegWit (BIP84 m/84'/0'/0'/0/i) — يبدأ بـ bc1",
    "ltc":   "Litecoin (BIP44 m/44'/2'/0'/0/i)",
    "tron":  "TRON (BIP44 m/44'/195'/0'/0/i)",
    "sol":   "Solana (BIP44 m/44'/501'/0'/0/i)",
    "doge":  "Dogecoin (BIP44 m/44'/3'/0'/0/i)",
}

# ---------------------------------------------------------------------------
# جلسات HTTP (جلسة لكل خيط) + استدعاء JSON مع إعادة المحاولة
# ---------------------------------------------------------------------------
_tls = threading.local()

_mn_cache = {}
_mn_lock = threading.Lock()


def get_mn(lang="english"):
    with _mn_lock:
        mn = _mn_cache.get(lang)
        if mn is None:
            mn = Mnemonic(lang)
            _mn_cache[lang] = mn
        return mn


def get_session():
    s = getattr(_tls, "session", None)
    if s is None:
        s = requests.Session()
        s.headers.update({
            "User-Agent": "wallet-seed-tester/1.0",
            "Accept": "application/json",
        })
        _tls.session = s
    return s


def _http_json(url, method="GET", json_body=None, timeout=15, retries=3):
    s = get_session()
    last = None
    for attempt in range(max(1, retries)):
        try:
            if method == "POST":
                r = s.post(url, json=json_body, timeout=timeout)
            else:
                r = s.get(url, timeout=timeout)
            if r.status_code == 200:
                return r.json()
            last = "HTTP %s" % r.status_code
            if r.status_code in (400, 401, 404):
                break
        except Exception as e:
            last = "%s: %s" % (type(e).__name__, str(e)[:120])
        time.sleep(0.5 * (attempt + 1))
    raise RuntimeError("%s -> %s" % (url, last))


# ---------------------------------------------------------------------------
# دوال جلب الأرصدة (ترجع الرصيد بالعملة الأصلية float)
# ---------------------------------------------------------------------------
def _balance_evm(address, urls, timeout=15, retries=3):
    payload = {"jsonrpc": "2.0", "id": 1, "method": "eth_getBalance",
               "params": [address, "latest"]}
    last = None
    for url in urls:
        try:
            data = _http_json(url, "POST", payload, timeout, retries)
            if isinstance(data, dict) and data.get("result") is not None:
                return int(data["result"], 16) / 1e18
            last = str(data)[:200]
        except Exception as e:
            last = str(e)
    raise RuntimeError(last or "no endpoint available")


def _balance_esplora(address, urls, timeout=15, retries=3):
    """Blockstream / mempool.space / litecoinspace (Esplora API)."""
    last = None
    for base in urls:
        try:
            data = _http_json("%s/address/%s" % (base.rstrip("/"), address),
                              "GET", None, timeout, retries)
            cs = data.get("chain_stats") or {}
            ms = data.get("mempool_stats") or {}
            funded = int(cs.get("funded_txo_sum", 0)) + int(ms.get("funded_txo_sum", 0))
            spent = int(cs.get("spent_txo_sum", 0)) + int(ms.get("spent_txo_sum", 0))
            return (funded - spent) / 1e8
        except Exception as e:
            last = str(e)
    raise RuntimeError(last or "no endpoint available")


def _balance_tron(address, timeout=15, retries=3):
    data = _http_json("https://api.trongrid.io/v1/accounts/%s" % address,
                      "GET", None, timeout, retries)
    accs = data.get("data") or []
    if not accs:
        return 0.0
    return int(accs[0].get("balance", 0) or 0) / 1e6


def _balance_sol(address, timeout=15, retries=3):
    payload = {"jsonrpc": "2.0", "id": 1, "method": "getBalance", "params": [address]}
    data = _http_json("https://api.mainnet-beta.solana.com", "POST", payload,
                      timeout, retries)
    res = data.get("result") or {}
    return float(res.get("value", 0)) / 1e9


def _balance_doge(address, timeout=15, retries=3):
    last = None
    try:
        data = _http_json("https://dogechain.info/api/v1/address/balance/%s" % address,
                          "GET", None, timeout, retries)
        return float(data.get("balance", 0) or 0)
    except Exception as e:
        last = str(e)
    try:
        data = _http_json("https://api.blockcypher.com/v1/doge/main/addrs/%s/balance" % address,
                          "GET", None, timeout, retries)
        return float(data.get("balance", 0) or 0) / 1e8
    except Exception as e:
        last = "%s / %s" % (last, e)
    raise RuntimeError(last or "no endpoint available")


def query_balance(coin, address, timeout=15, retries=3):
    if coin in ("eth", "bnb"):
        return _balance_evm(address, ENDPOINTS[coin], timeout, retries)
    if coin in ("btc", "btc49", "btc84"):
        return _balance_esplora(address, ENDPOINTS["btc"], timeout, retries)
    if coin == "ltc":
        return _balance_esplora(address, ENDPOINTS["ltc"], timeout, retries)
    if coin == "tron":
        return _balance_tron(address, timeout, retries)
    if coin == "sol":
        return _balance_sol(address, timeout, retries)
    if coin == "doge":
        return _balance_doge(address, timeout, retries)
    raise ValueError("عملة غير مدعومة: %s" % coin)


# ذاكرة مؤقتة للأرصدة (لكل عنوان)
_bal_cache = {}
_bal_lock = threading.Lock()


def cached_balance(coin, address, timeout=15, retries=3):
    key = (coin, address)
    with _bal_lock:
        if key in _bal_cache:
            return _bal_cache[key]
    val = query_balance(coin, address, timeout, retries)
    with _bal_lock:
        _bal_cache[key] = val
    return val


# ---------------------------------------------------------------------------
# اشتقاق العناوين
# ---------------------------------------------------------------------------
def derive_address(seed, coin, account=0, index=0):
    if coin in ("eth", "bnb"):
        return (Bip44.FromSeed(seed, Bip44Coins.ETHEREUM)
                .Purpose().Coin().Account(account)
                .Change(Bip44Changes.CHAIN_EXT).AddressIndex(index)
                .PublicKey().ToAddress())
    if coin == "btc":
        return (Bip44.FromSeed(seed, Bip44Coins.BITCOIN)
                .Purpose().Coin().Account(account)
                .Change(Bip44Changes.CHAIN_EXT).AddressIndex(index)
                .PublicKey().ToAddress())
    if coin == "btc49":
        return (Bip49.FromSeed(seed, Bip49Coins.BITCOIN)
                .Purpose().Coin().Account(account)
                .Change(Bip44Changes.CHAIN_EXT).AddressIndex(index)
                .PublicKey().ToAddress())
    if coin == "btc84":
        return (Bip84.FromSeed(seed, Bip84Coins.BITCOIN)
                .Purpose().Coin().Account(account)
                .Change(Bip44Changes.CHAIN_EXT).AddressIndex(index)
                .PublicKey().ToAddress())
    if coin == "ltc":
        return (Bip44.FromSeed(seed, Bip44Coins.LITECOIN)
                .Purpose().Coin().Account(account)
                .Change(Bip44Changes.CHAIN_EXT).AddressIndex(index)
                .PublicKey().ToAddress())
    if coin == "tron":
        return (Bip44.FromSeed(seed, Bip44Coins.TRON)
                .Purpose().Coin().Account(account)
                .Change(Bip44Changes.CHAIN_EXT).AddressIndex(index)
                .PublicKey().ToAddress())
    if coin == "sol":
        return (Bip44.FromSeed(seed, Bip44Coins.SOLANA)
                .Purpose().Coin().Account(account)
                .Change(Bip44Changes.CHAIN_EXT).AddressIndex(index)
                .PublicKey().ToAddress())
    if coin == "doge":
        return (Bip44.FromSeed(seed, Bip44Coins.DOGECOIN)
                .Purpose().Coin().Account(account)
                .Change(Bip44Changes.CHAIN_EXT).AddressIndex(index)
                .PublicKey().ToAddress())
    raise ValueError("عملة غير مدعومة: %s" % coin)


# ---------------------------------------------------------------------------
# الإحصاءات وكتابة النتائج
# ---------------------------------------------------------------------------
class Stats(object):
    def __init__(self):
        self.lock = threading.Lock()
        self.tested = 0
        self.valid = 0
        self.invalid = 0
        self.hits = 0
        self.errors = 0
        self.start = time.time()


class JsonlWriter(object):
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self.fh = None
        if path:
            self.fh = open(path, "a", encoding="utf-8")

    def write(self, record):
        if not self.fh:
            return
        with self.lock:
            self.fh.write(json.dumps(record, ensure_ascii=False) + "\n")
            self.fh.flush()

    def close(self):
        with self.lock:
            if self.fh:
                self.fh.close()
                self.fh = None


# ---------------------------------------------------------------------------
# معالجة عبارة واحدة
# ---------------------------------------------------------------------------
def process_one(phrase, cfg, stats, hit_writer, invalid_writer):
    phrase_clean = " ".join((phrase or "").strip().split())
    if not phrase_clean:
        return None

    mn = get_mn(cfg.lang)
    if not mn.check(phrase_clean):
        with stats.lock:
            stats.tested += 1
            stats.invalid += 1
        if invalid_writer:
            invalid_writer.write({"mnemonic": phrase_clean})
        return None

    try:
        seed = Bip39SeedGenerator(phrase_clean).Generate(cfg.passphrase or "")
    except Exception:
        with stats.lock:
            stats.tested += 1
            stats.invalid += 1
        return None

    results = []
    hit = False
    for coin in cfg.coins:
        for idx in range(cfg.indices):
            try:
                addr = derive_address(seed, coin, cfg.account, idx)
            except Exception as e:
                results.append({"coin": coin, "index": idx, "address": None,
                                "balance": None, "error": str(e)[:120]})
                continue
            bal = None
            err = None
            if not cfg.no_balance:
                try:
                    bal = cached_balance(coin, addr, cfg.timeout, cfg.retries)
                except Exception as e:
                    err = str(e)[:120]
            if bal is not None and bal > 0:
                hit = True
            results.append({"coin": coin, "index": idx, "address": addr,
                            "balance": bal, "error": err})

    rec = {
        "time": datetime.now(timezone.utc).isoformat(),
        "mnemonic": phrase_clean,
        "hit": hit,
        "results": results,
    }

    with stats.lock:
        stats.tested += 1
        stats.valid += 1
        if hit:
            stats.hits += 1
        if any(r.get("error") for r in results):
            stats.errors += 1

    if hit:
        hit_writer.write(rec)
        print_hit(rec)
    return rec


def print_hit(rec):
    print("\n" + "=" * 64)
    print("🎯 تم العثور على رصيد!")
    print("العبارة:", rec["mnemonic"])
    for r in rec["results"]:
        if r.get("balance") and r["balance"] > 0:
            print("  [%s #%s] %s  →  %s" % (r["coin"], r["index"], r["address"], r["balance"]))
    print("=" * 64 + "\n")


def print_detail(rec):
    print("العبارة صحيحة (BIP39):", rec["mnemonic"])
    for r in rec["results"]:
        bal = r.get("balance")
        bal_s = "—" if bal is None else ("%.8f" % bal)
        err = ("  (خطأ: %s)" % r["error"]) if r.get("error") else ""
        print("  [%-5s #%d] %s  →  %s%s" % (r["coin"], r["index"], r["address"], bal_s, err))


def report(stats, force=False):
    with stats.lock:
        n = stats.tested
        if not force and n % 10 != 0:
            return
        valid = stats.valid
        invalid = stats.invalid
        hits = stats.hits
        errors = stats.errors
    elapsed = time.time() - stats.start
    rate = (n / elapsed) if elapsed > 0 else 0.0
    print("[*] تم اختبار %d | صحيح %d | خاطئ %d | نتائج %d | أخطاء %d | %.1fث (%.1f/ث)"
          % (n, valid, invalid, hits, errors, elapsed, rate))


# ---------------------------------------------------------------------------
# تشغيل دفعة/تيار من العبارات مع تحديد التوازي
# ---------------------------------------------------------------------------
def run_stream(gen, cfg, stats, hit_writer, invalid_writer, detail=False):
    ex = ThreadPoolExecutor(max_workers=max(1, cfg.workers))
    pending = set()
    completed = 0
    try:
        for phrase in gen:
            pending.add(ex.submit(process_one, phrase, cfg, stats, hit_writer, invalid_writer))
            while len(pending) >= max(1, cfg.workers) * 4:
                done, pending = wait(pending, return_when=FIRST_COMPLETED)
                for f in done:
                    completed += 1
                    try:
                        rec = f.result()
                    except Exception:
                        rec = None
                    if detail and rec:
                        print_detail(rec)
                    if completed % max(1, cfg.progress) == 0:
                        report(stats, force=True)
        for f in as_completed(pending):
            completed += 1
            try:
                rec = f.result()
            except Exception:
                rec = None
            if detail and rec:
                print_detail(rec)
            if completed % max(1, cfg.progress) == 0:
                report(stats, force=True)
    except KeyboardInterrupt:
        print("\n⏹ تم الإيقاف بواسطة المستخدم")
    finally:
        ex.shutdown(wait=True, cancel_futures=True)
    report(stats, force=True)


# ---------------------------------------------------------------------------
# مصادر العبارات
# ---------------------------------------------------------------------------
def gen_from_file(path):
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            yield line


def gen_random(count, words, lang):
    mn = get_mn(lang)
    strength = {12: 128, 15: 160, 18: 192, 21: 224, 24: 256}[words]
    for _ in range(count):
        yield mn.generate(strength=strength)


def gen_forever(words, lang):
    mn = get_mn(lang)
    strength = {12: 128, 15: 160, 18: 192, 21: 224, 24: 256}[words]
    while True:
        yield mn.generate(strength=strength)


# ---------------------------------------------------------------------------
def build_parser():
    p = argparse.ArgumentParser(
        description="أداة اختبار عبارات استرداد المحافظ (BIP39) — تحقق + اشتقاق عناوين + فحص أرصدة",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "أمثلة:\n"
            "  %(prog)s --mnemonic \"word word ... word\"\n"
            "  %(prog)s --file seeds.txt --workers 16\n"
            "  %(prog)s --generate 1000 --words 12 --workers 16\n"
            "  %(prog)s --forever --words 24 --workers 16\n"
        ),
    )
    p.add_argument("--mnemonic", "-m", help="عبارة استرداد واحدة للاختبار")
    p.add_argument("--file", "-f", help="ملف نصي: سطر لكل عبارة (يتجاهل الأسطر الفارغة و#)")
    p.add_argument("--generate", "-g", type=int, metavar="N",
                   help="توليد N عبارة عشوائية واختبارها")
    p.add_argument("--forever", action="store_true",
                   help="توليد عشوائي مستمر حتى الإيقاف (Ctrl+C)")
    p.add_argument("--words", type=int, default=12, choices=[12, 15, 18, 21, 24],
                   help="عدد كلمات العبارة المولّدة (افتراضي 12)")
    p.add_argument("--lang", default="english",
                   help="لغة قائمة BIP39 (english / spanish / french / italian / japanese / "
                        "korean / chinese_simplified / chinese_traditional / czech / portuguese)")
    p.add_argument("--coins", default=",".join(DEFAULT_COINS),
                   help="قائمة العملات مفصولة بفواصل (افتراضي: كل العملات)")
    p.add_argument("--account", type=int, default=0, help="رقم الحساب في المسار (افتراضي 0)")
    p.add_argument("--indices", type=int, default=1,
                   help="عدد العناوين المفحوصة لكل عملة بدءًا من index 0 (افتراضي 1)")
    p.add_argument("--workers", "-w", type=int, default=8, help="عدد الخيوط المتوازية (افتراضي 8)")
    p.add_argument("--out", "-o", default="hits.txt",
                   help="ملف حفظ النتائج (JSONL) عند وجود رصيد (افتراضي hits.txt)")
    p.add_argument("--invalid-out", default=None,
                   help="ملف اختياري لحفظ العبارات غير الصالحة")
    p.add_argument("--no-balance", action="store_true",
                   help="اشتقاق العناوين فقط بدون استعلام أرصدة")
    p.add_argument("--passphrase", default="", help="BIP39 passphrase إضافية (اختياري)")
    p.add_argument("--timeout", type=int, default=15, help="مهلة HTTP بالثواني (افتراضي 15)")
    p.add_argument("--retries", type=int, default=3, help="عدد محاولات إعادة الطلب (افتراضي 3)")
    p.add_argument("--progress", type=int, default=10, help="طباعة التقدم كل N عبارة (افتراضي 10)")
    p.add_argument("--list-coins", action="store_true", help="عرض العملات المدعومة والخروج")
    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_coins:
        print("العملات المدعومة:")
        for c in DEFAULT_COINS:
            print("  %-6s %s" % (c, COIN_DESC.get(c, "")))
        return 0

    coins = [c.strip().lower() for c in args.coins.split(",") if c.strip()]
    bad = [c for c in coins if c not in DEFAULT_COINS]
    if bad:
        parser.error("عملات غير مدعومة: %s — المتاح: %s" % (", ".join(bad), ", ".join(DEFAULT_COINS)))
    if not coins:
        parser.error("يجب تحديد عملة واحدة على الأقل")
    args.coins = coins

    if not (args.mnemonic or args.file or args.generate or args.forever):
        parser.error("حدد مصدرًا للعبارات: --mnemonic أو --file أو --generate N أو --forever")

    if args.file and not os.path.isfile(args.file):
        parser.error("الملف غير موجود: %s" % args.file)

    stats = Stats()
    hit_writer = JsonlWriter(args.out)
    invalid_writer = JsonlWriter(args.invalid_out) if args.invalid_out else None

    try:
        if args.mnemonic:
            rec = process_one(args.mnemonic, args, stats, hit_writer, invalid_writer)
            if rec is None:
                print("✗ العبارة غير صالحة (BIP39 checksum / عدد الكلمات).")
            else:
                print_detail(rec)
            report(stats, force=True)
            return 0

        if args.file:
            gen = gen_from_file(args.file)
        elif args.forever:
            gen = gen_forever(args.words, args.lang)
        else:
            gen = gen_random(args.generate, args.words, args.lang)

        run_stream(gen, args, stats, hit_writer, invalid_writer)
        print("انتهى. النتائج المحفوظة: %s" % args.out)
        return 0
    finally:
        hit_writer.close()
        if invalid_writer:
            invalid_writer.close()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n⏹ تم الإيقاف")
        sys.exit(130)
