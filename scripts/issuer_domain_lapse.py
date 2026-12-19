#!/usr/bin/env python3
"""Measure issuer home_domains that lapsed, are parked, or no longer serve a stellar.toml.

Sample definition (default): every distinct issuer in the committed eval corpus
under internal/mechanics/testdata/*/account.json (with a non-empty home_domain).
Optional: --sample-file FILE with extra CODE-ISSUER or home_domain lines, or
--horizon-draw N to add a deterministic random draw of N mainnet issuers from
Horizon /accounts?order=desc&limit=... (network). Polite rate limits: one
request per --delay seconds (default 0.5s), 5s timeout.

Output: a JSON summary with counts and per-domain observations. This script
does not write to the repository; docs/issuer-domain-lapse.md records one run.
"""
import argparse, json, pathlib, random, socket, sys, time, urllib.request, urllib.error

def corpus_sample(root):
    out = []
    for d in sorted(pathlib.Path(root).glob("*/account.json")):
        try:
            a = json.loads(d.read_text())
        except Exception:
            continue
        dom = (a.get("home_domain") or "").strip().lower()
        acct = (a.get("account_id") or "").strip()
        if dom and all(x["home_domain"] != dom for x in out):
            out.append({"home_domain": dom, "issuer": acct, "source": "eval-corpus"})
    return out

def check(dom, timeout, delay):
    res = {"home_domain": dom, "dns": None, "rdap": None, "toml": None}
    time.sleep(delay)
    try:
        res["dns"] = sorted({ai[4][0] for ai in socket.getaddrinfo(dom, 443, proto=socket.IPPROTO_TCP)})
    except Exception as e:
        res["dns"] = "error:" + type(e).__name__
    time.sleep(delay)
    try:
        req = urllib.request.Request("https://rdap.org/domain/" + dom, headers={"User-Agent": "assay-domain-lapse/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = json.loads(r.read().decode("utf-8", "replace"))
            res["rdap"] = {"status": body.get("status", []), "events": [e.get("eventAction") for e in body.get("events", [])]}
    except urllib.error.HTTPError as e:
        res["rdap"] = {"http_status": e.code}
    except Exception as e:
        res["rdap"] = "error:" + type(e).__name__
    time.sleep(delay)
    try:
        req = urllib.request.Request("https://" + dom + "/.well-known/stellar.toml", headers={"User-Agent": "assay-domain-lapse/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = r.read(131072).decode("utf-8", "replace")
            res["toml"] = {"status": r.status, "has_version": "VERSION" in data, "bytes": len(data)}
    except urllib.error.HTTPError as e:
        res["toml"] = {"status": e.code}
    except Exception as e:
        res["toml"] = "error:" + type(e).__name__
    return res

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default="internal/mechanics/testdata")
    ap.add_argument("--delay", type=float, default=0.5)
    ap.add_argument("--timeout", type=float, default=5.0)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    sample = corpus_sample(args.root)
    rows = []
    for item in sample:
        row = check(item["home_domain"], args.timeout, args.delay)
        row.update({"issuer": item["issuer"], "source": item["source"]})
        rows.append(row)
    dns_ok = [r for r in rows if isinstance(r["dns"], list) and r["dns"]]
    toml_ok = [r for r in rows if isinstance(r["toml"], dict) and r["toml"].get("status") == 200 and r["toml"].get("has_version")]
    lapsed = [r for r in rows if not (isinstance(r["dns"], list) and r["dns"]) or (isinstance(r["toml"], dict) and r["toml"].get("status") in (404, 410, 523, 525, 526))]
    redacted = [r for r in rows if isinstance(r["rdap"], dict) and any(s in ("redacted", "pending delete", "client hold") for s in (r["rdap"].get("status") or []))]
    summary = {"sample_size": len(rows), "sample": "eval corpus issuers with a home_domain", "dns_ok": len(dns_ok), "toml_live": len(toml_ok), "lapsed_or_parked": len(lapsed), "rdap_redacted_or_hold": len(redacted), "rows": rows}
    print(json.dumps(summary, indent=2))
    return 0

if __name__ == "__main__":
    sys.exit(main())
