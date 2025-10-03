#!/usr/bin/env python3
"""
fastqtd_cli.py - CLI for testing FAST-QTD backend modules (Kali-style tool)

Place at project root. Usage examples:

# Transaction (tries to call local module; falls back to HTTP API at localhost:8000)
python3 fastqtd_cli.py txn --payer user123@okicici --payee merchant@oksbi --amount 2500

# Analyze URL
python3 fastqtd_cli.py url --url "http://bad.example/payload.exe"

# Run anomaly detection
python3 fastqtd_cli.py anomaly --txn '{"amount":1000,"device":"mobile"}'

# Rotate keys
python3 fastqtd_cli.py keys rotate

# Show audit logs
python3 fastqtd_cli.py logs --tail 20

# Recovery (simulate)
python3 fastqtd_cli.py recover --txnid txn_001

# Prevention check
python3 fastqtd_cli.py prevention --url "http://bad.example"

# Gateway test (POST encrypted payload if key_manager available)
python3 fastqtd_cli.py gateway-test --payload '{"test":true}'

"""

import argparse
import json
import os
import sys
import time
from typing import Any, Dict, Optional

# Try imports from likely locations (app.services.* or services.*)
def try_import(mod_name: str):
    try:
        return __import__(mod_name, fromlist=['*'])
    except Exception:
        return None

MODULE_PATHS = [
    "app.services",       # backend structure
    "services",           # top-level services/ (older)
]

# helper to find module attribute
def find_attr(attr_path: str):
    """attr_path like 'transaction_service.UPITransactionProcessor'"""
    module_part, _, attr = attr_path.rpartition('.')
    for base in MODULE_PATHS:
        modname = f"{base}.{module_part}" if module_part else base
        mod = try_import(modname)
        if mod:
            if hasattr(mod, attr):
                return getattr(mod, attr)
    # try direct import of module_part (no base)
    if module_part:
        mod = try_import(module_part)
        if mod and hasattr(mod, attr):
            return getattr(mod, attr)
    return None

# HTTP fallback client
def http_post(url: str, data: Dict):
    try:
        import requests
    except ImportError:
        print("[!] requests not installed; pip install requests to enable HTTP fallback")
        return None
    try:
        r = requests.post(url, json=data, timeout=10)
        return r.json()
    except Exception as e:
        return {"error": str(e)}

def pretty_print(obj: Any, raw: bool = False):
    if raw:
        if isinstance(obj, (str, bytes)):
            print(obj)
        else:
            print(json.dumps(obj, indent=2, default=str))
    else:
        print(json.dumps(obj, indent=2, default=str))

# Command implementations
def cmd_txn(args):
    payload = {
        "payer_vpa": args.payer,
        "payer_account": args.payer_account or "",
        "payee_vpa": args.payee,
        "payee_account": args.payee_account or "",
        "amount": float(args.amount),
        "currency": args.currency or "INR",
        "device_id": args.device_id or "cli_device",
        "device_fingerprint": args.device_fp or "cli_fp",
        "ip_address": args.ip or "127.0.0.1",
        "geo_location": args.geo or "0,0",
        "channel": args.channel or "cli",
        "status": "INITIATED"
    }
    # Try local processor class
    ProcessorCls = find_attr("transaction_service.UPITransactionProcessor") or \
                   find_attr("upi_service.UPITransactionProcessor") or \
                   find_attr("transaction_services.UPITransactionProcessor") or \
                   find_attr("transaction_service.TransactionProcessor")

    if ProcessorCls:
        try:
            proc = ProcessorCls()
            # prefer synchronous process_transaction if provided; support both sync/async
            if hasattr(proc, "process_transaction"):
                fn = proc.process_transaction
                # some implementations require dict, some require object - try dict
                try:
                    if callable(fn):
                        import inspect, asyncio
                        if inspect.iscoroutinefunction(fn):
                            res = asyncio.run(fn(payload))
                        else:
                            res = fn(payload)
                        pretty_print(res, raw=args.raw)
                        return
                except Exception as e:
                    print("[!] Local processor invocation failed:", e)
        except Exception as e:
            print("[!] Instantiating local processor failed:", e)

    # HTTP fallback
    print("[*] Falling back to HTTP gateway at http://localhost:8000/transaction (POST)")
    res = http_post("http://localhost:8000/transaction", payload)
    pretty_print(res, raw=args.raw)

def cmd_url(args):
    # Try local prevention engine
    Prevention = find_attr("prevention.PreventionEngine") or find_attr("prevention_engine.PreventionEngine")
    if Prevention:
        try:
            eng = Prevention() if callable(Prevention) else Prevention
            if hasattr(eng, "analyze_url"):
                is_m, score, reasons = eng.analyze_url(args.url)
                pretty_print({"malicious": is_m, "score": score, "reasons": reasons}, raw=args.raw)
                return
        except Exception as e:
            print("[!] Local prevention analyze failed:", e)

    # HTTP fallback
    print("[*] Falling back to HTTP API /prevention/analyze (POST)")
    res = http_post("http://localhost:8000/prevention/analyze", {"url": args.url})
    pretty_print(res, raw=args.raw)

def cmd_anomaly(args):
    Anomaly = find_attr("anomaly_module.detect") or find_attr("anomaly.detect") or find_attr("anomaly_module.AnomalyDetector")
    payload_data = {}
    if args.txn:
        try:
            payload_data = json.loads(args.txn)
        except Exception:
            payload_data = {"raw": args.txn}
    if callable(Anomaly):
        try:
            score = Anomaly(payload_data)
            pretty_print({"anomaly_score": score}, raw=args.raw)
            return
        except Exception as e:
            print("[!] Local anomaly invocation failed:", e)
    # HTTP fallback
    print("[*] Falling back to HTTP /anomaly (POST)")
    res = http_post("http://localhost:8000/anomaly", payload_data or {"sample": True})
    pretty_print(res, raw=args.raw)

def cmd_keys(args):
    KMCls = find_attr("key_manager.KeyManager") or find_attr("key_manager.KeyMgr") or find_attr("key_manager.KeyStore")
    if not KMCls:
        print("[!] No local KeyManager class found. HTTP fallback to /keys if available.")
        if args.action == "rotate":
            res = http_post("http://localhost:8000/keys/rotate", {})
            pretty_print(res, raw=args.raw)
            return
        print("Nothing to do.")
        return
    try:
        km = KMCls()
        if args.action == "rotate":
            if hasattr(km, "rotate_keys"):
                km.rotate_keys()
                pretty_print({"rotated": True}, raw=args.raw)
                return
            else:
                print("[!] KeyManager has no rotate_keys() method")
        elif args.action == "show":
            # try to show a safe summary (not raw keys)
            info = {}
            if hasattr(km, "keys"):
                info["last_rotated"] = str(km.keys.get("last_rotated"))
                info["has_aes"] = bool(km.keys.get("aes"))
                info["has_rsa"] = bool(km.keys.get("rsa_private"))
            pretty_print(info, raw=args.raw)
            return
    except Exception as e:
        print("[!] KeyManager operation failed:", e)

def cmd_logs(args):
    # Poll for audit log file (try app/services audit_log)
    LogCls = find_attr("audit_log.AuditLog") or find_attr("audit_log.AuditLogger")
    if LogCls:
        try:
            al = LogCls()
            chain = getattr(al, "chain", None)
            if chain is None and hasattr(al, "_load_chain"):
                al._load_chain()
                chain = al.chain
            if not chain:
                print("[*] No logs found.")
                return
            tail = args.tail or 20
            for entry in chain[-tail:]:
                pretty_print(entry, raw=args.raw)
            return
        except Exception as e:
            print("[!] Local audit read failed:", e)

    # Fallback: look for audit files
    candidates = [
        "services/audit_chain.json",
        "app/services/audit_chain.json",
        "audit_chain.json",
        "services/audit_log.json",
        "app/services/audit_log.json",
    ]
    found = None
    for path in candidates:
        if os.path.exists(path):
            found = path
            break
    if not found:
        print("[!] No audit log file found in default locations.")
        return
    try:
        with open(found, "r") as f:
            data = json.load(f)
            tail = args.tail or 20
            for ent in data[-tail:]:
                pretty_print(ent, raw=args.raw)
    except Exception as e:
        print("[!] Failed to read audit file:", e)

def cmd_recover(args):
    # Try to find recovery module
    RecoverCls = find_attr("recovery_module.SecureFundRecoverySystem") or find_attr("recovery_module.SecureBFSRecoveryEngine") or find_attr("recovery_service.SecureFundRecoverySystem")
    if RecoverCls:
        try:
            rm = RecoverCls() if callable(RecoverCls) else RecoverCls
            if hasattr(rm, "trace_and_recover_funds"):
                res = rm.trace_and_recover_funds([args.txnid], risk_threshold=0.6, max_depth=3, authorized_by="cli", security_level=None)
                # Could be async; try awaiting if coroutine
                import inspect, asyncio
                if inspect.iscoroutine(res):
                    res = asyncio.run(res)
                pretty_print(res, raw=args.raw)
                return
        except Exception as e:
            print("[!] Local recovery invocation failed:", e)
    print("[*] Falling back to HTTP /recover (POST)")
    res = http_post("http://localhost:8000/recover", {"txnid": args.txnid})
    pretty_print(res, raw=args.raw)

def cmd_prevention(args):
    # Reuse cmd_url
    args2 = argparse.Namespace(url=args.url, raw=args.raw)
    cmd_url(args2)

def cmd_gateway_test(args):
    # If KeyManager present, encrypt payload and post to gateway
    KMCls = find_attr("key_manager.KeyManager")
    payload = {}
    if args.payload:
        try:
            payload = json.loads(args.payload)
        except Exception:
            payload = {"raw": args.payload}
    else:
        payload = {"ping": True, "ts": time.time()}

    if KMCls:
        try:
            km = KMCls()
            if hasattr(km, "encrypt_with_aes"):
                enc = km.encrypt_with_aes(json.dumps(payload))
                # POST to /transaction on localhost
                try:
                    import requests
                    r = requests.post("http://localhost:8000/transaction", json={"data": enc}, timeout=10)
                    pretty_print(r.json(), raw=args.raw)
                    return
                except Exception as e:
                    print("[!] HTTP post failed:", e)
        except Exception as e:
            print("[!] KeyManager encrypt failed:", e)

    print("[*] No key manager or gateway not up; printing payload:")
    pretty_print(payload, raw=args.raw)

def cmd_ledger_verify(args):
    # Try ledger verify in ImmutableLedger
    LedgerCls = find_attr("immutable_ledger.ImmutableLedger") or find_attr("audit_log.AuditLog") or find_attr("audit_log.ImmutableLedger")
    if LedgerCls:
        try:
            L = LedgerCls()
            ok = False
            if hasattr(L, "verify_chain"):
                ok = L.verify_chain()
            elif hasattr(L, "verify_ledger_integrity"):
                ok = L.verify_ledger_integrity()
            pretty_print({"ledger_ok": bool(ok)}, raw=args.raw)
            return
        except Exception as e:
            print("[!] Ledger verify failed:", e)
    print("[!] No ledger class found locally. Try checking audit files manually.")
    return

# Argparse setup
def build_parser():
    p = argparse.ArgumentParser(prog="fastqtd-cli", description="FAST-QTD CLI (Kali-style testing tool)")
    sub = p.add_subparsers(dest="cmd")

    # txn
    sp = sub.add_parser("txn", help="Initiate a test transaction")
    sp.add_argument("--payer", required=True)
    sp.add_argument("--payee", required=True)
    sp.add_argument("--amount", required=True)
    sp.add_argument("--currency", default="INR")
    sp.add_argument("--device-id", default=None)
    sp.add_argument("--device-fp", default=None)
    sp.add_argument("--ip", default=None)
    sp.add_argument("--geo", default=None)
    sp.add_argument("--channel", default=None)
    sp.add_argument("--payer-account", default=None)
    sp.add_argument("--payee-account", default=None)
    sp.add_argument("--raw", action="store_true")

    # url
    sp = sub.add_parser("url", help="Analyze URL with prevention engine")
    sp.add_argument("--url", required=True)
    sp.add_argument("--raw", action="store_true")

    # anomaly
    sp = sub.add_parser("anomaly", help="Run anomaly detection on a sample txn")
    sp.add_argument("--txn", help='JSON transaction object or string', default=None)
    sp.add_argument("--raw", action="store_true")

    # keys
    sp = sub.add_parser("keys", help="Key management operations")
    sp.add_argument("action", choices=["rotate", "show"], help="rotate or show")
    sp.add_argument("--raw", action="store_true")

    # logs
    sp = sub.add_parser("logs", help="Show audit logs")
    sp.add_argument("--tail", type=int, default=20)
    sp.add_argument("--raw", action="store_true")

    # recover
    sp = sub.add_parser("recover", help="Trigger recovery flow for a transaction/account")
    sp.add_argument("--txnid", required=True)
    sp.add_argument("--raw", action="store_true")

    # prevention (alias)
    sp = sub.add_parser("prevention", help="Prevention checks")
    sp.add_argument("--url", required=True)
    sp.add_argument("--raw", action="store_true")

    # gateway-test
    sp = sub.add_parser("gateway-test", help="Test gateway with encrypted payload (if KeyManager present)")
    sp.add_argument("--payload", help="JSON payload string")
    sp.add_argument("--raw", action="store_true")

    # ledger verify
    sp = sub.add_parser("ledger-verify", help="Verify ledger/audit chain integrity")
    sp.add_argument("--raw", action="store_true")

    return p

def main():
    parser = build_parser()
    args = parser.parse_args()
    if not args.cmd:
        parser.print_help()
        return

    try:
        if args.cmd == "txn":
            cmd_txn(args)
        elif args.cmd == "url":
            cmd_url(args)
        elif args.cmd == "anomaly":
            cmd_anomaly(args)
        elif args.cmd == "keys":
            cmd_keys(args)
        elif args.cmd == "logs":
            cmd_logs(args)
        elif args.cmd == "recover":
            cmd_recover(args)
        elif args.cmd == "prevention":
            cmd_prevention(args)
        elif args.cmd == "gateway-test":
            cmd_gateway_test(args)
        elif args.cmd == "ledger-verify":
            cmd_ledger_verify(args)
        else:
            print("Unknown command")
    except KeyboardInterrupt:
        print("\nInterrupted by user")

if __name__ == "__main__":
    main()
