#!/usr/bin/env python3
"""Restore an original TP-Link config backup on stock firmware (removes the SSH/telnet unlock)."""
import importlib.util, os, sys

ip, backup, pwfile = sys.argv[1:4]
spec = importlib.util.spec_from_file_location("ff", os.path.join(os.path.dirname(__file__), "flash-fullimage.py"))
ff = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ff)
c = ff.TPLinkWebClient(ip)
c.login(open(pwfile).read().strip())
c.upload_config_restore(open(backup, "rb").read())
print("restored", backup)
