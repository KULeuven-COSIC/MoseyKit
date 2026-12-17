#!/usr/bin/env python3
"""probe_families.py. Determine which of the handset's own address families the
Mosey receive endpoint answers on.

Part of the artefact package for the peer substitution experiments against
com.google.android.mosey (Quick Share AirDrop interoperability). This is the
script behind the settled result that the endpoint answers on IPv4 and on
link-local IPv6 simultaneously, from one socket, because it is bound to the
wildcard address rather than to the peer-to-peer interface.

It reads every address on wlan0 (IPv4, link-local IPv6, global IPv6 and the
temporary privacy address), waits for the session port to appear in the
handset's log, waits for wlan0 to regain an address after the session evicts it,
and then probes every family in turn with a TCP connection plus a full TLS
handshake, every 2.5 seconds for 150 seconds, recording the handset's socket
table on every pass so that a silence can be told apart from a closed port.

This is version 2. Version 1 wrote an empty log because it held a live
`adb logcat` pipe: killing that pipe made every subsequent `adb shell` call
return nothing, and a bare `except` hid the failure. Version 2 holds no
long-lived adb process, prints the raw adb output whenever a read fails, and
counts failed reads so that a run can be declared void rather than reported.

SAFETY
    This tool transmits: it opens TCP connections and completes TLS handshakes
    against the handset's receive endpoint. It never sends /Ask or /Upload, so
    nothing appears on anybody's screen and no file is offered. Run it only
    against a handset you own or hold written authorisation to test.

    Probing shortens the endpoint's life: one TCP connection starts its
    teardown, so the lifetime visible here is the contacted lifetime and is not
    the untouched one.

REQUIREMENTS
    Python 3.8 or later, standard library only. External binaries: adb, and on
    macOS networksetup, ipconfig, ping, ping6, ifconfig, netstat, ndp and arp.
    No root on either machine, but ADB debugging must be authorised: the socket
    table is read with `ss -ltn` without su.

    Hardware: the Android handset over ADB, plus an Apple device to open and
    cancel an AirDrop share sheet.

USAGE
    python3 probe_families.py

    There are no command line flags. The constants at the top of the file are
    the parameters: WINDOW is how long the probing lasts, PASS_GAP the interval
    between passes, CTIMEOUT the per-connection timeout and ADB_TIMEOUT the
    limit on each adb call. Edit them in place to change the measurement.

    run_all.py supersedes this tool in practice, since it performs the same
    measurement over many rounds and reports statistics, but this is the script
    named in the test inventory as the source of the settled family result.

OUTPUT
    A line per address per pass on standard output, then a per-family verdict,
    and a JSON record written beside this file as probe_<port>.json holding
    every probe, the socket table state at each one, the time wlan0 returned,
    and the count of failed adb reads.
"""
import re, socket, ssl, subprocess, sys, time, json, os

PORT_RE  = re.compile(r"Server is now listening on port:\s*(\d+)")
WINDOW   = 150.0
PASS_GAP = 2.5
CTIMEOUT = 1.0
ADB_TIMEOUT = 12

BAD = 0          # how many adb reads have failed


def sh(args, quiet=False):
    """Run a command. Never silently swallow a failure.

    A failed adb read is counted in the module-level BAD so that the summary
    can say how much of the run is untrustworthy. Version 1 of this tool hid
    exactly these failures behind a bare except and produced an empty log.

    Args:
        args: argument vector, run without a shell.
        quiet: suppress the diagnostic line, for calls whose failure is
            expected and uninteresting. The failure is still counted.

    Returns:
        Standard output as a string with carriage returns stripped, or an empty
        string when the command timed out or failed.

    Raises:
        SystemExit if args[0] is not installed.
    """
    global BAD
    try:
        p = subprocess.run(args, capture_output=True, text=True,
                           timeout=ADB_TIMEOUT)
    except subprocess.TimeoutExpired:
        BAD += 1
        if not quiet:
            print("   !! adb timed out after %ds: %s" % (ADB_TIMEOUT, " ".join(args)))
        return ""
    except FileNotFoundError:
        sys.exit("%s is not on your PATH." % args[0])
    out = (p.stdout or "").replace("\r", "")
    err = (p.stderr or "").strip()
    if p.returncode != 0 or (err and not out):
        BAD += 1
        if not quiet:
            print("   !! adb rc=%d: %s" % (p.returncode, err[:200] or "no output"))
    return out


def wifi_iface():
    """Return the name of this Mac's Wi-Fi interface.

    Returns:
        The BSD device name, for example "en0". Falls back to "en0" when the
        hardware port cannot be identified.
    """
    out = sh(["networksetup", "-listallhardwareports"], quiet=True).splitlines()
    for i, line in enumerate(out):
        if "Hardware Port: Wi-Fi" in line or "Hardware Port: AirPort" in line:
            for nxt in out[i + 1:i + 3]:
                if nxt.startswith("Device:"):
                    return nxt.split()[1]
    return "en0"


def mac_v4(iface):
    """Return this Mac's own IPv4 address on one interface.

    Args:
        iface: BSD device name.

    Returns:
        The address as a string, or an empty string when the interface holds
        none. An empty result mid-run means this Mac left the network, which
        invalidates every timeout recorded afterwards.
    """
    return sh(["ipconfig", "getifaddr", iface], quiet=True).strip()


def ping_once(addr, iface):
    """Reachability of the host, separately from any port.

    Also refreshes this Mac's neighbour cache, which goes stale when the
    handset changes its MAC address, and a stale entry produces timeouts that
    look like a closed port.

    Args:
        addr: address to ping. A link-local IPv6 address is scoped with iface.
        iface: this Mac's interface, used as the IPv6 zone.

    Returns:
        True if a reply arrived.
    """
    if ":" in addr:
        tgt = addr + ("%" + iface if addr.lower().startswith("fe80") else "")
        out = sh(["ping6", "-c", "1", "-i", "1", tgt], quiet=True)
    else:
        out = sh(["ping", "-c", "1", "-W", "1000", "-t", "2", addr], quiet=True)
    return "bytes from" in out


def neighbour(addr):
    """Return this Mac's neighbour table entry for one address.

    Args:
        addr: the address to look up. IPv6 is read with ndp, IPv4 with arp.

    Returns:
        A one element list holding the last line of output, or [""] when there
        is no entry. A missing entry explains a timeout that has nothing to do
        with the endpoint.
    """
    if ":" in addr:
        return sh(["ndp", "-n", addr], quiet=True).strip().splitlines()[-1:] or [""]
    return sh(["arp", "-n", addr], quiet=True).strip().splitlines()[-1:] or [""]


def one_time_dump(iface, target):
    """Print this Mac's own network state once, after a pass in which nothing
    answered.

    Printed only once per run, because the value is in catching the state at
    the moment of the first silence, not in repeating it.

    Args:
        iface: this Mac's Wi-Fi interface.
        target: the handset address to look up in the neighbour table.

    Returns:
        None. Everything is written to standard output.
    """
    print("   -- diagnostics, because nothing answered on the first pass --")
    print("   our %s: %s" % (iface, mac_v4(iface) or "NO ADDRESS"))
    for l in sh(["ifconfig", iface], quiet=True).splitlines():
        if "inet " in l or "inet6 " in l or "status" in l:
            print("   | %s" % l.strip())
    print("   neighbour entry for %s:" % target)
    for l in neighbour(target):
        print("   | %s" % l)
    print("   default route:")
    for l in sh(["netstat", "-rn", "-f", "inet"], quiet=True).splitlines()[:6]:
        print("   | %s" % l)


def phone_addrs(verbose=False):
    """Every address on wlan0. Prints the raw output if it parses to nothing.

    Args:
        verbose: when true and the output was non-empty but parsed to nothing,
            print the raw adb output so that a changed `ip` format is visible
            rather than silently producing an empty result.

    Returns:
        A dict keyed by family label: "IPv4", "IPv6 link-local", "IPv6 global
        temp" and "IPv6 global". Empty while the handset is off Wi-Fi, which is
        the normal state during a sharing session.
    """
    out = {}
    v4 = sh(["adb", "shell", "ip", "-4", "addr", "show", "wlan0"])
    for a in re.findall(r"\binet\s+([0-9]+(?:\.[0-9]+){3})", v4):
        out["IPv4"] = a
        break
    v6 = sh(["adb", "shell", "ip", "-6", "addr", "show", "wlan0"])
    for addr, rest in re.findall(r"\binet6\s+([0-9A-Fa-f:]+)/\d+\s+(.*)", v6):
        r = rest.lower()
        if "scope link" in r:
            out["IPv6 link-local"] = addr
        elif "temporary" in r:
            out["IPv6 global temp"] = addr
        elif "scope global" in r:
            out["IPv6 global"] = addr
    if not out and (v4.strip() or v6.strip()) and verbose:
        print("   !! parsed nothing. raw ipv4 output:")
        for l in v4.splitlines()[:4]:
            print("      | %s" % l)
        print("   !! raw ipv6 output:")
        for l in v6.splitlines()[:6]:
            print("      | %s" % l)
    return out


def port_is_bound(port):
    """Report whether the handset is still listening on a port.

    Args:
        port: the session port.

    Returns:
        True if the port appears in the handset's socket table. A read that
        failed returns False here, so the caller records the state alongside
        each probe rather than treating it as authoritative on its own.
    """
    s = sh(["adb", "shell", "ss", "-ltn"], quiet=True)
    return re.search(r":%d\b" % port, s) is not None


def probe(addr, port, iface):
    """Open one TCP connection to the endpoint and complete a TLS handshake.

    The handshake is part of the probe because a bare TCP connection cannot
    distinguish the sharing socket from any other listener.

    Args:
        addr: handset address to dial. A link-local IPv6 address is scoped with
            iface.
        port: the session port.
        iface: this Mac's interface, used as the IPv6 zone.

    Returns:
        A (verdict, detail, seconds) triple. The verdict is "ANSWERS" when the
        handshake completed, "refused", "reset" or "timeout" for the
        corresponding transport outcomes, "TCP only" when TCP opened but TLS
        did not, and "error" for anything else. A refusal proves the handset is
        reachable and simply has nothing listening there, which is a different
        result from a timeout.
    """
    host = addr + ("%" + iface if addr.lower().startswith("fe80") else "")
    fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
    t = time.time()
    s = None
    try:
        info = socket.getaddrinfo(host, port, fam, socket.SOCK_STREAM)[0][4]
        s = socket.socket(fam, socket.SOCK_STREAM)
        s.settimeout(CTIMEOUT)
        s.connect(info)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        w = ctx.wrap_socket(s)
        v = w.version()
        w.close()
        return "ANSWERS", "TLS %s" % v, time.time() - t
    except ConnectionRefusedError:
        return "refused", "phone answered, nothing listening here", time.time() - t
    except ConnectionResetError:
        return "reset", "phone answered with a reset", time.time() - t
    except (socket.timeout, TimeoutError):
        return "timeout", "no answer", time.time() - t
    except ssl.SSLError as e:
        return "TCP only", "TCP opened, TLS failed: %s" % e, time.time() - t
    except OSError as e:
        return "error", str(e), time.time() - t
    finally:
        try:
            if s: s.close()
        except Exception:
            pass


def main():
    """Wait for one session and probe every address family for WINDOW seconds.

    Returns:
        None. The result is the printed table and the JSON record.

    Raises:
        SystemExit when no handset is attached, when no address can be read
        from it, when no endpoint appears within five minutes, or when the port
        closes before the handset returns to Wi-Fi, in which case there is no
        window to measure and the run is void rather than negative.
    """
    iface = wifi_iface()
    if not sh(["adb", "get-state"]).strip():
        sys.exit("no phone over adb. Plug the cable in and unlock the Pixel.")

    print("=" * 74)
    print("ADDRESS PROBE v2.   Mac Wi-Fi interface: %s" % iface)
    print("=" * 74)
    a0 = phone_addrs(verbose=True)
    if not a0:
        sys.exit("could not read a single address from the phone. Fix that first.")
    print("addresses on the phone right now:")
    for k, v in sorted(a0.items()):
        print("   %-20s %s" % (k, v))

    print("""
Do this and then touch nothing:
   1. Pixel: Quick Share open, set to receive from everyone.
   2. iPad: open the AirDrop share sheet, wait five seconds, then CANCEL it.
      Cancelling is required. While the sheet is open the Pixel holds no
      Wi-Fi address at all, so there is nothing to dial. Leave AirDrop
      itself switched on.
""")
    sh(["adb", "logcat", "-c"], quiet=True)
    print("Watching the phone's log for the endpoint. Ctrl-C to give up.")

    port = None
    t_wait = time.time()
    while time.time() - t_wait < 300:
        m = PORT_RE.search(sh(["adb", "logcat", "-d"], quiet=True))
        if m:
            port = int(m.group(1))
            break
        time.sleep(1.0)
    if not port:
        sys.exit("no endpoint appeared in five minutes.")

    t0 = time.time()
    print("\n>>> endpoint bound on port %d at t+0." % port)

    # The phone is off the network while the session runs. Wait for it back.
    print(">>> waiting for wlan0 to regain an address (cancel the sheet if you"
          " have not).")
    t_back = None
    while time.time() - t0 < 240:
        if phone_addrs():
            t_back = time.time() - t0
            break
        if not port_is_bound(port):
            sys.exit("the port closed at t+%.1fs before the phone came back. "
                     "Cancel the share sheet sooner and run again."
                     % (time.time() - t0))
        time.sleep(1.5)
    if t_back is None:
        sys.exit("the phone never regained an address in 240s.")
    print(">>> wlan0 came back at t+%.1fs. Probing for %.0fs.\n" % (t_back, WINDOW))
    print("%8s  %-20s %-40s %-9s %s" % ("t", "family", "address", "verdict", "detail"))

    log, first, seen = [], {}, set()
    dumped = False
    our0 = mac_v4(iface)
    print("our own %s address: %s\n" % (iface, our0 or "NONE"))
    while time.time() - t0 < WINDOW:
        el = time.time() - t0
        addrs = phone_addrs(verbose=(BAD < 3))
        bound = port_is_bound(port)
        ours = mac_v4(iface)
        if ours != our0:
            print("%7.1fs  !! OUR OWN ADDRESS CHANGED: %s -> %s. This Mac left the"
                  " network, so every timeout below is our end."
                  % (el, our0 or "none", ours or "none"))
            our0 = ours
        v4 = addrs.get("IPv4")
        alive = ping_once(v4, iface) if v4 else False
        if v4 and not alive:
            print("%7.1fs  host ping: NO REPLY to %s   (our %s = %s)"
                  % (el, v4, iface, ours or "none"))
        if not addrs:
            print("%7.1fs  %-20s %-40s %-9s port still bound: %s"
                  % (el, "-", "phone reports no address", "-", bound))
            log.append({"t": round(el, 2), "family": None, "addr": None,
                        "verdict": "no address", "port_bound": bound})
        for label, addr in sorted(addrs.items()):
            seen.add(label)
            verdict, detail, took = probe(addr, port, iface)
            print("%7.1fs  %-20s %-40s %-9s %s" % (el, label, addr, verdict, detail))
            log.append({"t": round(el, 2), "family": label, "addr": addr,
                        "verdict": verdict, "detail": detail,
                        "seconds": round(took, 3), "port_bound": bound})
            log[-1]["host_ping"] = alive
            log[-1]["our_addr"] = ours
            if verdict == "ANSWERS" and label not in first:
                first[label] = round(el, 2)
        if not dumped and addrs and not first:
            dumped = True
            one_time_dump(iface, addrs.get("IPv4") or list(addrs.values())[0])
        time.sleep(PASS_GAP)

    print("\n" + "=" * 74)
    print("RESULT for port %d" % port)
    print("=" * 74)
    for label in sorted(seen):
        if label in first:
            print("  %-20s ANSWERED, first at t+%.1fs" % (label, first[label]))
        else:
            vs = sorted({e["verdict"] for e in log if e.get("family") == label})
            print("  %-20s never answered   (%s)" % (label, ", ".join(vs)))
    boundcount = sum(1 for e in log if e.get("port_bound"))
    print("\n  wlan0 was absent from t+0 to t+%.1fs, the whole time the share"
          " sheet was open" % t_back)
    print("  the port was still bound in %d of %d checks" % (boundcount, len(log)))
    # Zero pings answered means the handset was unreachable at the network
    # level, so the port verdicts above say nothing about Mosey.
    pings = [e for e in log if "host_ping" in e]
    if pings:
        ok = sum(1 for e in pings if e["host_ping"])
        print("  the phone answered a plain ping in %d of %d checks" % (ok, len(pings)))
        if ok == 0:
            print("  ZERO pings answered, so the phone was unreachable at the")
            print("  network level and the port results say nothing about Mosey.")
    if BAD:
        print("  %d adb reads failed. If that number is large, treat this run as void." % BAD)

    out = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       "probe_%d.json" % port)
    json.dump({"port": port, "iface": iface, "first": first,
               "wlan0_returned_at": t_back,
               "adb_failures": BAD, "log": log}, open(out, "w"), indent=1)
    print("\nfull record: %s" % out)


if __name__ == "__main__":
    main()
