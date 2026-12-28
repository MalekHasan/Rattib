#!/usr/bin/env python3
"""End-to-end check of `rattib --mcp`, `--tools` and `--call` against a real binary.

  python3 tools/mcp_check.py target/release/rattib [--trash]

It makes a small folder of sample files in the temp directory, points Rattib at
its own empty data folder (so your real scan and settings are not touched) and
then talks to it the way an MCP client does: once with the `initialize`
handshake (protocol 2025-11-25) and once statelessly (2026-07-28).

Removing needs a person: Rattib shows its own window and removes only what is
ticked and confirmed there. The check asks for a removal and makes sure that,
with nobody approving, the file is still there. With `--trash` it waits for you
instead: tick the sample file in the window, continue and confirm, and it checks
that the file went to the Recycle Bin / Trash.
Needs only the Python standard library. Exit code 0 = everything passed.
"""
import json, os, queue, shutil, subprocess, sys, tempfile, threading, time

if len(sys.argv) < 2:
    sys.exit(__doc__)
EXE = os.path.abspath(sys.argv[1])
TRASH = "--trash" in sys.argv[2:]

ROOT = os.path.realpath(tempfile.mkdtemp(prefix="rattib_mcp_check_"))
TREE, DATA = os.path.join(ROOT, "tree"), os.path.join(ROOT, "data")
ENV = dict(os.environ, RATTIB_DATA=DATA)


def sample():
    for d in ("photos", "docs", os.path.join("projects", "site")):
        os.makedirs(os.path.join(TREE, d))
    os.makedirs(DATA)
    blob = os.urandom(300_000)
    files = {
        os.path.join("photos", "beach.jpg"): blob,
        os.path.join("photos", "beach (copy).jpg"): blob,
        os.path.join("docs", "notes.txt"): b"hello",
        os.path.join("docs", "فاتورة 2024.pdf"): os.urandom(20_000),
        os.path.join("projects", "site", "bundle.js"): os.urandom(50_000),
        "movie.mkv": os.urandom(1_200_000),
    }
    for name, data in files.items():
        with open(os.path.join(TREE, name), "wb") as f:
            f.write(data)
    return len(files)


class Peer:
    """One `rattib --mcp` process and the lines going in and out of it."""

    def __init__(self, *flags):
        self.p = subprocess.Popen([EXE, "--mcp", *flags], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV)
        self.q = queue.Queue()
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for line in self.p.stdout:
            self.q.put(json.loads(line))  # anything that is not JSON on stdout is a bug
        self.q.put(None)

    def send(self, obj):
        self.p.stdin.write((json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8"))
        self.p.stdin.flush()

    def ask(self, id, method, params=None, timeout=120):
        m = {"jsonrpc": "2.0", "id": id, "method": method}
        if params is not None:
            m["params"] = params
        self.send(m)
        notes = []
        while True:
            r = self.q.get(timeout=timeout)
            assert r is not None, "the server closed its output"
            if r.get("id") == id and "method" not in r:
                return r, notes
            notes.append(r)

    def call(self, id, tool, args=None, meta=None, timeout=120):
        params = {"name": tool, "arguments": args or {}}
        if meta:
            params["_meta"] = meta
        r, notes = self.ask(id, "tools/call", params, timeout)
        assert "result" in r, r
        text = r["result"]["content"][0]["text"]
        return r["result"], (json.loads(text) if not r["result"].get("isError") else text), notes

    def close(self):
        self.p.stdin.close()
        t = time.time()
        code = self.p.wait(20)
        return code, time.time() - t


def ok(what):
    print("ok   " + what, flush=True)


def cli(*args, stdin=None):
    r = subprocess.run([EXE, *args], input=stdin, capture_output=True, env=ENV, timeout=180)
    return r.returncode, r.stdout.decode("utf-8", "replace").strip()


def main():
    n_files = sample()

    # ---------------------------------------------------------------- plain JSON on the command line
    code, out = cli("--tools")
    tools = json.loads(out)
    assert code == 0 and all(t["type"] == "function" and t["function"]["parameters"]["type"] == "object" for t in tools), out
    names = [t["function"]["name"] for t in tools]
    assert "search_files" in names and "move_to_trash" not in names, names
    assert len(json.loads(cli("--tools", "anthropic")[1])) == len(tools)
    assert len(json.loads(cli("--tools", "--allow-changes")[1])) == len(tools) + 2
    code, out = cli("--call", "search_files", '{"query": "beach"}')
    assert code == 1 and "rescan" in json.loads(out)["error"], out  # nothing scanned yet: says what to do
    code, out = cli("--call", "rescan", "-", stdin=json.dumps({"folders": [TREE]}).encode())
    assert code == 0 and json.loads(out)["files"] == n_files, out
    code, out = cli("--call", "search_files", '{"query": "beach", "sort": "name"}')
    res = json.loads(out)
    assert code == 0 and res["total_matches"] == 2 and res["results"][0]["path"].startswith(TREE), out
    code, out = cli("--call", "search_files", "query=*.jpg", "limit=1")  # name=value pairs: no quoting trouble in any shell
    res = json.loads(out)
    assert code == 0 and res["total_matches"] == 2 and res["returned"] == 1, out
    assert cli("--call", "no_such_tool")[0] == 2 and cli("--call", "status", "not json")[0] == 2
    ok(f"--tools and --call ({len(tools)} tools)")

    # ---------------------------------------------------------------- older clients: handshake first
    s = Peer()
    r, _ = s.ask(1, "initialize", {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "check", "version": "0"}})
    assert r["result"]["protocolVersion"] == "2025-11-25" and r["result"]["serverInfo"]["name"] == "rattib", r
    s.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
    r, _ = s.ask(2, "tools/list")
    listed = [t["name"] for t in r["result"]["tools"]]
    assert listed == names, (listed, names)
    _, st, _ = s.call(3, "status")
    assert st["scan"]["done"] is True and st["changes_allowed"] is False, st
    _, b, _ = s.call(4, "search_files", {"query": "فاتوره"})  # spelling variants of Arabic letters match
    assert b["total_matches"] == 1 and b["results"][0]["kind"] == "document", b
    _, b, _ = s.call(5, "largest_files", {"limit": 1})
    assert b["results"][0]["path"].endswith("movie.mkv"), b
    _, b, _ = s.call(6, "list_folder", {"path": TREE})
    assert b["files_inside"] == n_files and b["folders"][0]["path"].endswith("photos"), b
    _, b, _ = s.call(7, "find_duplicates", {"min_size_mb": 0.1})
    assert b["finished"] and b["groups_found"] == 1 and b["wasted_bytes"] == 300_000, b
    _, b, _ = s.call(8, "file_types")
    assert b["kinds"][0]["name"] == "video", b
    _, b, _ = s.call(9, "cleanup_plan")
    assert "suggestions" in b, b
    _, b, _ = s.call(10, "system_info")
    assert "cpu" in b and "memory" in b, b
    # (on macOS this measures every app in /Applications: on GitHub's runners, with their
    # several copies of Xcode, that alone takes about two minutes)
    _, b, _ = s.call(11, "installed_programs", {"limit": 5}, timeout=600)
    assert "programs" in b, b
    ok("handshake (2025-11-25) and every read tool")
    _, b, notes = s.call(12, "rescan", {}, meta={"progressToken": "p"})
    assert b["finished"] and b["files"] == n_files, b
    assert all(n.get("method") == "notifications/progress" and n["params"]["progressToken"] == "p" for n in notes), notes
    res, text, _ = s.call(13, "list_folder", {"path": os.path.join(ROOT, "nowhere")})
    assert res["isError"] and "not in the scan" in text, text
    res, text, _ = s.call(14, "move_to_trash", {"paths": [os.path.join(TREE, "movie.mkv")]})
    assert res["isError"] and "switched off" in text and os.path.exists(os.path.join(TREE, "movie.mkv")), text
    r, _ = s.ask(15, "tools/call", {"name": "format_disk"})
    assert r["error"]["code"] == -32602, r
    r, _ = s.ask(16, "resources/list")
    assert r["error"]["code"] == -32601, r
    code, took = s.close()
    assert code == 0 and took < 5, (code, took)
    ok(f"rescan with progress, errors, read-only guard, clean exit ({took:.2f}s)")

    # ---------------------------------------------------------------- newer clients: every request stands alone
    meta = {"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {},
            "io.modelcontextprotocol/clientInfo": {"name": "check", "version": "0"}}
    s = Peer()
    r, _ = s.ask("d", "server/discover", {"_meta": meta})
    res = r["result"]
    assert res["resultType"] == "complete" and "2026-07-28" in res["supportedVersions"] and "tools" in res["capabilities"], res
    assert res["_meta"]["io.modelcontextprotocol/serverInfo"]["name"] == "rattib", res
    r, _ = s.ask("l", "tools/list", {"_meta": meta})
    assert r["result"]["resultType"] == "complete" and r["result"]["ttlMs"] >= 0 and r["result"]["cacheScope"] in ("public", "private"), r
    res, b, _ = s.call("c", "search_files", {"query": "*.jpg"}, meta=meta)
    assert res["resultType"] == "complete" and b["total_matches"] == 2, res
    r, _ = s.ask("v", "tools/list", {"_meta": dict(meta, **{"io.modelcontextprotocol/protocolVersion": "2099-01-01"})})
    assert r["error"]["code"] == -32022 and "2026-07-28" in r["error"]["data"]["supported"], r
    r, _ = s.ask("m", "tools/list", {"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}})
    assert r["error"]["code"] == -32602, r
    r, _ = s.ask("p", "prompts/get", {"name": "find_file", "arguments": {"what": "the beach photo"}, "_meta": meta})
    assert "the beach photo" in r["result"]["messages"][0]["content"]["text"], r
    assert s.close()[0] == 0
    ok("stateless revision (2026-07-28): discover, list, call, version errors, prompts")

    # ---------------------------------------------------------------- removing, only when allowed
    s = Peer("--allow-changes")
    r, _ = s.ask(1, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "check", "version": "0"}})
    assert r["result"]["protocolVersion"] == "2025-06-18", r
    r, _ = s.ask(2, "tools/list")
    listed = [t["name"] for t in r["result"]["tools"]]
    assert "move_to_trash" in listed and "clean_up" in listed, listed
    home = os.path.expanduser("~")
    _, b, _ = s.call(3, "move_to_trash", {"paths": [TREE, home, os.path.join(TREE, "docs", "..", "movie.mkv"), os.path.join(TREE, "nothing.bin")]})
    assert b["moved"] == 0 and len(b["not_moved"]) == 4 and os.path.exists(os.path.join(TREE, "movie.mkv")), b
    _, b, _ = s.call(4, "clean_up", {"ids": ["no-such-id"]})
    assert "cleaned" not in b and len(b["refused"]) == 1, b
    ok("with changes allowed: protected and unknown paths are still refused")
    victim = os.path.join(TREE, "photos", "beach (copy).jpg")
    if TRASH:
        print("     >>> a Rattib window is open: tick the file, continue and confirm <<<", flush=True)
        _, b, _ = s.call(5, "move_to_trash", {"paths": [victim]})
        assert b["moved"] == 1 and not os.path.exists(victim), b
        _, b, _ = s.call(6, "search_files", {"query": "beach"})
        assert b["total_matches"] == 1, b
        ok("you approved it: the sample file moved to the bin, and the index knows")
    else:
        # nobody approves: either there is no screen (an error at once), or the window
        # waits for an answer that never comes and the client gives up
        s.send({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "move_to_trash", "arguments": {"paths": [victim]}}})
        reply, deadline = None, time.time() + 4
        while time.time() < deadline and reply is None:
            try:
                r = s.q.get(timeout=0.2)
            except queue.Empty:
                continue
            assert r is not None, "the server closed its output"
            if r.get("id") == 5:
                reply = r
        if reply is None:
            s.send({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 5, "reason": "nobody approved"}})
            time.sleep(1.5)
            how = "the window was closed unanswered"
        else:
            text = reply["result"]["content"][0]["text"]
            assert reply["result"].get("isError") and "nothing was removed" in text, text
            how = "no screen to ask on"
        assert os.path.exists(victim), "REMOVED WITHOUT APPROVAL"
        r, _ = s.ask(6, "ping")
        assert "result" in r, r
        _, b, _ = s.call(7, "search_files", {"query": "beach"})
        assert b["total_matches"] == 2, b
        ok("a removal nobody approved removes nothing (%s)" % how)
    assert s.close()[0] == 0
    print("ALL GOOD")


try:
    main()
finally:
    shutil.rmtree(ROOT, ignore_errors=True)
