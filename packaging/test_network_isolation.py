import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().with_name("network-isolation.sh")

DOCKER_STUB = """#!/usr/bin/env python3
import json
import os
import sys

args = sys.argv[1:]
with open(os.environ["DOCKER_FIXTURE"]) as fh:
    fixture = json.load(fh)

if args[:3] == ["network", "ls", "-q"]:
    for key in fixture:
        print(key)
    sys.exit(0)

if args[:2] == ["network", "inspect"] and len(args) >= 5 and args[3] == "--format":
    target = args[2]
    fmt = args[4]
    entry = fixture.get(target, {})
    if fmt == "{{(index .IPAM.Config 0).Subnet}}":
        value = entry.get("subnet", "")
        if value:
            print(value)
        sys.exit(0 if value else 1)
    if fmt == "{{(index .IPAM.Config 0).Gateway}}":
        print(entry.get("gateway", ""))
        sys.exit(0)
    if fmt == '{{range .IPAM.Config}}{{.Subnet}}{{"\\\\n"}}{{end}}':
        for subnet in entry.get("subnets", []):
            print(subnet)
        sys.exit(0)

print(f"unexpected docker invocation: {args}", file=sys.stderr)
sys.exit(2)
"""

IPTABLES_STUB = """#!/usr/bin/env python3
import json
import os
import sys

args = sys.argv[1:]
with open(os.environ["IPTABLES_LOG"], "a") as fh:
    fh.write(json.dumps(args) + "\\n")

state_path = os.environ["IPTABLES_STATE"]
try:
    with open(state_path) as fh:
        state = json.load(fh)
except (FileNotFoundError, json.JSONDecodeError):
    state = []

if not args:
    sys.exit(2)
op = args[0]
if op == "-C":
    if len(args) < 3:
        sys.exit(2)
    chain, rule = args[1], args[2:]
    found = any(r["chain"] == chain and r["args"] == rule for r in state)
    sys.exit(0 if found else 1)
if op == "-I":
    if len(args) < 4:
        sys.exit(2)
    chain, rule = args[1], args[3:]
    fail_match = os.environ.get("IPTABLES_FAIL_MATCH", "")
    if fail_match and fail_match in " ".join(args):
        print("iptables: injected failure on " + " ".join(args), file=sys.stderr)
        sys.exit(1)
    state.append({"chain": chain, "args": rule})
    with open(state_path, "w") as fh:
        json.dump(state, fh)
    sys.exit(0)
if op == "-D":
    if len(args) < 3:
        sys.exit(2)
    chain, rule = args[1], args[2:]
    for idx, item in enumerate(state):
        if item["chain"] == chain and item["args"] == rule:
            del state[idx]
            with open(state_path, "w") as fh:
                json.dump(state, fh)
            sys.exit(0)
    sys.exit(1)
sys.exit(2)
"""

SUDO_STUB = """#!/bin/sh
while [ "$#" -gt 0 ]; do
    case "$1" in
        --preserve-env=*) shift ;;
        --) shift; break ;;
        -*) shift ;;
        *) break ;;
    esac
done
exec "$@"
"""


class NetworkIsolationScriptTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.bin_dir = self.root / "bin"
        self.bin_dir.mkdir()
        self.log = self.root / "iptables.log"
        self.state = self.root / "iptables-state.json"
        self._write_stub("docker", DOCKER_STUB)
        self._write_stub("iptables", IPTABLES_STUB)
        self._write_stub("sudo", SUDO_STUB)
        self._command_prefix = self._script_prefix()

    def _script_prefix(self):
        # Return the complete script invocation prefix (executable and any
        # wrapper arguments) so _run only appends mode/arguments.
        if os.geteuid() == 0:
            return [str(SCRIPT)]
        probe_env = os.environ.copy()
        probe_env["PATH"] = str(self.bin_dir) + os.pathsep + probe_env.get("PATH", "")
        try:
            probe = subprocess.run(
                ["unshare", "-Ur", "true"],
                env=probe_env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except FileNotFoundError:
            probe = None
        if probe is not None and probe.returncode == 0:
            return ["unshare", "-Ur", str(SCRIPT)]
        # Unprivileged user namespaces are unavailable. Run an otherwise
        # identical copy with the root guard bypassed so sudo cannot recurse.
        root_guard = (
            '[ "$EUID" -eq 0 ] || { command -v sudo >/dev/null && exec sudo '
            "--preserve-env=BREADBUG_NETWORK,BREADBUG_LAN_SUBNET,"
            'BREADBUG_TAILNET_SUBNET,BREADBUG_EMBED_HOST_PORT "$0" "$@"; '
            'die "must run as root"; }'
        )
        source = SCRIPT.read_text()
        if root_guard not in source:
            self.fail("root guard changed; update the test wrapper")
        copy = self.root / "network-isolation-test.sh"
        copy.write_text(source.replace(root_guard, ": # root guard bypassed"))
        copy.chmod(0o755)
        return [str(copy)]

    def _write_stub(self, name, body):
        path = self.bin_dir / name
        path.write_text(body)
        path.chmod(0o755)

    def _fixture(self):
        return {
            "testnet": {
                "subnet": "172.24.0.0/16",
                "gateway": "172.24.0.1",
                "subnets": ["172.24.0.0/16"],
            },
            "net_mixed": {"subnets": ["172.25.0.0/16", "fd00::/64"]},
            "net_v6_only": {"subnets": ["fddd:3849:97db::/64"]},
            "net_v4": {"subnets": ["10.20.0.0/16"]},
        }

    def _run(self, *args, extra_env=None, fixture=None):
        fixture_path = self.root / "docker-fixture.json"
        fixture_path.write_text(json.dumps(fixture or self._fixture()))
        env = os.environ.copy()
        env["PATH"] = str(self.bin_dir) + os.pathsep + env.get("PATH", "")
        env["DOCKER_FIXTURE"] = str(fixture_path)
        env["IPTABLES_LOG"] = str(self.log)
        env["IPTABLES_STATE"] = str(self.state)
        env["BREADBUG_NETWORK"] = "testnet"
        env.update(extra_env or {})
        return subprocess.run(
            [*self._command_prefix, *args],
            cwd=self.root,
            env=env,
            text=True,
            capture_output=True,
        )

    def _calls(self):
        if not self.log.exists():
            return []
        return [
            json.loads(line)
            for line in self.log.read_text().splitlines()
            if line.strip()
        ]

    def _rules(self):
        if not self.state.exists():
            return []
        return json.loads(self.state.read_text())

    def test_apply_skips_ipv6_docker_subnets(self):
        result = self._run()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("other docker subnets denied: 2", result.stdout)

        calls = self._calls()
        self.assertTrue(calls)
        for call in calls:
            joined = " ".join(call)
            self.assertNotIn(":", joined)
            self.assertNotIn("fd00", joined)
            self.assertNotIn("fddd", joined)

        rules = self._rules()
        self.assertEqual(len(rules), 13)
        rule_set = {(item["chain"], tuple(item["args"])) for item in rules}
        self.assertIn(
            (
                "DOCKER-USER",
                ("-s", "172.24.0.0/16", "-d", "172.25.0.0/16", "-j", "DROP"),
            ),
            rule_set,
        )
        self.assertIn(
            (
                "DOCKER-USER",
                ("-s", "172.24.0.0/16", "-d", "10.20.0.0/16", "-j", "DROP"),
            ),
            rule_set,
        )

    def test_apply_is_idempotent(self):
        first = self._run()
        self.assertEqual(first.returncode, 0, first.stderr)
        first_rules = self._rules()
        self.assertEqual(len(first_rules), 13)
        first_log_len = len(self._calls())

        second = self._run()
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(self._rules(), first_rules)
        second_calls = self._calls()[first_log_len:]
        self.assertTrue(second_calls)
        self.assertTrue(all(call[0] == "-C" for call in second_calls))

    def test_fallback_without_unprivileged_namespaces(self):
        self._write_stub("unshare", "#!/bin/sh\nexit 1\n")
        with mock.patch.object(os, "geteuid", return_value=1000):
            prefix = self._script_prefix()
        self.assertEqual(len(prefix), 1)
        self.assertNotEqual(prefix[0], str(SCRIPT))
        self.assertTrue(prefix[0].endswith("network-isolation-test.sh"))
        self._command_prefix = prefix

        applied = self._run()
        self.assertEqual(applied.returncode, 0, applied.stderr)
        self.assertIn("other docker subnets denied: 2", applied.stdout)
        calls = self._calls()
        self.assertTrue(calls)
        for call in calls:
            self.assertNotIn(":", " ".join(call))
        self.assertEqual(len(self._rules()), 13)

        self.log.unlink()
        self.state.unlink()
        seed = [
            {
                "chain": "DOCKER-USER",
                "args": ["-s", "172.24.0.0/16", "-d", "192.168.1.0/24", "-j", "DROP"],
            }
        ]
        self.state.write_text(json.dumps(seed))
        failed = self._run(
            extra_env={
                "IPTABLES_FAIL_MATCH": "INPUT 1 -s 172.24.0.0/16 -d 172.24.0.1 -p tcp --dport 53 -j ACCEPT"
            }
        )
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("rolled back", failed.stderr)
        self.assertEqual(self._rules(), seed)

    def test_embed_exception_allows_only_packaging_gateway_port(self):
        fixture = {
            "testnet": {
                "subnet": "172.24.0.0/16",
                "gateway": "172.24.0.1",
                "subnets": ["172.24.0.0/16"],
            },
            "docker0": {"subnets": ["172.17.0.0/16"]},
            "net_v4": {"subnets": ["10.20.0.0/16"]},
        }
        env = {"BREADBUG_EMBED_HOST_PORT": "7311"}
        result = self._run(extra_env=env, fixture=fixture)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("other docker subnets denied: 2", result.stdout)
        self.assertIn("embed host port exception: 7311", result.stdout)

        embed_rule = (
            "-s",
            "172.24.0.0/16",
            "-d",
            "172.24.0.1",
            "-p",
            "tcp",
            "--dport",
            "7311",
            "-j",
            "ACCEPT",
        )
        rules = self._rules()
        self.assertEqual(len(rules), 15)
        rule_set = {(item["chain"], tuple(item["args"])) for item in rules}
        self.assertIn(("DOCKER-USER", embed_rule), rule_set)
        self.assertIn(("INPUT", embed_rule), rule_set)
        for subnet in ("172.17.0.0/16", "10.20.0.0/16"):
            self.assertIn(
                (
                    "DOCKER-USER",
                    ("-s", "172.24.0.0/16", "-d", subnet, "-j", "DROP"),
                ),
                rule_set,
            )
        self.assertIn(
            (
                "DOCKER-USER",
                ("-s", "172.24.0.0/16", "-d", "172.24.0.1", "-j", "DROP"),
            ),
            rule_set,
        )
        self.assertIn(("INPUT", ("-s", "172.24.0.0/16", "-j", "DROP")), rule_set)
        for item in rules:
            args = item["args"]
            if "172.17.0.0/16" in args or "172.17.0.1" in args:
                self.assertNotIn("ACCEPT", args, item)

        calls = self._calls()
        self.assertIn(["-I", "DOCKER-USER", "1", *embed_rule], calls)
        self.assertIn(["-I", "INPUT", "1", *embed_rule], calls)

        logged = len(calls)
        second = self._run(extra_env=env, fixture=fixture)
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(self._rules(), rules)
        second_calls = self._calls()[logged:]
        self.assertTrue(second_calls)
        self.assertTrue(all(call[0] == "-C" for call in second_calls))

    def test_failed_embed_exception_apply_rolls_back_all_added_rules(self):
        fixture = {
            "testnet": {
                "subnet": "172.24.0.0/16",
                "gateway": "172.24.0.1",
                "subnets": ["172.24.0.0/16"],
            },
            "docker0": {"subnets": ["172.17.0.0/16"]},
            "net_v4": {"subnets": ["10.20.0.0/16"]},
        }
        seed = [
            {
                "chain": "DOCKER-USER",
                "args": ["-s", "172.24.0.0/16", "-d", "192.168.1.0/24", "-j", "DROP"],
            }
        ]
        self.state.write_text(json.dumps(seed))
        embed_rule = (
            "-s",
            "172.24.0.0/16",
            "-d",
            "172.24.0.1",
            "-p",
            "tcp",
            "--dport",
            "7311",
            "-j",
            "ACCEPT",
        )
        failed = self._run(
            extra_env={
                "BREADBUG_EMBED_HOST_PORT": "7311",
                "IPTABLES_FAIL_MATCH": "INPUT 1 " + " ".join(embed_rule),
            },
            fixture=fixture,
        )
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("failed to add INPUT rule", failed.stderr)
        self.assertIn("rolled back", failed.stderr)
        self.assertNotIn("isolated;", failed.stdout)
        self.assertEqual(self._rules(), seed)

        calls = self._calls()
        fail_marker = "INPUT 1 " + " ".join(embed_rule)
        inserted = [
            call
            for call in calls
            if call[0] == "-I" and fail_marker not in " ".join(call)
        ]
        deleted = [call for call in calls if call[0] == "-D"]
        self.assertTrue(inserted)
        self.assertEqual(len(deleted), len(inserted))
        deleted_keys = {tuple(call) for call in deleted}
        for call in inserted:
            self.assertIn(("-D", call[1], *call[3:]), deleted_keys)
        self.assertIn(["-I", "DOCKER-USER", "1", *embed_rule], calls)
        self.assertIn(["-D", "DOCKER-USER", *embed_rule], calls)

    def test_failed_apply_rolls_back_added_rules_and_exits_nonzero(self):
        seed = [
            {
                "chain": "DOCKER-USER",
                "args": ["-s", "172.24.0.0/16", "-d", "192.168.1.0/24", "-j", "DROP"],
            }
        ]
        self.state.write_text(json.dumps(seed))

        result = self._run(
            extra_env={
                "IPTABLES_FAIL_MATCH": "INPUT 1 -s 172.24.0.0/16 -d 172.24.0.1 -p tcp --dport 53 -j ACCEPT"
            }
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("failed to add INPUT rule", result.stderr)
        self.assertIn("rolled back", result.stderr)
        self.assertNotIn("isolated;", result.stdout)
        self.assertEqual(self._rules(), seed)

        calls = self._calls()
        inserted = [
            call
            for call in calls
            if call[0] == "-I"
            and "INPUT 1 -s 172.24.0.0/16 -d 172.24.0.1 -p tcp --dport 53 -j ACCEPT"
            not in " ".join(call)
        ]
        deleted = [call for call in calls if call[0] == "-D"]
        self.assertTrue(inserted)
        self.assertEqual(len(deleted), len(inserted))
        deleted_keys = {tuple(call) for call in deleted}
        for call in inserted:
            self.assertIn(("-D", call[1], *call[3:]), deleted_keys)


if __name__ == "__main__":
    unittest.main()
