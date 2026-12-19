# SPDX-License-Identifier: GPL-3.0-only
"""Tests for the helper scripts: python3 -m unittest discover -s scripts -p 'test_*.py'"""

import base64
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import check_tracepoints  # noqa: E402

SECRET_HOST = "secret-host"
SECRET_HOME = "/home/alice"


def exec_id(host):
    return base64.b64encode(f"{host}:123:456".encode()).decode()


def process(binary, arguments, **extra):
    return {"pid": 1, "binary": binary, "arguments": arguments, "cwd": SECRET_HOME, **extra}


CAPTURE = [
    {"tracegap_capture": {"version": 1, "sensor": "tetragon", "orchestrator_pid": 1,
                          "executions": [{"target_hint": f"{SECRET_HOME}/tg/target/tracegap-canary"}]}},
    {"process_exec": {
        "process": process(f"{SECRET_HOME}/tg/target/tracegap-canary", "--canary tg-x",
                           exec_id=exec_id(SECRET_HOST), parent_exec_id=exec_id(SECRET_HOST),
                           docker="abc", pod={"name": SECRET_HOST}),
        "parent": process("/bin/zsh", "-c export TOKEN=hunter2"),
        "ancestors": [process("/bin/login", "hunter2")],
    }, "node_name": SECRET_HOST},
    {"process_kprobe": {
        "process": process("/bin/zsh", "-c export TOKEN=hunter2"),
        "args": [{"string_arg": f"/sys/fs/cgroup/user.slice/{SECRET_HOST}.scope/cpu.max"},
                 {"file_arg": {"path": f"{SECRET_HOME}/notes.txt"}}],
    }},
]


class AnonymizerTest(unittest.TestCase):
    def run_script(self, *extra):
        with tempfile.TemporaryDirectory() as tmp:
            source, target = Path(tmp, "in.jsonl"), Path(tmp, "out.jsonl")
            source.write_text("".join(json.dumps(line) + "\n" for line in CAPTURE))
            result = subprocess.run(
                [sys.executable, str(HERE / "anonymize_capture.py"), str(source), str(target), *extra],
                capture_output=True, text=True)
            return result, target.read_text() if target.exists() else None

    def test_removes_host_metadata_everywhere(self):
        result, out = self.run_script(
            "--hostname", f"{SECRET_HOST}=lab-node",
            "--replace", f"{SECRET_HOME}/tg=/opt/tracegap", "--replace", f"{SECRET_HOME}=/home/user",
            "--forbid", SECRET_HOST, "--forbid", "alice", "--forbid", "hunter2")
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = [json.loads(line) for line in out.splitlines()]
        event = lines[1]["process_exec"]
        self.assertNotIn("parent", event)
        self.assertNotIn("ancestors", event)
        self.assertNotIn("node_name", lines[1])
        self.assertEqual(base64.b64decode(event["process"]["exec_id"]).decode(), "lab-node:123:456")
        # TraceGap's own arguments are evidence and survive; other processes' do not.
        self.assertEqual(event["process"]["arguments"], "--canary tg-x")
        self.assertEqual(event["process"]["binary"], "/opt/tracegap/target/tracegap-canary")
        self.assertEqual(lines[2]["process_kprobe"]["process"]["arguments"], "")

    def test_refuses_to_write_when_a_token_survives(self):
        result, out = self.run_script("--forbid", SECRET_HOME)
        self.assertNotEqual(result.returncode, 0)
        self.assertIsNone(out)

    def test_looks_inside_base64_exec_ids(self):
        # The host name is only present base64-encoded once plain strings are replaced.
        result, out = self.run_script("--replace", f"{SECRET_HOST}=lab-node", "--forbid", SECRET_HOST)
        self.assertNotEqual(result.returncode, 0)
        self.assertIsNone(out)
        self.assertIn(SECRET_HOST, result.stderr)

    def test_rejects_malformed_and_non_object_lines(self):
        for content in (
            "not json and not audit\n",
            "42\n",
            "[]\n",
            '"just-a-string"\n',
        ):
            with tempfile.TemporaryDirectory() as tmp:
                source, target = Path(tmp, "in"), Path(tmp, "out")
                source.write_text(content)
                result = subprocess.run(
                    [sys.executable, str(HERE / "anonymize_capture.py"), str(source), str(target)],
                    capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("Traceback", result.stderr)
                self.assertFalse(target.exists())

    def test_scrubs_falco_captures(self):
        falco_capture = [
            {"tracegap_capture": {"version": 2, "sensor": "falco", "orchestrator_pid": 1,
                                  "executions": [{"target_hint": f"{SECRET_HOME}/tg/target/tracegap-canary"}]}},
            {"rule": "TraceGap exec", "time": "2026-12-04T00:00:00Z", "hostname": SECRET_HOST,
             "output": f"12:00 {SECRET_HOST} hunter2",
             "output_fields": {
                 "evt.type": "execve", "proc.pid": 10,
                 "proc.exepath": f"{SECRET_HOME}/tg/target/tracegap-canary",
                 "proc.args": "--canary tg-exec-classic-abc",
                 "container.name": SECRET_HOST, "k8s.pod.name": SECRET_HOST,
                 "user.name": "alice", "proc.pname": "zsh", "proc.pcmdline": "zsh hunter2",
             }},
            {"rule": "TraceGap open", "time": "2026-12-04T00:00:01Z",
             "output_fields": {
                 "evt.type": "openat", "proc.pid": 11,
                 "proc.exepath": "/bin/zsh", "proc.args": "-c export TOKEN=hunter2",
                 "fd.name": f"{SECRET_HOME}/notes.txt",
             }},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            source, target = Path(tmp, "falco.capture"), Path(tmp, "out.capture")
            source.write_text("".join(json.dumps(line) + "\n" for line in falco_capture))
            result = subprocess.run(
                [sys.executable, str(HERE / "anonymize_capture.py"), str(source), str(target),
                 "--hostname", f"{SECRET_HOST}=lab-node",
                 "--replace", f"{SECRET_HOME}/tg=/opt/tracegap", "--replace", f"{SECRET_HOME}=/home/user",
                 "--forbid", SECRET_HOST, "--forbid", "alice", "--forbid", "hunter2"],
                capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            lines = [json.loads(line) for line in target.read_text().splitlines()]
            self.assertNotIn("hostname", lines[1])
            self.assertNotIn("output", lines[1])
            fields = lines[1]["output_fields"]
            self.assertNotIn("container.name", fields)
            self.assertNotIn("k8s.pod.name", fields)
            self.assertNotIn("user.name", fields)
            self.assertNotIn("proc.pcmdline", fields)
            self.assertEqual(fields["proc.exepath"], "/opt/tracegap/target/tracegap-canary")
            self.assertEqual(fields["proc.args"], "--canary tg-exec-classic-abc")
            self.assertEqual(lines[2]["output_fields"]["proc.args"], "")
            self.assertEqual(lines[2]["output_fields"]["fd.name"], "/home/user/notes.txt")

    def test_scrubs_auditd_captures_including_hex_values(self):
        hex_exe = f"{SECRET_HOME}/my dir/tracegap".encode().hex().upper()
        hex_arg = f"{SECRET_HOME}/my dir/secret".encode().hex().upper()
        audit_capture = "\n".join([
            json.dumps({"tracegap_capture": {"version": 2, "sensor": "auditd", "orchestrator_pid": 1,
                                             "executions": [{"target_hint": f"{SECRET_HOME}/tg/canary"}]}}),
            f'node={SECRET_HOST} type=SYSCALL msg=audit(1.0:1): arch=c000003e syscall=59 pid=9 exe={hex_exe} AUID="alice" UID="alice" FSUID="alice" FSGID="alice" OAUID="alice" OUID="root"',
            f'type=EXECVE msg=audit(1.0:1): argc=2 a0="tracegap" a1={hex_arg}',
            f'type=CWD msg=audit(1.0:1): cwd="{SECRET_HOME}/tg"',
            'type=PROCTITLE msg=audit(1.0:1): proctitle=68756E74657232',
        ]) + "\n"
        with tempfile.TemporaryDirectory() as tmp:
            source, target = Path(tmp, "audit.capture"), Path(tmp, "out.capture")
            source.write_text(audit_capture)
            # Without replacing SECRET_HOME, --forbid catches the hex-encoded path too.
            blocked = subprocess.run(
                [sys.executable, str(HERE / "anonymize_capture.py"), str(source), str(target),
                 "--hostname", f"{SECRET_HOST}=lab-node", "--forbid", "alice"],
                capture_output=True, text=True)
            self.assertNotEqual(blocked.returncode, 0)
            self.assertFalse(target.exists())

            ok = subprocess.run(
                [sys.executable, str(HERE / "anonymize_capture.py"), str(source), str(target),
                 "--hostname", f"{SECRET_HOST}=lab-node",
                 "--replace", f"{SECRET_HOME}/tg=/opt/tracegap", "--replace", f"{SECRET_HOME}=/home/user",
                 "--forbid", SECRET_HOST, "--forbid", "alice", "--forbid", "hunter2"],
                capture_output=True, text=True)
            self.assertEqual(ok.returncode, 0, ok.stderr)
            out = target.read_text()
            self.assertNotIn("PROCTITLE", out)
            self.assertIn("node=lab-node ", out)
            self.assertIn('AUID="user" UID="user" FSUID="user" FSGID="user" OAUID="user" OUID="root"', out)
            self.assertIn('cwd="/opt/tracegap"', out)
            self.assertIn("/home/user/my dir/tracegap".encode().hex().upper(), out)
            self.assertIn("/home/user/my dir/secret".encode().hex().upper(), out)

    def test_committed_fixtures_hold_no_host_metadata(self):
        for fixture in (HERE.parent / "testdata").glob("*_policy_tetragon.jsonl"):
            text = fixture.read_text()
            decoded = [base64.b64decode(v).decode(errors="ignore")
                       for line in text.splitlines()
                       for v in re.findall(r'"(?:parent_)?exec_id":"([^"]+)"', line)]
            self.assertNotIn('"parent":', text, fixture.name)
            for value in decoded:
                self.assertTrue(value.startswith("lab-node:"), f"{fixture.name}: {value}")
            for line in text.splitlines():
                for path in re.findall(r"/home/([^/\"\s]+)", line):
                    self.assertEqual(path, "user", fixture.name)


FORMAT = """name: sys_enter_x
format:
\tfield:unsigned short common_type;\toffset:0;
\tfield:int common_pid;\toffset:4;
\tfield:int __syscall_nr;\toffset:8;
\tfield:unsigned int fd;\toffset:16;
\tfield:const char * buf;\toffset:24;
\tfield:char comm[16];\toffset:32;
"""

POLICY = """spec:
  kprobes:
    - call: "x"
      args:
        - index: 0 # unrelated
  tracepoints:
    - subsystem: "syscalls"
      event: "sys_enter_x"
      args:
        - index: 3 # fd
          type: "int"
        - index: 9 # buf
      selectors:
        - matchArgs:
            - index: 9
"""


class TracepointTest(unittest.TestCase):
    def test_field_names(self):
        self.assertEqual(check_tracepoints.field_names(FORMAT),
                         ["common_type", "common_pid", "__syscall_nr", "fd", "buf", "comm"])

    def test_wrong_index_is_reported_and_fixed(self):
        fixed, problems = check_tracepoints.check_policy(POLICY, lambda *_: FORMAT)
        self.assertEqual(len(problems), 1)
        self.assertIn("'buf' is index 4, not 9", problems[0][1])
        self.assertIn("- index: 4 # buf", fixed)
        self.assertIn("- index: 0 # unrelated", fixed)
        self.assertTrue(fixed.rstrip().endswith("- index: 4"), "selector follows its argument")
        self.assertEqual(check_tracepoints.check_policy(fixed, lambda *_: FORMAT)[1], [])

    def test_unknown_field_is_not_fixable(self):
        _, problems = check_tracepoints.check_policy(POLICY.replace("# buf", "# nope"), lambda *_: FORMAT)
        self.assertFalse(problems[0][2])

    def test_kprobes_and_lsmhooks_after_tracepoints_are_ignored(self):
        policy = POLICY + """  kprobes:
    - call: "sys_openat"
      args:
        - index: 9 # fd
      selectors:
        - matchArgs:
            - index: 9
  lsmhooks:
    - hook: "file_open"
      args:
        - index: 0 # nonexistent
"""
        fixed, problems = check_tracepoints.check_policy(policy, lambda *_: FORMAT)
        self.assertEqual(len(problems), 1)
        self.assertIn("- index: 9 # fd", fixed)
        self.assertIn("- index: 0 # nonexistent", fixed)
        kprobes_tail = fixed.rsplit("kprobes:", 1)[1]
        self.assertIn("- index: 9\n", kprobes_tail)
        self.assertNotIn("- index: 4", kprobes_tail)


if __name__ == "__main__":
    unittest.main()
