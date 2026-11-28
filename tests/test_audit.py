from __future__ import annotations

import io
import json
import os
import sys
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from apps.devmcp import cli
from coding_tools_mcp.audit import append_tool_event, read_recent_events
from coding_tools_mcp.stateful_server import StateManagedRuntime
from tests.test_state_management import init_repo


def _expected_result_byte_metrics(result: dict[str, object]) -> dict[str, int]:
    content = result.get("content")
    model_text_bytes = 0
    if isinstance(content, list):
        for item in content:
            if (
                isinstance(item, dict)
                and item.get("type") == "text"
                and isinstance(item.get("text"), str)
            ):
                model_text_bytes += len(item["text"].encode("utf-8"))
    compact = {"sort_keys": True, "separators": (",", ":"), "ensure_ascii": False}
    return {
        "model_text_bytes": model_text_bytes,
        "structured_content_bytes": len(
            json.dumps(result["structuredContent"], **compact).encode("utf-8")
        ),
        "mcp_result_bytes": len(json.dumps(result, **compact).encode("utf-8")),
    }


class AuditTests(TestCase):
    def test_audit_records_exact_final_result_byte_metrics(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, _head = init_repo(root)
            (repo / "payload.txt").write_text("héllo\n", encoding="utf-8")
            config = root / "config"
            with patch.dict(
                os.environ, {"DEVMCP_CONFIG_DIR": str(config)}, clear=False
            ):
                runtime = StateManagedRuntime(
                    workspace=repo,
                    sandbox_backend="unsafe",
                    persist_project_selection=False,
                )
                try:
                    success = runtime.call_tool("read_file", {"path": "payload.txt"})
                    failure = runtime.call_tool("read_file", {"path": "missing.txt"})
                finally:
                    runtime.close()

                events = [
                    event
                    for event in read_recent_events(limit=10)
                    if event.get("tool") == "read_file"
                ]

        self.assertEqual(len(events), 2, events)
        for result, event in zip((success, failure), events, strict=True):
            expected = _expected_result_byte_metrics(result)
            self.assertEqual(
                {
                    "model_text_bytes": event.get("model_text_bytes"),
                    "structured_content_bytes": event.get("structured_content_bytes"),
                    "mcp_result_bytes": event.get("mcp_result_bytes"),
                },
                expected,
            )

    def test_read_recent_events_tails_large_file_and_fills_valid_limit(self) -> None:
        with TemporaryDirectory() as tmp:
            audit_log = Path(tmp) / "audit.jsonl"
            rows = [
                json.dumps({"seq": index, "padding": "x" * 128})
                for index in range(1_000)
            ]
            rows[-3:] = [
                json.dumps({"seq": 997}),
                "not-json",
                json.dumps({"seq": 998}),
                json.dumps({"seq": 999}),
            ]
            audit_log.write_text("\n".join(rows) + "\n", encoding="utf-8")

            with patch.object(
                Path,
                "read_text",
                side_effect=AssertionError("whole-file read_text is forbidden"),
            ):
                events = read_recent_events(audit_log, limit=3)

            self.assertEqual([event["seq"] for event in events], [997, 998, 999])

    def test_read_recent_events_preserves_limit_floor_and_missing_file_fail_open(
        self,
    ) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            audit_log = root / "audit.jsonl"
            audit_log.write_text(
                json.dumps({"seq": 1}) + "\n" + json.dumps({"seq": 2}) + "\n",
                encoding="utf-8",
            )

            self.assertEqual(read_recent_events(audit_log, limit=0), [{"seq": 2}])
            self.assertEqual(read_recent_events(root / "missing.jsonl", limit=5), [])

    def test_audit_report_summarizes_truthful_and_legacy_events(self) -> None:
        events = [
            {
                "tool": "exec_argv",
                "ok": True,
                "command_success": True,
                "timed_out": False,
                "truncated": False,
                "model_text_bytes": 10,
                "structured_content_bytes": 20,
                "mcp_result_bytes": 30,
            },
            {
                "tool": "exec_argv",
                "ok": True,
                "command_success": False,
                "timed_out": False,
                "truncated": True,
                "model_text_bytes": 11,
                "structured_content_bytes": 21,
                "mcp_result_bytes": 31,
            },
            {
                "tool": "read_file",
                "ok": False,
                "command_success": None,
                "timed_out": False,
                "truncated": False,
            },
            {
                "tool": "exec_argv",
                "ok": True,
                "timed_out": True,
                "truncated": False,
            },
        ]

        report = cli._summarize_audit_events(events)

        self.assertEqual(report["events_considered"], 4)
        self.assertEqual(report["tool_counts"], {"exec_argv": 3, "read_file": 1})
        self.assertEqual(report["tool_envelope_failures"], 1)
        self.assertEqual(report["execution_successes"], 1)
        self.assertEqual(report["execution_failures"], 1)
        self.assertEqual(report["execution_outcomes_unknown"], 2)
        self.assertEqual(report["timeouts"], 1)
        self.assertEqual(report["truncated"], 1)
        self.assertEqual(report["result_size_known_events"], 2)
        self.assertEqual(report["result_size_unknown_events"], 2)
        self.assertEqual(report["model_text_bytes"], 21)
        self.assertEqual(report["structured_content_bytes"], 41)
        self.assertEqual(report["mcp_result_bytes"], 61)
        self.assertEqual(report["mcp_result_bytes_by_tool"], {"exec_argv": 61})

    def test_audit_report_cli_handles_empty_or_unavailable_source(self) -> None:
        with TemporaryDirectory() as tmp:
            out = io.StringIO()
            with (
                patch.dict(os.environ, {"DEVMCP_CONFIG_DIR": tmp}, clear=False),
                redirect_stdout(out),
            ):
                result = cli.main(["audit", "report", "--limit", "25"])

        self.assertEqual(result, 0)
        report = json.loads(out.getvalue())
        self.assertEqual(
            report,
            {
                "events_considered": 0,
                "execution_failures": 0,
                "execution_outcomes_unknown": 0,
                "execution_successes": 0,
                "mcp_result_bytes": 0,
                "mcp_result_bytes_by_tool": {},
                "model_text_bytes": 0,
                "result_size_known_events": 0,
                "result_size_unknown_events": 0,
                "structured_content_bytes": 0,
                "timeouts": 0,
                "tool_counts": {},
                "tool_envelope_failures": 0,
                "truncated": 0,
            },
        )

    def test_audit_records_execution_outcome_separately_from_tool_envelope(
        self,
    ) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, _head = init_repo(root)
            config = root / "config"
            with patch.dict(
                "os.environ", {"DEVMCP_CONFIG_DIR": str(config)}, clear=False
            ):
                runtime = StateManagedRuntime(
                    workspace=repo,
                    sandbox_backend="unsafe",
                    persist_project_selection=False,
                )
                try:
                    success = runtime.call_tool(
                        "exec_argv",
                        {
                            "argv": [sys.executable, "-c", "pass"],
                            "transaction_mode": "discard",
                            "yield_time_ms": 5_000,
                            "timeout_ms": 5_000,
                        },
                    )["structuredContent"]
                    failed = runtime.call_tool(
                        "exec_argv",
                        {
                            "argv": [
                                sys.executable,
                                "-c",
                                "import sys; sys.exit(7)",
                            ],
                            "transaction_mode": "discard",
                            "yield_time_ms": 5_000,
                            "timeout_ms": 5_000,
                        },
                    )["structuredContent"]
                finally:
                    runtime.close()

                events = [
                    event
                    for event in read_recent_events(limit=10)
                    if event.get("tool") == "exec_argv"
                ]
                self.assertEqual(len(events), 2, events)

                success_event, failed_event = events
                expected_keys = {
                    "timestamp",
                    "tool",
                    "ok",
                    "error_code",
                    "duration_ms",
                    "execution_mode",
                    "command_success",
                    "status",
                    "exit_code",
                    "timed_out",
                    "truncated",
                    "model_text_bytes",
                    "structured_content_bytes",
                    "mcp_result_bytes",
                }
                self.assertEqual(set(success_event), expected_keys)
                self.assertEqual(set(failed_event), expected_keys)

                self.assertTrue(success["ok"])
                self.assertTrue(success["command_success"])
                self.assertEqual(success["exit_code"], 0)
                self.assertTrue(success_event["ok"])
                self.assertTrue(success_event["command_success"])
                self.assertEqual(success_event["status"], "success")
                self.assertEqual(success_event["exit_code"], 0)
                self.assertFalse(success_event["timed_out"])
                self.assertFalse(success_event["truncated"])

                self.assertTrue(failed["ok"])
                self.assertFalse(failed["command_success"])
                self.assertEqual(failed["exit_code"], 7)
                self.assertTrue(failed_event["ok"])
                self.assertFalse(failed_event["command_success"])
                self.assertEqual(failed_event["status"], "failed")
                self.assertEqual(failed_event["exit_code"], 7)
                self.assertFalse(failed_event["timed_out"])
                self.assertFalse(failed_event["truncated"])

    def test_audit_keeps_structured_tool_failure_distinct_from_command_exit(
        self,
    ) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, _head = init_repo(root)
            config = root / "config"
            with patch.dict(
                "os.environ", {"DEVMCP_CONFIG_DIR": str(config)}, clear=False
            ):
                runtime = StateManagedRuntime(
                    workspace=repo,
                    sandbox_backend="unsafe",
                    persist_project_selection=False,
                )
                try:
                    result = runtime.call_tool("read_file", {"path": "missing.txt"})
                finally:
                    runtime.close()

                payload = result["structuredContent"]
                event = read_recent_events(limit=10)[-1]
                self.assertTrue(result["isError"], result)
                self.assertFalse(payload["ok"])
                self.assertEqual(payload["error"]["code"], "NOT_FOUND")
                self.assertEqual(event["tool"], "read_file")
                self.assertFalse(event["ok"])
                self.assertEqual(event["error_code"], "NOT_FOUND")
                self.assertIsNone(event["command_success"])
                self.assertIsNone(event["status"])
                self.assertIsNone(event["exit_code"])

    def test_audit_write_failure_remains_fail_open(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch.dict(
                "os.environ", {"DEVMCP_CONFIG_DIR": str(root / "config")}, clear=False
            ):
                with patch.object(Path, "open", side_effect=OSError("disk full")):
                    append_tool_event(
                        "exec_argv",
                        ok=True,
                        error_code=None,
                        duration_ms=1,
                        execution_mode="build",
                    )

    def test_audit_setup_failure_does_not_replace_tool_result(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, _head = init_repo(root)
            expected = "audit-fail-open\n"
            (repo / "payload.txt").write_text(expected, encoding="utf-8")
            runtime = StateManagedRuntime(
                workspace=repo,
                sandbox_backend="unsafe",
                persist_project_selection=False,
            )
            try:
                with patch(
                    "coding_tools_mcp.audit.ensure_dirs",
                    side_effect=OSError("audit setup unavailable"),
                ):
                    result = runtime.call_tool("read_file", {"path": "payload.txt"})
            finally:
                runtime.close()

            self.assertFalse(result["isError"], result)
            payload = result["structuredContent"]
            self.assertTrue(payload["ok"], payload)
            self.assertEqual(payload["content"], expected)
