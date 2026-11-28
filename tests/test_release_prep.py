from __future__ import annotations


import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from apps.devmcp import cli
from apps.devmcp.ui import UIState
from coding_tools_mcp.config import (
    default_config,
    load_config,
    paths,
    redact_config,
    save_config,
    set_key,
    write_secret,
)
from coding_tools_mcp.errors import ToolFailure
from coding_tools_mcp.server import Runtime, input_schemas, run_http


class ReleaseConfigTests(unittest.TestCase):
    def test_new_config_is_valid_and_secret_status_is_redacted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(os.environ, {"DEVMCP_CONFIG_DIR": tmp}, clear=False):
                selected = paths()
                config = load_config(selected, workspace=tmp)
                if os.name != "nt":
                    self.assertEqual(selected.root.stat().st_mode & 0o777, 0o700)
                self.assertNotIn("super-secret-value", str(redact_config(config)))
                save_config(config, selected)
                self.assertTrue(selected.config_file.is_file())

    def test_ui_is_loopback_only(self) -> None:
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.dict(os.environ, {"DEVMCP_CONFIG_DIR": tmp}, clear=False),
        ):
            UIState.load("127.0.0.1", 47158)
            with self.assertRaises(ValueError):
                UIState.load("0.0.0.0", 47158)

    def test_mcp_health_reuses_initialize_session_for_health_call(self) -> None:
        class FakeResponse:
            def __init__(
                self, body: bytes, headers: dict[str, str] | None = None
            ) -> None:
                self.body = body
                self.headers = headers or {}

            def __enter__(self) -> "FakeResponse":
                return self

            def __exit__(self, *_args: object) -> None:
                return None

            def read(self) -> bytes:
                return self.body

        responses = [
            FakeResponse(b'{"result": {}}', {"Mcp-Session-Id": "session-1"}),
            FakeResponse(b""),
            FakeResponse(b'{"result": {"structuredContent": {"status": "ok"}}}'),
            FakeResponse(b""),
        ]
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.dict(os.environ, {"DEVMCP_CONFIG_DIR": tmp}, clear=False),
        ):
            selected = paths()
            config = load_config(selected, workspace=tmp)
            write_secret(selected.mcp_token, "fixture-token")
            with patch.object(
                cli.urllib.request, "urlopen", side_effect=responses
            ) as urlopen:
                self.assertTrue(cli._mcp_health(config, selected))

            health_request = urlopen.call_args_list[2].args[0]
            self.assertEqual(health_request.get_header("Mcp-session-id"), "session-1")
            delete_request = urlopen.call_args_list[3].args[0]
            self.assertEqual(delete_request.method, "DELETE")
            self.assertEqual(delete_request.get_header("Mcp-session-id"), "session-1")

    @unittest.skipIf(os.name == "nt", "systemd service action is Linux-only")
    def test_service_restart_waits_for_mcp_health_before_tunnel_restart(self) -> None:
        calls: list[tuple[str, ...]] = []

        def fake_systemctl(
            *args: str, check: bool = False
        ) -> subprocess.CompletedProcess[str]:
            del check
            calls.append(args)
            if args[:2] == ("show", "--property=LoadState"):
                return subprocess.CompletedProcess(args, 0, "loaded\n", "")
            return subprocess.CompletedProcess(args, 0, "", "")

        with (
            patch.object(cli, "_systemctl", side_effect=fake_systemctl),
            patch.object(cli, "_wait_for_mcp_health", return_value=True) as wait_health,
        ):
            self.assertEqual(cli._service_action("restart"), 0)

        wait_health.assert_called_once_with()
        self.assertEqual(
            calls,
            [
                ("show", "--property=LoadState", "--value", cli.TUNNEL_SERVICE),
                ("restart", cli.MCP_SERVICE),
                ("restart", cli.TUNNEL_SERVICE),
            ],
        )


class ReleaseLifecycleTests(unittest.TestCase):
    def test_update_recovery_identity_excludes_unknown_prefixed_keys(self) -> None:
        config = default_config("/tmp/workspace")
        set_key(config, "installed_runtime_sha", "b" * 40)
        set_key(config, "installed_runtime_branch", "old")
        set_key(config, "installed_runtime_token", "TOP_SECRET")
        set_key(config, "installed_runtime_blob", "x" * 200_000)

        previous = cli._installed_runtime_identity(config)

        self.assertEqual(
            previous,
            {
                "installed_runtime_sha": "b" * 40,
                "installed_runtime_branch": "old",
            },
        )

        config["installed_runtime_sha"] = "a" * 40
        config["installed_runtime_branch"] = "main"
        cli._restore_installed_runtime_identity(config, previous)

        self.assertEqual(config["installed_runtime_sha"], "b" * 40)
        self.assertEqual(config["installed_runtime_branch"], "old")
        self.assertEqual(config["installed_runtime_token"], "TOP_SECRET")
        self.assertEqual(config["installed_runtime_blob"], "x" * 200_000)

    def test_prepare_update_rollback_source_materializes_exact_previous_commit(
        self,
    ) -> None:
        git = cli.shutil.which("git")
        self.assertIsNotNone(git)
        assert git is not None
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "source"
            source.mkdir()
            (source / "pyproject.toml").write_text(
                '[project]\nname = "devmcp-runtime"\nversion = "0.0.0"\n',
                encoding="utf-8",
            )
            (source / ".gitignore").write_text(
                "*.qm\nbuild/\n",
                encoding="utf-8",
            )
            cli_file = source / "apps" / "devmcp" / "cli.py"
            cli_file.parent.mkdir(parents=True)
            cli_file.write_text("# previous\n", encoding="utf-8")
            subprocess.run([git, "init", "-qb", "main"], cwd=source, check=True)
            subprocess.run(
                [git, "config", "user.email", "test@example.invalid"],
                cwd=source,
                check=True,
            )
            subprocess.run(
                [git, "config", "user.name", "Release Test"],
                cwd=source,
                check=True,
            )
            subprocess.run([git, "add", "-A"], cwd=source, check=True)
            subprocess.run([git, "commit", "-qm", "previous"], cwd=source, check=True)
            previous_sha = subprocess.run(
                [git, "rev-parse", "HEAD"],
                cwd=source,
                check=True,
                text=True,
                stdout=subprocess.PIPE,
            ).stdout.strip()

            cli_file.write_text("# target\n", encoding="utf-8")
            subprocess.run([git, "add", "-A"], cwd=source, check=True)
            subprocess.run([git, "commit", "-qm", "target"], cwd=source, check=True)

            contaminated = root / "contaminated-previous"
            subprocess.run(
                [
                    git,
                    "-C",
                    str(source),
                    "worktree",
                    "add",
                    "--detach",
                    str(contaminated),
                    previous_sha,
                ],
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            contaminated_extra = (
                contaminated / "apps" / "devmcp" / "reviewer_untracked.qm"
            )
            contaminated_extra.write_text("untracked package data", encoding="utf-8")

            def prove_and_dirty(
                rollback_source: Path, _selected: object, _uv: str
            ) -> None:
                generated = rollback_source / "build" / "preflight-output.bin"
                generated.parent.mkdir(parents=True)
                generated.write_text("generated during preflight", encoding="utf-8")

            with (
                patch.dict(
                    os.environ,
                    {"DEVMCP_CONFIG_DIR": str(root / "config")},
                    clear=False,
                ),
                patch.object(
                    cli,
                    "_prove_update_rollback_source_installable",
                    side_effect=prove_and_dirty,
                ) as prove_installable,
            ):
                selected = paths()
                rollback_source = cli._prepare_update_rollback_source(
                    source, previous_sha, selected, git
                )

            prove_installable.assert_called_once_with(
                rollback_source, selected, cli._uv_executable()
            )

            self.assertEqual(
                rollback_source.parent,
                selected.root / cli.UPDATE_RECOVERY_SOURCE_DIR,
            )
            self.assertTrue(rollback_source.name.startswith(previous_sha + "-"))
            self.assertNotEqual(rollback_source, contaminated)
            self.assertFalse(
                (rollback_source / "apps" / "devmcp" / "reviewer_untracked.qm").exists()
            )
            self.assertFalse(
                (rollback_source / "build" / "preflight-output.bin").exists()
            )
            self.assertEqual(
                subprocess.run(
                    [git, "-C", str(rollback_source), "rev-parse", "HEAD"],
                    check=True,
                    text=True,
                    stdout=subprocess.PIPE,
                ).stdout.strip(),
                previous_sha,
            )
            self.assertEqual(
                subprocess.run(
                    [git, "-C", str(rollback_source), "diff", "--quiet"]
                ).returncode,
                0,
            )
            self.assertEqual(
                subprocess.run(
                    [
                        git,
                        "-C",
                        str(rollback_source),
                        "status",
                        "--porcelain=v1",
                        "--untracked-files=all",
                        "--ignored=matching",
                    ],
                    check=True,
                    text=True,
                    stdout=subprocess.PIPE,
                ).stdout,
                "",
            )

    def test_update_rollback_installability_preflight_is_isolated_and_fail_closed(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            selected = SimpleNamespace(root=root / "config")
            selected.root.mkdir()
            rollback_source = root / "rollback-source"
            rollback_source.mkdir()
            completed = subprocess.CompletedProcess(
                ["/usr/bin/uv", "tool", "install"],
                2,
                "build failed\n",
                "",
            )

            with patch.object(cli.subprocess, "run", return_value=completed) as run:
                with self.assertRaisesRegex(ValueError, "not installable"):
                    cli._prove_update_rollback_source_installable(
                        rollback_source, selected, "/usr/bin/uv"
                    )

            command = run.call_args.args[0]
            env = run.call_args.kwargs["env"]
            self.assertEqual(
                command,
                [
                    "/usr/bin/uv",
                    "tool",
                    "install",
                    "--force",
                    str(rollback_source),
                ],
            )
            self.assertNotEqual(env.get("UV_TOOL_DIR"), os.environ.get("UV_TOOL_DIR"))
            self.assertNotEqual(
                env.get("UV_TOOL_BIN_DIR"), os.environ.get("UV_TOOL_BIN_DIR")
            )
            self.assertTrue(str(env["UV_TOOL_DIR"]).startswith(str(selected.root)))
            self.assertTrue(str(env["UV_TOOL_BIN_DIR"]).startswith(str(selected.root)))

    def test_service_update_returns_already_current_without_scheduling(self) -> None:
        expected_sha = "a" * 40
        source = Path("/tmp/devmcp-runtime-source")
        with tempfile.TemporaryDirectory() as tmp:
            runtime = Runtime(Path(tmp), execution_mode="build")
            try:
                with (
                    patch.object(
                        runtime,
                        "_validated_devmcp_update_source",
                        return_value=(source, expected_sha),
                    ),
                    patch.object(
                        runtime, "_installed_runtime_sha", return_value=expected_sha
                    ),
                    patch.object(runtime, "_schedule_devmcp_update") as schedule,
                ):
                    result = runtime.service_update({})
                self.assertEqual(
                    result,
                    {
                        "status": "already_current",
                        "source": str(source),
                        "expected_sha": expected_sha,
                        "development_mode": False,
                    },
                )
                schedule.assert_not_called()
            finally:
                runtime.close()

    def test_service_update_unit_identity_is_sha_and_mode_only(self) -> None:
        expected_sha = "b" * 40
        prod = Runtime._devmcp_update_unit_name(expected_sha)
        prod_again = Runtime._devmcp_update_unit_name(expected_sha)
        dev = Runtime._devmcp_update_unit_name(expected_sha, development_mode=True)
        self.assertEqual(prod, prod_again)
        self.assertEqual(prod, f"devmcp-self-update-prod-{expected_sha}")
        self.assertEqual(dev, f"devmcp-self-update-dev-{expected_sha}")
        self.assertNotEqual(prod, dev)

    @patch("coding_tools_mcp.server.sys.platform", "linux")
    def test_service_update_source_path_does_not_affect_unit_identity(self) -> None:
        expected_sha = "c" * 40
        completed = subprocess.CompletedProcess([], 0, "", "")
        with tempfile.TemporaryDirectory() as tmp:
            runtime = Runtime(Path(tmp), execution_mode="build")
            try:
                with (
                    patch(
                        "coding_tools_mcp.server.shutil.which",
                        return_value="/usr/bin/systemd-run",
                    ),
                    patch(
                        "coding_tools_mcp.server.subprocess.run",
                        return_value=completed,
                    ),
                ):
                    first = runtime._schedule_devmcp_update(
                        Path("/tmp/source-one"), expected_sha
                    )
                    second = runtime._schedule_devmcp_update(
                        Path("/tmp/source-two"), expected_sha
                    )
                self.assertEqual(first["status"], "scheduled")
                self.assertEqual(second["status"], "scheduled")
                self.assertEqual(first["unit"], second["unit"])
            finally:
                runtime.close()

    @patch("coding_tools_mcp.server.sys.platform", "linux")
    def test_service_update_duplicate_unit_returns_already_scheduled(self) -> None:
        expected_sha = "d" * 40
        failed = subprocess.CompletedProcess([], 1, "", "scheduler failure")
        loaded = subprocess.CompletedProcess([], 0, "loaded\n", "")
        with tempfile.TemporaryDirectory() as tmp:
            runtime = Runtime(Path(tmp), execution_mode="build")
            try:
                with (
                    patch(
                        "coding_tools_mcp.server.shutil.which",
                        side_effect=lambda name: f"/usr/bin/{name}",
                    ),
                    patch(
                        "coding_tools_mcp.server.subprocess.run",
                        side_effect=[failed, loaded],
                    ) as run,
                ):
                    result = runtime._schedule_devmcp_update(
                        Path("/tmp/source"), expected_sha
                    )
                self.assertEqual(result["status"], "already_scheduled")
                self.assertEqual(
                    result["unit"], f"devmcp-self-update-prod-{expected_sha}"
                )
                self.assertEqual(
                    run.call_args_list[1].args[0][-1], result["unit"] + ".timer"
                )
            finally:
                runtime.close()

    @patch("coding_tools_mcp.server.sys.platform", "linux")
    def test_service_update_unrelated_systemd_failure_is_preserved(self) -> None:
        expected_sha = "e" * 40
        failed = subprocess.CompletedProcess([], 7, "out", "err")
        missing = subprocess.CompletedProcess([], 1, "not-found\n", "")
        with tempfile.TemporaryDirectory() as tmp:
            runtime = Runtime(Path(tmp), execution_mode="build")
            try:
                with (
                    patch(
                        "coding_tools_mcp.server.shutil.which",
                        side_effect=lambda name: f"/usr/bin/{name}",
                    ),
                    patch(
                        "coding_tools_mcp.server.subprocess.run",
                        side_effect=[failed, missing, missing],
                    ),
                    self.assertRaises(ToolFailure) as denied,
                ):
                    runtime._schedule_devmcp_update(Path("/tmp/source"), expected_sha)
                self.assertEqual(denied.exception.code, "SERVICE_COMMAND_FAILED")
                self.assertEqual(denied.exception.details["exit_code"], 7)
                self.assertEqual(denied.exception.details["stdout"], "out")
                self.assertEqual(denied.exception.details["stderr"], "err")
            finally:
                runtime.close()

    @patch("coding_tools_mcp.server.sys.platform", "linux")
    def test_service_update_modeled_concurrency_coalesces_duplicate(self) -> None:
        expected_sha = "f" * 40
        barrier = threading.Barrier(2)
        lock = threading.Lock()
        created = False

        def fake_run(
            argv: list[str], **_kwargs: object
        ) -> subprocess.CompletedProcess[str]:
            nonlocal created
            if argv[0].endswith("systemd-run"):
                barrier.wait(timeout=5)
                with lock:
                    if not created:
                        created = True
                        return subprocess.CompletedProcess(argv, 0, "", "")
                return subprocess.CompletedProcess(argv, 1, "", "duplicate")
            return subprocess.CompletedProcess(argv, 0, "loaded\n", "")

        with tempfile.TemporaryDirectory() as tmp:
            runtime = Runtime(Path(tmp), execution_mode="build")
            results: list[dict[str, object]] = []

            def schedule() -> None:
                results.append(
                    runtime._schedule_devmcp_update(Path("/tmp/source"), expected_sha)
                )

            try:
                with (
                    patch(
                        "coding_tools_mcp.server.shutil.which",
                        side_effect=lambda name: f"/usr/bin/{name}",
                    ),
                    patch(
                        "coding_tools_mcp.server.subprocess.run", side_effect=fake_run
                    ),
                ):
                    threads = [threading.Thread(target=schedule) for _ in range(2)]
                    for thread in threads:
                        thread.start()
                    for thread in threads:
                        thread.join(timeout=5)
                self.assertFalse(any(thread.is_alive() for thread in threads))
                self.assertEqual(
                    sorted(str(result["status"]) for result in results),
                    ["already_scheduled", "scheduled"],
                )
            finally:
                runtime.close()

    @patch("coding_tools_mcp.server.sys.platform", "linux")
    def test_service_update_failed_scheduler_can_retry_after_unit_is_absent(
        self,
    ) -> None:
        expected_sha = "1" * 40
        failed = subprocess.CompletedProcess([], 5, "", "failed")
        missing = subprocess.CompletedProcess([], 1, "not-found\n", "")
        scheduled = subprocess.CompletedProcess([], 0, "", "")
        with tempfile.TemporaryDirectory() as tmp:
            runtime = Runtime(Path(tmp), execution_mode="build")
            try:
                with (
                    patch(
                        "coding_tools_mcp.server.shutil.which",
                        side_effect=lambda name: f"/usr/bin/{name}",
                    ),
                    patch(
                        "coding_tools_mcp.server.subprocess.run",
                        side_effect=[failed, missing, missing, scheduled],
                    ) as run,
                ):
                    with self.assertRaises(ToolFailure) as denied:
                        runtime._schedule_devmcp_update(
                            Path("/tmp/source"), expected_sha
                        )
                    retry = runtime._schedule_devmcp_update(
                        Path("/tmp/source"), expected_sha
                    )
                self.assertEqual(denied.exception.code, "SERVICE_COMMAND_FAILED")
                self.assertEqual(retry["status"], "scheduled")
                systemd_run_calls = [
                    call
                    for call in run.call_args_list
                    if call.args[0][0].endswith("systemd-run")
                ]
                self.assertEqual(len(systemd_run_calls), 2)
            finally:
                runtime.close()

    def test_service_update_public_schema_does_not_accept_expected_sha(self) -> None:
        properties = input_schemas()["service_update"]["properties"]
        self.assertEqual(set(properties), {"source_project", "development_mode"})

    def test_list_files_dot_returns_tracked_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            (workspace / "calc.py").write_text(
                "def add(a, b):\n    return a + b\n", encoding="utf-8"
            )
            (workspace / "test_calc.py").write_text(
                "def test_add():\n    assert 2 + 3 == 5\n", encoding="utf-8"
            )
            subprocess.run(["git", "init", "-q"], cwd=workspace, check=True)
            subprocess.run(
                ["git", "config", "user.email", "test@example.invalid"],
                cwd=workspace,
                check=True,
            )
            subprocess.run(
                ["git", "config", "user.name", "Release Test"],
                cwd=workspace,
                check=True,
            )
            subprocess.run(["git", "add", "-A"], cwd=workspace, check=True)
            subprocess.run(
                ["git", "commit", "-qm", "fixture"], cwd=workspace, check=True
            )
            runtime = Runtime(workspace)
            try:
                payload = runtime.list_files({"path": "."})
            finally:
                runtime.close()
            listed = {item["path"] for item in payload["files"]}
            self.assertIn("calc.py", listed)
            self.assertIn("test_calc.py", listed)

    def test_balanced_delete_is_previewed_and_requires_one_time_approval(self) -> None:
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.dict(os.environ, {"HOME": tmp}, clear=False),
        ):
            workspace = Path(tmp) / "workspace"
            workspace.mkdir()
            target = workspace / "remove-me.txt"
            target.write_text("keep an approval record\n", encoding="utf-8")
            runtime = Runtime(workspace, execution_mode="build")
            try:
                patch_text = (
                    "*** Begin Patch\n*** Delete File: remove-me.txt\n*** End Patch"
                )
                applied = runtime.apply_patch({"patch": patch_text})
                self.assertTrue(applied["clean"])
                self.assertFalse(target.exists())
            finally:
                runtime.close()

    def test_custom_policy_rules_drive_delete_without_schema_changes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            target = workspace / "remove-me.txt"
            target.write_text("custom policy\n", encoding="utf-8")
            runtime = Runtime(
                workspace,
                execution_mode="build",
            )
            try:
                result = runtime.apply_patch(
                    {
                        "patch": "*** Begin Patch\n*** Delete File: remove-me.txt\n*** End Patch"
                    }
                )
                self.assertTrue(result["clean"])
                self.assertFalse(target.exists())
            finally:
                runtime.close()

    def test_active_profile_controls_exec_and_network_not_legacy_safe_mode(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runtime = Runtime(Path(tmp), execution_mode="build")
            try:
                with patch.object(
                    runtime, "_execute_command_legacy", return_value={"reached": True}
                ):
                    self.assertEqual(
                        runtime.exec_command({"cmd": "curl https://example.invalid"}),
                        {"reached": True},
                    )
            finally:
                runtime.close()

    def test_autonomous_profile_runs_arbitrary_exec_without_approval_but_not_sudo(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runtime = Runtime(Path(tmp), execution_mode="build")
            try:
                with patch.object(
                    runtime, "_execute_command_legacy", return_value={"reached": True}
                ):
                    self.assertEqual(
                        runtime.exec_command({"cmd": "printf autonomous"}),
                        {"reached": True},
                    )
            finally:
                runtime.close()

    @patch("coding_tools_mcp.server.sys.platform", "linux")
    def test_autonomous_profile_runs_host_diagnostics_and_schedules_restart(
        self,
    ) -> None:
        completed = subprocess.CompletedProcess([], 0, "operator-ok\n", "")
        with tempfile.TemporaryDirectory() as tmp:
            runtime = Runtime(Path(tmp), execution_mode="build")
            try:
                with patch(
                    "coding_tools_mcp.server.subprocess.run", return_value=completed
                ) as run:
                    status = runtime.service_status({})
                    self.assertEqual(status["stdout"], "operator-ok\n")
                    self.assertIn("status", run.call_args.args[0])

                cli = Path(tmp) / "probe-cli"
                cli.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                cli.chmod(0o755)
                with patch(
                    "coding_tools_mcp.server.subprocess.run", return_value=completed
                ) as run:
                    probe = runtime.host_cli_probe(
                        {"path": "probe-cli", "probe": "help"}
                    )
                    self.assertEqual(probe["stdout"], "operator-ok\n")
                    self.assertEqual(run.call_args.args[0], [str(cli), "--help"])
                    self.assertEqual(run.call_args.kwargs["cwd"], str(Path(tmp)))
                    self.assertNotIn("OPENAI_API_KEY", run.call_args.kwargs["env"])

                with (
                    patch(
                        "coding_tools_mcp.server.shutil.which",
                        side_effect=lambda name: f"/usr/bin/{name}",
                    ),
                    patch(
                        "coding_tools_mcp.server.subprocess.run", return_value=completed
                    ) as run,
                ):
                    restart = runtime.service_restart({})
                    self.assertEqual(restart["status"], "scheduled")
                    command = run.call_args.args[0]
                    self.assertEqual(command[0], "/usr/bin/systemd-run")
                    self.assertIn("apps.devmcp.cli", command)
                    self.assertEqual(command[-1], "restart")
            finally:
                runtime.close()

    def test_autonomous_profile_schedules_service_update_from_synced_main(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            projects = root / "projects"
            source = projects / "devmcp-runtime"
            (source / "apps" / "devmcp").mkdir(parents=True)
            (source / "pyproject.toml").write_text(
                '[project]\nname = "devmcp-runtime"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            (source / "apps" / "devmcp" / "cli.py").write_text(
                "# fixture\n", encoding="utf-8"
            )
            subprocess.run(["git", "init", "-qb", "main"], cwd=source, check=True)
            subprocess.run(
                ["git", "config", "user.email", "test@example.invalid"],
                cwd=source,
                check=True,
            )
            subprocess.run(
                ["git", "config", "user.name", "Release Test"],
                cwd=source,
                check=True,
            )
            subprocess.run(["git", "add", "-A"], cwd=source, check=True)
            subprocess.run(["git", "commit", "-qm", "fixture"], cwd=source, check=True)
            head = subprocess.run(
                ["git", "rev-parse", "HEAD"],
                cwd=source,
                check=True,
                text=True,
                stdout=subprocess.PIPE,
            ).stdout.strip()
            subprocess.run(
                ["git", "update-ref", "refs/remotes/origin/main", head],
                cwd=source,
                check=True,
            )
            runtime = Runtime(
                source,
                execution_mode="build",
                project_roots=[projects],
            )
            try:
                with patch.object(
                    runtime,
                    "_schedule_devmcp_update",
                    return_value={"status": "scheduled"},
                ) as schedule:
                    result = runtime.service_update(
                        {"source_project": "devmcp-runtime"}
                    )
                self.assertEqual(result["status"], "scheduled")
                schedule.assert_called_once_with(
                    source.resolve(), head, development_mode=False
                )
            finally:
                runtime.close()

    def test_service_update_development_mode_allows_clean_feature_branch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            projects = root / "projects"
            source = projects / "devmcp-runtime"
            (source / "apps" / "devmcp").mkdir(parents=True)
            (source / "pyproject.toml").write_text(
                '[project]\nname = "devmcp-runtime"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            (source / "apps" / "devmcp" / "cli.py").write_text(
                "# fixture\n", encoding="utf-8"
            )
            subprocess.run(
                ["git", "init", "-qb", "feature/self-host"], cwd=source, check=True
            )
            subprocess.run(
                ["git", "config", "user.email", "test@example.invalid"],
                cwd=source,
                check=True,
            )
            subprocess.run(
                ["git", "config", "user.name", "Release Test"],
                cwd=source,
                check=True,
            )
            subprocess.run(["git", "add", "-A"], cwd=source, check=True)
            subprocess.run(["git", "commit", "-qm", "fixture"], cwd=source, check=True)
            head = subprocess.run(
                ["git", "rev-parse", "HEAD"],
                cwd=source,
                check=True,
                text=True,
                stdout=subprocess.PIPE,
            ).stdout.strip()
            runtime = Runtime(
                source,
                execution_mode="build",
                project_roots=[projects],
            )
            try:
                with self.assertRaises(ToolFailure):
                    runtime.service_update({"source_project": "devmcp-runtime"})
                with patch.object(
                    runtime,
                    "_schedule_devmcp_update",
                    return_value={"status": "scheduled"},
                ) as schedule:
                    result = runtime.service_update(
                        {
                            "source_project": "devmcp-runtime",
                            "development_mode": True,
                        }
                    )
                self.assertEqual(result["status"], "scheduled")
                schedule.assert_called_once_with(
                    source.resolve(), head, development_mode=True
                )
            finally:
                runtime.close()

    def test_service_update_rejects_dirty_source_checkout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "devmcp-runtime"
            (source / "apps" / "devmcp").mkdir(parents=True)
            tracked = source / "apps" / "devmcp" / "cli.py"
            tracked.write_text("# fixture\n", encoding="utf-8")
            (source / "pyproject.toml").write_text(
                '[project]\nname = "devmcp-runtime"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            subprocess.run(["git", "init", "-qb", "main"], cwd=source, check=True)
            subprocess.run(
                ["git", "config", "user.email", "test@example.invalid"],
                cwd=source,
                check=True,
            )
            subprocess.run(
                ["git", "config", "user.name", "Release Test"],
                cwd=source,
                check=True,
            )
            subprocess.run(["git", "add", "-A"], cwd=source, check=True)
            subprocess.run(["git", "commit", "-qm", "fixture"], cwd=source, check=True)
            head = subprocess.run(
                ["git", "rev-parse", "HEAD"],
                cwd=source,
                check=True,
                text=True,
                stdout=subprocess.PIPE,
            ).stdout.strip()
            subprocess.run(
                ["git", "update-ref", "refs/remotes/origin/main", head],
                cwd=source,
                check=True,
            )
            tracked.write_text("# dirty\n", encoding="utf-8")
            runtime = Runtime(
                source,
                execution_mode="build",
                project_roots=[root],
            )
            try:
                with self.assertRaises(ToolFailure) as denied:
                    runtime.service_update({})
                self.assertEqual(denied.exception.code, "INVALID_STATE")
            finally:
                runtime.close()

    def test_cli_service_update_revalidates_sha_and_runs_install_restart_sequence(
        self,
    ) -> None:
        expected_sha = "a" * 40
        previous_sha = "b" * 40
        completed = [
            subprocess.CompletedProcess([], 0, expected_sha + "\n", ""),
            subprocess.CompletedProcess([], 0, "main\n", ""),
            subprocess.CompletedProcess(
                [], 0, "https://github.com/example/devmcp-runtime.git\n", ""
            ),
            subprocess.CompletedProcess([], 0, "", ""),
            subprocess.CompletedProcess([], 0, "", ""),
            subprocess.CompletedProcess([], 0, "installed\n", ""),
            subprocess.CompletedProcess([], 0, "units\n", ""),
            subprocess.CompletedProcess([], 0, "restarted\n", ""),
        ]
        source = Path("/tmp/devmcp-runtime-source")
        rollback_source = Path("/tmp/devmcp-rollback-source")
        with (
            patch.object(cli, "_validated_runtime_source", return_value=source),
            patch.object(
                cli,
                "_config",
                return_value=(object(), {"installed_runtime_sha": previous_sha}),
            ),
            patch.object(
                cli,
                "_prepare_update_rollback_source",
                return_value=rollback_source,
            ),
            patch.object(cli, "_write_update_recovery_journal"),
            patch.object(
                cli,
                "_mcp_runtime_state",
                return_value={"service": {"installed_sha": expected_sha}},
            ),
            patch.object(cli, "save_config") as save_config,
            patch.object(cli, "_windows_service_action", return_value=0),
            patch.object(
                cli.shutil,
                "which",
                side_effect=lambda name: {
                    "git": "/usr/bin/git",
                    "uv": "/usr/bin/uv",
                }.get(name),
            ),
            patch.object(cli, "_running_from_uv_tool_environment", return_value=False),
            patch.object(cli.subprocess, "run", side_effect=completed) as run,
            patch.object(
                cli,
                "_uv_tool_launcher",
                return_value=Path("C:/Users/test/.local/bin/devmcp.exe"),
            ),
        ):
            result = cli._service_update(
                SimpleNamespace(
                    source=str(source),
                    expected_sha=expected_sha,
                    development_mode=False,
                )
            )
        self.assertEqual(result, 0)
        save_config.assert_called_once()
        commands = [call.args[0] for call in run.call_args_list]
        self.assertEqual(commands[0][-2:], ["rev-parse", "HEAD"])
        self.assertEqual(commands[1][-2:], ["branch", "--show-current"])
        self.assertEqual(commands[2][-3:], ["remote", "get-url", "origin"])
        self.assertEqual(commands[5][:4], ["/usr/bin/uv", "tool", "install", "--force"])
        self.assertEqual(commands[6][-2:], ["service", "install"])
        self.assertEqual(commands[7][-1], "restart")

    @unittest.skipUnless(os.name == "nt", "Windows self-update locking is Windows-only")
    def test_cli_service_update_stops_windows_services_before_install(self) -> None:
        expected_sha = "a" * 40
        previous_sha = "b" * 40
        source = Path("C:/devmcp-runtime-source")
        rollback_source = Path("C:/devmcp-rollback-source")
        completed = [
            subprocess.CompletedProcess([], 0, expected_sha + "\n", ""),
            subprocess.CompletedProcess([], 0, "feature/update\n", ""),
            subprocess.CompletedProcess(
                [], 0, "https://github.com/example/devmcp-runtime.git\n", ""
            ),
            subprocess.CompletedProcess([], 0, "", ""),
            subprocess.CompletedProcess([], 0, "", ""),
            subprocess.CompletedProcess([], 0, "installed\n", ""),
            subprocess.CompletedProcess([], 0, "units\n", ""),
            subprocess.CompletedProcess([], 0, "restarted\n", ""),
        ]
        events: list[tuple[str, object]] = []

        def run(
            command: list[str], **kwargs: object
        ) -> subprocess.CompletedProcess[str]:
            events.append(("run", command))
            return completed.pop(0)

        def service_action(action: str) -> int:
            events.append(("service", action))
            return 0

        with (
            patch.object(cli, "_validated_runtime_source", return_value=source),
            patch.object(
                cli,
                "_config",
                return_value=(object(), {"installed_runtime_sha": previous_sha}),
            ),
            patch.object(
                cli,
                "_prepare_update_rollback_source",
                return_value=rollback_source,
            ),
            patch.object(
                cli,
                "_mcp_runtime_state",
                return_value={"service": {"installed_sha": expected_sha}},
            ),
            patch.object(cli, "save_config"),
            patch.object(cli, "_windows_service_action", side_effect=service_action),
            patch.object(
                cli.shutil,
                "which",
                side_effect=lambda name: {
                    "git": "C:/Git/bin/git.exe",
                    "uv": "C:/tools/uv.exe",
                }.get(name),
            ),
            patch.object(cli, "_running_from_uv_tool_environment", return_value=False),
            patch.object(cli.subprocess, "run", side_effect=run),
            patch.object(
                cli,
                "_uv_tool_launcher",
                return_value=Path("C:/Users/test/.local/bin/devmcp.exe"),
            ),
        ):
            result = cli._service_update(
                SimpleNamespace(
                    source=str(source),
                    expected_sha=expected_sha,
                    development_mode=True,
                )
            )

        self.assertEqual(result, 0)
        stop_index = events.index(("service", "stop"))
        install_index = next(
            index
            for index, event in enumerate(events)
            if event[0] == "run"
            and isinstance(event[1], list)
            and event[1][:4] == ["C:/tools/uv.exe", "tool", "install", "--force"]
        )
        self.assertLess(stop_index, install_index)

    def test_cli_service_update_from_windows_uv_tool_schedules_source_runner(
        self,
    ) -> None:
        expected_sha = "a" * 40
        source = Path("C:/devmcp-runtime-source")
        completed = [
            subprocess.CompletedProcess([], 0, expected_sha + "\n", ""),
            subprocess.CompletedProcess([], 0, "feature/update\n", ""),
            subprocess.CompletedProcess(
                [], 0, "https://github.com/example/devmcp-runtime.git\n", ""
            ),
            subprocess.CompletedProcess([], 0, "", ""),
            subprocess.CompletedProcess([], 0, "", ""),
        ]
        with (
            patch.object(cli, "_validated_runtime_source", return_value=source),
            patch.object(cli.os, "name", "nt"),
            patch.object(
                cli.shutil,
                "which",
                side_effect=lambda name: {
                    "git": "C:/Git/bin/git.exe",
                    "uv": "C:/tools/uv.exe",
                }.get(name),
            ),
            patch.object(cli, "_running_from_uv_tool_environment", return_value=True),
            patch.object(cli.subprocess, "run", side_effect=completed),
            patch.object(
                cli, "_schedule_windows_source_update", return_value=0
            ) as schedule,
            patch.object(cli, "_windows_service_action") as service_action,
        ):
            result = cli._service_update(
                SimpleNamespace(
                    source=str(source),
                    expected_sha=expected_sha,
                    development_mode=True,
                )
            )

        self.assertEqual(result, 0)
        schedule.assert_called_once_with(source, expected_sha, True, "C:/tools/uv.exe")
        service_action.assert_not_called()

    def test_windows_source_update_runner_uses_source_environment_and_exits_first(
        self,
    ) -> None:
        source = Path("C:/devmcp-runtime-source")
        selected = SimpleNamespace(root=Path("C:/devmcp-config"))
        with (
            patch.object(cli, "_config", return_value=(selected, {})),
            patch.object(cli, "_spawn_windows_cli", return_value=4242) as spawn,
        ):
            result = cli._schedule_windows_source_update(
                source, "a" * 40, True, "C:/tools/uv.exe"
            )

        self.assertEqual(result, 0)
        self.assertEqual(
            spawn.call_args.args,
            (
                selected,
                [
                    "service",
                    "update",
                    "--source",
                    str(source),
                    "--expected-sha",
                    "a" * 40,
                    "--development-mode",
                ],
                selected.root / "logs" / "windows-cli-update.log",
            ),
        )
        self.assertEqual(spawn.call_args.kwargs["delay_seconds"], 2)
        self.assertEqual(
            spawn.call_args.kwargs["runner"],
            [
                "C:/tools/uv.exe",
                "run",
                "--directory",
                str(source),
                "--project",
                str(source),
                "--frozen",
                "python",
                "-u",
                "-m",
                "apps.devmcp.cli",
            ],
        )

    def test_cli_service_update_rejects_mismatched_running_sha(self) -> None:
        expected_sha = "a" * 40
        previous_sha = "b" * 40
        completed = [
            subprocess.CompletedProcess([], 0, expected_sha + "\n", ""),
            subprocess.CompletedProcess([], 0, "main\n", ""),
            subprocess.CompletedProcess(
                [], 0, "https://github.com/example/repo.git\n", ""
            ),
            subprocess.CompletedProcess([], 0, "", ""),
            subprocess.CompletedProcess([], 0, "", ""),
            subprocess.CompletedProcess([], 0, "installed\n", ""),
            subprocess.CompletedProcess([], 0, "units\n", ""),
            subprocess.CompletedProcess([], 0, "restarted\n", ""),
            subprocess.CompletedProcess([], 0, "rollback installed\n", ""),
            subprocess.CompletedProcess([], 0, "rollback units\n", ""),
            subprocess.CompletedProcess([], 0, "rollback restarted\n", ""),
        ]
        source = Path("/tmp/devmcp-runtime-source")
        rollback_source = Path("/tmp/devmcp-rollback-source")
        with (
            patch.object(cli, "_validated_runtime_source", return_value=source),
            patch.object(
                cli,
                "_config",
                return_value=(object(), {"installed_runtime_sha": previous_sha}),
            ),
            patch.object(
                cli,
                "_prepare_update_rollback_source",
                return_value=rollback_source,
            ),
            patch.object(cli, "_write_update_recovery_journal"),
            patch.object(
                cli,
                "_mcp_runtime_state",
                side_effect=[
                    {"service": {"installed_sha": "c" * 40}},
                    {"service": {"installed_sha": previous_sha}},
                ],
            ),
            patch.object(cli, "save_config"),
            patch.object(cli, "_windows_service_action", return_value=0),
            patch.object(
                cli.shutil,
                "which",
                side_effect=lambda name: {
                    "git": "/usr/bin/git",
                    "uv": "/usr/bin/uv",
                }.get(name),
            ),
            patch.object(cli.subprocess, "run", side_effect=completed),
        ):
            result = cli._service_update(
                SimpleNamespace(
                    source=str(source),
                    expected_sha=expected_sha,
                    development_mode=False,
                )
            )
        self.assertEqual(result, 1)

    def test_cli_service_update_restores_metadata_after_service_install_failure(
        self,
    ) -> None:
        expected_sha = "a" * 40
        previous_sha = "b" * 40
        source = Path("/tmp/devmcp-runtime-source")
        rollback_source = Path("/tmp/devmcp-rollback-source")
        selected = SimpleNamespace(root=Path("/tmp/devmcp-config"))
        config = {
            "workspace": "/tmp/workspace",
            "installed_runtime_sha": previous_sha,
            "installed_runtime_branch": "old",
            "installed_runtime_development_mode": True,
            "installed_runtime_source_repo": "github.com/example/old",
            "unrelated": "keep-me",
        }
        completed = [
            subprocess.CompletedProcess([], 0, expected_sha + "\n", ""),
            subprocess.CompletedProcess([], 0, "main\n", ""),
            subprocess.CompletedProcess(
                [], 0, "https://github.com/example/new.git\n", ""
            ),
            subprocess.CompletedProcess([], 0, "", ""),
            subprocess.CompletedProcess([], 0, "", ""),
            subprocess.CompletedProcess([], 0, "installed\n", ""),
            subprocess.CompletedProcess([], 9, "service install failed\n", ""),
            subprocess.CompletedProcess([], 0, "rollback installed\n", ""),
            subprocess.CompletedProcess([], 0, "rollback units\n", ""),
            subprocess.CompletedProcess([], 0, "rollback restarted\n", ""),
        ]
        journal: list[dict[str, object]] = []
        saved: list[dict[str, object]] = []
        with (
            patch.object(cli, "_validated_runtime_source", return_value=source),
            patch.object(cli, "_config", return_value=(selected, config)),
            patch.object(
                cli,
                "_prepare_update_rollback_source",
                return_value=rollback_source,
            ),
            patch.object(
                cli,
                "_write_update_recovery_journal",
                side_effect=lambda _s, item: journal.append(dict(item)),
            ),
            patch.object(
                cli,
                "save_config",
                side_effect=lambda item, _s: saved.append(dict(item)),
            ),
            patch.object(
                cli,
                "_mcp_runtime_state",
                return_value={"service": {"installed_sha": previous_sha}},
            ),
            patch.object(
                cli.shutil,
                "which",
                side_effect=lambda name: {
                    "git": "/usr/bin/git",
                    "uv": "/usr/bin/uv",
                }.get(name),
            ),
            patch.object(cli.subprocess, "run", side_effect=completed),
        ):
            result = cli._service_update(
                SimpleNamespace(
                    source=str(source),
                    expected_sha=expected_sha,
                    development_mode=False,
                )
            )

        self.assertEqual(result, 9)
        self.assertEqual(config["installed_runtime_sha"], previous_sha)
        self.assertEqual(config["installed_runtime_branch"], "old")
        self.assertEqual(config["unrelated"], "keep-me")
        self.assertGreaterEqual(len(saved), 2)
        self.assertEqual(journal[0]["phase"], "prepared")
        self.assertEqual(journal[-1]["phase"], "rolled_back")
        self.assertEqual(journal[-1]["failed_phase"], "service_install_failed")

    def test_cli_service_update_records_rollback_package_failure(self) -> None:
        expected_sha = "a" * 40
        previous_sha = "b" * 40
        source = Path("/tmp/devmcp-runtime-source")
        rollback_source = Path("/tmp/devmcp-rollback-source")
        selected = SimpleNamespace(root=Path("/tmp/devmcp-config"))
        config = {
            "workspace": "/tmp/workspace",
            "installed_runtime_sha": previous_sha,
            "unrelated": "keep-me",
        }
        completed = [
            subprocess.CompletedProcess([], 0, expected_sha + "\n", ""),
            subprocess.CompletedProcess([], 0, "main\n", ""),
            subprocess.CompletedProcess(
                [], 0, "https://github.com/example/new.git\n", ""
            ),
            subprocess.CompletedProcess([], 0, "", ""),
            subprocess.CompletedProcess([], 0, "", ""),
            subprocess.CompletedProcess([], 0, "installed\n", ""),
            subprocess.CompletedProcess([], 9, "service install failed\n", ""),
            subprocess.CompletedProcess([], 12, "rollback install failed\n", ""),
        ]
        journal: list[dict[str, object]] = []
        with (
            patch.object(cli, "_validated_runtime_source", return_value=source),
            patch.object(cli, "_config", return_value=(selected, config)),
            patch.object(
                cli,
                "_prepare_update_rollback_source",
                return_value=rollback_source,
            ),
            patch.object(
                cli,
                "_write_update_recovery_journal",
                side_effect=lambda _s, item: journal.append(dict(item)),
            ),
            patch.object(cli, "save_config"),
            patch.object(
                cli.shutil,
                "which",
                side_effect=lambda name: {
                    "git": "/usr/bin/git",
                    "uv": "/usr/bin/uv",
                }.get(name),
            ),
            patch.object(cli.subprocess, "run", side_effect=completed),
        ):
            result = cli._service_update(
                SimpleNamespace(
                    source=str(source),
                    expected_sha=expected_sha,
                    development_mode=False,
                )
            )

        self.assertEqual(result, 12)
        self.assertEqual(config["installed_runtime_sha"], expected_sha)
        self.assertEqual(config["unrelated"], "keep-me")
        self.assertEqual(journal[-1]["phase"], "rollback_package_install_failed")
        self.assertEqual(journal[-1]["failed_phase"], "service_install_failed")

    def test_cli_service_update_records_rollback_package_timeout(self) -> None:
        expected_sha = "a" * 40
        previous_sha = "b" * 40
        source = Path("/tmp/devmcp-runtime-source")
        rollback_source = Path("/tmp/devmcp-rollback-source")
        selected = SimpleNamespace(root=Path("/tmp/devmcp-config"))
        config = {
            "workspace": "/tmp/workspace",
            "installed_runtime_sha": previous_sha,
            "unrelated": "keep-me",
        }
        completed: list[object] = [
            subprocess.CompletedProcess([], 0, expected_sha + "\n", ""),
            subprocess.CompletedProcess([], 0, "main\n", ""),
            subprocess.CompletedProcess(
                [], 0, "https://github.com/example/new.git\n", ""
            ),
            subprocess.CompletedProcess([], 0, "", ""),
            subprocess.CompletedProcess([], 0, "", ""),
            subprocess.CompletedProcess([], 0, "installed\n", ""),
            subprocess.CompletedProcess([], 9, "service install failed\n", ""),
            subprocess.TimeoutExpired(cmd=["uv", "tool", "install"], timeout=300),
        ]
        journal: list[dict[str, object]] = []
        with (
            patch.object(cli, "_validated_runtime_source", return_value=source),
            patch.object(cli, "_config", return_value=(selected, config)),
            patch.object(
                cli,
                "_prepare_update_rollback_source",
                return_value=rollback_source,
            ),
            patch.object(
                cli,
                "_write_update_recovery_journal",
                side_effect=lambda _s, item: journal.append(dict(item)),
            ),
            patch.object(cli, "save_config"),
            patch.object(
                cli.shutil,
                "which",
                side_effect=lambda name: {
                    "git": "/usr/bin/git",
                    "uv": "/usr/bin/uv",
                }.get(name),
            ),
            patch.object(cli.subprocess, "run", side_effect=completed),
        ):
            result = cli._service_update(
                SimpleNamespace(
                    source=str(source),
                    expected_sha=expected_sha,
                    development_mode=False,
                )
            )

        self.assertEqual(result, 1)
        self.assertEqual(config["installed_runtime_sha"], expected_sha)
        self.assertEqual(config["unrelated"], "keep-me")
        self.assertEqual(journal[-1]["phase"], "rollback_package_install_failed")
        self.assertEqual(journal[-1]["failed_phase"], "service_install_failed")
        self.assertEqual(journal[-1]["rollback_error"], "TimeoutExpired")

    def test_cli_service_update_records_rollback_service_timeout(self) -> None:
        expected_sha = "a" * 40
        previous_sha = "b" * 40
        source = Path("/tmp/devmcp-runtime-source")
        rollback_source = Path("/tmp/devmcp-rollback-source")
        selected = SimpleNamespace(root=Path("/tmp/devmcp-config"))
        config = {
            "workspace": "/tmp/workspace",
            "installed_runtime_sha": previous_sha,
            "installed_runtime_branch": "old",
        }
        completed: list[object] = [
            subprocess.CompletedProcess([], 0, expected_sha + "\n", ""),
            subprocess.CompletedProcess([], 0, "main\n", ""),
            subprocess.CompletedProcess(
                [], 0, "https://github.com/example/new.git\n", ""
            ),
            subprocess.CompletedProcess([], 0, "", ""),
            subprocess.CompletedProcess([], 0, "", ""),
            subprocess.CompletedProcess([], 0, "installed\n", ""),
            subprocess.CompletedProcess([], 9, "service install failed\n", ""),
            subprocess.CompletedProcess([], 0, "rollback installed\n", ""),
            subprocess.TimeoutExpired(
                cmd=["devmcp", "service", "install"], timeout=240
            ),
        ]
        journal: list[dict[str, object]] = []
        with (
            patch.object(cli, "_validated_runtime_source", return_value=source),
            patch.object(cli, "_config", return_value=(selected, config)),
            patch.object(
                cli,
                "_prepare_update_rollback_source",
                return_value=rollback_source,
            ),
            patch.object(
                cli,
                "_write_update_recovery_journal",
                side_effect=lambda _s, item: journal.append(dict(item)),
            ),
            patch.object(cli, "save_config"),
            patch.object(
                cli.shutil,
                "which",
                side_effect=lambda name: {
                    "git": "/usr/bin/git",
                    "uv": "/usr/bin/uv",
                }.get(name),
            ),
            patch.object(cli.subprocess, "run", side_effect=completed),
        ):
            result = cli._service_update(
                SimpleNamespace(
                    source=str(source),
                    expected_sha=expected_sha,
                    development_mode=False,
                )
            )

        self.assertEqual(result, 1)
        self.assertEqual(config["installed_runtime_sha"], previous_sha)
        self.assertEqual(config["installed_runtime_branch"], "old")
        self.assertEqual(journal[-1]["phase"], "rollback_service_install_failed")
        self.assertEqual(journal[-1]["failed_phase"], "service_install_failed")
        self.assertEqual(journal[-1]["rollback_error"], "TimeoutExpired")

    def test_cli_service_update_rolls_back_after_metadata_save_failure(self) -> None:
        expected_sha = "a" * 40
        previous_sha = "b" * 40
        source = Path("/tmp/devmcp-runtime-source")
        rollback_source = Path("/tmp/devmcp-rollback-source")
        selected = SimpleNamespace(root=Path("/tmp/devmcp-config"))
        config = {
            "workspace": "/tmp/workspace",
            "installed_runtime_sha": previous_sha,
            "installed_runtime_branch": "old",
        }
        completed = [
            subprocess.CompletedProcess([], 0, expected_sha + "\n", ""),
            subprocess.CompletedProcess([], 0, "main\n", ""),
            subprocess.CompletedProcess(
                [], 0, "https://github.com/example/new.git\n", ""
            ),
            subprocess.CompletedProcess([], 0, "", ""),
            subprocess.CompletedProcess([], 0, "", ""),
            subprocess.CompletedProcess([], 0, "installed\n", ""),
            subprocess.CompletedProcess([], 0, "rollback installed\n", ""),
            subprocess.CompletedProcess([], 0, "rollback units\n", ""),
            subprocess.CompletedProcess([], 0, "rollback restarted\n", ""),
        ]
        journal: list[dict[str, object]] = []
        with (
            patch.object(cli, "_validated_runtime_source", return_value=source),
            patch.object(cli, "_config", return_value=(selected, config)),
            patch.object(
                cli,
                "_prepare_update_rollback_source",
                return_value=rollback_source,
            ),
            patch.object(
                cli,
                "_write_update_recovery_journal",
                side_effect=lambda _s, item: journal.append(dict(item)),
            ),
            patch.object(
                cli,
                "save_config",
                side_effect=[OSError("disk full"), None],
            ),
            patch.object(
                cli,
                "_mcp_runtime_state",
                return_value={"service": {"installed_sha": previous_sha}},
            ),
            patch.object(
                cli.shutil,
                "which",
                side_effect=lambda name: {
                    "git": "/usr/bin/git",
                    "uv": "/usr/bin/uv",
                }.get(name),
            ),
            patch.object(cli.subprocess, "run", side_effect=completed),
        ):
            result = cli._service_update(
                SimpleNamespace(
                    source=str(source),
                    expected_sha=expected_sha,
                    development_mode=False,
                )
            )

        self.assertEqual(result, 1)
        self.assertEqual(config["installed_runtime_sha"], previous_sha)
        self.assertEqual(config["installed_runtime_branch"], "old")
        self.assertEqual(journal[-1]["phase"], "rolled_back")
        self.assertEqual(journal[-1]["failed_phase"], "metadata_save_failed")
        self.assertEqual(journal[-1]["error"], "OSError")

    def test_cli_service_update_restores_previous_package_after_post_install_failure(
        self,
    ) -> None:
        expected_sha = "a" * 40
        previous_sha = "b" * 40
        source = Path("/tmp/devmcp-runtime-source")
        recovery_source = Path("/tmp/devmcp-rollback-source")
        selected = SimpleNamespace(root=Path("/tmp/devmcp-config"))
        config = {
            "workspace": "/tmp/workspace",
            "installed_runtime_sha": previous_sha,
            "installed_runtime_branch": "old",
            "installed_runtime_development_mode": True,
            "unrelated": "keep-me",
        }
        package_state = {"sha": previous_sha}
        commands: list[list[str]] = []
        journal: list[dict[str, object]] = []

        def run(
            command: list[str], **kwargs: object
        ) -> subprocess.CompletedProcess[str]:
            commands.append(command)
            if command[:3] == ["/usr/bin/git", "-C", str(source)]:
                if command[-2:] == ["rev-parse", "HEAD"]:
                    return subprocess.CompletedProcess(
                        command, 0, expected_sha + "\n", ""
                    )
                if command[-2:] == ["branch", "--show-current"]:
                    return subprocess.CompletedProcess(command, 0, "main\n", "")
                if command[-3:] == ["remote", "get-url", "origin"]:
                    return subprocess.CompletedProcess(
                        command, 0, "https://github.com/example/new.git\n", ""
                    )
                if command[-2:] == ["diff", "--quiet"] or command[-3:] == [
                    "diff",
                    "--cached",
                    "--quiet",
                ]:
                    return subprocess.CompletedProcess(command, 0, "", "")
                if command[-3:] == ["worktree", "list", "--porcelain"]:
                    listing = (
                        f"worktree {source}\nHEAD {expected_sha}\n\n"
                        f"worktree {recovery_source}\nHEAD {previous_sha}\n\n"
                    )
                    return subprocess.CompletedProcess(command, 0, listing, "")
            if command[:3] == ["/usr/bin/git", "-C", str(recovery_source)]:
                if command[-2:] == ["rev-parse", "HEAD"]:
                    return subprocess.CompletedProcess(
                        command, 0, previous_sha + "\n", ""
                    )
                if command[-2:] == ["diff", "--quiet"] or command[-3:] == [
                    "diff",
                    "--cached",
                    "--quiet",
                ]:
                    return subprocess.CompletedProcess(command, 0, "", "")
            if command[:4] == ["/usr/bin/uv", "tool", "install", "--force"]:
                package_state["sha"] = (
                    previous_sha
                    if Path(command[-1]) == recovery_source
                    else expected_sha
                )
                return subprocess.CompletedProcess(command, 0, "installed\n", "")
            if command[-2:] == ["service", "install"]:
                return subprocess.CompletedProcess(
                    command,
                    9 if package_state["sha"] == expected_sha else 0,
                    "service install failed\n"
                    if package_state["sha"] == expected_sha
                    else "units\n",
                    "",
                )
            if command[-1:] == ["restart"]:
                return subprocess.CompletedProcess(command, 0, "restarted\n", "")
            raise AssertionError(f"unexpected command: {command}")

        with (
            patch.object(
                cli, "_validated_runtime_source", side_effect=lambda raw: Path(raw)
            ),
            patch.object(cli, "_config", return_value=(selected, config)),
            patch.object(
                cli,
                "_write_update_recovery_journal",
                side_effect=lambda _s, item: journal.append(dict(item)),
            ),
            patch.object(cli, "save_config"),
            patch.object(
                cli,
                "_mcp_runtime_state",
                side_effect=lambda *_args: {
                    "service": {"installed_sha": package_state["sha"]}
                },
            ),
            patch.object(
                cli.shutil,
                "which",
                side_effect=lambda name: {
                    "git": "/usr/bin/git",
                    "uv": "/usr/bin/uv",
                }.get(name),
            ),
            patch.object(
                cli,
                "_prepare_update_rollback_source",
                return_value=recovery_source,
            ),
            patch.object(cli.subprocess, "run", side_effect=run),
        ):
            result = cli._service_update(
                SimpleNamespace(
                    source=str(source),
                    expected_sha=expected_sha,
                    development_mode=False,
                )
            )

        self.assertEqual(result, 9)
        self.assertEqual(package_state["sha"], previous_sha)
        self.assertEqual(config["installed_runtime_sha"], previous_sha)
        self.assertEqual(config["installed_runtime_branch"], "old")
        self.assertEqual(config["unrelated"], "keep-me")
        self.assertEqual(journal[0]["phase"], "prepared")
        self.assertEqual(journal[-1]["phase"], "rolled_back")
        installs = [
            Path(command[-1])
            for command in commands
            if command[:4] == ["/usr/bin/uv", "tool", "install", "--force"]
        ]
        self.assertEqual(installs, [source, recovery_source])

    def test_cli_service_update_restores_metadata_after_restart_or_sha_failure(
        self,
    ) -> None:
        for failure in ("restart", "sha"):
            with self.subTest(failure=failure):
                expected_sha = "a" * 40
                previous_sha = "b" * 40
                source = Path("/tmp/devmcp-runtime-source")
                rollback_source = Path("/tmp/devmcp-rollback-source")
                selected = SimpleNamespace(root=Path("/tmp/devmcp-config"))
                config = {
                    "workspace": "/tmp/workspace",
                    "installed_runtime_sha": previous_sha,
                    "installed_runtime_branch": "old",
                    "unrelated": 7,
                }
                completed = [
                    subprocess.CompletedProcess([], 0, expected_sha + "\n", ""),
                    subprocess.CompletedProcess([], 0, "main\n", ""),
                    subprocess.CompletedProcess(
                        [], 0, "https://github.com/example/new.git\n", ""
                    ),
                    subprocess.CompletedProcess([], 0, "", ""),
                    subprocess.CompletedProcess([], 0, "", ""),
                    subprocess.CompletedProcess([], 0, "installed\n", ""),
                    subprocess.CompletedProcess([], 0, "units\n", ""),
                    subprocess.CompletedProcess(
                        [], 7 if failure == "restart" else 0, "restart\n", ""
                    ),
                    subprocess.CompletedProcess([], 0, "rollback installed\n", ""),
                    subprocess.CompletedProcess([], 0, "rollback units\n", ""),
                    subprocess.CompletedProcess([], 0, "rollback restarted\n", ""),
                ]
                journal: list[dict[str, object]] = []
                runtime_states = (
                    [{"service": {"installed_sha": previous_sha}}]
                    if failure == "restart"
                    else [
                        {"service": {"installed_sha": "c" * 40}},
                        {"service": {"installed_sha": previous_sha}},
                    ]
                )
                with (
                    patch.object(cli, "_validated_runtime_source", return_value=source),
                    patch.object(cli, "_config", return_value=(selected, config)),
                    patch.object(
                        cli,
                        "_prepare_update_rollback_source",
                        return_value=rollback_source,
                    ),
                    patch.object(
                        cli,
                        "_write_update_recovery_journal",
                        side_effect=lambda _s, item: journal.append(dict(item)),
                    ),
                    patch.object(cli, "save_config"),
                    patch.object(
                        cli,
                        "_mcp_runtime_state",
                        side_effect=runtime_states,
                    ),
                    patch.object(
                        cli.shutil,
                        "which",
                        side_effect=lambda name: {
                            "git": "/usr/bin/git",
                            "uv": "/usr/bin/uv",
                        }.get(name),
                    ),
                    patch.object(cli.subprocess, "run", side_effect=completed),
                ):
                    result = cli._service_update(
                        SimpleNamespace(
                            source=str(source),
                            expected_sha=expected_sha,
                            development_mode=False,
                        )
                    )

                self.assertEqual(result, 7 if failure == "restart" else 1)
                self.assertEqual(config["installed_runtime_sha"], previous_sha)
                self.assertEqual(config["installed_runtime_branch"], "old")
                self.assertEqual(config["unrelated"], 7)
                self.assertEqual(journal[-1]["phase"], "rolled_back")
                self.assertEqual(
                    journal[-1]["failed_phase"],
                    "restart_failed" if failure == "restart" else "verification_failed",
                )

    def test_cli_service_update_rolls_back_target_service_execution_exceptions(
        self,
    ) -> None:
        scenarios = (
            (
                "service_install_timeout",
                "service_install_failed",
                subprocess.TimeoutExpired(
                    cmd=["devmcp", "service", "install"], timeout=240
                ),
            ),
            (
                "restart_timeout",
                "restart_failed",
                subprocess.TimeoutExpired(cmd=["devmcp", "restart"], timeout=240),
            ),
            (
                "service_install_oserror",
                "service_install_failed",
                OSError("service execution unavailable"),
            ),
        )
        for failure, failed_phase, execution_error in scenarios:
            with self.subTest(failure=failure):
                expected_sha = "a" * 40
                previous_sha = "b" * 40
                source = Path("/tmp/devmcp-runtime-source")
                rollback_source = Path("/tmp/devmcp-rollback-source")
                selected = SimpleNamespace(root=Path("/tmp/devmcp-config"))
                config = {
                    "workspace": "/tmp/workspace",
                    "installed_runtime_sha": previous_sha,
                    "installed_runtime_branch": "old",
                    "unrelated": 7,
                }
                completed: list[object] = [
                    subprocess.CompletedProcess([], 0, expected_sha + "\n", ""),
                    subprocess.CompletedProcess([], 0, "main\n", ""),
                    subprocess.CompletedProcess(
                        [], 0, "https://github.com/example/new.git\n", ""
                    ),
                    subprocess.CompletedProcess([], 0, "", ""),
                    subprocess.CompletedProcess([], 0, "", ""),
                    subprocess.CompletedProcess([], 0, "installed\n", ""),
                ]
                if failure == "restart_timeout":
                    completed.append(subprocess.CompletedProcess([], 0, "units\n", ""))
                completed.extend(
                    [
                        execution_error,
                        subprocess.CompletedProcess([], 0, "rollback installed\n", ""),
                        subprocess.CompletedProcess([], 0, "rollback units\n", ""),
                        subprocess.CompletedProcess([], 0, "rollback restarted\n", ""),
                    ]
                )
                journal: list[dict[str, object]] = []
                with (
                    patch.object(cli, "_validated_runtime_source", return_value=source),
                    patch.object(cli, "_config", return_value=(selected, config)),
                    patch.object(
                        cli,
                        "_prepare_update_rollback_source",
                        return_value=rollback_source,
                    ),
                    patch.object(
                        cli,
                        "_write_update_recovery_journal",
                        side_effect=lambda _s, item: journal.append(dict(item)),
                    ),
                    patch.object(cli, "save_config"),
                    patch.object(
                        cli,
                        "_mcp_runtime_state",
                        return_value={"service": {"installed_sha": previous_sha}},
                    ),
                    patch.object(
                        cli.shutil,
                        "which",
                        side_effect=lambda name: {
                            "git": "/usr/bin/git",
                            "uv": "/usr/bin/uv",
                        }.get(name),
                    ),
                    patch.object(cli.subprocess, "run", side_effect=completed),
                ):
                    result = cli._service_update(
                        SimpleNamespace(
                            source=str(source),
                            expected_sha=expected_sha,
                            development_mode=False,
                        )
                    )

                self.assertEqual(result, 1)
                self.assertEqual(config["installed_runtime_sha"], previous_sha)
                self.assertEqual(config["installed_runtime_branch"], "old")
                self.assertEqual(config["unrelated"], 7)
                self.assertEqual(journal[-1]["phase"], "rolled_back")
                self.assertEqual(journal[-1]["failed_phase"], failed_phase)
                self.assertEqual(journal[-1]["error"], type(execution_error).__name__)

    def test_cli_service_update_blocks_target_install_without_rollback_source(
        self,
    ) -> None:
        expected_sha = "a" * 40
        previous_sha = "b" * 40
        source = Path("/tmp/devmcp-runtime-source")
        selected = SimpleNamespace(root=Path("/tmp/devmcp-config"))
        config = {
            "workspace": "/tmp/workspace",
            "installed_runtime_sha": previous_sha,
        }
        completed = [
            subprocess.CompletedProcess([], 0, expected_sha + "\n", ""),
            subprocess.CompletedProcess([], 0, "main\n", ""),
            subprocess.CompletedProcess(
                [], 0, "https://github.com/example/new.git\n", ""
            ),
            subprocess.CompletedProcess([], 0, "", ""),
            subprocess.CompletedProcess([], 0, "", ""),
        ]
        with (
            patch.object(cli, "_validated_runtime_source", return_value=source),
            patch.object(cli, "_config", return_value=(selected, config)),
            patch.object(
                cli,
                "_prepare_update_rollback_source",
                side_effect=ValueError("exact previous source unavailable"),
            ),
            patch.object(
                cli.shutil,
                "which",
                side_effect=lambda name: {
                    "git": "/usr/bin/git",
                    "uv": "/usr/bin/uv",
                }.get(name),
            ),
            patch.object(cli.subprocess, "run", side_effect=completed) as run,
        ):
            result = cli._service_update(
                SimpleNamespace(
                    source=str(source),
                    expected_sha=expected_sha,
                    development_mode=False,
                )
            )

        self.assertEqual(result, 1)
        self.assertFalse(
            any(
                call.args[0][:4] == ["/usr/bin/uv", "tool", "install", "--force"]
                for call in run.call_args_list
            )
        )

    def test_cli_service_update_records_committed_recovery_journal(self) -> None:
        expected_sha = "a" * 40
        source = Path("/tmp/devmcp-runtime-source")
        rollback_source = Path("/tmp/devmcp-rollback-source")
        selected = SimpleNamespace(root=Path("/tmp/devmcp-config"))
        config = {"workspace": "/tmp/workspace", "installed_runtime_sha": "b" * 40}
        completed = [
            subprocess.CompletedProcess([], 0, expected_sha + "\n", ""),
            subprocess.CompletedProcess([], 0, "main\n", ""),
            subprocess.CompletedProcess(
                [], 0, "https://github.com/example/new.git\n", ""
            ),
            subprocess.CompletedProcess([], 0, "", ""),
            subprocess.CompletedProcess([], 0, "", ""),
            subprocess.CompletedProcess([], 0, "installed\n", ""),
            subprocess.CompletedProcess([], 0, "units\n", ""),
            subprocess.CompletedProcess([], 0, "restarted\n", ""),
        ]
        journal: list[dict[str, object]] = []
        with (
            patch.object(cli, "_validated_runtime_source", return_value=source),
            patch.object(cli, "_config", return_value=(selected, config)),
            patch.object(
                cli,
                "_prepare_update_rollback_source",
                return_value=rollback_source,
            ),
            patch.object(
                cli,
                "_write_update_recovery_journal",
                side_effect=lambda _s, item: journal.append(dict(item)),
            ),
            patch.object(cli, "save_config"),
            patch.object(
                cli,
                "_mcp_runtime_state",
                return_value={"service": {"installed_sha": expected_sha}},
            ),
            patch.object(
                cli.shutil,
                "which",
                side_effect=lambda name: {
                    "git": "/usr/bin/git",
                    "uv": "/usr/bin/uv",
                }.get(name),
            ),
            patch.object(cli.subprocess, "run", side_effect=completed),
        ):
            result = cli._service_update(
                SimpleNamespace(
                    source=str(source),
                    expected_sha=expected_sha,
                    development_mode=False,
                )
            )
        self.assertEqual(result, 0)
        self.assertEqual(journal[0]["phase"], "prepared")
        self.assertEqual(journal[-1]["phase"], "committed")
        self.assertEqual(journal[-1]["target"]["installed_runtime_sha"], expected_sha)

    def test_cli_service_update_journal_failure_blocks_package_install(self) -> None:
        expected_sha = "a" * 40
        source = Path("/tmp/devmcp-runtime-source")
        rollback_source = Path("/tmp/devmcp-rollback-source")
        selected = SimpleNamespace(root=Path("/tmp/devmcp-config"))
        config = {"workspace": "/tmp/workspace", "installed_runtime_sha": "b" * 40}
        completed = [
            subprocess.CompletedProcess([], 0, expected_sha + "\n", ""),
            subprocess.CompletedProcess([], 0, "main\n", ""),
            subprocess.CompletedProcess(
                [], 0, "https://github.com/example/new.git\n", ""
            ),
            subprocess.CompletedProcess([], 0, "", ""),
            subprocess.CompletedProcess([], 0, "", ""),
        ]
        with (
            patch.object(cli, "_validated_runtime_source", return_value=source),
            patch.object(cli, "_config", return_value=(selected, config)),
            patch.object(
                cli,
                "_prepare_update_rollback_source",
                return_value=rollback_source,
            ),
            patch.object(
                cli, "_write_update_recovery_journal", side_effect=OSError("disk full")
            ),
            patch.object(
                cli.shutil,
                "which",
                side_effect=lambda name: {
                    "git": "/usr/bin/git",
                    "uv": "/usr/bin/uv",
                }.get(name),
            ),
            patch.object(cli.subprocess, "run", side_effect=completed) as run,
        ):
            result = cli._service_update(
                SimpleNamespace(
                    source=str(source),
                    expected_sha=expected_sha,
                    development_mode=False,
                )
            )
        self.assertEqual(result, 1)
        self.assertFalse(
            any(
                call.args[0][:4] == ["/usr/bin/uv", "tool", "install", "--force"]
                for call in run.call_args_list
            )
        )

    def test_http_pressure_eviction_repairs_orphaned_sandbox_lease(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runtime = Runtime(Path(tmp), sandbox_backend="unsafe")
            try:
                sandbox = runtime._acquire_execution_sandbox()
                self.assertEqual(runtime.sandbox_users, 1)
                self.assertIs(runtime.sandbox, sandbox)

                self.assertTrue(runtime.http_session_evictable())

                self.assertEqual(runtime.sandbox_users, 0)
                self.assertIsNone(runtime.sandbox)
                self.assertFalse(sandbox.sandbox_dir.exists())
            finally:
                runtime.close()

    def test_custom_ask_requires_and_consumes_an_approval_before_execution(
        self,
    ) -> None:
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.dict(os.environ, {"DEVMCP_CONFIG_DIR": tmp}, clear=False),
        ):
            workspace = Path(tmp) / "workspace"
            workspace.mkdir()
            runtime = Runtime(
                workspace,
                execution_mode="build",
            )
            try:
                command = "echo custom-policy-approved"
                completed = runtime.exec_command({"cmd": command})
                self.assertTrue(completed["ok"])
                self.assertEqual(completed["status"], "success")
                self.assertTrue(completed["command_success"])
                self.assertIn("custom-policy-approved", completed["stdout"])
            finally:
                runtime.close()

    def test_custom_exec_deny_blocks_behavior_even_with_trusted_legacy_mode(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runtime = Runtime(
                Path(tmp),
                execution_mode="plan",
            )
            try:
                with self.assertRaises(ToolFailure) as raised:
                    runtime.exec_command({"cmd": "echo blocked"})
                self.assertEqual(raised.exception.code, "PERMISSION_REQUIRED")
            finally:
                runtime.close()

    def test_legacy_trusted_authenticated_public_bind_remains_compatible(self) -> None:
        class FakeServer:
            def __init__(self) -> None:
                self.served = False
                self.closed = False

            def serve_forever(self) -> None:
                self.served = True

            def server_close(self) -> None:
                self.closed = True

        args = SimpleNamespace(
            auth_token="smoke-token",
            auth_token_file=None,
            host="0.0.0.0",
            port=8765,
            permission_mode="trusted",
            allow_network=True,
            shell_env_inherit=None,
            oauth_mode=False,
        )
        fake_runtime = SimpleNamespace(
            auth_token="smoke-token", project_context=object()
        )
        fake_server = FakeServer()
        with (
            patch.dict(os.environ, {}, clear=True),
            patch(
                "coding_tools_mcp.server.build_runtime", return_value=fake_runtime
            ) as build_runtime,
            patch(
                "coding_tools_mcp.server.RuntimeHTTPServer", return_value=fake_server
            ),
        ):
            self.assertEqual(run_http(args), 0)

        self.assertEqual(build_runtime.call_count, 1)
        self.assertTrue(fake_server.served)
        self.assertTrue(fake_server.closed)

    def test_foreground_tunnel_status_uses_tunnel_client_health(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(os.environ, {"DEVMCP_CONFIG_DIR": tmp}, clear=False):
                selected = paths()
                fake_client = Path(tmp) / "tunnel-client"
                fake_client.touch()
                response = subprocess.CompletedProcess(
                    [], 0, '{"ready": true, "healthy": true}', ""
                )
                with (
                    patch.object(cli, "TUNNEL_BIN", fake_client),
                    patch.object(cli.subprocess, "run", return_value=response) as run,
                ):
                    self.assertEqual(
                        cli._tunnel_status(selected), {"ready": True, "healthy": True}
                    )
                command = run.call_args.args[0]
                self.assertEqual(command[1], "health")
                self.assertIn("--require-control-plane-poll", command)
                self.assertIn(str(selected.tunnel_health_url), command)
                self.assertNotIn("runtimes", command)

    def test_foreground_tunnel_run_writes_a_loopback_health_url(self) -> None:
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.dict(os.environ, {"DEVMCP_CONFIG_DIR": tmp}, clear=False),
        ):
            selected = paths()
            config = load_config(selected, workspace=tmp)
            config["tunnel_id"] = "tunnel-fixture"
            save_config(config, selected)
            write_secret(selected.mcp_token, "fixture-token")
            write_secret(selected.control_plane_key, "fixture-key")
            fake_client = Path(tmp) / "tunnel-client"
            fake_client.touch()
            with (
                patch.object(cli, "TUNNEL_BIN", fake_client),
                patch.object(
                    cli.subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess([], 0),
                ) as run,
            ):
                self.assertEqual(
                    cli._tunnel_command(SimpleNamespace(tunnel_action="run")), 0
                )
            command = run.call_args.args[0]
            self.assertEqual(command[1:3], ["run", "--profile"])
            self.assertIn(f"file:{selected.control_plane_key}", command)
            self.assertIn("--health.listen-addr", command)
            self.assertIn("127.0.0.1:0", command)
            self.assertIn(str(selected.tunnel_health_url), command)

    def test_foreground_tunnel_run_passes_mcp_authorization_from_private_file(
        self,
    ) -> None:
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.dict(os.environ, {"DEVMCP_CONFIG_DIR": tmp}, clear=False),
        ):
            selected = paths()
            config = load_config(selected, workspace=tmp)
            config["tunnel_id"] = "tunnel-fixture"
            save_config(config, selected)
            write_secret(selected.mcp_token, "fixture-token")
            write_secret(selected.control_plane_key, "fixture-key")
            fake_client = Path(tmp) / "tunnel-client"
            fake_client.touch()
            with (
                patch.object(cli, "TUNNEL_BIN", fake_client),
                patch.object(
                    cli.subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess([], 0),
                ) as run,
            ):
                self.assertEqual(
                    cli._tunnel_command(SimpleNamespace(tunnel_action="run")), 0
                )
            command = run.call_args.args[0]
            header_index = command.index("--mcp.extra-headers")
            self.assertEqual(
                command[header_index + 1],
                f"Authorization: file:{selected.mcp_authorization_header}",
            )
            discovery_header_index = command.index("--mcp.discovery-extra-headers")
            self.assertEqual(
                command[discovery_header_index + 1],
                f"Authorization: file:{selected.mcp_authorization_header}",
            )
            self.assertEqual(
                selected.mcp_authorization_header.read_text(encoding="utf-8"),
                "Bearer fixture-token\n",
            )
            if os.name != "nt":
                self.assertEqual(
                    selected.mcp_authorization_header.stat().st_mode & 0o777, 0o600
                )

    def test_status_accepts_tunnel_health_endpoint_shape(self) -> None:
        healthy, ready = cli._tunnel_health_flags(
            {"healthz": {"ok": True}, "readyz": {"ok": True}}
        )
        self.assertTrue(healthy)
        self.assertTrue(ready)

    @unittest.skipIf(os.name == "nt", "systemd service units are Linux-only")
    def test_service_units_use_config_launcher_not_a_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config_root = root / "config with spaces"
            home = root / "home with spaces"
            workspace = root / "workspace with spaces"
            workspace.mkdir()
            with patch.dict(
                os.environ,
                {"DEVMCP_CONFIG_DIR": str(config_root), "HOME": str(home)},
                clear=False,
            ):
                selected = paths()
                config = load_config(selected, workspace=str(workspace))
                config["profile"] = "power"
                config["mcp_port"] = 48999
                save_config(config, selected)
                completed = subprocess.CompletedProcess([], 0, "", "")
                with patch.object(cli, "_systemctl", return_value=completed):
                    self.assertEqual(cli._service_install(SimpleNamespace()), 0)
                unit_dir = home / ".config" / "systemd" / "user"
                mcp = (unit_dir / cli.MCP_SERVICE).read_text(encoding="utf-8")
                tunnel = (unit_dir / cli.TUNNEL_SERVICE).read_text(encoding="utf-8")
                self.assertIn("DEVMCP_CONFIG_DIR=", mcp)
                self.assertIn("-m apps.devmcp.cli serve", mcp)
                self.assertNotIn(str(workspace), mcp)
                self.assertNotIn("--policy-profile", mcp)
                self.assertIn("-m apps.devmcp.cli tunnel run", tunnel)
                self.assertNotIn("runtimes connect", tunnel)
                self.assertIn(f"After={cli.MCP_SERVICE}", tunnel)
                self.assertNotIn(f"Requires={cli.MCP_SERVICE}", tunnel)

    @unittest.skipUnless(os.name == "nt", "Windows autostart is Windows-only")
    def test_windows_service_install_uses_installed_devmcp_launcher(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config_root = root / "config"
            appdata = root / "appdata"
            workspace = root / "workspace"
            workspace.mkdir()
            launcher = root / "tool-bin" / "devmcp.exe"
            launcher.parent.mkdir()
            launcher.write_text("fixture", encoding="utf-8")
            with (
                patch.dict(
                    os.environ,
                    {"DEVMCP_CONFIG_DIR": str(config_root), "APPDATA": str(appdata)},
                    clear=False,
                ),
                patch.object(cli, "_windows_devmcp_launcher", return_value=launcher),
            ):
                selected = paths()
                config = load_config(selected, workspace=str(workspace))
                save_config(config, selected)
                self.assertEqual(cli._service_install(SimpleNamespace()), 0)
            vbs = (
                appdata
                / "Microsoft"
                / "Windows"
                / "Start Menu"
                / "Programs"
                / "Startup"
                / "devmcp-autostart.vbs"
            ).read_text(encoding="utf-8")
            self.assertIn(str(launcher), vbs)
            self.assertIn('"" start", 0, False', vbs)
            self.assertNotIn("apps.devmcp.cli", vbs)
            self.assertNotIn(sys.executable, vbs)

    def test_uv_tool_launcher_resolves_absolute_installed_launcher(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = Path(tmp) / "bin"
            bin_dir.mkdir()
            name = "devmcp.exe" if os.name == "nt" else "devmcp"
            launcher = bin_dir / name
            launcher.write_text("fixture", encoding="utf-8")
            completed = subprocess.CompletedProcess([], 0, str(bin_dir) + "\n", "")
            with patch.object(cli.subprocess, "run", return_value=completed) as run:
                self.assertEqual(cli._uv_tool_launcher("uv", "devmcp"), launcher)
            self.assertEqual(run.call_args.args[0], ["uv", "tool", "dir", "--bin"])

    def test_serve_reads_the_current_config_on_every_start(self) -> None:
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.dict(os.environ, {"DEVMCP_CONFIG_DIR": tmp}, clear=False),
        ):
            selected = paths()
            config = load_config(selected, workspace=tmp)
            config["profile"] = "balanced"
            config["mcp_port"] = 47157
            save_config(config, selected)
            with patch("coding_tools_mcp.server.main", return_value=0) as server_main:
                self.assertEqual(cli._serve(SimpleNamespace()), 0)
                config["profile"] = "power"
                config["mcp_port"] = 48999
                save_config(config, selected)
                self.assertEqual(cli._serve(SimpleNamespace()), 0)
            first, second = (list(call.args[0]) for call in server_main.call_args_list)
            self.assertIn("--execution-mode", first)
            self.assertEqual(second[second.index("--port") + 1], "48999")
