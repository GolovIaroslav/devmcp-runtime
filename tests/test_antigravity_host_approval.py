from __future__ import annotations

import hashlib
import os
import subprocess
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from coding_tools_mcp import antigravity_host_approval as approval
from coding_tools_mcp.server import Runtime


class HostApprovalTests(unittest.TestCase):
    def request(self, root: Path, **overrides: object) -> bool:
        values: dict[str, object] = {
            "principal": "oauth-client:verified-test-client",
            "context_id": "ctx_verified_exact_context",
            "selected_root": root,
            "prompt": "Only inspect the active desktop.",
            "mode": "verify",
            "guidance_step": True,
            "guidance_session": False,
            "timeout_seconds": 60,
            "retry_transient": False,
        }
        values.update(overrides)
        return approval.authorize_host(**values)

    def test_missing_client_context_or_root_fails_without_polkit(self) -> None:
        with (
            TemporaryDirectory() as tmp,
            patch.object(approval, "_trusted_pkcheck") as pk,
        ):
            root = Path(tmp)
            for principal in (None, "", "anonymous", "stdio:local", "model:claim"):
                with self.subTest(principal=principal):
                    self.assertFalse(self.request(root, principal=principal))
            for context in (None, "", "model:pretend"):
                with self.subTest(context=context):
                    self.assertFalse(self.request(root, context_id=context))
            self.assertFalse(self.request(root / "missing"))
            pk.assert_not_called()

    def test_cannot_reuse_implicit_or_cached_authorization(self) -> None:
        with (
            TemporaryDirectory() as tmp,
            patch.object(approval, "_trusted_pkcheck", return_value="/usr/bin/pkcheck"),
            patch.object(approval, "_subject_identity", return_value="999,222,1000"),
            patch.object(
                approval.subprocess,
                "run",
                return_value=subprocess.CompletedProcess([], 0),
            ) as run,
        ):
            self.assertFalse(self.request(Path(tmp)))
            run.assert_called_once()
            self.assertNotIn("--allow-user-interaction", run.call_args.args[0])

    def test_single_explicit_approval_binds_exact_details(self) -> None:
        with (
            TemporaryDirectory() as tmp,
            patch.object(approval, "_trusted_pkcheck", return_value="/usr/bin/pkcheck"),
            patch.object(approval, "_subject_identity", return_value="999,222,1000"),
            patch.object(
                approval.subprocess,
                "run",
                side_effect=[
                    subprocess.CompletedProcess([], 2),
                    subprocess.CompletedProcess([], 0),
                ],
            ) as run,
        ):
            root = Path(tmp).resolve()
            prompt = "Look but never touch."
            self.assertTrue(self.request(root, prompt=prompt, mode="read_only"))
            a, b = (call.args[0] for call in run.call_args_list)
            self.assertEqual(
                a[:5],
                [
                    "/usr/bin/pkcheck",
                    "--action-id",
                    approval.ACTION,
                    "--process",
                    "999,222,1000",
                ],
            )
            self.assertNotIn("--allow-user-interaction", a)
            self.assertIn("--allow-user-interaction", b)
            for datum in (
                str(root),
                "oauth-client:verified-test-client",
                "ctx_verified_exact_context",
                hashlib.sha256(prompt.encode()).hexdigest(),
                "read_only",
                "step",
                "60",
            ):
                self.assertIn(datum, b)
            self.assertEqual(run.call_count, 2)
            self.assertEqual(run.call_args.kwargs["stdin"], subprocess.DEVNULL)
            self.assertNotIn("DBUS_SYSTEM_BUS_ADDRESS", run.call_args.kwargs["env"])

    def test_denial_timeout_and_environment_flag_fail_closed(self) -> None:
        with (
            TemporaryDirectory() as tmp,
            patch.object(approval, "_trusted_pkcheck", return_value="/usr/bin/pkcheck"),
            patch.object(approval, "_subject_identity", return_value="999,222,1000"),
            patch.dict(os.environ, {"DEVMCP_ANTIGRAVITY_HOST_AUTHORIZED": "true"}),
        ):
            for response in (1, 2, 3, 126, 127):
                with (
                    self.subTest(response=response),
                    patch.object(
                        approval.subprocess,
                        "run",
                        side_effect=[
                            subprocess.CompletedProcess([], 2),
                            subprocess.CompletedProcess([], response),
                        ],
                    ) as run,
                ):
                    self.assertFalse(self.request(Path(tmp)))
                    self.assertEqual(run.call_count, 2)
            with patch.object(
                approval.subprocess,
                "run",
                side_effect=[
                    subprocess.CompletedProcess([], 2),
                    subprocess.TimeoutExpired("pkcheck", 60),
                ],
            ):
                self.assertFalse(self.request(Path(tmp)))

    def test_every_host_call_requires_separate_authentication(self) -> None:
        with (
            TemporaryDirectory() as tmp,
            patch.object(approval, "_trusted_pkcheck", return_value="/usr/bin/pkcheck"),
            patch.object(approval, "_subject_identity", return_value="999,222,1000"),
            patch.object(
                approval.subprocess,
                "run",
                side_effect=[
                    subprocess.CompletedProcess([], 2),
                    subprocess.CompletedProcess([], 0),
                    subprocess.CompletedProcess([], 2),
                    subprocess.CompletedProcess([], 0),
                ],
            ) as run,
        ):
            self.assertTrue(self.request(Path(tmp)))
            self.assertTrue(self.request(Path(tmp)))
            self.assertEqual(run.call_count, 4)

    def test_host_retry_rejected_before_owner_prompt(self) -> None:
        from coding_tools_mcp.errors import ToolFailure

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch.dict(os.environ, {"DEVMCP_CONFIG_DIR": str(root / "config")}):
                runtime = Runtime(
                    root, transport="http", persist_project_selection=False
                )
                try:
                    with patch.object(approval, "authorize_host") as auth:
                        with self.assertRaises(ToolFailure) as caught:
                            runtime.antigravity_delegate(
                                {
                                    "prompt": "Do not repeat.",
                                    "delegate_mode": "host",
                                    "retry_transient": True,
                                }
                            )
                        self.assertEqual(caught.exception.code, "INVALID_ARGUMENT")
                        auth.assert_not_called()
                finally:
                    runtime.close()

    def test_os_policy_requires_password_not_cached_or_implicit_grant(self) -> None:
        doc = Path(__file__).resolve().parent.parent / (
            "contrib/polkit/io.github.devmcp_runtime.antigravity.host.policy"
        )
        root = ET.parse(doc).getroot()
        action = root.find("action")
        self.assertIsNotNone(action)
        self.assertEqual(action.attrib["id"], approval.ACTION)
        defaults = action.find("defaults")
        self.assertEqual(defaults.findtext("allow_any"), "no")
        self.assertEqual(defaults.findtext("allow_inactive"), "no")
        self.assertEqual(defaults.findtext("allow_active"), "auth_self")

    def test_http_runtime_uses_server_request_identity(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch.dict(os.environ, {"DEVMCP_CONFIG_DIR": str(root / "config")}):
                runtime = Runtime(
                    root, transport="http", persist_project_selection=False
                )
                try:
                    runtime.request_context.http_principal = (
                        "oauth-client:verified-test-client"
                    )
                    runtime.request_context.logical_context_id = (
                        "ctx_verified_exact_context"
                    )
                    with patch.object(
                        approval, "authorize_host", return_value=True
                    ) as auth:
                        self.assertTrue(
                            runtime._antigravity_host_owner_authorized(
                                selected_root=root,
                                prompt="Check",
                                mode="verify",
                                guidance_step=True,
                                guidance_session=False,
                                timeout_seconds=30,
                                retry_transient=False,
                            )
                        )
                        self.assertEqual(
                            auth.call_args.kwargs["principal"],
                            "oauth-client:verified-test-client",
                        )
                        self.assertEqual(
                            auth.call_args.kwargs["context_id"],
                            "ctx_verified_exact_context",
                        )
                finally:
                    runtime.close()


if __name__ == "__main__":
    unittest.main()
