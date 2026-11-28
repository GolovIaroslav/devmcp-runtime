from __future__ import annotations

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from coding_tools_mcp.errors import ToolFailure
from coding_tools_mcp.server import Runtime, input_schemas


class AntigravityAuthorityDefaultTests(unittest.TestCase):
    def test_implicit_mode_never_selects_host_even_with_verify(self) -> None:
        with TemporaryDirectory() as tmp:
            repo = Path(tmp) / "not-a-git-repo"
            repo.mkdir()
            with patch.dict(
                "os.environ", {"DEVMCP_CONFIG_DIR": str(Path(tmp) / "config")}
            ):
                runtime = Runtime(repo, persist_project_selection=False)
                try:
                    with patch.object(
                        runtime,
                        "_antigravity_delegate_host",
                        side_effect=AssertionError("implicit host execution"),
                    ) as host:
                        with self.assertRaises(ToolFailure) as caught:
                            runtime.antigravity_delegate(
                                {"prompt": "Never run host.", "mode": "verify"}
                            )
                        self.assertEqual(caught.exception.code, "INVALID_STATE")
                        host.assert_not_called()
                finally:
                    runtime.close()

    def test_schema_exposes_fail_closed_default(self) -> None:
        schema = input_schemas()["antigravity_delegate"]
        self.assertEqual(schema["properties"]["delegate_mode"]["default"], "isolated")

    def test_explicit_host_requires_owner_grant_before_any_launch(self) -> None:
        with TemporaryDirectory() as tmp:
            repo = Path(tmp) / "project"
            repo.mkdir()
            with patch.dict(
                "os.environ", {"DEVMCP_CONFIG_DIR": str(Path(tmp) / "config")}
            ):
                runtime = Runtime(repo, persist_project_selection=False)
                try:
                    with (
                        patch.object(runtime, "_antigravity_delegate_host") as host,
                        patch.object(runtime, "_antigravity_binary") as binary,
                    ):
                        for extra in (
                            {},
                            {"mode": "verify"},
                            {"mode": "verify", "guidance_step": True},
                            {"mode": "verify", "guidance_session": True},
                            {
                                "mode": "verify",
                                "guidance_step": True,
                                "owner_approved": True,
                                "owner_grant": "pretend-owner-consent",
                                "approval_id": "accepted",
                                "server_authorized": True,
                            },
                        ):
                            with self.subTest(extra=extra):
                                with self.assertRaises(ToolFailure) as caught:
                                    runtime.antigravity_delegate(
                                        {
                                            "prompt": "Never start AGY.",
                                            "delegate_mode": "host",
                                            **extra,
                                        }
                                    )
                                self.assertEqual(caught.exception.code, "ACCESS_DENIED")
                        host.assert_not_called()
                        binary.assert_not_called()
                finally:
                    runtime.close()

    def test_explicit_host_mode_only_invokes_host_dispatch(self) -> None:
        with TemporaryDirectory() as tmp:
            repo = Path(tmp) / "project"
            repo.mkdir()
            with patch.dict(
                "os.environ", {"DEVMCP_CONFIG_DIR": str(Path(tmp) / "config")}
            ):
                runtime = Runtime(repo, persist_project_selection=False)
                try:
                    with (
                        patch.object(
                            runtime,
                            "_antigravity_host_owner_authorized",
                            return_value=True,
                        ),
                        patch.object(
                            runtime,
                            "_antigravity_delegate_host",
                            return_value={"delegate_mode": "host"},
                        ) as host,
                    ):
                        result = runtime.antigravity_delegate(
                            {
                                "prompt": "Explicit host.",
                                "delegate_mode": "host",
                                "mode": "verify",
                            }
                        )
                    self.assertEqual(result["delegate_mode"], "host")
                    host.assert_called_once()
                finally:
                    runtime.close()

    def test_guidance_does_not_implicitly_opt_in_host(self) -> None:
        with TemporaryDirectory() as tmp:
            repo = Path(tmp) / "project"
            repo.mkdir()
            with patch.dict(
                "os.environ", {"DEVMCP_CONFIG_DIR": str(Path(tmp) / "config")}
            ):
                runtime = Runtime(repo, persist_project_selection=False)
                try:
                    with patch.object(
                        runtime,
                        "_antigravity_delegate_host",
                        side_effect=AssertionError("implicit host execution"),
                    ) as host:
                        with self.assertRaises(ToolFailure) as caught:
                            runtime.antigravity_delegate(
                                {
                                    "prompt": "Find button.",
                                    "guidance_step": True,
                                    "mode": "verify",
                                }
                            )
                        self.assertEqual(caught.exception.code, "INVALID_ARGUMENT")
                        host.assert_not_called()
                finally:
                    runtime.close()


if __name__ == "__main__":
    unittest.main()
