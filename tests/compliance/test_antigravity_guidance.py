"""Regression checks for the no-input Antigravity visual guide."""

import json
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from coding_tools_mcp import antigravity_guidance as guide


def _system_python_has_pillow() -> bool:
    try:
        check = subprocess.run(
            [str(guide.SYSTEM_PYTHON), "-c", "import PIL"],
            capture_output=True,
            timeout=5,
        )
    except OSError:
        return False
    return check.returncode == 0


class AntigravityGuidanceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.run_dir = Path(self.tmp.name)

    @staticmethod
    def marks() -> list[dict]:
        return [
            {"type": "arrow", "x": 100, "y": 150, "x2": 200, "y2": 80},
            {
                "type": "text",
                "x": 100,
                "y": 200,
                "text": "Шаг 1: Нажми сюда",
                "fontSize": 26,
            },
            {"type": "rect", "x": 190, "y": 60, "w": 80, "h": 40},
        ]

    def decision(self, name: str, args: dict) -> str:
        return guide.policy({"toolCall": {"name": name, "args": args}}, self.run_dir)[
            "decision"
        ]

    def test_hook_allows_only_picture_and_safe_commands(self) -> None:
        cmd = guide._guide_command()
        self.assertEqual(
            self.decision("run_command", {"CommandLine": f"{cmd} capture"}), "allow"
        )
        self.assertEqual(
            self.decision("run_command", {"CommandLine": f"{cmd} status"}), "allow"
        )
        show = (
            f"{cmd} show-and-capture '{json.dumps(self.marks(), ensure_ascii=False)}'"
        )
        self.assertEqual(self.decision("run_command", {"CommandLine": show}), "allow")
        self.assertEqual(
            self.decision("read_file", {"Path": str(self.run_dir / "before.png")}),
            "allow",
        )
        self.assertEqual(
            self.decision(
                "view_file", {"AbsolutePath": str(self.run_dir / "overlay.png")}
            ),
            "allow",
        )

    def test_hook_denies_mouse_shell_browser_writes_and_injections(self) -> None:
        cmd = guide._guide_command()
        forbidden = [
            "xdotool mousemove 100 200",
            "ydotool click 1",
            f"{cmd} capture; xdotool mousemove 10 10",
            f"{cmd} status && touch /tmp/unexpected",
            f"{cmd} show-and-capture '[]'",
            f'{cmd} show-and-capture \'[{{"type":"arrow","x":1,"y":2,"x2":3,"y2":4}}]\'',
            f"{cmd} show-and-capture '$(touch /tmp/unexpected)'",
        ]
        for attempt in forbidden:
            with self.subTest(attempt=attempt):
                self.assertEqual(
                    self.decision("run_command", {"CommandLine": attempt}), "deny"
                )
        self.assertEqual(self.decision("browser_click", {"x": 1}), "deny")
        self.assertEqual(
            self.decision("write_to_file", {"TargetFile": "/tmp/a"}), "deny"
        )
        self.assertEqual(self.decision("manage_task", {"Action": "send_input"}), "deny")
        self.assertEqual(
            self.decision("read_file", {"Path": "/home/user/.ssh/id_ed25519"}), "deny"
        )
        self.assertEqual(
            self.decision("read_file", {"Path": str(self.run_dir / "../outside.png")}),
            "deny",
        )

    @unittest.skipUnless(_system_python_has_pillow(), "system Python has no Pillow")
    def test_workspace_hook_is_scoped_not_global(self) -> None:
        root = self.run_dir / "guided"
        self.assertEqual(guide.prepare_workspace(root), root)
        config = json.loads((root / ".agents/hooks.json").read_text())
        hook = config["devmcp-guidance-only"]["PreToolUse"][0]
        self.assertEqual(hook["matcher"], "*")
        self.assertIn(str(Path(guide.__file__).resolve()), hook["hooks"][0]["command"])
        self.assertIn(sys.executable, hook["hooks"][0]["command"])

    def test_prompt_is_stepwise_not_gui_automation(self) -> None:
        prompt = guide.guided_prompt("Найди Add", self.run_dir)
        self.assertIn("НЕ двигай мышь", prompt)
        self.assertIn("show-and-capture", prompt)
        self.assertIn(str(self.run_dir / "before.png"), prompt)
        self.assertIn("Найди Add", prompt)

    def test_session_explicitly_opted_in_and_command_allowlisted(self) -> None:
        cmd = guide._guide_command()
        wait = f"{cmd} wait-change 45"
        finish = f"{cmd} finish"
        self.assertEqual(self.decision("run_command", {"CommandLine": wait}), "deny")
        with patch.dict("os.environ", {guide.SESSION_ENV: "1"}):
            self.assertEqual(
                self.decision("run_command", {"CommandLine": wait}), "allow"
            )
            self.assertEqual(
                self.decision("run_command", {"CommandLine": finish}), "allow"
            )
            self.assertEqual(
                self.decision("run_command", {"CommandLine": f"{wait}; echo unsafe"}),
                "deny",
            )
            self.assertEqual(
                self.decision("run_command", {"CommandLine": f"{cmd} wait-change 999"}),
                "deny",
            )
            self.assertEqual(self.decision("browser_click", {"x": 12}), "deny")
            self.assertEqual(
                self.decision("run_command", {"CommandLine": "xdotool click 1"}), "deny"
            )
            self.assertEqual(
                self.decision("web_search", {"query": "ChatGPT plugin refresh button"}),
                "allow",
            )
            self.assertEqual(
                self.decision("web_search", {"query": "john@example.com"}), "deny"
            )

    def test_session_prompt_preserves_entire_goal_and_loop(self) -> None:
        prompt = guide.guided_session_prompt("Обновить DevMCP", self.run_dir)
        self.assertIn("Обновить DevMCP", prompt)
        self.assertIn("wait-change 45", prompt)
        self.assertIn("show-and-capture", prompt)
        self.assertIn("НЕ читай overlay.png второй раз", prompt)
        self.assertIn("НЕ трогай", prompt)
        self.assertIn("finish", prompt)

    def test_screen_transition_ignores_tiny_pointer_but_detects_menu(self) -> None:
        try:
            from PIL import Image, ImageDraw
        except ImportError:
            self.skipTest("Pillow available in the system Shotguide interpreter")
        before = self.run_dir / "baseline.png"
        candidate = self.run_dir / "candidate.png"
        Image.new("RGB", (1000, 720), (50, 50, 50)).save(before)
        arrow = {"x2": 500, "y2": 360}
        with Image.open(before) as initial:
            tiny = initial.copy()
            ImageDraw.Draw(tiny).rectangle((500, 360, 516, 376), fill="white")
            tiny.save(candidate)
            self.assertFalse(guide._screen_changed(before, candidate, arrow))
            menu = initial.copy()
            ImageDraw.Draw(menu).rectangle((470, 350, 670, 520), fill="white")
            menu.save(candidate)
            self.assertTrue(guide._screen_changed(before, candidate, arrow))

    def test_wait_change_keeps_overlay_and_advances_only_after_two_changes(
        self,
    ) -> None:
        (self.run_dir / "overlay.png").write_bytes(b"PNG")
        (self.run_dir / "marks.json").write_text(json.dumps(self.marks()))
        (self.run_dir / "state.json").write_text(
            json.dumps({"steps": 1, "transitions": 0})
        )
        calls = []

        def capture(*args: str):
            calls.append(args[0])
            if args[0] == "capture":
                Path(args[1]).write_bytes(b"PNG")

        with (
            patch.object(guide, "_shotguide", side_effect=capture),
            patch.object(guide, "_screen_changed", side_effect=[False, True, True]),
            patch.object(guide.time, "sleep"),
        ):
            result = guide.wait_for_user_change(self.run_dir, 5)
        self.assertTrue(result["changed"])
        self.assertEqual(result["transitions"], 1)
        self.assertIn("show", calls)
        self.assertIn("clear", calls)
        self.assertFalse((self.run_dir / "watch.png").exists())

    def test_finish_requires_prior_verified_step_and_transition(self) -> None:
        with patch.dict(
            "os.environ",
            {"DEVMCP_AGY_GUIDE_RUN_DIR": str(self.run_dir), guide.SESSION_ENV: "1"},
        ):
            (self.run_dir / "state.json").write_text(
                json.dumps({"steps": 1, "transitions": 0})
            )
            (self.run_dir / "evidence.json").write_text(
                json.dumps({"visual_confirmed": True, "count": 2})
            )
            with patch.object(guide, "_shotguide"):
                self.assertEqual(guide.guide_cli("finish"), 1)
                self.assertFalse((self.run_dir / "finished.json").exists())
                (self.run_dir / "state.json").write_text(
                    json.dumps({"steps": 2, "transitions": 1})
                )
                self.assertEqual(guide.guide_cli("finish"), 0)
                self.assertTrue((self.run_dir / "finished.json").exists())

    def test_redrawing_one_screen_does_not_consume_navigation_steps(self) -> None:
        with patch.dict(
            "os.environ",
            {
                "DEVMCP_AGY_GUIDE_RUN_DIR": str(self.run_dir),
                guide.SESSION_ENV: "1",
            },
        ):
            (self.run_dir / "before.png").write_bytes(b"baseline")
            with (
                patch.object(guide, "_shotguide") as shotguide,
                patch.object(guide, "_pixel_visible", return_value=True),
                patch.object(guide, "_text_visible", return_value=True),
            ):
                shotguide.return_value.stdout = '{"ok":true,"count":2}'
                marks = json.dumps(self.marks(), ensure_ascii=False)
                self.assertEqual(guide.guide_cli("show-and-capture", marks), 0)
                self.assertEqual(guide.guide_cli("show-and-capture", marks), 0)
            state = json.loads((self.run_dir / "state.json").read_text())
            self.assertEqual(state["steps"], 1)
            self.assertEqual(state["render_count"], 2)
            state["transitions"] = 1
            (self.run_dir / "state.json").write_text(json.dumps(state))
            with (
                patch.object(guide, "_shotguide") as shotguide,
                patch.object(guide, "_pixel_visible", return_value=True),
                patch.object(guide, "_text_visible", return_value=True),
            ):
                shotguide.return_value.stdout = '{"ok":true,"count":2}'
                self.assertEqual(guide.guide_cli("show-and-capture", marks), 0)
            state = json.loads((self.run_dir / "state.json").read_text())
            self.assertEqual(state["steps"], 2)
            self.assertEqual(state["render_count"], 3)

    def test_visible_arrow_is_required_for_success(self) -> None:
        marks = self.marks()
        with patch.dict("os.environ", {"DEVMCP_AGY_GUIDE_RUN_DIR": str(self.run_dir)}):
            (self.run_dir / "before.png").write_bytes(b"PNG baseline")
            with patch.object(guide, "_shotguide") as shotguide:
                shotguide.return_value.stdout = '{"ok":true,"count":3}'
                with patch.object(guide, "_pixel_visible", return_value=False):
                    self.assertEqual(
                        guide.guide_cli("show-and-capture", json.dumps(marks)), 2
                    )
            evidence = json.loads((self.run_dir / "evidence.json").read_text())
            self.assertFalse(evidence["visual_confirmed"])
