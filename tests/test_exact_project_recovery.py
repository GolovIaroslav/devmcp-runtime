from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from coding_tools_mcp.server import Runtime
from coding_tools_mcp.errors import ToolFailure


class ExactProjectRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "approved"
        self.repo = self.root / "jobs" / "project-a"
        self.repo.mkdir(parents=True)
        subprocess.run(["git", "init", "-q", str(self.repo)], check=True)
        self.runtime = Runtime(
            self.repo, project_roots=[self.root], persist_project_selection=False
        )
        self.addCleanup(self.runtime.close)

    def test_exact_lookup_and_selection_do_not_scan_other_directories(self):
        with patch.object(
            self.runtime,
            "_discover_projects",
            side_effect=ToolFailure("OUTPUT_TOO_LARGE", "scan exceeded"),
        ):
            rows = self.runtime.list_projects(
                {"path": str(self.repo), "compact": True}
            )["projects"]
            self.assertEqual([x["path"] for x in rows], [str(self.repo)])
            self.assertEqual(
                self.runtime.select_project({"project": str(self.repo)})["path"],
                str(self.repo),
            )
            self.assertEqual(
                self.runtime.select_project({"project": rows[0]["id"]})["path"],
                str(self.repo),
            )

    def test_exact_lookup_preserves_root_symlink_nested_and_missing_restrictions(self):
        outside = Path(self.temp.name) / "outside"
        outside.mkdir()
        subprocess.run(["git", "init", "-q", str(outside)], check=True)
        alias = self.root / "alias"
        alias.symlink_to(outside, target_is_directory=True)
        nested = self.repo / "nested"
        nested.mkdir()
        subprocess.run(["git", "init", "-q", str(nested)], check=True)
        for target in [outside, alias, nested, self.root / "missing"]:
            with self.subTest(target=target):
                self.assertEqual(
                    self.runtime.list_projects({"path": str(target)})["projects"], []
                )
                with self.assertRaises(ToolFailure):
                    self.runtime.select_project({"project": str(target)})
        self.assertEqual(
            self.runtime.list_projects({"path": str(self.repo) + "/"})["projects"], []
        )
