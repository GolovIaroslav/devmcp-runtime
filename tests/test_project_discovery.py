from __future__ import annotations

import subprocess
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from coding_tools_mcp.errors import JsonRpcError, ToolFailure
from coding_tools_mcp.server import Runtime


def create_git_repo(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", str(path)], check=True, capture_output=True)


class ProjectDiscoveryQueryTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "approved"
        self.first = self.root / "north" / "service"
        self.second = self.root / "south" / "service"
        self.unique = self.root / "unique"
        for path in (self.first, self.second, self.unique):
            create_git_repo(path)
        self.runtime = Runtime(
            self.first, project_roots=[self.root], persist_project_selection=False
        )
        self.addCleanup(self.runtime.close)

    def test_legacy_response_is_exactly_unchanged(self) -> None:
        baseline = self.runtime._discover_projects()
        self.assertEqual(
            self.runtime.list_projects({}),
            {
                "projects": baseline,
                "active_project": self.runtime.active_project,
                "project_roots": [str(self.root.resolve())],
            },
        )
        self.assertNotIn("total_matches", self.runtime.list_projects({}))
        self.assertEqual(
            self.runtime.call_tool("list_projects", {})["structuredContent"][
                "projects"
            ],
            baseline,
        )

    def test_case_insensitive_query_and_duplicate_names(self) -> None:
        response = self.runtime.list_projects({"query": "SeRvIcE"})
        self.assertEqual(
            [item["relative_path"] for item in response["projects"]],
            ["north/service", "south/service"],
        )
        self.assertEqual(response["total_matches"], 2)
        self.assertFalse(response["truncated"])
        self.assertEqual(
            [
                item["relative_path"]
                for item in self.runtime.list_projects({"query": "NORTH/SERVICE"})[
                    "projects"
                ]
            ],
            ["north/service"],
        )
        self.assertEqual(
            len(
                self.runtime.list_projects({"query": str(self.root).upper()})[
                    "projects"
                ]
            ),
            3,
        )

    def test_missing_query_and_typed_validation(self) -> None:
        response = self.runtime.list_projects({"query": "not-present"})
        self.assertEqual(response["projects"], [])
        self.assertEqual(response["total_matches"], 0)
        self.assertFalse(response["truncated"])
        for arguments in ({"query": ""}, {"query": "  "}, {"query": 3}, {"unknown": 1}):
            with self.subTest(arguments=arguments):
                with self.assertRaises(ToolFailure):
                    self.runtime.list_projects(arguments)
        with self.assertRaises(JsonRpcError) as invalid:
            self.runtime.call_tool("list_projects", {"query": 3})
        self.assertEqual(invalid.exception.data["code"], "INVALID_ARGUMENT")
        rejected = self.runtime.call_tool("list_projects", {"query": " "})
        self.assertTrue(rejected["isError"])
        self.assertEqual(
            rejected["structuredContent"]["error"]["category"], "validation"
        )

    def test_limit_is_stable_after_filtering(self) -> None:
        for index in range(51):
            create_git_repo(self.root / f"bulk-{index:02d}")
        response = self.runtime.list_projects({"query": "bulk-"})
        self.assertEqual(response["total_matches"], 51)
        self.assertTrue(response["truncated"])
        self.assertEqual(len(response["projects"]), 50)
        self.assertEqual(response["projects"][0]["relative_path"], "bulk-00")
        self.assertEqual(response["projects"][-1]["relative_path"], "bulk-49")
        single = self.runtime.list_projects({"query": "bulk-", "max_results": 1})
        self.assertEqual(single["total_matches"], 51)
        self.assertTrue(single["truncated"])
        self.assertEqual([r["relative_path"] for r in single["projects"]], ["bulk-00"])
        full = self.runtime.list_projects({"query": "bulk-", "max_results": 100})
        self.assertEqual(len(full["projects"]), 51)
        self.assertFalse(full["truncated"])

    def test_query_does_not_widen_authority(self) -> None:
        outside = self.root.parent / "secret-project"
        create_git_repo(outside)
        self.assertEqual(
            self.runtime.list_projects({"query": "secret-project"})["projects"], []
        )
        self.assertEqual(self.runtime.active_project["path"], str(self.first.resolve()))
        self.assertEqual(
            self.runtime.list_projects({"path": str(outside)})["projects"], []
        )
        self.assertEqual(self.runtime.project_roots, (self.root.resolve(),))

    def test_symlink_escape_is_not_discovered(self) -> None:
        outside = self.root.parent / "secret-project"
        create_git_repo(outside)
        escape = self.root / "escape"
        try:
            escape.symlink_to(outside, target_is_directory=True)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"directory symlink unavailable: {exc}")
        self.assertEqual(
            self.runtime.list_projects({"query": "secret-project"})["projects"], []
        )
        self.assertEqual(
            self.runtime.list_projects({"path": str(escape)})["projects"], []
        )

    def test_exact_canonical_path_and_combined_filters(self) -> None:
        first = str(self.first.resolve())
        second = str(self.second.resolve())
        exact = self.runtime.list_projects({"path": first})
        self.assertEqual(exact["total_matches"], 1)
        self.assertFalse(exact["truncated"])
        self.assertEqual([r["path"] for r in exact["projects"]], [first])
        self.assertEqual(
            self.runtime.list_projects({"path": second})["total_matches"], 1
        )
        self.assertEqual(
            self.runtime.list_projects({"path": first + "/"})["projects"], []
        )
        matching = self.runtime.list_projects({"query": "SERVICE", "path": first})
        self.assertEqual([r["path"] for r in matching["projects"]], [first])
        mismatch = self.runtime.list_projects({"query": "south", "path": first})
        self.assertEqual(mismatch["projects"], [])
        self.assertEqual(mismatch["total_matches"], 0)
        self.assertFalse(mismatch["truncated"])
        self.assertEqual(self.runtime.active_project["path"], first)

    def test_compact_keeps_ids_for_duplicate_name_selection(self) -> None:
        result = self.runtime.list_projects({"compact": True})
        self.assertEqual(result["total_matches"], 3)
        self.assertFalse(result["truncated"])
        records = result["projects"]
        self.assertEqual(
            [r["relative_path"] for r in records],
            ["north/service", "south/service", "unique"],
        )
        self.assertTrue(
            all(set(r) == {"id", "name", "relative_path", "path"} for r in records)
        )
        self.assertEqual(records[0]["name"], records[1]["name"])
        self.assertNotEqual(records[0]["id"], records[1]["id"])
        selected = self.runtime.select_project({"project": records[1]["id"]})
        self.assertEqual(selected["path"], records[1]["path"])

    def test_limit_and_compact_without_query(self) -> None:
        small = self.runtime.list_projects({"max_results": 1})
        self.assertEqual(small["total_matches"], 3)
        self.assertTrue(small["truncated"])
        self.assertEqual(small["projects"][0]["relative_path"], "north/service")
        self.assertIn("authority_files", small["projects"][0])
        full = self.runtime.list_projects({"compact": False, "max_results": 100})
        self.assertEqual(full["projects"], self.runtime._discover_projects())
        self.assertEqual(full["total_matches"], 3)
        self.assertFalse(full["truncated"])
        literal = self.runtime.list_projects({"query": ".*"})
        self.assertEqual(literal["projects"], [])
        self.assertEqual(literal["total_matches"], 0)
        self.assertFalse(literal["truncated"])

    def test_invalid_optional_inputs_direct_and_tool_handler(self) -> None:
        invalid = (
            {"path": ""},
            {"path": "  "},
            {"path": "relative/repository"},
            {"path": "../relative"},
            {"path": 7},
            {"path": None},
            {"max_results": 0},
            {"max_results": 101},
            {"max_results": True},
            {"max_results": "5"},
            {"max_results": 2.5},
            {"compact": "true"},
            {"compact": 0},
            {"query": None},
            {"query": "  "},
            {"unexpected": True},
        )
        for arguments in invalid:
            with self.subTest(arguments=arguments):
                with self.assertRaises(ToolFailure) as direct:
                    self.runtime.list_projects(arguments)
                self.assertEqual(direct.exception.code, "INVALID_ARGUMENT")
                self.assertEqual(direct.exception.category, "validation")
                try:
                    result = self.runtime.call_tool("list_projects", arguments)
                except JsonRpcError as rpc:
                    self.assertEqual(rpc.code, -32602)
                    self.assertEqual(rpc.data["code"], "INVALID_ARGUMENT")
                else:
                    self.assertTrue(result["isError"])
                    error = result["structuredContent"]["error"]
                    self.assertEqual(error["code"], "INVALID_ARGUMENT")
                    self.assertEqual(error["category"], "validation")

    def test_tool_metadata_keeps_task_scope_and_active_project(self) -> None:
        request = {
            "query": "service",
            "max_results": 1,
            "compact": True,
            "task_scope_id": "discovery-regression-001",
        }
        result = self.runtime.call_tool("list_projects", request)
        self.assertFalse(result["isError"])
        payload = result["structuredContent"]
        self.assertEqual(payload["task_scope_id"], request["task_scope_id"])
        self.assertEqual(payload["active_project"], self.runtime.active_project)
        self.assertEqual(payload["project_roots"], [str(self.root.resolve())])
