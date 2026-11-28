from __future__ import annotations

import threading
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from coding_tools_mcp.protocol import dispatch_rpc
from coding_tools_mcp.server import Runtime
from coding_tools_mcp.session_state import LogicalContextRegistry, SharedJobRegistry
from coding_tools_mcp.transport_http import HTTPSessionManager


def cancellation(request_id: str | int, **extra: str) -> dict:
    return {
        "jsonrpc": "2.0",
        "method": "notifications/cancelled",
        "params": {"requestId": request_id, "reason": "test", **extra},
    }


class RequestCancellationScopeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.contexts = LogicalContextRegistry()
        self.jobs = SharedJobRegistry(context_registry=self.contexts)
        self.runtimes: list[Runtime] = []
        self.workers: list[tuple[Runtime, threading.Thread, str | int]] = []

    def tearDown(self) -> None:
        for runtime, thread, req_id in self.workers:
            if thread.is_alive():
                with runtime.request_sessions_lock:
                    event = runtime.request_cancel_events.get(req_id)
                if event is not None:
                    event.set()
                thread.join(timeout=3)
        for runtime in self.runtimes:
            runtime.close()
        self.jobs.close()
        self.contexts.close()
        self.temp.cleanup()

    def runtime(self, transport: str = "http") -> Runtime:
        runtime = Runtime(
            workspace=self.root,
            transport=transport,
            sandbox_backend="unsafe",
            logical_context_registry=self.contexts if transport == "http" else None,
            shared_job_registry=self.jobs if transport == "http" else None,
            persist_project_selection=False,
        )
        runtime.initialized = True
        self.runtimes.append(runtime)
        return runtime

    def start_wait(
        self, runtime: Runtime, req_id: str | int, context: str | None = None
    ):
        result: dict = {}
        args = {"seconds": 3, "timeout_seconds": 3}
        if context:
            args["context_id"] = context

        def run():
            result["response"] = dispatch_rpc(
                runtime,
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "tools/call",
                    "params": {"name": "wait_for_external", "arguments": args},
                },
            )

        worker = threading.Thread(target=run)
        worker.start()
        self.workers.append((runtime, worker, req_id))
        for _ in range(180):
            with runtime.request_sessions_lock:
                if req_id in runtime.request_cancel_events:
                    return worker, result
            if not worker.is_alive():
                break
            time.sleep(0.01)
        self.fail("request never reached cancellable handler")

    def test_standard_http_cancel_uses_transport_scope_not_body_context(self) -> None:
        manager = HTTPSessionManager(lambda: self.runtime())
        owner = manager.create()
        outsider = manager.create()
        manager.release(owner.http_session_id)
        manager.release(outsider.http_session_id)
        try:
            context = owner._ensure_logical_context()
            worker, result = self.start_wait(owner, "owner-request", context)
            self.assertIsNone(dispatch_rpc(outsider, cancellation("owner-request")))
            with owner.request_sessions_lock:
                self.assertFalse(owner.request_cancel_events["owner-request"].is_set())
            # An arbitrary context_id in the notification is never authority.
            self.assertIsNone(
                dispatch_rpc(
                    outsider, cancellation("owner-request", context_id=context)
                )
            )
            with owner.request_sessions_lock:
                self.assertFalse(owner.request_cancel_events["owner-request"].is_set())
            other_context = outsider._ensure_logical_context()
            other_worker, other_result = self.start_wait(
                outsider, "owner-request", other_context
            )
            self.assertIsNone(
                dispatch_rpc(
                    outsider, cancellation("owner-request", context_id=context)
                )
            )
            other_worker.join(timeout=2)
            self.assertFalse(other_worker.is_alive())
            self.assertEqual(
                other_result["response"]["result"]["structuredContent"]["status"],
                "cancelled",
            )
            with owner.request_sessions_lock:
                self.assertFalse(owner.request_cancel_events["owner-request"].is_set())
            self.assertIsNone(dispatch_rpc(owner, cancellation("owner-request")))
            worker.join(timeout=2)
            self.assertFalse(worker.is_alive())
            self.assertEqual(
                result["response"]["result"]["structuredContent"]["status"], "cancelled"
            )
        finally:
            manager.delete(owner.http_session_id)
            manager.delete(outsider.http_session_id)
            manager.close()

    def test_late_same_id_cannot_cancel_new_generation(self) -> None:
        runtime = self.runtime()
        owner = runtime._ensure_logical_context()
        first = runtime.call_tool(
            "server_info", {"context_id": owner}, request_id="reused"
        )
        self.assertFalse(first.get("isError", False))
        # The request ID is still a tombstone after its active event has been removed.
        self.assertNotIn("reused", runtime.request_cancel_events)
        with patch.object(runtime, "_ensure_context_mutation_workspace") as workspace:
            second = runtime.call_tool(
                "wait_for_external",
                {"seconds": 2, "timeout_seconds": 2, "context_id": owner},
                request_id="reused",
            )
            workspace.assert_not_called()
        self.assertEqual(
            second["structuredContent"]["error"]["code"], "REQUEST_ID_REUSED"
        )
        self.assertIsNone(dispatch_rpc(runtime, cancellation("reused")))
        self.assertNotIn("reused", runtime.request_cancel_events)

    def test_non_tool_request_id_cannot_be_reused_by_tool(self) -> None:
        runtime = self.runtime()
        owner = runtime._ensure_logical_context()
        listed = dispatch_rpc(
            runtime,
            {
                "jsonrpc": "2.0",
                "id": "list-then-tool",
                "method": "tools/list",
                "params": {},
            },
        )
        self.assertIn("result", listed)
        repeated = runtime.call_tool(
            "wait_for_external",
            {"seconds": 1, "timeout_seconds": 1, "context_id": owner},
            request_id="list-then-tool",
        )
        self.assertEqual(
            repeated["structuredContent"]["error"]["code"], "REQUEST_ID_REUSED"
        )
        self.assertIsNone(dispatch_rpc(runtime, cancellation("list-then-tool")))

    def test_mixed_logical_contexts_fail_closed_for_unbound_http_notifications(
        self,
    ) -> None:
        runtime = self.runtime()
        first_context = runtime._ensure_logical_context()
        second_context = self.contexts.create(
            self.root, self.root, self.root
        ).context_id
        worker, result = self.start_wait(runtime, 551, first_context)
        second = runtime.call_tool(
            "server_info", {"context_id": second_context}, request_id=552
        )
        self.assertFalse(second.get("isError", False))
        self.assertIsNone(dispatch_rpc(runtime, cancellation(551)))
        with runtime.request_sessions_lock:
            self.assertFalse(runtime.request_cancel_events[551].is_set())
        worker.join(timeout=4)
        self.assertFalse(worker.is_alive())
        self.assertEqual(
            result["response"]["result"]["structuredContent"]["status"], "completed"
        )

    def test_stdio_standard_notification_still_cancels(self) -> None:
        runtime = self.runtime(transport="stdio")
        worker, result = self.start_wait(runtime, "stdio-one")
        self.assertIsNone(dispatch_rpc(runtime, cancellation("stdio-one")))
        worker.join(timeout=2)
        self.assertFalse(worker.is_alive())
        self.assertEqual(
            result["response"]["result"]["structuredContent"]["status"], "cancelled"
        )

    def test_failed_handler_cleanup_is_tombstoned_and_duplicate_is_denied(self) -> None:
        runtime = self.runtime()
        owner = runtime._ensure_logical_context()
        runtime._tool_handlers["server_info"] = lambda args: 1 / 0
        result = runtime.call_tool(
            "server_info", {"context_id": owner}, request_id="failed-one"
        )
        self.assertEqual(result["structuredContent"]["error"]["code"], "INTERNAL_ERROR")
        with runtime.request_sessions_lock:
            self.assertNotIn("failed-one", runtime.request_cancel_events)
            self.assertNotIn("failed-one", runtime.request_owners)
            self.assertNotIn("failed-one", runtime.request_sessions)
        self.assertIsNone(dispatch_rpc(runtime, cancellation("failed-one")))
        retry = runtime.call_tool(
            "server_info", {"context_id": owner}, request_id="failed-one"
        )
        self.assertEqual(
            retry["structuredContent"]["error"]["code"], "REQUEST_ID_REUSED"
        )

    def test_broken_http_response_does_not_cancel_and_session_delete_revokes(
        self,
    ) -> None:
        from types import SimpleNamespace
        from coding_tools_mcp.server import MCPHandler

        manager = HTTPSessionManager(lambda: self.runtime())
        runtime = manager.create()
        session_id = runtime.http_session_id
        manager.release(session_id)
        try:
            owner = runtime._ensure_logical_context()
            worker, result = self.start_wait(runtime, "disconnect", owner)

            def broken_write(_data: bytes) -> None:
                raise BrokenPipeError("synthetic client disconnect")

            handler = object.__new__(MCPHandler)
            handler.wfile = SimpleNamespace(write=broken_write)
            handler.close_connection = False
            handler._write_body_safely(b"synthetic response")
            self.assertTrue(handler.close_connection)
            with runtime.request_sessions_lock:
                self.assertFalse(runtime.request_cancel_events["disconnect"].is_set())
            self.assertIsNone(dispatch_rpc(runtime, cancellation("disconnect")))
            worker.join(timeout=2)
            self.assertFalse(worker.is_alive())
            self.assertEqual(
                result["response"]["result"]["structuredContent"]["status"], "cancelled"
            )
            self.assertTrue(manager.delete(session_id))
            self.assertIsNone(manager.get(session_id))
        finally:
            manager.close()

    def test_history_memory_is_bounded_and_fails_closed(self) -> None:
        runtime = self.runtime()
        owner = runtime._ensure_logical_context()
        with patch("coding_tools_mcp.server.MAX_CANCEL_REQUEST_HISTORY", 2):
            for req in ("one", "two"):
                self.assertFalse(
                    runtime.call_tool(
                        "server_info",
                        {"context_id": owner},
                        request_id=req,
                    ).get("isError", False)
                )
            third = runtime.call_tool(
                "server_info", {"context_id": owner}, request_id="three"
            )
            self.assertEqual(
                third["structuredContent"]["error"]["code"], "REQUEST_ID_HISTORY_FULL"
            )


if __name__ == "__main__":
    unittest.main()
