import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "monitor"))

from ingest import should_skip_docker_line


class DockerNoiseFilterTests(unittest.TestCase):
    def test_skips_wazuh_indexer_stack_trace_continuation(self):
        self.assertTrue(
            should_skip_docker_line(
                "single-node-wazuh.indexer",
                "            at org.opensearch.action.search.TransportSearchAction.execute(TransportSearchAction.java:42)",
            )
        )

    def test_skips_wrapped_docker_json_stack_trace(self):
        import json

        wrapped = json.dumps({
            "log": "            at org.opensearch.action.search.TransportSearchAction.execute(TransportSearchAction.java:42)\\n",
            "time": "2026-12-25T08:47:35.044Z",
            "stream": "stderr",
        })
        self.assertTrue(should_skip_docker_line("single-node-wazuh.indexer", wrapped))

    def test_keeps_wazuh_indexer_exception_summary(self):
        self.assertFalse(
            should_skip_docker_line(
                "single-node-wazuh.indexer",
                "org.opensearch.OpenSearchTimeoutException: task timed out",
            )
        )

    def test_keeps_other_container_stack_trace(self):
        self.assertFalse(
            should_skip_docker_line(
                "callfare-api-1",
                "    at com.example.RequestHandler.handle(RequestHandler.java:12)",
            )
        )

    def test_keeps_wazuh_indexer_normal_log_lines(self):
        self.assertFalse(
            should_skip_docker_line(
                "single-node-wazuh.indexer",
                "[2026-12-25T08:47:35,044][INFO ][o.o.s.b.SearchBackpressureService] cancelling task",
            )
        )


if __name__ == "__main__":
    unittest.main()
