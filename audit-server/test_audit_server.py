import os
import tempfile
import unittest

os.environ.setdefault("AUDIT_INGEST_TOKEN", "test-token")
os.environ.setdefault("AUDIT_ADMIN_PASSWORD", "test-password")
_module_temp = tempfile.TemporaryDirectory()
os.environ.setdefault(
    "AUDIT_DATABASE_PATH", os.path.join(_module_temp.name, "module-audit.sqlite3")
)

import audit_server


class AuditDatabaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = audit_server.AuditDatabase(os.path.join(self.temp.name, "audit.sqlite3"))
        self.db.initialize()

    def tearDown(self):
        self.temp.cleanup()

    def test_duplicate_nonce_is_idempotent(self):
        event = audit_server.normalized_event(
            "conn", {"nonce": "same", "id": "123", "conn_id": 7, "action": "new"}
        )
        self.assertTrue(self.db.insert(event))
        self.assertFalse(self.db.insert(event))
        self.assertEqual(len(self.db.recent_events()), 1)

    def test_session_aggregates_request_authorization_and_close(self):
        rows = []
        for payload in [
            {"nonce": "1", "id": "123", "uuid": "u", "conn_id": 9, "action": "new", "ip": "192.0.2.1"},
            {"nonce": "2", "id": "123", "uuid": "u", "conn_id": 9, "peer": ["456", "Tech"], "type": 0, "primary_auth": 1},
            {"nonce": "3", "id": "123", "uuid": "u", "conn_id": 9, "action": "close"},
        ]:
            event = audit_server.normalized_event("conn", payload)
            self.db.insert(event)
        rows = self.db.recent_events()
        sessions = audit_server.build_sessions(rows)
        self.assertEqual(len(sessions), 1)
        self.assertEqual(sessions[0]["peer_id"], "456")
        self.assertEqual(sessions[0]["source_ip"], "192.0.2.1")
        self.assertIsNotNone(sessions[0]["closed_at"])

    def test_file_event_contains_only_counts_and_bytes(self):
        event = audit_server.normalized_event(
            "file",
            {
                "nonce": "file",
                "id": "123",
                "peer_id": "456",
                "path": "C:/private/customer-list.xlsx",
                "info": '{"num":2,"total_bytes":300,"files":[["customer-list.xlsx",300]]}',
            },
        )
        self.assertEqual(event["file_count"], 2)
        self.assertEqual(event["total_bytes"], 300)
        self.assertNotIn("customer-list", event["payload_json"])

    def test_reused_connection_id_creates_a_new_session(self):
        for payload in [
            {"nonce": "old-new", "uuid": "u", "conn_id": 9, "action": "new"},
            {"nonce": "old-close", "uuid": "u", "conn_id": 9, "action": "close"},
            {"nonce": "new-new", "uuid": "u", "conn_id": 9, "action": "new"},
        ]:
            self.db.insert(audit_server.normalized_event("conn", payload))
        self.assertEqual(len(audit_server.build_sessions(self.db.recent_events())), 2)

    def test_invalid_numeric_metadata_is_safely_normalized(self):
        event = audit_server.normalized_event(
            "file", {"nonce": "bad", "info": {"num": "no", "total_bytes": -1}}
        )
        self.assertEqual(event["file_count"], 0)
        self.assertEqual(event["total_bytes"], 0)


if __name__ == "__main__":
    unittest.main()
