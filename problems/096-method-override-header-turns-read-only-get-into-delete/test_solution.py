import unittest

from solution import (BadRequest, Forbidden, ProjectStore, Request, handle, naive_handle)

READ_ONLY = frozenset({"read"})
READ_WRITE = frozenset({"read", "write"})
PROJECT_ID = 7
PROJECT_PATH = f"/projects/{PROJECT_ID}"


def make_store() -> ProjectStore:
    return ProjectStore({PROJECT_ID: "Website redesign", 8: "Mobile app"})


def make_request(method: str, scopes: frozenset[str], override: str | None = None,
                 header_name: str = "X-HTTP-Method-Override") -> Request:
    headers = {header_name: override} if override is not None else {}
    return Request(method, PROJECT_PATH, scopes, headers)


class ReproduceProblem(unittest.TestCase):
    def test_read_only_key_deletes_project_with_override_on_get(self):
        store = make_store()
        result = naive_handle(store, make_request("GET", READ_ONLY, "DELETE"))
        self.assertEqual(result, "deleted")
        self.assertNotIn(PROJECT_ID, store.projects)

    def test_lowercase_header_name_works_for_the_attack_too(self):
        store = make_store()
        naive_handle(store, make_request("GET", READ_ONLY, "delete", "x-http-method-override"))
        self.assertNotIn(PROJECT_ID, store.projects)


class FixSingleEffectiveMethod(unittest.TestCase):
    def test_override_on_get_is_rejected_and_nothing_is_deleted(self):
        store = make_store()
        with self.assertRaises(BadRequest):
            handle(store, make_request("GET", READ_ONLY, "DELETE"))
        self.assertIn(PROJECT_ID, store.projects)

    def test_override_on_head_is_rejected(self):
        with self.assertRaises(BadRequest):
            handle(make_store(), make_request("HEAD", READ_ONLY, "DELETE"))

    def test_read_only_key_cannot_delete_through_post_override(self):
        store = make_store()
        with self.assertRaises(Forbidden):
            handle(store, make_request("POST", READ_ONLY, "DELETE"))
        self.assertIn(PROJECT_ID, store.projects)

    def test_write_key_can_delete_through_post_override(self):
        store = make_store()
        self.assertEqual(handle(store, make_request("POST", READ_WRITE, " delete ")), "deleted")
        self.assertNotIn(PROJECT_ID, store.projects)

    def test_post_cannot_be_overridden_to_get(self):
        with self.assertRaises(BadRequest):
            handle(make_store(), make_request("POST", READ_ONLY, "GET"))

    def test_unknown_override_target_is_rejected(self):
        with self.assertRaises(BadRequest):
            handle(make_store(), make_request("POST", READ_WRITE, "TRACE"))

    def test_read_only_key_can_still_read(self):
        self.assertEqual(handle(make_store(), make_request("GET", READ_ONLY)), "Website redesign")

    def test_read_only_key_cannot_send_plain_delete(self):
        with self.assertRaises(Forbidden):
            handle(make_store(), make_request("DELETE", READ_ONLY))

    def test_write_key_can_send_plain_delete(self):
        self.assertEqual(handle(make_store(), make_request("DELETE", READ_WRITE)), "deleted")

    def test_empty_override_header_on_get_is_rejected(self):
        with self.assertRaises(BadRequest):
            handle(make_store(), make_request("GET", READ_ONLY, ""))


if __name__ == "__main__":
    unittest.main()
