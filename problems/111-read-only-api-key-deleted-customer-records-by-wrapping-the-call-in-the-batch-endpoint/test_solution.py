import unittest

from solution import (HTTP_BAD_REQUEST, HTTP_FORBIDDEN, HTTP_NOT_FOUND, HTTP_OK,
                      MAX_BATCH_OPERATIONS, ApiKey, CustomerStore, Request, handle,
                      naive_handle)


def make_store() -> CustomerStore:
    return CustomerStore({"c-1": "Acme", "c-2": "Globex", "c-3": "Initech"})


def reporting_key() -> ApiKey:
    return ApiKey("reporting-dashboard", {"customers:read"})


def admin_key() -> ApiKey:
    return ApiKey("crm-sync", {"customers:read", "customers:write"})


def delete_request(customer_id: str) -> Request:
    return Request("DELETE", f"/customers/{customer_id}")


def batch_of(*operations: Request) -> Request:
    raw = [{"method": op.method, "path": op.path} for op in operations]
    return Request("POST", "/batch", {"operations": raw})


class ReproduceProblem(unittest.TestCase):
    def test_read_only_key_cannot_delete_directly(self):
        store = make_store()
        response = naive_handle(store, reporting_key(), delete_request("c-1"))
        self.assertEqual(response.status, HTTP_FORBIDDEN)
        self.assertIn("c-1", store.customers)

    def test_read_only_key_deletes_customers_through_the_batch_endpoint(self):
        store = make_store()
        naive_handle(store, reporting_key(),
                     batch_of(delete_request("c-1"), delete_request("c-2")))
        self.assertEqual(store.customers, {"c-3": "Initech"})


class FixAuthorizeEveryOperation(unittest.TestCase):
    def test_batched_delete_with_read_only_key_is_forbidden(self):
        store = make_store()
        response = handle(store, reporting_key(), batch_of(delete_request("c-1")))
        self.assertEqual(response.body[0].status, HTTP_FORBIDDEN)
        self.assertIn("c-1", store.customers)

    def test_allowed_operations_in_the_same_batch_still_run(self):
        store = make_store()
        response = handle(store, reporting_key(),
                          batch_of(Request("GET", "/customers"), delete_request("c-1")))
        statuses = [result.status for result in response.body]
        self.assertEqual(statuses, [HTTP_OK, HTTP_FORBIDDEN])
        self.assertEqual(response.body[0].body, ["c-1", "c-2", "c-3"])

    def test_key_with_write_scope_can_delete_in_a_batch(self):
        store = make_store()
        handle(store, admin_key(), batch_of(delete_request("c-1"), delete_request("c-2")))
        self.assertEqual(store.customers, {"c-3": "Initech"})

    def test_single_requests_behave_as_before(self):
        store = make_store()
        self.assertEqual(handle(store, reporting_key(), delete_request("c-1")).status,
                         HTTP_FORBIDDEN)
        self.assertEqual(handle(store, admin_key(), delete_request("c-1")).status, HTTP_OK)


class FixBatchLimits(unittest.TestCase):
    def test_nested_batch_is_refused(self):
        store = make_store()
        inner = Request("POST", "/batch")
        response = handle(store, admin_key(), batch_of(inner))
        self.assertEqual(response.body[0].status, HTTP_BAD_REQUEST)

    def test_unknown_route_inside_a_batch_is_not_found(self):
        response = handle(make_store(), admin_key(), batch_of(Request("GET", "/secrets")))
        self.assertEqual(response.body[0].status, HTTP_NOT_FOUND)

    def test_batch_over_the_limit_is_rejected_before_anything_runs(self):
        store = make_store()
        too_many = [delete_request("c-1")] * (MAX_BATCH_OPERATIONS + 1)
        response = handle(store, admin_key(), batch_of(*too_many))
        self.assertEqual(response.status, HTTP_BAD_REQUEST)
        self.assertIn("c-1", store.customers)

    def test_empty_batch_returns_no_results(self):
        response = handle(make_store(), admin_key(), batch_of())
        self.assertEqual((response.status, response.body), (HTTP_OK, []))


if __name__ == "__main__":
    unittest.main()
