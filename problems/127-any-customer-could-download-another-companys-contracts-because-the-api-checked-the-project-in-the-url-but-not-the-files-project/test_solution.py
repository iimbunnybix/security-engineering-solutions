import unittest

from solution import (
    DocumentStore,
    Forbidden,
    NotFound,
    StoredFile,
    delete,
    download,
    naive_download,
)

ATTACKER_PROJECT = 1
VICTIM_PROJECT = 2
ATTACKER = "mallory@tinyco.example"
VICTIM = "vera@bigcorp.example"
ATTACKER_FILE = 10
VICTIM_FILE = 20
CONTRACT = b"BigCorp supplier contract, confidential"


def sample_store() -> DocumentStore:
    store = DocumentStore()
    store.add_member(ATTACKER_PROJECT, ATTACKER)
    store.add_member(VICTIM_PROJECT, VICTIM)
    store.add_file(StoredFile(ATTACKER_FILE, ATTACKER_PROJECT, "notes.txt", b"my notes"))
    store.add_file(StoredFile(VICTIM_FILE, VICTIM_PROJECT, "contract.pdf", CONTRACT))
    return store


class ReproduceProblem(unittest.TestCase):
    def test_attacker_downloads_victim_file_through_own_project(self):
        content = naive_download(sample_store(), ATTACKER, ATTACKER_PROJECT, VICTIM_FILE)
        self.assertEqual(content, CONTRACT)

    def test_direct_request_for_victim_project_was_already_refused(self):
        with self.assertRaises(Forbidden):
            naive_download(sample_store(), ATTACKER, VICTIM_PROJECT, VICTIM_FILE)


class FixScopedDownload(unittest.TestCase):
    def test_other_projects_file_is_not_found_through_own_project(self):
        with self.assertRaises(NotFound):
            download(sample_store(), ATTACKER, ATTACKER_PROJECT, VICTIM_FILE)

    def test_other_projects_file_looks_the_same_as_a_missing_file(self):
        store = sample_store()
        with self.assertRaises(NotFound) as other_project:
            download(store, ATTACKER, ATTACKER_PROJECT, VICTIM_FILE)
        with self.assertRaises(NotFound) as missing:
            download(store, ATTACKER, ATTACKER_PROJECT, 999)
        self.assertEqual(type(other_project.exception), type(missing.exception))

    def test_member_downloads_own_projects_file(self):
        self.assertEqual(download(sample_store(), VICTIM, VICTIM_PROJECT, VICTIM_FILE), CONTRACT)

    def test_non_member_is_forbidden(self):
        with self.assertRaises(Forbidden):
            download(sample_store(), ATTACKER, VICTIM_PROJECT, VICTIM_FILE)


class FixScopedDelete(unittest.TestCase):
    def test_attacker_cannot_delete_victim_file_through_own_project(self):
        store = sample_store()
        with self.assertRaises(NotFound):
            delete(store, ATTACKER, ATTACKER_PROJECT, VICTIM_FILE)
        self.assertIn(VICTIM_FILE, store.files)

    def test_member_deletes_own_projects_file(self):
        store = sample_store()
        delete(store, ATTACKER, ATTACKER_PROJECT, ATTACKER_FILE)
        self.assertNotIn(ATTACKER_FILE, store.files)


if __name__ == "__main__":
    unittest.main()
