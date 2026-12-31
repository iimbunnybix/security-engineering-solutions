import unittest

from solution import (FakeDeviceService, InvalidIdentifier, fixed_device_url,
                      gateway_delete_device, naive_device_url, path_segment, validate_device_id)

ATTACKER = "u-mallory"
VICTIM = "u-victim"
ATTACKER_DEVICE = "d-1a2b3c4d"
VICTIM_DEVICE = "d-9f8e7d6c"
DELETE_VICTIM_ACCOUNT = "../../../admin/users/" + VICTIM
DELETE_VICTIM_DEVICE = "../../" + VICTIM + "/devices/" + VICTIM_DEVICE


def make_service() -> FakeDeviceService:
    return FakeDeviceService(
        devices={ATTACKER: {ATTACKER_DEVICE}, VICTIM: {VICTIM_DEVICE}},
        accounts={ATTACKER, VICTIM})


def naive_delete(service, device_id):
    return gateway_delete_device(service, ATTACKER, device_id, build_url=naive_device_url)


class ReproduceProblem(unittest.TestCase):
    def test_dot_dot_device_id_deletes_another_users_account(self):
        service = make_service()
        self.assertEqual(naive_delete(service, DELETE_VICTIM_ACCOUNT), 204)
        self.assertNotIn(VICTIM, service.accounts)

    def test_dot_dot_device_id_deletes_another_users_device(self):
        service = make_service()
        self.assertEqual(naive_delete(service, DELETE_VICTIM_DEVICE), 204)
        self.assertEqual(service.devices[VICTIM], set())

    def test_encoding_alone_does_not_stop_dot_dot(self):
        self.assertEqual(path_segment(".."), "..")


class FixValidateAndEncode(unittest.TestCase):
    def test_own_device_can_still_be_deleted(self):
        service = make_service()
        self.assertEqual(gateway_delete_device(service, ATTACKER, ATTACKER_DEVICE), 204)
        self.assertEqual(service.devices[ATTACKER], set())

    def test_path_traversal_id_is_rejected_with_400(self):
        service = make_service()
        self.assertEqual(gateway_delete_device(service, ATTACKER, DELETE_VICTIM_ACCOUNT), 400)
        self.assertIn(VICTIM, service.accounts)

    def test_victims_device_id_alone_finds_nothing_under_the_attacker(self):
        service = make_service()
        self.assertEqual(gateway_delete_device(service, ATTACKER, VICTIM_DEVICE), 404)
        self.assertEqual(service.devices[VICTIM], {VICTIM_DEVICE})

    def test_encoded_and_special_characters_are_rejected(self):
        for device_id in ["..", "%2e%2e", "d-1a2b3c4d/x", "d-1a2b3c4d?x=1", "d-1A2B3C4D", ""]:
            with self.subTest(device_id=device_id):
                with self.assertRaises(InvalidIdentifier):
                    validate_device_id(device_id)

    def test_id_with_trailing_newline_is_rejected(self):
        with self.assertRaises(InvalidIdentifier):
            validate_device_id(ATTACKER_DEVICE + "\n")

    def test_user_id_segment_is_percent_encoded(self):
        url = fixed_device_url("a/b", ATTACKER_DEVICE)
        self.assertIn("/users/a%2Fb/devices/", url)


if __name__ == "__main__":
    unittest.main()
