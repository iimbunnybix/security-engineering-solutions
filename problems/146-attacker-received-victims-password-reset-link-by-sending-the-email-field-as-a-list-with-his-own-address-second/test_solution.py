import unittest

from solution import (GENERIC_RESPONSE, Account, BadRequest, FakeMailer, ResetService,
                      naive_request_reset, request_reset)

VICTIM_EMAIL = "Asha.Rao@shop.example"
ATTACKER_EMAIL = "attacker@evil.example"
LIST_ATTACK = {"email": [VICTIM_EMAIL.lower(), ATTACKER_EMAIL]}


def make_service() -> ResetService:
    return ResetService(accounts=[Account("u-asha", VICTIM_EMAIL)], mailer=FakeMailer())


class ReproduceProblem(unittest.TestCase):
    def test_attacker_receives_a_reset_link_for_the_victim(self):
        service = make_service()
        naive_request_reset(service, LIST_ATTACK)
        stolen_tokens = service.mailer.tokens_sent_to(ATTACKER_EMAIL)
        self.assertEqual(len(stolen_tokens), 1)
        self.assertEqual(service.user_for_token(stolen_tokens[0]), "u-asha")

    def test_link_goes_to_the_typed_address_not_the_stored_one(self):
        service = make_service()
        naive_request_reset(service, {"email": VICTIM_EMAIL.upper()})
        self.assertEqual(service.mailer.sent[0][0], VICTIM_EMAIL.upper())


class FixSingleAddressOnRecord(unittest.TestCase):
    def test_list_of_addresses_is_rejected(self):
        service = make_service()
        with self.assertRaises(BadRequest):
            request_reset(service, LIST_ATTACK)
        self.assertEqual(service.mailer.sent, [])

    def test_owner_gets_the_link_at_the_stored_address(self):
        service = make_service()
        request_reset(service, {"email": "  asha.rao@SHOP.example "})
        tokens = service.mailer.tokens_sent_to(VICTIM_EMAIL)
        self.assertEqual(len(tokens), 1)
        self.assertEqual(service.user_for_token(tokens[0]), "u-asha")

    def test_nothing_is_ever_sent_to_an_address_not_on_record(self):
        service = make_service()
        request_reset(service, {"email": VICTIM_EMAIL.upper()})
        self.assertEqual([to for to, _ in service.mailer.sent], [VICTIM_EMAIL])

    def test_unknown_address_gets_the_same_answer_and_no_email(self):
        service = make_service()
        self.assertEqual(request_reset(service, {"email": ATTACKER_EMAIL}), GENERIC_RESPONSE)
        self.assertEqual(service.mailer.sent, [])

    def test_other_non_string_shapes_are_rejected(self):
        for body in [{}, {"email": None}, {"email": {"$ne": ""}}, {"email": 42}, {"email": "  "}]:
            with self.subTest(body=body):
                with self.assertRaises(BadRequest):
                    request_reset(make_service(), body)

    def test_only_the_token_hash_is_stored(self):
        service = make_service()
        request_reset(service, {"email": VICTIM_EMAIL})
        token = service.mailer.sent[0][1]
        self.assertNotIn(token, service.token_hashes)


if __name__ == "__main__":
    unittest.main()
