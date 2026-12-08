import unittest

from solution import (NONCE_BYTES, TAG_BYTES, TamperedCiphertextError, decrypt, encrypt,
                      naive_decrypt, naive_encrypt, new_key, recover_with_known_plaintext,
                      split_message, xor_bytes)

KNOWN_NOTE = b"Reminder: dentist appointment on Tuesday at 10:00 with Dr Rao."
SECRET_NOTE = b"Bank PIN hint: grandma's birthday. Spare key under the plant."


class ReproduceProblem(unittest.TestCase):
    def setUp(self):
        self.key = new_key()

    def test_same_note_encrypts_to_the_same_ciphertext(self):
        self.assertEqual(naive_encrypt(self.key, SECRET_NOTE),
                         naive_encrypt(self.key, SECRET_NOTE))

    def test_xor_of_ciphertexts_equals_xor_of_plaintexts(self):
        first = naive_encrypt(self.key, KNOWN_NOTE)
        second = naive_encrypt(self.key, SECRET_NOTE)
        length = len(SECRET_NOTE)
        self.assertEqual(xor_bytes(first[:length], second[:length]),
                         xor_bytes(KNOWN_NOTE[:length], SECRET_NOTE))

    def test_one_known_note_decrypts_another_without_the_key(self):
        known_ciphertext = naive_encrypt(self.key, KNOWN_NOTE)
        target_ciphertext = naive_encrypt(self.key, SECRET_NOTE)
        recovered = recover_with_known_plaintext(KNOWN_NOTE, known_ciphertext,
                                                 target_ciphertext)
        self.assertEqual(recovered, SECRET_NOTE)

    def test_flipped_ciphertext_bit_silently_changes_the_note(self):
        ciphertext = bytearray(naive_encrypt(self.key, b"pay 100"))
        # XOR the "1" with ("1" ^ "9") turns 100 into 900 without the key.
        ciphertext[4] ^= ord("1") ^ ord("9")
        self.assertEqual(naive_decrypt(self.key, bytes(ciphertext)), b"pay 900")


class FixRandomNonceAndAuthentication(unittest.TestCase):
    def setUp(self):
        self.key = new_key()

    def test_round_trip_returns_the_original_note(self):
        self.assertEqual(decrypt(self.key, encrypt(self.key, SECRET_NOTE)), SECRET_NOTE)

    def test_empty_note_round_trips(self):
        message = encrypt(self.key, b"")
        self.assertEqual(len(message), NONCE_BYTES + TAG_BYTES)
        self.assertEqual(decrypt(self.key, message), b"")

    def test_long_note_spanning_many_keystream_blocks_round_trips(self):
        note = bytes(range(256)) * 20
        self.assertEqual(decrypt(self.key, encrypt(self.key, note)), note)

    def test_same_note_encrypts_differently_each_time(self):
        self.assertNotEqual(encrypt(self.key, SECRET_NOTE), encrypt(self.key, SECRET_NOTE))

    def test_every_message_gets_a_different_nonce(self):
        nonces = set()
        for _ in range(1000):
            nonce, _ciphertext = split_message(encrypt(self.key, b"x"))
            nonces.add(nonce)
        self.assertEqual(len(nonces), 1000)

    def test_known_plaintext_attack_no_longer_recovers_the_note(self):
        _, known_ciphertext = split_message(encrypt(self.key, KNOWN_NOTE))
        _, target_ciphertext = split_message(encrypt(self.key, SECRET_NOTE))
        recovered = recover_with_known_plaintext(KNOWN_NOTE, known_ciphertext,
                                                 target_ciphertext)
        self.assertNotEqual(recovered, SECRET_NOTE)

    def test_flipped_ciphertext_bit_is_rejected(self):
        message = bytearray(encrypt(self.key, b"pay 100"))
        message[NONCE_BYTES + 4] ^= ord("1") ^ ord("9")
        with self.assertRaises(TamperedCiphertextError):
            decrypt(self.key, bytes(message))

    def test_changed_nonce_is_rejected(self):
        message = bytearray(encrypt(self.key, SECRET_NOTE))
        message[0] ^= 1
        with self.assertRaises(TamperedCiphertextError):
            decrypt(self.key, bytes(message))

    def test_truncated_message_is_rejected(self):
        message = encrypt(self.key, SECRET_NOTE)
        with self.assertRaises(TamperedCiphertextError):
            decrypt(self.key, message[:-1])
        with self.assertRaises(TamperedCiphertextError):
            decrypt(self.key, message[:NONCE_BYTES + TAG_BYTES - 1])

    def test_wrong_key_is_rejected(self):
        message = encrypt(self.key, SECRET_NOTE)
        with self.assertRaises(TamperedCiphertextError):
            decrypt(new_key(), message)


if __name__ == "__main__":
    unittest.main()
