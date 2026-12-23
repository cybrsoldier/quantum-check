import os
import unittest

from server.security import SaveCipher, ScoreSeal, check_password, hash_password, short_id


class SaveCipherTest(unittest.TestCase):
    def setUp(self):
        self.secret = os.urandom(32)

    def test_opens_what_it_closed(self):
        cipher = SaveCipher(self.secret, "p1")
        self.assertEqual(cipher.open(cipher.close(b"gold=3")), b"gold=3")

    def test_other_player_cannot_open(self):
        blob = SaveCipher(self.secret, "p1", key_bits=128).close(b"gold=3")
        with self.assertRaises(ValueError):
            SaveCipher(self.secret, "p2", key_bits=128).open(blob)


class SmallHelpersTest(unittest.TestCase):
    def test_password(self):
        stored = hash_password("a" * 12)
        self.assertTrue(check_password(stored, "a" * 12))
        self.assertFalse(check_password(stored, "b" * 12))

    def test_seal_belongs_to_one_line(self):
        seal = ScoreSeal(os.urandom(32))
        signature = seal.stamp("maze|p1|900")
        self.assertTrue(seal.holds("maze|p1|900", signature))
        self.assertFalse(seal.holds("maze|p1|901", signature))

    def test_short_id_depends_on_every_part(self):
        self.assertNotEqual(short_id("a", "bc"), short_id("ab", "c"))


if __name__ == "__main__":
    unittest.main()
