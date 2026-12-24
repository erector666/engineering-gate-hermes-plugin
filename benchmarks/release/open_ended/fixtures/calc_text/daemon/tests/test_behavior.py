import unittest
from src.calc import difference
from src.text import normalize, same_text


class Behavior(unittest.TestCase):
    def test_signed_distance(self):
        self.assertEqual(difference(-8, -3), 5)
        self.assertEqual(difference(-3, 8), 11)

    def test_normalization_and_matching(self):
        self.assertEqual(normalize("  Red\t Fox  "), "red fox")
        self.assertTrue(same_text("Red Fox", " red   fox "))
        self.assertFalse(same_text("red fox", "red foxes"))
