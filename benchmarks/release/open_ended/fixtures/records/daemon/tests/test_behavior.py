import unittest
from src.records import display_name
from src.summary import total


class Behavior(unittest.TestCase):
    def test_name_spacing(self):
        self.assertEqual(display_name({"first": " Ada ", "last": " Lovelace "}), "Ada Lovelace")
        self.assertEqual(display_name({"first": "Ada"}), "Ada")
        self.assertEqual(display_name({"last": "Lovelace"}), "Lovelace")

    def test_sum_with_adjustments(self):
        self.assertEqual(total([{"amount": 10}, {"amount": -3}, {"amount": 2}]), 9)
        self.assertEqual(total([]), 0)
