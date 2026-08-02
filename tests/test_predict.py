import sys
import unittest
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parents[1]))

from main import predict


class PredictTests(unittest.TestCase):
    def test_phishing_urls_are_flagged(self):
        phishing_url = "https://bafybeifqd2yktzvwjw5g42l2ghvxsxn76khhsgqpkaqfdhnqf3kiuiegw4.ipfs.dweb.link/"
        result = predict(phishing_url)
        self.assertEqual(result["prediction_label"], 1)

    def test_legitimate_urls_are_not_flagged(self):
        legitimate_url = "https://github.com/"
        result = predict(legitimate_url)
        self.assertEqual(result["prediction_label"], 0)


if __name__ == "__main__":
    unittest.main()
