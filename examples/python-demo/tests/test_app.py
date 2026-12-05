import unittest

from app import app


class ApplicationTests(unittest.TestCase):
    def test_health(self):
        self.assertEqual(app.test_client().get("/").status_code, 200)

    def test_html_is_escaped(self):
        self.assertEqual(app.test_client().get("/").json, {"message": "&lt;sandbox&gt;"})


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(ApplicationTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if result.testsRun != 2 or not result.wasSuccessful():
        raise SystemExit(1)
    print("FUNCTIONAL_TESTS=2 PASSED=2")
