import json
import hashlib
import threading
import unittest
from http.server import HTTPServer
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from unittest.mock import patch

from server import ACTIVE_VISITORS, SubmitHandler


class SubmitHandlerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = HTTPServer(("127.0.0.1", 0), SubmitHandler)
        cls.server_thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.server_thread.start()
        cls.url = f"http://127.0.0.1:{cls.server.server_port}/submit"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.server_thread.join()

    def setUp(self) -> None:
        ACTIVE_VISITORS.clear()

    def test_hashes_fake_password_without_returning_it(self) -> None:
        password = "fake-password-for-test"
        request = Request(
            self.url,
            data=f"username=demo&password={password}".encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )

        with patch("server.hashlib.scrypt", wraps=hashlib.scrypt) as scrypt:
            with urlopen(request) as response:
                body = response.read()

        self.assertEqual(body, b"received")
        self.assertNotIn(password.encode("utf-8"), body)
        scrypt.assert_called_once()

    def test_rejects_missing_password(self) -> None:
        request = Request(
            self.url,
            data=b"username=demo",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )

        with self.assertRaises(HTTPError) as error:
            urlopen(request)

        error.exception.close()
        self.assertEqual(error.exception.code, 400)

    def test_presence_counts_anonymous_browser_cookies(self) -> None:
        request = Request(f"{self.url.rsplit('/', 1)[0]}/api/presence")
        with urlopen(request) as response:
            first_count = json.loads(response.read())["activeVisitors"]
            cookie = response.headers["Set-Cookie"].split(";", 1)[0]

        self.assertEqual(first_count, 1)

        returning_browser = Request(
            f"{self.url.rsplit('/', 1)[0]}/api/presence",
            headers={"Cookie": cookie},
        )
        with urlopen(returning_browser) as response:
            returning_count = json.loads(response.read())["activeVisitors"]

        self.assertEqual(returning_count, 1)

        new_browser = Request(f"{self.url.rsplit('/', 1)[0]}/api/presence")
        with urlopen(new_browser) as response:
            new_count = json.loads(response.read())["activeVisitors"]

        self.assertEqual(new_count, 2)


if __name__ == "__main__":
    unittest.main()
