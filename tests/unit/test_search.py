import unittest

from vaultx.core.search import search_credentials


class TestCredentialSearch(unittest.TestCase):

    def setUp(self):
        self.credentials = [
            {
                "id": 1,
                "data": {
                    "service": "GitHub",
                    "username": "pugazh",
                    "url": "https://github.com",
                    "category": "Development",
                    "tags": ["Coding", "Important"],
                    "has_notes": True,
                    "favorite": True,
                },
            },
            {
                "id": 2,
                "data": {
                    "service": "Google",
                    "username": "pugazh@example.com",
                    "url": "https://google.com",
                    "category": "Personal",
                    "tags": ["Email"],
                    "has_notes": True,
                    "favorite": False,
                },
            },
            {
                "id": 3,
                "data": {
                    "service": "GitLab",
                    "username": "developer",
                    "url": "https://gitlab.com",
                    "category": "Development",
                    "tags": ["Coding"],
                    "has_notes": False,
                    "favorite": False,
                },
            },
        ]

    def test_case_insensitive_search(self):
        results = search_credentials(
            self.credentials, "GITHUB"
        )
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["id"], 1)

    def test_partial_search(self):
        results = search_credentials(
            self.credentials, "git"
        )
        self.assertEqual(len(results), 2)

    def test_search_by_each_meta_field(self):
        for query in ("pugazh@example.com", "google.com", "personal", "email"):
            with self.subTest(query=query):
                results = search_credentials(self.credentials, query)
                self.assertEqual([item["id"] for item in results], [2])

    def test_search_by_tag(self):
        results = search_credentials(self.credentials, "important")
        self.assertEqual([item["id"] for item in results], [1])

    def test_notes_text_is_not_searchable(self):
        results = search_credentials(self.credentials, "repository")
        self.assertEqual(results, [])

    def test_search_does_not_match_password(self):
        results = search_credentials(
            self.credentials, "secret123"
        )
        self.assertEqual(results, [])

    def test_category_filter(self):
        results = search_credentials(
            self.credentials, category="development"
        )
        self.assertEqual(len(results), 2)

    def test_tag_filter(self):
        results = search_credentials(
            self.credentials, tags=["coding", "important"]
        )
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["id"], 1)

    def test_favorite_filter(self):
        results = search_credentials(
            self.credentials, favorite=True
        )
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["id"], 1)

    def test_has_notes_filter(self):
        self.assertEqual(
            [item["id"] for item in search_credentials(
                self.credentials, has_notes=True
            )],
            [1, 2],
        )
        self.assertEqual(
            [item["id"] for item in search_credentials(
                self.credentials, has_notes=False
            )],
            [3],
        )

    def test_favorites_only_filter(self):
        self.assertEqual(
            [item["id"] for item in search_credentials(
                self.credentials, favorites_only=True
            )],
            [1],
        )

    def test_combined_filters(self):
        results = search_credentials(
            self.credentials,
            "git",
            category="Development",
            tags=["Coding"],
            favorite=False,
            favorites_only=False,
        )
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["id"], 3)

    def test_empty_query_returns_all(self):
        results = search_credentials(self.credentials)
        self.assertEqual(len(results), 3)

    def test_invalid_favorite_filter(self):
        with self.assertRaises(TypeError):
            search_credentials(
                self.credentials, favorite="yes"
            )

    def test_invalid_notes_filter(self):
        with self.assertRaises(TypeError):
            search_credentials(self.credentials, has_notes="yes")

    def test_invalid_favorites_only_filter(self):
        with self.assertRaises(TypeError):
            search_credentials(self.credentials, favorites_only="yes")


if __name__ == "__main__":
    unittest.main()
