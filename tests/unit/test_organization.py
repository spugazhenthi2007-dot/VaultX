import unittest

from vaultx.core.organization import (
    get_categories,
    get_tags,
    organize_credentials,
)


class TestCredentialOrganization(unittest.TestCase):

    def setUp(self):
        self.credentials = [
            {
                "id": 1,
                "data": {
                    "service": "GitHub",
                    "username": "pugazh",
                    "category": "Development",
                    "tags": ["Coding", "Important"],
                    "favorite": True,
                },
                "created_at": "2026-12-01",
            },
            {
                "id": 2,
                "data": {
                    "service": "Google",
                    "username": "pugazh@example.com",
                    "category": "Personal",
                    "tags": ["Email"],
                    "favorite": False,
                },
                "created_at": "2026-12-02",
            },
            {
                "id": 3,
                "data": {
                    "service": "GitLab",
                    "username": "developer",
                    "category": "Development",
                    "tags": ["Coding"],
                    "favorite": False,
                },
                "created_at": "2026-12-03",
            },
        ]

    def test_get_categories(self):
        self.assertEqual(
            get_categories(self.credentials),
            ["Development", "Personal"],
        )

    def test_get_tags(self):
        self.assertEqual(
            get_tags(self.credentials),
            ["Coding", "Email", "Important"],
        )

    def test_sort_alphabetically(self):
        results = organize_credentials(
            self.credentials,
            sort_by="service",
        )
        self.assertEqual(
            [item["data"]["service"] for item in results],
            ["GitHub", "GitLab", "Google"],
        )

    def test_sort_descending(self):
        results = organize_credentials(
            self.credentials,
            sort_by="service",
            descending=True,
        )
        self.assertEqual(
            [item["data"]["service"] for item in results],
            ["Google", "GitLab", "GitHub"],
        )

    def test_sort_by_creation_date(self):
        results = organize_credentials(
            self.credentials,
            sort_by="created_at",
            descending=True,
        )
        self.assertEqual(results[0]["id"], 3)

    def test_favorites_first(self):
        results = organize_credentials(
            self.credentials,
            favorites_first=True,
        )
        self.assertEqual(results[0]["id"], 1)

    def test_filter_by_category_and_tag(self):
        results = organize_credentials(
            self.credentials,
            category="Development",
            tags=["Coding"],
        )
        self.assertEqual(
            [item["id"] for item in results],
            [1, 3],
        )

    def test_filter_favorites(self):
        results = organize_credentials(
            self.credentials,
            favorite=True,
        )
        self.assertEqual(
            [item["id"] for item in results],
            [1],
        )

    def test_invalid_sort_field(self):
        with self.assertRaises(ValueError):
            organize_credentials(
                self.credentials,
                sort_by="password",
            )

    def test_invalid_sort_option(self):
        with self.assertRaises(TypeError):
            organize_credentials(
                self.credentials,
                descending="yes",
            )

    def test_sort_by_updated_at(self):
        for record, updated in zip(
            self.credentials,
            ("2026-12-05", "2026-12-06", "2026-12-04"),
            strict=True,
        ):
            record["data"]["updated_at"] = updated
        results = organize_credentials(
            self.credentials, sort_by="updated_at", descending=True
        )
        self.assertEqual([item["id"] for item in results], [2, 1, 3])

    def test_sort_by_favorite(self):
        results = organize_credentials(
            self.credentials, sort_by="favorite", descending=True
        )
        self.assertEqual(results[0]["id"], 1)

    def test_has_notes_and_favorites_only_filters(self):
        for record, has_notes in zip(
            self.credentials, (True, False, True), strict=True
        ):
            record["data"]["has_notes"] = has_notes
        self.assertEqual(
            [item["id"] for item in organize_credentials(
                self.credentials, has_notes=False
            )],
            [2],
        )
        self.assertEqual(
            [item["id"] for item in organize_credentials(
                self.credentials, favorites_only=True
            )],
            [1],
        )


if __name__ == "__main__":
    unittest.main()
