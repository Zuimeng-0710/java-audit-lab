import unittest

from audit.config import _simple_yaml


class SimpleYamlCommentTests(unittest.TestCase):
    def test_double_quoted_hash_is_preserved(self):
        self.assertEqual(_simple_yaml('scope_note: "Build #42"\n'), {"scope_note": "Build #42"})

    def test_single_quoted_hash_is_preserved(self):
        self.assertEqual(_simple_yaml("scope_note: 'Build #42'\n"), {"scope_note": "Build #42"})

    def test_comment_after_quoted_value_is_removed(self):
        self.assertEqual(_simple_yaml("note: 'x # y' # trailing\n"), {"note": "x # y"})

    def test_unquoted_comment_is_removed(self):
        self.assertEqual(_simple_yaml("a: 1 # comment\n# full line\nb: two\n"), {"a": "1", "b": "two"})

    def test_hash_without_leading_space_is_not_a_comment(self):
        self.assertEqual(_simple_yaml("tag: abc#def\n"), {"tag": "abc#def"})

    def test_quoted_hash_in_list_items(self):
        text = "items:\n  - \"a #1\"\n  - b # comment\n"
        self.assertEqual(_simple_yaml(text), {"items": ["a #1", "b"]})

    def test_quoted_hash_in_list_of_mappings(self):
        text = "- id: R1\n  note: \"see #7\" # comment\n- id: R2\n"
        self.assertEqual(
            _simple_yaml(text),
            [{"id": "R1", "note": "see #7"}, {"id": "R2"}],
        )

    def test_unterminated_quote_raises(self):
        with self.assertRaises(ValueError):
            _simple_yaml('scope_note: "Build #42\n')


if __name__ == "__main__":
    unittest.main()
