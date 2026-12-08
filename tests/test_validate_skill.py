import importlib.util
import unittest
from pathlib import Path

_SPEC = importlib.util.spec_from_file_location(
    "validate_skill", Path(__file__).resolve().parent.parent / "scripts" / "validate_skill.py"
)
validate_skill = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(validate_skill)


class ParseFrontmatterTest(unittest.TestCase):
    def test_single_line_description(self):
        fields = validate_skill._parse_frontmatter("---\nname: x\ndescription: one line\n---\n")
        self.assertEqual(fields["description"], "one line")

    def test_folded_block_description(self):
        text = "---\nname: x\ndescription: >-\n  first part\n  second part\nversion: 1.0.0\n---\n"
        fields = validate_skill._parse_frontmatter(text)
        self.assertEqual(fields["description"], "first part second part")
        self.assertEqual(fields["version"], "1.0.0")

    def test_unclosed_frontmatter_raises(self):
        with self.assertRaises(ValueError):
            validate_skill._parse_frontmatter("---\nname: x\n")


if __name__ == "__main__":
    unittest.main()
