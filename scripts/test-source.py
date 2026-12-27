"""Negative checks for review and distribution boundaries."""
import json
from pathlib import Path
import runpy
import tempfile
import unittest

audit = runpy.run_path(str(Path(__file__).with_name("audit-source.py")))
check = audit["check_package"]
verify = audit["verify_tree"]


class SourceTests(unittest.TestCase):
    def test_private_paths(self):
        for name in (".patkp/state", "a/.patchkeep/state", "a/Source.json",
                     "a/.env.test", "local.token", "a/file.pem", "a/trace.log",
                     "../file", "a/../file", "a\\file"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                audit["check_path"](name)

    def test_graph(self):
        for record in (
            {"ImportPath": "database/sql", "Standard": True},
            {"ImportPath": "example.org/unexpected"},
            {"ImportPath": audit["MODULE"] + "/internal/extra"},
            {"ImportPath": audit["MODULE"] + "/internal/collect", "TestEmbedFiles": ["extra.sql"]},
            {"ImportPath": audit["MODULE"] + "/scripts", "GoFiles": ["embed.go", "more.go"],
             "EmbedFiles": ["patchkeep-inventory.sh"]},
        ):
            with self.subTest(record=record), self.assertRaises(ValueError):
                check(record)

    def test_export(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            name = "scripts/patchkeep-inventory.sh"
            helper = root / name
            helper.parent.mkdir()
            helper.write_bytes(b"fixture")
            helper.chmod(0o755)
            (root / audit["MANIFEST"]).write_text(json.dumps({name: audit["entry"](b"fixture", "100755")}))
            verify(root)
            extra = root / ".unexpected"
            extra.touch()
            with self.assertRaises(ValueError):
                verify(root)
            extra.unlink()
            extra.symlink_to(helper)
            with self.assertRaises(ValueError):
                verify(root)
            extra.unlink()
            helper.chmod(0o644)
            with self.assertRaises(ValueError):
                verify(root)
            helper.chmod(0o755)
            helper.write_bytes(b"different")
            with self.assertRaises(ValueError):
                verify(root)
            helper.unlink()
            with self.assertRaises(ValueError):
                verify(root)


if __name__ == "__main__":
    unittest.main()
