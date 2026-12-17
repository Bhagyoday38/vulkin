import json
import unittest

from app.scanners.dependencies.parsers import parse_manifest


class NpmLockParserTests(unittest.TestCase):
    def test_classifies_root_dependencies_and_nested_parent(self) -> None:
        lockfile = {
            "packages": {
                "": {
                    "dependencies": {"foo": "^1.0.0"},
                    "devDependencies": {"@scope/tool": "^2.0.0"},
                },
                "node_modules/foo": {"version": "1.2.0"},
                "node_modules/@scope/tool": {"version": "2.1.0"},
                "node_modules/foo/node_modules/lodash": {"version": "4.17.21"},
            }
        }

        packages = parse_manifest("package-lock.json", json.dumps(lockfile).encode())
        by_name = {package.name: package for package in packages}

        self.assertEqual(by_name["foo"].dependency_type, "direct")
        self.assertEqual(by_name["@scope/tool"].dependency_type, "direct")
        self.assertEqual(by_name["lodash"].dependency_type, "transitive")
        self.assertEqual(by_name["lodash"].parent_name, "foo")
