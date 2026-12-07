import tempfile
import unittest
from pathlib import Path

from src.agents.scanner_agent import ScannerAgent
from src.core.models import ScannerError


class TestScannerAgent(unittest.TestCase):
    """Verifies AST extraction, decorator/class/helper context, and file boundaries."""

    def test_extracts_functions_and_module_globals(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            sample = root / "sample.py"
            sample.write_text(
                'DB = {"1": {"owner_id": "u1"}}\n'
                "\n"
                "def fetch_item(item_id: str) -> dict:\n"
                "    return DB.get(item_id, {})\n",
                encoding="utf-8",
            )

            scanner = ScannerAgent(allowed_root=root)
            chunks = scanner.scan_file(sample)

            self.assertEqual(len(chunks), 1)
            self.assertEqual(chunks[0].function_name, "fetch_item")
            self.assertIn('DB = {"1": {"owner_id": "u1"}}', chunks[0].module_context)

    def test_blocks_path_traversal_outside_allowed_root(self) -> None:
        with tempfile.TemporaryDirectory() as outer_dir:
            outer_path = Path(outer_dir)
            allowed_root = outer_path / "workspace"
            allowed_root.mkdir()
            secret_file = outer_path / "secret.py"
            secret_file.write_text("SECRET = 'top-secret'\n", encoding="utf-8")

            scanner = ScannerAgent(allowed_root=allowed_root)
            with self.assertRaises(ScannerError):
                scanner.scan_file(allowed_root / ".." / "secret.py")

    def test_rejects_oversized_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            big_file = root / "huge.py"
            big_file.write_bytes(b"x = 1\n" * 200_000)

            scanner = ScannerAgent(allowed_root=root)
            with self.assertRaises(ScannerError):
                scanner.scan_file(big_file)

    def test_extracts_decorators_and_class_context(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            sample = root / "controller.py"
            sample.write_text(
                "class DocumentController:\n"
                "    def __init__(self, base_dir: str) -> None:\n"
                "        self.base_dir = base_dir\n"
                "        self.strict: bool = True\n"
                "\n"
                "    @require_auth\n"
                "    @app.route('/docs')\n"
                "    def get_doc(self, doc_id: str) -> str:\n"
                "        return doc_id\n",
                encoding="utf-8",
            )

            scanner = ScannerAgent(allowed_root=root)
            chunks = scanner.scan_file(sample)

            by_name = {c.function_name: c for c in chunks}
            get_doc = by_name["get_doc"]
            self.assertEqual(get_doc.decorators, ("@require_auth", "@app.route('/docs')"))
            self.assertIn("class DocumentController:", get_doc.class_context)
            self.assertIn("self.base_dir = base_dir", get_doc.class_context)
            self.assertIn("self.strict: bool = True", get_doc.class_context)

    def test_resolves_one_hop_helpers_and_excludes_self_recursion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            sample = root / "helpers.py"
            sample.write_text(
                "def sanitize_path(raw: str) -> str:\n"
                "    return raw.strip()\n"
                "\n"
                "def read_doc(name: str) -> str:\n"
                "    if not name:\n"
                "        return read_doc('default')\n"
                "    return sanitize_path(name)\n"
                "\n"
                "class FileService:\n"
                "    def _check_owner(self, user_id: str) -> bool:\n"
                "        return bool(user_id)\n"
                "\n"
                "    def serve(self, user_id: str, name: str) -> str:\n"
                "        if not self._check_owner(user_id):\n"
                "            return ''\n"
                "        return sanitize_path(name)\n",
                encoding="utf-8",
            )

            scanner = ScannerAgent(allowed_root=root)
            chunks = scanner.scan_file(sample)
            by_name = {c.function_name: c for c in chunks}

            read_doc_chunk = by_name["read_doc"]
            self.assertIn("def sanitize_path(raw: str) -> str:", read_doc_chunk.helper_functions)
            self.assertNotIn("def read_doc(", read_doc_chunk.helper_functions)

            serve_chunk = by_name["serve"]
            self.assertIn("def _check_owner(self, user_id: str) -> bool:", serve_chunk.helper_functions)
            self.assertIn("def sanitize_path(raw: str) -> str:", serve_chunk.helper_functions)
            self.assertNotIn("def serve(", serve_chunk.helper_functions)

    def test_caps_helper_functions_at_max_lines(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            sample = root / "long_helper.py"
            body_lines = "\n".join(f"    x_{i} = {i}" for i in range(60))
            sample.write_text(
                f"def big_helper() -> int:\n{body_lines}\n    return x_0\n\n"
                "def caller() -> int:\n"
                "    return big_helper()\n",
                encoding="utf-8",
            )

            scanner = ScannerAgent(allowed_root=root)
            chunks = scanner.scan_file(sample)
            by_name = {c.function_name: c for c in chunks}
            helper_lines = by_name["caller"].helper_functions.splitlines()
            self.assertLessEqual(len(helper_lines), ScannerAgent.MAX_HELPER_LINES)

    def test_resolves_cross_file_imports_and_blocks_outside_root(self) -> None:
        with tempfile.TemporaryDirectory() as outer_dir:
            outer_path = Path(outer_dir)
            outside_mod = outer_path / "outside_secret.py"
            outside_mod.write_text("def leak(): return 1\n", encoding="utf-8")

            root = outer_path / "workspace"
            root.mkdir()
            (root / "security_utils.py").write_text(
                "def clean_name(raw: str) -> str:\n"
                "    return raw.replace('..', '')\n",
                encoding="utf-8",
            )
            (root / "net_utils.py").write_text(
                "def is_allowed(host: str) -> bool:\n"
                "    return host in {'api.example.com'}\n",
                encoding="utf-8",
            )
            app_file = root / "app.py"
            app_file.write_text(
                "from security_utils import clean_name\n"
                "import net_utils\n"
                "from outside_secret import leak\n"
                "\n"
                "def handle(name: str, host: str) -> str:\n"
                "    leak()\n"
                "    if not net_utils.is_allowed(host):\n"
                "        return ''\n"
                "    return clean_name(name)\n",
                encoding="utf-8",
            )

            scanner = ScannerAgent(allowed_root=root)
            chunks = scanner.scan_file(app_file)
            self.assertEqual(len(chunks), 1)
            helpers = chunks[0].helper_functions
            self.assertIn("# from security_utils.py", helpers)
            self.assertIn("def clean_name(raw: str) -> str:", helpers)
            self.assertIn("# from net_utils.py", helpers)
            self.assertIn("def is_allowed(host: str) -> bool:", helpers)
            self.assertNotIn("def leak", helpers)

    def test_detects_extended_web_sinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            sample = root / "web.py"
            sample.write_text(
                "def view(user_tpl: str, xml_body: str, next_url: str):\n"
                "    render_template_string(user_tpl)\n"
                "    fromstring(xml_body)\n"
                "    return redirect(next_url)\n",
                encoding="utf-8",
            )

            scanner = ScannerAgent(allowed_root=root)
            chunks = scanner.scan_file(sample)
            self.assertEqual(
                set(chunks[0].detected_sinks),
                {"render_template_string", "fromstring", "redirect"},
            )

    def test_scans_targets_benchmark_suite_cleanly(self) -> None:
        targets_dir = Path(__file__).resolve().parent.parent / "targets"
        scanner = ScannerAgent(allowed_root=targets_dir)
        all_chunks = []
        for py_file in sorted(targets_dir.glob("*.py")):
            all_chunks.extend(scanner.scan_file(py_file))

        self.assertGreaterEqual(len(all_chunks), 28)
        self.assertLessEqual(len(all_chunks), 32)

        by_name = {c.function_name: c for c in all_chunks}
        self.assertEqual(by_name["get_audit_record"].decorators, ("@require_auth", "@require_admin"))
        self.assertIn("class AdminDocumentController:", by_name["download_admin_report"].class_context)
        self.assertIn("def _resolve_safe_path", by_name["download_admin_report"].helper_functions)
        self.assertIn("# from security_helpers.py", by_name["redirect_after_login_safe"].helper_functions)
        self.assertIn("def is_safe_redirect_target", by_name["redirect_after_login_safe"].helper_functions)


if __name__ == "__main__":
    unittest.main()
