import ast
import logging
from pathlib import Path
from typing import Final

from src.core.models import CodeChunk, ScannerError

logger = logging.getLogger(__name__)


class ScannerAgent:
    """Parses Python source files via AST to extract function-level chunks with taint hints."""

    MAX_FILE_SIZE_BYTES: Final[int] = 1 * 1024 * 1024  # 1 MB ceiling to prevent OOM
    MAX_MODULE_CONTEXT_LINES: Final[int] = 30
    MAX_HELPER_LINES: Final[int] = 40
    MAX_CLASS_INIT_ATTRS: Final[int] = 10
    ALLOWED_EXTENSIONS: Final[frozenset[str]] = frozenset({".py"})

    # O(1) lookup sets for common untrusted input sources and security-sensitive sinks
    INPUT_SOURCES: Final[frozenset[str]] = frozenset({
        "input", "request", "args", "form", "json", "headers",
        "cookies", "environ", "argv", "recv", "read", "readline", "files",
    })
    DANGEROUS_SINKS: Final[frozenset[str]] = frozenset({
        "eval", "exec", "system", "popen", "Popen", "run", "call",
        "loads", "load", "execute", "executemany", "open", "join",
        "compare_digest", "md5", "sha1", "Thread", "Process",
        "render_template_string", "Template", "fromstring", "parse", "XML", "redirect",
    })

    def __init__(self, allowed_root: Path) -> None:
        self._allowed_root = allowed_root.resolve()
        if not self._allowed_root.exists():
            raise ValueError(f"Allowed scan root does not exist: {self._allowed_root}")
        self._module_cache: dict[
            Path, tuple[list[str], dict[str, ast.FunctionDef | ast.AsyncFunctionDef]]
        ] = {}

    def scan_file(self, target_file: Path) -> list[CodeChunk]:
        """Safely validates, reads, and extracts AST function chunks from a single file."""
        resolved_path = target_file.resolve()

        # Guard Clause: Prevent path traversal outside the authorized workspace
        if not resolved_path.is_relative_to(self._allowed_root):
            raise ScannerError(f"Access denied: '{resolved_path}' is outside allowed scan root.")

        if not resolved_path.is_file():
            raise ScannerError(f"Target is not a regular file: '{resolved_path}'")

        if resolved_path.suffix.lower() not in self.ALLOWED_EXTENSIONS:
            logger.debug("Skipping unsupported extension: %s", resolved_path.name)
            return []

        file_size = resolved_path.stat().st_size
        if file_size == 0:
            return []
        if file_size > self.MAX_FILE_SIZE_BYTES:
            raise ScannerError(
                f"File '{resolved_path.name}' exceeds max size limit ({self.MAX_FILE_SIZE_BYTES} bytes)."
            )

        try:
            source_text = resolved_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise ScannerError(f"Failed to read file '{resolved_path.name}': {exc}") from exc

        try:
            tree = ast.parse(source_text, filename=str(resolved_path))
        except SyntaxError as exc:
            raise ScannerError(f"Syntax error in '{resolved_path.name}' at line {exc.lineno}") from exc

        return self._extract_chunks(tree, source_text, str(resolved_path))

    def _extract_chunks(self, tree: ast.AST, source_text: str, file_path: str) -> list[CodeChunk]:
        source_lines = source_text.splitlines()
        module_context = self._extract_module_context(tree, source_lines)
        top_level_funcs = self._collect_functions(tree.body) if isinstance(tree, ast.Module) else {}
        imported_funcs, imported_modules = (
            self._collect_local_imports(tree, Path(file_path))
            if isinstance(tree, ast.Module)
            else ({}, {})
        )
        chunks: list[CodeChunk] = []

        self._walk_ast_for_chunks(
            node=tree,
            source_lines=source_lines,
            file_path=file_path,
            module_context=module_context,
            top_level_funcs=top_level_funcs,
            imported_funcs=imported_funcs,
            imported_modules=imported_modules,
            class_methods={},
            class_context="",
            chunks=chunks,
        )
        return chunks

    def _walk_ast_for_chunks(
        self,
        node: ast.AST,
        source_lines: list[str],
        file_path: str,
        module_context: str,
        top_level_funcs: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
        imported_funcs: dict[str, tuple[Path, list[str], ast.FunctionDef | ast.AsyncFunctionDef]],
        imported_modules: dict[str, tuple[Path, list[str], dict[str, ast.FunctionDef | ast.AsyncFunctionDef]]],
        class_methods: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
        class_context: str,
        chunks: list[CodeChunk],
    ) -> None:
        """Recursively traverses the AST while tracking enclosing ClassDef context."""
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.ClassDef):
                nested_context = self._extract_class_context(child)
                nested_methods = self._collect_functions(child.body)
                self._walk_ast_for_chunks(
                    node=child,
                    source_lines=source_lines,
                    file_path=file_path,
                    module_context=module_context,
                    top_level_funcs=top_level_funcs,
                    imported_funcs=imported_funcs,
                    imported_modules=imported_modules,
                    class_methods=nested_methods,
                    class_context=nested_context,
                    chunks=chunks,
                )
                continue

            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                start_line = child.lineno
                end_line = child.end_lineno
                if end_line is not None and 1 <= start_line <= end_line <= len(source_lines):
                    func_code = "\n".join(source_lines[start_line - 1 : end_line])
                    sources, sinks = self._inspect_taint_indicators(child)
                    decorators = self._extract_decorators(child)
                    helper_functions = self._resolve_helper_functions(
                        func_node=child,
                        source_lines=source_lines,
                        top_level_funcs=top_level_funcs,
                        class_methods=class_methods,
                        imported_funcs=imported_funcs,
                        imported_modules=imported_modules,
                    )

                    chunks.append(
                        CodeChunk(
                            file_path=file_path,
                            function_name=child.name,
                            start_line=start_line,
                            end_line=end_line,
                            source_code=func_code,
                            detected_sources=tuple(sorted(sources)),
                            detected_sinks=tuple(sorted(sinks)),
                            module_context=module_context,
                            decorators=decorators,
                            class_context=class_context,
                            helper_functions=helper_functions,
                        )
                    )

            self._walk_ast_for_chunks(
                node=child,
                source_lines=source_lines,
                file_path=file_path,
                module_context=module_context,
                top_level_funcs=top_level_funcs,
                imported_funcs=imported_funcs,
                imported_modules=imported_modules,
                class_methods=class_methods,
                class_context=class_context,
                chunks=chunks,
            )

    @staticmethod
    def _collect_functions(
        body: list[ast.stmt],
    ) -> dict[str, ast.FunctionDef | ast.AsyncFunctionDef]:
        """Collects direct FunctionDef/AsyncFunctionDef nodes from a statement list."""
        return {
            stmt.name: stmt
            for stmt in body
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef))
        }

    @staticmethod
    def _extract_decorators(func_node: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[str, ...]:
        """Extracts decorator expressions formatted with a leading '@'."""
        return tuple(f"@{ast.unparse(dec)}" for dec in func_node.decorator_list)

    def _extract_class_context(self, class_node: ast.ClassDef) -> str:
        """Summarizes class name and self.<attr> assignments in __init__ if present."""
        init_attrs: list[str] = []
        for stmt in class_node.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)) and stmt.name == "__init__":
                init_attrs = self._extract_init_self_attrs(stmt)
                break

        if not init_attrs:
            return f"class {class_node.name}"

        attr_lines = "\n".join(f"  {attr}" for attr in init_attrs)
        return f"class {class_node.name}:\n{attr_lines}"

    def _extract_init_self_attrs(
        self,
        init_node: ast.FunctionDef | ast.AsyncFunctionDef,
    ) -> list[str]:
        """Collects concise self.<attr> assignments from __init__."""
        attrs: list[str] = []
        for child in ast.walk(init_node):
            if len(attrs) >= self.MAX_CLASS_INIT_ATTRS:
                break
            if isinstance(child, ast.Assign):
                if any(self._is_self_attribute(target) for target in child.targets):
                    attrs.append(ast.unparse(child))
            elif isinstance(child, ast.AnnAssign):
                if self._is_self_attribute(child.target):
                    attrs.append(ast.unparse(child))
        return attrs

    @staticmethod
    def _is_self_attribute(node: ast.AST) -> bool:
        return (
            isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and node.value.id == "self"
        )

    def _resolve_helper_functions(
        self,
        func_node: ast.FunctionDef | ast.AsyncFunctionDef,
        source_lines: list[str],
        top_level_funcs: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
        class_methods: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
        imported_funcs: dict[str, tuple[Path, list[str], ast.FunctionDef | ast.AsyncFunctionDef]] | None = None,
        imported_modules: dict[str, tuple[Path, list[str], dict[str, ast.FunctionDef | ast.AsyncFunctionDef]]] | None = None,
    ) -> str:
        """Resolves 1-hop local and cross-file helper calls within MAX_HELPER_LINES."""
        imported_funcs = imported_funcs or {}
        imported_modules = imported_modules or {}
        matched_entries: list[tuple[str, list[str], ast.FunctionDef | ast.AsyncFunctionDef]] = []
        seen_nodes: set[int] = {id(func_node)}

        for child in ast.walk(func_node):
            if not isinstance(child, ast.Call):
                continue

            header = ""
            helper_lines_src = source_lines
            helper_node: ast.FunctionDef | ast.AsyncFunctionDef | None = None

            if isinstance(child.func, ast.Name):
                helper_node = top_level_funcs.get(child.func.id)
                if helper_node is None and child.func.id in imported_funcs:
                    mod_path, mod_lines, helper_node = imported_funcs[child.func.id]
                    helper_lines_src = mod_lines
                    header = f"# from {self._format_relative_path(mod_path)}"
            elif self._is_self_attribute(child.func):
                assert isinstance(child.func, ast.Attribute)
                helper_node = class_methods.get(child.func.attr)
            elif isinstance(child.func, ast.Attribute) and isinstance(child.func.value, ast.Name):
                mod_entry = imported_modules.get(child.func.value.id)
                if mod_entry is not None:
                    mod_path, mod_lines, mod_funcs = mod_entry
                    helper_node = mod_funcs.get(child.func.attr)
                    if helper_node is not None:
                        helper_lines_src = mod_lines
                        header = f"# from {self._format_relative_path(mod_path)}"

            if helper_node is None or id(helper_node) in seen_nodes:
                continue

            seen_nodes.add(id(helper_node))
            matched_entries.append((header, helper_lines_src, helper_node))

        if not matched_entries:
            return ""

        collected_blocks: list[str] = []
        total_lines = 0
        for header, helper_lines_src, helper in matched_entries:
            start_line = helper.lineno
            end_line = helper.end_lineno
            if end_line is None or start_line < 1 or end_line > len(helper_lines_src):
                continue

            remaining = self.MAX_HELPER_LINES - total_lines
            if remaining <= 0:
                break

            block_lines: list[str] = []
            if header:
                block_lines.append(header)
                remaining -= 1
                if remaining <= 0:
                    break
            helper_lines = helper_lines_src[start_line - 1 : end_line]
            block_lines.extend(helper_lines[:remaining])
            collected_blocks.append("\n".join(block_lines))
            total_lines += len(block_lines)

        return "\n\n".join(collected_blocks)

    def _collect_local_imports(
        self,
        tree: ast.Module,
        current_file: Path,
    ) -> tuple[
        dict[str, tuple[Path, list[str], ast.FunctionDef | ast.AsyncFunctionDef]],
        dict[str, tuple[Path, list[str], dict[str, ast.FunctionDef | ast.AsyncFunctionDef]]],
    ]:
        """Collects 1-hop imported functions and modules strictly within allowed_root."""
        imported_funcs: dict[str, tuple[Path, list[str], ast.FunctionDef | ast.AsyncFunctionDef]] = {}
        imported_modules: dict[str, tuple[Path, list[str], dict[str, ast.FunctionDef | ast.AsyncFunctionDef]]] = {}
        current_dir = current_file.resolve().parent

        for stmt in tree.body:
            if isinstance(stmt, ast.ImportFrom):
                mod_path = self._resolve_local_module(stmt.module or "", stmt.level, current_dir)
                if mod_path is None:
                    continue
                mod_data = self._load_cached_module(mod_path)
                if mod_data is None:
                    continue
                mod_lines, mod_funcs = mod_data
                for alias in stmt.names:
                    if alias.name == "*":
                        continue
                    target_fn = mod_funcs.get(alias.name)
                    if target_fn is not None:
                        local_name = alias.asname or alias.name
                        imported_funcs[local_name] = (mod_path, mod_lines, target_fn)
            elif isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    mod_path = self._resolve_local_module(alias.name, 0, current_dir)
                    if mod_path is None:
                        continue
                    mod_data = self._load_cached_module(mod_path)
                    if mod_data is None:
                        continue
                    mod_lines, mod_funcs = mod_data
                    local_name = alias.asname or alias.name.split(".")[0]
                    imported_modules[local_name] = (mod_path, mod_lines, mod_funcs)

        return imported_funcs, imported_modules

    def _resolve_local_module(self, module_name: str, level: int, current_dir: Path) -> Path | None:
        """Resolves a local Python module path without escaping allowed_root."""
        if not module_name and level == 0:
            return None

        rel_parts = module_name.split(".") if module_name else []
        search_roots: list[Path] = []
        if level > 0:
            base = current_dir
            for _ in range(level - 1):
                base = base.parent
            search_roots.append(base)
        else:
            search_roots.extend([current_dir, self._allowed_root, self._allowed_root.parent])

        for root in search_roots:
            candidate_file = (root.joinpath(*rel_parts)).with_suffix(".py") if rel_parts else None
            candidate_init = root.joinpath(*rel_parts, "__init__.py") if rel_parts else root / "__init__.py"
            for candidate in (candidate_file, candidate_init):
                if candidate is None:
                    continue
                resolved = candidate.resolve()
                if (
                    resolved.is_relative_to(self._allowed_root)
                    and resolved.is_file()
                    and resolved.stat().st_size <= self.MAX_FILE_SIZE_BYTES
                ):
                    return resolved
        return None

    def _load_cached_module(
        self,
        module_path: Path,
    ) -> tuple[list[str], dict[str, ast.FunctionDef | ast.AsyncFunctionDef]] | None:
        """Parses and caches top-level functions of a local module."""
        if module_path in self._module_cache:
            return self._module_cache[module_path]

        try:
            text = module_path.read_text(encoding="utf-8")
            mod_tree = ast.parse(text, filename=str(module_path))
        except (OSError, UnicodeDecodeError, SyntaxError) as exc:
            logger.debug("Skipping local import '%s': %s", module_path.name, exc)
            return None

        result = (text.splitlines(), self._collect_functions(mod_tree.body))
        self._module_cache[module_path] = result
        return result

    def _format_relative_path(self, path: Path) -> str:
        try:
            return path.relative_to(self._allowed_root).as_posix()
        except ValueError:
            return path.name

    def _extract_module_context(self, tree: ast.AST, source_lines: list[str]) -> str:
        """Extracts top-level module variable assignments (capped at MAX_MODULE_CONTEXT_LINES)."""
        if not isinstance(tree, ast.Module):
            return ""

        collected_lines: list[str] = []
        for node in tree.body:
            if not isinstance(node, (ast.Assign, ast.AnnAssign)):
                continue

            start_line = node.lineno
            end_line = node.end_lineno
            if end_line is None or start_line < 1 or end_line > len(source_lines):
                continue

            snippet_lines = source_lines[start_line - 1 : end_line]
            remaining = self.MAX_MODULE_CONTEXT_LINES - len(collected_lines)
            if remaining <= 0:
                break
            collected_lines.extend(snippet_lines[:remaining])

        return "\n".join(collected_lines)

    def _inspect_taint_indicators(self, func_node: ast.AST) -> tuple[set[str], set[str]]:
        """Collects source and sink identifiers inside a function AST in O(V) time."""
        found_sources: set[str] = set()
        found_sinks: set[str] = set()

        for child in ast.walk(func_node):
            if isinstance(child, ast.Call):
                call_name = self._resolve_callable_name(child.func)
                if call_name in self.DANGEROUS_SINKS:
                    found_sinks.add(call_name)
                if call_name in self.INPUT_SOURCES:
                    found_sources.add(call_name)
            elif isinstance(child, ast.Attribute):
                if child.attr in self.INPUT_SOURCES:
                    found_sources.add(child.attr)
            elif isinstance(child, ast.Name):
                if child.id in self.INPUT_SOURCES:
                    found_sources.add(child.id)

        return found_sources, found_sinks

    @staticmethod
    def _resolve_callable_name(func_expr: ast.expr) -> str:
        if isinstance(func_expr, ast.Name):
            return func_expr.id
        if isinstance(func_expr, ast.Attribute):
            return func_expr.attr
        return ""