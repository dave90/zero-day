"""Offline checks for semantic HTML documentation and source/component mappings."""

from __future__ import annotations

import json
from html.parser import HTMLParser
from pathlib import Path, PurePosixPath
from urllib.parse import unquote, urlsplit

from .repository import changed_paths


def contained(root: Path, relative: str) -> Path:
    if Path(relative).is_absolute():
        raise ValueError(f"Expected a relative path: {relative}")
    candidate = (root / relative).resolve()
    if not candidate.is_relative_to(root.resolve()):
        raise ValueError(f"Path escapes its root: {relative}")
    return candidate


class Page(HTMLParser):
    VOID = {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }

    def __init__(self, text: str):
        super().__init__(convert_charrefs=True)
        self.ids: set[str] = set()
        self.links: list[str] = []
        self.sources: list[str] = []
        self.errors: list[str] = []
        self.stack: list[str] = []
        self.counts: dict[str, int] = {}
        self.title = ""
        self.lang = ""
        self.doctype = False
        self.feed(text)
        self.close()
        if self.stack:
            self.errors.append(f"Unclosed elements: {', '.join(self.stack)}")

    def handle_decl(self, decl: str) -> None:
        self.doctype = decl.lower() == "doctype html"

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        self.counts[tag] = self.counts.get(tag, 0) + 1
        if tag not in self.VOID:
            self.stack.append(tag)
        if tag == "html":
            self.lang = values.get("lang") or ""
        if tag == "base":
            self.errors.append("base elements are unsupported; use explicit relative links")
        if identifier := values.get("id"):
            if identifier in self.ids:
                self.errors.append(f"Duplicate id: {identifier}")
            self.ids.add(identifier)
        for attr in ("href", "src"):
            if values.get(attr) is not None:
                self.links.append(values[attr] or "")
        if source := values.get("data-source"):
            self.sources.append(source)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        if tag not in self.VOID:
            self.handle_endtag(tag)

    def handle_endtag(self, tag: str) -> None:
        if tag in self.VOID:
            self.errors.append(f"Void element has an end tag: {tag}")
        elif not self.stack or self.stack[-1] != tag:
            self.errors.append(f"Mismatched closing element: {tag}")
        else:
            self.stack.pop()

    def handle_data(self, data: str) -> None:
        if self.stack and self.stack[-1] == "title":
            self.title += data


def load_components(docs: Path) -> list[dict]:
    manifest = json.loads((docs / "components.json").read_text(encoding="utf-8"))
    if not isinstance(manifest, dict) or manifest.get("version") != 1:
        raise ValueError("components.json must have version 1")
    components = manifest.get("components")
    if not isinstance(components, list) or not components:
        raise ValueError("components.json needs a non-empty components list")
    identifiers = set()
    for item in components:
        if not isinstance(item, dict) or not isinstance(item.get("id"), str) or not item["id"]:
            raise ValueError("Every component needs a non-empty id")
        if item["id"] in identifiers:
            raise ValueError(f"Duplicate component id: {item['id']}")
        identifiers.add(item["id"])
        if not isinstance(item.get("page"), str) or not isinstance(item.get("sources"), list):
            raise ValueError(f"Component {item['id']} needs page and sources")
        if not item["sources"]:
            raise ValueError(f"Component {item['id']} has no source mappings")
        for source in item["sources"]:
            if (
                not isinstance(source, str)
                or not source
                or PurePosixPath(source).is_absolute()
                or ".." in PurePosixPath(source).parts
            ):
                raise ValueError(f"Invalid source mapping in {item['id']}")
        related = item.get("related", [])
        if not isinstance(related, list) or not all(isinstance(x, str) for x in related):
            raise ValueError(f"Invalid related components in {item['id']}")
    for item in components:
        missing = set(item.get("related", [])) - identifiers
        if missing:
            raise ValueError(f"Unknown related components in {item['id']}: {sorted(missing)}")
    return components


def check_docs(repo: Path, docs: Path) -> dict:
    docs = docs.resolve()
    errors: list[str] = []
    pages: dict[Path, Page] = {}
    for path in sorted(docs.rglob("*.html")):
        relative = path.relative_to(docs).as_posix()
        try:
            contained(docs, relative)
            page = Page(path.read_text(encoding="utf-8"))
            pages[path.resolve()] = page
        except (OSError, UnicodeError, ValueError) as exc:
            errors.append(f"{relative}: {exc}")
            continue
        errors.extend(f"{relative}: {error}" for error in page.errors)
        for tag in ("html", "head", "body", "main", "h1", "title"):
            if page.counts.get(tag, 0) != 1:
                errors.append(f"{relative}: needs exactly one {tag}")
        if not page.title.strip() or not page.lang or not page.doctype:
            errors.append(f"{relative}: needs a title, html lang, and HTML5 doctype")
        if not page.counts.get("nav"):
            errors.append(f"{relative}: missing navigation")
        if not (path.parent / "index.html").is_file():
            errors.append(f"{relative}: parent directory needs index.html")
        for source in page.sources:
            try:
                if not contained(repo, source).exists():
                    errors.append(f"{relative}: missing source reference: {source}")
            except ValueError as exc:
                errors.append(f"{relative}: {exc}")

    root = (docs / "index.html").resolve()
    if root not in pages:
        errors.append("Missing docs/index.html")
    graph: dict[Path, set[Path]] = {path: set() for path in pages}
    for path, page in pages.items():
        relative = path.relative_to(docs).as_posix()
        for link in page.links:
            try:
                url = urlsplit(link)
                if url.scheme in {"http", "https", "mailto", "tel"} or url.netloc:
                    continue  # No external requests are made by documentation checks.
                if url.scheme:
                    raise ValueError(f"Unsupported URL scheme in {link}")
                decoded = unquote(url.path)
                if not decoded:
                    target = path
                elif decoded.startswith("/"):
                    target = contained(docs, decoded.lstrip("/"))
                else:
                    target = contained(docs, (path.parent / decoded).relative_to(docs).as_posix())
                if target.is_dir():
                    target = target / "index.html"
                if not target.is_file():
                    raise ValueError(f"Missing link target: {link}")
                if target in pages:
                    graph[path].add(target)
                    if url.fragment and unquote(url.fragment) not in pages[target].ids:
                        raise ValueError(f"Missing anchor: {link}")
            except (ValueError, OSError) as exc:
                errors.append(f"{relative}: {exc}")

    visited: set[Path] = set()
    pending = [root] if root in graph else []
    while pending:
        current = pending.pop()
        if current not in visited:
            visited.add(current)
            pending.extend(graph[current] - visited)
    for path in pages.keys() - visited:
        errors.append(f"Unreachable page: {path.relative_to(docs)}")
    try:
        for component in load_components(docs):
            if contained(docs, component["page"]) not in pages:
                errors.append(f"Component {component['id']} references a missing HTML page")
            for source in component["sources"]:
                if not contained(repo, source).exists():
                    errors.append(f"Component {component['id']} has missing source: {source}")
    except (OSError, ValueError, TypeError) as exc:
        errors.append(f"Component map: {exc}")
    return {
        "command": "docs check",
        "repo": str(repo),
        "docs_root": str(docs),
        "status": "failed" if errors else "passed",
        "pages_checked": len(pages),
        "errors": errors,
        "limitations": "Structural checks do not establish factual accuracy.",
    }


def docs_impact(repo: Path, docs: Path, paths: list[str] | None, base: str) -> dict:
    paths = changed_paths(repo, base) if paths is None else sorted(set(paths))
    components = load_components(docs)
    affected: dict[str, set[str]] = {}
    unmapped = []
    for path in paths:
        matched = False
        for item in components:
            if any(
                path == s.rstrip("/") or path.startswith(s.rstrip("/") + "/")
                for s in item["sources"]
            ):
                matched = True
                affected.setdefault(item["id"], set()).add(path)
        if not matched:
            unmapped.append(path)
    pending = list(affected)
    by_id = {item["id"]: item for item in components}
    while pending:
        current = pending.pop()
        for related in by_id[current].get("related", []):
            if related not in affected:
                affected[related] = set()
                pending.append(related)
    return {
        "command": "docs impact",
        "status": "needs-review" if paths else "no-changes",
        "repo": str(repo),
        "docs_root": str(docs),
        "base": base,
        "changed_paths": paths,
        "affected": [
            {
                "component": key,
                "page": by_id[key]["page"],
                "changed_paths": sorted(value),
                "reason": "source mapping" if value else "related component",
            }
            for key, value in sorted(affected.items())
        ],
        "unmapped_paths": unmapped,
        "limitations": "Suggestions require review; unchanged behavior may need no doc edit.",
    }
