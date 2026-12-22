#!/usr/bin/env python3
"""Guard the tree GitHub Pages serves: the docs site *and* the signed apt repo.

The published origin is one tree with two owners:

    /                               landing page (Zola, `web/public/index.html`)
    /docs/<slug>/                   the seven documentation pages
    /dists/, /pool/, /*.gpg         the signed apt repository
                                    (`.github/scripts/build-apt-repo.sh`)

Zola happily builds a site with a dead relative link, a `#fragment` that names
no `id`, a page that was renamed out of the docs set, or a `static/` file at
`pool/` that would land on top of the signed package index.  None of those fail
the build, and each one is only visible to a user *after* a deploy.  This
checker makes them fail in CI instead, against the built tree (and, for the last
item, the sources that feed it):

  (a) every internal `href`/`src` resolves to a file in the tree.  "Internal"
      covers relative references, site-absolute ones (`/docs/install/`) and
      absolute URLs on the site's own origin — which is what Zola's `get_url()`
      emits, so a real build is almost entirely absolute same-origin.  `mailto:`,
      other origins, protocol-relative `//host` and `#anchor` keep their old
      meaning (external, or in-page);
  (b) every in-page `#fragment` resolves to an `id`/`name` in the target
      document (`#` and `#top` are the browser's own no-op targets);
  (c) exactly the seven docs pages exist, each at `/docs/<slug>/`;
  (d) no generated path shadows an apt path (`dists/`, `pool/`, `*.gpg` at the
      root): the site must never be able to replace a signed index;
  (e) the **built** `docs/security/index.html` links to the repository's
      `SECURITY.md`, which holds the formal threat model and the reporting
      process; the site page is a plain-language summary
      (`check-doc-invariants.py` guards `SECURITY.md`'s invariant markers and
      the claim -> test mapping); and
  (f) every release version spelled out in the prose — a `v<semver>` token
      (release URLs, `--version v…` pins) and a
      `wsl-webauthn-pam_<version>_<arch>.deb` file name — in `web/content/**`
      and `README.md` equals the `[workspace.package] version` in `Cargo.toml`.
      A release bump updates the footer automatically (the template reads
      `SITE_VERSION`), but a copied install command keeps the old tag and
      silently 404s after the next release; this check fails it in CI with the
      file and the offending string.

References into `/dists/`, `/pool/` and the archive keyring at the root are
"apt-provided": `build-apt-repo.sh` produces them when the tree is assembled
(`publish-pages.sh`), not Zola, so they are accepted by namespace instead of by
`stat` and counted separately in the summary.  Everything else must exist in the
built tree.

The origin the tree is served from is read, in this order, from `--base-url`,
from `base_url` in the `config.toml` next to the built tree (`web/config.toml`
for `web/public`), or from the `og:url`/`rel="canonical"` of the landing page.
Only scheme+host+port are compared, so an `http://` link to the right host is
still external.  The `base_url` path prefix (GitHub project pages serve a site
under `/<repo>/` rather than `/`) is stripped before the path is resolved
against the tree, so `https://<owner>.github.io/<repo>/docs/install/` maps to
`docs/install/index.html`.  A same-origin URL outside that prefix, or a path
whose `..` segments climb out of the root, is an error rather than a 404 nobody
notices until after a deploy.

Usage:
    check-site-links.py                    # check the built site (web/public)
    check-site-links.py DIR                # check another built site tree
    check-site-links.py --base-url URL     # override the site's published origin
    check-site-links.py --self-test        # exercise the checker on fixtures

Exit status is 0 only when every check passes.  No third-party deps.
"""

from __future__ import annotations

import argparse
import posixpath
import re
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import SplitResult, unquote, urlsplit

# The published docs set.  A page added to (or removed from) `web/content/docs/`
# must be a deliberate decision here too, because the site is linked from the
# install docs and from the README.
DOCS_PAGES = (
    "install",
    "how-it-works",
    "security",
    "usage",
    "troubleshooting",
    "faq",
    "prior-art",
)

# Paths the apt repository owns at the published root.  The site build must not
# produce them, and links to them are resolved by the assembly step, not Zola.
APT_ROOT_NAMES = ("dists", "pool")
ARCHIVE_KEYRING = "wsl-webauthn-pam-archive-keyring.gpg"

# The site's security page is a plain-language summary; the formal threat model
# and the reporting process live in the repository's SECURITY.md.  The published
# page must link there so a reader can reach the model, and so a content
# refactor cannot leave the summary pointing at nothing.  SECURITY.md's 17
# `<!-- INVARIANT: … -->` marker blocks are guarded by check-doc-invariants.py.
SECURITY_POLICY_URL = (
    "https://github.com/kirin-xiao/wsl-webauthn-pam/blob/main/SECURITY.md"
)

# The repository this script ships in.  Version drift is checked against its
# sources, not against whichever built tree is being inspected, so `check-site-
# links.py DIR` over a copied tree still guards the current release strings.
REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CARGO_TOML = REPO_ROOT / "Cargo.toml"
DEFAULT_CONTENT_DIR = REPO_ROOT / "web" / "content"
DEFAULT_README = REPO_ROOT / "README.md"
DEFAULT_SECURITY = REPO_ROOT / "SECURITY.md"
DEFAULT_INSTALL_MD = REPO_ROOT / "web" / "content" / "docs" / "install.md"
DEFAULT_TROUBLESHOOTING = (
    REPO_ROOT / "web" / "content" / "docs" / "troubleshooting.md"
)
DEFAULT_CLI_SOURCE = REPO_ROOT / "crates" / "wsl-webauthn-cli" / "src" / "main.rs"

DEFAULT_SITE = "web/public"
# Zola's config; `base_url` is the single place the published origin is declared.
DEFAULT_CONFIG = "web/config.toml"
BASE_URL_RE = re.compile(r"""^\s*base_url\s*=\s*["']([^"']*)["']""", re.MULTILINE)

# `#` (bare) and `#top` are handled by the browser itself; every other fragment
# must name a real target.
BROWSER_FRAGMENTS = frozenset({"", "top"})


# ---------------------------------------------------------------------------
# HTML scanning
# ---------------------------------------------------------------------------


class _DocumentParser(HTMLParser):
    """Collect `id`/`<a name>` targets, every `href`/`src`, and the page's URL."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.ids: set[str] = set()
        self.refs: list[tuple[str, str, int]] = []
        # The page's own absolute URL (`og:url` / `rel="canonical"`), used only
        # as a fallback when no `config.toml` sits next to the built tree.
        self.page_url: str | None = None

    def handle_starttag(self, tag, attrs) -> None:
        seen: dict[str, str] = {}
        for name, value in attrs:
            if value is None:
                continue
            seen[name] = value
            if name == "id" or (tag == "a" and name == "name"):
                value = value.strip()
                if value:
                    self.ids.add(value)
            elif name in ("href", "src"):
                self.refs.append((name, value, self.getpos()[0]))

        if self.page_url is not None:
            return
        if tag == "meta" and "og:url" in (seen.get("property"), seen.get("name")):
            self.page_url = seen.get("content")
        elif tag == "link" and seen.get("rel") == "canonical":
            self.page_url = seen.get("href")

    def handle_startendtag(self, tag, attrs) -> None:
        # `<img src=... />` and friends: self-closing tags never reach
        # handle_starttag, so route them through the same collector.
        self.handle_starttag(tag, attrs)


def parse_document(path: Path) -> _DocumentParser:
    parser = _DocumentParser()
    parser.feed(path.read_text(encoding="utf-8", errors="replace"))
    parser.close()
    return parser


# ---------------------------------------------------------------------------
# The published origin
# ---------------------------------------------------------------------------


def _default_port(scheme: str) -> int | None:
    return {"http": 80, "https": 443}.get(scheme)


@dataclass(frozen=True)
class SiteBase:
    """Where the built tree is served: origin plus the path prefix it sits under.

    GitHub project pages serve the tree at `/<repo>/`, not `/`, and Zola bakes
    that prefix into every URL its `get_url()` produces.  `path` is the prefix
    with no trailing slash (`""` or `"/wsl-webauthn-pam"`), so the site root is
    `path + "/"`.
    """

    url: str
    scheme: str
    host: str
    port: int
    path: str

    def is_same_origin(self, parts: SplitResult) -> bool:
        try:
            port = parts.port
        except ValueError:
            return False
        if parts.scheme.lower() != self.scheme:
            return False
        if (parts.hostname or "").lower() != self.host:
            return False
        return (port or _default_port(self.scheme)) == self.port

    def strip_prefix(self, path: str) -> str | None:
        """Map a same-origin path onto a site-absolute one; None if outside."""
        if not self.path:
            return path
        if path == self.path:
            return "/"
        if path.startswith(self.path + "/"):
            return path[len(self.path):]
        return None


def parse_base_url(value: str | None) -> SiteBase | None:
    """Parse an http(s) base URL, keeping the path prefix separate from the origin."""
    if not value:
        return None
    try:
        parts = urlsplit(value.strip())
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if scheme not in ("http", "https") or not host:
        return None
    return SiteBase(
        url=value.strip(),
        scheme=scheme,
        host=host,
        port=port if port is not None else (_default_port(scheme) or 0),
        path=parts.path.rstrip("/"),
    )


def _config_base_url(path: Path) -> str | None:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    match = BASE_URL_RE.search(text)
    return match.group(1) if match else None


def detect_base_url(site: Path, explicit: str | None = None) -> tuple[SiteBase | None, str]:
    """Find the origin the tree is served from; returns ``(base, where it came from)``.

    The site's `base_url` is declared once, in `web/config.toml`; everything else
    here only recovers it, so a repository rename or a custom domain is a
    one-line change there.
    """
    if explicit:
        base = parse_base_url(explicit)
        origin = "--base-url" if base else f"--base-url {explicit!r} (not an http(s) URL)"
        return (base, origin)

    candidates = (
        site.parent / "config.toml",          # web/public -> web/config.toml
        site.parent.parent / "config.toml",
        Path(DEFAULT_CONFIG),                  # the repository's own site config
    )
    seen: set[Path] = set()
    for candidate in candidates:
        if candidate in seen or not candidate.is_file():
            continue
        seen.add(candidate)
        base = parse_base_url(_config_base_url(candidate))
        if base is not None:
            return (base, f"{candidate}: base_url")

    landing = site / "index.html"
    if landing.is_file():
        base = parse_base_url(parse_document(landing).page_url)
        if base is not None:
            return (base, "og:url/canonical on index.html")

    return (None, "not found")


# ---------------------------------------------------------------------------
# Reference classification
# ---------------------------------------------------------------------------


def _apt_provided(rel: str) -> bool:
    """True for a path the assembled apt root provides (not the site build)."""
    return rel.split("/", 1)[0] in APT_ROOT_NAMES or rel == ARCHIVE_KEYRING


def resolve_reference(
    site: Path, doc_rel: str, ref: str, base: SiteBase | None = None
) -> tuple[str, str | None, str | None]:
    """Classify one `href`/`src` against the built tree.

    Returns ``(kind, path, fragment)`` where kind is one of ``external``,
    ``apt``, ``file`` (path is the resolved file, site-relative), ``missing``
    (path is the first candidate tried), ``outside`` (a same-origin URL outside
    the site's base path) or ``escape`` (the path climbed out of the root).
    """
    raw = ref.strip()
    try:
        parts = urlsplit(raw)
    except ValueError:
        return ("missing", raw, None)

    if raw.startswith("//"):
        return ("external", None, None)

    if parts.scheme:
        # `mailto:`, `tel:`, or another origin: external, as before.  A URL on
        # our own origin is what Zola's `get_url()` emits, and it is internal.
        if base is None or not base.is_same_origin(parts):
            return ("external", None, None)
        path = unquote(parts.path) or "/"
        fragment = unquote(parts.fragment) or None
        inner = base.strip_prefix(path)
        if inner is None:
            return ("outside", path, fragment)
        path = inner
    else:
        path = unquote(parts.path)
        fragment = unquote(parts.fragment) or None

    doc_dir = posixpath.dirname(doc_rel)

    if path in ("", "."):
        rel = doc_rel
        want_dir = False
    else:
        joined = path.lstrip("/") if path.startswith("/") else posixpath.join(doc_dir, path)
        rel = posixpath.normpath(joined)
        want_dir = path.endswith("/")

    if rel == ".":
        rel = "index.html"
        want_dir = False

    # A `../` chain that climbs out of the site root can never be served, and
    # usually means a moved page whose relative links were not updated.
    if rel == ".." or rel.startswith("../"):
        return ("escape", rel, fragment)

    if _apt_provided(rel):
        return ("apt", rel, fragment)

    candidates = [f"{rel}/index.html"] if want_dir else [rel, f"{rel}/index.html"]
    for candidate in candidates:
        if (site / candidate).is_file():
            return ("file", candidate, fragment)
    return ("missing", candidates[0], fragment)


# ---------------------------------------------------------------------------
# Individual checks
# ---------------------------------------------------------------------------


def check_links(
    site: Path, stats: dict[str, int], base: SiteBase | None = None
) -> list[str]:
    """Every internal href/src resolves and every #fragment names a target."""
    errors: list[str] = []
    pages = sorted(site.rglob("*.html"))
    stats["pages"] = len(pages)
    if not pages:
        return [f"no HTML page under {site}; build the site first (`make site`)"]

    ids: dict[Path, set[str]] = {}
    for page in pages:
        doc_rel = page.relative_to(site).as_posix()
        document = parse_document(page)
        ids[page] = document.ids

        for attr, value, line in document.refs:
            where = f"{doc_rel}:{line}"
            stats["refs"] += 1
            kind, target, fragment = resolve_reference(site, doc_rel, value, base)

            if kind == "external":
                stats["external"] += 1
                continue
            if kind == "apt":
                stats["apt"] += 1
                continue
            if kind == "escape":
                stats["broken"] += 1
                errors.append(f"{where}: {attr}={value!r} escapes the site root")
                continue
            if kind == "outside":
                stats["broken"] += 1
                prefix = (base.path if base else "") + "/"
                errors.append(
                    f"{where}: {attr}={value!r} is on the site's origin but outside "
                    f"{prefix} (base_url in {DEFAULT_CONFIG})"
                )
                continue
            if kind == "missing":
                stats["broken"] += 1
                errors.append(f"{where}: {attr}={value!r} does not resolve ({target} not found)")
                continue

            # kind == "file": an internal reference that names a real file.
            stats["internal"] += 1
            if not fragment or fragment in BROWSER_FRAGMENTS:
                continue
            if not target.endswith(".html"):
                # Fragments on non-HTML assets are the server's problem; the
                # checker only knows anchors in documents.
                continue
            target_page = site / target
            if target_page not in ids:
                ids[target_page] = parse_document(target_page).ids
            if fragment not in ids[target_page]:
                stats["broken"] += 1
                errors.append(
                    f"{where}: {attr}={value!r} names no id/name {fragment!r} in {target}"
                )
    return errors


def check_docs_pages(site: Path) -> list[str]:
    """Exactly the seven docs pages exist, each as /docs/<slug>/."""
    errors: list[str] = []
    docs = site / "docs"
    for slug in DOCS_PAGES:
        if not (docs / slug / "index.html").is_file():
            errors.append(f"docs page missing: /docs/{slug}/ (expected docs/{slug}/index.html)")
    if docs.is_dir():
        for child in sorted(docs.iterdir()):
            if child.is_dir() and (child / "index.html").is_file() and child.name not in DOCS_PAGES:
                errors.append(
                    f"unexpected docs page: /docs/{child.name}/ "
                    f"(the published set is exactly {', '.join(DOCS_PAGES)})"
                )
    return errors


def check_apt_collisions(site: Path) -> list[str]:
    """No generated path may shadow a path the apt repository owns."""
    errors: list[str] = []
    for name in APT_ROOT_NAMES:
        if (site / name).exists():
            errors.append(f"generated path /{name}/ collides with the apt repository root")
    for keyring in sorted(site.glob("*.gpg")):
        errors.append(f"generated path /{keyring.name} collides with the archive keyring path")
    return errors


def check_security_link(site: Path) -> tuple[list[str], int]:
    """The *built* security page links to the repository's formal threat model.

    The page itself is a short, plain-language summary; `SECURITY.md` carries
    the threat model and the vulnerability-reporting process.  Checking the
    built page, not just the Markdown source, catches a template or renderer
    that drops the link silently.
    """
    page = site / "docs" / "security" / "index.html"
    if not page.is_file():
        return ([f"built security page not found: {page}; build the site first"], 0)

    refs = [value.strip() for _attr, value, _line in parse_document(page).refs]
    linked = any(
        ref == SECURITY_POLICY_URL or ref.startswith(SECURITY_POLICY_URL + "#")
        for ref in refs
    )
    if linked:
        return ([], 1)

    return (
        [
            f"{page}: the published security page must link to the repository's "
            f"SECURITY.md ({SECURITY_POLICY_URL}); the page is a summary and the "
            f"formal threat model is that file"
        ],
        0,
    )


# ---------------------------------------------------------------------------
# Release-version drift
# ---------------------------------------------------------------------------

# `[workspace.package]` is the single source of truth for the release version
# (the release workflow refuses a tag that disagrees with it).  Every `v<semver>`
# token in the prose must name that release: it covers both a
# `releases/download/v<tag>/…` URL and a pinned install command such as
# `--version v1.2.3`.  A `v` token needs three numeric components, so prose about
# other version schemes (`PKCS#1 v1.5`, `leaf v3`), the glibc floor, Windows
# builds and dependency versions without a `v` prefix are not matched, and
# neither is a placeholder like `wsl-webauthn-pam_<version>_amd64.deb`.
CARGO_WORKSPACE_RE = re.compile(r"^\[workspace\.package\]\s*$", re.MULTILINE)
CARGO_SECTION_RE = re.compile(r"^\[", re.MULTILINE)
CARGO_VERSION_RE = re.compile(r'^\s*version\s*=\s*"([^"]+)"', re.MULTILINE)

VERSION_TOKEN_RE = re.compile(
    r"(?<![\w.])v(?P<version>\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.~-]+)?)(?!\w|\.\d)"
)
DEB_NAME_RE = re.compile(
    r"wsl-webauthn-pam_(?P<version>\d[A-Za-z0-9.+~-]*)_[a-z0-9]+\.deb"
)


def read_workspace_version(cargo_toml: Path) -> str | None:
    """The `version` in `[workspace.package]`, or None if the file/section is absent."""
    try:
        text = cargo_toml.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    section = CARGO_WORKSPACE_RE.search(text)
    if section is None:
        return None
    rest = text[section.end():]
    following = CARGO_SECTION_RE.search(rest)
    body = rest[: following.start()] if following else rest
    match = CARGO_VERSION_RE.search(body)
    return match.group(1) if match else None


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


SECURITY_LATEST_RE = re.compile(
    r"latest release \(\*\*(?P<version>[^*]+)\*\*\)"
)
SECURITY_TABLE_RE = re.compile(
    r"\|\s*(?P<minor>\d+\.\d+)\.x \(latest release\)\s*\|\s*yes\s*\|"
)
FINGERPRINT_RE = re.compile(r"\b(?:[0-9A-F]{4} ){9}[0-9A-F]{4}\b")
EXPIRY_RE = re.compile(r"(?:expires|signed through)\s+(\d{4}-\d{2}-\d{2})")


def check_version_drift(
    cargo_toml: Path,
    content_dir: Path,
    readme: Path,
    security: Path | None = None,
) -> tuple[list[str], int]:
    """Release versions in the docs prose match the workspace version.

    Every `v<semver>` token and every `wsl-webauthn-pam_<version>_<arch>.deb`
    file name must agree.  Returns ``(errors, checked)``; ``checked`` counts the
    version-bearing strings that were found, so a summary can say the check was
    not vacuous.
    """
    version = read_workspace_version(cargo_toml)
    if version is None:
        return (
            [
                f"{cargo_toml}: no `[workspace.package] version`; release "
                f"versions in web/content and README.md cannot be checked"
            ],
            0,
        )

    # Debian versions may not contain `-`; the release workflow maps a
    # pre-release tag's base version to `~` (`0.2.0-rc1` -> `0.2.0~rc1`).
    deb_version = version.replace("-", "~")

    sources: list[Path] = []
    if content_dir.is_dir():
        sources.extend(sorted(p for p in content_dir.rglob("*") if p.is_file()))
    if readme.is_file():
        sources.append(readme)

    errors: list[str] = []
    checked = 0
    for source in sources:
        try:
            text = source.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            # Binary asset or unreadable file: no prose to check.
            continue
        try:
            shown = source.relative_to(REPO_ROOT).as_posix()
        except ValueError:
            shown = str(source)

        for match in VERSION_TOKEN_RE.finditer(text):
            checked += 1
            found = match.group("version")
            if found != version:
                errors.append(
                    f"{shown}:{_line_of(text, match.start())}: version token "
                    f"{match.group(0)!r} does not match [workspace.package] "
                    f"version {version!r} ({cargo_toml}); add a `v{version}` "
                    f"token or bump Cargo.toml"
                )

        for match in DEB_NAME_RE.finditer(text):
            checked += 1
            found = match.group("version")
            if found != deb_version:
                errors.append(
                    f"{shown}:{_line_of(text, match.start())}: .deb file name "
                    f"{match.group(0)!r} carries version {found!r}, expected "
                    f"{deb_version!r} ([workspace.package] version {version!r} in "
                    f"{cargo_toml})"
                )

    if security is not None and security.is_file():
        text = security.read_text(encoding="utf-8")
        try:
            shown = security.relative_to(REPO_ROOT).as_posix()
        except ValueError:
            shown = str(security)
        latest = SECURITY_LATEST_RE.search(text)
        if latest is None:
            errors.append(
                f"{shown}: missing `latest release (**<version>**)` support statement"
            )
        else:
            checked += 1
            found = latest.group("version")
            if found != version:
                errors.append(
                    f"{shown}:{_line_of(text, latest.start())}: supported latest "
                    f"release {found!r} does not match [workspace.package] version "
                    f"{version!r} ({cargo_toml})"
                )
        table = SECURITY_TABLE_RE.search(text)
        if table is None:
            errors.append(
                f"{shown}: missing `| <major>.<minor>.x (latest release) | yes |` row"
            )
        else:
            checked += 1
            expected_minor = version.split("-", 1)[0].rsplit(".", 1)[0]
            found_minor = table.group("minor")
            if found_minor != expected_minor:
                errors.append(
                    f"{shown}:{_line_of(text, table.start())}: supported version row "
                    f"{found_minor}.x does not match [workspace.package] version "
                    f"{version!r} ({cargo_toml})"
                )

    return (errors, checked)


def check_security_sync(security: Path, install: Path) -> tuple[list[str], int]:
    """The published signing-key fingerprint/expiry agree across both docs."""
    if not security.is_file() or not install.is_file():
        return ([], 0)
    errors: list[str] = []
    checked = 0
    try:
        sec_text = security.read_text(encoding="utf-8")
        inst_text = install.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return ([f"could not read signing-key docs: {exc}"], 0)
    sec_fps = set(FINGERPRINT_RE.findall(sec_text))
    inst_fps = set(FINGERPRINT_RE.findall(inst_text))
    if not inst_fps:
        errors.append(f"{install}: no signing-key fingerprint found")
    elif sec_fps != inst_fps:
        errors.append(
            f"signing-key fingerprint mismatch: {security} has {sorted(sec_fps)}, "
            f"{install} has {sorted(inst_fps)}"
        )
    else:
        checked += 1
    sec_exp = set(EXPIRY_RE.findall(sec_text))
    inst_exp = set(EXPIRY_RE.findall(inst_text))
    if not inst_exp:
        errors.append(f"{install}: no signing-key expiry date found")
    elif sec_exp != inst_exp:
        errors.append(
            f"signing-key expiry mismatch: {security} has {sorted(sec_exp)}, "
            f"{install} has {sorted(inst_exp)}"
        )
    else:
        checked += 1
    return (errors, checked)


def check_cli_error_tokens(cli_source: Path, troubleshooting: Path) -> tuple[list[str], int]:
    """The troubleshooting token table matches the CLI's stable token list."""
    if not cli_source.is_file() or not troubleshooting.is_file():
        return ([], 0)
    cli_text = cli_source.read_text(encoding="utf-8")
    block = re.search(
        r"stable_error_tokens!\s*\{(?P<body>.*?)^\}", cli_text, re.MULTILINE | re.DOTALL
    )
    if block is None:
        return ([f"{cli_source}: `stable_error_tokens!` block not found"], 0)
    source_tokens = re.findall(
        r'^\s*[A-Z][A-Z0-9_]*\s*=>\s*"([a-z0-9-]+)",\s*$',
        block.group("body"),
        re.MULTILINE,
    )
    doc_text = troubleshooting.read_text(encoding="utf-8")
    section = re.search(
        r"^## CLI error tokens(?:\s+\{#[^}]+\})?\s*$(?P<body>.*?)(?=^## |\Z)",
        doc_text,
        re.MULTILINE | re.DOTALL,
    )
    if section is None:
        return ([f"{troubleshooting}: `## CLI error tokens` section not found"], 0)
    doc_tokens = re.findall(
        r"^\|\s*`([a-z0-9-]+)`\s*\|", section.group("body"), re.MULTILINE
    )
    if source_tokens != doc_tokens:
        missing = sorted(set(source_tokens) - set(doc_tokens))
        extra = sorted(set(doc_tokens) - set(source_tokens))
        return (
            [
                f"{troubleshooting}: CLI error-token table differs from "
                f"{cli_source} (missing={missing}, extra={extra}, or wrong order)"
            ],
            0,
        )
    return ([], len(doc_tokens))


def check_site(
    site: Path, base: SiteBase | None = None
) -> tuple[list[str], dict[str, int]]:
    """Run every check; returns (errors, stats)."""
    stats = {
        "pages": 0,
        "refs": 0,
        "internal": 0,
        "external": 0,
        "apt": 0,
        "broken": 0,
        "security_link": 0,
    }
    if not site.is_dir():
        return ([f"{site} is not a directory; build the site first (`make site`)"], stats)

    errors = check_links(site, stats, base)
    errors += check_docs_pages(site)
    errors += check_apt_collisions(site)
    link_errors, stats["security_link"] = check_security_link(site)
    errors += link_errors
    return (errors, stats)


# ---------------------------------------------------------------------------
# --self-test: exercise the checker on synthetic trees.
# ---------------------------------------------------------------------------


# The origin the fixtures pretend to be served from.  It deliberately carries a
# path prefix, like a GitHub project page, so the prefix-stripping path is
# exercised by every fixture rather than only by the real build.
SELF_TEST_BASE = "https://example.test/project"


def _base_tree() -> dict[str, str]:
    """A minimal but realistic good tree: landing page + the seven docs pages.

    The landing page mixes relative, site-absolute and absolute same-origin
    references, because that is what a real Zola build emits.
    """
    files: dict[str, str] = {
        "index.html": (
            "<!doctype html><html><body>"
            '<a href="/docs/install/">install</a>'
            f'<a href="{SELF_TEST_BASE}/docs/usage/#title">usage</a>'
            f'<img src="{SELF_TEST_BASE}/img/logo%20wide.svg" alt="">'
            f'<link rel="canonical" href="{SELF_TEST_BASE}/">'
            '<a href="https://example.org/upstream">upstream</a>'
            '<a href="//cdn.example.org/also-not-here.js">proto-relative</a>'
            '<a href="mailto:security@example.org">mail</a>'
            '<a href="#top">top</a>'
            '<img src="/img/logo.svg" alt="">'
            "</body></html>"
        ),
        "img/logo.svg": "<svg/>",
        # Reached only through the percent-encoded URL above: without decoding
        # the path, `img/logo%20wide.svg` does not exist and the fixture fails.
        "img/logo wide.svg": "<svg/>",
    }
    for slug in DOCS_PAGES:
        cross = "" if slug == "faq" else '<a href="/docs/faq/#faq-id">faq</a>'
        anchor = '<h2 id="faq-id">q</h2>' if slug == "faq" else ""
        policy = (
            f'<a href="{SECURITY_POLICY_URL}">security policy</a>'
            if slug == "security"
            else ""
        )
        files[f"docs/{slug}/index.html"] = (
            '<!doctype html><html><body><h1 id="title">t</h1>'
            '<a href="/">home</a>'
            '<a href="#title">title</a>'
            '<a href="../install/">install</a>'
            '<a href="/wsl-webauthn-pam-archive-keyring.gpg">keyring</a>'
            '<a href="/dists/stable/InRelease">dists</a>'
            f"{anchor}{policy}{cross}"
            "</body></html>"
        )
    return files


def _version_cases(tmp: Path) -> tuple[int, int]:
    """Fixtures for the release-version drift check; returns (failed, total).

    Every fixture gets its own synthetic repository: a `Cargo.toml` with a
    `[workspace.package]` section (and a decoy `version` in another section),
    a `web/content/docs/` page, and a `README.md`.
    """

    def workspace(version: str) -> str:
        return (
            "[workspace]\n"
            'resolver = "2"\n'
            'members = ["crates/a"]\n'
            "\n"
            "[workspace.package]\n"
            f'version = "{version}"\n'
            'edition = "2024"\n'
            'rust-version = "1.88"\n'
            "\n"
            "[profile.release]\n"
            'lto = "thin"\n'
            # A `version` outside [workspace.package] must never be picked up.
            'version = "9.9.9"\n'
        )

    install = (
        "## The `.deb` from the release page\n"
        "\n"
        "```sh\n"
        "curl -fsSLO https://github.com/o/r/releases/download/v1.2.3/"
        "wsl-webauthn-pam_1.2.3_amd64.deb\n"
        "gh attestation verify wsl-webauthn-pam_1.2.3_amd64.deb -R o/r\n"
        "```\n"
    )
    readme = (
        "# project\n"
        "\n"
        "Download the [.deb](https://github.com/o/r/releases/download/v1.2.3/"
        "wsl-webauthn-pam_1.2.3_amd64.deb) or read [the docs](docs/).\n"
    )
    prose = (
        "The module is built against glibc 2.31 and needs Windows 10 1903+.\n"
        "Signatures are PKCS#1 v1.5 or ES256; attestation chains end at leaf v3.\n"
        "The verifier uses der 0.8 and p256 0.14, none of them v-prefixed.\n"
        "Verify with `gh attestation verify wsl-webauthn-pam_<version>_amd64.deb`.\n"
        "Version 1.2.2 of something unrelated is not a release token.\n"
        "Upgrade from 0.1.x before 1.2.3 ships.\n"
    )

    cases: list[tuple[str, str | None, dict[str, str], bool, str | None, int]] = [
        (
            "good",
            "1.2.3",
            {"docs/install.md": install, "README.md": readme},
            True,
            None,
            5,
        ),
        (
            "stale-release-url",
            "1.2.3",
            {
                "docs/install.md": install.replace(
                    "download/v1.2.3/", "download/v1.2.2/"
                )
            },
            False,
            "v1.2.2",
            1,
        ),
        (
            "stale-deb-name",
            "1.2.3",
            {
                "docs/install.md": install.replace(
                    "wsl-webauthn-pam_1.2.3_amd64.deb",
                    "wsl-webauthn-pam_1.2.2_amd64.deb",
                )
            },
            False,
            "wsl-webauthn-pam_1.2.2_amd64.deb",
            1,
        ),
        (
            "stale-readme-url",
            "1.2.3",
            {"README.md": readme.replace("download/v1.2.3/", "download/v1.2.2/")},
            False,
            "v1.2.2",
            1,
        ),
        (
            "stale-bootstrap-pin",
            "1.2.3",
            {
                "docs/install.md": (
                    "curl -fsSL https://github.com/o/r/releases/latest/download/"
                    "bootstrap.sh | sudo bash -s -- --version v1.2.2\n"
                )
            },
            False,
            "v1.2.2",
            1,
        ),
        (
            "stale-prose-version",
            "1.2.3",
            # A sentence-final period must not hide the token from the check.
            {"docs/security.md": "This is the release shipped as v1.2.2.\n"},
            False,
            "v1.2.2",
            1,
        ),
        (
            "prose-versions-and-placeholders-ignored",
            "1.2.3",
            {"docs/security.md": prose},
            True,
            None,
            0,
        ),
        (
            "prerelease-mapping",
            "1.3.0-rc1",
            {
                "docs/install.md": (
                    "https://github.com/o/r/releases/download/v1.3.0-rc1/"
                    "wsl-webauthn-pam_1.3.0~rc1_amd64.deb\n"
                )
            },
            True,
            None,
            2,
        ),
        (
            "prerelease-deb-hyphen",
            "1.3.0-rc1",
            {"docs/install.md": "wsl-webauthn-pam_1.3.0-rc1_amd64.deb\n"},
            False,
            "wsl-webauthn-pam_1.3.0-rc1_amd64.deb",
            1,
        ),
        (
            "missing-workspace-version",
            None,
            {"docs/install.md": install},
            False,
            "no `[workspace.package] version`",
            0,
        ),
    ]

    failed = 0
    for name, version, files, expect_ok, needle, min_checked in cases:
        root = tmp / "versions" / name
        cargo = root / "Cargo.toml"
        content = root / "web" / "content"
        readme_path = root / "README.md"
        content.mkdir(parents=True, exist_ok=True)
        if version is not None:
            cargo.write_text(workspace(version), encoding="utf-8")
        for relpath, body in files.items():
            target = readme_path if relpath == "README.md" else content / relpath
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(body, encoding="utf-8")

        errors, checked = check_version_drift(cargo, content, readme_path)
        problems = list(errors)
        if needle is not None and not any(needle in error for error in errors):
            problems.append(f"no error names {needle!r}")
        if checked < min_checked:
            problems.append(
                f"only {checked} version string(s) checked, "
                f"expected at least {min_checked}"
            )
        ok = not problems
        verdict = "ok" if ok == expect_ok else "UNEXPECTED"
        if ok != expect_ok:
            failed += 1
        print(f"[{verdict}] version-drift-{name}: checker={'PASS' if ok else 'FAIL'} "
              f"expected={'PASS' if expect_ok else 'FAIL'}")
        if ok != expect_ok:
            for report in problems:
                print(f"           - {report}")

    return (failed, len(cases))


def self_test() -> int:
    tree = _base_tree()
    site_base = parse_base_url(SELF_TEST_BASE)
    assert site_base is not None

    def broken_link(files: dict[str, str]) -> None:
        files["docs/install/index.html"] += '<a href="/docs/nope/">x</a>'

    def broken_anchor(files: dict[str, str]) -> None:
        files["docs/install/index.html"] += '<a href="#missing-anchor">x</a>'

    def broken_cross_page_anchor(files: dict[str, str]) -> None:
        files["index.html"] += '<a href="/docs/faq/#no-such-id">x</a>'

    def absolute_missing_page(files: dict[str, str]) -> None:
        # What Zola emits for a page that was renamed out of the docs set.
        files["index.html"] += f'<a href="{SELF_TEST_BASE}/docs/nope/">x</a>'

    def absolute_existing_page(files: dict[str, str]) -> None:
        files["index.html"] += f'<a href="{SELF_TEST_BASE}/docs/security/">security</a>'

    def absolute_bad_fragment(files: dict[str, str]) -> None:
        files["index.html"] += f'<a href="{SELF_TEST_BASE}/docs/faq/#no-such-id">x</a>'

    def absolute_other_origin(files: dict[str, str]) -> None:
        files["index.html"] += '<a href="https://cdn.example.org/nope/">x</a>'

    def absolute_outside_base_path(files: dict[str, str]) -> None:
        # Same origin as the site, but outside its `/project/` prefix: Pages
        # would serve that path from somebody else's site, so it cannot pass.
        files["index.html"] += '<a href="https://example.test/elsewhere/">x</a>'

    def wrong_security_link(files: dict[str, str]) -> None:
        # The summary must point at the repository's SECURITY.md, not merely at
        # some page: a different target is as useless as no link.
        page = files["docs/security/index.html"]
        files["docs/security/index.html"] = page.replace(
            SECURITY_POLICY_URL,
            "https://github.com/kirin-xiao/wsl-webauthn-pam/blob/main/README.md",
            1,
        )

    def missing_docs_page(files: dict[str, str]) -> None:
        del files["docs/faq/index.html"]

    def extra_docs_page(files: dict[str, str]) -> None:
        files["docs/extra/index.html"] = "<html></html>"

    def escapes_root(files: dict[str, str]) -> None:
        files["index.html"] += '<a href="../../etc/passwd">x</a>'

    def shadows_pool(files: dict[str, str]) -> None:
        files["pool/main/w/wsl-webauthn-pam/example.deb"] = ""

    def shadows_dists(files: dict[str, str]) -> None:
        files["dists/stable/InRelease"] = ""

    def shadows_keyring(files: dict[str, str]) -> None:
        files[ARCHIVE_KEYRING] = ""

    def counts_add_up(stats: dict[str, int], _errors: list[str]) -> str | None:
        """The good tree classifies every reference exactly once."""
        if stats["broken"]:
            return f"the good tree reported {stats['broken']} broken reference(s)"
        accounted = stats["internal"] + stats["external"] + stats["apt"]
        if accounted != stats["refs"]:
            return f"{stats['refs']} reference(s), only {accounted} classified"
        if stats["internal"] == 0:
            return "no reference was resolved as internal; the check would be vacuous"
        return None

    def counts_delta(**delta: int) -> Callable[..., str | None]:
        """Assert a fixture moved the classification counts by exactly `delta`."""

        def verify(stats: dict[str, int], _errors: list[str]) -> str | None:
            good = seen_stats.get("good-tree")
            if good is None:
                return "the good-tree fixture must run before this one"
            for key, change in delta.items():
                want = good[key] + change
                if stats[key] != want:
                    return f"expected {key}={want} ({good[key]} {change:+d}), got {stats[key]}"
            return None

        return verify

    cases: list[
        tuple[str, dict[str, str], bool, Callable[..., str | None] | None]
    ] = [
        ("good-tree", tree, True, counts_add_up),
        ("absolute-same-origin-existing-page", tree, True, counts_delta(internal=1)),
        ("broken-internal-link", tree, False, None),
        ("broken-self-anchor", tree, False, None),
        ("broken-cross-page-anchor", tree, False, None),
        ("absolute-same-origin-missing-page", tree, False, None),
        ("absolute-same-origin-bad-fragment", tree, False, None),
        ("absolute-other-origin-ignored", tree, True, counts_delta(external=1)),
        ("absolute-outside-base-path", tree, False, None),
        ("escape-site-root", tree, False, None),
        ("missing-docs-page", tree, False, None),
        ("extra-docs-page", tree, False, None),
        ("shadow-pool", tree, False, None),
        ("shadow-dists", tree, False, None),
        ("shadow-root-keyring", tree, False, None),
        ("wrong-security-link", tree, False, None),
    ]
    edits = {
        "absolute-same-origin-existing-page": absolute_existing_page,
        "broken-internal-link": broken_link,
        "broken-self-anchor": broken_anchor,
        "broken-cross-page-anchor": broken_cross_page_anchor,
        "absolute-same-origin-missing-page": absolute_missing_page,
        "absolute-same-origin-bad-fragment": absolute_bad_fragment,
        "absolute-other-origin-ignored": absolute_other_origin,
        "absolute-outside-base-path": absolute_outside_base_path,
        "escape-site-root": escapes_root,
        "missing-docs-page": missing_docs_page,
        "extra-docs-page": extra_docs_page,
        "shadow-pool": shadows_pool,
        "shadow-dists": shadows_dists,
        "shadow-root-keyring": shadows_keyring,
        "wrong-security-link": wrong_security_link,
    }

    failed = 0
    seen_stats: dict[str, dict[str, int]] = {}
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        for name, origin, expect_ok, verify in cases:
            files = dict(origin)
            edit = edits.get(name)
            if edit is not None:
                edit(files)

            site = tmp / name / "site"
            for relpath, body in files.items():
                target = site / relpath
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(body, encoding="utf-8")

            errors, stats = check_site(site, site_base)
            seen_stats[name] = stats
            problem = verify(stats, errors) if verify is not None else None
            ok = not errors and problem is None
            verdict = "ok" if ok == expect_ok else "UNEXPECTED"
            if ok != expect_ok:
                failed += 1
            print(f"[{verdict}] {name}: checker={'PASS' if ok else 'FAIL'} "
                  f"expected={'PASS' if expect_ok else 'FAIL'}")
            if ok != expect_ok:
                for report in errors:
                    print(f"           - {report}")
                if problem is not None:
                    print(f"           - {problem}")

        version_failed, version_total = _version_cases(tmp)
        failed += version_failed
        total = len(cases) + version_total

    print()
    if failed:
        print(f"self-test FAILED ({failed} unexpected result(s))")
        return 1
    print(f"self-test passed ({total} fixtures)")
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("site", nargs="?", default=DEFAULT_SITE,
                    help=f"built site tree to check (default: {DEFAULT_SITE})")
    ap.add_argument("--base-url", default=None,
                    help="origin the tree is served from (default: base_url in the "
                         f"config.toml next to the tree, usually {DEFAULT_CONFIG}; "
                         "falls back to og:url/rel=canonical on index.html)")
    ap.add_argument("--self-test", action="store_true",
                    help="exercise the checker on synthetic trees and exit")
    args = ap.parse_args(argv)

    if args.self_test:
        return self_test()

    site = Path(args.site)
    base, base_source = detect_base_url(site, args.base_url)
    errors, stats = check_site(site, base)
    version_errors, versions = check_version_drift(
        DEFAULT_CARGO_TOML, DEFAULT_CONTENT_DIR, DEFAULT_README, DEFAULT_SECURITY
    )
    errors += version_errors
    sync_errors, _ = check_security_sync(DEFAULT_SECURITY, DEFAULT_INSTALL_MD)
    errors += sync_errors
    token_errors, _ = check_cli_error_tokens(
        DEFAULT_CLI_SOURCE, DEFAULT_TROUBLESHOOTING
    )
    errors += token_errors

    if base is None:
        # Without the origin every same-origin `get_url()` link is classified as
        # external, so a deleted or renamed config would silently stop checking
        # most of the tree. Fail closed instead: the origin is part of the site.
        errors.append(
            f"could not determine the site origin ({base_source}); pass --base-url or "
            f"restore base_url in {DEFAULT_CONFIG}, otherwise absolute same-origin "
            f"links cannot be checked"
        )
        origin = f"base URL: unknown ({base_source})"
    else:
        origin = f"base URL: {base.url} (from {base_source})"

    if errors:
        for error in errors:
            print(f"error: {error}", file=sys.stderr)
        print(
            f"FAILED: {len(errors)} problem(s) in {site} "
            f"({stats['refs']} reference(s) across {stats['pages']} page(s), "
            f"{stats['broken']} broken internal reference(s))",
            file=sys.stderr,
        )
        print(f"  {origin}", file=sys.stderr)
        return 1

    print(
        f"OK: {stats['refs']} reference(s) across {stats['pages']} page(s) checked "
        f"({stats['internal']} resolved inside the tree, {stats['external']} external, "
        f"{stats['apt']} apt-provided), all {len(DOCS_PAGES)} docs pages present, "
        f"the published security page links to SECURITY.md "
        f"({stats['security_link']} link found), "
        f"{versions} release version string(s) match [workspace.package] "
        f"version in Cargo.toml, no apt-path shadowing in {site}"
    )
    print(f"  {origin}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
