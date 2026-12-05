"""Collect and rank official vulnerability records for exact scanner CVEs."""

import re
from concurrent.futures import ThreadPoolExecutor

import httpx
from packaging.utils import canonicalize_name
from packaging.version import Version

from ..execution import current_event
from .advisory_http import get_json
from .common import binding
from .cve_record import collect_cve_record
from .osv import GHSA, PYSEC, osv_documents

CVE = re.compile(r"CVE-\d{4}-\d{4,7}")


def normalized_package(name, ecosystem):
    """Normalize only PyPI names; npm package coordinates remain exact."""
    if not isinstance(name, str) or not name.strip():
        return ""
    if ecosystem == "PyPI":
        return canonicalize_name(name)
    return name


def affected(version, expression):
    # Reviewed npm advisories use comma-separated comparisons. Unknown syntax stays unresolved.
    import operator

    ops = {
        "<": operator.lt,
        "<=": operator.le,
        ">": operator.gt,
        ">=": operator.ge,
        "=": operator.eq,
    }
    try:
        for clause in expression.split(","):
            match = re.fullmatch(r"\s*(<=|>=|<|>|=)?\s*(\d+\.\d+\.\d+)\s*", clause)
            if not match or not ops[match[1] or "="](
                Version(version), Version(match[2])
            ):
                return False
        return True
    except ValueError:
        return False


class AdvisoryIndex:
    def __init__(self, root, ids, ecosystem="npm"):
        self.root = root
        self.cancel_event = current_event.get()
        self.ecosystem = ecosystem
        self.rows = {}
        self.errors = {}
        with ThreadPoolExecutor(max_workers=4) as pool:
            for identifier, docs, error in pool.map(self.collect, dict.fromkeys(ids)):
                self.rows[identifier] = docs
                if error:
                    self.errors[identifier] = error

    def collect(self, identifier):
        if self.cancel_event is not None and self.cancel_event.is_set():
            return identifier, [], "cancelled"
        if not CVE.fullmatch(identifier):
            return identifier, [], "invalid_id"
        rows, errors = [], []
        for name, collector in (
            ("github", self.collect_github),
            ("osv", self.collect_osv),
            ("cve", self.collect_cve),
        ):
            if self.cancel_event is not None and self.cancel_event.is_set():
                return identifier, [], "cancelled"
            try:
                rows.extend(collector(identifier))
            except httpx.HTTPStatusError as exc:
                if exc.response.status_code != 404:
                    errors.append(f"{name}:HTTP {exc.response.status_code}")
            except (
                OSError,
                httpx.HTTPError,
                ValueError,
                KeyError,
                TypeError,
                AttributeError,
            ) as exc:
                errors.append(f"{name}:{type(exc).__name__}")
        return identifier, rows, ";".join(errors) or None

    def collect_cve(self, identifier):
        return collect_cve_record(self.root, identifier, self.cancel_event)

    def collect_github(self, identifier):
        params = {
            "cve_id": identifier,
            "ecosystem": self.ecosystem,
            "type": "reviewed",
            "per_page": "20",
        }
        docs_json, cached = get_json(
            self.root,
            identifier + ("" if self.ecosystem == "npm" else "-" + self.ecosystem),
            str(httpx.URL("https://api.github.com/advisories", params=params)),
            self.cancel_event,
        )
        if not isinstance(docs_json, list):
            raise TypeError("권고 목록 형식 오류")
        docs = []
        for doc in docs_json:
            if (
                doc.get("cve_id") != identifier
                or doc.get("withdrawn_at")
                or doc.get("type") != "reviewed"
            ):
                continue
            advisory_id = doc.get("ghsa_id", "")
            if (
                not GHSA.fullmatch(advisory_id)
                or doc.get("html_url") != "https://github.com/advisories/" + advisory_id
            ):
                continue
            for entry in doc.get("vulnerabilities", []):
                pkg = entry.get("package") or {}
                if pkg.get("ecosystem") != self.ecosystem:
                    continue
                first = entry.get("first_patched_version")
                fixed = first.get("identifier") if isinstance(first, dict) else first
                evidence = {
                    **cached,
                    "source_id": doc["ghsa_id"],
                    "cve_id": identifier,
                    "source_kind": "github_advisory",
                    "url": doc["html_url"],
                    "excerpt": doc.get("summary", ""),
                    "package": pkg.get("name"),
                    "affected_range": entry.get("vulnerable_version_range", ""),
                    "fixed_version": fixed,
                }
                docs.append({**evidence, "evidence_id": binding(evidence)})
        return docs

    def _osv_lookup(self, identifier):
        if not (
            CVE.fullmatch(identifier)
            or GHSA.fullmatch(identifier)
            or PYSEC.fullmatch(identifier)
        ):
            raise ValueError("허용되지 않은 OSV 권고 식별자")
        document, metadata = get_json(
            self.root,
            "osv-" + identifier,
            "https://api.osv.dev/v1/vulns/" + identifier,
            self.cancel_event,
        )
        if not isinstance(document, dict) or not isinstance(document.get("id"), str):
            raise TypeError("OSV 권고 형식 오류")
        if document["id"] != identifier:
            raise ValueError("OSV 응답 ID 불일치")
        return document, metadata

    def collect_osv(self, identifier):
        """Fetch a confirmed CVE and at most one public OSV alias."""
        document, metadata = self._osv_lookup(identifier)
        if document.get("withdrawn"):
            return []
        rows = osv_documents(identifier, document, metadata, self.ecosystem)
        aliases = [a for a in document.get("aliases", []) if isinstance(a, str)]
        # PyPA publishes PyPI version events. A GHSA from OSV retains the
        # GitHub publisher, including when both feeds return the same advisory.
        patterns = (PYSEC, GHSA) if self.ecosystem == "pip" else (GHSA,)
        alias = next(
            (a for pattern in patterns for a in aliases if pattern.fullmatch(a)), None
        )
        if alias:
            other, metadata = self._osv_lookup(alias)
            rows.extend(
                osv_documents(alias, other, metadata, self.ecosystem, cve_id=identifier)
            )
        return rows

    def retrieve_ranked(self, ids, query="", limit=6):
        terms = set(query.lower().split())
        rows = [row for key in ids for row in self.rows.get(key, [])]
        return sorted(
            rows,
            key=lambda row: (
                -len(
                    terms.intersection(
                        " ".join(
                            str(row.get(k))
                            for k in (
                                "excerpt",
                                "package",
                                "fixed_version",
                                "affected_range",
                            )
                        )
                        .lower()
                        .split()
                    )
                ),
                row["evidence_id"],
            ),
        )[:limit]
