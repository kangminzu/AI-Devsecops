import hashlib
from threading import Event

import httpx
import pytest

from ai_devsecops.analysis import advisories, advisory_http, cve_record
from ai_devsecops.analysis.rag import retrieve_for_finding, reviewed_for_target


def test_cna_is_context_only_and_binds_published_id(monkeypatch, tmp_path):
    identifier = "CVE-2023-30861"
    record = {
        "dataType": "CVE_RECORD",
        "cveMetadata": {"state": "PUBLISHED", "cveId": identifier},
        "containers": {
            "cna": {
                "providerMetadata": {"shortName": "CNA"},
                "affected": [
                    {
                        "product": "flask",
                        "versions": [{"version": "< 2.2.5", "status": "affected"}],
                    }
                ],
            }
        },
    }
    monkeypatch.setattr(
        cve_record, "get_json", lambda *args: (record, {"sha256": "a" * 64})
    )
    docs = cve_record.collect_cve_record(tmp_path, identifier)
    assert docs[0]["products"][0]["versions"][0]["version"] == "< 2.2.5"
    assert docs[0]["upstream"] == "CNA"

    class Index:
        def __init__(self):
            self.rows = {identifier: docs}

        def retrieve_ranked(self, *args, **kwargs):
            return docs

    _, manifest = retrieve_for_finding(Index(), identifier, [{"id": identifier}], {})
    assert manifest["cve_records"] == docs
    assert (
        reviewed_for_target(
            manifest,
            {
                "cve_id": identifier,
                "ecosystem": "PyPI",
                "package": "flask",
                "installed_version": "2.2.2",
                "fixed_version": "2.2.5",
            },
        )
        == []
    )
    assert cve_record.collect_cve_record(tmp_path, "CVE-2023-99999") == []
    record["cveMetadata"]["state"] = "REJECTED"
    assert cve_record.collect_cve_record(tmp_path, identifier) == []


def test_citation_caches_raw_bytes_and_respects_cancellation(monkeypatch, tmp_path):
    url = "https://api.osv.dev/v1/vulns/CVE-2023-30861"
    raw = b'{ "id" : "CVE-2023-30861" }'
    calls = []

    def respond(request):
        calls.append(str(request.url))
        return httpx.Response(200, content=raw)

    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        monkeypatch.setattr(advisory_http.httpx, "stream", client.stream)
        first = advisory_http.get_json(tmp_path, "osv-test", url)
        assert first[1]["sha256"] == hashlib.sha256(raw).hexdigest()
        assert (tmp_path / "objects" / first[1]["sha256"]).read_bytes() == raw
        assert advisory_http.get_json(tmp_path, "osv-test", url) == first
        cancelled = Event()
        cancelled.set()
        with pytest.raises(ValueError, match="cancelled"):
            advisory_http.get_json(tmp_path, "osv-test", url, cancelled)
        assert calls == [url]


def test_provider_error_preserves_other_sources(monkeypatch, tmp_path):
    def unavailable(*_):
        raise httpx.ConnectError("offline")

    raw_id = "CVE-2023-30861"
    monkeypatch.setattr(advisories.AdvisoryIndex, "collect_github", unavailable)
    monkeypatch.setattr(
        advisories.AdvisoryIndex, "collect_osv", lambda *args: [{"source_kind": "osv"}]
    )
    monkeypatch.setattr(
        advisories.AdvisoryIndex,
        "collect_cve",
        lambda *args: [{"source_kind": "cve_list"}],
    )
    index = advisories.AdvisoryIndex(tmp_path, [raw_id])
    assert [d["source_kind"] for d in index.rows[raw_id]] == ["osv", "cve_list"]
    assert index.errors == {raw_id: "github:ConnectError"}
