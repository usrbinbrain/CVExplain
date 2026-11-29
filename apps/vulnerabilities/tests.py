import json
from datetime import UTC
from io import BytesIO
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit

from django.test import TestCase

from .forms import ExploreForm, LookupForm
from .models import Vulnerability
from .services import NVDError, NVDNotFound, explore_cves, fetch_cve


CVE_ID = "CVE-2025-12345"


def response(record, total=1):
    body = {"vulnerabilities": [{"cve": record}], "totalResults": total}
    return BytesIO(json.dumps(body).encode())


def metric(version, score, severity, kind="Primary"):
    return {
        "type": kind,
        "source": "source@example.org",
        "cvssData": {"version": version, "baseScore": score, "baseSeverity": severity},
    }


@patch("apps.vulnerabilities.services.urlopen")
class NVDServiceTests(TestCase):
    def test_lookup_normalizes_records_and_uses_local_cache(self, urlopen):
        criteria = r"cpe:2.3:a:example:sample\:product:*:*:*:*:*:*:*:*"
        affected = {"vulnerable": True, "criteria": criteria, "versionEndExcluding": "2.0"}
        urlopen.return_value = response(
            {
                "id": CVE_ID,
                "descriptions": [{"lang": "en", "value": "Example official description"}],
                "published": "2025-01-01T12:30:00.000",
                "lastModified": "2025-01-02T12:30:00.000Z",
                "metrics": {
                    "cvssMetricV40": [metric("4.0", 9.8, "CRITICAL", "Secondary"), metric("4.0", 7.1, "HIGH")],
                    "cvssMetricV31": [metric("3.1", 5, "MEDIUM")],
                },
                "cisaExploitAdd": "2025-02-01",
                "weaknesses": [
                    {"description": [{"value": "CWE-79"}, {"value": "CWE-79"}, {"value": "NVD-CWE-noinfo"}]}
                ],
                "configurations": [
                    {
                        "operator": "AND",
                        "nodes": [{"cpeMatch": [affected, affected, {**affected, "vulnerable": False}]}],
                    }
                ],
                "references": [
                    {"url": "https://example.org/advisory", "tags": ["Vendor Advisory"]},
                    {"url": "https://example.org/omitted", "tags": ["Exploit"]},
                    {"url": "https://example.org/omitted"},
                    {"url": "javascript:example"},
                    {"url": "https://example.org@other.example/advisory"},
                ],
            }
        )

        vulnerability = fetch_cve(f" {CVE_ID.lower()} ")

        self.assertEqual(vulnerability.pk, CVE_ID)
        self.assertEqual(vulnerability.description_language, "en")
        self.assertEqual(vulnerability.published_at.tzinfo, UTC)
        self.assertEqual(vulnerability.cvss_version, "4.0")
        self.assertEqual(vulnerability.cvss_score, 7.1)
        self.assertEqual(vulnerability.get_severity_display(), "Alta")
        self.assertTrue(vulnerability.in_kev)
        self.assertEqual(vulnerability.cwes, ["CWE-79"])
        self.assertEqual(len(vulnerability.affected_products), 1)
        self.assertEqual(vulnerability.affected_products[0]["version_end_excluding"], "2.0")
        self.assertTrue(vulnerability.affected_products[0]["requires_context"])
        self.assertEqual([ref["url"] for ref in vulnerability.references], ["https://example.org/advisory"])
        self.assertRegex(urlopen.call_args.args[0].full_url, rf"\?cveIds={CVE_ID}$")
        self.assertEqual(fetch_cve(CVE_ID).pk, CVE_ID)
        self.assertEqual(urlopen.call_count, 1)

    def test_refresh_clears_outdated_metrics(self, urlopen):
        Vulnerability.objects.create(cve_id=CVE_ID, cvss_score=7.1, cvss_version="4.0", severity="HIGH")
        urlopen.return_value = response({"id": CVE_ID})

        refreshed = fetch_cve(CVE_ID, refresh=True)

        self.assertIsNone(refreshed.cvss_score)
        self.assertEqual(refreshed.severity, "")

    def test_explorer_uses_requested_metric_and_bare_flags(self, urlopen):
        record = {
            "id": CVE_ID,
            "metrics": {
                "cvssMetricV40": [metric("4.0", 5, "MEDIUM")],
                "cvssMetricV31": [metric("3.1", 8, "HIGH")],
            },
        }
        urlopen.side_effect = [response(record, total=25), response(record, total=25)]

        results = explore_cves(keyword="Foo & Bar", severity="HIGH", kev_only=True, page=2)

        probe, page = (call.args[0].full_url for call in urlopen.call_args_list)
        self.assertIn("resultsPerPage=1&startIndex=0", probe)
        self.assertIn("resultsPerPage=10&startIndex=5", page)
        for url in (probe, page):
            self.assertIn("keywordSearch=Foo%20%26%20Bar", url)
            self.assertIn("cvssV3Severity=HIGH&noRejected&hasKev", url)
        self.assertEqual(results.source_url, page)
        self.assertEqual(results.items[0].cvss_version, "3.1")
        self.assertEqual(results.items[0].severity, "HIGH")
        self.assertTrue(results.has_previous)
        self.assertTrue(results.has_next)
        self.assertFalse(Vulnerability.objects.exists())

    def test_explorer_paginates_from_newest_publication_to_oldest(self, urlopen):
        records = [
            {"cve": {"id": f"CVE-2025-{10000 - day}", "published": f"2025-01-{day:02d}T12:00:00.000"}}
            for day in range(1, 26)
        ]

        def nvd_page(request, **kwargs):
            query = parse_qs(urlsplit(request.full_url).query)
            start = int(query["startIndex"][0])
            limit = int(query["resultsPerPage"][0])
            payload = {"vulnerabilities": records[start : start + limit], "totalResults": len(records)}
            return BytesIO(json.dumps(payload).encode())

        urlopen.side_effect = nvd_page
        pages = [explore_cves(page=page) for page in (1, 2, 3)]
        self.assertEqual([len(page.items) for page in pages], [10, 10, 5])
        self.assertEqual(
            [item.published_at.day for page in pages for item in page.items],
            list(range(25, 0, -1)),
        )
        self.assertFalse(pages[-1].has_next)

    def test_explorer_recalculates_offset_if_match_count_changes(self, urlopen):
        urlopen.side_effect = [
            response({"id": CVE_ID}, total=25),
            response({"id": CVE_ID}, total=26),
            response({"id": "CVE-2025-12346"}, total=26),
        ]
        results = explore_cves()
        self.assertIn("startIndex=16", results.source_url)
        self.assertEqual(results.items[0].cve_id, "CVE-2025-12346")

    def test_lookup_distinguishes_missing_record_and_api_rate_limit(self, urlopen):
        urlopen.side_effect = HTTPError("https://example.org", 404, "", {}, None)
        with self.assertRaises(NVDNotFound):
            fetch_cve(CVE_ID)

        urlopen.side_effect = HTTPError("https://example.org", 429, "", {}, None)
        with self.assertRaisesRegex(NVDError, "limite de requisições"):
            explore_cves()


class QueryFormTests(TestCase):
    def test_blank_explorer_preserves_api_defaults(self):
        form = ExploreForm({})
        self.assertTrue(form.is_valid())
        self.assertEqual(form.cleaned_data["page"], 1)
        self.assertEqual(form.cleaned_data["page_size"], 10)
        self.assertEqual(form.cleaned_data["cvss_version"], "3")

    def test_cve_identifiers_are_normalized_and_validated(self):
        form = LookupForm({"cve_id": f" {CVE_ID.lower()} "})
        self.assertTrue(form.is_valid())
        self.assertEqual(form.cleaned_data["cve_id"], CVE_ID)
        self.assertFalse(LookupForm({"cve_id": "CVE-2025-999"}).is_valid())
