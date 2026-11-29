import json
import re
from dataclasses import dataclass
from datetime import UTC, timedelta
from http.client import HTTPException
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import Request, urlopen

from django.conf import settings
from django.utils import timezone
from django.utils.dateparse import parse_date, parse_datetime

from .models import CVE_ID_MAX_LENGTH, CVE_ID_PATTERN, Severity, Vulnerability


NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
CVSS_METRICS = (
    ("cvssMetricV40", "4.0"),
    ("cvssMetricV31", "3.1"),
    ("cvssMetricV30", "3.0"),
    ("cvssMetricV2", "2.0"),
)
CPE_COMPONENT = re.compile(r"(?:\\.|[^:\\])+")
CWE_ID = re.compile(r"CWE-[0-9]+\Z")
VERSION_BOUNDS = {
    "version_start_including": "versionStartIncluding",
    "version_start_excluding": "versionStartExcluding",
    "version_end_including": "versionEndIncluding",
    "version_end_excluding": "versionEndExcluding",
}


class NVDError(Exception):
    pass


class NVDNotFound(NVDError):
    pass


@dataclass(frozen=True)
class ExploreResults:
    items: list[Vulnerability]
    total: int
    page: int
    page_size: int
    source_url: str

    @property
    def has_next(self):
        return self.page * self.page_size < self.total

    @property
    def has_previous(self):
        return self.page > 1


def _nvd_url(params, *flags):
    query = urlencode(params, quote_via=quote)
    return f"{NVD_API_URL}?" + "&".join((query, *flags))


def _request_nvd(url, *, single_cve=False):
    request = Request(url, headers={"Accept": "application/json", "User-Agent": "CVExplain/1.0"})
    api_key = getattr(settings, "NVD_API_KEY", "")
    if api_key:
        request.add_unredirected_header("apiKey", api_key)
    try:
        with urlopen(request, timeout=getattr(settings, "NVD_TIMEOUT", 15)) as response:
            raw = response.read(MAX_RESPONSE_BYTES + 1)
    except HTTPError as error:
        error.close()
        if single_cve and error.code == 404:
            raise NVDNotFound("Este identificador CVE ainda não está disponível na NVD.") from error
        if error.code in (403, 429):
            raise NVDError("A NVD bloqueou a consulta ou atingiu o limite de requisições. Tente mais tarde.") from error
        if error.code == 400:
            raise NVDError("A NVD recusou os parâmetros da consulta.") from error
        raise NVDError("A NVD não conseguiu responder à consulta. Tente novamente mais tarde.") from error
    except (URLError, OSError, HTTPException) as error:
        raise NVDError("Não foi possível conectar à NVD. Tente novamente em instantes.") from error

    if len(raw) > MAX_RESPONSE_BYTES:
        raise NVDError("A resposta da NVD excede o limite de tamanho. Reduza os resultados por página.")
    try:
        payload = json.loads(raw)
        entries = payload["vulnerabilities"]
        total = payload["totalResults"]
        if not isinstance(entries, list) or type(total) is not int or total < len(entries):
            raise ValueError
    except (KeyError, TypeError, ValueError) as error:
        raise NVDError("A NVD retornou dados em um formato inesperado.") from error
    return entries, total


def _description(record):
    variants = {
        entry["lang"]: entry["value"]
        for entry in record.get("descriptions", [])
        if entry.get("lang") and entry.get("value")
    }
    for locale in ("pt-BR", "pt", "en"):
        if locale in variants:
            return locale, variants[locale]
    return next(iter(variants.items()), ("", ""))


def _cvss(record, version_filter="", severity_filter=""):
    metrics = record.get("metrics", {})
    for key, version in CVSS_METRICS:
        if version_filter and not version.startswith(f"{version_filter}."):
            continue
        candidates = sorted(metrics.get(key, []), key=lambda metric: metric.get("type") != "Primary")
        for metric in candidates:
            data = metric.get("cvssData", {})
            score = data.get("baseScore")
            if not isinstance(score, (int, float)) or isinstance(score, bool) or not 0 <= score <= 10:
                continue
            severity = (data.get("baseSeverity") or metric.get("baseSeverity") or "").upper()
            if not severity and version == "2.0":
                severity = Severity.HIGH if score >= 7 else Severity.MEDIUM if score >= 4 else Severity.LOW
            if severity_filter and severity != severity_filter:
                continue
            return {
                "severity": severity if severity in Severity.values else Severity.UNKNOWN,
                "cvss_score": score,
                "cvss_version": version,
                "cvss_vector": data.get("vectorString", ""),
                "cvss_source": metric.get("source", ""),
            }
    return {"severity": "", "cvss_score": None, "cvss_version": "", "cvss_vector": "", "cvss_source": ""}


def _affected_products(record):
    products = {}
    for config in record.get("configurations", []):
        if config.get("negate"):
            continue
        for node in config.get("nodes", []):
            if node.get("negate"):
                continue
            requires_context = config.get("operator") == "AND" or node.get("operator") == "AND"
            for match in node.get("cpeMatch", []):
                if match.get("vulnerable") is not True:
                    continue
                criteria = match.get("criteria", "")
                parts = CPE_COMPONENT.findall(criteria)
                if len(parts) != 13 or parts[:2] != ["cpe", "2.3"]:
                    continue
                bounds = {name: match.get(key, "") for name, key in VERSION_BOUNDS.items()}
                key = (criteria, *bounds.values())
                products[key] = {
                    "cpe": criteria,
                    "vendor": parts[3],
                    "product": parts[4],
                    "version": parts[5],
                    **bounds,
                    "requires_context": requires_context or products.get(key, {}).get("requires_context", False),
                }
    return list(products.values())


def _references(record):
    entries = record.get("references", [])
    exploit_urls = {
        entry.get("url")
        for entry in entries
        if any(tag.casefold() == "exploit" for tag in entry.get("tags", []))
    }
    references = {}
    for entry in entries:
        url = entry.get("url", "")
        if not url or url in exploit_urls or "\\" in url or any(char.isspace() or ord(char) < 32 for char in url):
            continue
        try:
            parts = urlsplit(url)
            if parts.scheme not in ("http", "https") or not parts.hostname or parts.username is not None:
                continue
        except ValueError:
            continue
        references.setdefault(url, {"url": url, "source": entry.get("source", ""), "tags": entry.get("tags", [])})
    return list(references.values())


def _nvd_datetime(value):
    if not value:
        return None
    parsed = parse_datetime(value)
    if parsed and timezone.is_naive(parsed):
        return parsed.replace(tzinfo=UTC)
    return parsed


def _normalize(entry, *, cvss_version="", severity=""):
    try:
        record = entry["cve"]
        cve_id = record["id"]
        if len(cve_id) > CVE_ID_MAX_LENGTH or not CVE_ID_PATTERN.fullmatch(cve_id):
            raise ValueError
        lang, description = _description(record)
        cwes = dict.fromkeys(
            item["value"]
            for weakness in record.get("weaknesses", [])
            for item in weakness.get("description", [])
            if CWE_ID.fullmatch(item.get("value", ""))
        )
        kev_date = record.get("cisaExploitAdd")
        return {
            "cve_id": cve_id,
            "description": description,
            "description_language": lang,
            "status": record.get("vulnStatus", ""),
            **_cvss(record, cvss_version, severity),
            "cwes": list(cwes),
            "affected_products": _affected_products(record),
            "published_at": _nvd_datetime(record.get("published")),
            "modified_at": _nvd_datetime(record.get("lastModified")),
            "references": _references(record),
            "in_kev": bool(kev_date),
            "kev_added_at": parse_date(kev_date) if kev_date else None,
        }
    except (AttributeError, KeyError, TypeError, ValueError) as error:
        raise NVDError("A NVD retornou um registro CVE em um formato inesperado.") from error


def fetch_cve(cve_id, *, refresh=False):
    cve_id = cve_id.strip().upper()
    if len(cve_id) > CVE_ID_MAX_LENGTH or not CVE_ID_PATTERN.fullmatch(cve_id):
        raise NVDError("Informe um identificador como CVE-2021-44228.")

    if not refresh:
        cache_seconds = getattr(settings, "NVD_CACHE_SECONDS", 3600)
        cutoff = timezone.now() - timedelta(seconds=cache_seconds)
        cached = Vulnerability.objects.filter(cve_id=cve_id, cached_at__gt=cutoff).first()
        if cached:
            return cached

    entries, _ = _request_nvd(_nvd_url({"cveIds": cve_id}), single_cve=True)
    if not entries:
        raise NVDNotFound(f"{cve_id} ainda não está disponível na NVD.")
    defaults = _normalize(entries[0])
    if defaults.pop("cve_id") != cve_id:
        raise NVDError("A NVD retornou um identificador diferente do solicitado.")
    vulnerability, _ = Vulnerability.objects.update_or_create(cve_id=cve_id, defaults=defaults)
    return vulnerability


def explore_cves(*, keyword="", severity="", cvss_version="3", kev_only=False, page=1, page_size=10):
    params = {}
    if keyword:
        params["keywordSearch"] = keyword
    if severity:
        params["cvssV4Severity" if cvss_version == "4" else "cvssV3Severity"] = severity
    flags = ("noRejected", "hasKev") if kev_only else ("noRejected",)
    url = _nvd_url({"resultsPerPage": 1, "startIndex": 0, **params}, *flags)
    entries, total = _request_nvd(url)

    # NVD sorts by publication date ascending. Select each page from the end
    # of the filtered results before reversing it for display.
    for _ in range(2):
        end = total - (page - 1) * page_size
        if end <= 0:
            return ExploreResults([], total, page, page_size, url)
        start = max(0, end - page_size)
        page_url = _nvd_url({"resultsPerPage": end - start, "startIndex": start, **params}, *flags)
        if page_url == url:
            break
        url = page_url
        entries, observed_total = _request_nvd(url)
        if observed_total == total:
            break
        total = observed_total
    else:
        raise NVDError("A lista da NVD mudou durante a consulta. Pesquise novamente.")

    items = [
        Vulnerability(**_normalize(entry, cvss_version=cvss_version if severity else "", severity=severity))
        for entry in reversed(entries)
    ]
    return ExploreResults(items, total, page, page_size, url)
