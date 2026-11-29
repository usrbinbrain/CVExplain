import re

from django.db import models


CVE_ID_MAX_LENGTH = 50
CVE_ID_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}\Z")


class Severity(models.TextChoices):
    CRITICAL = "CRITICAL", "Crítica"
    HIGH = "HIGH", "Alta"
    MEDIUM = "MEDIUM", "Média"
    LOW = "LOW", "Baixa"
    NONE = "NONE", "Nenhuma"
    UNKNOWN = "", "Sem classificação"


class Vulnerability(models.Model):
    cve_id = models.CharField(max_length=CVE_ID_MAX_LENGTH, primary_key=True)
    description = models.TextField(blank=True)
    description_language = models.CharField(max_length=16, blank=True)
    status = models.CharField(max_length=40, blank=True)
    severity = models.CharField(max_length=8, choices=Severity.choices, blank=True)
    cvss_score = models.FloatField(blank=True, null=True)
    cvss_version = models.CharField(max_length=3, blank=True)
    cvss_vector = models.CharField(max_length=255, blank=True)
    cvss_source = models.CharField(max_length=255, blank=True)
    cwes = models.JSONField(default=list, blank=True)
    affected_products = models.JSONField(default=list, blank=True)
    published_at = models.DateTimeField(blank=True, null=True)
    modified_at = models.DateTimeField(blank=True, null=True)
    references = models.JSONField(default=list, blank=True)
    in_kev = models.BooleanField(default=False)
    kev_added_at = models.DateField(blank=True, null=True)
    cached_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = "vulnerabilidade"
        verbose_name_plural = "vulnerabilidades"

    def __str__(self):
        return self.cve_id

    @property
    def official_url(self):
        return f"https://nvd.nist.gov/vuln/detail/{self.cve_id}"
