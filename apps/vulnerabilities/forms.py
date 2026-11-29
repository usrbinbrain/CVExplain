from django import forms
from django.core.exceptions import ValidationError

from .models import CVE_ID_MAX_LENGTH, CVE_ID_PATTERN, Severity


class LookupForm(forms.Form):
    cve_id = forms.CharField(
        label="Identificador CVE",
        max_length=CVE_ID_MAX_LENGTH,
        widget=forms.TextInput(
            attrs={
                "placeholder": "CVE-2021-44228",
                "autocomplete": "off",
                "autocapitalize": "characters",
                "spellcheck": "false",
            }
        ),
    )

    def clean_cve_id(self):
        cve_id = self.cleaned_data["cve_id"].upper()
        if not CVE_ID_PATTERN.fullmatch(cve_id):
            raise ValidationError("Informe um identificador como CVE-2021-44228.")
        return cve_id


class ExploreForm(forms.Form):
    keyword = forms.CharField(
        label="Tecnologia ou fabricante",
        max_length=120,
        required=False,
        widget=forms.TextInput(attrs={"placeholder": "Ex.: Apache"}),
    )
    severity = forms.ChoiceField(
        label="Gravidade",
        choices=[("", "Todas as gravidades")]
        + [
            (severity.value, severity.label)
            for severity in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW)
        ],
        required=False,
    )
    cvss_version = forms.ChoiceField(
        label="Versão do filtro CVSS",
        choices=[("3", "CVSS v3.x"), ("4", "CVSS v4.0")],
        initial="3",
        required=False,
    )
    kev_only = forms.BooleanField(label="Somente CVEs no CISA KEV", required=False)
    page_size = forms.TypedChoiceField(
        label="Resultados por página",
        choices=[(size, size) for size in (10, 20, 50)],
        coerce=int,
        empty_value=10,
        initial=10,
        required=False,
    )
    page = forms.IntegerField(
        min_value=1,
        max_value=100_000,
        initial=1,
        required=False,
        widget=forms.HiddenInput,
    )

    def clean_cvss_version(self):
        return self.cleaned_data["cvss_version"] or "3"

    def clean_page(self):
        return self.cleaned_data["page"] or 1
