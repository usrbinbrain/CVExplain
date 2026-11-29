from django.conf import settings
from django.db import models


class Analysis(models.Model):
    class Profile(models.TextChoices):
        EXECUTIVE = "executive", "Executivo"
        CISO = "ciso", "CISO / Gestor"
        SOC = "soc", "Analista SOC"
        PENTESTER = "pentester", "Pentester"
        DEVELOPER = "developer", "Desenvolvedor"
        BEGINNER = "beginner", "Iniciante"

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="analyses"
    )
    vulnerability = models.ForeignKey(
        "vulnerabilities.Vulnerability", on_delete=models.CASCADE, related_name="analyses"
    )
    profile = models.CharField(max_length=16, choices=Profile.choices)
    model_name = models.CharField(max_length=128)
    data = models.JSONField()
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-updated_at", "-pk"]
        constraints = [
            models.UniqueConstraint(
                fields=["user", "vulnerability", "profile"],
                name="unique_analysis_per_user_cve_profile",
            )
        ]

    def __str__(self):
        return f"{self.vulnerability.cve_id} · {self.get_profile_display()}"
