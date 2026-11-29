from django.conf import settings
from django.db import models

from apps.intelligence.models import Analysis


class Preference(models.Model):
    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    profile = models.CharField(max_length=20, choices=Analysis.Profile, default=Analysis.Profile.EXECUTIVE)
    dark_mode = models.BooleanField(default=False)
    model_name = models.CharField(max_length=128, blank=True, default="")


class Lookup(models.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    vulnerability = models.ForeignKey("vulnerabilities.Vulnerability", on_delete=models.CASCADE)
    consulted_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ("-consulted_at", "-pk")
        constraints = [
            models.UniqueConstraint(fields=("user", "vulnerability"), name="unique_user_vulnerability_lookup"),
        ]
