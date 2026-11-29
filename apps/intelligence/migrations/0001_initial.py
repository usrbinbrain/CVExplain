import django.db.models.deletion
from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):
    initial = True

    dependencies = [
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
        ("vulnerabilities", "0001_initial"),
    ]

    operations = [
        migrations.CreateModel(
            name="Analysis",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                (
                    "profile",
                    models.CharField(
                        choices=[
                            ("executive", "Executivo"),
                            ("ciso", "CISO / Gestor"),
                            ("soc", "Analista SOC"),
                            ("pentester", "Pentester"),
                            ("developer", "Desenvolvedor"),
                            ("beginner", "Iniciante"),
                        ],
                        max_length=16,
                    ),
                ),
                ("model_name", models.CharField(max_length=128)),
                ("data", models.JSONField()),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("updated_at", models.DateTimeField(auto_now=True)),
                (
                    "user",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="analyses",
                        to=settings.AUTH_USER_MODEL,
                    ),
                ),
                (
                    "vulnerability",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="analyses",
                        to="vulnerabilities.vulnerability",
                    ),
                ),
            ],
            options={
                "ordering": ["-updated_at", "-pk"],
                "constraints": [
                    models.UniqueConstraint(
                        fields=("user", "vulnerability", "profile"),
                        name="unique_analysis_per_user_cve_profile",
                    )
                ],
            },
        ),
    ]
