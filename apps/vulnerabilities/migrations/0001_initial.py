from django.db import migrations, models


class Migration(migrations.Migration):
    initial = True
    dependencies = []

    operations = [
        migrations.CreateModel(
            name="Vulnerability",
            fields=[
                ("cve_id", models.CharField(max_length=50, primary_key=True, serialize=False)),
                ("description", models.TextField(blank=True)),
                ("description_language", models.CharField(blank=True, max_length=16)),
                ("status", models.CharField(blank=True, max_length=40)),
                (
                    "severity",
                    models.CharField(
                        blank=True,
                        choices=[
                            ("CRITICAL", "Crítica"),
                            ("HIGH", "Alta"),
                            ("MEDIUM", "Média"),
                            ("LOW", "Baixa"),
                            ("NONE", "Nenhuma"),
                            ("", "Sem classificação"),
                        ],
                        max_length=8,
                    ),
                ),
                ("cvss_score", models.FloatField(blank=True, null=True)),
                ("cvss_version", models.CharField(blank=True, max_length=3)),
                ("cvss_vector", models.CharField(blank=True, max_length=255)),
                ("cvss_source", models.CharField(blank=True, max_length=255)),
                ("cwes", models.JSONField(blank=True, default=list)),
                ("affected_products", models.JSONField(blank=True, default=list)),
                ("published_at", models.DateTimeField(blank=True, null=True)),
                ("modified_at", models.DateTimeField(blank=True, null=True)),
                ("references", models.JSONField(blank=True, default=list)),
                ("in_kev", models.BooleanField(default=False)),
                ("kev_added_at", models.DateField(blank=True, null=True)),
                ("cached_at", models.DateTimeField(auto_now=True)),
            ],
            options={"verbose_name": "vulnerabilidade", "verbose_name_plural": "vulnerabilidades"},
        ),
    ]
