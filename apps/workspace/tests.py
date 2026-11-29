from unittest.mock import patch

from django.conf import settings
from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse

from apps.intelligence.models import Analysis
from apps.intelligence.services import AnalysisError
from apps.vulnerabilities.models import Vulnerability
from apps.vulnerabilities.services import ExploreResults, NVDError

from .models import Lookup, Preference


class WorkspaceFlowTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = get_user_model().objects.create_user("analista")
        cls.other_user = get_user_model().objects.create_user("outro")
        cls.cve = Vulnerability.objects.create(
            cve_id="CVE-2024-12345", description="Official description", severity="HIGH"
        )
        cls.data = {
            "executive_summary": "Avalie os sistemas afetados.",
            "recommendations": ["Consulte o fornecedor."],
        }

    def setUp(self):
        self.client.force_login(self.user)

    def test_lookup_records_access_and_retains_cached_data_during_an_outage(self):
        detail_url = reverse("detail", args=[self.cve.pk])
        response = self.client.get(reverse("lookup"), {"cve_id": self.cve.pk.lower()})
        self.assertRedirects(response, detail_url, fetch_redirect_response=False)

        with patch("apps.workspace.views.fetch_cve", side_effect=NVDError("NVD indisponível")):
            self.assertContains(self.client.get(detail_url), "Registro em cache")

        self.assertTrue(Lookup.objects.filter(user=self.user, vulnerability=self.cve).exists())
        self.assertContains(self.client.get(reverse("history")), self.cve.pk)

    def test_explorer_waits_for_search_on_initial_visit(self):
        with patch("apps.workspace.views.explore_cves") as explore:
            response = self.client.get(reverse("explore"))
        self.assertContains(response, "Pesquisar na NVD")
        self.assertNotContains(response, "CVEs mais recentes")
        explore.assert_not_called()

    def test_explorer_submits_search_without_filters(self):
        results = ExploreResults([self.cve], 1, 1, 10, "https://nvd.nist.gov/")
        with patch("apps.workspace.views.explore_cves", return_value=results) as explore:
            response = self.client.get(
                reverse("explore"), {"keyword": "", "severity": "", "cvss_version": "3", "page_size": "10"}
            )
        self.assertContains(response, "CVEs mais recentes")
        self.assertContains(response, self.cve.pk)
        explore.assert_called_once_with(keyword="", severity="", cvss_version="3", kev_only=False, page_size=10, page=1)

    def test_explorer_preserves_filters_when_paginating(self):
        results = ExploreResults([self.cve], 22, 2, 10, "https://nvd.nist.gov/")
        with patch("apps.workspace.views.explore_cves", return_value=results) as explore:
            response = self.client.get(reverse("explore"), {"keyword": "Django", "page": 2})
        self.assertContains(response, "keyword=Django&amp;page=3")
        self.assertContains(response, self.cve.pk)
        self.assertEqual(explore.call_args.kwargs["page"], 2)

    def test_generation_persists_the_analysis_for_the_selected_profile(self):
        with patch("apps.workspace.views.generate_analysis", return_value=self.data) as generate:
            response = self.client.post(reverse("analyze", args=[self.cve.pk]), {"profile": Analysis.Profile.EXECUTIVE})
        generate.assert_called_once_with(self.cve, Analysis.Profile.EXECUTIVE, model_name=settings.OLLAMA_MODEL)
        result = self.client.get(response["Location"])
        self.assertContains(result, self.data["executive_summary"])
        self.assertContains(result, self.cve.description)
        self.assertTrue(
            Analysis.objects.filter(user=self.user, vulnerability=self.cve, profile=Analysis.Profile.EXECUTIVE).exists()
        )

        self.client.force_login(self.other_user)
        self.assertNotContains(self.client.get(response["Location"]), self.data["executive_summary"])

    @patch("apps.workspace.views.list_models", return_value=["gemma4:e4b", "qwen2.5:7b"])
    def test_theme_and_model_are_saved_per_user_and_used_for_analysis(self, list_models):
        url = reverse("preferences")
        response = self.client.get(url)
        self.assertContains(response, '<option value="qwen2.5:7b">qwen2.5:7b</option>', html=True)
        self.assertNotContains(response, 'data-theme="dark"')
        response = self.client.post(url, {
            "profile": Analysis.Profile.BEGINNER,
            "dark_mode": "on",
            "model_name": "qwen2.5:7b",
        })
        self.assertRedirects(response, url, fetch_redirect_response=False)
        preference = Preference.objects.get(user=self.user)
        self.assertEqual(preference.profile, Analysis.Profile.BEGINNER)
        self.assertTrue(preference.dark_mode)
        self.assertEqual(preference.model_name, "qwen2.5:7b")
        self.assertContains(self.client.get(reverse("dashboard")), 'data-theme="dark"')

        with patch("apps.workspace.views.generate_analysis", return_value=self.data) as generate:
            self.client.post(reverse("analyze", args=[self.cve.pk]), {"profile": Analysis.Profile.EXECUTIVE})
        generate.assert_called_once_with(self.cve, Analysis.Profile.EXECUTIVE, model_name="qwen2.5:7b")
        self.assertEqual(Analysis.objects.get(user=self.user, vulnerability=self.cve).model_name, "qwen2.5:7b")

        self.client.force_login(self.other_user)
        self.assertNotContains(self.client.get(reverse("dashboard")), 'data-theme="dark"')
        self.assertFalse(Preference.objects.filter(user=self.other_user).exists())

        self.client.force_login(self.user)
        self.client.post(url, {"profile": Analysis.Profile.BEGINNER, "dark_mode": "on"})
        preference.refresh_from_db()
        self.assertEqual(preference.model_name, "qwen2.5:7b")

        self.client.post(url, {"profile": Analysis.Profile.BEGINNER, "model_name": ""})
        preference.refresh_from_db()
        self.assertNotContains(self.client.get(reverse("dashboard")), 'data-theme="dark"')
        self.assertFalse(preference.dark_mode)
        self.assertEqual(preference.model_name, "")

    @patch("apps.workspace.views.list_models", return_value=["gemma4:e4b"])
    def test_preferences_reject_a_model_outside_the_ollama_list(self, list_models):
        response = self.client.post(reverse("preferences"), {
            "profile": Analysis.Profile.EXECUTIVE,
            "model_name": "unavailable:latest",
        })
        self.assertContains(response, "Escolha um modelo instalado no Ollama.")
        self.assertFalse(Preference.objects.filter(user=self.user).exists())

    @patch("apps.workspace.views.list_models", side_effect=AnalysisError("Ollama indisponível."))
    def test_preferences_can_save_theme_while_ollama_is_offline(self, list_models):
        preference = Preference.objects.create(user=self.user, model_name="qwen2.5:7b")
        url = reverse("preferences")
        response = self.client.get(url)
        self.assertContains(response, "Ollama indisponível.")
        self.assertTrue(response.context["form"].fields["model_name"].disabled)
        response = self.client.post(url, {
            "profile": Analysis.Profile.BEGINNER,
            "dark_mode": "on",
            "model_name": "unavailable:latest",
        })
        self.assertRedirects(response, url, fetch_redirect_response=False)
        preference.refresh_from_db()
        self.assertTrue(preference.dark_mode)
        self.assertEqual(preference.profile, Analysis.Profile.BEGINNER)
        self.assertEqual(preference.model_name, "qwen2.5:7b")

    def test_password_change_requires_login(self):
        self.client.logout()
        url = reverse("password_change")
        self.assertRedirects(
            self.client.get(url),
            f"{reverse('login')}?next={url}",
            fetch_redirect_response=False,
        )

    @patch("apps.workspace.views.list_models", return_value=[])
    def test_password_change_validates_current_password_and_keeps_session(self, list_models):
        current_password = "senha-anterior.Django-35"
        new_password = "senha-nova.Django-48"
        self.user.set_password(current_password)
        self.user.save(update_fields=["password"])
        self.client.force_login(self.user)
        preferences_url = reverse("preferences")
        password_url = reverse("password_change")

        response = self.client.get(preferences_url)
        self.assertContains(response, f'href="{password_url}"')
        self.assertContains(self.client.get(password_url), 'autocomplete="current-password"')

        new_password_fields = {"new_password1": new_password, "new_password2": new_password}
        response = self.client.post(password_url, {"old_password": "senha-errada", **new_password_fields})
        self.assertEqual(response.context["form"].errors.as_data()["old_password"][0].code, "password_incorrect")
        self.user.refresh_from_db()
        self.assertTrue(self.user.check_password(current_password))

        response = self.client.post(
            password_url, {"old_password": current_password, **new_password_fields}, follow=True
        )
        self.assertRedirects(response, preferences_url, fetch_redirect_response=False)
        self.assertContains(response, "Senha alterada.")
        self.user.refresh_from_db()
        self.assertTrue(self.user.check_password(new_password))
