import json
from types import SimpleNamespace
from unittest.mock import patch

from django.test import SimpleTestCase, override_settings

from .models import Analysis
from .services import MAX_MODEL_LIST_BYTES, AnalysisError, generate_analysis, list_models


@override_settings(
    OLLAMA_BASE_URL="http://host.docker.internal:11434",
    OLLAMA_MODEL="gemma4:e4b",
    OLLAMA_TIMEOUT=180,
)
class AnalysisServiceTests(SimpleTestCase):
    def setUp(self):
        self.vulnerability = SimpleNamespace(
            cve_id="CVE-2025-12345",
            description="Uma falha de validação pode interromper o serviço.",
            description_language="pt",
            status="Analyzed",
            cvss_version="3.1",
            cvss_score=7.5,
            cvss_vector="VECTOR_PLACEHOLDER",
            severity="HIGH",
            cwes=["CWE-20"],
            affected_products=[{
                "vendor": "exemplo",
                "product": "aplicativo",
                "version_end_excluding": "2.0",
                "requires_context": True,
                "cpe": "CPE_PLACEHOLDER",
            }],
            in_kev=False,
            references=[{"url": "https://example.com/advisory"}],
        )
        self.analysis = {
            "cve_id": self.vulnerability.cve_id,
            "executive_summary": "Há potencial de indisponibilidade.",
            "simplified_explanation": "O aplicativo pode parar de responder.",
            "technical_explanation": "A falha está na validação de dados.",
            "potential_business_impact": {
                "operational": "Interrupção potencial.",
                "financial": "Dados insuficientes.",
                "reputational": "Dados insuficientes.",
                "data_security": "Dados insuficientes.",
            },
            "affected_products": ["Exemplo Aplicativo, versões anteriores à 2.0"],
            "recommendations": ["Faça o inventário de versões instaladas."],
            "limitations": ["O registro não descreve impactos financeiros."],
        }

    def ollama_reply(self, **extra):
        envelope = {"done": True, "message": {"content": json.dumps(self.analysis)}}
        envelope.update(extra)
        return json.dumps(envelope).encode()

    @patch("apps.intelligence.services.http.client.HTTPConnection")
    def test_sends_bounded_official_facts_and_validates_result(self, connection_class):
        connection = connection_class.return_value
        response = connection.getresponse.return_value
        response.status = 200
        response.read.return_value = self.ollama_reply()

        result = generate_analysis(self.vulnerability, Analysis.Profile.SOC)

        self.assertEqual(result, self.analysis)
        connection_class.assert_called_once_with("host.docker.internal", 11434, timeout=180)
        self.assertEqual(connection.request.call_args.args, ("POST", "/api/chat"))
        payload = json.loads(connection.request.call_args.kwargs["body"])
        self.assertEqual(payload["model"], "gemma4:e4b")
        self.assertFalse(payload["stream"])
        self.assertNotIn("tools", payload)
        content = payload["messages"][1]["content"]
        self.assertIn("monitoramento defensivo", content)
        self.assertIn('"version_end_excluding": "2.0"', content)
        self.assertIn('"requires_context": true', content)
        self.assertNotIn("VECTOR_PLACEHOLDER", content)
        self.assertNotIn("CPE_PLACEHOLDER", content)
        self.assertNotIn("example.com", content)
        connection.close.assert_called_once()

    @patch("apps.intelligence.services._chat")
    def test_uses_the_selected_model(self, chat):
        chat.return_value = self.ollama_reply()

        result = generate_analysis(self.vulnerability, Analysis.Profile.SOC, model_name="qwen3:4b")

        self.assertEqual(result, self.analysis)
        self.assertEqual(chat.call_args.args[0]["model"], "qwen3:4b")

    @patch("apps.intelligence.services._chat")
    def test_rejects_wrong_identifier_and_bad_nested_schema(self, chat):
        self.analysis["cve_id"] = "CVE-2025-12346"
        chat.return_value = self.ollama_reply()
        with self.assertRaisesMessage(AnalysisError, "fora do formato esperado"):
            generate_analysis(self.vulnerability, Analysis.Profile.EXECUTIVE)

        self.analysis["cve_id"] = self.vulnerability.cve_id
        self.analysis["potential_business_impact"]["financial"] = ["Unexpected list"]
        chat.return_value = self.ollama_reply()
        with self.assertRaisesMessage(AnalysisError, "fora do formato esperado"):
            generate_analysis(self.vulnerability, Analysis.Profile.EXECUTIVE)

    @patch("apps.intelligence.services._chat")
    def test_rejects_truncated_response(self, chat):
        chat.return_value = self.ollama_reply(done_reason="length")
        with self.assertRaisesMessage(AnalysisError, "fora do formato esperado"):
            generate_analysis(self.vulnerability, Analysis.Profile.BEGINNER)

    @override_settings(OLLAMA_BASE_URL="http://localhost:11434@elsewhere.example")
    @patch("apps.intelligence.services.http.client.HTTPConnection")
    def test_rejects_invalid_origin_before_transmitting(self, connection_class):
        with self.assertRaisesMessage(AnalysisError, "origem HTTP ou HTTPS"):
            generate_analysis(self.vulnerability, Analysis.Profile.EXECUTIVE)
        connection_class.assert_not_called()

    @patch("apps.intelligence.services.http.client.HTTPConnection")
    def test_does_not_follow_redirects(self, connection_class):
        connection = connection_class.return_value
        connection.getresponse.return_value.status = 302
        with self.assertRaisesMessage(AnalysisError, "recusou a análise"):
            generate_analysis(self.vulnerability, Analysis.Profile.EXECUTIVE)
        connection_class.assert_called_once()
        connection.request.assert_called_once()
        connection.close.assert_called_once()


@override_settings(OLLAMA_BASE_URL="http://host.docker.internal:11434", OLLAMA_TIMEOUT=180)
class ModelListTests(SimpleTestCase):
    @patch("apps.intelligence.services.http.client.HTTPConnection")
    def test_lists_installed_chat_models_on_the_configured_origin(self, connection_class):
        connection = connection_class.return_value
        response = connection.getresponse.return_value
        response.status = 200
        response.read.return_value = json.dumps({"models": [
            {"model": "qwen3:4b"},
            {"name": "gemma4:e4b", "capabilities": ["completion", "vision"]},
            {"name": "qwen3:4b", "model": "qwen3:4b"},
            {"name": "similarity:latest", "capabilities": ["embedding"]},
            {"name": "remote-a:latest", "remote_model": "upstream-a"},
            {"name": "remote-b:latest", "remote_host": "https://example.com"},
            {"name": "a" * 129},
        ]}).encode()

        self.assertEqual(list_models(), ["gemma4:e4b", "qwen3:4b"])
        connection_class.assert_called_once_with("host.docker.internal", 11434, timeout=3)
        connection.request.assert_called_once_with(
            "GET", "/api/tags", body=None, headers={"Accept": "application/json"}
        )
        response.read.assert_called_once_with(MAX_MODEL_LIST_BYTES + 1)
        connection.close.assert_called_once()

    @patch("apps.intelligence.services.http.client.HTTPConnection")
    def test_reports_empty_and_invalid_model_responses(self, connection_class):
        response = connection_class.return_value.getresponse.return_value
        response.status = 200
        response.read.return_value = b'{"models": []}'
        self.assertEqual(list_models(), [])

        for invalid in (b'{"models": "gemma4:e4b"}', b"x" * (MAX_MODEL_LIST_BYTES + 1)):
            with self.subTest(response_size=len(invalid)):
                response.read.return_value = invalid
                with self.assertRaisesMessage(AnalysisError, "lista de modelos fora do formato"):
                    list_models()

    @patch("apps.intelligence.services.http.client.HTTPConnection")
    def test_reports_model_list_timeout(self, connection_class):
        connection = connection_class.return_value
        connection.getresponse.side_effect = TimeoutError

        with self.assertRaisesMessage(AnalysisError, "tempo limite para consultar os modelos"):
            list_models()
        connection.close.assert_called_once()
