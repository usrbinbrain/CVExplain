from django import forms
from django.conf import settings

from apps.intelligence.models import Analysis


class ProfileForm(forms.Form):
    profile = forms.ChoiceField(label="Perfil de leitura", choices=Analysis.Profile.choices)


class PreferencesForm(ProfileForm):
    model_name = forms.ChoiceField(
        label="Modelo do Ollama",
        required=False,
        error_messages={"invalid_choice": "Escolha um modelo instalado no Ollama."},
    )
    dark_mode = forms.BooleanField(label="Tema escuro", required=False)

    def __init__(self, *args, models, **kwargs):
        super().__init__(*args, **kwargs)
        field = self.fields["model_name"]
        field.disabled = models is None
        installed = models or []
        choices = [("", f"Padrão do servidor ({settings.OLLAMA_MODEL})")]
        choices.extend((name, name) for name in installed)
        saved = self.initial.get("model_name", "")
        if saved and saved not in installed:
            label = "modelo salvo" if field.disabled else "modelo salvo, indisponível"
            choices.append((saved, f"{saved} ({label})"))
        field.choices = choices
