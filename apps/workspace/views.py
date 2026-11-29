from urllib.parse import urlencode

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import get_user_model, login
from django.contrib.auth.decorators import login_required
from django.contrib.auth.forms import UserCreationForm
from django.contrib.auth.views import PasswordChangeView
from django.contrib.messages.views import SuccessMessageMixin
from django.core.paginator import Paginator
from django.db.models import Count, Q
from django.http import Http404, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse, reverse_lazy
from django.views.decorators.http import require_POST, require_safe

from apps.intelligence.models import Analysis
from apps.intelligence.services import AnalysisError, generate_analysis, list_models
from apps.vulnerabilities.forms import ExploreForm, LookupForm
from apps.vulnerabilities.models import Vulnerability
from apps.vulnerabilities.services import NVDError, NVDNotFound, explore_cves, fetch_cve

from .forms import PreferencesForm, ProfileForm
from .models import Lookup, Preference


def register(request):
    if request.user.is_authenticated:
        return redirect("dashboard")
    form = UserCreationForm(request.POST if request.method == "POST" else None)
    if form.is_valid():
        login(request, form.save())
        return redirect("dashboard")
    return render(request, "registration/register.html", {"form": form})


def render_dashboard(request, lookup_form):
    lookups = Lookup.objects.filter(user=request.user)
    stats = lookups.aggregate(
        total=Count("pk"),
        critical=Count("pk", filter=Q(vulnerability__severity="CRITICAL")),
        kev=Count("pk", filter=Q(vulnerability__in_kev=True)),
    )
    return render(
        request,
        "workspace/dashboard.html",
        {
            "lookup_form": lookup_form,
            "stats": stats,
            "analysis_count": Analysis.objects.filter(user=request.user).count(),
            "recent": lookups.select_related("vulnerability")[:6],
        },
    )


@login_required
@require_safe
def dashboard(request):
    return render_dashboard(request, LookupForm())


@login_required
@require_safe
def lookup(request):
    form = LookupForm(request.GET)
    if form.is_valid():
        return redirect("detail", cve_id=form.cleaned_data["cve_id"])
    return render_dashboard(request, form)


@login_required
@require_safe
def explore(request):
    form = ExploreForm(request.GET or None)
    results = None
    error = None
    if form.is_valid():
        try:
            results = explore_cves(**form.cleaned_data)
        except NVDError as exc:
            error = str(exc)
    return render(
        request,
        "workspace/explore.html",
        {"form": form, "results": results, "error": error},
    )


def user_preference(user):
    return getattr(user, "preference", None) or Preference()


def analysis_url(vulnerability, profile):
    base = reverse("detail", args=[vulnerability.cve_id])
    return f"{base}?{urlencode({'perfil': profile})}#analise"


@login_required
@require_safe
def detail(request, cve_id):
    form = LookupForm({"cve_id": cve_id})
    if not form.is_valid():
        raise Http404
    cve_id = form.cleaned_data["cve_id"]
    cached_source = False
    try:
        vulnerability = fetch_cve(cve_id)
    except NVDNotFound as exc:
        return render(request, "workspace/lookup_error.html", {"cve_id": cve_id, "error": str(exc)}, status=404)
    except NVDError as exc:
        vulnerability = Vulnerability.objects.filter(cve_id=cve_id).first()
        if vulnerability is None:
            return render(request, "workspace/lookup_error.html", {"cve_id": cve_id, "error": str(exc)}, status=503)
        cached_source = True

    Lookup.objects.update_or_create(user=request.user, vulnerability=vulnerability)
    profile = request.GET.get("perfil")
    if profile not in Analysis.Profile.values:
        profile = user_preference(request.user).profile
    analyses = Analysis.objects.filter(user=request.user, vulnerability=vulnerability)
    analysis = analyses.filter(profile=profile).first()
    return render(
        request,
        "workspace/detail.html",
        {
            "vulnerability": vulnerability,
            "cached_source": cached_source,
            "profile": profile,
            "profile_form": ProfileForm(initial={"profile": profile}),
            "analysis": analysis,
            "saved_analyses": analyses.exclude(profile=profile).order_by("-updated_at"),
        },
    )


@login_required
@require_POST
def analyze(request, cve_id):
    vulnerability = get_object_or_404(Vulnerability, cve_id=cve_id)
    form = ProfileForm(request.POST)
    if not form.is_valid():
        messages.error(request, "Selecione um perfil de leitura válido.")
        return redirect("detail", cve_id=cve_id)
    profile = form.cleaned_data["profile"]
    model_name = user_preference(request.user).model_name or settings.OLLAMA_MODEL
    try:
        data = generate_analysis(vulnerability, profile, model_name=model_name)
    except AnalysisError as exc:
        messages.error(request, str(exc))
    else:
        Analysis.objects.update_or_create(
            user=request.user,
            vulnerability=vulnerability,
            profile=profile,
            defaults={"data": data, "model_name": model_name},
        )
        messages.success(request, "Análise salva no histórico.")
    return redirect(analysis_url(vulnerability, profile))


@login_required
@require_safe
def history(request):
    lookups = Lookup.objects.filter(user=request.user).select_related("vulnerability")
    analyses = Analysis.objects.filter(user=request.user).select_related("vulnerability").order_by("-updated_at", "-pk")
    return render(
        request,
        "workspace/history.html",
        {
            "lookups": Paginator(lookups, 12).get_page(request.GET.get("consultas")),
            "analyses": Paginator(analyses, 12).get_page(request.GET.get("analises")),
        },
    )


@login_required
def preferences(request):
    preference = user_preference(request.user)
    model_note = None
    try:
        models = list_models()
    except AnalysisError as error:
        models = None
        model_note = str(error)
    else:
        if not models:
            model_note = "Nenhum modelo local disponível no Ollama."

    form = PreferencesForm(
        request.POST if request.method == "POST" else None,
        initial={"profile": preference.profile, "model_name": preference.model_name, "dark_mode": preference.dark_mode},
        models=models,
    )
    if form.is_valid():
        requested_model = request.POST.get("model_name")
        if models is None or requested_model is None:
            form.cleaned_data.pop("model_name")
        Preference.objects.update_or_create(user=request.user, defaults=form.cleaned_data)
        if models is None and requested_model is not None and requested_model != preference.model_name:
            messages.warning(request, "Perfil e tema salvos. Conecte o Ollama para trocar o modelo.")
        else:
            messages.success(request, "Preferências salvas.")
        return redirect("preferences")
    return render(request, "workspace/preferences.html", {"form": form, "model_note": model_note})


class AccountPasswordChangeView(SuccessMessageMixin, PasswordChangeView):
    success_url = reverse_lazy("preferences")
    success_message = "Senha alterada."


@require_safe
def health(request):
    get_user_model().objects.exists()
    return HttpResponse("ok\n", content_type="text/plain")
