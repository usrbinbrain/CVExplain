from django.contrib.auth import views as auth_views
from django.urls import path

from apps.workspace import views


urlpatterns = [
    path("", views.dashboard, name="dashboard"),
    path("entrar/", auth_views.LoginView.as_view(), name="login"),
    path("sair/", auth_views.LogoutView.as_view(), name="logout"),
    path("cadastro/", views.register, name="register"),
    path("consultar/", views.lookup, name="lookup"),
    path("explorar/", views.explore, name="explore"),
    path("cve/<str:cve_id>/", views.detail, name="detail"),
    path("cve/<str:cve_id>/analisar/", views.analyze, name="analyze"),
    path("historico/", views.history, name="history"),
    path("preferencias/", views.preferences, name="preferences"),
    path("preferencias/senha/", views.AccountPasswordChangeView.as_view(), name="password_change"),
    path("healthz/", views.health, name="health"),
]
