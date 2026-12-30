"""Control Center views for the Oxidized Config Backups dashboard."""
from django.contrib import messages
from django.contrib.auth.mixins import LoginRequiredMixin
from django.http import FileResponse, Http404, HttpResponse, HttpResponseRedirect, JsonResponse
from django.urls import reverse
from django.views import View
from django.views.generic import TemplateView

from .backups_service import (
    build_backups_snapshot,
    list_native_backups,
    read_git_config,
    reload_oxidized_inventory,
    resolve_native_backup_path,
    retry_oxidized_node,
)
from .configuration_views import SuperuserRequiredMixin
from .ui_context import control_center_context


def _backups_url():
    return reverse("plugins:netbox_sync_plugin:backups")


class BackupsDashboardView(LoginRequiredMixin, TemplateView):
    template_name = "netbox_sync_plugin/backups.html"

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context.update(control_center_context(self.request, active_tab="backups"))
        is_superuser = bool(getattr(self.request.user, "is_superuser", False))
        snapshot = build_backups_snapshot()
        context.update(
            snapshot=snapshot,
            is_superuser=is_superuser,
            native_backups=list_native_backups() if is_superuser else [],
            status_url=reverse("plugins:netbox_sync_plugin:backups_status"),
            retry_url=reverse("plugins:netbox_sync_plugin:backups_retry"),
            reload_url=reverse("plugins:netbox_sync_plugin:backups_reload"),
        )
        return context


class BackupsStatusView(LoginRequiredMixin, View):
    http_method_names = ("get", "head")

    def get(self, request):
        return JsonResponse(build_backups_snapshot())


class BackupsRetryView(SuperuserRequiredMixin, View):
    http_method_names = ("post",)

    def post(self, request):
        node_name = (request.POST.get("node_name") or "").strip()
        try:
            ok, msg = retry_oxidized_node(node_name)
        except Exception as exc:
            ok, msg = False, f"Could not reach Oxidized API ({type(exc).__name__})."
        if ok:
            messages.success(request, msg)
        else:
            messages.error(request, msg)
        return HttpResponseRedirect(_backups_url())


class BackupsReloadView(SuperuserRequiredMixin, View):
    http_method_names = ("post",)

    def post(self, request):
        try:
            ok, msg = reload_oxidized_inventory()
        except Exception as exc:
            ok, msg = False, f"Could not reach Oxidized API ({type(exc).__name__})."
        if ok:
            messages.success(request, msg)
        else:
            messages.error(request, msg)
        return HttpResponseRedirect(_backups_url())


class BackupsNativeDownloadView(SuperuserRequiredMixin, View):
    """Superuser-only download for unredacted native Ruckus ZoneDirector .bak files."""
    http_method_names = ("get", "head")

    def get(self, request, controller, filename):
        path = resolve_native_backup_path(controller, filename)
        if path is None:
            raise Http404("Backup file not found.")
        resp = FileResponse(
            path.open("rb"),
            as_attachment=True,
            filename=path.name,
            content_type="application/octet-stream",
        )
        resp["Cache-Control"] = "no-store"
        resp["X-Content-Type-Options"] = "nosniff"
        return resp


class BackupsGitFetchView(LoginRequiredMixin, View):
    """Read-only viewer for redacted configs stored in configs.git (e.g. API-backed UniFi OS)."""
    http_method_names = ("get", "head")

    def get(self, request, group, name):
        content = read_git_config(group, name)
        if content is None:
            raise Http404("Backup config not found.")
        resp = HttpResponse(content, content_type="text/plain; charset=utf-8")
        resp["X-Content-Type-Options"] = "nosniff"
        return resp
