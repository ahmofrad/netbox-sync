"""NetBox Home Dashboard summary widget for Oxidized config backups."""
from django.template.loader import render_to_string
from django.urls import reverse

from .backups_service import build_backups_snapshot

try:
    from extras.dashboard.widgets import DashboardWidget, register_widget
except ImportError:
    class DashboardWidget:
        """Isolated-test fallback when NetBox dashboard framework is absent."""
        description = None
        default_title = None
        default_config = {}
        width = 4
        height = 3

        def __init__(self, **kwargs):
            pass

    def register_widget(cls):
        return cls


@register_widget
class OxidizedBackupsWidget(DashboardWidget):
    default_title = "Oxidized Config Backups"
    description = "Live summary of network device configuration backup health from Oxidized."
    width = 4
    height = 3

    def render(self, request):
        snapshot = build_backups_snapshot(include_device_ids=False)
        attention_nodes = [n for n in snapshot["nodes"] if n["status"] != "success"][:5]
        return render_to_string(
            "netbox_sync_plugin/widgets/oxidized_backups.html",
            {
                "snapshot": snapshot,
                "attention_nodes": attention_nodes,
                "backups_url": reverse("plugins:netbox_sync_plugin:backups"),
            },
            request=request,
        )
