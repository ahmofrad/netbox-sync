"""Plugin URLs; execution and configuration changes are deliberately POST-only."""
from django.urls import path

from . import configuration_views, views

app_name = "netbox_sync_plugin"

urlpatterns = [
    path("operations/", views.OperationsView.as_view(), name="operations"),
    path("run/", views.RunSyncView.as_view(), name="run"),
    path("settings/general/", configuration_views.GeneralSettingsView.as_view(), name="general_settings"),
    path("settings/collectors/", configuration_views.CollectorsView.as_view(), name="collectors"),
    path("settings/mappings/", configuration_views.MappingsView.as_view(), name="mappings"),
    path("settings/credentials/", configuration_views.CredentialsView.as_view(), name="credentials"),
    path("settings/import/", configuration_views.ImportConfigurationView.as_view(), name="import_configuration"),
    path("settings/history/", configuration_views.ConfigurationHistoryView.as_view(), name="configuration_history"),
    path("settings/history/<uuid:revision_uuid>/clone/", configuration_views.CloneRevisionView.as_view(), name="clone_revision"),
    path("settings/history/<uuid:revision_uuid>/retry/", configuration_views.RetryActivationView.as_view(), name="retry_activation"),
    path("tests/", configuration_views.ConnectionTestsPlaceholderView.as_view(), name="connection_tests"),
]
