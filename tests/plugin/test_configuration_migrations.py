"""Applying 0002 to the real 0001 schema preserves operational rows."""
from django.contrib.auth import get_user_model
from django.db import connections
from django.db.migrations.executor import MigrationExecutor
from django.db.migrations.state import ModelState, ProjectState


def apply_migration(migration, state, database):
    with database.schema_editor() as editor:
        for operation in migration.operations:
            next_state = state.clone()
            operation.state_forwards("netbox_sync_plugin", next_state)
            operation.database_forwards("netbox_sync_plugin", editor, state, next_state)
            state = next_state
    return state


def test_upgrade_preserves_legacy_state_and_run(tmp_path):
    from core.models import Job
    connections.databases["configuration_upgrade"] = {
        "ENGINE": "django.db.backends.sqlite3", "NAME": str(tmp_path / "upgrade.sqlite3"),
        "ATOMIC_REQUESTS": False, "AUTOCOMMIT": True, "CONN_MAX_AGE": 0,
        "CONN_HEALTH_CHECKS": False, "OPTIONS": {}, "TIME_ZONE": None,
        "USER": "", "PASSWORD": "", "HOST": "", "PORT": "",
        "TEST": {"CHARSET": None, "COLLATION": None, "NAME": None, "MIRROR": None},
    }
    database = connections["configuration_upgrade"]
    try:
        from django.contrib.auth.models import Group, Permission
        from django.contrib.contenttypes.models import ContentType
        for model in (ContentType, Permission, Group, get_user_model(), Job):
            with database.schema_editor() as editor:
                editor.create_model(model)
        executor = MigrationExecutor(database)
        legacy = executor.loader.get_migration("netbox_sync_plugin", "0001_initial")
        state = ProjectState(real_apps={"auth", "contenttypes", "core"})
        legacy_state = apply_migration(legacy, state, database)
        legacy_apps = legacy_state.apps
        saved_state = legacy_apps.get_model("netbox_sync_plugin", "SyncState").objects.using(
            database.alias).create(key="default", schedule_enabled=True,
                                   interval_minutes=60, retention_runs=12)
        saved_run = legacy_apps.get_model("netbox_sync_plugin", "SyncRun").objects.using(
            database.alias).create(trigger="manual", status="succeeded", summary="Legacy history")

        upgrade = executor.loader.get_migration(
            "netbox_sync_plugin", "0002_synccredential_alter_syncrun_options_and_more")
        upgraded_apps = apply_migration(upgrade, legacy_state, database).apps
        upgraded_state = upgraded_apps.get_model("netbox_sync_plugin", "SyncState").objects.using(
            database.alias).get(pk=saved_state.pk)
        upgraded_run = upgraded_apps.get_model("netbox_sync_plugin", "SyncRun").objects.using(
            database.alias).get(pk=saved_run.pk)
        assert (upgraded_state.schedule_enabled, upgraded_state.interval_minutes,
                upgraded_state.retention_runs) == (True, 60, 12)
        assert upgraded_run.summary == "Legacy history"
        assert upgraded_run.configuration_revision_id is None
        assert upgraded_run.credential_versions == {}
        with database.cursor() as cursor:
            tables = {row[0] for row in cursor.execute(
                "SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        assert "netbox_sync_plugin_syncconfigurationrevision" in tables
        assert "netbox_sync_plugin_synccredentialversion" in tables
    finally:
        database.close()
        del connections.databases["configuration_upgrade"]
