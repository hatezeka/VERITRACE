"""C0 preserves the published vault migration and applies shared login additively."""

from conftest import _psql
from veritrace.db import migrate, pgwire


def test_cloud_migration_ledger_upgrades_to_c0_without_drift(lab_env, monkeypatch):
    # PRB-CL-23: other suite tests leave veritrace_upgrade behind; start from an empty database every run.
    _psql("postgres", "DROP DATABASE IF EXISTS veritrace_upgrade WITH (FORCE)",
          "CREATE DATABASE veritrace_upgrade OWNER veritrace_owner TEMPLATE template0")
    connection = pgwire.connect(
        host="127.0.0.1", port=55432, user="veritrace_owner", database="veritrace_upgrade",
        password=lab_env["secrets"]["VERITRACE_DB_OWNER_PASSWORD"],
    )
    try:
        product_migrations = migrate.discover
        monkeypatch.setattr(migrate, "discover", lambda: [migration for migration in product_migrations()
                                                         if migration.version <= 14])
        discover = migrate.discover
        with monkeypatch.context() as cloud:
            cloud.setattr(migrate, "discover", lambda: [migration for migration in discover()
                                                      if migration.version <= 13])
            assert migrate.upgrade(connection) == list(range(1, 14))
            assert migrate.status(connection)["current"]
        before = connection.execute(
            "SELECT version, name, sha256 FROM vt_meta.schema_migration ORDER BY version"
        ).dicts()
        assert before[-1]["name"] == "vault_encryption_status"
        assert migrate.upgrade(connection) == [14]
        after = connection.execute(
            "SELECT version, name, sha256 FROM vt_meta.schema_migration ORDER BY version"
        ).dicts()
        assert after[:-1] == before
        assert after[-1]["name"] == "shared_login_accounting"
        assert migrate.status(connection)["current"]
        assert migrate.upgrade(connection) == []
    finally:
        connection.close()
        _psql("postgres", "DROP DATABASE IF EXISTS veritrace_upgrade WITH (FORCE)")
