import os
import sys
import unittest
import uuid
from contextlib import closing
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "code"))

from nmap_to_postgresql import load_to_postgres


@unittest.skipUnless(
    os.environ.get("TEST_DATABASE_URL"),
    "Set TEST_DATABASE_URL to a disposable PostgreSQL database to run integration tests",
)
class PostgreSQLPersistenceTests(unittest.TestCase):
    def test_persists_unverified_findings_and_deduplicates_reloads(self):
        try:
            import psycopg2
            from psycopg2 import sql
            from psycopg2.extensions import make_conninfo
        except ImportError:
            self.skipTest("psycopg2 is required for PostgreSQL integration tests")

        base_dsn = os.environ["TEST_DATABASE_URL"]
        schema = f"scanner_test_{uuid.uuid4().hex}"
        admin = psycopg2.connect(base_dsn)
        admin.autocommit = True
        try:
            with admin.cursor() as cursor:
                cursor.execute(
                    sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema))
                )
            test_dsn = make_conninfo(
                base_dsn,
                options=f"-c search_path={schema}",
            )
            try:
                schema_path = Path(__file__).parents[1] / "database" / "schema.sql"
                with closing(psycopg2.connect(test_dsn)) as connection:
                    with connection:
                        with connection.cursor() as cursor:
                            cursor.execute(schema_path.read_text())

                finding = (
                    "192.0.2.10",
                    1524,
                    "tcp",
                    "unknown",
                    "",
                    "",
                    "Direct RCE",
                    10.0,
                    "metasploitable-bindshell",
                    "port-heuristic",
                )
                load_to_postgres([finding], test_dsn)
                load_to_postgres([finding], test_dsn)

                with closing(psycopg2.connect(test_dsn)) as connection:
                    with connection:
                        with connection.cursor() as cursor:
                            cursor.execute("SELECT COUNT(*) FROM hosts")
                            self.assertEqual(cursor.fetchone()[0], 1)
                            cursor.execute("SELECT COUNT(*) FROM services")
                            self.assertEqual(cursor.fetchone()[0], 1)
                            cursor.execute(
                                "SELECT COUNT(*), BOOL_OR(verified) FROM vulnerabilities"
                            )
                            self.assertEqual(cursor.fetchone(), (1, False))
            finally:
                with admin.cursor() as cursor:
                    cursor.execute(
                        sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema))
                    )
        finally:
            admin.close()


if __name__ == "__main__":
    unittest.main()
