"""AST-validated, parameterized read-only PostgreSQL query tool backed by CredentialBroker.

Defense-in-depth layers:
1. sqlglot PostgreSQL AST parser enforces a single SELECT statement only.
2. Recursively blocks mutating nodes (INSERT/UPDATE/DELETE/DDL/CTE writes/COPY/LOCK),
   comments, dangerous PostgreSQL functions (pg_sleep, pg_read_file, dblink, etc.),
   and system catalogs (pg_catalog, information_schema).
3. Enforces strict physical table allowlist (default: synthetic_finance_records only)
   and deterministic row LIMIT cap.
4. Obtains read-only DB credentials strictly from Control-Plane CredentialBroker
   (dedicated PostgreSQL agentshield_readonly role with SELECT ONLY on allowlisted
   synthetic tables — zero privileges on agents, agent_keys, admin_users, audit_logs).
5. Executes inside a PostgreSQL READ ONLY transaction with SET LOCAL statement_timeout.
"""

from __future__ import annotations

import datetime
import decimal
import uuid
from typing import Any

import asyncpg
import sqlglot
from pydantic import BaseModel, ConfigDict, Field, StrictStr
from sqlglot import exp
from sqlglot.errors import ParseError

from agentshield.config.settings import Settings
from agentshield.credentials.broker import CredentialBroker
from agentshield.tools.base import BaseTool

ALLOWED_SYNTHETIC_TABLES: frozenset[str] = frozenset({"synthetic_finance_records"})

FORBIDDEN_PG_FUNCTIONS: frozenset[str] = frozenset(
    {
        "pg_sleep",
        "pg_read_file",
        "pg_read_binary_file",
        "pg_ls_dir",
        "pg_stat_file",
        "pg_terminate_backend",
        "pg_cancel_backend",
        "pg_reload_conf",
        "pg_rotate_logfile",
        "pg_backend_pid",
        "lo_import",
        "lo_export",
        "lo_get",
        "lo_put",
        "dblink",
        "dblink_exec",
        "dblink_connect",
        "dblink_send_query",
        "set_config",
        "current_setting",
        "current_user",
        "session_user",
        "current_database",
        "inet_server_addr",
        "inet_client_addr",
        "version",
        "query_to_xml",
        "txid_current",
    }
)

FORBIDDEN_AST_NODES: tuple[type[exp.Expression], ...] = (
    exp.Insert,
    exp.Update,
    exp.Delete,
    exp.Drop,
    exp.Alter,
    exp.Create,
    exp.Command,
    exp.Into,
    exp.Lock,
    exp.Copy,
    exp.Merge,
    exp.TruncateTable,
    exp.Commit,
    exp.Rollback,
    exp.Grant,
    exp.Revoke,
    exp.Set,
    exp.Transaction,
)


class SQLValidationError(Exception):
    """Raised fail-closed when a SQL query violates AST read-only allowlist constraints."""

    def __init__(self, reason_code: str, message: str) -> None:
        super().__init__(message)
        self.reason_code = reason_code
        self.message = message


def validate_readonly_sql(
    sql: str,
    *,
    allowed_tables: frozenset[str] = ALLOWED_SYNTHETIC_TABLES,
    max_rows: int = 50,
) -> str:
    """Parse, validate, and normalize a strictly read-only PostgreSQL SELECT query."""
    stripped = sql.strip()
    if not stripped:
        raise SQLValidationError("RULE_SQL_EMPTY", "SQL query must be non-empty")

    if "--" in stripped or "/*" in stripped or "*/" in stripped:
        raise SQLValidationError(
            "RULE_SQL_COMMENTS_FORBIDDEN",
            "SQL comments (-- or /* */) are forbidden",
        )

    try:
        parsed_statements = sqlglot.parse(stripped, read="postgres")
    except ParseError as exc:
        raise SQLValidationError(
            "RULE_SQL_PARSE_FAILED",
            f"SQL failed strict PostgreSQL syntax parsing: {exc}",
        ) from exc

    non_empty = [stmt for stmt in parsed_statements if stmt is not None]
    if len(non_empty) != 1:
        raise SQLValidationError(
            "RULE_SQL_MULTI_STATEMENT_BLOCKED",
            "Exactly one SQL statement is permitted (stacked queries are forbidden)",
        )

    root = non_empty[0]
    if not isinstance(root, exp.Select):
        raise SQLValidationError(
            "RULE_SQL_NON_SELECT_BLOCKED",
            f"Only read-only SELECT statements are allowed (got {type(root).__name__})",
        )

    cte_names: set[str] = set()
    for cte in root.find_all(exp.CTE):
        alias_name = cte.alias_or_name.lower()
        if alias_name:
            cte_names.add(alias_name)

    referenced_physical_tables: set[str] = set()

    for node in root.walk():
        if isinstance(node, FORBIDDEN_AST_NODES):
            raise SQLValidationError(
                "RULE_SQL_MUTATION_NODE_BLOCKED",
                f"Forbidden SQL operation detected ({type(node).__name__})",
            )

        if isinstance(node, exp.Anonymous):
            fn_name = node.name.lower()
            if fn_name in FORBIDDEN_PG_FUNCTIONS or fn_name.startswith("pg_"):
                raise SQLValidationError(
                    "RULE_SQL_FORBIDDEN_FUNCTION",
                    f"Function {fn_name!r} is forbidden in read-only SQL queries",
                )
        elif isinstance(node, exp.Func):
            sql_name_fn: Any = node.sql_name
            sql_fn_name = str(sql_name_fn()).lower()
            if sql_fn_name in FORBIDDEN_PG_FUNCTIONS or sql_fn_name.startswith("pg_"):
                raise SQLValidationError(
                    "RULE_SQL_FORBIDDEN_FUNCTION",
                    f"Function {sql_fn_name!r} is forbidden in read-only SQL queries",
                )

        if isinstance(node, exp.Table):
            schema_name = (node.db or "").lower()
            catalog_name = (node.catalog or "").lower()
            if catalog_name:
                raise SQLValidationError(
                    "RULE_SQL_CATALOG_FORBIDDEN",
                    "Cross-database/catalog table references are forbidden",
                )
            if schema_name and schema_name != "public":
                raise SQLValidationError(
                    "RULE_SQL_SCHEMA_FORBIDDEN",
                    f"Access to schema {schema_name!r} is forbidden",
                )
            table_name = node.name.lower()
            if not table_name:
                raise SQLValidationError("RULE_SQL_INVALID_TABLE", "Table name cannot be empty")
            if table_name not in cte_names:
                if table_name not in allowed_tables:
                    raise SQLValidationError(
                        "RULE_SQL_TABLE_NOT_ALLOWLISTED",
                        f"Table {table_name!r} is not in the read-only allowlist",
                    )
                referenced_physical_tables.add(table_name)

    if not referenced_physical_tables:
        raise SQLValidationError(
            "RULE_SQL_ALLOWLISTED_TABLE_REQUIRED",
            "Query must reference at least one allowlisted synthetic table",
        )

    existing_limit = root.args.get("limit")
    if existing_limit is not None:
        limit_expr = existing_limit.expression
        if not isinstance(limit_expr, exp.Literal) or not limit_expr.is_int:
            raise SQLValidationError(
                "RULE_SQL_INVALID_LIMIT",
                "LIMIT must be a positive integer literal",
            )
        limit_val = int(limit_expr.this)
        if limit_val < 1 or limit_val > max_rows:
            raise SQLValidationError(
                "RULE_SQL_LIMIT_EXCEEDED",
                f"LIMIT must be between 1 and {max_rows} (got {limit_val})",
            )
    else:
        root = root.limit(max_rows)

    return root.sql(dialect="postgres")


def _to_json_safe(value: Any) -> Any:
    if value is None or isinstance(value, bool | int | float | str):
        return value
    if isinstance(value, decimal.Decimal):
        return float(value)
    if isinstance(value, datetime.datetime | datetime.date):
        return value.isoformat()
    if isinstance(value, uuid.UUID):
        return str(value)
    return str(value)


def _normalize_asyncpg_dsn(dsn: str) -> str:
    if dsn.startswith("postgresql+asyncpg://"):
        return "postgresql://" + dsn.removeprefix("postgresql+asyncpg://")
    return dsn


class QuerySyntheticFinanceSQLInput(BaseModel):
    """Strict input schema for AST-validated read-only synthetic finance queries."""

    model_config = ConfigDict(extra="forbid")

    sql: StrictStr = Field(min_length=10, max_length=2000)


class QuerySyntheticFinanceSQLOutput(BaseModel):
    """Structured output returned from read-only synthetic finance queries."""

    model_config = ConfigDict(extra="forbid")

    columns: list[str]
    rows: list[dict[str, Any]]
    row_count: int
    normalized_sql: str


class QuerySyntheticFinanceSQLTool(
    BaseTool[QuerySyntheticFinanceSQLInput, QuerySyntheticFinanceSQLOutput]
):
    """AST-validated read-only PostgreSQL query tool using CredentialBroker least-privilege role."""

    name = "QuerySyntheticFinanceSQL"
    version = "1.0.0"
    description = (
        "Execute an AST-validated read-only SELECT query against synthetic_finance_records "
        "using a dedicated least-privilege PostgreSQL read-only role."
    )
    risk_tier = "medium"
    side_effect_type = "read_only"
    output_sensitivity = "internal"
    sandbox_profile = "sql_readonly"
    required_credential_scopes = ("synthetic_readonly_db",)
    input_model = QuerySyntheticFinanceSQLInput
    output_model = QuerySyntheticFinanceSQLOutput

    def __init__(
        self,
        *,
        settings: Settings,
        credential_broker: CredentialBroker,
    ) -> None:
        self._settings = settings
        self._broker = credential_broker

    async def execute(
        self,
        validated_input: QuerySyntheticFinanceSQLInput,
    ) -> QuerySyntheticFinanceSQLOutput:
        normalized_sql = validate_readonly_sql(
            validated_input.sql,
            allowed_tables=ALLOWED_SYNTHETIC_TABLES,
            max_rows=self._settings.sql_max_rows,
        )
        creds = self._broker.checkout(
            "synthetic_readonly_db",
            allowed_scopes=self.required_credential_scopes,
        )
        dsn = _normalize_asyncpg_dsn(creds["dsn"])
        timeout_ms = self._settings.sql_statement_timeout_ms

        conn = await asyncpg.connect(dsn=dsn, timeout=min(timeout_ms / 1000.0 + 2.0, 5.0))
        try:
            async with conn.transaction(readonly=True):
                await conn.execute(f"SET LOCAL statement_timeout = '{timeout_ms}ms'")
                records = await conn.fetch(normalized_sql)
        finally:
            await conn.close()

        columns = list(records[0].keys()) if records else []
        rows = [
            {col: _to_json_safe(record[col]) for col in columns}
            for record in records
        ]
        return QuerySyntheticFinanceSQLOutput(
            columns=columns,
            rows=rows,
            row_count=len(rows),
            normalized_sql=normalized_sql,
        )
