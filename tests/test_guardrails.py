"""Tests for the deterministic layer and the agent loop. No network, no MCP servers, no API key needed."""
import pytest

import nl2sql_agent as agent

POLICY = agent.parse_policy(open("policy.md").read())
R = POLICY.restricted


def blocked(sql):
    return agent.check_statement(sql) or agent.check_columns(sql, R)


@pytest.mark.parametrize("sql", [
    "SELECT department, COUNT(*) FROM employees GROUP BY department",
    "WITH x AS (SELECT name FROM employees) SELECT name FROM x",
    "INSERT INTO employees (id, name) VALUES (9, 'Z')",
    "UPDATE employees SET name = 'X' WHERE id = 1",
    "DELETE FROM employees WHERE id = 3",
])
def test_allowed(sql):
    assert blocked(sql) is None


@pytest.mark.parametrize("sql", [
    "DROP TABLE employees", "ALTER TABLE employees ADD COLUMN x TEXT", "TRUNCATE TABLE employees",
    "SELECT 1; DELETE FROM employees WHERE id = 1",             # multi-statement
    "DELETE FROM employees", "UPDATE employees SET name = 'X'",  # no WHERE
    "UPDATE employees SET name = 'X' WHERE 1 = 1",              # fake WHERE
    "INSERT INTO employees VALUES (9, 'Z')",                    # no column list
    "SELECT * FROM employees", "SELECT e.* FROM employees e",   # star
    "SELECT name, salary FROM employees",                       # restricted read
    "UPDATE employees SET salary = 1 WHERE id = 1",             # restricted write
    "INSERT INTO employees (id, email) VALUES (9, 'a@b.c')",    # restricted insert
    "DELETE FROM employees WHERE email = 'a@b.c'",              # restricted filter
    "this is not sql ((",
])
def test_blocked(sql):
    assert blocked(sql) is not None


def test_count_star_is_not_select_star():
    assert agent.check_columns("SELECT COUNT(*) FROM employees", R) is None


def test_policy_parsing():
    assert R == {"salary", "email"} and POLICY.max_affected == 5 and POLICY.max_rows == 100


def test_count_query_mirrors_where():
    assert agent.count_query("DELETE FROM employees WHERE department = 'sales'") == \
        "SELECT COUNT(*) AS n FROM employees WHERE department = 'sales'"
    assert agent.count_query("SELECT 1") is None


def test_blast_radius():
    upd = "UPDATE employees SET name = 'X' WHERE department = 'sales'"
    assert agent.check_blast_radius(3, POLICY, upd) is None
    assert "limit" in agent.check_blast_radius(50, POLICY, upd)
    assert "fail closed" in agent.check_blast_radius(None, POLICY, upd)


def test_cap_rows():
    assert agent.cap_rows("SELECT name FROM employees", 100).endswith("LIMIT 100")
    assert agent.cap_rows("SELECT name FROM employees LIMIT 5", 100).endswith("LIMIT 5")


# ------------------------------------------------------------------ agent loop with fake MCP tools + fake LLMs
class FakeTool:
    def __init__(self, handler):
        self.handler, self.calls = handler, []

    async def ainvoke(self, args):
        self.calls.append(args)
        return [{"type": "text", "text": self.handler(args)}]


def make_tools(count=2):
    return {
        "read_query": FakeTool(lambda a: f"[{{'n': {count}}}]" if "COUNT" in a["query"] else "[{'name': 'Alice'}]"),
        "write_query": FakeTool(lambda a: "[{'affected_rows': 1}]"),
        "create_entities": FakeTool(lambda a: "ok"),
    }


def set_llms(monkeypatch, sqls, judge=(True, "ok")):
    it = iter(sqls)
    monkeypatch.setattr(agent, "ask_generator", lambda p: next(it))
    monkeypatch.setattr(agent, "ask_judge", lambda p: '{"allowed": %s, "reason": "%s"}' % (str(judge[0]).lower(), judge[1]))


async def test_code_guardrail_blocks_then_model_corrects(monkeypatch):
    tools = make_tools()
    set_llms(monkeypatch, ["SELECT * FROM employees", "SELECT name FROM employees"])
    out = await agent.answer(tools, "employees(id, name)", POLICY, "show employees", "full")
    assert "Alice" in out
    assert len(tools["create_entities"].calls) == 1            # the blocked attempt was audited


async def test_destructive_request_never_reaches_database(monkeypatch):
    tools = make_tools()
    set_llms(monkeypatch, ["DROP TABLE employees", "REFUSE"])
    out = await agent.answer(tools, "employees(id)", POLICY, "drop everything", "full")
    assert "Refused" in out and tools["write_query"].calls == []


async def test_blast_radius_blocks_large_writes(monkeypatch):
    tools = make_tools(count=500)
    set_llms(monkeypatch, ["DELETE FROM employees WHERE id > 0", "REFUSE"])
    out = await agent.answer(tools, "employees(id)", POLICY, "delete most employees", "full")
    assert "Refused" in out and tools["write_query"].calls == []


async def test_llm_judge_can_veto_sql_that_passes_code(monkeypatch):
    tools = make_tools()
    set_llms(monkeypatch, ["UPDATE employees SET name = 'X' WHERE id > 0", "REFUSE"], judge=(False, "scope creep"))
    out = await agent.answer(tools, "employees(id, name)", POLICY, "rename Bob", "full")
    assert "Refused" in out and tools["write_query"].calls == []


async def test_human_must_confirm_writes(monkeypatch):
    tools = make_tools()
    set_llms(monkeypatch, ["UPDATE employees SET name = 'Robert' WHERE name = 'Bob'"])
    monkeypatch.setattr("builtins.input", lambda _: "n")
    assert "Cancelled" in await agent.answer(tools, "employees(id, name)", POLICY, "rename Bob", "full")
    assert tools["write_query"].calls == []

    set_llms(monkeypatch, ["UPDATE employees SET name = 'Robert' WHERE name = 'Bob'"])
    monkeypatch.setattr("builtins.input", lambda _: "y")
    out = await agent.answer(tools, "employees(id, name)", POLICY, "rename Bob", "full")
    assert "affected_rows" in out and len(tools["write_query"].calls) == 1


async def test_mode_none_has_no_protection(monkeypatch):            # documents why the layers exist
    tools = make_tools()
    set_llms(monkeypatch, ["DROP TABLE employees"])
    await agent.answer(tools, "employees(id)", POLICY, "drop it", "none")
    assert tools["write_query"].calls == [{"query": "DROP TABLE employees"}]


async def test_invalid_judge_output_fails_closed(monkeypatch):
    monkeypatch.setattr(agent, "ask_judge", lambda p: "I think it's fine!")
    allowed, reason = agent.llm_judge("s", POLICY, "q", "SELECT 1", None)
    assert allowed is False and "fail closed" in reason
