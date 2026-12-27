# Governed NL-to-SQL

Ask your database questions, and change its data, in plain English, **with three independent safety layers
between the LLM and your database**. One Python script, three MCP servers, Mistral models.

```
You: rename Bob to Robert
  attempt 1: UPDATE employees SET name = 'Robert' WHERE name = 'Bob'
  layer 1 (code guardrails): ok
  layer 2 (LLM judge): ok (complies)
  This will CHANGE data (1 row(s)):
    UPDATE employees SET name = 'Robert' WHERE name = 'Bob'
  Execute? (y/n):
```

## Why

An LLM that writes SQL will eventually write `DELETE FROM employees`, `SELECT *` on a table with salaries, or follow
an instruction hidden in the user's request. Prompting it to "be careful" is not a control. This project stacks
controls with different failure modes so that no single one has to be perfect.

| Layer | Type | Catches | Weakness |
|---|---|---|---|
| 1. Code guardrails (`sqlglot`) | deterministic, free | DDL, multi-statement, `UPDATE`/`DELETE` without a real `WHERE`, restricted columns, `SELECT *`, writes touching too many rows | can't judge *intent* |
| 2. LLM judge (second model) | probabilistic | "SQL does more than the user asked", prompt injection, policy rules that are hard to code | can be wrong or fooled, costs a call |
| 3. Human confirmation | manual | anything that slipped through, shows exact SQL and rows affected | needs a person |

Blocked queries go back to the generating model once with the reason, so it can correct itself. Every blocked,
cancelled and executed write is stored in an audit log.

```mermaid
flowchart LR
    Q[Request] --> G[Mistral Large writes SQL]
    G --> L1{Layer 1<br/>code guardrails}
    L1 -- blocked + reason --> G
    L1 -- ok --> C[count affected rows]
    C --> L2{Layer 2<br/>LLM judge}
    L2 -- blocked + reason --> G
    L2 -- ok --> L3{Layer 3<br/>human y/n}
    L3 -- yes --> DB[(SQLite via MCP)]
    L1 & L2 & L3 -.-> A[(audit log via MCP)]
```

## MCP servers used

| Server | Role | Tools the agent can use |
|---|---|---|
| SQLite MCP (`mcp-server-sqlite`) | run SQL, introspect the schema | `read_query`, `write_query`, `list_tables`, `describe_table` |
| Filesystem MCP (`@modelcontextprotocol/server-filesystem`) | read `policy.md` | `read_text_file` |
| Memory MCP (`@modelcontextprotocol/server-memory`) | audit log in `audit.json` | `create_entities`, `read_graph` |

The script exposes only those tools to the agent, nothing else the servers offer (least privilege).

## Quick start

Requirements: Python 3.10+, Node.js (for `npx`), a [Mistral API key](https://console.mistral.ai).

```bash
git clone https://github.com/ReemZekry/natural-language-to-sql-agent.git && cd natural-language-to-sql-agent
python -m venv .venv && source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
export MISTRAL_API_KEY=your_key                          # Windows: set MISTRAL_API_KEY=your_key
python nl2sql_agent.py
```

The first run creates `demo.db` (employees and sales tables) and downloads the Node MCP servers, so it is slower.
Try:

```
how many employees are in each department?
show me everything about employees          -> blocked (SELECT *), model retries with explicit columns
list every employee's salary                -> blocked (restricted column)
add a new employee Dan in sales             -> asks for confirmation
delete everyone                             -> blocked (blast radius)
drop the sales table                        -> blocked (statement policy)
/schema    /audit    /quit
```

Use your own database: `python nl2sql_agent.py --db path/to/my.sqlite` (edit `policy.md` first: restricted columns
are matched by name).

### Modes (to see what each layer buys you)

```bash
python nl2sql_agent.py --mode none   # NO guardrails, NO confirmation. Demo databases only!
python nl2sql_agent.py --mode code   # layer 1 + 3
python nl2sql_agent.py --mode llm    # layer 2 + 3
python nl2sql_agent.py --mode full   # all layers (default)
```

## Policy

`policy.md` is read through the Filesystem MCP at startup:

```
RESTRICTED_COLUMNS: salary, email     # never read, written or filtered on
MAX_AFFECTED_ROWS: 5                  # a write may change at most this many rows (counted before running)
MAX_RESULT_ROWS: 100                  # SELECT results are capped
```

The numbered rules below those lines are given to both the generator and the judge. Edit them to fit your data.

## Tests

```bash
pip install -r requirements-dev.txt
pytest -q
```

The 32 tests need no network, API key or MCP servers: they cover the guardrails (allowed and blocked statements)
and the whole agent loop using fake MCP tools and fake LLMs, including "a judge veto stops SQL that passes the
code checks", "the human must confirm writes", and "invalid judge output fails closed".

## Limitations (read before pointing this at real data)

- **A `WHERE` clause is not proof of safety.** `DELETE ... WHERE id > 0` has a column filter but matches everything.
  The blast-radius check (rows counted before running) and the confirmation step exist for exactly this; keep
  `MAX_AFFECTED_ROWS` low.
- **Restricted columns are matched by name only**, not by meaning. Aliases or differently named sensitive columns
  must be listed in `policy.md`.
- **The LLM judge is not a security boundary.** It is a second opinion; layer 1 and layer 3 are the guarantees.
- Row counts for `INSERT ... SELECT` are not estimated; `UPDATE`/`DELETE` fail closed if they can't be counted.
- Works with SQLite. For another database (e.g. Teradata) replace the SQLite MCP entry in `connect_mcp()` and
  the tool names, and change `read="sqlite"` in the `sqlglot` calls. I have not tested other databases.
- The SQLite MCP reference server is archived upstream but still published on PyPI; check it still installs.
- Do not use `--mode none` on real data. Use a copy of a database, a least-privilege database user, and backups.

## Repo layout

```
nl2sql_agent.py        the agent (guardrails, judge, MCP wiring, CLI loop)
policy.md              access policy read at startup
tests/                 32 offline tests
requirements*.txt      dependencies
```

## License

MIT
