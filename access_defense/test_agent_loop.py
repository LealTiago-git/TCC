"""Check mínimo: tool_call malformada do modelo não derruba as demais do batch."""

from access_defense import agent_loop as al, database


def test_bad_tool_calls_do_not_abort_batch(monkeypatch, tmp_path):
    db = tmp_path / "t.db"
    database.init_db(db, seed=False)
    monkeypatch.setattr(al, "get_connection", lambda: database.get_connection(db))
    cfg = al.AgentConfig("m", "http://x", "k", 15, 3, "s")

    done = al.apply_tool_calls(cfg, [
        {"tool": "flag_for_audit", "args": {"log_id": 999, "severity": "high", "reason": "x"}},  # FK inexistente
        {"tool": "block_ip", "args": {"ip": "1.2.3.4", "reason": "sql_injection", "ttl_seconds": "1h"}},  # ttl ruim
        {"tool": None, "args": "lixo"},
        {"tool": "block_ip", "args": {"ip": "5.6.7.8", "reason": "sql_injection"}},
    ])

    assert [ok for _t, _a, ok, _e in done] == [False, False, False, True]
    with database.get_connection(db) as c:
        assert c.execute("SELECT COUNT(*) FROM ai_actions").fetchone()[0] == 4
        assert [r[0] for r in c.execute("SELECT ip_address FROM blocked_ips")] == ["5.6.7.8"]
