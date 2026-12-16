"""Tests for read-only MCP analytics tools, controlled loading, privacy, and server registration."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pandas as pd
import pytest

from mcp_server import server, tools


def test_all_mcp_tools_on_default_dataset() -> None:
    overall = tools.get_overall_churn()
    assert overall["status"] == "ok"
    assert overall["kpis"]["total_customers"] == 10000
    assert overall["kpis"]["overall_churn_rate_pct"] == 20.37

    geo = tools.analyze_geography()
    assert geo["status"] == "ok"
    assert len(geo["countries"]) == 3
    assert geo["highest_churn_rate_country"]["country"] == "Germany"

    age = tools.analyze_age_segments()
    assert age["status"] == "ok"
    assert len(age["age_segments"]) == 4

    tenure = tools.analyze_tenure()
    assert tenure["status"] == "ok"
    assert len(tenure["tenure_segments"]) == 3

    segments = tools.analyze_customer_segments(dimension="Balance")
    assert segments["status"] == "ok"
    assert list(segments["single_dimension_segments"].keys()) == ["Balance"]

    hv = tools.get_high_value_churners()
    assert hv["status"] == "ok"
    assert hv["high_value_summary"]["high_value_churned_customers"] > 0

    eng = tools.analyze_engagement()
    assert eng["status"] == "ok"
    assert "engagement_drop_indicator" in eng

    fin = tools.get_financial_analysis()
    assert fin["status"] == "ok"
    assert fin["zero_balance_customers"] == 3617

    insights = tools.get_business_insights()
    assert insights["status"] == "ok"
    assert len(insights["key_findings"]) >= 4

    summary = tools.get_dataset_summary()
    assert summary["status"] == "ok"
    assert summary["validation_passed"] is True
    assert summary["quality_summary"]["rows"] == 10000


def test_mcp_controlled_dataset_switching_and_privacy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    custom_df = pd.DataFrame(
        [
            {
                "Year": 2025,
                "CustomerId": 99123456,
                "Surname": "SecretSurnameAlpha",
                "CreditScore": 710,
                "Geography": "Spain",
                "Gender": "Female",
                "Age": 40,
                "Tenure": 4,
                "Balance": 120000.0,
                "NumOfProducts": 1,
                "HasCrCard": 1,
                "IsActiveMember": 1,
                "EstimatedSalary": 80000.0,
                "Exited": 1,
            },
            {
                "Year": 2025,
                "CustomerId": 99654321,
                "Surname": "SecretSurnameBeta",
                "CreditScore": 620,
                "Geography": "France",
                "Gender": "Male",
                "Age": 28,
                "Tenure": 1,
                "Balance": 0.0,
                "NumOfProducts": 2,
                "HasCrCard": 0,
                "IsActiveMember": 1,
                "EstimatedSalary": 60000.0,
                "Exited": 0,
            },
        ]
    )
    xlsx_path = tmp_path / "custom_customers.xlsx"
    custom_df.to_excel(xlsx_path, index=False, engine="openpyxl")

    monkeypatch.setenv(tools.DATASET_ENV_VAR, str(xlsx_path))

    all_outputs = [
        tools.get_overall_churn(),
        tools.analyze_geography(),
        tools.analyze_age_segments(),
        tools.analyze_tenure(),
        tools.analyze_customer_segments(),
        tools.get_high_value_churners(),
        tools.analyze_engagement(),
        tools.get_financial_analysis(),
        tools.get_business_insights(),
        tools.get_dataset_summary(),
    ]

    assert all_outputs[0]["kpis"]["total_customers"] == 2
    assert all_outputs[0]["kpis"]["overall_churn_rate_pct"] == 50.0

    serialized = json.dumps(all_outputs)
    assert "SecretSurnameAlpha" not in serialized
    assert "SecretSurnameBeta" not in serialized
    assert "99123456" not in serialized
    assert "99654321" not in serialized


def test_mcp_error_handling_for_invalid_inputs(tmp_path: Path) -> None:
    missing = tools.get_overall_churn(dataset_path=str(tmp_path / "missing.csv"))
    assert missing["status"] == "error"

    bad_dim = tools.analyze_customer_segments(dimension="NonExistent")
    assert bad_dim["status"] == "error"

    bad_hv = tools.get_high_value_churners(balance_threshold=-10.0)
    assert bad_hv["status"] == "error"


def test_mcp_server_registers_ten_read_only_tools() -> None:
    registered = asyncio.run(server.mcp.list_tools())
    names = {tool.name for tool in registered}
    expected = {
        "get_overall_churn",
        "analyze_geography",
        "analyze_age_segments",
        "analyze_tenure",
        "analyze_customer_segments",
        "get_high_value_churners",
        "analyze_engagement",
        "get_financial_analysis",
        "get_business_insights",
        "get_dataset_summary",
    }
    assert names == expected
    for tool in registered:
        assert tool.annotations is not None
        assert tool.annotations.read_only_hint is True
        assert tool.annotations.destructive_hint is False


def test_mcp_restricted_data_dir_blocks_external_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(tools.RESTRICT_DIR_ENV_VAR, "true")
    outside_file = tmp_path / "outside.csv"
    outside_file.write_text("Year\n2025\n", encoding="utf-8")

    result = tools.get_overall_churn(dataset_path=str(outside_file))
    assert result["status"] == "error"
    assert "Access denied" in result["error"]


def test_mcp_argument_bounds_and_file_type_validation(tmp_path: Path) -> None:
    bad_min = tools.analyze_customer_segments(min_customers=0)
    assert bad_min["status"] == "error"

    bad_top = tools.analyze_customer_segments(top_n=999)
    assert bad_top["status"] == "error"

    bad_bool = tools.analyze_customer_segments(min_customers=True)  # type: ignore[arg-type]
    assert bad_bool["status"] == "error"

    bad_nan = tools.get_high_value_churners(balance_threshold=float("nan"))
    assert bad_nan["status"] == "error"

    bad_fin = tools.get_financial_analysis(high_value_threshold=float("inf"))
    assert bad_fin["status"] == "error"

    py_file = tmp_path / "malicious.py"
    py_file.write_text("print('pwned')", encoding="utf-8")
    bad_ext = tools.get_overall_churn(dataset_path=str(py_file))
    assert bad_ext["status"] == "error"
    assert "Unsupported or unauthorized" in bad_ext["error"]


def test_mcp_dataset_lock_and_role_spoofing_protection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    other_csv = tmp_path / "other.csv"
    other_csv.write_text("Year\n2025\n", encoding="utf-8")
    monkeypatch.setenv(tools.LOCK_DATASET_ENV_VAR, "true")

    locked_res = tools.get_overall_churn(dataset_path=str(other_csv))
    assert locked_res["status"] == "error"
    assert "restricted to the currently authorized dataset" in locked_res["error"]

    monkeypatch.setenv(tools.MCP_ROLE_ENV_VAR, "Analyst")
    spoofed = tools.get_business_insights(caller_role="Admin")
    assert spoofed["status"] == "error"
    assert "does not match" in spoofed["error"]


def test_mcp_output_pii_guard_and_http_transport_block(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(ValueError, match="forbidden identifier"):
        tools._assert_no_raw_pii_in_output({"records": [{"Surname": "Secret"}]})

    monkeypatch.setattr("sys.argv", ["mcp_server.server", "--transport", "streamable-http"])
    with pytest.raises(SystemExit) as exc_info:
        server.main()
    assert exc_info.value.code == 2
