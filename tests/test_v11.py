import csv
from ipaddress import IPv4Network
from pathlib import Path

import pytest

from addressing import (build_plan, check_hosts, check_plan, free_blocks,
                        growth_analysis, prefix_for, requirement)
from experiment_pr11 import components, host_tuples, inputs, run


ROOT, DEMAND = inputs(15)
PLAN = build_plan(ROOT, DEMAND)


def read(path):
    with path.open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream))


@pytest.mark.parametrize("number", range(41))
def test_experiment(number, tmp_path):
    folder = tmp_path / "new"
    run(number, folder)
    parent, demand = inputs(number)
    assert parent == (f"10.{40+number}.0.0/24" if number else "10.11.0.0/24")
    profile = (number - 1) % 4 if number else 0
    allocated = [120, 192, 232, 240][profile]
    plan = build_plan(parent, demand)
    assert not check_plan(parent, plan)
    rows = read(folder / "address_plan.csv")
    assert rows == [{k: str(v) for k, v in r.items()} for r in plan]
    assert sum(b.num_addresses for b in free_blocks(parent, plan)) == 256 - allocated
    hosts = read(folder / "components.csv")
    assert len(hosts) == 5 and not check_hosts(plan, host_tuples(hosts))
    obs = read(folder / "observations.csv")
    assert len(obs) == (24 if profile else 26)
    assert [r["value"] for r in obs[:14]] == [
        "OK", "OVERLAP:servers:admin|OVERLAP:servers:logs", "CAPACITY:users",
        *(["GATEWAY:users"] * 3), "OK", "DUPLICATE_ADDRESS:db",
        "1", "1", "0", "0", "0", "1"]
    assert [r["value"] for r in obs[14:17]] == ["OK", str(allocated), str(256-allocated)]
    assert [r["value"] for r in obs[17:-6]] == (
        ["PARENT_TOO_SMALL"] if profile else ["OK", "256", "0"])
    assert [(r["series"], r["metric"], int(r["value"])) for r in obs[-6:]] == [
        ("C48", "required", 61), ("C48", "prefix", 26),
        ("C49", "required", 63), ("C49", "prefix", 25),
        ("C50", "required", 64), ("C50", "prefix", 25)]
    with pytest.raises(FileExistsError):
        run(number, folder)


def test_reference():
    root, demand = inputs(0)
    rows = build_plan(root, demand)
    assert [r["network"] for r in rows] == [
        "10.11.0.0/26", "10.11.0.64/27", "10.11.0.96/28", "10.11.0.112/29"]
    assert [r["required"] for r in rows] == [51, 21, 11, 6]
    assert sum(r["spare"] for r in rows) == 23
    assert list(map(str, free_blocks(root, rows))) == ["10.11.0.120/29", "10.11.0.128/25"]
    assert [h["address"] for h in components(rows)] == [
        f"10.11.0.{i}" for i in (2, 66, 67, 98, 114)]


def test_exact_plan():
    assert [r["segment"] for r in PLAN] == ["users", "servers", "admin", "logs"]
    assert [r["devices"] for r in PLAN] == [50, 24, 12, 4]
    assert [r["required"] for r in PLAN] == [64, 31, 16, 6]
    assert [r["spare"] for r in PLAN] == [62, 31, 14, 0]
    assert [r["capacity"] for r in PLAN] == [126, 62, 30, 6]
    for i, r in enumerate(PLAN):
        start, prefix, end, mask, last = [
            (0, 25, 127, 128, 64), (128, 26, 191, 192, 159),
            (192, 27, 223, 224, 208), (224, 29, 231, 248, 230)][i]
        assert r["network"] == f"10.55.0.{start}/{prefix}"
        assert r["netmask"] == f"255.255.255.{mask}"
        assert r["gateway"] == r["first_host"] == f"10.55.0.{start+1}"
        assert r["last_host"] == f"10.55.0.{end-1}"
        assert r["broadcast"] == f"10.55.0.{end}"
        assert r["first_device"] == f"10.55.0.{start+2}"
        assert r["last_planned_device"] == f"10.55.0.{last}"
        assert (1 << (31-prefix)) - 2 < r["required"] <= r["capacity"]
    assert list(map(str, free_blocks(ROOT, PLAN))) == ["10.55.0.232/29", "10.55.0.240/28"]


def test_handoff():
    assigned = read(Path(__file__).resolve().parents[1] / "docs/v11_components.csv")
    hosts = components(PLAN)
    assert assigned == [dict(h, prefix=str(h["prefix"])) for h in hosts]
    assert [h["host"] for h in hosts] == ["client", "app", "db", "admin", "collector"]
    assert [h["address"] for h in hosts] == [f"10.55.0.{n}" for n in (2, 130, 131, 194, 226)]
    assert [h["prefix"] for h in hosts] == [25, 26, 26, 27, 29]
    assert [h["gateway"] for h in hosts] == [f"10.55.0.{n}" for n in (1, 129, 129, 193, 225)]


def test_growth():
    root, demand = inputs(0)
    result = growth_analysis(root, demand, 49)
    assert [r["network"] for r in result["repacked"]] == [
        "10.11.0.0/25", "10.11.0.128/27", "10.11.0.160/28", "10.11.0.176/29"]
    assert result["preserved"][0]["network"] == "10.11.0.128/25"
    assert result["preserved"][1:] == build_plan(root, demand)[1:]
    assert not check_plan(root, result["preserved"])
    assert growth_analysis(ROOT, DEMAND, 100)["preserved"][0]["spare"] == 0
    result = growth_analysis(ROOT, DEMAND, 101)
    assert result["repacked"] == "PARENT_TOO_SMALL" and result["preserved"] is None
    assert result["required"] == 128 and result["prefix"] == 24


def test_equal_blocks():
    with pytest.raises(ValueError, match="PARENT_TOO_SMALL"):
        build_plan(ROOT, DEMAND, method="flsm")
    larger = "10.55.0.0/23"
    plan = build_plan(larger, DEMAND, method="flsm")
    assert all(IPv4Network(r["network"]).prefixlen == 25 for r in plan)
    assert not check_plan(larger, plan) and not free_blocks(larger, plan)


@pytest.mark.parametrize("value, expected", [(1, 30), (2, 30), (3, 29), (30, 27),
                                             (31, 26), (62, 26), (63, 25), (126, 25), (127, 24)])
def test_bounds(value, expected):
    assert prefix_for(value) == expected


@pytest.mark.parametrize("value", [True, 0, -1, 1.2, "3", None])
def test_invalid(value):
    for fn in (prefix_for, requirement):
        with pytest.raises(ValueError):
            fn(value)


@pytest.mark.parametrize("number", [-1, 41, True, "15"])
def test_number(number):
    with pytest.raises(ValueError):
        inputs(number)


def test_reject():
    for args in [("10.55.0.1/24", DEMAND), ("192.0.2.0/24", DEMAND),
                 (ROOT, {}), (ROOT, DEMAND, -1), (ROOT, DEMAND, 25, "bad")]:
        with pytest.raises(ValueError):
            build_plan(*args)
    with pytest.raises(ValueError):
        prefix_for(2**32)
    for net, code in [("10.55.0.1/25", "FORMAT"), ("10.55.0.0/31", "UNSUPPORTED_LAN_PREFIX"),
                      ("10.56.0.0/25", "OUTSIDE_PARENT")]:
        assert code + ":users" in check_plan(ROOT, [dict(PLAN[0], network=net)])
    assert check_hosts(PLAN, [("x", "users", "10.55.0.1")]) == ["DUPLICATE_ADDRESS:x"]
    for ip in ("bad", "10.55.0.0", "10.55.0.127", "10.55.0.130"):
        assert check_hosts(PLAN, [("x", "users", ip)]) == ["HOST_ADDRESS:x"]
