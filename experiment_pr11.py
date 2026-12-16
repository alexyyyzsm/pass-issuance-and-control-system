"""Run PR 11 without changing any network settings or existing measurements."""
import argparse
import csv
from ipaddress import IPv4Network
from pathlib import Path

from addressing import (build_plan, check_hosts, check_plan, considers_local,
                        free_blocks, growth_analysis, prefix_for, requirement)


SEGMENTS = ("users", "servers", "admin", "logs")
PROFILES = tuple(dict(zip(SEGMENTS, counts)) for counts in (
    (40, 16, 8, 4), (70, 20, 10, 6), (50, 24, 12, 4), (80, 32, 12, 8)
))


def inputs(number):
    if type(number) is not int or not 0 <= number <= 40:
        raise ValueError("VARIANT_MUST_BE_0_TO_40")
    parent = f"10.{40 + number}.0.0/24" if number else "10.11.0.0/24"
    return parent, PROFILES[(number - 1) % 4 if number else 0].copy()


def components(plan):
    by_name = {row["segment"]: row for row in plan}
    result = []
    for host, segment, offset in (("client", "users", 2), ("app", "servers", 2),
                                  ("db", "servers", 3), ("admin", "admin", 2),
                                  ("collector", "logs", 2)):
        row = by_name[segment]
        net = IPv4Network(row["network"])
        result.append(dict(host=host, segment=segment, address=str(net[offset]),
                           prefix=net.prefixlen, gateway=row["gateway"]))
    errors = check_hosts(plan, host_tuples(result))
    if errors:
        raise ValueError(errors)
    return result


def host_tuples(rows):
    return [(r["host"], r["segment"], r["address"]) for r in rows]


def observations(parent, demands, plan):
    users, servers = (IPv4Network(r["network"]) for r in plan[:2])
    changes = [
        ("A0", 0, {}),
        ("A1", 1, dict(network=str(servers.supernet()))),
        ("A2", 0, dict(required=users.num_addresses - 1)),
        ("A3", 0, dict(gateway=str(servers[1]))),
        ("A4", 0, dict(gateway=str(users.network_address))),
        ("A5", 0, dict(gateway=str(users.broadcast_address))),
    ]
    for case, index, change in changes:
        candidate = plan.copy()
        candidate[index] = dict(plan[index], **change)
        yield case, "errors", "|".join(check_plan(parent, candidate)) or "OK"
    app, db = host_tuples(components(plan))[1:3]
    for case, address in (("A6", db[2]), ("A7", app[2])):
        errors = check_hosts(plan, [app, ("db", "servers", address)])
        yield case, "host_errors", "|".join(errors) or "OK"
    root = IPv4Network(parent)
    a, b = root[10], root[70]
    for case, pa, pb in (("B0", 24, 24), ("B1", 26, 26), ("B2", 26, 24)):
        yield case, "A_sees_B_local", int(considers_local(f"{a}/{pa}", b))
        yield case, "B_sees_A_local", int(considers_local(f"{b}/{pb}", a))
    for method in ("vlsm", "flsm"):
        try:
            rows = build_plan(parent, demands, method=method)
        except ValueError as error:
            if str(error) != "PARENT_TOO_SMALL":
                raise
            yield method, "allocation", str(error)
        else:
            allocated = sum(IPv4Network(r["network"]).num_addresses for r in rows)
            yield method, "allocation", "OK"
            yield method, "allocated_addresses", allocated
            yield method, "free_addresses", root.num_addresses - allocated
    for devices in (48, 49, 50):
        need = requirement(devices)
        yield f"C{devices}", "required", need
        yield f"C{devices}", "prefix", prefix_for(need)


def diagnostics(parent, demands, plan):
    root = IPv4Network(parent)
    print("segment  D  R  H  prefix  capacity  smaller  capacity")
    for row in plan:
        d, h = row["devices"], row["required"]
        p = IPv4Network(row["network"]).prefixlen
        print(f"{row['segment']:7} {d:2} {h-d-1:2} {h:3}   /{p}      {row['capacity']:3}"
              f"       /{p+1}       {(1 << (31-p))-2:2}")
    print("Free:", *free_blocks(root, plan))
    common = min(IPv4Network(r["network"]).prefixlen for r in plan)
    total = len(plan) * (1 << (32 - common))
    bigger = root.supernet()
    equal = build_plan(bigger, demands, method="flsm")
    print("FLSM:", total, "addresses;", bigger, *[r["network"] for r in equal])
    for n in (49, 100, 101):
        if n <= demands["users"]:
            continue
        data = growth_analysis(parent, demands, n)
        print(f"users={n} H={data['required']} /{data['prefix']}")
        for mode in ("repacked", "preserved"):
            rows = data[mode]
            if isinstance(rows, list):
                print(mode, *[r["network"] for r in rows], check_plan(root, rows) or "OK")
            else:
                print(mode, rows or "NO_BLOCK")
        if data["repacked"] == "PARENT_TOO_SMALL":
            expanded = build_plan(bigger, dict(demands, users=n))
            print(bigger, *[r["network"] for r in expanded], check_plan(bigger, expanded) or "OK")


def save_rows(path, rows):
    with path.open("x", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def run(number, folder):
    parent, demands = inputs(number)
    plan = build_plan(parent, demands)
    hosts = components(plan)
    results = list(observations(parent, demands, plan))
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=False)
    save_rows(folder / "address_plan.csv", plan)
    save_rows(folder / "components.csv", hosts)
    with (folder / "observations.csv").open("x", newline="", encoding="utf-8") as output:
        writer = csv.writer(output)
        writer.writerow(("series", "metric", "value"))
        writer.writerows(results)
    print(parent, folder)
    print("Observations:", len(results), "check_hosts: OK")
    diagnostics(parent, demands, plan)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("number", type=int, nargs="?", default=0)
    parser.add_argument("folder", type=Path, nargs="?")
    args = parser.parse_args()
    run(args.number, args.folder or f"pr11_results_{args.number:02d}")
