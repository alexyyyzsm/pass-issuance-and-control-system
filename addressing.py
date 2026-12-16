"""IPv4 planning for ordinary multi-access LANs (PR 11)."""
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from itertools import combinations


PRIVATE_BLOCKS = tuple(map(IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


def private_root(parent):
    root = IPv4Network(parent, strict=True)
    if not any(root.subnet_of(block) for block in PRIVATE_BLOCKS):
        raise ValueError("PARENT_OUTSIDE_RFC1918")
    return root


def prefix_for(required):
    if type(required) is not int or required < 1:
        raise ValueError("INVALID_REQUIREMENT")
    bits = max(2, (required + 1).bit_length())
    if bits > 32:
        raise ValueError("ADDRESS_SPACE_EXCEEDED")
    return 32 - bits


def requirement(devices, growth_percent=25):
    if type(devices) is not int or devices < 1:
        raise ValueError("INVALID_DEVICE_COUNT")
    if type(growth_percent) is not int or growth_percent < 0:
        raise ValueError("INVALID_GROWTH")
    reserve = (devices * growth_percent + 99) // 100
    return devices + reserve + 1


def make_row(segment, devices, required, net):
    base = net.network_address
    capacity = net.num_addresses - 2
    return dict(segment=segment, devices=devices, required=required,
                network=str(net), netmask=str(net.netmask),
                broadcast=str(net.broadcast_address), first_host=str(base + 1),
                last_host=str(net.broadcast_address - 1), gateway=str(base + 1),
                first_device=str(base + 2), last_planned_device=str(base + required),
                capacity=capacity, spare=capacity - required)


def build_plan(parent, demands, growth_percent=25, method="vlsm"):
    root = private_root(parent)
    if method not in ("vlsm", "flsm"):
        raise ValueError("UNKNOWN_METHOD")
    if not demands:
        raise ValueError("EMPTY_DEMANDS")
    requests = []
    for name, count in demands.items():
        if not isinstance(name, str) or not name.strip():
            raise ValueError("INVALID_SEGMENT")
        need = requirement(count, growth_percent)
        requests.append((prefix_for(need), name, count, need))
    if method == "flsm":
        common = min(r[0] for r in requests)
        requests = [(common, *r[1:]) for r in requests]
    cursor = int(root.network_address)
    plan = []
    for prefix, name, count, need in sorted(requests, key=lambda r: r[0]):
        size = 1 << (32 - prefix)
        start = (cursor + size - 1) // size * size
        if start + size - 1 > int(root.broadcast_address):
            raise ValueError("PARENT_TOO_SMALL")
        net = IPv4Network((start, prefix), strict=True)
        plan.append(make_row(name, count, need, net))
        cursor = start + size
    return plan


def usable(net, ip):
    return net.network_address < ip < net.broadcast_address


def check_plan(parent, plan):
    root = private_root(parent)
    errors, networks = [], []
    for row in plan:
        name = row["segment"]
        try:
            net = IPv4Network(row["network"], strict=True)
        except ValueError:
            errors.append(f"FORMAT:{name}")
            continue
        if net.prefixlen > 30:
            errors.append(f"UNSUPPORTED_LAN_PREFIX:{name}")
            continue
        networks.append((name, net))
        if not net.subnet_of(root):
            errors.append(f"OUTSIDE_PARENT:{name}")
        need = row["required"]
        if type(need) is not int or not 1 <= need <= net.num_addresses - 2:
            errors.append(f"CAPACITY:{name}")
        try:
            if not usable(net, IPv4Address(row["gateway"])):
                errors.append(f"GATEWAY:{name}")
        except ValueError:
            errors.append(f"FORMAT:{name}")
    for (a, left), (b, right) in combinations(networks, 2):
        if left.overlaps(right):
            errors.append(f"OVERLAP:{a}:{b}")
    return errors


def check_hosts(plan, hosts):
    nets = {r["segment"]: IPv4Network(r["network"]) for r in plan}
    used = {IPv4Address(r["gateway"]) for r in plan}
    errors = []
    for name, segment, value in hosts:
        try:
            ip = IPv4Address(value)
        except ValueError:
            errors.append(f"HOST_ADDRESS:{name}")
            continue
        if segment not in nets or not usable(nets[segment], ip):
            errors.append(f"HOST_ADDRESS:{name}")
        if ip in used:
            errors.append(f"DUPLICATE_ADDRESS:{name}")
        used.add(ip)
    return errors


def considers_local(source, destination):
    return IPv4Address(destination) in IPv4Interface(source).network


def free_blocks(parent, plan):
    """Subtract each occupied network without enumerating individual hosts."""
    blocks = [private_root(parent)]
    for row in plan:
        net = IPv4Network(row["network"])
        container = next((b for b in blocks if net.subnet_of(b)), None)
        if container is None:
            raise ValueError("OUTSIDE_OR_OVERLAPPING")
        blocks.remove(container)
        blocks.extend(container.address_exclude(net))
    return sorted(blocks)


def growth_analysis(parent, demands, devices):
    """Compare repacking with preserving all non-user networks."""
    original = build_plan(parent, demands)
    fixed = [r for r in original if r["segment"] != "users"]
    need = requirement(devices)
    prefix = prefix_for(need)
    result = {"devices": devices, "required": need, "prefix": prefix}
    try:
        result["repacked"] = build_plan(parent, dict(demands, users=devices))
    except ValueError as error:
        if str(error) != "PARENT_TOO_SMALL":
            raise
        result["repacked"] = str(error)
    result["preserved"] = None
    for block in free_blocks(parent, fixed):
        if block.prefixlen <= prefix:
            target = next(block.subnets(new_prefix=prefix))
            result["preserved"] = [make_row("users", devices, need, target), *fixed]
            break
    return result
