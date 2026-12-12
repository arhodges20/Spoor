import pytest

from spoor.scope import ScopeError, check_host, parse_allowlist, require_in_scope

LAB = ["192.168.56.0/24", "10.10.0.0/16", "fd00:5::/64"]


def fake_resolver(table):
    def resolve(host):
        if host not in table:
            raise OSError("Name or service not known")
        return table[host]

    return resolve


@pytest.mark.parametrize("ip", ["192.168.56.10", "10.10.3.4", "fd00:5::10"])
def test_private_ip_in_allowlist_accepted(ip):
    r = check_host(ip, LAB)
    assert r.ok and r.address == ip


@pytest.mark.parametrize("ip", ["192.168.57.10", "10.11.0.1", "172.16.0.5"])
def test_private_ip_outside_allowlist_rejected(ip):
    r = check_host(ip, LAB)
    assert not r.ok and "outside" in r.reason


@pytest.mark.parametrize("ip", ["8.8.8.8", "1.1.1.1", "2001:4860:4860::8888", "100.64.0.1"])
def test_public_ip_rejected_even_if_allowlisted(ip):
    # Even a careless allowlist can't make public IPs valid: parse_allowlist refuses them,
    # and check_host checks each address independently.
    with pytest.raises(ScopeError, match="private"):
        parse_allowlist([ip + ("/128" if ":" in ip else "/32")])
    r = check_host(ip, LAB)
    assert not r.ok and "public" in r.reason


def test_allowlist_of_everything_is_refused():
    with pytest.raises(ScopeError):
        parse_allowlist(["0.0.0.0/0"])


def test_loopback_and_unspecified_refused():
    for ip in ("127.0.0.1", "0.0.0.0", "::1"):
        assert not check_host(ip, LAB).ok


def test_hostname_resolving_to_public_ip_rejected():
    resolver = fake_resolver({"evil.lab": ["203.0.113.7"]})
    r = check_host("evil.lab", LAB, resolver)
    assert not r.ok and "public" in r.reason


def test_hostname_with_mixed_resolution_rejected():
    resolver = fake_resolver({"dual.lab": ["192.168.56.20", "198.51.100.1"]})
    assert not check_host("dual.lab", LAB, resolver).ok


def test_hostname_resolving_to_lab_ip_accepted():
    resolver = fake_resolver({"win10.lab": ["192.168.56.20"]})
    r = check_host("win10.lab", LAB, resolver)
    assert r.ok and r.address == "192.168.56.20"


def test_unresolvable_hostname_rejected():
    r = check_host("nope.lab", LAB, fake_resolver({}))
    assert not r.ok and "resolve" in r.reason


def test_empty_allowlist_rejects_everything():
    assert not check_host("192.168.56.10", []).ok


def test_ipv4_mapped_public_rejected():
    assert not check_host("::ffff:8.8.8.8", LAB).ok


def test_invalid_cidr_message():
    with pytest.raises(ScopeError, match="valid CIDR"):
        parse_allowlist(["192.168.56.0/33"])


def test_require_in_scope_raises():
    with pytest.raises(ScopeError):
        require_in_scope("8.8.8.8", LAB)
    assert require_in_scope("10.10.0.9", LAB) == "10.10.0.9"
