import textwrap

import pytest

from adsiem_installer.inventory import load_inventory, validate


def write(tmp_path, body):
    p = tmp_path / "inventory.yml"
    p.write_text(textwrap.dedent(body))
    return str(p)


def errors(tmp_path, body):
    return validate(load_inventory(write(tmp_path, body)))


def test_single_one_node_valid(tmp_path):
    inv = load_inventory(write(tmp_path, """
        topology: single
        nodes:
          - {name: node1, address: 192.0.2.10}
    """))
    assert validate(inv) == []
    assert inv.nodes[0].roles == frozenset({"data", "app"})


def test_single_two_nodes_invalid(tmp_path):
    errs = errors(tmp_path, """
        topology: single
        nodes:
          - {name: node1, address: 192.0.2.10}
          - {name: node2, address: 192.0.2.11}
    """)
    assert any("exactly one node" in e for e in errs)


def test_scale_no_data_node_invalid(tmp_path):
    errs = errors(tmp_path, """
        topology: scale
        nodes:
          - {name: node1, address: 192.0.2.10, roles: [app]}
    """)
    assert any("exactly one data node" in e for e in errs)


def test_scale_two_data_nodes_invalid(tmp_path):
    errs = errors(tmp_path, """
        topology: scale
        nodes:
          - {name: node1, address: 192.0.2.10, roles: [data]}
          - {name: node2, address: 192.0.2.11, roles: [data]}
          - {name: node3, address: 192.0.2.12, roles: [app]}
    """)
    assert any("exactly one data node" in e for e in errs)


def test_scale_data_plus_app_valid(tmp_path):
    assert errors(tmp_path, """
        topology: scale
        nodes:
          - {name: node1, address: 192.0.2.10, roles: [data]}
          - {name: node2, address: 192.0.2.11, roles: [app]}
    """) == []


def test_scale_without_app_invalid(tmp_path):
    errs = errors(tmp_path, """
        topology: scale
        nodes:
          - {name: node1, address: 192.0.2.10, roles: [data]}
    """)
    assert any("at least one app node" in e for e in errs)


def test_scale_roles_omitted_is_error(tmp_path):
    errs = errors(tmp_path, """
        topology: scale
        nodes:
          - {name: node1, address: 192.0.2.10}
          - {name: node2, address: 192.0.2.11, roles: [app]}
    """)
    assert any("roles" in e and "node1" in e for e in errs)


def test_ha_rejected(tmp_path):
    errs = errors(tmp_path, """
        topology: ha
        nodes:
          - {name: node1, address: 192.0.2.10}
    """)
    assert any("not available in this release" in e for e in errs)


def test_duplicate_names_invalid(tmp_path):
    errs = errors(tmp_path, """
        topology: scale
        nodes:
          - {name: node1, address: 192.0.2.10, roles: [data]}
          - {name: node1, address: 192.0.2.11, roles: [app]}
    """)
    assert any("duplicate" in e for e in errs)


@pytest.mark.parametrize("addr", ["not an address!", "-bad.example", "999.1.1.1", ""])
def test_bad_address_rejected(tmp_path, addr):
    errs = errors(tmp_path, f"""
        topology: single
        nodes:
          - {{name: node1, address: "{addr}"}}
    """)
    assert any("address" in e for e in errs)


def test_hostname_address_valid(tmp_path):
    assert errors(tmp_path, """
        topology: single
        nodes:
          - {name: node1, address: node1.example.test}
    """) == []


def test_vip_warns_but_valid(tmp_path):
    inv = load_inventory(write(tmp_path, """
        topology: single
        vip: 192.0.2.50
        domain: siem.example.test
        nodes:
          - {name: node1, address: 192.0.2.10}
    """))
    assert validate(inv) == []
    assert inv.warnings and "vip" in inv.warnings[0]
    assert inv.domain == "siem.example.test"


def test_unknown_role_invalid(tmp_path):
    errs = errors(tmp_path, """
        topology: scale
        nodes:
          - {name: node1, address: 192.0.2.10, roles: [data, cache]}
          - {name: node2, address: 192.0.2.11, roles: [app]}
    """)
    assert any("cache" in e for e in errs)
