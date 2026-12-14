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


def test_empty_address_is_error(tmp_path):
    errs = errors(tmp_path, """
        topology: single
        nodes:
          - {name: node1, address: }
    """)
    assert any("address" in e for e in errs)


def test_empty_name_is_error(tmp_path):
    errs = errors(tmp_path, """
        topology: single
        nodes:
          - {name: , address: 192.0.2.10}
    """)
    assert any("name" in e for e in errs)


def test_single_with_app_only_role_is_error(tmp_path):
    errs = errors(tmp_path, """
        topology: single
        nodes:
          - {name: node1, address: 192.0.2.10, roles: [app]}
    """)
    assert any("data and app" in e for e in errs)


def test_single_with_explicit_full_roles_valid(tmp_path):
    assert errors(tmp_path, """
        topology: single
        nodes:
          - {name: node1, address: 192.0.2.10, roles: [data, app]}
    """) == []


@pytest.mark.parametrize("nodes", ["5", "abc", "{name: node1}"])
def test_nodes_not_a_list(tmp_path, nodes):
    errs = errors(tmp_path, f"""
        topology: single
        nodes: {nodes}
    """)
    assert "nodes must be a list" in errs


def test_node_entry_not_a_mapping(tmp_path):
    errs = errors(tmp_path, """
        topology: single
        nodes:
          - node1
    """)
    assert "node 1 must be a mapping" in errs


@pytest.mark.parametrize("roles", ["app", "5", "{a: b}"])
def test_roles_not_a_list(tmp_path, roles):
    errs = errors(tmp_path, f"""
        topology: scale
        nodes:
          - {{name: node1, address: 192.0.2.10, roles: {roles}}}
    """)
    assert any("roles must be a list" in e for e in errs)


def test_malformed_yaml_raises_value_error_naming_file(tmp_path):
    path = write(tmp_path, "nodes: [\n")
    with pytest.raises(ValueError, match="inventory.yml"):
        load_inventory(path)


def test_address_with_trailing_newline_rejected(tmp_path):
    errs = errors(tmp_path, """
        topology: single
        nodes:
          - {name: node1, address: "node1.example.test\n"}
    """)
    assert any("address" in e for e in errs)
