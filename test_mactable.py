import pytest

from mactable import MacTable


@pytest.fixture
def table():
    return MacTable()


def test_unknown_address_returns_none(table):
    assert table.lookup("aa") is None


def test_learned_address_returns_its_port(table):
    table.learn("aa", 1)
    assert table.lookup("aa") == 1


def test_moved_device_returns_the_new_port(table):
    table.learn("aa", 1)
    table.learn("aa", 2)
    assert table.lookup("aa") == 2


@pytest.mark.parametrize("mac, port", [("aa", 1), ("bb", 2), ("cc", 7)])
def test_any_learned_address_returns_its_port(table, mac, port):
    table.learn(mac, port)
    assert table.lookup(mac) == port


def test_two_addresses_do_not_mix(table):
    table.learn("aa", 1)
    table.learn("bb", 2)
    assert table.lookup("aa") == 1
    assert table.lookup("bb") == 2