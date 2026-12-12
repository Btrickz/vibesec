"""Automatically guard subprocess network access during tests."""

from tests._network_guard import install

install()
