import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from cosmos_hub import config, demo  # noqa: E402


@pytest.fixture(scope="session")
def demo_conf(tmp_path_factory):
    return demo.build(tmp_path_factory.mktemp("hub") / "demo")


@pytest.fixture(scope="session")
def cfg(demo_conf):
    return config.load(demo_conf, env={})
