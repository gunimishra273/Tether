from __future__ import annotations

from pathlib import Path

import pytest

from tether.sandbox.docker_sandbox import DockerSandbox

pytestmark = pytest.mark.docker


@pytest.fixture
def sandbox(tmp_path: Path) -> DockerSandbox:
    instance = DockerSandbox("tether-sandbox:latest")
    instance.start(tmp_path)
    yield instance
    instance.stop()


def test_no_network(sandbox: DockerSandbox) -> None:
    result = sandbox.exec(["python", "-c", "import socket; socket.create_connection(('1.1.1.1',53),2)"])
    assert result.exit_code != 0


def test_workspace_writes_visible_on_host(sandbox: DockerSandbox, tmp_path: Path) -> None:
    assert sandbox.exec(["python", "-c", "open('visible.txt','w').write('ok')"]).exit_code == 0
    assert (tmp_path / "visible.txt").read_text() == "ok"


def test_cannot_write_outside_workspace(sandbox: DockerSandbox) -> None:
    result = sandbox.exec(["python", "-c", "open('/outside-tether-test','w').write('x')"])
    assert result.exit_code != 0


def test_stop_removes_container(sandbox: DockerSandbox) -> None:
    import docker

    container = sandbox._container
    assert container is not None
    sandbox.stop()
    with pytest.raises(docker.errors.NotFound):
        container.reload()


def test_attach_by_container_name(sandbox: DockerSandbox) -> None:
    container = sandbox._container
    assert container is not None
    attached = DockerSandbox.attach(container.name)
    result = attached.exec(["python", "-c", "print('reattached')"])
    assert result.exit_code == 0
    assert result.stdout.strip() == "reattached"


def test_timeout_kills_process(sandbox: DockerSandbox) -> None:
    result = sandbox.exec(["python", "-c", "import time; time.sleep(5)"], timeout_s=1)
    assert result.timed_out


def test_container_attrs_network_none_capdrop_all_no_new_privileges(sandbox: DockerSandbox) -> None:
    container = sandbox._container
    assert container is not None
    container.reload()
    attrs = container.attrs
    assert attrs["HostConfig"]["NetworkMode"] == "none"
    assert "ALL" in attrs["HostConfig"]["CapDrop"]
    assert "no-new-privileges" in attrs["HostConfig"]["SecurityOpt"]
    assert attrs["HostConfig"]["ReadonlyRootfs"] is True
    assert attrs["HostConfig"]["Memory"] == 512 * 1024 * 1024
    assert attrs["HostConfig"]["PidsLimit"] == 256
