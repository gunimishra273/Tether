"""Sandbox implementations and factory."""

from tether.config import Settings
from tether.interfaces import Sandbox


def make_sandbox(settings: Settings) -> Sandbox:
    if settings.sandbox_backend == "local":
        from tether.sandbox.local_sandbox import LocalSandbox

        return LocalSandbox(settings)
    from tether.sandbox.docker_sandbox import DockerSandbox

    return DockerSandbox(settings.sandbox_image)


__all__ = ["make_sandbox"]
