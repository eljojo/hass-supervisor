"""Test the sandboxes API."""

from unittest.mock import patch

from aiohttp.test_utils import TestClient
from awesomeversion import AwesomeVersion
import pytest

from supervisor.coresys import CoreSys
from supervisor.docker.const import ContainerState
from supervisor.docker.sandbox import DockerSandbox

from tests.const import TEST_ADDON_SLUG


@pytest.fixture(name="core_installed")
def fixture_core_installed(coresys: CoreSys) -> None:
    """Have a core release installed, whose image sandboxes run."""
    coresys.homeassistant.version = AwesomeVersion("2027.1.0")


@pytest.mark.usefixtures("tmp_supervisor_data", "core_installed")
async def test_api_install_info_remove(api_client: TestClient, coresys: CoreSys):
    """Test core places an integration, sees it, and removes it."""
    resp = await api_client.post(
        "/sandboxes/installations", json={"domain": "random", "sandbox": "box"}
    )
    assert resp.status == 200
    installation = (await resp.json())["data"]
    assert installation["domain"] == "random"

    with patch.object(
        DockerSandbox, "current_state", return_value=ContainerState.STOPPED
    ):
        resp = await api_client.get("/sandboxes")
    assert resp.status == 200
    data = (await resp.json())["data"]
    assert data["installations"] == [installation]
    assert data["sandboxes"][0]["id"] == "box"
    assert data["sandboxes"][0]["state"] == "stopped"

    with patch.object(DockerSandbox, "stop"):
        resp = await api_client.delete(
            f"/sandboxes/installations/{installation['installation_id']}"
        )
    assert resp.status == 200
    assert coresys.sandboxes.installations == []


@pytest.mark.usefixtures("tmp_supervisor_data", "core_installed")
@pytest.mark.parametrize(
    "body",
    [
        pytest.param({"domain": "../x", "sandbox": "box"}, id="domain"),
        pytest.param({"domain": "random", "sandbox": "a/b"}, id="sandbox"),
        pytest.param(
            {"domain": "random", "sandbox": "box", "network": "internet"},
            id="network",
        ),
        pytest.param(
            {"domain": "random", "sandbox": "box", "grants": ["token"]}, id="grant"
        ),
        pytest.param(
            {"domain": "random", "sandbox": "box", "image": "evil"}, id="image"
        ),
    ],
)
async def test_api_install_refuses_invalid(
    api_client: TestClient, coresys: CoreSys, body: dict
):
    """Test core can name only a domain, a sandbox, a supported network and grants."""
    resp = await api_client.post("/sandboxes/installations", json=body)

    assert resp.status == 400
    assert coresys.sandboxes.installations == []


@pytest.mark.usefixtures("tmp_supervisor_data", "core_installed")
async def test_api_unknown_sandbox(api_client: TestClient):
    """Test starting a sandbox that does not exist."""
    resp = await api_client.post("/sandboxes/nope/start")

    assert resp.status == 404


@pytest.mark.usefixtures("tmp_supervisor_data", "core_installed")
@pytest.mark.parametrize("api_client", [TEST_ADDON_SLUG], indirect=True)
async def test_api_refuses_apps(api_client: TestClient, coresys: CoreSys):
    """Test only core may ask for sandboxes."""
    resp = await api_client.post(
        "/sandboxes/installations", json={"domain": "random", "sandbox": "box"}
    )

    assert resp.status == 401
    assert coresys.sandboxes.installations == []
