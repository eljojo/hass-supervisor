"""Test the sandbox manager and its guests."""

from ipaddress import IPv4Address
import json
from pathlib import Path
import re
from unittest.mock import ANY, MagicMock, PropertyMock, patch

from aiodocker.containers import DockerContainer
from awesomeversion import AwesomeVersion
import pytest

from supervisor.coresys import CoreSys
from supervisor.docker.const import Capabilities, DockerMount, MountType
from supervisor.docker.manager import CommandReturn, DockerAPI, ExecReturn
from supervisor.docker.sandbox import (
    DockerSandbox,
    DockerSandboxBuilder,
    DockerSandboxNetwork,
)
from supervisor.exceptions import DockerError, SandboxError, SandboxNotFound
from supervisor.homeassistant.const import LANDINGPAGE
from supervisor.sandboxes import Sandboxes
from supervisor.sandboxes.validate import SCHEMA_SANDBOX_RECORD


@pytest.fixture(autouse=True)
def fixture_no_build(request: pytest.FixtureRequest):
    """Stand in for the builder, unless a test builds for real."""
    if request.node.get_closest_marker("real_build"):
        yield
        return

    async def stand_in(manager: Sandboxes, sandbox: dict) -> dict:
        return {
            installation_id: {"name": "", "version": ""}
            for installation_id in sandbox["installations"]
        }

    with (
        patch.object(Sandboxes, "_build", autospec=True, side_effect=stand_in),
        patch.object(DockerSandbox, "is_running", return_value=False),
    ):
        yield


@pytest.fixture(autouse=True)
def fixture_memory(request: pytest.FixtureRequest):
    """Give the host ample memory, unless a test sets its own."""
    with patch(
        "supervisor.sandboxes.read_memory",
        return_value={"total": 4 * 2**30, "available": 3 * 2**30},
    ) as memory:
        yield memory


@pytest.fixture(name="core_installed")
def fixture_core_installed(coresys: CoreSys) -> None:
    """Have a core release installed, whose image sandboxes run."""
    coresys.homeassistant.version = AwesomeVersion("2027.1.0")


@pytest.mark.usefixtures("tmp_supervisor_data", "core_installed")
async def test_install_places_core_integration(coresys: CoreSys):
    """Test a core integration is recorded in a new sandbox, as core reads it."""
    installation = await coresys.sandboxes.install("random", "box", "none", [])

    assert installation == {
        "installation_id": ANY,
        "domain": "random",
        "name": "random",
        "version": "2027.1.0",
        "grants": [],
        "source": "core",
    }
    assert coresys.sandboxes.installations == [installation]
    assert coresys.sandboxes.sandboxes == [
        {
            "id": "box",
            "network": "none",
            "internet": "none",
            "local": "none",
            "hosts": [],
            "lan_allow": [],
            "installations": [installation["installation_id"]],
        }
    ]


@pytest.mark.usefixtures("tmp_supervisor_data", "core_installed")
async def test_install_refuses_a_second_installation(coresys: CoreSys):
    """Test one domain is sandboxed once."""
    await coresys.sandboxes.install("random", "box", "none", [])

    with pytest.raises(SandboxError, match="random is already sandboxed"):
        await coresys.sandboxes.install("random", "other", "none", [])


@pytest.mark.usefixtures("tmp_supervisor_data", "path_extern", "core_installed")
async def test_remove_last_installation_removes_sandbox(coresys: CoreSys):
    """Test a sandbox left empty is stopped and its folders removed."""
    installation = await coresys.sandboxes.install("random", "box", "none", [])
    with patch.object(DockerSandbox, "run"):
        await coresys.sandboxes.load()
    config = coresys.sandboxes.path / "guests" / "box" / "config"
    assert config.is_dir()

    with patch.object(DockerSandbox, "stop") as stop:
        await coresys.sandboxes.remove(installation["installation_id"])

    stop.assert_called_once()
    assert coresys.sandboxes.sandboxes == []
    assert coresys.sandboxes.installations == []
    assert not config.exists()
    with pytest.raises(SandboxNotFound):
        await coresys.sandboxes.remove(installation["installation_id"])


@pytest.mark.usefixtures("tmp_supervisor_data", "path_extern", "core_installed")
async def test_guest_runs_from_fixed_template(
    coresys: CoreSys, container: DockerContainer
):
    """Test a guest runs core's image confined, with only its two mounts."""
    await coresys.sandboxes.install("random", "box", "none", [])

    with (
        patch.object(DockerAPI, "run", return_value=container.show.return_value) as run,
        patch.object(DockerSandbox, "is_running", return_value=False),
    ):
        await coresys.sandboxes.start("box")

    run.assert_called_once()
    assert run.call_args.args == (coresys.homeassistant.image,)
    kwargs = run.call_args.kwargs
    assert kwargs["tag"] == "2027.1.0"
    assert kwargs["name"] == "sandbox_box"
    assert kwargs["network_mode"] == "none"
    assert kwargs["dns"] is False
    assert kwargs["user"] == "1000:100"
    assert kwargs["read_only"] is True
    assert kwargs["cap_drop"] == [Capabilities.ALL]
    assert "cap_add" not in kwargs
    assert "privileged" not in kwargs
    assert kwargs["security_opt"] == ["no-new-privileges"]
    assert kwargs["skip_cidfile"] is True
    assert "environment" in kwargs
    assert "SUPERVISOR_TOKEN" not in kwargs["environment"]
    assert kwargs["mounts"] == [
        DockerMount(
            type=MountType.BIND,
            source="/mnt/data/supervisor/sandbox/guests/box/config",
            target="/config",
            read_only=False,
        ),
        DockerMount(
            type=MountType.BIND,
            source="/mnt/data/supervisor/sandbox/sock/box",
            target="/relay",
            read_only=True,
        ),
        DockerMount(
            type=MountType.BIND,
            source="/mnt/data/supervisor/sandbox/deps/box/site-packages",
            target="/deps",
            read_only=True,
        ),
    ]
    assert kwargs["command"][-2:] == ["--satellite", "--skip-pip"]
    config = coresys.sandboxes.path / "guests" / "box" / "config"
    assert (config.stat().st_uid, config.stat().st_gid) == (1000, 100)
    yaml = config / "configuration.yaml"
    assert yaml.read_text() == "homeassistant:\n  name: Satellite\n"
    assert (yaml.stat().st_uid, yaml.stat().st_gid) == (1000, 100)


@pytest.mark.usefixtures("tmp_supervisor_data")
@pytest.mark.parametrize("version", [None, LANDINGPAGE])
async def test_start_refused_without_core(
    coresys: CoreSys, version: AwesomeVersion | None
):
    """Test a sandbox is not started while there is no core image to run."""
    coresys.homeassistant.version = AwesomeVersion("2027.1.0")
    await coresys.sandboxes.install("random", "box", "none", [])
    coresys.homeassistant.version = version

    with pytest.raises(SandboxError, match="not installed"):
        await coresys.sandboxes.start("box")


@pytest.mark.usefixtures("tmp_supervisor_data", "core_installed")
async def test_record_is_core_format(coresys: CoreSys, tmp_path: Path):
    """Test the data file is the record core reads: its sandboxes and installations."""
    sandboxes = Sandboxes(coresys)
    sandboxes._file = tmp_path / "installations.json"
    await sandboxes.load_config()
    await sandboxes.install("random", "box", "none", ["location"])

    record = json.loads(sandboxes._file.read_text())
    assert record == {
        "sandboxes": [
            {
                "id": "box",
                "network": "none",
                "internet": "none",
                "local": "none",
                "hosts": [],
                "lan_allow": [],
                "installations": [ANY],
            }
        ],
        "installations": [
            {
                "installation_id": ANY,
                "domain": "random",
                "name": "random",
                "version": "2027.1.0",
                "grants": ["location"],
                "source": "core",
            }
        ],
    }


@pytest.fixture(name="supervisor_image")
def fixture_supervisor_image(coresys: CoreSys) -> None:
    """Have the Supervisor's own image known, which a sandbox's namespace runs."""
    coresys.supervisor.instance._meta["Config"]["Image"] = (
        "ghcr.io/home-assistant/amd64-hassio-supervisor:latest"
    )


@pytest.mark.usefixtures(
    "tmp_supervisor_data", "path_extern", "core_installed", "supervisor_image"
)
async def test_internet_sandbox_loads_policy_before_guest(
    coresys: CoreSys, container: DockerContainer
):
    """Test a sandbox with network joins a namespace whose policy is loaded first."""
    await coresys.sandboxes.install("random", "box", "internet", [])
    calls: list[str] = []

    async def run_inside(name: str, command: str) -> ExecReturn:
        calls.append(f"check {name} {command}")
        return ExecReturn(0, b"")

    async def run(image: str, **kwargs) -> dict:
        calls.append(f"run {kwargs['name']}")
        return container.show.return_value

    with (
        patch.object(DockerAPI, "run", side_effect=run) as docker_run,
        patch.object(DockerAPI, "container_run_inside", side_effect=run_inside),
        patch.object(DockerSandbox, "is_running", return_value=False),
        patch.object(DockerSandboxNetwork, "is_running", return_value=False),
    ):
        await coresys.sandboxes.start("box")

    assert calls == [
        "run sandbox_box_net",
        "check sandbox_box_net nft list table inet hsbx",
        "run sandbox_box",
    ]
    namespace, guest = (call.kwargs for call in docker_run.call_args_list)
    assert docker_run.call_args_list[0].args == (
        "ghcr.io/home-assistant/amd64-hassio-supervisor",
    )
    # The reference the running Supervisor was started from, not its version's tag
    assert namespace["tag"] == "latest"
    assert namespace["network_mode"] == "sandbox_box_net"
    assert namespace["cap_drop"] == [Capabilities.ALL]
    assert namespace["cap_add"] == [Capabilities.NET_ADMIN]
    assert namespace["read_only"] is True
    assert namespace["mounts"] == [
        DockerMount(
            type=MountType.BIND,
            source="/mnt/data/supervisor/sandbox/network/box",
            target="/net",
            read_only=False,
        )
    ]
    assert namespace["entrypoint"][-1].endswith('exec python3 -c "$NETNS"')
    assert (
        "reject with icmpx admin-prohibited" in namespace["environment"]["EGRESS_RULES"]
    )
    assert guest["network_mode"] == "container:sandbox_box_net"
    # Docker refuses a hostname with another container's namespace
    assert guest["hostname"] is None
    assert guest["cap_drop"] == [Capabilities.ALL]
    assert "cap_add" not in guest


@pytest.mark.usefixtures(
    "tmp_supervisor_data", "path_extern", "core_installed", "supervisor_image"
)
async def test_guest_not_started_without_policy(
    coresys: CoreSys, container: DockerContainer
):
    """Test the guest never starts when its namespace's policy did not load."""
    await coresys.sandboxes.install("random", "box", "internet", [])

    with (
        patch.object(
            DockerAPI, "run", return_value=container.show.return_value
        ) as docker_run,
        patch.object(
            DockerAPI, "container_run_inside", return_value=ExecReturn(1, b"")
        ),
        patch.object(DockerSandboxNetwork, "is_running", return_value=False),
        patch.object(DockerSandboxNetwork, "stop") as stop_namespace,
        patch("supervisor.docker.sandbox.asyncio.sleep"),
        pytest.raises(DockerError, match="Egress policy of sandbox box"),
    ):
        await coresys.sandboxes.start("box")

    assert [call.kwargs["name"] for call in docker_run.call_args_list] == [
        "sandbox_box_net"
    ]
    # Once before creating it, as for any container, and once when the policy is missing
    assert stop_namespace.call_count == 2


REPOSITORY = "https://github.com/example/ha-thing"
REF = "a" * 40


@pytest.mark.real_build
@pytest.mark.usefixtures("tmp_supervisor_data", "path_extern", "core_installed")
async def test_install_builds_marketplace_integration(coresys: CoreSys):
    """Test a Marketplace member is built at its commit, under the egress policy."""
    builds: list[dict] = []

    async def build(namespace: str, staging: str, plan: str, cutoff: str):
        builds.append({"namespace": namespace, "staging": staging, "plan": plan})
        out = coresys.sandboxes.path / "deps" / staging
        (installation_id,) = (m["installation_id"] for m in json.loads(plan))

        def write() -> None:
            (out / "site-packages").mkdir()
            (out / "manifests.json").write_text(
                json.dumps({installation_id: {"name": "Thing", "version": "1.2.3"}})
            )

        await coresys.run_in_executor(write)
        return CommandReturn(0, ["built thing\n"])

    with (
        patch.object(DockerSandboxNetwork, "run") as namespace_run,
        patch.object(DockerSandboxNetwork, "stop") as namespace_stop,
        patch.object(DockerSandboxBuilder, "build", side_effect=build),
        patch.object(DockerSandbox, "is_running", return_value=False),
    ):
        installation = await coresys.sandboxes.install(
            "thing", "box", "none", [], repository=REPOSITORY, ref=REF
        )

    namespace_run.assert_called_once()
    # A sandbox without network gets its namespace only for the build
    namespace_stop.assert_called_once()
    assert builds[0]["namespace"] == "sandbox_box_net"
    assert json.loads(builds[0]["plan"]) == [
        {
            "installation_id": installation["installation_id"],
            "domain": "thing",
            "repository": REPOSITORY,
            "ref": REF,
        }
    ]
    assert installation | {"installation_id": ANY} == {
        "installation_id": ANY,
        "domain": "thing",
        "name": "Thing",
        "version": "1.2.3",
        "grants": [],
        "source": "git",
        "repository": REPOSITORY,
        "ref": REF,
    }
    assert (coresys.sandboxes.path / "deps" / "box" / "manifests.json").exists()
    assert not (coresys.sandboxes.path / "deps" / "box.new").exists()


@pytest.mark.real_build
@pytest.mark.usefixtures("tmp_supervisor_data", "path_extern", "core_installed")
async def test_failed_build_records_nothing(coresys: CoreSys):
    """Test an integration that does not build is not recorded, nor its sandbox."""
    with (
        patch.object(DockerSandboxNetwork, "run"),
        patch.object(DockerSandboxNetwork, "stop"),
        patch.object(
            DockerSandboxBuilder,
            "build",
            return_value=CommandReturn(1, ["fatal: repository not found\n"]),
        ),
        patch.object(DockerSandbox, "is_running", return_value=False),
        pytest.raises(SandboxError, match="repository not found"),
    ):
        await coresys.sandboxes.install(
            "thing", "box", "none", [], repository=REPOSITORY, ref=REF
        )

    assert coresys.sandboxes.installations == []
    assert coresys.sandboxes.sandboxes == []
    assert not (coresys.sandboxes.path / "deps" / "box.new").exists()


@pytest.mark.usefixtures("tmp_supervisor_data", "path_extern", "core_installed")
async def test_guest_mounts_build_read_only(
    coresys: CoreSys, container: DockerContainer
):
    """Test the guest imports the build's packages and code, read-only."""
    installation = await coresys.sandboxes.install(
        "thing", "box", "none", [], repository=REPOSITORY, ref=REF
    )

    with patch.object(
        DockerAPI, "run", return_value=container.show.return_value
    ) as docker_run:
        await coresys.sandboxes.start("box")

    kwargs = docker_run.call_args.kwargs
    assert kwargs["environment"]["PYTHONPATH"] == "/deps"
    assert kwargs["mounts"][2:] == [
        DockerMount(
            type=MountType.BIND,
            source="/mnt/data/supervisor/sandbox/deps/box/site-packages",
            target="/deps",
            read_only=True,
        ),
        DockerMount(
            type=MountType.BIND,
            source=f"/mnt/data/supervisor/sandbox/deps/box/code/{installation['installation_id']}/thing",
            target="/config/custom_components/thing",
            read_only=True,
        ),
    ]


HOST = IPv4Address("192.168.1.10")


@pytest.mark.usefixtures(
    "tmp_supervisor_data", "path_extern", "core_installed", "supervisor_image"
)
async def test_lan_sandbox_runs_grant_agent(
    coresys: CoreSys, container: DockerContainer
):
    """Test a lan sandbox lets its fixed addresses through and applies core's grants."""
    await coresys.sandboxes.install("onkyo", "box", "lan", [], allow=["192.168.1.50"])

    with (
        patch.object(DockerAPI, "run", return_value=container.show.return_value) as run,
        patch.object(
            DockerAPI, "container_run_inside", return_value=ExecReturn(0, b"")
        ),
        patch.object(DockerSandboxNetwork, "is_running", return_value=False),
        patch.object(
            Sandboxes, "_host_addresses", new=PropertyMock(return_value=[HOST])
        ),
    ):
        await coresys.sandboxes.start("box")

    namespace = run.call_args_list[0].kwargs
    assert namespace["environment"]["GRANTS"] == "1"
    # Docker refuses a bind mount whose source is missing
    assert (coresys.sandboxes.path / "network" / "box").is_dir()
    assert namespace["mounts"] == [
        DockerMount(
            type=MountType.BIND,
            source="/mnt/data/supervisor/sandbox/network/box",
            target="/net",
            read_only=False,
        )
    ]
    assert namespace["environment"]["NEVER"] == "172.16.0.0/12,192.168.1.10/32"
    rules = namespace["environment"]["EGRESS_RULES"]
    assert "elements = { 172.16.0.0/12, 192.168.1.10/32 }" in rules
    assert "    ip daddr 192.168.1.50 accept\n" in rules
    # Core and the host are refused before any address the owner allowed
    assert rules.index("ip daddr @never reject") < rules.index("192.168.1.50 accept")


@pytest.mark.usefixtures(
    "tmp_supervisor_data", "path_extern", "core_installed", "supervisor_image"
)
async def test_internet_sandbox_applies_no_grants(
    coresys: CoreSys, container: DockerContainer
):
    """Test a sandbox with no local access applies no grants and allows no address."""
    await coresys.sandboxes.install("feedreader", "box", "internet", [])

    with (
        patch.object(DockerAPI, "run", return_value=container.show.return_value) as run,
        patch.object(
            DockerAPI, "container_run_inside", return_value=ExecReturn(0, b"")
        ),
        patch.object(DockerSandboxNetwork, "is_running", return_value=False),
        patch.object(
            Sandboxes, "_host_addresses", new=PropertyMock(return_value=[HOST])
        ),
    ):
        await coresys.sandboxes.start("box")

    namespace = run.call_args_list[0].kwargs
    assert namespace["environment"]["GRANTS"] == "0"
    assert namespace["environment"]["INTERNET"] == "all"
    assert not re.search(
        r"ip daddr [0-9.]+ accept", namespace["environment"]["EGRESS_RULES"]
    )


@pytest.mark.usefixtures("tmp_supervisor_data", "core_installed")
@pytest.mark.parametrize(
    ("network", "allow", "message"),
    [
        pytest.param("lan", ["192.168.1.10"], "never reaches", id="the host"),
        pytest.param("lan", ["172.30.32.1"], "never reaches", id="hassio network"),
        pytest.param(
            "internet", ["192.168.1.50"], "Only a sandbox", id="no local access"
        ),
    ],
)
async def test_install_refuses_allow(
    coresys: CoreSys, network: str, allow: list[str], message: str
):
    """Test an allowed address is never core's, the host's or the Supervisor's."""
    with (
        patch.object(
            Sandboxes, "_host_addresses", new=PropertyMock(return_value=[HOST])
        ),
        pytest.raises(SandboxError, match=message),
    ):
        await coresys.sandboxes.install("onkyo", "box", network, [], allow=allow)

    assert coresys.sandboxes.sandboxes == []


@pytest.mark.usefixtures("tmp_supervisor_data", "core_installed")
async def test_no_new_sandbox_without_memory(
    coresys: CoreSys, fixture_memory: MagicMock
):
    """Test a new sandbox is refused when the host would be left almost no memory.

    An integration placed in an existing sandbox adds no process, so it is accepted.
    """
    await coresys.sandboxes.install("random", "box", "none", [])
    fixture_memory.return_value = {"total": 4 * 2**30, "available": 400 * 2**20}

    with pytest.raises(SandboxError, match="Not enough memory"):
        await coresys.sandboxes.install("met", "other", "none", [])
    await coresys.sandboxes.install("met", "box", "none", [])

    assert [s["id"] for s in coresys.sandboxes.sandboxes] == ["box"]
    assert len(coresys.sandboxes.installations) == 2


@pytest.mark.usefixtures("tmp_supervisor_data", "core_installed")
async def test_install_with_named_hosts(coresys: CoreSys):
    """Test a sandbox limited to named hosts records them; others refuse a list."""
    await coresys.sandboxes.install(
        "feedreader",
        "box",
        "none",
        [],
        internet="hosts",
        hosts=["www.home-assistant.io", "*.example.com"],
    )
    (sandbox,) = coresys.sandboxes.sandboxes
    assert (sandbox["internet"], sandbox["local"], sandbox["network"]) == (
        "hosts",
        "none",
        "internet",
    )
    assert sandbox["hosts"] == ["*.example.com", "www.home-assistant.io"]

    with pytest.raises(SandboxError, match="limited to named hosts"):
        await coresys.sandboxes.install(
            "met", "other", "internet", [], hosts=["api.met.no"]
        )


@pytest.mark.usefixtures("tmp_supervisor_data", "core_installed")
async def test_set_access(coresys: CoreSys):
    """Test core narrows a sandbox's access; a running guest restarts under it."""
    await coresys.sandboxes.install("feedreader", "box", "internet", [])

    with (
        patch.object(DockerSandbox, "is_running", return_value=True),
        patch.object(Sandboxes, "_stop") as stop,
        patch.object(Sandboxes, "start") as start,
    ):
        await coresys.sandboxes.set_access(
            "box", internet="hosts", hosts=["www.home-assistant.io"]
        )

    (sandbox,) = coresys.sandboxes.sandboxes
    assert (sandbox["internet"], sandbox["hosts"], sandbox["local"]) == (
        "hosts",
        ["www.home-assistant.io"],
        "none",
    )
    stop.assert_called_once_with("box")
    start.assert_called_once_with("box")

    # Back to the whole internet: no list of hosts is kept
    with patch.object(DockerSandbox, "is_running", return_value=False):
        await coresys.sandboxes.set_access("box", internet="all")
    assert (sandbox["internet"], sandbox["hosts"]) == ("all", [])


def test_old_record_reads_as_access():
    """Test a sandbox recorded with only a network shorthand gets its access."""
    record = SCHEMA_SANDBOX_RECORD(
        {"sandboxes": [{"id": "box", "network": "lan", "installations": []}]}
    )
    (sandbox,) = record["sandboxes"]
    assert (sandbox["internet"], sandbox["local"], sandbox["hosts"]) == (
        "all",
        "granted",
        [],
    )
