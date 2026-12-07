"""What a sandbox's builder runs, in core's image, under the sandbox's egress policy.

It fetches each Marketplace member at its recorded commit, then resolves every member's
requirements together against the versions core pins, so one process can import them all
and the guest keeps core's own versions. Releases younger than the release hold are left
out. Nothing it runs reaches core: it writes only its output folder, which the guest mounts
read-only once the build succeeded.
"""

# Days a release must have been public before a builder installs it.
RELEASE_HOLD_DAYS = 7

BUILD_SCRIPT = """\
import json, os, pathlib, shutil, subprocess, sys

plan = json.loads(os.environ["BUILD_PLAN"])
out = pathlib.Path("/out")
code, site = out / "code", out / "site-packages"
code.mkdir()
site.mkdir()
core = pathlib.Path("/usr/src/homeassistant/homeassistant")
requirements, manifests = [], {}
for member in plan:
    domain, installation_id = member["domain"], member["installation_id"]
    if "repository" in member:
        src = pathlib.Path("/tmp/src") / installation_id
        subprocess.run(
            ["git", "clone", "--quiet", "--filter=blob:none", "--no-checkout",
             member["repository"], str(src)],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(src), "-c", "advice.detachedHead=false", "checkout",
             "--quiet", member["ref"]],
            check=True,
        )
        integration = src / "custom_components" / domain
        manifest = json.loads((integration / "manifest.json").read_text())
        if manifest.get("domain") != domain:
            sys.exit(f"{member['repository']} at {member['ref']} has no integration {domain}")
        shutil.copytree(integration, code / installation_id / domain, symlinks=True)
    else:
        manifest = json.loads((core / "components" / domain / "manifest.json").read_text())
    requirements += manifest.get("requirements", [])
    manifests[installation_id] = {
        "name": str(manifest.get("name", domain)),
        "version": str(manifest.get("version", "")),
    }
(out / "requirements.txt").write_text("".join(f"{r}\\n" for r in requirements))
(out / "manifests.json").write_text(json.dumps(manifests))
if requirements:
    subprocess.run(
        ["uv", "pip", "install", "--python", sys.executable, "--target", str(site),
         "--exclude-newer", os.environ["CUTOFF"],
         "-c", str(core / "package_constraints.txt"),
         "-r", str(out / "requirements.txt")],
        check=True,
    )
print("built", ", ".join(member["domain"] for member in plan))
"""
