"""Check the staged ML-DSA variants and the embedded Swift libraries."""

import json
from pathlib import Path
import sys
from xml.etree import ElementTree
from zipfile import ZipFile


def module_metadata(repository, artifact, version):
    directory = repository / artifact / version
    filenames = {"pom": f"{artifact}-{version}.pom", "module": f"{artifact}-{version}.module"}
    if version.endswith("-SNAPSHOT"):
        snapshot = ElementTree.parse(directory / "maven-metadata.xml")
        for node in snapshot.findall(".//snapshotVersion"):
            extension = node.findtext("extension")
            if extension in filenames and node.find("classifier") is None:
                filenames[extension] = f"{artifact}-{node.findtext('value')}.{extension}"
    if not (directory / filenames["pom"]).is_file():
        raise ValueError(f"Missing POM for {artifact}:{version}")
    return json.loads((directory / filenames["module"]).read_text())["variants"]


def target_artifacts(variants):
    return {variant["available-at"]["module"] for variant in variants if "available-at" in variant}


def main():
    repository = Path(sys.argv[1]) / "at/asitplus/signum"
    versions = dict(
        line.split("=", 1)
        for line in Path(sys.argv[2]).read_text().splitlines()
        if line.startswith(("indispensableVersion=", "supremeVersion="))
    )
    data_version = versions["indispensableVersion"]
    operation_version = versions["supremeVersion"]

    for base, addon, version in (
        ("indispensable", "indispensable-mldsa", data_version),
        ("supreme", "supreme-mldsa", operation_version),
    ):
        base_targets = target_artifacts(module_metadata(repository, base, version))
        addon_targets = target_artifacts(module_metadata(repository, addon, version))
        expected = {target.replace(base, addon, 1) for target in base_targets}
        if addon_targets != expected or not addon_targets:
            raise ValueError(f"{addon} targets differ from {base}: expected {expected}, found {addon_targets}")
        for artifact in addon_targets:
            module_metadata(repository, artifact, version)

    for target in ("iosarm64", "iossimulatorarm64"):
        directory = repository / f"supreme-mldsa-{target}" / operation_version
        for library in directory.glob("*.klib"):
            with ZipFile(library) as archive:
                if any(entry.endswith("/libMlDsaSwift.a") for entry in archive.namelist()):
                    break
        else:
            raise ValueError(f"{directory} is missing the embedded ML-DSA Swift library")


if __name__ == "__main__":
    main()
