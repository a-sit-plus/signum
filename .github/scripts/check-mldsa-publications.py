"""Check the staged ML-DSA variants, Modulator metadata and embedded Swift libraries."""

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


def check_carrier(variants, expected):
    metadata = next(variant for variant in variants if variant["name"] == "metadataApiElements")
    # Modulator 0.1.0 stores its carrier declaration as Java properties in this attribute.
    properties = dict(
        line.split("=", 1)
        for line in metadata["attributes"]["at.asitplus.modulation.v0.carrier"].splitlines()
        if line and not line.startswith(("#", "!"))
    )
    actual = {
        properties[f"{prefix}.artifact"]: (
            properties[f"{prefix}.group"], properties[f"{prefix}.version.preferredVersion"]
        )
        for prefix in ("carriers.0", "carriers.1", "signal")
    }
    if properties["signal.artifact"] != "supreme-mldsa" or actual != expected:
        raise ValueError(f"Unexpected Modulator declaration: {actual}")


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

    expected_carriers = {
        artifact: ("at.asitplus.signum", version)
        for artifact, version in (
            ("indispensable-mldsa", data_version),
            ("supreme", operation_version),
            ("supreme-mldsa", operation_version),
        )
    }
    check_carrier(module_metadata(repository, "indispensable-mldsa", data_version), expected_carriers)
    check_carrier(module_metadata(repository, "supreme", operation_version), expected_carriers)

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
