import csv
import json
import hashlib
import shutil
import zipfile
import zlib

from pathlib import Path
from inspect_pysastbench_archive import HTTPRangeReader


CACHE = Path.home() / ".cache" / "pysastbench"
DESTINATION = CACHE / "selected_cases"


def checksums(path):
    digest = hashlib.sha256()
    crc = 0

    with path.open("rb") as file:
        while chunk := file.read(1024 * 1024):
            digest.update(chunk)
            crc = zlib.crc32(chunk, crc)

    return digest.hexdigest(), crc & 0xFFFFFFFF


def download_member(dataset, member, destination):
    destination.parent.mkdir(parents=True, exist_ok=True)

    # Reuse an existing file only if its size and CRC match.
    if destination.exists():
        digest, crc = checksums(destination)

        if (
            destination.stat().st_size == member.file_size
            and crc == member.CRC
        ):
            print("Already verified:", destination.name)
            return digest

    print("Downloading:", member.filename, flush=True)

    temporary = destination.with_suffix(".zip.part")

    with dataset.open(member) as source:
        with temporary.open("wb") as target:
            shutil.copyfileobj(
                source,
                target,
                length=16 * 1024 * 1024
            )

    digest, crc = checksums(temporary)

    if temporary.stat().st_size != member.file_size:
        raise RuntimeError("Downloaded file size differs")

    if crc != member.CRC:
        raise RuntimeError("Downloaded file CRC differs")

    temporary.replace(destination)

    print(
        f"Verified: {destination.name} "
        f"({member.file_size / 1e6:.2f} MB)"
    )

    return digest


def inspect_snapshot(path, locations):
    with zipfile.ZipFile(path) as snapshot:
        names = snapshot.namelist()

        roots = sorted({
            name.split("/")[0]
            for name in names
        })

        python_files = [
            name for name in names
            if name.endswith(".py")
        ]

        licenses = [
            name for name in names
            if Path(name).name.lower().startswith(
                ("license", "licence", "copying", "notice")
            )
        ]

        print("  Source roots:", roots[:5])
        print("  Python files:", len(python_files))
        print("  License candidates:", licenses[:5])

        for location in locations:
            target = location.split(":", 1)[0].strip()

            matches = [
                name for name in python_files
                if name == target
                or name.endswith("/" + target)
            ]

            print(
                "  Target:", target,
                "| Found:", bool(matches)
            )

        return (
            ";".join(roots),
            len(python_files),
            ";".join(licenses[:10])
        )


def main():
    free_space = shutil.disk_usage("/mnt/c").free

    if free_space < 3 * 1024 ** 3:
        raise SystemExit(
            "Less than 3 GiB free on the Windows drive."
        )

    with (CACHE / "zenodo_record.json").open() as file:
        record = json.load(file)

    archive = next(
        item for item in record["files"]
        if item["key"] == "RealworldDataset.zip"
    )

    with open(
        "documentation/real_world_candidates.csv",
        encoding="utf-8"
    ) as file:
        candidates = [
            row for row in csv.DictReader(file)
            if row["selection_status"] == "provisional"
        ]

    reader = HTTPRangeReader(
        archive["links"]["self"],
        archive["size"]
    )

    manifest = []

    with zipfile.ZipFile(reader) as dataset:
        entries = dataset.infolist()

        for candidate in candidates:
            cve = candidate["cve_id"]
            prefix = f"RealworldDataset/{cve}/"

            print(f"\n===== {cve} =====")

            for variant, suffix in [
                ("vulnerable", "-vul.zip"),
                ("fixed", "-fix.zip")
            ]:
                matches = [
                    entry for entry in entries
                    if entry.filename.startswith(prefix)
                    and entry.filename.endswith(suffix)
                ]

                if len(matches) != 1:
                    raise RuntimeError(
                        f"Unexpected archive count for {cve}"
                    )

                member = matches[0]

                destination = (
                    DESTINATION
                    / cve
                    / Path(member.filename).name
                )

                digest = download_member(
                    dataset,
                    member,
                    destination
                )

                roots, file_count, licenses = inspect_snapshot(
                    destination,
                    candidate["vulnerability_location"].split(";")
                )

                manifest.append({
                    "cve_id": cve,
                    "cwe": candidate["cwe"],
                    "variant": variant,
                    "archive_member": member.filename,
                    "size_bytes": member.file_size,
                    "crc32": f"{member.CRC:08x}",
                    "sha256": digest,
                    "source_roots": roots,
                    "python_files": file_count,
                    "license_candidates": licenses
                })

    output = Path(
        "documentation/real_world_archive_manifest.csv"
    )

    with output.open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=manifest[0].keys()
        )
        writer.writeheader()
        writer.writerows(manifest)

    print("\nVerified snapshots:", len(manifest))
    print("Manifest saved:", output)


if __name__ == "__main__":
    main()