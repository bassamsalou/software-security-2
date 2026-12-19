import csv
import json
import urllib.request
import zipfile

from collections import Counter
from pathlib import Path


class HTTPRangeReader:

    def __init__(self, url, size):
        self.url = url
        self.size = size
        self.position = 0

    def tell(self):
        return self.position

    def seekable(self):
        return True

    def readable(self):
        return True

    def seek(self, offset, whence=0):
        if whence == 0:
            position = offset
        elif whence == 1:
            position = self.position + offset
        elif whence == 2:
            position = self.size + offset
        else:
            raise ValueError("Invalid seek mode")

        if position < 0:
            raise ValueError("Invalid file position")

        self.position = position
        return self.position

    def read(self, size=-1):
        remaining = self.size - self.position

        if size < 0:
            size = remaining

        size = min(size, remaining)

        if size <= 0:
            return b""

        # Avoid accidentally downloading large parts of the archive.
        if size > 128 * 1024 * 1024:
            raise ValueError("Requested range exceeds 128 MB")

        start = self.position
        end = start + size - 1

        request = urllib.request.Request(
            self.url,
            headers={
                "Range": f"bytes={start}-{end}",
                "Accept-Encoding": "identity"
            }
        )

        with urllib.request.urlopen(request, timeout=120) as response:
            if response.status != 206:
                raise RuntimeError(
                    "Server did not return partial content"
                )

            expected = f"bytes {start}-{end}/{self.size}"

            if response.headers.get("Content-Range") != expected:
                raise RuntimeError("Unexpected content range")

            data = response.read(size + 1)

        if len(data) != size:
            raise RuntimeError("Incomplete HTTP range")

        self.position += len(data)
        return data


def main():
    record_path = (
        Path.home()
        / ".cache"
        / "pysastbench"
        / "zenodo_record.json"
    )

    with record_path.open(encoding="utf-8") as file:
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

    print("Reading remote ZIP index...")

    with zipfile.ZipFile(reader) as dataset:
        entries = dataset.infolist()

        print("Total archive entries:", len(entries))

        print("\nTop-level directories:")

        for name, count in Counter(
            entry.filename.split("/")[0]
            for entry in entries
        ).most_common(10):
            print(name, count)

        print("\nCandidate CVE locations:")

        for candidate in candidates:
            cve = candidate["cve_id"]

            matches = [
                entry for entry in entries
                if cve.lower() in entry.filename.lower()
            ]

            total_size = sum(
                entry.file_size for entry in matches
            )

            print(f"\n{cve}: {len(matches)} entries")
            print(f"Uncompressed size: {total_size / 1e6:.2f} MB")

            for entry in matches[:5]:
                print(" ", entry.filename)


if __name__ == "__main__":
    main()