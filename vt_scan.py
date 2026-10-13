"""Upload a file to VirusTotal and print the analysis result.

Usage:
    export VT_API_KEY=your_api_key
    python vt_scan.py path/to/file
"""

import os
import sys
import time

import requests

API_URL = "https://www.virustotal.com/api/v3"
MAX_SIMPLE_UPLOAD = 32 * 1024 * 1024  # 32 MB; larger files need an upload URL


def get_api_key():
    key = os.environ.get("VT_API_KEY")
    if not key:
        sys.exit("Set the VT_API_KEY environment variable to your VirusTotal API key.")
    return key


def upload_file(path, headers):
    url = f"{API_URL}/files"
    if os.path.getsize(path) > MAX_SIMPLE_UPLOAD:
        resp = requests.get(f"{API_URL}/files/upload_url", headers=headers)
        resp.raise_for_status()
        url = resp.json()["data"]

    # Let requests build the multipart body and its boundary; do not set
    # content-type by hand or the server cannot parse the upload.
    with open(path, "rb") as f:
        resp = requests.post(
            url, headers=headers, files={"file": (os.path.basename(path), f)}
        )
    resp.raise_for_status()
    return resp.json()["data"]["id"]


def wait_for_analysis(analysis_id, headers, interval=15, timeout=600):
    deadline = time.time() + timeout
    while time.time() < deadline:
        resp = requests.get(f"{API_URL}/analyses/{analysis_id}", headers=headers)
        resp.raise_for_status()
        attributes = resp.json()["data"]["attributes"]
        if attributes["status"] == "completed":
            return attributes
        print(f"Status: {attributes['status']}, waiting {interval}s...")
        time.sleep(interval)
    sys.exit("Timed out waiting for the analysis to finish.")


def main():
    if len(sys.argv) != 2:
        sys.exit(f"Usage: python {sys.argv[0]} <file>")
    path = sys.argv[1]
    if not os.path.isfile(path):
        sys.exit(f"File not found: {path}")

    headers = {"accept": "application/json", "x-apikey": get_api_key()}

    analysis_id = upload_file(path, headers)
    print(f"Uploaded. Analysis ID: {analysis_id}")

    attributes = wait_for_analysis(analysis_id, headers)
    stats = attributes["stats"]
    print("Result:")
    for name, count in stats.items():
        print(f"  {name}: {count}")

    flagged = {
        engine: r["result"]
        for engine, r in attributes["results"].items()
        if r["category"] in ("malicious", "suspicious")
    }
    for engine, result in sorted(flagged.items()):
        print(f"  {engine}: {result}")


if __name__ == "__main__":
    main()
