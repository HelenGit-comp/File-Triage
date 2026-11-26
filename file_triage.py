import csv
import datetime
import hashlib
import os
import sys

def load_reference_hashes(csv_path) :
    """Load known SHA-256 hashes and labels from the reference CSV  into a dictionary."""
    reference_hashes = {}
    try:
        with open(csv_path, mode="r", encoding="utf-8") as file:
            reader = csv .DictReader(file)
            for row in reader:
                sha256_val = row.get("sha256","").strip().lower()
                label_val = row.get("label","").strip()
                if sha256_val:
                    reference_hashes[sha256_val]=label_val
    except FileNotFoundError as error:
        print( f"[Error] Could not read reference CSV : {error}")
    return reference_hashes

def calculate_sha256(file_path):
    """Calculate the SHA-256 hash of a file in chunks to handle any file size safely."""
    sha256_hash =hashlib.sha256()
    with open (file_path, "rb") as file:
        for chunk in iter (lambda : file.read(4096), b""):
            sha256_hash.update(chunk)
    return sha256_hash.hexdigest()

def triage_folder(target_folder, reference_hashes):
    """Scan all target sample files in the folder, extract metadata and classify hashes"""
    results = []
    ignored_files = {
        "hashes_reference.csv",
        "readme.txt",
        "readme.md,"
        "triage_report.csv",
        os.path.basename(__file__).lower(),
    }

    if not os.path.isdir(target_folder):
        raise FileNotFoundError(
            f"Target directory '{target_folder}' does not exist"
        )
    for entry in sorted (os.listdir(target_folder)):
        if entry.lower () in ignored_files:
            continue

        full_path =os.path.join (target_folder,entry)
        if not os.path.isfile(full_path):
            continue

        try:
            stats = os.stat(full_path)
            size_bytes= stats.st_size
            mod_time =datetime.datetime.fromtimestamp(stats.st_mtime).strftime(
                "%Y-%m-%d %H:%M:%S:"
            )
            _, extension = os.path.splitext(entry)
            file_hash = calculate_sha256(full_path)

            if file_hash in reference_hashes:
                status = f"KNOWN/REFERENCE MATCH ({reference_hashes[file_hash]})"
            else:
                status ="UNKNOWN"

            results.append({
                "filename":entry,
                "extension": extension if extension else "None",
                "size_bytes":size_bytes,
                "last_modified": mod_time,
                "sha256":file_hash,
                "status":status,
            })

        except PermissionError:
            print(f"[WARNING] Permission denied reading '{entry}'. skipping.")
        except Exception as error:
            print(f"[WARNING] Failedto process '{entry}': {error}")

    return results

def find_duplicates(results):
    """Group files by identical SHA-256 hash to detect duplicates with different names"""
    hash_groups ={}
    for item in results:
        file_hash = item["sha256"]
        hash_groups.setdefault(file_hash, []).append(item["filename"])

    duplicates = {h: files for h, files in hash_groups.items()if len(files) > 1}
    return duplicates


def generate_report(results, duplicates, output_csv = "triage_report.csv"):
    """Print a clean analyst triagesummaryto console and exportresultsto CSV"""
    print("\n" + "=" * 70)
    print("CYBERSECURITY FILE TRIAGE AND HASH ANALYSIS REPORT")

    if not results:
        print("No sample files found to analyse")
        return

    for item in results:
        print(f"File:    {item['filename']}")
        print(f"Extension    {item['extension']} | Size: {item['size_bytes']} bytes | Modifies: {item['last_modified']}")
        print(f"SHA-256:   {item['sha256']}")
        print(f"Classification: {item['status']}")
        print("-" *70)

    print("\nDuplicate HASH SUMMARY:")
    if duplicates:
        for file_hash, filenames in duplicates.items():
            print( f"-> Shared SHA-256 ({file_hash[:16]}...): {', '.join(filenames)}")

    else:
        print("-> No duplicatefile detected")

    try:
        with open (output_csv, mode="w" , newline="", encoding ="utf-8") as file:
            fieldnames =[
                "filename",
                "extension",
                "size_bytes",
                "last_modified",
                "sha256",
                "status"
            ]
            writer =csv.DictWriter(file, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(results)
        print(f"\n[SUCCESS] Triage reportsaved to '{output_csv}'.")
    except Exception as error:
        print(f"\n[ERROR] Failed to write CSV report: {error}")


def main():
    if len(sys.argv) > 1:
        target_folder = sys.argv[1]
    else:
        target_folder ="."

    reference_csv = os.path.join(target_folder, "hashes_reference.csv")
    print(f"Starting file triageon folder: '{os.path.abspath(target_folder)}")

    try:
        reference_hashes = load_reference_hashes(reference_csv)
        results =triage_folder(target_folder, reference_hashes)
        duplicates =find_duplicates(results)
        generate_report(results, duplicates)

    except FileNotFoundError as error:
        print(f"[CRITICAL ERROR ] {error}")

    except Exception as error:
        print(f"[CRITICAL ERROR] Unexpected failure: {error}")


if __name__ == "__main__" :
    main()