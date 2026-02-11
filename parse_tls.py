#!/usr/bin/env python3

import subprocess
import csv
import re
import signal
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed

# CSV file to store the results
CSV_FILE = "tls_results.csv"

# Function to run the CLI command with a timeout
def run_cli_command(host, timeout=10):
    try:
        # Run the CLI command
        result = subprocess.run(
            ["cert", "tls", "--plain", host],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout
        )
        return result.stdout
    except subprocess.TimeoutExpired:
        return "TIMEOUT"
    except Exception as e:
        return f"ERROR: {str(e)}"

# Function to parse the CLI output
def parse_cli_output(output, host):
    if output == "TIMEOUT":
        return {"host": host, "error": "Timeout"}
    elif output.startswith("ERROR:"):
        return {"host": host, "error": output}
    
    # Initialize the result dictionary
    result = {"host": host}
    
    # Parse TLS versions
    tls_versions = {
        "TLS 1.0": "Not Supported",
        "TLS 1.1": "Not Supported",
        "TLS 1.2": "Not Supported",
        "TLS 1.3": "Not Supported"
    }
    
    # Extract TLS version support
    for version in tls_versions.keys():
        pattern = re.compile(rf"{version}: \[(OK|X)\] (Supported|Not Supported)")
        match = pattern.search(output)
        if match:
            tls_versions[version] = match.group(2)
    
    # Add TLS versions to the result
    for version, status in tls_versions.items():
        result[version] = status
    
    return result

# Function to write results to CSV
def write_to_csv(results):
    with open(CSV_FILE, mode='w', newline='') as file:
        writer = csv.writer(file)
        
        # Write header
        writer.writerow(["Host", "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3", "Error"])
        
        # Write data
        for result in results:
            row = [
                result.get("host", ""),
                result.get("TLS 1.0", ""),
                result.get("TLS 1.1", ""),
                result.get("TLS 1.2", ""),
                result.get("TLS 1.3", ""),
                result.get("error", "")
            ]
            writer.writerow(row)

# Main function
def main():
    # Read hosts from hosts.txt
    with open("hosts.txt", "r") as file:
        hosts = [line.strip() for line in file if line.strip()]
    
    results = []
    
    # Process each host
    with ThreadPoolExecutor(max_workers=5) as executor:
        futures = {executor.submit(run_cli_command, host): host for host in hosts}
        
        for future in as_completed(futures):
            host = futures[future]
            output = future.result()
            result = parse_cli_output(output, host)
            results.append(result)
            print(f"Processed {host}")
    
    # Write results to CSV
    write_to_csv(results)
    print(f"Results written to {CSV_FILE}")

if __name__ == "__main__":
    main()