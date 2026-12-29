"""Block attacker IPs listed in a Splunk CSV export. Dry run unless --apply is given."""
import argparse
import csv
import ipaddress
import platform
import subprocess

# Never block these: your own lab network and localhost
ALLOWLIST = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "192.168.0.0/16", "172.16.0.0/12", "127.0.0.0/8")]


def block_command(ip):
    if platform.system() == "Windows":
        return ["netsh", "advfirewall", "firewall", "add", "rule",
                f"name=SOC-Block-{ip}", "dir=in", "action=block", f"remoteip={ip}"]
    return ["iptables", "-I", "INPUT", "-s", str(ip), "-j", "DROP"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv_file", help="CSV with a src_ip or clientip column")
    parser.add_argument("--apply", action="store_true", help="really add the firewall rules (needs admin)")
    args = parser.parse_args()

    seen = set()
    with open(args.csv_file, newline="", encoding="utf-8-sig") as f:
        for row in csv.DictReader(f):
            value = (row.get("src_ip") or row.get("clientip") or "").strip()
            try:
                ip = ipaddress.ip_address(value)
            except ValueError:
                continue
            if ip in seen:
                continue
            seen.add(ip)

            if any(ip in net for net in ALLOWLIST):
                print(f"SKIP     {ip} (internal, investigate by hand)")
            elif args.apply:
                result = subprocess.run(block_command(ip))
                print(f"{'BLOCKED' if result.returncode == 0 else 'FAILED '}  {ip}")
            else:
                print(f"DRY RUN  {ip}: {' '.join(block_command(ip))}")

    if not seen:
        print("No IP addresses found in the file.")


if __name__ == "__main__":
    main()
