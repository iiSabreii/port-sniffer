from scapy.all import IP, TCP, sr1, conf # type: ignore
import sys
import random

conf.verb = 0

def syn_scan(host: str, ports: list[int], timeout: float = 1.0) -> dict:
    results = {"open": [], "closed": [], "filtered": []}

    src_port = random.randint(1024, 65535) # random src ports

    print(f"\nSYN Scanning {host} on {len(ports)} port(s)...\n")

    for port in ports:
        pkt = IP(dst=host) / TCP(sport=src_port, dport=port, flags="S")
        response = sr1(pkt, timeout=timeout, verbose=0)

        if response is None:
            results["timed out"].append(port)

        elif response.haslayer(TCP):
            tcp_flags = response[TCP].flags

            if tcp_flags == "SA": # port is open
                results["open"].append(port)
                rst = IP(dst=host) / TCP(sport=src_port, dport=port, flags="R")
                sr1(rst, timeout=1, verbose=0)

            elif tcp_flags == "RA":
                results["closed"].append(port)

        elif response.haslayer("ICMP"):
            results["filtered"].append(port)
        
    return results

def print_results(results: dict):
    print(f"{'Port':<10} {'State':<12}")
    print("-" * 22)
    for port in sorted(results["open"]):
        print(f"{port:<10} {'OPEN':<12}")
    for port in sorted(results["filtered"]):
        print(f"{port:<10} {'FILTERED':<12}")
    # Closed ports are usually too many to print — summarize
    print(f"\n{len(results['closed'])} closed port(s) not shown.")
    print(f"{len(results['open'])} open | {len(results['filtered'])} filtered")


if __name__ == "__main__":
    import os
    if os.geteuid() != 0:
        print("[!] SYN scan requires root. Run with sudo.")
        sys.exit(1)

    target = input("Host: ").strip()
    port_input = input("Ports (e.g. 22,80,443 or 1-1024): ").strip()

    # Parse port input
    if "-" in port_input:
        start, end = port_input.split("-")
        ports = list(range(int(start), int(end) + 1))
    else:
        ports = [int(p) for p in port_input.split(",")]

    random.shuffle(ports)  # randomize order — less obvious pattern

    results = syn_scan(target, ports)
    print_results(results)
