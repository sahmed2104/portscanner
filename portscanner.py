import socket
import ipaddress          
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime


COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 135: "RPC",
    139: "NetBIOS", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 8080: "HTTP-Alt"
}

results = []   

def grab_banner(sock, port):
    try:

        if port in [80, 8080, 8000]:
            sock.send(b"GET / HTTP/1.1\r\nHost: target\r\n\r\n")
        banner = sock.recv(1024).decode(errors="ignore").strip()
        return banner[:120] if banner else None
    except (socket.timeout, OSError):
        return None

def scan_port(ipaddress, port):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1)
        result = sock.connect_ex((ipaddress, port))  

        if result == 0:  
            banner = grab_banner(sock, port)
            service = COMMON_PORTS.get(port, "Unknown")

            if banner:
                msg = f"[+] {port}/tcp  OPEN  [{service}]  {banner}"
            else:
                msg = f"[+] {port}/tcp  OPEN  [{service}]"

            print(msg)
            results.append({"port": port, "service": service, "banner": banner})

        sock.close()

    except socket.timeout:
        pass   
    except OSError as e:
        pass   

def check_ip(ip):       #checks validity of ip
    """
    FIX: replaced IPy with built-in ipaddress module.
    Accepts both IP addresses and hostnames.
    """
    try:
        ipaddress.ip_address(ip)  
        return ip
    except ValueError:
        return socket.gethostbyname(ip)  #treat as hostname


def save_report(host, scan_results, filename):      #save scan report
    with open(filename, "w") as f:
        f.write("=" * 55 + "\n")
        f.write(f"  PORT SCAN REPORT\n")
        f.write(f"  Target : {host}\n")
        f.write(f"  Date   : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write("=" * 55 + "\n\n")
        f.write(f"{'PORT':<12}{'SERVICE':<14}{'BANNER'}\n")
        f.write("-" * 55 + "\n")
        for r in sorted(scan_results, key=lambda x: x["port"]):
            banner = r["banner"] or "-"
            f.write(f"{str(r['port'])+'/tcp':<12}{r['service']:<14}{banner}\n")
        f.write(f"\n{len(scan_results)} open port(s) found.\n")
    print(f"[*] Report saved → {filename}")

def scan(target, start_port, end_port, threads, output_file):       #scan function
    converted_ip = check_ip(target)
    port_list = range(start_port, end_port + 1)

    print(f"\n[#] Target  : {converted_ip}")
    print(f"[#] Ports   : {start_port}–{end_port}  ({len(port_list)} ports)")
    print(f"[#] Threads : {threads}")
    print(f"[#] Started : {datetime.now().strftime('%H:%M:%S')}\n")

    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = [executor.submit(scan_port, converted_ip, p) for p in port_list]
        for future in as_completed(futures):
            future.result()  

    print(f"\n[*] Scan complete — {len(results)} open port(s)")

    if output_file:
        save_report(converted_ip, results, output_file)


def main():

    parser = argparse.ArgumentParser(description="Port Scanner + Banner Grabber")
    parser.add_argument("targets",
                        help="IP/hostname or comma-separated list: 192.168.1.1,scanme.nmap.org")
    parser.add_argument("-p", "--ports", default="1-1024",
                        help="Port range (default: 1-1024). Example: 20-80 or 80,443,8080")
    parser.add_argument("-t", "--threads", type=int, default=200,
                        help="Max concurrent threads (default: 200)")
    parser.add_argument("-o", "--output", default=None,
                        help="Save report to file. Example: -o report.txt")
    args = parser.parse_args()

    if "-" in args.ports:
        start_port, end_port = map(int, args.ports.split("-"))
    else:
        ports_list = list(map(int, args.ports.split(",")))
        start_port, end_port = min(ports_list), max(ports_list)

    # Handle multiple targets
    for target in args.targets.split(","):
        scan(target.strip(), start_port, end_port, args.threads, args.output)

if __name__ =="__main__":
    main()