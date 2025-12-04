import re
import sys

# ---------- tcp_dump.txt ----------
def redact_tcp_dump(input_file, output_file, client_ip):
    with open(input_file, "r") as f:
        data = f.read()

    # Replace client IP with [CLIENT_IP]
    data = re.sub(rf'\b{re.escape(client_ip)}\b', '[CLIENT_IP]', data)

    # Replace other private IPs with [SERVER_IP]
    # Only replace 10.*, 172.16-31.*, 192.168.*.* that are not the client IP
    private_ip_pattern = (
        rf'\b(?!(?:{re.escape(client_ip)}))'
        r'(?:10(?:\.\d{1,3}){3}|'
        r'172\.(?:1[6-9]|2\d|3[0-1])(?:\.\d{1,3}){2}|'
        r'192\.168(?:\.\d{1,3}){2})\b'
    )
    data = re.sub(private_ip_pattern, '[SERVER_IP]', data)

    # Replace interface names (common: eth0, enp0s3, wlan0, etc.)
    data = re.sub(r'\b(?:eth0|wlan0|enp\d+s\d+)\b', '[IFACE]', data)

    # Replace username@host style prompts
    data = re.sub(r'\b\w+@\w+\b', '[USER]@[HOST]', data)

    with open(output_file, "w") as f:
        f.write(data)
    print(f"[tcp_dump] Redacted file saved to {output_file}")


# ---------- tcp_stream.txt ----------
def redact_tcp_stream(input_file, output_file):
    with open(input_file, "r") as f:
        data = f.read()

    # Remove example commands
    commands = ['whoami', 'ls', 'pwd', 'id', 'echo']
    for cmd in commands:
        data = re.sub(r'\b' + re.escape(cmd) + r'\b', '[CMD]', data)

    with open(output_file, "w") as f:
        f.write(data)
    print(f"[tcp_stream] Redacted file saved to {output_file}")


# ---------- strace.log ----------
def redact_strace(input_file, output_file):
    with open(input_file, "r") as f:
        data = f.read()

    # Convert /home/<username>/... → /home/USER/...
    data = re.sub(r'/home/[^/\s]+', '/home/USER', data)

    # Replace all other absolute paths
    data = re.sub(r'\b(/[A-Za-z0-9_\-./]+)\b', '[PATH]', data)

    # Replace usernames in paths if any remain
    data = re.sub(r'\b[A-Za-z0-9_-]+@', '[USER]@', data)

    with open(output_file, "w") as f:
        f.write(data)
    print(f"[strace] Redacted file saved to {output_file}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python redact.py <client_ip>")
        sys.exit(1)

    client_ip = sys.argv[1]

    redact_tcp_dump("tcp_dump.txt", "tcp_dump_redacted.txt", client_ip)
    redact_tcp_stream("tcp_stream.txt", "tcp_stream_redacted.txt")
    redact_strace("strace.log", "strace_redacted.log")
