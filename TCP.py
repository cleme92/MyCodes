#!/usr/bin/env python3
from scapy.all import *
import random
import time

target = "192.168.20.10"
sport = random.randint(20000, 60000)
my_seq = random.randint(1000, 9000)

# sudo iptables -A OUTPUT -p tcp --tcp-flags RST RST -d 192.168.20.10 -j DROP

ip = IP(dst=target)
print(f"Using source port {sport}, seq {my_seq}")
time.sleep(2)

syn = ip/TCP(dport=80, sport=sport, flags="S", seq=my_seq)
synack = sr1(syn, timeout=3)
if synack is None:
    print("No SYN-ACK received, check connectivity and iptables rule")
    exit(1)

server_seq = synack.seq
ack = ip/TCP(dport=80, sport=sport, flags="A", seq=my_seq+1, ack=server_seq+1)
send(ack)

data_seq = my_seq + 1
server_ack = server_seq + 1

real_payload  = "GET /evilsig.html HTTP/1.0\r\n\r\n"
decoy_payload = "GET /harmles.html HTTP/1.0\r\n\r\n"
assert len(real_payload) == len(decoy_payload), "payload lengths must match for a clean overlap test"

real = ip/TCP(dport=80, sport=sport, flags="PA", seq=data_seq, ack=server_ack)/real_payload
send(real)
time.sleep(0.2)

decoy = ip/TCP(dport=80, sport=sport, flags="PA", seq=data_seq, ack=server_ack)/decoy_payload
send(decoy)
time.sleep(0.5)

fin_seq = data_seq + len(real_payload)
fin = ip/TCP(dport=80, sport=sport, flags="FA", seq=fin_seq, ack=server_ack)
send(fin)

print("Done. Check Apache access.log and Suricata fast.log")