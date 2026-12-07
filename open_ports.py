from pythonping import ping
from scapy.all import *


while True:
    msg = input("Enter an IP: ")
    parts = msg.split(".")
    count = 0
    flag = True
    for dig in parts:
        if not dig.isdigit():
            flag = False
            break
        else:
            if int(dig)>255:
                flag = False
                break
            count+=1

    if not count == 4 or not flag:
        print("invalid ip try again")
        continue
    response = ping(msg, count=4, verbose=False)
    if response.success():
        print("start looking for open ports")
        for port in range (20,1025):
            packet = sr1(IP(dst=msg) / TCP(dport=port, flags="S"), timeout=0.5, verbose=0)
            if packet and packet.haslayer(TCP) and packet[TCP].flags == "SA":
                print("port ", port, " is open")
                send(IP(dst=msg) / TCP(dport=port, sport=packet[TCP].dport,flags="R", seq=packet[TCP].ack), verbose=0)

        print("finished looking f0r open ports")
        break
    else:
        print("no computer found for this ip, try again")
        continue
print("Bye bye have a great day!")