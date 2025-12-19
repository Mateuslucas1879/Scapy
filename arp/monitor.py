from scapy.all import sniff, ARP
import time
from collections import defaultdict, deque

class Monitor:
    def __init__(self, window=30, max_changes=1, max_rate=20):
        self.ip_mac = {}
        self.mac_ips = defaultdict(set)
        self.arp_times = defaultdict(deque)
        self.window = window
        self.max_changes = max_changes
        self.max_rate = max_rate
        self.changes = defaultdict(int)

    def process_packet(self, packet):
        if not packet.haslayer(ARP):
            return

        arp = packet[ARP]
        now = time.time()

        src_ip = arp.psrc
        src_mac = arp.hwsrc

        self.arp_times[src_mac].append(now)
        while self.arp_times[src_mac] and now - self.arp_times[src_mac][0] > self.window:
            self.arp_times[src_mac].popleft()

        if src_ip in self.ip_mac:
            if self.ip_mac[src_ip] != src_mac:
                self.changes[src_ip] += 1
                self.alert_mac_change(src_ip, self.ip_mac[src_ip], src_mac)
        else:
            self.ip_mac[src_ip] = src_mac

        self.mac_ips[src_mac].add(src_ip)

        if self.changes[src_ip] > self.max_changes:
            self.alert_spoofing(src_ip, src_mac)

        if len(self.arp_times[src_mac]) > self.max_rate:
            self.alert_flood(src_mac)

        self.ip_mac[src_ip] = src_mac

    def alert_mac_change(self, ip, old_mac, new_mac):
        print(f"[ALERTA] IP {ip} mudou de MAC {old_mac} -> {new_mac}")

    def alert_spoofing(self, ip, mac):
        print(f"[CRITICO] Possivel ARP Spoofing detectado: IP {ip} MAC {mac}")

    def alert_flood(self, mac):
        print(f"[ALERTA] Possivel ARP Flood detectado do MAC {mac}")

    def start(self, iface=None):
        sniff(filter="arp", prn=self.process_packet, store=0, iface=iface)

if __name__ == "__main__":
    Monitor().start()



