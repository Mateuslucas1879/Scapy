import time
from collections import defaultdict, deque

class Profile:
    def __init__(self, window=30):
        self.ip_mac = {}
        self.mac_ips = defaultdict(set)
        self.arp_times = defaultdict(deque)
        self.ip_changes = defaultdict(int)
        self.window = window

    def update(self, ip, mac):
        now = time.time()

        self.arp_times[mac].append(now)
        while self.arp_times[mac] and now - self.arp_times[mac][0] > self.window:
            self.arp_times[mac].popleft()

        if ip in self.ip_mac and self.ip_mac[ip] != mac:
            self.ip_changes[ip] += 1

        self.ip_mac[ip] = mac
        self.mac_ips[mac].add(ip)

    def change_count(self, ip):
        return self.ip_changes[ip]

    def mac_rate(self, mac):
        return len(self.arp_times[mac])

    def ip_count_for_mac(self, mac):
        return len(self.mac_ips[mac])
