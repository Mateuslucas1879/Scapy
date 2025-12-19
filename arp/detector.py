class Detector:
    def __init__(self, max_changes=1, max_rate=20, max_ips_per_mac=3):
        self.max_changes = max_changes
        self.max_rate = max_rate
        self.max_ips_per_mac = max_ips_per_mac

    def analyze(self, profile, ip, mac):
        alerts = []

        if profile.change_count(ip) > self.max_changes:
            alerts.append(
                f"[CRITICO] ARP Spoofing: IP {ip} mudou MAC multiplas vezes"
            )

        if profile.mac_rate(mac) > self.max_rate:
            alerts.append(
                f"[ALERTA] ARP Flood: MAC {mac} envia ARP em excesso"
            )

        if profile.ip_count_for_mac(mac) > self.max_ips_per_mac:
            alerts.append(
                f"[ALERTA] MAC {mac} associado a muitos IPs"
            )

        return alerts
