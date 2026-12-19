import math
import sys
from collections import Counter
from scapy.all import DNS, DNSQR, rdpcap


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def main():
    if len(sys.argv) < 2:
        print("الاستخدام: python3 analyze_dns.py <مسار_ملف_pcap> [حجم_البيانات_الوهمية_بالبايت]")
        sys.exit(1)

    pcap_path = sys.argv[1]
    synthetic_bytes = float(sys.argv[2]) if len(sys.argv) >= 3 else None

    pkts = rdpcap(pcap_path)
    if not pkts:
        print("لا توجد حزم داخل الملف.")
        return

    start_time = float(pkts[0].time)
    end_time = float(pkts[-1].time)
    duration = max(end_time - start_time, 1e-6)

    dns_queries = []
    wire_bytes = 0

    for pkt in pkts:
        wire_bytes += len(pkt)
        if pkt.haslayer(DNS) and pkt[DNS].qr == 0 and pkt.haslayer(DNSQR):
            qname = pkt[DNSQR].qname.decode("utf-8", errors="replace").rstrip(".")
            qtype = pkt[DNSQR].qtype
            sub_part = qname.split(".")[0] if "." in qname else qname
            dns_queries.append((qname, sub_part, qtype))

    num_q = len(dns_queries)
    sub_lengths = [len(sub) for _, sub, _ in dns_queries]
    entropies = [shannon_entropy(sub) for _, sub, _ in dns_queries]
    qtypes = Counter(qt for _, _, qt in dns_queries)

    print(f"مدة الالتقاط (من أول لآخر حزمة): {duration:.2f} ثانية")
    print(f"إجمالي الحزم: {len(pkts)} | إجمالي بايتات الشبكة: {wire_bytes}")
    print(f"عدد استعلامات DNS: {num_q} ({num_q / (duration / 60):.2f} query/min)")
    print(f"أنواع الاستعلامات (qtype codes): {dict(qtypes)}")

    if sub_lengths:
        print(
            f"طول الـ Subdomain (أقل / متوسط / أقصى): "
            f"{min(sub_lengths)} / {sum(sub_lengths)/len(sub_lengths):.1f} / {max(sub_lengths)}"
        )
        print(
            f"Shannon Entropy للـ Subdomain (أقل / متوسط / أقصى): "
            f"{min(entropies):.2f} / {sum(entropies)/len(entropies):.2f} / {max(entropies):.2f}"
        )

    if synthetic_bytes is not None:
        syn_per_hr = (synthetic_bytes / duration) * 3600
        wire_per_hr = (wire_bytes / duration) * 3600
        print(f"معدل البيانات الوهمية: {syn_per_hr:.2f} bytes/hr ({syn_per_hr / 1024:.2f} KB/hr)")
        print(f"معدل إجمالي حركة الشبكة: {wire_per_hr:.2f} bytes/hr ({wire_per_hr / 1024:.2f} KB/hr)")


if __name__ == "__main__":
    main()
