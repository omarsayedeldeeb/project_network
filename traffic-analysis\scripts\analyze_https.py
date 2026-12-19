import math
import sys
from scapy.all import IP, TCP, rdpcap


def main():
    if len(sys.argv) < 2:
        print("الاستخدام: python3 analyze_https.py <مسار_ملف_pcap> [حجم_البيانات_الوهمية_بالبايت]")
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

    wire_bytes = sum(len(pkt) for pkt in pkts)

    # نرصد توقيتات إرسال البيانات من العميل (TCP payload > 0 نحو السيرفر)
    # على loopback كلا الطرفين 127.0.0.1، فنلتقط الحزم التي تحمل payload فعلي
    data_times = []
    payload_sizes = []

    for pkt in pkts:
        if pkt.haslayer(IP) and pkt.haslayer(TCP):
            tcp_payload_len = len(bytes(pkt[TCP].payload))
            if tcp_payload_len > 0:
                data_times.append(float(pkt.time))
                payload_sizes.append(tcp_payload_len)

    # نحسب الفواصل الزمنية بين النبضات (نأخذ بداية كل طلب POST عبر فجوة زمنية > 0.05s)
    beacon_times = []
    for t in data_times:
        if not beacon_times or (t - beacon_times[-1]) > 0.05:
            beacon_times.append(t)

    intervals = [
        beacon_times[i] - beacon_times[i - 1]
        for i in range(1, len(beacon_times))
    ]

    print(f"مدة الالتقاط (من أول لآخر حزمة): {duration:.2f} ثانية")
    print(f"إجمالي الحزم: {len(pkts)} | إجمالي بايتات الشبكة: {wire_bytes}")
    print(f"عدد حزم البيانات (TCP payload > 0): {len(data_times)}")
    print(f"عدد نبضات/طلبات الإرسال المرصودة: {len(beacon_times)} ({len(beacon_times) / (duration / 60):.2f} req/min)")

    if intervals:
        mean_iv = sum(intervals) / len(intervals)
        std_iv = math.sqrt(sum((x - mean_iv) ** 2 for x in intervals) / len(intervals))
        print(
            f"الفواصل الزمنية بين النبضات (أقل / متوسط / أقصى): "
            f"{min(intervals):.3f}s / {mean_iv:.3f}s / {max(intervals):.3f}s (Jitter/Std: {std_iv:.3f}s)"
        )

    if synthetic_bytes is not None:
        syn_per_hr = (synthetic_bytes / duration) * 3600
        wire_per_hr = (wire_bytes / duration) * 3600
        print(f"معدل البيانات الوهمية: {syn_per_hr:.2f} bytes/hr ({syn_per_hr / 1024:.2f} KB/hr)")
        print(f"معدل إجمالي حركة الشبكة: {wire_per_hr:.2f} bytes/hr ({wire_per_hr / 1024:.2f} KB/hr)")


if __name__ == "__main__":
    main()
