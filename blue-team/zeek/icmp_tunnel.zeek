##! Detect the ICMP covert channel (Member 2).
##!
##! Signal: a normal ping payload is ~32-56 bytes. Our channel stuffs encoded
##! data into Echo Request payloads that are hundreds of bytes. This script
##! alerts on oversized ICMP echo payloads.
##!
##! Load:  zeek -r capture.pcap blue-team/zeek/icmp_tunnel.zeek

module ICMPTunnel;

export {
    redef enum Notice::Type += { ICMP_Tunnel_Suspected };

    const max_normal_payload = 64 &redef;   # bytes; above this is suspicious
}

event icmp_echo_request(c: connection, info: icmp_info, id: count, seq: count, payload: string)
    {
    if ( |payload| > max_normal_payload )
        NOTICE([$note=ICMP_Tunnel_Suspected,
                $msg=fmt("Oversized ICMP echo payload from %s: %d bytes (normal <= %d)",
                         c$id$orig_h, |payload|, max_normal_payload)]);
    }
