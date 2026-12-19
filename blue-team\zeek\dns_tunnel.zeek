##! Detect the DNS covert channel (Member 1).
##!
##! Signal: data exfil over DNS shows up as many unique, long, high-entropy
##! subdomains under one parent domain in a short window. Normal DNS has short,
##! repeating, dictionary-like labels. This script counts unique long queries
##! per parent domain and alerts when the rate is abnormal.
##!
##! Load:  zeek -r capture.pcap blue-team/zeek/dns_tunnel.zeek

@load base/protocols/dns

module DNSTunnel;

export {
    redef enum Notice::Type += { DNS_Tunnel_Suspected };

    const long_label_len = 20 &redef;      # a label this long is unusual
    const unique_threshold = 10 &redef;    # unique long queries per domain to alert
}

# parent-domain -> set of unique query names seen.
global queries: table[string] of set[string] &create_expire = 5min;

function parent_of(name: string): string
    {
    local parts = split_string(name, /\./);
    local n = |parts|;
    if ( n >= 2 )
        return fmt("%s.%s", parts[n-2], parts[n-1]);
    return name;
    }

event dns_request(c: connection, msg: dns_msg, query: string, qtype: count, qclass: count)
    {
    # Is any label unusually long (carries encoded data)?
    local long = F;
    for ( _, lbl in split_string(query, /\./) )
        if ( |lbl| >= long_label_len )
            long = T;
    if ( ! long )
        return;

    local parent = parent_of(query);
    if ( parent !in queries )
        queries[parent] = set();
    add queries[parent][query];

    if ( |queries[parent]| == unique_threshold )
        NOTICE([$note=DNS_Tunnel_Suspected,
                $msg=fmt("DNS tunnel suspected under %s: %d unique long subdomains",
                         parent, |queries[parent]|)]);
    }
