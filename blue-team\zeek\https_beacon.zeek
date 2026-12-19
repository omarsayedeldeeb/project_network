##! Detect the HTTPS covert channel (Member 3).
##!
##! Signal: a source that sends many near-constant-interval requests to the
##! same destination/port is beaconing. Real apps jitter their timing; our
##! channel posts every 2 s with almost zero variance, which is exactly what
##! this script flags. Works on the connection level, so it fires even though
##! the payload itself is TLS-encrypted.
##!
##! Load:  zeek -r capture.pcap blue-team/zeek/https_beacon.zeek
##! Live:  zeek -i eth0 blue-team/zeek/https_beacon.zeek

@load base/protocols/conn

module HTTPSBeacon;

export {
    redef enum Notice::Type += { Beacon_Detected };

    # Tunables (match our documented channel: ~2 s interval).
    const min_events = 5 &redef;            # how many connections before we judge
    const max_jitter_ratio = 0.20 &redef;   # std/mean below this = too regular
    const beacon_port = 8443/tcp &redef;    # lab port for the HTTPS channel
}

# Per source->dest key: remember connection start times.
global seen: table[string] of vector of double &create_expire = 10min;

event connection_established(c: connection)
    {
    if ( c$id$resp_p != beacon_port )
        return;

    local key = fmt("%s->%s", c$id$orig_h, c$id$resp_h);
    if ( key !in seen )
        seen[key] = vector();
    seen[key] += time_to_double(c$start_time);
    }

# When the capture / connection window ends, score each source.
event zeek_done()
    {
    for ( key in seen )
        {
        local times = seen[key];
        if ( |times| < min_events )
            next;

        # Inter-arrival intervals.
        local n = |times|;
        local sum = 0.0;
        local intervals: vector of double = vector();
        local i = 1;
        while ( i < n )
            {
            local d = times[i] - times[i-1];
            intervals += d;
            sum += d;
            ++i;
            }

        local mean = sum / |intervals|;
        local var = 0.0;
        for ( j in intervals )
            var += (intervals[j] - mean) * (intervals[j] - mean);
        local sd = sqrt(var / |intervals|);
        local jitter = mean > 0 ? sd / mean : 0.0;

        if ( jitter < max_jitter_ratio )
            NOTICE([$note=Beacon_Detected,
                    $msg=fmt("HTTPS beacon: %s, %d conns, mean %.2fs, jitter ratio %.3f",
                             key, n, mean, jitter)]);
        }
    }
