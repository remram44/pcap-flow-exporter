This is a Prometheus exporter that measures traffic matching BPF selectors.

For example, it can generate a metric for traffic going to local network, a metric for HTTP traffic, and a metric for UDP multicast traffic.

# Example usage

```
./pcap-exporter \
    --metrics 8065 \
    lan 'net 192.168.0.0/16 or net 10.0.0.0/8 or net 172.16.0.0/12' \
    http 'tcp port 80' \
    nfs 'tcp port 2049' \
    multicast 'net 224.0.0.0/4'
```

Generates the metrics:

```
pcap_bytes_total{flow="lan"} 589396
pcap_packets_total{flow="lan"} 1706
...
```
