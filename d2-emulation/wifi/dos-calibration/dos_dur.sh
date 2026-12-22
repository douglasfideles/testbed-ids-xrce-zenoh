#!/bin/bash
# duração SYN->RST por porta de origem, medida no pcap do broker: p10/p50/p90 em ms
# uso: dur.sh <pcap> <ip_atacante> [porta]
tcpdump -tt -nn -r "$1" "tcp port ${3:-7447} and src host $2 and (tcp[tcpflags] & (tcp-syn|tcp-rst) != 0)" 2>/dev/null \
 | awk '{split($3,a,"."); sp=a[5]; if($0 ~ /Flags \[S\],/){ if(!(sp in s)) s[sp]=$1 } else if($0 ~ /Flags \[R/){ if(sp in s){ d[n++]=($1-s[sp])*1000; delete s[sp] } } }
        END{ if(!n){print "sem pares SYN/RST"; exit} asort(d); printf "pares=%d SYN->RST ms: p10=%.2f p50=%.2f p90=%.2f p99=%.2f\n", n, d[int(n*0.1)+1], d[int(n*0.5)+1], d[int(n*0.9)+1], d[int(n*0.99)+1] }'
