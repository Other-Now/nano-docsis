#!/usr/bin/env bash
# Runs a capture through Wireshark's DOCSIS dissector and reports:
#   - frames dissected, malformed frames, expert-info errors/warnings
#   - bad HCS count (the dissector checks HCS by default)
#   - a per-message-type histogram
# Usage: tools/wireshark_check.sh capture.pcap   (TSHARK=/path/to/tshark to override)
set -euo pipefail
PCAP=${1:?pcap}
TSHARK=${TSHARK:-tshark}

total=$("$TSHARK" -r "$PCAP" -T fields -e frame.number | wc -l)
malformed=$("$TSHARK" -r "$PCAP" -Y '_ws.malformed' -T fields -e frame.number | wc -l)
errors=$("$TSHARK" -r "$PCAP" -Y '_ws.expert.severity >= 8388608' -T fields -e frame.number | wc -l)   # error
warns=$("$TSHARK" -r "$PCAP" -Y '_ws.expert.severity == 6291456' -T fields -e frame.number | wc -l)   # warning
badhcs=$("$TSHARK" -r "$PCAP" -Y 'docsis.hcs_bad' -T fields -e frame.number 2>/dev/null | wc -l || true)

echo "frames=$total malformed=$malformed expert_errors=$errors expert_warnings=$warns bad_hcs=$badhcs"
echo "--- by DOCSIS management type (docsis_mgmt.type) ---"
"$TSHARK" -r "$PCAP" -Y docsis_mgmt -T fields -e docsis_mgmt.type | sort -n | uniq -c
echo "--- non-management frames ---"
echo "REQ frames:      $("$TSHARK" -r "$PCAP" -Y 'docsis.fcparm == 2 && docsis.fctype == 3' -T fields -e frame.number | wc -l)"
echo "Packet PDUs:     $("$TSHARK" -r "$PCAP" -Y 'docsis.fctype == 0' -T fields -e frame.number | wc -l)"
echo "  with EHDR REQ: $("$TSHARK" -r "$PCAP" -Y 'docsis.ehdr.type == 1' -T fields -e frame.number | wc -l)"
[ "$malformed" -eq 0 ] && [ "$errors" -eq 0 ]
