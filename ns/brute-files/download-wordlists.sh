#!/bin/bash
# ======================================================
# WatchTower - Download DNS Brute-force Wordlists
# Downloads all required wordlists for ns_brute module.
# ======================================================

cd "$(dirname "$0")"

echo "📥 Downloading DNS Brute-force Wordlists..."
echo ""

# =========================
# Static Brute-force
# =========================
echo "📦 Best DNS Wordlist (Assetnote)..."
curl -sL https://wordlist-cdn.assetnote.io/data/manual/best-dns-wordlist.txt -o best-dns-wordlist.txt
echo "   ✅ best-dns-wordlist.txt"

echo "📦 2M Subdomains (Assetnote)..."
curl -sL https://wordlist-cdn.assetnote.io/data/manual/2m-subdomains.txt -o 2m-subdomains.txt
echo "   ✅ 2m-subdomains.txt"

# =========================
# Dynamic Permutation
# =========================
echo "📦 DNSGen words..."
curl -sL https://raw.githubusercontent.com/AlephNullsk/dnsgen/master/dnsgen/words.txt -o dnsgen-words.txt
echo "   ✅ dnsgen-words.txt"

echo "📦 AltDNS words..."
curl -sL https://raw.githubusercontent.com/infosec-au/altdns/master/words.txt -o altdns-words.txt
echo "   ✅ altdns-words.txt"

# =========================
# Crunch (4-lower) - Generate locally
# =========================
echo "🔧 Generating 4-lower crunch wordlist..."
if command -v crunch &>/dev/null; then
    crunch 1 4 abcdefghijklmnopqrstuvwxyz1234567890 -o 4_lower.txt 2>/dev/null
    echo "   ✅ 4_lower.txt"
else
    echo "   ⚠️ crunch not installed. Skipping 4_lower.txt"
    echo "   Install: sudo apt install crunch"
    touch 4_lower.txt
fi

# =========================
# Summary
# =========================
echo ""
echo "✅ Download complete!"
echo ""
echo "📊 Wordlist sizes:"
du -sh *.txt 2>/dev/null | sort -h
echo ""
echo "You can now run: python3 ns/watch_ns_brute.py <domain>"