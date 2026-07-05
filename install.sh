#!/usr/bin/env bash
# install.sh - installs all external tools this pipeline depends on.
# Tested target: Ubuntu 22.04/24.04 (also works on Kali).
# Run with: bash install.sh

set -uo pipefail

echo "[*] Updating apt and installing base packages..."
sudo apt update -y
sudo apt install -y golang-go python3 python3-pip git curl jq sqlite3 wafw00f

# Ensure Go bin dir is on PATH for this session and future ones
GOPATH_BIN="$(go env GOPATH 2>/dev/null)/bin"
export PATH="$PATH:${GOPATH_BIN}"
if ! grep -q 'go/bin' ~/.bashrc 2>/dev/null; then
    echo "export PATH=\$PATH:${GOPATH_BIN}" >> ~/.bashrc
fi

echo "[*] Installing Go-based recon tools (subfinder, dnsx, httpx, katana, gau, subjs, gowitness, puredns)..."
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/projectdiscovery/katana/cmd/katana@latest
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install -v github.com/tomnomnom/assetfinder@latest
go install -v github.com/lc/gau/v2/cmd/gau@latest
go install -v github.com/lc/subjs@latest
go install -v github.com/sensepost/gowitness@latest
go install -v github.com/d3mondev/puredns/v2@latest

# amass (optional, apt has an older version, snap/binary is more current)
if ! command -v amass &>/dev/null; then
    echo "[*] Installing amass..."
    sudo snap install amass 2>/dev/null || sudo apt install -y amass
fi

echo "[*] Installing Python-based tools (arjun)..."
pip3 install --break-system-packages --upgrade arjun wafw00f 2>/dev/null || pip3 install --user arjun wafw00f

echo "[*] Cloning nuclei-templates..."
if [[ ! -d "$HOME/nuclei-templates" ]]; then
    git clone --depth 1 https://github.com/projectdiscovery/nuclei-templates.git "$HOME/nuclei-templates"
fi

echo "[*] Checking for SecLists (used for wordlists)..."
if [[ ! -d "/usr/share/seclists" ]]; then
    echo "    SecLists not found at /usr/share/seclists."
    echo "    Install with: sudo apt install seclists   (Kali)"
    echo "    or: git clone https://github.com/danielmiessler/SecLists.git ~/SecLists"
    echo "    then update SUBDOMAIN_WORDLIST/CONTENT_WORDLIST in config.env accordingly."
fi

echo ""
echo "[+] Install pass complete."
echo "[+] Open a new shell (or 'source ~/.bashrc') so the Go bin PATH takes effect."
echo "[+] Verify with: subfinder -version && httpx -version && nuclei -version"
