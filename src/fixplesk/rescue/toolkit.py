"""Read-only inventory of useful Linux and Python packages for inside-server rescue."""
from __future__ import annotations

import importlib.util
import shutil

from .models import PackageCategory, PackageSuggestion

_SYSTEM_CATALOG: tuple[tuple[str, PackageCategory, tuple[str, ...], str, str], ...] = (
    ("iproute2", "ssh_net", ("ss", "ip"), "Nasłuch gniazd (ss -tulpn), adresy IP i routing", "apt-get install -y iproute2"),
    ("openssh-server", "ssh_net", ("sshd",), "Demon SSH oraz walidator konfiguracji sshd -t", "apt-get install -y openssh-server"),
    ("curl", "ssh_net", ("curl",), "Sondy lokalne HTTP/HTTPS na 127.0.0.1 i 8443", "apt-get install -y curl"),
    ("dnsutils", "ssh_net", ("dig",), "Szybkie sprawdzenie DNS/NS bezpośrednio z hosta", "apt-get install -y dnsutils"),
    ("openssl", "ssh_net", ("openssl",), "Weryfikacja certyfikatów TLS i połączeń s_client", "apt-get install -y openssl"),
    ("tcpdump", "ssh_net", ("tcpdump",), "Podgląd ruchu SYN/RST na porcie 22/443", "apt-get install -y tcpdump"),
    ("nftables", "firewall", ("nft",), "Odczyt zestawu reguł nft list ruleset", "apt-get install -y nftables"),
    ("iptables", "firewall", ("iptables", "iptables-save"), "Odczyt reguł iptables / Chain INPUT / f2b", "apt-get install -y iptables"),
    ("ufw", "firewall", ("ufw",), "Status i reguły zapory UFW", "apt-get install -y ufw"),
    ("fail2ban", "firewall", ("fail2ban-client",), "Podgląd i odbanowanie IP w jailach Fail2Ban", "apt-get install -y fail2ban"),
    ("lsof", "filesystem", ("lsof",), "Wykrywanie usuniętych, lecz otwartych plików (lsof +L1) i portów", "apt-get install -y lsof"),
    ("ncdu", "filesystem", ("ncdu",), "Interaktywne znajdowanie katalogów zajmujących dysk", "apt-get install -y ncdu"),
    ("strace", "filesystem", ("strace",), "Śledzenie wywołań systemowych padających demonów (sshd/sw-engine)", "apt-get install -y strace"),
    ("smartmontools", "filesystem", ("smartctl",), "Kontrola błędów SMART dysku przy przemontowaniu ro", "apt-get install -y smartmontools"),
    ("tmux", "session_recovery", ("tmux",), "Bezpieczna sesja konsoli KVM/VNC podczas dpkg/plesk repair", "apt-get install -y tmux"),
    ("etckeeper", "session_recovery", ("etckeeper",), "Historia Git dla /etc — szybki diff ostatnich zmian", "apt-get install -y etckeeper"),
    ("debsums", "session_recovery", ("debsums",), "Weryfikacja sum kontrolnych plików pakietów Debian/Ubuntu", "apt-get install -y debsums"),
    ("at", "session_recovery", ("at",), "Czasowy auto-rollback reguł SSH/firewalla bez odcięcia się", "apt-get install -y at"),
    ("sysstat", "filesystem", ("iostat", "vmstat"), "Diagnostyka przeciążenia I/O oraz swap/RAM", "apt-get install -y sysstat"),
)

_PYTHON_CATALOG: tuple[tuple[str, str, str], ...] = (
    ("psutil", "Odczyt procesów, pamięci, montowań i gniazd bez parsowania tekstów", "pip install 'fixplesk[rescue]'"),
    ("rich", "Czytelne tabele diagnostyczne w wąskiej konsoli VNC/KVM", "pip install 'fixplesk[rescue]'"),
    ("distro", "Rozpoznawanie Debian/Ubuntu vs Alma/Rocky/RHEL (sshd/httpd)", "pip install 'fixplesk[rescue]'"),
    ("fixop", "Dodatkowe sprawdzenia firewall/systemd/TLS z ekosystemu semcod", "pip install 'fixplesk[infra]'"),
    ("fixos", "Awaryjne zwalnianie dysku i detekcja osieroconych procesów na hoście", "pip install fixos"),
)


def inspect_rescue_packages() -> list[PackageSuggestion]:
    """Check (read-only) which recommended Linux and Python rescue tools are available."""
    items: list[PackageSuggestion] = []
    for pkg, category, binaries, purpose, hint in _SYSTEM_CATALOG:
        installed = any(shutil.which(bin_name) is not None for bin_name in binaries)
        items.append(PackageSuggestion(
            package=pkg,
            category=category,
            installed=installed,
            purpose=purpose,
            install_hint=hint,
        ))
    for pkg, purpose, hint in _PYTHON_CATALOG:
        installed = importlib.util.find_spec(pkg) is not None
        items.append(PackageSuggestion(
            package=pkg,
            category="python_extra",
            installed=installed,
            purpose=purpose,
            install_hint=hint,
        ))
    return items
