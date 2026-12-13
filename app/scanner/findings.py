"""Funn: metadata, tekster (nb/en) og konfigurasjonseksempler for flere plattformer.

Eksemplene er utgangspunkt som må tilpasses. Ingen leverandør er foretrukket; rekkefølgen
i listen er bare hvor vanlig plattformen er.
"""
from __future__ import annotations

from .. import i18n

NGINX_GROUPS = "ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1;   # OpenSSL 3.5+"
APACHE_GROUPS = "SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:secp384r1   # OpenSSL 3.5+"
WIN_GROUPS = ("Windows Server 2025 / IIS (Schannel, PowerShell som admin)",
             "Enable-TlsEccCurve -Name \"X25519_MLKEM768\" -Position 0   # krever Server 2025 + oppdatering fra juli 2026\n"
             "Get-TlsEccCurve                                           # verifiser rekkefølge; gruppepolicy overstyrer\n"
             "# Server 2022 eller eldre: sett en hybrid-terminerende tjeneste (nginx/Apache 3.5) foran")
AWS_ELB = ("AWS ALB/NLB (sikkerhetspolicy)",
           "aws elbv2 modify-listener --listener-arn <ARN> \\\n  --ssl-policy ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09\n"
           "# CloudFront støtter hybrid i alle policyer. CLI/CloudFormation/CDK bruker klassisk policy om du ikke navngir PQ-policyen")
AZURE_FD = ("Azure Front Door",
            "# Standard og Premium har hybrid på som standard mot klienten (SecP256r1MLKEM768 + X25519MLKEM768).\n"
            "# Egendefinert policy kan legge til SecP384r1MLKEM1024. Tilkoblingen videre til origin må settes opp separat.")

# nøkkel: (type, alvorlighet, plan-bøtte i dager, [(plattform, eksempel)])
# Cisco: «Post Quantum Cryptography for SSHv2 sessions» (ip ssh server algorithm kex …)
CISCO_SSH_PQC = ('Cisco IOS XE (SSH, PQC-plattform)', '! Hybrid først, klassisk sist som reserve for klienter uten PQC\nip ssh server algorithm kex mlkem768x25519-sha256 mlkem768nistp256-sha256 ecdh-sha2-nistp384 ecdh-sha2-nistp256\n! CNSA 2.0-nivå: mlkem1024nistp384-sha384\n! Ikke støttet i FIPS-modus. Ikke-støttet plattform gir %SSH-3-KEX_PQC_NOT_SUPP\n! Verifiser: show ip ssh  (se «KEX algorithms»)')

META: dict[str, tuple[str, str, int, list[tuple[str, str]]]] = {
    "sslv3": ("vuln", "high", 30, [
        ("nginx", "ssl_protocols TLSv1.2 TLSv1.3;"),
        ("Apache httpd", "SSLProtocol -all +TLSv1.2 +TLSv1.3"),
    ]),
    "legacy_tls": ("vuln", "high", 30, [
        ("Cisco IOS / IOS XE", "ip http tls-version TLSv1.2"),
        ("Cisco ASA", "ssl server-version tlsv1.2"),
        ("FortiOS", "config system global\n set admin-https-ssl-versions tlsv1-2 tlsv1-3\nend"),
        ("nginx", "ssl_protocols TLSv1.2 TLSv1.3;"),
        ("Apache httpd", "SSLProtocol -all +TLSv1.2 +TLSv1.3"),
        ("Windows / IIS (PowerShell)",
         "foreach ($v in 'TLS 1.0','TLS 1.1') {\n  $k = \"HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\$v\\Server\"\n"
         "  New-Item $k -Force | Out-Null\n  New-ItemProperty $k -Name Enabled -Value 0 -PropertyType DWord -Force | Out-Null\n}"),
    ]),
    "weak_cipher": ("vuln", "high", 30, [
        ("Cisco IOS / IOS XE", "ip http secure-ciphersuite ecdhe-rsa-aes-gcm-sha2 ecdhe-ecdsa-aes-gcm-sha2"),
        ("nginx", "ssl_ciphers HIGH:!aNULL:!3DES:!RC4;"),
        ("Apache httpd", "SSLCipherSuite HIGH:!aNULL:!3DES:!RC4"),
    ]),
    "rsa_kx": ("vuln", "medium", 30, [
        ("nginx", "ssl_ciphers ECDHE+AESGCM:ECDHE+CHACHA20;"),
        ("Apache httpd", "SSLCipherSuite ECDHE+AESGCM:ECDHE+CHACHA20"),
    ]),
    "weak_rsa": ("vuln", "high", 30, [
        ("Cisco IOS / IOS XE", "crypto key generate rsa general-keys label SSH-KEY modulus 4096\nip ssh rsa keypair-name SSH-KEY\nip ssh version 2"),
        ("OpenSSL (key + CSR)", "openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes \\\n  -keyout server.key -out server.csr"),
        ("OpenSSH (host key)", "ssh-keygen -t ecdsa -b 384 -f /etc/ssh/ssh_host_ecdsa_key"),
    ]),
    "sha1_cert": ("vuln", "medium", 30, [
        ("OpenSSL (CSR)", "openssl req -new -sha384 -key server.key -out server.csr"),
    ]),
    "expired": ("vuln", "medium", 30, [
        ("ACME (certbot)", "certbot renew"),
    ]),
    "ssh_weak_kex": ("vuln", "medium", 30, [
        ("Cisco IOS / IOS XE", "ip ssh server algorithm kex ecdh-sha2-nistp384 ecdh-sha2-nistp256\n! Nyere IOS XE: legg gjerne til diffie-hellman-group16-sha512 sist.\n! Ikke ta med *-sha1 (group14-sha1, group-exchange-sha1). Sjekk hva plattformen har:\n!   ip ssh server algorithm kex ?\n! Verifiser: show ip ssh"),
        CISCO_SSH_PQC,
        ("Junos", "set system services ssh key-exchange ecdh-sha2-nistp384"),
        ("OpenSSH (sshd_config)", "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256,ecdh-sha2-nistp384"),
    ]),
    "ssh_weak_enc": ("vuln", "high", 30, [
        ("Cisco IOS / IOS XE", "ip ssh server algorithm encryption aes256-gcm aes128-gcm aes256-ctr aes192-ctr aes128-ctr\n! Eldre IOS uten GCM: ip ssh server algorithm encryption aes256-ctr aes192-ctr aes128-ctr"),
        ("Junos", "set system services ssh ciphers aes256-ctr"),
        ("OpenSSH (sshd_config)", "Ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com,aes256-ctr,aes128-ctr"),
    ]),
    "ssh_cbc_mac": ("vuln", "low", 30, [
        ("Cisco IOS / IOS XE", "ip ssh server algorithm mac hmac-sha2-512 hmac-sha2-256\n! Sjekk navnene på plattformen: ip ssh server algorithm mac ?"),
        ("OpenSSH (sshd_config)", "MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com"),
    ]),
    "ssh_hostkey_alg": ("vuln", "low", 30, [
        ("Cisco IOS / IOS XE", "ip ssh server algorithm hostkey rsa-sha2-512 rsa-sha2-256\n! Finnes ikke på eldre IOS – da gjenstår oppgradering (se «?»)"),
        ("OpenSSH (sshd_config)", "HostKeyAlgorithms ssh-ed25519,ecdsa-sha2-nistp384,rsa-sha2-512,rsa-sha2-256"),
    ]),
    "ike_weak": ("vuln", "high", 30, [
        ("Cisco IOS XE", "crypto ikev2 proposal PQ-PROP\n encryption aes-gcm-256\n prf sha384\n group 20 19\n!\n! Kontroller at ingen forslag har gruppe 1/2/5/22/23/24:\n! show crypto ikev2 proposal"),
        ("Cisco ASA", "crypto ikev2 policy 10\n encryption aes-gcm-256\n prf sha384\n group 20 19"),
        ("Junos", "set security ike proposal P1 dh-group group20\nset security ike proposal P1 encryption-algorithm aes-256-gcm"),
        ("FortiOS", "config vpn ipsec phase1-interface\n edit <name>\n  set dhgrp 20 19\n next\nend"),
        ("strongSwan (swanctl.conf)", "proposals = aes256gcm16-prfsha384-ecp384"),
    ]),
    "dkim_1024": ("vuln", "medium", 30, [
        ("OpenDKIM", "opendkim-genkey -b 2048 -s <selector> -d <domain>"),
    ]),
    "dnssec_sha1": ("vuln", "medium", 90, [
        ("BIND 9 (named.conf)", "dnssec-policy \"ecdsa\" {\n  keys { csk lifetime unlimited algorithm ecdsap256sha256; };\n};"),
    ]),
    "no_hybrid_high": ("transition", "high", 90, [
        ("Cisco IOS XE 26.1+", "crypto ikev2 fragmentation mtu 1400\ncrypto ikev2 proposal PQ-PROP\n encryption aes-gcm-256\n prf sha384\n group 20\n pqc mlkem768 optional"),
        ("Cisco IOS XE (RFC 8784 PPK)", "crypto ikev2 keyring KR\n peer PEER\n  ppk manual id <id> key <key>"),
        ("strongSwan 6+ (swanctl.conf)", "proposals = aes256gcm16-prfsha384-ecp384-ke1_mlkem768"),
        CISCO_SSH_PQC,
        ("OpenSSH 9.9+ (sshd_config)", "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256"),
        ("nginx + OpenSSL 3.5", NGINX_GROUPS),
    ]),
    "no_hybrid_web": ("transition", "medium", 90, [
        ("nginx + OpenSSL 3.5", NGINX_GROUPS),
        ("Apache httpd + OpenSSL 3.5", APACHE_GROUPS),
        ("HAProxy + OpenSSL 3.5", "global\n  ssl-default-bind-curves X25519MLKEM768:X25519:secp384r1"),
        WIN_GROUPS, AWS_ELB, AZURE_FD,
    ]),
    "no_tls13": ("transition", "medium", 90, [
        ("nginx", "ssl_protocols TLSv1.2 TLSv1.3;"),
        ("Apache httpd", "SSLProtocol -all +TLSv1.2 +TLSv1.3"),
    ]),
    "ike_no_intermediate": ("transition", "medium", 90, []),
    "long_lifetime": ("transition", "medium", 365, []),
    "self_signed": ("transition", "low", 365, []),
    "draft_kyber": ("transition", "medium", 90, [
        ("nginx + OpenSSL 3.5", NGINX_GROUPS),
    ]),
    "hybrid_not_preferred": ("transition", "low", 90, [
        ("nginx + OpenSSL 3.5", NGINX_GROUPS),
        ("Apache httpd + OpenSSL 3.5", APACHE_GROUPS),
    ]),
    "cnsa_gap": ("info", "low", 365, [
        ("nginx + OpenSSL 3.5", "ssl_protocols TLSv1.3;\nssl_ecdh_curve SecP384r1MLKEM1024:secp384r1;\nssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;\n# Sertifikat: ECDSA P-384 (CNSA 1.0) / ML-DSA-87 (CNSA 2.0), signert med SHA-384"),
        ("Cisco IOS XE (SSH)", "ip ssh server algorithm kex mlkem1024nistp384-sha384 ecdh-sha2-nistp384\nip ssh server algorithm hostkey ecdsa-sha2-nistp384\nip ssh server algorithm encryption aes256-gcm aes256-ctr\nip ssh server algorithm mac hmac-sha2-512"),
        ("Cisco IOS XE (IKEv2)", "crypto ikev2 proposal CNSA\n encryption aes-gcm-256\n prf sha384\n group 20\n! CNSA 2.0: legg til ML-KEM-1024 som tilleggsnøkkelutveksling der plattformen støtter det"),
        ("OpenSSH", "KexAlgorithms mlkem1024nistp384-sha384,ecdh-sha2-nistp384\nHostKeyAlgorithms ecdsa-sha2-nistp384\nCiphers aes256-gcm@openssh.com,aes256-ctr\nMACs hmac-sha2-512-etm@openssh.com,hmac-sha2-512"),
    ]),
    "traffic_classical_on_hybrid": ("transition", "low", 90, []),
    "traffic_legacy": ("info", "medium", 30, []),
    "iis_nemesiis": ("advisory", "high", 30, [
        ("Windows / .NET Framework (patch)", "Installer .NET Framework-sikkerhetsoppdateringen fra 8. desember 2026 og start serveren PÅ NYTT.\n! Omstart er nødvendig – en patchrapport som sier «installert» mens omstart venter, er ikke trygg.\n! Verifiser bygget mot Microsoft Security Update Guide etterpå. Et 404-svar på en spesiell sti beviser IKKE at serveren er patchet.\n! Berører klassisk ASP.NET på .NET Framework (3.5, 4.6.2, 4.7–4.7.2, 4.8–4.8.1). ASP.NET Core er ikke berørt."),
        ("Kan ikke patche nå (midlertidig)", "! Legg admin-portaler (RD Web Access, WSUS, Exchange OWA, SharePoint) bak VPN eller IP-allowlist.\n! Deaktiver «legacy path handling» i web.config der det er kompatibelt, eller mål .NET Framework 4.6.2+ (test først).\n! WAF-regler (Akamai/Cloudflare/Azure) er midlertidig dekning, ikke erstatning for patch."),
        ("Samtidig (relaterte IIS-CVE-er)", "! CVE-2026-145705 «iis2bleed» (http.sys) kan lekke ASP.NET machineKey – egen oppdatering i desember-cumulative.\n! CVE-2026-105519 (native IIS) – egen out-of-band-oppdatering; krever Forms-auth + konfig-baserte tilgangsregler.\n! Rotér ASP.NET machineKey hvis nøkkeleksponering ikke kan utelukkes."),
        ("Mistanke om kompromittering", "! Patch fjerner ikke en angriper som alt har kjørt kode. Isoler verten FØR omstart (bevar spor).\n! Se etter .aspx/.ashx-webshells i webroot, nye kontoer, ukjente planlagte oppgaver og w3wp.exe som starter cmd.exe/vbc.exe.\n! Rotér machineKey og kontopassord; bygg om fra kjent-god backup ved funn utover enkle oppdagingskommandoer."),
    ]),
    "no_tls": ("vuln", "high", 30, [
        ("vsftpd", "ssl_enable=YES\nforce_local_logins_ssl=YES\nforce_local_data_ssl=YES\nssl_tlsv1_2=YES\nssl_sslv3=NO\nrsa_cert_file=/etc/ssl/certs/ftp.pem\nrsa_private_key_file=/etc/ssl/private/ftp.key"),
        ("MySQL / MariaDB (my.cnf)", "[mysqld]\nrequire_secure_transport = ON\ntls_version = TLSv1.2,TLSv1.3\nssl_cert = /etc/mysql/server-cert.pem\nssl_key  = /etc/mysql/server-key.pem"),
        ("PostgreSQL (postgresql.conf + pg_hba.conf)", "ssl = on\nssl_min_protocol_version = 'TLSv1.2'\n# pg_hba.conf: bruk «hostssl» i stedet for «host»"),
        ("Postfix (main.cf)", "smtpd_tls_security_level = may\nsmtpd_tls_cert_file = /etc/ssl/certs/mail.pem\nsmtpd_tls_key_file = /etc/ssl/private/mail.key\nsmtpd_tls_mandatory_protocols = >=TLSv1.2"),
    ]),
    "expiring": ("info", "low", 30, []),
    "unverifiable": ("info", "low", 90, []),
    "hybrid_ok": ("good", "low", 365, []),
    "ike_ppk": ("good", "low", 365, [
        ("Cisco IOS XE (IKEv2 PPK)", "crypto ikev2 keyring KR\n peer HUB\n  address 192.0.2.10\n  pre-shared-key <psk>\n  ppk manual id PPK1 key <ppk> required\n! «required» stenger ute peerer uten PPK. Verifiser: show crypto ikev2 sa detailed (se etter PPK / «Quantum-safe» i SA-detaljene)"),
        ("strongSwan (swanctl.conf)", "connections.hub {\n  ppk_id = PPK1\n  ppk_required = yes\n}\nsecrets.ppk1 { secret = <ppk>  id = PPK1 }"),
    ]),
}



def text(key: str, lang: str = "nb") -> tuple[str, str, str]:
    """Tittel, detalj og tiltak fra språkfilen (app/locales/<lang>.json, seksjon «findings»)."""
    t = i18n.section(lang, "findings").get(key) or {}
    return t.get("title", key), t.get("detail", ""), t.get("fix", "")
