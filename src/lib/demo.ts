import type { ParsedFinding } from './types'

/** Realistic-looking demo dataset (homelab-style assets) for exploring the workflow. */
export function demoFindings(): ParsedFinding[] {
  const mk = (
    asset: string, hostname: string, severity: ParsedFinding['severity'],
    title: string, description: string, extra: Partial<ParsedFinding> = {},
  ): ParsedFinding => ({ asset, hostname, severity, title, description, ...extra })

  return [
    mk('10.0.0.10', 'web01.lab.local', 'critical', 'CVE-2021-23017 in nginx 1.18.0',
      'Resolver off-by-one heap overwrite. Crafted DNS response can cause memory corruption. Fix available: 1.21.0 (installed: 1.18.0).',
      { cve: 'CVE-2021-23017', cvss: 7.7, port: 80, service: 'http', package: 'nginx' }),
    mk('10.0.0.10', 'web01.lab.local', 'high', 'TLS 1.0/1.1 enabled on 443',
      'Legacy TLS versions accepted. Modern clients require TLS 1.2+. Disable via ssl_protocols directive.',
      { port: 443, service: 'https' }),
    mk('10.0.0.10', 'web01.lab.local', 'medium', 'Server version banner exposed in headers',
      'nginx/1.18.0 disclosed in Server header. Version disclosure aids attacker reconnaissance.',
      { port: 80, service: 'http' }),
    mk('10.0.0.10', 'web01.lab.local', 'info', 'Exposed service: ssh on 22/tcp (OpenSSH 8.9p1)',
      'Port 22/tcp is open running ssh. Detected software: OpenSSH 8.9p1.',
      { port: 22, service: 'ssh' }),
    mk('10.0.0.20', 'db01.lab.local', 'critical', 'CVE-2011-2523 vsftpd 2.3.4 backdoor',
      'The vsftpd 2.3.4 build shipped with a backdoor triggered by a smiley face in the username. Upgrade immediately or replace service.',
      { cve: 'CVE-2011-2523', cvss: 10.0, port: 21, service: 'ftp', package: 'vsftpd' }),
    mk('10.0.0.20', 'db01.lab.local', 'high', 'MySQL 5.7.33 past end-of-life',
      'MySQL 5.7 reached EOL October 2023 — no further security patches. Plan upgrade to 8.x.',
      { port: 3306, service: 'mysql', package: 'mysql' }),
    mk('10.0.0.20', 'db01.lab.local', 'medium', 'Database bound to 0.0.0.0',
      'MySQL listening on all interfaces. Restrict to management network or require tunnel.',
      { port: 3306, service: 'mysql' }),
    mk('10.0.0.30', 'pi-homelab.local', 'high', 'Default credentials on admin interface',
      'Admin panel responds to default credentials. Rotate passwords and enable MFA.',
      { port: 8080, service: 'http' }),
    mk('10.0.0.30', 'pi-homelab.local', 'medium', 'Outdated OpenSSL 1.1.1k',
      'Multiple published CVEs affect this version. Fix available: 1.1.1n (installed: 1.1.1k).',
      { cve: 'CVE-2022-32213', cvss: 6.5, package: 'openssl' }),
    mk('10.0.0.30', 'pi-homelab.local', 'low', 'SNMP public community string',
      'SNMP responds to "public". Change community string or migrate to SNMPv3.',
      { port: 161, protocol: 'udp', service: 'snmp' }),
    mk('10.0.0.40', 'backup-nas.local', 'high', 'SMBv1 enabled',
      'Legacy SMBv1 protocol enabled — vulnerable to EternalBlue-class exploits. Disable via SMB protocol settings.',
      { port: 445, service: 'microsoft-ds' }),
    mk('10.0.0.40', 'backup-nas.local', 'medium', 'No rate limiting on login endpoint',
      'Authentication endpoint accepts unlimited attempts. Add lockout or exponential backoff.',
      { port: 5000, service: 'http' }),
    mk('10.0.0.40', 'backup-nas.local', 'low', 'Directory listing enabled',
      'Web root exposes directory indexes. Disable autoindex in server config.',
      { port: 5000, service: 'http' }),
    mk('10.0.0.50', 'docker-host.local', 'info', 'Docker API port exposed without TLS',
      'Port 2375 responds — unencrypted Docker API. Bind to localhost or enable TLS.',
      { port: 2375, service: 'docker' }),
  ]
}
