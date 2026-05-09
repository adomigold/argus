"""
DNS and WHOIS data collection connector
"""
import asyncio
import socket
from datetime import datetime
from typing import Optional

import aiodns
import httpx
import structlog
import whois

log = structlog.get_logger()


class DNSWhoisConnector:
    """
    Collect DNS records, WHOIS registration data, and SSL certification info.
    """

    def __init__(self, timeout: float = 10.0):
        self.timeout = timeout
        self.semaphore = asyncio.Semaphore(500)
        self._resolver = aiodns.DNSResolver()

    async def lookup(self, domain: str, include_whois: bool = True, include_subdomains: bool = False) -> dict:
        domain = domain.lower().strip().removeprefix("wwww.")

        results = {
            "domain": domain,
            "dns": {},
            "whois": {},
            "ssl": {},
            "subdomains": [],
            "ip_addresses": [],
            "collected_at": datetime.now(datetime.timezone.utc).isoformat()
        }

        # Run DNS queries concurrently
        dns_tasks = [
            self._query_a(domain),
            self._query_aaaa(domain),
            self._query_mx(domain),
            self._query_ns(domain),
            self._query_txt(domain),
            self._query_cname(domain)
        ]

        dns_results = await asyncio.gather(*dns_tasks, return_exceptions=True)

        results["dns"] = {
            "a_records": dns_results[0] if not isinstance(dns_results[0], Exception) else [],
            "aaaa_records": dns_results[1] if not isinstance(dns_results[1], Exception) else [],
            "mx_records": dns_results[2] if not isinstance(dns_results[2], Exception) else [],
            "ns_records": dns_results[3] if not isinstance(dns_results[3], Exception) else [],
            "txt_records": dns_results[4] if not isinstance(dns_results[4], Exception) else [],
            "cname": dns_results[5] if not isinstance(dns_results[5], Exception) else None,
        }

        # Collect unique IPs
        results["ip_addresses"] = list(
            set(results["dns"]["a_records"] + results["dns"]["aaaa_records"]))

        # WHOIS lookup (sync, run in executor)
        if include_whois:
            try:
                loop = asyncio.get_event_loop()
                whois_data = await asyncio.wait_for(
                    loop.run_in_executor(None, self._whois_lookup, domain),
                    timeout=15.0
                )
                results["whois"] = whois_data
            except Exception as e:
                log.warning("dns.whois_failed", domain=domain, error=str(e))

        # SSL certificate info
        try:
            ssl_info = await asyncio.wait_for(
                self._get_ssl_info(domain), timeout=10.0
            )
            results["ssl"] = ssl_info
        except Exception as e:
            log.debug("dns.ssl_failed", domain=domain, error=str(e))

        # Subdomain enumeration (we-use basic wordlists)
        if include_subdomains:
            results["subdomains"] = await self._enumarate_subdomains(domain)

        log.info("dns.lookup_complete", domain=domain,
                 ip_count=len(results["ip_addresses"]))

        return results

    async def _query_a(self, domain: str) -> list[str]:
        try:
            result = await self._resolver.query(domain, "A")
            return [r.host for r in result]
        except Exception:
            return []

    async def _query_aaaa(self, domain: str) -> list[str]:
        try:
            result = await self._resolver.query(domain, "AAAA")
            return [r.host for r in result]
        except Exception:
            return []

    async def _query_mx(self, domain: str) -> list[str]:
        try:
            result = await self._resolver.query(domain, "MX")
            return [{"host": r.host, "priority": r.priority} for r in result]
        except Exception:
            return []

    async def _query_ns(self, domain: str) -> list[str]:
        try:
            result = await self._resolver.query(domain, "NS")
            return [r.host for r in result]
        except Exception:
            return []

    async def _query_txt(self, domain: str) -> list[str]:
        try:
            result = await self._resolver.query(domain, "TXT")
            return [" ".join(r.text.decode() if isinstance(r.text, bytes) else r.text for r in (r,)) for r in result]
        except Exception:
            return []

    async def _query_cname(self, domain: str) -> list[str]:
        try:
            result = await self._resolver.query(domain, "CNAME")
            return result[0].cname if result else None
        except Exception:
            return None

    def _whois_lookup(self, domain: str) -> dict:
        """Synchronous WHOIS lookup."""
        try:
            w = whois.whois(domain)
            return {
                "registrar": getattr(w, "registrar", None),
                "registrant": getattr(w, "org", None) or getattr(w, "registrant", None),
                "registrant_email": getattr(w, "emails", None),
                "registrant_country": getattr(w, "country", None),
                "creation_date": str(w.creation_date[0]) if isinstance(getattr(w, "creation_date", None), list) else str(getattr(w, "creation_date", None) or ""),
                "expiration_date": str(w.expiration_date[0]) if isinstance(getattr(w, "expiration_date", None), list) else str(getattr(w, "expiration_date", None) or ""),
                "updated_date": str(w.updated_date[0]) if isinstance(getattr(w, "updated_date", None), list) else str(getattr(w, "updated_date", None) or ""),
                "name_servers": [ns.lower() for ns in (w.name_servers or [])],
                "status": w.status if isinstance(w.status, list) else [str(w.status)] if w.status else [],
                "dnssec": getattr(w, "dnssec", None),
            }
        except Exception as e:
            return {"error": str(e)}

    async def _get_ssl_info(self, domain: str) -> dict:
        """
        Extract SSL certificate information
        """
        import ssl

        loop = asyncio.get_event_loop()

        def _ssl_check():
            ctx = ssl.create_default_context()

            with ctx.wrap_socket(
                socket, socket(), server_hostname=domain
            ) as s:
                s.settimeout(5)
                s.connect((domain, 443))
                cert = s.getpeercert()

                return {
                    "issuer": dict(x[0] for x in cert.get("issuer", [])),
                    "subject": dict(x[0] for x in cert.get("subject", [])),
                    "san": [v for t, v in cert.get("subjectAltName", []) if t == "DNS"],
                    "not_before": cert.get("notBefore"),
                    "not_after": cert.get("notAfter"),
                    "serial_number": cert.get("serialNumber"),
                    "version": cert.get("version")
                }

        return await loop.run_in_executor(None, _ssl_check)

    async def _enumarate_subdomains(self, domain: str) -> list[str]:
        found: list[str] = []

        async def worker(subdomain: str):
            exists = await self._check_subdomain(subdomain)

            if exists:
                found.append(subdomain)

        tasks = []

        with open("shared/data/wordlists/subdomains.txt", "r") as file:
            for line in file:
                sub = line.strip()

                if not sub:
                    continue

                full_domain = f"{sub}.{domain}"

                tasks.append(asyncio.create_task(worker(full_domain)))

        await asyncio.gather(*tasks)

        return found

    async def _check_subdomain(self, fqdn: str) -> list[str]:
        """Check if a subdomain resolves."""
        async with self.semaphore:
            try:
                result = await self._resolver.query(fqdn, "A")
                return [r.host for r in result]
            except Exception:
                return []
