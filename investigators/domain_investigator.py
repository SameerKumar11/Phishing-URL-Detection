import socket
import whois
from urllib.parse import urlparse


def investigate_domain(url):

    parsed = urlparse(url)
    domain = parsed.netloc or parsed.path

    result = {
        "domain": domain,
        "ip": "Unknown",
        "registrar": "Unknown",
        "creation_date": "Unknown",
        "expiration_date": "Unknown"
    }

    # Get IP Address
    try:
        result["ip"] = socket.gethostbyname(domain)
    except Exception as e:
        print("IP Error:", e)

    # Get WHOIS Details
    try:
        info = whois.whois(domain)

        if info.registrar:
            result["registrar"] = str(info.registrar)

        if info.creation_date:
            if isinstance(info.creation_date, list):
                result["creation_date"] = str(info.creation_date[0])
            else:
                result["creation_date"] = str(info.creation_date)

        if info.expiration_date:
            if isinstance(info.expiration_date, list):
                result["expiration_date"] = str(info.expiration_date[0])
            else:
                result["expiration_date"] = str(info.expiration_date)

    except Exception as e:
        print("WHOIS Error:", e)

    return result