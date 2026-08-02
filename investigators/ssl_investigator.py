import ssl
import socket
from urllib.parse import urlparse
from datetime import datetime


def investigate_ssl(url):
    try:
        parsed = urlparse(url)

        hostname = parsed.netloc

        context = ssl.create_default_context()

        with socket.create_connection((hostname, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:

                cert = ssock.getpeercert()

                issued_to = cert["subject"][0][0][1]
                issued_by = cert["issuer"][0][0][1]

                valid_from = cert["notBefore"]
                valid_until = cert["notAfter"]

                expiry = datetime.strptime(
                    valid_until,
                    "%b %d %H:%M:%S %Y %Z"
                )

                status = "Valid"

                if expiry < datetime.utcnow():
                    status = "Expired"

                return {
                    "ssl": True,
                    "issued_to": issued_to,
                    "issued_by": issued_by,
                    "valid_from": valid_from,
                    "valid_until": valid_until,
                    "status": status
                }

    except Exception as e:

        print("SSL Error:", e)

        return {
            "ssl": False,
            "issued_to": "Unknown",
            "issued_by": "Unknown",
            "valid_from": "Unknown",
            "valid_until": "Unknown",
            "status": "Not Available"
        }