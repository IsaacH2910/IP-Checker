UA = "Mozilla/5.0 (compatible; ipchecker)"
FIELDS = (
    "status,message,country,countryCode,region,regionName,city,zip,lat,lon,"
    "timezone,isp,org,as,asname,reverse,mobile,proxy,hosting,query"
)
API_URL = "http://ip-api.com/json/{target}?fields=" + FIELDS
PING_PORTS = (80, 443, 53)
# Tor daemon default; Tor Browser often uses 9150. Override with --socks / IPCHECK_SOCKS.
DEFAULT_TOR_SOCKS = "127.0.0.1:9050"
TOR_SOCKS_FALLBACKS = ("127.0.0.1:9050", "127.0.0.1:9150")
