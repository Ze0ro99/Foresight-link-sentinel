const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

function privateOrReservedIpv4(host) {
  if (!IPV4.test(host)) return false;
  const [a,b,c,d] = host.split(".").map(Number);
  if ([a,b,c,d].some(n => n > 255)) return true;
  return a === 0 || a === 10 || a === 127 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 192 && b === 0 && c === 0) ||
    (a === 198 && (b === 18 || b === 19)) ||
    a >= 224;
}

export function inspectPublicUrl(input) {
  let url;
  try { url = new URL(String(input)); } catch { return { ok: false, reason: "invalid_url" }; }
  if (!["https:", "http:"].includes(url.protocol)) return { ok: false, reason: "unsupported_scheme" };
  if (url.username || url.password) return { ok: false, reason: "embedded_credentials" };

  const host = url.hostname.toLowerCase().replace(/\.$/, "");
  if (!host || host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal")) {
    return { ok: false, reason: "local_hostname" };
  }
  if (privateOrReservedIpv4(host)) return { ok: false, reason: "private_or_reserved_ipv4" };

  if (host.startsWith("[") && host.endsWith("]")) {
    const ipv6 = host.slice(1, -1);
    if (ipv6 === "::" || ipv6 === "::1" || ipv6.startsWith("fc") || ipv6.startsWith("fd") ||
        ipv6.startsWith("fe80:") || ipv6.startsWith("::ffff:")) {
      return { ok: false, reason: "private_or_reserved_ipv6" };
    }
  }

  url.hash = "";
  return { ok: true, normalized: url.toString(), host, fetchPerformed: false };
}
